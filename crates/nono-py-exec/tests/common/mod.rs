//! Helpers for tests that run real processes on macOS.
#![allow(dead_code)]

use std::{
    fs,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    thread,
    time::{Duration, Instant},
};

use nono::{AccessMode, CapabilitySet};
use nono_py_exec::{
    PROTOCOL_VERSION,
    capability::CapabilityData,
    protocol::{ExecutionRequest, Limits, SupervisorMessage, read_message, write_message},
};

/// A private directory, removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("nono-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path.canonicalize().unwrap())
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// A request that can run system programs and write only in `writable`.
pub fn request(program: &str, arguments: &[&str], writable: &Path) -> ExecutionRequest {
    let mut caps = CapabilitySet::new();
    for path in [
        "/bin",
        "/usr",
        "/System",
        "/Library",
        "/private/etc",
        "/private/var/select",
        "/dev",
    ] {
        caps = caps.allow_path(path, AccessMode::Read).unwrap();
    }
    caps = caps.allow_path(writable, AccessMode::ReadWrite).unwrap();
    let arguments = std::iter::once(&program).chain(arguments);
    ExecutionRequest {
        version: PROTOCOL_VERSION,
        execution_id: unique_id(),
        caller_pid: std::process::id() as i32,
        capabilities: CapabilityData::from_caps(&caps),
        program: program.into(),
        arguments: arguments.map(|value| value.as_bytes().to_vec()).collect(),
        environment: vec![b"PATH=/usr/bin:/bin".to_vec()],
        working_directory: Some(b"/usr".to_vec()),
        timeout_secs: Some(20.0),
        limits: Limits::default(),
        lifecycle_dir: None,
    }
}

/// Changes the policy of a request.
pub fn change_policy(
    request: &mut ExecutionRequest,
    change: impl FnOnce(CapabilitySet) -> CapabilitySet,
) {
    let caps = request.capabilities.clone().into_caps().unwrap();
    request.capabilities = CapabilityData::from_caps(&change(caps));
}

/// Tests run in parallel, and cleanup stops every process with the same ID.
fn unique_id() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("{:016x}{number:016x}", std::process::id())
}

pub fn shell(script: &str, writable: &Path) -> ExecutionRequest {
    request("/bin/sh", &["-c", script], writable)
}

const SUPERVISOR: &str = env!("CARGO_BIN_EXE_nono-py-supervisor");

/// A supervisor process whose control socket this test holds.
pub struct Supervisor {
    pub process: Child,
    pub control: UnixStream,
}

impl Supervisor {
    pub fn spawn() -> Self {
        Self::spawn_with(Command::new(SUPERVISOR))
    }

    /// Its parent has already exited when the supervisor starts. `process` is that
    /// parent, and this test keeps the caller's end of the control socket open.
    pub fn spawn_orphan() -> Self {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "(sleep 1; exec \"$0\") &", SUPERVISOR]);
        Self::spawn_with(command)
    }

    fn spawn_with(mut command: Command) -> Self {
        let (control, theirs) = UnixStream::pair().unwrap();
        command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        place_on_descriptor_3(&mut command, theirs.into());
        Self {
            process: command.spawn().unwrap(),
            control,
        }
    }

    pub fn start(request: &ExecutionRequest) -> Self {
        let mut supervisor = Self::spawn();
        write_message(&mut supervisor.control, request).unwrap();
        supervisor
    }

    pub fn next(&mut self) -> Option<SupervisorMessage> {
        read_message(&mut self.control).unwrap()
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // The supervisor cleans up when the control socket closes.
        let _ = self.control.shutdown(std::net::Shutdown::Both);
        let _ = self.process.wait();
    }
}

fn place_on_descriptor_3(command: &mut Command, socket: OwnedFd) {
    // SAFETY: the closure makes only async-signal-safe calls.
    unsafe {
        command.pre_exec(move || {
            libc::setsid();
            let fd = socket.as_raw_fd();
            let result = if fd == 3 {
                libc::fcntl(3, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, 3)
            };
            if result < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
