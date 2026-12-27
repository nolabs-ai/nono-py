//! Runs a command through a supervisor process.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_short},
    fmt,
    fs::File,
    io, mem,
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, net::UnixStream},
    },
    path::Path,
    ptr,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use crate::{
    darwin::{CommandTree, DarwinApi, Membership, SystemApi, kill_if_stopped, wait_for_exit},
    output::OutputReader,
    peer::Peer,
    protocol::{
        CleanupOutcome, ExecutionRequest, ProcessIdentity, ProtocolError, SupervisorMessage,
        describe_incomplete, read_message, write_message,
    },
};

/// `POSIX_SPAWN_SETSID` from `spawn.h`. The libc crate does not define it.
const POSIX_SPAWN_SETSID: c_int = 0x0400;
const OUTPUT_DEADLINE: Duration = Duration::from_secs(2);
const CLEANUP_ATTEMPT: Duration = Duration::from_secs(2);
/// Descriptors move above this value first, so that placing one on 0 to 3 cannot
/// overwrite another.
const FIRST_SAFE_DESCRIPTOR: c_int = 10;

/// macOS cannot create a pipe with `FD_CLOEXEC` in one step.
static SPAWN: Mutex<()> = Mutex::new(());

#[derive(Debug)]
pub struct Output {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The command did not run, or its result is not reliable.
#[derive(Debug)]
pub struct ClientError(String);

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ClientError {}

impl From<ProtocolError> for ClientError {
    fn from(error: ProtocolError) -> Self {
        Self(error.to_string())
    }
}

/// Runs one command and returns after its whole process tree has ended.
pub fn execute(supervisor: &Path, mut request: ExecutionRequest) -> Result<Output, ClientError> {
    request.caller_pid = std::process::id() as i32;
    request.validate()?;

    let failed = |error: io::Error| {
        let path = supervisor.display();
        ClientError(format!("could not start the supervisor {path}: {error}"))
    };
    let running = spawn(supervisor).map_err(failed)?;
    let stdout = OutputReader::start(running.stdout).map_err(failed)?;
    let stderr = OutputReader::start(running.stderr).map_err(failed)?;

    let result = converse(running.control, running.process.pid, &request);
    drop(running.process);

    let deadline = Instant::now() + OUTPUT_DEADLINE;
    let stdout = stdout.finish(deadline);
    let stderr = stderr.finish(deadline);
    let incomplete = (!stdout.complete || !stderr.complete).then(|| {
        format!(
            "incomplete output: a process that is not part of the command may still hold \
             its output open (captured {} bytes of stdout and {} bytes of stderr)",
            stdout.data.len(),
            stderr.data.len()
        )
    });
    match (result, incomplete) {
        (Ok(exit_code), None) => Ok(Output {
            exit_code,
            stdout: stdout.data,
            stderr: stderr.data,
        }),
        (Ok(_), Some(incomplete)) => Err(ClientError(incomplete)),
        (Err(error), None) => Err(error),
        (Err(error), Some(incomplete)) => Err(ClientError(format!("{error}; {incomplete}"))),
    }
}

/// Sends the request, returns the exit code of the command, and waits until the
/// supervisor has exited.
fn converse(
    control: UnixStream,
    supervisor: i32,
    request: &ExecutionRequest,
) -> Result<i32, ClientError> {
    let unwatched =
        |error: &dyn fmt::Display| ClientError(format!("could not watch the supervisor: {error}"));
    // Without a request the supervisor waits, so this PID is still its own.
    let api = SystemApi::load().map_err(|error| unwatched(&error))?;
    let identity = api
        .process_info(supervisor)
        .map_err(|error| unwatched(&error))?
        .map(|info| info.identity);
    // A policy that permits signals to other processes lets the command suspend its
    // supervisor, which can then enforce nothing. Its death makes the caller take over.
    let kill_if_stopped = move || {
        if let Some(identity) = &identity {
            // The next idle check repeats a failure.
            let _ = kill_if_stopped(&api, identity);
        }
    };
    let mut control =
        Peer::new(control, supervisor, kill_if_stopped).map_err(|error| unwatched(&error))?;
    let result = exchange(&mut control, request);
    // The supervisor can also be suspended after its reply. If this fails, dropping
    // the process waits without the check.
    let _ = control.finish();
    result
}

fn exchange(control: &mut Peer, request: &ExecutionRequest) -> Result<i32, ClientError> {
    write_message(control, request)?;
    let mut started = None;
    loop {
        let lost = match read_message(control) {
            Ok(Some(SupervisorMessage::Started { child })) if started.is_none() => {
                started = Some(child);
                continue;
            }
            Ok(Some(SupervisorMessage::Finished {
                exit_code,
                cleanup,
                error,
            })) if is_expected(started.is_some(), &cleanup, error.as_deref()) => {
                return interpret(exit_code, cleanup, error);
            }
            Ok(Some(message)) => format!("unexpected message {message:?}"),
            Ok(None) => "it exited".to_string(),
            Err(error) => error.to_string(),
        };
        return Err(match started {
            None => ClientError(format!(
                "the supervisor failed before it started the command: {lost}"
            )),
            Some(child) => ClientError(format!(
                "the supervisor failed while the command was running: {lost}; {}",
                recover(request, child)
            )),
        });
    }
}

/// Whether the supervisor can send this result in this phase.
fn is_expected(started: bool, cleanup: &CleanupOutcome, error: Option<&str>) -> bool {
    match cleanup {
        // `Started` precedes the last checks. A failure of these keeps the gate closed,
        // but the setup can no longer end with an exit code.
        CleanupOutcome::NotStarted => !started || error.is_some(),
        CleanupOutcome::Complete | CleanupOutcome::Incomplete { .. } => started,
    }
}

fn interpret(
    exit_code: Option<i32>,
    cleanup: CleanupOutcome,
    error: Option<String>,
) -> Result<i32, ClientError> {
    match (cleanup, error, exit_code) {
        (CleanupOutcome::Incomplete { remaining }, error, _) => Err(ClientError(format!(
            "the command could not be stopped completely: {}",
            describe_incomplete(&remaining, error.as_deref())
        ))),
        (CleanupOutcome::NotStarted, Some(error), _) => {
            Err(ClientError(format!("the command did not start: {error}")))
        }
        (CleanupOutcome::Complete, Some(error), _) => Err(ClientError(error)),
        (_, None, Some(exit_code)) => Ok(exit_code),
        (_, None, None) => Err(ClientError("the supervisor sent no exit code".into())),
    }
}

/// Tries once to do the work of a supervisor that died, and describes the result.
fn recover(request: &ExecutionRequest, child: ProcessIdentity) -> String {
    let may_remain =
        |error: &dyn fmt::Display| format!("processes of the command may remain: {error}");
    let api = match SystemApi::load() {
        Ok(api) => api,
        Err(error) => return may_remain(&error),
    };
    let membership = Membership::new(&request.execution_id);
    match CommandTree::recover(&api, membership, child).attempt(CLEANUP_ATTEMPT, &mut || {}) {
        Ok(()) => "all processes of the command were stopped".into(),
        Err(incomplete) => may_remain(&incomplete),
    }
}

struct Running {
    control: UnixStream,
    process: Process,
    stdout: io::PipeReader,
    stderr: io::PipeReader,
}

/// Ends the conversation and reaps the supervisor on drop. A supervisor that still
/// works stops the command first.
struct Process {
    pid: i32,
    control: UnixStream,
}

impl Drop for Process {
    fn drop(&mut self) {
        // Closing is not enough: a fork of the application can hold a copy of the
        // socket. This fails when the supervisor has already closed its end.
        let _ = self.control.shutdown(Shutdown::Both);
        // This fails when other code in the application reaped the process.
        let _ = wait_for_exit(self.pid);
    }
}

fn spawn(supervisor: &Path) -> io::Result<Running> {
    let program = CString::new(supervisor.as_os_str().as_bytes())?;
    let home = std::env::var_os("HOME")
        .map(|home| CString::new([b"HOME=", home.as_bytes()].concat()))
        .transpose()?;

    let _guard = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
    // Before the pipes, which could otherwise take the number of a closed input.
    let stdin = if has_standard_input() {
        duplicate(libc::STDIN_FILENO)?
    } else {
        duplicate(File::open("/dev/null")?.as_raw_fd())?
    };
    let (control, their_control) = UnixStream::pair()?;
    let process_control = control.try_clone()?;
    let (stdout, their_stdout) = io::pipe()?;
    let (stderr, their_stderr) = io::pipe()?;
    let descriptors = [
        stdin,
        duplicate(their_stdout.as_raw_fd())?,
        duplicate(their_stderr.as_raw_fd())?,
        duplicate(their_control.as_raw_fd())?,
    ];

    let mut actions = FileActions::new()?;
    for (target, source) in descriptors.iter().enumerate() {
        actions.duplicate(source.as_raw_fd(), target as c_int)?;
    }
    let attributes = Attributes::new(POSIX_SPAWN_SETSID | libc::POSIX_SPAWN_CLOEXEC_DEFAULT)?;
    let environment = home.as_deref().map_or(ptr::null(), CStr::as_ptr);
    let pid = posix_spawn(&program, &actions, &attributes, environment)?;
    Ok(Running {
        process: Process {
            pid,
            control: process_control,
        },
        control,
        stdout,
        stderr,
    })
}

/// If the application closed its standard input, any descriptor that it opens later
/// can get the number 0. Such a descriptor is normally close-on-exec, and a standard
/// input never is, because a new program would not receive it.
fn has_standard_input() -> bool {
    // SAFETY: fcntl has no memory preconditions here.
    let flags = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFD) };
    flags >= 0 && flags & libc::FD_CLOEXEC == 0
}

fn duplicate(fd: c_int) -> io::Result<OwnedFd> {
    // SAFETY: fcntl returns a new descriptor or -1.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, FIRST_SAFE_DESCRIPTOR) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// The `posix_spawn` functions return an error number and do not set `errno`.
fn check(result: c_int) -> io::Result<()> {
    match result {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

fn posix_spawn(
    program: &CStr,
    actions: &FileActions,
    attributes: &Attributes,
    environment: *const c_char,
) -> io::Result<i32> {
    let arguments = [program.as_ptr().cast_mut(), ptr::null_mut()];
    let environment = [environment.cast_mut(), ptr::null_mut()];
    let mut pid = 0;
    // SAFETY: all pointers are valid, and both arrays end with a null pointer.
    check(unsafe {
        libc::posix_spawn(
            &mut pid,
            program.as_ptr(),
            &actions.0,
            &attributes.0,
            arguments.as_ptr(),
            environment.as_ptr(),
        )
    })?;
    Ok(pid)
}

struct FileActions(libc::posix_spawn_file_actions_t);

impl FileActions {
    fn new() -> io::Result<Self> {
        // SAFETY: the type is a pointer on macOS, and init sets it.
        let mut actions = unsafe { mem::zeroed() };
        // SAFETY: the pointer is valid.
        check(unsafe { libc::posix_spawn_file_actions_init(&mut actions) })?;
        Ok(Self(actions))
    }

    fn duplicate(&mut self, source: c_int, target: c_int) -> io::Result<()> {
        // SAFETY: the actions are initialized.
        check(unsafe { libc::posix_spawn_file_actions_adddup2(&mut self.0, source, target) })
    }
}

impl Drop for FileActions {
    fn drop(&mut self) {
        // SAFETY: the actions are initialized.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
    }
}

struct Attributes(libc::posix_spawnattr_t);

impl Attributes {
    fn new(flags: c_int) -> io::Result<Self> {
        // SAFETY: the type is a pointer on macOS, and init sets it.
        let mut attributes = unsafe { mem::zeroed() };
        // SAFETY: the pointer is valid.
        check(unsafe { libc::posix_spawnattr_init(&mut attributes) })?;
        let mut attributes = Self(attributes);
        // SAFETY: the attributes are initialized.
        check(unsafe { libc::posix_spawnattr_setflags(&mut attributes.0, flags as c_short) })?;
        Ok(attributes)
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the attributes are initialized.
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, sync::mpsc, thread};

    use super::*;

    #[test]
    fn a_copy_of_the_socket_does_not_keep_the_supervisor_waiting() {
        let name = format!("nono-client-{}", std::process::id());
        let program = std::env::temp_dir().join(name);
        // Like the supervisor, it waits for a request or for the end of the stream.
        fs::write(&program, "#!/bin/sh\nexec /bin/cat <&3\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let running = spawn(&program).unwrap();
        // A fork of the application holds such a copy.
        let copy = running.control.try_clone().unwrap();

        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            drop(running);
            let _ = sender.send(());
        });
        let returned = receiver.recv_timeout(Duration::from_secs(10));
        drop(copy);
        fs::remove_file(program).unwrap();
        assert!(returned.is_ok(), "the caller waits for the supervisor");
    }
}
