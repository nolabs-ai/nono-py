use std::{
    ffi::{CString, c_char, c_int},
    fmt,
    fs::File,
    io::{self, ErrorKind, PipeReader, PipeWriter, Read, Write},
    os::fd::{AsRawFd, OwnedFd, RawFd},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

use nono::{CapabilitySet, Sandbox};

use super::Membership;
use crate::protocol::{ExecutionRequest, Limits, ProtocolError};

const SETUP_FAILED: c_int = 126;
const EXEC_FAILED: c_int = 127;
/// The supervisor starts with four descriptors, so all of its descriptors are far
/// below this value.
const DESCRIPTOR_LIMIT: c_int = 4096;

#[derive(Debug)]
pub enum SupervisorError {
    /// The child reported a setup failure on standard error and exited.
    ChildExited(i32),
    Failed(String),
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChildExited(code) => write!(f, "the command setup exited with code {code}"),
            Self::Failed(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for SupervisorError {}

impl From<io::Error> for SupervisorError {
    fn from(error: io::Error) -> Self {
        Self::Failed(format!("could not create the command: {error}"))
    }
}

impl From<ProtocolError> for SupervisorError {
    fn from(error: ProtocolError) -> Self {
        Self::Failed(error.to_string())
    }
}

/// A sandboxed child that waits for permission to execute the command.
///
/// Dropping it kills the child, which has not executed anything.
#[derive(Debug)]
pub struct GatedChild {
    pid: i32,
    gate: Option<PipeWriter>,
}

impl GatedChild {
    /// Forks, and returns after the child applied its sandbox. The calling process
    /// must have only one thread, because the child allocates memory.
    ///
    /// `wait` returns when its descriptor is readable. An error from it stops the
    /// child, so it can give up when the setup takes too long.
    pub fn prepare(
        request: &ExecutionRequest,
        membership: &Membership,
        wait: impl FnOnce(RawFd) -> Result<(), SupervisorError>,
    ) -> Result<Self, SupervisorError> {
        let command = PreparedCommand::new(request, membership)?;
        let (mut ready, ready_writer) = io::pipe()?;
        let (gate_reader, gate) = io::pipe()?;

        // SAFETY: the process has one thread, so the child can use all of its memory.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if pid == 0 {
            // A panic must not unwind into the supervisor's code.
            let _ = catch_unwind(AssertUnwindSafe(|| {
                command.run(ready_writer, gate_reader);
            }));
            exit(SETUP_FAILED);
        }
        drop(ready_writer);
        drop(gate_reader);
        let child = Self {
            pid,
            gate: Some(gate),
        };

        wait(ready.as_raw_fd())?;
        if ready.read_exact(&mut [0]).is_err() {
            let mut child = child;
            child.gate = None;
            return Err(SupervisorError::ChildExited(wait_for_exit(pid)?));
        }
        Ok(child)
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Lets the child execute the command. The caller then owns the process and
    /// must reap it.
    pub fn open(mut self) -> Result<(), SupervisorError> {
        let Some(gate) = self.gate.as_mut() else {
            return Ok(());
        };
        match gate.write_all(&[1]) {
            // The child is already dead, and the caller finds that when it reaps.
            Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(error.into()),
            _ => {
                self.gate = None;
                Ok(())
            }
        }
    }
}

impl Drop for GatedChild {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.take() {
            // The child can be blocked in its setup, where it does not see the gate.
            // SAFETY: the PID is an unreaped child, so it cannot be reused.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            drop(gate);
            let _ = wait_for_exit(self.pid);
        }
    }
}

/// Converts a wait status to an exit code, or to a negative signal number.
pub fn exit_code(status: c_int) -> i32 {
    if libc::WIFSIGNALED(status) {
        -libc::WTERMSIG(status)
    } else {
        libc::WEXITSTATUS(status)
    }
}

/// Reaps `pid` and returns its exit code.
pub fn wait_for_exit(pid: i32) -> io::Result<i32> {
    let mut status = 0;
    loop {
        // SAFETY: the status pointer is valid.
        if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
            return Ok(exit_code(status));
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Everything that can fail to convert, converted before the fork.
struct PreparedCommand {
    caps: CapabilitySet,
    program: CString,
    arguments: Vec<CString>,
    environment: Vec<CString>,
    directory: Option<CString>,
    limits: Limits,
}

impl PreparedCommand {
    fn new(request: &ExecutionRequest, membership: &Membership) -> Result<Self, SupervisorError> {
        let string = |value: &Vec<u8>| {
            CString::new(value.as_slice())
                .map_err(|error| SupervisorError::Failed(error.to_string()))
        };
        let mut caps = request.capabilities.clone().into_caps()?;
        for rule in membership.platform_rules() {
            caps.add_platform_rule(rule)
                .map_err(|error| SupervisorError::Failed(error.to_string()))?;
        }
        Ok(Self {
            caps,
            program: string(&request.program)?,
            arguments: request
                .arguments
                .iter()
                .map(string)
                .collect::<Result<_, _>>()?,
            environment: request
                .environment
                .iter()
                .map(string)
                .collect::<Result<_, _>>()?,
            directory: request.working_directory.as_ref().map(string).transpose()?,
            limits: request.limits.clone(),
        })
    }

    /// Runs in the child and never returns.
    fn run(&self, ready: PipeWriter, gate: PipeReader) -> ! {
        // SAFETY: setpgid changes only this process.
        unsafe { libc::setpgid(0, 0) };
        // Before the limits, because a low descriptor limit would hide open ones.
        for fd in 3..DESCRIPTOR_LIMIT {
            if fd != ready.as_raw_fd() && fd != gate.as_raw_fd() {
                // SAFETY: nothing in the child uses these descriptors again.
                unsafe { libc::close(fd) };
            }
        }
        if let Err(error) = apply_limits(&self.limits) {
            die(&format!("nono: failed to set resource limit ({error})\n"));
        }
        if let Some(directory) = &self.directory
            // SAFETY: the path is a valid C string.
            && unsafe { libc::chdir(directory.as_ptr()) } != 0
        {
            die("nono: failed to chdir\n");
        }
        if let Err(error) = Sandbox::apply_auto(&self.caps) {
            die(&format!("nono: sandbox apply failed: {error}\n"));
        }

        let mut ready = File::from(OwnedFd::from(ready));
        let mut gate = File::from(OwnedFd::from(gate));
        let opened = ready.write_all(&[1]).is_ok() && gate.read_exact(&mut [0]).is_ok();
        drop((ready, gate));
        if !opened {
            exit(SETUP_FAILED);
        }

        let arguments = pointers(&self.arguments);
        let environment = pointers(&self.environment);
        // SAFETY: both arrays end with a null pointer, and all strings are alive.
        unsafe {
            libc::execve(
                self.program.as_ptr(),
                arguments.as_ptr(),
                environment.as_ptr(),
            )
        };
        write_error(&format!(
            "nono: exec failed: {}\n",
            io::Error::last_os_error()
        ));
        exit(EXEC_FAILED)
    }
}

fn pointers(strings: &[CString]) -> Vec<*const c_char> {
    let strings = strings.iter().map(|string| string.as_ptr());
    strings.chain([ptr::null()]).collect()
}

fn apply_limits(limits: &Limits) -> Result<(), String> {
    for (name, resource, value) in [
        ("max_cpu_seconds", libc::RLIMIT_CPU, limits.max_cpu_seconds),
        (
            "max_file_size_bytes",
            libc::RLIMIT_FSIZE,
            limits.max_file_size_bytes,
        ),
        ("max_processes", libc::RLIMIT_NPROC, limits.max_processes),
        ("max_open_files", libc::RLIMIT_NOFILE, limits.max_open_files),
    ] {
        let Some(value) = value else { continue };
        let limit = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: the pointer is valid, and only this process changes.
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(format!("{name}: {}", io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn write_error(message: &str) {
    // SAFETY: the buffer is valid.
    unsafe { libc::write(libc::STDERR_FILENO, message.as_ptr().cast(), message.len()) };
}

fn die(message: &str) -> ! {
    write_error(message);
    exit(SETUP_FAILED)
}

fn exit(code: c_int) -> ! {
    // SAFETY: _exit does not run the supervisor's exit handlers.
    unsafe { libc::_exit(code) }
}
