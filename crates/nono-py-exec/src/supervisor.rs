//! The supervisor process: it owns one command from fork to cleanup.
//!
//! It never starts a thread, because it forks the command.

use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::net::UnixStream,
    },
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

use crate::{
    darwin::{
        CommandTree, DarwinApi, DarwinError, GatedChild, Incomplete, Membership, SandboxQuery,
        SupervisorError, SystemApi, exit_code, wait_for_exit,
    },
    lifecycle::{LifecycleError, LifecycleState, LifecycleWriter, NEXT_FILE, STATUS_FILE},
    peer::{Event, Peer},
    protocol::{
        CleanupOutcome, ExecutionRequest, SupervisorMessage, describe_incomplete, read_message,
        write_message,
    },
};

const CONTROL_DESCRIPTOR: i32 = 3;
const CLEANUP_ATTEMPT: Duration = Duration::from_secs(2);
const TIMED_OUT: i32 = 124;
/// The parent of every process whose own parent has died.
const LAUNCHD: i32 = 1;
/// The child only applies limits, a directory and a sandbox.
const SETUP_LIMIT: Duration = Duration::from_secs(30);

/// Takes ownership of the control socket that the caller placed on descriptor 3.
/// Call it at most once.
pub fn control_socket() -> Option<UnixStream> {
    // SAFETY: fcntl only reads and sets a flag, and fails for a closed descriptor.
    let open = unsafe { libc::fcntl(CONTROL_DESCRIPTOR, libc::F_SETFD, libc::FD_CLOEXEC) } == 0;
    // SAFETY: the descriptor is open, and nothing else in this process uses it.
    open.then(|| unsafe { UnixStream::from_raw_fd(CONTROL_DESCRIPTOR) })
}

/// Runs one execution request.
pub fn run(control: UnixStream) -> ExitCode {
    // An inherited SIG_IGN would make the kernel reap the command itself.
    // SAFETY: no handler is installed.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };

    // SAFETY: getppid has no preconditions.
    let caller = unsafe { libc::getppid() };
    // The caller already died. Its socket can still be open in another process, so
    // reading the request could wait forever.
    if caller == LAUNCHD {
        return ExitCode::from(2);
    }
    let Ok(mut control) = Peer::new(control, caller, || {}) else {
        return ExitCode::from(2);
    };
    let finished = match read_message::<_, ExecutionRequest>(&mut control) {
        Ok(Some(request)) => supervise(&request, &mut control),
        Ok(None) => return ExitCode::from(2),
        Err(error) => not_started(error.to_string()),
    };
    // This fails when the caller is gone, and then nobody needs the result.
    let _ = write_message(&mut control, &finished);
    ExitCode::SUCCESS
}

fn not_started(error: String) -> SupervisorMessage {
    SupervisorMessage::Finished {
        exit_code: None,
        cleanup: CleanupOutcome::NotStarted,
        error: Some(error),
    }
}

fn supervise(request: &ExecutionRequest, control: &mut Peer) -> SupervisorMessage {
    let (api, mut status) = match initialize(request) {
        Ok(ready) => ready,
        Err(error) => return not_started(error.to_string()),
    };
    let mut finished = execute(&api, request, control, &mut status);
    if let Err(status_error) = write_result(&mut status, &finished)
        && let SupervisorMessage::Finished { error, .. } = &mut finished
    {
        error.get_or_insert(status_error.to_string());
    }
    finished
}

fn initialize(
    request: &ExecutionRequest,
) -> Result<(SystemApi, Option<LifecycleWriter>), SupervisorError> {
    request.validate()?;
    let api = SystemApi::load()?;
    let Some(dir) = &request.lifecycle_dir else {
        return Ok((api, None));
    };
    let supervisor = api
        .process_info(std::process::id() as i32)?
        .ok_or_else(|| SupervisorError::Failed("the supervisor has no identity".into()))?;
    let writer = LifecycleWriter::claim(dir, &request.execution_id, supervisor.identity)?;
    Ok((api, Some(writer)))
}

/// Writes the terminal state. It reports the cleanup and not the command, so a
/// command that never ran also ends as `succeeded`.
fn write_result(
    status: &mut Option<LifecycleWriter>,
    finished: &SupervisorMessage,
) -> Result<(), LifecycleError> {
    let (Some(writer), SupervisorMessage::Finished { cleanup, error, .. }) = (status, finished)
    else {
        return Ok(());
    };
    match cleanup {
        CleanupOutcome::Complete | CleanupOutcome::NotStarted => {
            writer.write(LifecycleState::Succeeded, None, None)
        }
        CleanupOutcome::Incomplete { remaining } => {
            let reason = describe_incomplete(remaining, error.as_deref());
            writer.write(LifecycleState::Failed, None, Some(&reason))
        }
    }
}

fn execute(
    api: &SystemApi,
    request: &ExecutionRequest,
    control: &mut Peer,
    status: &mut Option<LifecycleWriter>,
) -> SupervisorMessage {
    match Running::start(api, request, control, status) {
        Ok(running) => running.finish(status),
        // The child already wrote the reason to standard error.
        Err(SupervisorError::ChildExited(code)) => SupervisorMessage::Finished {
            exit_code: Some(code),
            cleanup: CleanupOutcome::NotStarted,
            error: None,
        },
        Err(error) => not_started(error.to_string()),
    }
}

/// A command whose gate is open.
struct Running<'a> {
    tree: CommandTree<'a, SystemApi>,
    child: DirectChild,
    caller: &'a Peer,
    deadline: Option<Instant>,
}

enum End {
    Exited(i32),
    TimedOut,
    CallerLost,
}

impl<'a> Running<'a> {
    /// On an error, dropping the gated child prevents the command from running.
    fn start(
        api: &'a SystemApi,
        request: &ExecutionRequest,
        control: &'a mut Peer,
        status: &mut Option<LifecycleWriter>,
    ) -> Result<Self, SupervisorError> {
        let membership = Membership::new(&request.execution_id);
        let gated =
            GatedChild::prepare(request, &membership, |ready| wait_for_setup(control, ready))?;
        release_streams()?;
        let tree = CommandTree::attach(api, membership, gated.pid())?;
        if let Some(writer) = status {
            check_status_is_protected(api, gated.pid(), writer.dir())?;
        }
        control.watch_exit(gated.pid())?;
        write_message(control, &SupervisorMessage::Started { child: tree.root() })?;
        if let Some(writer) = status {
            writer.write(LifecycleState::Running, Some(tree.root()), None)?;
        }

        let child = DirectChild {
            pid: gated.pid(),
            exit: None,
        };
        let deadline = request.deadline()?;
        // This is the last check: the command starts when the gate opens, and from
        // then on a caller that exits causes a cleanup.
        // SAFETY: getppid has no preconditions.
        let is_child = unsafe { libc::getppid() } == request.caller_pid;
        match control.wait(&[control.socket()], Some(Duration::ZERO))? {
            None if is_child => {}
            Some(Event::ChildExited) => {
                return Err(SupervisorError::Failed(
                    "the command was killed before it started".into(),
                ));
            }
            _ => return Err(caller_exited()),
        }
        gated.open()?;
        Ok(Self {
            tree,
            child,
            caller: control,
            deadline,
        })
    }

    fn finish(mut self, status: &mut Option<LifecycleWriter>) -> SupervisorMessage {
        let end = self.wait();
        if let Some(writer) = status {
            // The write of the terminal state repeats and reports a failure.
            let _ = writer.write(LifecycleState::Cleaning, None, None);
        }
        let cleanup = self
            .tree
            .cleanup(CLEANUP_ATTEMPT, &mut || self.child.reap());
        let (exit_code, wait_error) = match end {
            Ok(End::Exited(code)) => (Some(code), None),
            Ok(End::TimedOut) => (Some(TIMED_OUT), None),
            Ok(End::CallerLost) => (None, Some("the caller has exited".to_string())),
            Err(error) => (
                None,
                Some(format!("could not wait for the command: {error}")),
            ),
        };
        let (cleanup, error) = match cleanup {
            Ok(()) => (CleanupOutcome::Complete, wait_error),
            Err(Incomplete { remaining, cause }) => {
                let cause = cause.map(|cause| cause.to_string());
                let errors: Vec<_> = wait_error.into_iter().chain(cause).collect();
                let error = (!errors.is_empty()).then(|| errors.join("; "));
                (CleanupOutcome::Incomplete { remaining }, error)
            }
        };
        SupervisorMessage::Finished {
            exit_code,
            cleanup,
            error,
        }
    }

    fn wait(&mut self) -> io::Result<End> {
        loop {
            self.child.reap();
            if let Some(code) = self.child.exit {
                return Ok(End::Exited(code));
            }
            let remaining = self
                .deadline
                .map(|deadline| deadline.saturating_duration_since(Instant::now()));
            if remaining == Some(Duration::ZERO) {
                return Ok(End::TimedOut);
            }
            // The caller sends nothing after the request, so a readable socket is EOF.
            match self.caller.wait(&[self.caller.socket()], remaining)? {
                Some(Event::PeerExited | Event::Ready(_)) => return Ok(End::CallerLost),
                // The kernel reports the exit shortly before the child can be
                // reaped, so this wait is short but necessary.
                Some(Event::ChildExited) => {
                    return wait_for_exit(self.child.pid).map(|code| {
                        self.child.exit = Some(code);
                        End::Exited(code)
                    });
                }
                None => {}
            }
        }
    }
}

fn caller_exited() -> SupervisorError {
    SupervisorError::Failed("the caller has exited".into())
}

fn wait_for_setup(caller: &Peer, ready: RawFd) -> Result<(), SupervisorError> {
    let deadline = Instant::now() + SETUP_LIMIT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match caller.wait(&[ready, caller.socket()], Some(remaining))? {
            Some(Event::Ready(fd)) if fd == ready => return Ok(()),
            Some(_) => return Err(caller_exited()),
            None if remaining.is_zero() => {
                return Err(SupervisorError::Failed(
                    "the command setup did not finish".into(),
                ));
            }
            None => {}
        }
    }
}

/// The command must not be able to report its own cleanup: it must not change the
/// status, or the file that replaces it. It must also not move the directory that
/// contains them, or change permissions so that another user can.
fn check_status_is_protected(api: &SystemApi, pid: i32, dir: &Path) -> Result<(), SupervisorError> {
    let check = |path: &Path, query: fn(&str) -> SandboxQuery<'_>| {
        let name = path.to_str().ok_or_else(|| {
            SupervisorError::Failed("lifecycle_dir must be a valid UTF-8 path".into())
        })?;
        if api.sandbox_denies(pid, query(name))? == Some(true) {
            return Ok(());
        }
        Err(SupervisorError::Failed(format!(
            "the sandbox lets the command change {name}"
        )))
    };
    check(&dir.join(STATUS_FILE), |path| {
        SandboxQuery::FileChange(path)
    })?;
    // The query needs an existing file. The command cannot run yet.
    let next = dir.join(NEXT_FILE);
    File::create_new(&next).map_err(|error| LifecycleError::Io(next.clone(), error))?;
    let result = check(&next, |path| SandboxQuery::FileChange(path));
    std::fs::remove_file(&next)?;
    result?;
    for directory in dir.ancestors().filter(|path| path.parent().is_some()) {
        check(directory, |path| SandboxQuery::FileReplace(path))?;
    }
    Ok(())
}

struct DirectChild {
    pid: i32,
    exit: Option<i32>,
}

impl DirectChild {
    fn reap(&mut self) {
        let mut status = 0;
        if self.exit.is_none()
            // SAFETY: the status pointer is valid, and the PID is an unreaped child.
            && unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) } == self.pid
        {
            self.exit = Some(exit_code(status));
        }
    }
}

/// Replaces the command's streams. The caller's readers reach EOF only when the
/// supervisor holds no copy of the pipes.
fn release_streams() -> io::Result<()> {
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    for fd in 0..=2 {
        // SAFETY: both descriptors are open or replaceable.
        if unsafe { libc::dup2(null.as_raw_fd(), fd) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl From<DarwinError> for SupervisorError {
    fn from(error: DarwinError) -> Self {
        Self::Failed(error.to_string())
    }
}

impl From<LifecycleError> for SupervisorError {
    fn from(error: LifecycleError) -> Self {
        Self::Failed(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{lifecycle::LifecycleStatus, protocol::ProcessIdentity};

    #[test]
    fn an_incomplete_cleanup_is_written_as_failed() {
        let dir = std::env::temp_dir().join(format!("nono-result-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let supervisor = ProcessIdentity {
            pid: 10,
            unique_id: 10,
            start_sec: 1,
            start_usec: 2,
        };
        let id = "00000000000000000000000000000001";
        let mut status = Some(LifecycleWriter::claim(&dir, id, supervisor).unwrap());
        let finished = SupervisorMessage::Finished {
            exit_code: Some(0),
            cleanup: CleanupOutcome::Incomplete {
                remaining: vec![71, 72],
            },
            error: Some("injected".into()),
        };
        write_result(&mut status, &finished).unwrap();
        let written = fs::read(dir.join(STATUS_FILE)).unwrap();
        fs::remove_dir_all(&dir).unwrap();

        let written: LifecycleStatus = serde_json::from_slice(&written).unwrap();
        assert_eq!(written.state, LifecycleState::Failed);
        let error = written.error.unwrap();
        for part in ["71", "72", "injected"] {
            assert!(error.contains(part), "{error}");
        }
    }
}
