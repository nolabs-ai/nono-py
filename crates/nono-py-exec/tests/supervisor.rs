//! Runs the supervisor binary with real commands.
#![cfg(target_os = "macos")]

mod common;

use std::{
    io::{Read, Write},
    time::{Duration, Instant},
};

use common::{Supervisor, TempDir, request, shell};
use nono_py_exec::protocol::{CleanupOutcome, SupervisorMessage};

/// Expects a complete run and returns its exit code.
fn finish(supervisor: &mut Supervisor) -> i32 {
    let started = supervisor.next();
    assert!(
        matches!(started, Some(SupervisorMessage::Started { .. })),
        "{started:?}"
    );
    match supervisor.next() {
        Some(SupervisorMessage::Finished {
            exit_code: Some(code),
            cleanup: CleanupOutcome::Complete,
            error: None,
        }) => code,
        other => panic!("{other:?}"),
    }
}

#[test]
fn exit_codes_match_the_command() {
    let dir = TempDir::new("exit-codes");
    for (script, expected) in [("exit 0", 0), ("exit 7", 7), ("kill -9 $$", -9)] {
        let mut supervisor = Supervisor::start(&shell(script, &dir.0));
        assert_eq!(finish(&mut supervisor), expected, "{script}");
    }
}

#[test]
fn streams_carry_data_and_reach_eof_before_the_command_exits() {
    let dir = TempDir::new("streams");
    let go = dir.path("go");
    let script = format!(
        "cat; printf err >&2; exec >&- 2>&-; while [ ! -e {} ]; do sleep 0.05; done",
        go.display()
    );
    let mut supervisor = Supervisor::start(&shell(&script, &dir.0));
    let mut stdin = supervisor.process.stdin.take().unwrap();
    stdin.write_all(b"input").unwrap();
    drop(stdin);
    let (mut out, mut err) = (String::new(), String::new());
    let process = &mut supervisor.process;
    process
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    process
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert_eq!((out.as_str(), err.as_str()), ("input", "err"));
    // The command still waits, so the EOF did not come from an exit. If the
    // supervisor held a copy, the reads would end only at the command's timeout.
    std::fs::write(go, "").unwrap();
    assert_eq!(finish(&mut supervisor), 0);
}

#[test]
fn a_missing_program_keeps_the_current_error() {
    let dir = TempDir::new("missing");
    let mut supervisor = Supervisor::start(&request("/usr/bin/does-not-exist", &[], &dir.0));
    let mut err = String::new();
    let mut stderr = supervisor.process.stderr.take().unwrap();
    stderr.read_to_string(&mut err).unwrap();
    assert!(err.starts_with("nono: exec failed: "), "{err}");
    assert_eq!(finish(&mut supervisor), 127);
}

#[test]
fn a_timeout_returns_124() {
    let dir = TempDir::new("timeout");
    let mut request = shell("sleep 30", &dir.0);
    request.timeout_secs = Some(0.2);
    let started = Instant::now();
    assert_eq!(finish(&mut Supervisor::start(&request)), 124);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_background_process_is_stopped_after_a_normal_exit() {
    let dir = TempDir::new("background");
    let pid_file = dir.path("pid");
    let script = format!("sleep 60 >{0}.log 2>&1 & echo $! > {0}", pid_file.display());
    assert_eq!(finish(&mut Supervisor::start(&shell(&script, &dir.0))), 0);
    let pid: i32 = std::fs::read_to_string(pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    common::wait_for("the background process to be reaped", || {
        // SAFETY: signal 0 only checks for existence.
        unsafe { libc::kill(pid, 0) != 0 }
    });
}

#[test]
fn invalid_requests_start_nothing() {
    let dir = TempDir::new("invalid");
    let marker = dir.path("marker");
    let mut wrong_version = request("/usr/bin/touch", &[marker.to_str().unwrap()], &dir.0);
    wrong_version.version = 2;

    let mut supervisor = Supervisor::start(&wrong_version);
    assert_rejected(supervisor.next());

    let mut supervisor = Supervisor::spawn();
    supervisor
        .control
        .write_all(&u32::MAX.to_be_bytes())
        .unwrap();
    assert_rejected(supervisor.next());

    let mut supervisor = Supervisor::spawn();
    supervisor
        .control
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    assert_eq!(supervisor.process.wait().unwrap().code(), Some(2));

    assert!(!marker.exists());
}

#[test]
fn a_supervisor_that_starts_after_its_caller_died_exits() {
    let mut supervisor = Supervisor::spawn_orphan();
    let limit = Some(Duration::from_secs(10));
    supervisor.control.set_read_timeout(limit).unwrap();
    // Nothing was sent, so the end of the stream means that the supervisor exited.
    let read = supervisor.control.read(&mut [0]);
    assert!(matches!(read, Ok(0)), "{read:?}");
}

fn assert_rejected(message: Option<SupervisorMessage>) {
    assert!(
        matches!(
            message,
            Some(SupervisorMessage::Finished {
                exit_code: None,
                cleanup: CleanupOutcome::NotStarted,
                error: Some(_),
            })
        ),
        "{message:?}"
    );
}
