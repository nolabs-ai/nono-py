//! Checks how the client handles failures that Python code cannot cause.
#![cfg(target_os = "macos")]

mod common;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use common::{TempDir, change_policy, request, shell, wait_for};
use nono::SignalMode;
use nono_py_exec::{
    client::execute,
    darwin::{DarwinApi, SystemApi},
};

const SUPERVISOR: &str = env!("CARGO_BIN_EXE_nono-py-supervisor");

fn supervisor() -> &'static Path {
    Path::new(SUPERVISOR)
}

/// A replacement for the supervisor.
fn fake_supervisor(dir: &TempDir, script: &str) -> PathBuf {
    let path = dir.path("supervisor");
    fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

const STARTED: &str =
    r#"{"started":{"child":{"pid":99999,"unique_id":1,"start_sec":1,"start_usec":0}}}"#;
const FINISHED: &str = r#"{"finished":{"exit_code":5,"cleanup":"complete","error":null}}"#;

/// Writes the messages of a fake supervisor to a file.
fn replies(dir: &TempDir, messages: &[&str]) -> String {
    let mut data = Vec::new();
    for message in messages {
        data.extend((message.len() as u32).to_be_bytes());
        data.extend(message.as_bytes());
    }
    let path = dir.path("replies");
    fs::write(&path, data).unwrap();
    path.display().to_string()
}

fn is_alive(pid: i32) -> bool {
    let info = SystemApi::load().unwrap().process_info(pid).unwrap();
    info.is_some_and(|info| !info.zombie)
}

#[test]
fn a_run_returns_the_exit_code_and_both_streams() {
    let dir = TempDir::new("client-run");
    // More than a pipe holds.
    let script = "head -c 300000 /dev/zero; printf err >&2; exit 3";
    let output = execute(supervisor(), shell(script, &dir.0)).unwrap();
    assert_eq!(output.exit_code, 3);
    assert_eq!(output.stdout.len(), 300_000);
    assert_eq!(output.stderr, b"err");
}

#[test]
fn a_setup_failure_returns_its_exit_code_and_message() {
    let dir = TempDir::new("client-setup");
    let mut request = request("/usr/bin/true", &[], &dir.0);
    request.working_directory = Some(b"/does/not/exist".to_vec());
    let output = execute(supervisor(), request).unwrap();
    assert_eq!(output.exit_code, 126);
    assert_eq!(output.stderr, b"nono: failed to chdir\n");
}

#[test]
fn a_broken_supervisor_is_an_error_and_starts_nothing() {
    let dir = TempDir::new("client-broken");
    let marker = dir.path("marker");
    for program in ["/does/not/exist", "/usr/bin/true"] {
        let request = request("/usr/bin/touch", &[marker.to_str().unwrap()], &dir.0);
        assert!(execute(Path::new(program), request).is_err(), "{program}");
    }
    assert!(!marker.exists());
}

#[test]
fn a_request_that_is_too_large_is_an_error() {
    let dir = TempDir::new("client-large");
    let argument = "x".repeat(nono_py_exec::protocol::MAX_MESSAGE);
    let error = execute(supervisor(), request("/bin/echo", &[&argument], &dir.0));
    let error = error.err().unwrap().to_string();
    assert!(error.contains("limit"), "{error}");
}

#[test]
fn the_supervisor_gets_only_home_from_the_environment() {
    let dir = TempDir::new("client-environment");
    let out = dir.path("environment");
    let fake = fake_supervisor(&dir, &format!("/usr/bin/env > {}", out.display()));
    assert!(execute(&fake, shell("true", &dir.0)).is_err());
    let environment = fs::read_to_string(out).unwrap();
    let names = environment
        .lines()
        .filter_map(|line| line.split('=').next());
    // The shell itself adds the last three.
    let unexpected: Vec<_> = names
        .filter(|name| !["HOME", "PWD", "SHLVL", "_"].contains(name))
        .collect();
    assert!(unexpected.is_empty(), "{unexpected:?}");
    let home = format!("HOME={}", std::env::var("HOME").unwrap());
    assert!(environment.lines().any(|line| line == home));
}

#[test]
fn a_dead_supervisor_is_noticed_when_another_process_holds_its_socket() {
    let dir = TempDir::new("client-held");
    // The background process keeps descriptor 3, but not the output.
    let fake = fake_supervisor(&dir, "/bin/sleep 15 >/dev/null 2>&1 &");
    let started = Instant::now();
    // The request does not fit into the socket, so the client also has to notice
    // the exit while it writes.
    for argument in ["x".to_string(), "x".repeat(500_000)] {
        assert!(execute(&fake, request("/bin/echo", &[&argument], &dir.0)).is_err());
    }
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn an_output_that_stays_open_is_reported_with_the_other_error() {
    let dir = TempDir::new("client-incomplete");
    let incomplete = r#"{"finished":{"exit_code":null,"cleanup":{"incomplete":{"remaining":[7]}},"error":null}}"#;
    // Reading one byte waits until the client has sent its request.
    let script = format!(
        "/bin/sleep 15 3>&- &\nprintf kept\nhead -c 1 <&3 >/dev/null\ncat {} >&3\ncat <&3 >/dev/null",
        replies(&dir, &[STARTED, incomplete])
    );
    let fake = fake_supervisor(&dir, &script);
    let started = Instant::now();
    let error = execute(&fake, shell("true", &dir.0)).unwrap_err();
    let error = error.to_string();
    assert!(error.contains("[7] remain"), "{error}");
    assert!(error.contains("captured 4 bytes of stdout"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[test]
fn a_supervisor_that_is_suspended_after_its_reply_does_not_block_the_caller() {
    let dir = TempDir::new("client-replied");
    let replies = replies(&dir, &[STARTED, FINISHED]);
    let script = format!("cat {replies} >&3\nkill -STOP $$");
    let fake = fake_supervisor(&dir, &script);
    let request = shell("true", &dir.0);
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || sender.send(execute(&fake, request)));
    let output = receiver.recv_timeout(Duration::from_secs(10));
    assert_eq!(output.expect("the caller waits").unwrap().exit_code, 5);
}

#[test]
fn replies_in_the_wrong_order_are_an_error() {
    let dir = TempDir::new("client-order");
    let incomplete =
        r#"{"finished":{"exit_code":5,"cleanup":{"incomplete":{"remaining":[7]}},"error":null}}"#;
    let setup_exit = r#"{"finished":{"exit_code":5,"cleanup":"not_started","error":null}}"#;
    for messages in [
        &[FINISHED][..],
        &[STARTED, setup_exit],
        &[incomplete],
        &[STARTED, STARTED, FINISHED],
    ] {
        let replies = replies(&dir, messages);
        let script = format!("cat {replies} >&3\ncat <&3 >/dev/null");
        let fake = fake_supervisor(&dir, &script);
        let result = execute(&fake, shell("true", &dir.0));
        let error = result.err().map(|error| error.to_string());
        let error = error.unwrap_or_else(|| panic!("accepted: {messages:?}"));
        assert!(error.contains("unexpected message"), "{error}");
    }
}

#[test]
fn a_command_that_suspends_its_supervisor_is_stopped() {
    let dir = TempDir::new("client-suspended");
    let pid = dir.path("pid");
    let script = format!("echo $$ > {}; kill -STOP $PPID; sleep 60", pid.display());
    let mut request = shell(&script, &dir.0);
    request.timeout_secs = None;
    change_policy(&mut request, |caps| {
        caps.set_signal_mode(SignalMode::AllowAll)
    });
    let started = Instant::now();
    let error = execute(supervisor(), request).unwrap_err().to_string();
    assert!(error.contains("were stopped"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(20));
    let pid = fs::read_to_string(pid).unwrap().trim().parse().unwrap();
    assert!(!is_alive(pid));
}

#[test]
fn a_killed_supervisor_is_an_error_and_its_command_is_stopped() {
    let dir = TempDir::new("client-killed");
    let (pids, ready) = (dir.path("pids"), dir.path("ready"));
    let script = format!(
        "sleep 60 >{0}.log 2>&1 & echo $PPID > {0}; echo $$ >> {0}; echo $! >> {0}; \
         touch {1}; sleep 60",
        pids.display(),
        ready.display()
    );
    let request = shell(&script, &dir.0);
    let run = thread::spawn(move || execute(supervisor(), request));
    wait_for("the command", || ready.exists());
    let pids: Vec<i32> = fs::read_to_string(&pids)
        .unwrap()
        .lines()
        .map(|line| line.parse().unwrap())
        .collect();
    // SAFETY: the client has not reaped the supervisor.
    assert_eq!(unsafe { libc::kill(pids[0], libc::SIGKILL) }, 0);
    let error = run.join().unwrap().err().unwrap().to_string();
    assert!(error.contains("supervisor"), "{error}");
    assert!(error.contains("were stopped"), "{error}");
    assert!(!is_alive(pids[1]) && !is_alive(pids[2]));
}

#[test]
fn a_closed_standard_input_reads_as_empty() {
    // Closing descriptor 0 would affect the other tests, so a second process does it.
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "closed_input_process", "--ignored"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
#[ignore = "a helper process for another test"]
fn closed_input_process() {
    let dir = TempDir::new("client-stdin");
    // SAFETY: nothing else in this process uses standard input.
    unsafe { libc::close(0) };
    let ready = dir.path("ready");
    let release = dir.path("release");
    let script = format!(
        "touch {}; cat; until [ -e {} ]; do sleep 0.05; done; echo first",
        ready.display(),
        release.display()
    );
    // The timeout of the request ends the first command if the second one fails.
    let request = shell(&script, &dir.0);
    let first = thread::spawn(move || execute(supervisor(), request).unwrap());
    wait_for("the first command", || ready.exists());
    // The second command must not receive a descriptor of the first as its input.
    let second = execute(supervisor(), shell("cat; echo second", &dir.0)).unwrap();
    assert!(!first.is_finished(), "the commands did not overlap");
    fs::write(release, "").unwrap();
    assert_eq!(second.stdout, b"second\n");
    assert_eq!(first.join().unwrap().stdout, b"first\n");
}
