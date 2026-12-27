//! Checks the kernel interfaces against real processes that this test owns.
#![cfg(target_os = "macos")]

mod common;

use std::{
    io::Write,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use nono_py_exec::darwin::{DarwinApi, SandboxQuery, SignalResult, SystemApi};

struct Owned(Child);

impl Owned {
    fn spawn(program: &str, arguments: &[&str]) -> Self {
        Self(
            Command::new(program)
                .args(arguments)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    fn pid(&self) -> i32 {
        self.0.id() as i32
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_child_is_listed_and_names_this_process_as_its_parent() {
    let api = SystemApi::load().unwrap();
    let child = Owned::spawn("/bin/sleep", &["30"]);
    let me = api
        .process_info(std::process::id() as i32)
        .unwrap()
        .unwrap();
    let info = api.process_info(child.pid()).unwrap().unwrap();
    assert_eq!(info.identity.pid, child.pid());
    assert_eq!(info.parent_unique_id, me.identity.unique_id);
    assert!(info.identity.start_sec > 0 && !info.zombie);
    assert!(api.user_pids().unwrap().contains(&child.pid()));
}

#[test]
fn a_killed_child_is_a_zombie_until_it_is_reaped() {
    let api = SystemApi::load().unwrap();
    let mut child = Owned::spawn("/bin/sleep", &["30"]);
    let token = api.audit_token(child.pid()).unwrap().unwrap();
    assert_eq!(
        api.signal(&token, libc::SIGKILL).unwrap(),
        SignalResult::Delivered
    );
    wait_for("zombie", || {
        api.process_info(child.pid())
            .unwrap()
            .is_some_and(|info| info.zombie)
    });
    assert!(api.audit_token(child.pid()).unwrap().is_none());
    child.0.wait().unwrap();
    assert!(api.process_info(child.pid()).unwrap().is_none());
    assert_eq!(
        api.signal(&token, libc::SIGKILL).unwrap(),
        SignalResult::Stale
    );
}

#[test]
fn exec_makes_a_token_stale_but_keeps_the_identity() {
    let api = SystemApi::load().unwrap();
    let mut child = Owned::spawn("/bin/sh", &["-c", "read line; exec /bin/sleep 30"]);
    // The spawn itself has finished its exec when `spawn` returns.
    let before = api.audit_token(child.pid()).unwrap().unwrap();
    let identity = api.process_info(child.pid()).unwrap().unwrap().identity;

    child.0.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
    wait_for("exec", || {
        api.audit_token(child.pid()).unwrap() != Some(before)
    });

    assert_eq!(
        api.signal(&before, libc::SIGKILL).unwrap(),
        SignalResult::Stale
    );
    let info = api.process_info(child.pid()).unwrap().unwrap();
    assert_eq!(info.identity, identity);
    assert!(!info.zombie);
}

#[test]
fn every_process_of_this_user_can_be_queried() {
    let api = SystemApi::load().unwrap();
    for pid in api.user_pids().unwrap() {
        let answer = api.sandbox_denies(pid, SandboxQuery::MachLookup("ai.nolabs.nono-py.unused"));
        assert!(answer.is_ok(), "{answer:?}");
    }
    let child = Owned::spawn("/bin/sleep", &["30"]);
    let dir = common::TempDir::new("query");
    let file = dir.path("file");
    std::fs::write(&file, "").unwrap();
    for query in [
        SandboxQuery::MachLookup("ai.nolabs.nono-py.unused"),
        SandboxQuery::FileChange(file.to_str().unwrap()),
    ] {
        assert_eq!(
            api.sandbox_denies(child.pid(), query).unwrap(),
            Some(false),
            "{query:?}"
        );
    }
}
