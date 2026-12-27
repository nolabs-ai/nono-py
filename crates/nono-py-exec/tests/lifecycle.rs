//! Kills callers and supervisors of real commands.
#![cfg(target_os = "macos")]

mod common;

use std::{
    fs,
    io::Write,
    os::fd::AsRawFd,
    path::Path,
    process::{Child, Command},
    time::Duration,
};

use common::{Supervisor, TempDir, change_policy, shell, wait_for};
use nono::AccessMode;
use nono_py_exec::{
    darwin::{DarwinApi, SystemApi},
    lifecycle::{LifecycleState, LifecycleStatus, STATUS_FILE},
    protocol::{CleanupOutcome, ExecutionRequest, ProcessIdentity, SupervisorMessage},
};

/// A command with a descendant in its own session, and a process outside it.
struct Scene {
    work: TempDir,
    status: TempDir,
    bystander: Child,
    api: SystemApi,
}

impl Scene {
    fn new(name: &str) -> Self {
        Self {
            work: TempDir::new(&format!("{name}-work")),
            status: TempDir::new(&format!("{name}-status")),
            bystander: Command::new("/bin/sleep").arg("60").spawn().unwrap(),
            api: SystemApi::load().unwrap(),
        }
    }

    fn request(&self) -> ExecutionRequest {
        let dir = self.work.0.display();
        // Perl is part of macOS and can call setsid.
        let mut request = shell(
            &format!(
                "/usr/bin/perl -MPOSIX -e 'if (!fork) {{ setsid(); open(F, \">{dir}/tmp\"); \
                 print F $$; close F; rename(\"{dir}/tmp\", \"{dir}/pid\"); sleep 60 }}'; \
                 sleep 60"
            ),
            &self.work.0,
        );
        request.lifecycle_dir = Some(self.status.0.clone());
        request
    }

    fn status(&self) -> LifecycleStatus {
        serde_json::from_slice(&fs::read(self.status.path(STATUS_FILE)).unwrap()).unwrap()
    }

    fn descendant(&self) -> ProcessIdentity {
        let file = self.work.path("pid");
        wait_for("the descendant", || file.exists());
        let pid = fs::read_to_string(file).unwrap().parse().unwrap();
        self.api.process_info(pid).unwrap().unwrap().identity
    }

    fn is_alive(&self, process: &ProcessIdentity) -> bool {
        self.api
            .process_info(process.pid)
            .unwrap()
            .is_some_and(|info| info.identity == *process && !info.zombie)
    }

    fn assert_cleaned(&mut self, descendant: &ProcessIdentity) {
        wait_for("the terminal status", || {
            matches!(
                self.status().state,
                LifecycleState::Succeeded | LifecycleState::Failed
            )
        });
        let status = self.status();
        assert_eq!(status.state, LifecycleState::Succeeded, "{status:?}");
        assert!(!self.is_alive(descendant));
        assert!(!self.is_alive(&status.child.unwrap()));
        assert!(self.bystander.try_wait().unwrap().is_none());
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let _ = self.bystander.kill();
        let _ = self.bystander.wait();
    }
}

/// Runs this test binary again as a caller that can be killed.
fn spawn_caller(helper: &str, request: &Path) -> Child {
    use std::os::unix::process::CommandExt;
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", helper, "--ignored", "--nocapture"])
        .env("NONO_TEST_REQUEST", request)
        .process_group(0)
        .spawn()
        .unwrap()
}

#[test]
#[ignore = "a helper process for the other tests"]
fn caller_process() {
    let Some(path) = std::env::var_os("NONO_TEST_REQUEST") else {
        return;
    };
    let mut request: ExecutionRequest = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    request.caller_pid = std::process::id() as i32;
    let mut supervisor = Supervisor::start(&request);
    hold_socket(&supervisor);
    while supervisor.next().is_some() {}
}

/// Starts a process with a copy of the control socket. The supervisor then sees no
/// EOF when only the caller dies.
fn hold_socket(supervisor: &Supervisor) {
    // SAFETY: the copy is inheritable, and this process never uses it.
    assert!(unsafe { libc::dup(supervisor.control.as_raw_fd()) } >= 0);
    let shell = Command::new("/bin/sh")
        .args(["-c", "sleep 15 &"])
        .status()
        .unwrap();
    assert!(shell.success());
}

#[test]
#[ignore = "a helper process for another test"]
fn slow_caller_process() {
    let Some(path) = std::env::var_os("NONO_TEST_REQUEST") else {
        return;
    };
    let mut supervisor = Supervisor::spawn();
    hold_socket(&supervisor);
    supervisor.control.write_all(&[0, 0]).unwrap();
    fs::write(path, supervisor.process.id().to_string()).unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn killing_the_caller_during_the_request_ends_the_supervisor() {
    let scene = Scene::new("caller-slow");
    let file = scene.work.path("supervisor");
    let mut caller = spawn_caller("slow_caller_process", &file);
    let read = || fs::read_to_string(&file).ok()?.parse::<i32>().ok();
    wait_for("the supervisor", || read().is_some());
    let supervisor = scene.api.process_info(read().unwrap()).unwrap().unwrap();
    assert!(scene.is_alive(&supervisor.identity));
    caller.kill().unwrap();
    caller.wait().unwrap();
    wait_for("the supervisor to exit", || {
        !scene.is_alive(&supervisor.identity)
    });
}

fn caller_dies(name: &str, kill: fn(&mut Child)) {
    let mut scene = Scene::new(name);
    let request = scene.status.path("request.json");
    fs::write(&request, serde_json::to_vec(&scene.request()).unwrap()).unwrap();
    let mut caller = spawn_caller("caller_process", &request);
    let descendant = scene.descendant();
    kill(&mut caller);
    caller.wait().unwrap();
    scene.assert_cleaned(&descendant);
}

#[test]
fn killing_the_caller_stops_the_command() {
    caller_dies("caller-killed", |caller| caller.kill().unwrap());
}

#[test]
fn killing_the_callers_process_group_stops_the_command() {
    caller_dies("group-killed", |caller| {
        // SAFETY: the caller is an unreaped child that leads its own group.
        assert_eq!(
            unsafe { libc::killpg(caller.id() as i32, libc::SIGKILL) },
            0
        );
    });
}

#[test]
fn closing_the_control_socket_stops_the_command() {
    let mut scene = Scene::new("control-closed");
    let supervisor = Supervisor::start(&scene.request());
    let descendant = scene.descendant();
    supervisor
        .control
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    scene.assert_cleaned(&descendant);
}

#[test]
fn a_claimed_status_prevents_the_start() {
    let scene = Scene::new("claimed");
    fs::write(scene.status.path(STATUS_FILE), "runner").unwrap();
    let mut supervisor = Supervisor::start(&scene.request());
    assert_not_started(supervisor.next());
    assert!(!scene.work.path("pid").exists());
}

#[test]
fn a_status_that_the_command_can_change_prevents_the_start() {
    let scene = Scene::new("forged");
    let marker = scene.work.path("marker");
    let mut request = shell(&format!("touch {}", marker.display()), &scene.work.0);
    request.lifecycle_dir = Some(scene.work.0.clone());
    let mut supervisor = Supervisor::start(&request);
    assert_not_started(supervisor.next());
    assert!(!marker.exists());
}

#[test]
fn a_policy_that_protects_only_the_status_file_prevents_the_start() {
    let scene = Scene::new("partial");
    let marker = scene.work.path("marker");
    let dir = scene.work.path("status");
    fs::create_dir(&dir).unwrap();
    let shown = dir.display();
    // The first policy leaves the replacement file unprotected. The second leaves
    // the parent directory unprotected.
    for rules in [
        format!("(deny file-write* (literal \"{shown}/status.json\"))"),
        format!("(deny file-write* (subpath \"{shown}\"))"),
    ] {
        let mut request = shell(&format!("touch {}", marker.display()), &scene.work.0);
        change_policy(&mut request, |mut caps| {
            caps.add_platform_rule(&rules).unwrap();
            caps
        });
        request.lifecycle_dir = Some(dir.clone());
        let mut supervisor = Supervisor::start(&request);
        let message = supervisor.next();
        assert!(
            format!("{message:?}").contains("lets the command change"),
            "{message:?}"
        );
        assert_not_started(message);
        assert!(!marker.exists());
        fs::remove_file(dir.join(STATUS_FILE)).unwrap();
    }
}

#[test]
fn a_policy_that_allows_any_way_to_replace_the_status_prevents_the_start() {
    let scene = Scene::new("replaceable");
    let dir = scene.status.0.display();
    let status = scene.status.path(STATUS_FILE);
    let mut accepted = Vec::new();
    for operation in ["unlink", "mode", "acl", "owner", "flags"] {
        for path in [dir.to_string(), status.display().to_string()] {
            let rule = format!("(allow file-write-{operation} (literal \"{path}\"))");
            let mut request = scene.request();
            change_policy(&mut request, |mut caps| {
                caps.add_platform_rule(&rule).unwrap();
                caps
            });
            let mut supervisor = Supervisor::start(&request);
            let message = supervisor.next();
            if !format!("{message:?}").contains("lets the command change") {
                accepted.push(format!("{rule}: {message:?}"));
            }
            drop(supervisor);
            let _ = fs::remove_file(&status);
        }
    }
    assert!(accepted.is_empty(), "{accepted:#?}");
}

#[test]
fn the_command_cannot_link_the_status_into_its_own_directory() {
    let scene = Scene::new("linked");
    let link = scene.work.path("link");
    let status = scene.status.path(STATUS_FILE);
    let script = format!(
        "cat {0} && ln {0} {1}; true",
        status.display(),
        link.display()
    );
    let mut request = shell(&script, &scene.work.0);
    change_policy(&mut request, |caps| {
        caps.allow_path(&scene.status.0, AccessMode::Read).unwrap()
    });
    request.lifecycle_dir = Some(scene.status.0.clone());
    let mut supervisor = Supervisor::start(&request);
    while supervisor.next().is_some() {}
    let mut shown = String::new();
    let mut stdout = supervisor.process.stdout.take().unwrap();
    std::io::Read::read_to_string(&mut stdout, &mut shown).unwrap();
    assert!(shown.contains("running"), "{shown}");
    assert!(!link.exists());
}

fn assert_not_started(message: Option<SupervisorMessage>) {
    assert!(
        matches!(
            message,
            Some(SupervisorMessage::Finished {
                cleanup: CleanupOutcome::NotStarted,
                error: Some(_),
                ..
            })
        ),
        "{message:?}"
    );
}

#[test]
fn a_killed_supervisor_leaves_a_status_that_shows_its_death() {
    let mut scene = Scene::new("supervisor-killed");
    let mut supervisor = Supervisor::start(&scene.request());
    let descendant = scene.descendant();
    supervisor.process.kill().unwrap();
    supervisor.process.wait().unwrap();
    std::thread::sleep(Duration::from_millis(100));

    let status = scene.status();
    assert_eq!(status.state, LifecycleState::Running);
    assert!(!scene.is_alive(&status.supervisor));

    // Nothing else cleans up this command, so the test must.
    for process in [status.child.unwrap(), descendant] {
        let token = scene.api.audit_token(process.pid).unwrap().unwrap();
        // The token belongs to this process only if it is still alive now.
        assert!(scene.is_alive(&process));
        scene.api.signal(&token, libc::SIGKILL).unwrap();
    }
    assert!(scene.bystander.try_wait().unwrap().is_none());
}
