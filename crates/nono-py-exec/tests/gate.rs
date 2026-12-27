//! Checks the startup gate. It has no test harness because `prepare` forks and
//! therefore must run in a process with one thread.

#[cfg(target_os = "macos")]
mod common;

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    for (name, check) in [
        ("a dropped gate prevents exec", macos::dropped as fn()),
        ("a killed owner prevents exec", macos::owner_killed),
        ("an open gate runs the command", macos::opened),
        ("the command inherits no descriptor", macos::descriptors),
        (
            "a setup failure reports its exit code",
            macos::setup_failure,
        ),
    ] {
        check();
        println!("{name} ... ok");
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{
        fs,
        io::{Read, Write},
    };

    use nono_py_exec::darwin::{GatedChild, Membership, SupervisorError};

    use super::common::{TempDir, request, wait_for};

    fn prepare(request: &nono_py_exec::protocol::ExecutionRequest) -> GatedChild {
        GatedChild::prepare(request, &Membership::new(&request.execution_id), |_| Ok(())).unwrap()
    }

    fn wait(pid: i32) -> i32 {
        let mut status = 0;
        // SAFETY: the status pointer is valid.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        status
    }

    fn exists(pid: i32) -> bool {
        // SAFETY: signal 0 only checks for existence.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    pub fn dropped() {
        let dir = TempDir::new("gate-dropped");
        let marker = dir.path("marker");
        let child = prepare(&request(
            "/usr/bin/touch",
            &[marker.to_str().unwrap()],
            &dir.0,
        ));
        let pid = child.pid();
        assert!(exists(pid));
        drop(child);
        assert!(!exists(pid));
        assert!(!marker.exists());
    }

    pub fn owner_killed() {
        let dir = TempDir::new("gate-owner");
        let marker = dir.path("marker");
        let request = request("/usr/bin/touch", &[marker.to_str().unwrap()], &dir.0);
        let (mut reader, mut writer) = std::io::pipe().unwrap();
        // SAFETY: this process has one thread.
        let owner = unsafe { libc::fork() };
        assert!(owner >= 0);
        if owner == 0 {
            let child = prepare(&request);
            writer.write_all(&child.pid().to_ne_bytes()).unwrap();
            loop {
                // SAFETY: pause only waits for a signal.
                unsafe { libc::pause() };
            }
        }
        drop(writer);
        let mut pid = [0; 4];
        reader.read_exact(&mut pid).unwrap();
        let pid = i32::from_ne_bytes(pid);
        assert!(exists(pid));
        // SAFETY: the owner is an unreaped child of this process.
        unsafe { libc::kill(owner, libc::SIGKILL) };
        wait(owner);
        wait_for("the gated child to exit", || !exists(pid));
        assert!(!marker.exists());
    }

    pub fn opened() {
        let dir = TempDir::new("gate-opened");
        let marker = dir.path("marker");
        let child = prepare(&request(
            "/usr/bin/touch",
            &[marker.to_str().unwrap()],
            &dir.0,
        ));
        let pid = child.pid();
        assert!(!marker.exists());
        child.open().unwrap();
        assert_eq!(wait(pid), 0);
        assert!(marker.exists());
    }

    pub fn descriptors() {
        let dir = TempDir::new("gate-descriptors");
        let out = dir.path("out");
        // An inheritable descriptor must not reach the command.
        let leak = fs::File::open("/dev/null").unwrap();
        // SAFETY: the descriptor is open.
        let leaked = unsafe { libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&leak), 40) };
        assert_eq!(leaked, 40);
        // `ls /dev/fd` would also show the descriptors that `ls` opens.
        let script = "@open = grep { my $copy = POSIX::dup($_); \
                      defined($copy) and POSIX::close($copy) } 0..255; \
                      open(F, '>', $ARGV[0]); print F \"@open\"; close F";
        let child = prepare(&request(
            "/usr/bin/perl",
            &["-MPOSIX", "-e", script, out.to_str().unwrap()],
            &dir.0,
        ));
        let pid = child.pid();
        child.open().unwrap();
        assert_eq!(wait(pid), 0);
        // SAFETY: this test owns the descriptor.
        unsafe { libc::close(40) };
        let listed = fs::read_to_string(out).unwrap();
        assert_eq!(listed, "0 1 2");
    }

    pub fn setup_failure() {
        let dir = TempDir::new("gate-setup");
        let mut request = request("/usr/bin/true", &[], &dir.0);
        request.working_directory = Some(b"/does/not/exist".to_vec());
        let result =
            GatedChild::prepare(
                &request,
                &Membership::new(&request.execution_id),
                |_| Ok(()),
            );
        assert!(matches!(result, Err(SupervisorError::ChildExited(126))));
    }
}
