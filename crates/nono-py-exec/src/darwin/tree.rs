use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, thread,
    time::{Duration, Instant},
};

use super::{DarwinApi, DarwinError, Membership, SignalResult};
use crate::protocol::{ProcessIdentity, describe_incomplete};

const PASS_INTERVAL: Duration = Duration::from_millis(5);
/// Each `exec` between reading and using a token costs one try.
const SIGNAL_TRIES: u32 = 10;

/// The processes of one execution.
pub struct CommandTree<'a, A> {
    api: &'a A,
    membership: Membership,
    root: ProcessIdentity,
    /// Members that were alive when last seen, by unique ID.
    members: BTreeMap<u64, ProcessIdentity>,
    /// Unique IDs that cannot create a member any more: other processes, and
    /// processes that a scan has already seen dead.
    harmless: BTreeSet<u64>,
    /// Listed PIDs that the last scan could not read.
    unreadable: BTreeSet<i32>,
}

/// A cleanup that could not prove that every member is gone.
#[derive(Debug, PartialEq, Eq)]
pub struct Incomplete {
    /// The PIDs of the members that were alive when last seen.
    pub remaining: Vec<i32>,
    /// The first error of the last pass.
    pub cause: Option<DarwinError>,
}

impl fmt::Display for Incomplete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cause = self.cause.as_ref().map(ToString::to_string);
        f.write_str(&describe_incomplete(&self.remaining, cause.as_deref()))
    }
}

struct Scan {
    /// Live members that were not known before.
    found: Vec<ProcessIdentity>,
    /// Whether every listed process was accounted for. A process that exits between
    /// the listing and its examination can leave a child that is not in the listing.
    conclusive: bool,
    /// The first error. The other processes were examined all the same.
    error: Option<DarwinError>,
}

enum Examined {
    Member(ProcessIdentity),
    Harmless,
    /// It could have been a member that forked after the listing.
    Exited,
}

impl<'a, A: DarwinApi> CommandTree<'a, A> {
    /// Fails unless `root_pid` is alive and carries the sandbox tag.
    pub fn attach(api: &'a A, membership: Membership, root_pid: i32) -> Result<Self, DarwinError> {
        membership.verify_root(api, root_pid)?;
        let root = match api.process_info(root_pid)? {
            Some(info) if !info.zombie => info.identity,
            _ => {
                return Err(DarwinError::new(
                    "attach",
                    Some(root_pid),
                    "the command has already exited",
                ));
            }
        };
        // Reading a token proves that signals will work.
        if api.audit_token(root_pid)?.is_none() {
            return Err(DarwinError::new(
                "attach",
                Some(root_pid),
                "the command has no audit token",
            ));
        }
        // Cleanup needs the process list, so find out now whether it works.
        if !api.user_pids()?.contains(&root_pid) {
            return Err(DarwinError::new(
                "attach",
                Some(root_pid),
                "the command is not in the process list",
            ));
        }
        Ok(Self::recover(api, membership, root))
    }

    /// Takes over a tree whose supervisor died. The root can already be gone,
    /// because cleanup finds the other members by their sandbox.
    pub fn recover(api: &'a A, membership: Membership, root: ProcessIdentity) -> Self {
        Self {
            api,
            membership,
            root,
            members: BTreeMap::from([(root.unique_id, root)]),
            harmless: BTreeSet::new(),
            unreadable: BTreeSet::new(),
        }
    }

    pub fn root(&self) -> ProcessIdentity {
        self.root
    }

    /// Stops and kills every member. Makes two attempts of at most `attempt` each.
    ///
    /// `reap` runs once per pass so that the owner can reap its direct child.
    pub fn cleanup(&mut self, attempt: Duration, reap: &mut dyn FnMut()) -> Result<(), Incomplete> {
        self.attempt(attempt, reap)
            .or_else(|_| self.attempt(attempt, reap))
    }

    /// Like [`Self::cleanup`], but makes only one attempt.
    pub fn attempt(&mut self, limit: Duration, reap: &mut dyn FnMut()) -> Result<(), Incomplete> {
        let deadline = Instant::now() + limit;
        self.freeze(deadline);
        loop {
            // A member that was alive when the scan started could have forked behind
            // it, so only a scan without live members can prove that none remain.
            let was_empty = self.members.is_empty();
            let Scan {
                found,
                conclusive,
                mut error,
            } = self.scan();
            for member in self.members.values() {
                record(&mut error, send(self.api, member, libc::SIGKILL));
            }
            reap();
            record(&mut error, self.forget_dead());

            if was_empty && found.is_empty() && conclusive && error.is_none() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                if error.is_none() && self.members.is_empty() {
                    error = Some(DarwinError::new(
                        "cleanup",
                        None,
                        "processes kept exiting during each check, so a process of the \
                         command may remain",
                    ));
                }
                return Err(Incomplete {
                    remaining: self.members.values().map(|member| member.pid).collect(),
                    cause: error,
                });
            }
            thread::sleep(PASS_INTERVAL);
        }
    }

    /// Stops members until a full pass finds no new one, so that they cannot fork
    /// while they are killed. Errors are left to the kill passes, which repeat the
    /// same operations and report them.
    fn freeze(&mut self, deadline: Instant) {
        let mut stopping: Vec<_> = self.members.values().copied().collect();
        while !stopping.is_empty() {
            for member in &stopping {
                let _ = send(self.api, member, libc::SIGSTOP);
            }
            if Instant::now() >= deadline {
                return;
            }
            stopping = self.scan().found;
        }
    }

    /// Adds the live members that are not known yet. One process that cannot be
    /// examined does not hide the others.
    fn scan(&mut self) -> Scan {
        let mut scan = Scan {
            found: Vec::new(),
            conclusive: true,
            error: None,
        };
        let Some(pids) = record(&mut scan.error, self.api.user_pids()) else {
            return scan;
        };
        let mut unreadable = BTreeSet::new();
        for pid in pids {
            match record(&mut scan.error, self.examine(pid, &mut unreadable)) {
                Some(Examined::Member(member)) => {
                    self.members.insert(member.unique_id, member);
                    scan.found.push(member);
                }
                Some(Examined::Harmless) => {}
                Some(Examined::Exited) | None => scan.conclusive = false,
            }
        }
        self.unreadable = unreadable;
        scan
    }

    fn examine(
        &mut self,
        pid: i32,
        unreadable: &mut BTreeSet<i32>,
    ) -> Result<Examined, DarwinError> {
        let Some(before) = self.api.process_info(pid)? else {
            unreadable.insert(pid);
            // A PID that is listed again was not free: the process was already
            // exiting, or this user cannot inspect it. Neither can add a member.
            return Ok(if self.unreadable.contains(&pid) {
                Examined::Harmless
            } else {
                Examined::Exited
            });
        };
        let id = before.identity.unique_id;
        if self.harmless.contains(&id) || self.members.contains_key(&id) {
            return Ok(Examined::Harmless);
        }
        if before.zombie {
            // From the next listing on, it is known that it could not fork.
            self.harmless.insert(id);
            return Ok(Examined::Exited);
        }
        let member = self.membership.contains(self.api, pid)?;
        // The answer belongs to `before` only if it is still alive.
        let after = self.api.process_info(pid)?;
        if after.is_none_or(|after| after.zombie || after.identity != before.identity) {
            return Ok(Examined::Exited);
        }
        if member {
            return Ok(Examined::Member(before.identity));
        }
        // A process never enters the sandbox of a command that is already running.
        self.harmless.insert(id);
        Ok(Examined::Harmless)
    }

    fn forget_dead(&mut self) -> Result<(), DarwinError> {
        let mut error = None;
        let mut dead = Vec::new();
        for member in self.members.values() {
            if record(&mut error, is_alive(self.api, member)) == Some(false) {
                dead.push(member.unique_id);
            }
        }
        for unique_id in dead {
            self.members.remove(&unique_id);
        }
        error.map_or(Ok(()), Err)
    }
}

fn send<A: DarwinApi>(api: &A, member: &ProcessIdentity, signal: i32) -> Result<(), DarwinError> {
    for _ in 0..SIGNAL_TRIES {
        let token = api.audit_token(member.pid)?;
        // The order matters. If the member is alive now, it also owned the PID
        // when the token was read.
        if !is_alive(api, member)? {
            return Ok(());
        }
        if let Some(token) = token
            && api.signal(&token, signal)? == SignalResult::Delivered
        {
            return Ok(());
        }
    }
    Err(DarwinError::new(
        "signal",
        Some(member.pid),
        "the process image kept changing",
    ))
}

fn is_alive<A: DarwinApi>(api: &A, member: &ProcessIdentity) -> Result<bool, DarwinError> {
    Ok(api
        .process_info(member.pid)?
        .is_some_and(|info| info.identity.unique_id == member.unique_id && !info.zombie))
}

/// Kills `process` if it is suspended, and never another process with its PID.
pub fn kill_if_stopped<A: DarwinApi>(
    api: &A,
    process: &ProcessIdentity,
) -> Result<(), DarwinError> {
    let stopped = api
        .process_info(process.pid)?
        .is_some_and(|info| info.stopped && info.identity.unique_id == process.unique_id);
    if stopped {
        send(api, process, libc::SIGKILL)?;
    }
    Ok(())
}

/// Keeps the first error and lets the caller continue.
fn record<T>(slot: &mut Option<DarwinError>, result: Result<T, DarwinError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            slot.get_or_insert(error);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, rc::Rc};

    use super::super::fake::{Call, FakeApi, Sandbox};
    use super::*;

    const ID: &str = "00000000000000000000000000000001";
    /// For a cleanup that must use up its attempts.
    const ATTEMPT: Duration = Duration::from_millis(200);
    /// For a cleanup that must succeed, also on a slow machine.
    const GENEROUS: Duration = Duration::from_secs(10);

    fn member() -> Sandbox {
        Sandbox::Tagged(ID.into())
    }

    fn attach(api: &FakeApi, root: i32) -> CommandTree<'_, FakeApi> {
        CommandTree::attach(api, Membership::new(ID), root).unwrap()
    }

    fn cleanup(api: &FakeApi, root: i32) -> Result<(), Incomplete> {
        cleanup_within(GENEROUS, api, root)
    }

    /// Cleans up and reaps the root, as the supervisor does.
    fn cleanup_within(limit: Duration, api: &FakeApi, root: i32) -> Result<(), Incomplete> {
        attach(api, root).cleanup(limit, &mut || {
            api.processes
                .borrow_mut()
                .retain(|pid, p| *pid != root || !p.info.zombie);
        })
    }

    fn live(api: &FakeApi) -> Vec<i32> {
        let processes = api.processes.borrow();
        let live = processes.iter().filter(|(_, p)| !p.info.zombie);
        live.map(|(pid, _)| *pid).collect()
    }

    #[test]
    fn every_member_is_stopped_before_any_is_killed() {
        let api = FakeApi::default();
        let bystander = api.spawn(Sandbox::None);
        let root = api.spawn(member());
        for _ in 0..3 {
            api.spawn(member());
        }
        assert_eq!(cleanup(&api, root), Ok(()));
        assert_eq!(live(&api), [bystander]);
        let signals: Vec<i32> = api.delivered.borrow().iter().map(|(_, s)| *s).collect();
        assert_eq!(signals[..4], [libc::SIGSTOP; 4]);
        assert_eq!(signals[4..], [libc::SIGKILL; 4]);
    }

    #[test]
    fn members_that_fork_during_the_freeze_are_all_found() {
        let api = FakeApi::default();
        let bystander = api.spawn(Sandbox::None);
        let root = api.spawn(member());
        api.change(root, |p| p.forks_left = 1);
        let busy = api.spawn(member());
        api.change(busy, |p| p.forks_left = 6);
        assert_eq!(cleanup(&api, root), Ok(()));
        assert_eq!(live(&api), [bystander]);
        assert!(api.processes.borrow().len() > 3, "nothing forked");
    }

    #[test]
    fn a_member_that_appears_after_the_freeze_is_killed() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        api.after(Call::UserPids, 3, |api| {
            api.spawn(member());
        });
        assert_eq!(cleanup(&api, root), Ok(()));
        assert_eq!(live(&api), [0; 0]);
    }

    /// Replaces the member `old` with a new one that no earlier listing contains.
    fn hand_over(api: &FakeApi, old: i32, reaped: bool) -> i32 {
        let successor = api.spawn(member());
        if reaped {
            api.processes.borrow_mut().remove(&old);
        } else {
            api.change(old, |p| p.info.zombie = true);
        }
        successor
    }

    #[test]
    fn a_member_that_hands_over_during_a_scan_is_not_missed() {
        // The relay starts after the freeze, and then hands over behind each of the
        // next listings, so that every scan sees only a dead process.
        for reaped in [false, true] {
            let api = FakeApi::default();
            let root = api.spawn(member());
            let relay = Rc::new(Cell::new(0));
            let start = Rc::clone(&relay);
            api.after(Call::UserPids, 3, move |api| start.set(api.spawn(member())));
            for listing in 4..=8 {
                let relay = Rc::clone(&relay);
                api.after(Call::UserPids, listing, move |api| {
                    let old = relay.get();
                    if api
                        .processes
                        .borrow()
                        .get(&old)
                        .is_some_and(|p| !p.info.zombie)
                    {
                        relay.set(hand_over(api, old, reaped));
                    }
                });
            }
            assert_eq!(cleanup(&api, root), Ok(()));
            assert_eq!(live(&api), [0; 0], "reaped: {reaped}");
            assert_ne!(relay.get(), 0);
        }
    }

    #[test]
    fn a_check_that_never_settles_is_an_error() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        api.exits_after_each_listing.set(true);
        let error = cleanup_within(ATTEMPT, &api, root).unwrap_err();
        assert!(error.to_string().contains("may remain"), "{error}");
    }

    #[test]
    fn an_old_zombie_does_not_prevent_success() {
        let api = FakeApi::default();
        let zombie = api.spawn(Sandbox::None);
        api.change(zombie, |p| p.info.zombie = true);
        let root = api.spawn(member());
        assert_eq!(cleanup(&api, root), Ok(()));
    }

    #[test]
    fn a_pid_that_is_reused_during_discovery_is_not_adopted() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        let child = api.spawn(member());
        api.after(Call::SandboxDenies, 4, move |api| {
            api.spawn_at(child, Sandbox::None);
        });
        assert_eq!(cleanup(&api, root), Ok(()));
        assert_eq!(live(&api), [child]);
        assert_eq!(api.processes.borrow()[&child].signals, [0; 0]);
    }

    #[test]
    fn the_second_attempt_can_succeed() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        let child = api.spawn(member());
        api.change(child, |p| p.kills_ignored = u32::MAX);
        let started = Instant::now();
        let outcome = attach(&api, root).cleanup(ATTEMPT, &mut || {
            if started.elapsed() > ATTEMPT {
                api.change(child, |p| p.kills_ignored = 0);
            }
        });
        assert_eq!(outcome, Ok(()));
        assert!(started.elapsed() > ATTEMPT);
    }

    #[test]
    fn attach_requires_a_working_process_list() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        api.listing_fails.set(true);
        assert!(CommandTree::attach(&api, Membership::new(ID), root).is_err());
    }

    #[test]
    fn a_reused_pid_receives_no_signal() {
        for calls in 1..=4 {
            let api = FakeApi::default();
            let root = api.spawn(member());
            let child = api.spawn(member());
            api.after(Call::AuditToken, calls, move |api| {
                api.spawn_at(child, Sandbox::None);
            });
            let mut old = attach(&api, root);
            assert_eq!(old.cleanup(GENEROUS, &mut || {}), Ok(()));
            let process = &api.processes.borrow()[&child];
            assert_eq!(process.signals, [0; 0], "reused after token {calls}");
            assert!(!process.info.zombie);
        }
    }

    #[test]
    fn only_the_suspended_process_itself_is_killed() {
        let api = FakeApi::default();
        let pid = api.spawn(Sandbox::None);
        let process = api.processes.borrow()[&pid].info.identity;
        kill_if_stopped(&api, &process).unwrap();
        assert_eq!(live(&api), [pid], "it was not suspended");

        // Another suspended process gets the PID, before and during the check.
        api.after(Call::AuditToken, 1, move |api| {
            api.spawn_at(pid, Sandbox::None);
            api.change(pid, |p| p.info.stopped = true);
        });
        api.change(pid, |p| p.info.stopped = true);
        for _ in 0..2 {
            kill_if_stopped(&api, &process).unwrap();
            assert_eq!(live(&api), [pid], "another process was killed");
        }

        let process = api.processes.borrow()[&pid].info.identity;
        kill_if_stopped(&api, &process).unwrap();
        assert_eq!(live(&api), [0; 0]);
    }

    #[test]
    fn a_member_that_calls_exec_is_still_signalled() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        for calls in 1..=4 {
            api.after(Call::AuditToken, calls, move |api| api.exec(root));
        }
        assert_eq!(cleanup(&api, root), Ok(()));
        assert_eq!(live(&api), [0; 0]);
    }

    #[test]
    fn a_finished_root_does_not_prevent_cleanup() {
        for reaped in [false, true] {
            let api = FakeApi::default();
            let root = api.spawn(member());
            let child = api.spawn(member());
            let mut tree = attach(&api, root);
            if reaped {
                api.processes.borrow_mut().remove(&root);
            } else {
                api.change(root, |p| p.info.zombie = true);
            }
            assert_eq!(tree.cleanup(GENEROUS, &mut || {}), Ok(()));
            assert!(api.processes.borrow()[&child].info.zombie);
        }
    }

    #[test]
    fn recovery_works_after_the_root_is_gone() {
        let api = FakeApi::default();
        let bystander = api.spawn(Sandbox::None);
        let root = api.spawn(member());
        api.spawn(member());
        let identity = api.processes.borrow()[&root].info.identity;
        // The PID of the root now belongs to another process.
        api.spawn_at(root, Sandbox::None);
        let mut tree = CommandTree::recover(&api, Membership::new(ID), identity);
        assert_eq!(tree.cleanup(GENEROUS, &mut || {}), Ok(()));
        assert_eq!(live(&api), [bystander, root]);
    }

    #[test]
    fn a_survivor_is_reported_after_two_attempts() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        let child = api.spawn(member());
        api.change(child, |p| p.kills_ignored = u32::MAX);
        let started = Instant::now();
        assert_eq!(
            cleanup_within(ATTEMPT, &api, root),
            Err(Incomplete {
                remaining: vec![child],
                cause: None
            })
        );
        assert!(started.elapsed() >= ATTEMPT * 2);
    }

    #[test]
    fn a_failure_neither_protects_nor_hides_the_other_members() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        let broken = [api.spawn(member()), api.spawn(member())];
        for pid in broken {
            api.change(pid, |p| p.token_fails = true);
        }
        api.spawn(member());
        let incomplete = cleanup_within(ATTEMPT, &api, root).unwrap_err();
        assert_eq!(live(&api), broken);
        assert_eq!(incomplete.remaining, broken);
        assert_eq!(incomplete.cause.unwrap().pid, Some(broken[0]));
    }

    #[test]
    fn the_last_pass_reports_an_error_that_came_with_a_new_member() {
        let api = FakeApi::default();
        let root = api.spawn(member());
        let mut tree = attach(&api, root);
        let broken = api.spawn(Sandbox::None);
        api.change(broken, |p| p.query_fails = true);
        api.spawn(member());
        // Without time, there is only one pass.
        let incomplete = tree.attempt(Duration::ZERO, &mut || {}).unwrap_err();
        assert_eq!(live(&api), [broken]);
        assert_eq!(incomplete.remaining, [0; 0]);
        assert_eq!(incomplete.cause.unwrap().pid, Some(broken));
    }

    #[test]
    fn attach_requires_a_live_tagged_root() {
        let api = FakeApi::default();
        let plain = api.spawn(Sandbox::None);
        let dead = api.spawn(member());
        api.change(dead, |p| p.info.zombie = true);
        for pid in [plain, dead, 99_999] {
            assert!(CommandTree::attach(&api, Membership::new(ID), pid).is_err());
        }
    }
}
