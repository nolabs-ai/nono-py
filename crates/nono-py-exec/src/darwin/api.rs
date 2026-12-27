use std::fmt;

use crate::protocol::ProcessIdentity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessInfo {
    pub identity: ProcessIdentity,
    pub parent_unique_id: u64,
    pub zombie: bool,
    /// Suspended by a signal such as `SIGSTOP`.
    pub stopped: bool,
}

/// The kernel's `audit_token_t`. It names one process image: a token becomes stale
/// when the process exits or calls `exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditToken(pub [u32; 8]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalResult {
    Delivered,
    Stale,
}

#[derive(Debug, Clone, Copy)]
pub enum SandboxQuery<'a> {
    MachLookup(&'a str),
    /// Any way to write or create the file at this resolved path, and everything in
    /// [`Self::FileReplace`]. The file must exist, because macOS reports a missing
    /// file as denied.
    FileChange(&'a str),
    /// Any way to put something else at this resolved path, or to let another user do
    /// that: removal, renaming, or a change of the owner or the permissions. Also a
    /// change of the file flags, which can prevent any later change.
    FileReplace(&'a str),
}

/// The kernel operations that supervision needs. `None` means that the process is
/// gone, or that its PID now belongs to a process of another user.
pub trait DarwinApi {
    fn user_pids(&self) -> Result<Vec<i32>, DarwinError>;
    fn process_info(&self, pid: i32) -> Result<Option<ProcessInfo>, DarwinError>;
    fn audit_token(&self, pid: i32) -> Result<Option<AuditToken>, DarwinError>;
    fn signal(&self, token: &AuditToken, signal: i32) -> Result<SignalResult, DarwinError>;
    /// Whether the sandbox of `pid` denies the query completely. A process without a
    /// sandbox denies nothing.
    fn sandbox_denies(
        &self,
        pid: i32,
        query: SandboxQuery<'_>,
    ) -> Result<Option<bool>, DarwinError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DarwinError {
    pub operation: &'static str,
    pub pid: Option<i32>,
    pub detail: String,
}

impl DarwinError {
    pub fn new(operation: &'static str, pid: Option<i32>, detail: impl Into<String>) -> Self {
        Self {
            operation,
            pid,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for DarwinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.operation)?;
        if let Some(pid) = self.pid {
            write!(f, " for process {pid}")?;
        }
        write!(f, " failed: {}", self.detail)
    }
}

impl std::error::Error for DarwinError {}
