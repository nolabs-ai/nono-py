//! Finding and signalling the processes of one execution on macOS.
//!
//! The logic depends only on [`DarwinApi`], so its tests run on every system.

#[cfg(target_os = "macos")]
mod acl;
mod api;
#[cfg(target_os = "macos")]
mod child;
#[cfg(test)]
mod fake;
mod membership;
#[cfg(target_os = "macos")]
mod system;
mod tree;

#[cfg(target_os = "macos")]
pub use acl::{ACL_REPLACEMENT, acl_grants};
pub use api::{AuditToken, DarwinApi, DarwinError, ProcessInfo, SandboxQuery, SignalResult};
#[cfg(target_os = "macos")]
pub use child::{GatedChild, SupervisorError, exit_code, wait_for_exit};
pub use membership::Membership;
#[cfg(target_os = "macos")]
pub use system::SystemApi;
pub use tree::{CommandTree, Incomplete, kill_if_stopped};
