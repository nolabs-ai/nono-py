//! Command supervision for `nono_py.sandboxed_exec` on macOS.

pub mod capability;
#[cfg(target_os = "macos")]
pub mod client;
pub mod darwin;
pub mod lifecycle;
mod output;
#[cfg(target_os = "macos")]
mod peer;
pub mod protocol;
#[cfg(target_os = "macos")]
pub mod supervisor;

pub const PROTOCOL_VERSION: u32 = 1;
