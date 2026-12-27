use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    io, mem, ptr,
};

use super::{AuditToken, DarwinApi, DarwinError, ProcessInfo, SandboxQuery, SignalResult};
use crate::protocol::ProcessIdentity;

const PROC_UID_ONLY: u32 = 4;
const PROC_PIDT_BSDINFOWITHUNIQID: c_int = 18;
const INCLUDE_ZOMBIES: u64 = 1;
const SSTOP: u32 = 4;
const SZOMB: u32 = 5;
const TASK_AUDIT_TOKEN: u32 = 15;
const KERN_SUCCESS: c_int = 0;
const SANDBOX_FILTER_PATH: c_int = 1;
const SANDBOX_FILTER_GLOBAL_NAME: c_int = 2;
const SANDBOX_CHECK_NO_REPORT: c_int = 0x4000_0000;

/// `struct proc_uniqidentifierinfo` from xnu's `proc_info_private.h`.
#[repr(C)]
struct UniqueIdentifierInfo {
    uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    pid_version: i32,
    original_parent_version: i32,
    reserved: [u64; 2],
}

#[repr(C)]
struct BsdInfoWithUniqueId {
    bsd: libc::proc_bsdinfo,
    unique: UniqueIdentifierInfo,
}

const _: () = assert!(mem::size_of::<UniqueIdentifierInfo>() == 56);
const _: () = assert!(mem::size_of::<BsdInfoWithUniqueId>() == 136 + 56);

unsafe extern "C" {
    static mach_task_self_: u32;
    fn task_name_for_pid(target: u32, pid: c_int, name: *mut u32) -> c_int;
    fn task_info(task: u32, flavor: u32, info: *mut c_int, count: *mut u32) -> c_int;
    fn mach_port_deallocate(task: u32, name: u32) -> c_int;
}

type SignalWithAuditToken = unsafe extern "C" fn(*mut AuditToken, c_int) -> c_int;
/// Variadic, as in C. On arm64 a fixed signature would pass the name in a
/// register, but the function reads it from the stack.
type SandboxCheck = unsafe extern "C" fn(libc::pid_t, *const c_char, c_int, ...) -> c_int;

pub struct SystemApi {
    signal: SignalWithAuditToken,
    sandbox_check: SandboxCheck,
}

impl SystemApi {
    pub fn load() -> Result<Self, DarwinError> {
        let signal = symbol(c"proc_signal_with_audittoken")?;
        let sandbox_check = symbol(c"sandbox_check")?;
        // SAFETY: both symbols are functions with these C signatures.
        unsafe {
            Ok(Self {
                signal: mem::transmute::<*mut c_void, SignalWithAuditToken>(signal),
                sandbox_check: mem::transmute::<*mut c_void, SandboxCheck>(sandbox_check),
            })
        }
    }
}

fn symbol(name: &'static CStr) -> Result<*mut c_void, DarwinError> {
    // SAFETY: the name is a valid C string.
    let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    if address.is_null() {
        return Err(DarwinError::new(
            "initialization",
            None,
            format!(
                "sandboxed_exec requires macOS 14 or later: {} is not available",
                name.to_string_lossy()
            ),
        ));
    }
    Ok(address)
}

/// Releases a send right.
struct Port(u32);

impl Drop for Port {
    fn drop(&mut self) {
        // SAFETY: this value owns the right.
        unsafe { mach_port_deallocate(mach_task_self_, self.0) };
    }
}

impl DarwinApi for SystemApi {
    fn user_pids(&self) -> Result<Vec<i32>, DarwinError> {
        let mut pids = vec![0i32; 1024];
        loop {
            let capacity = mem::size_of_val(pids.as_slice());
            // SAFETY: the buffer has `capacity` writable bytes.
            let bytes = unsafe {
                libc::proc_listpids(
                    PROC_UID_ONLY,
                    libc::geteuid(),
                    pids.as_mut_ptr().cast(),
                    capacity as c_int,
                )
            };
            if bytes <= 0 {
                let error = io::Error::last_os_error().to_string();
                return Err(DarwinError::new("proc_listpids", None, error));
            }
            // A full buffer can mean that entries are missing.
            if (bytes as usize) < capacity {
                pids.truncate(bytes as usize / mem::size_of::<i32>());
                pids.retain(|pid| *pid > 0);
                return Ok(pids);
            }
            pids.resize(pids.len() * 2, 0);
        }
    }

    fn process_info(&self, pid: i32) -> Result<Option<ProcessInfo>, DarwinError> {
        let mut raw = mem::MaybeUninit::<BsdInfoWithUniqueId>::zeroed();
        let size = mem::size_of::<BsdInfoWithUniqueId>() as c_int;
        // SAFETY: the buffer has `size` writable bytes.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                PROC_PIDT_BSDINFOWITHUNIQID,
                INCLUDE_ZOMBIES,
                raw.as_mut_ptr().cast(),
                size,
            )
        };
        if written != size {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                // EPERM: another user has reused the PID.
                Some(libc::ESRCH | libc::EPERM) => Ok(None),
                _ => Err(DarwinError::new(
                    "proc_pidinfo",
                    Some(pid),
                    error.to_string(),
                )),
            };
        }
        // SAFETY: the kernel filled the whole structure, and all bit patterns are valid.
        let raw = unsafe { raw.assume_init() };
        Ok(Some(ProcessInfo {
            identity: ProcessIdentity {
                pid,
                unique_id: raw.unique.unique_id,
                start_sec: raw.bsd.pbi_start_tvsec,
                start_usec: raw.bsd.pbi_start_tvusec,
            },
            parent_unique_id: raw.unique.parent_unique_id,
            zombie: raw.bsd.pbi_status == SZOMB,
            stopped: raw.bsd.pbi_status == SSTOP,
        }))
    }

    fn audit_token(&self, pid: i32) -> Result<Option<AuditToken>, DarwinError> {
        let mut name = 0;
        // SAFETY: the output pointer is valid.
        let result = unsafe { task_name_for_pid(mach_task_self_, pid, &mut name) };
        if result != KERN_SUCCESS {
            return self.failure_unless_gone("task_name_for_pid", pid, result);
        }
        let port = Port(name);
        let mut token = AuditToken([0; 8]);
        let mut count = token.0.len() as u32;
        // SAFETY: the buffer has `count` 32-bit words.
        let result = unsafe {
            task_info(
                port.0,
                TASK_AUDIT_TOKEN,
                ptr::from_mut(&mut token).cast(),
                &mut count,
            )
        };
        if result != KERN_SUCCESS {
            return self.failure_unless_gone("task_info", pid, result);
        }
        Ok(Some(token))
    }

    fn signal(&self, token: &AuditToken, signal: i32) -> Result<SignalResult, DarwinError> {
        let mut token = *token;
        // SAFETY: the token is valid for the duration of the call.
        match unsafe { (self.signal)(&mut token, signal) } {
            0 => Ok(SignalResult::Delivered),
            libc::ESRCH => Ok(SignalResult::Stale),
            error => Err(DarwinError::new(
                "proc_signal_with_audittoken",
                Some(token.0[5] as i32),
                io::Error::from_raw_os_error(error).to_string(),
            )),
        }
    }

    fn sandbox_denies(
        &self,
        pid: i32,
        query: SandboxQuery<'_>,
    ) -> Result<Option<bool>, DarwinError> {
        let (operations, filter, value): (&[&CStr], _, _) = match query {
            SandboxQuery::MachLookup(name) => (&[c"mach-lookup"], SANDBOX_FILTER_GLOBAL_NAME, name),
            SandboxQuery::FileChange(path) => (
                &[
                    c"file-write-data",
                    c"file-write-create",
                    c"file-write-unlink",
                    c"file-write-mode",
                    c"file-write-acl",
                    c"file-write-owner",
                    c"file-write-flags",
                ],
                SANDBOX_FILTER_PATH,
                path,
            ),
            SandboxQuery::FileReplace(path) => (
                &[
                    c"file-write-unlink",
                    c"file-write-mode",
                    c"file-write-acl",
                    c"file-write-owner",
                    c"file-write-flags",
                ],
                SANDBOX_FILTER_PATH,
                path,
            ),
        };
        let value = CString::new(value)
            .map_err(|error| DarwinError::new("sandbox_check", Some(pid), error.to_string()))?;
        for operation in operations {
            // SAFETY: both strings are valid, and these filters take one string argument.
            let result = unsafe {
                (self.sandbox_check)(
                    pid,
                    operation.as_ptr(),
                    filter | SANDBOX_CHECK_NO_REPORT,
                    value.as_ptr(),
                )
            };
            match result {
                0 => return Ok(Some(false)),
                1 => {}
                other => return self.failure_unless_gone("sandbox_check", pid, other),
            }
        }
        Ok(Some(true))
    }
}

impl SystemApi {
    /// A process can exit during any query, and that is not a failure.
    fn failure_unless_gone<T>(
        &self,
        operation: &'static str,
        pid: i32,
        code: c_int,
    ) -> Result<Option<T>, DarwinError> {
        match self.process_info(pid)? {
            Some(info) if !info.zombie => Err(DarwinError::new(
                operation,
                Some(pid),
                format!("code {code}"),
            )),
            _ => Ok(None),
        }
    }
}
