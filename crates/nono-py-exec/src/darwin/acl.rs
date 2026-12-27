//! macOS access control lists, which the mode bits of a file do not show.

use std::{
    ffi::{CString, c_char, c_int, c_void},
    io,
    os::unix::ffi::OsStrExt,
    path::Path,
    ptr,
};

// From `sys/acl.h`. The libc crate does not define these.
const ACL_TYPE_EXTENDED: c_int = 0x100;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ACL_EXTENDED_ALLOW: c_int = 1;
/// `delete`, `delete_child`, `writesecurity` and `chown` from `sys/acl.h`. Each lets
/// its holder rename the directory or an entry of it, directly or after a change.
pub const ACL_REPLACEMENT: u64 = 1 << 4 | 1 << 6 | 1 << 12 | 1 << 13;

unsafe extern "C" {
    fn acl_get_link_np(path: *const c_char, kind: c_int) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, which: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
    fn acl_free(object: *mut c_void) -> c_int;
}

struct Acl(*mut c_void);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this value owns the list.
        unsafe { acl_free(self.0) };
    }
}

/// Whether an entry grants any of `permissions` to anyone. The mode bits already give
/// the owner full access, so a private directory needs no such entry.
pub fn acl_grants(path: &Path, permissions: u64) -> io::Result<bool> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: the path is a valid C string.
    let acl = unsafe { acl_get_link_np(path.as_ptr(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            // The file has no list.
            Some(libc::ENOENT) => Ok(false),
            _ => Err(error),
        };
    }
    let acl = Acl(acl);
    let mut which = ACL_FIRST_ENTRY;
    let mut entry = ptr::null_mut();
    // SAFETY: the list is valid. The call fails after the last entry.
    while unsafe { acl_get_entry(acl.0, which, &mut entry) } == 0 {
        which = ACL_NEXT_ENTRY;
        let mut tag = 0;
        // SAFETY: the entry belongs to the list, which is still alive.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut granted = 0;
        // SAFETY: as above.
        if unsafe { acl_get_permset_mask_np(entry, &mut granted) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if tag == ACL_EXTENDED_ALLOW && granted & permissions != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}
