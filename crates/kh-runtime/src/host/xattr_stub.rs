//! Extended attributes on a host without Linux `user.` attributes: unsupported
//! (the runtime only runs guests on Linux).

use std::ffi::CString;
use std::os::fd::RawFd;

/// What an attribute call acts on.
pub enum Target {
    /// An open file.
    Fd(RawFd),
    /// A path relative to a directory descriptor.
    Path {
        dirfd: RawFd,
        rel: CString,
        nofollow: bool,
    },
}

/// Linux `XATTR_CREATE`.
pub const HOST_CREATE: i32 = 1;
/// Linux `XATTR_REPLACE`.
pub const HOST_REPLACE: i32 = 2;

/// Unsupported here.
pub fn get(_t: &Target, _name: &[u8], _cap: usize) -> Result<(usize, Vec<u8>), i32> {
    Err(libc::ENOSYS)
}

/// Unsupported here.
pub fn set(_t: &Target, _name: &[u8], _value: &[u8], _flags: i32) -> Result<(), i32> {
    Err(libc::ENOSYS)
}

/// Unsupported here.
pub fn remove(_t: &Target, _name: &[u8]) -> Result<(), i32> {
    Err(libc::ENOSYS)
}

/// Unsupported here.
pub fn list(_t: &Target) -> Result<Vec<u8>, i32> {
    Err(libc::ENOSYS)
}
