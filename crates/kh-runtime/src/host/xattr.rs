//! Extended attributes on the host.
//!
//! Darwin attribute names are free-form; Linux only lets a regular process use
//! the `user.` namespace, so every guest name is stored as `user.<name>` and the
//! prefix is stripped again when listing.

use std::ffi::{CStr, CString};
use std::os::fd::RawFd;

/// What an attribute call acts on.
pub enum Target {
    /// An open file.
    Fd(RawFd),
    /// A path relative to a directory descriptor; `nofollow` acts on a link itself.
    Path {
        dirfd: RawFd,
        rel: CString,
        nofollow: bool,
    },
}

/// Prefix that makes a guest name usable on Linux.
const PREFIX: &[u8] = b"user.";

/// Linux `XATTR_CREATE` / `XATTR_REPLACE`.
pub const HOST_CREATE: i32 = 1;
/// See [`HOST_CREATE`].
pub const HOST_REPLACE: i32 = 2;

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn host_name(name: &[u8]) -> Option<CString> {
    let mut full = PREFIX.to_vec();
    full.extend_from_slice(name);
    CString::new(full).ok()
}

/// Runs `op` with a path (or `/proc/self/fd` entry) the xattr calls accept.
fn with_target<T>(
    target: &Target,
    op: impl FnOnce(Option<&CStr>, RawFd) -> Result<T, i32>,
) -> Result<T, i32> {
    match target {
        Target::Fd(fd) => op(None, *fd),
        Target::Path {
            dirfd,
            rel,
            nofollow,
        } => {
            let mut flags = libc::O_PATH | libc::O_CLOEXEC;
            if *nofollow {
                flags |= libc::O_NOFOLLOW;
            }
            // SAFETY: `rel` is NUL terminated.
            let fd = unsafe { libc::openat(*dirfd, rel.as_ptr(), flags) };
            if fd < 0 {
                return Err(last_errno());
            }
            let proc = CString::new(format!("/proc/self/fd/{fd}")).map_err(|_| libc::EINVAL)?;
            let r = op(Some(&proc), fd);
            // SAFETY: `fd` was opened above.
            unsafe { libc::close(fd) };
            r
        }
    }
}

fn check(r: isize) -> Result<usize, i32> {
    usize::try_from(r).map_err(|_| last_errno())
}

/// Reads one attribute; `cap` 0 only asks for the size.
pub fn get(target: &Target, name: &[u8], cap: usize) -> Result<(usize, Vec<u8>), i32> {
    let key = host_name(name).ok_or(libc::EINVAL)?;
    with_target(target, |path, fd| {
        let mut buf = vec![0_u8; cap];
        let ptr = if cap == 0 {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast()
        };
        // SAFETY: `ptr` has `cap` writable bytes (or is null with size 0).
        let n = check(unsafe {
            match path {
                Some(p) => libc::getxattr(p.as_ptr(), key.as_ptr(), ptr, cap),
                None => libc::fgetxattr(fd, key.as_ptr(), ptr, cap),
            }
        })?;
        buf.truncate(n.min(cap));
        Ok((n, buf))
    })
}

/// Stores one attribute (`flags` are the Linux `XATTR_*` values).
pub fn set(target: &Target, name: &[u8], value: &[u8], flags: i32) -> Result<(), i32> {
    let key = host_name(name).ok_or(libc::EINVAL)?;
    with_target(target, |path, fd| {
        // SAFETY: `value` is a readable slice.
        let r = unsafe {
            match path {
                Some(p) => libc::setxattr(
                    p.as_ptr(),
                    key.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    flags,
                ),
                None => {
                    libc::fsetxattr(fd, key.as_ptr(), value.as_ptr().cast(), value.len(), flags)
                }
            }
        };
        if r < 0 { Err(last_errno()) } else { Ok(()) }
    })
}

/// Deletes one attribute.
pub fn remove(target: &Target, name: &[u8]) -> Result<(), i32> {
    let key = host_name(name).ok_or(libc::EINVAL)?;
    with_target(target, |path, fd| {
        // SAFETY: `key` is NUL terminated.
        let r = unsafe {
            match path {
                Some(p) => libc::removexattr(p.as_ptr(), key.as_ptr()),
                None => libc::fremovexattr(fd, key.as_ptr()),
            }
        };
        if r < 0 { Err(last_errno()) } else { Ok(()) }
    })
}

/// Guest-visible attribute names (sorted, NUL separated, as Darwin lists them).
pub fn list(target: &Target) -> Result<Vec<u8>, i32> {
    let raw = with_target(target, |path, fd| {
        let mut buf = vec![0_u8; 65536];
        // SAFETY: `buf` is writable for its length.
        let n = check(unsafe {
            match path {
                Some(p) => libc::listxattr(p.as_ptr(), buf.as_mut_ptr().cast(), buf.len()),
                None => libc::flistxattr(fd, buf.as_mut_ptr().cast(), buf.len()),
            }
        })?;
        buf.truncate(n);
        Ok(buf)
    })?;
    let mut names: Vec<&[u8]> = raw
        .split(|&b| b == 0)
        .filter_map(|n| n.strip_prefix(PREFIX))
        .collect();
    names.sort_unstable();
    let mut out = Vec::new();
    for n in names {
        out.extend_from_slice(n);
        out.push(0);
    }
    Ok(out)
}
