//! Extended attributes: `getxattr`, `setxattr`, `removexattr`, `listxattr` and
//! their `f*` forms (Darwin 234-241). Attributes live in the host `user.`
//! namespace; the options, error codes and list order are the recorded
//! Darwin ones (`tests/golden/xattr`).

use super::common::{
    EBADF, EFAULT, EINVAL, ERANGE, SyscallArgs, SyscallResult, guest_slice, guest_slice_mut,
    guest_write,
};
use super::fd::guest_to_host_fd;
use super::fs_stat::{at_target, host_err};
use crate::bottle;
use crate::mem::registry_check_range;

/// Darwin `ENAMETOOLONG`.
const ENAMETOOLONG: i64 = 63;
/// Darwin `ENOATTR`.
const ENOATTR: i64 = 93;
/// Darwin `ENOTSUP`.
const ENOTSUP: i64 = 45;
/// Longest attribute name Darwin accepts.
const NAME_MAX: usize = 127;

/// `XATTR_NOFOLLOW`, `XATTR_CREATE`, `XATTR_REPLACE`.
const OPT_NOFOLLOW: u64 = 1;
const OPT_CREATE: u64 = 2;
const OPT_REPLACE: u64 = 4;

fn fail(name: &'static str, host: i32) -> SyscallResult {
    match host {
        libc::ENODATA => SyscallResult::err(name, ENOATTR),
        libc::EOPNOTSUPP => SyscallResult::err(name, ENOTSUP),
        e => host_err(name, e),
    }
}

/// The file the call acts on, from a descriptor or from a path.
fn target(
    name: &'static str,
    by_fd: bool,
    first: u64,
    nofollow: bool,
) -> Result<crate::host::xattr::Target, SyscallResult> {
    if by_fd {
        guest_to_host_fd(first)
            .map(crate::host::xattr::Target::Fd)
            .ok_or_else(|| SyscallResult::err(name, EBADF))
    } else {
        let (dirfd, rel) = at_target(name, 0xffff_fffe, first)?;
        Ok(crate::host::xattr::Target::Path {
            dirfd,
            rel,
            nofollow,
        })
    }
}

/// Reads and checks the attribute name at `va`.
fn attr_name(name: &'static str, va: u64) -> Result<Vec<u8>, SyscallResult> {
    if !registry_check_range(va, 1, false) {
        return Err(SyscallResult::err(name, EFAULT));
    }
    let Some(s) = bottle::read_c_string(va, 4096) else {
        return Err(SyscallResult::err(name, EFAULT));
    };
    if s.is_empty() {
        Err(SyscallResult::err(name, EINVAL))
    } else if s.len() > NAME_MAX {
        Err(SyscallResult::err(name, ENAMETOOLONG))
    } else {
        Ok(s.into_bytes())
    }
}

/// `getxattr(path, name, value, size, position, options)`.
pub(crate) fn handle_get(args: SyscallArgs, by_fd: bool) -> SyscallResult {
    let name = if by_fd { "fgetxattr" } else { "getxattr" };
    let cap = usize::try_from(args.x3).unwrap_or(0);
    let t = match target(name, by_fd, args.x0, args.x5 & OPT_NOFOLLOW != 0) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let key = match attr_name(name, args.x1) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if args.x4 != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    if cap > 0 && !registry_check_range(args.x2, cap, true) {
        return SyscallResult::err(name, EFAULT);
    }
    match crate::host::xattr::get(&t, &key, cap) {
        Ok((n, data)) => {
            if cap > 0 {
                guest_write(args.x2, &data);
            }
            SyscallResult::ok(name, u64::try_from(n).unwrap_or(0))
        }
        Err(e) => fail(name, e),
    }
}

/// `setxattr(path, name, value, size, position, options)`.
pub(crate) fn handle_set(args: SyscallArgs, by_fd: bool) -> SyscallResult {
    let name = if by_fd { "fsetxattr" } else { "setxattr" };
    let size = usize::try_from(args.x3).unwrap_or(0);
    let t = match target(name, by_fd, args.x0, args.x5 & OPT_NOFOLLOW != 0) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let key = match attr_name(name, args.x1) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if args.x4 != 0 || args.x5 & OPT_CREATE != 0 && args.x5 & OPT_REPLACE != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    if size > 0 && !registry_check_range(args.x2, size, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let mut flags = 0;
    if args.x5 & OPT_CREATE != 0 {
        flags |= crate::host::xattr::HOST_CREATE;
    }
    if args.x5 & OPT_REPLACE != 0 {
        flags |= crate::host::xattr::HOST_REPLACE;
    }
    match crate::host::xattr::set(&t, &key, guest_slice(args.x2, size), flags) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => fail(name, e),
    }
}

/// `removexattr(path, name, options)`.
pub(crate) fn handle_remove(args: SyscallArgs, by_fd: bool) -> SyscallResult {
    let name = if by_fd { "fremovexattr" } else { "removexattr" };
    let t = match target(name, by_fd, args.x0, args.x2 & OPT_NOFOLLOW != 0) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let key = match attr_name(name, args.x1) {
        Ok(k) => k,
        Err(r) => return r,
    };
    match crate::host::xattr::remove(&t, &key) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => fail(name, e),
    }
}

/// `listxattr(path, namebuf, size, options)`.
pub(crate) fn handle_list(args: SyscallArgs, by_fd: bool) -> SyscallResult {
    let name = if by_fd { "flistxattr" } else { "listxattr" };
    let cap = usize::try_from(args.x2).unwrap_or(0);
    let t = match target(name, by_fd, args.x0, args.x3 & OPT_NOFOLLOW != 0) {
        Ok(t) => t,
        Err(r) => return r,
    };
    if cap > 0 && !registry_check_range(args.x1, cap, true) {
        return SyscallResult::err(name, EFAULT);
    }
    match crate::host::xattr::list(&t) {
        Ok(names) => {
            if cap > 0 {
                if names.len() > cap {
                    return SyscallResult::err(name, ERANGE);
                }
                guest_slice_mut(args.x1, names.len()).copy_from_slice(&names);
            }
            SyscallResult::ok(name, u64::try_from(names.len()).unwrap_or(0))
        }
        Err(e) => fail(name, e),
    }
}
