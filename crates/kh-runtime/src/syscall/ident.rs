//! Process identity, resource limits and resource usage.

use super::common::{
    EFAULT, EINVAL, EPERM, SyscallArgs, SyscallResult, guest_read_u64, guest_write, reg_as_i32,
};
use super::fs_stat::host_err;
use crate::mem::registry_check_range;
use crate::process as state;

/// Darwin `NGROUPS_MAX`.
const NGROUPS_MAX: usize = 16;

/// `getgroups(gidsetsize, gidset)`.
pub(crate) fn handle_getgroups(args: SyscallArgs) -> SyscallResult {
    let name = "getgroups";
    let size = reg_as_i32(args.x0);
    if size < 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let groups = match crate::host::getgroups_host(NGROUPS_MAX) {
        Ok(g) => g,
        Err(e) => return host_err(name, e),
    };
    let count = groups.len();
    if size == 0 {
        return SyscallResult::ok(name, u64::try_from(count).unwrap_or(0));
    }
    if usize::try_from(size).unwrap_or(0) < count {
        return SyscallResult::err(name, EINVAL);
    }
    let bytes: Vec<u8> = groups.iter().flat_map(|g| g.to_le_bytes()).collect();
    if !registry_check_range(args.x1, bytes.len(), true) {
        return SyscallResult::err(name, EFAULT);
    }
    guest_write(args.x1, &bytes);
    SyscallResult::ok(name, u64::try_from(count).unwrap_or(0))
}

/// `getpgid(pid)`.
pub(crate) fn handle_getpgid(args: SyscallArgs) -> SyscallResult {
    match crate::host::getpgid_host(reg_as_i32(args.x0)) {
        Ok(p) => SyscallResult::ok("getpgid", u64::try_from(p).unwrap_or(0)),
        Err(e) => host_err("getpgid", e),
    }
}

/// Set when the guest asked for nice 20 (Darwin allows it, Linux stops at 19).
static NICE_20: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Darwin `PRIO_PROCESS`, `PRIO_PGRP`, `PRIO_USER`; `PRIO_DARWIN_*` are not supported.
fn priority_which(which: i32) -> Option<i32> {
    match which {
        0..=2 => Some(which),
        _ => None,
    }
}

/// `getpriority(which, who)`: returns the nice value plus 20, which the guest
/// wrapper turns back (a negative value cannot travel as a result).
pub(crate) fn handle_getpriority(args: SyscallArgs) -> SyscallResult {
    let name = "getpriority";
    let Some(which) = priority_which(reg_as_i32(args.x0)) else {
        return SyscallResult::err(name, EINVAL);
    };
    match crate::host::getpriority_host(which, u32::try_from(args.x1 & 0xffff_ffff).unwrap_or(0)) {
        Ok(nice) => {
            let nice = if nice == 19 && NICE_20.load(std::sync::atomic::Ordering::Relaxed) {
                20
            } else {
                nice
            };
            SyscallResult::ok(name, u64::try_from(nice.saturating_add(20)).unwrap_or(0))
        }
        Err(e) => host_err(name, e),
    }
}

/// `setpriority(which, who, prio)`: values above 19 are accepted (20 is kept).
pub(crate) fn handle_setpriority(args: SyscallArgs) -> SyscallResult {
    let name = "setpriority";
    let Some(which) = priority_which(reg_as_i32(args.x0)) else {
        return SyscallResult::err(name, EINVAL);
    };
    let prio = reg_as_i32(args.x2).clamp(-20, 20);
    NICE_20.store(prio >= 20, std::sync::atomic::Ordering::Relaxed);
    match crate::host::setpriority_host(
        which,
        u32::try_from(args.x1 & 0xffff_ffff).unwrap_or(0),
        prio.min(19),
    ) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => host_err(name, e),
    }
}

/// `getsid(pid)`.
pub(crate) fn handle_getsid(args: SyscallArgs) -> SyscallResult {
    match crate::host::getsid_host(reg_as_i32(args.x0)) {
        Ok(p) => SyscallResult::ok("getsid", u64::try_from(p).unwrap_or(0)),
        Err(e) => host_err("getsid", e),
    }
}

/// `getrlimit(resource, rlp)`: emulated macOS limits.
pub(crate) fn handle_getrlimit(args: SyscallArgs) -> SyscallResult {
    let name = "getrlimit";
    let Some((soft, hard)) = state::rlimit_get(reg_as_i32(args.x0)) else {
        return SyscallResult::err(name, EINVAL);
    };
    if !registry_check_range(args.x1, 16, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let mut b = [0_u8; 16];
    b[..8].copy_from_slice(&soft.to_le_bytes());
    b[8..].copy_from_slice(&hard.to_le_bytes());
    guest_write(args.x1, &b);
    SyscallResult::ok(name, 0)
}

/// `setrlimit(resource, rlp)`: lowering is free, raising the hard limit is `EPERM`.
pub(crate) fn handle_setrlimit(args: SyscallArgs) -> SyscallResult {
    let name = "setrlimit";
    let res = reg_as_i32(args.x0);
    let Some((_, old_hard)) = state::rlimit_get(res) else {
        return SyscallResult::err(name, EINVAL);
    };
    if !registry_check_range(args.x1, 16, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let soft = guest_read_u64(args.x1);
    let hard = guest_read_u64(args.x1.saturating_add(8));
    if soft > hard {
        return SyscallResult::err(name, EINVAL);
    }
    if hard > old_hard {
        return SyscallResult::err(name, EPERM);
    }
    state::rlimit_set(res, soft, hard);
    SyscallResult::ok(name, 0)
}

/// `getrusage(who, rusage)`: Darwin layout (`tv_usec` is 32-bit, `ru_maxrss` bytes).
pub(crate) fn handle_getrusage(args: SyscallArgs) -> SyscallResult {
    let name = "getrusage";
    let who = reg_as_i32(args.x0);
    if who != 0 && who != -1 {
        return SyscallResult::err(name, EINVAL);
    }
    let r = match crate::host::getrusage_host(who) {
        Ok(r) => r,
        Err(e) => return host_err(name, e),
    };
    if !registry_check_range(args.x1, 144, true) {
        return SyscallResult::err(name, EFAULT);
    }
    guest_write(args.x1, &darwin_rusage(&r));
    SyscallResult::ok(name, 0)
}

/// Darwin `struct rusage` (144 bytes): `timeval` is `i64` seconds + `i32`
/// microseconds, `ru_maxrss` is in bytes.
pub(crate) fn darwin_rusage(r: &[i64; 18]) -> [u8; 144] {
    let mut b = [0_u8; 144];
    let put = |b: &mut [u8; 144], off: usize, v: i64| {
        if let Some(d) = b.get_mut(off..off.saturating_add(8)) {
            d.copy_from_slice(&v.to_le_bytes());
        }
    };
    put(&mut b, 0, r[0]);
    b[8..12].copy_from_slice(&i32::try_from(r[1]).unwrap_or(0).to_le_bytes());
    put(&mut b, 16, r[2]);
    b[24..28].copy_from_slice(&i32::try_from(r[3]).unwrap_or(0).to_le_bytes());
    put(&mut b, 32, r[4].saturating_mul(1024));
    for (i, v) in r.iter().skip(5).enumerate() {
        put(&mut b, 40usize.saturating_add(i.saturating_mul(8)), *v);
    }
    b
}
