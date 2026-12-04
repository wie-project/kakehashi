//! Time-related BSD syscalls: `gettimeofday`, `clock_gettime`.

use crate::host;
use crate::mem::registry_check_range;

use super::common::{EFAULT, EINVAL, SyscallArgs, SyscallResult, guest_write, reg_as_i32};

/// Darwin `struct timeval` (arm64): `time_t tv_sec` + `suseconds_t tv_usec` + pad.
const TIMEVAL_SIZE: usize = 16;
/// Darwin `struct timespec` (arm64): `time_t tv_sec` + `long tv_nsec`.
const TIMESPEC_SIZE: usize = 16;

/// Darwin `clockid_t` values (subset; differ from Linux).
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 6;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_MONOTONIC_RAW_APPROX: i32 = 5;
const CLOCK_UPTIME_RAW: i32 = 8;
const CLOCK_UPTIME_RAW_APPROX: i32 = 9;
const CLOCK_PROCESS_CPUTIME_ID: i32 = 12;
const CLOCK_THREAD_CPUTIME_ID: i32 = 16;

/// `gettimeofday(tp, tzp)` — `x0` = `timeval*`, `x1` = timezone (ignored / optional).
pub(crate) fn handle_gettimeofday(args: SyscallArgs) -> SyscallResult {
    let name = "gettimeofday";
    // NULL tp is allowed on Darwin (returns success with no write).
    if args.x0 != 0 {
        if !registry_check_range(args.x0, TIMEVAL_SIZE, true) {
            return SyscallResult::err(name, EFAULT);
        }
        let Some(tv) = host::gettimeofday() else {
            return SyscallResult::err(name, EINVAL);
        };
        write_darwin_timeval(args.x0, widen_i64(tv.tv_sec), widen_i64(tv.tv_usec));
    }
    let _ = args.x1;
    SyscallResult::ok(name, 0)
}

/// `clock_gettime(clock_id, tp)`.
pub(crate) fn handle_clock_gettime(args: SyscallArgs) -> SyscallResult {
    let name = "clock_gettime";
    let clock_id = reg_as_i32(args.x0);
    if args.x1 == 0 {
        return SyscallResult::err(name, EFAULT);
    }
    if !registry_check_range(args.x1, TIMESPEC_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(host_clock) = darwin_to_host_clock(clock_id) else {
        return SyscallResult::err(name, EINVAL);
    };
    let Some(ts) = host::clock_gettime(host_clock) else {
        return SyscallResult::err(name, EINVAL);
    };
    write_darwin_timespec(args.x1, widen_i64(ts.tv_sec), widen_i64(ts.tv_nsec));
    SyscallResult::ok(name, 0)
}

fn darwin_to_host_clock(id: i32) -> Option<libc::clockid_t> {
    match id {
        CLOCK_REALTIME => Some(libc::CLOCK_REALTIME),
        CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_RAW_APPROX
        | CLOCK_UPTIME_RAW
        | CLOCK_UPTIME_RAW_APPROX => Some(libc::CLOCK_MONOTONIC),
        CLOCK_PROCESS_CPUTIME_ID => Some(libc::CLOCK_PROCESS_CPUTIME_ID),
        CLOCK_THREAD_CPUTIME_ID => Some(libc::CLOCK_THREAD_CPUTIME_ID),
        _ => None,
    }
}

/// Widen host integer time fields to `i64` without host-specific casts.
fn widen_i64<T>(v: T) -> i64
where
    T: Copy + TryInto<i64>,
{
    v.try_into().unwrap_or(0)
}

fn write_darwin_timeval(addr: u64, sec: i64, usec: i64) {
    let usec_i = i32::try_from(usec).unwrap_or(0);
    // Layout: i64 tv_sec, i32 tv_usec, 4 pad (arm64 Darwin).
    let mut raw = [0_u8; TIMEVAL_SIZE];
    if let Some(slot) = raw.get_mut(..8) {
        slot.copy_from_slice(&sec.to_le_bytes());
    }
    if let Some(slot) = raw.get_mut(8..12) {
        slot.copy_from_slice(&usec_i.to_le_bytes());
    }
    guest_write(addr, &raw);
}

fn write_darwin_timespec(addr: u64, sec: i64, nsec: i64) {
    let mut raw = [0_u8; TIMESPEC_SIZE];
    if let Some(slot) = raw.get_mut(..8) {
        slot.copy_from_slice(&sec.to_le_bytes());
    }
    if let Some(slot) = raw.get_mut(8..16) {
        slot.copy_from_slice(&nsec.to_le_bytes());
    }
    guest_write(addr, &raw);
}

/// `struct itimerval` on Darwin arm64: two `timeval` (16 bytes each).
const ITIMERVAL_SIZE: usize = 32;

fn read_i64(addr: u64) -> i64 {
    i64::from_ne_bytes(super::common::guest_read_u64(addr).to_ne_bytes())
}

fn read_timeval(addr: u64) -> (i64, i64) {
    (
        read_i64(addr),
        i64::from(super::common::guest_read_i32(addr.wrapping_add(8))),
    )
}

fn write_itimerval(addr: u64, v: host::ItimerSpec) {
    write_darwin_timeval(addr, v.0, v.1);
    write_darwin_timeval(addr.wrapping_add(16), v.2, v.3);
}

/// `setitimer(which, new, old)` — real interval timers (`SIGALRM`, `SIGVTALRM`,
/// `SIGPROF` are delivered by the host kernel).
pub(crate) fn handle_setitimer(args: SyscallArgs) -> SyscallResult {
    let name = "setitimer";
    let which = reg_as_i32(args.x0);
    if args.x1 != 0 && !registry_check_range(args.x1, ITIMERVAL_SIZE, false) {
        return SyscallResult::err(name, EFAULT);
    }
    if args.x2 != 0 && !registry_check_range(args.x2, ITIMERVAL_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let new = (args.x1 != 0).then(|| {
        let (is, iu) = read_timeval(args.x1);
        let (vs, vu) = read_timeval(args.x1.wrapping_add(16));
        (is, iu, vs, vu)
    });
    // A null `new` only queries on Darwin as well (`getitimer` semantics).
    match host::itimer(which, new) {
        Ok(old) => {
            if args.x2 != 0 {
                write_itimerval(args.x2, old);
            }
            SyscallResult::ok(name, 0)
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// `getitimer(which, value)`.
pub(crate) fn handle_getitimer(args: SyscallArgs) -> SyscallResult {
    let name = "getitimer";
    if args.x1 == 0 || !registry_check_range(args.x1, ITIMERVAL_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    match host::itimer(reg_as_i32(args.x0), None) {
        Ok(cur) => {
            write_itimerval(args.x1, cur);
            SyscallResult::ok(name, 0)
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// `nanosleep(req, rem)` (private hypercall; Darwin's libc uses a Mach wait).
pub(crate) fn handle_nanosleep(args: SyscallArgs) -> SyscallResult {
    let name = "nanosleep";
    if args.x0 == 0 || !registry_check_range(args.x0, TIMESPEC_SIZE, false) {
        return SyscallResult::err(name, EFAULT);
    }
    if args.x1 != 0 && !registry_check_range(args.x1, TIMESPEC_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let (sec, nsec) = (read_i64(args.x0), read_i64(args.x0.wrapping_add(8)));
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return SyscallResult::err(name, EINVAL);
    }
    match host::nanosleep(sec, nsec) {
        Ok(()) => {
            if args.x1 != 0 {
                guest_write(args.x1, &[0_u8; TIMESPEC_SIZE]);
            }
            SyscallResult::ok(name, 0)
        }
        Err((e, rs, rn)) => {
            if args.x1 != 0 {
                let mut raw = [0_u8; TIMESPEC_SIZE];
                raw[..8].copy_from_slice(&rs.to_ne_bytes());
                raw[8..].copy_from_slice(&rn.to_ne_bytes());
                guest_write(args.x1, &raw);
            }
            SyscallResult::err(name, crate::errno::host_to_darwin(e))
        }
    }
}
