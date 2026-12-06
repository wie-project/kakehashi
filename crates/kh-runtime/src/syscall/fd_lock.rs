//! File locking: `fcntl` record locks (`F_GETLK` / `F_SETLK` / `F_SETLKW`)
//! and `flock`.
//!
//! Darwin `struct flock` is `{ off_t l_start; off_t l_len; pid_t l_pid;
//! short l_type; short l_whence }` with `F_RDLCK` 1, `F_UNLCK` 2, `F_WRLCK` 3;
//! the host layout and type numbers differ, so both are converted.

use std::os::fd::RawFd;

use crate::host;
use crate::mem::registry_check_range;

use super::common::{
    EBADF, EFAULT, EINVAL, SyscallArgs, SyscallResult, guest_read_u64, guest_write, reg_as_i32,
};
use super::fd::guest_to_host_fd;

const FLOCK_SIZE: usize = 24;
const DARWIN_F_RDLCK: i16 = 1;
const DARWIN_F_UNLCK: i16 = 2;
const DARWIN_F_WRLCK: i16 = 3;
/// Darwin `EOPNOTSUPP`.
const EOPNOTSUPP: i64 = 45;

fn le_i64(raw: u64) -> i64 {
    i64::from_ne_bytes(raw.to_ne_bytes())
}

/// `fcntl(F_GETLK / F_SETLK / F_SETLKW)` with the guest `struct flock` at `arg`.
pub(crate) fn handle_record_lock(
    name: &'static str,
    host_fd: RawFd,
    cmd: i32,
    arg: u64,
) -> SyscallResult {
    if !registry_check_range(arg, FLOCK_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let start = le_i64(guest_read_u64(arg));
    let len = le_i64(guest_read_u64(arg.saturating_add(8)));
    let tail = guest_read_u64(arg.saturating_add(16));
    let l_type = i16::from_le_bytes([tail.to_le_bytes()[4], tail.to_le_bytes()[5]]);
    let l_whence = i16::from_le_bytes([tail.to_le_bytes()[6], tail.to_le_bytes()[7]]);
    let (h_rd, h_un, h_wr) = host::host_lock_types();
    let host_type = match l_type {
        DARWIN_F_RDLCK => h_rd,
        DARWIN_F_UNLCK => h_un,
        DARWIN_F_WRLCK => h_wr,
        _ => return SyscallResult::err(name, EINVAL),
    };
    let mut lock = host::new_flock(host_type, l_whence, start, len);
    let host_cmd = match cmd {
        7 => libc::F_GETLK,
        8 => libc::F_SETLK,
        _ => libc::F_SETLKW,
    };
    if let Err(e) = host::fcntl_lock(host_fd, host_cmd, &mut lock) {
        return SyscallResult::err(name, crate::errno::host_to_darwin(e));
    }
    if cmd == 7 {
        let out_type = if lock.l_type == h_rd {
            DARWIN_F_RDLCK
        } else if lock.l_type == h_wr {
            DARWIN_F_WRLCK
        } else {
            DARWIN_F_UNLCK
        };
        let mut raw = [0_u8; FLOCK_SIZE];
        raw[0..8].copy_from_slice(&lock.l_start.to_le_bytes());
        raw[8..16].copy_from_slice(&lock.l_len.to_le_bytes());
        raw[16..20].copy_from_slice(&lock.l_pid.to_le_bytes());
        raw[20..22].copy_from_slice(&out_type.to_le_bytes());
        raw[22..24].copy_from_slice(&lock.l_whence.to_le_bytes());
        guest_write(arg, &raw);
    }
    SyscallResult::ok(name, 0)
}

/// `flock` — fd `x0`, operation `x1` (`LOCK_SH` 1, `LOCK_EX` 2, `LOCK_NB` 4, `LOCK_UN` 8).
pub(crate) fn handle_flock(args: SyscallArgs) -> SyscallResult {
    let name = "flock";
    let Some(fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    // Darwin refuses to lock pipes and sockets.
    if host::is_fifo_or_socket(fd) {
        return SyscallResult::err(name, EOPNOTSUPP);
    }
    let op = reg_as_i32(args.x1);
    match host::flock_fd(fd, op) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}
