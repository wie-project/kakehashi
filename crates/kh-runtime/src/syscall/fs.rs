//! Namespace and metadata-changing BSD syscalls: `unlink`, `rmdir`, `mkdir`,
//! `rename`, `link`, `symlink`, `readlink`, `chdir`/`fchdir`/`getcwd`,
//! `truncate`/`ftruncate`, `umask`, `fchmod`, the `chown` family, `fsync` and
//! the `utimes` family.
//!
//! Host failures keep their own `errno` (translated to the Darwin value);
//! only the cases where the two systems disagree are adjusted explicitly.

use std::ffi::CString;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::bottle;
use crate::host;
use crate::mem::registry_check_range;

use super::common::{
    EBADF, EFAULT, EINVAL, ENOENT, ERANGE, SyscallArgs, SyscallResult, guest_read_u64, guest_write,
    reg_as_i32, reg_as_i64,
};
use super::fd::guest_to_host_fd;
use super::fs_stat::{DARWIN_AT_SYMLINK_NOFOLLOW, at_target, host_err};

/// Darwin `EPERM`: what `unlink` reports for a directory (Linux says `EISDIR`).
const DARWIN_EPERM: i64 = 1;
/// Darwin `UTIME_NOW` / `UTIME_OMIT` (`tv_nsec` sentinels).
const DARWIN_UTIME_NOW: i64 = -1;
const DARWIN_UTIME_OMIT: i64 = -2;

fn done(name: &'static str, r: Result<(), i32>) -> SyscallResult {
    match r {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => host_err(name, e),
    }
}

/// Reads a guest path argument and resolves it to `(dirfd, relative)`.
fn path_arg(name: &'static str, va: u64) -> Result<(std::os::fd::RawFd, CString), SyscallResult> {
    at_target(name, DARWIN_AT_FDCWD_REG, va)
}

/// `AT_FDCWD` as it appears in a 64-bit register (`-2` zero-extended).
const DARWIN_AT_FDCWD_REG: u64 = 0xffff_fffe;

/// `unlink` — path `x0`.
pub(crate) fn handle_unlink(args: SyscallArgs) -> SyscallResult {
    let name = "unlink";
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match host::unlinkat(dirfd, &rel, false) {
        Err(e) if e == libc::EISDIR => SyscallResult::err(name, DARWIN_EPERM),
        other => done(name, other),
    }
}

/// `rmdir` — path `x0`.
pub(crate) fn handle_rmdir(args: SyscallArgs) -> SyscallResult {
    let name = "rmdir";
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(name, host::unlinkat(dirfd, &rel, true))
}

/// `mkdir` — path `x0`, mode `x1`; the process umask applies as usual.
pub(crate) fn handle_mkdir(args: SyscallArgs) -> SyscallResult {
    let name = "mkdir";
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mode = u32::try_from(args.x1 & 0o7777).unwrap_or(0o777);
    done(name, host::mkdirat_errno(dirfd, &rel, mode))
}

/// `rename` — from `x0`, to `x1`.
pub(crate) fn handle_rename(args: SyscallArgs) -> SyscallResult {
    let name = "rename";
    let (from_fd, from) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (to_fd, to) = match path_arg(name, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(name, host::renameat(from_fd, &from, to_fd, &to))
}

/// `link` — existing `x0`, new name `x1` (hard link).
pub(crate) fn handle_link(args: SyscallArgs) -> SyscallResult {
    let name = "link";
    let (from_fd, from) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (to_fd, to) = match path_arg(name, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(name, host::linkat(from_fd, &from, to_fd, &to, false))
}

/// `symlink` — target `x0`, link path `x1`.
///
/// The target is stored as the translated host path: a guest absolute path such
/// as `/Volumes/linux/out/foo` (or a bottle `/Library/...`) must resolve for the
/// host kernel that follows the link. Observed: modern `ld` `-lto_library`
/// stages `/tmp/ld-support-*/libLTO.dylib` → guest source; an untranslated
/// target made `stat` of the link always `ENOENT` → infinite staging loop.
pub(crate) fn handle_symlink(args: SyscallArgs) -> SyscallResult {
    let name = "symlink";
    if !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(target) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let (dirfd, link) = match path_arg(name, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Ok(host_target) = bottle::translate_path_cwd_relative(&target) else {
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(c_target) = CString::new(host_target.as_os_str().as_encoded_bytes()) else {
        return SyscallResult::err(name, EFAULT);
    };
    done(name, host::symlinkat(&c_target, dirfd, &link))
}

/// `readlink` — path `x0`, buf `x1`, count `x2` (no trailing NUL).
pub(crate) fn handle_readlink(args: SyscallArgs) -> SyscallResult {
    let name = "readlink";
    let count = usize::try_from(args.x2).unwrap_or(0);
    if count > 0 && !registry_check_range(args.x1, count, true) {
        return SyscallResult::err(name, EFAULT);
    }
    // On macOS `/tmp` is a symlink to `private/tmp`; here it is bridged to the
    // host directory, so say what macOS would (`realpath` resolves through it).
    if bottle::read_c_string(args.x0, 16).is_some_and(|p| p == "/tmp" || p == "/tmp/") {
        const TARGET: &[u8] = b"private/tmp";
        let n = count.min(TARGET.len());
        if let Some(head) = TARGET.get(..n)
            && n > 0
        {
            guest_write(args.x1, head);
        }
        return SyscallResult::ok(name, u64::try_from(n).unwrap_or(0));
    }
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match host::readlinkat(dirfd, &rel, count) {
        Ok(bytes) => {
            if !bytes.is_empty() {
                guest_write(args.x1, &bytes);
            }
            SyscallResult::ok(name, u64::try_from(bytes.len()).unwrap_or(0))
        }
        Err(e) => host_err(name, e),
    }
}

/// `chdir` — path `x0`. The host working directory is the process directory.
pub(crate) fn handle_chdir(args: SyscallArgs) -> SyscallResult {
    let name = "chdir";
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(name, host::chdir_at(dirfd, &rel))
}

/// `fchdir` — fd `x0`.
pub(crate) fn handle_fchdir(args: SyscallArgs) -> SyscallResult {
    let name = "fchdir";
    let Some(fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    done(name, host::fchdir_fd(fd))
}

/// Darwin `__getcwd` — buf `x0`, buflen `x1`. Writes guest absolute path + NUL.
///
/// Outside the bottle, path is under `/Volumes/linux/…` so open/mkdir still
/// resolve via the host bridge symlink.
pub(crate) fn handle_getcwd(args: SyscallArgs) -> SyscallResult {
    let name = "__getcwd";
    let Ok(buflen) = usize::try_from(args.x1) else {
        return SyscallResult::err(name, EINVAL);
    };
    if buflen == 0 {
        return SyscallResult::err(name, EINVAL);
    }
    if !registry_check_range(args.x0, buflen, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(guest) = bottle::guest_cwd_string() else {
        return SyscallResult::err(name, ENOENT);
    };
    let bytes = guest.as_bytes();
    // Need room for path + NUL.
    let need = bytes.len().saturating_add(1);
    if need > buflen {
        return SyscallResult::err(name, ERANGE);
    }
    guest_write(args.x0, bytes);
    guest_write(
        args.x0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(0)),
        &[0],
    );
    SyscallResult::ok(name, 0)
}

/// `truncate` — path `x0`, length `x1`.
pub(crate) fn handle_truncate(args: SyscallArgs) -> SyscallResult {
    let name = "truncate";
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let len = reg_as_i64(args.x1);
    if len < 0 {
        return SyscallResult::err(name, EINVAL);
    }
    done(name, host::truncate_at(dirfd, &rel, len))
}

/// `ftruncate` — fd `x0`, length `x1`.
pub(crate) fn handle_ftruncate(args: SyscallArgs) -> SyscallResult {
    let name = "ftruncate";
    let Some(host_fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let len = reg_as_i64(args.x1);
    if len < 0 {
        return SyscallResult::err(name, EINVAL);
    }
    done(name, host::ftruncate_fd(host_fd, len))
}

/// Guest-visible umask, which keeps the high bits the host kernel drops.
static GUEST_UMASK: AtomicU32 = AtomicU32::new(u32::MAX);

/// `umask` — mask `x0`; returns the previous mask.
pub(crate) fn handle_umask(args: SyscallArgs) -> SyscallResult {
    let name = "umask";
    let new = u32::try_from(args.x0 & 0o7777).unwrap_or(0);
    let host_old = host::set_umask(new);
    let stored = GUEST_UMASK.swap(new, Ordering::SeqCst);
    let old = if stored == u32::MAX { host_old } else { stored };
    SyscallResult::ok(name, u64::from(old))
}

/// `fchmod` — fd `x0`, mode `x1` (so guest `ld` can set `+x` on products).
pub(crate) fn handle_fchmod(args: SyscallArgs) -> SyscallResult {
    let name = "fchmod";
    let Some(host_fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let mode = u32::try_from(args.x1 & 0o7777).unwrap_or(0);
    done(name, host::fchmod_fd(host_fd, mode))
}

/// `fchmodat` — dirfd `x0`, path `x1`, mode `x2`, flag `x3`.
pub(crate) fn handle_fchmodat(args: SyscallArgs) -> SyscallResult {
    let name = "fchmodat";
    let flag = reg_as_i32(args.x3);
    if flag & !DARWIN_AT_SYMLINK_NOFOLLOW != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let (dirfd, rel) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mode = u32::try_from(args.x2 & 0o7777).unwrap_or(0);
    done(
        name,
        host::fchmodat_flags(dirfd, &rel, mode, flag & DARWIN_AT_SYMLINK_NOFOLLOW != 0),
    )
}

/// `fsync` — fd `x0`.
pub(crate) fn handle_fsync(args: SyscallArgs) -> SyscallResult {
    let name = "fsync";
    let Some(host_fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    done(name, host::fsync_fd(host_fd))
}

/// An owner or group id register: `-1` (as 32 bits) means "leave unchanged".
fn id_arg(x: u64) -> u32 {
    u32::try_from(x & 0xffff_ffff).unwrap_or(u32::MAX)
}

fn chown_common(args: SyscallArgs, name: &'static str, nofollow: bool) -> SyscallResult {
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(
        name,
        host::fchownat_path(dirfd, &rel, id_arg(args.x1), id_arg(args.x2), nofollow),
    )
}

/// `chown` — path `x0`, uid `x1`, gid `x2`.
pub(crate) fn handle_chown(args: SyscallArgs) -> SyscallResult {
    chown_common(args, "chown", false)
}

/// `lchown` — like `chown` without following a final symlink.
pub(crate) fn handle_lchown(args: SyscallArgs) -> SyscallResult {
    chown_common(args, "lchown", true)
}

/// `fchown` — fd `x0`, uid `x1`, gid `x2`.
pub(crate) fn handle_fchown(args: SyscallArgs) -> SyscallResult {
    let name = "fchown";
    let Some(fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    done(name, host::fchown_fd(fd, id_arg(args.x1), id_arg(args.x2)))
}

/// `fchownat` — dirfd `x0`, path `x1`, uid `x2`, gid `x3`, flag `x4`.
pub(crate) fn handle_fchownat(args: SyscallArgs) -> SyscallResult {
    let name = "fchownat";
    let flag = reg_as_i32(args.x4);
    if flag & !DARWIN_AT_SYMLINK_NOFOLLOW != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let (dirfd, rel) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(
        name,
        host::fchownat_path(
            dirfd,
            &rel,
            id_arg(args.x2),
            id_arg(args.x3),
            flag & DARWIN_AT_SYMLINK_NOFOLLOW != 0,
        ),
    )
}

fn timespec(sec: i64, nsec: i64) -> libc::timespec {
    let nsec = match nsec {
        DARWIN_UTIME_NOW => libc::UTIME_NOW,
        DARWIN_UTIME_OMIT => libc::UTIME_OMIT,
        other => other,
    };
    libc::timespec {
        tv_sec: sec,
        tv_nsec: nsec,
    }
}

/// Reads two guest `struct timespec` values; `0` means "now".
fn read_timespecs(va: u64) -> Result<host::HostTimes, i64> {
    if va == 0 {
        return Ok(None);
    }
    if !registry_check_range(va, 32, false) {
        return Err(EFAULT);
    }
    let rd = |off: u64| i64::from_ne_bytes(guest_read_u64(va.saturating_add(off)).to_ne_bytes());
    Ok(Some([timespec(rd(0), rd(8)), timespec(rd(16), rd(24))]))
}

/// Reads two guest `struct timeval` values (microseconds); `0` means "now".
fn read_timevals(va: u64) -> Result<host::HostTimes, i64> {
    if va == 0 {
        return Ok(None);
    }
    if !registry_check_range(va, 32, false) {
        return Err(EFAULT);
    }
    let rd = |off: u64| i64::from_ne_bytes(guest_read_u64(va.saturating_add(off)).to_ne_bytes());
    // `tv_usec` is a 32-bit field followed by padding.
    let usec = |off: u64| rd(off) & 0xffff_ffff;
    let conv = |sec: i64, us: i64| libc::timespec {
        tv_sec: sec,
        tv_nsec: us.saturating_mul(1000),
    };
    Ok(Some([conv(rd(0), usec(8)), conv(rd(16), usec(24))]))
}

/// `utimes` — path `x0`, timevals `x1`.
pub(crate) fn handle_utimes(args: SyscallArgs) -> SyscallResult {
    let name = "utimes";
    let times = match read_timevals(args.x1) {
        Ok(t) => t,
        Err(e) => return SyscallResult::err(name, e),
    };
    let (dirfd, rel) = match path_arg(name, args.x0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(name, host::utimensat_path(dirfd, &rel, &times, false))
}

/// `futimes` — fd `x0`, timevals `x1`.
pub(crate) fn handle_futimes(args: SyscallArgs) -> SyscallResult {
    let name = "futimes";
    let times = match read_timevals(args.x1) {
        Ok(t) => t,
        Err(e) => return SyscallResult::err(name, e),
    };
    let Some(fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    done(name, host::futimens_fd(fd, &times))
}

/// `utimensat` — dirfd `x0`, path `x1`, timespecs `x2`, flag `x3`.
pub(crate) fn handle_utimensat(args: SyscallArgs) -> SyscallResult {
    let name = "utimensat";
    let times = match read_timespecs(args.x2) {
        Ok(t) => t,
        Err(e) => return SyscallResult::err(name, e),
    };
    let (dirfd, rel) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let nofollow = reg_as_i32(args.x3) & DARWIN_AT_SYMLINK_NOFOLLOW != 0;
    done(name, host::utimensat_path(dirfd, &rel, &times, nofollow))
}

/// `futimens` — fd `x0`, timespecs `x1`.
pub(crate) fn handle_futimens(args: SyscallArgs) -> SyscallResult {
    let name = "futimens";
    let times = match read_timespecs(args.x1) {
        Ok(t) => t,
        Err(e) => return SyscallResult::err(name, e),
    };
    let Some(fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    done(name, host::futimens_fd(fd, &times))
}

/// Darwin `AT_SYMLINK_FOLLOW` / `AT_REMOVEDIR`.
const DARWIN_AT_SYMLINK_FOLLOW: i32 = 0x40;
const DARWIN_AT_REMOVEDIR: i32 = 0x80;

/// `unlinkat` — dirfd `x0`, path `x1`, flag `x2`.
pub(crate) fn handle_unlinkat(args: SyscallArgs) -> SyscallResult {
    let name = "unlinkat";
    let flag = reg_as_i32(args.x2);
    if flag & !DARWIN_AT_REMOVEDIR != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let (dirfd, rel) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let dir = flag & DARWIN_AT_REMOVEDIR != 0;
    match host::unlinkat(dirfd, &rel, dir) {
        Err(e) if e == libc::EISDIR => SyscallResult::err(name, DARWIN_EPERM),
        other => done(name, other),
    }
}

/// `linkat` — dirfd `x0`, path `x1`, dirfd `x2`, path `x3`, flag `x4`.
pub(crate) fn handle_linkat(args: SyscallArgs) -> SyscallResult {
    let name = "linkat";
    let flag = reg_as_i32(args.x4);
    if flag & !DARWIN_AT_SYMLINK_FOLLOW != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let (from_fd, from) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (to_fd, to) = match at_target(name, args.x2, args.x3) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(
        name,
        host::linkat(
            from_fd,
            &from,
            to_fd,
            &to,
            flag & DARWIN_AT_SYMLINK_FOLLOW != 0,
        ),
    )
}

/// `renameat` — dirfd `x0`, path `x1`, dirfd `x2`, path `x3`.
pub(crate) fn handle_renameat(args: SyscallArgs) -> SyscallResult {
    let name = "renameat";
    let (from_fd, from) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (to_fd, to) = match at_target(name, args.x2, args.x3) {
        Ok(v) => v,
        Err(r) => return r,
    };
    done(name, host::renameat(from_fd, &from, to_fd, &to))
}

/// `readlinkat` — dirfd `x0`, path `x1`, buf `x2`, count `x3`.
pub(crate) fn handle_readlinkat(args: SyscallArgs) -> SyscallResult {
    let name = "readlinkat";
    let count = usize::try_from(args.x3).unwrap_or(0);
    if count > 0 && !registry_check_range(args.x2, count, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let (dirfd, rel) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match host::readlinkat(dirfd, &rel, count) {
        Ok(bytes) => {
            if !bytes.is_empty() {
                guest_write(args.x2, &bytes);
            }
            SyscallResult::ok(name, u64::try_from(bytes.len()).unwrap_or(0))
        }
        Err(e) => host_err(name, e),
    }
}

/// `symlinkat` — target `x0`, dirfd `x1`, path `x2`.
pub(crate) fn handle_symlinkat(args: SyscallArgs) -> SyscallResult {
    let name = "symlinkat";
    if !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(target) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let (dirfd, link) = match at_target(name, args.x1, args.x2) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Ok(host_target) = bottle::translate_path_cwd_relative(&target) else {
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(c_target) = CString::new(host_target.as_os_str().as_encoded_bytes()) else {
        return SyscallResult::err(name, EFAULT);
    };
    done(name, host::symlinkat(&c_target, dirfd, &link))
}

/// `mkdirat` — dirfd `x0`, path `x1`, mode `x2`.
pub(crate) fn handle_mkdirat(args: SyscallArgs) -> SyscallResult {
    let name = "mkdirat";
    let (dirfd, rel) = match at_target(name, args.x0, args.x1) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mode = u32::try_from(args.x2 & 0o7777).unwrap_or(0o777);
    done(name, host::mkdirat_errno(dirfd, &rel, mode))
}
