//! File metadata and path-access syscalls: `stat` family, `access`/`faccessat`,
//! `statfs` family, `getfsstat` and `mkfifo`.
//!
//! Every host failure keeps its own `errno` (translated to the Darwin value)
//! instead of collapsing to `ENOENT`.

use std::ffi::CString;
use std::os::fd::RawFd;

use crate::bottle::{self, translate_path};
use crate::host;
use crate::mem::registry_check_range;

use super::common::{
    EBADF, EFAULT, EINVAL, ENOENT, SyscallArgs, SyscallResult, guest_write, reg_as_i32,
};
use super::fd::guest_to_host_fd;

/// Darwin `struct stat64` size.
const STAT64_SIZE: usize = 144;
/// Darwin `struct statfs` size.
const STATFS_SIZE: usize = 2168;
/// Darwin `PATH_MAX`; longer paths fail with `ENAMETOOLONG`.
const DARWIN_PATH_MAX: usize = 1024;
const ENAMETOOLONG: i64 = 63;
/// Darwin `AT_FDCWD`.
pub(super) const DARWIN_AT_FDCWD: i32 = -2;
/// Darwin `AT_EACCESS`.
const DARWIN_AT_EACCESS: i32 = 0x0010;
/// Darwin `AT_SYMLINK_NOFOLLOW`.
pub(super) const DARWIN_AT_SYMLINK_NOFOLLOW: i32 = 0x0020;

pub(super) fn host_err(name: &'static str, errno: i32) -> SyscallResult {
    SyscallResult::err(name, crate::errno::host_to_darwin(errno))
}

/// Resolves a guest path to a host directory descriptor and relative path.
pub(super) fn resolve(path: &str) -> Result<(RawFd, CString), i64> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() >= DARWIN_PATH_MAX {
        return Err(ENAMETOOLONG);
    }
    if let Some((dirfd, rel)) = bottle::bottle_openat_rel(path) {
        return CString::new(rel).map(|c| (dirfd, c)).map_err(|_| EFAULT);
    }
    // Relative paths follow the host working directory.
    if !path.starts_with('/') {
        return CString::new(path)
            .map(|c| (libc::AT_FDCWD, c))
            .map_err(|_| EFAULT);
    }
    let host = translate_path(path).map_err(|_| ENOENT)?;
    let bytes = host.as_os_str().as_encoded_bytes().to_vec();
    CString::new(bytes)
        .map(|c| (libc::AT_FDCWD, c))
        .map_err(|_| EFAULT)
}

/// Resolves the `(dirfd, path)` pair of an `*at` call: `AT_FDCWD` and absolute
/// paths go through the bottle mapping, everything else is relative to a guest
/// directory descriptor.
pub(super) fn at_target(
    name: &'static str,
    dirfd_reg: u64,
    path_va: u64,
) -> Result<(RawFd, CString), SyscallResult> {
    if !registry_check_range(path_va, 1, false) {
        return Err(SyscallResult::err(name, EFAULT));
    }
    let Some(path) = bottle::read_c_string(path_va, 4096) else {
        return Err(SyscallResult::err(name, EFAULT));
    };
    if reg_as_i32(dirfd_reg) == DARWIN_AT_FDCWD || path.starts_with('/') {
        return resolve(&path).map_err(|e| SyscallResult::err(name, e));
    }
    if path.is_empty() {
        return Err(SyscallResult::err(name, ENOENT));
    }
    let Some(host_dir) = guest_to_host_fd(dirfd_reg) else {
        return Err(SyscallResult::err(name, EBADF));
    };
    CString::new(path)
        .map(|c| (host_dir, c))
        .map_err(|_| SyscallResult::err(name, EFAULT))
}

/// Reads the guest path at `va`, resolves it and runs `op`, retrying once with
/// the `ld` path repair when the first attempt reports `ENOENT`.
fn with_path<T>(
    name: &'static str,
    va: u64,
    mut op: impl FnMut(RawFd, &CString) -> Result<T, i32>,
) -> Result<T, SyscallResult> {
    if !registry_check_range(va, 1, false) {
        return Err(SyscallResult::err(name, EFAULT));
    }
    let Some(path) = bottle::read_c_string(va, 4096) else {
        return Err(SyscallResult::err(name, EFAULT));
    };
    let attempt = |p: &str, op: &mut dyn FnMut(RawFd, &CString) -> Result<T, i32>| {
        let (dirfd, rel) = resolve(p).map_err(|e| SyscallResult::err(name, e))?;
        op(dirfd, &rel).map_err(|e| host_err(name, e))
    };
    match attempt(&path, &mut op) {
        Err(r) if r.error && r.retval == Some(u64::try_from(ENOENT).unwrap_or(2)) => {
            if let Some(fixed) = bottle::repair_ld_guest_path(&path)
                && let Ok(v) = attempt(&fixed, &mut op)
            {
                tracing::debug!(guest = %path, fixed = %fixed, op = name, "ok (ld path repair)");
                return Ok(v);
            }
            Err(r)
        }
        other => other,
    }
}

/// Darwin `dev_t` for a Linux major/minor pair.
fn darwin_dev(major: u32, minor: u32) -> i32 {
    let v = (major & 0xff) << 24 | (minor & 0x00ff_ffff);
    i32::from_ne_bytes(v.to_ne_bytes())
}

/// Darwin `rdev` for a Linux device number: well-known character devices keep
/// the numbers macOS uses, everything else is repacked.
fn darwin_rdev(major: u32, minor: u32) -> i32 {
    let (m, n) = match (major, minor) {
        (1, 3) => (3, 2),  // /dev/null
        (1, 5) => (3, 3),  // /dev/zero
        (5, 0) => (2, 0),  // /dev/tty
        (1, 8) => (17, 0), // /dev/random
        (1, 9) => (17, 1), // /dev/urandom
        other => other,
    };
    darwin_dev(m, n)
}

fn put(buf: &mut [u8], off: usize, bytes: &[u8]) {
    if let Some(slot) = buf.get_mut(off..off.saturating_add(bytes.len())) {
        slot.copy_from_slice(bytes);
    }
}

fn put_ts(buf: &mut [u8], off: usize, ts: (i64, i64)) {
    put(buf, off, &ts.0.to_le_bytes());
    put(buf, off.saturating_add(8), &ts.1.to_le_bytes());
}

/// Writes a Darwin `struct stat64` into guest memory.
fn write_stat64(addr: u64, st: &host::HostStat) {
    let mut raw = [0_u8; STAT64_SIZE];
    put(&mut raw, 0, &darwin_dev(st.dev.0, st.dev.1).to_le_bytes());
    put(
        &mut raw,
        4,
        &u16::try_from(st.mode & 0xffff).unwrap_or(0).to_le_bytes(),
    );
    put(
        &mut raw,
        6,
        &u16::try_from(st.nlink).unwrap_or(u16::MAX).to_le_bytes(),
    );
    put(&mut raw, 8, &st.ino.to_le_bytes());
    put(&mut raw, 16, &st.uid.to_le_bytes());
    put(&mut raw, 20, &st.gid.to_le_bytes());
    put(
        &mut raw,
        24,
        &darwin_rdev(st.rdev.0, st.rdev.1).to_le_bytes(),
    );
    put_ts(&mut raw, 32, st.atime);
    put_ts(&mut raw, 48, st.mtime);
    put_ts(&mut raw, 64, st.ctime);
    put_ts(&mut raw, 80, st.btime.unwrap_or(st.mtime));
    put(
        &mut raw,
        96,
        &i64::try_from(st.size).unwrap_or(i64::MAX).to_le_bytes(),
    );
    put(
        &mut raw,
        104,
        &i64::try_from(st.blocks).unwrap_or(i64::MAX).to_le_bytes(),
    );
    put(
        &mut raw,
        112,
        &i32::try_from(st.blksize).unwrap_or(4096).to_le_bytes(),
    );
    guest_write(addr, &raw);
}

fn stat_path(args: SyscallArgs, name: &'static str, nofollow: bool) -> SyscallResult {
    if !registry_check_range(args.x1, STAT64_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    match with_path(name, args.x0, |dirfd, rel| {
        host::stat_at(dirfd, rel, nofollow, false)
    }) {
        Ok(st) => {
            write_stat64(args.x1, &st);
            SyscallResult::ok(name, 0)
        }
        Err(r) => r,
    }
}

/// `stat` / `stat64` — path `x0`, buffer `x1`.
pub(crate) fn handle_stat(args: SyscallArgs) -> SyscallResult {
    stat_path(args, "stat", false)
}

/// `lstat` / `lstat64` — path `x0`, buffer `x1`.
pub(crate) fn handle_lstat(args: SyscallArgs) -> SyscallResult {
    stat_path(args, "lstat", true)
}

/// `fstat` / `fstat64` — fd `x0`, buffer `x1`.
pub(crate) fn handle_fstat(args: SyscallArgs) -> SyscallResult {
    let name = "fstat";
    let Some(fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    if !registry_check_range(args.x1, STAT64_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    match host::stat_at(fd, c"", false, true) {
        Ok(st) => {
            write_stat64(args.x1, &st);
            SyscallResult::ok(name, 0)
        }
        Err(e) => host_err(name, e),
    }
}

/// `fstatat` — dirfd `x0`, path `x1`, buf `x2`, flag `x3`.
pub(crate) fn handle_fstatat(args: SyscallArgs) -> SyscallResult {
    let name = "fstatat";
    let dirfd = reg_as_i32(args.x0);
    let flag = reg_as_i32(args.x3);
    if !registry_check_range(args.x1, 1, false) || !registry_check_range(args.x2, STAT64_SIZE, true)
    {
        return SyscallResult::err(name, EFAULT);
    }
    if flag & !DARWIN_AT_SYMLINK_NOFOLLOW != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let nofollow = flag & DARWIN_AT_SYMLINK_NOFOLLOW != 0;
    let Some(path) = bottle::read_c_string(args.x1, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let result = if dirfd == DARWIN_AT_FDCWD || path.starts_with('/') {
        with_path(name, args.x1, |d, rel| {
            host::stat_at(d, rel, nofollow, false)
        })
    } else {
        let Some(host_dir) = guest_to_host_fd(args.x0) else {
            return SyscallResult::err(name, EBADF);
        };
        let Ok(rel) = CString::new(path) else {
            return SyscallResult::err(name, EFAULT);
        };
        host::stat_at(host_dir, &rel, nofollow, false).map_err(|e| host_err(name, e))
    };
    match result {
        Ok(st) => {
            write_stat64(args.x2, &st);
            SyscallResult::ok(name, 0)
        }
        Err(r) => r,
    }
}

fn access_mode(mode: u64) -> i32 {
    reg_as_i32(mode) & 7
}

/// `access` — path `x0`, mode `x1`.
pub(crate) fn handle_access(args: SyscallArgs) -> SyscallResult {
    let name = "access";
    let mode = access_mode(args.x1);
    match with_path(name, args.x0, |d, rel| {
        host::faccessat_mode(d, rel, mode, 0)
    }) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(r) => r,
    }
}

/// `faccessat` — dirfd `x0`, path `x1`, mode `x2`, flag `x3`.
pub(crate) fn handle_faccessat(args: SyscallArgs) -> SyscallResult {
    let name = "faccessat";
    let dirfd = reg_as_i32(args.x0);
    let flag = reg_as_i32(args.x3);
    if flag & !(DARWIN_AT_EACCESS | DARWIN_AT_SYMLINK_NOFOLLOW) != 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let mut flags = 0;
    if flag & DARWIN_AT_EACCESS != 0 {
        flags |= libc::AT_EACCESS;
    }
    if flag & DARWIN_AT_SYMLINK_NOFOLLOW != 0 {
        flags |= libc::AT_SYMLINK_NOFOLLOW;
    }
    let mode = access_mode(args.x2);
    if !registry_check_range(args.x1, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x1, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let result = if dirfd == DARWIN_AT_FDCWD || path.starts_with('/') {
        with_path(name, args.x1, |d, rel| {
            host::faccessat_mode(d, rel, mode, flags)
        })
    } else {
        let Some(host_dir) = guest_to_host_fd(args.x0) else {
            return SyscallResult::err(name, EBADF);
        };
        let Ok(rel) = CString::new(path) else {
            return SyscallResult::err(name, EFAULT);
        };
        host::faccessat_mode(host_dir, &rel, mode, flags).map_err(|e| host_err(name, e))
    };
    match result {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(r) => r,
    }
}

/// `mkfifo` — path `x0`, mode `x1`.
pub(crate) fn handle_mkfifo(args: SyscallArgs) -> SyscallResult {
    let name = "mkfifo";
    let mode = u32::try_from(args.x1 & 0o7777).unwrap_or(0o666);
    match with_path(name, args.x0, |d, rel| host::mkfifoat(d, rel, mode)) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(r) => r,
    }
}

/// Darwin file system type name for a Linux `f_type` magic.
fn fs_type_name(magic: i64) -> &'static str {
    match magic {
        0xEF53 => "ext4",
        0x0102_1994 => "tmpfs",
        0x794c_7630 => "overlay",
        0x9123_683E => "btrfs",
        0x5846_5342 => "xfs",
        0x9fa0 => "proc",
        0x6969 => "nfs",
        0x6573_5546 => "fuse",
        0x0102_1997 => "9p",
        _ => "unknown",
    }
}

/// Writes a Darwin `struct statfs`; the guest sees a single mount, `/`.
fn write_statfs(addr: u64, st: &host::HostFsStat) {
    let mut raw = vec![0_u8; STATFS_SIZE];
    let bsize = if st.bsize == 0 { st.iosize } else { st.bsize };
    put(
        &mut raw,
        0,
        &u32::try_from(bsize).unwrap_or(4096).to_le_bytes(),
    );
    put(
        &mut raw,
        4,
        &i32::try_from(st.iosize.max(bsize))
            .unwrap_or(4096)
            .to_le_bytes(),
    );
    put(&mut raw, 8, &st.blocks.to_le_bytes());
    put(&mut raw, 16, &st.bfree.to_le_bytes());
    put(&mut raw, 24, &st.bavail.to_le_bytes());
    put(&mut raw, 32, &st.files.to_le_bytes());
    put(&mut raw, 40, &st.ffree.to_le_bytes());
    put(
        &mut raw,
        48,
        &i32::try_from(st.magic & 0x7fff_ffff)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    // Mount flags: RDONLY(1) NOEXEC(4) NOSUID(8) NODEV(0x10), plus LOCAL(0x1000).
    let mut flags = 0x1000_u32;
    for (host_bit, darwin_bit) in [(1_u64, 1_u32), (8, 4), (2, 8), (4, 0x10)] {
        if st.flags & host_bit != 0 {
            flags |= darwin_bit;
        }
    }
    put(&mut raw, 64, &flags.to_le_bytes());
    let name = fs_type_name(st.magic);
    put(&mut raw, 72, name.as_bytes());
    put(&mut raw, 88, b"/");
    put(&mut raw, 1112, name.as_bytes());
    guest_write(addr, &raw);
}

/// `statfs64` — path `x0`, buffer `x1`.
pub(crate) fn handle_statfs(args: SyscallArgs) -> SyscallResult {
    let name = "statfs";
    if !registry_check_range(args.x1, STATFS_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    match with_path(name, args.x0, |d, rel| host::statfs_at(d, rel)) {
        Ok(st) => {
            write_statfs(args.x1, &st);
            SyscallResult::ok(name, 0)
        }
        Err(r) => r,
    }
}

/// `fstatfs64` — fd `x0`, buffer `x1`.
pub(crate) fn handle_fstatfs(args: SyscallArgs) -> SyscallResult {
    let name = "fstatfs";
    let Some(fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    if !registry_check_range(args.x1, STATFS_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    match host::fstatfs_fd(fd) {
        Ok(st) => {
            write_statfs(args.x1, &st);
            SyscallResult::ok(name, 0)
        }
        Err(e) => host_err(name, e),
    }
}

/// `getfsstat64` — buffer `x0`, size in bytes `x1`, flags `x2`. One mount: `/`.
pub(crate) fn handle_getfsstat(args: SyscallArgs) -> SyscallResult {
    let name = "getfsstat";
    if args.x0 == 0 {
        return SyscallResult::ok(name, 1);
    }
    let room = reg_as_i32(args.x1);
    if usize::try_from(room).unwrap_or(0) < STATFS_SIZE {
        return SyscallResult::ok(name, 0);
    }
    if !registry_check_range(args.x0, STATFS_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let root = CString::from(c"/");
    match host::statfs_at(libc::AT_FDCWD, &root) {
        Ok(st) => {
            write_statfs(args.x0, &st);
            SyscallResult::ok(name, 1)
        }
        Err(e) => host_err(name, e),
    }
}

/// `chmod` — path `x0`, mode `x1`.
pub(crate) fn handle_chmod(args: SyscallArgs) -> SyscallResult {
    let name = "chmod";
    let mode = u32::try_from(args.x1 & 0o7777).unwrap_or(0);
    match with_path(name, args.x0, |d, rel| host::fchmodat_path(d, rel, mode)) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(r) => r,
    }
}
