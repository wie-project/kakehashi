//! File system statistics and creation helpers: `statfs`, `fstatfs`,
//! `getfsstat`, `statvfs`, `fstatvfs`, `faccessat`, `mkfifo`.

use core::ffi::{c_char, c_int, c_void};

use crate::kh_core::errno;
use crate::kh_core::sys;

const SYS_MKFIFO: u32 = 132;
const SYS_FACCESSAT: u32 = 466;
const SYS_STATFS64: u32 = 345;
const SYS_FSTATFS64: u32 = 346;
const SYS_GETFSSTAT64: u32 = 347;
const EFAULT: i32 = 14;

/// Size of the Darwin `struct statfs`.
const STATFS_SIZE: usize = 2168;

fn ptr_u64(p: *const c_void) -> u64 {
    u64::try_from(p.addr()).unwrap_or(0)
}

fn finish(ret: isize) -> c_int {
    if ret < 0 {
        errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(1));
        -1
    } else {
        c_int::try_from(ret).unwrap_or(c_int::MAX)
    }
}

/// C `mkfifo` → nlist `_mkfifo`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn mkfifo(path: *const c_char, mode: u32) -> c_int {
    if path.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: raw syscall with a guest path pointer.
    finish(unsafe { sys::syscall2(SYS_MKFIFO, ptr_u64(path.cast()), u64::from(mode)) })
}

/// C `faccessat` → nlist `_faccessat`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn faccessat(
    fd: c_int,
    path: *const c_char,
    mode: c_int,
    flag: c_int,
) -> c_int {
    if path.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: raw syscall with a guest path pointer.
    finish(unsafe {
        sys::syscall4(
            SYS_FACCESSAT,
            u64::from(fd.cast_unsigned()),
            ptr_u64(path.cast()),
            u64::from(mode.cast_unsigned()),
            u64::from(flag.cast_unsigned()),
        )
    })
}

/// C `statfs` → nlist `_statfs` (the 64-bit-inode layout).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn statfs(path: *const c_char, buf: *mut c_void) -> c_int {
    if path.is_null() || buf.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: raw syscall; `buf` is a `struct statfs`.
    finish(unsafe { sys::syscall2(SYS_STATFS64, ptr_u64(path.cast()), ptr_u64(buf)) })
}

/// C `fstatfs` → nlist `_fstatfs`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fstatfs(fd: c_int, buf: *mut c_void) -> c_int {
    if buf.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: raw syscall; `buf` is a `struct statfs`.
    finish(unsafe { sys::syscall2(SYS_FSTATFS64, u64::from(fd.cast_unsigned()), ptr_u64(buf)) })
}

/// C `getfsstat` → nlist `_getfsstat`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getfsstat(buf: *mut c_void, bufsize: c_int, flags: c_int) -> c_int {
    // SAFETY: raw syscall; `buf` holds `bufsize` bytes of `struct statfs`.
    finish(unsafe {
        sys::syscall3(
            SYS_GETFSSTAT64,
            ptr_u64(buf),
            u64::from(bufsize.cast_unsigned()),
            u64::from(flags.cast_unsigned()),
        )
    })
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    if let Some(s) = b.get_mut(off..off.saturating_add(4)) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn put_u64(b: &mut [u8], off: usize, v: u64) {
    if let Some(s) = b.get_mut(off..off.saturating_add(8)) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn get_u64(b: &[u8], off: usize) -> u64 {
    b.get(off..off.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_le_bytes)
}

fn get_u32(b: &[u8], off: usize) -> u32 {
    b.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes)
}

/// Fills the 64-byte Darwin `struct statvfs` from a `struct statfs`.
unsafe fn fill_statvfs(out: *mut c_void, fs: &[u8; STATFS_SIZE]) {
    let clamp = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    let mut v = [0_u8; 64];
    put_u64(&mut v, 0, u64::from(get_u32(fs, 4))); // f_bsize = preferred I/O size
    put_u64(&mut v, 8, u64::from(get_u32(fs, 0))); // f_frsize = fundamental block size
    put_u32(&mut v, 16, clamp(get_u64(fs, 8)));
    put_u32(&mut v, 20, clamp(get_u64(fs, 16)));
    put_u32(&mut v, 24, clamp(get_u64(fs, 24)));
    put_u32(&mut v, 28, clamp(get_u64(fs, 32)));
    put_u32(&mut v, 32, clamp(get_u64(fs, 40)));
    put_u32(&mut v, 36, clamp(get_u64(fs, 40))); // f_favail = f_ffree
    put_u64(&mut v, 40, u64::from(get_u32(fs, 48)));
    let flags = get_u32(fs, 64);
    let mut flag = 0_u64;
    if flags & 1 != 0 {
        flag |= 1; // ST_RDONLY
    }
    if flags & 8 != 0 {
        flag |= 2; // ST_NOSUID
    }
    put_u64(&mut v, 48, flag);
    put_u64(&mut v, 56, 255); // f_namemax
    // SAFETY: `out` is a `struct statvfs` (64 bytes).
    unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), out.cast::<u8>(), v.len()) };
}

/// C `statvfs` → nlist `_statvfs` (built on `statfs`).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn statvfs(path: *const c_char, buf: *mut c_void) -> c_int {
    if buf.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let mut fs = [0_u8; STATFS_SIZE];
    // SAFETY: `fs` is a full `struct statfs`.
    let r = unsafe { statfs(path, fs.as_mut_ptr().cast()) };
    if r == 0 {
        // SAFETY: `buf` is a `struct statvfs`.
        unsafe { fill_statvfs(buf, &fs) };
    }
    r
}

/// C `fstatvfs` → nlist `_fstatvfs`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fstatvfs(fd: c_int, buf: *mut c_void) -> c_int {
    if buf.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let mut fs = [0_u8; STATFS_SIZE];
    // SAFETY: `fs` is a full `struct statfs`.
    let r = unsafe { fstatfs(fd, fs.as_mut_ptr().cast()) };
    if r == 0 {
        // SAFETY: `buf` is a `struct statvfs`.
        unsafe { fill_statvfs(buf, &fs) };
    }
    r
}

const ENOTSUP: i32 = 45;

/// C `getattrlist` → nlist `_getattrlist`: attribute lists are not implemented.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getattrlist(
    _path: *const c_char,
    _attr_list: *mut c_void,
    _attr_buf: *mut c_void,
    _size: usize,
    _options: u32,
) -> c_int {
    errno::set_errno(ENOTSUP);
    -1
}
