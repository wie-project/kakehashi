//! C stdio / string surface (Darwin `write` + host helpers + pure memory ops).

use core::ffi::{c_char, c_int, c_void};

use crate::kh_core::errno;
use crate::kh_core::sys::{self, SYS_READV, SYS_WRITE, SYS_WRITEV};
use crate::kh_core::trace;

/// C `perror` → nlist `_perror` (write `strerror` to fd 2).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn perror(s: *const c_char) {
    let err = errno::get_errno();
    let msg = unsafe { crate::dylib::libsystem_c::string::strerror(err) };
    if !s.is_null() && unsafe { *s != 0 } {
        let _ = unsafe { write(2, s.cast(), strlen(s)) };
        let _ = unsafe { write(2, b": ".as_ptr().cast(), 2) };
    }
    if !msg.is_null() {
        let _ = unsafe { write(2, msg.cast(), strlen(msg)) };
    }
    let _ = unsafe { write(2, b"\n".as_ptr().cast(), 1) };
}

/// C `write` → nlist `_write`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, nbyte: usize) -> isize {
    trace::note_size(b"write", nbyte);
    if buf.is_null() && nbyte > 0 {
        errno::set_errno(14);
        return -1;
    }
    let fd_u = u64::from(fd.cast_unsigned());
    let ptr = ptr_to_u64(buf);
    let len = usize_to_u64(nbyte);
    // SAFETY: caller buffer; Darwin write via trap/host.
    let ret = unsafe { sys::syscall3(SYS_WRITE, fd_u, ptr, len) };
    if ret < 0 {
        errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(1));
        // POSIX `ssize_t` error: always -1 + errno (not -errno).
        return -1;
    }
    ret
}

/// C `writev` → nlist `_writev` (rust std / tokio TLS ClientHello).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn writev(fd: c_int, iov: *const c_void, iovcnt: c_int) -> isize {
    if iovcnt < 0 || (iov.is_null() && iovcnt > 0) {
        errno::set_errno(22);
        return -1;
    }
    let ret = unsafe {
        sys::syscall3(
            SYS_WRITEV,
            u64::from(fd.cast_unsigned()),
            ptr_to_u64(iov),
            u64::from(iovcnt.cast_unsigned()),
        )
    };
    if ret < 0 {
        errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(1));
        return -1;
    }
    ret
}

/// C `readv` → nlist `_readv`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn readv(fd: c_int, iov: *mut c_void, iovcnt: c_int) -> isize {
    if iovcnt < 0 || (iov.is_null() && iovcnt > 0) {
        errno::set_errno(22);
        return -1;
    }
    let ret = unsafe {
        sys::syscall3(
            SYS_READV,
            u64::from(fd.cast_unsigned()),
            ptr_to_u64(iov.cast()),
            u64::from(iovcnt.cast_unsigned()),
        )
    };
    if ret < 0 {
        errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(1));
        return -1;
    }
    ret
}

/// C `fmtcheck` → nlist `_fmtcheck` (BSD; Apple `printf` builtin / err(3)).
///
/// Public contract: return `fmt_suspect` when it is a usable format string,
/// otherwise `fmt_default`. Soft: non-null suspect is accepted (no format walk).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fmtcheck(
    fmt_suspect: *const c_char,
    fmt_default: *const c_char,
) -> *const c_char {
    if fmt_suspect.is_null() {
        fmt_default
    } else {
        fmt_suspect
    }
}

// Variadic *printf lives in `printf_fmt.c` (stable Rust has no c_variadic):
// `printf`, `fprintf`, `vprintf`, `vfprintf`, `snprintf`, …

/// Darwin MH_EXECUTE `__PAGEZERO` is 4 GiB — low canonical addresses are never
/// valid guest data. MH_DYLIB freestanding images use low preferred VAs but are
/// always **slid** at load, so live pointers are `preferred + slide` (>> 32-bit).
pub(crate) const PAGEZERO_END: usize = 0x1_0000_0000;

/// True when `p` is outside the unmapped low 4 GiB (Darwin PAGEZERO).
#[inline]
pub(crate) fn ptr_usable(p: *const c_void) -> bool {
    p.addr() >= PAGEZERO_END
}

/// C `strlen` → nlist `_strlen`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    // Reject PAGEZERO / null — unrebased pointers SEGV here otherwise (G4).
    if s.is_null() || s.addr() < PAGEZERO_END {
        return 0;
    }
    let mut n = 0_usize;
    // SAFETY: walk until NUL.
    unsafe {
        loop {
            let b = s.add(n).read();
            if b == 0 {
                break;
            }
            n = n.saturating_add(1);
            if n > (1 << 20) {
                break;
            }
        }
    }
    n
}

/// C `memcpy` → nlist `_memcpy`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    if n > 0 && ptr_usable(dst) && ptr_usable(src) {
        // SAFETY: non-overlapping regions; manual loop (no host memcpy).
        unsafe {
            byte_copy_forward(dst.cast(), src.cast(), n);
        }
    }
    dst
}

/// C `memmove` → nlist `_memmove`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    if n > 0 && ptr_usable(dst) && ptr_usable(src) {
        // SAFETY: may overlap.
        unsafe {
            let d = dst.cast::<u8>();
            let s = src.cast::<u8>();
            if d.addr() <= s.addr() {
                byte_copy_forward(d, s, n);
            } else {
                byte_copy_backward(d, s, n);
            }
        }
    }
    dst
}

/// C `memset` → nlist `_memset`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut c_void, c: c_int, n: usize) -> *mut c_void {
    if n > 0 && ptr_usable(dst) {
        let byte = u8::try_from(c.cast_unsigned() & 0xff).unwrap_or(0);
        // SAFETY: valid for n bytes.
        unsafe {
            byte_set(dst.cast(), byte, n);
        }
    }
    dst
}

/// `bzero` → nlist `_bzero`.
///
/// Must not be implemented as `memset(dst, 0, n)` or a plain zeroing loop:
/// freestanding LLVM rewrites those to a call to `bzero` itself, which became
/// `b _bzero` (infinite loop) and hung `7zz a` inside `VariantCopy`.
/// Volatile stores prevent that recognition.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bzero(dst: *mut c_void, n: usize) {
    if dst.is_null() || n == 0 {
        return;
    }
    let p = dst.cast::<u8>();
    let mut i = 0_usize;
    while i < n {
        // SAFETY: `i < n` bytes at `dst`.
        unsafe {
            core::ptr::write_volatile(p.add(i), 0);
        }
        i = i.saturating_add(1);
    }
}

#[inline]
unsafe fn byte_copy_forward(dst: *mut u8, src: *const u8, n: usize) {
    let mut i = 0_usize;
    while i < n {
        // SAFETY: i < n.
        unsafe {
            dst.add(i).write(src.add(i).read());
        }
        i = i.saturating_add(1);
    }
}

#[inline]
unsafe fn byte_copy_backward(dst: *mut u8, src: *const u8, n: usize) {
    let mut i = n;
    while i > 0 {
        i = i.saturating_sub(1);
        // SAFETY: i < n.
        unsafe {
            dst.add(i).write(src.add(i).read());
        }
    }
}

#[inline]
unsafe fn byte_set(dst: *mut u8, byte: u8, n: usize) {
    let mut i = 0_usize;
    while i < n {
        // SAFETY: i < n.
        unsafe {
            dst.add(i).write(byte);
        }
        i = i.saturating_add(1);
    }
}

#[inline]
fn ptr_to_u64(p: *const c_void) -> u64 {
    u64::try_from(p.addr()).unwrap_or(0)
}

/// C `puts` → nlist `_puts` (writes through the buffered `stdout`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn puts(s: *const c_char) -> c_int {
    unsafe { super::stdio_buf::puts_impl(s) }
}

/// FILE layer lives in `stdio_buf`.
pub(crate) use super::stdio_buf::{fdopen, fgetc, fputc, ungetc};

#[inline]
fn usize_to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(0)
}
