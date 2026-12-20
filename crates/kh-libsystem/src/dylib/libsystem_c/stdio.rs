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

#[derive(Clone, Copy, PartialEq, Eq)]
enum FmtLength {
    None,
    Hh,
    H,
    L,
    Ll,
    J,
    T,
    Z,
    CapL,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FmtConv {
    Int,
    Long,
    LongLong,
    IntMax,
    PtrDiff,
    Size,
    WInt,
    String,
    WString,
    Double,
    LongDouble,
    CharPtr,
    ShortPtr,
    IntPtr,
    LongPtr,
    LongLongPtr,
    IntMaxPtr,
    PtrDiffPtr,
    SizePtr,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FmtSpec {
    width_star: bool,
    prec_star: bool,
    conv: FmtConv,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FmtNext {
    End,
    Invalid,
    Spec(FmtSpec),
}

fn next_fmt_spec(mut s: &[u8]) -> (FmtNext, &[u8]) {
    loop {
        let Some((&b, rest)) = s.split_first() else {
            return (FmtNext::End, s);
        };
        s = rest;
        if b != b'%' {
            continue;
        }
        // Literal `%%` consumes no arguments and must immediately follow `%`.
        if let Some((&b'%', after_pct)) = s.split_first() {
            s = after_pct;
            continue;
        }
        // Flags: `#`, `0`, `-`, ` `, `+`, `'`
        while let Some((&f, rest_f)) = s.split_first() {
            if matches!(f, b'#' | b'0' | b'-' | b' ' | b'+' | b'\'') {
                s = rest_f;
            } else {
                break;
            }
        }
        // Width: `*` or ASCII digits
        let mut width_star = false;
        if let Some((&b'*', rest_w)) = s.split_first() {
            width_star = true;
            s = rest_w;
        } else {
            while let Some((&d, rest_d)) = s.split_first() {
                if d.is_ascii_digit() {
                    s = rest_d;
                } else {
                    break;
                }
            }
        }
        // Precision: `.` followed by `*` or zero or more ASCII digits
        let mut prec_star = false;
        if let Some((&b'.', rest_dot)) = s.split_first() {
            s = rest_dot;
            if let Some((&b'*', rest_p)) = s.split_first() {
                prec_star = true;
                s = rest_p;
            } else {
                while let Some((&d, rest_d)) = s.split_first() {
                    if d.is_ascii_digit() {
                        s = rest_d;
                    } else {
                        break;
                    }
                }
            }
        }
        // Length modifier
        let length = match s.split_first() {
            Some((&b'h', rest_h)) => {
                if let Some((&b'h', rest_hh)) = rest_h.split_first() {
                    s = rest_hh;
                    FmtLength::Hh
                } else {
                    s = rest_h;
                    FmtLength::H
                }
            }
            Some((&b'l', rest_l)) => {
                if let Some((&b'l', rest_ll)) = rest_l.split_first() {
                    s = rest_ll;
                    FmtLength::Ll
                } else {
                    s = rest_l;
                    FmtLength::L
                }
            }
            Some((&b'q', rest_q)) => {
                s = rest_q;
                FmtLength::Ll
            }
            Some((&b'j', rest_j)) => {
                s = rest_j;
                FmtLength::J
            }
            Some((&b't', rest_t)) => {
                s = rest_t;
                FmtLength::T
            }
            Some((&b'z', rest_z)) => {
                s = rest_z;
                FmtLength::Z
            }
            Some((&b'L', rest_cl)) => {
                s = rest_cl;
                FmtLength::CapL
            }
            _ => FmtLength::None,
        };
        // Conversion specifier
        let Some((&spec, rest_spec)) = s.split_first() else {
            return (FmtNext::Invalid, s);
        };
        s = rest_spec;
        let conv = match spec {
            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' => match length {
                FmtLength::None | FmtLength::Hh | FmtLength::H => FmtConv::Int,
                FmtLength::L => FmtConv::Long,
                FmtLength::Ll => FmtConv::LongLong,
                FmtLength::J => FmtConv::IntMax,
                FmtLength::T => FmtConv::PtrDiff,
                FmtLength::Z => FmtConv::Size,
                FmtLength::CapL => return (FmtNext::Invalid, s),
            },
            // Legacy BSD long aliases and `%p` (on LP64 Darwin, pointers match `long`).
            b'D' | b'O' | b'U' | b'p' => match length {
                FmtLength::None => FmtConv::Long,
                _ => return (FmtNext::Invalid, s),
            },
            b'c' => match length {
                FmtLength::None => FmtConv::Int,
                FmtLength::L => FmtConv::WInt,
                _ => return (FmtNext::Invalid, s),
            },
            b'C' => match length {
                FmtLength::None => FmtConv::WInt,
                _ => return (FmtNext::Invalid, s),
            },
            b's' => match length {
                FmtLength::None => FmtConv::String,
                FmtLength::L => FmtConv::WString,
                _ => return (FmtNext::Invalid, s),
            },
            b'S' => match length {
                FmtLength::None => FmtConv::WString,
                _ => return (FmtNext::Invalid, s),
            },
            b'a' | b'A' | b'e' | b'E' | b'f' | b'F' | b'g' | b'G' => match length {
                FmtLength::None | FmtLength::L => FmtConv::Double,
                FmtLength::CapL => FmtConv::LongDouble,
                _ => return (FmtNext::Invalid, s),
            },
            b'n' => match length {
                FmtLength::None => FmtConv::IntPtr,
                FmtLength::Hh => FmtConv::CharPtr,
                FmtLength::H => FmtConv::ShortPtr,
                FmtLength::L => FmtConv::LongPtr,
                FmtLength::Ll => FmtConv::LongLongPtr,
                FmtLength::J => FmtConv::IntMaxPtr,
                FmtLength::T => FmtConv::PtrDiffPtr,
                FmtLength::Z => FmtConv::SizePtr,
                FmtLength::CapL => return (FmtNext::Invalid, s),
            },
            _ => return (FmtNext::Invalid, s),
        };
        return (
            FmtNext::Spec(FmtSpec {
                width_star,
                prec_star,
                conv,
            }),
            s,
        );
    }
}

fn fmtcheck_compatible(mut suspect: &[u8], mut default: &[u8]) -> bool {
    loop {
        let (s_next, s_rest) = next_fmt_spec(suspect);
        suspect = s_rest;
        match s_next {
            FmtNext::End => return true,
            FmtNext::Invalid => return false,
            FmtNext::Spec(s_spec) => {
                let (d_next, d_rest) = next_fmt_spec(default);
                default = d_rest;
                match d_next {
                    FmtNext::Spec(d_spec) if s_spec == d_spec => {}
                    FmtNext::End | FmtNext::Invalid | FmtNext::Spec(_) => return false,
                }
            }
        }
    }
}

/// C `fmtcheck` → nlist `_fmtcheck` (BSD; `fmtcheck(3)`).
///
/// Scans `fmt_suspect` and `fmt_default` to verify that `fmt_suspect` is a
/// valid `printf(3)` format string whose conversions consume a compatible
/// prefix of `fmt_default`'s argument types. Returns `fmt_suspect` when
/// compatible, otherwise `fmt_default`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fmtcheck(
    fmt_suspect: *const c_char,
    fmt_default: *const c_char,
) -> *const c_char {
    if fmt_suspect.is_null() || fmt_default.is_null() {
        return fmt_default;
    }
    let suspect_len = unsafe { strlen(fmt_suspect) };
    let default_len = unsafe { strlen(fmt_default) };
    let suspect = unsafe { core::slice::from_raw_parts(fmt_suspect.cast::<u8>(), suspect_len) };
    let default = unsafe { core::slice::from_raw_parts(fmt_default.cast::<u8>(), default_len) };
    if fmtcheck_compatible(suspect, default) {
        fmt_suspect
    } else {
        fmt_default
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
pub(crate) use super::stdio_buf::{fdopen, fgetc, ungetc};

#[inline]
fn usize_to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(0)
}
