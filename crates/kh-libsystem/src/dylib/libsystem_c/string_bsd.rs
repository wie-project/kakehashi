//! BSD/Darwin string and memory primitives that sit beside the C core:
//! bounded concatenation and copies, reentrant tokenizing, case-insensitive
//! and bounded searches, bit scans and the pattern fills.

use core::ffi::{c_char, c_int, c_long, c_longlong, c_void};

/// Length of a NUL-terminated string.
///
/// # Safety
/// `s` must point to a NUL-terminated string.
unsafe fn len_of(s: *const c_char) -> usize {
    let mut n = 0_usize;
    // SAFETY: caller guarantees termination.
    unsafe {
        while s.add(n).read() != 0 {
            n = n.wrapping_add(1);
        }
    }
    n
}

fn lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// C `strncat` → nlist `_strncat`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strncat(
    dst: *mut c_char,
    src: *const c_char,
    n: usize,
) -> *mut c_char {
    // SAFETY: `dst` holds a string with room for up to `n` more bytes and a NUL.
    unsafe {
        let mut at = len_of(dst);
        let mut i = 0_usize;
        while i < n {
            let c = src.add(i).read();
            if c == 0 {
                break;
            }
            dst.add(at).write(c);
            at = at.wrapping_add(1);
            i = i.wrapping_add(1);
        }
        dst.add(at).write(0);
    }
    dst
}

/// Copy at most `n` bytes, zero-padding to `n`; returns the number of source
/// bytes copied (the position of the first NUL written, or `n`).
unsafe fn copy_padded(dst: *mut c_char, src: *const c_char, n: usize) -> usize {
    let mut i = 0_usize;
    // SAFETY: `dst` has room for `n` bytes; `src` is a string.
    unsafe {
        while i < n {
            let c = src.add(i).read();
            if c == 0 {
                break;
            }
            dst.add(i).write(c);
            i = i.wrapping_add(1);
        }
        let end = i;
        while i < n {
            dst.add(i).write(0);
            i = i.wrapping_add(1);
        }
        end
    }
}

/// C `stpncpy` → nlist `_stpncpy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn stpncpy(
    dst: *mut c_char,
    src: *const c_char,
    n: usize,
) -> *mut c_char {
    // SAFETY: as `copy_padded`.
    let end = unsafe { copy_padded(dst, src, n) };
    // SAFETY: `end <= n`, within the destination buffer.
    unsafe { dst.add(end) }
}

/// C `strtok_r` → nlist `_strtok_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strtok_r(
    s: *mut c_char,
    delim: *const c_char,
    save: *mut *mut c_char,
) -> *mut c_char {
    // SAFETY: `s`/`*save` are strings; `delim` is a string.
    unsafe {
        let mut p = if s.is_null() { save.read() } else { s };
        if p.is_null() {
            return core::ptr::null_mut();
        }
        let is_delim = |c: c_char| {
            let mut d = delim;
            while d.read() != 0 {
                if d.read() == c {
                    return true;
                }
                d = d.add(1);
            }
            false
        };
        while p.read() != 0 && is_delim(p.read()) {
            p = p.add(1);
        }
        if p.read() == 0 {
            save.write(core::ptr::null_mut());
            return core::ptr::null_mut();
        }
        let start = p;
        while p.read() != 0 && !is_delim(p.read()) {
            p = p.add(1);
        }
        if p.read() == 0 {
            save.write(p);
        } else {
            p.write(0);
            save.write(p.add(1));
        }
        start
    }
}

/// Darwin `bcopy` → nlist `_bcopy` (overlap-safe, source first).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn bcopy(src: *const c_void, dst: *mut c_void, n: usize) {
    // SAFETY: both ranges are valid for `n` bytes; ranges may overlap.
    unsafe { core::ptr::copy(src.cast::<u8>(), dst.cast::<u8>(), n) };
}

/// Darwin `bcmp` → nlist `_bcmp` (zero when equal, nonzero otherwise).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    let (a, b) = (a.cast::<u8>(), b.cast::<u8>());
    let mut i = 0_usize;
    // SAFETY: both ranges are valid for `n` bytes.
    unsafe {
        while i < n {
            if a.add(i).read() != b.add(i).read() {
                return 1;
            }
            i = i.wrapping_add(1);
        }
    }
    0
}

/// 1-based index of the lowest set bit, 0 when none.
fn first_set(v: u64) -> c_int {
    if v == 0 {
        0
    } else {
        c_int::try_from(v.trailing_zeros()).map_or(0, |t| t.saturating_add(1))
    }
}

/// 1-based index of the highest set bit, 0 when none.
fn last_set(v: u64) -> c_int {
    c_int::try_from(u64::BITS.saturating_sub(v.leading_zeros())).unwrap_or(0)
}

/// C `ffs` → nlist `_ffs`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn ffs(i: c_int) -> c_int {
    first_set(u64::from(i.cast_unsigned()))
}

/// Darwin `fls` → nlist `_fls`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn fls(i: c_int) -> c_int {
    last_set(u64::from(i.cast_unsigned()))
}

/// Darwin `ffsl` → nlist `_ffsl`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn ffsl(i: c_long) -> c_int {
    first_set(i.cast_unsigned())
}

/// Darwin `flsl` → nlist `_flsl`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn flsl(i: c_long) -> c_int {
    last_set(i.cast_unsigned())
}

/// Darwin `ffsll` → nlist `_ffsll`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn ffsll(i: c_longlong) -> c_int {
    first_set(i.cast_unsigned())
}

/// Darwin `flsll` → nlist `_flsll`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn flsll(i: c_longlong) -> c_int {
    last_set(i.cast_unsigned())
}

/// Whether `hay[at..]` starts with `needle` (`needle_len` bytes), comparing
/// bytes through `eq`, never reading `hay` at or past `limit`.
unsafe fn matches_at(
    hay: *const c_char,
    at: usize,
    limit: usize,
    needle: *const c_char,
    needle_len: usize,
    eq: fn(u8, u8) -> bool,
) -> bool {
    let mut j = 0_usize;
    // SAFETY: reads stay below `limit` and stop at the first NUL of `hay`.
    unsafe {
        while j < needle_len {
            let pos = at.wrapping_add(j);
            if pos >= limit {
                return false;
            }
            let h = hay.add(pos).read().cast_unsigned();
            if h == 0 || !eq(h, needle.add(j).read().cast_unsigned()) {
                return false;
            }
            j = j.wrapping_add(1);
        }
    }
    true
}

unsafe fn find(
    hay: *const c_char,
    needle: *const c_char,
    limit: usize,
    eq: fn(u8, u8) -> bool,
) -> *mut c_char {
    // SAFETY: both are strings; `limit` bounds the haystack reads.
    unsafe {
        let nl = len_of(needle);
        if nl == 0 {
            return hay.cast_mut();
        }
        let mut at = 0_usize;
        while at < limit && hay.add(at).read() != 0 {
            if matches_at(hay, at, limit, needle, nl, eq) {
                return hay.add(at).cast_mut();
            }
            at = at.wrapping_add(1);
        }
    }
    core::ptr::null_mut()
}

/// Darwin `strcasestr` → nlist `_strcasestr`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strcasestr(
    hay: *const c_char,
    needle: *const c_char,
) -> *mut c_char {
    // SAFETY: both are strings.
    unsafe { find(hay, needle, usize::MAX, |a, b| lower(a) == lower(b)) }
}

/// Darwin `strnstr` → nlist `_strnstr`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strnstr(
    hay: *const c_char,
    needle: *const c_char,
    len: usize,
) -> *mut c_char {
    // SAFETY: `hay` is readable up to `len` bytes or its NUL.
    unsafe { find(hay, needle, len, |a, b| a == b) }
}

unsafe fn fill_pattern(b: *mut c_void, pattern: *const c_void, width: usize, len: usize) {
    if b.is_null() || pattern.is_null() {
        return;
    }
    let (dst, pat) = (b.cast::<u8>(), pattern.cast::<u8>());
    let mut i = 0_usize;
    // SAFETY: `b` is writable for `len` bytes, `pattern` readable for `width`.
    unsafe {
        while i < len {
            dst.add(i)
                .write(pat.add(i.checked_rem(width).unwrap_or(0)).read());
            i = i.wrapping_add(1);
        }
    }
}

/// Darwin `memset_pattern4` → nlist `_memset_pattern4`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn memset_pattern4(
    b: *mut c_void,
    pattern: *const c_void,
    len: usize,
) {
    // SAFETY: forwarded contract.
    unsafe { fill_pattern(b, pattern, 4, len) };
}

/// Darwin `memset_pattern8` → nlist `_memset_pattern8`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn memset_pattern8(
    b: *mut c_void,
    pattern: *const c_void,
    len: usize,
) {
    // SAFETY: forwarded contract.
    unsafe { fill_pattern(b, pattern, 8, len) };
}

/// Abort the guest with `SIGTRAP` on a fortified buffer-size overflow,
/// matching macOS arm64's `__chk_fail_overflow` trap (`brk #1`).
fn chk_fail_overflow() -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` (what `__builtin_trap` emits) does not return.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn));
    }
    #[cfg(not(target_arch = "aarch64"))]
    // SAFETY: never returns.
    unsafe {
        crate::kh_core::process::abort()
    }
}

/// `___strncat_chk`: fortified `strncat`; traps with `SIGTRAP` when `dst`
/// has no NUL within `dstlen` bytes or `strlen(dst) + copied + 1 > dstlen`.
#[unsafe(export_name = "__strncat_chk")]
pub(crate) unsafe extern "C" fn __strncat_chk(
    dst: *mut c_char,
    src: *const c_char,
    n: usize,
    dstlen: usize,
) -> *mut c_char {
    let mut at = 0_usize;
    // SAFETY: `dst` is readable up to `dstlen` bytes.
    unsafe {
        while at < dstlen && dst.add(at).read() != 0 {
            at = at.wrapping_add(1);
        }
    }
    if at >= dstlen {
        chk_fail_overflow();
    }
    let room = dstlen.wrapping_sub(at).wrapping_sub(1);
    let mut i = 0_usize;
    // SAFETY: `at + i < dstlen` for every byte written; `src` is a C string.
    unsafe {
        while i < n {
            let c = src.add(i).read();
            if c == 0 {
                break;
            }
            if i >= room {
                chk_fail_overflow();
            }
            dst.add(at.wrapping_add(i)).write(c);
            i = i.wrapping_add(1);
        }
        dst.add(at.wrapping_add(i)).write(0);
    }
    dst
}

/// `___stpncpy_chk`: fortified `stpncpy`; traps with `SIGTRAP` when `dstlen < n`.
#[unsafe(export_name = "__stpncpy_chk")]
pub(crate) unsafe extern "C" fn __stpncpy_chk(
    dst: *mut c_char,
    src: *const c_char,
    n: usize,
    dstlen: usize,
) -> *mut c_char {
    if dstlen < n {
        chk_fail_overflow();
    }
    // SAFETY: `n <= dstlen`, so `dst` has room for `n` bytes.
    unsafe { stpncpy(dst, src, n) }
}

/// `___strlcat_chk`: fortified `strlcat`; traps with `SIGTRAP` when `dstlen < n`.
#[unsafe(export_name = "__strlcat_chk")]
pub(crate) unsafe extern "C" fn __strlcat_chk(
    dst: *mut c_char,
    src: *const c_char,
    n: usize,
    dstlen: usize,
) -> usize {
    if dstlen < n {
        chk_fail_overflow();
    }
    // SAFETY: `n <= dstlen`, so `strlcat` never reads or writes past `dstlen`.
    unsafe { crate::dylib::libsystem_c::path_extras::strlcat(dst, src, n) }
}
