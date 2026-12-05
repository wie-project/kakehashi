//! Integer parsing: `strtol` and `strtoul` families, `atoi`, `atol`, `atoll`.
//!
//! One scanner serves all of them. Rules recorded from macOS (`tests/golden/strnum`):
//! leading white space, one optional sign, `0x` is a prefix only when a hex
//! digit follows, no digits ends at the start of the string with `EINVAL`,
//! overflow clamps with `ERANGE`, an invalid base is `EINVAL`.

use core::ffi::{c_char, c_int, c_long, c_longlong};

use crate::dylib::libsystem_c::ctype_narrow::isspace;
use crate::kh_core::errno::set_errno;

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;

struct Scan {
    magnitude: u64,
    negative: bool,
    overflow: bool,
}

fn digit_of(b: u8) -> u32 {
    match b {
        b'0'..=b'9' => u32::from(b.wrapping_sub(b'0')),
        b'a'..=b'z' => u32::from(b.wrapping_sub(b'a')).saturating_add(10),
        b'A'..=b'Z' => u32::from(b.wrapping_sub(b'A')).saturating_add(10),
        _ => u32::MAX,
    }
}

/// Scans `s`; stores the end pointer; sets `EINVAL` when nothing converts.
/// Returns `None` when no number was found.
unsafe fn scan(s: *const c_char, endp: *mut *mut c_char, base: c_int) -> Option<Scan> {
    let set_end = |p: *const c_char| {
        if !endp.is_null() {
            // SAFETY: the caller passed a writable end pointer slot.
            unsafe { endp.write(p.cast_mut()) };
        }
    };
    let radix = u32::try_from(base).ok().filter(|r| *r != 1 && *r <= 36);
    let Some(mut radix) = radix else {
        set_errno(EINVAL);
        set_end(s);
        return None;
    };
    // SAFETY: `s` is a NUL-terminated string; every read stops at the NUL.
    unsafe {
        let mut p = s;
        while isspace(c_int::from(p.read().cast_unsigned())) != 0 {
            p = p.add(1);
        }
        let mut negative = false;
        match p.read().cast_unsigned() {
            b'-' => {
                negative = true;
                p = p.add(1);
            }
            b'+' => p = p.add(1),
            _ => {}
        }
        let prefixed = p.read().cast_unsigned() == b'0'
            && matches!(p.add(1).read().cast_unsigned(), b'x' | b'X')
            && digit_of(p.add(2).read().cast_unsigned()) < 16;
        if (radix == 0 || radix == 16) && prefixed {
            p = p.add(2);
            radix = 16;
        } else if radix == 0 {
            radix = if p.read().cast_unsigned() == b'0' {
                8
            } else {
                10
            };
        }
        let start = p;
        let mut magnitude = 0_u64;
        let mut overflow = false;
        loop {
            let d = digit_of(p.read().cast_unsigned());
            if d >= radix {
                break;
            }
            match magnitude
                .checked_mul(u64::from(radix))
                .and_then(|m| m.checked_add(u64::from(d)))
            {
                Some(m) => magnitude = m,
                None => overflow = true,
            }
            p = p.add(1);
        }
        if p == start {
            set_errno(EINVAL);
            set_end(s);
            return None;
        }
        set_end(p);
        Some(Scan {
            magnitude,
            negative,
            overflow,
        })
    }
}

unsafe fn signed(s: *const c_char, endp: *mut *mut c_char, base: c_int) -> i64 {
    // SAFETY: forwarded contract.
    let Some(r) = (unsafe { scan(s, endp, base) }) else {
        return 0;
    };
    let limit = if r.negative {
        i64::MIN.unsigned_abs()
    } else {
        i64::MAX.unsigned_abs()
    };
    if r.overflow || r.magnitude > limit {
        set_errno(ERANGE);
        return if r.negative { i64::MIN } else { i64::MAX };
    }
    if r.negative {
        0_i64.wrapping_sub_unsigned(r.magnitude)
    } else {
        i64::try_from(r.magnitude).unwrap_or(i64::MAX)
    }
}

unsafe fn unsigned(s: *const c_char, endp: *mut *mut c_char, base: c_int) -> u64 {
    // SAFETY: forwarded contract.
    let Some(r) = (unsafe { scan(s, endp, base) }) else {
        return 0;
    };
    if r.overflow {
        set_errno(ERANGE);
        return u64::MAX;
    }
    if r.negative {
        r.magnitude.wrapping_neg()
    } else {
        r.magnitude
    }
}

macro_rules! signed_fn {
    ($($name:ident: $ret:ty),*) => {$(
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name(
            s: *const c_char,
            endp: *mut *mut c_char,
            base: c_int,
        ) -> $ret {
            // SAFETY: forwarded contract.
            unsafe { signed(s, endp, base) }
        }
    )*};
}

macro_rules! unsigned_fn {
    ($($name:ident),*) => {$(
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name(
            s: *const c_char,
            endp: *mut *mut c_char,
            base: c_int,
        ) -> u64 {
            // SAFETY: forwarded contract.
            unsafe { unsigned(s, endp, base) }
        }
    )*};
}

signed_fn!(strtol: c_long, strtoll: c_longlong, strtoimax: i64, strtoq: i64);
unsigned_fn!(strtoul, strtoull, strtoumax, strtouq);

/// C `atoi`: `strtol` in base 10 truncated to `int` (wraps to 32 bits).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn atoi(s: *const c_char) -> c_int {
    // SAFETY: `s` is a string.
    let v = unsafe { signed(s, core::ptr::null_mut(), 10) };
    u32::try_from(v & 0xffff_ffff).unwrap_or(0).cast_signed()
}

/// C `atol`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn atol(s: *const c_char) -> c_long {
    // SAFETY: `s` is a string.
    unsafe { signed(s, core::ptr::null_mut(), 10) }
}

/// C `atoll`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn atoll(s: *const c_char) -> c_longlong {
    // SAFETY: `s` is a string.
    unsafe { signed(s, core::ptr::null_mut(), 10) }
}
