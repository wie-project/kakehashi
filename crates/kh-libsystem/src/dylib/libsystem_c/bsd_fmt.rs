//! BSD formatting helpers `ls` uses: `strmode`, `humanize_number`,
//! `strtonum`, `fflagstostr`. Behaviour follows `tests/golden/lsfmt`.

// Small fixed buffers; scaling divides before it multiplies, so 64 bits are
// enough (128-bit division would need compiler runtime support).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::integer_division
)]

use core::ffi::{c_char, c_int};

use super::strftime::Fixed;
use crate::kh_core::{errno, heap};

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;

/// C `strmode` → nlist `_strmode`: eleven characters and a NUL.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strmode(mode: c_int, out: *mut c_char) {
    let m = mode.cast_unsigned();
    let kind = match m & 0o170_000 {
        0o010_000 => b'p',
        0o020_000 => b'c',
        0o040_000 => b'd',
        0o060_000 => b'b',
        0o100_000 => b'-',
        0o120_000 => b'l',
        0o140_000 => b's',
        0o160_000 => b'w',
        _ => b'?',
    };
    let bit = |mask: u32, c: u8| if m & mask != 0 { c } else { b'-' };
    // Execute position combined with the set-id or sticky bit.
    let exec = |x: u32, special: u32, set: u8, unset: u8| match (m & x != 0, m & special != 0) {
        (true, true) => set,
        (false, true) => unset,
        (true, false) => b'x',
        (false, false) => b'-',
    };
    let text = [
        kind,
        bit(0o400, b'r'),
        bit(0o200, b'w'),
        exec(0o100, 0o4000, b's', b'S'),
        bit(0o040, b'r'),
        bit(0o020, b'w'),
        exec(0o010, 0o2000, b's', b'S'),
        bit(0o004, b'r'),
        bit(0o002, b'w'),
        exec(0o001, 0o1000, b't', b'T'),
        b' ',
        0,
    ];
    if !out.is_null() {
        // SAFETY: the caller's buffer holds 12 bytes.
        unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), out.cast::<u8>(), text.len()) };
    }
}

const HN_DECIMAL: c_int = 0x01;
const HN_NOSPACE: c_int = 0x02;
const HN_B: c_int = 0x04;
const HN_DIVISOR_1000: c_int = 0x08;
const HN_GETSCALE: c_int = 0x10;
const HN_AUTOSCALE: c_int = 0x20;
const MAX_SCALE: usize = 6;

/// C `humanize_number` → nlist `_humanize_number` (libutil).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn humanize_number(
    buf: *mut c_char,
    len: usize,
    number: i64,
    suffix: *const c_char,
    scale: c_int,
    flags: c_int,
) -> c_int {
    let auto = scale & (HN_AUTOSCALE | HN_GETSCALE) != 0;
    let explicit = usize::try_from(scale).unwrap_or(usize::MAX);
    if buf.is_null() || suffix.is_null() || (!auto && explicit > MAX_SCALE) {
        return -1;
    }
    // SAFETY: guest C string.
    let suffix = unsafe { core::ffi::CStr::from_ptr(suffix) }.to_bytes();
    let space = flags & HN_NOSPACE == 0;
    // Room that is not digits: NUL, unit letter, space, sign and suffix.
    let fixed = 2 + usize::from(space) + usize::from(number < 0) + suffix.len();
    let Some(digits) = len.checked_sub(fixed).filter(|&d| d > 0) else {
        return -1;
    };
    let decimal = flags & HN_DIVISOR_1000 != 0;
    let divisor: u64 = if decimal { 1000 } else { 1024 };
    let magnitude = number.unsigned_abs();
    // Hundredths, divided with truncation.
    let mut value = magnitude.saturating_mul(100);
    let limit = 10_u64
        .saturating_pow(u32::try_from(digits.min(30)).unwrap_or(30))
        .saturating_mul(100)
        - 50;
    let mut unit = 0;
    while unit < MAX_SCALE
        && if auto {
            value >= limit
        } else {
            unit < explicit
        }
    {
        value = if unit == 0 {
            magnitude / divisor * 100 + magnitude % divisor * 100 / divisor
        } else {
            value / divisor
        };
        unit += 1;
    }
    if scale & HN_GETSCALE != 0 {
        return c_int::try_from(unit).unwrap_or(-1);
    }
    let mut out = Fixed::<64>::new();
    if number < 0 {
        out.text(b"-");
    }
    let small = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    if flags & HN_DECIMAL != 0 && unit > 0 && value < 995 {
        let tenths = (value + 5) / 10;
        out.number(small(tenths / 10), 0, 0);
        out.text(b".");
        out.number(small(tenths % 10), 0, 0);
    } else if unit == 0 {
        out.number(small(magnitude), 0, 0);
    } else {
        out.number(small((value + 50) / 100), 0, 0);
    }
    if space {
        out.text(b" ");
    }
    if unit > 0 {
        let letters: &[u8] = if decimal { b"kMGTPE" } else { b"KMGTPE" };
        out.text(&letters[unit - 1..unit]);
    } else if flags & HN_B != 0 {
        out.text(b"B");
    }
    out.text(suffix);
    let n = out.len.min(len - 1);
    // SAFETY: `buf` holds `len` bytes and `n < len`.
    unsafe {
        core::ptr::copy_nonoverlapping(out.buf.as_ptr(), buf.cast::<u8>(), n);
        buf.add(n).write(0);
    }
    c_int::try_from(out.len).unwrap_or(-1)
}

/// C `strtonum` → nlist `_strtonum`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strtonum(
    text: *const c_char,
    min: i64,
    max: i64,
    why: *mut *const c_char,
) -> i64 {
    let before = errno::get_errno();
    let mut value = 0;
    let mut failure: Option<(&core::ffi::CStr, i32)> = None;
    if text.is_null() || min > max {
        failure = Some((c"invalid", EINVAL));
    } else {
        let mut end: *mut c_char = core::ptr::null_mut();
        errno::set_errno(0);
        // SAFETY: guest C string.
        value = unsafe { super::strtoint::strtoll(text, &raw mut end, 10) };
        // SAFETY: `strtoll` leaves `end` inside the string.
        if end.cast_const() == text || unsafe { end.read() } != 0 {
            failure = Some((c"invalid", EINVAL));
        } else if (errno::get_errno() == ERANGE && value == i64::MIN) || value < min {
            failure = Some((c"too small", ERANGE));
        } else if errno::get_errno() == ERANGE || value > max {
            failure = Some((c"too large", ERANGE));
        }
    }
    if !why.is_null() {
        // SAFETY: caller's pointer slot.
        unsafe { why.write(failure.map_or(core::ptr::null(), |(m, _)| m.as_ptr())) };
    }
    errno::set_errno(failure.map_or(before, |(_, e)| e));
    if failure.is_some() { 0 } else { value }
}

/// File flags in the order `fflagstostr` lists them.
const FLAG_NAMES: [(u64, &[u8]); 13] = [
    (0x0004_0000, b"sappnd"),
    (0x0001_0000, b"arch"),
    (0x0002_0000, b"schg"),
    (0x0008_0000, b"restricted"),
    (0x0010_0000, b"sunlnk"),
    (0x0000_0004, b"uappnd"),
    (0x0000_0002, b"uchg"),
    (0x0000_0001, b"nodump"),
    (0x0000_0008, b"opaque"),
    (0x0000_8000, b"hidden"),
    (0x0000_0020, b"compressed"),
    (0x0000_0080, b"datavault"),
    (0x4000_0000, b"dataless"),
];

/// C `fflagstostr` → nlist `_fflagstostr`: a `malloc`ed, comma separated list.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fflagstostr(flags: u64) -> *mut c_char {
    let mut out = Fixed::<160>::new();
    for (bit, name) in FLAG_NAMES {
        if flags & bit != 0 {
            if out.len > 0 {
                out.text(b",");
            }
            out.text(name);
        }
    }
    // SAFETY: allocation of `len + 1` bytes; `Fixed` keeps a trailing NUL.
    unsafe {
        let p = heap::malloc(out.len + 1).cast::<u8>();
        if !p.is_null() {
            core::ptr::copy_nonoverlapping(out.buf.as_ptr(), p, out.len + 1);
        }
        p.cast()
    }
}
