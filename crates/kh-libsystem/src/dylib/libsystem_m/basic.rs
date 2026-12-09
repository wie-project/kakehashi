//! Exact operations: remainders, rounding to integers, scaling, neighbours.

// Numeric code: exact float comparisons are the point (special values, exact
// results), constants are written with all their digits, and the arithmetic is
// on bounded values.
#![allow(
    clippy::float_cmp,
    clippy::unreadable_literal,
    clippy::approx_constant,
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::cast_precision_loss,
    clippy::manual_is_multiple_of,
    clippy::if_same_then_else,
    clippy::needless_range_loop,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::suboptimal_flops,
    clippy::unnecessary_cast
)]

use core::ffi::c_int;

use super::kernels::scalbn;

const MANT_MASK: u64 = 0x000f_ffff_ffff_ffff;
const HIDDEN: u64 = 1 << 52;

/// Value is `m * 2^(e - 52)` with `m` carrying the hidden bit.
fn decompose(x: f64) -> (u64, i32) {
    let bits = x.to_bits();
    let ef = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    let frac = bits & MANT_MASK;
    if ef == 0 {
        let mut m = frac;
        let mut e = -1022;
        while m != 0 && m < HIDDEN {
            m <<= 1;
            e -= 1;
        }
        (m, e)
    } else {
        (frac | HIDDEN, ef - 1023)
    }
}

fn compose(mut m: u64, e: i32) -> f64 {
    if e >= -1022 {
        f64::from_bits((u64::try_from(e + 1023).unwrap_or(0) << 52) | (m & MANT_MASK))
    } else {
        let shift = u32::try_from(-1022 - e).unwrap_or(63).min(63);
        m >>= shift;
        f64::from_bits(m)
    }
}

/// `x mod y` for finite `x >= 0`, `y > 0`, plus the low bits of the quotient.
pub(crate) fn fmod_core(x: f64, y: f64) -> (f64, u32) {
    if x < y {
        return (x, 0);
    }
    let (mut ix, mut ex) = decompose(x);
    let (iy, ey) = decompose(y);
    let mut q = 0_u32;
    while ex > ey {
        if ix >= iy {
            ix -= iy;
            q = (q << 1) | 1;
        } else {
            q <<= 1;
        }
        ix <<= 1;
        ex -= 1;
    }
    if ix >= iy {
        ix -= iy;
        q = (q << 1) | 1;
    } else {
        q <<= 1;
    }
    if ix == 0 {
        return (0.0, q);
    }
    while ix < HIDDEN {
        ix <<= 1;
        ex -= 1;
    }
    (compose(ix, ex), q)
}

pub(crate) fn copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & !(1 << 63)) | (y.to_bits() & (1 << 63)))
}

pub(crate) fn fmod(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return f64::NAN;
    }
    if y.is_infinite() {
        return x;
    }
    let (r, _) = fmod_core(x.abs(), y.abs());
    copysign(r, x)
}

/// IEEE remainder and the low seven bits of the (signed) quotient, as Darwin reports them.
pub(crate) fn remquo(x: f64, y: f64) -> (f64, i32) {
    remquo_bits(x, y, 127)
}

/// [`remquo`] keeping the quotient bits in `mask` (Darwin keeps 31 for `float`).
pub(crate) fn remquo_bits(x: f64, y: f64, mask: u32) -> (f64, i32) {
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return (f64::NAN, 0);
    }
    if y.is_infinite() {
        return (x, 0);
    }
    let (ax, ay) = (x.abs(), y.abs());
    let (mut r, mut q) = fmod_core(ax, ay);
    let half = ay * 0.5;
    let above = if ay >= f64::from_bits(0x7fe0_0000_0000_0000) {
        r > half
    } else {
        r * 2.0 > ay
    };
    let tie = if ay >= f64::from_bits(0x7fe0_0000_0000_0000) {
        r == half
    } else {
        r * 2.0 == ay
    };
    if above || (tie && q & 1 == 1) {
        r = ay - r;
        // r - ay is negative: remainder is -(ay - r)
        r = -r;
        q = q.wrapping_add(1);
    }
    let low = i32::try_from(q & mask).unwrap_or(0);
    let low = if x.is_sign_negative() ^ y.is_sign_negative() {
        -low
    } else {
        low
    };
    (if x.is_sign_negative() { -r } else { r }, low)
}

macro_rules! unary_asm {
    ($name:ident, $name32:ident, $ins:literal) => {
        pub(crate) fn $name(x: f64) -> f64 {
            let r: f64;
            // SAFETY: a plain floating-point instruction without side effects.
            unsafe {
                core::arch::asm!(concat!($ins, " {r:d}, {x:d}"), r = lateout(vreg) r, x = in(vreg) x, options(pure, nomem, nostack));
            }
            r
        }
        pub(crate) fn $name32(x: f32) -> f32 {
            let r: f32;
            // SAFETY: a plain floating-point instruction without side effects.
            unsafe {
                core::arch::asm!(concat!($ins, " {r:s}, {x:s}"), r = lateout(vreg) r, x = in(vreg) x, options(pure, nomem, nostack));
            }
            r
        }
    };
}

unary_asm!(floor, floorf, "frintm");
unary_asm!(ceil, ceilf, "frintp");
unary_asm!(trunc, truncf, "frintz");
unary_asm!(round, roundf, "frinta");
unary_asm!(rint, rintf, "frintx");
unary_asm!(nearbyint, nearbyintf, "frinti");
unary_asm!(fabs, fabsf, "fabs");
unary_asm!(sqrt, sqrtf, "fsqrt");

pub(crate) fn fma(a: f64, b: f64, c: f64) -> f64 {
    let r: f64;
    // SAFETY: a plain floating-point instruction without side effects.
    unsafe {
        core::arch::asm!("fmadd {r:d}, {a:d}, {b:d}, {c:d}", r = lateout(vreg) r, a = in(vreg) a, b = in(vreg) b, c = in(vreg) c, options(pure, nomem, nostack));
    }
    r
}

pub(crate) fn fmaf(a: f32, b: f32, c: f32) -> f32 {
    let r: f32;
    // SAFETY: a plain floating-point instruction without side effects.
    unsafe {
        core::arch::asm!("fmadd {r:s}, {a:s}, {b:s}, {c:s}", r = lateout(vreg) r, a = in(vreg) a, b = in(vreg) b, c = in(vreg) c, options(pure, nomem, nostack));
    }
    r
}

/// Nearest integer, ties away from zero, saturating (`fcvtas`).
pub(crate) fn lround(x: f64) -> i64 {
    let r: i64;
    // SAFETY: a plain conversion instruction without side effects.
    unsafe {
        core::arch::asm!("fcvtas {r}, {x:d}", r = lateout(reg) r, x = in(vreg) x, options(pure, nomem, nostack));
    }
    r
}

/// Nearest integer, ties to even, saturating (`fcvtns`).
pub(crate) fn lrint(x: f64) -> i64 {
    let r: i64;
    // SAFETY: a plain conversion instruction without side effects.
    unsafe {
        core::arch::asm!("fcvtns {r}, {x:d}", r = lateout(reg) r, x = in(vreg) x, options(pure, nomem, nostack));
    }
    r
}

pub(crate) fn frexp(x: f64) -> (f64, c_int) {
    if x == 0.0 || x.is_nan() || x.is_infinite() {
        return (x, 0);
    }
    let (m, e) = decompose(x.abs());
    // value = m * 2^(e-52), m in [2^52, 2^53) -> fraction in [0.5, 1).
    let frac = f64::from_bits((m & MANT_MASK) | (1022_u64 << 52));
    (copysign(frac, x), e + 1)
}

pub(crate) fn ilogb(x: f64) -> c_int {
    if x.is_nan() || x == 0.0 {
        return i32::MIN;
    }
    if x.is_infinite() {
        return i32::MAX;
    }
    decompose(x.abs()).1
}

pub(crate) fn logb(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    f64::from(decompose(x.abs()).1)
}

pub(crate) fn ldexp(x: f64, n: i64) -> f64 {
    scalbn(x, i32::try_from(n.clamp(-5000, 5000)).unwrap_or(0))
}

pub(crate) fn nextafter(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == y {
        return y;
    }
    if x == 0.0 {
        return copysign(f64::from_bits(1), y);
    }
    let bits = x.to_bits();
    let up = (y > x) == (x > 0.0);
    f64::from_bits(if up { bits + 1 } else { bits - 1 })
}

pub(crate) fn nextafterf(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == y {
        return y;
    }
    if x == 0.0 {
        return f32::from_bits(1).copysign_bits(y);
    }
    let bits = x.to_bits();
    let up = (y > x) == (x > 0.0);
    f32::from_bits(if up { bits + 1 } else { bits - 1 })
}

trait CopySignBits {
    fn copysign_bits(self, sign: f32) -> f32;
}

impl CopySignBits for f32 {
    fn copysign_bits(self, sign: f32) -> f32 {
        f32::from_bits((self.to_bits() & 0x7fff_ffff) | (sign.to_bits() & 0x8000_0000))
    }
}

pub(crate) fn fdim(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if x > y { x - y } else { 0.0 }
}

pub(crate) fn fmax(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        y
    } else if y.is_nan() || x > y {
        x
    } else if y > x {
        y
    } else if x.is_sign_negative() {
        y
    } else {
        x
    }
}

pub(crate) fn fmin(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        y
    } else if y.is_nan() || x < y {
        x
    } else if y < x {
        y
    } else if x.is_sign_negative() {
        x
    } else {
        y
    }
}
