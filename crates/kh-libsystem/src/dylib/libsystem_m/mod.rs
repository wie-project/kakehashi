//! Soft libm used by ld / tapi.

#![allow(
    static_mut_refs,
    non_snake_case,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::manual_c_str_literals,
    clippy::many_single_char_names,
    clippy::missing_safety_doc,
    clippy::not_unsafe_ptr_arg_deref,
    clippy::too_many_arguments,
    clippy::used_underscore_binding
)]

use core::ffi::{c_int, c_void};

// ── logarithms in double-double arithmetic ───────────────────────────────────
//
// `log2` and `log10` are computed with about 100 bits, so the rounded result is
// the correctly rounded one except in vanishingly rare cases.

type Dd = (f64, f64);

fn two_sum(a: f64, b: f64) -> Dd {
    let s = a + b;
    let bb = s - a;
    (s, (a - (s - bb)) + (b - bb))
}

fn split(a: f64) -> Dd {
    let t = 134_217_729.0 * a;
    let hi = t - (t - a);
    (hi, a - hi)
}

fn two_prod(a: f64, b: f64) -> Dd {
    let p = a * b;
    let (ah, al) = split(a);
    let (bh, bl) = split(b);
    (p, ((ah * bh - p) + ah * bl + al * bh) + al * bl)
}

fn dd_add(a: Dd, b: Dd) -> Dd {
    let (s, e) = two_sum(a.0, b.0);
    let e = e + (a.1 + b.1);
    two_sum(s, e)
}

fn dd_mul(a: Dd, b: Dd) -> Dd {
    let (p, e) = two_prod(a.0, b.0);
    let e = e + (a.0 * b.1 + a.1 * b.0);
    two_sum(p, e)
}

fn dd_div(a: Dd, b: Dd) -> Dd {
    let q1 = a.0 / b.0;
    let r = dd_add(a, dd_mul((-q1, 0.0), b));
    let q2 = r.0 / b.0;
    let r = dd_add(r, dd_mul((-q2, 0.0), b));
    let q3 = r.0 / b.0;
    let (s, e) = two_sum(q1, q2);
    two_sum(s, e + q3)
}

const LN2: Dd = (0.693_147_180_559_945_3, 2.319_046_813_846_299_6e-17);
const LN10: Dd = (2.302_585_092_994_046, -2.170_756_223_382_249_4e-16);

/// `(exponent, ln(mantissa))` with the mantissa in `[sqrt(1/2), sqrt(2))`, for finite `x > 0`.
fn ln_parts(x: f64) -> (i32, Dd) {
    let mut x = x;
    let mut e = 0_i32;
    if x < f64::MIN_POSITIVE {
        x *= 18_014_398_509_481_984.0; // 2^54
        e -= 54;
    }
    let bits = x.to_bits();
    e += ((bits >> 52) & 0x7ff) as i32 - 1023;
    let mut m = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    if m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        e += 1;
    }
    let f = dd_div((m - 1.0, 0.0), two_sum(m, 1.0));
    let f2 = dd_mul(f, f);
    let mut sum: Dd = (0.0, 0.0);
    let mut k = 23_u32;
    loop {
        let coef = dd_div((1.0, 0.0), (f64::from(2 * k + 1), 0.0));
        sum = dd_add(dd_mul(sum, f2), coef);
        if k == 0 {
            break;
        }
        k -= 1;
    }
    let ln = dd_mul(dd_mul(f, sum), (2.0, 0.0));
    (e, ln)
}

fn log_special(x: f64) -> Option<f64> {
    if x.is_nan() {
        Some(x)
    } else if x < 0.0 {
        Some(f64::NAN)
    } else if x == 0.0 {
        Some(f64::NEG_INFINITY)
    } else if x.is_infinite() {
        Some(x)
    } else {
        None
    }
}

/// C `log2`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn log2(x: f64) -> f64 {
    if let Some(v) = log_special(x) {
        return v;
    }
    let (e, ln) = ln_parts(x);
    let t = dd_div(ln, LN2);
    let r = dd_add((f64::from(e), 0.0), t);
    r.0 + r.1
}

/// C `log10`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn log10(x: f64) -> f64 {
    if let Some(v) = log_special(x) {
        return v;
    }
    let (e, ln) = ln_parts(x);
    let num = dd_add(dd_mul((f64::from(e), 0.0), LN2), ln);
    let r = dd_div(num, LN10);
    r.0 + r.1
}

/// C `modf` → nlist `_modf` (split integer / fractional parts).
///
/// Observed: Apple `libtapi` (G4).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn modf(x: f64, iptr: *mut f64) -> f64 {
    if x.is_nan() {
        if !iptr.is_null() {
            unsafe {
                iptr.write(x);
            }
        }
        return x;
    }
    if x.is_infinite() {
        if !iptr.is_null() {
            unsafe {
                iptr.write(x);
            }
        }
        return if x.is_sign_positive() { 0.0 } else { -0.0 };
    }
    // Truncate toward zero using bit ops when finite.
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    let integ = if exp < 0 {
        0.0_f64.copysign(x)
    } else if exp >= 52 {
        x
    } else {
        let mask = !((1_u64 << (52 - exp as u32)) - 1);
        f64::from_bits(bits & mask)
    };
    if !iptr.is_null() {
        unsafe {
            iptr.write(integ);
        }
    }
    let frac = x - integ;
    if frac == 0.0 {
        0.0_f64.copysign(x)
    } else {
        frac
    }
}

/// C `posix_madvise` → nlist `_posix_madvise` (soft success).
///
/// Observed: Apple `libtapi` (G4).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn posix_madvise(
    _addr: *mut c_void,
    _len: usize,
    _advice: c_int,
) -> c_int {
    0
}
