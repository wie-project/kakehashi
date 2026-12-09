//! The C math library: `double`, `float` and `long double` (same as `double` on
//! arm64) entry points over the double-double kernels.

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

use super::basic;
use super::consts::{LN2, LN10, PI, PI_2};
use super::dd::{self, ONE, abs, add, div, div_f, mul, mul_f, scale, sub, to_f64};
use super::kernels::{
    atan_dd, erf_f64, erfc_f64, exp_parts, expm1_dd, finish, lgamma_pos, ln_dd, ln1p_dd,
    round_even, scalbn as pow2, sin_cos, sin_cos_pi,
};

/// Defines `name(f64) -> f64`, `namef(f32) -> f32` and `namel(f64) -> f64`.
macro_rules! unary {
    ($d:ident, $f:ident, $l:ident, $imp:path) => {
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $d(x: f64) -> f64 {
            $imp(x)
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $f(x: f32) -> f32 {
            $imp(f64::from(x)) as f32
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $l(x: f64) -> f64 {
            $imp(x)
        }
    };
}

macro_rules! binary {
    ($d:ident, $f:ident, $l:ident, $imp:path) => {
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $d(x: f64, y: f64) -> f64 {
            $imp(x, y)
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $f(x: f32, y: f32) -> f32 {
            $imp(f64::from(x), f64::from(y)) as f32
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $l(x: f64, y: f64) -> f64 {
            $imp(x, y)
        }
    };
}

const NAN: f64 = f64::NAN;
const INF: f64 = f64::INFINITY;

// ── exponentials ─────────────────────────────────────────────────────────────

fn m_exp(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x > 710.0 {
        return INF;
    }
    if x < -746.0 {
        return 0.0;
    }
    let (m, k) = exp_parts((x, 0.0));
    finish(m, k)
}

fn m_exp2(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x > 1100.0 {
        return INF;
    }
    if x < -1100.0 {
        return 0.0;
    }
    let k = round_even(x);
    let r = x - k;
    let (m, kk) = exp_parts(mul((r, 0.0), LN2));
    finish(m, kk + k as i32)
}

fn m_exp10(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x > 310.0 {
        return INF;
    }
    if x < -330.0 {
        return 0.0;
    }
    let (m, k) = exp_parts(mul_f(LN10, x));
    finish(m, k)
}

fn m_expm1(x: f64) -> f64 {
    if x.is_nan() || x == 0.0 {
        return x;
    }
    if x > 709.782_712_893_384 {
        return INF;
    }
    if x < -40.0 {
        return -1.0;
    }
    if x.abs() < 1e-17 {
        return x;
    }
    to_f64(expm1_dd((x, 0.0)))
}

// ── logarithms ───────────────────────────────────────────────────────────────

fn log_special(x: f64) -> Option<f64> {
    if x.is_nan() {
        Some(x)
    } else if x < 0.0 {
        Some(NAN)
    } else if x == 0.0 {
        Some(f64::NEG_INFINITY)
    } else if x.is_infinite() {
        Some(x)
    } else {
        None
    }
}

fn m_log(x: f64) -> f64 {
    if let Some(v) = log_special(x) {
        return v;
    }
    if x == 1.0 {
        return 0.0;
    }
    to_f64(ln_dd((x, 0.0)))
}

fn m_log2(x: f64) -> f64 {
    if let Some(v) = log_special(x) {
        return v;
    }
    to_f64(div(ln_dd((x, 0.0)), LN2))
}

fn m_log10(x: f64) -> f64 {
    if let Some(v) = log_special(x) {
        return v;
    }
    to_f64(div(ln_dd((x, 0.0)), LN10))
}

fn m_log1p(x: f64) -> f64 {
    if x.is_nan() || x == 0.0 {
        return x;
    }
    if x < -1.0 {
        return NAN;
    }
    if x == -1.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return x;
    }
    if x.abs() < 1e-17 {
        return x;
    }
    to_f64(ln1p_dd((x, 0.0)))
}

// ── trigonometry ─────────────────────────────────────────────────────────────

fn m_sin(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() {
        return NAN;
    }
    if x.abs() < 1e-8 {
        return x;
    }
    to_f64(sin_cos(x).0)
}

fn m_cos(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() {
        return NAN;
    }
    if x.abs() < 1e-8 {
        return 1.0;
    }
    to_f64(sin_cos(x).1)
}

fn m_tan(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() {
        return NAN;
    }
    if x.abs() < 1e-8 {
        return x;
    }
    let (s, c) = sin_cos(x);
    to_f64(div(s, c))
}

fn m_sinpi(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() {
        return NAN;
    }
    if x == 0.0 || x.abs() >= 4_503_599_627_370_496.0 {
        return basic::copysign(0.0, x);
    }
    let (s, _) = sin_cos_pi(x);
    if s.0 == 0.0 {
        basic::copysign(0.0, x)
    } else {
        to_f64(s)
    }
}

fn m_cospi(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() {
        return NAN;
    }
    let (_, c) = sin_cos_pi(x);
    if c.0 == 0.0 { 0.0 } else { to_f64(c) }
}

fn m_tanpi(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() {
        return NAN;
    }
    let (s, c) = sin_cos_pi(x);
    if c.0 == 0.0 {
        return if s.0 > 0.0 { INF } else { f64::NEG_INFINITY };
    }
    if s.0 == 0.0 {
        // tan(n pi) is a zero whose sign alternates with n.
        let z = basic::copysign(0.0, x);
        return if c.0 < 0.0 { -z } else { z };
    }
    to_f64(div(s, c))
}

unary!(sin, sinf, sinl, m_sin);
unary!(cos, cosf, cosl, m_cos);
unary!(tan, tanf, tanl, m_tan);
unary!(__sinpi, __sinpif, __sinpil, m_sinpi);
unary!(__cospi, __cospif, __cospil, m_cospi);
unary!(__tanpi, __tanpif, __tanpil, m_tanpi);

/// Result pair of `__sincos_stret`: two doubles returned in `d0`/`d1`.
#[repr(C)]
pub(crate) struct SinCos {
    sin: f64,
    cos: f64,
}

#[repr(C)]
pub(crate) struct SinCosF {
    sin: f32,
    cos: f32,
}

/// `__sincos_stret`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn __sincos_stret(x: f64) -> SinCos {
    SinCos {
        sin: m_sin(x),
        cos: m_cos(x),
    }
}

/// `__sincosf_stret`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn __sincosf_stret(x: f32) -> SinCosF {
    SinCosF {
        sin: m_sin(f64::from(x)) as f32,
        cos: m_cos(f64::from(x)) as f32,
    }
}

fn m_atan(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    let ax = x.abs();
    let v = if ax.is_infinite() {
        to_f64(PI_2)
    } else if ax < 1e-9 {
        ax
    } else {
        to_f64(atan_dd((ax, 0.0)))
    };
    basic::copysign(v, x)
}

fn m_asin(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    let ax = x.abs();
    if ax > 1.0 {
        return NAN;
    }
    if ax < 1e-9 {
        return x;
    }
    let v = if ax == 1.0 {
        to_f64(PI_2)
    } else {
        let t = dd::sqrt(mul(sub(ONE, (ax, 0.0)), add(ONE, (ax, 0.0))));
        to_f64(atan_dd(div((ax, 0.0), t)))
    };
    basic::copysign(v, x)
}

fn m_acos(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    let ax = x.abs();
    if ax > 1.0 {
        return NAN;
    }
    if x == 1.0 {
        return 0.0;
    }
    if x == -1.0 {
        return to_f64(PI);
    }
    if ax < 1e-9 {
        return to_f64(sub(PI_2, (x, 0.0)));
    }
    let t = dd::sqrt(mul(sub(ONE, (ax, 0.0)), add(ONE, (ax, 0.0))));
    let a = atan_dd(div(t, (ax, 0.0)));
    to_f64(if x < 0.0 { sub(PI, a) } else { a })
}

fn m_atan2(y: f64, x: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return NAN;
    }
    let ay = y.abs();
    let ax = x.abs();
    let neg_x = x.is_sign_negative();
    let result = if y == 0.0 {
        if neg_x { PI } else { (0.0, 0.0) }
    } else if x == 0.0 {
        PI_2
    } else if ay.is_infinite() {
        if ax.is_infinite() {
            if neg_x {
                mul_f(PI, 0.75)
            } else {
                dd::scale(PI, 0.25)
            }
        } else {
            PI_2
        }
    } else if ax.is_infinite() {
        if neg_x { PI } else { (0.0, 0.0) }
    } else {
        let ey = super::kernels::exponent_of(ay);
        let ex = super::kernels::exponent_of(ax);
        let a = if ey - ex < -60 {
            (ay / ax, 0.0)
        } else if ey - ex > 60 {
            sub(PI_2, (ax / ay, 0.0))
        } else {
            atan_dd(div((ay, 0.0), (ax, 0.0)))
        };
        if neg_x { sub(PI, a) } else { a }
    };
    basic::copysign(to_f64(result), y)
}

unary!(atan, atanf, atanl, m_atan);
unary!(asin, asinf, asinl, m_asin);
unary!(acos, acosf, acosl, m_acos);
binary!(atan2, atan2f, atan2l, m_atan2);

// ── hyperbolic ───────────────────────────────────────────────────────────────

fn m_sinh(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let ax = x.abs();
    if ax < 1e-9 {
        return x;
    }
    let v = if ax < 40.0 {
        let e = expm1_dd((ax, 0.0));
        to_f64(scale(add(e, div(e, add(e, ONE))), 0.5))
    } else if ax > 711.0 {
        INF
    } else {
        let (m, k) = exp_parts((ax, 0.0));
        finish(m, k - 1)
    };
    basic::copysign(v, x)
}

fn m_cosh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    let ax = x.abs();
    if ax.is_infinite() {
        return INF;
    }
    if ax < 1e-9 {
        return 1.0;
    }
    if ax < 40.0 {
        let e1 = add(expm1_dd((ax, 0.0)), ONE);
        to_f64(scale(add(e1, div(ONE, e1)), 0.5))
    } else if ax > 711.0 {
        INF
    } else {
        let (m, k) = exp_parts((ax, 0.0));
        finish(m, k - 1)
    }
}

fn m_tanh(x: f64) -> f64 {
    if x.is_nan() || x == 0.0 {
        return x;
    }
    let ax = x.abs();
    if ax < 1e-9 {
        return x;
    }
    let v = if ax > 22.0 {
        1.0
    } else {
        let e = expm1_dd((2.0 * ax, 0.0));
        to_f64(div(e, add(e, (2.0, 0.0))))
    };
    basic::copysign(v, x)
}

fn m_asinh(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let ax = x.abs();
    if ax < 1e-9 {
        return x;
    }
    let v = if ax > 268_435_456.0 {
        to_f64(add(ln_dd((ax, 0.0)), LN2))
    } else {
        let a = (ax, 0.0);
        let root = dd::sqrt(add(ONE, mul(a, a)));
        let u = add(a, div(mul(a, a), add(ONE, root)));
        to_f64(ln1p_dd(u))
    };
    basic::copysign(v, x)
}

fn m_acosh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x < 1.0 {
        return NAN;
    }
    if x == 1.0 {
        return 0.0;
    }
    if x.is_infinite() {
        return x;
    }
    if x > 268_435_456.0 {
        return to_f64(add(ln_dd((x, 0.0)), LN2));
    }
    let root = dd::sqrt(mul(sub((x, 0.0), ONE), add((x, 0.0), ONE)));
    to_f64(ln_dd(add((x, 0.0), root)))
}

fn m_atanh(x: f64) -> f64 {
    if x.is_nan() || x == 0.0 {
        return x;
    }
    let ax = x.abs();
    if ax > 1.0 {
        return NAN;
    }
    if ax == 1.0 {
        return basic::copysign(INF, x);
    }
    if ax < 1e-9 {
        return x;
    }
    let u = div((2.0 * ax, 0.0), sub(ONE, (ax, 0.0)));
    basic::copysign(to_f64(scale(ln1p_dd(u), 0.5)), x)
}

unary!(sinh, sinhf, sinhl, m_sinh);
unary!(cosh, coshf, coshl, m_cosh);
unary!(tanh, tanhf, tanhl, m_tanh);
unary!(asinh, asinhf, asinhl, m_asinh);
unary!(acosh, acoshf, acoshl, m_acosh);
unary!(atanh, atanhf, atanhl, m_atanh);

// ── powers ───────────────────────────────────────────────────────────────────

fn is_integer(y: f64) -> bool {
    y.abs() >= 9_007_199_254_740_992.0 || basic::trunc(y) == y
}

fn is_odd_integer(y: f64) -> bool {
    y.abs() < 9_007_199_254_740_992.0 && basic::trunc(y) == y && (y as i64) & 1 == 1
}

fn m_pow(x: f64, y: f64) -> f64 {
    if y == 0.0 || x == 1.0 {
        return 1.0;
    }
    if x.is_nan() || y.is_nan() {
        return NAN;
    }
    let ax = x.abs();
    if y.is_infinite() {
        if ax == 1.0 {
            return 1.0;
        }
        return if (ax < 1.0) == (y > 0.0) { 0.0 } else { INF };
    }
    let odd = is_odd_integer(y);
    if x.is_infinite() {
        let mag = if y > 0.0 { INF } else { 0.0 };
        return if x < 0.0 && odd { -mag } else { mag };
    }
    if x == 0.0 {
        let mag = if y < 0.0 { INF } else { 0.0 };
        return if x.is_sign_negative() && odd {
            -mag
        } else {
            mag
        };
    }
    if x < 0.0 && !is_integer(y) {
        return NAN;
    }
    let negative = x < 0.0 && odd;
    let e = mul_f(ln_dd((ax, 0.0)), y);
    let v = if e.0 > 710.0 {
        INF
    } else if e.0 < -746.0 {
        0.0
    } else {
        let (m, k) = exp_parts(e);
        finish(m, k)
    };
    if negative { -v } else { v }
}

fn m_cbrt(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let (m, k) = exp_parts(div_f(ln_dd((x.abs(), 0.0)), 3.0));
    basic::copysign(finish(m, k), x)
}

fn m_hypot(x: f64, y: f64) -> f64 {
    if x.is_infinite() || y.is_infinite() {
        return INF;
    }
    if x.is_nan() || y.is_nan() {
        return NAN;
    }
    let (ax, ay) = (x.abs(), y.abs());
    let big = if ax > ay { ax } else { ay };
    if big == 0.0 {
        return 0.0;
    }
    let e = super::kernels::exponent_of(big);
    let a = (pow2(ax, -e), 0.0);
    let b = (pow2(ay, -e), 0.0);
    let r = dd::sqrt(add(mul(a, a), mul(b, b)));
    pow2(to_f64(r), e)
}

binary!(pow, powf, powl, m_pow);
unary!(cbrt, cbrtf, cbrtl, m_cbrt);
binary!(hypot, hypotf, hypotl, m_hypot);
unary!(exp, expf, expl, m_exp);
unary!(exp2, exp2f, exp2l, m_exp2);
unary!(__exp10, __exp10f, __exp10l, m_exp10);
unary!(expm1, expm1f, expm1l, m_expm1);
unary!(log, logf, logl, m_log);
unary!(log2, log2f, log2l, m_log2);
unary!(log10, log10f, log10l, m_log10);
unary!(log1p, log1pf, log1pl, m_log1p);

// ── error and gamma functions ────────────────────────────────────────────────

fn m_erf(x: f64) -> f64 {
    if x.is_nan() || x == 0.0 {
        return x;
    }
    erf_f64(x)
}

fn m_erfc(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    erfc_f64(x)
}

/// `(lgamma(x), sign of Gamma(x))`.
fn lgamma_sign(x: f64) -> (f64, i32) {
    if x.is_nan() {
        return (x, 1);
    }
    if x.is_infinite() {
        return (INF, 1);
    }
    if x == 0.0 {
        return (INF, 0);
    }
    if x == 1.0 || x == 2.0 {
        return (0.0, 1);
    }
    if x > 0.0 {
        if x > 2.5e305 {
            return (INF, 1);
        }
        return (to_f64(lgamma_pos((x, 0.0))), 1);
    }
    if basic::floor(x) == x {
        return (INF, 1);
    }
    let (s, _) = sin_cos_pi(x);
    let sign = if s.0 < 0.0 { -1 } else { 1 };
    let l = sub(ln_dd(div(PI, abs(s))), lgamma_pos(sub(ONE, (x, 0.0))));
    (to_f64(l), sign)
}

/// `signgam`, set by `lgamma`.
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals, static_mut_refs)]
pub(crate) static mut signgam: c_int = 0;

fn m_lgamma(x: f64) -> f64 {
    let (v, s) = lgamma_sign(x);
    // SAFETY: a plain global that C code reads after the call.
    unsafe { signgam = s };
    v
}

fn m_tgamma(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x.is_infinite() {
        return if x > 0.0 { INF } else { NAN };
    }
    if x == 0.0 {
        return basic::copysign(INF, x);
    }
    if x < 0.0 && basic::floor(x) == x {
        return NAN;
    }
    if x > 171.7 {
        return INF;
    }
    if x > 0.0 {
        let (m, k) = exp_parts(lgamma_pos((x, 0.0)));
        return finish(m, k);
    }
    if x < -190.0 {
        // Underflows; the sign follows sin(pi x).
        let (s, _) = sin_cos_pi(x);
        return if s.0 < 0.0 { -0.0 } else { 0.0 };
    }
    let (s, _) = sin_cos_pi(x);
    let (m, k) = exp_parts(lgamma_pos(sub(ONE, (x, 0.0))));
    let denom = mul(s, m);
    finish(div(PI, denom), -k)
}

unary!(erf, erff, erfl, m_erf);
unary!(erfc, erfcf, erfcl, m_erfc);
unary!(lgamma, lgammaf, lgammal, m_lgamma);
unary!(tgamma, tgammaf, tgammal, m_tgamma);

/// `lgamma_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn lgamma_r(x: f64, sign: *mut c_int) -> f64 {
    let (v, s) = lgamma_sign(x);
    if !sign.is_null() {
        unsafe { sign.write(s) };
    }
    v
}

/// `lgammaf_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn lgammaf_r(x: f32, sign: *mut c_int) -> f32 {
    // Darwin leaves the sign alone for zero, infinity and NaN here.
    let sign = if x == 0.0 || !x.is_finite() {
        core::ptr::null_mut()
    } else {
        sign
    };
    unsafe { lgamma_r(f64::from(x), sign) as f32 }
}

/// `lgammal_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn lgammal_r(x: f64, sign: *mut c_int) -> f64 {
    let sign = if x == 0.0 || !x.is_finite() {
        core::ptr::null_mut()
    } else {
        sign
    };
    unsafe { lgamma_r(x, sign) }
}

// ── rounding, remainders, scaling ────────────────────────────────────────────

macro_rules! asm_unary {
    ($d:ident, $f:ident, $l:ident, $imp:ident, $imp32:ident) => {
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $d(x: f64) -> f64 {
            basic::$imp(x)
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $f(x: f32) -> f32 {
            basic::$imp32(x)
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $l(x: f64) -> f64 {
            basic::$imp(x)
        }
    };
}

asm_unary!(floor, floorf, floorl, floor, floorf);
asm_unary!(ceil, ceilf, ceill, ceil, ceilf);
asm_unary!(trunc, truncf, truncl, trunc, truncf);
asm_unary!(round, roundf, roundl, round, roundf);
asm_unary!(rint, rintf, rintl, rint, rintf);
asm_unary!(nearbyint, nearbyintf, nearbyintl, nearbyint, nearbyintf);
asm_unary!(fabs, fabsf, fabsl, fabs, fabsf);
asm_unary!(sqrt, sqrtf, sqrtl, sqrt, sqrtf);

macro_rules! to_long {
    ($d:ident, $f:ident, $l:ident, $ll:ident, $llf:ident, $lll:ident, $imp:path) => {
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $d(x: f64) -> i64 {
            $imp(x)
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $f(x: f32) -> i64 {
            $imp(f64::from(x))
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $l(x: f64) -> i64 {
            $imp(x)
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $ll(x: f64) -> i64 {
            $imp(x)
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $llf(x: f32) -> i64 {
            $imp(f64::from(x))
        }
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $lll(x: f64) -> i64 {
            $imp(x)
        }
    };
}

to_long!(
    lround,
    lroundf,
    lroundl,
    llround,
    llroundf,
    llroundl,
    basic::lround
);
to_long!(
    lrint,
    lrintf,
    lrintl,
    llrint,
    llrintf,
    llrintl,
    basic::lrint
);

binary!(fmod, fmodf, fmodl, basic::fmod);
binary!(copysign, copysignf, copysignl, basic::copysign);
binary!(fdim, fdimf, fdiml, basic::fdim);
binary!(fmax, fmaxf, fmaxl, basic::fmax);
binary!(fmin, fminf, fminl, basic::fmin);

/// `nextafter`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nextafter(x: f64, y: f64) -> f64 {
    basic::nextafter(x, y)
}

/// `nextafterl`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nextafterl(x: f64, y: f64) -> f64 {
    basic::nextafter(x, y)
}

/// `nexttoward`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nexttoward(x: f64, y: f64) -> f64 {
    basic::nextafter(x, y)
}

/// `nexttowardl`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nexttowardl(x: f64, y: f64) -> f64 {
    basic::nextafter(x, y)
}

fn m_remainder(x: f64, y: f64) -> f64 {
    basic::remquo(x, y).0
}

binary!(remainder, remainderf, remainderl, m_remainder);

/// `remquo`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn remquo(x: f64, y: f64, quo: *mut c_int) -> f64 {
    let (r, q) = basic::remquo(x, y);
    if !quo.is_null() {
        unsafe { quo.write(q) };
    }
    r
}

/// `remquof`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn remquof(x: f32, y: f32, quo: *mut c_int) -> f32 {
    let (r, q) = basic::remquo_bits(f64::from(x), f64::from(y), 0x7fff_ffff);
    if !quo.is_null() {
        unsafe { quo.write(q) };
    }
    r as f32
}

/// `remquol`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn remquol(x: f64, y: f64, quo: *mut c_int) -> f64 {
    unsafe { remquo(x, y, quo) }
}

/// `nextafterf` (steps in single precision).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nextafterf(x: f32, y: f32) -> f32 {
    basic::nextafterf(x, y)
}

/// `nexttowardf` (second argument is a `long double`, a `double` here).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nexttowardf(x: f32, y: f64) -> f32 {
    if x.is_nan() || y.is_nan() {
        return x + y as f32;
    }
    let xd = f64::from(x);
    if xd == y {
        return y as f32;
    }
    basic::nextafterf(
        x,
        if y > xd {
            f32::INFINITY
        } else {
            f32::NEG_INFINITY
        },
    )
}

/// `fma`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fma(a: f64, b: f64, c: f64) -> f64 {
    basic::fma(a, b, c)
}

/// `fmaf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fmaf(a: f32, b: f32, c: f32) -> f32 {
    basic::fmaf(a, b, c)
}

/// `fmal`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fmal(a: f64, b: f64, c: f64) -> f64 {
    basic::fma(a, b, c)
}

unary!(logb, logbf, logbl, basic::logb);

/// `ilogb`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ilogb(x: f64) -> c_int {
    basic::ilogb(x)
}

/// `ilogbf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ilogbf(x: f32) -> c_int {
    basic::ilogb(f64::from(x))
}

/// `ilogbl`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ilogbl(x: f64) -> c_int {
    basic::ilogb(x)
}

/// `frexp`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn frexp(x: f64, exp: *mut c_int) -> f64 {
    let (f, e) = basic::frexp(x);
    if !exp.is_null() {
        unsafe { exp.write(e) };
    }
    f
}

/// `frexpf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn frexpf(x: f32, exp: *mut c_int) -> f32 {
    unsafe { frexp(f64::from(x), exp) as f32 }
}

/// `frexpl`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn frexpl(x: f64, exp: *mut c_int) -> f64 {
    unsafe { frexp(x, exp) }
}

/// `ldexp`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ldexp(x: f64, n: c_int) -> f64 {
    basic::ldexp(x, i64::from(n))
}

/// `ldexpf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ldexpf(x: f32, n: c_int) -> f32 {
    basic::ldexp(f64::from(x), i64::from(n)) as f32
}

/// `ldexpl`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ldexpl(x: f64, n: c_int) -> f64 {
    basic::ldexp(x, i64::from(n))
}

macro_rules! scalbn_names {
    ($($name:ident: $t:ty => $conv:expr, $arg:ty),* $(,)?) => {
        $(
            #[unsafe(no_mangle)]
            pub(crate) unsafe extern "C" fn $name(x: $t, n: $arg) -> $t {
                $conv(x, n)
            }
        )*
    };
}

scalbn_names! {
    scalbn: f64 => |x: f64, n: c_int| basic::ldexp(x, i64::from(n)), c_int,
    scalbnf: f32 => |x: f32, n: c_int| basic::ldexp(f64::from(x), i64::from(n)) as f32, c_int,
    scalbnl: f64 => |x: f64, n: c_int| basic::ldexp(x, i64::from(n)), c_int,
    scalbln: f64 => |x: f64, n: i64| basic::ldexp(x, n), i64,
    scalblnf: f32 => |x: f32, n: i64| basic::ldexp(f64::from(x), n) as f32, i64,
    scalblnl: f64 => |x: f64, n: i64| basic::ldexp(x, n), i64,
}

/// `modf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn modf(x: f64, ip: *mut f64) -> f64 {
    let (frac, int) = modf_parts(x);
    if !ip.is_null() {
        unsafe { ip.write(int) };
    }
    frac
}

fn modf_parts(x: f64) -> (f64, f64) {
    if x.is_nan() {
        return (x, x);
    }
    if x.is_infinite() {
        return (basic::copysign(0.0, x), x);
    }
    let int = basic::trunc(x);
    let frac = x - int;
    (
        if frac == 0.0 {
            basic::copysign(0.0, x)
        } else {
            frac
        },
        int,
    )
}

/// `modff`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn modff(x: f32, ip: *mut f32) -> f32 {
    let (frac, int) = modf_parts(f64::from(x));
    if !ip.is_null() {
        unsafe { ip.write(int as f32) };
    }
    frac as f32
}

/// `modfl`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn modfl(x: f64, ip: *mut f64) -> f64 {
    unsafe { modf(x, ip) }
}

/// Payload of `nan("tag")`: the tag read as a C integer (base from its prefix),
/// or none when it is not entirely one.
fn nan_payload(tag: *const core::ffi::c_char) -> u64 {
    if tag.is_null() {
        return 0;
    }
    // SAFETY: the caller passes a C string.
    let bytes = unsafe { core::ffi::CStr::from_ptr(tag) }.to_bytes();
    let (digits, base) = match bytes {
        [b'0', b'x' | b'X', rest @ ..] => (rest, 16),
        [b'0', rest @ ..] if !rest.is_empty() => (rest, 8),
        _ => (bytes, 10),
    };
    if digits.is_empty() {
        return 0;
    }
    let mut v: u64 = 0;
    for &c in digits {
        let Some(d) = char::from(c).to_digit(base) else {
            return 0;
        };
        v = v.wrapping_mul(u64::from(base)).wrapping_add(u64::from(d));
    }
    v
}

/// `nan`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nan(tag: *const core::ffi::c_char) -> f64 {
    f64::from_bits(0x7ff8_0000_0000_0000 | (nan_payload(tag) & 0x0007_ffff_ffff_ffff))
}

/// `nanf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nanf(tag: *const core::ffi::c_char) -> f32 {
    f32::from_bits(0x7fc0_0000 | (u32::try_from(nan_payload(tag) & 0x003f_ffff).unwrap_or(0)))
}

/// `nanl`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nanl(tag: *const core::ffi::c_char) -> f64 {
    unsafe { nan(tag) }
}

// ── classification helpers the compiler calls ────────────────────────────────

fn classify(x: f64) -> c_int {
    if x.is_nan() {
        1
    } else if x.is_infinite() {
        2
    } else if x == 0.0 {
        3
    } else if x.is_normal() {
        4
    } else {
        5
    }
}

/// `__fpclassifyd`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn __fpclassifyd(x: f64) -> c_int {
    classify(x)
}

/// `__fpclassifyf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn __fpclassifyf(x: f32) -> c_int {
    if x.is_normal() {
        4
    } else if x.is_nan() || x.is_infinite() || x == 0.0 {
        classify(f64::from(x))
    } else {
        5
    }
}

macro_rules! predicates {
    ($($d:ident, $f:ident: |$x:ident| $e:expr),* $(,)?) => {
        $(
            #[unsafe(no_mangle)]
            pub(crate) unsafe extern "C" fn $d($x: f64) -> c_int {
                c_int::from($e)
            }
            #[unsafe(no_mangle)]
            pub(crate) unsafe extern "C" fn $f(x: f32) -> c_int {
                let $x = f64::from(x);
                c_int::from($e)
            }
        )*
    };
}

predicates! {
    __isfinited, __isfinitef: |x| x.is_finite(),
    __isinfd, __isinff: |x| x.is_infinite(),
    __isnand, __isnanf: |x| x.is_nan(),
    // Darwin calls every non-zero finite value normal here, subnormals included.
    __isnormald, __isnormalf: |x| x.is_finite() && x != 0.0,
    __signbitd, __signbitf: |x| x.is_sign_negative(),
}
