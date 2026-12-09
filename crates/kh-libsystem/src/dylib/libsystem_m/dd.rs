//! Double-double arithmetic (about 106 bits) for the elementary functions.
//!
//! Every transcendental function is evaluated in this precision and rounded
//! once, so results are correctly rounded except in vanishingly rare cases.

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

/// `(high, low)` with `high = fl(high + low)`.
pub(crate) type Dd = (f64, f64);

pub(crate) const ZERO: Dd = (0.0, 0.0);
pub(crate) const ONE: Dd = (1.0, 0.0);

pub(crate) fn two_sum(a: f64, b: f64) -> Dd {
    let s = a + b;
    let bb = s - a;
    (s, (a - (s - bb)) + (b - bb))
}

pub(crate) fn two_prod(a: f64, b: f64) -> Dd {
    let p = a * b;
    (p, fma(a, b, -p))
}

/// Fused multiply-add (`a * b + c` rounded once).
pub(crate) fn fma(a: f64, b: f64, c: f64) -> f64 {
    let r: f64;
    // SAFETY: a plain floating-point instruction without side effects.
    unsafe {
        core::arch::asm!("fmadd {r:d}, {a:d}, {b:d}, {c:d}", r = lateout(vreg) r, a = in(vreg) a, b = in(vreg) b, c = in(vreg) c, options(pure, nomem, nostack));
    }
    r
}

pub(crate) fn add(a: Dd, b: Dd) -> Dd {
    let (s, e) = two_sum(a.0, b.0);
    let (t, f) = two_sum(a.1, b.1);
    let e = e + t;
    let (s, e) = two_sum(s, e);
    two_sum(s, e + f)
}

pub(crate) fn neg(a: Dd) -> Dd {
    (-a.0, -a.1)
}

pub(crate) fn sub(a: Dd, b: Dd) -> Dd {
    add(a, neg(b))
}

pub(crate) fn mul(a: Dd, b: Dd) -> Dd {
    let (p, e) = two_prod(a.0, b.0);
    let e = e + (a.0 * b.1 + a.1 * b.0);
    two_sum(p, e)
}

pub(crate) fn mul_f(a: Dd, b: f64) -> Dd {
    let (p, e) = two_prod(a.0, b);
    two_sum(p, e + a.1 * b)
}

pub(crate) fn div(a: Dd, b: Dd) -> Dd {
    let q1 = a.0 / b.0;
    let r = sub(a, mul_f(b, q1));
    let q2 = r.0 / b.0;
    let r = sub(r, mul_f(b, q2));
    let q3 = r.0 / b.0;
    let (s, e) = two_sum(q1, q2);
    two_sum(s, e + q3)
}

pub(crate) fn div_f(a: Dd, b: f64) -> Dd {
    div(a, (b, 0.0))
}

/// Square root of a positive value.
pub(crate) fn sqrt(a: Dd) -> Dd {
    if a.0 <= 0.0 {
        return ZERO;
    }
    let x = sqrt_f64(a.0);
    // One Newton step in double-double: x + (a - x*x) / (2x).
    let xx = two_prod(x, x);
    let r = sub(a, xx);
    let corr = r.0 / (2.0 * x);
    two_sum(x, corr)
}

/// Hardware square root.
pub(crate) fn sqrt_f64(x: f64) -> f64 {
    let r: f64;
    // SAFETY: a plain floating-point instruction without side effects.
    unsafe {
        core::arch::asm!("fsqrt {r:d}, {x:d}", r = lateout(vreg) r, x = in(vreg) x, options(pure, nomem, nostack));
    }
    r
}

pub(crate) fn abs(a: Dd) -> Dd {
    if a.0 < 0.0 { neg(a) } else { a }
}

/// Multiplies by a power of two (exact unless the result leaves the normal range).
pub(crate) fn scale(a: Dd, p: f64) -> Dd {
    (a.0 * p, a.1 * p)
}

/// `a` rounded to a single double.
pub(crate) fn to_f64(a: Dd) -> f64 {
    a.0 + a.1
}
