//! Elementary-function kernels in double-double arithmetic.
//!
//! Each kernel returns a double-double that the exported function rounds once.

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

use super::consts::{HALF_LN_2PI, LN2, PI, PI_2, PIO2_PARTS, TWO_OVER_PI};
use super::dd::{self, Dd, ONE, ZERO, add, div, div_f, mul, mul_f, neg, scale, sub, two_prod};

// ── exact scaling and small helpers ──────────────────────────────────────────

/// `x * 2^n`, rounded once (also into the subnormal range).
pub(crate) fn scalbn(mut x: f64, mut n: i32) -> f64 {
    let p1023 = f64::from_bits(0x7fe0_0000_0000_0000);
    let pm1022 = f64::from_bits(0x0010_0000_0000_0000);
    let p53 = 9_007_199_254_740_992.0;
    if n > 1023 {
        x *= p1023;
        n -= 1023;
        if n > 1023 {
            x *= p1023;
            n -= 1023;
            if n > 1023 {
                n = 1023;
            }
        }
    } else if n < -1022 {
        x *= pm1022 * p53;
        n += 1022 - 53;
        if n < -1022 {
            x *= pm1022 * p53;
            n += 1022 - 53;
            if n < -1022 {
                n = -1022;
            }
        }
    }
    x * f64::from_bits(u64::try_from(0x3ff + n).unwrap_or(0) << 52)
}

pub(crate) fn exponent_of(x: f64) -> i32 {
    let bits = x.to_bits();
    let e = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    if e == 0 {
        // subnormal
        let lz = i32::try_from((bits << 12).leading_zeros()).unwrap_or(0);
        -1023 - lz
    } else {
        e - 1023
    }
}

fn round_to_i32(x: f64) -> i32 {
    // |x| is small wherever this is used.
    let r = if x >= 0.0 { x + 0.5 } else { x - 0.5 };
    r as i32
}

// ── exp ──────────────────────────────────────────────────────────────────────

/// `e^r - 1` for `|r| <= 0.5`, accurate in the relative sense.
fn expm1_small(r: Dd) -> Dd {
    let s = scale(r, 1.0 / 16.0);
    let mut term = s;
    let mut sum = s;
    for n in 2..=15 {
        term = div_f(mul(term, s), f64::from(n));
        sum = add(sum, term);
    }
    // (1 + E)^2 - 1 = 2E + E^2, four times.
    for _ in 0..4 {
        sum = add(scale(sum, 2.0), mul(sum, sum));
    }
    sum
}

/// `exp(x) = m * 2^k` with `m` near 1 (`x` finite, `|x| < 1500`).
pub(crate) fn exp_parts(x: Dd) -> (Dd, i32) {
    let k = round_to_i32(x.0 / LN2.0);
    let r = sub(x, mul_f(LN2, f64::from(k)));
    (add(ONE, expm1_small(r)), k)
}

/// `exp(x) - 1` for finite `x` (|x| < 710).
pub(crate) fn expm1_dd(x: Dd) -> Dd {
    if x.0.abs() < 0.5 {
        return expm1_small(x);
    }
    let (m, k) = exp_parts(x);
    let scaled = scale_dd_exp(m, k);
    sub(scaled, ONE)
}

/// `m * 2^k` rounded once to a double, also when the result is subnormal.
pub(crate) fn finish(m: Dd, k: i32) -> f64 {
    let e = exponent_of(m.0) + k;
    if e >= -1022 {
        return scalbn(m.0 + m.1, k);
    }
    if e < -1076 {
        return 0.0;
    }
    // Express the value in units of 2^-1074 and round that to an integer.
    let v = (scalbn(m.0, k + 1074), scalbn(m.1, k + 1074));
    let a = round_even(v.0);
    let frac = (v.0 - a) + v.1;
    let a = if frac > 0.5 || (frac == 0.5 && a % 2.0 != 0.0) {
        a + 1.0
    } else if frac < -0.5 || (frac == -0.5 && a % 2.0 != 0.0) {
        a - 1.0
    } else {
        a
    };
    scalbn(a, -1074)
}

/// `m * 2^k` for a double-double (moderate `k`).
pub(crate) fn scale_dd_exp(m: Dd, k: i32) -> Dd {
    (scalbn(m.0, k), scalbn(m.1, k))
}

// ── log ──────────────────────────────────────────────────────────────────────

/// Natural logarithm of a finite positive double-double.
pub(crate) fn ln_dd(x: Dd) -> Dd {
    let mut e = exponent_of(x.0);
    let mut m = (scalbn(x.0, -e), scalbn(x.1, -e));
    if m.0 > core::f64::consts::SQRT_2 {
        m = scale(m, 0.5);
        e += 1;
    }
    let f = div(sub(m, ONE), add(m, ONE));
    let f2 = mul(f, f);
    let mut sum = ZERO;
    let mut k = 23_u32;
    loop {
        let coef = div_f(ONE, f64::from(2 * k + 1));
        sum = add(mul(sum, f2), coef);
        if k == 0 {
            break;
        }
        k -= 1;
    }
    let ln = scale(mul(f, sum), 2.0);
    add(mul_f(LN2, f64::from(e)), ln)
}

/// `ln(1 + x)` for finite `x > -1`, relative accuracy preserved for small `x`.
pub(crate) fn ln1p_dd(x: Dd) -> Dd {
    if x.0.abs() < 0.25 {
        // 2 atanh(x / (2 + x)) as a series.
        let f = div(x, add((2.0, 0.0), x));
        let f2 = mul(f, f);
        let mut sum = ZERO;
        let mut k = 40_u32;
        loop {
            let coef = div_f(ONE, f64::from(2 * k + 1));
            sum = add(mul(sum, f2), coef);
            if k == 0 {
                break;
            }
            k -= 1;
        }
        return scale(mul(f, sum), 2.0);
    }
    ln_dd(add(ONE, x))
}

// ── argument reduction for the trigonometric functions ───────────────────────

fn u64_to_dd(v: u64) -> Dd {
    let hi = (v >> 32) as f64 * 4_294_967_296.0;
    let lo = (v & 0xffff_ffff) as f64;
    dd::two_sum(hi, lo)
}

/// Bits `[pos, pos + n)` of a little-endian word array (`n <= 64`).
fn get_bits(words: &[u64], pos: usize, n: usize) -> u64 {
    let w = pos / 64;
    let b = pos % 64;
    let lo = words.get(w).copied().unwrap_or(0) >> b;
    let hi = if b == 0 {
        0
    } else {
        words.get(w + 1).copied().unwrap_or(0) << (64 - b)
    };
    let v = lo | hi;
    if n >= 64 { v } else { v & ((1_u64 << n) - 1) }
}

/// `(q, r)` with `x = q * pi/2 + r` (q mod 4), for finite `x >= 2^20`.
fn payne_hanek(x: f64) -> (u32, Dd) {
    let bits = x.to_bits();
    let e = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(0) - 1075;
    let m = (bits & 0x000f_ffff_ffff_ffff) | (1 << 52);
    // m * W where W = 2/pi * 2^1664, little-endian words.
    let mut prod = [0_u64; 27];
    let mut carry = 0_u128;
    for j in 0..26 {
        let w = u128::from(TWO_OVER_PI[25 - j]);
        let t = w * u128::from(m) + carry;
        prod[j] = t as u64;
        carry = t >> 64;
    }
    prod[26] = carry as u64;
    let sh = usize::try_from(1664 - e).unwrap_or(0);
    let int = get_bits(&prod, sh, 2);
    let mut frac = [
        get_bits(&prod, sh - 64, 64),
        get_bits(&prod, sh - 128, 64),
        get_bits(&prod, sh - 192, 64),
    ];
    let mut q = u32::try_from(int).unwrap_or(0);
    let mut negative = false;
    if frac[0] >> 63 != 0 {
        // fraction >= 1/2: take q + 1 and the negative remainder.
        q = (q + 1) & 3;
        negative = true;
        // two's complement of the 192-bit fraction
        let mut borrow = 1_u64;
        for w in frac.iter_mut().rev() {
            let (v, c) = (!*w).overflowing_add(borrow);
            *w = v;
            borrow = u64::from(c);
        }
    }
    if frac == [0, 0, 0] {
        return (q, ZERO);
    }
    // Normalise the 192-bit value so its top bit is set.
    let lead = if frac[0] != 0 {
        frac[0].leading_zeros()
    } else if frac[1] != 0 {
        64 + frac[1].leading_zeros()
    } else {
        128 + frac[2].leading_zeros()
    };
    let mut n = frac;
    let word_shift = (lead / 64) as usize;
    let bit_shift = lead % 64;
    let mut shifted = [0_u64; 3];
    for i in 0..3 {
        let src = i + word_shift;
        let hi = n.get(src).copied().unwrap_or(0);
        let lo = n.get(src + 1).copied().unwrap_or(0);
        shifted[i] = if bit_shift == 0 {
            hi
        } else {
            (hi << bit_shift) | (lo >> (64 - bit_shift))
        };
    }
    n = shifted;
    let value = add(
        scale(u64_to_dd(n[0]), scalbn(1.0, -64)),
        scale(u64_to_dd(n[1]), scalbn(1.0, -128)),
    );
    let value = (
        scalbn(value.0, -i32::try_from(lead).unwrap_or(0)),
        scalbn(value.1, -i32::try_from(lead).unwrap_or(0)),
    );
    let r = mul(value, PI_2);
    (q, if negative { neg(r) } else { r })
}

/// `(q, r)` with `x = q * pi/2 + r`, `|r| <= pi/4` (q mod 4), for finite `x >= 0`.
pub(crate) fn reduce(x: f64) -> (u32, Dd) {
    if x <= core::f64::consts::FRAC_PI_4 {
        return (0, (x, 0.0));
    }
    if x >= 1_048_576.0 {
        return payne_hanek(x);
    }
    let k = round_even(x * core::f64::consts::FRAC_2_PI);
    let mut r = sub((x, 0.0), two_prod(k, PIO2_PARTS[0]));
    r = sub(r, two_prod(k, PIO2_PARTS[1]));
    r = sub(r, (k * PIO2_PARTS[2], 0.0));
    (u32::try_from(k as i64 & 3).unwrap_or(0), r)
}

/// Round to nearest, ties to even (hardware instruction).
pub(crate) fn round_even(x: f64) -> f64 {
    let r: f64;
    // SAFETY: a plain floating-point instruction without side effects.
    unsafe {
        core::arch::asm!("frintn {r:d}, {x:d}", r = lateout(vreg) r, x = in(vreg) x, options(pure, nomem, nostack));
    }
    r
}

/// `(sin r, cos r)` for `|r| <= 0.8`.
pub(crate) fn sin_cos_taylor(r: Dd) -> (Dd, Dd) {
    let r2 = mul(r, r);
    let mut term = r;
    let mut sin = r;
    for n in 1..=16 {
        let d = f64::from((2 * n) * (2 * n + 1));
        term = neg(div_f(mul(term, r2), d));
        sin = add(sin, term);
    }
    let mut term = ONE;
    let mut cos = ONE;
    for n in 1..=16 {
        let d = f64::from((2 * n - 1) * (2 * n));
        term = neg(div_f(mul(term, r2), d));
        cos = add(cos, term);
    }
    (sin, cos)
}

/// `(sin, cos)` of `x * pi` (exact at the multiples of 1/2).
pub(crate) fn sin_cos_pi(x: f64) -> (Dd, Dd) {
    let ax = x.abs();
    let t = fmod_exact(ax, 2.0);
    let k = round_even(t * 2.0);
    let r = mul(((t - k * 0.5), 0.0), PI);
    let (s, c) = if r.0 == 0.0 {
        (ZERO, ONE)
    } else {
        sin_cos_taylor(r)
    };
    let (s, c) = match (k as i64) & 3 {
        0 => (s, c),
        1 => (c, neg(s)),
        2 => (neg(s), neg(c)),
        _ => (neg(c), s),
    };
    if x < 0.0 { (neg(s), c) } else { (s, c) }
}

/// Exact `x mod y` for finite `x >= 0`, `y > 0` (used with small `y`).
pub(crate) fn fmod_exact(x: f64, y: f64) -> f64 {
    super::basic::fmod_core(x, y).0
}

/// `(sin x, cos x)` for finite `x`.
pub(crate) fn sin_cos(x: f64) -> (Dd, Dd) {
    let ax = x.abs();
    let (q, r) = reduce(ax);
    let (s, c) = sin_cos_taylor(r);
    let (s, c) = match q {
        0 => (s, c),
        1 => (c, neg(s)),
        2 => (neg(s), neg(c)),
        _ => (neg(c), s),
    };
    if x < 0.0 { (neg(s), c) } else { (s, c) }
}

// ── arctangent ───────────────────────────────────────────────────────────────

/// `atan(x)` for a double-double `x >= 0`.
pub(crate) fn atan_dd(x: Dd) -> Dd {
    if x.0 > 1.0 {
        return sub(PI_2, atan_dd(div(ONE, x)));
    }
    let mut x = x;
    for _ in 0..5 {
        let root = dd::sqrt(add(ONE, mul(x, x)));
        x = div(x, add(ONE, root));
    }
    let x2 = mul(x, x);
    let mut sum = ZERO;
    let mut n = 12_u32;
    loop {
        let coef = div_f(ONE, f64::from(2 * n + 1));
        let sign = if n % 2 == 0 { 1.0 } else { -1.0 };
        sum = add(mul(sum, x2), mul_f(coef, sign));
        if n == 0 {
            break;
        }
        n -= 1;
    }
    scale(mul(x, sum), 32.0)
}

// ── error function ───────────────────────────────────────────────────────────

/// `erf(x)` for `0 <= x < 3` by its Taylor series.
fn erf_series(x: f64) -> Dd {
    let xd = (x, 0.0);
    let x2 = mul(xd, xd);
    let mut term = xd; // x^(2n+1) / n!
    let mut sum = xd;
    let mut n = 1_u32;
    loop {
        term = neg(div_f(mul(term, x2), f64::from(n)));
        let t = div_f(term, f64::from(2 * n + 1));
        sum = add(sum, t);
        if t.0.abs() < 1e-36 * sum.0.abs() || n > 150 {
            break;
        }
        n += 1;
    }
    mul(sum, super::consts::TWO_OVER_SQRT_PI)
}

/// `erfc(x)` for `x >= 2` through the continued fraction; returns `(m, k)` with
/// the value `m * 2^k`.
fn erfc_cf(x: f64) -> (Dd, i32) {
    let xd = (x, 0.0);
    // erfc(x) = exp(-x^2) / sqrt(pi) / (x + (1/2)/(x + 1/(x + (3/2)/(x + ...))))
    let mut t = xd;
    for i in (1..=300).rev() {
        t = add(xd, div((f64::from(i) * 0.5, 0.0), t));
    }
    let x2 = two_prod(x, x);
    let (e, k) = exp_parts(neg(x2));
    let v = div(div(e, super::consts::SQRT_PI), t);
    (v, k)
}

/// `erf(x)`.
pub(crate) fn erf_f64(x: f64) -> f64 {
    let ax = x.abs();
    let v = if ax < 2.5 {
        dd::to_f64(erf_series(ax))
    } else if ax < 6.0 {
        let (m, k) = erfc_cf(ax);
        let c = scale_dd_exp(m, k);
        dd::to_f64(sub(ONE, c))
    } else {
        1.0
    };
    if x < 0.0 { -v } else { v }
}

/// `erfc(x)`.
pub(crate) fn erfc_f64(x: f64) -> f64 {
    if x < 2.5 {
        if x < -6.0 {
            return 2.0;
        }
        let e = if x >= 0.0 {
            erf_series_or_cf(x)
        } else {
            neg(erf_series_or_cf(-x))
        };
        return dd::to_f64(sub(ONE, e));
    }
    if x > 27.3 {
        return 0.0;
    }
    let (m, k) = erfc_cf(x);
    scalbn(m.0 + m.1, k)
}

fn erf_series_or_cf(ax: f64) -> Dd {
    if ax < 2.5 {
        erf_series(ax)
    } else {
        let (m, k) = erfc_cf(ax);
        sub(ONE, scale_dd_exp(m, k))
    }
}

// ── gamma ────────────────────────────────────────────────────────────────────

/// Bernoulli numbers `B_2k` as `(numerator, denominator)`, `k = 1..=13`.
const BERNOULLI: [(f64, f64); 13] = [
    (1.0, 6.0),
    (-1.0, 30.0),
    (1.0, 42.0),
    (-1.0, 30.0),
    (5.0, 66.0),
    (-691.0, 2730.0),
    (7.0, 6.0),
    (-3617.0, 510.0),
    (43867.0, 798.0),
    (-174_611.0, 330.0),
    (854_513.0, 138.0),
    (-236_364_091.0, 2730.0),
    (8_553_103.0, 6.0),
];

/// `ln(Gamma(x))` for `x > 0` (finite).
pub(crate) fn lgamma_pos(x: Dd) -> Dd {
    let mut z = x;
    let mut prod = ONE;
    while z.0 < 40.0 {
        prod = mul(prod, z);
        z = add(z, ONE);
    }
    let ln_z = ln_dd(z);
    let mut res = sub(mul(sub(z, (0.5, 0.0)), ln_z), z);
    res = add(res, HALF_LN_2PI);
    // Stirling series.
    let inv = div(ONE, z);
    let inv2 = mul(inv, inv);
    let mut pow = inv; // z^-(2k-1)
    for (k, (num, den)) in BERNOULLI.iter().enumerate() {
        let kk = f64::from(u32::try_from(k + 1).unwrap_or(1));
        let coef = div_f(div((*num, 0.0), (*den, 0.0)), 2.0 * kk * (2.0 * kk - 1.0));
        res = add(res, mul(coef, pow));
        pow = mul(pow, inv2);
    }
    sub(res, ln_dd(prod))
}
