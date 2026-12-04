//! Correctly rounded `strtod` / `strtof` / `strtold` / `atof`.
//!
//! Decimal input is converted exactly: the digits become a big integer `D` and
//! the value `D·10^E` is turned into `N·2^e` with big-integer arithmetic (a
//! multiply by `5^E`, or a shift and repeated division by `5^m` with a sticky
//! bit), then rounded to nearest-even at the target precision, subnormals
//! included. Hex floats, `inf`/`infinity` and `nan(n-char-sequence)` follow
//! C11 7.22.1.3. Public specification only; behaviour (ERANGE cases, end
//! pointers) is checked against the macOS oracle `tests/golden/strtod`.

// Fixed-size digit/limb buffers with explicit bounds checks at the loops that
// fill them; the checked-index form would obscure the arithmetic.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::integer_division,
    clippy::unreadable_literal,
    clippy::bool_to_int_with_if
)]

use core::ffi::{c_char, c_int};

const ERANGE: c_int = 34;
const LIMBS: usize = 200;
const MAX_DIGITS: usize = 780;

/// Target floating-point format.
#[derive(Clone, Copy)]
struct Format {
    /// Significand bits including the implicit one (53 / 24).
    mant_bits: i32,
    /// Exponent of the least significant subnormal bit (-1074 / -149).
    min_exp: i32,
    /// Largest unbiased exponent (1023 / 127).
    max_exp: i32,
    /// Exponent bias + mantissa fraction bits (1075 / 150), for field encoding.
    field_bias: i32,
}

const F64: Format = Format {
    mant_bits: 53,
    min_exp: -1074,
    max_exp: 1023,
    field_bias: 1075,
};
const F32: Format = Format {
    mant_bits: 24,
    min_exp: -149,
    max_exp: 127,
    field_bias: 150,
};

/// Little-endian base-2^32 unsigned integer.
struct Big {
    d: [u32; LIMBS],
    n: usize,
}

impl Big {
    fn zero() -> Self {
        Self {
            d: [0; LIMBS],
            n: 0,
        }
    }

    fn from_u64(v: u64) -> Self {
        let mut b = Self::zero();
        b.d[0] = v as u32;
        b.d[1] = (v >> 32) as u32;
        b.n = if b.d[1] != 0 {
            2
        } else if b.d[0] != 0 {
            1
        } else {
            0
        };
        b
    }

    fn is_zero(&self) -> bool {
        self.n == 0
    }

    fn trim(&mut self) {
        while self.n > 0 && self.d[self.n - 1] == 0 {
            self.n -= 1;
        }
    }

    fn mul_small(&mut self, m: u32) {
        let mut carry = 0_u64;
        for i in 0..self.n {
            let t = u64::from(self.d[i]) * u64::from(m) + carry;
            self.d[i] = t as u32;
            carry = t >> 32;
        }
        if carry != 0 && self.n < LIMBS {
            self.d[self.n] = carry as u32;
            self.n += 1;
        }
    }

    fn add_small(&mut self, a: u32) {
        let mut carry = u64::from(a);
        for i in 0..self.n {
            if carry == 0 {
                return;
            }
            let t = u64::from(self.d[i]) + carry;
            self.d[i] = t as u32;
            carry = t >> 32;
        }
        if carry != 0 && self.n < LIMBS {
            self.d[self.n] = carry as u32;
            self.n += 1;
        }
    }

    fn mul_pow5(&mut self, mut k: u32) {
        while k >= 13 {
            self.mul_small(1_220_703_125);
            k -= 13;
        }
        while k > 0 {
            self.mul_small(5);
            k -= 1;
        }
    }

    fn shl(&mut self, bits: u32) {
        let limbs = (bits / 32) as usize;
        let rem = bits % 32;
        if self.is_zero() {
            return;
        }
        let new_n = (self.n + limbs + 1).min(LIMBS);
        for i in (0..new_n).rev() {
            let lo = if i >= limbs { self.d[i - limbs] } else { 0 };
            let lo_prev = if i > limbs { self.d[i - limbs - 1] } else { 0 };
            self.d[i] = if rem == 0 {
                lo
            } else {
                (lo << rem) | (lo_prev >> (32 - rem))
            };
        }
        self.n = new_n;
        self.trim();
    }

    /// Divides by `m`, returning the remainder.
    fn div_small(&mut self, m: u32) -> u32 {
        let mut rem = 0_u64;
        for i in (0..self.n).rev() {
            let cur = (rem << 32) | u64::from(self.d[i]);
            self.d[i] = (cur / u64::from(m)) as u32;
            rem = cur % u64::from(m);
        }
        self.trim();
        rem as u32
    }

    fn bit_len(&self) -> i32 {
        if self.n == 0 {
            return 0;
        }
        (self.n as i32 - 1) * 32 + (32 - self.d[self.n - 1].leading_zeros() as i32)
    }

    fn bit(&self, i: i32) -> bool {
        if i < 0 {
            return false;
        }
        let limb = (i / 32) as usize;
        limb < self.n && (self.d[limb] >> (i % 32)) & 1 == 1
    }

    /// Any bit below position `i` set?
    fn any_below(&self, i: i32) -> bool {
        if i <= 0 {
            return false;
        }
        let limb = (i / 32) as usize;
        if self.d.iter().take(limb.min(self.n)).any(|&w| w != 0) {
            return true;
        }
        let rem = i % 32;
        limb < self.n && rem != 0 && self.d[limb] & ((1_u32 << rem) - 1) != 0
    }

    /// `self >> shift` as u64 (caller guarantees it fits).
    fn shr_u64(&self, shift: i32) -> u64 {
        let mut v = 0_u64;
        for k in 0..64 {
            if self.bit(shift + k) {
                v |= 1 << k;
            }
        }
        v
    }
}

/// Result of rounding: IEEE bits and whether the value overflowed / was inexact.
struct Rounded {
    bits: u64,
    overflow: bool,
    inexact: bool,
    subnormal_or_zero: bool,
}

/// Rounds `n·2^e2` (plus a sticky bit for discarded nonzero low digits) to `fmt`.
fn round_to_format(n: &Big, e2: i32, sticky: bool, fmt: Format) -> Rounded {
    let len = n.bit_len();
    let shift = (len - fmt.mant_bits).max(fmt.min_exp - e2);
    let (m, inexact) = if shift <= 0 {
        (n.shr_u64(0) << (-shift) as u32, sticky)
    } else {
        let q = if shift >= len + 2 {
            0
        } else {
            n.shr_u64(shift)
        };
        let half = n.bit(shift - 1);
        let rest = n.any_below(shift - 1) || sticky;
        let up = half && (rest || q & 1 == 1);
        (q + u64::from(up), half || rest)
    };
    let mut m = m;
    let mut lsb_exp = e2 + shift;
    if m == 1_u64 << fmt.mant_bits {
        m >>= 1;
        lsb_exp += 1;
    }
    if m == 0 {
        return Rounded {
            bits: 0,
            overflow: false,
            inexact,
            subnormal_or_zero: true,
        };
    }
    let top = lsb_exp + (64 - m.leading_zeros() as i32) - 1;
    if top > fmt.max_exp {
        return Rounded {
            bits: 0,
            overflow: true,
            inexact: true,
            subnormal_or_zero: false,
        };
    }
    if m < 1_u64 << (fmt.mant_bits - 1) {
        // subnormal: exponent field 0, mantissa = m (lsb_exp == min_exp)
        return Rounded {
            bits: m,
            overflow: false,
            inexact,
            subnormal_or_zero: true,
        };
    }
    let field = (lsb_exp + fmt.field_bias) as u64;
    let frac = m & ((1_u64 << (fmt.mant_bits - 1)) - 1);
    Rounded {
        bits: (field << (fmt.mant_bits - 1)) | frac,
        overflow: false,
        inexact,
        subnormal_or_zero: false,
    }
}

/// One parsed number.
enum Parsed {
    /// No conversion could be performed.
    None,
    /// ±0, ±inf, nan or a finite value already rounded; `bits` excludes the sign.
    Value { bits: u64, erange: bool },
}

struct Scan<'a> {
    s: &'a [u8],
    pos: usize,
}

impl Scan<'_> {
    fn peek(&self, off: usize) -> u8 {
        self.s.get(self.pos + off).copied().unwrap_or(0)
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn hex_val(b: u8) -> Option<u32> {
    (b as char).to_digit(16)
}

fn matches_ci(sc: &Scan<'_>, word: &[u8]) -> bool {
    word.iter()
        .enumerate()
        .all(|(i, &w)| sc.peek(i).to_ascii_lowercase() == w)
}

/// Decimal digits and exponent collected from the text.
fn parse_decimal(sc: &mut Scan<'_>, fmt: Format) -> Option<Parsed> {
    let mut digs = [0_u8; MAX_DIGITS];
    let mut nd = 0_usize;
    let mut sticky = false;
    let mut exp10: i64 = 0;
    let mut any = false;
    let mut pos = sc.pos;
    let start_digits = |p: usize, sc: &Scan<'_>| sc.s.get(p).copied().unwrap_or(0);
    // integer part
    while start_digits(pos, sc).is_ascii_digit() {
        any = true;
        let d = start_digits(pos, sc) - b'0';
        if nd == 0 && d == 0 {
            // leading zero
        } else if nd < MAX_DIGITS {
            digs[nd] = d;
            nd += 1;
        } else {
            sticky |= d != 0;
            exp10 += 1;
        }
        pos += 1;
    }
    if start_digits(pos, sc) == b'.' {
        let mut p2 = pos + 1;
        while start_digits(p2, sc).is_ascii_digit() {
            any = true;
            let d = start_digits(p2, sc) - b'0';
            if nd == 0 && d == 0 {
                exp10 -= 1;
            } else if nd < MAX_DIGITS {
                digs[nd] = d;
                nd += 1;
                exp10 -= 1;
            } else {
                sticky |= d != 0;
            }
            p2 += 1;
        }
        if any {
            pos = p2;
        }
    }
    if !any {
        return None;
    }
    // exponent
    let e = start_digits(pos, sc);
    if e == b'e' || e == b'E' {
        let mut q = pos + 1;
        let mut neg = false;
        match start_digits(q, sc) {
            b'+' => q += 1,
            b'-' => {
                neg = true;
                q += 1;
            }
            _ => {}
        }
        if start_digits(q, sc).is_ascii_digit() {
            let mut ev: i64 = 0;
            while start_digits(q, sc).is_ascii_digit() {
                ev = (ev * 10 + i64::from(start_digits(q, sc) - b'0')).min(1_000_000);
                q += 1;
            }
            exp10 += if neg { -ev } else { ev };
            pos = q;
        }
    }
    sc.pos = pos;
    if nd == 0 {
        return Some(Parsed::Value {
            bits: 0,
            erange: false,
        });
    }
    if sticky {
        // Any nonzero digit past the cap: a trailing 1 keeps the value off every
        // rounding boundary without growing the number.
        if nd < MAX_DIGITS {
            digs[nd] = 1;
            nd += 1;
            exp10 -= 1;
        } else {
            digs[nd - 1] |= 1;
        }
    }
    // Quick range exits.
    let magnitude = exp10 + nd as i64;
    let max_decimal = if fmt.max_exp > 200 { 310 } else { 40 };
    let min_decimal = if fmt.max_exp > 200 { -330 } else { -55 };
    if magnitude > max_decimal {
        return Some(Parsed::Value {
            bits: u64::MAX,
            erange: true,
        });
    }
    if magnitude < min_decimal {
        return Some(Parsed::Value {
            bits: 0,
            erange: true,
        });
    }
    let mut big = Big::zero();
    let mut i = 0;
    while i < nd {
        let take = (nd - i).min(9);
        let mut chunk = 0_u32;
        let mut mul = 1_u32;
        for k in 0..take {
            chunk = chunk * 10 + u32::from(digs[i + k]);
            mul *= 10;
        }
        big.mul_small(mul);
        big.add_small(chunk);
        i += take;
    }
    let e10 = exp10 as i32;
    let r = if e10 >= 0 {
        big.mul_pow5(e10 as u32);
        round_to_format(&big, e10, false, fmt)
    } else {
        let m = (-e10) as u32;
        let log5 = (f64::from(m) * 2.3219281) as i32 + 1;
        let need1 = fmt.mant_bits + 3 + log5 - big.bit_len();
        let need2 = -fmt.min_exp + 3 - m as i32;
        let s = need1.max(need2).max(0) as u32;
        big.shl(s);
        let mut sticky_div = false;
        let mut left = m;
        while left >= 13 {
            sticky_div |= big.div_small(1_220_703_125) != 0;
            left -= 13;
        }
        while left > 0 {
            sticky_div |= big.div_small(5) != 0;
            left -= 1;
        }
        round_to_format(&big, -(m as i32) - s as i32, sticky_div, fmt)
    };
    Some(if r.overflow {
        Parsed::Value {
            bits: u64::MAX,
            erange: true,
        }
    } else {
        Parsed::Value {
            bits: r.bits,
            erange: r.subnormal_or_zero && (r.bits == 0 || r.inexact),
        }
    })
}

/// `0x` hex float body (after the prefix).
fn parse_hex(sc: &mut Scan<'_>, fmt: Format) -> Option<Parsed> {
    let mut pos = sc.pos + 2; // past "0x"
    let get = |p: usize, sc: &Scan<'_>| sc.s.get(p).copied().unwrap_or(0);
    let mut mant = 0_u64;
    let mut sticky = false;
    let mut exp2: i64 = 0;
    let mut any = false;
    let mut dropped = 0_i64;
    while let Some(v) = hex_val(get(pos, sc)) {
        any = true;
        if mant >> 60 == 0 {
            mant = (mant << 4) | u64::from(v);
        } else {
            sticky |= v != 0;
            dropped += 4;
        }
        pos += 1;
    }
    if get(pos, sc) == b'.' {
        let mut p2 = pos + 1;
        let mut got = false;
        while let Some(v) = hex_val(get(p2, sc)) {
            got = true;
            if mant >> 60 == 0 {
                mant = (mant << 4) | u64::from(v);
                exp2 -= 4;
            } else {
                sticky |= v != 0;
            }
            p2 += 1;
        }
        if got || any {
            any |= got;
            pos = p2;
        }
    }
    if !any {
        return None;
    }
    exp2 += dropped;
    let p = get(pos, sc);
    if p == b'p' || p == b'P' {
        let mut q = pos + 1;
        let mut neg = false;
        match get(q, sc) {
            b'+' => q += 1,
            b'-' => {
                neg = true;
                q += 1;
            }
            _ => {}
        }
        if get(q, sc).is_ascii_digit() {
            let mut ev: i64 = 0;
            while get(q, sc).is_ascii_digit() {
                ev = (ev * 10 + i64::from(get(q, sc) - b'0')).min(1_000_000);
                q += 1;
            }
            exp2 += if neg { -ev } else { ev };
            pos = q;
        }
    }
    sc.pos = pos;
    if mant == 0 {
        return Some(Parsed::Value {
            bits: 0,
            erange: false,
        });
    }
    let e2 = exp2.clamp(-100_000, 100_000) as i32;
    let r = round_to_format(&Big::from_u64(mant), e2, sticky, fmt);
    Some(if r.overflow {
        Parsed::Value {
            bits: u64::MAX,
            erange: true,
        }
    } else {
        Parsed::Value {
            bits: r.bits,
            erange: r.subnormal_or_zero && (r.bits == 0 || r.inexact),
        }
    })
}

/// Parses one floating-point number from `text`; returns `(negative, parsed,
/// consumed_bytes)`.
fn parse(text: &[u8], fmt: Format) -> (bool, Parsed, usize) {
    let mut sc = Scan { s: text, pos: 0 };
    while is_space(sc.peek(0)) {
        sc.pos += 1;
    }
    let mut neg = false;
    if sc.peek(0) == b'+' || sc.peek(0) == b'-' {
        neg = sc.peek(0) == b'-';
        sc.pos += 1;
    }
    let inf_exp = 2 * (fmt.max_exp as u64) + 1; // all-ones exponent field
    let inf_bits = inf_exp << (fmt.mant_bits - 1);
    if matches_ci(&sc, b"inf") {
        sc.pos += if matches_ci(&sc, b"infinity") { 8 } else { 3 };
        return (
            neg,
            Parsed::Value {
                bits: inf_bits,
                erange: false,
            },
            sc.pos,
        );
    }
    if matches_ci(&sc, b"nan") {
        sc.pos += 3;
        let mut payload = 0_u64;
        if sc.peek(0) == b'(' {
            let mut k = 1;
            while sc.peek(k) != 0 && sc.peek(k) != b')' {
                k += 1;
            }
            if sc.peek(k) == b')' {
                // `n-char-sequence` that is a whole number (strtoull, base 0)
                // becomes the payload; anything else leaves it zero.
                let seq = &text[sc.pos + 1..sc.pos + k];
                let (base, digits) = match seq {
                    [b'0', x, rest @ ..] if (x | 0x20) == b'x' => (16_u64, rest),
                    [b'0', rest @ ..] if !rest.is_empty() => (8, rest),
                    _ => (10, seq),
                };
                let mut acc = 0_u64;
                let mut ok = !digits.is_empty() || seq == b"0";
                for &c in digits {
                    match (c as char).to_digit(36) {
                        Some(d) if u64::from(d) < base => {
                            acc = acc.wrapping_mul(base).wrapping_add(u64::from(d));
                        }
                        _ => ok = false,
                    }
                }
                if ok {
                    payload = acc & ((1_u64 << (fmt.mant_bits - 2)) - 1);
                }
                sc.pos += k + 1;
            }
        }
        let quiet = 1_u64 << (fmt.mant_bits - 2);
        return (
            neg,
            Parsed::Value {
                bits: inf_bits | quiet | payload,
                erange: false,
            },
            sc.pos,
        );
    }
    let hex = sc.peek(0) == b'0'
        && (sc.peek(1) | 0x20) == b'x'
        && (hex_val(sc.peek(2)).is_some() || (sc.peek(2) == b'.' && hex_val(sc.peek(3)).is_some()));
    let parsed = if hex {
        parse_hex(&mut sc, fmt)
    } else {
        parse_decimal(&mut sc, fmt)
    };
    match parsed {
        Some(p) => {
            let end = sc.pos;
            (neg, p, end)
        }
        None => (neg, Parsed::None, 0),
    }
}

fn set_erange() {
    // SAFETY: `__error` returns the calling thread's errno cell.
    unsafe { crate::kh_core::errno::__error().write(ERANGE) };
}

/// Length of the NUL-terminated string at `s`.
unsafe fn cstr_bytes<'a>(s: *const c_char) -> &'a [u8] {
    let mut n = 0;
    // SAFETY: caller passes a NUL-terminated string.
    while unsafe { s.add(n).read() } != 0 {
        n += 1;
    }
    // SAFETY: `n` bytes were just read.
    unsafe { core::slice::from_raw_parts(s.cast::<u8>(), n) }
}

fn convert(s: *const c_char, endp: *mut *mut c_char, fmt: Format) -> (bool, u64) {
    if s.is_null() {
        if !endp.is_null() {
            // SAFETY: caller's out pointer.
            unsafe { endp.write(core::ptr::null_mut()) };
        }
        return (false, 0);
    }
    // SAFETY: NUL-terminated guest string.
    let text = unsafe { cstr_bytes(s) };
    let (neg, parsed, consumed) = parse(text, fmt);
    let inf_bits = (2 * (fmt.max_exp as u64) + 1) << (fmt.mant_bits - 1);
    let bits = match parsed {
        Parsed::None => {
            if !endp.is_null() {
                // SAFETY: caller's out pointer.
                unsafe { endp.write(s.cast_mut()) };
            }
            return (false, 0);
        }
        Parsed::Value { bits, erange } => {
            if erange {
                set_erange();
            }
            if bits == u64::MAX { inf_bits } else { bits }
        }
    };
    if !endp.is_null() {
        // SAFETY: `consumed` ≤ string length.
        unsafe { endp.write(s.add(consumed).cast_mut()) };
    }
    (neg, bits)
}

/// C `strtod` → nlist `_strtod`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strtod(s: *const c_char, endp: *mut *mut c_char) -> f64 {
    let (neg, bits) = convert(s, endp, F64);
    f64::from_bits(bits | (u64::from(neg) << 63))
}

/// C `strtof` → nlist `_strtof`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strtof(s: *const c_char, endp: *mut *mut c_char) -> f32 {
    let (neg, bits) = convert(s, endp, F32);
    f32::from_bits((bits as u32) | (u32::from(neg) << 31))
}

/// C `strtold` → nlist `_strtold`: `long double` is `double` on Darwin arm64.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strtold(s: *const c_char, endp: *mut *mut c_char) -> f64 {
    unsafe { strtod(s, endp) }
}

/// C `atof` → nlist `_atof`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn atof(s: *const c_char) -> f64 {
    unsafe { strtod(s, core::ptr::null_mut()) }
}
