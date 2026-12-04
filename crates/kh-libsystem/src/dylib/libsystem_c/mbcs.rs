//! Multi-byte `LC_CTYPE` character sets macOS ships locales for: EUC-JP,
//! EUC-KR/EUC-CN/GB2312/CP949, Big5, Shift-JIS, GBK and GB18030.
//!
//! On macOS a `wchar_t` in these sets is not Unicode: it is the character's
//! bytes packed big-endian (`a4 a2` → `0xa4a2`, EUC-JP `8f b0 a1` →
//! `0x8fb0a1`); GB18030's four-byte form drops the top bit of the first byte.
//! Validity rules (which bytes may lead, which may trail) were recorded from
//! the platform with `tools/oracle/mbcs.c`.

// Characters are at most four bytes, so every index and shift is bounded by
// construction, and byte extraction truncates on purpose.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::match_same_arms
)]

/// `mbrtowc` result for an incomplete sequence (`(size_t)-2`).
pub(crate) const INCOMPLETE: usize = usize::MAX - 1;
/// `mbrtowc` result for an illegal sequence (`(size_t)-1`).
pub(crate) const ILLEGAL: usize = usize::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Set {
    EucJp,
    /// EUC-KR, EUC-CN, GB2312 and CP949 behave alike.
    Euc2,
    Big5,
    Sjis,
    Gbk,
    Gb18030,
}

/// Bytes of an unfinished character carried between `mbrtowc` calls.
#[derive(Clone, Copy, Default)]
pub(crate) struct Partial {
    pub have: u8,
    pub raw: u32,
}

fn in_ranges(b: u8, r: &[(u8, u8)]) -> bool {
    r.iter().any(|&(lo, hi)| b >= lo && b <= hi)
}

/// Is `b` a complete one-byte character?
pub(crate) fn single(set: Set, b: u8) -> bool {
    match set {
        Set::EucJp | Set::Euc2 | Set::Gb18030 => b < 0x80,
        Set::Big5 | Set::Gbk => b <= 0x80 || b == 0xff,
        Set::Sjis => b <= 0x80 || in_ranges(b, &[(0xa0, 0xdf), (0xfd, 0xff)]),
    }
}

/// Does `b` start a longer character?
fn is_lead(set: Set, b: u8) -> bool {
    match set {
        Set::EucJp => b == 0x8e || b == 0x8f || b >= 0xa1,
        Set::Euc2 => b >= 0xa1,
        Set::Big5 | Set::Gbk => (0x81..=0xfe).contains(&b),
        Set::Sjis => in_ranges(b, &[(0x81, 0x9f), (0xe0, 0xfc)]),
        Set::Gb18030 => (0x81..=0xfe).contains(&b),
    }
}

/// May `b` be the second byte of a two-byte character?
fn trail_ok(set: Set, b: u8) -> bool {
    match set {
        Set::EucJp | Set::Euc2 => true,
        Set::Big5 => in_ranges(b, &[(0x40, 0x7e), (0xa1, 0xfe)]),
        Set::Sjis => in_ranges(b, &[(0x40, 0x7e), (0x80, 0xfc)]),
        Set::Gbk | Set::Gb18030 => in_ranges(b, &[(0x40, 0x7e), (0x80, 0xfe)]),
    }
}

/// Total length of a character given its bytes so far (at least the lead).
fn total_len(set: Set, first: u8, second: Option<u8>) -> usize {
    match (set, first) {
        (Set::EucJp, 0x8f) => 3,
        (Set::Gb18030, _) if second.is_some_and(|s| (0x30..=0x39).contains(&s)) => 4,
        _ => 2,
    }
}

/// Packs the bytes into the platform `wchar_t`.
fn pack(set: Set, bytes: &[u8]) -> i32 {
    let mut w = bytes.iter().fold(0_u32, |a, &b| (a << 8) | u32::from(b));
    if set == Set::Gb18030 && bytes.len() == 4 {
        w &= 0x7fff_ffff;
    }
    w.cast_signed()
}

/// Decodes one character; same contract as the UTF-8 decoder: `(bytes taken
/// from `s` or INCOMPLETE/ILLEGAL, wide character)`.
pub(crate) fn decode(set: Set, s: &[u8], st: &mut Partial) -> (usize, Option<i32>) {
    let mut buf = [0_u8; 4];
    let have = usize::from(st.have).min(4);
    for (i, slot) in buf.iter_mut().enumerate().take(have) {
        let shift = 8 * (have - 1 - i);
        *slot = ((st.raw >> shift) & 0xff) as u8;
    }
    let mut n = have;
    for (taken, &b) in s.iter().enumerate() {
        if n == 0 {
            if single(set, b) {
                *st = Partial::default();
                return (usize::from(b != 0), Some(i32::from(b)));
            }
            if !is_lead(set, b) {
                return (ILLEGAL, None);
            }
        } else if n == 1 {
            let ok = match set {
                Set::Gb18030 => trail_ok(set, b) || (0x30..=0x39).contains(&b),
                // A Shift-JIS trail that arrives in a later call is not checked.
                Set::Sjis if have == 1 => true,
                _ => trail_ok(set, b),
            };
            if !ok {
                save(st, buf, n);
                return (ILLEGAL, None);
            }
        } else if set == Set::Gb18030 {
            // Four-byte form: lead, 0x30..=0x39, 0x81..=0xfe, 0x30..=0x39.
            let ok = if n == 2 {
                (0x81..=0xfe).contains(&b)
            } else {
                (0x30..=0x39).contains(&b)
            };
            if !ok {
                save(st, buf, n);
                return (ILLEGAL, None);
            }
        }
        buf[n] = b;
        n += 1;
        let need = total_len(set, buf[0], (n >= 2).then_some(buf[1]));
        if n >= need {
            *st = Partial::default();
            return (taken + 1, Some(pack(set, &buf[..n])));
        }
    }
    save(st, buf, n);
    (INCOMPLETE, None)
}

/// Keeps the bytes of an unfinished character. After an illegal byte they stay
/// too, so the state is not initial (as on macOS).
fn save(st: &mut Partial, buf: [u8; 4], n: usize) {
    st.have = n as u8;
    st.raw = buf[..n].iter().fold(0_u32, |a, &b| (a << 8) | u32::from(b));
}

/// Encodes `wc`; `None` when it is not a character of the set.
pub(crate) fn encode(set: Set, wc: i32, out: &mut [u8; 4]) -> Option<usize> {
    let w = wc.cast_unsigned();
    if wc < 0 && !matches!(set, Set::Big5 | Set::Sjis | Set::Gbk) {
        return None;
    }
    let (len, bytes) = if w < 0x100 {
        (1, [0, 0, 0, w as u8])
    } else if w < 0x1_0000 {
        (2, [0, 0, (w >> 8) as u8, w as u8])
    } else if w < 0x100_0000 {
        (3, [0, (w >> 16) as u8, (w >> 8) as u8, w as u8])
    } else if set == Set::Gb18030 && w >> 24 != 0 {
        (
            4,
            [
                ((w >> 24) as u8) | 0x80,
                (w >> 16) as u8,
                (w >> 8) as u8,
                w as u8,
            ],
        )
    } else {
        (
            4,
            [(w >> 24) as u8, (w >> 16) as u8, (w >> 8) as u8, w as u8],
        )
    };
    let slice = bytes.get(4 - len..)?;
    // Big5, Shift-JIS and GBK are lax: `wcrtomb` never fails and only looks at
    // the low 16 bits (a recorded quirk; valid values round-trip as usual).
    if matches!(set, Set::Big5 | Set::Sjis | Set::Gbk) {
        let lo16 = w & 0xffff;
        let (hi, lo) = ((lo16 >> 8) as u8, lo16 as u8);
        let two = if set == Set::Sjis && wc >= 0 {
            hi != 0 && lo16 != 0x100
        } else if set == Set::Sjis {
            false
        } else {
            hi >= 0x80
        };
        if two {
            *out.first_mut()? = hi;
            *out.get_mut(1)? = lo;
            return Some(2);
        }
        if set == Set::Sjis && wc >= 0x1_0000 {
            *out.first_mut()? = hi;
            *out.get_mut(1)? = lo;
            return Some(2);
        }
        *out.first_mut()? = lo;
        return Some(1);
    }
    let mut st = Partial::default();
    let (n, back) = decode(set, slice, &mut st);
    if n == 0 && w == 0 {
        *out.first_mut()? = 0;
        return Some(1);
    }
    if n != len || back != Some(wc) {
        return None;
    }
    out.get_mut(..len)?.copy_from_slice(slice);
    Some(len)
}

/// Longest character of the set.
pub(crate) const fn max_len(set: Set) -> i32 {
    match set {
        Set::EucJp => 3,
        Set::Gb18030 => 4,
        _ => 2,
    }
}

/// The set a locale charset suffix names.
pub(crate) fn from_charset(name: &[u8]) -> Option<(Set, &'static [u8])> {
    let table: [(&[u8], Set, &'static [u8]); 8] = [
        (b"eucJP", Set::EucJp, b"eucJP\0"),
        (b"eucKR", Set::Euc2, b"eucKR\0"),
        (b"eucCN", Set::Euc2, b"eucCN\0"),
        (b"GB2312", Set::Euc2, b"GB2312\0"),
        (b"CP949", Set::Euc2, b"CP949\0"),
        (b"Big5", Set::Big5, b"Big5\0"),
        (b"SJIS", Set::Sjis, b"SJIS\0"),
        (b"GBK", Set::Gbk, b"GBK\0"),
    ];
    if name == b"GB18030" {
        return Some((Set::Gb18030, b"GB18030\0"));
    }
    table
        .iter()
        .find(|(n, ..)| *n == name)
        .map(|&(_, s, c)| (s, c))
}
