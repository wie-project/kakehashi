//! Wide-character classes, case maps and widths of the current `LC_CTYPE`.
//!
//! The data (see [`super::locale_ctype`]) was recorded from macOS per locale:
//! `iswalpha` and friends, `towlower`/`towupper` and `wcwidth` over every
//! `wchar_t` below 0x1000000 (nothing above classifies). The narrow `isalpha`
//! family and `toupper`/`tolower` read the same tables, as on macOS.

// Binary searches over generated tables; indices come from `partition_point`.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::modulo_arithmetic
)]

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::locale_ctype::{CaseRuns, GROUP_OF, GROUPS, Runs};

/// `_CTYPE_*` flag bits, in the order of the table's mask bits 0..=10.
const FLAGS: [u32; 11] = [
    0x0000_0100, // alpha
    0x0000_0200, // cntrl
    0x0000_0400, // digit
    0x0000_0800, // graph
    0x0000_1000, // lower
    0x0000_2000, // punct
    0x0000_4000, // space
    0x0000_8000, // upper
    0x0001_0000, // xdigit
    0x0002_0000, // blank
    0x0004_0000, // print
];

/// First `wchar_t` past the last table entry (the tables end with a zero run).
const LIMIT: u32 = 0x90_0000;

/// No locale chosen yet: the `C` locale.
const UNSET: usize = usize::MAX;

static GROUP: AtomicUsize = AtomicUsize::new(UNSET);

fn lookup(name: &[u8]) -> Option<usize> {
    GROUP_OF
        .binary_search_by(|(n, _)| n.as_bytes().cmp(name))
        .ok()
        .and_then(|i| GROUP_OF.get(i))
        .map(|&(_, g)| usize::from(g))
}

/// The group a locale name uses (`C` for unknown names).
pub(crate) fn group_for(name: &[u8]) -> usize {
    lookup(name).or_else(|| lookup(b"C")).unwrap_or(0)
}

pub(crate) fn set_group(group: usize) {
    GROUP.store(group, Ordering::Relaxed);
}

fn group() -> Option<&'static super::locale_ctype::CtypeGroup> {
    let g = GROUP.load(Ordering::Relaxed);
    let g = if g == UNSET { group_for(b"C") } else { g };
    GROUPS.get(g)
}

fn runs() -> Runs {
    group().map_or(&[], |g| g.runs)
}

fn raw_mask(c: i32) -> u16 {
    let Ok(c) = u32::try_from(c) else { return 0 };
    if c >= LIMIT {
        return 0;
    }
    let r = runs();
    let i = r.partition_point(|e| e.0 <= c);
    i.checked_sub(1).and_then(|i| r.get(i)).map_or(0, |e| e.1)
}

/// `_CTYPE_*` flags of `c` (what `__maskrune` tests against).
pub(crate) fn flags(c: i32) -> u32 {
    let m = raw_mask(c);
    FLAGS
        .iter()
        .enumerate()
        .filter(|(i, _)| m & (1 << i) != 0)
        .fold(0, |a, (_, f)| a | f)
}

/// `[address, records]` of the mask, lower and upper tables, for the host's
/// regular expressions, which read the records as laid out below.
pub(crate) fn host_tables() -> [u64; 6] {
    const _: () = {
        assert!(size_of::<(u32, u16)>() == 8);
        assert!(core::mem::offset_of!((u32, u16), 0) == 0);
        assert!(core::mem::offset_of!((u32, u16), 1) == 4);
        assert!(size_of::<(u32, u32, i32, u8)>() == 16);
        assert!(core::mem::offset_of!((u32, u32, i32, u8), 0) == 0);
        assert!(core::mem::offset_of!((u32, u32, i32, u8), 1) == 4);
        assert!(core::mem::offset_of!((u32, u32, i32, u8), 2) == 8);
        assert!(core::mem::offset_of!((u32, u32, i32, u8), 3) == 12);
    };
    group().map_or([0; 6], |g| {
        [
            g.runs.as_ptr().addr() as u64,
            g.runs.len() as u64,
            g.lower.as_ptr().addr() as u64,
            g.lower.len() as u64,
            g.upper.as_ptr().addr() as u64,
            g.upper.len() as u64,
        ]
    })
}

/// `wcwidth`.
pub(crate) fn width(c: i32) -> i32 {
    if u32::try_from(c).is_ok_and(|c| c < LIMIT) {
        i32::from(raw_mask(c) >> 12) - 1
    } else {
        -1
    }
}

fn map(c: i32, table: CaseRuns) -> i32 {
    let Ok(u) = u32::try_from(c) else { return c };
    let i = table.partition_point(|e| e.0 <= u);
    let Some(&(start, count, delta, step)) = i.checked_sub(1).and_then(|i| table.get(i)) else {
        return c;
    };
    let off = u - start;
    let step = u32::from(step.max(1));
    if off % step == 0 && off / step < count {
        c.wrapping_add(delta)
    } else {
        c
    }
}

pub(crate) fn lower(c: i32) -> i32 {
    group().map_or(c, |g| map(c, g.lower))
}

pub(crate) fn upper(c: i32) -> i32 {
    group().map_or(c, |g| map(c, g.upper))
}

/// `towctrans(.., wctrans("tolower"))`: the same as [`lower`] except in a few
/// locales where macOS maps differently.
pub(crate) fn trans_lower(c: i32) -> i32 {
    group().map_or(c, |g| {
        map(
            c,
            if g.trans_lower.is_empty() {
                g.lower
            } else {
                g.trans_lower
            },
        )
    })
}

/// `towctrans(.., wctrans("toupper"))`.
pub(crate) fn trans_upper(c: i32) -> i32 {
    group().map_or(c, |g| {
        map(
            c,
            if g.trans_upper.is_empty() {
                g.upper
            } else {
                g.trans_upper
            },
        )
    })
}

/// True for the plain `C`/`POSIX` locale: `nextwctype` treats `wc < -1`
/// differently there.
static PLAIN_C: AtomicBool = AtomicBool::new(true);

pub(crate) fn set_plain_c(on: bool) {
    PLAIN_C.store(on, Ordering::Relaxed);
}

pub(crate) fn plain_c() -> bool {
    PLAIN_C.load(Ordering::Relaxed)
}

fn next_runs() -> Runs {
    group().map_or(&[], |g| {
        if g.next_runs.is_empty() {
            g.runs
        } else {
            g.next_runs
        }
    })
}

fn next_flags(mask: u16) -> u32 {
    FLAGS
        .iter()
        .enumerate()
        .filter(|(b, _)| mask & (1 << b) != 0)
        .fold(0, |a, (_, f)| a | f)
}

/// First character after `wc` that `nextwctype` reaches in `class`: the walk
/// macOS does is recorded per locale (it is not always the `iswctype` set).
pub(crate) fn next_in_class(wc: i32, class: u32) -> Option<u32> {
    if wc < -1 && plain_c() {
        return None;
    }
    let start = u32::try_from(wc.saturating_add(1)).unwrap_or(0);
    let r = next_runs();
    let member = |c: u32| {
        let i = r.partition_point(|e| e.0 <= c);
        i.checked_sub(1)
            .and_then(|i| r.get(i))
            .is_some_and(|e| next_flags(e.1) & class != 0)
    };
    // The walk reaches the EUC-JP block past Unicode only from a member.
    if wc >= 0 && !member(wc.cast_unsigned()) && (wc >= 0x11_0000) {
        return None;
    }
    let mut i = r.partition_point(|e| e.0 <= start).checked_sub(1)?;
    while let Some(&(first, mask)) = r.get(i) {
        let cand = first.max(start);
        if next_flags(mask) & class != 0 {
            let from_gap = wc >= 0 && !member(wc.cast_unsigned());
            return if from_gap && cand >= 0x11_0000 {
                None
            } else {
                Some(cand)
            };
        }
        i += 1;
    }
    None
}
