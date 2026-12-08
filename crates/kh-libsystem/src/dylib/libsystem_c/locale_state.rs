//! Process locale state: `setlocale`, `localeconv`, and the character set that
//! `mbrtowc` / `wcrtomb` / printf / scanf use.
//!
//! Names and numeric facts come from [`super::locale_table`] (recorded on macOS).
//! Supported character sets: UTF-8, US-ASCII and every single-byte set macOS
//! lists (ISO8859-x, CP1251, KOI8-R, ...), which all map bytes to `wchar_t`
//! values 0..=255 one to one, as on macOS. Multi-byte sets (EUC-JP/KR/CN,
//! Big5, GBK, GB18030, SJIS) are in [`super::mbcs`]. `LC_CTYPE` (conversions, `CODESET`), `LC_NUMERIC`,
//! `LC_MONETARY` (`localeconv`), `LC_TIME` and `LC_MESSAGES` (`nl_langinfo`)
//! change behaviour; `LC_COLLATE` keeps its name but compares bytes.

// Fixed-size name/number buffers with bounds checked at the call sites; the
// checked-index form would triple the size of this module without adding safety.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use super::locale_table::{LANGINFO, LOCALES, MONETARY};
use super::mbcs;
use super::utf8::{self, MB_ILLEGAL, MbState, Wchar};

const LC_ALL: c_int = 0;
const LC_CTYPE: c_int = 2;
const LC_MONETARY: c_int = 3;
const LC_NUMERIC: c_int = 4;
const LC_TIME: c_int = 5;
const LC_MESSAGES: c_int = 6;
const LC_LAST: c_int = 6;

const ENV_NAMES: [&[u8]; 7] = [
    b"LC_ALL\0",
    b"LC_COLLATE\0",
    b"LC_CTYPE\0",
    b"LC_MONETARY\0",
    b"LC_NUMERIC\0",
    b"LC_TIME\0",
    b"LC_MESSAGES\0",
];

/// Character set of `LC_CTYPE`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ctype {
    /// `C` / ISO8859-1: one byte per character, `wchar_t` 0..=255.
    Byte = 0,
    Utf8 = 1,
    Ascii = 2,
    /// A multi-byte set, see [`MBSET`].
    Multi = 3,
}

static MBSET: AtomicU8 = AtomicU8::new(0);

fn mbset() -> mbcs::Set {
    match MBSET.load(Ordering::Relaxed) {
        1 => mbcs::Set::EucJp,
        2 => mbcs::Set::Euc2,
        3 => mbcs::Set::Big5,
        4 => mbcs::Set::Sjis,
        5 => mbcs::Set::Gbk,
        _ => mbcs::Set::Gb18030,
    }
}

const fn mbset_id(set: mbcs::Set) -> u8 {
    match set {
        mbcs::Set::EucJp => 1,
        mbcs::Set::Euc2 => 2,
        mbcs::Set::Big5 => 3,
        mbcs::Set::Sjis => 4,
        mbcs::Set::Gbk => 5,
        mbcs::Set::Gb18030 => 6,
    }
}

/// Is `b` a one-byte character of the current set (`btowc`)?
pub(crate) fn single_byte(b: u8) -> bool {
    match ctype() {
        Ctype::Multi => mbcs::single(mbset(), b),
        Ctype::Utf8 | Ctype::Ascii => b < 0x80,
        Ctype::Byte => true,
    }
}

static CTYPE: AtomicU8 = AtomicU8::new(Ctype::Byte as u8);

pub(crate) fn ctype() -> Ctype {
    match CTYPE.load(Ordering::Relaxed) {
        1 => Ctype::Utf8,
        2 => Ctype::Ascii,
        3 => Ctype::Multi,
        _ => Ctype::Byte,
    }
}

/// Decodes one character in the current `LC_CTYPE`; same contract as
/// [`utf8::mbrtowc`].
pub(crate) fn decode(s: &[u8], st: &mut MbState) -> (usize, Option<Wchar>) {
    match ctype() {
        Ctype::Utf8 => utf8::mbrtowc(s, st),
        Ctype::Multi => {
            let mut p = mbcs::Partial {
                have: st.have,
                raw: st.acc,
            };
            let r = mbcs::decode(mbset(), s, &mut p);
            st.have = p.have;
            st.acc = p.raw;
            (r.0, r.1)
        }
        mode => {
            let Some(&b) = s.first() else {
                return (utf8::MB_INCOMPLETE, None);
            };
            if mode == Ctype::Ascii && b > 0x7f {
                return (MB_ILLEGAL, None);
            }
            (usize::from(b != 0), Some(Wchar::from(b)))
        }
    }
}

/// Encodes one character in the current `LC_CTYPE`; `None` when it has no
/// representation (`EILSEQ`).
pub(crate) fn encode(wc: Wchar, out: &mut [u8; 4]) -> Option<usize> {
    match ctype() {
        Ctype::Utf8 => utf8::encode(wc, out),
        Ctype::Multi => mbcs::encode(mbset(), wc, out),
        mode => {
            let limit = if mode == Ctype::Ascii { 0x7f } else { 0xff };
            let b = u8::try_from(wc).ok().filter(|&b| i32::from(b) <= limit)?;
            *out.first_mut()? = b;
            Some(1)
        }
    }
}

/// `MB_CUR_MAX` for the current character set.
pub(crate) fn mb_cur_max() -> c_int {
    match ctype() {
        Ctype::Utf8 => 4,
        Ctype::Multi => mbcs::max_len(mbset()),
        _ => 1,
    }
}

// ── names ────────────────────────────────────────────────────────────────────

const NAME_CAP: usize = 48;
static mut NAMES: [[u8; NAME_CAP]; 7] = [[0; NAME_CAP]; 7];
static mut NAMES_INIT: bool = false;
static mut RESULT: [u8; NAME_CAP * 7] = [0; NAME_CAP * 7];

fn names() -> &'static mut [[u8; NAME_CAP]; 7] {
    // SAFETY: the guest runtime is single-threaded for locale calls (as for
    // the soft environment).
    unsafe {
        if !NAMES_INIT {
            NAMES_INIT = true;
            for slot in &mut *core::ptr::addr_of_mut!(NAMES) {
                if let Some(c) = slot.first_mut() {
                    *c = b'C';
                }
            }
        }
        &mut *core::ptr::addr_of_mut!(NAMES)
    }
}

fn cstr_len(b: &[u8]) -> usize {
    b.iter().position(|&c| c == 0).unwrap_or(b.len())
}

/// What a valid name selects.
struct Resolved {
    ctype: Ctype,
    mbset: u8,
    /// `wide_ctype` group.
    group: usize,
    /// `nl_langinfo(CODESET)`, NUL-terminated.
    codeset: &'static [u8],
    mon: usize,
    info: usize,
    decimal: &'static [u8],
    thousands: &'static [u8],
    grouping: &'static [u8],
}

fn resolve(name: &[u8]) -> Option<Resolved> {
    if name == b"C" || name == b"POSIX" {
        return Some(Resolved {
            ctype: Ctype::Byte,
            mbset: 0,
            group: super::wide_ctype::group_for(b"C"),
            codeset: b"US-ASCII\0",
            mon: NONE,
            info: NONE,
            decimal: b".",
            thousands: b"",
            grouping: b"",
        });
    }
    let (_, dec, thou, grp, mon, info) = LOCALES.iter().find(|(n, ..)| n.as_bytes() == name)?;
    let charset = name.iter().position(|&c| c == b'.').map(|p| &name[p + 1..]);
    let (ctype, codeset): (Ctype, &'static [u8]) = match charset {
        None | Some(b"UTF-8") => (Ctype::Utf8, b"UTF-8\0"),
        Some(b"US-ASCII") => (Ctype::Ascii, b"US-ASCII\0"),
        Some(cs) => match mbcs::from_charset(cs) {
            Some((set, codeset)) => {
                return Some(Resolved {
                    ctype: Ctype::Multi,
                    mbset: mbset_id(set),
                    group: super::wide_ctype::group_for(name),
                    codeset,
                    mon: *mon,
                    info: *info,
                    decimal: dec,
                    thousands: thou,
                    grouping: grp,
                });
            }
            None => (Ctype::Byte, single_byte_codeset(cs)?),
        },
    };
    Some(Resolved {
        ctype,
        mbset: 0,
        group: super::wide_ctype::group_for(name),
        codeset,
        mon: *mon,
        info: *info,
        decimal: dec,
        thousands: thou,
        grouping: grp,
    })
}

/// Single-byte character sets macOS ships locales for; each maps a byte to the
/// `wchar_t` of the same value.
fn single_byte_codeset(name: &[u8]) -> Option<&'static [u8]> {
    const SETS: [&[u8]; 17] = [
        b"ISO8859-1\0",
        b"ISO8859-2\0",
        b"ISO8859-4\0",
        b"ISO8859-5\0",
        b"ISO8859-7\0",
        b"ISO8859-9\0",
        b"ISO8859-13\0",
        b"ISO8859-15\0",
        b"CP866\0",
        b"CP1131\0",
        b"CP1251\0",
        b"KOI8-R\0",
        b"KOI8-U\0",
        b"PT154\0",
        b"ARMSCII-8\0",
        b"ISCII-DEV\0",
        b"Big5HKSCS\0",
    ];
    SETS.iter()
        .copied()
        .find(|s| s.len() == name.len().wrapping_add(1) && s.starts_with(name))
}

/// "No locale data": the `C` locale.
const NONE: usize = usize::MAX;
static MON_IDX: AtomicUsize = AtomicUsize::new(NONE);
static TIME_IDX: AtomicUsize = AtomicUsize::new(NONE);
static MSG_IDX: AtomicUsize = AtomicUsize::new(NONE);
static CODESET: AtomicUsize = AtomicUsize::new(0);
static CODESET_PTR: core::sync::atomic::AtomicPtr<u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// `nl_langinfo(CODESET)` of the current `LC_CTYPE`, NUL-terminated.
pub(crate) fn codeset() -> &'static [u8] {
    let p = CODESET_PTR.load(Ordering::Relaxed);
    let n = CODESET.load(Ordering::Relaxed);
    if p.is_null() {
        return b"US-ASCII\0";
    }
    // SAFETY: pointer and length were stored together from a `'static` slice.
    unsafe { core::slice::from_raw_parts(p, n) }
}

/// The locale string for an `nl_langinfo` item outside the numeric/ctype
/// categories; `None` selects the `C` data.
pub(crate) fn langinfo(item: c_int) -> Option<&'static [u8]> {
    // 1..=49 and 57 belong to LC_TIME, 52..=55 to LC_MESSAGES, 56 to LC_MONETARY.
    let idx = match item {
        52..=55 => MSG_IDX.load(Ordering::Relaxed),
        56 => MON_IDX_INFO.load(Ordering::Relaxed),
        _ => TIME_IDX.load(Ordering::Relaxed),
    };
    let row = LANGINFO.get(idx)?;
    let slot = usize::try_from(item).ok()?.checked_sub(1)?;
    (slot < ITEMS).then(|| row.get(slot).copied()).flatten()
}

/// `nl_langinfo` items in a table row; the `strftime` extras follow them.
const ITEMS: usize = 57;

fn time_extra(slot: usize) -> Option<&'static [u8]> {
    let s = LANGINFO.get(TIME_IDX.load(Ordering::Relaxed))?.get(slot)?;
    s.strip_suffix(&[0])
}

/// The month name used on its own (`%OB`); `None` selects the `C` data.
pub(crate) fn standalone_month(mon: c_int) -> Option<&'static [u8]> {
    time_extra(ITEMS + usize::try_from(mon).ok().filter(|&m| m < 12)?).filter(|s| !s.is_empty())
}

/// The `%+` layout of `LC_TIME`; `None` selects the `C` one.
pub(crate) fn date_fmt() -> Option<&'static [u8]> {
    time_extra(ITEMS + 12).filter(|s| !s.is_empty())
}

/// What `%p` prints, which may be nothing; `None` selects the `C` data.
pub(crate) fn am_pm(pm: bool) -> Option<&'static [u8]> {
    time_extra(ITEMS + 13 + usize::from(pm))
}

/// The `%r` layout, which may be empty; `None` selects the `C` data.
pub(crate) fn ampm_fmt() -> Option<&'static [u8]> {
    time_extra(ITEMS + 15)
}
static MON_IDX_INFO: AtomicUsize = AtomicUsize::new(NONE);

// ── LC_NUMERIC data and localeconv ───────────────────────────────────────────

/// Darwin `struct lconv` (public `<locale.h>` layout).
#[repr(C)]
pub(crate) struct Lconv {
    decimal_point: *mut c_char,
    thousands_sep: *mut c_char,
    grouping: *mut c_char,
    int_curr_symbol: *mut c_char,
    currency_symbol: *mut c_char,
    mon_decimal_point: *mut c_char,
    mon_thousands_sep: *mut c_char,
    mon_grouping: *mut c_char,
    positive_sign: *mut c_char,
    negative_sign: *mut c_char,
    chars: [c_char; 14],
}

static mut DECIMAL: [u8; 8] = *b".\0\0\0\0\0\0\0";
static mut THOUSANDS: [u8; 8] = [0; 8];
static mut GROUPING: [u8; 8] = [0; 8];
static mut LCONV: Lconv = Lconv {
    decimal_point: core::ptr::null_mut(),
    thousands_sep: core::ptr::null_mut(),
    grouping: core::ptr::null_mut(),
    int_curr_symbol: core::ptr::null_mut(),
    currency_symbol: core::ptr::null_mut(),
    mon_decimal_point: core::ptr::null_mut(),
    mon_thousands_sep: core::ptr::null_mut(),
    mon_grouping: core::ptr::null_mut(),
    positive_sign: core::ptr::null_mut(),
    negative_sign: core::ptr::null_mut(),
    chars: [127; 14],
};

fn copy_cstr(dst: &mut [u8; 8], src: &[u8]) {
    let n = src.len().min(7);
    dst.fill(0);
    dst.iter_mut()
        .zip(src.iter().take(n))
        .for_each(|(d, s)| *d = *s);
}

fn set_numeric(r: &Resolved) {
    // SAFETY: single-threaded locale state; buffers are process statics.
    unsafe {
        copy_cstr(&mut *core::ptr::addr_of_mut!(DECIMAL), r.decimal);
        copy_cstr(&mut *core::ptr::addr_of_mut!(THOUSANDS), r.thousands);
        copy_cstr(&mut *core::ptr::addr_of_mut!(GROUPING), r.grouping);
    }
}

/// `RADIXCHAR` / `THOUSEP` of the current `LC_NUMERIC`, NUL-terminated.
pub(crate) fn numeric_item(thousands: bool) -> &'static [u8] {
    // SAFETY: process statics; single-threaded locale state.
    unsafe {
        if thousands {
            &*core::ptr::addr_of!(THOUSANDS)
        } else {
            &*core::ptr::addr_of!(DECIMAL)
        }
    }
}

/// Storage for the seven `LC_MONETARY` strings `localeconv` returns.
const MON_FIELD: usize = 32;
static mut MON_BUF: [[u8; MON_FIELD]; 7] = [[0; MON_FIELD]; 7];

/// C `localeconv` → nlist `_localeconv`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn localeconv() -> *mut Lconv {
    // SAFETY: process statics; pointers are stable.
    unsafe {
        let lc = &mut *core::ptr::addr_of_mut!(LCONV);
        lc.decimal_point = core::ptr::addr_of_mut!(DECIMAL).cast();
        lc.thousands_sep = core::ptr::addr_of_mut!(THOUSANDS).cast();
        lc.grouping = core::ptr::addr_of_mut!(GROUPING).cast();
        let bufs = &mut *core::ptr::addr_of_mut!(MON_BUF);
        let row = MONETARY.get(MON_IDX.load(Ordering::Relaxed));
        let fields: [&[u8]; 7] = match row {
            Some(r) => [r.0, r.1, r.2, r.3, r.4, r.5, r.6],
            None => [b""; 7],
        };
        for (buf, src) in bufs.iter_mut().zip(fields) {
            buf.fill(0);
            let n = src.len().min(MON_FIELD - 1);
            buf.iter_mut()
                .zip(src.iter().take(n))
                .for_each(|(d, s)| *d = *s);
        }
        let ptrs = bufs.each_mut().map(|b| b.as_mut_ptr().cast::<c_char>());
        lc.int_curr_symbol = ptrs[0];
        lc.currency_symbol = ptrs[1];
        lc.mon_decimal_point = ptrs[2];
        lc.mon_thousands_sep = ptrs[3];
        lc.mon_grouping = ptrs[4];
        lc.positive_sign = ptrs[5];
        lc.negative_sign = ptrs[6];
        lc.chars = match row {
            Some(r) => r.7.map(|v| v as c_char),
            None => [127; 14],
        };
        core::ptr::from_mut(lc)
    }
}

// ── setlocale ────────────────────────────────────────────────────────────────

fn env_value(var: &[u8]) -> Option<([u8; NAME_CAP], usize)> {
    // SAFETY: `var` is NUL-terminated; getenv returns a guest C string or null.
    let p = unsafe { super::posix::getenv(var.as_ptr().cast()) };
    if p.is_null() {
        return None;
    }
    let mut out = [0_u8; NAME_CAP];
    let mut n = 0;
    // SAFETY: NUL-terminated environment string.
    while n < NAME_CAP - 1 {
        let b = unsafe { p.add(n).read() }.cast_unsigned();
        if b == 0 {
            break;
        }
        out[n] = b;
        n += 1;
    }
    (n > 0).then_some((out, n))
}

/// Name `""` stands for in `category`: `LC_ALL`, then the category variable,
/// then `LANG`, else `C`.
fn from_environment(category: usize) -> ([u8; NAME_CAP], usize) {
    let mut vars = [0_usize, category, usize::MAX];
    if category == 0 {
        vars = [0, usize::MAX, usize::MAX];
    }
    for v in vars {
        if v == usize::MAX {
            break;
        }
        if let Some(found) = env_value(ENV_NAMES.get(v).copied().unwrap_or(b"\0")) {
            return found;
        }
    }
    env_value(b"LANG\0").unwrap_or_else(|| {
        let mut c = [0_u8; NAME_CAP];
        c[0] = b'C';
        (c, 1)
    })
}

fn apply(category: usize, name: &[u8], r: &Resolved) {
    let slot = &mut names()[category];
    slot.fill(0);
    slot.iter_mut().zip(name.iter()).for_each(|(d, s)| *d = *s);
    if category == LC_CTYPE as usize {
        CTYPE.store(r.ctype as u8, Ordering::Relaxed);
        MBSET.store(r.mbset, Ordering::Relaxed);
        super::wide_ctype::set_group(r.group);
        super::wide_ctype::set_plain_c(name == b"C" || name == b"POSIX");
        CODESET.store(r.codeset.len(), Ordering::Relaxed);
        CODESET_PTR.store(r.codeset.as_ptr().cast_mut(), Ordering::Relaxed);
        // SAFETY: plain int the guest reads as `MB_CUR_MAX`.
        unsafe { *core::ptr::addr_of_mut!(super::locale::__mb_cur_max) = mb_cur_max() };
    }
    if category == LC_NUMERIC as usize {
        set_numeric(r);
    }
    if category == LC_MONETARY as usize {
        MON_IDX.store(r.mon, Ordering::Relaxed);
        MON_IDX_INFO.store(r.info, Ordering::Relaxed);
    }
    if category == LC_TIME as usize {
        TIME_IDX.store(r.info, Ordering::Relaxed);
    }
    if category == LC_MESSAGES as usize {
        MSG_IDX.store(r.info, Ordering::Relaxed);
    }
}

/// The string `setlocale(category, NULL)` returns. A single category returns its
/// own storage (so results of different queries stay distinct, as on macOS);
/// a mixed `LC_ALL` is assembled in a shared buffer.
fn query(category: c_int) -> *mut c_char {
    let n = names();
    let cat = usize::try_from(category).unwrap_or(0);
    if category != LC_ALL {
        return n[cat].as_mut_ptr().cast();
    }
    let first = n[1];
    let same = (2..=LC_LAST as usize).all(|i| n[i][..cstr_len(&n[i])] == first[..cstr_len(&first)]);
    if same {
        return n[1].as_mut_ptr().cast();
    }
    // SAFETY: process static result buffer.
    let out = unsafe { &mut *core::ptr::addr_of_mut!(RESULT) };
    out.fill(0);
    let mut len = 0;
    for (i, name) in n.iter().enumerate().skip(1) {
        if i > 1 {
            out[len] = b'/';
            len += 1;
        }
        let l = cstr_len(name);
        out[len..len + l].copy_from_slice(&name[..l]);
        len += l;
    }
    out.as_mut_ptr().cast()
}

/// C `setlocale` → nlist `_setlocale`.
///
/// Honours the requested name like macOS: `""` reads the environment, unknown
/// names fail with NULL. (`kh` gives the guest `LANG=en_US.UTF-8` when the host
/// sets none, as Terminal does, so interactive tools still get UTF-8.)
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char {
    super::posix::soft_env_seed_defaults();
    if !(LC_ALL..=LC_LAST).contains(&category) {
        return core::ptr::null_mut();
    }
    if locale.is_null() {
        return query(category);
    }
    let cats: &[usize] = if category == LC_ALL {
        &[1, 2, 3, 4, 5, 6]
    } else {
        &[usize::try_from(category).unwrap_or(1)]
    };
    // Resolve every category first so a failure changes nothing.
    let mut plan: [(usize, [u8; NAME_CAP], usize); 6] = [(0, [0; NAME_CAP], 0); 6];
    for (i, &c) in cats.iter().enumerate() {
        let (name, len) = {
            let mut buf = [0_u8; NAME_CAP];
            let mut n = 0;
            // SAFETY: caller's NUL-terminated name.
            while n < NAME_CAP - 1 {
                let b = unsafe { locale.add(n).read() }.cast_unsigned();
                if b == 0 {
                    break;
                }
                buf[n] = b;
                n += 1;
            }
            // SAFETY: as above; detects names longer than the buffer.
            if n == NAME_CAP - 1 && unsafe { locale.add(n).read() } != 0 {
                return core::ptr::null_mut();
            }
            if n == 0 {
                from_environment(c)
            } else {
                (buf, n)
            }
        };
        if resolve(&name[..len]).is_none() {
            return core::ptr::null_mut();
        }
        if let Some(slot) = plan.get_mut(i) {
            *slot = (c, name, len);
        }
    }
    for &(c, name, len) in plan.iter().take(cats.len()) {
        if let Some(r) = resolve(&name[..len]) {
            apply(c, &name[..len], &r);
        }
    }
    query(category)
}
