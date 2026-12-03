//! Process locale state: `setlocale`, `localeconv`, and the character set that
//! `mbrtowc` / `wcrtomb` / printf / scanf use.
//!
//! Names and numeric facts come from [`super::locale_table`] (recorded on macOS).
//! Supported character sets: UTF-8, US-ASCII, ISO8859-1 and the `C` locale (a
//! single-byte set where bytes and `wchar_t` values 0..=255 map one to one, as
//! on macOS). Names with any other charset (CP1251, KOI8-R, EUC, ...) are
//! refused, so a program falls back to `C` instead of getting wrong conversions.
//! Only `LC_CTYPE` and `LC_NUMERIC` change behaviour; other categories keep
//! their name but use `C` data.

// Fixed-size name/number buffers with bounds checked at the call sites; the
// checked-index form would triple the size of this module without adding safety.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicU8, Ordering};

use super::locale_table::LOCALES;
use super::utf8::{self, MB_ILLEGAL, MbState, Wchar};

const LC_ALL: c_int = 0;
const LC_CTYPE: c_int = 2;
const LC_NUMERIC: c_int = 4;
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
}

static CTYPE: AtomicU8 = AtomicU8::new(Ctype::Byte as u8);

pub(crate) fn ctype() -> Ctype {
    match CTYPE.load(Ordering::Relaxed) {
        1 => Ctype::Utf8,
        2 => Ctype::Ascii,
        _ => Ctype::Byte,
    }
}

/// Decodes one character in the current `LC_CTYPE`; same contract as
/// [`utf8::mbrtowc`].
pub(crate) fn decode(s: &[u8], st: &mut MbState) -> (usize, Option<Wchar>) {
    match ctype() {
        Ctype::Utf8 => utf8::mbrtowc(s, st),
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
    if ctype() == Ctype::Utf8 { 4 } else { 1 }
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
    decimal: &'static [u8],
    thousands: &'static [u8],
    grouping: &'static [u8],
}

fn resolve(name: &[u8]) -> Option<Resolved> {
    if name == b"C" || name == b"POSIX" {
        return Some(Resolved {
            ctype: Ctype::Byte,
            decimal: b".",
            thousands: b"",
            grouping: b"",
        });
    }
    let (_, dec, thou, grp) = LOCALES.iter().find(|(n, ..)| n.as_bytes() == name)?;
    let charset = name.iter().position(|&c| c == b'.').map(|p| &name[p + 1..]);
    let ctype = match charset {
        None | Some(b"UTF-8") => Ctype::Utf8,
        Some(b"US-ASCII") => Ctype::Ascii,
        Some(b"ISO8859-1") => Ctype::Byte,
        Some(_) => return None,
    };
    Some(Resolved {
        ctype,
        decimal: dec,
        thousands: thou,
        grouping: grp,
    })
}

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
static mut EMPTY: [u8; 1] = [0];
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

/// C `localeconv` → nlist `_localeconv`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn localeconv() -> *mut Lconv {
    // SAFETY: process statics; pointers are stable.
    unsafe {
        let empty = core::ptr::addr_of_mut!(EMPTY).cast::<c_char>();
        let lc = &mut *core::ptr::addr_of_mut!(LCONV);
        lc.decimal_point = core::ptr::addr_of_mut!(DECIMAL).cast();
        lc.thousands_sep = core::ptr::addr_of_mut!(THOUSANDS).cast();
        lc.grouping = core::ptr::addr_of_mut!(GROUPING).cast();
        lc.int_curr_symbol = empty;
        lc.currency_symbol = empty;
        lc.mon_decimal_point = empty;
        lc.mon_thousands_sep = empty;
        lc.mon_grouping = empty;
        lc.positive_sign = empty;
        lc.negative_sign = empty;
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
        // SAFETY: plain int the guest reads as `MB_CUR_MAX`.
        unsafe { *core::ptr::addr_of_mut!(super::locale::__mb_cur_max) = mb_cur_max() };
    }
    if category == LC_NUMERIC as usize {
        set_numeric(r);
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
