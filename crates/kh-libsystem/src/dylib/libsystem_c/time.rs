//! Broken-down time: `gmtime`, `localtime`, `mktime`, `timegm`, `timelocal`,
//! `tzset`, `asctime`, `ctime`. Behaviour follows `tests/golden/datetime`.

// Calendar math on `struct tm` fields: every input is a 32-bit int, so the
// 64-bit results cannot overflow.
#![allow(clippy::arithmetic_side_effects, clippy::integer_division)]

use core::ffi::{c_char, c_int};

use super::zone::{self, DAY, Local, UTC_NAME};
use crate::kh_core::errno;

const EOVERFLOW: i32 = 84;

/// Darwin `struct tm`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Tm {
    pub(crate) sec: c_int,
    pub(crate) min: c_int,
    pub(crate) hour: c_int,
    pub(crate) mday: c_int,
    pub(crate) mon: c_int,
    pub(crate) year: c_int,
    pub(crate) wday: c_int,
    pub(crate) yday: c_int,
    pub(crate) isdst: c_int,
    pub(crate) gmtoff: i64,
    pub(crate) zone: *const c_char,
}

impl Tm {
    pub(crate) const ZERO: Self = Self {
        sec: 0,
        min: 0,
        hour: 0,
        mday: 0,
        mon: 0,
        year: 0,
        wday: 0,
        yday: 0,
        isdst: 0,
        gmtoff: 0,
        zone: core::ptr::null(),
    };
}

fn int(v: i64) -> c_int {
    c_int::try_from(v).unwrap_or(0)
}

/// Fields of `t + off`; `None` when the year does not fit `tm_year`.
fn breakdown(t: i64, off: i32, isdst: bool, name: *const c_char) -> Option<Tm> {
    let wall = t.saturating_add(i64::from(off));
    let days = wall.div_euclid(DAY);
    let secs = wall.rem_euclid(DAY);
    let (year, month, day) = zone::civil_from_days(days);
    Some(Tm {
        sec: int(secs % 60),
        min: int(secs / 60 % 60),
        hour: int(secs / 3600),
        mday: int(day),
        mon: int(month - 1),
        year: c_int::try_from(year - 1900).ok()?,
        wday: int(zone::weekday(days)),
        yday: int(days - zone::days_from_civil(year, 1, 1)),
        isdst: c_int::from(isdst),
        gmtoff: i64::from(off),
        zone: name,
    })
}

pub(crate) fn utc(t: i64) -> Option<Tm> {
    breakdown(t, 0, false, UTC_NAME.as_ptr())
}

pub(crate) fn local(zone: &Local, t: i64) -> Option<Tm> {
    let kind = zone.kind(t);
    breakdown(t, kind.off, kind.dst, kind.name)
}

/// Seconds since the epoch of the fields read as UTC; out of range fields count
/// on into the next unit.
pub(crate) fn wall(tm: &Tm) -> i64 {
    let mon = i64::from(tm.mon);
    let year = i64::from(tm.year) + 1900 + mon.div_euclid(12);
    let days = zone::days_from_civil(year, mon.rem_euclid(12) + 1, 1) + i64::from(tm.mday) - 1;
    days * DAY + i64::from(tm.hour) * 3600 + i64::from(tm.min) * 60 + i64::from(tm.sec)
}

fn overflow() -> i64 {
    errno::set_errno(EOVERFLOW);
    -1
}

/// `mktime` on a copy: the time and the normalized fields.
pub(crate) fn resolve(tm: &Tm) -> Option<(i64, Tm)> {
    let zone = Local::lock();
    let w = wall(tm);
    // Offsets in force around the wall time; at a transition one of them is the
    // offset before it and one the offset after.
    let offsets = [-2 * DAY, 0, 2 * DAY].map(|d| zone.kind(w.saturating_add(d)).off);
    let candidates = offsets.map(|off| w.saturating_sub(i64::from(off)));
    let exists = |t: i64| w.saturating_sub(i64::from(zone.kind(t).off)) == t;
    // A repeated wall time takes the later instant, a skipped one is read with
    // the offset from before the jump.
    let unknown = candidates
        .iter()
        .copied()
        .filter(|&t| exists(t))
        .max()
        .or_else(|| candidates.iter().copied().max())?;
    let t = if tm.isdst < 0 {
        unknown
    } else {
        let dst = tm.isdst > 0;
        candidates
            .iter()
            .copied()
            .filter(|&t| exists(t) && zone.kind(t).dst == dst)
            .max()
            .or_else(|| {
                zone.offset_with_dst(w, dst)
                    .map(|off| w.saturating_sub(i64::from(off)))
            })
            .unwrap_or(unknown)
    };
    local(&zone, t).map(|out| (t, out))
}

/// C `mktime` → nlist `_mktime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn mktime(tm: *mut Tm) -> i64 {
    if tm.is_null() {
        return overflow();
    }
    // SAFETY: guest `struct tm`.
    match resolve(unsafe { &*tm }) {
        Some((t, out)) => {
            unsafe { tm.write(out) };
            t
        }
        None => overflow(),
    }
}

/// C `timelocal` → nlist `_timelocal`: `mktime` that works out DST itself.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn timelocal(tm: *mut Tm) -> i64 {
    if !tm.is_null() {
        // SAFETY: guest `struct tm`.
        unsafe { (*tm).isdst = -1 };
    }
    unsafe { mktime(tm) }
}

/// C `timegm` → nlist `_timegm`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn timegm(tm: *mut Tm) -> i64 {
    if tm.is_null() {
        return overflow();
    }
    // SAFETY: guest `struct tm`.
    let t = wall(unsafe { &*tm });
    match utc(t) {
        Some(out) => {
            unsafe { tm.write(out) };
            t
        }
        None => overflow(),
    }
}

/// Writes `tm` to `out`, or reports `EOVERFLOW` and returns NULL.
unsafe fn store(tm: Option<Tm>, out: *mut Tm) -> *mut Tm {
    if let Some(tm) = tm {
        unsafe { out.write(tm) };
        out
    } else {
        errno::set_errno(EOVERFLOW);
        core::ptr::null_mut()
    }
}

static mut GMTIME_BUF: Tm = Tm::ZERO;
static mut LOCALTIME_BUF: Tm = Tm::ZERO;

/// C `gmtime_r` → nlist `_gmtime_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn gmtime_r(clock: *const i64, result: *mut Tm) -> *mut Tm {
    if clock.is_null() || result.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest pointers checked above.
    unsafe { store(utc(clock.read()), result) }
}

/// C `gmtime` → nlist `_gmtime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn gmtime(clock: *const i64) -> *mut Tm {
    unsafe { gmtime_r(clock, &raw mut GMTIME_BUF) }
}

/// C `localtime_r` → nlist `_localtime_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn localtime_r(clock: *const i64, result: *mut Tm) -> *mut Tm {
    if clock.is_null() || result.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest pointers checked above.
    unsafe {
        let tm = local(&Local::lock(), clock.read());
        store(tm, result)
    }
}

/// C `localtime` → nlist `_localtime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn localtime(clock: *const i64) -> *mut Tm {
    unsafe { localtime_r(clock, &raw mut LOCALTIME_BUF) }
}

/// C `tzset` → nlist `_tzset`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tzset() {
    drop(Local::lock());
}

/// C `difftime` → nlist `_difftime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn difftime(time1: i64, time0: i64) -> f64 {
    #[allow(clippy::as_conversions, clippy::cast_precision_loss)]
    let seconds = time1.saturating_sub(time0) as f64;
    seconds
}

// ── asctime / ctime ──────────────────────────────────────────────────────────

/// Size of the buffer POSIX promises to `asctime_r` and `ctime_r`.
const ASC_R: usize = 26;
const ASC_CAP: usize = 64;

const WEEKDAYS: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// `"Www Mmm dd hh:mm:ss yyyy\n"`; a year past 9999 is set apart by spaces.
fn asc(tm: &Tm) -> super::strftime::Fixed<ASC_CAP> {
    let mut out = super::strftime::Fixed::<ASC_CAP>::new();
    let pick = |names: &[&'static [u8]], i: c_int| {
        usize::try_from(i)
            .ok()
            .and_then(|i| names.get(i).copied())
            .unwrap_or(b"???")
    };
    out.text(pick(&WEEKDAYS, tm.wday));
    out.text(b" ");
    out.text(pick(&MONTHS, tm.mon));
    out.number(i64::from(tm.mday), 3, b' ');
    out.text(b" ");
    out.number(i64::from(tm.hour), 2, b'0');
    out.text(b":");
    out.number(i64::from(tm.min), 2, b'0');
    out.text(b":");
    out.number(i64::from(tm.sec), 2, b'0');
    let year = i64::from(tm.year) + 1900;
    if year > 9999 {
        out.text(b"     ");
        out.number(year, 0, b'0');
    } else {
        out.text(b" ");
        out.number(year, 4, b'0');
    }
    out.text(b"\n");
    out
}

static mut ASC_BUF: [u8; ASC_CAP] = [0; ASC_CAP];

/// C `asctime` → nlist `_asctime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn asctime(tm: *const Tm) -> *mut c_char {
    if tm.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest `struct tm`; `Fixed` keeps a trailing NUL.
    unsafe {
        let text = asc(&*tm);
        let buf = &raw mut ASC_BUF;
        buf.write(text.buf);
        buf.cast()
    }
}

/// C `asctime_r` → nlist `_asctime_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn asctime_r(tm: *const Tm, buf: *mut c_char) -> *mut c_char {
    if tm.is_null() || buf.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest pointers checked above; `buf` holds `ASC_R` bytes.
    unsafe {
        let text = asc(&*tm);
        if text.len >= ASC_R {
            errno::set_errno(EOVERFLOW);
            return core::ptr::null_mut();
        }
        core::ptr::copy_nonoverlapping(text.buf.as_ptr(), buf.cast::<u8>(), text.len + 1);
    }
    buf
}

/// C `ctime` → nlist `_ctime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ctime(clock: *const i64) -> *mut c_char {
    let tm = unsafe { localtime(clock) };
    unsafe { asctime(tm) }
}

/// C `ctime_r` → nlist `_ctime_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ctime_r(clock: *const i64, buf: *mut c_char) -> *mut c_char {
    let mut tm = Tm::ZERO;
    if unsafe { localtime_r(clock, &raw mut tm) }.is_null() {
        return core::ptr::null_mut();
    }
    unsafe { asctime_r(&raw const tm, buf) }
}
