//! Calendar arithmetic and time zones for [`super::time`].
//!
//! A zone is a TZif file (RFC 8536) from `/usr/share/zoneinfo` or
//! `/etc/localtime`, or a POSIX `TZ` rule string. Behaviour (names, `timezone`,
//! `daylight`, fallbacks) follows `tests/golden/datetime`.

// Fixed-width file fields and calendar math on values bounded by the callers
// (seconds since the epoch are combined with saturating operations).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::integer_division
)]

use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::kh_core::heap;
use crate::kh_core::sys;

const SYS_READ: u32 = 3;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;

pub(crate) const DAY: i64 = 86_400;

// ── calendar ─────────────────────────────────────────────────────────────────

/// Days since 1970-01-01 of a proleptic Gregorian date (`month` 1..=12; `day`
/// may be out of range and then counts on).
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468 + (day - 1)
}

/// `(year, month 1..=12, day 1..=31)` of a day number.
pub(crate) fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// 0 = Sunday.
pub(crate) fn weekday(days: i64) -> i64 {
    (days + 4).rem_euclid(7)
}

pub(crate) fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

// ── abbreviations ────────────────────────────────────────────────────────────

/// `tm_zone` pointers must stay valid after the zone changes, so every
/// abbreviation is stored once here and never removed.
const POOL: usize = 2048;
static mut NAMES: [u8; POOL] = [0; POOL];
static mut NAMES_LEN: usize = 0;

pub(crate) const UTC_NAME: &core::ffi::CStr = c"UTC";
const BLANK: &core::ffi::CStr = c"   ";

/// Caller holds the lock.
fn intern(name: &[u8]) -> *const c_char {
    // SAFETY: only reached under `LOCK`.
    unsafe {
        let pool = &mut *core::ptr::addr_of_mut!(NAMES);
        let used = NAMES_LEN;
        let mut at = 0;
        while at < used {
            let len = pool[at..used].iter().position(|&b| b == 0).unwrap_or(0);
            if &pool[at..at + len] == name {
                return pool.as_ptr().add(at).cast();
            }
            at += len + 1;
        }
        if used + name.len() + 1 > POOL {
            return UTC_NAME.as_ptr();
        }
        pool[used..used + name.len()].copy_from_slice(name);
        pool[used + name.len()] = 0;
        NAMES_LEN = used + name.len() + 1;
        pool.as_ptr().add(used).cast()
    }
}

// ── zone model ───────────────────────────────────────────────────────────────

/// One kind of local time.
#[derive(Clone, Copy)]
pub(crate) struct Kind {
    pub(crate) off: i32,
    pub(crate) dst: bool,
    pub(crate) name: *const c_char,
}

const UTC: Kind = Kind {
    off: 0,
    dst: false,
    name: UTC_NAME.as_ptr(),
};

#[derive(Clone, Copy)]
enum Day {
    /// `Jn`: 1..=365, 29 February never counted.
    Julian(i64),
    /// `n`: 0..=365, zero based.
    Zero(i64),
    /// `Mm.w.d`.
    Month(i64, i64, i64),
}

#[derive(Clone, Copy)]
struct When {
    day: Day,
    time: i64,
}

#[derive(Clone, Copy)]
struct Rule {
    std: Kind,
    dst: Option<(Kind, When, When)>,
}

#[derive(Clone, Copy)]
struct File {
    data: *const u8,
    len: usize,
    times: usize,
    indices: usize,
    types: usize,
    names: usize,
    ntimes: usize,
    ntypes: usize,
    nnames: usize,
    width: usize,
}

#[derive(Clone, Copy)]
struct Zone {
    file: Option<File>,
    rule: Option<Rule>,
}

static mut ZONE: Zone = Zone {
    file: None,
    rule: None,
};

fn day_number(year: i64, day: Day) -> i64 {
    let jan1 = days_from_civil(year, 1, 1);
    match day {
        Day::Julian(n) => jan1 + n - 1 + i64::from(is_leap(year) && n >= 60),
        Day::Zero(n) => jan1 + n,
        Day::Month(m, w, d) => {
            let first = days_from_civil(year, m, 1);
            let next = if m == 12 {
                days_from_civil(year + 1, 1, 1)
            } else {
                days_from_civil(year, m + 1, 1)
            };
            let mut day = first + (d - weekday(first)).rem_euclid(7) + (w - 1) * 7;
            while day >= next {
                day -= 7;
            }
            day
        }
    }
}

/// `since_1970`: a rule on its own has no transitions before 1970, so earlier
/// instants are standard time.
fn rule_kind(rule: &Rule, t: i64, since_1970: bool) -> Kind {
    let Some((dst, start, end)) = rule.dst else {
        return rule.std;
    };
    let (year, _, _) = civil_from_days(t.saturating_add(i64::from(rule.std.off)).div_euclid(DAY));
    let at = |year: i64, when: When, off: i32| {
        day_number(year, when.day)
            .saturating_mul(DAY)
            .saturating_add(when.time - i64::from(off))
    };
    let from = at(year, start, rule.std.off);
    let to = at(year, end, dst.off);
    if since_1970 {
        let first = at(1970, start, rule.std.off).min(at(1970, end, dst.off));
        if t < first {
            return rule.std;
        }
    }
    let summer = if from < to {
        t >= from && t < to
    } else {
        !(t >= to && t < from)
    };
    if summer { dst } else { rule.std }
}

impl File {
    fn bytes(&self) -> &[u8] {
        // SAFETY: `data`/`len` describe the heap buffer owned by the zone.
        unsafe { core::slice::from_raw_parts(self.data, self.len) }
    }

    fn time(&self, i: usize) -> i64 {
        let at = self.times + i * self.width;
        let b = &self.bytes()[at..at + self.width];
        if self.width == 8 {
            i64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        } else {
            i64::from(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
    }

    fn type_of(&self, i: usize) -> usize {
        usize::from(self.bytes()[self.indices + i]).min(self.ntypes - 1)
    }

    fn kind(&self, ty: usize) -> Kind {
        let bytes = self.bytes();
        let b = &bytes[self.types + ty * 6..self.types + ty * 6 + 6];
        let all = &bytes[self.names..self.names + self.nnames];
        let name = all.get(usize::from(b[5])..).unwrap_or(&[]);
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        Kind {
            off: i32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            dst: b[4] != 0,
            name: intern(&name[..len]),
        }
    }

    /// Number of transitions at or before `t`.
    fn passed(&self, t: i64) -> usize {
        let (mut lo, mut hi) = (0, self.ntimes);
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            if self.time(mid) <= t {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
}

impl Zone {
    fn kind(&self, t: i64) -> Kind {
        let Some(file) = &self.file else {
            return self.rule.as_ref().map_or(UTC, |r| rule_kind(r, t, true));
        };
        let passed = file.passed(t);
        if passed == file.ntimes
            && let Some(rule) = &self.rule
        {
            return rule_kind(rule, t, false);
        }
        if passed == 0 {
            return file.kind(0);
        }
        file.kind(file.type_of(passed - 1))
    }

    /// The offset to assume for a wall time near `t` that the caller says is
    /// (not) daylight saving time.
    fn offset_with_dst(&self, t: i64, dst: bool) -> Option<i32> {
        if let Some(rule) = &self.rule {
            let after = self.file.as_ref().is_none_or(|f| f.passed(t) == f.ntimes);
            if after {
                match rule.dst {
                    Some((kind, ..)) if dst => return Some(kind.off),
                    Some(_) => return Some(rule.std.off),
                    None if !dst => return Some(rule.std.off),
                    None => {}
                }
            }
        }
        let file = self.file.as_ref()?;
        let at = file.passed(t);
        (0..at)
            .rev()
            .chain(at..file.ntimes)
            .map(|i| file.kind(file.type_of(i)))
            .find(|k| k.dst == dst)
            .map(|k| k.off)
    }
}

// ── POSIX TZ strings ─────────────────────────────────────────────────────────

struct Cursor<'a> {
    s: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> u8 {
        self.s.get(self.at).copied().unwrap_or(0)
    }

    fn eat(&mut self, c: u8) -> bool {
        let hit = self.peek() == c;
        self.at += usize::from(hit);
        hit
    }

    fn name(&mut self) -> Option<&'a [u8]> {
        let quoted = self.eat(b'<');
        let from = self.at;
        while {
            let c = self.peek();
            c.is_ascii_alphabetic() || (quoted && (c.is_ascii_digit() || c == b'+' || c == b'-'))
        } {
            self.at += 1;
        }
        let name = &self.s[from..self.at];
        if (quoted && !self.eat(b'>')) || name.len() < 3 {
            return None;
        }
        Some(name)
    }

    fn number(&mut self, max: i64) -> Option<i64> {
        if !self.peek().is_ascii_digit() {
            return None;
        }
        let mut v = 0_i64;
        while self.peek().is_ascii_digit() {
            v = v * 10 + i64::from(self.peek() - b'0');
            self.at += 1;
            if v > max {
                return None;
            }
        }
        Some(v)
    }

    /// `[+-]hh[:mm[:ss]]` in seconds.
    fn clock(&mut self) -> Option<i64> {
        let neg = self.eat(b'-');
        if !neg {
            self.eat(b'+');
        }
        let mut secs = self.number(167)? * 3600;
        if self.eat(b':') {
            secs += self.number(59)? * 60;
            if self.eat(b':') {
                secs += self.number(60)?;
            }
        }
        Some(if neg { -secs } else { secs })
    }

    fn when(&mut self) -> Option<When> {
        let day = if self.eat(b'J') {
            Day::Julian(self.number(365)?)
        } else if self.eat(b'M') {
            let m = self.number(12)?;
            self.eat(b'.').then_some(())?;
            let w = self.number(5)?;
            self.eat(b'.').then_some(())?;
            let d = self.number(6)?;
            if m < 1 || w < 1 {
                return None;
            }
            Day::Month(m, w, d)
        } else {
            Day::Zero(self.number(365)?)
        };
        let time = if self.eat(b'/') { self.clock()? } else { 7200 };
        Some(When { day, time })
    }
}

fn parse_rule(s: &[u8]) -> Option<Rule> {
    let mut c = Cursor { s, at: 0 };
    let name = c.name()?;
    let std_off = c.clock()?;
    let std = Kind {
        off: i32::try_from(-std_off).ok()?,
        dst: false,
        name: intern(name),
    };
    if c.peek() == 0 {
        return Some(Rule { std, dst: None });
    }
    let name = c.name()?;
    let off = if c.peek() == 0 || c.peek() == b',' {
        std_off - 3600
    } else {
        c.clock()?
    };
    let kind = Kind {
        off: i32::try_from(-off).ok()?,
        dst: true,
        name: intern(name),
    };
    let (start, end) = if c.eat(b',') {
        let start = c.when()?;
        c.eat(b',').then_some(())?;
        (start, c.when()?)
    } else {
        let rule = |m, w| When {
            day: Day::Month(m, w, 0),
            time: 7200,
        };
        (rule(3, 2), rule(11, 1))
    };
    (c.peek() == 0).then_some(Rule {
        std,
        dst: Some((kind, start, end)),
    })
}

// ── TZif ─────────────────────────────────────────────────────────────────────

const HEADER: usize = 44;
const MAX_FILE: usize = 64 * 1024;

fn be32(b: &[u8], at: usize) -> Option<usize> {
    let w = b.get(at..at + 4)?;
    usize::try_from(u32::from_be_bytes([w[0], w[1], w[2], w[3]]))
        .ok()
        .filter(|&v| v <= MAX_FILE)
}

/// Layout of the data block whose header starts at `at`: the zone and the
/// offset just past the block.
fn block(b: &[u8], at: usize, width: usize) -> Option<(File, usize)> {
    if b.get(at..at + 4)? != b"TZif" {
        return None;
    }
    let isut = be32(b, at + 20)?;
    let isstd = be32(b, at + 24)?;
    let leaps = be32(b, at + 28)?;
    let ntimes = be32(b, at + 32)?;
    let ntypes = be32(b, at + 36)?;
    let nnames = be32(b, at + 40)?;
    let times = at + HEADER;
    let indices = times + ntimes * width;
    let types = indices + ntimes;
    let names = types + ntypes * 6;
    let end = names + nnames + leaps * (width + 4) + isstd + isut;
    if ntypes == 0 || end > b.len() {
        return None;
    }
    let file = File {
        data: b.as_ptr(),
        len: b.len(),
        times,
        indices,
        types,
        names,
        ntimes,
        ntypes,
        nnames,
        width,
    };
    Some((file, end))
}

fn parse_tzif(b: &[u8]) -> Option<Zone> {
    let (file, end) = block(b, 0, 4)?;
    if b.get(4).copied().unwrap_or(0) == 0 {
        return Some(Zone {
            file: Some(file),
            rule: None,
        });
    }
    let (file, end) = block(b, end, 8)?;
    let footer = b.get(end..).and_then(|f| f.strip_prefix(b"\n"));
    let rule = footer.and_then(|f| {
        let len = f.iter().position(|&c| c == b'\n')?;
        parse_rule(&f[..len])
    });
    Some(Zone {
        file: Some(file),
        rule,
    })
}

fn read_zone(path: &[u8]) -> Option<Zone> {
    // SAFETY: `path` is NUL-terminated.
    let fd = unsafe { sys::syscall3(SYS_OPEN, path.as_ptr().addr() as u64, 0, 0) };
    let fd = u64::try_from(fd).ok()?;
    // SAFETY: plain allocation, released below or kept by the zone.
    let buf = unsafe { heap::malloc(MAX_FILE) }.cast::<u8>();
    let mut len = 0_usize;
    while !buf.is_null() && len < MAX_FILE {
        // SAFETY: `buf + len` has `MAX_FILE - len` writable bytes.
        let n = unsafe {
            sys::syscall3(
                SYS_READ,
                fd,
                buf.add(len).addr() as u64,
                (MAX_FILE - len) as u64,
            )
        };
        match usize::try_from(n) {
            Ok(n) if n > 0 => len += n,
            _ => break,
        }
    }
    // SAFETY: `fd` was just opened.
    unsafe { sys::syscall1(SYS_CLOSE, fd) };
    if buf.is_null() {
        return None;
    }
    // SAFETY: the first `len` bytes were read.
    let zone = parse_tzif(unsafe { core::slice::from_raw_parts(buf, len) });
    if zone.is_none() {
        // SAFETY: nothing refers to the buffer.
        unsafe { heap::free(buf.cast()) };
    }
    zone
}

/// A zone named by `TZ`: a file first, then a POSIX rule string.
fn named_zone(name: &[u8]) -> Option<Zone> {
    let name = name.strip_prefix(b":").unwrap_or(name);
    let dir: &[u8] = if name.first() == Some(&b'/') {
        b""
    } else {
        b"/usr/share/zoneinfo/"
    };
    let mut path = [0_u8; 320];
    if !name.is_empty() && dir.len() + name.len() < path.len() {
        path[..dir.len()].copy_from_slice(dir);
        path[dir.len()..dir.len() + name.len()].copy_from_slice(name);
        if let Some(zone) = read_zone(&path) {
            return Some(zone);
        }
    }
    parse_rule(name).map(|rule| Zone {
        file: None,
        rule: Some(rule),
    })
}

// ── process state ────────────────────────────────────────────────────────────

/// C `tzname`, `timezone` and `daylight`.
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub(crate) static mut tzname: [*const c_char; 2] = [BLANK.as_ptr(), BLANK.as_ptr()];

#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub(crate) static mut timezone: i64 = 0;

#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub(crate) static mut daylight: c_int = 0;

const KEY_CAP: usize = 256;
/// The `TZ` the loaded zone came from.
static mut KEY: [u8; KEY_CAP] = [0; KEY_CAP];
static mut KEY_LEN: usize = 0;
static mut KEY_SET: bool = false;
static mut LOADED: bool = false;

static LOCK: AtomicBool = AtomicBool::new(false);

fn publish(zone: &Zone) {
    let mut names = [BLANK.as_ptr(); 2];
    let mut west = 0_i64;
    let mut saving = false;
    let mut see = |k: Kind| {
        if k.dst {
            names[1] = k.name;
            saving = true;
        } else {
            names[0] = k.name;
            west = -i64::from(k.off);
        }
    };
    if let Some(file) = &zone.file {
        see(file.kind(0));
        for i in 0..file.ntimes {
            see(file.kind(file.type_of(i)));
        }
    }
    if let Some(rule) = &zone.rule {
        see(rule.std);
        if let Some((kind, ..)) = rule.dst {
            see(kind);
        }
    }
    // SAFETY: under `LOCK`.
    unsafe {
        tzname = names;
        timezone = west;
        daylight = c_int::from(saving);
    }
}

/// Reloads the zone when `TZ` changed. Caller holds the lock.
fn refresh() {
    // SAFETY: `getenv` returns NULL or a C string.
    let tz = unsafe {
        let p = super::posix::getenv(c"TZ".as_ptr());
        if p.is_null() {
            None
        } else {
            Some(core::ffi::CStr::from_ptr(p).to_bytes())
        }
    };
    let key = tz.map_or(&[][..], |t| &t[..t.len().min(KEY_CAP)]);
    // SAFETY: the zone state is only touched under `LOCK`.
    unsafe {
        let stored = &mut *core::ptr::addr_of_mut!(KEY);
        if LOADED && KEY_SET == tz.is_some() && &stored[..KEY_LEN] == key {
            return;
        }
        stored[..key.len()].copy_from_slice(key);
        KEY_LEN = key.len();
        KEY_SET = tz.is_some();
        LOADED = true;

        let zone = match tz {
            None => read_zone(b"/etc/localtime\0"),
            Some(name) => named_zone(name),
        };
        let utc = Zone {
            file: None,
            rule: None,
        };
        let old = (*core::ptr::addr_of!(ZONE)).file;
        ZONE = zone.unwrap_or(utc);
        if let Some(file) = old {
            heap::free(file.data.cast_mut().cast());
        }
        if (*core::ptr::addr_of!(ZONE)).file.is_none()
            && (*core::ptr::addr_of!(ZONE)).rule.is_none()
        {
            // No zone: UTC. An empty `TZ` leaves both names blank.
            let first = if tz == Some(&[]) {
                BLANK.as_ptr()
            } else {
                UTC_NAME.as_ptr()
            };
            tzname = [first, BLANK.as_ptr()];
            timezone = 0;
            daylight = 0;
        } else {
            publish(&*core::ptr::addr_of!(ZONE));
        }
    }
}

/// The current zone, locked for as long as the value lives.
pub(crate) struct Local {
    zone: Zone,
}

impl Local {
    pub(crate) fn lock() -> Self {
        while LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        refresh();
        // SAFETY: under `LOCK`; the file buffer is only freed under it too.
        Self {
            zone: unsafe { ZONE },
        }
    }

    pub(crate) fn kind(&self, t: i64) -> Kind {
        self.zone.kind(t)
    }

    pub(crate) fn offset_with_dst(&self, t: i64, dst: bool) -> Option<i32> {
        self.zone.offset_with_dst(t, dst)
    }
}

impl Drop for Local {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}
