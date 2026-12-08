//! `strftime`, `wcsftime` and `strptime`. Behaviour follows
//! `tests/golden/datetime`; names and the `%c %x %X %r %+` layouts come from
//! the current `LC_TIME`.

// Small calendar numbers (fields are 32-bit ints) and bounded buffer offsets.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::integer_division
)]

use core::ffi::{c_char, c_int};

use super::time::{self, Tm};
use super::zone::{self, Local};
use crate::kh_core::heap;

const D_T_FMT: c_int = 1;
const D_FMT: c_int = 2;
const T_FMT: c_int = 3;
const T_FMT_AMPM: c_int = 4;
const AM_STR: c_int = 5;
const PM_STR: c_int = 6;
const DAY_1: c_int = 7;
const ABDAY_1: c_int = 14;
const MON_1: c_int = 21;
const ABMON_1: c_int = 33;

fn nl(item: c_int) -> &'static [u8] {
    let s = super::locale::langinfo_bytes(item);
    s.strip_suffix(&[0]).unwrap_or(s)
}

fn date_fmt() -> &'static [u8] {
    super::locale_state::date_fmt().unwrap_or(b"%a %b %e %H:%M:%S %Z %Y")
}

/// `strftime` has no `C` fallback for these: many locales print nothing.
fn am_pm(pm: bool) -> &'static [u8] {
    super::locale_state::am_pm(pm).unwrap_or_else(|| nl(if pm { PM_STR } else { AM_STR }))
}

fn ampm_fmt() -> &'static [u8] {
    super::locale_state::ampm_fmt().unwrap_or_else(|| nl(T_FMT_AMPM))
}

fn standalone_month(mon: c_int) -> &'static [u8] {
    super::locale_state::standalone_month(mon).unwrap_or_else(|| nl(MON_1 + mon))
}

/// Bounded output; `len` counts what was asked for, so a result that did not
/// fit is detected.
struct Out {
    buf: *mut u8,
    cap: usize,
    len: usize,
}

impl Out {
    fn push(&mut self, b: u8) {
        if self.len < self.cap {
            // SAFETY: `buf` has `cap` writable bytes.
            unsafe { self.buf.add(self.len).write(b) };
        }
        self.len = self.len.saturating_add(1);
    }

    fn text(&mut self, s: &[u8]) {
        for &b in s {
            self.push(b);
        }
    }

    /// `value` padded to `width` with `pad` (0 = no padding); a sign goes
    /// before zero padding and after space padding, as `printf` does.
    fn number(&mut self, value: i64, width: usize, pad: u8) {
        let mut digits = [0_u8; 20];
        let mut v = value.unsigned_abs();
        let mut n = 0;
        loop {
            digits[n] = b'0' + u8::try_from(v % 10).unwrap_or(0);
            v /= 10;
            n += 1;
            if v == 0 {
                break;
            }
        }
        let neg = value < 0;
        let fill = if pad == 0 {
            0
        } else {
            width.saturating_sub(n + usize::from(neg))
        };
        if neg && pad == b'0' {
            self.push(b'-');
        }
        for _ in 0..fill {
            self.push(pad);
        }
        if neg && pad != b'0' {
            self.push(b'-');
        }
        while n > 0 {
            n -= 1;
            self.push(digits[n]);
        }
    }
}

/// A NUL-terminated string built on the stack (`asctime`).
pub(crate) struct Fixed<const N: usize> {
    pub(crate) buf: [u8; N],
    pub(crate) len: usize,
}

impl<const N: usize> Fixed<N> {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn append(&mut self, write: impl FnOnce(&mut Out)) {
        let mut out = Out {
            buf: self.buf.as_mut_ptr(),
            cap: N - 1,
            len: self.len,
        };
        write(&mut out);
        self.len = out.len.min(N - 1);
    }

    pub(crate) fn text(&mut self, s: &[u8]) {
        self.append(|o| o.text(s));
    }

    pub(crate) fn number(&mut self, value: i64, width: usize, pad: u8) {
        self.append(|o| o.number(value, width, pad));
    }
}

/// ISO 8601 week-based year and week number.
fn iso_week(tm: &Tm) -> (i64, i64) {
    let mut year = i64::from(tm.year) + 1900;
    let wday = i64::from(tm.wday);
    let monday_based = (wday + 6).rem_euclid(7);
    // Day of year of the Thursday of this week.
    let mut thursday = i64::from(tm.yday) - monday_based + 3;
    let length = |y: i64| 365 + i64::from(zone::is_leap(y));
    if thursday < 0 {
        year -= 1;
        thursday += length(year);
    } else if thursday >= length(year) {
        thursday -= length(year);
        year += 1;
    }
    (year, thursday / 7 + 1)
}

fn century(out: &mut Out, year: i64) {
    let top = year / 100;
    if year < 0 && top == 0 {
        out.text(b"-0");
    } else {
        out.number(top, 2, b'0');
    }
}

fn format(out: &mut Out, fmt: &[u8], tm: &Tm, depth: u32) {
    let mut i = 0;
    while i < fmt.len() {
        let c = fmt[i];
        i += 1;
        if c != b'%' {
            out.push(c);
            continue;
        }
        // At most one `E`/`O` modifier and one padding flag, in either order.
        let mut modifier = 0_u8;
        let mut flag = 0_u8;
        let mut last = b'%';
        loop {
            let Some(&next) = fmt.get(i) else {
                out.push(last);
                return;
            };
            i += 1;
            if matches!(next, b'E' | b'O') && modifier == 0 {
                modifier = next;
            } else if matches!(next, b'-' | b'_' | b'0') && flag == 0 {
                flag = next;
            } else {
                convert(out, next, modifier, flag, tm, depth);
                break;
            }
            last = next;
        }
    }
}

fn convert(out: &mut Out, spec: u8, modifier: u8, flag: u8, tm: &Tm, depth: u32) {
    let year = i64::from(tm.year) + 1900;
    let hour = i64::from(tm.hour);
    let number = |out: &mut Out, value: i64, width: usize, default: u8| {
        let pad = match flag {
            b'-' => 0,
            b'_' => b' ',
            b'0' => b'0',
            _ => default,
        };
        out.number(value, width, pad);
    };
    let name = |out: &mut Out, base: c_int, index: c_int, count: c_int| {
        if (0..count).contains(&index) {
            out.text(nl(base + index));
        } else {
            out.push(b'?');
        }
    };
    let layout = |out: &mut Out, fmt: &[u8]| {
        if depth < 4 {
            format(out, fmt, tm, depth + 1);
        }
    };
    match spec {
        b'a' => name(out, ABDAY_1, tm.wday, 7),
        b'A' => name(out, DAY_1, tm.wday, 7),
        b'b' | b'h' => name(out, ABMON_1, tm.mon, 12),
        b'B' if modifier == b'O' && (0..12).contains(&tm.mon) => {
            out.text(standalone_month(tm.mon));
        }
        b'B' => name(out, MON_1, tm.mon, 12),
        b'c' => layout(out, nl(D_T_FMT)),
        b'C' => century(out, year),
        b'd' => number(out, i64::from(tm.mday), 2, b'0'),
        b'D' => layout(out, b"%m/%d/%y"),
        b'e' => number(out, i64::from(tm.mday), 2, b' '),
        b'F' => layout(out, b"%Y-%m-%d"),
        b'g' => out.number((iso_week(tm).0 % 100).abs(), 2, b'0'),
        b'G' => out.number(iso_week(tm).0, 4, b'0'),
        b'H' => number(out, hour, 2, b'0'),
        b'I' => number(out, (hour + 11).rem_euclid(12) + 1, 2, b'0'),
        b'j' => number(out, i64::from(tm.yday) + 1, 3, b'0'),
        b'k' => number(out, hour, 2, b' '),
        b'l' => number(out, (hour + 11).rem_euclid(12) + 1, 2, b' '),
        b'm' => number(out, i64::from(tm.mon) + 1, 2, b'0'),
        b'M' => number(out, i64::from(tm.min), 2, b'0'),
        b'n' => out.push(b'\n'),
        b'p' => out.text(am_pm(hour >= 12)),
        b'r' => layout(out, ampm_fmt()),
        b'R' => layout(out, b"%H:%M"),
        b's' => {
            let t = time::resolve(tm).map_or(-1, |(t, _)| t);
            out.number(t, 0, 0);
        }
        b'S' => number(out, i64::from(tm.sec), 2, b'0'),
        b't' => out.push(b'\t'),
        b'T' => layout(out, b"%H:%M:%S"),
        b'u' => out.number(if tm.wday == 0 { 7 } else { i64::from(tm.wday) }, 0, 0),
        b'U' => number(out, i64::from(tm.yday + 7 - tm.wday) / 7, 2, b'0'),
        b'v' => layout(out, b"%e-%b-%Y"),
        b'V' => number(out, iso_week(tm).1, 2, b'0'),
        b'w' => out.number(i64::from(tm.wday), 0, 0),
        b'W' => {
            let monday_based = (i64::from(tm.wday) + 6).rem_euclid(7);
            number(out, (i64::from(tm.yday) + 7 - monday_based) / 7, 2, b'0');
        }
        b'x' => layout(out, nl(D_FMT)),
        b'X' => layout(out, nl(T_FMT)),
        b'y' => out.number((year % 100).abs(), 2, b'0'),
        b'Y' => out.number(year, 4, b'0'),
        // The offset is that of the local zone for these fields, not
        // `tm_gmtoff`.
        b'z' if tm.isdst >= 0 => {
            let off = time::resolve(tm).map_or(0, |(t, _)| time::wall(tm).saturating_sub(t));
            out.push(if off < 0 { b'-' } else { b'+' });
            let minutes = off.unsigned_abs() / 60;
            let hhmm = i64::try_from(minutes / 60 * 100 + minutes % 60).unwrap_or(0);
            number(out, hhmm, 4, b'0');
        }
        b'z' => {}
        b'Z' => {
            let mut name = tm.zone;
            if name.is_null() && tm.isdst >= 0 {
                let _zone = Local::lock();
                // SAFETY: `tzname` is written under the lock held here.
                name = unsafe { zone::tzname[usize::from(tm.isdst > 0)] };
            }
            if !name.is_null() {
                // SAFETY: `tm_zone` is a C string.
                out.text(unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes());
            }
        }
        b'+' => layout(out, date_fmt()),
        other => out.push(other),
    }
}

unsafe fn cstr<'a>(p: *const c_char) -> &'a [u8] {
    unsafe { core::ffi::CStr::from_ptr(p) }.to_bytes()
}

/// C `strftime` → nlist `_strftime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strftime(
    s: *mut c_char,
    max: usize,
    fmt: *const c_char,
    tm: *const Tm,
) -> usize {
    if s.is_null() || max == 0 || fmt.is_null() || tm.is_null() {
        return 0;
    }
    let mut out = Out {
        buf: s.cast(),
        cap: max,
        len: 0,
    };
    // SAFETY: guest pointers checked above.
    unsafe { format(&mut out, cstr(fmt), &*tm, 0) };
    if out.len >= max {
        return 0;
    }
    unsafe { s.add(out.len).write(0) };
    out.len
}

/// C `wcsftime` → nlist `_wcsftime`: `strftime` through the current character
/// set.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn wcsftime(
    s: *mut i32,
    max: usize,
    fmt: *const i32,
    tm: *const Tm,
) -> usize {
    if s.is_null() || max == 0 || fmt.is_null() || tm.is_null() {
        return 0;
    }
    let mut len = 0;
    // SAFETY: guest wide string.
    while unsafe { fmt.add(len).read() } != 0 {
        len += 1;
    }
    let narrow_cap = len.saturating_mul(4).saturating_add(1);
    let out_cap = max.min(1 << 20).saturating_mul(4);
    // SAFETY: two buffers in one allocation, freed below.
    let buf = unsafe { heap::malloc(narrow_cap.saturating_add(out_cap)) }.cast::<u8>();
    if buf.is_null() {
        return 0;
    }
    let count = unsafe { wide_format(s, max, fmt, len, tm, buf, narrow_cap, out_cap) };
    unsafe { heap::free(buf.cast()) };
    count
}

#[allow(clippy::too_many_arguments)]
unsafe fn wide_format(
    s: *mut i32,
    max: usize,
    fmt: *const i32,
    len: usize,
    tm: *const Tm,
    buf: *mut u8,
    narrow_cap: usize,
    out_cap: usize,
) -> usize {
    let mut narrow = 0;
    for i in 0..len {
        let mut mb = [0_u8; 4];
        let Some(n) = super::locale_state::encode(unsafe { fmt.add(i).read() }, &mut mb) else {
            return 0;
        };
        unsafe { core::ptr::copy_nonoverlapping(mb.as_ptr(), buf.add(narrow), n) };
        narrow += n;
    }
    let mut out = Out {
        buf: unsafe { buf.add(narrow_cap) },
        cap: out_cap,
        len: 0,
    };
    // SAFETY: the first `narrow` bytes of `buf` were written above.
    unsafe {
        format(&mut out, core::slice::from_raw_parts(buf, narrow), &*tm, 0);
    }
    if out.len > out_cap {
        return 0;
    }
    let text = unsafe { core::slice::from_raw_parts(out.buf, out.len) };
    let mut state = super::utf8::MbState::initial();
    let mut at = 0;
    let mut count = 0;
    while at < text.len() {
        let (used, wc) = super::locale_state::decode(&text[at..], &mut state);
        let Some(wc) = wc else { return 0 };
        if count + 1 >= max {
            return 0;
        }
        unsafe { s.add(count).write(wc) };
        count += 1;
        at += used.max(1);
    }
    unsafe { s.add(count).write(0) };
    count
}

// ── strptime ─────────────────────────────────────────────────────────────────

#[derive(Default)]
// Independent "this field was parsed" marks.
#[allow(clippy::struct_excessive_bools)]
struct Seen {
    year: Option<i64>,
    century: Option<i64>,
    short_year: Option<i64>,
    mon: bool,
    mday: bool,
    yday: bool,
    wday: bool,
    /// `(first weekday of a week, week number)` from `%U` / `%W`.
    week: Option<(i64, i64)>,
    /// Offset to convert from, set by `%z` and `%Z` `GMT`.
    offset: Option<i64>,
}

struct Input<'a> {
    s: &'a [u8],
    at: usize,
}

impl Input<'_> {
    fn rest(&self) -> &[u8] {
        &self.s[self.at..]
    }

    fn peek(&self) -> u8 {
        self.rest().first().copied().unwrap_or(0)
    }

    /// C `isspace`.
    fn at_space(&self) -> bool {
        matches!(self.peek(), b' ' | b'\t'..=b'\r')
    }

    fn skip_space(&mut self) -> bool {
        let from = self.at;
        while self.at_space() {
            self.at += 1;
        }
        self.at != from
    }

    fn eat(&mut self, c: u8) -> bool {
        let hit = self.peek() == c && c != 0;
        self.at += usize::from(hit);
        hit
    }

    fn digits(&mut self, max: usize) -> Option<i64> {
        let mut v = 0_i64;
        let mut n = 0;
        while n < max && self.peek().is_ascii_digit() {
            v = v.saturating_mul(10) + i64::from(self.peek() - b'0');
            self.at += 1;
            n += 1;
        }
        (n > 0).then_some(v)
    }

    fn ranged(&mut self, max: usize, lo: i64, hi: i64) -> Option<i64> {
        self.digits(max).filter(|v| (lo..=hi).contains(v))
    }

    fn word(&mut self, word: &[u8]) -> bool {
        let hit = !word.is_empty()
            && self
                .rest()
                .get(..word.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(word));
        if hit {
            self.at += word.len();
        }
        hit
    }

    /// Index of the full or abbreviated name at the cursor.
    fn name(&mut self, full: c_int, short: c_int, count: c_int) -> Option<c_int> {
        (0..count)
            .find(|&i| self.word(nl(full + i)))
            .or_else(|| (0..count).find(|&i| self.word(nl(short + i))))
    }
}

fn int(v: i64) -> c_int {
    c_int::try_from(v).unwrap_or(0)
}

fn parse(
    input: &mut Input<'_>,
    fmt: &[u8],
    tm: &mut Tm,
    seen: &mut Seen,
    depth: u32,
) -> Option<()> {
    let mut i = 0;
    while i < fmt.len() {
        let c = fmt[i];
        i += 1;
        if matches!(c, b' ' | b'\t'..=b'\r') {
            input.skip_space();
            continue;
        }
        if c != b'%' {
            input.eat(c).then_some(())?;
            continue;
        }
        while matches!(fmt.get(i), Some(b'E' | b'O')) {
            i += 1;
        }
        let spec = *fmt.get(i)?;
        i += 1;
        directive(input, spec, tm, seen, depth)?;
    }
    Some(())
}

fn directive(
    input: &mut Input<'_>,
    spec: u8,
    tm: &mut Tm,
    seen: &mut Seen,
    depth: u32,
) -> Option<()> {
    // `%Y %y %M %S` accept an empty field before white space or the end.
    if matches!(spec, b'Y' | b'y' | b'M' | b'S') && (input.rest().is_empty() || input.at_space()) {
        return Some(());
    }
    let layout: &[u8] = match spec {
        b'%' => return input.eat(b'%').then_some(()),
        b'a' | b'A' => {
            tm.wday = input.name(DAY_1, ABDAY_1, 7)?;
            seen.wday = true;
            return Some(());
        }
        b'b' | b'B' | b'h' => {
            tm.mon = input.name(MON_1, ABMON_1, 12)?;
            seen.mon = true;
            return Some(());
        }
        b'Y' => {
            let neg = input.eat(b'-');
            let v = input.digits(4)?;
            let v = if neg { -v } else { v };
            tm.year = int(v - 1900);
            seen.year = Some(v);
            return Some(());
        }
        b'y' => {
            seen.short_year = Some(input.ranged(2, 0, 99)?);
            return Some(());
        }
        b'C' => {
            seen.century = Some(input.ranged(2, 0, 99)?);
            return Some(());
        }
        b'm' => {
            tm.mon = int(input.ranged(2, 1, 12)? - 1);
            seen.mon = true;
            return Some(());
        }
        b'd' | b'e' => {
            input.eat(b' ');
            tm.mday = int(input.ranged(2, 0, 31)?);
            seen.mday = true;
            return Some(());
        }
        b'j' => {
            tm.yday = int(input.ranged(3, 1, 366)? - 1);
            seen.yday = true;
            return Some(());
        }
        b'H' | b'k' => {
            tm.hour = int(input.ranged(2, 0, 23)?);
            return Some(());
        }
        b'I' | b'l' => {
            tm.hour = int(input.ranged(2, 1, 12)?);
            return Some(());
        }
        b'M' => {
            tm.min = int(input.ranged(2, 0, 59)?);
            return Some(());
        }
        b'S' => {
            tm.sec = int(input.ranged(2, 0, 60)?);
            return Some(());
        }
        b'p' => {
            // `12` becomes midnight or stays noon; a 24-hour value is wrong.
            let pm = if input.word(nl(AM_STR)) {
                false
            } else {
                input.word(nl(PM_STR)).then_some(true)?
            };
            if tm.hour > 12 {
                return None;
            }
            if pm && tm.hour != 12 {
                tm.hour += 12;
            } else if !pm && tm.hour == 12 {
                tm.hour = 0;
            }
            return Some(());
        }
        b'u' => {
            tm.wday = int(input.ranged(1, 1, 7)? % 7);
            seen.wday = true;
            return Some(());
        }
        b'w' => {
            tm.wday = int(input.ranged(1, 0, 6)?);
            seen.wday = true;
            return Some(());
        }
        b'U' | b'W' => {
            let first = i64::from(spec == b'W');
            seen.week = Some((first, input.ranged(2, 0, 53)?));
            return Some(());
        }
        b'n' | b't' => return input.skip_space().then_some(()),
        b's' => {
            let neg = input.eat(b'-');
            let v = input.digits(19)?;
            let t = if neg { -v } else { v };
            *tm = time::local(&Local::lock(), t)?;
            return Some(());
        }
        b'z' => {
            let sign = if input.eat(b'+') {
                1
            } else {
                input.eat(b'-').then_some(-1)?
            };
            let from = input.at;
            let v = input.digits(4)?;
            if input.at - from != 4 {
                return None;
            }
            seen.offset = Some(sign * (v / 100 * 3600 + v % 100 * 60));
            return Some(());
        }
        b'Z' => {
            if input.word(b"GMT") {
                seen.offset = Some(0);
                return Some(());
            }
            let _zone = Local::lock();
            // SAFETY: `tzname` is written under the lock held here, and its
            // entries are C strings.
            let names = unsafe { zone::tzname.map(|p| cstr(p)) };
            let dst = (0..2).find(|&i| input.word(names[i]))?;
            tm.isdst = int(i64::try_from(dst).ok()?);
            return Some(());
        }
        b'D' => b"%m/%d/%y",
        b'F' => b"%Y-%m-%d",
        b'R' => b"%H:%M",
        b'T' => b"%H:%M:%S",
        b'c' => nl(D_T_FMT),
        b'r' => nl(T_FMT_AMPM),
        b'x' => nl(D_FMT),
        b'X' => nl(T_FMT),
        b'+' => date_fmt(),
        _ => return None,
    };
    if depth >= 4 {
        return None;
    }
    parse(input, layout, tm, seen, depth + 1)
}

/// Fills in what the parsed fields determine.
fn complete(tm: &mut Tm, seen: &Seen) {
    let year = match (seen.century, seen.short_year) {
        (Some(c), y) => Some(c * 100 + y.unwrap_or(0)),
        (None, Some(y)) => Some(y + if y < 69 { 2000 } else { 1900 }),
        (None, None) => seen.year,
    };
    let Some(year) = year else { return };
    tm.year = int(year - 1900);
    let jan1 = zone::days_from_civil(year, 1, 1);
    // A parsed month and day stay as written, even `29 February` of a common
    // year.
    if seen.mon && seen.mday {
        let days = zone::days_from_civil(year, i64::from(tm.mon) + 1, i64::from(tm.mday));
        tm.wday = int(zone::weekday(days));
        tm.yday = int(days - jan1);
        return;
    }
    let days = if seen.yday {
        jan1 + i64::from(tm.yday)
    } else if let Some((first, week)) = seen.week {
        let wday = if seen.wday { i64::from(tm.wday) } else { 0 };
        let start = (first - zone::weekday(jan1)).rem_euclid(7);
        jan1 + start + (week - 1) * 7 + (wday - first).rem_euclid(7)
    } else {
        return;
    };
    let (y, month, day) = zone::civil_from_days(days);
    tm.year = int(y - 1900);
    tm.mon = int(month - 1);
    tm.mday = int(day);
    tm.wday = int(zone::weekday(days));
    tm.yday = int(days - zone::days_from_civil(y, 1, 1));
}

/// C `strptime` → nlist `_strptime`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strptime(
    buf: *const c_char,
    fmt: *const c_char,
    tm: *mut Tm,
) -> *mut c_char {
    if buf.is_null() || fmt.is_null() || tm.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest pointers checked above.
    unsafe {
        let mut input = Input {
            s: cstr(buf),
            at: 0,
        };
        let mut out = tm.read();
        let mut seen = Seen::default();
        if parse(&mut input, cstr(fmt), &mut out, &mut seen, 0).is_none() {
            return core::ptr::null_mut();
        }
        complete(&mut out, &seen);
        if let Some(offset) = seen.offset {
            let t = time::timegm(&raw mut out).saturating_sub(offset);
            if let Some(local) = time::local(&Local::lock(), t) {
                out = local;
            }
        }
        tm.write(out);
        buf.add(input.at).cast_mut()
    }
}
