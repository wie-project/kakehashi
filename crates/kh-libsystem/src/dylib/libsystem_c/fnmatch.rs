//! `fnmatch`: shell patterns. Behaviour follows `tests/golden/match`.

// Indices stay inside slices that were measured from the guest strings.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use core::ffi::{c_char, c_int};

use super::locale::{iswctype, towlower, towupper, wctype};
use super::utf8::{self, MbState};

const NOMATCH: c_int = 1;
/// What Darwin returns for a pattern it cannot read.
const ERROR: c_int = 2;

const NOESCAPE: c_int = 0x01;
const PATHNAME: c_int = 0x02;
const PERIOD: c_int = 0x04;
const LEADING_DIR: c_int = 0x08;
const CASEFOLD: c_int = 0x10;

struct Text<'a> {
    bytes: &'a [u8],
    utf8: bool,
}

impl Text<'_> {
    /// Character at `i` and its length; `None` for a broken sequence.
    fn decode(&self, i: usize) -> Option<(i32, usize)> {
        let first = *self.bytes.get(i)?;
        if !self.utf8 || first < 0x80 {
            return Some((i32::from(first), 1));
        }
        let mut state = MbState::initial();
        match utf8::mbrtowc(&self.bytes[i..], &mut state) {
            (n, Some(wc)) => Some((wc, n)),
            _ => None,
        }
    }

    /// Same, taking a broken byte of the *string* as one character.
    fn decode_lossy(&self, i: usize) -> (i32, usize) {
        self.decode(i)
            .unwrap_or_else(|| (i32::from(self.bytes[i]), 1))
    }
}

fn fold(c: i32, flags: c_int) -> i32 {
    if flags & CASEFOLD == 0 {
        return c;
    }
    // SAFETY: plain table lookup.
    unsafe { towlower(c) }
}

/// `[:name:]` membership; an unknown name makes the pattern invalid.
fn in_class(name: &[u8], c: i32, flags: c_int) -> Result<bool, ()> {
    let mut z = [0_u8; 16];
    if name.len() >= z.len() {
        return Err(());
    }
    z[..name.len()].copy_from_slice(name);
    // SAFETY: NUL terminated local buffer; ctype lookups take any value.
    unsafe {
        let class = wctype(z.as_ptr().cast());
        if class == 0 {
            return Err(());
        }
        let hit = |c| iswctype(c, class) != 0;
        Ok(hit(c) || (flags & CASEFOLD != 0 && (hit(towlower(c)) || hit(towupper(c)))))
    }
}

/// Match `c` against the bracket expression that starts after the `[` at `i`.
/// Returns the result and the position after the closing `]`.
fn bracket(pat: &Text<'_>, mut i: usize, c: i32, flags: c_int) -> Result<(bool, usize), ()> {
    let p = pat.bytes;
    let negate = matches!(p.get(i), Some(b'!' | b'^'));
    i += usize::from(negate);
    let mut found = false;
    let mut first = true;
    loop {
        match p.get(i) {
            None => return Err(()),
            Some(b']') if !first => return Ok((found != negate, i + 1)),
            _ => {}
        }
        first = false;
        if p[i] == b'['
            && let Some(&kind @ (b':' | b'.' | b'=')) = p.get(i + 1)
            && let Some(len) = p[i + 2..].windows(2).position(|w| w == [kind, b']'])
        {
            let inner = &p[i + 2..i + 2 + len];
            i += len + 4;
            if kind == b':' {
                found |= in_class(inner, c, flags)?;
            } else {
                let name = Text {
                    bytes: inner,
                    utf8: pat.utf8,
                };
                match name.decode(0) {
                    Some((wc, n)) if n == inner.len() => found |= fold(wc, flags) == fold(c, flags),
                    _ => return Err(()),
                }
            }
            continue;
        }
        let one = |at: &mut usize| -> Result<i32, ()> {
            if p.get(*at) == Some(&b'\\') && flags & NOESCAPE == 0 {
                *at += 1;
            }
            let (wc, n) = pat.decode(*at).ok_or(())?;
            *at += n;
            Ok(wc)
        };
        let low = one(&mut i)?;
        if p.get(i) == Some(&b'-') && p.get(i + 1).is_some_and(|&b| b != b']') {
            i += 1;
            let high = one(&mut i)?;
            let within = |c: i32| low <= c && c <= high;
            // SAFETY: plain table lookups.
            found |= within(c)
                || (flags & CASEFOLD != 0 && unsafe { within(towlower(c)) || within(towupper(c)) });
        } else {
            found |= fold(low, flags) == fold(c, flags);
        }
    }
}

fn run(pat: &Text<'_>, text: &Text<'_>, flags: c_int) -> Result<bool, ()> {
    let (p, s) = (pat.bytes, text.bytes);
    let (mut pi, mut si) = (0, 0);
    // Where to resume after the latest `*`: pattern position and string start.
    let mut star: Option<(usize, usize)> = None;
    let pathname = flags & PATHNAME != 0;
    loop {
        let hidden = flags & PERIOD != 0
            && s.get(si) == Some(&b'.')
            && (si == 0 || (pathname && s[si - 1] == b'/'));
        let matched = match p.get(pi) {
            None => {
                if si == s.len() || (flags & LEADING_DIR != 0 && s[si] == b'/') {
                    return Ok(true);
                }
                false
            }
            Some(b'*') => {
                while p.get(pi) == Some(&b'*') {
                    pi += 1;
                }
                if hidden {
                    false
                } else if pi == p.len() {
                    if !pathname || flags & LEADING_DIR != 0 || !s[si..].contains(&b'/') {
                        return Ok(true);
                    }
                    false
                } else {
                    star = Some((pi, si));
                    continue;
                }
            }
            Some(&head) => {
                // A trailing backslash is an error even at the end of the string.
                if head == b'\\' && flags & NOESCAPE == 0 && pi + 1 == p.len() {
                    return Err(());
                }
                if si == s.len() {
                    return Ok(false);
                }
                let (c, clen) = text.decode_lossy(si);
                let wild = !(hidden || (pathname && c == i32::from(b'/')));
                let (ok, next) = match head {
                    b'?' => (wild, pi + 1),
                    b'[' => {
                        let (hit, end) = bracket(pat, pi + 1, c, flags)?;
                        (wild && hit, end)
                    }
                    _ => {
                        let at = pi + usize::from(head == b'\\' && flags & NOESCAPE == 0);
                        let (wc, n) = pat.decode(at).ok_or(())?;
                        (fold(wc, flags) == fold(c, flags), at + n)
                    }
                };
                if ok {
                    pi = next;
                    si += clen;
                }
                ok
            }
        };
        if matched {
            continue;
        }
        // Let the latest `*` take one more character.
        match star {
            Some((resume, from)) if from < s.len() && !(pathname && s[from] == b'/') => {
                let from = from + text.decode_lossy(from).1;
                star = Some((resume, from));
                pi = resume;
                si = from;
            }
            _ => return Ok(false),
        }
    }
}

/// C `fnmatch` → nlist `_fnmatch`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fnmatch(
    pattern: *const c_char,
    string: *const c_char,
    flags: c_int,
) -> c_int {
    if pattern.is_null() || string.is_null() {
        return NOMATCH;
    }
    let utf8 = super::locale_state::mb_cur_max() > 1;
    // SAFETY: guest C strings.
    let (pat, text) = unsafe {
        (
            Text {
                bytes: core::ffi::CStr::from_ptr(pattern).to_bytes(),
                utf8,
            },
            Text {
                bytes: core::ffi::CStr::from_ptr(string).to_bytes(),
                utf8,
            },
        )
    };
    match run(&pat, &text, flags) {
        Ok(true) => 0,
        Ok(false) => NOMATCH,
        Err(()) => ERROR,
    }
}
