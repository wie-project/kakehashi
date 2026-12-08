//! Path and mode helpers: `basename`, `dirname`, `mkpath_np`, `setmode`,
//! `getmode`, `getbsize`. Behaviour follows `tests/golden/paths`.

// Offsets are bounded by the measured string lengths and `PATH_MAX`.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::integer_division
)]

use core::ffi::{c_char, c_int, c_void};

use super::strftime::Fixed;
use crate::kh_core::{errno, heap};

const ENOENT: i32 = 2;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const ENAMETOOLONG: i32 = 63;
const PATH_MAX: usize = 1024;

// ── basename / dirname ───────────────────────────────────────────────────────

unsafe fn bytes<'a>(p: *const c_char) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    // SAFETY: guest C string.
    unsafe { core::ffi::CStr::from_ptr(p) }.to_bytes()
}

fn trim_slashes(path: &[u8]) -> &[u8] {
    let end = path.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    &path[..end]
}

/// Last component: `.` for nothing, `/` for only slashes.
fn base_part(path: &[u8]) -> &[u8] {
    if path.is_empty() {
        return b".";
    }
    let head = trim_slashes(path);
    if head.is_empty() {
        return b"/";
    }
    let start = head.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    &head[start..]
}

/// Everything before the last component.
fn dir_part(path: &[u8]) -> &[u8] {
    if path.is_empty() {
        return b".";
    }
    let head = trim_slashes(path);
    if head.is_empty() {
        return b"/";
    }
    let Some(slash) = head.iter().rposition(|&b| b == b'/') else {
        return b".";
    };
    match trim_slashes(&head[..slash]) {
        [] => b"/",
        dir => dir,
    }
}

/// Copy `part` into a `PATH_MAX` buffer; `ENAMETOOLONG` when it does not fit.
unsafe fn put(part: &[u8], out: *mut c_char) -> *mut c_char {
    if part.len() >= PATH_MAX {
        errno::set_errno(ENAMETOOLONG);
        return core::ptr::null_mut();
    }
    // SAFETY: `out` holds `PATH_MAX` bytes; `part` may lie inside it.
    unsafe {
        core::ptr::copy(part.as_ptr(), out.cast::<u8>(), part.len());
        out.add(part.len()).write(0);
    }
    out
}

static mut BASENAME_BUF: [c_char; PATH_MAX] = [0; PATH_MAX];
static mut DIRNAME_BUF: [c_char; PATH_MAX] = [0; PATH_MAX];

/// C `basename` → nlist `_basename`; the argument is not modified.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn basename(path: *const c_char) -> *mut c_char {
    unsafe { put(base_part(bytes(path)), (&raw mut BASENAME_BUF).cast()) }
}

/// C `dirname` → nlist `_dirname`; the argument is not modified.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dirname(path: *const c_char) -> *mut c_char {
    unsafe { put(dir_part(bytes(path)), (&raw mut DIRNAME_BUF).cast()) }
}

/// Darwin `basename_r` → nlist `_basename_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn basename_r(path: *const c_char, out: *mut c_char) -> *mut c_char {
    if out.is_null() {
        return out;
    }
    unsafe { put(base_part(bytes(path)), out) }
}

/// Darwin `dirname_r` → nlist `_dirname_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dirname_r(path: *const c_char, out: *mut c_char) -> *mut c_char {
    if out.is_null() {
        return out;
    }
    unsafe { put(dir_part(bytes(path)), out) }
}

// ── mkpath_np ────────────────────────────────────────────────────────────────

fn umask_now() -> u16 {
    // SAFETY: reads the mask by setting it twice.
    unsafe {
        let old = super::posix::umask(0);
        super::posix::umask(old);
        u16::try_from(old).unwrap_or(0)
    }
}

unsafe fn is_dir(path: *const c_char) -> bool {
    // Darwin `struct stat` is 144 bytes with `st_mode` at offset 4.
    let mut st = [0_u64; 18];
    let ok = unsafe { super::posix::stat(path, st.as_mut_ptr().cast()) } == 0;
    ok && (st[0] >> 32) & 0o170_000 == 0o040_000
}

/// Darwin `mkpath_np` → nlist `_mkpath_np`: returns 0 or an error number.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn mkpath_np(path: *const c_char, mode: u16) -> c_int {
    let path = unsafe { bytes(path) };
    if path.is_empty() {
        return ENOENT;
    }
    if path.len() >= PATH_MAX {
        return ENAMETOOLONG;
    }
    let mut buf = [0_u8; PATH_MAX];
    buf[..path.len()].copy_from_slice(path);
    let end = trim_slashes(path).len().max(1);
    // Missing parents get the default mode, always writable and searchable.
    let mask = umask_now();
    let parent_mode = c_int::from((0o777 & !mask) | 0o300);
    for i in 1..=end {
        let last = i == end;
        if !last && (path[i] != b'/' || path[i - 1] == b'/') {
            continue;
        }
        let saved = buf[i];
        buf[i] = 0;
        let part = buf.as_ptr().cast::<c_char>();
        let want = if last { c_int::from(mode) } else { parent_mode };
        // SAFETY: NUL terminated prefix of `buf`.
        let made = unsafe { super::posix::mkdir(part, want) } == 0;
        let failed = if made {
            if !last && mask & 0o300 != 0 {
                let _ = unsafe { super::posix::chmod(part, parent_mode) };
            }
            0
        } else {
            match errno::get_errno() {
                EEXIST if unsafe { is_dir(part) } => {
                    if last {
                        EEXIST
                    } else {
                        0
                    }
                }
                EEXIST => ENOTDIR,
                e => e,
            }
        };
        buf[i] = saved;
        if failed != 0 {
            return failed;
        }
    }
    0
}

// ── setmode / getmode ────────────────────────────────────────────────────────

const WHO_U: u8 = 1;
const WHO_G: u8 = 2;
const WHO_O: u8 = 4;
const WHO_ALL: u8 = WHO_U | WHO_G | WHO_O;

/// One `op` of a symbolic mode, or an absolute value (`op == 0`).
#[repr(C)]
#[derive(Clone, Copy)]
struct Step {
    op: u8,
    who: u8,
    /// `r w x` bits as 4, 2, 1; plus 8 for `X`, 16 for `s`, 32 for `t`.
    perms: u8,
    /// Class to copy from (`u g o` as a shift of 6, 3, 0), or `NO_COPY`.
    copy: u8,
    /// Absolute mode, or the umask at `setmode` time.
    value: u16,
}

const NO_COPY: u8 = 0xff;

/// Layout of the block `setmode` returns: a count, then the steps.
#[repr(C)]
struct Header {
    count: usize,
}

struct Builder {
    block: *mut Header,
    count: usize,
}

impl Builder {
    unsafe fn push(&mut self, step: Step) {
        // SAFETY: the block holds one step per input byte.
        unsafe {
            self.block.add(1).cast::<Step>().add(self.count).write(step);
        }
        self.count += 1;
    }
}

fn parse_octal(text: &[u8]) -> Option<u16> {
    let mut value = 0_u16;
    for &b in text {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        value = value.checked_mul(8)?.checked_add(u16::from(b - b'0'))?;
        if value > 0o7777 {
            return None;
        }
    }
    Some(value)
}

unsafe fn parse_symbolic(text: &[u8], mask: u16, out: &mut Builder) -> Option<()> {
    let mut i = 0;
    loop {
        let mut who = 0;
        while let Some(&b) = text.get(i) {
            who |= match b {
                b'u' => WHO_U,
                b'g' => WHO_G,
                b'o' => WHO_O,
                b'a' => WHO_ALL,
                _ => break,
            };
            i += 1;
        }
        if !matches!(text.get(i), Some(b'+' | b'-' | b'=')) {
            return None;
        }
        while let Some(&op @ (b'+' | b'-' | b'=')) = text.get(i) {
            i += 1;
            let mut step = Step {
                op,
                who,
                perms: 0,
                copy: NO_COPY,
                value: mask,
            };
            if let Some(&b @ (b'u' | b'g' | b'o')) = text.get(i) {
                step.copy = match b {
                    b'u' => 6,
                    b'g' => 3,
                    _ => 0,
                };
                i += 1;
            } else {
                while let Some(&b) = text.get(i) {
                    step.perms |= match b {
                        b'r' => 4,
                        b'w' => 2,
                        b'x' => 1,
                        b'X' => 8,
                        b's' => 16,
                        b't' => 32,
                        _ => break,
                    };
                    i += 1;
                }
            }
            unsafe { out.push(step) };
        }
        match text.get(i) {
            None => return Some(()),
            Some(b',') => i += 1,
            Some(_) => return None,
        }
    }
}

/// C `setmode` → nlist `_setmode`: a `malloc`ed program for [`getmode`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setmode(text: *const c_char) -> *mut c_void {
    let text = unsafe { bytes(text) };
    if text.is_empty() {
        return core::ptr::null_mut();
    }
    let size = size_of::<Header>() + (text.len() + 1) * size_of::<Step>();
    // SAFETY: fresh allocation large enough for one step per input byte.
    unsafe {
        let block = heap::malloc(size).cast::<Header>();
        if block.is_null() {
            return core::ptr::null_mut();
        }
        let mut out = Builder { block, count: 0 };
        let parsed = if text[0].is_ascii_digit() {
            parse_octal(text).map(|value| {
                out.push(Step {
                    op: 0,
                    who: 0,
                    perms: 0,
                    copy: NO_COPY,
                    value,
                });
            })
        } else {
            parse_symbolic(text, umask_now(), &mut out)
        };
        if parsed.is_none() {
            heap::free(block.cast());
            return core::ptr::null_mut();
        }
        block.write(Header { count: out.count });
        block.cast()
    }
}

/// Apply one step to `mode`; `X` looks at the mode before any step.
fn apply(step: Step, mode: u16, original: u16) -> u16 {
    if step.op == 0 {
        return (mode & !0o7777) | step.value;
    }
    let named = step.who != 0;
    let who = if named { step.who } else { WHO_ALL };
    let mut classes = 0_u16;
    let mut ids = 0_u16;
    for (bit, rwx, id) in [
        (WHO_U, 0o700, 0o4000),
        (WHO_G, 0o070, 0o2000),
        (WHO_O, 0o007, 0),
    ] {
        if who & bit != 0 {
            classes |= rwx;
            ids |= id;
        }
    }
    // Without a class letter the umask keeps its bits out.
    let allowed = if named {
        classes
    } else {
        classes & !step.value
    };
    let mut value = if step.copy == NO_COPY {
        let mut rwx = u16::from(step.perms & 7);
        if step.perms & 8 != 0 && (original & 0o170_000 == 0o040_000 || original & 0o111 != 0) {
            rwx |= 1;
        }
        let mut v = (rwx * 0o111) & allowed;
        if step.perms & 16 != 0 {
            v |= ids;
        }
        if step.perms & 32 != 0 && who == WHO_ALL {
            v |= 0o1000;
        }
        v
    } else {
        (((mode >> step.copy) & 7) * 0o111) & allowed
    };
    match step.op {
        b'+' => mode | value,
        b'-' => mode & !value,
        _ => {
            let mut clear = classes;
            if !named {
                clear = 0o7777;
            } else if step.copy == NO_COPY {
                clear |= ids;
                if who == WHO_ALL {
                    clear |= 0o1000;
                }
            }
            value |= mode & !clear;
            value
        }
    }
}

/// C `getmode` → nlist `_getmode`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getmode(set: *const c_void, mode: u16) -> u16 {
    if set.is_null() {
        return mode;
    }
    // SAFETY: block written by `setmode`.
    unsafe {
        let header = set.cast::<Header>();
        let count = header.read().count;
        let steps = header.add(1).cast::<Step>();
        (0..count).fold(mode, |m, i| apply(steps.add(i).read(), m, mode))
    }
}

// ── getbsize ─────────────────────────────────────────────────────────────────

const GIGA: i64 = 1 << 30;

static mut BSIZE_HEADER: [u8; 32] = [0; 32];

fn complain(parts: &[&[u8]]) {
    let mut line = Fixed::<192>::new();
    // SAFETY: `getprogname` returns a static C string.
    line.text(unsafe { bytes(crate::kh_core::process::getprogname()) });
    line.text(b": ");
    for part in parts {
        line.text(part);
    }
    line.text(b"\n");
    // SAFETY: `len` bytes of `buf` are initialized.
    let _ = unsafe { crate::write(2, line.buf.as_ptr().cast(), line.len) };
}

/// `BLOCKSIZE` as a number and a `K`/`M`/`G` factor.
fn parse_blocksize(text: &[u8]) -> Option<(i64, i64, &'static [u8])> {
    let mut i = text
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(text.len());
    let negative = text.get(i) == Some(&b'-');
    i += usize::from(matches!(text.get(i), Some(b'-' | b'+')));
    let mut number = 0_i64;
    while let Some(d) = text.get(i).filter(|b| b.is_ascii_digit()) {
        number = number
            .saturating_mul(10)
            .saturating_add(i64::from(d - b'0'));
        i += 1;
    }
    if negative {
        number = -number;
    }
    let (factor, letter): (i64, &[u8]) = match text.get(i..)? {
        [] => (1, b""),
        [b'k' | b'K'] => (1 << 10, b"K"),
        [b'm' | b'M'] => (1 << 20, b"M"),
        [b'g' | b'G'] => (GIGA, b"G"),
        _ => return None,
    };
    if factor > 1 && number == 0 {
        number = 1;
    }
    Some((number, factor, letter))
}

/// C `getbsize` → nlist `_getbsize`: the `-blocks` heading `df` and `ls` print.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getbsize(
    header_len: *mut c_int,
    block_size: *mut i64,
) -> *mut c_char {
    // SAFETY: NUL terminated name; the result is a guest C string or NULL.
    let env = unsafe { bytes(super::posix::getenv(c"BLOCKSIZE".as_ptr())) };
    let (mut number, mut factor, mut letter) = (512_i64, 1_i64, &b""[..]);
    if !env.is_empty() {
        if let Some(parsed) = parse_blocksize(env) {
            (number, factor, letter) = parsed;
            if number > GIGA / factor {
                complain(&[b"maximum blocksize is 1G"]);
                number = GIGA / factor;
            }
        } else {
            complain(&[env, b": unknown blocksize"]);
        }
        if number.saturating_mul(factor) < 512 {
            complain(&[b"minimum blocksize is 512"]);
            (number, factor, letter) = (512, 1, b"");
        }
    }
    let mut out = Fixed::<32>::new();
    out.number(number, 0, b'0');
    out.text(letter);
    out.text(b"-blocks");
    // SAFETY: caller pointers; the static buffer keeps `Fixed`'s trailing NUL.
    unsafe {
        let buf = &raw mut BSIZE_HEADER;
        buf.write(out.buf);
        if !header_len.is_null() {
            header_len.write(c_int::try_from(out.len).unwrap_or(0));
        }
        if !block_size.is_null() {
            block_size.write(number.saturating_mul(factor));
        }
        buf.cast()
    }
}
