//! `glob` / `globfree`. Layout is the public `glob.h`; behaviour follows
//! `tests/golden/glob`.

// Indices stay inside slices of the pattern being walked.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing
)]

use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};

use super::posix;
use crate::kh_core::{errno, heap, sys};

const APPEND: c_int = 0x0001;
const DOOFFS: c_int = 0x0002;
const ERR: c_int = 0x0004;
const MARK: c_int = 0x0008;
const NOCHECK: c_int = 0x0010;
const NOSORT: c_int = 0x0020;
const ALTDIRFUNC: c_int = 0x0040;
const BRACE: c_int = 0x0080;
const MAGCHAR: c_int = 0x0100;
const NOMAGIC: c_int = 0x0200;
const TILDE: c_int = 0x0800;
const NOESCAPE: c_int = 0x2000;

const NOSPACE: c_int = -1;
const ABORTED: c_int = -2;
const NOMATCH: c_int = -3;
const NOSYS: c_int = -4;

const ENOENT: i32 = 2;
const ENOTDIR: i32 = 20;
const FNM_NOESCAPE: c_int = 0x01;
const FNM_PERIOD: c_int = 0x04;
const DIRENT_NAME: usize = 21;
/// Bound on brace alternatives, which multiply.
const EXPANSIONS_MAX: usize = 4096;

#[repr(C)]
pub(crate) struct GlobT {
    pathc: usize,
    matchc: c_int,
    offs: usize,
    flags: c_int,
    pathv: *mut *mut c_char,
    errfunc: usize,
    /// `GLOB_ALTDIRFUNC` callbacks: closedir, readdir, opendir, lstat, stat.
    alternates: [usize; 5],
}

const _: () = assert!(core::mem::offset_of!(GlobT, pathv) == 32);
const _: () = assert!(size_of::<GlobT>() == 88);

type BlockErr = unsafe extern "C" fn(*const c_void, *const c_char, c_int) -> c_int;
type ErrFunc = unsafe extern "C" fn(*const c_char, c_int) -> c_int;

/// Position of the `}` closing the `{` at `open`, with the top level commas.
fn brace_end(pattern: &[u8], open: usize, escapes: bool) -> Option<(usize, Vec<usize>)> {
    let (mut depth, mut commas, mut i) = (0_usize, Vec::new(), open);
    while i < pattern.len() {
        match pattern[i] {
            b'\\' if escapes => i += 1,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((i, commas));
                }
            }
            b',' if depth == 1 => commas.push(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// `a{b,c}d` to `abd` and `acd`; unmatched braces and `{}` stay literal.
fn expand_braces(pattern: Vec<u8>, escapes: bool, out: &mut Vec<Vec<u8>>) -> bool {
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' if escapes => i += 1,
            b'{' if pattern.get(i + 1) == Some(&b'}') => i += 1,
            b'{' => {
                if let Some((end, commas)) = brace_end(&pattern, i, escapes) {
                    let mut from = i + 1;
                    for to in commas.into_iter().chain([end]) {
                        let mut one = pattern[..i].to_vec();
                        one.extend_from_slice(&pattern[from..to]);
                        one.extend_from_slice(&pattern[end + 1..]);
                        if !expand_braces(one, escapes, out) {
                            return false;
                        }
                        from = to + 1;
                    }
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.push(pattern);
    out.len() <= EXPANSIONS_MAX
}

/// Replace a leading `~` or `~user` with the home directory.
fn expand_tilde(pattern: Vec<u8>) -> Vec<u8> {
    if pattern.first() != Some(&b'~') {
        return pattern;
    }
    let end = pattern
        .iter()
        .position(|&b| b == b'/')
        .unwrap_or(pattern.len());
    // SAFETY: NUL terminated names; `pw_dir` is the seventh word of `passwd`.
    let home = unsafe {
        let from_user = |entry: *const *const c_char| {
            if entry.is_null() {
                core::ptr::null()
            } else {
                entry.add(6).read()
            }
        };
        if end == 1 {
            let env = posix::getenv(c"HOME".as_ptr()).cast_const();
            if env.is_null() {
                from_user(super::ident::getpwuid(posix::getuid()).cast_const().cast())
            } else {
                env
            }
        } else {
            let mut name = pattern[1..end].to_vec();
            name.push(0);
            from_user(
                super::ident::getpwnam(name.as_ptr().cast())
                    .cast_const()
                    .cast(),
            )
        }
    };
    if home.is_null() {
        return pattern;
    }
    // SAFETY: guest C string.
    let mut out = unsafe { core::ffi::CStr::from_ptr(home) }
        .to_bytes()
        .to_vec();
    out.extend_from_slice(&pattern[end..]);
    out
}

fn has_magic(segment: &[u8], escapes: bool) -> bool {
    let mut i = 0;
    while i < segment.len() {
        match segment[i] {
            b'\\' if escapes => i += 1,
            b'*' | b'?' => return true,
            b'[' if segment
                .get(i + 2..)
                .is_some_and(|rest| rest.contains(&b']')) =>
            {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn terminated(path: &[u8]) -> Vec<u8> {
    let mut z = Vec::with_capacity(path.len() + 1);
    z.extend_from_slice(path);
    z.push(0);
    z
}

/// `st_mode` of a path, following a final link or not.
fn mode_of(path: &[u8], follow: bool) -> Option<u16> {
    let z = terminated(path);
    // Darwin `struct stat` is 144 bytes with `st_mode` at offset 4.
    let mut st = [0_u64; 18];
    // SAFETY: NUL terminated path and a large enough buffer.
    unsafe {
        let out = st.as_mut_ptr().cast::<c_void>();
        let rc = if follow {
            posix::stat(z.as_ptr().cast(), out)
        } else {
            posix::lstat(z.as_ptr().cast(), out)
        };
        (rc == 0).then(|| st.as_ptr().cast::<u16>().add(2).read())
    }
}

type CloseDir = unsafe extern "C" fn(*mut c_void);
type ReadDir = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type OpenDir = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type StatFn = unsafe extern "C" fn(*const c_char, *mut c_void) -> c_int;

/// The caller's directory functions (`GLOB_ALTDIRFUNC`).
#[derive(Clone, Copy)]
struct Alt {
    closedir: CloseDir,
    readdir: ReadDir,
    opendir: OpenDir,
    lstat: StatFn,
    stat: StatFn,
}

struct Walk {
    flags: c_int,
    errfunc: usize,
    /// `errfunc` is a block (`glob_b`), not a function.
    block: bool,
    found: Vec<Vec<u8>>,
    alt: Option<Alt>,
}

impl Walk {
    /// `st_mode` of `path`, through the caller's function when there is one.
    fn mode(&self, path: &[u8], follow: bool) -> Option<u16> {
        let Some(alt) = self.alt else {
            return mode_of(path, follow);
        };
        let z = terminated(path);
        let mut st = [0_u64; 18];
        // SAFETY: NUL terminated path, a buffer larger than `struct stat`.
        unsafe {
            let out = st.as_mut_ptr().cast::<c_void>();
            let rc = if follow {
                (alt.stat)(z.as_ptr().cast(), out)
            } else {
                (alt.lstat)(z.as_ptr().cast(), out)
            };
            (rc == 0).then(|| st.as_ptr().cast::<u16>().add(2).read())
        }
    }

    /// A match, if it exists: with `GLOB_MARK` a directory gets a slash.
    fn accept(&self, mut path: Vec<u8>) -> Option<Vec<u8>> {
        let mode = self.mode(&path, false)?;
        if self.flags & MARK != 0 && !path.ends_with(b"/") {
            let dir = mode & 0o170_000 == 0o040_000
                || (mode & 0o170_000 == 0o120_000
                    && self
                        .mode(&path, true)
                        .is_some_and(|m| m & 0o170_000 == 0o040_000));
            if dir {
                path.push(b'/');
            }
        }
        Some(path)
    }

    /// A directory that cannot be read; `false` aborts the search.
    fn report(&self, path: &[u8]) -> bool {
        let error = errno::get_errno();
        if error == ENOENT || error == ENOTDIR {
            return true;
        }
        let mut stop = self.flags & ERR != 0;
        if self.errfunc != 0 {
            let z = terminated(path);
            // SAFETY: guest callback, signed on arm64e; a block's function sits
            // after its isa, flags and reserved words and takes the block first.
            unsafe {
                if self.block {
                    let invoke = self
                        .errfunc
                        .checked_add(16)
                        .map(|p| (p as *const usize).read());
                    if let Some(f) = invoke {
                        let call: BlockErr =
                            core::mem::transmute::<usize, BlockErr>(sys::strip_ptrauth_ia(f));
                        stop |= call(self.errfunc as *const c_void, z.as_ptr().cast(), error) != 0;
                    }
                } else {
                    let call: ErrFunc = core::mem::transmute(sys::strip_ptrauth_ia(self.errfunc));
                    stop |= call(z.as_ptr().cast(), error) != 0;
                }
            }
        }
        !stop
    }

    /// Match what follows `prefix`; `false` aborts the search.
    fn search(&mut self, mut prefix: Vec<u8>, mut rest: &[u8]) -> bool {
        let escapes = self.flags & NOESCAPE == 0;
        loop {
            let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
            let after = end
                + rest[end..]
                    .iter()
                    .position(|&b| b != b'/')
                    .unwrap_or(rest.len() - end);
            let (segment, slashes) = (&rest[..end], &rest[end..after]);
            if has_magic(segment, escapes) {
                return self.search_directory(&prefix, segment, slashes, &rest[after..]);
            }
            let mut i = 0;
            while i < segment.len() {
                if segment[i] == b'\\' && escapes && i + 1 < segment.len() {
                    i += 1;
                }
                prefix.push(segment[i]);
                i += 1;
            }
            prefix.extend_from_slice(slashes);
            rest = &rest[after..];
            if rest.is_empty() {
                if !prefix.is_empty()
                    && let Some(path) = self.accept(prefix)
                {
                    self.found.push(path);
                }
                return true;
            }
        }
    }

    fn search_directory(
        &mut self,
        prefix: &[u8],
        segment: &[u8],
        slashes: &[u8],
        rest: &[u8],
    ) -> bool {
        let open = terminated(if prefix.is_empty() { b"." } else { prefix });
        let pattern = terminated(segment);
        let noescape = if self.flags & NOESCAPE == 0 {
            0
        } else {
            FNM_NOESCAPE
        };
        // SAFETY: NUL terminated strings; records come from the directory reader.
        unsafe {
            let dir = match self.alt {
                Some(alt) => (alt.opendir)(open.as_ptr().cast()),
                None => posix::opendir(open.as_ptr().cast()),
            };
            if dir.is_null() {
                return self.report(prefix);
            }
            let mut go_on = true;
            loop {
                let record = match self.alt {
                    Some(alt) => (alt.readdir)(dir),
                    None => posix::readdir(dir),
                }
                .cast::<u8>();
                if record.is_null() {
                    break;
                }
                let name = record.add(DIRENT_NAME).cast::<c_char>();
                if super::fnmatch::fnmatch(pattern.as_ptr().cast(), name, FNM_PERIOD | noescape)
                    != 0
                {
                    continue;
                }
                let mut path = prefix.to_vec();
                path.extend_from_slice(core::ffi::CStr::from_ptr(name).to_bytes());
                path.extend_from_slice(slashes);
                if rest.is_empty() {
                    // Only what exists is a match; a trailing slash asks for directories.
                    if let Some(path) = self.accept(path) {
                        self.found.push(path);
                    }
                } else if !self.search(path, rest) {
                    go_on = false;
                    break;
                }
            }
            match self.alt {
                Some(alt) => (alt.closedir)(dir),
                None => {
                    let _ = posix::closedir(dir);
                }
            }
            go_on
        }
    }
}

/// Add `paths` to the vector behind `offs` slots and `pathc` entries.
unsafe fn append(g: &mut GlobT, paths: &[Vec<u8>]) -> bool {
    let kept = g.offs + g.pathc;
    let slots = kept + paths.len() + 1;
    // SAFETY: `pathv` holds `kept + 1` slots from an earlier call, or is NULL.
    unsafe {
        let fresh = g.pathv.is_null();
        let grown =
            heap::realloc(g.pathv.cast(), slots * size_of::<*mut c_char>()).cast::<*mut c_char>();
        if grown.is_null() {
            return false;
        }
        g.pathv = grown;
        if fresh {
            core::ptr::write_bytes(grown, 0, g.offs);
        }
        for path in paths {
            let copy = heap::malloc(path.len() + 1).cast::<u8>();
            if copy.is_null() {
                break;
            }
            core::ptr::copy_nonoverlapping(path.as_ptr(), copy, path.len());
            copy.add(path.len()).write(0);
            grown.add(g.offs + g.pathc).write(copy.cast());
            g.pathc += 1;
        }
        grown.add(g.offs + g.pathc).write(core::ptr::null_mut());
    }
    true
}

/// C `glob` → nlist `_glob`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn glob(
    pattern: *const c_char,
    flags: c_int,
    errfunc: usize,
    g: *mut GlobT,
) -> c_int {
    unsafe { glob_with(pattern, flags, errfunc, false, g) }
}

/// C `glob_b` → nlist `_glob_b`: `glob` with a block for errors.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn glob_b(
    pattern: *const c_char,
    flags: c_int,
    errblock: usize,
    g: *mut GlobT,
) -> c_int {
    unsafe { glob_with(pattern, flags, errblock, true, g) }
}

unsafe fn glob_with(
    pattern: *const c_char,
    flags: c_int,
    errfunc: usize,
    block: bool,
    g: *mut GlobT,
) -> c_int {
    // SAFETY: guest `glob_t`.
    let Some(g) = (unsafe { g.as_mut() }) else {
        return NOSPACE;
    };
    if pattern.is_null() {
        return NOSYS;
    }
    // SAFETY: the five fields hold function pointers the caller set (signed on arm64e).
    let alt = (flags & ALTDIRFUNC != 0).then(|| unsafe {
        let f = |i: usize| sys::strip_ptrauth_ia(g.alternates[i]);
        Alt {
            closedir: core::mem::transmute::<usize, CloseDir>(f(0)),
            readdir: core::mem::transmute::<usize, ReadDir>(f(1)),
            opendir: core::mem::transmute::<usize, OpenDir>(f(2)),
            lstat: core::mem::transmute::<usize, StatFn>(f(3)),
            stat: core::mem::transmute::<usize, StatFn>(f(4)),
        }
    });
    if flags & APPEND == 0 {
        g.pathc = 0;
        g.pathv = core::ptr::null_mut();
        if flags & DOOFFS == 0 {
            g.offs = 0;
        }
    }
    g.matchc = 0;
    g.errfunc = errfunc;
    // SAFETY: guest C string.
    let pattern = unsafe { core::ffi::CStr::from_ptr(pattern) }.to_bytes();
    let escapes = flags & NOESCAPE == 0;
    let mut expanded = Vec::new();
    if flags & BRACE == 0 {
        expanded.push(pattern.to_vec());
    } else if !expand_braces(pattern.to_vec(), escapes, &mut expanded) {
        return NOSPACE;
    }
    let mut walk = Walk {
        flags,
        errfunc,
        block,
        found: Vec::new(),
        alt,
    };
    let mut magic = false;
    for one in expanded {
        let one = if flags & TILDE == 0 {
            one
        } else {
            expand_tilde(one)
        };
        magic |= has_magic(&one, escapes);
        if !one.is_empty() && !walk.search(Vec::new(), &one) {
            g.flags = flags | if magic { MAGCHAR } else { 0 };
            return ABORTED;
        }
    }
    g.flags = flags | if magic { MAGCHAR } else { 0 };
    let mut found = walk.found;
    if found.is_empty() {
        if flags & NOCHECK != 0 || (flags & NOMAGIC != 0 && !magic) {
            // The pattern itself, as written.
            let stored = unsafe { append(g, &[pattern.to_vec()]) };
            return if stored { 0 } else { NOSPACE };
        }
        return NOMATCH;
    }
    if flags & NOSORT == 0 {
        found.sort_unstable();
    }
    g.matchc = c_int::try_from(found.len()).unwrap_or(c_int::MAX);
    if unsafe { append(g, &found) } {
        0
    } else {
        NOSPACE
    }
}

/// C `globfree` → nlist `_globfree`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn globfree(g: *mut GlobT) {
    // SAFETY: `pathv` and its entries were allocated by `glob`.
    unsafe {
        let Some(g) = g.as_mut() else {
            return;
        };
        if g.pathv.is_null() {
            return;
        }
        for i in g.offs..g.offs + g.pathc {
            heap::free(g.pathv.add(i).read().cast());
        }
        heap::free(g.pathv.cast());
        g.pathv = core::ptr::null_mut();
        g.pathc = 0;
    }
}
