//! `copyfile(3)` for `cp`, `mv` and installers. Behaviour follows
//! `tests/golden/copyfile`. Extended attributes are copied (the destination ends
//! up with exactly the source's); the host side has no ACLs, so that flag copies
//! nothing.

// Offsets into Darwin `struct stat` and path buffers.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::integer_division
)]

use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};

use super::{fts, posix};
use crate::kh_core::{errno, heap, sys};

const ACL: u32 = 1 << 0;
const STAT: u32 = 1 << 1;
const XATTR: u32 = 1 << 2;
const DATA: u32 = 1 << 3;
const RECURSIVE: u32 = 1 << 15;
const CHECK: u32 = 1 << 16;
const EXCL: u32 = 1 << 17;
const NOFOLLOW_SRC: u32 = 1 << 18;
const NOFOLLOW_DST: u32 = 1 << 19;
const MOVE: u32 = 1 << 20;
const UNLINK: u32 = 1 << 21;

const RECURSE_FILE: c_int = 1;
const RECURSE_DIR: c_int = 2;
const RECURSE_DIR_CLEANUP: c_int = 3;
const COPY_DATA: c_int = 4;
const START: c_int = 1;
const FINISH: c_int = 2;
const PROGRESS: c_int = 4;
const CONTINUE: c_int = 0;
const SKIP: c_int = 1;
const QUIT: c_int = 2;

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EBADF: i32 = 9;
const ENOMEM: i32 = 12;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;

const O_RDONLY: c_int = 0;
const O_WRONLY: c_int = 1;
const O_CREAT: c_int = 0x200;
const O_EXCL: c_int = 0x800;
const F_GETFL: c_int = 3;

const S_IFMT: u16 = 0o170_000;
const S_IFDIR: u16 = 0o040_000;
const S_IFREG: u16 = 0o100_000;
const S_IFLNK: u16 = 0o120_000;

const CHUNK: usize = 64 * 1024;
const PATH_MAX: usize = 1024;

type Callback =
    unsafe extern "C" fn(c_int, c_int, *mut State, *const c_char, *const c_char, usize) -> c_int;

/// `copyfile_state_t`.
pub(crate) struct State {
    src_fd: c_int,
    dst_fd: c_int,
    /// The descriptors above were opened here.
    owned: bool,
    src_name: *mut c_char,
    dst_name: *mut c_char,
    copied: i64,
    callback: usize,
    context: usize,
}

impl State {
    const NEW: Self = Self {
        src_fd: -2,
        dst_fd: -2,
        owned: false,
        src_name: core::ptr::null_mut(),
        dst_name: core::ptr::null_mut(),
        copied: 0,
        callback: 0,
        context: 0,
    };

    fn close(&mut self) {
        if self.owned {
            for fd in [self.src_fd, self.dst_fd] {
                if fd >= 0 {
                    // SAFETY: descriptor opened by this state.
                    let _ = unsafe { posix::close(fd) };
                }
            }
        }
        (self.src_fd, self.dst_fd, self.owned) = (-2, -2, false);
    }

    fn release(&mut self) {
        self.close();
        // SAFETY: names are owned copies or NULL.
        unsafe {
            heap::free(self.src_name.cast());
            heap::free(self.dst_name.cast());
        }
        (self.src_name, self.dst_name) = (core::ptr::null_mut(), core::ptr::null_mut());
    }

    fn notify(
        &mut self,
        what: c_int,
        stage: c_int,
        src: *const c_char,
        dst: *const c_char,
    ) -> c_int {
        if self.callback == 0 {
            return CONTINUE;
        }
        // SAFETY: guest callback, signed on arm64e.
        unsafe {
            let call: Callback = core::mem::transmute(sys::strip_ptrauth_ia(self.callback));
            call(what, stage, self, src, dst, self.context)
        }
    }
}

/// Why a copy stopped: an error number, or 0 when the callback quit.
type Failure = i32;

fn failed() -> Failure {
    errno::get_errno()
}

fn check(rc: c_int) -> Result<(), Failure> {
    if rc < 0 { Err(failed()) } else { Ok(()) }
}

/// Darwin `struct stat`.
#[derive(Clone, Copy)]
struct Stat([u64; 18]);

impl Stat {
    fn dev(&self) -> u64 {
        self.0[0] & 0xffff_ffff
    }
    fn mode(&self) -> u16 {
        ((self.0[0] >> 32) & 0xffff) as u16
    }
    fn kind(&self) -> u16 {
        self.mode() & S_IFMT
    }
    fn ino(&self) -> u64 {
        self.0[1]
    }
    fn permissions(&self) -> c_int {
        c_int::from(self.mode() & 0o7777)
    }
    /// `struct timeval` pair for the access and modification times.
    fn times(&self) -> [u64; 4] {
        [self.0[4], self.0[5] / 1000, self.0[6], self.0[7] / 1000]
    }
}

unsafe fn stat_path(path: *const c_char, follow: bool) -> Result<Stat, Failure> {
    let mut st = Stat([0; 18]);
    let out = st.0.as_mut_ptr().cast::<c_void>();
    // SAFETY: NUL terminated path and a 144 byte buffer.
    check(unsafe {
        if follow {
            posix::stat(path, out)
        } else {
            posix::lstat(path, out)
        }
    })?;
    Ok(st)
}

fn stat_fd(fd: c_int) -> Result<Stat, Failure> {
    let mut st = Stat([0; 18]);
    // SAFETY: 144 byte buffer.
    check(unsafe { posix::fstat(fd, st.0.as_mut_ptr().cast()) })?;
    Ok(st)
}

/// Copy from the current offset of `from` to that of `to`, then cut `to` to the
/// number of bytes copied.
unsafe fn copy_data(
    state: &mut State,
    from: c_int,
    to: c_int,
    names: (*const c_char, *const c_char),
) -> Result<(), Failure> {
    // SAFETY: buffer of `CHUNK` bytes, freed on every path.
    unsafe {
        let buf = heap::malloc(CHUNK).cast::<u8>();
        if buf.is_null() {
            return Err(ENOMEM);
        }
        let mut total = 0_i64;
        let result = 'copy: loop {
            let n = posix::read(from, buf.cast(), CHUNK);
            if n == 0 {
                break Ok(());
            }
            let Ok(n) = usize::try_from(n) else {
                if failed() == EINTR {
                    continue;
                }
                break Err(failed());
            };
            let mut done = 0;
            while done < n {
                let w = crate::write(to, buf.add(done).cast(), n - done);
                match usize::try_from(w) {
                    Ok(w) => done += w,
                    Err(_) if failed() == EINTR => {}
                    Err(_) => break 'copy Err(failed()),
                }
            }
            total = total.saturating_add(i64::try_from(n).unwrap_or(0));
            state.copied = total;
            if state.notify(COPY_DATA, PROGRESS, names.0, names.1) == QUIT {
                break Err(0);
            }
        };
        heap::free(buf.cast());
        result?;
        if stat_fd(to)?.kind() == S_IFREG {
            check(posix::ftruncate(to, total))?;
        }
        Ok(())
    }
}

/// Makes the extended attributes of `to` those of `from`.
unsafe fn copy_xattrs(from: c_int, to: c_int) -> Result<(), Failure> {
    // SAFETY: buffers are sized from the queries that precede each read.
    unsafe {
        let names_of = |fd: c_int| -> Vec<Vec<u8>> {
            let n = posix::flistxattr(fd, core::ptr::null_mut(), 0, 0);
            let Ok(n) = usize::try_from(n) else {
                return Vec::new();
            };
            let mut buf = alloc::vec![0_u8; n];
            let got = posix::flistxattr(fd, buf.as_mut_ptr().cast(), n, 0);
            buf.truncate(usize::try_from(got).unwrap_or(0));
            buf.split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(<[u8]>::to_vec)
                .collect()
        };
        let wanted = names_of(from);
        for stale in names_of(to) {
            if !wanted.contains(&stale) {
                let z = terminated(&[&stale]);
                let _ = posix::fremovexattr(to, z.as_ptr().cast(), 0);
            }
        }
        for name in wanted {
            let z = terminated(&[&name]);
            let n = posix::fgetxattr(from, z.as_ptr().cast(), core::ptr::null_mut(), 0, 0, 0);
            let Ok(n) = usize::try_from(n) else {
                continue;
            };
            let mut value = alloc::vec![0_u8; n];
            let got = posix::fgetxattr(from, z.as_ptr().cast(), value.as_mut_ptr().cast(), n, 0, 0);
            if got < 0 {
                continue;
            }
            check(posix::fsetxattr(
                to,
                z.as_ptr().cast(),
                value.as_ptr().cast(),
                n,
                0,
                0,
            ))?;
        }
        Ok(())
    }
}

/// Data and metadata between two open files.
unsafe fn copy_open(
    state: &mut State,
    from: c_int,
    to: c_int,
    flags: u32,
    names: (*const c_char, *const c_char),
) -> Result<(), Failure> {
    let source = stat_fd(from)?;
    if flags & DATA != 0 {
        unsafe { copy_data(state, from, to, names)? };
    }
    if flags & XATTR != 0 {
        unsafe { copy_xattrs(from, to)? };
    }
    if flags & STAT != 0 {
        let times = source.times();
        // SAFETY: two `struct timeval`.
        unsafe {
            check(posix::fchmod(to, source.permissions()))?;
            check(posix::futimes(to, times.as_ptr().cast()))?;
        }
    }
    Ok(())
}

unsafe fn copy_link(from: *const c_char, to: *const c_char, flags: u32) -> Result<(), Failure> {
    let mut target = [0_u8; PATH_MAX];
    // SAFETY: buffer of `PATH_MAX`; one byte is kept for the NUL.
    unsafe {
        let n = posix::readlink(from, target.as_mut_ptr().cast(), PATH_MAX - 1);
        if n < 0 {
            return Err(failed());
        }
        if stat_path(to, false).is_ok() {
            if flags & EXCL != 0 {
                return Err(EEXIST);
            }
            check(posix::unlink(to))?;
        }
        check(posix::symlink(target.as_ptr().cast(), to))
    }
}

unsafe fn copy_directory(
    from: *const c_char,
    source: Stat,
    to: *const c_char,
    flags: u32,
    mode: c_int,
) -> Result<(), Failure> {
    // SAFETY: NUL terminated path; two `struct timeval`.
    unsafe {
        match stat_path(to, true) {
            Err(ENOENT) => check(posix::mkdir(to, mode))?,
            Err(error) => return Err(error),
            Ok(existing) if existing.kind() != S_IFDIR => return Err(ENOTDIR),
            Ok(_) if flags & EXCL != 0 => return Err(EEXIST),
            Ok(_) => {}
        }
        if flags & XATTR != 0 {
            let (a, b) = (
                posix::kh_open_impl(from, O_RDONLY, 0),
                posix::kh_open_impl(to, O_RDONLY, 0),
            );
            let done = if a >= 0 && b >= 0 {
                copy_xattrs(a, b)
            } else {
                Ok(())
            };
            if a >= 0 {
                let _ = posix::close(a);
            }
            if b >= 0 {
                let _ = posix::close(b);
            }
            done?;
        }
        if flags & STAT != 0 {
            let times = source.times();
            check(posix::chmod(to, mode))?;
            check(posix::utimes(to, times.as_ptr().cast()))?;
        }
        Ok(())
    }
}

/// One object that is not walked into.
unsafe fn copy_one(
    state: &mut State,
    from: *const c_char,
    to: *const c_char,
    flags: u32,
) -> Result<(), Failure> {
    // SAFETY: NUL terminated guest paths.
    unsafe {
        let source = stat_path(from, flags & NOFOLLOW_SRC == 0)?;
        match source.kind() {
            S_IFLNK => copy_link(from, to, flags)?,
            S_IFDIR => copy_directory(from, source, to, flags, source.permissions())?,
            _ => {
                if flags & NOFOLLOW_DST != 0
                    && stat_path(to, false).is_ok_and(|s| s.kind() == S_IFLNK)
                {
                    check(posix::unlink(to))?;
                    return Err(EPERM);
                }
                let mut mode = source.permissions();
                let mut keep = false;
                if let Ok(existing) = stat_path(to, true) {
                    if existing.dev() == source.dev() && existing.ino() == source.ino() {
                        return Ok(());
                    }
                    if flags & EXCL != 0 {
                        return Err(EEXIST);
                    }
                    if existing.kind() == S_IFDIR {
                        return Err(EISDIR);
                    }
                    if flags & UNLINK != 0 {
                        (mode, keep) = (existing.permissions(), true);
                        check(posix::unlink(to))?;
                    }
                }
                state.close();
                let input = posix::kh_open_impl(from, O_RDONLY, 0);
                check(input)?;
                let exclusive = if flags & EXCL != 0 { O_EXCL } else { 0 };
                let output = posix::kh_open_impl(to, O_WRONLY | O_CREAT | exclusive, mode);
                if output < 0 {
                    let error = failed();
                    let _ = posix::close(input);
                    return Err(error);
                }
                (state.src_fd, state.dst_fd, state.owned) = (input, output, true);
                if keep {
                    check(posix::fchmod(output, mode))?;
                }
                copy_open(state, input, output, flags, (from, to))?;
            }
        }
        if flags & MOVE != 0 {
            check(posix::unlink(from))?;
        }
        Ok(())
    }
}

fn terminated(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = parts.concat();
    out.push(0);
    out
}

/// A whole tree. The root of the copy is `to`, or `to/<name>` when `to` is a
/// directory and `from` does not end in a slash.
unsafe fn copy_tree(
    state: &mut State,
    from: &[u8],
    from_z: *const c_char,
    to: &[u8],
    flags: u32,
) -> Result<(), Failure> {
    let trimmed = from.len() - from.iter().rev().take_while(|&&b| b == b'/').count();
    let mut root = to.to_vec();
    let to_z = terminated(&[to]);
    // SAFETY: NUL terminated paths; entries stay valid until the next read.
    unsafe {
        if trimmed == from.len()
            && stat_path(to_z.as_ptr().cast(), true).is_ok_and(|s| s.kind() == S_IFDIR)
        {
            let name = from.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
            root.push(b'/');
            root.extend_from_slice(&from[name..]);
        }
        let mut walk = fts::Walk::open(from_z, flags & NOFOLLOW_SRC == 0, false)?;
        while let Some(entry) = walk.next() {
            let path = core::ffi::CStr::from_ptr(entry.path).to_bytes();
            let rest = path.get(trimmed..).unwrap_or_default();
            let slashes = rest.iter().take_while(|&&b| b == b'/').count();
            let rest = &rest[slashes..];
            let join: &[u8] = if rest.is_empty() { b"" } else { b"/" };
            let dst = terminated(&[&root, join, rest]);
            let (src, dst) = (entry.path, dst.as_ptr().cast::<c_char>());
            match entry.info {
                fts::D => {
                    match state.notify(RECURSE_DIR, START, src, dst) {
                        SKIP => entry.skip(),
                        QUIT => return Err(0),
                        _ => {
                            let source = stat_path(src, true)?;
                            // Writable until its contents are in place.
                            let mode = source.permissions() | 0o700;
                            copy_directory(src, source, dst, flags & !EXCL, mode)?;
                            if state.notify(RECURSE_DIR, FINISH, src, dst) == QUIT {
                                return Err(0);
                            }
                        }
                    }
                }
                fts::DP => {
                    if state.notify(RECURSE_DIR_CLEANUP, START, src, dst) == QUIT {
                        return Err(0);
                    }
                    if let (Ok(source), Ok(_)) = (stat_path(src, true), stat_path(dst, true)) {
                        check(posix::chmod(dst, source.permissions()))?;
                        // Directories below the root get their times back, a
                        // followed link only when metadata was asked for.
                        let link = stat_path(src, false).is_ok_and(|s| s.kind() == S_IFLNK);
                        if entry.level > 0 && (flags & STAT != 0 || !link) {
                            let times = source.times();
                            check(posix::utimes(dst, times.as_ptr().cast()))?;
                        }
                    }
                    if state.notify(RECURSE_DIR_CLEANUP, FINISH, src, dst) == QUIT {
                        return Err(0);
                    }
                }
                fts::DNR | fts::ERR | fts::NS => return Err(entry.error),
                fts::SLNONE => return Err(ENOENT),
                fts::DC => {}
                _ => match state.notify(RECURSE_FILE, START, src, dst) {
                    SKIP => {}
                    QUIT => return Err(0),
                    _ => {
                        copy_one(state, src, dst, flags & !(RECURSIVE | MOVE))?;
                        if state.notify(RECURSE_FILE, FINISH, src, dst) == QUIT {
                            return Err(0);
                        }
                    }
                },
            }
        }
        Ok(())
    }
}

unsafe fn duplicate(path: *const c_char) -> *mut c_char {
    if path.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest C string.
    unsafe {
        let bytes = core::ffi::CStr::from_ptr(path).to_bytes_with_nul();
        let out = heap::malloc(bytes.len()).cast::<u8>();
        if !out.is_null() {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        }
        out.cast()
    }
}

fn report(result: Result<(), Failure>) -> c_int {
    match result {
        Ok(()) => 0,
        Err(error) => {
            errno::set_errno(error);
            -1
        }
    }
}

/// C `copyfile` → nlist `_copyfile`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn copyfile(
    from: *const c_char,
    to: *const c_char,
    state: *mut State,
    flags: u32,
) -> c_int {
    if from.is_null() {
        return report(Err(EBADF));
    }
    // SAFETY: guest paths and state.
    unsafe {
        if flags & CHECK != 0 {
            // Nothing here carries ACLs or extended attributes.
            return report(stat_path(from, true).map(|_| ()));
        }
        if to.is_null() {
            return report(Err(EINVAL));
        }
        let mut local = State::NEW;
        let given = !state.is_null();
        let state = state.as_mut().unwrap_or(&mut local);
        let (src, dst) = (duplicate(from), duplicate(to));
        heap::free(state.src_name.cast());
        heap::free(state.dst_name.cast());
        (state.src_name, state.dst_name, state.copied) = (src, dst, 0);
        let tree = flags & RECURSIVE != 0
            && stat_path(from, flags & NOFOLLOW_SRC == 0).is_ok_and(|s| s.kind() == S_IFDIR);
        let result = if tree {
            let source = core::ffi::CStr::from_ptr(from).to_bytes();
            let target = core::ffi::CStr::from_ptr(to).to_bytes();
            copy_tree(state, source, from, target, flags)
        } else {
            copy_one(state, from, to, flags)
        };
        if !given {
            state.release();
        }
        report(result)
    }
}

/// C `fcopyfile` → nlist `_fcopyfile`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fcopyfile(
    from: c_int,
    to: c_int,
    state: *mut State,
    flags: u32,
) -> c_int {
    // SAFETY: guest state.
    unsafe {
        let access = posix::kh_fcntl_impl(to, F_GETFL, 0);
        let Ok(source) = stat_fd(from) else {
            return report(Err(EINVAL));
        };
        // A directory has no data; metadata needs no write access.
        let mut flags = flags & (ACL | STAT | XATTR | DATA);
        if source.kind() == S_IFDIR {
            flags &= !DATA;
        }
        if access < 0 || (flags & DATA != 0 && access & 3 == O_RDONLY) {
            return report(Err(EINVAL));
        }
        let mut local = State::NEW;
        let state = state.as_mut().unwrap_or(&mut local);
        state.copied = 0;
        let names = (state.src_name.cast_const(), state.dst_name.cast_const());
        report(copy_open(state, from, to, flags, names))
    }
}

/// C `copyfile_state_alloc` → nlist `_copyfile_state_alloc`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn copyfile_state_alloc() -> *mut State {
    // SAFETY: fresh allocation.
    unsafe {
        let state = heap::malloc(size_of::<State>()).cast::<State>();
        if !state.is_null() {
            state.write(State::NEW);
        }
        state
    }
}

/// C `copyfile_state_free` → nlist `_copyfile_state_free`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn copyfile_state_free(state: *mut State) -> c_int {
    // SAFETY: state from `copyfile_state_alloc`.
    unsafe {
        if let Some(s) = state.as_mut() {
            s.release();
            heap::free(state.cast());
        }
    }
    0
}

/// C `copyfile_state_get` → nlist `_copyfile_state_get`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn copyfile_state_get(
    state: *mut State,
    flag: u32,
    dst: *mut c_void,
) -> c_int {
    // SAFETY: `dst` has the type the flag names.
    unsafe {
        let Some(s) = state.as_ref().filter(|_| !dst.is_null()) else {
            return report(Err(EINVAL));
        };
        match flag {
            1 => dst.cast::<c_int>().write(s.src_fd),
            2 => dst.cast::<*mut c_char>().write(s.src_name),
            3 => dst.cast::<c_int>().write(s.dst_fd),
            4 => dst.cast::<*mut c_char>().write(s.dst_name),
            6 => dst.cast::<usize>().write(s.callback),
            7 => dst.cast::<usize>().write(s.context),
            8 => dst.cast::<i64>().write(s.copied),
            9 => dst.cast::<usize>().write(0),
            _ => return report(Err(EINVAL)),
        }
    }
    0
}

/// C `copyfile_state_set` → nlist `_copyfile_state_set`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn copyfile_state_set(
    state: *mut State,
    flag: u32,
    src: *const c_void,
) -> c_int {
    // SAFETY: `src` has the type the flag names; callbacks and contexts are
    // passed as the pointer itself.
    unsafe {
        let Some(s) = state.as_mut() else {
            return report(Err(EINVAL));
        };
        match flag {
            1 if !src.is_null() => s.src_fd = src.cast::<c_int>().read(),
            2 => {
                heap::free(s.src_name.cast());
                s.src_name = duplicate(src.cast());
            }
            3 if !src.is_null() => s.dst_fd = src.cast::<c_int>().read(),
            4 => {
                heap::free(s.dst_name.cast());
                s.dst_name = duplicate(src.cast());
            }
            6 => s.callback = src.addr(),
            7 => s.context = src.addr(),
            8 if !src.is_null() => s.copied = src.cast::<i64>().read(),
            // Tuning knobs with nothing to tune here.
            5 | 10..=18 => {}
            _ => return report(Err(EINVAL)),
        }
    }
    0
}
