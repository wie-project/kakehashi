//! `fts(3)`: tree walks for `ls`, `rm`, `cp`, `chmod` and friends. Layout is the
//! public `fts.h`; behaviour follows `tests/golden/fts`.
//!
//! Each entry is one allocation holding the `FTSENT`, its name, a `stat` buffer
//! and its full path. Unless the walk is `FTS_NOCHDIR` (or logical), the
//! working directory is the parent of whatever was returned last.

// Offsets are sizes of the allocation made in `alloc_entry`.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_ptr_alignment,
    clippy::indexing_slicing
)]

use core::ffi::{c_char, c_int, c_void};

use super::posix::{chdir, closedir, fchdir, lstat, opendir, readdir, stat};
use crate::kh_core::errno;
use crate::kh_core::heap::{free, malloc};

const EINVAL: i32 = 22;
const ENOMEM: i32 = 12;

const COMFOLLOW: c_int = 0x001;
const LOGICAL: c_int = 0x002;
const NOCHDIR: c_int = 0x004;
const NOSTAT: c_int = 0x008;
const PHYSICAL: c_int = 0x010;
const SEEDOT: c_int = 0x020;
const XDEV: c_int = 0x040;
const WHITEOUT: c_int = 0x080;
const NAMEONLY: c_int = 0x100;
const NOSTAT_TYPE: c_int = 0x800;
const OPTIONS: c_int =
    COMFOLLOW | LOGICAL | NOCHDIR | NOSTAT | PHYSICAL | SEEDOT | XDEV | WHITEOUT | NOSTAT_TYPE;

pub(crate) const D: u16 = 1;
pub(crate) const DC: u16 = 2;
const DEFAULT: u16 = 3;
pub(crate) const DNR: u16 = 4;
const DOT: u16 = 5;
pub(crate) const DP: u16 = 6;
pub(crate) const ERR: u16 = 7;
const F: u16 = 8;
const INIT: u16 = 9;
pub(crate) const NS: u16 = 10;
const NSOK: u16 = 11;
const SL: u16 = 12;
pub(crate) const SLNONE: u16 = 13;

const AGAIN: u16 = 1;
const FOLLOW: u16 = 2;
const NOINSTR: u16 = 3;
const SKIP: u16 = 4;

const S_IFMT: u16 = 0o170_000;
const S_IFDIR: u16 = 0o040_000;
const S_IFREG: u16 = 0o100_000;
const S_IFLNK: u16 = 0o120_000;

const DT_UNKNOWN: u8 = 0;
const DT_DIR: u8 = 4;
const DIRENT_TYPE: usize = 20;
const DIRENT_NAME: usize = 21;

const STAT_SIZE: usize = 144;
const O_RDONLY: c_int = 0;

type Compare = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;

#[repr(C)]
pub(crate) struct Fts {
    cur: *mut Ftsent,
    /// List built by `fts_children`, waiting for `fts_read`.
    child: *mut Ftsent,
    array: *mut *mut Ftsent,
    dev: i32,
    path: *mut c_char,
    /// Directory the walk started in, or -1 when it never leaves it.
    rfd: c_int,
    pathlen: c_int,
    nitems: c_int,
    compar: Option<Compare>,
    options: c_int,
}

const _: () = assert!(core::mem::offset_of!(Fts, dev) == 24);
const _: () = assert!(core::mem::offset_of!(Fts, path) == 32);
const _: () = assert!(core::mem::offset_of!(Fts, compar) == 56);
const _: () = assert!(core::mem::offset_of!(Fts, options) == 64);

#[repr(C)]
pub(crate) struct Ftsent {
    cycle: *mut Ftsent,
    parent: *mut Ftsent,
    link: *mut Ftsent,
    number: i64,
    pointer: *mut c_void,
    accpath: *mut c_char,
    path: *mut c_char,
    errno: c_int,
    symfd: c_int,
    pathlen: u16,
    namelen: u16,
    ino: u64,
    dev: i32,
    nlink: u16,
    level: i16,
    info: u16,
    flags: u16,
    instr: u16,
    statp: *mut c_void,
    name: [c_char; 1],
}

const _: () = assert!(core::mem::offset_of!(Ftsent, pathlen) == 64);
const _: () = assert!(core::mem::offset_of!(Ftsent, ino) == 72);
const _: () = assert!(core::mem::offset_of!(Ftsent, level) == 86);
const _: () = assert!(core::mem::offset_of!(Ftsent, statp) == 96);
const _: () = assert!(core::mem::offset_of!(Ftsent, name) == 104);

fn follows_chdir(sp: &Fts) -> bool {
    sp.options & (NOCHDIR | LOGICAL) == 0
}

unsafe fn bytes<'a>(p: *const c_char) -> &'a [u8] {
    // SAFETY: NUL terminated string.
    unsafe { core::ffi::CStr::from_ptr(p) }.to_bytes()
}

/// A new entry named `name` under `parent`; `prefix` is the parent's path.
unsafe fn alloc_entry(parent: *mut Ftsent, level: i16, prefix: &[u8], name: &[u8]) -> *mut Ftsent {
    let slash = !prefix.is_empty() && !prefix.ends_with(b"/");
    let path_len = prefix.len() + usize::from(slash) + name.len();
    let stat_at = (core::mem::offset_of!(Ftsent, name) + name.len() + 1).next_multiple_of(8);
    let path_at = stat_at + STAT_SIZE;
    let size = path_at + path_len + 1;
    // SAFETY: one block laid out as computed above.
    unsafe {
        let block = malloc(size).cast::<u8>();
        if block.is_null() {
            return core::ptr::null_mut();
        }
        core::ptr::write_bytes(block, 0, size);
        let e = block.cast::<Ftsent>();
        let path = block.add(path_at);
        core::ptr::copy_nonoverlapping(prefix.as_ptr(), path, prefix.len());
        if slash {
            path.add(prefix.len()).write(b'/');
        }
        core::ptr::copy_nonoverlapping(name.as_ptr(), path.add(path_len - name.len()), name.len());
        let own = (&raw mut (*e).name).cast::<u8>();
        core::ptr::copy_nonoverlapping(name.as_ptr(), own, name.len());
        (*e).parent = parent;
        (*e).level = level;
        (*e).instr = NOINSTR;
        (*e).symfd = -1;
        (*e).path = path.cast();
        (*e).accpath = path.cast();
        (*e).statp = block.add(stat_at).cast();
        (*e).pathlen = u16::try_from(path_len).unwrap_or(u16::MAX);
        (*e).namelen = u16::try_from(name.len()).unwrap_or(u16::MAX);
        e
    }
}

unsafe fn free_list(mut e: *mut Ftsent) {
    while !e.is_null() {
        // SAFETY: live entry of the list.
        unsafe {
            let next = (*e).link;
            free(e.cast());
            e = next;
        }
    }
}

/// Whether an ancestor is the same directory.
unsafe fn find_cycle(e: *mut Ftsent) -> *mut Ftsent {
    // SAFETY: parents outlive their children.
    unsafe {
        let mut p = (*e).parent;
        while !p.is_null() && (*p).level >= 0 {
            if (*p).ino == (*e).ino && (*p).dev == (*e).dev {
                return p;
            }
            p = (*p).parent;
        }
        core::ptr::null_mut()
    }
}

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/// Stat `e` through `accpath` and set `info`.
unsafe fn examine(sp: &Fts, e: *mut Ftsent, follow: bool) {
    // SAFETY: live entry; `statp` holds `STAT_SIZE` bytes.
    unsafe {
        let follow = follow || sp.options & LOGICAL != 0;
        let (path, st) = ((*e).accpath, (*e).statp);
        let mut missing = false;
        let rc = if follow {
            stat(path, st)
        } else {
            lstat(path, st)
        };
        if rc != 0 {
            let error = errno::get_errno();
            // A link whose target is gone is still there.
            if follow && lstat(path, st) == 0 {
                missing = true;
            } else {
                (*e).info = NS;
                (*e).errno = error;
                return;
            }
        }
        let words = st.cast::<u64>();
        (*e).dev = st.cast::<i32>().read();
        (*e).nlink = st.cast::<u16>().add(3).read();
        (*e).ino = words.add(1).read();
        (*e).errno = 0;
        let mode = st.cast::<u16>().add(2).read();
        (*e).info = match mode & S_IFMT {
            _ if missing => SLNONE,
            S_IFDIR if (*e).level > 0 && is_dot(bytes((&raw const (*e).name).cast())) => DOT,
            S_IFDIR => {
                (*e).cycle = find_cycle(e);
                if (*e).cycle.is_null() { D } else { DC }
            }
            S_IFLNK => SL,
            S_IFREG => F,
            _ => DEFAULT,
        };
    }
}

/// Move to the directory of `dir`, or back to the start for a root's parent.
unsafe fn enter(sp: &Fts, dir: *mut Ftsent) -> bool {
    if !follows_chdir(sp) || sp.rfd < 0 {
        return true;
    }
    // SAFETY: live entry; its path is relative to the starting directory.
    unsafe {
        if fchdir(sp.rfd) != 0 {
            return false;
        }
        dir.is_null() || (*dir).level < 0 || chdir((*dir).path) == 0
    }
}

/// Order a list with the caller's comparator.
unsafe fn sort(sp: &Fts, head: *mut Ftsent) -> *mut Ftsent {
    let Some(compare) = sp.compar else {
        return head;
    };
    // SAFETY: the array holds exactly the entries of the list.
    unsafe {
        let mut count = 0;
        let mut e = head;
        while !e.is_null() {
            count += 1;
            e = (*e).link;
        }
        if count < 2 {
            return head;
        }
        let array = malloc(count * size_of::<*mut Ftsent>()).cast::<*mut Ftsent>();
        if array.is_null() {
            return head;
        }
        let mut e = head;
        for i in 0..count {
            array.add(i).write(e);
            e = (*e).link;
        }
        super::sort::qsort(array.cast(), count, size_of::<*mut Ftsent>(), Some(compare));
        let mut next = core::ptr::null_mut();
        for i in (0..count).rev() {
            let e = array.add(i).read();
            (*e).link = next;
            next = e;
        }
        free(array.cast());
        next
    }
}

/// Why a directory has no list, with the error number.
enum ListError {
    /// It cannot be opened: `FTS_DNR`.
    Unreadable(i32),
    /// It can be listed but not entered: only the postorder visit is left.
    Unsearchable(i32),
}

impl ListError {
    fn parts(self) -> (u16, i32) {
        match self {
            Self::Unreadable(error) => (DNR, error),
            Self::Unsearchable(error) => (DP, error),
        }
    }
}

/// Read the entries of `dir`, whose parent is the working directory, and move
/// into it unless only names are wanted.
unsafe fn list(sp: &mut Fts, dir: *mut Ftsent, names_only: bool) -> Result<*mut Ftsent, ListError> {
    // SAFETY: live directory entry; `readdir` results are Darwin dirents.
    unsafe {
        let moved = follows_chdir(sp);
        let handle = opendir((*dir).accpath);
        if handle.is_null() {
            return Err(ListError::Unreadable(errno::get_errno()));
        }
        if moved && !names_only && !enter(sp, dir) {
            let error = errno::get_errno();
            let _ = closedir(handle);
            return Err(ListError::Unsearchable(error));
        }
        let prefix = bytes((*dir).path);
        let level = (*dir).level.saturating_add(1);
        let mut head = core::ptr::null_mut::<Ftsent>();
        let mut tail = head;
        loop {
            let record = readdir(handle).cast::<u8>();
            if record.is_null() {
                break;
            }
            let name = bytes(record.add(DIRENT_NAME).cast());
            if is_dot(name) && sp.options & SEEDOT == 0 {
                continue;
            }
            let e = alloc_entry(dir, level, prefix, name);
            if e.is_null() {
                let _ = closedir(handle);
                free_list(head);
                return Err(ListError::Unreadable(ENOMEM));
            }
            if moved {
                (*e).accpath = (&raw mut (*e).name).cast();
            }
            let kind = record.add(DIRENT_TYPE).read();
            // Without `stat` only possible directories are looked at.
            let skip_stat = sp.options & (NOSTAT | NOSTAT_TYPE) != 0
                && sp.options & LOGICAL == 0
                && kind != DT_DIR
                && kind != DT_UNKNOWN;
            if names_only || skip_stat {
                (*e).info = NSOK;
            } else {
                examine(sp, e, false);
            }
            if head.is_null() {
                head = e;
            } else {
                (*tail).link = e;
            }
            tail = e;
        }
        let _ = closedir(handle);
        Ok(sort(sp, head))
    }
}

/// A root is named by its whole argument until it is visited.
unsafe fn trim_root_name(e: *mut Ftsent) {
    // SAFETY: `name` holds `namelen + 1` bytes.
    unsafe {
        let own = (&raw mut (*e).name).cast::<u8>();
        let name = bytes(own.cast());
        if let Some(slash) = name.iter().rposition(|&b| b == b'/')
            && name.len() > 1
        {
            let rest = name.len() - slash - 1;
            core::ptr::copy(own.add(slash + 1), own, rest + 1);
            (*e).namelen = u16::try_from(rest).unwrap_or(u16::MAX);
        }
    }
}

/// Make `e` the current entry.
unsafe fn visit(sp: &mut Fts, e: *mut Ftsent) -> *mut Ftsent {
    // SAFETY: live entry.
    unsafe {
        sp.cur = e;
        sp.path = (*e).path;
        sp.pathlen = c_int::from((*e).pathlen);
    }
    e
}

/// Follow a symbolic link the caller asked to follow.
unsafe fn follow_link(sp: &Fts, e: *mut Ftsent) {
    // SAFETY: live entry.
    unsafe {
        if matches!((*e).info, SL | SLNONE) {
            examine(sp, e, true);
        }
        (*e).instr = NOINSTR;
    }
}

/// Step past `cur`: to its sibling, or up to its parent.
unsafe fn advance(sp: &mut Fts, cur: *mut Ftsent) -> *mut Ftsent {
    // SAFETY: `cur` is the live current entry and is not used after `free`.
    unsafe {
        let next = (*cur).link;
        let parent = (*cur).parent;
        free(cur.cast());
        if !next.is_null() {
            if (*next).level == 0 {
                let _ = enter(sp, core::ptr::null_mut());
                trim_root_name(next);
            }
            if (*next).instr == FOLLOW {
                follow_link(sp, next);
            }
            return visit(sp, next);
        }
        if (*parent).level < 0 {
            let _ = enter(sp, core::ptr::null_mut());
            free(parent.cast());
            sp.cur = core::ptr::null_mut();
            errno::set_errno(0);
            return core::ptr::null_mut();
        }
        let _ = enter(sp, (*parent).parent);
        if (*parent).info != DNR {
            (*parent).info = DP;
        }
        visit(sp, parent)
    }
}

/// C `fts_open` → nlist `_fts_open`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fts_open(
    argv: *const *const c_char,
    options: c_int,
    compar: Option<Compare>,
) -> *mut Fts {
    if argv.is_null() || options & !OPTIONS != 0 {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: NULL terminated array of guest strings; fresh allocations.
    unsafe {
        let sp = malloc(size_of::<Fts>()).cast::<Fts>();
        // The parent of the roots; also the position before the first read.
        let top = alloc_entry(core::ptr::null_mut(), -1, b"", b"");
        if sp.is_null() || top.is_null() {
            errno::set_errno(ENOMEM);
            return core::ptr::null_mut();
        }
        core::ptr::write_bytes(sp, 0, 1);
        (*sp).options = options;
        (*sp).compar = compar;
        (*sp).rfd = -1;
        (*sp).cur = top;
        (*top).info = INIT;
        let mut head = core::ptr::null_mut::<Ftsent>();
        let mut tail = head;
        let mut i = 0;
        loop {
            let arg = argv.add(i).read();
            if arg.is_null() {
                break;
            }
            i += 1;
            let name = bytes(arg);
            let e = alloc_entry(top, 0, b"", name);
            if e.is_null() {
                free_list(head);
                free(top.cast());
                free(sp.cast());
                errno::set_errno(ENOMEM);
                return core::ptr::null_mut();
            }
            examine(&*sp, e, options & COMFOLLOW != 0);
            // `.` and `..` named as roots are ordinary directories.
            if (*e).info == DOT {
                (*e).info = D;
            }
            if head.is_null() {
                head = e;
                (*sp).dev = (*e).dev;
            } else {
                (*tail).link = e;
            }
            tail = e;
        }
        (*top).link = sort(&*sp, head);
        if follows_chdir(&*sp) {
            // Without a way back the walk stays where it is.
            (*sp).rfd = super::posix::kh_open_impl(c".".as_ptr(), O_RDONLY, 0);
            if (*sp).rfd < 0 {
                (*sp).options |= NOCHDIR;
            }
        }
        sp
    }
}

/// C `fts_read` → nlist `_fts_read`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fts_read(sp: *mut Fts) -> *mut Ftsent {
    // SAFETY: handle from `fts_open`.
    let Some(sp) = (unsafe { sp.as_mut() }) else {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    };
    let cur = sp.cur;
    if cur.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `cur` and the lists it links are live.
    unsafe {
        let instr = (*cur).instr;
        (*cur).instr = NOINSTR;
        if instr == AGAIN {
            examine(sp, cur, false);
            return visit(sp, cur);
        }
        if instr == FOLLOW && matches!((*cur).info, SL | SLNONE) {
            follow_link(sp, cur);
            return visit(sp, cur);
        }
        if (*cur).level < 0 {
            let first = (*cur).link;
            if first.is_null() {
                free(cur.cast());
                sp.cur = core::ptr::null_mut();
                errno::set_errno(0);
                return core::ptr::null_mut();
            }
            trim_root_name(first);
            return visit(sp, first);
        }
        if (*cur).info != D {
            return advance(sp, cur);
        }
        let other_device = sp.options & XDEV != 0 && (*cur).dev != sp.dev;
        if instr == SKIP || other_device {
            free_list(sp.child);
            sp.child = core::ptr::null_mut();
            (*cur).info = DP;
            return visit(sp, cur);
        }
        let mut children = core::mem::replace(&mut sp.child, core::ptr::null_mut());
        if sp.options & NAMEONLY != 0 {
            sp.options &= !NAMEONLY;
            free_list(children);
            children = core::ptr::null_mut();
        }
        if children.is_null() {
            match list(sp, cur, false) {
                Ok(list) => children = list,
                Err(error) => {
                    let _ = enter(sp, (*cur).parent);
                    ((*cur).info, (*cur).errno) = error.parts();
                    return visit(sp, cur);
                }
            }
        } else if !enter(sp, cur) {
            let error = errno::get_errno();
            free_list(children);
            let _ = enter(sp, (*cur).parent);
            ((*cur).info, (*cur).errno) = ListError::Unsearchable(error).parts();
            return visit(sp, cur);
        }
        if children.is_null() {
            let _ = enter(sp, (*cur).parent);
            (*cur).info = DP;
            return visit(sp, cur);
        }
        if (*children).instr == FOLLOW {
            follow_link(sp, children);
        }
        visit(sp, children)
    }
}

/// C `fts_children` → nlist `_fts_children`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fts_children(sp: *mut Fts, instr: c_int) -> *mut Ftsent {
    // SAFETY: handle from `fts_open`.
    let Some(sp) = (unsafe { sp.as_mut() }) else {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    };
    if instr != 0 && instr != NAMEONLY {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    errno::set_errno(0);
    let cur = sp.cur;
    if cur.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `cur` is live.
    unsafe {
        if (*cur).level < 0 {
            return (*cur).link;
        }
        if (*cur).info != D {
            return core::ptr::null_mut();
        }
        free_list(core::mem::replace(&mut sp.child, core::ptr::null_mut()));
        let names_only = instr == NAMEONLY;
        let result = list(sp, cur, names_only);
        let _ = enter(sp, (*cur).parent);
        match result {
            Ok(children) => {
                sp.child = children;
                // A list of bare names cannot serve the walk.
                sp.options &= !NAMEONLY;
                if names_only {
                    sp.options |= NAMEONLY;
                }
                errno::set_errno(0);
                children
            }
            Err(error) => {
                errno::set_errno(error.parts().1);
                core::ptr::null_mut()
            }
        }
    }
}

/// C `fts_set` → nlist `_fts_set`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fts_set(sp: *mut Fts, e: *mut Ftsent, instr: c_int) -> c_int {
    let known = u16::try_from(instr).ok().filter(|&i| i <= SKIP);
    match known {
        Some(instr) if !sp.is_null() && !e.is_null() => {
            // SAFETY: live entry handed out by this walk.
            unsafe { (*e).instr = if instr == 0 { NOINSTR } else { instr } };
            0
        }
        _ => {
            errno::set_errno(EINVAL);
            1
        }
    }
}

/// C `fts_close` → nlist `_fts_close`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fts_close(sp: *mut Fts) -> c_int {
    // SAFETY: handle from `fts_open`, not used afterwards.
    unsafe {
        let Some(walk) = sp.as_mut() else {
            errno::set_errno(EINVAL);
            return -1;
        };
        free_list(walk.child);
        let mut e = walk.cur;
        while !e.is_null() {
            let parent = (*e).parent;
            // Siblings not yet visited, then up the tree. The roots hang off
            // the top entry only until the first read.
            if !parent.is_null() || e == walk.cur {
                free_list((*e).link);
            }
            free(e.cast());
            e = parent;
        }
        let mut result = 0;
        if walk.rfd >= 0 {
            result = fchdir(walk.rfd);
            let _ = super::posix::close(walk.rfd);
        }
        free(sp.cast());
        result
    }
}

// ── Walks used inside libSystem ──────────────────────────────────────────────

/// One step of a [`Walk`], valid until the next one.
pub(crate) struct Step {
    pub(crate) path: *const c_char,
    pub(crate) info: u16,
    pub(crate) level: i16,
    pub(crate) error: i32,
    /// The postorder visit of a directory that was passed to [`Step::skip`].
    pub(crate) skipped: bool,
    entry: *mut Ftsent,
}

impl Step {
    /// Do not descend into this directory; valid before the next step.
    pub(crate) fn skip(&self) {
        // SAFETY: the entry of the current step.
        unsafe {
            (*self.entry).number = 1;
            (*self.entry).instr = SKIP;
        }
    }
}

/// A tree walk in name order that never changes the working directory.
pub(crate) struct Walk(*mut Fts);

unsafe extern "C" fn by_name(a: *const c_void, b: *const c_void) -> c_int {
    // SAFETY: `fts` compares pointers to entry pointers.
    unsafe {
        let name = |p: *const c_void| {
            let e = p.cast::<*const Ftsent>().read();
            bytes((&raw const (*e).name).cast())
        };
        name(a).cmp(name(b)) as c_int
    }
}

impl Walk {
    pub(crate) unsafe fn open(
        root: *const c_char,
        follow: bool,
        one_device: bool,
    ) -> Result<Self, i32> {
        let roots = [root, core::ptr::null()];
        let mut options = NOCHDIR | if follow { LOGICAL } else { PHYSICAL };
        if one_device {
            options |= XDEV;
        }
        // SAFETY: NULL terminated root list.
        let sp = unsafe { fts_open(roots.as_ptr(), options, Some(by_name)) };
        if sp.is_null() {
            Err(errno::get_errno())
        } else {
            Ok(Self(sp))
        }
    }

    pub(crate) fn next(&mut self) -> Option<Step> {
        // SAFETY: open walk; the entry is live until the next read.
        unsafe {
            let entry = fts_read(self.0);
            if entry.is_null() {
                return None;
            }
            Some(Step {
                path: (*entry).path,
                info: (*entry).info,
                level: (*entry).level,
                error: (*entry).errno,
                skipped: (*entry).number != 0,
                entry,
            })
        }
    }
}

impl Drop for Walk {
    fn drop(&mut self) {
        // SAFETY: open walk, closed once.
        let _ = unsafe { fts_close(self.0) };
    }
}

// Darwin also exports the walk under `$INODE64` names.

#[unsafe(export_name = "fts_open$INODE64")]
pub(crate) unsafe extern "C" fn fts_open_inode64(
    argv: *const *const c_char,
    options: c_int,
    compar: Option<Compare>,
) -> *mut Fts {
    unsafe { fts_open(argv, options, compar) }
}

#[unsafe(export_name = "fts_read$INODE64")]
pub(crate) unsafe extern "C" fn fts_read_inode64(sp: *mut Fts) -> *mut Ftsent {
    unsafe { fts_read(sp) }
}

#[unsafe(export_name = "fts_children$INODE64")]
pub(crate) unsafe extern "C" fn fts_children_inode64(sp: *mut Fts, instr: c_int) -> *mut Ftsent {
    unsafe { fts_children(sp, instr) }
}

#[unsafe(export_name = "fts_set$INODE64")]
pub(crate) unsafe extern "C" fn fts_set_inode64(
    sp: *mut Fts,
    e: *mut Ftsent,
    instr: c_int,
) -> c_int {
    unsafe { fts_set(sp, e, instr) }
}

#[unsafe(export_name = "fts_close$INODE64")]
pub(crate) unsafe extern "C" fn fts_close_inode64(sp: *mut Fts) -> c_int {
    unsafe { fts_close(sp) }
}
