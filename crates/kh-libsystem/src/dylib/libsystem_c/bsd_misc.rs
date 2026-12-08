//! Small BSD calls everyday tools import: `wcsdup`, `creat`, `rpmatch`,
//! `strtofflags`, `devname`, `sys_signame`, `undelete`, the `setuid` family.
//! Behaviour follows `tests/golden/shellio` and `tests/golden/setid`.

// Offsets into guest strings and directory records.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use core::ffi::{c_char, c_int};

use super::posix;
use crate::kh_core::errno;
use crate::kh_core::heap;
use crate::kh_core::sys;

const EPERM: i32 = 1;

/// C `wcsdup` → nlist `_wcsdup`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn wcsdup(s: *const i32) -> *mut i32 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: NUL terminated wide string; the copy includes the terminator.
    unsafe {
        let n = super::string::wcslen(s) + 1;
        let out = heap::malloc(n * 4).cast::<i32>();
        if !out.is_null() {
            core::ptr::copy_nonoverlapping(s, out, n);
        }
        out
    }
}

/// C `creat` → nlist `_creat`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn creat(path: *const c_char, mode: u16) -> c_int {
    const O_WRONLY: c_int = 1;
    const O_CREAT: c_int = 0x200;
    const O_TRUNC: c_int = 0x400;
    unsafe { posix::kh_open_impl(path, O_WRONLY | O_CREAT | O_TRUNC, c_int::from(mode)) }
}

/// BSD `rpmatch` → nlist `_rpmatch`: yes (1), no (0) or neither (-1).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn rpmatch(answer: *const c_char) -> c_int {
    if answer.is_null() {
        return -1;
    }
    // SAFETY: guest C string.
    match unsafe { answer.read() }.cast_unsigned() {
        b'y' | b'Y' => 1,
        b'n' | b'N' => 0,
        _ => -1,
    }
}

/// File flag names `strtofflags` reads.
const FLAGS: [(&[u8], u64); 19] = [
    (b"arch", 0x0001_0000),
    (b"archived", 0x0001_0000),
    (b"compressed", 0x0000_0020),
    (b"datavault", 0x0000_0080),
    (b"dataless", 0x4000_0000),
    (b"hidden", 0x0000_8000),
    (b"opaque", 0x0000_0008),
    (b"restricted", 0x0008_0000),
    (b"sappnd", 0x0004_0000),
    (b"sappend", 0x0004_0000),
    (b"schg", 0x0002_0000),
    (b"schange", 0x0002_0000),
    (b"simmutable", 0x0002_0000),
    (b"sunlnk", 0x0010_0000),
    (b"uappnd", 0x0000_0004),
    (b"uappend", 0x0000_0004),
    (b"uchg", 0x0000_0002),
    (b"uchange", 0x0000_0002),
    (b"uimmutable", 0x0000_0002),
];

/// `(set, clear)` for one word; `nodump` names the flag with its `no`.
fn flag_word(word: &[u8]) -> Option<(u64, u64)> {
    if word == b"nodump" {
        return Some((1, 0));
    }
    if word == b"dump" {
        return Some((0, 1));
    }
    let find = |name: &[u8]| FLAGS.iter().find(|f| f.0 == name).map(|f| f.1);
    find(word)
        .map(|bit| (bit, 0))
        .or_else(|| word.strip_prefix(b"no").and_then(find).map(|bit| (0, bit)))
}

/// BSD `strtofflags` → nlist `_strtofflags`: 0, or 1 with `*string` at the
/// first unknown word.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn strtofflags(
    string: *mut *mut c_char,
    set: *mut u64,
    clear: *mut u64,
) -> c_int {
    if string.is_null() {
        return 1;
    }
    // SAFETY: `*string` is a writable guest C string; words are cut in place.
    unsafe {
        let separator = |b: u8| matches!(b, b' ' | b'\t' | b',');
        let (mut on, mut off) = (0, 0);
        let mut at = (*string).cast::<u8>();
        let mut result = 0;
        while !at.is_null() {
            while separator(at.read()) {
                at = at.add(1);
            }
            if at.read() == 0 {
                break;
            }
            let mut end = at;
            while end.read() != 0 && !separator(end.read()) {
                end = end.add(1);
            }
            let last = end.read() == 0;
            end.write(0);
            let word = core::ffi::CStr::from_ptr(at.cast()).to_bytes();
            let Some((s, c)) = flag_word(word) else {
                string.write(at.cast());
                result = 1;
                break;
            };
            on |= s;
            off |= c;
            at = if last { end } else { end.add(1) };
        }
        if !set.is_null() {
            set.write(on);
        }
        if !clear.is_null() {
            clear.write(off);
        }
        result
    }
}

const S_IFMT: u16 = 0o170_000;
const DIRENT_NAME: usize = 21;

static mut DEVNAME_BUF: [u8; 256] = [0; 256];

/// Nodes looked at by name first: the bottle's `/dev` does not list them.
const NODES: [&[u8]; 6] = [b"null", b"zero", b"random", b"urandom", b"tty", b"console"];

/// Whether `/dev/<name>` is that device.
unsafe fn is_node(name: &[u8], dev: i32, kind: u16) -> bool {
    let mut path = [0_u8; 5 + 256];
    if name.len() > 255 {
        return false;
    }
    path[..5].copy_from_slice(b"/dev/");
    path[5..5 + name.len()].copy_from_slice(name);
    // Darwin `struct stat`: mode at 4, `st_rdev` at 24.
    let mut st = [0_u64; 18];
    // SAFETY: NUL terminated path and a 144 byte buffer.
    unsafe {
        posix::stat(path.as_ptr().cast(), st.as_mut_ptr().cast()) == 0
            && st.as_ptr().cast::<u16>().add(2).read() & S_IFMT == kind & S_IFMT
            && st.as_ptr().cast::<i32>().add(6).read() == dev
    }
}

unsafe fn keep_name(name: &[u8]) -> *mut c_char {
    let mut copy = [0_u8; 256];
    let n = name.len().min(255);
    copy[..n].copy_from_slice(&name[..n]);
    // SAFETY: the static result buffer.
    unsafe {
        let out = &raw mut DEVNAME_BUF;
        out.write(copy);
        out.cast()
    }
}

/// BSD `devname` → nlist `_devname`: the node under `/dev` for a device number.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn devname(dev: i32, kind: u16) -> *mut c_char {
    if dev == -1 {
        return core::ptr::null_mut();
    }
    // SAFETY: records come from `readdir`.
    unsafe {
        if let Some(name) = NODES.iter().find(|n| is_node(n, dev, kind)) {
            return keep_name(name);
        }
        let dir = posix::opendir(c"/dev".as_ptr());
        if dir.is_null() {
            return core::ptr::null_mut();
        }
        let mut found = core::ptr::null_mut();
        loop {
            let record = posix::readdir(dir).cast::<u8>();
            if record.is_null() {
                break;
            }
            let name = core::ffi::CStr::from_ptr(record.add(DIRENT_NAME).cast()).to_bytes();
            if is_node(name, dev, kind) {
                found = keep_name(name);
                break;
            }
        }
        let _ = posix::closedir(dir);
        found
    }
}

/// A table of C strings in read only data.
#[repr(transparent)]
pub(crate) struct Names([*const c_char; 32]);

// SAFETY: immutable pointers to static strings.
unsafe impl Sync for Names {}

/// BSD `sys_signame` → nlist `_sys_signame`.
#[unsafe(no_mangle)]
pub(crate) static sys_signame: Names = {
    macro_rules! names {
        ($($name:literal),*) => { Names([$($name.as_ptr()),*]) };
    }
    names!(
        c"Signal 0",
        c"hup",
        c"int",
        c"quit",
        c"ill",
        c"trap",
        c"abrt",
        c"emt",
        c"fpe",
        c"kill",
        c"bus",
        c"segv",
        c"sys",
        c"pipe",
        c"alrm",
        c"term",
        c"urg",
        c"stop",
        c"tstp",
        c"cont",
        c"chld",
        c"ttin",
        c"ttou",
        c"io",
        c"xcpu",
        c"xfsz",
        c"vtalrm",
        c"prof",
        c"winch",
        c"info",
        c"usr1",
        c"usr2"
    )
};

/// BSD `undelete` → nlist `_undelete`: only union mounts support it.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn undelete(_path: *const c_char) -> c_int {
    errno::set_errno(EPERM);
    -1
}

macro_rules! set_id {
    ($(#[$doc:meta])* $name:ident, $number:literal, $($arg:ident),+) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name($($arg: u32),+) -> c_int {
            // SAFETY: BSD syscall with integer arguments.
            let ret = unsafe { set_id!(@call $number, $($arg),+) };
            posix::ret_c_int(ret)
        }
    };
    (@call $number:literal, $a:ident) => { sys::syscall1($number, u64::from($a)) };
    (@call $number:literal, $a:ident, $b:ident) => {
        sys::syscall2($number, u64::from($a), u64::from($b))
    };
}

set_id!(
    /** C `setuid` → nlist `_setuid`. */
    setuid,
    23,
    uid
);
set_id!(
    /** C `setgid` → nlist `_setgid`. */
    setgid,
    181,
    gid
);
set_id!(
    /** C `seteuid` → nlist `_seteuid`. */
    seteuid,
    183,
    euid
);
set_id!(
    /** C `setegid` → nlist `_setegid`. */
    setegid,
    182,
    egid
);
set_id!(
    /** C `setreuid` → nlist `_setreuid`. */
    setreuid,
    126,
    ruid,
    euid
);
set_id!(
    /** C `setregid` → nlist `_setregid`. */
    setregid,
    127,
    rgid,
    egid
);
