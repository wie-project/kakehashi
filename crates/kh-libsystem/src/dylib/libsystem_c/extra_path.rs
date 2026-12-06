//! Path/string soft helpers (fnmatch, realpath, …).

#![allow(unused_imports, dead_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::bool_to_int_with_if,
    clippy::manual_c_str_literals,
    clippy::manual_is_ascii_check,
    clippy::many_single_char_names,
    clippy::used_underscore_binding
)]

use core::ffi::{c_char, c_int, c_void};

use crate::dylib::libsystem_c::stdio::strlen;
use crate::dylib::libsystem_c::string::{strcmp, strcpy};
use crate::kh_core::errno;
use crate::kh_core::heap::{free, malloc};

const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;
const ENOSYS: i32 = 78;
const EAI_NONAME: i32 = 8;
const EAI_FAMILY: i32 = 1;

/// C `fnmatch` → basic `*` / `?` / literal (enough for curl glob off paths).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fnmatch(
    pattern: *const c_char,
    string: *const c_char,
    _flags: c_int,
) -> c_int {
    if pattern.is_null() || string.is_null() {
        return 1;
    }
    if unsafe { fnmatch_inner(pattern, string) } {
        0
    } else {
        1 // FNM_NOMATCH
    }
}

unsafe fn fnmatch_inner(mut pat: *const c_char, mut s: *const c_char) -> bool {
    loop {
        let p = unsafe { pat.read().cast_unsigned() };
        let c = unsafe { s.read().cast_unsigned() };
        if p == 0 {
            return c == 0;
        }
        if p == b'*' {
            // greedy *
            unsafe {
                pat = pat.add(1);
            }
            if unsafe { pat.read() } == 0 {
                return true;
            }
            loop {
                if unsafe { fnmatch_inner(pat, s) } {
                    return true;
                }
                if unsafe { s.read() } == 0 {
                    return false;
                }
                unsafe {
                    s = s.add(1);
                }
            }
        }
        if p == b'?' {
            if c == 0 {
                return false;
            }
        } else if p != c {
            return false;
        }
        if c == 0 {
            return p == 0;
        }
        unsafe {
            pat = pat.add(1);
            s = s.add(1);
        }
    }
}

/// C `realpath` → nlist `_realpath`: absolute path with `.`/`..` removed and
/// every symlink resolved; the target must exist.
///
/// Walks the path one component at a time, reading each candidate with
/// `readlink`: a link splices its target in front of the unread rest (more than
/// 32 of them is `ELOOP`), anything else must simply exist.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn realpath(
    path: *const c_char,
    resolved: *mut c_char,
) -> *mut c_char {
    const PATH_MAX: usize = 1024;
    const ENOENT: i32 = 2;
    const ENAMETOOLONG: i32 = 63;
    const ELOOP: i32 = 62;
    const MAX_LINKS: u32 = 32;
    if path.is_null() || path.addr() < crate::dylib::libsystem_c::stdio::PAGEZERO_END {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    let n = unsafe { strlen(path) };
    if n == 0 {
        errno::set_errno(ENOENT);
        return core::ptr::null_mut();
    }
    if n >= PATH_MAX {
        errno::set_errno(ENAMETOOLONG);
        return core::ptr::null_mut();
    }
    let mut res = [0_u8; PATH_MAX];
    let mut rl: usize;
    let mut rest = [0_u8; 2 * PATH_MAX];
    let mut rest_len = n;
    let src = unsafe { core::slice::from_raw_parts(path.cast::<u8>(), n) };
    rest[..n].copy_from_slice(src);
    let mut pos = 0_usize;
    if src[0] == b'/' {
        res[0] = b'/';
        rl = 1;
    } else {
        let p =
            unsafe { crate::dylib::libsystem_c::posix::getcwd(res.as_mut_ptr().cast(), PATH_MAX) };
        if p.is_null() {
            return core::ptr::null_mut();
        }
        rl = unsafe { strlen(res.as_ptr().cast()) };
    }
    let mut links = 0_u32;
    while pos < rest_len {
        if rest[pos] == b'/' {
            pos += 1;
            continue;
        }
        let mut end = pos;
        while end < rest_len && rest[end] != b'/' {
            end += 1;
        }
        let comp_len = end - pos;
        if comp_len == 1 && rest[pos] == b'.' {
            pos = end;
            continue;
        }
        if comp_len == 2 && rest[pos] == b'.' && rest[pos + 1] == b'.' {
            while rl > 1 && res[rl - 1] != b'/' {
                rl -= 1;
            }
            if rl > 1 {
                rl -= 1;
            }
            pos = end;
            continue;
        }
        let before = rl;
        if rl > 1 {
            if rl + 1 >= PATH_MAX {
                errno::set_errno(ENAMETOOLONG);
                return core::ptr::null_mut();
            }
            res[rl] = b'/';
            rl += 1;
        }
        if rl + comp_len >= PATH_MAX {
            errno::set_errno(ENAMETOOLONG);
            return core::ptr::null_mut();
        }
        res[rl..rl + comp_len].copy_from_slice(&rest[pos..end]);
        rl += comp_len;
        res[rl] = 0;
        pos = end;
        let mut link = [0_u8; PATH_MAX];
        let got = unsafe {
            crate::dylib::libsystem_c::posix::readlink(
                res.as_ptr().cast(),
                link.as_mut_ptr().cast(),
                PATH_MAX - 1,
            )
        };
        if got < 0 {
            // EINVAL: not a symlink, it exists. Anything else is the answer.
            if errno::get_errno() != EINVAL {
                return core::ptr::null_mut();
            }
            continue;
        }
        links += 1;
        if links > MAX_LINKS {
            errno::set_errno(ELOOP);
            return core::ptr::null_mut();
        }
        let ll = got.unsigned_abs();
        let tail = rest_len - pos;
        if ll + 1 + tail > rest.len() {
            errno::set_errno(ENAMETOOLONG);
            return core::ptr::null_mut();
        }
        let mut joined = [0_u8; 2 * PATH_MAX];
        joined[..ll].copy_from_slice(&link[..ll]);
        joined[ll] = b'/';
        joined[ll + 1..ll + 1 + tail].copy_from_slice(&rest[pos..rest_len]);
        rest = joined;
        rest_len = ll + 1 + tail;
        pos = 0;
        if link[0] == b'/' {
            rl = 1;
        } else {
            rl = before;
        }
    }
    if rl == 0 {
        rl = 1;
        res[0] = b'/';
    }
    let out = if resolved.is_null() {
        let p = unsafe { malloc(PATH_MAX) };
        if p.is_null() {
            errno::set_errno(12);
            return core::ptr::null_mut();
        }
        p.cast::<c_char>()
    } else {
        resolved
    };
    unsafe {
        core::ptr::copy_nonoverlapping(res.as_ptr(), out.cast::<u8>(), rl);
        *out.add(rl) = 0;
    }
    out
}

/// Darwin `realpath$DARWIN_EXTSN`.
#[unsafe(export_name = "realpath$DARWIN_EXTSN")]
pub(crate) unsafe extern "C" fn realpath_darwin_extsn(
    path: *const c_char,
    resolved: *mut c_char,
) -> *mut c_char {
    unsafe { realpath(path, resolved) }
}

// `sscanf` / `vsscanf` live in `printf_fmt.c` (true C `va_list` ABI).
// The old Rust fixed-arg soft sscanf broke Apple arm64 variadic calls
// (observed: `ld -flto` version parse → malformed '15.0.…').
