//! `open_memstream`, `fmemopen` and `funopen`: streams over memory or over
//! caller-supplied functions (see `tests/golden/memstream`).
//!
//! Both memory streams are unbuffered, so what a write stores is visible at
//! once (`fmemopen`) or at the next `fflush`/`fclose` (`open_memstream`).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing
)]

use core::ffi::{c_char, c_int, c_void};

use super::stdio_buf::{Cookie, STREAM_READ, STREAM_WRITE, new_cookie_stream};
use crate::kh_core::errno;
use crate::kh_core::heap;

const EINVAL: i32 = 22;
const ENOMEM: i32 = 12;

/// Where a seek starts from.
fn seek_base(how: c_int, pos: usize, end: usize) -> Option<i64> {
    match how {
        0 => Some(0),
        1 => i64::try_from(pos).ok(),
        2 => i64::try_from(end).ok(),
        _ => None,
    }
}

// ── open_memstream ───────────────────────────────────────────────────────────

struct Om {
    bufp: *mut *mut u8,
    sizep: *mut usize,
    data: *mut u8,
    len: usize,
    cap: usize,
    pos: usize,
}

/// Room for `want` bytes plus the terminator.
unsafe fn om_reserve(m: *mut Om, want: usize) -> bool {
    unsafe {
        if want < (*m).cap {
            return true;
        }
        let mut cap = (*m).cap.max(16);
        while cap <= want {
            cap = cap.saturating_mul(2);
        }
        let p = heap::realloc((*m).data.cast(), cap).cast::<u8>();
        if p.is_null() {
            errno::set_errno(ENOMEM);
            return false;
        }
        (*m).data = p;
        (*m).cap = cap;
        true
    }
}

/// Publishes the buffer and the position to the caller.
unsafe extern "C" fn om_sync(ctx: *mut c_void) {
    unsafe {
        let m = ctx.cast::<Om>();
        if !om_reserve(m, (*m).len) {
            return;
        }
        *(*m).data.add((*m).len) = 0;
        *(*m).bufp = (*m).data;
        *(*m).sizep = (*m).pos.min((*m).len);
    }
}

unsafe extern "C" fn om_write(ctx: *mut c_void, src: *const c_char, n: c_int) -> c_int {
    unsafe {
        let m = ctx.cast::<Om>();
        let n = usize::try_from(n).unwrap_or(0);
        let Some(end) = (*m).pos.checked_add(n) else {
            errno::set_errno(ENOMEM);
            return -1;
        };
        if !om_reserve(m, end.max((*m).len)) {
            return -1;
        }
        if (*m).pos > (*m).len {
            core::ptr::write_bytes((*m).data.add((*m).len), 0, (*m).pos - (*m).len);
        }
        core::ptr::copy_nonoverlapping(src.cast::<u8>(), (*m).data.add((*m).pos), n);
        (*m).pos = end;
        (*m).len = (*m).len.max(end);
        c_int::try_from(n).unwrap_or(c_int::MAX)
    }
}

unsafe extern "C" fn om_seek(ctx: *mut c_void, off: i64, how: c_int) -> i64 {
    unsafe {
        let m = ctx.cast::<Om>();
        let Some(base) = seek_base(how, (*m).pos, (*m).len) else {
            errno::set_errno(EINVAL);
            return -1;
        };
        if let Some(p) = base.checked_add(off).and_then(|p| usize::try_from(p).ok()) {
            (*m).pos = p;
            i64::try_from(p).unwrap_or(-1)
        } else {
            errno::set_errno(EINVAL);
            -1
        }
    }
}

unsafe extern "C" fn om_close(ctx: *mut c_void) -> c_int {
    unsafe { heap::free(ctx) };
    0
}

/// C `open_memstream` → nlist `_open_memstream`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn open_memstream(
    bufp: *mut *mut c_char,
    sizep: *mut usize,
) -> *mut c_void {
    if bufp.is_null() || sizep.is_null() {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    unsafe {
        let m = heap::malloc(core::mem::size_of::<Om>()).cast::<Om>();
        if m.is_null() {
            errno::set_errno(ENOMEM);
            return core::ptr::null_mut();
        }
        m.write(Om {
            bufp: bufp.cast(),
            sizep,
            data: core::ptr::null_mut(),
            len: 0,
            cap: 0,
            pos: 0,
        });
        if !om_reserve(m, 0) {
            heap::free(m.cast());
            return core::ptr::null_mut();
        }
        om_sync(m.cast());
        let f = new_cookie_stream(
            Cookie {
                ctx: m.cast(),
                read: None,
                write: Some(om_write),
                seek: Some(om_seek),
                close: Some(om_close),
                sync: Some(om_sync),
            },
            STREAM_WRITE,
            true,
        );
        if f.is_null() {
            heap::free((*m).data.cast());
            heap::free(m.cast());
        }
        f
    }
}

// ── fmemopen ─────────────────────────────────────────────────────────────────

struct Fm {
    buf: *mut u8,
    size: usize,
    pos: usize,
    /// End of the data: `size` for reading modes, the written length otherwise.
    end: usize,
    append: bool,
    owned: bool,
    writable: bool,
}

unsafe extern "C" fn fm_read(ctx: *mut c_void, dst: *mut c_char, n: c_int) -> c_int {
    unsafe {
        let m = ctx.cast::<Fm>();
        let want = usize::try_from(n).unwrap_or(0);
        let k = want.min((*m).end.saturating_sub((*m).pos));
        core::ptr::copy_nonoverlapping((*m).buf.add((*m).pos), dst.cast::<u8>(), k);
        (*m).pos += k;
        c_int::try_from(k).unwrap_or(0)
    }
}

unsafe extern "C" fn fm_write(ctx: *mut c_void, src: *const c_char, n: c_int) -> c_int {
    unsafe {
        let m = ctx.cast::<Fm>();
        if !(*m).writable {
            return 0;
        }
        if (*m).append {
            (*m).pos = (*m).end;
        }
        let want = usize::try_from(n).unwrap_or(0);
        let k = want.min((*m).size.saturating_sub((*m).pos));
        core::ptr::copy_nonoverlapping(src.cast::<u8>(), (*m).buf.add((*m).pos), k);
        (*m).pos += k;
        (*m).end = (*m).end.max((*m).pos);
        if (*m).pos < (*m).size {
            *(*m).buf.add((*m).pos) = 0;
        }
        c_int::try_from(k).unwrap_or(0)
    }
}

unsafe extern "C" fn fm_seek(ctx: *mut c_void, off: i64, how: c_int) -> i64 {
    unsafe {
        let m = ctx.cast::<Fm>();
        let Some(base) = seek_base(how, (*m).pos, (*m).end) else {
            errno::set_errno(EINVAL);
            return -1;
        };
        match base.checked_add(off).and_then(|p| usize::try_from(p).ok()) {
            Some(p) if p <= (*m).size => {
                (*m).pos = p;
                i64::try_from(p).unwrap_or(-1)
            }
            _ => {
                errno::set_errno(EINVAL);
                -1
            }
        }
    }
}

unsafe extern "C" fn fm_close(ctx: *mut c_void) -> c_int {
    unsafe {
        let m = ctx.cast::<Fm>();
        if (*m).owned {
            heap::free((*m).buf.cast());
        }
        heap::free(ctx);
    }
    0
}

/// C `fmemopen` → nlist `_fmemopen`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fmemopen(
    buf: *mut c_void,
    size: usize,
    mode: *const c_char,
) -> *mut c_void {
    if mode.is_null() || size == 0 {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: NUL-terminated mode string from the guest.
    let first = unsafe { *mode }.cast_unsigned();
    let mut plus = false;
    let mut i = 1;
    loop {
        let c = unsafe { *mode.add(i) }.cast_unsigned();
        match c {
            0 => break,
            b'+' => plus = true,
            b'b' | b'x' => {}
            _ => {
                errno::set_errno(EINVAL);
                return core::ptr::null_mut();
            }
        }
        i += 1;
    }
    if !matches!(first, b'r' | b'w' | b'a') || (buf.is_null() && !plus) {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    unsafe {
        let owned = buf.is_null();
        let data = if owned {
            heap::calloc(size, 1).cast::<u8>()
        } else {
            buf.cast::<u8>()
        };
        let m = heap::malloc(core::mem::size_of::<Fm>()).cast::<Fm>();
        if data.is_null() || m.is_null() {
            if owned {
                heap::free(data.cast());
            }
            heap::free(m.cast());
            errno::set_errno(ENOMEM);
            return core::ptr::null_mut();
        }
        let (pos, end) = match first {
            b'r' => (0, size),
            b'w' => {
                *data = 0;
                (0, 0)
            }
            _ => {
                let mut n = 0;
                while n < size && *data.add(n) != 0 {
                    n += 1;
                }
                (n, n)
            }
        };
        m.write(Fm {
            buf: data,
            size,
            pos,
            end: if first == b'r' { size } else { end },
            append: first == b'a',
            owned,
            writable: first != b'r' || plus,
        });
        let readable = first == b'r' || plus;
        let f = new_cookie_stream(
            Cookie {
                ctx: m.cast(),
                read: readable.then_some(fm_read as _),
                write: Some(fm_write),
                seek: Some(fm_seek),
                close: Some(fm_close),
                sync: None,
            },
            (if readable { STREAM_READ } else { 0 }) | STREAM_WRITE,
            true,
        );
        if f.is_null() {
            fm_close(m.cast());
        }
        f
    }
}

// ── funopen ──────────────────────────────────────────────────────────────────

/// C `funopen` → nlist `_funopen`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn funopen(
    cookie: *const c_void,
    readfn: Option<unsafe extern "C" fn(*mut c_void, *mut c_char, c_int) -> c_int>,
    writefn: Option<unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int>,
    seekfn: Option<unsafe extern "C" fn(*mut c_void, i64, c_int) -> i64>,
    closefn: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
) -> *mut c_void {
    if readfn.is_none() && writefn.is_none() {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    let caps = (if readfn.is_some() { STREAM_READ } else { 0 })
        | (if writefn.is_some() { STREAM_WRITE } else { 0 });
    unsafe {
        new_cookie_stream(
            Cookie {
                ctx: cookie.cast_mut(),
                read: readfn,
                write: writefn,
                seek: seekfn,
                close: closefn,
                sync: None,
            },
            caps,
            false,
        )
    }
}
