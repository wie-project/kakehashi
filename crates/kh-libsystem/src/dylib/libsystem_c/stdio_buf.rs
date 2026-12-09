//! Buffered C stdio over raw descriptors (Darwin `FILE` behaviour recorded in
//! `tests/golden/stdiobuf`).
//!
//! Each stream owns one buffer, sized like Darwin picks it (4 KiB files, 16 KiB
//! pipes, 8 KiB sockets, 64 KiB character devices, 1 KiB terminals). Output is
//! fully buffered, line buffered (terminals) or unbuffered (`stderr`); writes
//! follow the BSD rule (fill the buffer, flush it, write whole blocks straight
//! through, buffer the remainder). `exit` flushes every open stream, `_exit`
//! does not. The `FILE` layout is private; the first words keep the values the
//! SDK's `getc_unlocked` / `putc_unlocked` macros expect so they always call
//! `__srget` / `__swbuf`.
//!
//! Each stream has its own recursive spin lock (`flockfile` holds it for a
//! thread, every entry point locks); output of two threads never interleaves inside a call.
//!
//! Bounded buffers addressed with checked pointer arithmetic: the lint allows
//! below are for the byte-moving loops, whose indices are bounded by `cap`.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::dylib::libsystem_c::posix;
use crate::kh_core::errno;
use crate::kh_core::heap;
use crate::kh_core::helpers::KH_HELPER_YIELD;
use crate::kh_core::sys;

const EOF: c_int = -1;
const EBADF: i32 = 9;
const EINVAL: i32 = 22;
const ENOMEM: i32 = 12;
const EINTR: i32 = 4;
const ESPIPE: i32 = 29;

const FILE_EOF: u32 = 1;
const FILE_ERR: u32 = 2;
/// Opened for reading / writing.
const FILE_RD: u32 = 4;
const FILE_WR: u32 = 8;
const FILE_APPEND: u32 = 16;
/// `buf` was allocated here (freed on close / `setvbuf`).
const FILE_OWNBUF: u32 = 32;
/// Buffering mode fixed (`setvbuf` or a std stream) — do not guess again.
const FILE_MODESET: u32 = 64;
/// `offset` holds the file position at the end of the last transfer.
const FILE_OFFV: u32 = 128;
/// Static `stdin` / `stdout` / `stderr` (never freed).
const FILE_STATIC: u32 = 256;
/// Stream was used with wide-character functions (`fwide` reports 1).
const FILE_WIDE: u32 = 512;
/// Stream was given a byte orientation by `fwide(-1)`.
const FILE_NARROW: u32 = 1024;

const MODE_FULL: u32 = 0;
const MODE_LINE: u32 = 1;
const MODE_NONE: u32 = 2;

/// Darwin `BUFSIZ`.
const BUFSIZ: usize = 1024;

/// Private `FILE`. See the module docs for the first words.
#[repr(C)]
pub(crate) struct FileStub {
    fd: c_int,
    flags: u32,
    /// Always 0: what `getc_unlocked` reads as `_r`.
    macro_r: c_int,
    /// Always -1: what `putc_unlocked` reads as `_w`.
    macro_w: c_int,
    buf: *mut u8,
    cap: usize,
    /// Unflushed output bytes in `buf`.
    wlen: usize,
    /// Read window `buf[rpos..rlen]`.
    rpos: usize,
    rlen: usize,
    /// File position after the last transfer (valid with `FILE_OFFV`).
    offset: i64,
    next: *mut FileStub,
    /// Pushed-back bytes (`ungetc`), newest last.
    ub: *mut u8,
    ub_len: usize,
    ub_cap: usize,
    /// Hold depth: 0 free, otherwise the owner's recursion count.
    lock: AtomicU32,
    mode: u32,
    /// Line returned by `fgetln`.
    line: *mut u8,
    line_cap: usize,
    /// `pthread_self` of the holder while `lock` is non-zero.
    owner: AtomicU64,
    /// Caller-supplied I/O functions (`funopen`, `fmemopen`, `open_memstream`).
    cookie: *mut Cookie,
}

macro_rules! std_file {
    ($fd:expr, $flags:expr, $mode:expr, $next:expr) => {
        FileStub {
            fd: $fd,
            flags: $flags,
            macro_r: 0,
            macro_w: -1,
            buf: core::ptr::null_mut(),
            cap: 0,
            wlen: 0,
            rpos: 0,
            rlen: 0,
            offset: 0,
            next: $next,
            ub: core::ptr::null_mut(),
            ub_len: 0,
            ub_cap: 0,
            lock: AtomicU32::new(0),
            mode: $mode,
            line: core::ptr::null_mut(),
            line_cap: 0,
            owner: AtomicU64::new(0),
            cookie: core::ptr::null_mut(),
        }
    };
}

static mut STDERR_FILE: FileStub = std_file!(
    2,
    FILE_WR | FILE_MODESET | FILE_STATIC,
    MODE_NONE,
    core::ptr::null_mut()
);
static mut STDOUT_FILE: FileStub = std_file!(
    1,
    FILE_WR | FILE_STATIC,
    MODE_FULL,
    core::ptr::addr_of_mut!(STDERR_FILE)
);
static mut STDIN_FILE: FileStub = std_file!(
    0,
    FILE_RD | FILE_STATIC,
    MODE_FULL,
    core::ptr::addr_of_mut!(STDOUT_FILE)
);

/// `FILE *__stdinp` → nlist `___stdinp`.
#[unsafe(export_name = "__stdinp")]
#[used]
static mut STDINP: *mut FileStub = core::ptr::addr_of_mut!(STDIN_FILE);
/// `FILE *__stdoutp` → nlist `___stdoutp`.
#[unsafe(export_name = "__stdoutp")]
#[used]
static mut STDOUTP: *mut FileStub = core::ptr::addr_of_mut!(STDOUT_FILE);
/// `FILE *__stderrp` → nlist `___stderrp`.
#[unsafe(export_name = "__stderrp")]
#[used]
static mut STDERRP: *mut FileStub = core::ptr::addr_of_mut!(STDERR_FILE);

/// Head of the list of open streams (stdin → stdout → stderr → opened ones).
static mut LIST_HEAD: *mut FileStub = core::ptr::addr_of_mut!(STDIN_FILE);
static LIST_LOCK: AtomicBool = AtomicBool::new(false);

fn yield_now() {
    // SAFETY: plain scheduler hint through the helper hypercall.
    let _ = unsafe { sys::helper0(KH_HELPER_YIELD) };
}

fn list_lock() {
    while LIST_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        yield_now();
    }
}

fn list_unlock() {
    LIST_LOCK.store(false, Ordering::Release);
}

/// Per-stream lock held for the duration of one stdio call.
struct Guard(*mut FileStub);

fn me() -> u64 {
    // SAFETY: only reads the calling thread's token.
    unsafe { crate::dylib::libsystem_pthread::pthread_self() as usize as u64 }
}

impl Guard {
    /// Takes the stream; a thread that already holds it (`flockfile`) re-enters.
    unsafe fn new(f: *mut FileStub) -> Self {
        let t = me();
        // SAFETY: `f` is a live stream.
        let (lock, owner) = unsafe { (&(*f).lock, &(*f).owner) };
        if lock.load(Ordering::Acquire) != 0 && owner.load(Ordering::Acquire) == t {
            lock.fetch_add(1, Ordering::Relaxed);
            return Guard(f);
        }
        while lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            yield_now();
        }
        owner.store(t, Ordering::Release);
        Guard(f)
    }

    /// `None` when another thread holds the stream.
    unsafe fn try_new(f: *mut FileStub) -> Option<Self> {
        let t = me();
        // SAFETY: `f` is a live stream.
        let (lock, owner) = unsafe { (&(*f).lock, &(*f).owner) };
        if lock.load(Ordering::Acquire) != 0 && owner.load(Ordering::Acquire) == t {
            lock.fetch_add(1, Ordering::Relaxed);
            return Some(Guard(f));
        }
        lock.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| {
                owner.store(t, Ordering::Release);
                Guard(f)
            })
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: the guard was created from a live stream.
        let (lock, owner) = unsafe { (&(*self.0).lock, &(*self.0).owner) };
        if lock.load(Ordering::Relaxed) <= 1 {
            owner.store(0, Ordering::Release);
            lock.store(0, Ordering::Release);
        } else {
            lock.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[inline]
fn cur_errno() -> i32 {
    errno::get_errno()
}

// ── buffer set-up ───────────────────────────────────────────────────────────

/// Darwin `S_IFMT` classes (mode word of `fstat`).
const S_IFMT: u32 = 0o170_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFSOCK: u32 = 0o140_000;

/// `(buffer size, line buffered)` for `fd`, as Darwin chooses.
unsafe fn buffer_shape(fd: c_int) -> (usize, bool) {
    let mut st = [0_u8; 144];
    if unsafe { posix::fstat(fd, st.as_mut_ptr().cast()) } != 0 {
        return (BUFSIZ, false);
    }
    // Darwin `struct stat`: st_dev (4), st_mode (2) at offset 4.
    let mode = u32::from(u16::from_le_bytes([st[4], st[5]]));
    match mode & S_IFMT {
        S_IFIFO => (16384, false),
        S_IFSOCK => (8192, false),
        S_IFCHR => {
            if unsafe { posix::isatty(fd) } == 1 {
                (BUFSIZ, true)
            } else {
                (65536, false)
            }
        }
        _ => (4096, false),
    }
}

/// Makes sure `f` has a buffer (unless unbuffered); `false` when it has none.
unsafe fn init_buf(f: *mut FileStub) -> bool {
    unsafe {
        if (*f).cap > 0 {
            return true;
        }
        if (*f).flags & FILE_MODESET == 0 {
            let (size, line) = buffer_shape((*f).fd);
            (*f).flags |= FILE_MODESET;
            if line {
                (*f).mode = MODE_LINE;
            }
            if (*f).mode != MODE_NONE {
                return alloc_buf(f, size);
            }
        }
        if (*f).mode == MODE_NONE {
            return false;
        }
        let (size, _) = buffer_shape((*f).fd);
        alloc_buf(f, size)
    }
}

unsafe fn alloc_buf(f: *mut FileStub, size: usize) -> bool {
    unsafe {
        let p = heap::malloc(size).cast::<u8>();
        if p.is_null() {
            (*f).mode = MODE_NONE;
            return false;
        }
        (*f).buf = p;
        (*f).cap = size;
        (*f).flags |= FILE_OWNBUF;
        true
    }
}

unsafe fn free_own_buf(f: *mut FileStub) {
    unsafe {
        if (*f).flags & FILE_OWNBUF != 0 && !(*f).buf.is_null() {
            heap::free((*f).buf.cast());
        }
        (*f).buf = core::ptr::null_mut();
        (*f).cap = 0;
        (*f).flags &= !FILE_OWNBUF;
    }
}

// ── raw I/O ─────────────────────────────────────────────────────────────────

/// I/O functions behind a stream that is not a descriptor.
#[repr(C)]
pub(crate) struct Cookie {
    pub(crate) ctx: *mut c_void,
    pub(crate) read: Option<unsafe extern "C" fn(*mut c_void, *mut c_char, c_int) -> c_int>,
    pub(crate) write: Option<unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int>,
    pub(crate) seek: Option<unsafe extern "C" fn(*mut c_void, i64, c_int) -> i64>,
    pub(crate) close: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    /// Called by `fflush` and before `close` once buffered output is out.
    pub(crate) sync: Option<unsafe extern "C" fn(*mut c_void)>,
}

/// `read(2)` on the descriptor or the stream's read function.
unsafe fn raw_read(f: *mut FileStub, dst: *mut u8, n: usize) -> isize {
    unsafe {
        let n = n.min(0x7fff_ffff);
        match (*f).cookie.as_ref() {
            None => posix::read((*f).fd, dst.cast(), n),
            Some(c) => {
                if let Some(r) = c.read {
                    r(c.ctx, dst.cast(), n as c_int) as isize
                } else {
                    errno::set_errno(EBADF);
                    -1
                }
            }
        }
    }
}

/// `write(2)` on the descriptor or the stream's write function.
unsafe fn raw_write(f: *mut FileStub, src: *const u8, n: usize) -> isize {
    unsafe {
        let n = n.min(0x7fff_ffff);
        match (*f).cookie.as_ref() {
            None => super::stdio::write((*f).fd, src.cast(), n),
            Some(c) => {
                if let Some(w) = c.write {
                    w(c.ctx, src.cast(), n as c_int) as isize
                } else {
                    errno::set_errno(EBADF);
                    -1
                }
            }
        }
    }
}

/// `lseek(2)` on the descriptor or the stream's seek function.
unsafe fn raw_seek(f: *mut FileStub, off: i64, how: c_int) -> i64 {
    unsafe {
        match (*f).cookie.as_ref() {
            None => posix::lseek((*f).fd, off, how),
            Some(c) => {
                if let Some(s) = c.seek {
                    s(c.ctx, off, how)
                } else {
                    errno::set_errno(ESPIPE);
                    -1
                }
            }
        }
    }
}

/// Creates a stream over caller-supplied functions (`unbuffered` writes go
/// straight through).
pub(crate) unsafe fn new_cookie_stream(cookie: Cookie, caps: u32, unbuffered: bool) -> *mut c_void {
    unsafe {
        let c = heap::malloc(core::mem::size_of::<Cookie>()).cast::<Cookie>();
        if c.is_null() {
            errno::set_errno(ENOMEM);
            return core::ptr::null_mut();
        }
        c.write(cookie);
        let f = new_stream(-1, caps);
        if f.is_null() {
            heap::free(c.cast());
            return core::ptr::null_mut();
        }
        (*f).cookie = c;
        if unbuffered {
            (*f).mode = MODE_NONE;
            (*f).flags |= FILE_MODESET;
        }
        f.cast()
    }
}

pub(crate) const STREAM_READ: u32 = FILE_RD;
pub(crate) const STREAM_WRITE: u32 = FILE_WR;

/// Writes all of `data` to the descriptor; `false` (with `errno`) on failure.
unsafe fn write_all(f: *mut FileStub, mut data: *const u8, mut n: usize) -> bool {
    unsafe {
        while n > 0 {
            let w = raw_write(f, data, n);
            if w < 0 {
                if cur_errno() == EINTR {
                    continue;
                }
                (*f).flags |= FILE_ERR;
                return false;
            }
            if w == 0 {
                (*f).flags |= FILE_ERR;
                if (*f).cookie.is_null() {
                    errno::set_errno(28); // ENOSPC
                }
                return false;
            }
            let w = w as usize;
            data = data.add(w);
            n -= w;
            if (*f).flags & FILE_OFFV != 0 {
                (*f).offset += w as i64;
            }
        }
        true
    }
}

/// Writes out the buffered output.
unsafe fn flush_write(f: *mut FileStub) -> bool {
    unsafe {
        if (*f).wlen == 0 {
            return true;
        }
        let n = (*f).wlen;
        (*f).wlen = 0;
        write_all(f, (*f).buf, n)
    }
}

/// Drops buffered input, moving the descriptor back over what was not consumed
/// (when it is seekable) so the file position matches what the program saw.
unsafe fn drop_read_buffer(f: *mut FileStub, seek_back: bool) {
    unsafe {
        let unread = (*f).rlen - (*f).rpos;
        if unread > 0
            && seek_back
            && raw_seek(f, -(unread as i64), 1) >= 0
            && (*f).flags & FILE_OFFV != 0
        {
            (*f).offset -= unread as i64;
        }
        (*f).rpos = 0;
        (*f).rlen = 0;
    }
}

/// Line-buffered output is pushed out before a read that may block.
unsafe fn flush_line_buffered(except: *mut FileStub) {
    list_lock();
    let mut p = unsafe { LIST_HEAD };
    while !p.is_null() {
        if p != except
            && unsafe { (*p).mode } == MODE_LINE
            && let Some(_g) = unsafe { Guard::try_new(p) }
        {
            unsafe { flush_write(p) };
        }
        p = unsafe { (*p).next };
    }
    list_unlock();
}

/// Reads one block into the buffer; `true` when bytes are available.
unsafe fn refill(f: *mut FileStub) -> bool {
    unsafe {
        if (*f).flags & FILE_RD == 0 {
            (*f).flags |= FILE_ERR;
            errno::set_errno(EBADF);
            return false;
        }
        if (*f).flags & FILE_EOF != 0 {
            return false; // sticky until clearerr / fseek
        }
        if (*f).wlen > 0 && !flush_write(f) {
            return false;
        }
        if !init_buf(f) && (*f).cap == 0 {
            // Unbuffered reads go one byte at a time.
            let p = heap::malloc(1).cast::<u8>();
            if p.is_null() {
                (*f).flags |= FILE_ERR;
                errno::set_errno(ENOMEM);
                return false;
            }
            (*f).buf = p;
            (*f).cap = 1;
            (*f).flags |= FILE_OWNBUF;
        }
        if (*f).mode != MODE_FULL {
            flush_line_buffered(f);
        }
        let n = loop {
            let n = raw_read(f, (*f).buf, (*f).cap);
            if n < 0 && cur_errno() == EINTR {
                continue;
            }
            break n;
        };
        if n < 0 {
            (*f).flags |= FILE_ERR;
            return false;
        }
        if n == 0 {
            (*f).flags |= FILE_EOF;
            return false;
        }
        (*f).rpos = 0;
        (*f).rlen = n as usize;
        if (*f).flags & FILE_OFFV != 0 {
            (*f).offset += n as i64;
        }
        true
    }
}

/// Next input byte, or `EOF`.
unsafe fn getc_locked(f: *mut FileStub) -> c_int {
    unsafe {
        if (*f).ub_len > 0 {
            (*f).ub_len -= 1;
            return c_int::from(*(*f).ub.add((*f).ub_len));
        }
        if (*f).rpos >= (*f).rlen && !refill(f) {
            return EOF;
        }
        let b = *(*f).buf.add((*f).rpos);
        (*f).rpos += 1;
        c_int::from(b)
    }
}

// ── output ──────────────────────────────────────────────────────────────────

/// Makes the stream writable: checks the mode, drops input read ahead.
unsafe fn prepare_write(f: *mut FileStub) -> bool {
    unsafe {
        if (*f).flags & FILE_WR == 0 {
            (*f).flags |= FILE_ERR;
            errno::set_errno(EBADF);
            return false;
        }
        if (*f).rlen > (*f).rpos || (*f).ub_len > 0 {
            drop_read_buffer(f, true);
            (*f).ub_len = 0;
        }
        (*f).rpos = 0;
        (*f).rlen = 0;
        true
    }
}

/// BSD rule for a fully buffered stream: fill the buffer and flush when the
/// data does not fit; write whole blocks straight through; buffer the rest.
unsafe fn put_buffered(f: *mut FileStub, mut data: *const u8, mut len: usize) -> usize {
    unsafe {
        let total = len;
        while len > 0 {
            let w = (*f).cap - (*f).wlen;
            if (*f).wlen > 0 && len > w {
                core::ptr::copy_nonoverlapping(data, (*f).buf.add((*f).wlen), w);
                (*f).wlen += w;
                data = data.add(w);
                len -= w;
                if !flush_write(f) {
                    return total - len - w;
                }
            } else if len >= (*f).cap {
                let n = len - len % (*f).cap;
                if !write_all(f, data, n) {
                    return total - len;
                }
                data = data.add(n);
                len -= n;
            } else {
                core::ptr::copy_nonoverlapping(data, (*f).buf.add((*f).wlen), len);
                (*f).wlen += len;
                len = 0;
            }
            if (*f).wlen == (*f).cap && len == 0 && (*f).cap > 0 {
                // Buffer exactly full: Darwin writes it out at once.
                if !flush_write(f) {
                    return total;
                }
            }
        }
        total
    }
}

/// Writes `len` bytes through the stream's buffering; returns bytes accepted.
unsafe fn write_locked(f: *mut FileStub, data: *const u8, len: usize) -> usize {
    unsafe {
        if len == 0 {
            return 0;
        }
        if !prepare_write(f) {
            return 0;
        }
        if !init_buf(f) {
            return if write_all(f, data, len) { len } else { 0 };
        }
        if (*f).mode == MODE_LINE {
            let tail = core::slice::from_raw_parts(data, len);
            if let Some(nl) = tail.iter().rposition(|b| *b == b'\n') {
                let head = nl + 1;
                let n1 = put_buffered(f, data, head);
                if n1 < head || !flush_write(f) {
                    return n1;
                }
                return head + put_buffered(f, data.add(head), len - head);
            }
        }
        put_buffered(f, data, len)
    }
}

/// `fwrite`-style write used by the printf family and `puts`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kh_stream_write(
    stream: *mut c_void,
    data: *const c_char,
    len: usize,
) -> isize {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return -1;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    let n = unsafe { write_locked(f, data.cast(), len) };
    if n < len { -1 } else { n as isize }
}

/// C `fputc` → nlist `_fputc`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fputc(c: c_int, stream: *mut c_void) -> c_int {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return EOF;
    }
    let f = stream.cast::<FileStub>();
    let b = [(c & 0xff) as u8];
    let _g = unsafe { Guard::new(f) };
    if unsafe { write_locked(f, b.as_ptr(), 1) } == 1 {
        c & 0xff
    } else {
        EOF
    }
}

/// C `putc` → nlist `_putc`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn putc(c: c_int, stream: *mut c_void) -> c_int {
    unsafe { fputc(c, stream) }
}

/// C `putchar` → nlist `_putchar`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn putchar(c: c_int) -> c_int {
    unsafe { fputc(c, STDOUTP.cast()) }
}

/// C `fputs` → nlist `_fputs`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fputs(s: *const c_char, stream: *mut c_void) -> c_int {
    if stream.is_null() || s.is_null() {
        errno::set_errno(EBADF);
        return EOF;
    }
    let f = stream.cast::<FileStub>();
    let n = unsafe { super::stdio::strlen(s) };
    let _g = unsafe { Guard::new(f) };
    if n == 0 || unsafe { write_locked(f, s.cast(), n) } == n {
        0
    } else {
        EOF
    }
}

/// Body of `puts` (exported from `stdio`).
pub(crate) unsafe fn puts_impl(s: *const c_char) -> c_int {
    if s.is_null() {
        errno::set_errno(14);
        return EOF;
    }
    let f = unsafe { STDOUTP };
    let n = unsafe { super::stdio::strlen(s) };
    let _g = unsafe { Guard::new(f) };
    let ok = unsafe {
        (n == 0 || write_locked(f, s.cast(), n) == n) && write_locked(f, b"\n".as_ptr(), 1) == 1
    };
    if ok { 10 } else { EOF }
}

/// C `fwrite` → nlist `_fwrite`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fwrite(
    ptr: *const c_void,
    size: usize,
    nitems: usize,
    stream: *mut c_void,
) -> usize {
    if stream.is_null() || size == 0 || nitems == 0 {
        return 0;
    }
    if ptr.is_null() {
        errno::set_errno(14);
        return 0;
    }
    let f = stream.cast::<FileStub>();
    let total = size.saturating_mul(nitems);
    let _g = unsafe { Guard::new(f) };
    let n = unsafe { write_locked(f, ptr.cast(), total) };
    n.checked_div(size).unwrap_or(0)
}

/// Darwin `___swbuf` (macro slow path of `putc_unlocked`).
#[unsafe(export_name = "__swbuf")]
pub(crate) unsafe extern "C" fn swbuf(c: c_int, stream: *mut c_void) -> c_int {
    if !stream.is_null() {
        unsafe { (*stream.cast::<FileStub>()).macro_w = -1 };
    }
    unsafe { fputc(c, stream) }
}

// ── input ───────────────────────────────────────────────────────────────────

/// Flags `stream` as failed (`ferror`), as a wide conversion error does.
/// Marks `stream` as wide oriented (unless it was fixed as byte oriented).
pub(crate) unsafe fn set_wide(stream: *mut c_void) {
    if !stream.is_null() {
        let f = stream.cast::<FileStub>();
        let _g = unsafe { Guard::new(f) };
        if unsafe { (*f).flags } & FILE_NARROW == 0 {
            unsafe { (*f).flags |= FILE_WIDE };
        }
    }
}

/// `fwide`: positive sets wide, negative sets byte, zero only asks. Returns the orientation.
pub(crate) unsafe fn orientation(stream: *mut c_void, mode: c_int) -> c_int {
    if stream.is_null() {
        return 0;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    let flags = unsafe { (*f).flags };
    if flags & (FILE_WIDE | FILE_NARROW) == 0 {
        if mode > 0 {
            unsafe { (*f).flags |= FILE_WIDE };
        } else if mode < 0 {
            unsafe { (*f).flags |= FILE_NARROW };
        }
    }
    let flags = unsafe { (*f).flags };
    if flags & FILE_WIDE != 0 {
        1
    } else if flags & FILE_NARROW != 0 {
        -1
    } else {
        0
    }
}

pub(crate) unsafe fn mark_error(stream: *mut c_void) {
    if !stream.is_null() {
        let f = stream.cast::<FileStub>();
        let _g = unsafe { Guard::new(f) };
        unsafe { (*f).flags |= FILE_ERR };
    }
}

/// C `fgetc` → nlist `_fgetc`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fgetc(stream: *mut c_void) -> c_int {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return EOF;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    unsafe { getc_locked(f) }
}

/// C `getc` → nlist `_getc`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getc(stream: *mut c_void) -> c_int {
    unsafe { fgetc(stream) }
}

/// Darwin `___srget` (macro slow path of `getc_unlocked`).
#[unsafe(export_name = "__srget")]
pub(crate) unsafe extern "C" fn srget(stream: *mut c_void) -> c_int {
    if !stream.is_null() {
        unsafe { (*stream.cast::<FileStub>()).macro_r = 0 };
    }
    unsafe { fgetc(stream) }
}

/// C `getchar` → nlist `_getchar`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getchar() -> c_int {
    unsafe { fgetc(stdin_stream()) }
}

/// BSD `fgetln` → nlist `_fgetln`: the next line with its newline, not NUL
/// terminated, valid until the next call on the stream.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fgetln(stream: *mut c_void, len: *mut usize) -> *mut c_char {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return core::ptr::null_mut();
    }
    let f = stream.cast::<FileStub>();
    // SAFETY: locked stream; the line buffer grows before it is written.
    unsafe {
        let _g = Guard::new(f);
        let mut n = 0_usize;
        loop {
            let c = getc_locked(f);
            if c == EOF {
                break;
            }
            if n == (*f).line_cap {
                let cap = ((*f).line_cap * 2).max(128);
                let grown = heap::realloc((*f).line.cast(), cap).cast::<u8>();
                if grown.is_null() {
                    errno::set_errno(ENOMEM);
                    n = 0;
                    break;
                }
                (*f).line = grown;
                (*f).line_cap = cap;
            }
            (*f).line.add(n).write(c as u8);
            n += 1;
            if c == c_int::from(b'\n') {
                break;
            }
        }
        if !len.is_null() {
            len.write(n);
        }
        if n == 0 {
            core::ptr::null_mut()
        } else {
            (*f).line.cast()
        }
    }
}

/// C `fgets` → nlist `_fgets`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fgets(
    s: *mut c_char,
    size: c_int,
    stream: *mut c_void,
) -> *mut c_char {
    if s.is_null() || stream.is_null() || size <= 0 {
        return core::ptr::null_mut();
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    let limit = (size - 1) as usize;
    if limit == 0 {
        unsafe { s.write(0) };
        return s;
    }
    let mut i = 0_usize;
    unsafe {
        while i < limit {
            if (*f).ub_len == 0 && (*f).rpos >= (*f).rlen && !refill(f) {
                break;
            }
            if (*f).ub_len > 0 {
                let c = getc_locked(f);
                s.add(i).write(c as u8 as c_char);
                i += 1;
                if c == c_int::from(b'\n') {
                    break;
                }
                continue;
            }
            let avail = core::slice::from_raw_parts((*f).buf.add((*f).rpos), (*f).rlen - (*f).rpos);
            let want = avail.len().min(limit - i);
            let (take, done) = match avail[..want].iter().position(|b| *b == b'\n') {
                Some(p) => (p + 1, true),
                None => (want, false),
            };
            core::ptr::copy_nonoverlapping(avail.as_ptr(), s.add(i).cast::<u8>(), take);
            (*f).rpos += take;
            i += take;
            if done {
                break;
            }
        }
        if i == 0 {
            return core::ptr::null_mut();
        }
        s.add(i).write(0);
    }
    s
}

/// C `getdelim` → nlist `_getdelim`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getdelim(
    lineptr: *mut *mut c_char,
    n: *mut usize,
    delim: c_int,
    stream: *mut c_void,
) -> isize {
    if lineptr.is_null() || n.is_null() || stream.is_null() {
        errno::set_errno(EINVAL);
        return -1;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    let delim_b = (delim & 0xff) as u8;
    unsafe {
        let mut cap = *n;
        let mut buf = *lineptr;
        if buf.is_null() || cap == 0 {
            cap = 128;
            buf = heap::malloc(cap).cast::<c_char>();
            if buf.is_null() {
                errno::set_errno(ENOMEM);
                return -1;
            }
            *lineptr = buf;
            *n = cap;
        }
        let mut len = 0_usize;
        loop {
            let ch = getc_locked(f);
            if ch < 0 {
                if len == 0 {
                    return -1;
                }
                break;
            }
            if len + 2 > cap {
                let new_cap = (cap * 2).max(len + 2).max(128);
                let nb = heap::realloc(buf.cast(), new_cap).cast::<c_char>();
                if nb.is_null() {
                    errno::set_errno(ENOMEM);
                    return -1;
                }
                buf = nb;
                cap = new_cap;
                *lineptr = buf;
                *n = cap;
            }
            buf.add(len).write(ch as u8 as c_char);
            len += 1;
            if ch as u8 == delim_b {
                break;
            }
        }
        buf.add(len).write(0);
        len as isize
    }
}

/// C `getline` → nlist `_getline`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getline(
    lineptr: *mut *mut c_char,
    n: *mut usize,
    stream: *mut c_void,
) -> isize {
    unsafe { getdelim(lineptr, n, c_int::from(b'\n'), stream) }
}

/// C `fread` → nlist `_fread`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fread(
    ptr: *mut c_void,
    size: usize,
    nitems: usize,
    stream: *mut c_void,
) -> usize {
    if stream.is_null() || size == 0 || nitems == 0 {
        return 0;
    }
    if ptr.is_null() {
        errno::set_errno(14);
        return 0;
    }
    let f = stream.cast::<FileStub>();
    let total = size.saturating_mul(nitems);
    let dst = ptr.cast::<u8>();
    let mut got = 0_usize;
    let _g = unsafe { Guard::new(f) };
    unsafe {
        while got < total {
            if (*f).ub_len > 0 {
                (*f).ub_len -= 1;
                *dst.add(got) = *(*f).ub.add((*f).ub_len);
                got += 1;
                continue;
            }
            if (*f).rpos < (*f).rlen {
                let n = ((*f).rlen - (*f).rpos).min(total - got);
                core::ptr::copy_nonoverlapping((*f).buf.add((*f).rpos), dst.add(got), n);
                (*f).rpos += n;
                got += n;
                continue;
            }
            // Large request on an empty buffer: read straight into the caller.
            if (*f).cap > 0
                && total - got >= (*f).cap
                && (*f).flags & (FILE_EOF | FILE_ERR) == 0
                && (*f).flags & FILE_RD != 0
            {
                if (*f).wlen > 0 && !flush_write(f) {
                    break;
                }
                let n = raw_read(f, dst.add(got), total - got);
                if n < 0 {
                    if cur_errno() == EINTR {
                        continue;
                    }
                    (*f).flags |= FILE_ERR;
                    break;
                }
                if n == 0 {
                    (*f).flags |= FILE_EOF;
                    break;
                }
                got += n as usize;
                if (*f).flags & FILE_OFFV != 0 {
                    (*f).offset += n as i64;
                }
                continue;
            }
            if !refill(f) {
                break;
            }
        }
    }
    got.checked_div(size).unwrap_or(0)
}

/// C `ungetc` → nlist `_ungetc` (unbounded pushback).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ungetc(c: c_int, stream: *mut c_void) -> c_int {
    if stream.is_null() || c == EOF {
        return EOF;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    unsafe {
        if (*f).flags & FILE_RD == 0 {
            errno::set_errno(EBADF);
            return EOF;
        }
        if (*f).wlen > 0 && !flush_write(f) {
            return EOF;
        }
        if (*f).ub_len == (*f).ub_cap {
            let new_cap = ((*f).ub_cap * 2).max(16);
            let p = heap::realloc((*f).ub.cast(), new_cap).cast::<u8>();
            if p.is_null() {
                errno::set_errno(ENOMEM);
                return EOF;
            }
            (*f).ub = p;
            (*f).ub_cap = new_cap;
        }
        *(*f).ub.add((*f).ub_len) = (c & 0xff) as u8;
        (*f).ub_len += 1;
        (*f).flags &= !FILE_EOF;
    }
    c & 0xff
}

// ── positioning ─────────────────────────────────────────────────────────────

/// Logical file position; `-1` (with `errno`) when the descriptor cannot seek.
unsafe fn tell_locked(f: *mut FileStub) -> i64 {
    unsafe {
        let base = if (*f).flags & FILE_OFFV != 0 {
            (*f).offset
        } else {
            let p = raw_seek(f, 0, 1);
            if p < 0 {
                return -1;
            }
            (*f).offset = p;
            (*f).flags |= FILE_OFFV;
            p
        };
        base + (*f).wlen as i64 - ((*f).rlen - (*f).rpos) as i64 - (*f).ub_len as i64
    }
}

/// C `fseek` → nlist `_fseek`.
///
/// `fseek(fp, 0, SEEK_CUR)` is a stream sync (flex filter chain after `dup2`
/// onto a pipe): flush, drop pushback, succeed even where `lseek` cannot.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fseek(stream: *mut c_void, offset: i64, whence: c_int) -> c_int {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return -1;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    unsafe {
        if !flush_write(f) {
            return -1;
        }
        if offset == 0 && whence == 1 {
            (*f).ub_len = 0;
            return 0;
        }
        let (target, how) = if whence == 1 {
            let cur = tell_locked(f);
            if cur < 0 {
                return -1;
            }
            (cur + offset, 0)
        } else {
            (offset, whence)
        };
        let pos = raw_seek(f, target, how);
        if pos < 0 {
            return -1;
        }
        (*f).rpos = 0;
        (*f).rlen = 0;
        (*f).ub_len = 0;
        (*f).flags &= !FILE_EOF;
        (*f).flags |= FILE_OFFV;
        (*f).offset = pos;
        0
    }
}

/// C `fseeko` → nlist `_fseeko`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fseeko(stream: *mut c_void, offset: i64, whence: c_int) -> c_int {
    unsafe { fseek(stream, offset, whence) }
}

/// C `ftell` → nlist `_ftell`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ftell(stream: *mut c_void) -> i64 {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return -1;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    unsafe { tell_locked(f) }
}

/// C `ftello` → nlist `_ftello`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ftello(stream: *mut c_void) -> i64 {
    unsafe { ftell(stream) }
}

/// C `rewind` → nlist `_rewind`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn rewind(stream: *mut c_void) {
    if stream.is_null() {
        return;
    }
    let _ = unsafe { fseek(stream, 0, 0) };
    unsafe { (*stream.cast::<FileStub>()).flags &= !(FILE_EOF | FILE_ERR) };
}

// ── flushing, buffering mode ────────────────────────────────────────────────

/// `fflush` of one stream.
unsafe fn flush_stream(f: *mut FileStub) -> bool {
    unsafe {
        let ok = flush_write(f);
        if (*f).rlen > (*f).rpos {
            // Input stream: give the unread bytes back to the descriptor.
            drop_read_buffer(f, true);
        }
        if let Some(c) = (*f).cookie.as_ref()
            && let Some(sync) = c.sync
        {
            sync(c.ctx);
        }
        ok
    }
}

/// C `fflush` → nlist `_fflush` (`NULL` flushes every output stream).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fflush(stream: *mut c_void) -> c_int {
    if stream.is_null() {
        let mut rc = 0;
        list_lock();
        let mut p = unsafe { LIST_HEAD };
        while !p.is_null() {
            let _g = unsafe { Guard::new(p) };
            if unsafe { (*p).wlen } > 0 && !unsafe { flush_write(p) } {
                rc = EOF;
            }
            p = unsafe { (*p).next };
        }
        list_unlock();
        return rc;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    if unsafe { flush_stream(f) } { 0 } else { EOF }
}

/// Flushes every stream at `exit` (skips one another thread is stuck in).
pub(crate) fn flush_all_at_exit() {
    list_lock();
    let mut p = unsafe { LIST_HEAD };
    while !p.is_null() {
        if let Some(_g) = unsafe { Guard::try_new(p) } {
            unsafe { flush_write(p) };
        }
        p = unsafe { (*p).next };
    }
    list_unlock();
}

/// C `setvbuf` → nlist `_setvbuf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setvbuf(
    stream: *mut c_void,
    buf: *mut c_char,
    mode: c_int,
    size: usize,
) -> c_int {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return EOF;
    }
    let new_mode = match mode {
        0 => MODE_FULL,
        1 => MODE_LINE,
        2 => MODE_NONE,
        _ => return EOF,
    };
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    unsafe {
        let _ = flush_write(f);
        drop_read_buffer(f, true);
        free_own_buf(f);
        (*f).mode = new_mode;
        (*f).flags |= FILE_MODESET;
        if new_mode != MODE_NONE && !buf.is_null() && size > 0 {
            (*f).buf = buf.cast();
            (*f).cap = size;
        } else if new_mode != MODE_NONE && size > 0 {
            alloc_buf(f, size);
        }
    }
    0
}

/// C `setbuf` → nlist `_setbuf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setbuf(stream: *mut c_void, buf: *mut c_char) {
    unsafe {
        if buf.is_null() {
            setvbuf(stream, buf, 2, 0);
        } else {
            setvbuf(stream, buf, 0, BUFSIZ);
        }
    }
}

/// C `setbuffer` → nlist `_setbuffer`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setbuffer(stream: *mut c_void, buf: *mut c_char, size: c_int) {
    unsafe {
        if buf.is_null() {
            setvbuf(stream, buf, 2, 0);
        } else {
            setvbuf(stream, buf, 0, usize::try_from(size).unwrap_or(0));
        }
    }
}

/// C `setlinebuf` → nlist `_setlinebuf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setlinebuf(stream: *mut c_void) -> c_int {
    unsafe { setvbuf(stream, core::ptr::null_mut(), 1, 0) }
}

/// C `fpurge` → nlist `_fpurge`: discards buffered data in both directions.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fpurge(stream: *mut c_void) -> c_int {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return EOF;
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    unsafe {
        (*f).wlen = 0;
        (*f).rpos = 0;
        (*f).rlen = 0;
        (*f).ub_len = 0;
    }
    0
}

// ── open / close ────────────────────────────────────────────────────────────

/// Darwin open flags (matches runtime translation).
const O_RDONLY: c_int = 0;
const O_WRONLY: c_int = 1;
const O_RDWR: c_int = 2;
const O_APPEND: c_int = 0x0008;
const O_CREAT: c_int = 0x0200;
const O_TRUNC: c_int = 0x0400;
const O_EXCL: c_int = 0x0800;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;

/// Parses an `fopen` mode string into open flags, creation mode and the
/// stream's read/write capabilities.
fn parse_mode(mode: *const c_char) -> Option<(c_int, c_int, u32)> {
    if mode.is_null() {
        return None;
    }
    // SAFETY: NUL-terminated mode string from the guest.
    let first = unsafe { *mode }.cast_unsigned();
    if !matches!(first, b'r' | b'w' | b'a') {
        return None;
    }
    let mut plus = false;
    let mut excl = false;
    let mut i = 1_usize;
    while i < 8 {
        // SAFETY: stop at the NUL.
        let c = unsafe { (*mode.add(i)).cast_unsigned() };
        if c == 0 {
            break;
        }
        if c == b'+' {
            plus = true;
        }
        if c == b'x' {
            excl = true;
        }
        i += 1;
    }
    // `x` (exclusive create) only means something when the mode creates a file.
    let x = if excl && first != b'r' { O_EXCL } else { 0 };
    Some(match (first, plus) {
        (b'r', false) => (O_RDONLY, 0, FILE_RD),
        (b'r', true) => (O_RDWR, 0, FILE_RD | FILE_WR),
        (b'w', false) => (O_WRONLY | O_CREAT | O_TRUNC | x, 0o666, FILE_WR),
        (b'w', true) => (O_RDWR | O_CREAT | O_TRUNC | x, 0o666, FILE_RD | FILE_WR),
        (_, false) => (
            O_WRONLY | O_CREAT | O_APPEND | x,
            0o666,
            FILE_WR | FILE_APPEND,
        ),
        (_, true) => (
            O_RDWR | O_CREAT | O_APPEND | x,
            0o666,
            FILE_RD | FILE_WR | FILE_APPEND,
        ),
    })
}

/// Allocates a stream over `fd` and links it into the open list.
unsafe fn new_stream(fd: c_int, caps: u32) -> *mut FileStub {
    unsafe {
        let raw = heap::malloc(core::mem::size_of::<FileStub>()).cast::<FileStub>();
        if raw.is_null() {
            errno::set_errno(ENOMEM);
            return core::ptr::null_mut();
        }
        raw.write(std_file!(fd, caps, MODE_FULL, core::ptr::null_mut()));
        list_lock();
        (*raw).next = LIST_HEAD;
        LIST_HEAD = raw;
        list_unlock();
        raw
    }
}

/// C `fopen` → nlist `_fopen`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void {
    let Some((flags, creat, caps)) = parse_mode(mode) else {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    };
    if path.is_null() {
        errno::set_errno(14);
        return core::ptr::null_mut();
    }
    let fd = unsafe { posix::kh_open_impl(path, flags, creat) };
    if fd < 0 {
        return core::ptr::null_mut();
    }
    let f = unsafe { new_stream(fd, caps) };
    if f.is_null() {
        unsafe { posix::close(fd) };
    }
    f.cast()
}

/// Darwin `$DARWIN_EXTSN` variant of `fopen`.
#[unsafe(export_name = "fopen$DARWIN_EXTSN")]
pub(crate) unsafe extern "C" fn fopen_darwin_extsn(
    path: *const c_char,
    mode: *const c_char,
) -> *mut c_void {
    unsafe { fopen(path, mode) }
}

/// Darwin `$DARWIN_EXTSN` variants (what `_DARWIN_C_SOURCE` programs link).
#[unsafe(export_name = "fdopen$DARWIN_EXTSN")]
pub(crate) unsafe extern "C" fn fdopen_darwin_extsn(fd: c_int, mode: *const c_char) -> *mut c_void {
    unsafe { fdopen(fd, mode) }
}

/// See [`fdopen_darwin_extsn`].
#[unsafe(export_name = "freopen$DARWIN_EXTSN")]
pub(crate) unsafe extern "C" fn freopen_darwin_extsn(
    path: *const c_char,
    mode: *const c_char,
    stream: *mut c_void,
) -> *mut c_void {
    unsafe { freopen(path, mode, stream) }
}

/// C `fdopen` → nlist `_fdopen`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fdopen(fd: c_int, mode: *const c_char) -> *mut c_void {
    let Some((_, _, caps)) = parse_mode(mode) else {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    };
    if fd < 0 {
        errno::set_errno(EBADF);
        return core::ptr::null_mut();
    }
    // The mode must fit how the descriptor was opened, and "a" makes writes append.
    let fl = unsafe { posix::kh_fcntl_impl(fd, F_GETFL as c_int, 0) };
    if fl < 0 {
        return core::ptr::null_mut();
    }
    let acc = fl & 3;
    let wants_read = caps & FILE_RD != 0;
    let wants_write = caps & FILE_WR != 0;
    if (wants_read && acc == O_WRONLY) || (wants_write && acc == O_RDONLY) {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    if caps & FILE_APPEND != 0 && fl & O_APPEND == 0 {
        unsafe {
            posix::kh_fcntl_impl(
                fd,
                F_SETFL as c_int,
                u64::from((fl | O_APPEND).cast_unsigned()),
            )
        };
    }
    unsafe { new_stream(fd, caps) }.cast()
}

/// C `fclose` → nlist `_fclose`.
///
/// The descriptor is closed even for the std streams (Apple flex does
/// `fclose(stdout)` then `wait()` so a pipe reader sees EOF).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fclose(stream: *mut c_void) -> c_int {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return EOF;
    }
    let f = stream.cast::<FileStub>();
    unsafe {
        let g = Guard::new(f);
        let flushed = flush_write(f);
        let fd = (*f).fd;
        let mut rc = if fd >= 0 { posix::close(fd) } else { 0 };
        if let Some(c) = (*f).cookie.as_ref() {
            if let Some(sync) = c.sync {
                sync(c.ctx);
            }
            if let Some(close) = c.close {
                rc = close(c.ctx);
            }
            heap::free((*f).cookie.cast());
            (*f).cookie = core::ptr::null_mut();
        }
        (*f).fd = -1;
        (*f).flags |= FILE_EOF;
        (*f).wlen = 0;
        (*f).rpos = 0;
        (*f).rlen = 0;
        free_own_buf(f);
        if !(*f).line.is_null() {
            heap::free((*f).line.cast());
            (*f).line = core::ptr::null_mut();
            (*f).line_cap = 0;
        }
        if !(*f).ub.is_null() {
            heap::free((*f).ub.cast());
            (*f).ub = core::ptr::null_mut();
            (*f).ub_len = 0;
            (*f).ub_cap = 0;
        }
        if (*f).flags & FILE_STATIC != 0 {
            drop(g);
        } else {
            list_lock();
            let mut pp = core::ptr::addr_of_mut!(LIST_HEAD);
            while !(*pp).is_null() {
                if *pp == f {
                    *pp = (*f).next;
                    break;
                }
                pp = core::ptr::addr_of_mut!((**pp).next);
            }
            list_unlock();
            core::mem::forget(g);
            heap::free(stream);
        }
        if flushed && rc >= 0 { 0 } else { EOF }
    }
}

/// C `freopen` → nlist `_freopen`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn freopen(
    path: *const c_char,
    mode: *const c_char,
    stream: *mut c_void,
) -> *mut c_void {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return core::ptr::null_mut();
    }
    let Some((flags, creat, caps)) = parse_mode(mode) else {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    };
    if path.is_null() {
        errno::set_errno(14);
        return core::ptr::null_mut();
    }
    let f = stream.cast::<FileStub>();
    let _g = unsafe { Guard::new(f) };
    unsafe {
        let _ = flush_write(f);
        let old_fd = (*f).fd;
        let std_slot = if f == core::ptr::addr_of_mut!(STDIN_FILE) {
            Some(0)
        } else if f == core::ptr::addr_of_mut!(STDOUT_FILE) {
            Some(1)
        } else if f == core::ptr::addr_of_mut!(STDERR_FILE) {
            Some(2)
        } else {
            None
        };
        let new_fd = posix::kh_open_impl(path, flags, creat);
        if new_fd < 0 {
            return core::ptr::null_mut();
        }
        let keep_fd = if let Some(slot) = std_slot {
            // Keep fileno(stdin/out/err) as 0/1/2 so a later `dup2(pipe, 1)`
            // (flex filter chain) captures FILE writes.
            if new_fd != slot {
                let rc = posix::dup2(new_fd, slot);
                let _ = posix::close(new_fd);
                if rc < 0 {
                    return core::ptr::null_mut();
                }
            }
            slot
        } else {
            if old_fd >= 0 && old_fd != new_fd {
                let _ = posix::close(old_fd);
            }
            new_fd
        };
        (*f).fd = keep_fd;
        (*f).flags = ((*f).flags & (FILE_STATIC | FILE_OWNBUF | FILE_MODESET)) | caps;
        (*f).wlen = 0;
        (*f).rpos = 0;
        (*f).rlen = 0;
        (*f).ub_len = 0;
        (*f).offset = 0;
    }
    stream
}

/// C `fileno` → nlist `_fileno`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fileno(stream: *mut c_void) -> c_int {
    if stream.is_null() {
        errno::set_errno(EBADF);
        return -1;
    }
    let fd = unsafe { (*stream.cast::<FileStub>()).fd };
    if fd < 0 {
        errno::set_errno(EBADF);
    }
    fd
}

/// C `feof` → nlist `_feof`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn feof(stream: *mut c_void) -> c_int {
    if stream.is_null() {
        return 0;
    }
    c_int::from(unsafe { (*stream.cast::<FileStub>()).flags } & FILE_EOF != 0)
}

/// C `ferror` → nlist `_ferror`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ferror(stream: *mut c_void) -> c_int {
    if stream.is_null() {
        return 0;
    }
    c_int::from(unsafe { (*stream.cast::<FileStub>()).flags } & FILE_ERR != 0)
}

/// C `clearerr` → nlist `_clearerr`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn clearerr(stream: *mut c_void) {
    if !stream.is_null() {
        unsafe { (*stream.cast::<FileStub>()).flags &= !(FILE_EOF | FILE_ERR) };
    }
}

/// The process `stdin` / `stdout` streams (for the wide-character helpers).
pub(crate) fn stdin_stream() -> *mut c_void {
    // SAFETY: `STDINP` only ever points at the static stream.
    unsafe { STDINP.cast() }
}

/// See [`stdin_stream`].
pub(crate) fn stdout_stream() -> *mut c_void {
    // SAFETY: `STDOUTP` only ever points at the static stream.
    unsafe { STDOUTP.cast() }
}

/// C `flockfile` → nlist `_flockfile`: the calling thread holds the stream
/// until the matching `funlockfile`; stdio calls it makes meanwhile re-enter.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn flockfile(stream: *mut c_void) {
    core::mem::forget(unsafe { Guard::new(stream.cast()) });
}

/// C `funlockfile` → nlist `_funlockfile`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn funlockfile(stream: *mut c_void) {
    let f: *mut FileStub = stream.cast();
    // SAFETY: the caller holds the stream (flockfile), so `f` is live.
    if unsafe {
        (*f).lock.load(Ordering::Relaxed) != 0 && (*f).owner.load(Ordering::Relaxed) == me()
    } {
        drop(Guard(f));
    }
}

/// C `ftrylockfile` → nlist `_ftrylockfile` (0 = locked).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ftrylockfile(stream: *mut c_void) -> c_int {
    match unsafe { Guard::try_new(stream.cast()) } {
        Some(g) => {
            core::mem::forget(g);
            0
        }
        None => 1,
    }
}

#[allow(dead_code)]
const _: i32 = ESPIPE;
