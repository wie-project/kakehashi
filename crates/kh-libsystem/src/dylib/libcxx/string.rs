//! Freestanding `std::basic_string<char>` (+ `__next_prime`) for Apple arm64 libc++.
//!
//! Verified against host `sizeof`/byte dumps (CLT): 24-byte SSO, alternate
//! layout (`_LIBCPP_ABI_ALTERNATE_STRING_LAYOUT`):
//!
//! * **Short** (≤22): chars at offset 0; size in **last byte** (`rep[23]`);
//!   `is_long` = bit 7 of last byte clear.
//! * **Long**: `data*` @0, `size` @8, `cap | (1<<63)` @16 (`is_long` = MSB).
//!
//! Spec sources: public layout observation + libc++ docs (not a paste of
//! libc++ sources). Trace-first methods only.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::ptr_as_ptr
)]

use core::ffi::{c_char, c_void};
use core::ptr;

use crate::kh_core::heap::{free, malloc};
use crate::kh_core::trace;

const REP_SIZE: usize = 24;
/// Max payload chars in short mode (room for NUL in 23-byte buffer).
const SSO_CAP: usize = 22;
/// Long-mode flag: high bit of capacity word (Apple LE alternate layout).
const LONG_FLAG: usize = 1_usize << 63;

#[inline]
fn bytes(this: *const c_void) -> *const u8 {
    this.cast()
}

#[inline]
fn bytes_mut(this: *mut c_void) -> *mut u8 {
    this.cast()
}

#[inline]
fn is_long(this: *const c_void) -> bool {
    // Last byte high bit set ⇔ long (cap's MSB in LE).
    unsafe { *bytes(this).add(23) & 0x80 != 0 }
}

#[inline]
fn short_size(this: *const c_void) -> usize {
    usize::from(unsafe { *bytes(this).add(23) } & 0x7f)
}

#[inline]
fn long_size(this: *const c_void) -> usize {
    unsafe { this.cast::<usize>().add(1).read() }
}

#[inline]
fn long_data(this: *const c_void) -> *mut u8 {
    unsafe { this.cast::<*mut u8>().read() }
}

#[inline]
fn long_cap(this: *const c_void) -> usize {
    unsafe { this.cast::<usize>().add(2).read() & !LONG_FLAG }
}

fn zero_rep(this: *mut c_void) {
    unsafe {
        ptr::write_bytes(bytes_mut(this), 0, REP_SIZE);
    }
}

fn set_empty_short(this: *mut c_void) {
    zero_rep(this);
}

fn set_short(this: *mut c_void, s: *const u8, len: usize) {
    let len = len.min(SSO_CAP);
    zero_rep(this);
    unsafe {
        if len > 0 && !s.is_null() {
            ptr::copy_nonoverlapping(s, bytes_mut(this), len);
        }
        // NUL after payload (inline buffer is 23 bytes: 0..22).
        bytes_mut(this).add(len).write(0);
        bytes_mut(this)
            .add(23)
            .write(u8::try_from(len).unwrap_or(0));
    }
}

/// Apple libc++ `__min_cap` for `char` on arm64 alternate layout: 23.
/// (`(sizeof(__long)-1)/sizeof(char)` → 23; SSO holds `__min_cap-1` = 22.)
const MIN_CAP: usize = 23;
/// Host `__alignment` for `basic_string` growth (see SDK `string` `__recommend`).
const STR_ALIGN: usize = 8;

/// Apple `basic_string::__recommend(s)` — **usable** capacity to request.
///
/// From MacOSX.sdk `string` (verified against host dumps):
/// ```text
/// if s < __min_cap: return __min_cap - 1
/// guess = align_it<8>(s + 1) - 1
/// if guess == __min_cap: guess += __endian_factor   // LE alternate: 1
/// return guess
/// ```
/// Then allocate `recommend + 1` and `__set_long_cap(allocation.count)`.
/// `capacity()` = `__get_long_cap() - 1`.
fn recommend(s: usize) -> usize {
    if s < MIN_CAP {
        return MIN_CAP.saturating_sub(1);
    }
    // align_it<8>(s+1) - 1
    let aligned = s
        .saturating_add(1)
        .saturating_add(STR_ALIGN.saturating_sub(1))
        & !(STR_ALIGN.saturating_sub(1));
    let mut guess = aligned.saturating_sub(1);
    // LE + ALTERNATE_STRING_LAYOUT: __endian_factor = 1
    if guess == MIN_CAP {
        guess = guess.saturating_add(1);
    }
    guess
}

/// Allocation size (bytes including NUL) for a long string holding `len` chars.
///
/// Equals host `allocate(__recommend(len) + 1)` then `__set_long_cap(count)`.
fn recommend_long_alloc(len: usize) -> usize {
    recommend(len).saturating_add(1).max(2)
}

fn set_long(this: *mut c_void, s: *const u8, len: usize) {
    // Capacity word = allocation size (incl. NUL); matches host field dump.
    let cap = recommend_long_alloc(len);
    let p = unsafe { malloc(cap) }.cast::<u8>();
    if p.is_null() {
        trace::force_note(b"[kh-libsystem] basic_string OOM\n");
        unsafe {
            crate::kh_core::process::exit_now(1);
        }
    }
    unsafe {
        if len > 0 && !s.is_null() {
            ptr::copy_nonoverlapping(s, p, len);
        }
        p.add(len).write(0);
        this.cast::<*mut u8>().write(p);
        this.cast::<usize>().add(1).write(len);
        this.cast::<usize>().add(2).write(cap | LONG_FLAG);
    }
}

fn dispose(this: *mut c_void) {
    if this.is_null() {
        return;
    }
    if is_long(this) {
        let p = long_data(this);
        if !p.is_null() {
            unsafe {
                free(p.cast());
            }
        }
    }
    set_empty_short(this);
}

fn current_len(this: *const c_void) -> usize {
    if is_long(this) {
        long_size(this)
    } else {
        short_size(this)
    }
}

fn current_data(this: *const c_void) -> *const u8 {
    if is_long(this) {
        long_data(this).cast_const()
    } else {
        bytes(this)
    }
}

/// `capacity()`: what fits without reallocating.
fn capacity(this: *const c_void) -> usize {
    if is_long(this) {
        long_cap(this).saturating_sub(1)
    } else {
        SSO_CAP
    }
}

fn data_mut(this: *mut c_void) -> *mut u8 {
    current_data(this).cast_mut()
}

fn set_size(this: *mut c_void, len: usize) {
    // SAFETY: a string object; `len` fits its capacity.
    unsafe {
        if is_long(this) {
            this.cast::<usize>().add(1).write(len);
        } else {
            bytes_mut(this)
                .add(23)
                .write(u8::try_from(len).unwrap_or(0));
        }
    }
}

fn allocate(count: usize) -> *mut u8 {
    // SAFETY: plain allocation.
    let p = unsafe { malloc(count) }.cast::<u8>();
    if p.is_null() {
        trace::force_note(b"[kh-libsystem] basic_string OOM\n");
        // SAFETY: never returns.
        unsafe { crate::kh_core::process::exit_now(1) };
    }
    p
}

/// Move the string to a buffer of `usable` chars, with `[pos, pos + n_del)`
/// replaced by `n_add` chars that `write` fills in. The old buffer is read
/// before it is freed, so `write` may copy from it.
fn reallocate(
    this: *mut c_void,
    usable: usize,
    pos: usize,
    n_del: usize,
    n_add: usize,
    write: impl FnOnce(*mut u8),
) {
    let len = current_len(this);
    let tail = len.saturating_sub(pos).saturating_sub(n_del);
    let new_len = pos + n_add + tail;
    let count = usable.saturating_add(1);
    let p = allocate(count);
    let old = current_data(this);
    // SAFETY: `count > new_len`; the ranges lie inside the two buffers.
    unsafe {
        ptr::copy_nonoverlapping(old, p, pos);
        write(p.add(pos));
        ptr::copy_nonoverlapping(old.add(pos + n_del), p.add(pos + n_add), tail);
        p.add(new_len).write(0);
        if is_long(this) {
            free(long_data(this).cast());
        }
        this.cast::<*mut u8>().write(p);
        this.cast::<usize>().add(1).write(new_len);
        this.cast::<usize>().add(2).write(count | LONG_FLAG);
    }
}

/// What `splice` puts into the string.
#[derive(Clone, Copy)]
enum Source {
    /// Chars that may lie inside the string itself.
    Chars(*const u8),
    Fill(u8),
}

/// Replace `n_del` chars at `pos` with `n_add` chars. The buffer stays where it
/// is while the result fits the capacity: programs keep pointers into it.
fn splice(this: *mut c_void, pos: usize, n_del: usize, source: Source, n_add: usize) {
    if this.is_null() {
        return;
    }
    let len = current_len(this);
    let pos = pos.min(len);
    let n_del = n_del.min(len - pos);
    let tail = len - pos - n_del;
    let new_len = (pos + tail).saturating_add(n_add);
    let cap = capacity(this);

    // A source inside the string would move under our feet: keep a copy.
    let copy = match source {
        Source::Chars(from) if !from.is_null() && n_add != 0 && new_len <= cap => {
            let start = current_data(this).addr();
            let overlaps = from.addr() < start + cap + 1 && from.addr() + n_add > start;
            overlaps.then(|| {
                let copy = allocate(n_add);
                // SAFETY: `n_add` readable chars.
                unsafe { ptr::copy_nonoverlapping(from, copy, n_add) };
                copy
            })
        }
        _ => None,
    };
    let write = |to: *mut u8| {
        // SAFETY: room for `n_add` chars at `to`.
        unsafe {
            match source {
                Source::Fill(ch) => ptr::write_bytes(to, ch, n_add),
                Source::Chars(from) if from.is_null() => ptr::write_bytes(to, 0, n_add),
                Source::Chars(from) => {
                    ptr::copy(copy.map_or(from, <*mut u8>::cast_const), to, n_add);
                }
            }
        }
    };

    if new_len <= cap {
        let p = data_mut(this);
        // SAFETY: the result and its NUL fit the buffer.
        unsafe {
            if n_add != n_del {
                ptr::copy(p.add(pos + n_del), p.add(pos + n_add), tail);
            }
            write(p.add(pos));
            p.add(new_len).write(0);
        }
        set_size(this, new_len);
    } else {
        let usable = recommend(new_len.max(cap.saturating_mul(2)));
        reallocate(this, usable, pos, n_del, n_add, write);
    }
    if let Some(copy) = copy {
        // SAFETY: allocated above.
        unsafe { free(copy.cast()) };
    }
}

/// Make a string out of uninitialized storage.
fn construct(this: *mut c_void, s: *const u8, len: usize) {
    if len <= SSO_CAP {
        set_short(this, s, len);
    } else {
        set_long(this, s, len);
    }
}

fn assign_bytes(this: *mut c_void, s: *const u8, len: usize) {
    splice(this, 0, usize::MAX, Source::Chars(s), len);
}

/// Length of a freestanding `basic_string` (for `std::filesystem::path`).
pub(crate) fn string_len(this: *const c_void) -> usize {
    if this.is_null() { 0 } else { current_len(this) }
}

/// Data pointer (not necessarily NUL-terminated beyond `string_len`).
pub(crate) fn string_data(this: *const c_void) -> *const u8 {
    if this.is_null() {
        core::ptr::null()
    } else {
        current_data(this)
    }
}

/// Assign bytes into a freestanding `basic_string`.
pub(crate) fn string_assign_bytes(this: *mut c_void, s: *const u8, len: usize) {
    assign_bytes(this, s, len);
}

/// Copy-construct / assign string contents from another string.
pub(crate) fn string_copy_from(dst: *mut c_void, src: *const c_void) {
    if dst.is_null() {
        return;
    }
    if src.is_null() {
        assign_bytes(dst, core::ptr::null(), 0);
        return;
    }
    assign_bytes(dst, current_data(src), current_len(src));
}

/// Empty short string into `this`.
pub(crate) fn string_clear(this: *mut c_void) {
    if this.is_null() {
        return;
    }
    dispose(this);
}

fn cstr_len(s: *const c_char) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut n = 0_usize;
    unsafe {
        while *s.add(n) != 0 {
            n = n.saturating_add(1);
            if n > 1 << 28 {
                break;
            }
        }
    }
    n
}

// ── exports ─────────────────────────────────────────────────────────────────

/// `assign(char const*, size_t)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm")]
pub(crate) unsafe extern "C" fn string_assign_ptr_len(
    this: *mut c_void,
    s: *const c_char,
    n: usize,
) -> *mut c_void {
    assign_bytes(this, s.cast(), n);
    this
}

/// `assign(char const*)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKc")]
pub(crate) unsafe extern "C" fn string_assign_cstr(
    this: *mut c_void,
    s: *const c_char,
) -> *mut c_void {
    assign_bytes(this, s.cast(), cstr_len(s));
    this
}

/// destructor
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev")]
pub(crate) unsafe extern "C" fn string_dtor(this: *mut c_void) {
    dispose(this);
}

/// `__init(char const*, size_t)`: construct from `n` chars.
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm")]
pub(crate) unsafe extern "C" fn string_init(this: *mut c_void, s: *const c_char, n: usize) {
    if !this.is_null() {
        construct(this, s.cast(), n);
    }
}

/// `append(char const*, size_t)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm")]
pub(crate) unsafe extern "C" fn string_append_ptr_len(
    this: *mut c_void,
    s: *const c_char,
    n: usize,
) -> *mut c_void {
    splice(this, usize::MAX, 0, Source::Chars(s.cast()), n);
    this
}

/// `append(char const*)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc")]
pub(crate) unsafe extern "C" fn string_append_cstr(
    this: *mut c_void,
    s: *const c_char,
) -> *mut c_void {
    unsafe { string_append_ptr_len(this, s, cstr_len(s)) }
}

/// `append(size_t, char)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEmc")]
pub(crate) unsafe extern "C" fn string_append_n_char(
    this: *mut c_void,
    n: usize,
    ch: c_char,
) -> *mut c_void {
    splice(this, usize::MAX, 0, Source::Fill(ch as u8), n);
    this
}

/// `push_back(char)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc")]
pub(crate) unsafe extern "C" fn string_push_back(this: *mut c_void, ch: c_char) {
    splice(this, usize::MAX, 0, Source::Fill(ch as u8), 1);
}

/// `operator=(char)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSEc")]
pub(crate) unsafe extern "C" fn string_assign_char(this: *mut c_void, ch: c_char) -> *mut c_void {
    splice(this, 0, usize::MAX, Source::Fill(ch as u8), 1);
    this
}

/// `operator=(basic_string const&)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_")]
pub(crate) unsafe extern "C" fn string_copy_assign(
    this: *mut c_void,
    other: *const c_void,
) -> *mut c_void {
    if this.is_null() || other.is_null() || core::ptr::eq(this, other.cast_mut()) {
        return this;
    }
    assign_bytes(this, current_data(other), current_len(other));
    this
}

/// `reserve(size_t)`: only ever grows.
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7reserveEm")]
pub(crate) unsafe extern "C" fn string_reserve(this: *mut c_void, res: usize) {
    if !this.is_null() && res > capacity(this) {
        reallocate(this, recommend(res), current_len(this), 0, 0, |_| {});
    }
}

/// `__grow_by(old_cap, delta_cap, old_sz, n_copy, n_del, n_add)`
///
/// Matches Apple libc++ ABIv1 dylib export (see SDK `string`):
/// - allocate new long buffer with growth;
/// - copy prefix `n_copy`, leave hole of `n_add`, copy tail after `n_del`;
/// - set long pointer + capacity;
/// - **does not set size** (caller / `__grow_by_without_replace` does).
///
/// Previous soft only `reserve()`'d — wrong layout for insert/replace and
/// short→long growth used by inlined `push_back` when building LTO strings.
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9__grow_byEmmmmmm")]
pub(crate) unsafe extern "C" fn string_grow_by(
    this: *mut c_void,
    old_cap: usize,
    delta_cap: usize,
    old_sz: usize,
    n_copy: usize,
    n_del: usize,
    n_add: usize,
) {
    if this.is_null() {
        return;
    }
    let n_copy = n_copy.min(old_sz);
    let after_del = old_sz.saturating_sub(n_copy).saturating_sub(n_del);
    // Host `__grow_by` (SDK string ~2560):
    //   __cap = recommend(max(old_cap+delta, 2*old_cap))
    //   allocate(__cap + 1); __set_long_cap(allocation.count)
    //   if (old_cap + 1 != __min_cap) deallocate(old, old_cap + 1)
    //   does NOT set size
    // `old_cap` is usable `capacity()`, not the raw field.
    let want = old_cap
        .saturating_add(delta_cap)
        .max(old_cap.saturating_mul(2));
    let new_sz_min = n_copy.saturating_add(n_add).saturating_add(after_del);
    let usable = recommend(want.max(new_sz_min));
    let alloc_count = usable.saturating_add(1);

    let was_long = is_long(this);
    let old_ptr = current_data(this);
    let p = unsafe { malloc(alloc_count) }.cast::<u8>();
    if p.is_null() {
        trace::force_note(b"[kh-libsystem] __grow_by OOM\n");
        unsafe {
            crate::kh_core::process::exit_now(1);
        }
    }
    unsafe {
        if n_copy > 0 && !old_ptr.is_null() {
            ptr::copy_nonoverlapping(old_ptr, p, n_copy);
        }
        // Hole [n_copy, n_copy+n_add) left for caller; zero so accidental
        // reads are NULs not freelist junk.
        if n_add > 0 {
            ptr::write_bytes(p.add(n_copy), 0, n_add);
        }
        if after_del > 0 && !old_ptr.is_null() {
            let src_off = n_copy.saturating_add(n_del);
            let dst_off = n_copy.saturating_add(n_add);
            ptr::copy_nonoverlapping(old_ptr.add(src_off), p.add(dst_off), after_del);
        }
        // NUL after current logical content (caller may extend into hole).
        let provisional = n_copy.saturating_add(after_del);
        if provisional < alloc_count {
            p.add(provisional).write(0);
        }
    }
    if was_long {
        let old_data = long_data(this);
        // Host: if (__old_cap + 1 != __min_cap) deallocate — short was never
        // heap-allocated. `old_cap` is usable capacity (22 for short).
        if !old_data.is_null() && old_cap.saturating_add(1) != MIN_CAP {
            unsafe {
                free(old_data.cast());
            }
        }
    }
    // Install long rep: data*, size UNCHANGED (ABI), cap|FLAG.
    // Capacity word = allocation count (host `__set_long_cap(allocation.count)`).
    unsafe {
        this.cast::<*mut u8>().write(p);
        // Keep existing size word if already long; if short, write old_sz as a
        // safe provisional (callers that use without_replace overwrite anyway).
        if !was_long {
            this.cast::<usize>().add(1).write(old_sz);
        }
        this.cast::<usize>().add(2).write(alloc_count | LONG_FLAG);
    }
}

/// `__grow_by_and_replace(old_cap, delta_cap, old_sz, n_copy, n_del, n_add, new_stuff)`
///
/// Like `__grow_by` but also copies `n_add` chars from `new_stuff` into the hole
/// and sets size = n_copy + n_add + tail. Exported by Apple libc++ ABIv1.
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE21__grow_by_and_replaceEmmmmmmPKc")]
pub(crate) unsafe extern "C" fn string_grow_by_and_replace(
    this: *mut c_void,
    old_cap: usize,
    delta_cap: usize,
    old_sz: usize,
    n_copy: usize,
    n_del: usize,
    n_add: usize,
    new_stuff: *const c_char,
) {
    if this.is_null() {
        return;
    }
    let n_copy = n_copy.min(old_sz);
    let after_del = old_sz.saturating_sub(n_copy).saturating_sub(n_del);
    let new_sz = n_copy.saturating_add(n_add).saturating_add(after_del);
    // Same growth formula as host `__grow_by_and_replace`.
    let want = old_cap
        .saturating_add(delta_cap)
        .max(old_cap.saturating_mul(2));
    let usable = recommend(want.max(new_sz));
    let alloc_count = usable.saturating_add(1);
    let was_long = is_long(this);
    let old_ptr = current_data(this);
    let p = unsafe { malloc(alloc_count) }.cast::<u8>();
    if p.is_null() {
        trace::force_note(b"[kh-libsystem] __grow_by_and_replace OOM\n");
        unsafe {
            crate::kh_core::process::exit_now(1);
        }
    }
    unsafe {
        if n_copy > 0 && !old_ptr.is_null() {
            ptr::copy_nonoverlapping(old_ptr, p, n_copy);
        }
        if n_add > 0 && !new_stuff.is_null() {
            ptr::copy_nonoverlapping(new_stuff.cast::<u8>(), p.add(n_copy), n_add);
        } else if n_add > 0 {
            ptr::write_bytes(p.add(n_copy), 0, n_add);
        }
        if after_del > 0 && !old_ptr.is_null() {
            let src_off = n_copy.saturating_add(n_del);
            let dst_off = n_copy.saturating_add(n_add);
            ptr::copy_nonoverlapping(old_ptr.add(src_off), p.add(dst_off), after_del);
        }
        p.add(new_sz).write(0);
    }
    if was_long {
        let old_data = long_data(this);
        if !old_data.is_null() && old_cap.saturating_add(1) != MIN_CAP {
            unsafe {
                free(old_data.cast());
            }
        }
    }
    unsafe {
        this.cast::<*mut u8>().write(p);
        this.cast::<usize>().add(1).write(new_sz);
        this.cast::<usize>().add(2).write(alloc_count | LONG_FLAG);
    }
}

/// `resize(size_t, char)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6resizeEmc")]
pub(crate) unsafe extern "C" fn string_resize(this: *mut c_void, n: usize, ch: c_char) {
    if this.is_null() {
        return;
    }
    let old = current_len(this);
    if n < old {
        splice(this, n, old - n, Source::Fill(0), 0);
    } else {
        splice(this, old, 0, Source::Fill(ch as u8), n - old);
    }
}

/// `at(size_t)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE2atEm")]
pub(crate) unsafe extern "C" fn string_at(this: *mut c_void, pos: usize) -> *mut c_char {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    let len = current_len(this);
    if pos >= len {
        trace::force_note(b"[kh-libsystem] basic_string::at OOB\n");
        unsafe {
            crate::kh_core::process::exit_now(1);
        }
    }
    unsafe { current_data(this).add(pos).cast_mut().cast() }
}

/// const `at`
#[unsafe(export_name = "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE2atEm")]
pub(crate) unsafe extern "C" fn string_at_const(this: *const c_void, pos: usize) -> *const c_char {
    unsafe { string_at(this.cast_mut(), pos) }.cast_const()
}

/// `basic_string(string const&, pos, n, allocator)` — substring ctor (C2).
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2ERKS5_mmRKS4_")]
pub(crate) unsafe extern "C" fn string_ctor_substr(
    this: *mut c_void,
    other: *const c_void,
    pos: usize,
    n: usize,
    _alloc: *const c_void,
) {
    if this.is_null() {
        return;
    }
    zero_rep(this);
    if other.is_null() {
        return;
    }
    let olen = current_len(other);
    if pos >= olen {
        return;
    }
    let take = n.min(olen.saturating_sub(pos));
    // SAFETY: `pos` is inside the source.
    construct(this, unsafe { current_data(other).add(pos) }, take);
}

/// Same substring ctor, complete-object C1 alias (some TUs).
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_mmRKS4_")]
pub(crate) unsafe extern "C" fn string_ctor_substr_c1(
    this: *mut c_void,
    other: *const c_void,
    pos: usize,
    n: usize,
    alloc: *const c_void,
) {
    unsafe {
        string_ctor_substr(this, other, pos, n, alloc);
    }
}

/// `insert(size_t, char const*, size_t)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKcm")]
pub(crate) unsafe extern "C" fn string_insert_ptr_len(
    this: *mut c_void,
    pos: usize,
    s: *const c_char,
    n: usize,
) -> *mut c_void {
    splice(this, pos, 0, Source::Chars(s.cast()), n);
    this
}

/// `insert(size_t, char const*)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKc")]
pub(crate) unsafe extern "C" fn string_insert_cstr(
    this: *mut c_void,
    pos: usize,
    s: *const c_char,
) -> *mut c_void {
    unsafe { string_insert_ptr_len(this, pos, s, cstr_len(s)) }
}

/// `insert(size_t, size_t, char)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmmc")]
pub(crate) unsafe extern "C" fn string_insert_n_char(
    this: *mut c_void,
    pos: usize,
    n: usize,
    ch: c_char,
) -> *mut c_void {
    splice(this, pos, 0, Source::Fill(ch as u8), n);
    this
}

/// `insert(__wrap_iter<char const*>, char)` → returns iterator (pointer).
///
/// Observed: libtapi / `ld-classic` TBD parse (G4). `__wrap_iter` is a
/// pointer-sized iterator over the string buffer.
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertENS_11__wrap_iterIPKcEEc")]
pub(crate) unsafe extern "C" fn string_insert_iter_char(
    this: *mut c_void,
    pos_it: *const c_char,
    ch: c_char,
) -> *mut c_char {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    let data = current_data(this);
    let len = current_len(this);
    let pos = if pos_it.is_null() || data.is_null() {
        len
    } else {
        let off = pos_it.addr().saturating_sub(data.addr());
        off.min(len)
    };
    let one = [ch as u8];
    unsafe {
        let _ = string_insert_ptr_len(this, pos, one.as_ptr().cast(), 1);
    }
    // Return iterator to inserted char.
    let new_data = current_data(this);
    if new_data.is_null() {
        return core::ptr::null_mut();
    }
    unsafe { new_data.add(pos).cast_mut().cast() }
}

/// `erase(size_t, size_t)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5eraseEmm")]
pub(crate) unsafe extern "C" fn string_erase(
    this: *mut c_void,
    pos: usize,
    n: usize,
) -> *mut c_void {
    splice(this, pos, n, Source::Fill(0), 0);
    this
}

/// `replace(size_t, size_t, char const*, size_t)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7replaceEmmPKcm")]
pub(crate) unsafe extern "C" fn string_replace_ptr_len(
    this: *mut c_void,
    pos: usize,
    n1: usize,
    s: *const c_char,
    n2: usize,
) -> *mut c_void {
    splice(this, pos, n1, Source::Chars(s.cast()), n2);
    this
}

/// `replace(size_t, size_t, char const*)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7replaceEmmPKc")]
pub(crate) unsafe extern "C" fn string_replace_cstr(
    this: *mut c_void,
    pos: usize,
    n1: usize,
    s: *const c_char,
) -> *mut c_void {
    unsafe { string_replace_ptr_len(this, pos, n1, s, cstr_len(s)) }
}

/// `append(string const&, pos, n)`
#[unsafe(export_name = "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_mm")]
pub(crate) unsafe extern "C" fn string_append_substr(
    this: *mut c_void,
    other: *const c_void,
    pos: usize,
    n: usize,
) -> *mut c_void {
    if other.is_null() {
        return this;
    }
    let olen = current_len(other);
    if pos >= olen {
        return this;
    }
    let take = n.min(olen.saturating_sub(pos));
    let src = unsafe { current_data(other).add(pos) };
    unsafe { string_append_ptr_len(this, src.cast(), take) }
}

/// 24-byte `basic_string` blob returned by value (AArch64 C ABI → sret in `x8`).
///
/// Must **not** take the result pointer as a normal argument: callers pass the
/// C-string in `x0`; treating `x0` as sret wrote into RO string literals (SIGSEGV).
#[repr(C)]
pub(crate) struct StringRep {
    bytes: [u8; REP_SIZE],
}

impl StringRep {
    /// Empty short string (all zeros under Apple alternate layout).
    #[inline]
    pub(crate) const fn empty() -> Self {
        Self {
            bytes: [0_u8; REP_SIZE],
        }
    }

    /// Build a returned-by-value string from a byte slice (copy).
    #[inline]
    pub(crate) fn from_ptr_len(data: *const u8, len: usize) -> Self {
        let mut out = Self::empty();
        let p = out.bytes.as_mut_ptr().cast::<c_void>();
        zero_rep(p);
        if !data.is_null() && len > 0 {
            construct(p, data, len);
        }
        out
    }
}

/// `operator+` free: `string operator+(char const*, string const&)`
#[unsafe(export_name = "_ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EEPKS6_RKS9_")]
pub(crate) unsafe extern "C" fn string_op_add_cstr_string(
    lhs: *const c_char,
    rhs: *const c_void,
) -> StringRep {
    let mut out = StringRep {
        bytes: [0_u8; REP_SIZE],
    };
    let p = out.bytes.as_mut_ptr().cast::<c_void>();
    zero_rep(p);
    let ln = cstr_len(lhs);
    assign_bytes(p, lhs.cast(), ln);
    if !rhs.is_null() {
        let rn = current_len(rhs);
        unsafe {
            let _ = string_append_ptr_len(p, current_data(rhs).cast(), rn);
        }
    }
    out
}

/// Format decimal into `buf` (NUL-terminated); returns length without NUL.
fn fmt_u64_dec(mut v: u64, buf: &mut [u8]) -> usize {
    // Max u64 decimal digits = 20 + NUL.
    if buf.len() < 2 {
        return 0;
    }
    let mut tmp = [0_u8; 20];
    let mut n = 0_usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < tmp.len() {
            let d = (v % 10) as u8;
            tmp[n] = b'0' + d;
            n = n.saturating_add(1);
            v /= 10;
        }
        // reverse digits in place
        let mut i = 0;
        let mut j = n.saturating_sub(1);
        while i < j {
            tmp.swap(i, j);
            i = i.saturating_add(1);
            j = j.saturating_sub(1);
        }
    }
    let cap = buf.len().saturating_sub(1).min(n);
    if cap > 0 {
        buf[..cap].copy_from_slice(&tmp[..cap]);
    }
    if let Some(slot) = buf.get_mut(cap) {
        *slot = 0;
    }
    cap
}

fn string_from_u64(v: u64) -> StringRep {
    let mut out = StringRep {
        bytes: [0_u8; REP_SIZE],
    };
    let mut digs = [0_u8; 24];
    let n = fmt_u64_dec(v, &mut digs);
    let p = out.bytes.as_mut_ptr().cast::<c_void>();
    assign_bytes(p, digs.as_ptr(), n);
    out
}

fn string_from_i64(v: i64) -> StringRep {
    if v >= 0 {
        return string_from_u64(v as u64);
    }
    // Negative: '-' + abs (careful with i64::MIN)
    let mut out = StringRep {
        bytes: [0_u8; REP_SIZE],
    };
    let mut digs = [0_u8; 24];
    digs[0] = b'-';
    let mag = v.unsigned_abs();
    let n = fmt_u64_dec(mag, &mut digs[1..]).saturating_add(1);
    let p = out.bytes.as_mut_ptr().cast::<c_void>();
    assign_bytes(p, digs.as_ptr(), n);
    out
}

/// `std::to_string(unsigned int)` — observed Apple clang -cc1.
#[unsafe(export_name = "_ZNSt3__19to_stringEj")]
pub(crate) unsafe extern "C" fn to_string_uint(v: u32) -> StringRep {
    string_from_u64(u64::from(v))
}

/// `std::to_string(int)`
#[unsafe(export_name = "_ZNSt3__19to_stringEi")]
pub(crate) unsafe extern "C" fn to_string_int(v: i32) -> StringRep {
    string_from_i64(i64::from(v))
}

/// `std::to_string(unsigned long)` (LP64 = u64)
#[unsafe(export_name = "_ZNSt3__19to_stringEm")]
pub(crate) unsafe extern "C" fn to_string_ulong(v: u64) -> StringRep {
    string_from_u64(v)
}

/// `std::to_string(long)`
#[unsafe(export_name = "_ZNSt3__19to_stringEl")]
pub(crate) unsafe extern "C" fn to_string_long(v: i64) -> StringRep {
    string_from_i64(v)
}

/// `std::to_string(unsigned long long)`
#[unsafe(export_name = "_ZNSt3__19to_stringEy")]
pub(crate) unsafe extern "C" fn to_string_ull(v: u64) -> StringRep {
    string_from_u64(v)
}

/// `std::to_string(long long)`
#[unsafe(export_name = "_ZNSt3__19to_stringEx")]
pub(crate) unsafe extern "C" fn to_string_ll(v: i64) -> StringRep {
    string_from_i64(v)
}

/// `std::to_string(double)` — soft integer truncation (libLTO import).
#[unsafe(export_name = "_ZNSt3__19to_stringEd")]
pub(crate) unsafe extern "C" fn to_string_double(v: f64) -> StringRep {
    // Soft integer part; `1.844…e19` ≈ u64::MAX without `u64 as f64`.
    let neg = v < 0.0;
    let abs = if neg { -v } else { v };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let whole = if abs >= 1.844_674_407_370_955_2e19 {
        u64::MAX
    } else {
        abs as u64
    };
    if neg {
        // negate carefully
        if whole == 0 {
            string_from_i64(0)
        } else if whole > (i64::MAX as u64) {
            string_from_i64(i64::MIN)
        } else {
            string_from_i64(-(whole as i64))
        }
    } else if whole > (i64::MAX as u64) {
        string_from_u64(whole)
    } else {
        string_from_i64(whole as i64)
    }
}

/// `std::to_string(float)` — soft integer truncation (libLTO import).
#[unsafe(export_name = "_ZNSt3__19to_stringEf")]
pub(crate) unsafe extern "C" fn to_string_float(v: f32) -> StringRep {
    unsafe { to_string_double(f64::from(v)) }
}

/// `std::stoi(string const&, size_t* idx, int base)` — Apple `ld-classic` (G4).
///
/// Mangled: `_ZNSt3__14stoiERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPmi`
#[unsafe(export_name = "_ZNSt3__14stoiERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEPmi")]
pub(crate) unsafe extern "C" fn stoi_string(s: *const c_void, idx: *mut usize, base: i32) -> i32 {
    if s.is_null() {
        return 0;
    }
    let data = current_data(s);
    let len = current_len(s);
    let (val, consumed) = parse_i32_prefix(data, len, base);
    if !idx.is_null() {
        unsafe {
            idx.write(consumed);
        }
    }
    val
}

/// Parse a C++ `stoi`-style integer prefix from `data[0..len]`.
fn parse_i32_prefix(data: *const u8, len: usize, base: i32) -> (i32, usize) {
    if data.is_null() || len == 0 {
        return (0, 0);
    }
    let mut i = 0_usize;
    // skip whitespace
    while i < len {
        let b = unsafe { data.add(i).read() };
        if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
            break;
        }
        i = i.saturating_add(1);
    }
    let start = i;
    let mut neg = false;
    if i < len {
        let b = unsafe { data.add(i).read() };
        if b == b'+' || b == b'-' {
            neg = b == b'-';
            i = i.saturating_add(1);
        }
    }
    let mut base_u = base;
    if base_u == 0 {
        if i < len && unsafe { data.add(i).read() } == b'0' {
            if i + 1 < len {
                let n = unsafe { data.add(i + 1).read() };
                if n == b'x' || n == b'X' {
                    base_u = 16;
                    i = i.saturating_add(2);
                } else {
                    base_u = 8;
                }
            } else {
                base_u = 8;
            }
        } else {
            base_u = 10;
        }
    } else if base_u == 16
        && i + 1 < len
        && unsafe { data.add(i).read() } == b'0'
        && matches!(unsafe { data.add(i + 1).read() }, b'x' | b'X')
    {
        i = i.saturating_add(2);
    }
    if !(2..=36).contains(&base_u) {
        return (0, start);
    }
    let radix = base_u as u32;
    let mut acc: i64 = 0;
    let mut any = false;
    while i < len {
        let b = unsafe { data.add(i).read() };
        let digit = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'z' => u32::from(b - b'a') + 10,
            b'A'..=b'Z' => u32::from(b - b'A') + 10,
            _ => break,
        };
        if digit >= radix {
            break;
        }
        any = true;
        acc = acc
            .saturating_mul(i64::from(radix))
            .saturating_add(i64::from(digit));
        i = i.saturating_add(1);
    }
    if !any {
        return (0, start);
    }
    if neg {
        acc = -acc;
    }
    let clamped = acc.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    (clamped, i)
}

/// `std::__1::__next_prime(size_t)` — bucket count helper for unordered_* .
/// nlist `__ZNSt3__112__next_primeEm`
#[unsafe(export_name = "_ZNSt3__112__next_primeEm")]
pub(crate) unsafe extern "C" fn next_prime(n: usize) -> usize {
    if n <= 2 {
        return 2;
    }
    let mut x = n | 1; // odd
    loop {
        if is_prime(x) {
            return x;
        }
        x = x.saturating_add(2);
        if x < n {
            // overflow wrap — fall back
            return n.max(2);
        }
    }
}

fn is_prime(n: usize) -> bool {
    if n < 2 {
        return false;
    }
    if n.is_multiple_of(2) {
        return n == 2;
    }
    let mut d = 3_usize;
    while d.saturating_mul(d) <= n {
        if n.is_multiple_of(d) {
            return false;
        }
        d = d.saturating_add(2);
    }
    true
}
