//! libdispatch (GCD). Semaphores, `dispatch_once` and `dispatch_time` follow
//! `tests/golden/locks`; queues and groups still run blocks on the calling
//! thread.

#![allow(unused_imports)]
#![allow(
    static_mut_refs,
    non_snake_case,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::manual_c_str_literals,
    clippy::many_single_char_names,
    clippy::missing_safety_doc,
    clippy::not_unsafe_ptr_arg_deref,
    clippy::too_many_arguments,
    clippy::used_underscore_binding
)]

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

use crate::dylib::libsystem_pthread::futex::{self, Deadline};
use crate::dylib::libsystem_pthread::semaphore::{Semaphore, Wait};
use crate::kh_core::heap::{free, malloc};

type DispatchApplyFn = Option<unsafe extern "C" fn(*mut c_void, usize)>;

type DispatchFn = Option<unsafe extern "C" fn(*mut c_void)>;

/// Opaque queue / group tokens (non-null unique soft pointers).
static DISPATCH_MAIN_Q: AtomicI32 = AtomicI32::new(1);
static DISPATCH_GROUP_TOKEN: AtomicI32 = AtomicI32::new(1);

#[inline]
fn soft_token(counter: &AtomicI32) -> *mut c_void {
    let n = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    // Non-null fake pointer in PAGEZERO-ish high half of low 32-bit? Prefer
    // high bit set so ptr_usable checks that need PAGEZERO still pass if used.
    ((0x1_0000_0000_usize).wrapping_add(n as usize)) as *mut c_void
}

/// `dispatch_get_global_queue` → soft queue token.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_get_global_queue(
    _identifier: isize,
    _flags: usize,
) -> *mut c_void {
    soft_token(&DISPATCH_MAIN_Q)
}

/// `dispatch_queue_create` → soft queue token.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_queue_create(
    _label: *const c_char,
    _attr: *const c_void,
) -> *mut c_void {
    soft_token(&DISPATCH_MAIN_Q)
}

/// `dispatch_sync` — run block immediately.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_sync(queue: *mut c_void, block: *mut c_void) {
    let _ = queue;
    // Block layout: invoke function pointer at +16 on Darwin arm64 ABI-ish;
    // we only support direct function pointers passed as the block body via
    // clang's block literal: call through a known soft path.
    // Prefer treating `block` as a function pointer taking no args (common
    // for pure C blocks after invoke slot). If null, no-op.
    if block.is_null() {
        return;
    }
    // SAFETY: soft — guest block invoke. Clang block layout: `invoke` at +16.
    unsafe {
        let invoke = block_invoke_ptr(block);
        if !invoke.is_null() {
            let f: DispatchFn = core::mem::transmute(invoke);
            if let Some(func) = f {
                func(block);
            }
        }
    }
}

/// Read the `invoke` function pointer from a Darwin block object (+16).
#[inline]
unsafe fn block_invoke_ptr(block: *mut c_void) -> *mut c_void {
    // SAFETY: soft layout; unaligned-safe read of pointer-sized field.
    unsafe {
        let slot = block.cast::<u8>().add(16);
        let mut raw = [0_u8; 8];
        core::ptr::copy_nonoverlapping(slot, raw.as_mut_ptr(), 8);
        // arm64e guests store the invoke pointer signed; calling it unsigned-ly
        // would fault, so drop the signature.
        crate::kh_core::sys::strip_ptrauth_ia(usize::from_ne_bytes(raw)) as *mut c_void
    }
}

/// `dispatch_group_create` → soft group token.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_create() -> *mut c_void {
    soft_token(&DISPATCH_GROUP_TOKEN)
}

/// `dispatch_group_async` — run block immediately (soft).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_async(
    group: *mut c_void,
    queue: *mut c_void,
    block: *mut c_void,
) {
    let _ = group;
    unsafe {
        dispatch_sync(queue, block);
    }
}

/// `dispatch_group_wait` → 0 (done).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_wait(group: *mut c_void, _timeout: u64) -> isize {
    let _ = group;
    0
}

/// `dispatch_apply` — run serially `iterations` times.
///
/// Real GCD accepts `queue == NULL` (global concurrent). Soft ignores the
/// queue and always runs on the calling thread so modern Apple `ld`
/// `checkUndefines` still populates its local undef vector (it drives the
/// collect via `dispatch_apply` + a stack block).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_apply(
    iterations: usize,
    queue: *mut c_void,
    block: *mut c_void,
) {
    let _ = queue;
    if block.is_null() || iterations == 0 {
        return;
    }
    // Cap runaway iteration counts from corrupted options (soft).
    let iters = iterations.min(1 << 20);
    // Block invoke for apply takes (block, index).
    unsafe {
        let invoke = block_invoke_ptr(block);
        if invoke.is_null() {
            return;
        }
        let f: DispatchApplyFn = core::mem::transmute(invoke);
        if let Some(func) = f {
            let mut idx = 0_usize;
            while idx < iters {
                func(block, idx);
                idx = idx.saturating_add(1);
            }
        }
    }
}

// ── time ────────────────────────────────────────────────────────────────────
//
// `dispatch_time_t` is opaque to programs: 0 is now, all ones is forever, an
// uptime in nanoseconds otherwise, with the top bit marking a wall clock time.

const FOREVER: u64 = u64::MAX;
const WALL: u64 = 1 << 63;

fn shifted(base: u64, delta: i64) -> u64 {
    base.saturating_add_signed(delta).clamp(1, WALL - 1)
}

/// `dispatch_time(when, delta)`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_time(when: u64, delta: i64) -> u64 {
    match when {
        FOREVER => FOREVER,
        0 => shifted(futex::uptime_ns(), delta),
        _ if when & WALL != 0 => WALL | shifted(when & !WALL, delta),
        _ => shifted(when, delta),
    }
}

/// `dispatch_walltime(timespec, delta)`; NULL is now.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_walltime(when: *const i64, delta: i64) -> u64 {
    let base = if when.is_null() {
        futex::wall_ns()
    } else {
        // SAFETY: guest `struct timespec`.
        let (seconds, nanos) = unsafe { (when.read(), when.add(1).read()) };
        u64::try_from(seconds.saturating_mul(1_000_000_000).saturating_add(nanos)).unwrap_or(0)
    };
    WALL | shifted(base, delta)
}

fn deadline(when: u64) -> Deadline {
    match when {
        FOREVER => Deadline::Never,
        _ if when & WALL != 0 => Deadline::Wall(when & !WALL),
        _ => Deadline::Uptime(when),
    }
}

// ── semaphores ──────────────────────────────────────────────────────────────

/// A `dispatch_semaphore_t`. Live ones are listed so that `dispatch_release`
/// can tell them from the queue and group tokens.
struct Object {
    semaphore: Semaphore,
    references: AtomicU32,
    next: *mut Object,
}

static mut OBJECTS: *mut Object = core::ptr::null_mut();
static OBJECTS_LOCK: AtomicU32 = AtomicU32::new(0);

/// Run `f` on the link that points to `object`, if it is listed.
unsafe fn with_object(object: *mut c_void, f: impl FnOnce(*mut *mut Object)) {
    // SAFETY: the list is only touched under the lock.
    unsafe {
        let _held = futex::lock(&OBJECTS_LOCK);
        let mut link = &raw mut OBJECTS;
        while !(*link).is_null() {
            if (*link).cast::<c_void>() == object {
                f(link);
                return;
            }
            link = &raw mut (**link).next;
        }
    }
}

/// `dispatch_semaphore_create`; NULL for a negative value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_semaphore_create(value: isize) -> *mut c_void {
    if value < 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: fresh allocation, listed under the lock.
    unsafe {
        let object = malloc(size_of::<Object>()).cast::<Object>();
        if object.is_null() {
            return core::ptr::null_mut();
        }
        let semaphore = Semaphore::new();
        semaphore.set(u32::try_from(value).unwrap_or(u32::MAX));
        let _held = futex::lock(&OBJECTS_LOCK);
        object.write(Object {
            semaphore,
            references: AtomicU32::new(1),
            next: OBJECTS,
        });
        OBJECTS = object;
        object.cast()
    }
}

/// `dispatch_semaphore_signal`: non-zero when a thread was woken.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_semaphore_signal(object: *mut c_void) -> isize {
    // SAFETY: a semaphore from `dispatch_semaphore_create`, or NULL.
    unsafe { object.cast::<Object>().as_ref() }.map_or(0, |o| isize::from(o.semaphore.signal()))
}

/// `dispatch_semaphore_wait`: 0 once a unit is taken, non-zero on timeout.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_semaphore_wait(
    object: *mut c_void,
    timeout: u64,
) -> isize {
    // SAFETY: a semaphore from `dispatch_semaphore_create`, or NULL.
    unsafe { object.cast::<Object>().as_ref() }.map_or(0, |o| {
        isize::from(o.semaphore.wait(deadline(timeout)) != Wait::Taken)
    })
}

/// `dispatch_retain` (counted for semaphores only).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_retain(object: *mut c_void) {
    // SAFETY: listed objects are live.
    unsafe {
        with_object(object, |link| {
            (**link).references.fetch_add(1, Ordering::Relaxed);
        });
    }
}

/// `dispatch_release` (semaphores are freed; queues and groups are tokens).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_release(object: *mut c_void) {
    // SAFETY: listed objects are live; the last reference unlinks and frees.
    unsafe {
        with_object(object, |link| {
            let found = *link;
            if (*found).references.fetch_sub(1, Ordering::AcqRel) == 1 {
                *link = (*found).next;
                free(found.cast());
            }
        });
    }
}

// ── once ────────────────────────────────────────────────────────────────────

const RUNNING: u64 = 1;
/// The value the inline check in the headers looks for.
const DONE: u64 = u64::MAX;

/// Run `init` once for `predicate`; later callers wait until it has run.
unsafe fn run_once(predicate: *mut isize, init: impl FnOnce()) {
    // SAFETY: guest `dispatch_once_t`, 8 bytes; its low half is the futex word.
    unsafe {
        let Some(state) = predicate.cast::<AtomicU64>().as_ref() else {
            return;
        };
        let word = &*predicate.cast::<AtomicU32>();
        loop {
            match state.compare_exchange(0, RUNNING, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(DONE) => return,
                Err(_) => futex::park(word, 1, 0),
            }
        }
        init();
        state.store(DONE, Ordering::Release);
        futex::wake_all(word);
    }
}

/// `dispatch_once`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_once(predicate: *mut isize, block: *mut c_void) {
    unsafe { run_once(predicate, || dispatch_sync(core::ptr::null_mut(), block)) };
}

/// `dispatch_once_f`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_once_f(
    predicate: *mut isize,
    context: *mut c_void,
    function: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    unsafe {
        run_once(predicate, || {
            if let Some(function) = function {
                // arm64e guests pass the function signed.
                crate::kh_core::sys::strip_fn1(function)(context);
            }
        });
    }
}
