//! Minimal C++ / Itanium ABI stubs so C++ guests (e.g. `7zz`) can bind.
//!
//! These are **not** a real libc++abi / libunwind. Unwind and exception paths
//! abort via `_exit`. Operators `new`/`delete` forward to the bump heap.
//!
//! Darwin nlist names (as shown by `nm`) use an extra leading underscore; we set
//! [`export_name`] so the linker emits the exact strings guests import from
//! `libc++.1.dylib` (aliased to this dylib in the bottle).

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use crate::dylib::libsystem_pthread::{self, futex};
use crate::kh_core::heap::{allocate_aligned, free, malloc};
use crate::kh_core::helpers::KH_HELPER_TLV_COPY;
use crate::kh_core::process::exit_now;
use crate::kh_core::sys;
use crate::kh_core::trace;

/// Soft `std::exception::what()` function pointer type (Itanium vtable slot).
type ExceptionWhatFn = unsafe extern "C" fn(*mut c_void) -> *const u8;

/// `std::nothrow` → nlist `__ZSt7nothrow` (empty tag object).
///
/// Observed: Apple `libtapi` / `ld-classic` (G4).
#[unsafe(export_name = "_ZSt7nothrow")]
#[used]
static STD_NOTHROW: u8 = 0;

/// `std::__1::__libcpp_verbose_abort(char const*, ...)` — fatal libc++ assert.
/// Observed: Apple `libtapi` (G4). Extra varargs ignored (aarch64).
#[unsafe(export_name = "_ZNSt3__122__libcpp_verbose_abortEPKcz")]
pub(crate) unsafe extern "C" fn libcpp_verbose_abort(fmt: *const c_char) -> ! {
    trace::force_note(b"[kh-libsystem] __libcpp_verbose_abort: ");
    if !fmt.is_null() {
        force_note_cstr(fmt.cast::<u8>(), 200);
    }
    trace::force_note(b"\n");
    unsafe {
        exit_now(1);
    }
}

// ── operators new / delete ──────────────────────────────────────────────────

/// The address of a handler function, for the atomic slots below.
#[allow(clippy::as_conversions)]
fn handler_addr(f: unsafe extern "C" fn()) -> usize {
    f as usize
}

/// The installed `std::new_handler` (0 when none).
static NEW_HANDLER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// The installed `std::terminate_handler` (0 when none).
static TERMINATE_HANDLER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Allocate `size` bytes, calling the new handler between failed attempts.
/// `None` means the handler chain ran out (no handler installed).
unsafe fn alloc_with_handler(size: usize) -> Option<*mut c_void> {
    loop {
        // SAFETY: freestanding malloc.
        let p = unsafe { malloc(size.max(1)) };
        if !p.is_null() {
            return Some(p);
        }
        let h = NEW_HANDLER.load(core::sync::atomic::Ordering::Acquire);
        if h == 0 {
            return None;
        }
        // SAFETY: the guest installed a `void(*)()`.
        unsafe {
            let f: unsafe extern "C" fn() = core::mem::transmute(h);
            f();
        }
    }
}

/// Out of memory with no handler: libc++abi throws `std::bad_alloc`.
fn alloc_failed() -> ! {
    trace::force_note(b"[kh-libsystem] operator new: out of memory (std::bad_alloc)\n");
    // SAFETY: terminal.
    unsafe { exit_now(1) }
}

/// `void* operator new(size_t)` → nlist `__Znwm`.
#[unsafe(export_name = "_Znwm")]
pub(crate) unsafe extern "C" fn op_new(size: usize) -> *mut c_void {
    trace::note_size(b"operator new", size);
    // SAFETY: handler loop around malloc.
    match unsafe { alloc_with_handler(size) } {
        Some(p) => p,
        None => alloc_failed(),
    }
}

/// `void* operator new[](size_t)` → nlist `__Znam`.
#[unsafe(export_name = "_Znam")]
pub(crate) unsafe extern "C" fn op_new_array(size: usize) -> *mut c_void {
    trace::note_size(b"operator new[]", size);
    // SAFETY: same as new.
    unsafe { op_new(size) }
}

/// `void operator delete(void*)` → nlist `__ZdlPv`.
#[unsafe(export_name = "_ZdlPv")]
pub(crate) unsafe extern "C" fn op_delete(ptr: *mut c_void) {
    trace::note_ptr(b"operator delete", ptr.addr());
    // SAFETY: bump free.
    unsafe {
        free(ptr);
    }
}

/// `void operator delete[](void*)` → nlist `__ZdaPv`.
#[unsafe(export_name = "_ZdaPv")]
pub(crate) unsafe extern "C" fn op_delete_array(ptr: *mut c_void) {
    trace::note_ptr(b"operator delete[]", ptr.addr());
    // SAFETY: bump free.
    unsafe {
        free(ptr);
    }
}

/// `void* operator new(size_t, nothrow_t const&)` → nlist `__ZnwmRKSt9nothrow_t`.
#[unsafe(export_name = "_ZnwmRKSt9nothrow_t")]
pub(crate) unsafe extern "C" fn op_new_nothrow(size: usize, _nt: *const c_void) -> *mut c_void {
    // SAFETY: handler loop; nothrow returns null when it runs out.
    unsafe { alloc_with_handler(size) }.unwrap_or(core::ptr::null_mut())
}

/// `void* operator new[](size_t, nothrow_t const&)` → nlist `__ZnamRKSt9nothrow_t`.
#[unsafe(export_name = "_ZnamRKSt9nothrow_t")]
pub(crate) unsafe extern "C" fn op_new_array_nothrow(
    size: usize,
    nt: *const c_void,
) -> *mut c_void {
    unsafe { op_new_nothrow(size, nt) }
}

/// Sized and nothrow forms of `operator delete` / `delete[]`.
#[unsafe(export_name = "_ZdlPvm")]
pub(crate) unsafe extern "C" fn op_delete_sized(ptr: *mut c_void, _size: usize) {
    unsafe { free(ptr) }
}
#[unsafe(export_name = "_ZdaPvm")]
pub(crate) unsafe extern "C" fn op_delete_array_sized(ptr: *mut c_void, _size: usize) {
    unsafe { free(ptr) }
}
#[unsafe(export_name = "_ZdlPvRKSt9nothrow_t")]
pub(crate) unsafe extern "C" fn op_delete_nothrow(ptr: *mut c_void, _nt: *const c_void) {
    unsafe { free(ptr) }
}
#[unsafe(export_name = "_ZdaPvRKSt9nothrow_t")]
pub(crate) unsafe extern "C" fn op_delete_array_nothrow(ptr: *mut c_void, _nt: *const c_void) {
    unsafe { free(ptr) }
}

/// Shared aligned-new body (throwing and nothrow).
///
/// Uses [`allocate_aligned`] so the returned pointer is a normal heap user
/// pointer (`free`-able). Aligned `delete` still accepts the legacy stash
/// layout; when the stash is not a valid base it falls back to `free(ptr)`.
unsafe fn op_new_aligned_inner(size: usize, align: usize, nothrow: bool) -> *mut c_void {
    let align = align.max(1).next_power_of_two().max(8);
    let size = size.max(1);
    let p = allocate_aligned(size, align);
    if p.is_null() {
        if nothrow {
            trace::note(b"[kh-libsystem] operator new(align,nothrow) OOM\n");
            return core::ptr::null_mut();
        }
        trace::note(b"[kh-libsystem] operator new(align) OOM\n");
        unsafe {
            exit_now(1);
        }
    }
    p
}

/// `void* operator new(size_t, align_val_t)` → nlist `__ZnwmSt11align_val_t`.
///
/// Observed: modern Apple `ld` (clang G5).
#[unsafe(export_name = "_ZnwmSt11align_val_t")]
pub(crate) unsafe extern "C" fn op_new_aligned(size: usize, align: usize) -> *mut c_void {
    trace::note_size(b"operator new(align)", size);
    unsafe { op_new_aligned_inner(size, align, false) }
}

/// `void* operator new[](size_t, align_val_t)` → nlist `__ZnamSt11align_val_t`.
#[unsafe(export_name = "_ZnamSt11align_val_t")]
pub(crate) unsafe extern "C" fn op_new_array_aligned(size: usize, align: usize) -> *mut c_void {
    trace::note_size(b"operator new[](align)", size);
    unsafe { op_new_aligned_inner(size, align, false) }
}

/// `void* operator new(size_t, align_val_t, nothrow_t const&)` →
/// nlist `__ZnwmSt11align_val_tRKSt9nothrow_t`.
///
/// Freestanding heap is already well-aligned for typical `align_val_t`; we
/// over-allocate when `align > 16` and return an aligned address (original
/// base is not recovered — aligned `delete` below still calls `free` on the
/// pointer the guest was given; heap tolerates free of interior pointers only
/// if we stash the base. Soft path: over-alloc + store base immediately before
/// the returned pointer.
#[unsafe(export_name = "_ZnwmSt11align_val_tRKSt9nothrow_t")]
pub(crate) unsafe extern "C" fn op_new_aligned_nothrow(
    size: usize,
    align: usize,
    _nt: *const c_void,
) -> *mut c_void {
    unsafe { op_new_aligned_inner(size, align, true) }
}

/// `std::set_new_handler` → nlist `__ZSt15set_new_handlerPFvvE` (returns old).
#[unsafe(export_name = "_ZSt15set_new_handlerPFvvE")]
pub(crate) unsafe extern "C" fn set_new_handler(
    new_p: Option<unsafe extern "C" fn()>,
) -> Option<unsafe extern "C" fn()> {
    let new = new_p.map_or(0, handler_addr);
    let old = NEW_HANDLER.swap(new, core::sync::atomic::Ordering::AcqRel);
    // SAFETY: the stored value came from a function pointer.
    (old != 0).then(|| unsafe { core::mem::transmute::<usize, unsafe extern "C" fn()>(old) })
}

/// `std::get_new_handler` → nlist `__ZSt15get_new_handlerv`.
#[unsafe(export_name = "_ZSt15get_new_handlerv")]
pub(crate) unsafe extern "C" fn get_new_handler() -> Option<unsafe extern "C" fn()> {
    let h = NEW_HANDLER.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: the stored value came from a function pointer.
    (h != 0).then(|| unsafe { core::mem::transmute::<usize, unsafe extern "C" fn()>(h) })
}

/// `void operator delete[](void*, align_val_t)` → nlist `__ZdaPvSt11align_val_t`.
#[unsafe(export_name = "_ZdaPvSt11align_val_t")]
pub(crate) unsafe extern "C" fn op_delete_array_aligned(ptr: *mut c_void, align: usize) {
    unsafe { op_delete_aligned(ptr, align) }
}

/// Sized aligned deletes.
#[unsafe(export_name = "_ZdlPvmSt11align_val_t")]
pub(crate) unsafe extern "C" fn op_delete_sized_aligned(
    ptr: *mut c_void,
    _size: usize,
    align: usize,
) {
    unsafe { op_delete_aligned(ptr, align) }
}
#[unsafe(export_name = "_ZdaPvmSt11align_val_t")]
pub(crate) unsafe extern "C" fn op_delete_array_sized_aligned(
    ptr: *mut c_void,
    _size: usize,
    align: usize,
) {
    unsafe { op_delete_aligned(ptr, align) }
}

/// `void operator delete(void*, align_val_t)` → nlist `__ZdlPvSt11align_val_t`.
#[unsafe(export_name = "_ZdlPvSt11align_val_t")]
pub(crate) unsafe extern "C" fn op_delete_aligned(ptr: *mut c_void, _align: usize) {
    if ptr.is_null() {
        return;
    }
    // Current aligned-new returns a normal heap user pointer → free(ptr).
    // Legacy over-alloc+stash (base at ptr-8) still accepted when the stash
    // looks like a heap base (strictly below ptr and heap-magic check via free).
    // SAFETY: free ignores unknown pointers.
    unsafe {
        free(ptr);
    }
}

// ── Darwin TLV (thread-local variables) ─────────────────────────────────────
//
// Guests import `__tlv_bootstrap` from libSystem. On first TLS access the
// compiler leaves a `tlv_descriptor*` in `x0` and calls this; return is the
// address of that variable's storage.
//
// Real dyld: one per-image TLV template; `key` groups descriptors, `offset`
// is into that image block (can be tens of KiB for clang). Soft model:
// one growable zeroed block **per key** (fallback: per-descriptor address).
// Observed: 4 KiB clamp + per-descriptor blocks SEGV'd `SemaPPCallbacks::
// FileChanged` (TLS pointer null / alias).

#[repr(C)]
struct TlvDescriptor {
    /// Rewritten by real dyld to `tlv_get_addr`; we leave as-is.
    _thunk: *mut c_void,
    /// Image / section key — shared by all TLVs in one image.
    key: u64,
    /// Byte offset into that image's TLV block.
    offset: u64,
}

/// Soft per-key block size (covers large clang TLS templates).
const TLV_BLOCK: usize = 1024 * 1024;
/// `(thread × image-key)` slots. Process-global blocks made Rust std abort
/// with "current thread handle already set during thread spawn".
const TLV_SLOTS: usize = 256;

#[derive(Clone, Copy)]
struct TlvSlot {
    /// `pthread_self` token so each thread has its own template copy.
    thread: u64,
    /// Grouping key (`descriptor.key`, or desc VA when key is 0).
    key: u64,
    base: *mut u8,
    /// Allocated size of `base`.
    size: usize,
}

// SAFETY: freestanding single-writer soft table for soft TLS.
static mut TLV_TABLE: [TlvSlot; TLV_SLOTS] = [TlvSlot {
    thread: 0,
    key: 0,
    base: core::ptr::null_mut(),
    size: 0,
}; TLV_SLOTS];
static mut TLV_USED: usize = 0;

fn tlv_thread_token() -> u64 {
    // Prefer TPIDR (unique GuestTls VA per thread). `pthread_self` can still
    // fall back to MAIN_SELF if TSD is not visible yet, which aliases TLV
    // and makes Tokio think main already entered the runtime.
    #[cfg(target_arch = "aarch64")]
    {
        let tpidr: u64;
        // SAFETY: read of TPIDR_EL0 only.
        unsafe {
            core::arch::asm!(
                "mrs {}, tpidr_el0",
                out(reg) tpidr,
                options(nomem, nostack, preserves_flags)
            );
        }
        if tpidr != 0 {
            return tpidr;
        }
    }
    u64::try_from(unsafe { libsystem_pthread::pthread_self() }.addr()).unwrap_or(1)
}

/// Real work for TLV; called from a register-preserving trampoline.
///
/// # Safety
/// `desc` must be a guest `tlv_descriptor*`.
/// Called only from the `__tlv_bootstrap` asm trampoline (`no_mangle` for `bl`).
#[unsafe(no_mangle)]
#[allow(unreachable_pub)]
pub unsafe extern "C" fn kh_tlv_bootstrap_impl(desc: *mut c_void) -> *mut c_void {
    if desc.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest passes a live tlv_descriptor.
    let desc_s = unsafe { desc.cast::<TlvDescriptor>().as_ref() };
    let Some(d) = desc_s else {
        return core::ptr::null_mut();
    };
    let off = usize::try_from(d.offset).unwrap_or(0);
    if off.saturating_add(64) > TLV_BLOCK {
        trace::force_note(b"[kh-libsystem] tlv_bootstrap offset beyond soft block\n");
        return core::ptr::null_mut();
    }
    let desc_va = u64::try_from(desc.addr()).unwrap_or(0);
    let group = if d.key != 0 { d.key } else { desc_va };
    let thread = tlv_thread_token();

    let used = unsafe { TLV_USED }.min(TLV_SLOTS);
    let table = core::ptr::addr_of!(TLV_TABLE);
    for slot in unsafe { (*table).iter().take(used) } {
        if slot.thread == thread && slot.key == group && !slot.base.is_null() && off < slot.size {
            let addr = slot.base.addr().saturating_add(off);
            return core::ptr::with_exposed_provenance_mut(addr);
        }
    }

    // One block per (thread, image key). Copy `__thread_data` so niche
    // enums (Tokio `EnterRuntime`) are not zero → wrongly `Entered`.
    let base = unsafe { malloc(TLV_BLOCK) }.cast::<u8>();
    if base.is_null() {
        trace::force_note(b"[kh-libsystem] tlv_bootstrap OOM\n");
        return core::ptr::null_mut();
    }
    unsafe {
        core::ptr::write_bytes(base, 0, TLV_BLOCK);
        let dest_va = u64::try_from(base.addr()).unwrap_or(0);
        let _ = sys::helper3(
            KH_HELPER_TLV_COPY,
            desc_va,
            dest_va,
            u64::try_from(TLV_BLOCK).unwrap_or(0),
        );
    }
    let idx = unsafe { TLV_USED };
    if idx < TLV_SLOTS {
        unsafe {
            if let Some(slot) = (*core::ptr::addr_of_mut!(TLV_TABLE)).get_mut(idx) {
                *slot = TlvSlot {
                    thread,
                    key: group,
                    base,
                    size: TLV_BLOCK,
                };
            }
            TLV_USED = idx.saturating_add(1);
        }
    }
    let addr = base.addr().saturating_add(off);
    core::ptr::with_exposed_provenance_mut(addr)
}

// Darwin TLV thunks are **not** standard C ABI: Apple clang codegen keeps
// caller-saved GPRs (e.g. `w9`) live across the `blr` and only expects `x0`
// to change (address of the TLS cell). A normal Rust `extern "C"` clobbers
// `x9` → SEGV in `SemaPPCallbacks::FileChanged` after soft TLV.
//
// Naked trampoline (export nlist `__tlv_bootstrap`): save x1–x18 + lr, call
// impl, restore. `export_name` matches guest imports (same as prior soft stub).
#[unsafe(export_name = "_tlv_bootstrap")]
#[unsafe(naked)]
#[allow(unreachable_pub)]
pub unsafe extern "C" fn tlv_bootstrap_entry() {
    core::arch::naked_asm!(
        // Save caller-saved GPRs we might clobber (keep x0 = desc).
        "sub sp, sp, #160",
        "stp x1, x2, [sp, #0]",
        "stp x3, x4, [sp, #16]",
        "stp x5, x6, [sp, #32]",
        "stp x7, x8, [sp, #48]",
        "stp x9, x10, [sp, #64]",
        "stp x11, x12, [sp, #80]",
        "stp x13, x14, [sp, #96]",
        "stp x15, x16, [sp, #112]",
        "stp x17, x18, [sp, #128]",
        "str x30, [sp, #144]",
        "bl {impl_}",
        "ldr x30, [sp, #144]",
        "ldp x17, x18, [sp, #128]",
        "ldp x15, x16, [sp, #112]",
        "ldp x13, x14, [sp, #96]",
        "ldp x11, x12, [sp, #80]",
        "ldp x9, x10, [sp, #64]",
        "ldp x7, x8, [sp, #48]",
        "ldp x5, x6, [sp, #32]",
        "ldp x3, x4, [sp, #16]",
        "ldp x1, x2, [sp, #0]",
        "add sp, sp, #160",
        "ret",
        impl_ = sym kh_tlv_bootstrap_impl,
    );
}

// ── libunwind ───────────────────────────────────────────────────────────────

/// Itanium `_URC_END_OF_STACK` — search found no handler.
const URC_END_OF_STACK: c_int = 5;

/// `_Unwind_RaiseException` → nlist `__Unwind_RaiseException`.
///
/// Spec: Itanium C++ ABI §1.3. `__cxa_throw` must call this after filling the
/// language header. Compact-unwind walk is not implemented yet, so search
/// reports end-of-stack and the caller terminates. The export itself is
/// required: guests that import it must not bind the missing-symbol trampoline
/// (hard exit 127).
#[unsafe(export_name = "_Unwind_RaiseException")]
pub(crate) unsafe extern "C" fn unwind_raise_exception(_exception_object: *mut c_void) -> c_int {
    trace::note(b"[kh-libsystem] __Unwind_RaiseException (no handler)\n");
    URC_END_OF_STACK
}

/// `_Unwind_DeleteException` → nlist `__Unwind_DeleteException`.
#[unsafe(export_name = "_Unwind_DeleteException")]
pub(crate) unsafe extern "C" fn unwind_delete_exception(_exception_object: *mut c_void) {}

/// `_Unwind_Resume` → nlist `__Unwind_Resume` (never returns).
#[unsafe(export_name = "_Unwind_Resume")]
pub(crate) unsafe extern "C" fn unwind_resume(_exception_object: *mut c_void) -> ! {
    trace::note(b"[kh-libsystem] __Unwind_Resume (stub abort)\n");
    unsafe {
        exit_now(1);
    }
}

// ── libc++abi exception surface (stubs) ─────────────────────────────────────

// ── static local / guard variables (Itanium C++ ABI) ────────────────────────
//
// Spec: https://itanium-cxx-abi.github.io/cxx-abi/abi.html#once-ctor
// Compiler emits (pseudo):
//   if ((guard & 1) == 0) {
//     if (__cxa_guard_acquire(&guard)) {
//       /* run initializer */
//       __cxa_guard_release(&guard);
//     }
//   }
// The 64-bit guard: the first byte is non-zero once initialized (the inline
// check), the second half is the word other threads wait on.

const IDLE: u32 = 0;
const RUNNING: u32 = 1;
/// Running, and finishing must wake somebody.
const AWAITED: u32 = 2;

/// The "done" byte and the waiting word of a guard.
unsafe fn guard_parts<'a>(guard: *mut u64) -> Option<(&'a AtomicU8, &'a AtomicU32)> {
    if guard.is_null() {
        return None;
    }
    // SAFETY: an 8-byte aligned static guard object.
    unsafe {
        Some((
            &*guard.cast::<AtomicU8>(),
            &*guard.cast::<AtomicU32>().add(1),
        ))
    }
}

/// `___cxa_guard_acquire` → nlist `___cxa_guard_acquire`.
///
/// Returns 1 if the caller must run the initializer, 0 if already complete.
/// Other threads wait while one initializes.
#[unsafe(export_name = "__cxa_guard_acquire")]
pub(crate) unsafe extern "C" fn cxa_guard_acquire(guard: *mut u64) -> c_int {
    // SAFETY: guest passes a valid static guard object.
    let Some((done, state)) = (unsafe { guard_parts(guard) }) else {
        return 0;
    };
    loop {
        if done.load(Ordering::Acquire) != 0 {
            return 0;
        }
        match state.compare_exchange(IDLE, RUNNING, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                // The initializer may have finished in between.
                if done.load(Ordering::Acquire) != 0 {
                    finish_guard(state);
                    return 0;
                }
                return 1;
            }
            Err(current) => {
                if current == AWAITED
                    || state
                        .compare_exchange(RUNNING, AWAITED, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    futex::park(state, AWAITED, 0);
                }
            }
        }
    }
}

fn finish_guard(state: &AtomicU32) {
    if state.swap(IDLE, Ordering::AcqRel) == AWAITED {
        futex::wake_all(state);
    }
}

/// `___cxa_guard_release` → nlist `___cxa_guard_release`.
#[unsafe(export_name = "__cxa_guard_release")]
pub(crate) unsafe extern "C" fn cxa_guard_release(guard: *mut u64) {
    // SAFETY: same guard object as acquire.
    if let Some((done, state)) = unsafe { guard_parts(guard) } {
        done.store(1, Ordering::Release);
        finish_guard(state);
    }
}

/// `___cxa_guard_abort` → nlist `___cxa_guard_abort` (the initializer threw).
#[unsafe(export_name = "__cxa_guard_abort")]
pub(crate) unsafe extern "C" fn cxa_guard_abort(guard: *mut u64) {
    // SAFETY: a later caller may try again.
    if let Some((_, state)) = unsafe { guard_parts(guard) } {
        finish_guard(state);
    }
}

/// `__tlv_atexit` → nlist `__tlv_atexit`: run `dtor(obj)` when the calling thread
/// exits (what C++ `thread_local` and Rust `thread_local!` register).
#[unsafe(export_name = "_tlv_atexit")]
pub(crate) unsafe extern "C" fn tlv_atexit(
    dtor: Option<unsafe extern "C" fn(*mut c_void)>,
    obj: *mut c_void,
) {
    if let Some(d) = dtor {
        // SAFETY: forwarded; a failed registration only skips the destructor.
        let _ = unsafe {
            crate::kh_core::process::register_tlv_dtor(crate::kh_core::sys::strip_fn1(d), obj)
        };
    }
}

/// `__cxa_atexit`: run `func(arg)` at `exit`, in reverse registration order
/// (shared list with `atexit`); `__cxa_finalize(dso_handle)` runs one library's.
#[unsafe(export_name = "__cxa_atexit")]
pub(crate) unsafe extern "C" fn cxa_atexit(
    func: Option<unsafe extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
    dso_handle: *mut c_void,
) -> c_int {
    match func {
        Some(f) => crate::kh_core::process::register_exit_handler(
            // SAFETY: arm64e guests pass signed pointers; strip the signature.
            unsafe { crate::kh_core::sys::strip_fn1(f) },
            arg,
            dso_handle,
        ),
        None => -1,
    }
}

// ── libc++ chrono (Apple period = micro for system_clock) ────────────────────
//
// Freestanding stand-ins for symbols clang imports from `libc++.1.dylib`.
// ABI: `time_point` / `duration` with `rep = long long` is a single `i64`
// field returned in `x0` on Darwin arm64. Spec: public chrono contracts +
// observed mangles (ratio `1/1000000` on `to_time_t`).

/// Read wall time as `(sec, usec)` via Darwin `gettimeofday`.
fn wall_time_us() -> (i64, i32) {
    let mut tv = [0_u8; 16];
    let p = tv.as_mut_ptr();
    // SAFETY: 16-byte stack timeval; timezone unused.
    let ret = unsafe {
        crate::kh_core::sys::syscall2(
            crate::kh_core::sys::SYS_GETTIMEOFDAY,
            u64::try_from(p.addr()).unwrap_or(0),
            0,
        )
    };
    if ret < 0 {
        return (0, 0);
    }
    let sec = i64::from_le_bytes([tv[0], tv[1], tv[2], tv[3], tv[4], tv[5], tv[6], tv[7]]);
    let usec = i32::from_le_bytes([tv[8], tv[9], tv[10], tv[11]]);
    (sec, usec)
}

/// `std::chrono::system_clock::now()` → nlist
/// `__ZNSt3__16chrono12system_clock3nowEv`.
///
/// Returns `time_point` as microseconds since Unix epoch (`i64` in `x0`).
#[unsafe(export_name = "_ZNSt3__16chrono12system_clock3nowEv")]
pub(crate) unsafe extern "C" fn chrono_system_clock_now() -> i64 {
    let (sec, usec) = wall_time_us();
    sec.saturating_mul(1_000_000)
        .saturating_add(i64::from(usec))
}

/// `std::chrono::system_clock::to_time_t(const time_point&)` → nlist
/// `__ZNSt3__16chrono12system_clock9to_time_tERKNS0_10time_pointIS1_NS0_8durationIxNS_5ratioILl1ELl1000000EEEEEEE`.
#[unsafe(export_name = "_ZNSt3__16chrono12system_clock9to_time_tERKNS0_10time_pointIS1_NS0_8durationIxNS_5ratioILl1ELl1000000EEEEEEE")]
pub(crate) unsafe extern "C" fn chrono_system_clock_to_time_t(tp: *const i64) -> i64 {
    if tp.is_null() {
        return 0;
    }
    // SAFETY: guest passes a live `time_point` (single `i64` count of µs).
    let us = unsafe { tp.read() };
    us.saturating_div(1_000_000)
}

/// `std::chrono::system_clock::from_time_t(time_t)` → nlist
/// `__ZNSt3__16chrono12system_clock11from_time_tEl`.
#[unsafe(export_name = "_ZNSt3__16chrono12system_clock11from_time_tEl")]
pub(crate) unsafe extern "C" fn chrono_system_clock_from_time_t(t: i64) -> i64 {
    t.saturating_mul(1_000_000)
}

/// `std::chrono::steady_clock::now()` → nlist
/// `__ZNSt3__16chrono12steady_clock3nowEv`.
///
/// Apple libc++ uses nanoseconds for `steady_clock`. We approximate with wall
/// time (not boot monotonic); enough for timeouts that only need a progressing
/// clock until a real `CLOCK_MONOTONIC` path is wired.
#[unsafe(export_name = "_ZNSt3__16chrono12steady_clock3nowEv")]
pub(crate) unsafe extern "C" fn chrono_steady_clock_now() -> i64 {
    let (sec, usec) = wall_time_us();
    sec.saturating_mul(1_000_000_000)
        .saturating_add(i64::from(usec).saturating_mul(1_000))
}

/// `std::this_thread::sleep_for(const duration<long long, nano>&)` → nlist
/// `__ZNSt3__111this_thread9sleep_forERKNS_6chrono8durationIxNS_5ratioILl1ELl1000000000EEEEE`.
#[unsafe(export_name = "_ZNSt3__111this_thread9sleep_forERKNS_6chrono8durationIxNS_5ratioILl1ELl1000000000EEEEE")]
pub(crate) unsafe extern "C" fn this_thread_sleep_for_ns(dur: *const i64) {
    if dur.is_null() {
        return;
    }
    // SAFETY: duration is a single `i64` nanosecond count.
    let ns = unsafe { dur.read() };
    if ns <= 0 {
        return;
    }
    let sec = ns.saturating_div(1_000_000_000);
    let nsec = ns % 1_000_000_000;
    let mut ts = [0_i64; 2];
    ts[0] = sec;
    ts[1] = nsec;
    // SAFETY: stack timespec for freestanding nanosleep.
    unsafe {
        let _ =
            crate::dylib::libsystem_c::posix::nanosleep(ts.as_ptr().cast(), core::ptr::null_mut());
    }
}

/// `___cxa_pure_virtual` → nlist `___cxa_pure_virtual`.
///
/// `__dynamic_cast` → nlist `___dynamic_cast` (Itanium ABI).
///
/// Walks guest typeinfo (see `rtti`). G4 history:
/// * always-null → `indirect dylib … is not a dylib` (reexport TBD chain)
/// * always-src → wrong `Resolver::doFile` branch → SEGV
#[unsafe(export_name = "__dynamic_cast")]
pub(crate) unsafe extern "C" fn dynamic_cast_stub(
    src_ptr: *const c_void,
    src_type: *const c_void,
    dst_type: *const c_void,
    src2dst: isize,
) -> *mut c_void {
    // SAFETY: pointers from guest C++; walk is bounded.
    unsafe { crate::dylib::libcxxabi::rtti::dynamic_cast(src_ptr, src_type, dst_type, src2dst) }
}

#[unsafe(export_name = "__cxa_pure_virtual")]
pub(crate) unsafe extern "C" fn cxa_pure_virtual() -> ! {
    trace::note(b"[kh-libsystem] ___cxa_pure_virtual\n");
    unsafe {
        exit_now(1);
    }
}

/// `___cxa_allocate_exception` → nlist `___cxa_allocate_exception`.
#[unsafe(export_name = "__cxa_allocate_exception")]
pub(crate) unsafe extern "C" fn cxa_allocate_exception(size: usize) -> *mut c_void {
    trace::note_size(b"___cxa_allocate_exception", size);
    // SAFETY: bump heap; real ABI needs a header — guests that only allocate
    // without throw can survive; throw path aborts.
    unsafe { malloc(size.saturating_add(64).max(64)) }
}

/// `___cxa_free_exception` → nlist `___cxa_free_exception`.
#[unsafe(export_name = "__cxa_free_exception")]
pub(crate) unsafe extern "C" fn cxa_free_exception(ptr: *mut c_void) {
    trace::note_ptr(b"___cxa_free_exception", ptr.addr());
    unsafe {
        free(ptr);
    }
}

/// `___cxa_throw` → nlist `___cxa_throw` (no unwind; abort).
///
/// Dumps typeinfo name + a best-effort message so G4 (ld-classic/libtapi) can
/// show *why* a throw happened (TBD parse, string, etc.). Real catch/unwind is
/// still out of scope — freestanding aborts after the note.
///
/// Message sources (first hit wins):
/// 1. `throw "literal"` / pointer-to-C-string object
/// 2. Inline C-string object bytes
/// 3. Virtual `what()` for `std::exception` hierarchy (vtable slot after dtor)
#[unsafe(export_name = "__cxa_throw")]
pub(crate) unsafe extern "C" fn cxa_throw(
    exception: *mut c_void,
    tinfo: *mut c_void,
    _dest: Option<unsafe extern "C" fn(*mut c_void)>,
) -> ! {
    // Prefer a host-visible line on stderr so nested `kh run` / clang drivers
    // surface the throw even when the guest already printed a partial report.
    // Keep the [kh-libsystem] prefix for log grepping.
    trace::force_note(b"[kh-libsystem] ___cxa_throw (stub abort)");
    // Itanium `std::type_info`: vptr @0, `const char* __type_name` @8.
    if !tinfo.is_null() {
        // SAFETY: guest typeinfo from the throwing image; name is a C string.
        let name_ptr = unsafe { tinfo.cast::<*const u8>().add(1).read() };
        if !name_ptr.is_null() {
            trace::force_note(b" type=");
            force_note_cstr(name_ptr, 160);
        }
    }
    if !exception.is_null() {
        let mut printed = false;
        // `throw "literal"` / `throwf`: object is often a `char const*` value.
        // SAFETY: exception blob written by throw site after allocate_exception.
        let as_ptr = unsafe { exception.cast::<*const u8>().read() };
        if cstr_looks_printable(as_ptr, 200) {
            trace::force_note(b" msg=");
            force_note_cstr(as_ptr, 200);
            printed = true;
        } else if cstr_looks_printable(exception.cast::<u8>(), 200) {
            trace::force_note(b" msg=");
            force_note_cstr(exception.cast::<u8>(), 200);
            printed = true;
        }
        if !printed {
            // Best-effort `std::exception::what()`: Apple arm64 libc++ places
            // complete-object vptr at [exception+0]; after primary dtor the next
            // slot is typically `what() const` → `char const*`.
            // SAFETY: only call if the vtable pointer looks like a guest code/data
            // address (non-null, 8-byte aligned).
            if let Some(p) = unsafe { try_exception_what(exception) }
                && cstr_looks_printable(p, 200)
            {
                trace::force_note(b" what=");
                force_note_cstr(p, 200);
            }
        }
    }
    // Return address helps map to libtapi / ld-classic text.
    let ra = return_addr();
    if ra != 0 {
        trace::force_note(b" ra=0x");
        force_note_hex(ra);
    }
    trace::force_note(b"\n");
    // Itanium: raise, then terminate if no handler was installed.
    let _ = unsafe { unwind_raise_exception(exception) };
    unsafe {
        exit_now(1);
    }
}

/// Try `exception->vtable[1]()` as `const char* what() const` (Itanium-ish).
///
/// Returns `None` if the layout does not look like a vtable-bearing object.
unsafe fn try_exception_what(exception: *mut c_void) -> Option<*const u8> {
    if exception.is_null() {
        return None;
    }
    // SAFETY: guest exception object; first word is usually the vptr.
    let vptr = unsafe { exception.cast::<*const usize>().read() };
    if vptr.is_null() || (vptr.addr() & 7) != 0 {
        return None;
    }
    // Slot 0 = dtor, slot 1 = what() on std::exception / runtime_error.
    // SAFETY: vtable lives in the throwing image's r/o data.
    let what_fn = unsafe { vptr.add(1).read() };
    if what_fn == 0 || (what_fn & 3) != 0 {
        return None;
    }
    // SAFETY: soft call into guest vtable; may SEGV if wrong — only used on
    // the throw-abort diagnostic path after other probes failed.
    let f: ExceptionWhatFn =
        unsafe { core::mem::transmute(crate::kh_core::sys::strip_ptrauth_ia(what_fn)) };
    let p = unsafe { f(exception) };
    if p.is_null() { None } else { Some(p) }
}

/// `___cxa_demangle` → nlist `___cxa_demangle` (Itanium ABI / libc++abi).
///
/// Soft demangler for freestanding guests (modern `ld` binds this from the
/// libc++ install name, which the bottle aliases to this dylib).
///
/// * Invalid / non-`_Z…` → status `-2`, return null (caller keeps original).
/// * `_Z…` → status `0` and a **malloc'd copy of the mangled name** so
///   diagnostics never drop the symbol text. Not a full Itanium demangler;
///   `ld`/`clang` only need a non-null result for C++ names.
/// * OOM → status `-1`, return null.
#[unsafe(export_name = "__cxa_demangle")]
pub(crate) unsafe extern "C" fn cxa_demangle(
    mangled_name: *const c_char,
    output_buffer: *mut c_char,
    length: *mut usize,
    status: *mut c_int,
) -> *mut c_char {
    let set_status = |code: c_int| {
        if !status.is_null() {
            // SAFETY: caller-provided status out-param.
            unsafe {
                status.write(code);
            }
        }
    };
    if mangled_name.is_null() {
        set_status(-2);
        return core::ptr::null_mut();
    }
    // SAFETY: NUL-terminated mangled name from the guest.
    let n = unsafe { cstr_len_capped(mangled_name, 4096) };
    if n == 0 {
        set_status(-2);
        return core::ptr::null_mut();
    }
    // Itanium: `_Z…` (caller usually stripped one Darwin leading `_` already).
    let b0 = unsafe { mangled_name.cast::<u8>().read() };
    let b1 = if n >= 2 {
        unsafe { mangled_name.cast::<u8>().add(1).read() }
    } else {
        0
    };
    if b0 != b'_' || b1 != b'Z' {
        set_status(-2);
        return core::ptr::null_mut();
    }

    let out_len = n.saturating_add(1); // +NUL
    let buf: *mut u8 = if output_buffer.is_null() {
        let nbuf = unsafe { malloc(out_len) }.cast::<u8>();
        if nbuf.is_null() {
            set_status(-1);
            return core::ptr::null_mut();
        }
        if !length.is_null() {
            unsafe {
                length.write(out_len);
            }
        }
        nbuf
    } else {
        let have = if length.is_null() {
            0
        } else {
            // SAFETY: optional length in/out.
            unsafe { length.read() }
        };
        if have >= out_len {
            output_buffer.cast()
        } else {
            let nbuf = unsafe { malloc(out_len) }.cast::<u8>();
            if nbuf.is_null() {
                set_status(-1);
                return core::ptr::null_mut();
            }
            if !length.is_null() {
                unsafe {
                    length.write(out_len);
                }
            }
            // ABI: previous buffer was malloc-family; free it after realloc.
            unsafe {
                free(output_buffer.cast());
            }
            nbuf
        }
    };

    // SAFETY: buf has out_len bytes; mangled_name has n bytes + NUL.
    unsafe {
        core::ptr::copy_nonoverlapping(mangled_name.cast::<u8>(), buf, n);
        buf.add(n).write(0);
    }
    set_status(0);
    buf.cast()
}

/// Length of a C string, capped at `max` (does not include the NUL).
unsafe fn cstr_len_capped(p: *const c_char, max: usize) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0_usize;
    // SAFETY: bounded scan of guest C string.
    unsafe {
        while n < max {
            if p.add(n).read() == 0 {
                break;
            }
            n = n.saturating_add(1);
        }
    }
    n
}

/// Best-effort return address of the throw site (LR at entry to this stub).
#[inline]
fn return_addr() -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        let mut lr: usize;
        // SAFETY: read link register only; diagnostics.
        unsafe {
            core::arch::asm!(
                "mov {0}, x30",
                out(reg) lr,
                options(nostack, nomem, preserves_flags)
            );
        }
        lr
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

fn force_note_cstr(p: *const u8, max: usize) {
    if p.is_null() {
        return;
    }
    let mut buf = [0_u8; 208];
    let mut n = 0_usize;
    while n < max && n < buf.len() {
        // SAFETY: bounded walk of a guest C string.
        let b = unsafe { p.add(n).read() };
        if b == 0 {
            break;
        }
        // Keep printable ASCII + tab/newline; replace others.
        let ch = if (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' {
            b
        } else {
            b'?'
        };
        if let Some(slot) = buf.get_mut(n) {
            *slot = ch;
        }
        n = n.saturating_add(1);
    }
    if n > 0
        && let Some(slice) = buf.get(..n)
    {
        trace::force_note(slice);
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]
fn force_note_hex(mut v: usize) {
    let mut tmp = [0_u8; 16];
    let mut i = 0_usize;
    if v == 0 {
        trace::force_note(b"0");
        return;
    }
    while v > 0 && i < tmp.len() {
        let d = (v & 0xf) as u8;
        let ch = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
        if let Some(slot) = tmp.get_mut(i) {
            *slot = ch;
        }
        i = i.saturating_add(1);
        v >>= 4;
    }
    // reverse
    let mut out = [0_u8; 16];
    let mut j = 0_usize;
    while i > 0 && j < out.len() {
        i = i.saturating_sub(1);
        if let (Some(dst), Some(src)) = (out.get_mut(j), tmp.get(i)) {
            *dst = *src;
        }
        j = j.saturating_add(1);
    }
    if let Some(slice) = out.get(..j) {
        trace::force_note(slice);
    }
}

fn cstr_looks_printable(p: *const u8, max: usize) -> bool {
    if p.is_null() {
        return false;
    }
    let mut n = 0_usize;
    let mut any = false;
    while n < max {
        // SAFETY: bounded probe; null-terminated or stop at max.
        let b = unsafe { p.add(n).read() };
        if b == 0 {
            return any && n >= 3;
        }
        if !((0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n') {
            return false;
        }
        any = true;
        n = n.saturating_add(1);
    }
    any
}

/// `___cxa_begin_catch` → nlist `___cxa_begin_catch`.
#[unsafe(export_name = "__cxa_begin_catch")]
pub(crate) unsafe extern "C" fn cxa_begin_catch(exception: *mut c_void) -> *mut c_void {
    trace::note(b"[kh-libsystem] ___cxa_begin_catch\n");
    exception
}

/// `___cxa_end_catch` → nlist `___cxa_end_catch`.
#[unsafe(export_name = "__cxa_end_catch")]
pub(crate) unsafe extern "C" fn cxa_end_catch() {
    trace::note(b"[kh-libsystem] ___cxa_end_catch\n");
}

/// `___cxa_rethrow` → nlist `___cxa_rethrow`.
#[unsafe(export_name = "__cxa_rethrow")]
pub(crate) unsafe extern "C" fn cxa_rethrow() -> ! {
    trace::note(b"[kh-libsystem] ___cxa_rethrow (stub abort)\n");
    unsafe {
        exit_now(1);
    }
}

/// `___cxa_call_unexpected` → nlist `___cxa_call_unexpected`.
#[unsafe(export_name = "__cxa_call_unexpected")]
pub(crate) unsafe extern "C" fn cxa_call_unexpected(_exception: *mut c_void) -> ! {
    trace::note(b"[kh-libsystem] ___cxa_call_unexpected\n");
    unsafe {
        exit_now(1);
    }
}

/// `___gxx_personality_v0` → nlist `___gxx_personality_v0`.
///
/// Returns `_URC_CONTINUE_UNWIND` (8) so a real unwind would keep going; we
/// never run a real unwinder.
#[unsafe(export_name = "__gxx_personality_v0")]
pub(crate) unsafe extern "C" fn gxx_personality_v0(
    _version: c_int,
    _actions: c_int,
    _exception_class: u64,
    _exception_object: *mut c_void,
    _context: *mut c_void,
) -> c_int {
    trace::note(b"[kh-libsystem] ___gxx_personality_v0\n");
    8
}

/// `std::set_terminate` → nlist `__ZSt13set_terminatePFvvE` (returns old).
#[unsafe(export_name = "_ZSt13set_terminatePFvvE")]
pub(crate) unsafe extern "C" fn set_terminate(
    new_p: Option<unsafe extern "C" fn()>,
) -> Option<unsafe extern "C" fn()> {
    let new = new_p.map_or(0, handler_addr);
    let old = TERMINATE_HANDLER.swap(new, core::sync::atomic::Ordering::AcqRel);
    // SAFETY: the stored value came from a function pointer.
    (old != 0).then(|| unsafe { core::mem::transmute::<usize, unsafe extern "C" fn()>(old) })
}

/// The default terminate handler: libc++abi aborts.
unsafe extern "C" fn default_terminate() {
    trace::force_note(b"[kh-libsystem] terminating\n");
    // SAFETY: terminal.
    unsafe { exit_now(134) }
}

/// `std::get_terminate` → nlist `__ZSt13get_terminatev`.
#[unsafe(export_name = "_ZSt13get_terminatev")]
pub(crate) unsafe extern "C" fn get_terminate() -> unsafe extern "C" fn() {
    let h = TERMINATE_HANDLER.load(core::sync::atomic::Ordering::Acquire);
    if h == 0 {
        default_terminate
    } else {
        // SAFETY: the stored value came from a function pointer.
        unsafe { core::mem::transmute::<usize, unsafe extern "C" fn()>(h) }
    }
}

/// `std::terminate()` → nlist `__ZSt9terminatev`.
#[unsafe(export_name = "_ZSt9terminatev")]
pub(crate) unsafe extern "C" fn std_terminate() -> ! {
    // SAFETY: calls the installed handler; a handler that returns is a bug,
    // the default one ends the process.
    unsafe {
        get_terminate()();
        default_terminate();
    }
    // SAFETY: terminal.
    unsafe { exit_now(134) }
}

/// `__cxa_bad_cast` / `__cxa_bad_typeid`: throw the matching exception once the
/// unwinder exists; until then they end the process.
#[unsafe(export_name = "__cxa_bad_cast")]
pub(crate) unsafe extern "C" fn cxa_bad_cast() -> ! {
    trace::force_note(b"[kh-libsystem] std::bad_cast\n");
    unsafe { std_terminate() }
}
#[unsafe(export_name = "__cxa_bad_typeid")]
pub(crate) unsafe extern "C" fn cxa_bad_typeid() -> ! {
    trace::force_note(b"[kh-libsystem] std::bad_typeid\n");
    unsafe { std_terminate() }
}

// ── stack cookie / Darwin chkstk ────────────────────────────────────────────

/// Guard word for `-fstack-protector` → nlist `___stack_chk_guard`.
#[unsafe(export_name = "__stack_chk_guard")]
#[used]
static mut STACK_CHK_GUARD: usize = 0x4B48_5AFE;

/// `___stack_chk_fail` → nlist `___stack_chk_fail`.
#[unsafe(export_name = "__stack_chk_fail")]
pub(crate) unsafe extern "C" fn stack_chk_fail() -> ! {
    trace::note(b"[kh-libsystem] ___stack_chk_fail\n");
    unsafe {
        exit_now(127);
    }
}

/// `___chkstk_darwin` → nlist `___chkstk_darwin` (probe stack; no-op).
#[unsafe(export_name = "__chkstk_darwin")]
pub(crate) unsafe extern "C" fn chkstk_darwin() {
    // Called with stack growth in x9 on Darwin; we ignore.
}

/// Bottle export for guests that nlist-import `dyld_stub_binder`.
///
/// Darwin ld emits this as `_dyld_stub_binder`; `kh-loader` also registers the
/// unadorned `dyld_stub_binder` name in the export map (curl uses that spelling).
/// Eager bind should not call this; if it runs, abort.
#[unsafe(export_name = "dyld_stub_binder")]
pub(crate) unsafe extern "C" fn dyld_stub_binder_export() {
    trace::note(b"[kh-libsystem] dyld_stub_binder() unexpected\n");
    // SAFETY: never returns.
    unsafe {
        exit_now(127);
    }
}

/// Catch-all for strong binds that have no real definition yet.
///
/// `kh-loader` may point unresolved imports here (warn once per name) so large
/// guests like curl can finish load; the first call aborts with a note.
/// Prefer [`kh_missing_symbol_named`] via per-import trampolines so G1 logs
/// which import was first touched.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kh_missing_symbol() -> ! {
    // Always print (trace is off by default); otherwise curl exits 127 silently.
    trace::force_note(b"[kh-libsystem] kh_missing_symbol() - bound missing import was called\n");
    // SAFETY: never returns.
    unsafe {
        exit_now(127);
    }
}

/// Named catch-all: `x0` = C string of the unresolved nlist name (e.g. `_fopen`).
///
/// Emitted by `kh-loader` missing-stub trampolines so the first *call* (not
/// just bind) surfaces which surface we still need for curl G1.
///
/// The name pointer often lives in the loader's trampoline pool (anonymous
/// host `mmap`), which is **not** registered in guest `AddressSpace`. Copying
/// onto this stack frame is required before `write` — otherwise the trap path
/// returns `EFAULT` and we lose the symbol name.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kh_missing_symbol_named(name: *const core::ffi::c_char) -> ! {
    trace::force_note(b"[kh-libsystem] missing symbol called: ");
    // Stack is registered guest memory; trampoline-pool strings are not.
    // Sized for long libc++ mangles (loader `MAX_NAME` is 256).
    let mut on_stack = [0_u8; 256];
    if name.is_null() {
        on_stack[..6].copy_from_slice(b"<null>");
        trace::force_note(&on_stack[..6]);
    } else {
        let mut len = 0_usize;
        while len < on_stack.len().saturating_sub(1) {
            // SAFETY: trampoline embeds a NUL-terminated name; stop before last byte.
            let b = unsafe { (*name.add(len)).cast_unsigned() };
            if b == 0 {
                break;
            }
            if let Some(slot) = on_stack.get_mut(len) {
                *slot = b;
            }
            len = len.saturating_add(1);
        }
        if len == 0 {
            on_stack[..7].copy_from_slice(b"<empty>");
            trace::force_note(&on_stack[..7]);
        } else if let Some(slice) = on_stack.get(..len) {
            trace::force_note(slice);
        }
    }
    trace::force_note(b"\n");
    // SAFETY: never returns.
    unsafe {
        exit_now(127);
    }
}
