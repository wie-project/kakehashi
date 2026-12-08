//! pthread: real workers via `bsdthread_*`; locks and semaphores in the
//! submodules. Behaviour follows `tests/golden/pthreads` and `locks`.
//!
//! Soft `pthread_create` → `EAGAIN` plus immediate `pthread_cond_wait` caused
//! pure-userspace hangs in multi-thread guests (`7zz a`): main waited forever
//! for workers that never ran. We register a freestanding trampoline, spawn
//! host-backed guest threads through the runtime, and join on a done flag.
//!
//! **Join protocol (must stay in sync with `kh-runtime::thread`):**
//! 1. Guest trampoline stores `result`, then `bsdthread_terminate`.
//! 2. Host leaves the guest stack, then sets `done` + futex-wakes joiners.
//! 3. `pthread_join` waits for `done`, then reclaims stack/control.
//!
//! Publishing `done` from the guest *before* terminate races with join's
//! `munmap` of the worker stack while hypercall dispatch still runs on it.

pub(crate) mod attr;
pub(crate) mod futex;
pub(crate) mod semaphore;
pub(crate) mod sync;
pub(crate) mod unfair;

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicUsize, Ordering};

use crate::KH_HELPER_MAIN_STACK;
use crate::kh_core::errno;
use crate::kh_core::heap::{free, malloc};
use crate::kh_core::sys::{
    self, SYS_BSDTHREAD_CREATE, SYS_BSDTHREAD_REGISTER, SYS_BSDTHREAD_TERMINATE, SYS_MMAP,
    SYS_MUNMAP,
};
use crate::kh_core::trace;

const ESRCH: i32 = 3;
const EDEADLK: i32 = 11;
const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const EAGAIN: i32 = 35;

/// Shared with `kh-runtime::thread` (host publishes `done` after stack switch).
const MAGIC: u64 = 0x4B48_5054_4852_4401; // "KHPTHRD\x01"
/// Guest TLS magic — keep in sync with `kh-runtime::tls::GUEST_TLS_MAGIC`.
const TLS_MAGIC: u64 = 0x4B48_544C_5301; // "KHTLS\x01"
/// Guest worker stacks must fit freestanding NEON hypercall frames + host
/// dispatch + 7zz LZMA worker frames. 1 MiB was tight under `-mmt>1`.
const MIN_STACK_MAP: usize = 4 * 1024 * 1024;
/// `pthread_get_stacksize_np` of a thread reports this much over the size asked
/// for.
const STACK_EXTRA: usize = 12 * 1024;
const NAME_SIZE: usize = 64;

const CANCEL_DISABLE: u32 = 0;
const CANCEL_ENABLE: u32 = 1;
const CANCEL_ASYNCHRONOUS: u32 = 0;
const CANCEL_DEFERRED: u32 = 2;
const PAGE: usize = 16_384;
const TLS_SIZE: usize = 96;

static REGISTERED: AtomicBool = AtomicBool::new(false);

/// Per-thread guest TLS block pointed to by `TPIDR_EL0`.
///
/// Layout ABI with `kh-runtime::tls` / `errno`:
/// `magic @ 0`, `errno @ 8`, `pthread_self @ 16`,
/// `host_tpidr @ 24` / `alt_top @ 32` (host-owned A1 mirrors; guest must not
/// treat them as ABI for freestanding logic),
/// `tsd_vals @ 40` (guest-owned; pointer to per-thread `pthread` TSD array).
///
/// Host only reads/writes offsets 0..40; freestanding owns `tsd_vals`.
#[repr(C, align(16))]
struct GuestTls {
    magic: u64,
    errno: i32,
    pad: u32,
    pthread_self: u64,
    /// Host-written; zero until `kh-runtime` publishes boundary.
    host_tpidr: u64,
    /// Host-written hypercall alt stack top.
    alt_top: u64,
    /// Heap array of `2 * MAX_KEYS` `AtomicUsize` (generation, value) TSD pairs for this thread.
    /// Null until first `pthread_setspecific` / lazy ensure (main thread).
    tsd_vals: *mut AtomicUsize,
    /// `sigaltstack` base / size / Darwin flags (`@ 48 / 56 / 64`); read by
    /// host signal delivery.
    altstack_sp: u64,
    altstack_size: u64,
    altstack_flags: u32,
    /// Restart request from signal delivery (`@ 68`), see `core::sys`.
    restart: u32,
    /// Head of the `_tlv_atexit` destructor list (`@ 72`), see `core::process`.
    tlv_head: usize,
}

/// Control block pointed to by guest `pthread_t`.
///
/// Layout is an ABI with the host worker exit path (`kh-runtime::thread`):
/// `magic @ 0`, `done @ 8`, `detached @ 12`, `result @ 16`, stack fields,
/// then `tsd @ 56` (guest TPIDR base).
#[repr(C, align(16))]
struct KhThread {
    magic: u64,
    /// Set to 1 by the **host** after leaving the guest stack (not by the
    /// trampoline). Joiners park on this word via `KH_HELPER_PARK`.
    done: AtomicU32,
    detached: AtomicU32,
    result: AtomicUsize,
    stack: *mut u8,
    stack_size: usize,
    /// User start routine (kept for debugging).
    start_func: usize,
    start_arg: usize,
    /// Guest TLS base for `TPIDR_EL0` (host may install before jump).
    tsd: *mut GuestTls,
    // Guest-only fields below.
    next: *mut KhThread,
    joining: AtomicU32,
    /// Stack size the thread reports.
    reported_stack: usize,
    state: ThreadState,
}

/// What every thread has, the main one included.
struct ThreadState {
    /// `pthread_threadid_np` value; also names the owner of an unfair lock.
    number: u32,
    cancel_state: AtomicU32,
    cancel_type: AtomicU32,
    name: [AtomicU8; NAME_SIZE],
}

impl ThreadState {
    const fn new(number: u32) -> Self {
        Self {
            number,
            cancel_state: AtomicU32::new(CANCEL_ENABLE),
            cancel_type: AtomicU32::new(CANCEL_DEFERRED),
            name: [const { AtomicU8::new(0) }; NAME_SIZE],
        }
    }
}

static MAIN_STATE: ThreadState = ThreadState::new(1);
static NEXT_NUMBER: AtomicU32 = AtomicU32::new(2);

/// Threads not yet joined or reaped.
static THREADS: AtomicPtr<KhThread> = AtomicPtr::new(core::ptr::null_mut());
static THREADS_LOCK: AtomicU32 = AtomicU32::new(0);

type StartFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

/// Trampoline registered with `bsdthread_register`.
///
/// Runtime enters here with Darwin `_pthread_start` convention:
/// `x0=pthread`, `x1=port`, `x2=func`, `x3=arg`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kh_pthread_start(
    pthread: *mut c_void,
    _port: u64,
    func: *mut c_void,
    arg: *mut c_void,
) {
    // Install guest TPIDR before any libSystem call that uses ___error / TSD.
    // Host runtime also installs this when KhThread.tsd is visible; idempotent.
    if !pthread.is_null() {
        let t = pthread.cast::<KhThread>();
        // SAFETY: control block from our pthread_create.
        unsafe {
            if (*t).magic == MAGIC {
                let tsd = (*t).tsd;
                if !tsd.is_null() {
                    let va = u64::try_from(tsd.addr()).unwrap_or(0);
                    if va != 0 {
                        write_tpidr_el0(va);
                    }
                }
            }
        }
    }

    let mut ret: *mut c_void = core::ptr::null_mut();
    if !func.is_null() {
        let f: StartFn = unsafe { core::mem::transmute(func) };
        ret = unsafe { f(arg) };
    }
    unsafe { finish_thread(pthread, ret) }
}

/// Runs the thread-exit destructors (thread-locals first, then key
/// destructors, up to 4 rounds), records the result and ends this host worker.
unsafe fn finish_thread(pthread: *mut c_void, ret: *mut c_void) -> ! {
    crate::kh_core::process::run_tlv_dtors();
    run_key_destructors();
    if !pthread.is_null() {
        let t = pthread.cast::<KhThread>();
        // SAFETY: our create allocated this block.
        // Store result only — `done` + joiner wake are published by the host
        // after `bsdthread_terminate` switches off this guest stack.
        unsafe {
            if (*t).magic == MAGIC {
                (*t).result.store(ret.addr(), Ordering::Release);
            }
        }
    }
    // End this host worker only (runtime: host stack → done/wake → pthread_exit).
    let _ = unsafe { sys::syscall6(SYS_BSDTHREAD_TERMINATE, 0, 0, 0, 0, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn write_tpidr_el0(val: u64) {
    // SAFETY: guest TLS block lives until join reclaims the thread.
    unsafe {
        core::arch::asm!(
            "msr tpidr_el0, {}",
            in(reg) val,
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn write_tpidr_el0(_val: u64) {}

fn trampoline_va() -> u64 {
    // Function-item → code address for `bsdthread_register`.
    // rustc requires `fn-item as *const () as usize` (no freestanding alternative).
    #[allow(
        unknown_lints,
        clippy::as_conversions,
        clippy::fn_to_numeric_cast_with_truncation,
        function_casts_as_integer
    )]
    let addr = kh_pthread_start as *const () as usize;
    u64::try_from(addr).unwrap_or(0)
}

fn ensure_registered() -> bool {
    if REGISTERED.load(Ordering::Acquire) {
        return true;
    }
    let entry = trampoline_va();
    if entry == 0 {
        return false;
    }
    // bsdthread_register(threadstart, wqthread, flags, stack_hint,
    //                    targetconc, dispatchqueue_offset, tsd_offset)
    let ret = unsafe { sys::syscall7(SYS_BSDTHREAD_REGISTER, entry, 0, 0, 0, 0, 0, 0) };
    if ret < 0 {
        trace::note(b"[kh-libsystem] bsdthread_register failed\n");
        return false;
    }
    REGISTERED.store(true, Ordering::Release);
    true
}

fn mmap_anon(len: usize) -> *mut u8 {
    let mask = PAGE.saturating_sub(1);
    let total = len.saturating_add(mask) & !mask;
    let prot = 3_u64; // R|W
    let flags = 0x1000_u64 | 0x0002_u64; // ANON|PRIVATE
    let fd = !0_u64;
    let total_u = u64::try_from(total).unwrap_or(0);
    let ret = unsafe { sys::syscall6(SYS_MMAP, 0, total_u, prot, flags, fd, 0) };
    if ret < 0 {
        return core::ptr::null_mut();
    }
    let addr = usize::try_from(ret).unwrap_or(0);
    core::ptr::with_exposed_provenance_mut::<u8>(addr)
}

fn munmap_anon(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let mask = PAGE.saturating_sub(1);
    let total = len.saturating_add(mask) & !mask;
    let addr = u64::try_from(ptr.addr()).unwrap_or(0);
    let total_u = u64::try_from(total).unwrap_or(0);
    let _ = unsafe { sys::syscall2(SYS_MUNMAP, addr, total_u) };
}

// ── TSD / self ──────────────────────────────────────────────────────────────
//
// Keys are process-wide; **values are per-thread** (Darwin / POSIX). A single
// process-global value table races under curl's DNS thread pool + OpenSSL and
// produced intermittent guest SIGSEGV in `_async_thrdd_item_process` (bad
// `thrdq_item.item`, often shaped `(aslr_tag << 32) | 0xb`).

/// Keys the guest can hold at once (Darwin: 510, numbered from [`KEY_BASE`]).
const MAX_KEYS: usize = 510;
/// First user key number; lower numbers belong to the system.
const KEY_BASE: usize = 258;
/// Destructor address per key (0 = none), run at thread exit.
static KEY_DTOR: [AtomicUsize; MAX_KEYS] = [const { AtomicUsize::new(0) }; MAX_KEYS];
static KEY_LIVE: [AtomicBool; MAX_KEYS] = [const { AtomicBool::new(false) }; MAX_KEYS];
/// Bumped when a key is created: a thread's value from an earlier life of the
/// same number is dropped on first use.
static KEY_GEN: [AtomicUsize; MAX_KEYS] = [const { AtomicUsize::new(0) }; MAX_KEYS];
/// Fallback when guest TLS is missing (early boot / no TPIDR). Not used once
/// each thread has `GuestTls.tsd_vals`.
static TSD_FALLBACK: [AtomicUsize; MAX_KEYS] = [const { AtomicUsize::new(0) }; MAX_KEYS];

/// Slot index of a live-or-dead key number, `None` outside the user range.
fn key_idx(key: core::ffi::c_ulong) -> Option<usize> {
    let k = usize::try_from(key).ok()?;
    let idx = k.checked_sub(KEY_BASE)?;
    (idx < MAX_KEYS).then_some(idx)
}

fn key_is_live(idx: usize) -> bool {
    KEY_LIVE.get(idx).is_some_and(|s| s.load(Ordering::Acquire))
}

#[inline]
fn tsd_array_bytes() -> usize {
    // (generation, value) per key.
    core::mem::size_of::<AtomicUsize>().saturating_mul(MAX_KEYS.saturating_mul(2))
}

/// Allocate and zero a per-thread TSD value array.
fn alloc_tsd_array() -> *mut AtomicUsize {
    let n = tsd_array_bytes();
    let raw = unsafe { malloc(n) };
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    unsafe {
        crate::dylib::libsystem_c::stdio::bzero(raw, n);
    }
    raw.cast::<AtomicUsize>()
}

#[inline]
fn free_tsd_array(p: *mut AtomicUsize) {
    if !p.is_null() {
        unsafe {
            free(p.cast::<c_void>());
        }
    }
}

/// Current thread's `GuestTls`, or null if TPIDR unset / magic mismatch.
fn current_guest_tls() -> *mut GuestTls {
    #[cfg(target_arch = "aarch64")]
    {
        let tpidr: u64;
        // SAFETY: pure register read.
        unsafe {
            core::arch::asm!(
                "mrs {}, tpidr_el0",
                out(reg) tpidr,
                options(nomem, nostack, preserves_flags),
            );
        }
        if tpidr == 0 {
            return core::ptr::null_mut();
        }
        let base = usize::try_from(tpidr).unwrap_or(0);
        if base == 0 {
            return core::ptr::null_mut();
        }
        let tls = core::ptr::with_exposed_provenance_mut::<GuestTls>(base);
        // SAFETY: identity-mapped guest TLS when magic matches.
        let magic = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*tls).magic)) };
        if magic != TLS_MAGIC {
            return core::ptr::null_mut();
        }
        tls
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        core::ptr::null_mut()
    }
}

/// Ensure this thread has a TSD value array; returns base or null on OOM / no TLS.
fn ensure_thread_tsd_vals() -> *mut AtomicUsize {
    let tls = current_guest_tls();
    if tls.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: magic-checked GuestTls for this thread only.
    let existing = unsafe { (*tls).tsd_vals };
    if !existing.is_null() {
        return existing;
    }
    let fresh = alloc_tsd_array();
    if fresh.is_null() {
        return core::ptr::null_mut();
    }
    // Only this thread writes tsd_vals; no atomic needed.
    unsafe {
        (*tls).tsd_vals = fresh;
    }
    fresh
}

#[inline]
fn tsd_value_slot(idx: usize) -> Option<&'static AtomicUsize> {
    if idx >= MAX_KEYS {
        return None;
    }
    let base = ensure_thread_tsd_vals();
    if !base.is_null() {
        let gen_now = KEY_GEN.get(idx).map_or(0, |g| g.load(Ordering::Acquire));
        // SAFETY: array of 2 * MAX_KEYS; idx checked; lives until thread join.
        let pair = idx.saturating_mul(2);
        let (gen_slot, val) = unsafe { (&*base.add(pair), &*base.add(pair.saturating_add(1))) };
        if gen_slot.load(Ordering::Relaxed) != gen_now {
            // The key number was reused since this thread last used it.
            val.store(0, Ordering::Relaxed);
            gen_slot.store(gen_now, Ordering::Relaxed);
        }
        return Some(val);
    }
    TSD_FALLBACK.get(idx)
}

/// C `pthread_key_create` → nlist `_pthread_key_create`: the lowest free key
/// number, from 258.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_key_create(
    key: *mut core::ffi::c_ulong,
    destructor: Option<unsafe extern "C" fn(*mut c_void)>,
) -> c_int {
    if key.is_null() {
        return EINVAL;
    }
    for idx in 0..MAX_KEYS {
        let Some(slot) = KEY_LIVE.get(idx) else {
            continue;
        };
        if slot
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        if let Some(d) = KEY_DTOR.get(idx) {
            d.store(destructor.map_or(0, dtor_addr), Ordering::Release);
        }
        if let Some(g) = KEY_GEN.get(idx) {
            g.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(v) = TSD_FALLBACK.get(idx) {
            v.store(0, Ordering::Relaxed);
        }
        // SAFETY: caller provided a writable `pthread_key_t`.
        unsafe { *key = core::ffi::c_ulong::try_from(idx.saturating_add(KEY_BASE)).unwrap_or(0) };
        return 0;
    }
    EAGAIN
}

/// C `pthread_key_delete` → nlist `_pthread_key_delete`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_key_delete(key: core::ffi::c_ulong) -> c_int {
    let Some(idx) = key_idx(key) else {
        return EINVAL;
    };
    let was_live = KEY_LIVE
        .get(idx)
        .is_some_and(|s| s.swap(false, Ordering::AcqRel));
    if !was_live {
        return EINVAL;
    }
    if let Some(d) = KEY_DTOR.get(idx) {
        d.store(0, Ordering::Release);
    }
    // Per-thread values are dropped lazily through `KEY_GEN` on reuse.
    0
}

/// C `pthread_getspecific` → nlist `_pthread_getspecific`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_getspecific(key: core::ffi::c_ulong) -> *mut c_void {
    let Some(idx) = key_idx(key).filter(|&i| key_is_live(i)) else {
        return core::ptr::null_mut();
    };
    let val = tsd_value_slot(idx).map_or(0, |v| v.load(Ordering::Acquire));
    core::ptr::with_exposed_provenance_mut(val)
}

/// C `pthread_setspecific` → nlist `_pthread_setspecific`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_setspecific(
    key: core::ffi::c_ulong,
    value: *const c_void,
) -> c_int {
    let Some(idx) = key_idx(key).filter(|&i| key_is_live(i)) else {
        return EINVAL;
    };
    let Some(slot) = tsd_value_slot(idx) else {
        return ENOMEM;
    };
    slot.store(value.addr(), Ordering::Release);
    0
}

/// Stable non-null main-thread token when TLS `pthread_self` is not set.
static MAIN_SELF: u64 = 0x4B48_5054_5345_4C46; // "KHPSELF"

/// C `pthread_kill` → nlist `_pthread_kill`.
///
/// The runtime sends the signal to the host thread behind `thread` (`ESRCH`
/// when it is gone); the calling thread uses `raise`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_kill(thread: *mut c_void, sig: i32) -> i32 {
    if !(0..32).contains(&sig) {
        return EINVAL;
    }
    if thread.is_null() {
        return 3; // ESRCH
    }
    if thread == unsafe { pthread_self() } {
        if sig == 0 {
            return 0;
        }
        return if unsafe { crate::dylib::libsystem_c::posix::raise(sig) } == 0 {
            0
        } else {
            errno::get_errno()
        };
    }
    // The main thread has no worker slot: the runtime knows it as 0.
    let target = if core::ptr::eq(thread.cast::<u64>(), core::ptr::addr_of!(MAIN_SELF)) {
        0
    } else {
        u64::try_from(thread.addr()).unwrap_or(0)
    };
    let r = unsafe {
        sys::syscall2(
            crate::kh_core::sys::SYS_PTHREAD_KILL,
            target,
            u64::from(sig.cast_unsigned()),
        )
    };
    if r < 0 {
        i32::try_from(r.unsigned_abs()).unwrap_or(EINVAL)
    } else {
        0
    }
}

/// C `pthread_self` → nlist `_pthread_self`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_self() -> *mut c_void {
    // Prefer GuestTls.pthread_self when TPIDR is installed.
    let tpidr: u64;
    // SAFETY: read TPIDR_EL0 (guest TLS base on our path).
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tpidr, options(nomem, nostack, preserves_flags));
    }
    if tpidr != 0 {
        let tls =
            core::ptr::with_exposed_provenance::<GuestTls>(usize::try_from(tpidr).unwrap_or(0));
        // SAFETY: main TLS page / worker TLS installed by runtime has magic.
        let magic = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*tls).magic)) };
        if magic == TLS_MAGIC {
            let self_va =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*tls).pthread_self)) };
            if self_va != 0 {
                return core::ptr::with_exposed_provenance_mut(
                    usize::try_from(self_va).unwrap_or(0),
                );
            }
        }
    }
    core::ptr::from_ref(&MAIN_SELF).cast_mut().cast()
}

/// C `pthread_equal` → nlist `_pthread_equal`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_equal(t1: *mut c_void, t2: *mut c_void) -> c_int {
    i32::from(t1 == t2)
}

/// Swap a per-thread cancel setting after checking the new value.
fn swap_setting(slot: &AtomicU32, value: c_int, allowed: [u32; 2], old: *mut c_int) -> c_int {
    let value = value.cast_unsigned();
    if !allowed.contains(&value) {
        return EINVAL;
    }
    let previous = slot.swap(value, Ordering::AcqRel);
    if !old.is_null() {
        // SAFETY: optional guest out-parameter.
        unsafe { old.write(previous.cast_signed()) };
    }
    0
}

/// C `pthread_setcancelstate` (recorded; `pthread_cancel` is not provided).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_setcancelstate(state: c_int, old: *mut c_int) -> c_int {
    swap_setting(
        &current_state().cancel_state,
        state,
        [CANCEL_DISABLE, CANCEL_ENABLE],
        old,
    )
}

/// C `pthread_setcanceltype` (recorded, like the state).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_setcanceltype(kind: c_int, old: *mut c_int) -> c_int {
    swap_setting(
        &current_state().cancel_type,
        kind,
        [CANCEL_ASYNCHRONOUS, CANCEL_DEFERRED],
        old,
    )
}

/// Code address of a key destructor (stored as an integer in `KEY_DTOR`).
#[allow(clippy::as_conversions, function_casts_as_integer)]
fn dtor_addr(f: unsafe extern "C" fn(*mut c_void)) -> usize {
    // arm64e guests pass the destructor signed.
    crate::kh_core::sys::strip_ptrauth_ia(f as *const () as usize)
}

/// Runs the key destructors for the calling thread (`PTHREAD_DESTRUCTOR_ITERATIONS` = 4).
fn run_key_destructors() {
    for _ in 0..4 {
        let mut ran = false;
        for idx in 0..MAX_KEYS {
            let addr = KEY_DTOR.get(idx).map_or(0, |d| d.load(Ordering::Acquire));
            if addr == 0 || !KEY_LIVE.get(idx).is_some_and(|s| s.load(Ordering::Acquire)) {
                continue;
            }
            let Some(slot) = tsd_value_slot(idx) else {
                continue;
            };
            let val = slot.swap(0, Ordering::AcqRel);
            if val != 0 {
                ran = true;
                // SAFETY: the address was stored by `pthread_key_create`.
                let f: unsafe extern "C" fn(*mut c_void) = unsafe { core::mem::transmute(addr) };
                unsafe { f(core::ptr::with_exposed_provenance_mut(val)) };
            }
        }
        if !ran {
            break;
        }
    }
}

/// C `pthread_exit` → nlist `_pthread_exit`: ends the calling thread (with its
/// destructors); on the main thread the process exits once it is done (`exit(0)`).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_exit(retval: *mut c_void) -> ! {
    let me = unsafe { pthread_self() };
    if !me.is_null() {
        let t = me.cast::<KhThread>();
        // SAFETY: control block from our `pthread_create` (magic checked).
        if unsafe { (*t).magic } == MAGIC {
            unsafe { finish_thread(me, retval) }
        }
    }
    // SAFETY: never returns.
    unsafe { crate::kh_core::process::exit(0) }
}

// Fallback main-stack slab when the runtime has not published the real stack
// (unit tests / not-yet-wired helper). Addr is the **top** (Darwin convention).
const SOFT_STACK_SIZE: usize = 8 * 1024 * 1024;
#[repr(C, align(16))]
struct SoftStack([u8; SOFT_STACK_SIZE]);
static mut SOFT_STACK: SoftStack = SoftStack([0; SOFT_STACK_SIZE]);

#[repr(C)]
struct MainStackInfo {
    top: u64,
    size: u64,
}

fn published_main_stack() -> Option<(usize, usize)> {
    let mut info = MainStackInfo { top: 0, size: 0 };
    let va = u64::try_from(core::ptr::from_mut(&mut info).addr()).unwrap_or(0);
    let rc = unsafe { sys::helper1(KH_HELPER_MAIN_STACK, va) };
    if rc <= 0 || info.top == 0 || info.size == 0 {
        return None;
    }
    let top = usize::try_from(info.top).ok()?;
    let size = usize::try_from(info.size).ok()?;
    Some((top, size))
}

fn worker_stack(thread: *mut c_void) -> Option<(*mut u8, usize)> {
    if thread.is_null() {
        return None;
    }
    // Main-thread token is a u64, not a KhThread.
    if core::ptr::eq(thread.cast::<u64>(), core::ptr::addr_of!(MAIN_SELF)) {
        return None;
    }
    let t = thread.cast::<KhThread>();
    // SAFETY: only dereference when magic matches our create block.
    unsafe {
        if (*t).magic != MAGIC || (*t).stack.is_null() || (*t).stack_size == 0 {
            return None;
        }
        let top = (*t).stack.add((*t).stack_size);
        Some((top, (*t).reported_stack))
    }
}

fn stack_top_size(thread: *mut c_void) -> (*mut c_void, usize) {
    if let Some((top, size)) = worker_stack(thread) {
        return (top.cast(), size);
    }
    if let Some((top, size)) = published_main_stack() {
        return (
            core::ptr::with_exposed_provenance_mut::<u8>(top).cast(),
            size,
        );
    }
    // SAFETY: static SoftStack fallback; only used when helper is unset.
    let base = unsafe { core::ptr::addr_of_mut!(SOFT_STACK.0).cast::<u8>() };
    (unsafe { base.add(SOFT_STACK_SIZE).cast() }, SOFT_STACK_SIZE)
}

/// C `pthread_get_stackaddr_np` → nlist `_pthread_get_stackaddr_np`.
///
/// Returns the high address of the thread stack (grows down).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_get_stackaddr_np(thread: *mut c_void) -> *mut c_void {
    stack_top_size(thread).0
}

/// C `pthread_get_stacksize_np` → nlist `_pthread_get_stacksize_np`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_get_stacksize_np(thread: *mut c_void) -> usize {
    stack_top_size(thread).1
}

// ── identity ────────────────────────────────────────────────────────────────

fn main_thread() -> *mut c_void {
    core::ptr::from_ref(&MAIN_SELF).cast_mut().cast()
}

/// The calling thread's control block, `None` on the main thread.
fn current_worker() -> Option<&'static KhThread> {
    // SAFETY: always the calling thread's handle.
    let me = unsafe { pthread_self() };
    if me == main_thread() {
        return None;
    }
    // SAFETY: a live thread's handle is its control block.
    let block = unsafe { me.cast::<KhThread>().as_ref() }?;
    (block.magic == MAGIC).then_some(block)
}

fn current_state() -> &'static ThreadState {
    current_worker().map_or(&MAIN_STATE, |t| &t.state)
}

/// Small number of the calling thread (1: the main one).
pub(crate) fn current_thread_number() -> u32 {
    current_state().number
}

/// Run `f` on the state of `thread`, `None` when there is no such thread.
fn with_state<R>(thread: *mut c_void, f: impl FnOnce(&ThreadState) -> R) -> Option<R> {
    if thread == main_thread() {
        return Some(f(&MAIN_STATE));
    }
    let _held = futex::lock(&THREADS_LOCK);
    reap();
    // SAFETY: listed blocks stay allocated while the lock is held.
    find(thread).map(|t| unsafe { f(&(*t).state) })
}

/// C `pthread_main_np`: 1 on the main thread.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_main_np() -> c_int {
    c_int::from(current_worker().is_none())
}

/// Darwin `pthread_threadid_np`; a NULL thread is the caller.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_threadid_np(
    thread: *mut c_void,
    thread_id: *mut u64,
) -> c_int {
    if thread_id.is_null() {
        return EINVAL;
    }
    let number = if thread.is_null() {
        Some(current_thread_number())
    } else {
        with_state(thread, |s| s.number)
    };
    let Some(number) = number else {
        return ESRCH;
    };
    // SAFETY: guest out-parameter.
    unsafe { thread_id.write(u64::from(number)) };
    0
}

/// Darwin `pthread_mach_thread_np`: a distinct port name per thread, 0 for none.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mach_thread_np(thread: *mut c_void) -> u32 {
    with_state(thread, |s| s.number.wrapping_shl(8) | 3).unwrap_or(0)
}

/// Darwin `pthread_setname_np` (the calling thread). A name over 63 bytes is
/// refused with -1.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_setname_np(name: *const c_char) -> c_int {
    if name.is_null() {
        return EINVAL;
    }
    // SAFETY: guest C string.
    let name = unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes();
    if name.len() >= NAME_SIZE {
        return -1;
    }
    let bytes = name.iter().copied().chain(core::iter::repeat(0));
    for (slot, byte) in current_state().name.iter().zip(bytes) {
        slot.store(byte, Ordering::Relaxed);
    }
    0
}

/// Darwin `pthread_getname_np`: the name, cut to fit `len`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_getname_np(
    thread: *mut c_void,
    buffer: *mut u8,
    len: usize,
) -> c_int {
    with_state(thread, |s| {
        if buffer.is_null() || len == 0 {
            return 0;
        }
        let mut at = 0;
        for slot in &s.name {
            let byte = slot.load(Ordering::Relaxed);
            if byte == 0 || at >= len.saturating_sub(1) {
                break;
            }
            // SAFETY: `at < len - 1`.
            unsafe { buffer.add(at).write(byte) };
            at = at.saturating_add(1);
        }
        // SAFETY: `at < len`.
        unsafe { buffer.add(at).write(0) };
        0
    })
    .unwrap_or(ESRCH)
}

// ── scheduling (recorded values: the host schedules) ────────────────────────

const PRIORITY_MIN: c_int = 15;
const PRIORITY_MAX: c_int = 47;
static CONCURRENCY: AtomicU32 = AtomicU32::new(0);

/// C `pthread_getschedparam`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_getschedparam(
    thread: *mut c_void,
    policy: *mut c_int,
    param: *mut c_int,
) -> c_int {
    if with_state(thread, |_| ()).is_none() {
        return ESRCH;
    }
    // SAFETY: optional guest out-parameters.
    unsafe {
        if !policy.is_null() {
            policy.write(attr::SCHED_OTHER.cast_signed());
        }
        if !param.is_null() {
            param.write(attr::DEFAULT_PRIORITY);
        }
    }
    0
}

/// C `pthread_setschedparam`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_setschedparam(
    thread: *mut c_void,
    _policy: c_int,
    _param: *const c_int,
) -> c_int {
    if with_state(thread, |_| ()).is_none() {
        return ESRCH;
    }
    0
}

/// C `sched_get_priority_min`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn sched_get_priority_min(_policy: c_int) -> c_int {
    PRIORITY_MIN
}

/// C `sched_get_priority_max`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn sched_get_priority_max(_policy: c_int) -> c_int {
    PRIORITY_MAX
}

/// C `pthread_getconcurrency`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn pthread_getconcurrency() -> c_int {
    CONCURRENCY.load(Ordering::Relaxed).cast_signed()
}

/// C `pthread_setconcurrency`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn pthread_setconcurrency(level: c_int) -> c_int {
    let Ok(level) = u32::try_from(level) else {
        return EINVAL;
    };
    CONCURRENCY.store(level, Ordering::Relaxed);
    0
}

// ── create / join / detach ──────────────────────────────────────────────────

/// Position of `thread` in the list. The caller holds [`THREADS_LOCK`].
fn find(thread: *mut c_void) -> Option<*mut KhThread> {
    let mut at = THREADS.load(Ordering::Relaxed);
    while !at.is_null() {
        if at.cast::<c_void>() == thread {
            return Some(at);
        }
        // SAFETY: listed blocks are live.
        at = unsafe { (*at).next };
    }
    None
}

/// Take `thread` out of the list. The caller holds [`THREADS_LOCK`].
unsafe fn unlink(thread: *mut KhThread) {
    // SAFETY: listed blocks are live and only changed under the lock.
    unsafe {
        let head = THREADS.load(Ordering::Relaxed);
        if head == thread {
            THREADS.store((*thread).next, Ordering::Relaxed);
            return;
        }
        let mut at = head;
        while !at.is_null() {
            if (*at).next == thread {
                (*at).next = (*thread).next;
                return;
            }
            at = (*at).next;
        }
    }
}

/// Free an unlinked, finished thread.
unsafe fn release(thread: *mut KhThread) {
    // SAFETY: the host has left this stack (`done`) and nobody lists the block.
    unsafe {
        munmap_anon((*thread).stack, (*thread).stack_size);
        let tsd = (*thread).tsd;
        if !tsd.is_null() {
            free_tsd_array((*tsd).tsd_vals);
            free(tsd.cast::<c_void>());
        }
        (*thread).magic = 0;
        free(thread.cast::<c_void>());
    }
}

/// Free detached threads that have finished. The caller holds
/// [`THREADS_LOCK`].
fn reap() {
    let mut at = THREADS.load(Ordering::Relaxed);
    while !at.is_null() {
        // SAFETY: listed blocks are live; `next` is read before releasing.
        unsafe {
            let next = (*at).next;
            if (*at).detached.load(Ordering::Acquire) != 0
                && (*at).done.load(Ordering::Acquire) != 0
            {
                unlink(at);
                release(at);
            }
            at = next;
        }
    }
}

/// C `pthread_create` → nlist `_pthread_create`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_create(
    thread: *mut c_void,
    attributes: *const attr::Attr,
    start: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    if thread.is_null() || start.is_null() {
        return EINVAL;
    }
    // SAFETY: guest attribute object or NULL.
    let (detached, wanted) = match unsafe { attributes.as_ref() } {
        None => (false, attr::DEFAULT_STACK),
        Some(a) if a.valid() => (a.detach_state == attr::DETACHED, a.stack_size),
        Some(_) => return EINVAL,
    };
    if !ensure_registered() {
        return EAGAIN;
    }
    {
        let _held = futex::lock(&THREADS_LOCK);
        reap();
    }

    let reported = wanted.saturating_add(STACK_EXTRA);
    let mapped = reported
        .max(MIN_STACK_MAP)
        .saturating_add(PAGE.saturating_sub(1))
        & !PAGE.saturating_sub(1);
    let stack = mmap_anon(mapped);
    if stack.is_null() {
        errno::set_errno(ENOMEM);
        return EAGAIN;
    }

    let raw = unsafe { malloc(core::mem::size_of::<KhThread>()) };
    let tsd_raw = unsafe { malloc(core::mem::size_of::<GuestTls>().max(TLS_SIZE)) };
    let tsd_vals = alloc_tsd_array();
    if raw.is_null() || tsd_raw.is_null() || tsd_vals.is_null() {
        free_tsd_array(tsd_vals);
        unsafe {
            free(tsd_raw);
            free(raw);
        }
        munmap_anon(stack, mapped);
        return EAGAIN;
    }
    let tsd = tsd_raw.cast::<GuestTls>();
    let t = raw.cast::<KhThread>();
    let pthread_va = u64::try_from(raw.addr()).unwrap_or(0);
    let start = crate::kh_core::sys::strip_ptrauth_ia(start.addr());
    // SAFETY: fresh blocks of the right sizes.
    unsafe {
        tsd.write(GuestTls {
            magic: TLS_MAGIC,
            errno: 0,
            pad: 0,
            pthread_self: pthread_va,
            host_tpidr: 0,
            alt_top: 0,
            tsd_vals,
            altstack_sp: 0,
            altstack_size: 0,
            altstack_flags: 4, // SS_DISABLE
            restart: 0,
            tlv_head: 0,
        });
        t.write(KhThread {
            magic: MAGIC,
            done: AtomicU32::new(0),
            detached: AtomicU32::new(u32::from(detached)),
            result: AtomicUsize::new(0),
            stack,
            stack_size: mapped,
            start_func: start,
            start_arg: arg.addr(),
            tsd,
            next: core::ptr::null_mut(),
            joining: AtomicU32::new(0),
            reported_stack: reported,
            state: ThreadState::new(NEXT_NUMBER.fetch_add(1, Ordering::Relaxed)),
        });
        // Listed and published before the thread runs: it may detach itself.
        let _held = futex::lock(&THREADS_LOCK);
        (*t).next = THREADS.load(Ordering::Relaxed);
        THREADS.store(t, Ordering::Relaxed);
        thread.cast::<*mut c_void>().write(raw);
    }

    // Stack grows down: pass the high address (16-byte aligned).
    let stack_top = stack.addr().saturating_add(mapped) & !0xF_usize;
    // bsdthread_create(func, func_arg, stack, pthread, flags)
    let ret = unsafe {
        sys::syscall6(
            SYS_BSDTHREAD_CREATE,
            u64::try_from(start).unwrap_or(0),
            u64::try_from(arg.addr()).unwrap_or(0),
            u64::try_from(stack_top).unwrap_or(0),
            pthread_va,
            0,
            0,
        )
    };
    if ret < 0 {
        trace::note(b"[kh-libsystem] bsdthread_create failed\n");
        let _held = futex::lock(&THREADS_LOCK);
        // SAFETY: the thread never ran.
        unsafe {
            unlink(t);
            release(t);
        }
        return EAGAIN;
    }
    0
}

/// C `pthread_join` → nlist `_pthread_join`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_join(
    thread: *mut c_void,
    value_ptr: *mut *mut c_void,
) -> c_int {
    if thread == unsafe { pthread_self() } {
        return EDEADLK;
    }
    let t = {
        let _held = futex::lock(&THREADS_LOCK);
        reap();
        let Some(t) = find(thread) else {
            return ESRCH;
        };
        // SAFETY: listed blocks are live.
        unsafe {
            if (*t).detached.load(Ordering::Acquire) != 0
                || (*t).joining.swap(1, Ordering::AcqRel) != 0
            {
                return EINVAL;
            }
        }
        t
    };
    // SAFETY: only this joiner may release `t`.
    unsafe {
        let done = &(*t).done;
        while done.load(Ordering::Acquire) == 0 {
            futex::park(done, 0, 0);
        }
        if !value_ptr.is_null() {
            let result = (*t).result.load(Ordering::Acquire);
            value_ptr.write(core::ptr::with_exposed_provenance_mut(result));
        }
        let _held = futex::lock(&THREADS_LOCK);
        unlink(t);
        release(t);
    }
    0
}

/// C `pthread_detach` → nlist `_pthread_detach`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_detach(thread: *mut c_void) -> c_int {
    let _held = futex::lock(&THREADS_LOCK);
    reap();
    let Some(t) = find(thread) else {
        return ESRCH;
    };
    // SAFETY: listed blocks are live.
    unsafe {
        if (*t).joining.load(Ordering::Acquire) != 0 || (*t).detached.swap(1, Ordering::AcqRel) != 0
        {
            return EINVAL;
        }
    }
    0
}
