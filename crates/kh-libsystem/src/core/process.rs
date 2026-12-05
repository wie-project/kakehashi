//! Process control: `exit` / `_exit` / bottle probe / progname.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::KH_BOTTLE_MARK_VALUE;
use crate::kh_core::sys::{self, SYS_EXIT};
use crate::kh_core::trace;

// ── progname (libtool warning path: `"%s: warning: '%s' has no symbols"`) ────
//
// Darwin exports `char *__progname` (nlist `___progname`) plus get/setprogname.
// Uninitialized __progname → SEGV in freestanding vsnprintf when libtool warns
// about empty .o (Lua `ltests.o` under !LUA_DEBUG). Soft static default.

const PROGNAME_CAP: usize = 64;

/// Mutable basename buffer; `__progname` points here after init / setprogname.
#[allow(static_mut_refs)]
static mut PROGNAME_BUF: [u8; PROGNAME_CAP] = {
    let mut b = [0_u8; PROGNAME_CAP];
    b[0] = b'k';
    b[1] = b'h';
    b[2] = b'-';
    b[3] = b'g';
    b[4] = b'u';
    b[5] = b'e';
    b[6] = b's';
    b[7] = b't';
    b
};

/// C `__progname` → nlist `___progname`.
///
/// Must be a **valid** C string pointer at load (libtool reads it for warnings
/// without calling `getprogname`). Initialized to the soft default buffer.
#[unsafe(export_name = "__progname")]
#[used]
#[allow(non_upper_case_globals, static_mut_refs)]
pub(crate) static mut __progname: *mut c_char = core::ptr::addr_of!(PROGNAME_BUF)
    .cast_mut()
    .cast::<c_char>();

/// C `getprogname` → nlist `_getprogname`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getprogname() -> *const c_char {
    unsafe {
        let p = __progname;
        if p.is_null() {
            core::ptr::addr_of!(PROGNAME_BUF).cast::<c_char>()
        } else {
            p.cast_const()
        }
    }
}

/// C `setprogname` → nlist `_setprogname` (stores basename of `name` into soft buf).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setprogname(name: *const c_char) {
    if name.is_null() {
        return;
    }
    // SAFETY: walk NUL-terminated path; copy last component into PROGNAME_BUF
    // via raw pointer (no `&mut` to `static mut` — rust_2024 static_mut_refs).
    unsafe {
        let mut start = name;
        let mut p = name;
        loop {
            let b = p.read().cast_unsigned();
            if b == 0 {
                break;
            }
            if b == b'/' {
                start = p.add(1);
            }
            p = p.add(1);
        }
        let buf = core::ptr::addr_of_mut!(PROGNAME_BUF).cast::<u8>();
        let mut i = 0_usize;
        let mut q = start;
        // Leave room for a trailing NUL (`PROGNAME_CAP - 1`).
        while i < PROGNAME_CAP.saturating_sub(1) {
            let b = q.read().cast_unsigned();
            if b == 0 {
                break;
            }
            buf.add(i).write(b);
            i = i.saturating_add(1);
            q = q.add(1);
        }
        if i == 0 {
            // Soft default when basename is empty (path ended with `/`).
            for (off, &b) in b"kh-guest\0".iter().enumerate() {
                buf.add(off).write(b);
            }
        } else {
            buf.add(i).write(0);
        }
        __progname = buf.cast::<c_char>();
    }
}

/// C `_exit` → nlist `__exit` (Rust name avoids `clippy::used_underscore_items`).
#[unsafe(export_name = "_exit")]
pub unsafe extern "C" fn exit_now(status: c_int) -> ! {
    // Dump freestanding heap counters before the process vanishes (opt-in /
    // dig-default via `KAKEHASHI_HEAP_STATS` soft env seed in heap.rs).
    crate::kh_core::heap::dump_stats_if_enabled();
    trace::note_size(b"_exit", usize::try_from(status.max(0)).unwrap_or(0));
    let code = u64::from(status.cast_unsigned());
    // SAFETY: Darwin exit.
    let _ = unsafe { sys::syscall3(SYS_EXIT, code, 0, 0) };
    loop {
        core::hint::spin_loop();
    }
}

/// One registered exit handler (`atexit` or `__cxa_atexit`).
struct ExitEntry {
    func: unsafe extern "C" fn(*mut c_void),
    arg: *mut c_void,
    /// `dso_handle` of the registrant (null for `atexit`), for `__cxa_finalize`.
    dso: *mut c_void,
    next: *mut ExitEntry,
}

/// Head of the LIFO handler list (most recently registered first).
static EXIT_HEAD: AtomicPtr<ExitEntry> = AtomicPtr::new(core::ptr::null_mut());
/// Spin lock guarding [`EXIT_HEAD`] edits (handlers run outside the lock).
static EXIT_LOCK: AtomicBool = AtomicBool::new(false);

fn exit_lock() {
    while EXIT_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

/// Registers `func(arg)` to run at `exit`. Returns 0, or -1 when out of memory.
pub(crate) fn register_exit_handler(
    func: unsafe extern "C" fn(*mut c_void),
    arg: *mut c_void,
    dso: *mut c_void,
) -> c_int {
    // SAFETY: plain allocation.
    let node = unsafe { crate::kh_core::heap::malloc(core::mem::size_of::<ExitEntry>()) }
        .cast::<ExitEntry>();
    if node.is_null() {
        return -1;
    }
    exit_lock();
    // SAFETY: `node` is a fresh allocation of the right size; list edits are locked.
    unsafe {
        node.write(ExitEntry {
            func,
            arg,
            dso,
            next: EXIT_HEAD.load(Ordering::Relaxed),
        });
    }
    EXIT_HEAD.store(node, Ordering::Release);
    EXIT_LOCK.store(false, Ordering::Release);
    0
}

/// Unlinks the most recently registered handler for `dso` (any when null).
fn pop_exit_handler(dso: *mut c_void) -> *mut ExitEntry {
    exit_lock();
    let mut link: *const AtomicPtr<ExitEntry> = &raw const EXIT_HEAD;
    let mut found = core::ptr::null_mut();
    // SAFETY: nodes are only freed after being unlinked under this lock.
    unsafe {
        loop {
            let node = (*link).load(Ordering::Relaxed);
            if node.is_null() {
                break;
            }
            if dso.is_null() || (*node).dso == dso {
                let next = (*node).next;
                (*link).store(next, Ordering::Release);
                found = node;
                break;
            }
            // Walk through the `next` field as a plain pointer slot.
            link = (&raw const (*node).next).cast::<AtomicPtr<ExitEntry>>();
        }
    }
    EXIT_LOCK.store(false, Ordering::Release);
    found
}

/// Runs and removes the handlers registered for `dso` (all when null), newest
/// first. Handlers may register more or call `exit`.
fn run_exit_handlers_for(dso: *mut c_void) {
    loop {
        let node = pop_exit_handler(dso);
        if node.is_null() {
            return;
        }
        // SAFETY: node is unlinked and exclusively ours.
        let (func, arg) = unsafe { ((*node).func, (*node).arg) };
        // SAFETY: allocated by `register_exit_handler`.
        unsafe { crate::kh_core::heap::free(node.cast()) };
        // SAFETY: handler registered by the guest.
        unsafe { func(arg) };
    }
}

fn run_exit_handlers() {
    run_exit_handlers_for(core::ptr::null_mut());
}

/// `__cxa_finalize`: run and drop the handlers registered with `dso_handle`
/// (all of them when it is null).
#[unsafe(export_name = "__cxa_finalize")]
pub(crate) unsafe extern "C" fn cxa_finalize(dso: *mut c_void) {
    run_exit_handlers_for(dso);
}

// ── thread-local destructors (`_tlv_atexit`) ───────────────────────────────

/// Guest TLS block magic and the slot holding the head of this thread's
/// destructor list (`kh-runtime::thread::tls`).
const TLS_MAGIC: u64 = 0x4B48_544C_5301;
const TLS_TLV_HEAD_OFF: usize = 72;

/// One registered thread-local destructor (newest first).
#[repr(C)]
struct TlvNode {
    dtor: unsafe extern "C" fn(*mut c_void),
    obj: *mut c_void,
    next: *mut TlvNode,
}

/// Address of this thread's list-head slot (`None` without a guest TLS block).
#[cfg(target_arch = "aarch64")]
fn tlv_head_slot() -> Option<*mut usize> {
    let tp: u64;
    // SAFETY: pure register read.
    unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack)) };
    let base = usize::try_from(tp).ok().filter(|b| *b != 0)?;
    // SAFETY: TPIDR is a guest TLS block (checked by magic) or the host TCB.
    let magic = unsafe { core::ptr::with_exposed_provenance::<u64>(base).read_volatile() };
    (magic == TLS_MAGIC).then(|| {
        core::ptr::with_exposed_provenance_mut::<usize>(base.saturating_add(TLS_TLV_HEAD_OFF))
    })
}

#[cfg(not(target_arch = "aarch64"))]
fn tlv_head_slot() -> Option<*mut usize> {
    None
}

/// `_tlv_atexit`: run `dtor(obj)` when the calling thread exits (newest first;
/// the main thread runs them at `exit`). `false` when it cannot be recorded.
pub(crate) unsafe fn register_tlv_dtor(
    dtor: unsafe extern "C" fn(*mut c_void),
    obj: *mut c_void,
) -> bool {
    let Some(slot) = tlv_head_slot() else {
        return false;
    };
    // SAFETY: plain allocation, freed in `run_tlv_dtors`.
    let node =
        unsafe { crate::kh_core::heap::malloc(core::mem::size_of::<TlvNode>()) }.cast::<TlvNode>();
    if node.is_null() {
        return false;
    }
    // SAFETY: `slot` is this thread's own TLS word; `node` is fresh.
    unsafe {
        let head = core::ptr::with_exposed_provenance_mut::<TlvNode>(slot.read_volatile());
        node.write(TlvNode {
            dtor,
            obj,
            next: head,
        });
        slot.write_volatile(node.addr());
    }
    true
}

/// Runs and frees this thread's destructors, newest first. A destructor may
/// register more; they run before this returns.
pub(crate) fn run_tlv_dtors() {
    let Some(slot) = tlv_head_slot() else {
        return;
    };
    loop {
        // SAFETY: the list is only touched by its own thread.
        let node =
            unsafe { core::ptr::with_exposed_provenance_mut::<TlvNode>(slot.read_volatile()) };
        if node.is_null() {
            return;
        }
        // SAFETY: node was linked by `register_tlv_dtor`; unlink before the call.
        let (dtor, obj) = unsafe {
            slot.write_volatile((*node).next.addr());
            let pair = ((*node).dtor, (*node).obj);
            crate::kh_core::heap::free(node.cast());
            pair
        };
        // SAFETY: registered by the guest.
        unsafe { dtor(obj) };
    }
}

/// C `exit`: run registered handlers (LIFO), then `_exit`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn exit(status: c_int) -> ! {
    trace::note_size(b"exit", usize::try_from(status.max(0)).unwrap_or(0));
    // The exiting thread's thread-local destructors run before `atexit` handlers.
    run_tlv_dtors();
    // `exit` called from a handler re-enters here and continues the drain.
    run_exit_handlers();
    // Every open stdio stream is flushed after the `atexit` handlers (`_exit` skips this).
    crate::dylib::libsystem_c::stdio_buf::flush_all_at_exit();
    // SAFETY: forward to Darwin `_exit`.
    unsafe {
        exit_now(status);
    }
}

unsafe extern "C" fn call_plain(f: *mut c_void) {
    // SAFETY: `f` is the `atexit` function pointer stored by `atexit`.
    let f: unsafe extern "C" fn() = unsafe { core::mem::transmute(f) };
    // SAFETY: guest-registered handler.
    unsafe { f() };
}

/// C `atexit` → nlist `_atexit`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn atexit(func: Option<unsafe extern "C" fn()>) -> c_int {
    let Some(f) = func else {
        return -1;
    };
    #[allow(clippy::as_conversions)] // fn pointer -> data pointer, same size on arm64
    let raw = crate::kh_core::sys::strip_ptrauth_ia(f as usize) as *mut c_void;
    register_exit_handler(call_plain, raw, core::ptr::null_mut())
}

/// Smoke probe → nlist `_kh_bottle_mark` (returns **77**).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kh_bottle_mark() -> c_int {
    trace::note(b"[kh-libsystem] kh_bottle_mark() -> 77\n");
    KH_BOTTLE_MARK_VALUE
}

/// C `abort` → nlist `_abort`: unblock `SIGABRT`, raise it on ourselves so the
/// parent sees death by signal, and fall back to exit 134 if it was not fatal
/// (a guest handler is installed, or delivery failed).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn abort() -> ! {
    trace::note(b"[kh-libsystem] abort()\n");
    // Darwin `SIGABRT` is 6; `sigset_t` bit 5.
    let abrt: u32 = 1 << 5;
    // SAFETY: valid pointers to locals; getpid/kill are plain syscalls.
    unsafe {
        let posix = crate::dylib::libsystem_c::posix::sigprocmask;
        let pid = crate::dylib::libsystem_c::posix::getpid();
        // A handler gets to run once (blocked or not, abort unblocks the signal) ...
        posix(2, (&raw const abrt).cast(), core::ptr::null_mut());
        crate::dylib::libsystem_c::posix::kill(pid, 6);
        // ... then the default action applies, whatever the handler did.
        let dfl = [0_u8; 16];
        crate::dylib::libsystem_c::posix::sigaction(6, dfl.as_ptr().cast(), core::ptr::null_mut());
        posix(2, (&raw const abrt).cast(), core::ptr::null_mut());
        crate::dylib::libsystem_c::posix::kill(pid, 6);
        exit_now(134);
    }
}

/// Darwin `_NSGetProgname` → nlist `__NSGetProgname` (address of `__progname`).
#[unsafe(export_name = "_NSGetProgname")]
pub(crate) unsafe extern "C" fn ns_get_progname() -> *mut *mut c_char {
    core::ptr::addr_of_mut!(__progname)
}
