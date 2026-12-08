//! libdispatch (GCD). Behaviour follows `tests/golden/locks`, `dispatch` and
//! `dsource`.
//!
//! One lock guards all queue, group and source state. Queues hand ready work to
//! a pool of worker threads; one event thread serves timers, descriptors and
//! signals.

// Objects are shared through raw pointers, like the C handles they are; the
// static lists are reached through `&raw` so no reference outlives the lock,
// and the exported symbols keep their C names.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::deref_addrof,
    clippy::indexing_slicing,
    // Timer periods are whole numbers.
    clippy::integer_division,
    // The closure of `dispatch_apply` outlives its helpers by waiting.
    clippy::transmute_ptr_to_ptr,
    clippy::used_underscore_items
)]

pub(crate) mod group;
pub(crate) mod pool;
pub(crate) mod queue;
pub(crate) mod source;
pub(crate) mod sync;

use alloc::boxed::Box;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::dylib::libsystem_blocks::{block_copy, block_release};
use crate::dylib::libsystem_pthread::futex::{self, Deadline};
use crate::kh_core::sys::strip_ptrauth_ia;

const MAGIC: u32 = 0x4B48_4451;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Queue,
    Group,
    Semaphore,
    Source,
}

/// What every dispatch object starts with.
pub(crate) struct Header {
    magic: u32,
    kind: Kind,
    /// 0 for the static queues, which live forever.
    references: AtomicU32,
    pub(crate) suspend: u32,
    /// Created suspended; the first resume or activate starts it.
    pub(crate) inactive: bool,
    pub(crate) context: *mut c_void,
    finalizer: usize,
    /// Queue that runs this object's work (NULL: the pool).
    pub(crate) target: *mut queue::Queue,
}

impl Header {
    pub(crate) const fn new(kind: Kind, references: u32) -> Self {
        Self {
            magic: MAGIC,
            kind,
            references: AtomicU32::new(references),
            suspend: 0,
            inactive: false,
            context: core::ptr::null_mut(),
            finalizer: 0,
            target: core::ptr::null_mut(),
        }
    }
}

static LOCK: AtomicU32 = AtomicU32::new(0);

/// Take the lock that guards dispatch state.
pub(crate) fn lock() -> futex::Guard<'static> {
    futex::lock(&LOCK)
}

/// A flag one thread waits on.
pub(crate) struct Event(AtomicU32);

impl Event {
    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    pub(crate) fn set(&self) {
        self.0.store(1, Ordering::Release);
        futex::wake_all(&self.0);
    }

    pub(crate) fn wait(&self) {
        while self.0.load(Ordering::Acquire) == 0 {
            futex::park(&self.0, 0, 0);
        }
    }
}

/// A block or function a program handed over.
#[derive(Clone, Copy)]
pub(crate) enum Callback {
    Block(*mut c_void),
    Function(usize),
    /// A function that brought its own context.
    Bound(usize, *mut c_void),
}

impl Callback {
    /// A heap copy of `block`.
    pub(crate) unsafe fn copy(block: *mut c_void) -> Self {
        Self::Block(unsafe { block_copy(block) })
    }

    pub(crate) fn function(function: Option<unsafe extern "C" fn(*mut c_void)>) -> Self {
        Self::Function(function.map_or(0, |f| strip_ptrauth_ia(f as usize)))
    }

    /// Fix the context a function will get.
    pub(crate) fn bound(
        function: Option<unsafe extern "C" fn(*mut c_void)>,
        context: *mut c_void,
    ) -> Self {
        let address = function.map_or(0, |f| strip_ptrauth_ia(f as usize));
        Self::Bound(address, context)
    }

    /// Call it; a function without its own context gets `context`.
    pub(crate) unsafe fn call(self, context: *mut c_void) {
        let (address, context) = match self {
            Self::Block(block) => return unsafe { invoke(block) },
            Self::Function(address) => (address, context),
            Self::Bound(address, own) => (address, own),
        };
        if address != 0 {
            // SAFETY: the stripped address of a `dispatch_function_t`.
            unsafe {
                let function: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(address);
                function(context);
            }
        }
    }

    /// Give up the reference [`Callback::copy`] took.
    pub(crate) unsafe fn drop(self) {
        if let Self::Block(block) = self {
            unsafe { block_release(block) };
        }
    }
}

/// Code address of the `invoke` slot of a block.
pub(crate) unsafe fn invoke_address(block: *mut c_void) -> usize {
    // SAFETY: block literals keep `invoke` at offset 16.
    strip_ptrauth_ia(unsafe { block.cast::<usize>().add(2).read() })
}

/// Run a `void (^)(void)` block.
pub(crate) unsafe fn invoke(block: *mut c_void) {
    if block.is_null() {
        return;
    }
    // SAFETY: a block's invoke function takes the block itself.
    unsafe {
        let address = invoke_address(block);
        if address != 0 {
            let function: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(address);
            function(block);
        }
    }
}

/// Misuse that libdispatch answers with a crash (`SIGTRAP`).
pub(crate) fn trap() -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` (what `__builtin_trap` emits) does not return.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn));
    }
    #[cfg(not(target_arch = "aarch64"))]
    // SAFETY: never returns.
    unsafe {
        crate::kh_core::process::abort()
    }
}

/// The header of `object`, if it is a dispatch object.
unsafe fn header<'a>(object: *mut c_void) -> Option<&'a mut Header> {
    // SAFETY: caller passes a dispatch object or NULL.
    unsafe { object.cast::<Header>().as_mut() }.filter(|h| h.magic == MAGIC)
}

pub(crate) unsafe fn retain(object: *mut c_void) {
    if let Some(h) = unsafe { header(object) }
        && h.references.load(Ordering::Relaxed) != 0
    {
        h.references.fetch_add(1, Ordering::Relaxed);
    }
}

/// Drop a reference. Must not be called with the lock held: the last one runs
/// the finalizer.
pub(crate) unsafe fn release(object: *mut c_void) {
    // SAFETY: objects are boxes of the type their kind names.
    unsafe {
        let Some(h) = header(object) else {
            return;
        };
        if h.references.load(Ordering::Relaxed) == 0
            || h.references.fetch_sub(1, Ordering::AcqRel) != 1
        {
            return;
        }
        h.magic = 0;
        let (kind, context, finalizer) = (h.kind, h.context, h.finalizer);
        match kind {
            Kind::Queue => queue::destroy(object.cast()),
            Kind::Group => drop(Box::from_raw(object.cast::<group::Group>())),
            Kind::Semaphore => drop(Box::from_raw(object.cast::<sync::SemaphoreObject>())),
            Kind::Source => source::destroy(object.cast()),
        }
        if !context.is_null() {
            Callback::Function(finalizer).call(context);
        }
    }
}

/// Give back a queue reference while the lock is held, right after something
/// else took one (so it cannot be the last).
pub(crate) unsafe fn release_locked_queue(queue: *mut queue::Queue) {
    if let Some(h) = unsafe { header(queue.cast()) }
        && h.references.load(Ordering::Relaxed) > 1
    {
        h.references.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `dispatch_retain`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_retain(object: *mut c_void) {
    unsafe { retain(object) };
}

/// `dispatch_release`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_release(object: *mut c_void) {
    unsafe { release(object) };
}

/// `dispatch_set_context`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_set_context(object: *mut c_void, context: *mut c_void) {
    if let Some(h) = unsafe { header(object) } {
        h.context = context;
    }
}

/// `dispatch_get_context`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_get_context(object: *mut c_void) -> *mut c_void {
    unsafe { header(object) }.map_or(core::ptr::null_mut(), |h| h.context)
}

/// `dispatch_set_finalizer_f`: runs with the context when the object dies.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_set_finalizer_f(
    object: *mut c_void,
    finalizer: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    if let Some(h) = unsafe { header(object) } {
        h.finalizer = finalizer.map_or(0, |f| strip_ptrauth_ia(f as usize));
    }
}

/// Let a suspended or inactive object go on.
unsafe fn resume(object: *mut c_void, activate_only: bool) {
    // SAFETY: state changes under the lock.
    unsafe {
        let _held = lock();
        let Some(h) = header(object) else {
            return;
        };
        if h.inactive {
            h.inactive = false;
        } else if activate_only {
            return;
        }
        h.suspend = h.suspend.saturating_sub(1);
        if h.suspend != 0 {
            return;
        }
        match h.kind {
            Kind::Queue => queue::pump(object.cast()),
            Kind::Source => source::resumed(object.cast()),
            Kind::Group | Kind::Semaphore => {}
        }
    }
}

/// `dispatch_suspend`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_suspend(object: *mut c_void) {
    // SAFETY: state changes under the lock.
    unsafe {
        let _held = lock();
        if let Some(h) = header(object)
            && h.references.load(Ordering::Relaxed) != 0
        {
            h.suspend = h.suspend.saturating_add(1);
        }
    }
}

/// `dispatch_resume`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_resume(object: *mut c_void) {
    unsafe { resume(object, false) };
}

/// `dispatch_activate`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_activate(object: *mut c_void) {
    unsafe { resume(object, true) };
}

/// `dispatch_set_target_queue`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_set_target_queue(
    object: *mut c_void,
    target: *mut queue::Queue,
) {
    // SAFETY: both are dispatch objects (or a NULL target).
    unsafe {
        let old = {
            let _held = lock();
            let Some(h) = header(object) else {
                return;
            };
            // The static queues keep their place.
            if h.references.load(Ordering::Relaxed) == 0 {
                return;
            }
            let new = queue::as_target(target, h.kind == Kind::Source);
            retain(new.cast());
            core::mem::replace(&mut h.target, new)
        };
        release(old.cast());
    }
}

// ── time ────────────────────────────────────────────────────────────────────
//
// `dispatch_time_t` is opaque to programs: 0 is now, all ones is forever, an
// uptime in nanoseconds otherwise, with the top bit marking a wall clock time.

pub(crate) const FOREVER: u64 = u64::MAX;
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

pub(crate) fn deadline(when: u64) -> Deadline {
    match when {
        FOREVER => Deadline::Never,
        _ if when & WALL != 0 => Deadline::Wall(when & !WALL),
        _ => Deadline::Uptime(when),
    }
}
