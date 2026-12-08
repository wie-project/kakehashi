//! Mutexes, condition variables, rwlocks and `pthread_once` inside the guest's
//! own objects. Behaviour follows `tests/golden/locks`.
//!
//! The first word keeps its Darwin meaning (a signature that static
//! initializers set), so state lives after it. All-zero objects work as default
//! ones: `7zz` and curl rely on that.

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::futex::{self, Deadline};
use super::pthread_self;

const EPERM: c_int = 1;
const EDEADLK: c_int = 11;
const EBUSY: c_int = 16;
const EINVAL: c_int = 22;
const ETIMEDOUT: c_int = 60;

const PROCESS_SHARED: u32 = 1;
const PROCESS_PRIVATE: u32 = 2;

/// Signature left by a destroy call.
const DESTROYED: u32 = 0x4B48_DEAD;

fn me() -> u64 {
    // SAFETY: always returns the calling thread's handle.
    u64::try_from(unsafe { pthread_self() }.addr()).unwrap_or(1)
}

// ── mutex ───────────────────────────────────────────────────────────────────

const NORMAL: u32 = 0;
const ERRORCHECK: u32 = 1;
const RECURSIVE: u32 = 2;

/// Darwin static initializer signatures.
const SIG_ERRORCHECK_INIT: u32 = 0x32AA_ABA1;
const SIG_RECURSIVE_INIT: u32 = 0x32AA_ABA2;
/// `pthread_mutex_init` ran: the type is in [`Mutex::kind`].
const SIG_MUTEX: u32 = 0x4D55_5458;
const SIG_MUTEX_ATTR: u32 = 0x4D54_5841;

const UNLOCKED: u32 = 0;
const LOCKED: u32 = 1;
/// Locked, and unlocking must wake a sleeper.
const CONTENDED: u32 = 2;

/// The part of `pthread_mutex_t` (64 bytes) used here.
#[repr(C)]
struct Mutex {
    sig: AtomicU32,
    _pad: u32,
    state: AtomicU32,
    _pad2: u32,
    owner: AtomicU64,
    depth: AtomicU32,
    kind: AtomicU32,
}

impl Mutex {
    fn kind(&self) -> Option<u32> {
        match self.sig.load(Ordering::Relaxed) {
            DESTROYED => None,
            SIG_MUTEX => Some(self.kind.load(Ordering::Relaxed)),
            SIG_ERRORCHECK_INIT => Some(ERRORCHECK),
            SIG_RECURSIVE_INIT => Some(RECURSIVE),
            _ => Some(NORMAL),
        }
    }

    fn take(&self, new: u32) -> bool {
        self.state
            .compare_exchange(UNLOCKED, new, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    fn owned(&self, me: u64) {
        self.owner.store(me, Ordering::Relaxed);
        self.depth.store(1, Ordering::Relaxed);
    }

    fn relock(&self) -> c_int {
        self.depth.fetch_add(1, Ordering::Relaxed);
        0
    }

    fn lock(&self) -> c_int {
        let Some(kind) = self.kind() else {
            return EINVAL;
        };
        let me = me();
        if self.owner.load(Ordering::Relaxed) == me {
            match kind {
                RECURSIVE => return self.relock(),
                ERRORCHECK => return EDEADLK,
                // A normal mutex locked twice hangs, as it does on macOS.
                _ => {}
            }
        }
        if !self.take(LOCKED) {
            for _ in 0..64_u32 {
                if self.state.load(Ordering::Relaxed) == UNLOCKED && self.take(LOCKED) {
                    self.owned(me);
                    return 0;
                }
                core::hint::spin_loop();
            }
            while self.state.swap(CONTENDED, Ordering::Acquire) != UNLOCKED {
                futex::park(&self.state, CONTENDED, 0);
            }
        }
        self.owned(me);
        0
    }

    fn try_lock(&self) -> c_int {
        let Some(kind) = self.kind() else {
            return EINVAL;
        };
        let me = me();
        if kind == RECURSIVE && self.owner.load(Ordering::Relaxed) == me {
            return self.relock();
        }
        if self.take(LOCKED) {
            self.owned(me);
            0
        } else {
            EBUSY
        }
    }

    fn unlock(&self) -> c_int {
        let Some(kind) = self.kind() else {
            return EINVAL;
        };
        if kind != NORMAL {
            if self.owner.load(Ordering::Relaxed) != me() {
                return EPERM;
            }
            if self.depth.load(Ordering::Relaxed) > 1 {
                self.depth.fetch_sub(1, Ordering::Relaxed);
                return 0;
            }
        }
        self.owner.store(0, Ordering::Relaxed);
        self.depth.store(0, Ordering::Relaxed);
        if self.state.swap(UNLOCKED, Ordering::Release) == CONTENDED {
            futex::wake_all(&self.state);
        }
        0
    }

    fn reset(&self, sig: u32, kind: u32) {
        self.state.store(UNLOCKED, Ordering::Relaxed);
        self.owner.store(0, Ordering::Relaxed);
        self.depth.store(0, Ordering::Relaxed);
        self.kind.store(kind, Ordering::Relaxed);
        self.sig.store(sig, Ordering::Release);
    }
}

/// `pthread_mutexattr_t` and `pthread_condattr_t` (16 bytes).
#[repr(C)]
pub(crate) struct SyncAttr {
    sig: u32,
    _pad: u32,
    kind: u32,
    shared: u32,
}

/// # Safety
/// `mutex` is NULL or points to a `pthread_mutex_t`.
unsafe fn mutex<'a>(mutex: *mut c_void) -> Option<&'a Mutex> {
    // SAFETY: caller contract; every field is atomic or unused.
    unsafe { mutex.cast::<Mutex>().as_ref() }
}

/// C `pthread_mutex_init` → nlist `_pthread_mutex_init`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutex_init(
    object: *mut c_void,
    attr: *const SyncAttr,
) -> c_int {
    // SAFETY: guest objects or NULL.
    unsafe {
        let Some(object) = mutex(object) else {
            return EINVAL;
        };
        let kind = match attr.as_ref() {
            None => NORMAL,
            Some(attr) if attr.sig == SIG_MUTEX_ATTR => attr.kind,
            Some(_) => return EINVAL,
        };
        object.reset(SIG_MUTEX, kind);
    }
    0
}

/// C `pthread_mutex_destroy` → nlist `_pthread_mutex_destroy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutex_destroy(object: *mut c_void) -> c_int {
    // SAFETY: guest mutex or NULL.
    let Some(object) = (unsafe { mutex(object) }) else {
        return EINVAL;
    };
    if object.kind().is_none() {
        return EINVAL;
    }
    if object.state.load(Ordering::Acquire) != UNLOCKED {
        return EBUSY;
    }
    object.reset(DESTROYED, NORMAL);
    0
}

/// C `pthread_mutex_lock` → nlist `_pthread_mutex_lock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutex_lock(object: *mut c_void) -> c_int {
    // SAFETY: guest mutex or NULL.
    unsafe { mutex(object) }.map_or(EINVAL, Mutex::lock)
}

/// C `pthread_mutex_trylock` → nlist `_pthread_mutex_trylock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutex_trylock(object: *mut c_void) -> c_int {
    // SAFETY: guest mutex or NULL.
    unsafe { mutex(object) }.map_or(EINVAL, Mutex::try_lock)
}

/// C `pthread_mutex_unlock` → nlist `_pthread_mutex_unlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutex_unlock(object: *mut c_void) -> c_int {
    // SAFETY: guest mutex or NULL.
    unsafe { mutex(object) }.map_or(EINVAL, Mutex::unlock)
}

fn attr_init(attr: *mut SyncAttr, sig: u32) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: guest attribute object.
    unsafe {
        attr.write(SyncAttr {
            sig,
            _pad: 0,
            kind: NORMAL,
            shared: PROCESS_PRIVATE,
        });
    }
    0
}

/// Run `f` on an initialized attribute object, `EINVAL` otherwise.
fn attr_with(attr: *mut SyncAttr, sig: u32, f: impl FnOnce(&mut SyncAttr) -> c_int) -> c_int {
    // SAFETY: guest attribute object or NULL.
    match unsafe { attr.as_mut() } {
        Some(attr) if attr.sig == sig => f(attr),
        _ => EINVAL,
    }
}

fn get(out: *mut c_int, value: u32) -> c_int {
    if out.is_null() {
        return EINVAL;
    }
    // SAFETY: guest out-parameter.
    unsafe { out.write(value.cast_signed()) };
    0
}

fn set_shared(attr: &mut SyncAttr, shared: c_int) -> c_int {
    let shared = shared.cast_unsigned();
    if shared != PROCESS_SHARED && shared != PROCESS_PRIVATE {
        return EINVAL;
    }
    attr.shared = shared;
    0
}

/// C `pthread_mutexattr_init` → nlist `_pthread_mutexattr_init`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutexattr_init(attr: *mut SyncAttr) -> c_int {
    attr_init(attr, SIG_MUTEX_ATTR)
}

/// C `pthread_mutexattr_destroy` → nlist `_pthread_mutexattr_destroy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutexattr_destroy(attr: *mut SyncAttr) -> c_int {
    attr_with(attr, SIG_MUTEX_ATTR, |a| {
        a.sig = 0;
        0
    })
}

/// C `pthread_mutexattr_settype` → nlist `_pthread_mutexattr_settype`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutexattr_settype(
    attr: *mut SyncAttr,
    kind: c_int,
) -> c_int {
    attr_with(attr, SIG_MUTEX_ATTR, |a| {
        let kind = kind.cast_unsigned();
        if kind > RECURSIVE {
            return EINVAL;
        }
        a.kind = kind;
        0
    })
}

/// C `pthread_mutexattr_gettype` → nlist `_pthread_mutexattr_gettype`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutexattr_gettype(
    attr: *mut SyncAttr,
    kind: *mut c_int,
) -> c_int {
    attr_with(attr, SIG_MUTEX_ATTR, |a| get(kind, a.kind))
}

/// C `pthread_mutexattr_setpshared` → nlist `_pthread_mutexattr_setpshared`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutexattr_setpshared(
    attr: *mut SyncAttr,
    shared: c_int,
) -> c_int {
    attr_with(attr, SIG_MUTEX_ATTR, |a| set_shared(a, shared))
}

/// C `pthread_mutexattr_getpshared` → nlist `_pthread_mutexattr_getpshared`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_mutexattr_getpshared(
    attr: *mut SyncAttr,
    shared: *mut c_int,
) -> c_int {
    attr_with(attr, SIG_MUTEX_ATTR, |a| get(shared, a.shared))
}

// ── condition variable ──────────────────────────────────────────────────────

const SIG_COND_ATTR: u32 = 0x434E_4441;

/// The part of `pthread_cond_t` (48 bytes) used here.
///
/// A signal grants one permit; only a thread that was already waiting (it saw
/// an older `seq`) may take it. A broadcast advances `epoch`, which releases
/// every thread that was waiting.
#[repr(C)]
struct Cond {
    sig: AtomicU32,
    guard: AtomicU32,
    seq: AtomicU32,
    waiters: AtomicU32,
    permits: AtomicU32,
    epoch: AtomicU32,
}

impl Cond {
    fn live(&self) -> bool {
        self.sig.load(Ordering::Relaxed) != DESTROYED
    }

    fn wait(&self, mutex: &Mutex, deadline: Deadline) -> c_int {
        if !self.live() {
            return EINVAL;
        }
        match mutex.kind() {
            None => return EINVAL,
            Some(NORMAL) => {}
            Some(_) if mutex.owner.load(Ordering::Relaxed) != me() => return EINVAL,
            Some(_) => {}
        }
        let (seen, epoch) = {
            let _held = futex::lock(&self.guard);
            self.waiters.fetch_add(1, Ordering::Relaxed);
            (
                self.seq.load(Ordering::Relaxed),
                self.epoch.load(Ordering::Relaxed),
            )
        };
        let _ = mutex.unlock();
        let result = loop {
            let current = {
                let _held = futex::lock(&self.guard);
                let current = self.seq.load(Ordering::Relaxed);
                let released = self.epoch.load(Ordering::Relaxed) != epoch;
                let permit = current != seen && self.permits.load(Ordering::Relaxed) > 0;
                let left = deadline.left();
                // A broadcast has already taken this thread off the count.
                if released {
                    break 0;
                }
                if permit || left.is_none() {
                    if permit {
                        self.permits.fetch_sub(1, Ordering::Relaxed);
                    }
                    let waiting = self.waiters.load(Ordering::Relaxed).saturating_sub(1);
                    self.waiters.store(waiting, Ordering::Relaxed);
                    self.permits.fetch_min(waiting, Ordering::Relaxed);
                    break if permit { 0 } else { ETIMEDOUT };
                }
                current
            };
            futex::park(&self.seq, current, deadline.left().unwrap_or(1));
        };
        let _ = mutex.lock();
        result
    }

    fn notify(&self, all: bool) -> c_int {
        if !self.live() {
            return EINVAL;
        }
        {
            let _held = futex::lock(&self.guard);
            let waiting = self.waiters.load(Ordering::Relaxed);
            if waiting == 0 {
                return 0;
            }
            if all {
                self.epoch.fetch_add(1, Ordering::Relaxed);
                self.permits.store(0, Ordering::Relaxed);
                self.waiters.store(0, Ordering::Relaxed);
            } else if self.permits.load(Ordering::Relaxed) < waiting {
                self.permits.fetch_add(1, Ordering::Relaxed);
            }
            self.seq.fetch_add(1, Ordering::Release);
        }
        // Every sleeper looks: the one that takes the permit is not chosen by
        // the futex queue.
        futex::wake_all(&self.seq);
        0
    }

    fn reset(&self, sig: u32) {
        self.guard.store(0, Ordering::Relaxed);
        self.seq.store(0, Ordering::Relaxed);
        self.waiters.store(0, Ordering::Relaxed);
        self.permits.store(0, Ordering::Relaxed);
        self.epoch.store(0, Ordering::Relaxed);
        self.sig.store(sig, Ordering::Release);
    }
}

/// # Safety
/// `cond` is NULL or points to a `pthread_cond_t`.
unsafe fn cond<'a>(cond: *mut c_void) -> Option<&'a Cond> {
    // SAFETY: caller contract; every field is atomic.
    unsafe { cond.cast::<Cond>().as_ref() }
}

/// C `pthread_cond_init` → nlist `_pthread_cond_init`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_cond_init(
    object: *mut c_void,
    _attr: *const c_void,
) -> c_int {
    // SAFETY: guest condition variable or NULL.
    let Some(object) = (unsafe { cond(object) }) else {
        return EINVAL;
    };
    object.reset(0);
    0
}

/// C `pthread_cond_destroy` → nlist `_pthread_cond_destroy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_cond_destroy(object: *mut c_void) -> c_int {
    // SAFETY: guest condition variable or NULL.
    let Some(object) = (unsafe { cond(object) }) else {
        return EINVAL;
    };
    object.sig.store(DESTROYED, Ordering::Release);
    0
}

unsafe fn wait_on(object: *mut c_void, held: *mut c_void, deadline: Deadline) -> c_int {
    // SAFETY: guest objects or NULL.
    unsafe {
        match (cond(object), mutex(held)) {
            (Some(object), Some(held)) => object.wait(held, deadline),
            _ => EINVAL,
        }
    }
}

/// Seconds and nanoseconds of a guest `struct timespec`, as nanoseconds.
unsafe fn timespec_ns(spec: *const i64) -> Option<u64> {
    if spec.is_null() {
        return None;
    }
    // SAFETY: two 64-bit fields.
    let (seconds, nanos) = unsafe { (spec.read(), spec.add(1).read()) };
    let nanos = u64::try_from(nanos).ok().filter(|&n| n < 1_000_000_000)?;
    let seconds = u64::try_from(seconds).unwrap_or(0);
    Some(seconds.saturating_mul(1_000_000_000).saturating_add(nanos))
}

/// C `pthread_cond_wait` → nlist `_pthread_cond_wait`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_cond_wait(object: *mut c_void, held: *mut c_void) -> c_int {
    unsafe { wait_on(object, held, Deadline::Never) }
}

/// C `pthread_cond_timedwait` → nlist `_pthread_cond_timedwait` (wall clock).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_cond_timedwait(
    object: *mut c_void,
    held: *mut c_void,
    until: *const i64,
) -> c_int {
    // SAFETY: guest timespec or NULL.
    match unsafe { timespec_ns(until) } {
        Some(end) => unsafe { wait_on(object, held, Deadline::Wall(end)) },
        None => EINVAL,
    }
}

/// Darwin `pthread_cond_timedwait_relative_np`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_cond_timedwait_relative_np(
    object: *mut c_void,
    held: *mut c_void,
    span: *const i64,
) -> c_int {
    // SAFETY: guest timespec or NULL.
    match unsafe { timespec_ns(span) } {
        Some(span) => unsafe { wait_on(object, held, Deadline::after(span)) },
        None => EINVAL,
    }
}

/// C `pthread_cond_signal` → nlist `_pthread_cond_signal`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_cond_signal(object: *mut c_void) -> c_int {
    // SAFETY: guest condition variable or NULL.
    unsafe { cond(object) }.map_or(EINVAL, |c| c.notify(false))
}

/// C `pthread_cond_broadcast` → nlist `_pthread_cond_broadcast`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_cond_broadcast(object: *mut c_void) -> c_int {
    // SAFETY: guest condition variable or NULL.
    unsafe { cond(object) }.map_or(EINVAL, |c| c.notify(true))
}

/// C `pthread_condattr_init` → nlist `_pthread_condattr_init`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_condattr_init(attr: *mut SyncAttr) -> c_int {
    attr_init(attr, SIG_COND_ATTR)
}

/// C `pthread_condattr_destroy` → nlist `_pthread_condattr_destroy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_condattr_destroy(attr: *mut SyncAttr) -> c_int {
    attr_with(attr, SIG_COND_ATTR, |a| {
        a.sig = 0;
        0
    })
}

/// C `pthread_condattr_setpshared` → nlist `_pthread_condattr_setpshared`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_condattr_setpshared(
    attr: *mut SyncAttr,
    shared: c_int,
) -> c_int {
    attr_with(attr, SIG_COND_ATTR, |a| set_shared(a, shared))
}

/// C `pthread_condattr_getpshared` → nlist `_pthread_condattr_getpshared`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_condattr_getpshared(
    attr: *mut SyncAttr,
    shared: *mut c_int,
) -> c_int {
    attr_with(attr, SIG_COND_ATTR, |a| get(shared, a.shared))
}

// ── rwlock ──────────────────────────────────────────────────────────────────

/// The part of `pthread_rwlock_t` (200 bytes) used here. Waiting writers keep
/// new readers out.
#[repr(C)]
struct RwLock {
    sig: AtomicU32,
    guard: AtomicU32,
    seq: AtomicU32,
    readers: AtomicU32,
    writer: AtomicU64,
    writers_waiting: AtomicU32,
}

impl RwLock {
    fn reset(&self, sig: u32) {
        self.guard.store(0, Ordering::Relaxed);
        self.seq.store(0, Ordering::Relaxed);
        self.readers.store(0, Ordering::Relaxed);
        self.writer.store(0, Ordering::Relaxed);
        self.writers_waiting.store(0, Ordering::Relaxed);
        self.sig.store(sig, Ordering::Release);
    }

    fn read(&self, wait: bool) -> c_int {
        self.acquire(wait, false)
    }

    fn write(&self, wait: bool) -> c_int {
        self.acquire(wait, true)
    }

    fn acquire(&self, wait: bool, write: bool) -> c_int {
        if self.sig.load(Ordering::Relaxed) == DESTROYED {
            return EINVAL;
        }
        let me = me();
        let mut queued = false;
        loop {
            let seen = {
                let _held = futex::lock(&self.guard);
                let writer = self.writer.load(Ordering::Relaxed);
                if writer == me {
                    return EDEADLK;
                }
                let free = writer == 0
                    && if write {
                        self.readers.load(Ordering::Relaxed) == 0
                    } else {
                        self.writers_waiting.load(Ordering::Relaxed) == 0
                    };
                if free {
                    if write {
                        self.writer.store(me, Ordering::Relaxed);
                        if queued {
                            self.writers_waiting.fetch_sub(1, Ordering::Relaxed);
                        }
                    } else {
                        self.readers.fetch_add(1, Ordering::Relaxed);
                    }
                    return 0;
                }
                if !wait {
                    return EBUSY;
                }
                if write && !queued {
                    self.writers_waiting.fetch_add(1, Ordering::Relaxed);
                    queued = true;
                }
                self.seq.load(Ordering::Relaxed)
            };
            futex::park(&self.seq, seen, 0);
        }
    }

    fn unlock(&self) -> c_int {
        if self.sig.load(Ordering::Relaxed) == DESTROYED {
            return EINVAL;
        }
        {
            let _held = futex::lock(&self.guard);
            if self.writer.load(Ordering::Relaxed) != 0 {
                self.writer.store(0, Ordering::Relaxed);
            } else {
                let readers = self.readers.load(Ordering::Relaxed).saturating_sub(1);
                self.readers.store(readers, Ordering::Relaxed);
            }
            self.seq.fetch_add(1, Ordering::Release);
        }
        futex::wake_all(&self.seq);
        0
    }
}

/// # Safety
/// `lock` is NULL or points to a `pthread_rwlock_t`.
unsafe fn rwlock<'a>(lock: *mut c_void) -> Option<&'a RwLock> {
    // SAFETY: caller contract; every field is atomic.
    unsafe { lock.cast::<RwLock>().as_ref() }
}

/// C `pthread_rwlock_init` → nlist `_pthread_rwlock_init`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_rwlock_init(
    object: *mut c_void,
    _attr: *const c_void,
) -> c_int {
    // SAFETY: guest rwlock or NULL.
    let Some(object) = (unsafe { rwlock(object) }) else {
        return EINVAL;
    };
    object.reset(0);
    0
}

/// C `pthread_rwlock_destroy` → nlist `_pthread_rwlock_destroy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_rwlock_destroy(object: *mut c_void) -> c_int {
    // SAFETY: guest rwlock or NULL.
    let Some(object) = (unsafe { rwlock(object) }) else {
        return EINVAL;
    };
    object.reset(DESTROYED);
    0
}

/// C `pthread_rwlock_rdlock` → nlist `_pthread_rwlock_rdlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_rwlock_rdlock(object: *mut c_void) -> c_int {
    // SAFETY: guest rwlock or NULL.
    unsafe { rwlock(object) }.map_or(EINVAL, |l| l.read(true))
}

/// C `pthread_rwlock_tryrdlock` → nlist `_pthread_rwlock_tryrdlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_rwlock_tryrdlock(object: *mut c_void) -> c_int {
    // SAFETY: guest rwlock or NULL.
    unsafe { rwlock(object) }.map_or(EINVAL, |l| l.read(false))
}

/// C `pthread_rwlock_wrlock` → nlist `_pthread_rwlock_wrlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_rwlock_wrlock(object: *mut c_void) -> c_int {
    // SAFETY: guest rwlock or NULL.
    unsafe { rwlock(object) }.map_or(EINVAL, |l| l.write(true))
}

/// C `pthread_rwlock_trywrlock` → nlist `_pthread_rwlock_trywrlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_rwlock_trywrlock(object: *mut c_void) -> c_int {
    // SAFETY: guest rwlock or NULL.
    unsafe { rwlock(object) }.map_or(EINVAL, |l| l.write(false))
}

/// C `pthread_rwlock_unlock` → nlist `_pthread_rwlock_unlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_rwlock_unlock(object: *mut c_void) -> c_int {
    // SAFETY: guest rwlock or NULL.
    unsafe { rwlock(object) }.map_or(EINVAL, RwLock::unlock)
}

// ── once ────────────────────────────────────────────────────────────────────

const ONCE_DONE: u32 = 0x4B48_4F4E;
const ONCE_RUNNING: u32 = 0x4B48_5255;

/// Run `init` for whoever claims `word` first; the others wait for it.
pub(crate) fn once(word: &AtomicU32, init: impl FnOnce()) {
    loop {
        let current = word.load(Ordering::Acquire);
        if current == ONCE_DONE {
            return;
        }
        if current == ONCE_RUNNING {
            futex::park(word, ONCE_RUNNING, 0);
            continue;
        }
        // Any other value, `PTHREAD_ONCE_INIT`'s signature included, is new.
        if word
            .compare_exchange(current, ONCE_RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            init();
            word.store(ONCE_DONE, Ordering::Release);
            futex::wake_all(word);
            return;
        }
    }
}

/// C `pthread_once` → nlist `_pthread_once`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_once(
    control: *mut c_void,
    init: Option<unsafe extern "C" fn()>,
) -> c_int {
    // The control word follows the signature word of `pthread_once_t`; the
    // first word is enough here.
    // SAFETY: guest `pthread_once_t` or NULL.
    let (Some(word), Some(init)) = (unsafe { control.cast::<AtomicU32>().as_ref() }, init) else {
        return EINVAL;
    };
    once(word, || {
        // arm64e guests pass the routine signed.
        #[allow(clippy::as_conversions)]
        let plain = crate::kh_core::sys::strip_ptrauth_ia(init as usize);
        // SAFETY: the address of the routine the caller registered.
        unsafe {
            let init: unsafe extern "C" fn() = core::mem::transmute(plain);
            init();
        }
    });
    0
}
