//! Counting semaphores: the core shared with `dispatch_semaphore_*`, and the
//! Mach `semaphore_*` calls. Behaviour follows `tests/golden/locks`.

use core::ffi::c_int;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::futex::{self, Deadline};

/// Outcome of a wait.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    Taken,
    TimedOut,
    Destroyed,
}

/// `seq` changes on every event a sleeper must look at; `epoch` on
/// `signal_all`; `life` on destroy.
pub(crate) struct Semaphore {
    guard: AtomicU32,
    seq: AtomicU32,
    count: AtomicU32,
    waiters: AtomicU32,
    epoch: AtomicU32,
    life: AtomicU32,
}

impl Semaphore {
    pub(crate) const fn new() -> Self {
        Self {
            guard: AtomicU32::new(0),
            seq: AtomicU32::new(0),
            count: AtomicU32::new(0),
            waiters: AtomicU32::new(0),
            epoch: AtomicU32::new(0),
            life: AtomicU32::new(0),
        }
    }

    pub(crate) fn set(&self, count: u32) {
        self.count.store(count, Ordering::Release);
    }

    pub(crate) fn wait(&self, deadline: Deadline) -> Wait {
        let (epoch, life) = {
            let _held = futex::lock(&self.guard);
            self.waiters.fetch_add(1, Ordering::Relaxed);
            (
                self.epoch.load(Ordering::Relaxed),
                self.life.load(Ordering::Relaxed),
            )
        };
        loop {
            let seen = {
                let _held = futex::lock(&self.guard);
                let count = self.count.load(Ordering::Relaxed);
                let result = if self.life.load(Ordering::Relaxed) != life {
                    Some(Wait::Destroyed)
                } else if self.epoch.load(Ordering::Relaxed) != epoch {
                    Some(Wait::Taken)
                } else if count > 0 {
                    self.count.store(count.saturating_sub(1), Ordering::Relaxed);
                    Some(Wait::Taken)
                } else if deadline.left().is_none() {
                    Some(Wait::TimedOut)
                } else {
                    None
                };
                if let Some(result) = result {
                    self.waiters.fetch_sub(1, Ordering::Relaxed);
                    return result;
                }
                self.seq.load(Ordering::Relaxed)
            };
            futex::park(&self.seq, seen, deadline.left().unwrap_or(1));
        }
    }

    /// Change state and tell the sleepers. Every write happens under the lock: a
    /// waiter may take the unit and free the semaphore as soon as it is out.
    fn publish<R>(&self, change: impl FnOnce() -> R) -> R {
        let result = {
            let _held = futex::lock(&self.guard);
            let result = change();
            self.seq.fetch_add(1, Ordering::Release);
            result
        };
        // Only the address is used from here on.
        futex::wake_all(&self.seq);
        result
    }

    /// Add one unit; `true` when a thread was waiting for it.
    pub(crate) fn signal(&self) -> bool {
        self.publish(|| {
            let count = self.count.load(Ordering::Relaxed);
            self.count.store(count.saturating_add(1), Ordering::Relaxed);
            self.waiters.load(Ordering::Relaxed) > count
        })
    }

    /// Release the threads waiting now; nothing is stored.
    fn signal_all(&self) {
        self.publish(|| self.epoch.fetch_add(1, Ordering::Release));
    }

    fn destroy(&self) {
        self.publish(|| self.life.fetch_add(1, Ordering::Release));
    }
}

// ── Mach ────────────────────────────────────────────────────────────────────

const KERN_SUCCESS: c_int = 0;
const KERN_INVALID_ARGUMENT: c_int = 4;
const KERN_RESOURCE_SHORTAGE: c_int = 6;
const KERN_INVALID_NAME: c_int = 15;
const KERN_TERMINATED: c_int = 37;
const KERN_OPERATION_TIMED_OUT: c_int = 49;
const MACH_SEND_INVALID_DEST: c_int = 0x1000_000A;

const SLOTS: usize = 1024;
/// A port name is the slot number plus one, with the slot's reuse count above,
/// so that a destroyed name stays invalid.
const SLOT_BITS: u32 = 12;

struct Slot {
    used: AtomicBool,
    name: AtomicU32,
    reuse: AtomicU32,
    semaphore: Semaphore,
}

static TABLE: [Slot; SLOTS] = [const {
    Slot {
        used: AtomicBool::new(false),
        name: AtomicU32::new(0),
        reuse: AtomicU32::new(0),
        semaphore: Semaphore::new(),
    }
}; SLOTS];

fn slot(name: u32) -> Option<&'static Slot> {
    let index = usize::try_from(name & ((1 << SLOT_BITS) - 1)).ok()?;
    let slot = TABLE.get(index.checked_sub(1)?)?;
    (slot.name.load(Ordering::Acquire) == name).then_some(slot)
}

/// `semaphore_create(task, semaphore, policy, value)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn semaphore_create(
    _task: usize,
    semaphore: *mut u32,
    _policy: c_int,
    value: c_int,
) -> c_int {
    let Ok(value) = u32::try_from(value) else {
        return KERN_INVALID_ARGUMENT;
    };
    if semaphore.is_null() {
        return KERN_INVALID_ARGUMENT;
    }
    for (slot, number) in TABLE.iter().zip(1_u32..) {
        if slot.used.swap(true, Ordering::AcqRel) {
            continue;
        }
        let reuse = slot.reuse.fetch_add(1, Ordering::Relaxed);
        let name = number | reuse.wrapping_shl(SLOT_BITS);
        slot.semaphore.set(value);
        slot.name.store(name, Ordering::Release);
        // SAFETY: guest out-parameter.
        unsafe { semaphore.write(name) };
        return KERN_SUCCESS;
    }
    KERN_RESOURCE_SHORTAGE
}

/// `semaphore_destroy(task, semaphore)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn semaphore_destroy(_task: usize, name: u32) -> c_int {
    let Some(slot) = slot(name) else {
        return MACH_SEND_INVALID_DEST;
    };
    slot.name.store(0, Ordering::Release);
    slot.semaphore.destroy();
    slot.used.store(false, Ordering::Release);
    KERN_SUCCESS
}

/// `semaphore_signal(semaphore)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn semaphore_signal(name: u32) -> c_int {
    slot(name).map_or(KERN_INVALID_NAME, |slot| {
        let _ = slot.semaphore.signal();
        KERN_SUCCESS
    })
}

/// `semaphore_signal_all(semaphore)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn semaphore_signal_all(name: u32) -> c_int {
    slot(name).map_or(KERN_INVALID_NAME, |slot| {
        slot.semaphore.signal_all();
        KERN_SUCCESS
    })
}

fn wait_on(name: u32, deadline: Deadline) -> c_int {
    slot(name).map_or(KERN_INVALID_NAME, |slot| {
        match slot.semaphore.wait(deadline) {
            Wait::Taken => KERN_SUCCESS,
            Wait::TimedOut => KERN_OPERATION_TIMED_OUT,
            Wait::Destroyed => KERN_TERMINATED,
        }
    })
}

/// `semaphore_wait(semaphore)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn semaphore_wait(name: u32) -> c_int {
    wait_on(name, Deadline::Never)
}

/// `semaphore_timedwait(semaphore, wait_time)`: `mach_timespec_t` by value
/// (seconds in the low half, nanoseconds in the high half).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn semaphore_timedwait(name: u32, span: u64) -> c_int {
    let seconds = span & 0xFFFF_FFFF;
    let nanos = span >> 32;
    if nanos >= 1_000_000_000 {
        return KERN_INVALID_ARGUMENT;
    }
    let total = seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
    wait_on(name, Deadline::after(total))
}
