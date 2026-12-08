//! Worker threads that run what the queues let through.

use alloc::collections::VecDeque;
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::queue::{self, Task};
use super::{LOCK, lock, source};
use crate::dylib::libsystem_c::posix;
use crate::dylib::libsystem_pthread as pthread;
use crate::dylib::libsystem_pthread::attr::{self, Attr};
use crate::dylib::libsystem_pthread::futex;
use crate::kh_core::sys;

const MAX_WORKERS: u32 = 64;
/// An idle worker leaves after this many waits of 50 ms.
const IDLE_ROUNDS: u32 = 100;
const SIG_SETMASK: c_int = 3;
/// Workers leave signals to the program's own threads; faults still arrive.
/// Bit `n - 1` is signal `n`: all but ILL, TRAP, ABRT, EMT, FPE, BUS, SEGV, SYS.
static WORKER_MASK: u32 =
    !((1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 9) | (1 << 10) | (1 << 11));

static mut READY: VecDeque<Task> = VecDeque::new();
static SEQ: AtomicU32 = AtomicU32::new(0);
static IDLE: AtomicU32 = AtomicU32::new(0);
static WORKERS: AtomicU32 = AtomicU32::new(0);
static FORK_HANDLERS: AtomicBool = AtomicBool::new(false);

pub(crate) fn processors() -> usize {
    // SAFETY: plain query.
    let count = unsafe { sys::helper0(crate::KH_HELPER_NCPU) };
    usize::try_from(count).unwrap_or(1).max(1)
}

/// Queue a task for a worker. The dispatch lock is held.
pub(crate) fn submit(task: Task) {
    // SAFETY: the list is only touched under the lock.
    let waiting = unsafe {
        let ready = &mut *(&raw mut READY);
        ready.push_back(task);
        ready.len()
    };
    SEQ.fetch_add(1, Ordering::Release);
    futex::wake(&SEQ, 1);
    let idle = usize::try_from(IDLE.load(Ordering::Relaxed)).unwrap_or(0);
    if waiting > idle && WORKERS.load(Ordering::Relaxed) < MAX_WORKERS && spawn(worker) {
        WORKERS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Start a detached thread running `start`. The dispatch lock is held.
pub(crate) fn spawn(start: unsafe extern "C" fn(*mut c_void) -> *mut c_void) -> bool {
    register_fork_handlers();
    let mut attributes = [0_u64; 8];
    let attributes = attributes.as_mut_ptr().cast::<Attr>();
    let mut thread = core::ptr::null_mut::<c_void>();
    // SAFETY: a local `pthread_attr_t` and thread slot.
    unsafe {
        let _ = attr::pthread_attr_init(attributes);
        let _ = attr::pthread_attr_setdetachstate(attributes, attr::DETACHED.cast_signed());
        pthread::pthread_create(
            (&raw mut thread).cast(),
            attributes,
            start as *mut c_void,
            core::ptr::null_mut(),
        ) == 0
    }
}

/// Block the signals dispatch threads do not take.
pub(crate) fn block_signals() {
    // SAFETY: a local `sigset_t`.
    unsafe {
        let _ = posix::pthread_sigmask(
            SIG_SETMASK,
            (&raw const WORKER_MASK).cast(),
            core::ptr::null_mut(),
        );
    }
}

unsafe extern "C" fn worker(_: *mut c_void) -> *mut c_void {
    block_signals();
    let mut idle_rounds = 0;
    loop {
        let (task, seen) = {
            let _held = lock();
            // SAFETY: the list is only touched under the lock.
            let task = unsafe { (*(&raw mut READY)).pop_front() };
            if task.is_none() {
                if idle_rounds > IDLE_ROUNDS {
                    WORKERS.fetch_sub(1, Ordering::Relaxed);
                    return core::ptr::null_mut();
                }
                IDLE.fetch_add(1, Ordering::Relaxed);
            }
            (task, SEQ.load(Ordering::Relaxed))
        };
        if let Some(task) = task {
            idle_rounds = 0;
            // SAFETY: a task its queues let through.
            unsafe { queue::run(task) };
        } else {
            futex::park(&SEQ, seen, 0);
            IDLE.fetch_sub(1, Ordering::Relaxed);
            idle_rounds += 1;
        }
    }
}

// A forked child has only the forking thread: forget the others, and do not
// inherit a lock one of them held.

unsafe extern "C" fn before_fork() {
    core::mem::forget(futex::lock(&LOCK));
}

unsafe extern "C" fn after_fork_parent() {
    LOCK.store(0, Ordering::Release);
}

unsafe extern "C" fn after_fork_child() {
    // SAFETY: single threaded child, lock held since `before_fork`.
    unsafe {
        // The tasks point into stacks of threads that no longer exist: leak them.
        core::mem::forget(core::mem::take(&mut *(&raw mut READY)));
        source::forget_event_thread();
    }
    IDLE.store(0, Ordering::Relaxed);
    WORKERS.store(0, Ordering::Relaxed);
    LOCK.store(0, Ordering::Release);
}

fn register_fork_handlers() {
    if !FORK_HANDLERS.swap(true, Ordering::AcqRel) {
        // SAFETY: handlers live as long as the library.
        let _ = unsafe {
            posix::pthread_atfork(
                Some(before_fork),
                Some(after_fork_parent),
                Some(after_fork_child),
            )
        };
    }
}
