//! `dispatch_semaphore_*` and `dispatch_once`.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::{Callback, Header, Kind, deadline};
use crate::dylib::libsystem_pthread::futex;
use crate::dylib::libsystem_pthread::semaphore::{Semaphore, Wait};

#[repr(C)]
pub(crate) struct SemaphoreObject {
    /// First, as in every object; read through casts.
    #[allow(dead_code)]
    header: Header,
    semaphore: Semaphore,
}

/// `dispatch_semaphore_create`; NULL for a negative value.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_semaphore_create(value: isize) -> *mut SemaphoreObject {
    if value < 0 {
        return core::ptr::null_mut();
    }
    let semaphore = Semaphore::new();
    semaphore.set(u32::try_from(value).unwrap_or(u32::MAX));
    Box::into_raw(Box::new(SemaphoreObject {
        header: Header::new(Kind::Semaphore, 1),
        semaphore,
    }))
}

/// `dispatch_semaphore_signal`: non-zero when a thread was woken.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_semaphore_signal(object: *mut SemaphoreObject) -> isize {
    // SAFETY: a semaphore from `dispatch_semaphore_create`, or NULL.
    unsafe { object.as_ref() }.map_or(0, |o| isize::from(o.semaphore.signal()))
}

/// `dispatch_semaphore_wait`: 0 once a unit is taken, non-zero on timeout.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_semaphore_wait(
    object: *mut SemaphoreObject,
    timeout: u64,
) -> isize {
    // SAFETY: a semaphore from `dispatch_semaphore_create`, or NULL.
    unsafe { object.as_ref() }.map_or(0, |o| {
        isize::from(o.semaphore.wait(deadline(timeout)) != Wait::Taken)
    })
}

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
    unsafe { run_once(predicate, || super::invoke(block)) };
}

/// `dispatch_once_f`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_once_f(
    predicate: *mut isize,
    context: *mut c_void,
    function: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    let callback = Callback::function(function);
    unsafe { run_once(predicate, || callback.call(context)) };
}
