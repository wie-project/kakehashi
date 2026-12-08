//! `os_unfair_lock`: one word holding the owner's number. Behaviour follows
//! `tests/golden/locks`.

use core::sync::atomic::{AtomicU32, Ordering};

use super::{current_thread_number, futex};

/// Set while a thread may be sleeping on the word.
const WAITERS: u32 = 1 << 31;

/// # Safety
/// `lock` is NULL or points to an `os_unfair_lock`.
unsafe fn word<'a>(lock: *mut u32) -> Option<&'a AtomicU32> {
    // SAFETY: caller contract; the word is only touched atomically.
    unsafe { lock.cast::<AtomicU32>().as_ref() }
}

fn try_take(word: &AtomicU32, value: u32) -> bool {
    word.compare_exchange(0, value, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

fn take(word: &AtomicU32) {
    let me = current_thread_number();
    if try_take(word, me) {
        return;
    }
    loop {
        let current = word.load(Ordering::Relaxed);
        if current == 0 {
            // Others may still sleep: keep the flag so unlock wakes them.
            if try_take(word, me | WAITERS) {
                return;
            }
            continue;
        }
        if current & !WAITERS == me {
            // Locking twice is a crash on macOS.
            // SAFETY: never returns.
            unsafe { crate::kh_core::process::abort() };
        }
        let marked = current | WAITERS;
        if current == marked
            || word
                .compare_exchange(current, marked, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            futex::park(word, marked, 0);
        }
    }
}

fn owned_by_me(word: &AtomicU32) -> bool {
    word.load(Ordering::Relaxed) & !WAITERS == current_thread_number()
}

/// `os_unfair_lock_lock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_unfair_lock_lock(lock: *mut u32) {
    // SAFETY: guest lock or NULL.
    if let Some(word) = unsafe { word(lock) } {
        take(word);
    }
}

/// `os_unfair_lock_lock_with_options` (the options are scheduling hints).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_unfair_lock_lock_with_options(lock: *mut u32, _options: u32) {
    unsafe { os_unfair_lock_lock(lock) };
}

/// `os_unfair_lock_trylock` → 1 when taken.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_unfair_lock_trylock(lock: *mut u32) -> u8 {
    // SAFETY: guest lock or NULL.
    unsafe { word(lock) }.map_or(0, |w| u8::from(try_take(w, current_thread_number())))
}

/// `os_unfair_lock_unlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_unfair_lock_unlock(lock: *mut u32) {
    // SAFETY: guest lock or NULL.
    if let Some(word) = unsafe { word(lock) }
        && word.swap(0, Ordering::Release) & WAITERS != 0
    {
        futex::wake(word, 1);
    }
}

/// `os_unfair_lock_assert_owner`: crashes unless the caller holds the lock.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_unfair_lock_assert_owner(lock: *mut u32) {
    // SAFETY: guest lock or NULL; `abort` never returns.
    unsafe {
        if !word(lock).is_some_and(owned_by_me) {
            crate::kh_core::process::abort();
        }
    }
}

/// `os_unfair_lock_assert_not_owner`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_unfair_lock_assert_not_owner(lock: *mut u32) {
    // SAFETY: guest lock or NULL; `abort` never returns.
    unsafe {
        if word(lock).is_some_and(owned_by_me) {
            crate::kh_core::process::abort();
        }
    }
}
