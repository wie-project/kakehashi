//! `os_lock_lock` / `os_lock_unlock`, the generic form Apple `ld` uses. The
//! object starts with a type pointer; the lock word follows it.

use core::ffi::c_void;

use crate::dylib::libsystem_pthread::unfair::{os_unfair_lock_lock, os_unfair_lock_unlock};

/// `__os_lock_type_unfair` data (opaque lock type table).
#[unsafe(no_mangle)]
#[used]
pub(crate) static mut _os_lock_type_unfair: [usize; 4] = [0; 4];

/// The lock word of an `os_lock_t`, NULL for a NULL lock.
fn word(lock: *mut c_void) -> *mut u32 {
    if lock.is_null() {
        return core::ptr::null_mut();
    }
    lock.wrapping_byte_add(size_of::<usize>()).cast()
}

/// `os_lock_lock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_lock_lock(lock: *mut c_void) {
    // SAFETY: the unfair lock inside a guest `os_lock_t`, or NULL.
    unsafe { os_unfair_lock_lock(word(lock)) };
}

/// `os_lock_unlock`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn os_lock_unlock(lock: *mut c_void) {
    // SAFETY: as above.
    unsafe { os_unfair_lock_unlock(word(lock)) };
}
