//! libc++ pieces of `<mutex>` and `<thread>` that stay in Rust: `__call_once`
//! and `thread::hardware_concurrency`. The classes themselves (mutex,
//! recursive_mutex, condition_variable, thread, random_device) are in
//! `libcxxabi/c/cxx_sync.cpp`.

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::kh_core::sys;

// ── __call_once ─────────────────────────────────────────────────────────────

/// Flag values used by libc++ `__call_once` (unsigned long).
const ONCE_NOT: usize = 0;
const ONCE_DONE: usize = !0_usize; // common libc++ complete sentinel

/// `std::__1::__call_once(unsigned long&, void*, void(*)(void*))` →
/// `__ZNSt3__111__call_onceERVmPvPFvS2_E`.
#[unsafe(export_name = "_ZNSt3__111__call_onceERVmPvPFvS2_E")]
pub(crate) unsafe extern "C" fn std_call_once(
    flag: *mut usize,
    arg: *mut c_void,
    func: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    if flag.is_null() {
        return;
    }
    // SAFETY: guest once flag.
    let cell = unsafe { &*flag.cast::<AtomicUsize>() };
    if cell.load(Ordering::Acquire) == ONCE_DONE {
        return;
    }
    // Single-flight soft: no process-global mutex yet; fine for --version.
    if cell
        .compare_exchange(ONCE_NOT, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        if let Some(f) = func {
            // SAFETY: callee is guest code expecting `arg`; arm64e passes it signed.
            unsafe {
                crate::kh_core::sys::strip_fn1(f)(arg);
            }
        }
        cell.store(ONCE_DONE, Ordering::Release);
    } else {
        // Another thread is running (or already done): spin until complete.
        while cell.load(Ordering::Acquire) != ONCE_DONE {
            core::hint::spin_loop();
        }
    }
}

// ── thread soft surface ─────────────────────────────────────────────────────

/// `std::thread::hardware_concurrency()` →
/// `__ZNSt3__16thread20hardware_concurrencyEv`.
#[unsafe(export_name = "_ZNSt3__16thread20hardware_concurrencyEv")]
pub(crate) unsafe extern "C" fn std_thread_hardware_concurrency() -> c_int {
    // SAFETY: plain query.
    let n = unsafe { sys::helper0(crate::KH_HELPER_NCPU) };
    c_int::try_from(n).unwrap_or(1).max(1)
}
