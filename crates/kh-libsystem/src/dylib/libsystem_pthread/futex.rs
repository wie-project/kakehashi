//! Waiting on a 32-bit word through the runtime, a small lock built on it, and
//! the two clocks that timed waits use.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::dylib::libsystem_c::posix::clock_gettime_nsec_np;
use crate::kh_core::helpers::KH_HELPER_YIELD;
use crate::kh_core::sys;
use crate::{KH_HELPER_PARK, KH_HELPER_WAKE};

const CLOCK_REALTIME: i32 = 0;
const CLOCK_UPTIME_RAW: i32 = 8;

fn address(word: &AtomicU32) -> u64 {
    u64::try_from(word.as_ptr().addr()).unwrap_or(0)
}

/// Sleep while `word` holds `expected`, for `max_ns` at the longest (0: until
/// woken). Returns early at any time: callers re-check in a loop.
pub(crate) fn park(word: &AtomicU32, expected: u32, max_ns: u64) {
    // SAFETY: live 4-byte aligned guest word.
    let _ = unsafe { sys::helper3(KH_HELPER_PARK, address(word), u64::from(expected), max_ns) };
}

/// Wake up to `count` sleepers on `word`.
pub(crate) fn wake(word: &AtomicU32, count: u32) {
    // SAFETY: live 4-byte aligned guest word.
    let _ = unsafe { sys::helper2(KH_HELPER_WAKE, address(word), u64::from(count)) };
}

pub(crate) fn wake_all(word: &AtomicU32) {
    wake(word, u32::MAX);
}

/// Releases the lock it was taken from when dropped.
pub(crate) struct Guard<'a>(&'a AtomicU32);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

/// Lock a word that guards a few fields for a few instructions.
pub(crate) fn lock(word: &AtomicU32) -> Guard<'_> {
    while word.swap(1, Ordering::Acquire) != 0 {
        // SAFETY: plain yield trap.
        let _ = unsafe { sys::helper1(KH_HELPER_YIELD, 0) };
    }
    Guard(word)
}

/// Nanoseconds since the epoch.
pub(crate) fn wall_ns() -> u64 {
    // SAFETY: no pointers.
    unsafe { clock_gettime_nsec_np(CLOCK_REALTIME) }
}

/// Nanoseconds of uptime.
pub(crate) fn uptime_ns() -> u64 {
    // SAFETY: no pointers.
    unsafe { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }
}

/// When a wait gives up.
#[derive(Clone, Copy)]
pub(crate) enum Deadline {
    Never,
    Uptime(u64),
    Wall(u64),
}

impl Deadline {
    pub(crate) fn after(ns: u64) -> Self {
        Self::Uptime(uptime_ns().saturating_add(ns))
    }

    /// Nanoseconds left (0: no limit), or `None` once the time has passed.
    pub(crate) fn left(self) -> Option<u64> {
        let (end, now) = match self {
            Self::Never => return Some(0),
            Self::Uptime(end) => (end, uptime_ns()),
            Self::Wall(end) => (end, wall_ns()),
        };
        end.checked_sub(now).filter(|&left| left > 0)
    }
}
