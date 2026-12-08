//! Dispatch groups.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use super::queue::{self, Queue, Work};
use super::{Callback, Header, Kind, deadline, lock, trap};
use crate::dylib::libsystem_pthread::futex;

/// `KERN_OPERATION_TIMED_OUT`.
const TIMED_OUT: isize = 49;

#[repr(C)]
pub(crate) struct Group {
    /// First, as in every object; read through casts.
    #[allow(dead_code)]
    header: Header,
    count: u32,
    /// Changes each time the group empties.
    seq: AtomicU32,
    notify: Vec<(*mut Queue, Work)>,
}

/// `dispatch_group_create`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn dispatch_group_create() -> *mut Group {
    Box::into_raw(Box::new(Group {
        header: Header::new(Kind::Group, 1),
        count: 0,
        seq: AtomicU32::new(0),
        notify: Vec::new(),
    }))
}

unsafe fn enter_locked(group: *mut Group) {
    // SAFETY: a live group, under the lock.
    unsafe {
        // Outstanding work keeps the group alive.
        super::retain(group.cast());
        (*group).count += 1;
    }
}

/// `dispatch_group_enter`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_enter(group: *mut Group) {
    if group.is_null() {
        return;
    }
    unsafe {
        let _held = lock();
        enter_locked(group);
    }
}

pub(crate) unsafe fn leave(group: *mut Group) {
    // SAFETY: a live group.
    unsafe {
        {
            let _held = lock();
            if (*group).count == 0 {
                trap();
            }
            (*group).count -= 1;
            if (*group).count == 0 {
                (*group).seq.fetch_add(1, Ordering::Release);
                futex::wake_all(&(*group).seq);
                for (target, work) in core::mem::take(&mut (*group).notify) {
                    queue::enqueue_locked(target, work, false, core::ptr::null_mut());
                    // `enqueue_locked` holds its own reference now.
                    super::release_locked_queue(target);
                }
            }
        }
        super::release(group.cast());
    }
}

/// `dispatch_group_leave`; more leaves than enters crash.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_leave(group: *mut Group) {
    if !group.is_null() {
        unsafe { leave(group) };
    }
}

/// `dispatch_group_wait`: 0 once the group is empty.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_wait(group: *mut Group, timeout: u64) -> isize {
    if group.is_null() {
        return 0;
    }
    let deadline = deadline(timeout);
    // SAFETY: the caller holds a reference to the group.
    unsafe {
        let started = (*group).seq.load(Ordering::Acquire);
        loop {
            let seen = {
                let _held = lock();
                let seen = (*group).seq.load(Ordering::Acquire);
                if (*group).count == 0 || seen != started {
                    return 0;
                }
                seen
            };
            let Some(left) = deadline.left() else {
                return TIMED_OUT;
            };
            futex::park(&(*group).seq, seen, left);
        }
    }
}

unsafe fn submit(group: *mut Group, target: *mut Queue, callback: Callback) {
    if group.is_null() || target.is_null() {
        return;
    }
    // SAFETY: live objects.
    unsafe {
        let _held = lock();
        enter_locked(group);
        queue::enqueue_locked(target, Work::Run(callback), false, group);
    }
}

/// `dispatch_group_async`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_async(
    group: *mut Group,
    target: *mut Queue,
    block: *mut c_void,
) {
    unsafe { submit(group, target, Callback::copy(block)) };
}

/// `dispatch_group_async_f`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_async_f(
    group: *mut Group,
    target: *mut Queue,
    context: *mut c_void,
    function: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    let callback = Callback::bound(function, context);
    unsafe { submit(group, target, callback) };
}

unsafe fn notify(group: *mut Group, target: *mut Queue, callback: Callback) {
    if group.is_null() || target.is_null() {
        return;
    }
    // SAFETY: live objects.
    unsafe {
        let _held = lock();
        if (*group).count == 0 {
            queue::enqueue_locked(target, Work::Run(callback), false, core::ptr::null_mut());
        } else {
            super::retain(target.cast());
            (*group).notify.push((target, Work::Run(callback)));
        }
    }
}

/// `dispatch_group_notify`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_notify(
    group: *mut Group,
    target: *mut Queue,
    block: *mut c_void,
) {
    unsafe { notify(group, target, Callback::copy(block)) };
}

/// `dispatch_group_notify_f`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn dispatch_group_notify_f(
    group: *mut Group,
    target: *mut Queue,
    context: *mut c_void,
    function: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    let callback = Callback::bound(function, context);
    unsafe { notify(group, target, callback) };
}
