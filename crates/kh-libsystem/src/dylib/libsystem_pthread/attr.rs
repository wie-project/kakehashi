//! `pthread_attr_t`. Behaviour follows `tests/golden/pthreads`.

use core::ffi::c_int;

const EINVAL: c_int = 22;
const ENOTSUP: c_int = 45;

const SIG_ATTR: u32 = 0x5448_5241;

pub(crate) const JOINABLE: u32 = 1;
pub(crate) const DETACHED: u32 = 2;

pub(crate) const DEFAULT_STACK: usize = 512 * 1024;
const DEFAULT_GUARD: usize = 16 * 1024;
const SCOPE_SYSTEM: u32 = 1;
const SCOPE_PROCESS: u32 = 2;
pub(crate) const SCHED_OTHER: u32 = 1;
pub(crate) const DEFAULT_PRIORITY: c_int = 31;
const INHERIT_SCHED: u32 = 1;
const EXPLICIT_SCHED: u32 = 2;

/// The part of `pthread_attr_t` (64 bytes) used here.
#[repr(C)]
pub(crate) struct Attr {
    sig: u32,
    _pad: u32,
    pub(crate) detach_state: u32,
    inherit: u32,
    policy: u32,
    priority: c_int,
    pub(crate) stack_size: usize,
    guard_size: usize,
}

impl Attr {
    pub(crate) fn valid(&self) -> bool {
        self.sig == SIG_ATTR
    }
}

fn with(attr: *mut Attr, f: impl FnOnce(&mut Attr) -> c_int) -> c_int {
    // SAFETY: guest attribute object or NULL.
    match unsafe { attr.as_mut() } {
        Some(attr) if attr.valid() => f(attr),
        _ => EINVAL,
    }
}

fn put<T>(out: *mut T, value: T) -> c_int {
    if out.is_null() {
        return EINVAL;
    }
    // SAFETY: guest out-parameter of the matching type.
    unsafe { out.write(value) };
    0
}

/// C `pthread_attr_init` → nlist `_pthread_attr_init`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_init(attr: *mut Attr) -> c_int {
    put(
        attr,
        Attr {
            sig: SIG_ATTR,
            _pad: 0,
            detach_state: JOINABLE,
            inherit: INHERIT_SCHED,
            policy: SCHED_OTHER,
            priority: DEFAULT_PRIORITY,
            stack_size: DEFAULT_STACK,
            guard_size: DEFAULT_GUARD,
        },
    )
}

/// C `pthread_attr_destroy` → nlist `_pthread_attr_destroy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_destroy(attr: *mut Attr) -> c_int {
    with(attr, |a| {
        a.sig = 0;
        0
    })
}

/// C `pthread_attr_setdetachstate`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setdetachstate(
    attr: *mut Attr,
    state: c_int,
) -> c_int {
    with(attr, |a| {
        let state = state.cast_unsigned();
        if state != JOINABLE && state != DETACHED {
            return EINVAL;
        }
        a.detach_state = state;
        0
    })
}

/// C `pthread_attr_getdetachstate`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_getdetachstate(
    attr: *mut Attr,
    state: *mut c_int,
) -> c_int {
    with(attr, |a| put(state, a.detach_state.cast_signed()))
}

/// C `pthread_attr_setstacksize`: a non-zero multiple of 4096.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setstacksize(attr: *mut Attr, size: usize) -> c_int {
    with(attr, |a| {
        if size == 0 || !size.is_multiple_of(4096) {
            return EINVAL;
        }
        a.stack_size = size;
        0
    })
}

/// C `pthread_attr_getstacksize`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_getstacksize(
    attr: *mut Attr,
    size: *mut usize,
) -> c_int {
    with(attr, |a| put(size, a.stack_size))
}

/// C `pthread_attr_setguardsize` (recorded; worker stacks have no guard).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setguardsize(attr: *mut Attr, size: usize) -> c_int {
    with(attr, |a| {
        a.guard_size = size;
        0
    })
}

/// C `pthread_attr_getguardsize`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_getguardsize(
    attr: *mut Attr,
    size: *mut usize,
) -> c_int {
    with(attr, |a| put(size, a.guard_size))
}

/// C `pthread_attr_setschedpolicy` (recorded; scheduling is the host's).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setschedpolicy(
    attr: *mut Attr,
    policy: c_int,
) -> c_int {
    with(attr, |a| {
        a.policy = policy.cast_unsigned();
        0
    })
}

/// C `pthread_attr_getschedpolicy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_getschedpolicy(
    attr: *mut Attr,
    policy: *mut c_int,
) -> c_int {
    with(attr, |a| put(policy, a.policy.cast_signed()))
}

/// C `pthread_attr_setschedparam`: `struct sched_param` starts with the priority.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setschedparam(
    attr: *mut Attr,
    param: *const c_int,
) -> c_int {
    with(attr, |a| {
        // SAFETY: guest `struct sched_param` or NULL.
        match unsafe { param.as_ref() } {
            Some(&priority) => {
                a.priority = priority;
                0
            }
            None => EINVAL,
        }
    })
}

/// C `pthread_attr_getschedparam`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_getschedparam(
    attr: *mut Attr,
    param: *mut c_int,
) -> c_int {
    with(attr, |a| put(param, a.priority))
}

/// C `pthread_attr_setinheritsched`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setinheritsched(
    attr: *mut Attr,
    inherit: c_int,
) -> c_int {
    with(attr, |a| {
        let inherit = inherit.cast_unsigned();
        if inherit != INHERIT_SCHED && inherit != EXPLICIT_SCHED {
            return EINVAL;
        }
        a.inherit = inherit;
        0
    })
}

/// C `pthread_attr_getinheritsched`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_getinheritsched(
    attr: *mut Attr,
    inherit: *mut c_int,
) -> c_int {
    with(attr, |a| put(inherit, a.inherit.cast_signed()))
}

/// C `pthread_attr_setscope`: only system scope exists.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setscope(attr: *mut Attr, scope: c_int) -> c_int {
    with(attr, |_| match scope.cast_unsigned() {
        SCOPE_SYSTEM => 0,
        SCOPE_PROCESS => ENOTSUP,
        _ => EINVAL,
    })
}

/// C `pthread_attr_getscope`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_getscope(attr: *mut Attr, scope: *mut c_int) -> c_int {
    with(attr, |_| put(scope, SCOPE_SYSTEM.cast_signed()))
}
