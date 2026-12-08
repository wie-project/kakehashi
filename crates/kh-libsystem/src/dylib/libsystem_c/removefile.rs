//! `removefile(3)` for `rm`. Behaviour follows `tests/golden/copyfile`.
//! The `REMOVEFILE_SECURE_*` flags remove without overwriting.

#![allow(clippy::as_conversions)]

use core::ffi::{c_char, c_int, c_void};

use super::{fts, posix};
use crate::kh_core::{errno, heap, sys};

const RECURSIVE: u32 = 1 << 0;
const KEEP_PARENT: u32 = 1 << 1;
const CROSS_MOUNT: u32 = 1 << 7;

const PROCEED: c_int = 0;
const SKIP: c_int = 1;
const STOP: c_int = 2;

const EINVAL: i32 = 22;

type Callback = unsafe extern "C" fn(*mut State, *const c_char, usize) -> c_int;

/// `removefile_state_t`.
pub(crate) struct State {
    confirm: usize,
    confirm_context: usize,
    error: usize,
    error_context: usize,
    status: usize,
    status_context: usize,
    errno: c_int,
}

impl State {
    const NEW: Self = Self {
        confirm: 0,
        confirm_context: 0,
        error: 0,
        error_context: 0,
        status: 0,
        status_context: 0,
        errno: 0,
    };

    unsafe fn call(&mut self, callback: usize, path: *const c_char, context: usize) -> c_int {
        if callback == 0 {
            return PROCEED;
        }
        // SAFETY: guest callback, signed on arm64e.
        unsafe {
            let call: Callback = core::mem::transmute(sys::strip_ptrauth_ia(callback));
            call(self, path, context)
        }
    }

    unsafe fn confirmed(&mut self, path: *const c_char) -> c_int {
        unsafe { self.call(self.confirm, path, self.confirm_context) }
    }

    /// Go on after a failure only when the error callback says so.
    unsafe fn failure(&mut self, path: *const c_char, error: i32) -> Result<(), i32> {
        self.errno = error;
        if self.error == 0 || unsafe { self.call(self.error, path, self.error_context) } == STOP {
            Err(error)
        } else {
            Ok(())
        }
    }
}

unsafe fn remove_one(state: &mut State, path: *const c_char, dir: bool) -> Result<(), i32> {
    // SAFETY: NUL terminated path.
    unsafe {
        let rc = if dir {
            posix::rmdir(path)
        } else {
            posix::unlink(path)
        };
        if rc == 0 {
            Ok(())
        } else {
            state.failure(path, errno::get_errno())
        }
    }
}

unsafe fn remove(state: &mut State, path: *const c_char, flags: u32) -> Result<(), i32> {
    // Darwin `struct stat` is 144 bytes with `st_mode` at offset 4.
    let mut st = [0_u64; 18];
    // SAFETY: NUL terminated path; walk entries stay valid until the next read.
    unsafe {
        if posix::lstat(path, st.as_mut_ptr().cast()) != 0 {
            return Err(errno::get_errno());
        }
        if st.as_ptr().cast::<u16>().add(2).read() & 0o170_000 != 0o040_000 {
            return match state.confirmed(path) {
                PROCEED => remove_one(state, path, false),
                _ => Ok(()),
            };
        }
        // A directory is left alone unless recursion is asked for.
        if flags & RECURSIVE == 0 {
            return Ok(());
        }
        let mut walk = fts::Walk::open(path, false, flags & CROSS_MOUNT == 0)?;
        while let Some(entry) = walk.next() {
            let at = entry.path;
            match entry.info {
                fts::D => match state.confirmed(at) {
                    SKIP => entry.skip(),
                    STOP => break,
                    _ => {}
                },
                fts::DP => {
                    let kept = entry.skipped || (entry.level == 0 && flags & KEEP_PARENT != 0);
                    if !kept {
                        remove_one(state, at, true)?;
                    }
                }
                fts::DNR | fts::ERR | fts::NS => state.failure(at, entry.error)?,
                _ => match state.confirmed(at) {
                    SKIP => {}
                    STOP => break,
                    _ => remove_one(state, at, false)?,
                },
            }
        }
        Ok(())
    }
}

/// C `removefile` → nlist `_removefile`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn removefile(
    path: *const c_char,
    state: *mut State,
    flags: u32,
) -> c_int {
    if path.is_null() {
        errno::set_errno(EINVAL);
        return -1;
    }
    let mut local = State::NEW;
    // SAFETY: guest state or NULL.
    let result = unsafe {
        let state = state.as_mut().unwrap_or(&mut local);
        remove(state, path, flags)
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            errno::set_errno(error);
            -1
        }
    }
}

/// C `removefile_state_alloc` → nlist `_removefile_state_alloc`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn removefile_state_alloc() -> *mut State {
    // SAFETY: fresh allocation.
    unsafe {
        let state = heap::malloc(size_of::<State>()).cast::<State>();
        if !state.is_null() {
            state.write(State::NEW);
        }
        state
    }
}

/// C `removefile_state_free` → nlist `_removefile_state_free`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn removefile_state_free(state: *mut State) -> c_int {
    // SAFETY: state from `removefile_state_alloc`, or NULL.
    unsafe { heap::free(state.cast()) };
    0
}

/// C `removefile_state_get` → nlist `_removefile_state_get`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn removefile_state_get(
    state: *mut State,
    key: u32,
    dst: *mut c_void,
) -> c_int {
    // SAFETY: `dst` has the type the key names.
    unsafe {
        if let Some(s) = state.as_ref().filter(|_| !dst.is_null()) {
            let value = match key {
                1 => s.confirm,
                2 => s.confirm_context,
                3 => s.error,
                4 => s.error_context,
                5 => {
                    dst.cast::<c_int>().write(s.errno);
                    return 0;
                }
                6 => s.status,
                7 => s.status_context,
                _ => {
                    errno::set_errno(EINVAL);
                    return -1;
                }
            };
            dst.cast::<usize>().write(value);
            return 0;
        }
    }
    errno::set_errno(EINVAL);
    -1
}

/// C `removefile_state_set` → nlist `_removefile_state_set`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn removefile_state_set(
    state: *mut State,
    key: u32,
    value: *const c_void,
) -> c_int {
    // SAFETY: guest state; callbacks and contexts are the pointer itself.
    if let Some(s) = unsafe { state.as_mut() } {
        let slot = match key {
            1 => &mut s.confirm,
            2 => &mut s.confirm_context,
            3 => &mut s.error,
            4 => &mut s.error_context,
            6 => &mut s.status,
            7 => &mut s.status_context,
            _ => {
                errno::set_errno(EINVAL);
                return -1;
            }
        };
        *slot = value.addr();
        return 0;
    }
    errno::set_errno(EINVAL);
    -1
}
