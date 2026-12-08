//! Misc ld-classic soft symbols.

#![allow(unused_imports)]
#![allow(
    static_mut_refs,
    non_snake_case,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::items_after_statements,
    clippy::manual_c_str_literals,
    clippy::many_single_char_names,
    clippy::missing_safety_doc,
    clippy::not_unsafe_ptr_arg_deref,
    clippy::too_many_arguments,
    clippy::used_underscore_binding
)]

use core::ffi::{c_char, c_int, c_void};

use crate::dylib::libsystem_c::stdio::{memcpy, strlen};
use crate::kh_core::errno;
use crate::kh_core::heap::malloc;

const EINVAL: i32 = 22;

/// C `sleep` → nlist `_sleep`: returns the seconds left (rounded up) when a
/// signal handler cut the sleep short.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sleep(seconds: u32) -> u32 {
    let ts: [i64; 2] = [i64::from(seconds), 0];
    let mut rem = [0_i64; 2];
    let rc = unsafe {
        crate::dylib::libsystem_c::posix::nanosleep(ts.as_ptr().cast(), rem.as_mut_ptr().cast())
    };
    if rc == 0 {
        return 0;
    }
    let left = rem[0].max(0) + i64::from(rem[1] > 0);
    u32::try_from(left).unwrap_or(u32::MAX)
}

/// `mkdtemp` — fill trailing `XXXXXX`, create the directory (0700), return path.
///
/// Observed: modern `ld` `-lto_library` uses `/tmp/ld-support-XXXXXX` then
/// joins `libLTO.dylib`. The old soft path only rewrote X's and **never
/// mkdir'd**, so later path joins saw a non-directory and wedged on
/// access/stat of glued names like `/tmpld-support-…libLTO.dylib`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn mkdtemp(template: *mut c_char) -> *mut c_char {
    if template.is_null() {
        return core::ptr::null_mut();
    }
    let Some((xs, count)) = (unsafe { crate::dylib::libsystem_c::posix::template_x_run(template) })
    else {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    };
    let mut state = unsafe { crate::dylib::libsystem_c::posix::template_seed(template) };
    for _attempt in 0..256 {
        unsafe { crate::dylib::libsystem_c::posix::fill_random(xs, count, &mut state) };
        // Darwin mkdir mode is often 0700 for mkdtemp.
        let rc = unsafe { crate::dylib::libsystem_c::posix::mkdir(template, 0o700) };
        if rc == 0 {
            return template;
        }
        // Retry only on EEXIST.
        if errno::get_errno() != 17 {
            return core::ptr::null_mut();
        }
    }
    errno::set_errno(17); // EEXIST
    core::ptr::null_mut()
}

/// `pthread_attr_setstacksize` soft success.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pthread_attr_setstacksize(
    _attr: *mut c_void,
    _size: usize,
) -> c_int {
    0
}

/// `vm_page_size` global.
#[unsafe(no_mangle)]
#[used]
pub(crate) static mut vm_page_size: usize = 16384;

/// `mach_host_self` → soft port 1.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn mach_host_self() -> u32 {
    1
}

/// `host_statistics` — soft zero fill / success.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn host_statistics(
    _host: u32,
    _flavor: c_int,
    host_info_out: *mut c_int,
    host_info_out_cnt: *mut u32,
) -> c_int {
    if !host_info_out.is_null() && !host_info_out_cnt.is_null() {
        let n = unsafe { (*host_info_out_cnt) as usize };
        let mut i = 0_usize;
        while i < n {
            unsafe {
                host_info_out.add(i).write(0);
            }
            i = i.saturating_add(1);
        }
    }
    0
}
