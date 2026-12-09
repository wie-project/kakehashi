//! DNS name helpers (getnameinfo soft / hostent).

#![allow(unused_imports, dead_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::bool_to_int_with_if,
    clippy::manual_c_str_literals,
    clippy::manual_is_ascii_check,
    clippy::many_single_char_names,
    clippy::used_underscore_binding
)]

use core::ffi::{c_char, c_int, c_void};

use crate::dylib::libsystem_c::stdio::strlen;
use crate::dylib::libsystem_c::string::{strcmp, strcpy};
use crate::kh_core::errno;
use crate::kh_core::heap::{free, malloc};

const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;
const ENOSYS: i32 = 78;
const EAI_NONAME: i32 = 8;
const EAI_FAMILY: i32 = 1;

/// C `gethostbyname` → null (prefer getaddrinfo).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn gethostbyname(_name: *const c_char) -> *mut c_void {
    core::ptr::null_mut()
}
