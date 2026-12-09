//! Soft libm used by ld / tapi.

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

pub(crate) mod basic;
pub(crate) mod consts;
pub(crate) mod dd;
pub(crate) mod kernels;
pub(crate) mod math;

use core::ffi::{c_int, c_void};

/// C `posix_madvise` → nlist `_posix_madvise` (soft success).
///
/// Observed: Apple `libtapi` (G4).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn posix_madvise(
    _addr: *mut c_void,
    _len: usize,
    _advice: c_int,
) -> c_int {
    0
}
