//! uuid soft surface.

#![allow(unused_imports, dead_code)]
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
use crate::kh_core::heap::malloc;

const EINVAL: i32 = 22;

/// `uuid_generate_random`: 122 random bits with the version-4 and variant bits set.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_generate_random(out: *mut u8) {
    if out.is_null() {
        return;
    }
    // SAFETY: 16-byte UUID buffer.
    unsafe {
        crate::dylib::libsystem_c::net::arc4random_buf(out.cast(), 16);
        out.add(6).write((out.add(6).read() & 0x0f) | 0x40);
        out.add(8).write((out.add(8).read() & 0x3f) | 0x80);
    }
}

/// `uuid_generate`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_generate(out: *mut u8) {
    unsafe { uuid_generate_random(out) };
}

/// `uuid_clear`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_clear(uu: *mut u8) {
    if !uu.is_null() {
        unsafe { core::ptr::write_bytes(uu, 0, 16) };
    }
}

/// `uuid_copy`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_copy(dst: *mut u8, src: *const u8) {
    if !dst.is_null() && !src.is_null() {
        unsafe { core::ptr::copy(src, dst, 16) };
    }
}

/// `uuid_is_null`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_is_null(uu: *const u8) -> c_int {
    if uu.is_null() {
        return 1;
    }
    let bytes = unsafe { core::slice::from_raw_parts(uu, 16) };
    c_int::from(bytes.iter().all(|&b| b == 0))
}

/// `uuid_compare`: byte order, -1 / 0 / 1.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_compare(a: *const u8, b: *const u8) -> c_int {
    let (x, y) = unsafe {
        (
            core::slice::from_raw_parts(a, 16),
            core::slice::from_raw_parts(b, 16),
        )
    };
    match x.cmp(y) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

/// `uuid_parse`: exactly `8-4-4-4-12` hexadecimal digits.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_parse(text: *const c_char, out: *mut u8) -> c_int {
    if text.is_null() || out.is_null() {
        return -1;
    }
    let s = unsafe { core::ffi::CStr::from_ptr(text) }.to_bytes();
    if s.len() != 36 {
        return -1;
    }
    let mut bytes = [0_u8; 16];
    let mut n = 0_usize;
    let mut i = 0_usize;
    while i < 36 {
        let c = s[i];
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return -1;
            }
            i += 1;
            continue;
        }
        let (Some(hi), Some(lo)) = (
            char::from(c).to_digit(16),
            char::from(s[i + 1]).to_digit(16),
        ) else {
            return -1;
        };
        if matches!(i + 1, 8 | 13 | 18 | 23) {
            return -1;
        }
        bytes[n] = u8::try_from(hi * 16 + lo).unwrap_or(0);
        n += 1;
        i += 2;
    }
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 16) };
    0
}

fn uuid_nibble(b: u8) -> u8 {
    if b < 10 {
        b'0'.wrapping_add(b)
    } else {
        b'a'.wrapping_add(b.wrapping_sub(10))
    }
}

fn uuid_nibble_upper(b: u8) -> u8 {
    if b < 10 {
        b'0'.wrapping_add(b)
    } else {
        b'A'.wrapping_add(b.wrapping_sub(10))
    }
}

unsafe fn uuid_unparse_impl(uu: *const u8, out: *mut u8, upper: bool) {
    if uu.is_null() || out.is_null() {
        return;
    }
    // 8-4-4-4-12 + NUL
    let groups: [usize; 5] = [4, 2, 2, 2, 6];
    let mut src = 0_usize;
    let mut dst = 0_usize;
    let mut g = 0_usize;
    while g < groups.len() {
        if g > 0 {
            unsafe {
                out.add(dst).write(b'-');
            }
            dst = dst.saturating_add(1);
        }
        let mut n = 0_usize;
        while n < groups[g] {
            let b = unsafe { uu.add(src).read() };
            src = src.saturating_add(1);
            let hi = b >> 4;
            let lo = b & 0x0f;
            let (ch_hi, ch_lo) = if upper {
                (uuid_nibble_upper(hi), uuid_nibble_upper(lo))
            } else {
                (uuid_nibble(hi), uuid_nibble(lo))
            };
            unsafe {
                out.add(dst).write(ch_hi);
                out.add(dst + 1).write(ch_lo);
            }
            dst = dst.saturating_add(2);
            n = n.saturating_add(1);
        }
        g = g.saturating_add(1);
    }
    unsafe {
        out.add(dst).write(0);
    }
}

/// `uuid_unparse`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_unparse(uu: *const u8, out: *mut c_char) {
    // Darwin prints upper case here.
    unsafe {
        uuid_unparse_impl(uu, out.cast(), true);
    }
}

/// `uuid_unparse_lower`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_unparse_lower(uu: *const u8, out: *mut c_char) {
    unsafe {
        uuid_unparse_impl(uu, out.cast(), false);
    }
}

/// `uuid_unparse_upper`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uuid_unparse_upper(uu: *const u8, out: *mut c_char) {
    unsafe {
        uuid_unparse_impl(uu, out.cast(), true);
    }
}
