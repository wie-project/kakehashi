//! Freestanding `std::__1::__sort` instantiations for Apple clang / modern `ld`.
//!
//! libc++ declares `__sort<__less<T>&, T*>` extern for every arithmetic type, so
//! callers import them. The comparator is always `__less`, so it is unused;
//! the sort is an ascending in-place heapsort (clean-room) built on `<`.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    clippy::integer_division,
    clippy::ptr_as_ptr
)]

use core::ffi::c_void;

/// In-place heapsort for `Copy + PartialOrd` elements.
unsafe fn heapsort<T: Copy + PartialOrd>(first: *mut T, last: *mut T) {
    if first.is_null() || last.is_null() || last <= first {
        return;
    }
    let n = unsafe { last.offset_from(first) };
    if n <= 1 {
        return;
    }
    let n = n as usize;
    // Build heap.
    let mut i = n / 2;
    while i > 0 {
        i -= 1;
        unsafe {
            sift_down(first, n, i);
        }
    }
    // Extract.
    let mut end = n;
    while end > 1 {
        end -= 1;
        unsafe {
            let a = first.add(0).read();
            let b = first.add(end).read();
            first.add(0).write(b);
            first.add(end).write(a);
            sift_down(first, end, 0);
        }
    }
}

unsafe fn sift_down<T: Copy + PartialOrd>(base: *mut T, n: usize, mut root: usize) {
    loop {
        let left = root.saturating_mul(2).saturating_add(1);
        if left >= n {
            break;
        }
        let mut swap = root;
        unsafe {
            if base.add(swap).read() < base.add(left).read() {
                swap = left;
            }
            let right = left.saturating_add(1);
            if right < n && base.add(swap).read() < base.add(right).read() {
                swap = right;
            }
            if swap == root {
                break;
            }
            let a = base.add(root).read();
            let b = base.add(swap).read();
            base.add(root).write(b);
            base.add(swap).write(a);
        }
        root = swap;
    }
}

macro_rules! sorter {
    ($name:ident, $mangle:literal, $ty:ty) => {
        #[unsafe(export_name = $mangle)]
        pub(crate) unsafe extern "C" fn $name(first: *mut $ty, last: *mut $ty, _comp: *mut c_void) {
            unsafe {
                heapsort(first, last);
            }
        }
    };
}

sorter!(
    sort_char,
    "_ZNSt3__16__sortIRNS_6__lessIccEEPcEEvT0_S5_T_",
    i8
);
sorter!(
    sort_schar,
    "_ZNSt3__16__sortIRNS_6__lessIaaEEPaEEvT0_S5_T_",
    i8
);
sorter!(
    sort_uchar,
    "_ZNSt3__16__sortIRNS_6__lessIhhEEPhEEvT0_S5_T_",
    u8
);
sorter!(
    sort_short,
    "_ZNSt3__16__sortIRNS_6__lessIssEEPsEEvT0_S5_T_",
    i16
);
sorter!(
    sort_ushort,
    "_ZNSt3__16__sortIRNS_6__lessIttEEPtEEvT0_S5_T_",
    u16
);
sorter!(
    sort_int,
    "_ZNSt3__16__sortIRNS_6__lessIiiEEPiEEvT0_S5_T_",
    i32
);
sorter!(
    sort_uint,
    "_ZNSt3__16__sortIRNS_6__lessIjjEEPjEEvT0_S5_T_",
    u32
);
sorter!(
    sort_wchar,
    "_ZNSt3__16__sortIRNS_6__lessIwwEEPwEEvT0_S5_T_",
    i32
);
sorter!(
    sort_long,
    "_ZNSt3__16__sortIRNS_6__lessIllEEPlEEvT0_S5_T_",
    i64
);
sorter!(
    sort_ulong,
    "_ZNSt3__16__sortIRNS_6__lessImmEEPmEEvT0_S5_T_",
    u64
);
sorter!(
    sort_ll,
    "_ZNSt3__16__sortIRNS_6__lessIxxEEPxEEvT0_S5_T_",
    i64
);
sorter!(
    sort_ull,
    "_ZNSt3__16__sortIRNS_6__lessIyyEEPyEEvT0_S5_T_",
    u64
);
sorter!(
    sort_float,
    "_ZNSt3__16__sortIRNS_6__lessIffEEPfEEvT0_S5_T_",
    f32
);
sorter!(
    sort_double,
    "_ZNSt3__16__sortIRNS_6__lessIddEEPdEEvT0_S5_T_",
    f64
);
sorter!(
    sort_ldouble,
    "_ZNSt3__16__sortIRNS_6__lessIeeEEPeEEvT0_S5_T_",
    f64
);
