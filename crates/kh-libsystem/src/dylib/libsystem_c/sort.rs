//! `qsort`, `qsort_r`, `qsort_b`, `bsearch`.
//!
//! In-place heapsort: no recursion, no allocation, O(n log n) on any input
//! (Apple `git index-pack` sorts millions of entries).

// Element offsets stay below `nel * width`, the size of the guest array.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::integer_division
)]

use core::ffi::{c_int, c_void};

use crate::kh_core::sys::strip_ptrauth_ia;

type Compare = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;
type CompareThunk = unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void) -> c_int;

/// arm64e guests pass function pointers signed.
unsafe fn plain(compare: Compare) -> Compare {
    unsafe { core::mem::transmute(strip_ptrauth_ia(compare as usize)) }
}

unsafe fn plain_thunk(compare: CompareThunk) -> CompareThunk {
    unsafe { core::mem::transmute(strip_ptrauth_ia(compare as usize)) }
}

/// Max-heap sift of `root` within the first `end` elements.
unsafe fn sift(
    base: *mut u8,
    width: usize,
    mut root: usize,
    end: usize,
    less: &impl Fn(*const u8, *const u8) -> bool,
) {
    loop {
        let mut child = root * 2 + 1;
        if child >= end {
            return;
        }
        // SAFETY: all indices are below `end`.
        unsafe {
            if child + 1 < end && less(base.add(child * width), base.add((child + 1) * width)) {
                child += 1;
            }
            let (a, b) = (base.add(root * width), base.add(child * width));
            if !less(a, b) {
                return;
            }
            core::ptr::swap_nonoverlapping(a, b, width);
        }
        root = child;
    }
}

unsafe fn heapsort(
    base: *mut c_void,
    nel: usize,
    width: usize,
    less: impl Fn(*const u8, *const u8) -> bool,
) {
    if base.is_null() || nel < 2 || width == 0 {
        return;
    }
    let base = base.cast::<u8>();
    // SAFETY: the guest array holds `nel` elements of `width` bytes.
    unsafe {
        for root in (0..nel / 2).rev() {
            sift(base, width, root, nel, &less);
        }
        for end in (1..nel).rev() {
            core::ptr::swap_nonoverlapping(base, base.add(end * width), width);
            sift(base, width, 0, end, &less);
        }
    }
}

/// C `qsort` → nlist `_qsort`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn qsort(
    base: *mut c_void,
    nel: usize,
    width: usize,
    compare: Option<Compare>,
) {
    let Some(compare) = compare else {
        return;
    };
    // SAFETY: guest comparator over elements of the guest array.
    unsafe {
        let compare = plain(compare);
        heapsort(base, nel, width, |a, b| compare(a.cast(), b.cast()) < 0);
    }
}

/// Darwin `qsort_r` → nlist `_qsort_r` (BSD order: thunk before comparator).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn qsort_r(
    base: *mut c_void,
    nel: usize,
    width: usize,
    thunk: *mut c_void,
    compare: Option<CompareThunk>,
) {
    let Some(compare) = compare else {
        return;
    };
    // SAFETY: guest comparator with its own context.
    unsafe {
        let compare = plain_thunk(compare);
        heapsort(base, nel, width, |a, b| {
            compare(thunk, a.cast(), b.cast()) < 0
        });
    }
}

/// Darwin `qsort_b` → nlist `_qsort_b`: the comparator is a block, whose
/// invoke pointer sits at offset 16 and takes the block as first argument.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn qsort_b(
    base: *mut c_void,
    nel: usize,
    width: usize,
    block: *mut c_void,
) {
    if block.is_null() {
        return;
    }
    // SAFETY: guest block literal.
    unsafe {
        let invoke = block.cast::<usize>().add(2).read();
        if invoke == 0 {
            return;
        }
        qsort_r(
            base,
            nel,
            width,
            block,
            Some(core::mem::transmute::<usize, CompareThunk>(invoke)),
        );
    }
}

/// C `bsearch` → nlist `_bsearch`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn bsearch(
    key: *const c_void,
    base: *const c_void,
    nel: usize,
    width: usize,
    compare: Option<Compare>,
) -> *mut c_void {
    let Some(compare) = compare else {
        return core::ptr::null_mut();
    };
    if base.is_null() || width == 0 {
        return core::ptr::null_mut();
    }
    let compare = unsafe { plain(compare) };
    let (mut low, mut high) = (0, nel);
    while low < high {
        let mid = low + (high - low) / 2;
        // SAFETY: `mid < nel`.
        let element = unsafe { base.cast::<u8>().add(mid * width).cast::<c_void>() };
        match unsafe { compare(key, element) } {
            0 => return element.cast_mut(),
            n if n < 0 => high = mid,
            _ => low = mid + 1,
        }
    }
    core::ptr::null_mut()
}
