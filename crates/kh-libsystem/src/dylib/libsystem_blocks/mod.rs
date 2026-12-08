//! Blocks runtime, following the public Block ABI description in the clang
//! documentation. Behaviour follows `tests/golden/dispatch`.
//!
//! arm64e programs sign a block's `invoke` pointer with the address it is
//! stored at, so a heap copy has to sign it again.

// Offsets and flag arithmetic of the block layouts.
#![allow(clippy::as_conversions, clippy::arithmetic_side_effects)]

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicI32, Ordering};

use crate::kh_core::heap::{free, malloc};
use crate::kh_core::sys::strip_ptrauth_ia;

const REFCOUNT_MASK: i32 = 0xFFFF;
const NEEDS_FREE: i32 = 1 << 24;
const HAS_COPY_DISPOSE: i32 = 1 << 25;
const IS_GLOBAL: i32 = 1 << 28;

const FIELD_BLOCK: c_int = 7;
const FIELD_BYREF: c_int = 8;
const BYREF_CALLER: c_int = 128;
const FIELD_MASK: c_int = 15;

/// Address bits of a signed data pointer.
const ADDRESS_MASK: usize = 0x0000_FFFF_FFFF_FFFF;

/// Data isa for global blocks.
#[unsafe(no_mangle)]
#[used]
pub(crate) static mut _NSConcreteGlobalBlock: [usize; 4] = [0; 4];

/// Data isa for stack blocks.
#[unsafe(no_mangle)]
#[used]
pub(crate) static mut _NSConcreteStackBlock: [usize; 4] = [0; 4];

#[repr(C)]
struct Block {
    isa: usize,
    flags: AtomicI32,
    reserved: i32,
    invoke: usize,
    descriptor: usize,
}

#[repr(C)]
struct Descriptor {
    reserved: usize,
    size: usize,
    /// Present with `HAS_COPY_DISPOSE`.
    copy: usize,
    dispose: usize,
}

/// A `__block` variable.
#[repr(C)]
struct Byref {
    isa: usize,
    forwarding: *mut Byref,
    flags: AtomicI32,
    size: u32,
    /// Present with `HAS_COPY_DISPOSE`.
    keep: usize,
    destroy: usize,
}

/// Size of the fields every `__block` variable starts with.
const BYREF_HEADER: usize = 24;

type CopyHelper = unsafe extern "C" fn(*mut c_void, *const c_void);
type DisposeHelper = unsafe extern "C" fn(*const c_void);

/// Code address of the function in `raw`, without a signature.
unsafe fn helper<F: Copy>(raw: usize) -> Option<F> {
    let plain = strip_ptrauth_ia(raw);
    // SAFETY: `F` is a function pointer type matching the ABI slot.
    (plain != 0).then(|| unsafe { core::mem::transmute_copy::<usize, F>(&plain) })
}

/// `value` was found at an address; sign it for `slot` if it was signed there.
fn resign(value: usize, slot: usize) -> usize {
    let plain = strip_ptrauth_ia(value);
    if plain == value {
        return value;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut signed = plain;
        // SAFETY: `PACIA1716` (hint #8) only rewrites x17.
        unsafe {
            core::arch::asm!(
                "hint #8",
                inout("x17") signed,
                in("x16") slot,
                options(nomem, nostack, preserves_flags)
            );
        }
        signed
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = slot;
        plain
    }
}

unsafe fn descriptor<'a>(block: *const Block) -> &'a Descriptor {
    // SAFETY: caller passes a block literal.
    unsafe {
        let at = (*block).descriptor & ADDRESS_MASK;
        &*core::ptr::with_exposed_provenance::<Descriptor>(at)
    }
}

/// Drop one reference; `true` when it was the last.
fn release_count(flags: &AtomicI32) -> bool {
    flags.fetch_sub(1, Ordering::AcqRel) & REFCOUNT_MASK == 1
}

/// `_Block_copy`: move a stack block to the heap, or retain a heap one.
#[unsafe(export_name = "_Block_copy")]
pub(crate) unsafe extern "C" fn block_copy(a_block: *const c_void) -> *mut c_void {
    let source = a_block.cast::<Block>();
    if source.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: guest block literal; its descriptor gives the size.
    unsafe {
        let flags = (*source).flags.load(Ordering::Relaxed);
        if flags & IS_GLOBAL != 0 {
            return a_block.cast_mut();
        }
        if flags & NEEDS_FREE != 0 {
            (*source).flags.fetch_add(1, Ordering::AcqRel);
            return a_block.cast_mut();
        }
        let details = descriptor(source);
        let copy = malloc(details.size).cast::<Block>();
        if copy.is_null() {
            return core::ptr::null_mut();
        }
        core::ptr::copy_nonoverlapping(a_block.cast::<u8>(), copy.cast(), details.size);
        (*copy)
            .flags
            .store((flags & !REFCOUNT_MASK) | NEEDS_FREE | 1, Ordering::Release);
        (*copy).invoke = resign((*source).invoke, (&raw const (*copy).invoke).addr());
        if flags & HAS_COPY_DISPOSE != 0
            && let Some(run) = helper::<CopyHelper>(details.copy)
        {
            run(copy.cast(), a_block);
        }
        copy.cast()
    }
}

/// `_Block_release`.
#[unsafe(export_name = "_Block_release")]
pub(crate) unsafe extern "C" fn block_release(a_block: *const c_void) {
    let block = a_block.cast::<Block>();
    if block.is_null() {
        return;
    }
    // SAFETY: only heap copies are freed.
    unsafe {
        let flags = (*block).flags.load(Ordering::Relaxed);
        if flags & IS_GLOBAL != 0 || flags & NEEDS_FREE == 0 || !release_count(&(*block).flags) {
            return;
        }
        if flags & HAS_COPY_DISPOSE != 0
            && let Some(run) = helper::<DisposeHelper>(descriptor(block).dispose)
        {
            run(a_block);
        }
        free(a_block.cast_mut());
    }
}

/// Move a `__block` variable to the heap (once) and take a reference.
unsafe fn byref_copy(source: *mut Byref) -> *mut Byref {
    // SAFETY: compiler-generated `__block` storage.
    unsafe {
        let current = (*source).forwarding;
        if (*current).flags.load(Ordering::Acquire) & NEEDS_FREE != 0 {
            (*current).flags.fetch_add(1, Ordering::AcqRel);
            return current;
        }
        let size = usize::try_from((*source).size).unwrap_or(0);
        let copy = malloc(size).cast::<Byref>();
        if copy.is_null() {
            return current;
        }
        core::ptr::copy_nonoverlapping(source.cast::<u8>(), copy.cast(), size);
        let flags = (*source).flags.load(Ordering::Relaxed);
        // One reference for the block, one for the scope that declared it.
        (*copy)
            .flags
            .store((flags & !REFCOUNT_MASK) | NEEDS_FREE | 2, Ordering::Release);
        (*copy).forwarding = copy;
        (*source).forwarding = copy;
        if flags & HAS_COPY_DISPOSE != 0 {
            (*copy).keep = resign((*source).keep, (&raw const (*copy).keep).addr());
            (*copy).destroy = resign((*source).destroy, (&raw const (*copy).destroy).addr());
            if let Some(keep) = helper::<CopyHelper>((*source).keep) {
                keep(copy.cast(), source.cast());
            }
        }
        debug_assert!(size >= BYREF_HEADER);
        copy
    }
}

unsafe fn byref_release(source: *mut Byref) {
    // SAFETY: compiler-generated `__block` storage.
    unsafe {
        let current = (*source).forwarding;
        let flags = (*current).flags.load(Ordering::Acquire);
        if flags & NEEDS_FREE == 0 || !release_count(&(*current).flags) {
            return;
        }
        if flags & HAS_COPY_DISPOSE != 0
            && let Some(destroy) = helper::<DisposeHelper>((*current).destroy)
        {
            destroy(current.cast());
        }
        free(current.cast());
    }
}

/// `_Block_object_assign`: called by a block's copy helper.
#[unsafe(export_name = "_Block_object_assign")]
pub(crate) unsafe extern "C" fn block_object_assign(
    destination: *mut *mut c_void,
    object: *const c_void,
    flags: c_int,
) {
    if destination.is_null() {
        return;
    }
    // SAFETY: the compiler passes the field and the captured value.
    unsafe {
        let value = if flags & BYREF_CALLER != 0 || object.is_null() {
            object.cast_mut()
        } else {
            match flags & FIELD_MASK {
                FIELD_BLOCK => block_copy(object),
                FIELD_BYREF => byref_copy(object.cast_mut().cast()).cast(),
                _ => object.cast_mut(),
            }
        };
        destination.write(value);
    }
}

/// `_Block_object_dispose`: called by a block's dispose helper.
#[unsafe(export_name = "_Block_object_dispose")]
pub(crate) unsafe extern "C" fn block_object_dispose(object: *const c_void, flags: c_int) {
    if object.is_null() || flags & BYREF_CALLER != 0 {
        return;
    }
    // SAFETY: the value the matching assign stored.
    unsafe {
        match flags & FIELD_MASK {
            FIELD_BLOCK => block_release(object),
            FIELD_BYREF => byref_release(object.cast_mut().cast()),
            _ => {}
        }
    }
}
