//! Soft leftovers that do not map cleanly to a single Darwin dylib name.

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
    clippy::used_underscore_binding,
    static_mut_refs
)]

use core::ffi::{c_char, c_int, c_void};

use crate::dylib::libsystem_c::stdio::strlen;
use crate::dylib::libsystem_c::string::{strcmp, strcpy};
use crate::kh_core::errno;
use crate::kh_core::heap::{free, malloc};
use crate::kh_core::process;
use crate::kh_core::sys::{self, SYS_IOCTL};

const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;
const ENOSYS: i32 = 78;

pub(crate) mod coreanalytics_xar;
pub(crate) mod ld_misc;
pub(crate) mod os_lock_ld;
pub(crate) use ld_misc::mkpath_np;

/// C `imaxabs` → nlist `_imaxabs` (`intmax_t` = `i64` on Darwin arm64).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn imaxabs(j: i64) -> i64 {
    j.saturating_abs()
}

/// C `backtrace` → nlist `_backtrace`.
///
/// Soft: report zero frames. Real stack walk is out of scope for freestanding
/// libSystem; guests that only probe crash reporting survive.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    0
}

/// C `backtrace_symbols` → nlist `_backtrace_symbols` (null = failure).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn backtrace_symbols(
    _buffer: *mut *mut c_void,
    _size: c_int,
) -> *mut *mut c_char {
    core::ptr::null_mut()
}

/// C `backtrace_symbols_fd` → nlist `_backtrace_symbols_fd` (no-op).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn backtrace_symbols_fd(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _fd: c_int,
) {
}

/// C `kdebug_trace_string` → nlist `_kdebug_trace_string`.
///
/// Soft: accept and return 0 (no kernel trace facility under kh).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kdebug_trace_string(
    _debugid: u32,
    _str_id: u64,
    _str: *const c_char,
) -> c_int {
    0
}

/// C `kdebug_trace` → nlist `_kdebug_trace` (soft success).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kdebug_trace(
    _debugid: u32,
    _a: u64,
    _b: u64,
    _c: u64,
    _d: u64,
) -> c_int {
    0
}

/// C `kdebug_is_enabled` → nlist `_kdebug_is_enabled` (always off).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kdebug_is_enabled(_debugid: u32) -> c_int {
    0
}

/// C `csops` → nlist `_csops` (codesign query; soft allow).
///
/// Darwin `sh` / launchd-adjacent tools call this at start. `0` + zeroed
/// status is "unsigned / no flags" and is enough to continue.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn csops(
    _pid: i32,
    _ops: u32,
    useraddr: *mut c_void,
    usersize: usize,
) -> c_int {
    if !useraddr.is_null() && usersize > 0 {
        unsafe {
            core::ptr::write_bytes(useraddr.cast::<u8>(), 0, usersize.min(64));
        }
    }
    0
}

/// C `csops_audittoken` → nlist `_csops_audittoken`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn csops_audittoken(
    pid: i32,
    ops: u32,
    useraddr: *mut c_void,
    usersize: usize,
    _token: *mut c_void,
) -> c_int {
    unsafe { csops(pid, ops, useraddr, usersize) }
}

/// C `compat_mode` → nlist `_compat_mode`.
///
/// Apple shells query this to pick legacy vs modern behavior. `0` = current
/// Darwin semantics (not a named compatibility mode).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn compat_mode(
    _function: *const c_char,
    _mode: *const c_char,
) -> c_int {
    0
}

// `arc4random*` lives in `net.rs` (curl-era buf + clang scalar).

// ── setjmp / longjmp (AAPCS64; layout is ours — callers treat jmp_buf as opaque)
//
// Darwin arm64 `jmp_buf` is 48 ints (192 bytes). Soft stubs used to return 0 /
// `_exit`, so Apple bash 3.2 (function `return`, error unwind) either exited
// or kept running with a dead jmp_buf. rustup.sh dies at `main "$@"` without
// a real restore.
//
// Slots (uint64): x19–x28, x29, x30, sp, x18, d8–d15, sigmask, savemask.

const JMP_SIGMASK: usize = 22;
const JMP_SAVEMASK: usize = 23;
const SIG_SETMASK: c_int = 3;

/// Saves the signal mask into the jump buffer (`setjmp` semantics on Darwin).
unsafe extern "C" fn kh_jmp_save_mask(env: *mut u64) {
    unsafe {
        env.add(JMP_SAVEMASK).write(1);
        let _ = crate::dylib::libsystem_c::posix::sigprocmask(
            SIG_SETMASK,
            core::ptr::null(),
            env.add(JMP_SIGMASK).cast::<c_void>(),
        );
    }
}

/// Restores the mask `kh_jmp_save_mask` stored, when there is one.
unsafe extern "C" fn kh_jmp_restore_mask(env: *mut u64) {
    unsafe {
        if env.add(JMP_SAVEMASK).read() != 0 {
            let _ = crate::dylib::libsystem_c::posix::sigprocmask(
                SIG_SETMASK,
                env.add(JMP_SIGMASK).cast::<c_void>(),
                core::ptr::null_mut(),
            );
        }
    }
}

/// Registers only (no mask handling, flag slot untouched): shared by `sigsetjmp`.
#[unsafe(naked)]
unsafe extern "C" fn raw_setjmp(_env: *mut u64) -> c_int {
    core::arch::naked_asm!(
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x2, sp",
        "stp x2, x18, [x0, #96]",
        "stp d8, d9, [x0, #112]",
        "stp d10, d11, [x0, #128]",
        "stp d12, d13, [x0, #144]",
        "stp d14, d15, [x0, #160]",
        "mov w0, #0",
        "ret",
    )
}

/// Counterpart of `raw_setjmp`.
#[unsafe(naked)]
unsafe extern "C" fn raw_longjmp(_env: *mut u64, _val: c_int) -> ! {
    core::arch::naked_asm!(
        "ldp x19, x20, [x0, #0]",
        "ldp x21, x22, [x0, #16]",
        "ldp x23, x24, [x0, #32]",
        "ldp x25, x26, [x0, #48]",
        "ldp x27, x28, [x0, #64]",
        "ldp x29, x30, [x0, #80]",
        "ldp x2, x18, [x0, #96]",
        "mov sp, x2",
        "ldp d8, d9, [x0, #112]",
        "ldp d10, d11, [x0, #128]",
        "ldp d12, d13, [x0, #144]",
        "ldp d14, d15, [x0, #160]",
        "cmp w1, #0",
        "csinc w0, w1, wzr, ne",
        "ret",
    )
}

/// C `setjmp` → nlist `_setjmp`: also saves the signal mask, as on Darwin.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn setjmp(_env: *mut u64) -> c_int {
    core::arch::naked_asm!(
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x2, sp",
        "stp x2, x18, [x0, #96]",
        "stp d8, d9, [x0, #112]",
        "stp d10, d11, [x0, #128]",
        "stp d12, d13, [x0, #144]",
        "stp d14, d15, [x0, #160]",
        "stp x0, x30, [sp, #-16]!",
        "bl {save}",
        "ldp x0, x30, [sp], #16",
        "mov w0, #0",
        "ret",
        save = sym kh_jmp_save_mask,
    )
}

/// Darwin `_setjmp` → nlist `__setjmp`: registers only, the mask is not saved.
///
/// On Darwin, `export_name` is decorated with a leading `_`, so `"_setjmp"`
/// is the C `_setjmp` nlist.
#[unsafe(export_name = "_setjmp")]
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn darwin_under_setjmp(_env: *mut u64) -> c_int {
    core::arch::naked_asm!(
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x2, sp",
        "stp x2, x18, [x0, #96]",
        "stp d8, d9, [x0, #112]",
        "stp d10, d11, [x0, #128]",
        "stp d12, d13, [x0, #144]",
        "stp d14, d15, [x0, #160]",
        "str xzr, [x0, #184]",
        "mov w0, #0",
        "ret",
    )
}

/// C `longjmp` → nlist `_longjmp`: restores the mask `setjmp` saved.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn longjmp(_env: *mut u64, _val: c_int) -> ! {
    core::arch::naked_asm!(
        "stp x0, x1, [sp, #-16]!",
        "bl {restore}",
        "ldp x0, x1, [sp], #16",
        "ldp x19, x20, [x0, #0]",
        "ldp x21, x22, [x0, #16]",
        "ldp x23, x24, [x0, #32]",
        "ldp x25, x26, [x0, #48]",
        "ldp x27, x28, [x0, #64]",
        "ldp x29, x30, [x0, #80]",
        "ldp x2, x18, [x0, #96]",
        "mov sp, x2",
        "ldp d8, d9, [x0, #112]",
        "ldp d10, d11, [x0, #128]",
        "ldp d12, d13, [x0, #144]",
        "ldp d14, d15, [x0, #160]",
        "cmp w1, #0",
        "csinc w0, w1, wzr, ne",
        "ret",
        restore = sym kh_jmp_restore_mask,
    )
}

/// Darwin `_longjmp` → nlist `__longjmp`: registers only.
#[unsafe(export_name = "_longjmp")]
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn darwin_under_longjmp(_env: *mut u64, _val: c_int) -> ! {
    core::arch::naked_asm!(
        "ldp x19, x20, [x0, #0]",
        "ldp x21, x22, [x0, #16]",
        "ldp x23, x24, [x0, #32]",
        "ldp x25, x26, [x0, #48]",
        "ldp x27, x28, [x0, #64]",
        "ldp x29, x30, [x0, #80]",
        "ldp x2, x18, [x0, #96]",
        "mov sp, x2",
        "ldp d8, d9, [x0, #112]",
        "ldp d10, d11, [x0, #128]",
        "ldp d12, d13, [x0, #144]",
        "ldp d14, d15, [x0, #160]",
        "cmp w1, #0",
        "csinc w0, w1, wzr, ne",
        "ret",
    )
}

/// C `sigsetjmp` → nlist `_sigsetjmp`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sigsetjmp(env: *mut u64, savemask: c_int) -> c_int {
    if env.is_null() {
        return 0;
    }
    unsafe {
        env.add(JMP_SAVEMASK).write(u64::from(savemask != 0));
        if savemask != 0 {
            let mask_slot = env.add(JMP_SIGMASK).cast::<c_void>();
            let _ = crate::dylib::libsystem_c::posix::sigprocmask(
                SIG_SETMASK,
                core::ptr::null(),
                mask_slot,
            );
        }
        raw_setjmp(env)
    }
}

/// C `siglongjmp` → nlist `_siglongjmp`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn siglongjmp(env: *mut u64, val: c_int) -> ! {
    if !env.is_null() {
        unsafe {
            if env.add(JMP_SAVEMASK).read() != 0 {
                let mask_slot = env.add(JMP_SIGMASK).cast::<c_void>();
                let _ = crate::dylib::libsystem_c::posix::sigprocmask(
                    SIG_SETMASK,
                    mask_slot,
                    core::ptr::null_mut(),
                );
            }
            raw_longjmp(env, val);
        }
    }
    unsafe {
        crate::kh_core::process::exit_now(if val == 0 { 1 } else { val });
    }
}

/// Darwin `sigaltstack` flags and limits (`<sys/signal.h>`, arm64).
const SS_ONSTACK: u32 = 0x0001;
const SS_DISABLE: u32 = 0x0004;
const MINSIGSTKSZ: u64 = 32768;
/// Guest TLS slots written here and read by host signal delivery
/// (`kh-runtime::thread::tls`).
const TLS_MAGIC: u64 = 0x4B48_544C_5301;
const TLS_ALTSTACK_SP_OFF: usize = 48;
const TLS_ALTSTACK_SIZE_OFF: usize = 56;
const TLS_ALTSTACK_FLAGS_OFF: usize = 64;

/// Guest TLS block of the calling thread (`None` without one).
#[cfg(target_arch = "aarch64")]
fn guest_tls_base() -> Option<usize> {
    let tp: u64;
    // SAFETY: pure register read.
    unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack)) };
    let base = usize::try_from(tp).ok().filter(|b| *b != 0)?;
    // SAFETY: TPIDR is either a guest TLS block or the host TCB; both are
    // mapped and at least 8 bytes long (the same probe `errno` does).
    let magic = unsafe { core::ptr::with_exposed_provenance::<u64>(base).read_volatile() };
    (magic == TLS_MAGIC).then_some(base)
}

#[cfg(not(target_arch = "aarch64"))]
fn guest_tls_base() -> Option<usize> {
    None
}

/// C `sigaltstack` → nlist `_sigaltstack`.
///
/// The alternate stack is per thread (guest TLS block); host signal delivery
/// switches to it for handlers installed with `SA_ONSTACK`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sigaltstack(ss: *const c_void, oss: *mut c_void) -> c_int {
    const EPERM: c_int = 1;
    const ENOMEM: c_int = 12;
    const EINVAL: c_int = 22;
    let tls = guest_tls_base();
    let (mut sp, mut size, mut flags) = (0_u64, 0_u64, SS_DISABLE);
    if let Some(base) = tls {
        // SAFETY: slots inside the guest TLS block (see layout above).
        unsafe {
            sp = core::ptr::with_exposed_provenance::<u64>(base + TLS_ALTSTACK_SP_OFF)
                .read_volatile();
            size = core::ptr::with_exposed_provenance::<u64>(base + TLS_ALTSTACK_SIZE_OFF)
                .read_volatile();
            flags = core::ptr::with_exposed_provenance::<u32>(base + TLS_ALTSTACK_FLAGS_OFF)
                .read_volatile();
        }
    }
    let here: u64;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: pure register read.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) here, options(nomem, nostack));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        here = 0;
    }
    let on_stack = flags & SS_DISABLE == 0 && here >= sp && here < sp.saturating_add(size);

    if !ss.is_null() {
        // Darwin `stack_t` on arm64: ss_sp (8), ss_size (8), ss_flags (4).
        let (new_sp, new_size, new_flags) = unsafe {
            (
                ss.cast::<u64>().read_unaligned(),
                ss.cast::<u64>().add(1).read_unaligned(),
                ss.cast::<u8>().add(16).cast::<u32>().read_unaligned(),
            )
        };
        if new_flags & !SS_DISABLE != 0 {
            errno::set_errno(EINVAL);
            return -1;
        }
        if new_size < MINSIGSTKSZ {
            errno::set_errno(ENOMEM);
            return -1;
        }
        if on_stack {
            errno::set_errno(EPERM);
            return -1;
        }
        if !oss.is_null() {
            unsafe { write_stack_t(oss, sp, size, flags) };
        }
        if let Some(base) = tls {
            // SAFETY: slots inside the guest TLS block.
            unsafe {
                core::ptr::with_exposed_provenance_mut::<u64>(base + TLS_ALTSTACK_SP_OFF)
                    .write_volatile(new_sp);
                core::ptr::with_exposed_provenance_mut::<u64>(base + TLS_ALTSTACK_SIZE_OFF)
                    .write_volatile(new_size);
                core::ptr::with_exposed_provenance_mut::<u32>(base + TLS_ALTSTACK_FLAGS_OFF)
                    .write_volatile(new_flags);
            }
        }
        return 0;
    }
    if !oss.is_null() {
        let shown = if on_stack { SS_ONSTACK } else { flags };
        unsafe { write_stack_t(oss, sp, size, shown) };
    }
    0
}

/// Writes a Darwin `stack_t` (24 bytes).
unsafe fn write_stack_t(dst: *mut c_void, sp: u64, size: u64, flags: u32) {
    let mut buf = [0_u8; 24];
    buf[0..8].copy_from_slice(&sp.to_ne_bytes());
    buf[8..16].copy_from_slice(&size.to_ne_bytes());
    buf[16..20].copy_from_slice(&flags.to_ne_bytes());
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.cast::<u8>(), buf.len()) };
}

/// C `getcontext` → soft ENOSYS.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getcontext(_ucp: *mut c_void) -> c_int {
    errno::set_errno(ENOSYS);
    -1
}

/// C `setcontext` → soft ENOSYS.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setcontext(_ucp: *const c_void) -> c_int {
    errno::set_errno(ENOSYS);
    -1
}

/// C `makecontext` → no-op.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn makecontext(
    _ucp: *mut c_void,
    _func: *mut c_void,
    _argc: c_int,
    // varargs ignored
) {
}

/// Darwin `TIOCGETA` (`_IOR('t', 19, struct termios)`, arm64 size 72).
const TIOCGETA: u64 = 0x4048_7413;
/// Darwin `TIOCSETA`.
const TIOCSETA: u64 = 0x8048_7414;
/// Darwin `TIOCSETAW`.
const TIOCSETAW: u64 = 0x8048_7415;
/// Darwin `TIOCSETAF`.
const TIOCSETAF: u64 = 0x8048_7416;
/// Darwin `TIOCDRAIN`.
const TIOCDRAIN: u64 = 0x2000_745e;
/// Darwin `TIOCFLUSH`.
const TIOCFLUSH: u64 = 0x8004_7410;

const TCSADRAIN: c_int = 1;
const TCSAFLUSH: c_int = 2;

const DARWIN_IGNBRK: u64 = 0x0000_0001;
const DARWIN_BRKINT: u64 = 0x0000_0002;
const DARWIN_PARMRK: u64 = 0x0000_0008;
const DARWIN_ISTRIP: u64 = 0x0000_0020;
const DARWIN_INLCR: u64 = 0x0000_0040;
const DARWIN_IGNCR: u64 = 0x0000_0080;
const DARWIN_ICRNL: u64 = 0x0000_0100;
const DARWIN_IXON: u64 = 0x0000_0200;
const DARWIN_OPOST: u64 = 0x0000_0001;
const DARWIN_ECHO: u64 = 0x0000_0008;
const DARWIN_ECHONL: u64 = 0x0000_0010;
const DARWIN_ICANON: u64 = 0x0000_0100;
const DARWIN_ISIG: u64 = 0x0000_0080;
const DARWIN_IEXTEN: u64 = 0x0000_0400;
const DARWIN_CSIZE: u64 = 0x0000_0300;
const DARWIN_PARENB: u64 = 0x0000_1000;
const DARWIN_CS8: u64 = 0x0000_0300;

#[repr(C)]
struct DarwinTermios {
    c_iflag: u64,
    c_oflag: u64,
    c_cflag: u64,
    c_lflag: u64,
    c_cc: [u8; 20],
    _pad: [u8; 4],
    c_ispeed: u64,
    c_ospeed: u64,
}

#[inline]
fn ioctl_ret(ret: isize) -> c_int {
    if ret < 0 {
        errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(ENOTTY));
        -1
    } else {
        0
    }
}

/// C `tcgetattr` → `ioctl(TIOCGETA)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tcgetattr(fd: c_int, termios_p: *mut c_void) -> c_int {
    if termios_p.is_null() {
        errno::set_errno(EINVAL);
        return -1;
    }
    ioctl_ret(unsafe {
        sys::syscall3(
            SYS_IOCTL,
            u64::from(fd.cast_unsigned()),
            TIOCGETA,
            u64::try_from(termios_p.addr()).unwrap_or(0),
        )
    })
}

/// C `tcsetattr` → `ioctl(TIOCSETA/W/F)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tcsetattr(
    fd: c_int,
    optional_actions: c_int,
    termios_p: *const c_void,
) -> c_int {
    if termios_p.is_null() {
        errno::set_errno(EINVAL);
        return -1;
    }
    // `TCSASOFT` (0x10) may be or-ed in; the action itself is 0, 1 or 2.
    let req = match optional_actions & !0x10 {
        0 => TIOCSETA,
        TCSADRAIN => TIOCSETAW,
        TCSAFLUSH => TIOCSETAF,
        _ => {
            errno::set_errno(EINVAL);
            return -1;
        }
    };
    ioctl_ret(unsafe {
        sys::syscall3(
            SYS_IOCTL,
            u64::from(fd.cast_unsigned()),
            req,
            u64::try_from(termios_p.addr()).unwrap_or(0),
        )
    })
}

/// C `tcdrain` → `ioctl(TIOCDRAIN)`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tcdrain(fd: c_int) -> c_int {
    ioctl_ret(unsafe { sys::syscall3(SYS_IOCTL, u64::from(fd.cast_unsigned()), TIOCDRAIN, 0) })
}

/// C `tcflush` → `ioctl(TIOCFLUSH)` (`TCIFLUSH`/`TCOFLUSH`/`TCIOFLUSH`).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tcflush(fd: c_int, queue_selector: c_int) -> c_int {
    if !(1..=3).contains(&queue_selector) {
        errno::set_errno(EINVAL);
        return -1;
    }
    let mut which = queue_selector;
    ioctl_ret(unsafe {
        sys::syscall3(
            SYS_IOCTL,
            u64::from(fd.cast_unsigned()),
            TIOCFLUSH,
            u64::try_from(core::ptr::from_mut(&mut which).addr()).unwrap_or(0),
        )
    })
}

/// C `cfgetispeed`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cfgetispeed(termios_p: *const c_void) -> u64 {
    let Some(t) = (unsafe { termios_ref(termios_p.cast_mut()) }) else {
        return 0;
    };
    t.c_ispeed
}

/// C `cfgetospeed`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cfgetospeed(termios_p: *const c_void) -> u64 {
    let Some(t) = (unsafe { termios_ref(termios_p.cast_mut()) }) else {
        return 0;
    };
    t.c_ospeed
}

/// C `cfsetispeed`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cfsetispeed(termios_p: *mut c_void, speed: u64) -> c_int {
    let Some(t) = (unsafe { termios_ref(termios_p) }) else {
        errno::set_errno(EINVAL);
        return -1;
    };
    t.c_ispeed = speed;
    0
}

/// C `cfsetospeed`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cfsetospeed(termios_p: *mut c_void, speed: u64) -> c_int {
    let Some(t) = (unsafe { termios_ref(termios_p) }) else {
        errno::set_errno(EINVAL);
        return -1;
    };
    t.c_ospeed = speed;
    0
}

/// C `cfsetspeed` — set both input and output speed.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cfsetspeed(termios_p: *mut c_void, speed: u64) -> c_int {
    let Some(t) = (unsafe { termios_ref(termios_p) }) else {
        errno::set_errno(EINVAL);
        return -1;
    };
    t.c_ispeed = speed;
    t.c_ospeed = speed;
    0
}

/// C `cfmakeraw`: the flag masks macOS applies (recorded in `tests/golden/tty`).
/// `c_lflag` is masked as a 32-bit value, so its upper half ends up zero.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cfmakeraw(termios_p: *mut c_void) {
    let Some(t) = (unsafe { termios_ref(termios_p) }) else {
        return;
    };
    t.c_iflag &= !0x27fe_u64;
    t.c_iflag |= DARWIN_IGNBRK;
    t.c_oflag &= !DARWIN_OPOST;
    t.c_lflag = (t.c_lflag & 0xffff_ffff) & !0xa040_059e_u64;
    t.c_cflag &= !(DARWIN_CSIZE | DARWIN_PARENB);
    t.c_cflag |= DARWIN_CS8 | 0x0000_0800;
    t.c_cc[16] = 1;
    t.c_cc[17] = 0;
}

unsafe fn termios_ref<'a>(p: *mut c_void) -> Option<&'a mut DarwinTermios> {
    if p.is_null() {
        return None;
    }
    Some(unsafe { &mut *p.cast::<DarwinTermios>() })
}

static TTYNAME: [u8; 9] = *b"/dev/tty\0";

const ERANGE_TTY: i32 = 34;

/// C `kqueue` → dummy fd. Interest lives in a process-wide table so a
/// `dup`'d kqueue (rust std) still sees the same watches. An empty per-fd
/// table plus `poll([], -1)` hung rustup after "syncing channel updates".
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kqueue() -> c_int {
    let mut fds = [0_i32; 2];
    let rc = unsafe { crate::dylib::libsystem_c::net::pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return -1;
    }
    let _ = unsafe { crate::dylib::libsystem_c::posix::close(fds[1]) };
    fds[0]
}

const KEV_SIZE: usize = 32;
const EVFILT_READ: i16 = -1;
const EVFILT_WRITE: i16 = -2;
const EV_ADD: u16 = 0x0001;
const EV_DELETE: u16 = 0x0002;
const EV_CLEAR: u16 = 0x0020;
const EV_RECEIPT: u16 = 0x0040;
const EV_EOF: u16 = 0x8000;
const EV_ERROR: u16 = 0x4000;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const KQ_WATCH: usize = 32;

#[derive(Clone, Copy)]
struct KqWatch {
    live: bool,
    ident: usize,
    filter: i16,
    flags: u16,
    fflags: u32,
    udata: u64,
}

static KQ_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static mut KQ_WATCHES: [KqWatch; KQ_WATCH] = [KqWatch {
    live: false,
    ident: 0,
    filter: 0,
    flags: 0,
    fflags: 0,
    udata: 0,
}; KQ_WATCH];

fn kq_lock() {
    while KQ_LOCK
        .compare_exchange(
            false,
            true,
            core::sync::atomic::Ordering::Acquire,
            core::sync::atomic::Ordering::Relaxed,
        )
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn kq_unlock() {
    KQ_LOCK.store(false, core::sync::atomic::Ordering::Release);
}

/// C `kevent` — host table (mio / rustup). Guest copy of the watch list was
/// racing the I/O thread and never delivered a token rust would write on.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn kevent(
    kq: c_int,
    changelist: *const c_void,
    nchanges: c_int,
    eventlist: *mut c_void,
    nevents: c_int,
    timeout: *const c_void,
) -> c_int {
    let ret = unsafe {
        crate::kh_core::sys::syscall6(
            crate::kh_core::sys::SYS_KEVENT,
            u64::from(kq.cast_unsigned()),
            u64::try_from(changelist.addr()).unwrap_or(0),
            u64::from(nchanges.cast_unsigned()),
            u64::try_from(eventlist.addr()).unwrap_or(0),
            u64::from(nevents.cast_unsigned()),
            u64::try_from(timeout.addr()).unwrap_or(0),
        )
    };
    if ret < 0 {
        crate::kh_core::errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(1));
        return -1;
    }
    c_int::try_from(ret).unwrap_or(c_int::MAX)
}

/// Legacy in-process kevent (kept for reference / unused).
#[allow(dead_code)]
unsafe fn kevent_local(
    _kq: c_int,
    changelist: *const c_void,
    nchanges: c_int,
    eventlist: *mut c_void,
    nevents: c_int,
    timeout: *const c_void,
) -> c_int {
    kq_lock();
    let mut receipt_n = 0_usize;
    let max_out = usize::try_from(nevents).unwrap_or(0);
    if nchanges > 0 && !changelist.is_null() {
        let n = usize::try_from(nchanges).unwrap_or(0);
        let want_receipt = !eventlist.is_null() && max_out > 0;
        for i in 0..n {
            let ev = unsafe { changelist.cast::<u8>().add(i.saturating_mul(KEV_SIZE)) };
            let flags = read_u16(ev, 10);
            apply_kevent_change(ev);
            // Darwin EV_RECEIPT: return the change immediately (EV_ERROR+data=0).
            // mio register uses this with a NULL timeout and must not wait on I/O.
            if want_receipt && flags & EV_RECEIPT != 0 && receipt_n < max_out {
                let ident = usize::try_from(read_u64(ev, 0)).unwrap_or(0);
                let filter = read_i16(ev, 8);
                let fflags = read_u32(ev, 12);
                let udata = read_u64(ev, 24);
                let dst = unsafe {
                    eventlist
                        .cast::<u8>()
                        .add(receipt_n.saturating_mul(KEV_SIZE))
                };
                write_kevent(dst, ident, filter, EV_ERROR, fflags, 0, udata);
                receipt_n = receipt_n.saturating_add(1);
            }
        }
        if receipt_n > 0 {
            kq_unlock();
            return c_int::try_from(receipt_n).unwrap_or(0);
        }
    }
    if nevents <= 0 || eventlist.is_null() {
        kq_unlock();
        return 0;
    }
    let mut pfds = [PollFd {
        fd: -1,
        events: 0,
        revents: 0,
    }; KQ_WATCH];
    let mut map = [0_usize; KQ_WATCH];
    let mut np = 0_usize;
    unsafe {
        for (wi, w) in KQ_WATCHES.iter().enumerate() {
            if !w.live || np >= KQ_WATCH {
                continue;
            }
            // Only poll real fds (EVFILT_READ/WRITE). Timers / user events skip.
            if w.filter != EVFILT_READ && w.filter != EVFILT_WRITE {
                continue;
            }
            let fd = c_int::try_from(w.ident).unwrap_or(-1);
            if fd < 0 {
                continue;
            }
            let ev = if w.filter == EVFILT_WRITE {
                POLLOUT
            } else {
                POLLIN
            };
            pfds[np] = PollFd {
                fd,
                events: ev,
                revents: 0,
            };
            map[np] = wi;
            np = np.saturating_add(1);
        }
    }
    kq_unlock();

    // Empty interest + infinite timeout is a sleep-forever (rustup hang).
    if np == 0 {
        return 0;
    }

    let timeout_ms = timespec_to_ms(timeout);
    let n_u32 = u32::try_from(np).unwrap_or(0);
    let pr = unsafe {
        crate::dylib::libsystem_c::net::poll(pfds.as_mut_ptr().cast(), n_u32, timeout_ms)
    };
    if pr < 0 {
        return -1;
    }
    if pr == 0 {
        return 0;
    }

    kq_lock();
    let max_out = usize::try_from(nevents).unwrap_or(0);
    let mut out_n = 0_usize;
    for pi in 0..np {
        if out_n >= max_out {
            break;
        }
        let rev = pfds[pi].revents;
        if rev == 0 {
            continue;
        }
        let wi = map[pi];
        let Some((ident, filter, flags, fflags, udata)) = (unsafe {
            let w = &KQ_WATCHES[wi];
            w.live
                .then_some((w.ident, w.filter, w.flags, w.fflags, w.udata))
        }) else {
            continue;
        };
        // Returned I/O events are not changelist receipts: drop EV_ADD / EV_RECEIPT.
        let mut ev_flags = flags & EV_CLEAR;
        if rev & (POLLERR | POLLHUP) != 0 {
            ev_flags |= EV_EOF;
            if rev & POLLERR != 0 {
                ev_flags |= EV_ERROR;
            }
        }
        // Darwin: EVFILT_WRITE `data` = send-buffer space. rust/mio treats 0 as
        // not writable and immediately kevent-waits again (tight spin, no send).
        let data = if rev & (POLLERR | POLLHUP) != 0 {
            0
        } else if filter == EVFILT_WRITE {
            65_536
        } else {
            1
        };
        let dst = unsafe { eventlist.cast::<u8>().add(out_n.saturating_mul(KEV_SIZE)) };
        write_kevent(dst, ident, filter, ev_flags, fflags, data, udata);
        out_n = out_n.saturating_add(1);
    }
    kq_unlock();
    c_int::try_from(out_n).unwrap_or(0)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

fn apply_kevent_change(ev: *const u8) {
    let ident = usize::try_from(read_u64(ev, 0)).unwrap_or(0);
    let filter = read_i16(ev, 8);
    let flags = read_u16(ev, 10);
    let fflags = read_u32(ev, 12);
    let udata = read_u64(ev, 24);
    unsafe {
        if flags & EV_DELETE != 0 {
            for w in &mut KQ_WATCHES {
                if w.live && w.ident == ident && w.filter == filter {
                    w.live = false;
                }
            }
            return;
        }
        if flags & EV_ADD == 0 {
            return;
        }
        if let Some(w) = KQ_WATCHES
            .iter_mut()
            .find(|w| w.live && w.ident == ident && w.filter == filter)
        {
            w.flags = flags;
            w.fflags = fflags;
            w.udata = udata;
            return;
        }
        if let Some(w) = KQ_WATCHES.iter_mut().find(|w| !w.live) {
            w.live = true;
            w.ident = ident;
            w.filter = filter;
            w.flags = flags;
            w.fflags = fflags;
            w.udata = udata;
        }
    }
}

fn write_kevent(
    dst: *mut u8,
    ident: usize,
    filter: i16,
    flags: u16,
    fflags: u32,
    data: i64,
    udata: u64,
) {
    write_u64(dst, 0, ident as u64);
    write_i16(dst, 8, filter);
    write_u16(dst, 10, flags);
    write_u32(dst, 12, fflags);
    write_i64(dst, 16, data);
    write_u64(dst, 24, udata);
}

fn timespec_to_ms(timeout: *const c_void) -> c_int {
    if timeout.is_null() {
        return -1;
    }
    let p = timeout.cast::<i64>();
    let sec = unsafe { p.read() };
    let nsec = unsafe { p.add(1).read() };
    let ms = sec
        .saturating_mul(1000)
        .saturating_add(nsec.saturating_div(1_000_000));
    if ms <= 0 {
        0
    } else {
        c_int::try_from(ms).unwrap_or(c_int::MAX)
    }
}

fn read_u64(p: *const u8, off: usize) -> u64 {
    let mut b = [0_u8; 8];
    unsafe {
        core::ptr::copy_nonoverlapping(p.add(off), b.as_mut_ptr(), 8);
    }
    u64::from_le_bytes(b)
}

fn read_u32(p: *const u8, off: usize) -> u32 {
    let mut b = [0_u8; 4];
    unsafe {
        core::ptr::copy_nonoverlapping(p.add(off), b.as_mut_ptr(), 4);
    }
    u32::from_le_bytes(b)
}

fn read_u16(p: *const u8, off: usize) -> u16 {
    let mut b = [0_u8; 2];
    unsafe {
        core::ptr::copy_nonoverlapping(p.add(off), b.as_mut_ptr(), 2);
    }
    u16::from_le_bytes(b)
}

fn read_i16(p: *const u8, off: usize) -> i16 {
    i16::from_le_bytes(read_u16(p, off).to_le_bytes())
}

fn write_u64(p: *mut u8, off: usize, v: u64) {
    unsafe {
        core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 8);
    }
}

fn write_i64(p: *mut u8, off: usize, v: i64) {
    write_u64(p, off, v.cast_unsigned());
}

fn write_u32(p: *mut u8, off: usize, v: u32) {
    unsafe {
        core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 4);
    }
}

fn write_u16(p: *mut u8, off: usize, v: u16) {
    unsafe {
        core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), p.add(off), 2);
    }
}

fn write_i16(p: *mut u8, off: usize, v: i16) {
    write_u16(p, off, v.cast_unsigned());
}
