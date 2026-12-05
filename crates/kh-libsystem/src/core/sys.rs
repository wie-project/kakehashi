//! Darwin arm64 syscall entry (`svc #0x80`, number in `x16`).

/// BSD `exit`.
pub(crate) const SYS_EXIT: u32 = 1;
/// BSD `fork`.
pub(crate) const SYS_FORK: u32 = 2;
/// BSD `read`.
pub(crate) const SYS_READ: u32 = 3;
/// BSD `write`.
pub(crate) const SYS_WRITE: u32 = 4;
/// BSD `open`.
pub(crate) const SYS_OPEN: u32 = 5;
/// BSD `close`.
pub(crate) const SYS_CLOSE: u32 = 6;
/// BSD `wait4` (also implements `waitpid`).
pub(crate) const SYS_WAIT4: u32 = 7;
/// BSD `ioctl`.
pub(crate) const SYS_IOCTL: u32 = 54;
/// BSD `fcntl`.
pub(crate) const SYS_FCNTL: u32 = 92;
/// BSD `dup2`.
pub(crate) const SYS_DUP2: u32 = 90;
/// BSD `dup`.
pub(crate) const SYS_DUP: u32 = 41;
/// BSD `execve`.
pub(crate) const SYS_EXECVE: u32 = 59;
/// BSD `vfork`.
pub(crate) const SYS_VFORK: u32 = 66;
/// BSD `setsid`.
pub(crate) const SYS_SETSID: u32 = 147;
/// BSD `setpgid`.
pub(crate) const SYS_SETPGID: u32 = 82;
/// BSD `getpgrp`.
pub(crate) const SYS_GETPGRP: u32 = 81;
/// BSD `kill`.
pub(crate) const SYS_KILL: u32 = 37;
/// BSD `unlink`.
pub(crate) const SYS_UNLINK: u32 = 10;
/// BSD `chdir`.
pub(crate) const SYS_CHDIR: u32 = 12;
/// BSD `__getcwd`.
pub(crate) const SYS_GETCWD: u32 = 344;
/// BSD `link` (hard link).
pub(crate) const SYS_LINK: u32 = 9;
/// BSD `getpid`.
pub(crate) const SYS_GETPID: u32 = 20;
/// BSD `getuid`.
pub(crate) const SYS_GETUID: u32 = 24;
/// BSD `geteuid`.
pub(crate) const SYS_GETEUID: u32 = 25;
/// BSD `getgid`.
pub(crate) const SYS_GETGID: u32 = 47;
/// BSD `getegid`.
pub(crate) const SYS_GETEGID: u32 = 43;
/// BSD `getppid`.
pub(crate) const SYS_GETPPID: u32 = 39;
/// BSD `symlink`.
pub(crate) const SYS_SYMLINK: u32 = 57;
/// BSD `readlink`.
pub(crate) const SYS_READLINK: u32 = 58;
/// BSD `munmap`.
pub(crate) const SYS_MUNMAP: u32 = 73;
/// BSD `mprotect`.
pub(crate) const SYS_MPROTECT: u32 = 74;
/// BSD `fsync`.
pub(crate) const SYS_FSYNC: u32 = 95;
/// BSD `readv`.
pub(crate) const SYS_READV: u32 = 120;
/// BSD `writev`.
pub(crate) const SYS_WRITEV: u32 = 121;
/// BSD `gettimeofday`.
pub(crate) const SYS_GETTIMEOFDAY: u32 = 116;
/// BSD `rename`.
pub(crate) const SYS_RENAME: u32 = 128;
/// BSD `mkdir`.
pub(crate) const SYS_MKDIR: u32 = 136;
/// BSD `rmdir`.
pub(crate) const SYS_RMDIR: u32 = 137;
/// BSD `mmap`.
pub(crate) const SYS_MMAP: u32 = 197;
/// BSD `lseek`.
pub(crate) const SYS_LSEEK: u32 = 199;
/// BSD `pread`.
pub(crate) const SYS_PREAD: u32 = 153;
/// BSD `pwrite`.
pub(crate) const SYS_PWRITE: u32 = 154;
/// BSD `ftruncate`.
pub(crate) const SYS_FTRUNCATE: u32 = 201;
/// BSD `fchmod`.
pub(crate) const SYS_FCHMOD: u32 = 124;
/// BSD `sysctl`.
pub(crate) const SYS_SYSCTL: u32 = 202;
/// BSD `sysctlbyname`.
pub(crate) const SYS_SYSCTLBYNAME: u32 = 274;
/// BSD `stat64`.
pub(crate) const SYS_STAT64: u32 = 338;
/// BSD `fstat64`.
pub(crate) const SYS_FSTAT64: u32 = 339;
/// BSD `lstat64`.
pub(crate) const SYS_LSTAT64: u32 = 340;
/// BSD `bsdthread_create`.
pub(crate) const SYS_BSDTHREAD_CREATE: u32 = 360;
/// BSD `bsdthread_terminate`.
pub(crate) const SYS_BSDTHREAD_TERMINATE: u32 = 361;
/// BSD `bsdthread_register`.
pub(crate) const SYS_BSDTHREAD_REGISTER: u32 = 366;
/// BSD `fstatat` / `fstatat64`.
pub(crate) const SYS_FSTATAT: u32 = 470;
/// BSD `openat`.
pub(crate) const SYS_OPENAT: u32 = 463;
/// BSD `pipe`.
pub(crate) const SYS_PIPE: u32 = 42;
/// BSD `socket`.
pub(crate) const SYS_SOCKET: u32 = 97;
/// BSD `socketpair`.
pub(crate) const SYS_SOCKETPAIR: u32 = 135;
/// BSD `connect`.
pub(crate) const SYS_CONNECT: u32 = 98;
/// BSD `bind`.
pub(crate) const SYS_BIND: u32 = 104;
/// BSD `setsockopt`.
pub(crate) const SYS_SETSOCKOPT: u32 = 105;
/// BSD `listen`.
pub(crate) const SYS_LISTEN: u32 = 106;
/// BSD `getsockopt`.
pub(crate) const SYS_GETSOCKOPT: u32 = 118;
/// BSD `sendto`.
pub(crate) const SYS_SENDTO: u32 = 133;
/// BSD `shutdown`.
pub(crate) const SYS_SHUTDOWN: u32 = 134;
/// BSD `recvfrom`.
pub(crate) const SYS_RECVFROM: u32 = 29;
/// BSD `recvmsg`.
pub(crate) const SYS_RECVMSG: u32 = 27;
/// BSD `sendmsg`.
pub(crate) const SYS_SENDMSG: u32 = 28;
/// BSD `accept`.
pub(crate) const SYS_ACCEPT: u32 = 30;
/// BSD `select`.
pub(crate) const SYS_SELECT: u32 = 93;
/// BSD `poll`.
pub(crate) const SYS_POLL: u32 = 230;
/// BSD `kevent`.
pub(crate) const SYS_KEVENT: u32 = 363;
/// BSD `getpeername`.
pub(crate) const SYS_GETPEERNAME: u32 = 31;
/// BSD `getsockname`.
pub(crate) const SYS_GETSOCKNAME: u32 = 32;
/// BSD `access`.
pub(crate) const SYS_ACCESS: u32 = 33;
/// BSD `sigaction`.
pub(crate) const SYS_SIGACTION: u32 = 46;
/// BSD `sigprocmask`.
pub(crate) const SYS_SIGPROCMASK: u32 = 48;
pub(crate) const SYS_SIGPENDING: u32 = 52;
pub(crate) const SYS_SIGSUSPEND: u32 = 111;
pub(crate) const SYS_PTHREAD_KILL: u32 = 328;
pub(crate) const SYS_SIGWAIT: u32 = 330;

/// Invokes a Darwin BSD syscall with zero arguments.
///
/// # Safety
///
/// Valid Darwin call for the guest (or translated by `kh-runtime`).
#[inline]
pub(crate) unsafe fn syscall0(number: u32) -> isize {
    unsafe { syscall6(number, 0, 0, 0, 0, 0, 0) }
}

/// Invokes a Darwin BSD syscall with one argument.
///
/// # Safety
///
/// Valid Darwin call for the guest (or translated by `kh-runtime`).
#[inline]
pub(crate) unsafe fn syscall1(number: u32, a0: u64) -> isize {
    unsafe { syscall6(number, a0, 0, 0, 0, 0, 0) }
}

/// Invokes a Darwin BSD syscall with two arguments.
///
/// # Safety
///
/// Valid Darwin call for the guest (or translated by `kh-runtime`).
#[inline]
pub(crate) unsafe fn syscall2(number: u32, a0: u64, a1: u64) -> isize {
    unsafe { syscall6(number, a0, a1, 0, 0, 0, 0) }
}

/// Invokes a Darwin BSD syscall with up to three arguments.
///
/// Success → non-negative `isize` (raw `x0`). Error → negative errno (Darwin
/// carry + positive errno in `x0` mapped to `-errno`).
///
/// # Safety
///
/// Valid Darwin call for the guest (or translated by `kh-runtime`).
#[inline]
pub(crate) unsafe fn syscall3(number: u32, a0: u64, a1: u64, a2: u64) -> isize {
    unsafe { syscall6(number, a0, a1, a2, 0, 0, 0) }
}

/// Invokes a Darwin BSD syscall with four arguments (`pread` / `pwrite`).
///
/// # Safety
///
/// Valid Darwin call for the guest (or translated by `kh-runtime`).
#[inline]
pub(crate) unsafe fn syscall4(number: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    unsafe { syscall6(number, a0, a1, a2, a3, 0, 0) }
}

/// Invokes a Darwin BSD syscall with up to six arguments.
///
/// # Safety
///
/// Valid Darwin call for the guest (or translated by `kh-runtime`).
#[inline]
pub(crate) unsafe fn syscall6(
    number: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> isize {
    // SAFETY: forwarded with x6=0.
    unsafe { syscall7(number, a0, a1, a2, a3, a4, a5, 0) }
}

/// Darwin `EINTR`.
const EINTR: u64 = 4;

/// Guest TLS slot written by host signal delivery (`kh-runtime::thread::tls`).
const TLS_MAGIC: u64 = 0x4B48_544C_5301;
const TLS_RESTART_OFF: usize = 68;

/// Reads and clears the "retry the interrupted call" request.
#[cfg(target_arch = "aarch64")]
fn take_restart() -> bool {
    let tp: u64;
    // SAFETY: pure register read.
    unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack)) };
    let Some(base) = usize::try_from(tp).ok().filter(|b| *b != 0) else {
        return false;
    };
    // SAFETY: TPIDR is a guest TLS block (checked by magic) or the host TCB.
    unsafe {
        if core::ptr::with_exposed_provenance::<u64>(base).read_volatile() != TLS_MAGIC {
            return false;
        }
        let slot =
            core::ptr::with_exposed_provenance_mut::<u32>(base.saturating_add(TLS_RESTART_OFF));
        let on = slot.read_volatile() != 0;
        slot.write_volatile(0);
        on
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn take_restart() -> bool {
    false
}

/// Calls Darwin restarts after a handler with `SA_RESTART` (slow, interruptible
/// calls); `poll`, `select`, `nanosleep`, `kevent` always return `EINTR`.
fn restartable(number: u32) -> bool {
    matches!(
        number,
        3 | 4 | 5 | 7 | 27 | 28 | 29 | 30 | 54 | 92 | 98 | 120 | 121 | 131 | 133 | 153 | 154 | 463
    )
}

/// Return of the Kakehashi BSD hypercall (matches `kh_trampoline_dispatch`).
#[repr(C)]
struct HyperRet {
    retval: u64,
    error: u64,
}

/// Optional direct hypercall into the host translator (identity-mapped).
///
/// The loader writes `kh_hypercall_entry` here after mapping freestanding
/// `libSystem` (always on Linux aarch64). When zero (real Darwin / host has
/// not wired yet), fall back to `svc #0x80`.
///
/// Exported as `_kh_bsd_hypercall` (Darwin nlist) for the loader to patch.
///
/// Use bare `kh_bsd_hypercall` so the Darwin toolchain adds a single `_`.
#[unsafe(export_name = "kh_bsd_hypercall")]
#[allow(dead_code)] // written by host loader via export name
static mut KH_BSD_HYPERCALL: usize = 0;

/// Invokes a Darwin BSD syscall with up to seven arguments (`x0`–`x6`).
///
/// Under `kh` on Linux the loader always wires [`KH_BSD_HYPERCALL`] before
/// guest entry (host alt stack + TPIDR save/restore). The `svc #0x80` fallback
/// remains for real Darwin and for any image where the slot was not found.
///
/// Join completion is published from the host stack after `bsdthread_terminate`
/// (see `kh-runtime::thread`).
///
/// # Safety
///
/// Valid Darwin call for the guest (or translated by `kh-runtime`).
#[inline]
#[allow(clippy::too_many_arguments)] // Darwin register ABI: x0–x6 + number
pub(crate) unsafe fn syscall7(
    number: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
) -> isize {
    #[cfg(target_arch = "aarch64")]
    {
        // Prefer host hypercall when wired (every guest thread under `kh`).
        // SAFETY: slot is process-local; runtime writes once before guest entry.
        let hyper = unsafe { core::ptr::addr_of!(KH_BSD_HYPERCALL).read_volatile() };
        if hyper != 0 {
            let mut r =
                unsafe { hypercall_thin(hyper, a0, a1, a2, a3, a4, a5, a6, u64::from(number)) };
            // A handler installed with `SA_RESTART` ran while the call was
            // interrupted: retry the calls Darwin restarts.
            while r.error != 0 && r.retval == EINTR && take_restart() && restartable(number) {
                r = unsafe { hypercall_thin(hyper, a0, a1, a2, a3, a4, a5, a6, u64::from(number)) };
            }
            if r.error != 0 {
                let err = isize::try_from(r.retval).unwrap_or(1);
                if err > 0 {
                    return err.saturating_neg();
                }
                return -1;
            }
            return if let Ok(v) = i64::try_from(r.retval) {
                isize::try_from(v).unwrap_or(-1)
            } else {
                -1
            };
        }

        // Real Darwin / unwired image only. Under `kh`, residual `svc` in
        // *other* images is rewritten to `brk` by the loader; freestanding
        // itself should have a non-zero hyper slot before guest entry.
        let mut ret: u64;
        let mut flags: u64;
        // SAFETY: pure register syscall (real Darwin / unwired freestanding).
        unsafe {
            core::arch::asm!(
                "svc #0x80",
                "mrs {flags}, nzcv",
                in("x16") u64::from(number),
                inout("x0") a0 => ret,
                in("x1") a1,
                in("x2") a2,
                in("x3") a3,
                in("x4") a4,
                in("x5") a5,
                in("x6") a6,
                flags = out(reg) flags,
                options(nostack),
            );
        }
        let carry = (flags & (1_u64 << 29)) != 0;
        if carry {
            let err = isize::try_from(ret).unwrap_or(1);
            if err > 0 { err.saturating_neg() } else { -1 }
        } else if let Ok(v) = i64::try_from(ret) {
            isize::try_from(v).unwrap_or(-1)
        } else {
            -1
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (number, a0, a1, a2, a3, a4, a5, a6);
        -1
    }
}

/// Thin call into the host hyper entry (NEON preserved by the host tramp).
///
/// Args use AAPCS64 (`x0`–`x6` + number in `x7`). The host entry switches to a
/// host alt stack and runs TRAMP_BYTES (full Q0–Q31 + FPCR/FPSR).
#[cfg(target_arch = "aarch64")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn hypercall_thin(
    hyper: usize,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    number: u64,
) -> HyperRet {
    let mut retval: u64;
    let mut error: u64;
    // SAFETY: `hyper` is identity-mapped host code; host preserves NEON.
    // Save x18 (Darwin-reserved) across the Linux AAPCS call.
    unsafe {
        core::arch::asm!(
            "str x18, [sp, #-16]!",
            "blr {hyper}",
            "ldr x18, [sp], #16",
            inout("x0") a0 => retval,
            inout("x1") a1 => error,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            in("x6") a6,
            in("x7") number,
            hyper = in(reg) hyper,
            // Caller-saved GPRs may be clobbered by the host entry.
            out("x8") _,
            out("x9") _,
            out("x10") _,
            out("x11") _,
            out("x12") _,
            out("x13") _,
            out("x14") _,
            out("x15") _,
            out("x16") _,
            out("x17") _,
            // NEON: host tramp restores full Q0–Q31; mark clobbered so LLVM
            // does not keep live values across the call without its own save.
            out("v0") _,
            out("v1") _,
            out("v2") _,
            out("v3") _,
            out("v4") _,
            out("v5") _,
            out("v6") _,
            out("v7") _,
            out("v8") _,
            out("v9") _,
            out("v10") _,
            out("v11") _,
            out("v12") _,
            out("v13") _,
            out("v14") _,
            out("v15") _,
            out("v16") _,
            out("v17") _,
            out("v18") _,
            out("v19") _,
            out("v20") _,
            out("v21") _,
            out("v22") _,
            out("v23") _,
            out("v24") _,
            out("v25") _,
            out("v26") _,
            out("v27") _,
            out("v28") _,
            out("v29") _,
            out("v30") _,
            out("v31") _,
            clobber_abi("C"),
        );
    }
    HyperRet { retval, error }
}

/// Host-helper call (`x16` in the `0x4B48_xxxx` range).
///
/// # Safety
///
/// Helper id must match `kh-runtime`.
#[inline]
pub(crate) unsafe fn helper1(number: u32, a0: u64) -> isize {
    // SAFETY: forwarded to syscall3.
    unsafe { syscall3(number, a0, 0, 0) }
}

/// Host helper with two arguments.
///
/// # Safety
///
/// Helper id must match `kh-runtime`.
#[inline]
pub(crate) unsafe fn helper2(number: u32, a0: u64, a1: u64) -> isize {
    // SAFETY: forwarded to syscall3.
    unsafe { syscall3(number, a0, a1, 0) }
}

/// Host helper with three arguments.
///
/// # Safety
///
/// Helper id must match `kh-runtime`.
#[inline]
pub(crate) unsafe fn helper3(number: u32, a0: u64, a1: u64, a2: u64) -> isize {
    // SAFETY: forwarded to syscall3.
    unsafe { syscall3(number, a0, a1, a2) }
}

/// Host helper with five arguments.
///
/// # Safety
///
/// Helper id must match `kh-runtime`.
#[inline]
pub(crate) unsafe fn helper5(number: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    // SAFETY: forwarded to syscall6.
    unsafe { syscall6(number, a0, a1, a2, a3, a4, 0) }
}

/// Host helper with zero arguments.
///
/// # Safety
///
/// Helper id must match `kh-runtime`.
#[inline]
pub(crate) unsafe fn helper0(number: u32) -> isize {
    // SAFETY: forwarded to syscall0.
    unsafe { syscall0(number) }
}

/// Strips the PAC signature from a function pointer taking one pointer argument.
#[inline]
pub(crate) unsafe fn strip_fn1(
    f: unsafe extern "C" fn(*mut core::ffi::c_void),
) -> unsafe extern "C" fn(*mut core::ffi::c_void) {
    #[allow(clippy::as_conversions)]
    let plain = strip_ptrauth_ia(f as usize);
    // SAFETY: same address minus the signature bits; identical signature.
    unsafe { core::mem::transmute::<usize, unsafe extern "C" fn(*mut core::ffi::c_void)>(plain) }
}

/// Strip an instruction-pointer PAC signature (`XPACI`).
///
/// arm64e guests (macOS `/bin/bash`) pass signed function pointers into
/// freestanding `qsort`. Linux `blr` does not authenticate; the signed VA
/// faults. No-op on a plain pointer.
#[inline]
pub(crate) fn strip_ptrauth_ia(ptr: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        let mut p = ptr;
        // SAFETY: XPACI only rewrites the destination register.
        unsafe {
            core::arch::asm!(
                "xpaci {p}",
                p = inout(reg) p,
                options(nomem, nostack, preserves_flags)
            );
        }
        p
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        ptr
    }
}
