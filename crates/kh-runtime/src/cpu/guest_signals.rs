//! Delivery of guest (Darwin) signal handlers.
//!
//! A guest `sigaction` with a handler installs [`host_handler`] on the host
//! signal. The host handler never touches host TLS, locks or the allocator
//! (guest code runs with the guest `TPIDR_EL0`), so it only does one of two
//! things:
//!
//! * **Interrupted guest code** (guest TLS live, `SP` not on the host
//!   hypercall stack): call the guest handler right there, like a kernel would.
//! * **Interrupted host code** (inside a hypercall, host TLS live, possibly
//!   holding runtime locks): record the signal in [`KH_SIG_PENDING`]. The
//!   hypercall exit path (`kh_hypercall_entry`) calls [`kh_sig_deliver`] once
//!   it is back on the guest stack with guest TLS, which runs the handler.
//!
//! Known limits: `SA_ONSTACK` is ignored (handlers run on the interrupted
//! stack); the `ucontext` passed to the handler is a zeroed placeholder; a
//! guest `SA_RESTART` makes the host restart the interrupted syscall, so
//! delivery waits until that syscall returns; `siglongjmp` out of a deferred
//! handler leaves the handler mask applied.
#![allow(unsafe_code)]
#![cfg_attr(
    not(all(target_arch = "aarch64", target_os = "linux")),
    allow(dead_code)
)]

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Number of Darwin signals (bit `n` = signal `n`, bit 0 unused).
const NSIG: usize = 32;

/// Darwin `sa_flags` we honour.
const DARWIN_SA_RESTART: i32 = 0x2;
const DARWIN_SA_RESETHAND: i32 = 0x4;
const DARWIN_SA_NOCLDSTOP: i32 = 0x8;
const DARWIN_SA_NODEFER: i32 = 0x10;
const DARWIN_SA_NOCLDWAIT: i32 = 0x20;

static HANDLER: [AtomicU64; NSIG] = [const { AtomicU64::new(0) }; NSIG];
static MASK: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
static FLAGS: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
static PEND_PID: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
static PEND_UID: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];

/// Bit `n` set: Darwin signal `n` arrived while host code was running.
///
/// Read by the hypercall exit path in assembly.
#[unsafe(no_mangle)]
pub static KH_SIG_PENDING: AtomicU32 = AtomicU32::new(0);

/// Forgets every registered guest handler (new run in the same process).
pub fn reset() {
    for i in 0..NSIG {
        if let Some(a) = HANDLER.get(i) {
            a.store(0, Ordering::Relaxed);
        }
    }
    KH_SIG_PENDING.store(0, Ordering::Relaxed);
}

/// Registers a guest handler for Darwin signal `dsig` and installs the host
/// handler. `handler` must be above `SIG_IGN`. Fault signals are refused.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub fn install(dsig: i32, host_sig: i32, handler: u64, mask: u32, flags: i32) -> Result<(), i32> {
    let idx = usize::try_from(dsig).map_err(|_| libc::EINVAL)?;
    if idx == 0 || idx >= NSIG {
        return Err(libc::EINVAL);
    }
    let (Some(h), Some(m), Some(f)) = (HANDLER.get(idx), MASK.get(idx), FLAGS.get(idx)) else {
        return Err(libc::EINVAL);
    };
    m.store(mask, Ordering::Relaxed);
    f.store(u32::from_ne_bytes(flags.to_ne_bytes()), Ordering::Relaxed);
    h.store(handler, Ordering::Release);

    let mut host_flags = libc::SA_SIGINFO;
    if flags & DARWIN_SA_RESTART != 0 {
        host_flags |= libc::SA_RESTART;
    }
    if flags & DARWIN_SA_RESETHAND != 0 {
        host_flags |= libc::SA_RESETHAND;
    }
    if flags & DARWIN_SA_NODEFER != 0 {
        host_flags |= libc::SA_NODEFER;
    }
    if flags & DARWIN_SA_NOCLDSTOP != 0 {
        host_flags |= libc::SA_NOCLDSTOP;
    }
    if flags & DARWIN_SA_NOCLDWAIT != 0 {
        host_flags |= libc::SA_NOCLDWAIT;
    }
    // SAFETY: zeroed `sigaction` is valid; handler has the SA_SIGINFO signature.
    let rc = unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_flags = host_flags;
        #[allow(unknown_lints, clippy::as_conversions, function_casts_as_integer)]
        {
            sa.sa_sigaction = host_handler as *const () as usize;
        }
        sa.sa_mask = host_sigset(mask);
        libc::sigaction(host_sig, std::ptr::addr_of!(sa), std::ptr::null_mut())
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL))
    }
}

/// Non-Linux hosts cannot run guests; keep the call site compiling.
#[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
pub fn install(_: i32, _: i32, _: u64, _: u32, _: i32) -> Result<(), i32> {
    Err(38)
}

/// Host `sigset_t` for a Darwin 32-bit set, without allocating (usable from
/// signal delivery). Fault signals are left out, as in [`host_signals`].
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub(crate) fn host_sigset(bits: u32) -> libc::sigset_t {
    // SAFETY: zeroed sigset is initialised by sigemptyset before use.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a valid sigset_t.
    unsafe { libc::sigemptyset(std::ptr::addr_of_mut!(set)) };
    for bit in 0..31_u32 {
        if bits.checked_shr(bit).unwrap_or(0) & 1 == 0 {
            continue;
        }
        let Ok(n) = i32::try_from(bit.saturating_add(1)) else {
            continue;
        };
        if let Some(host) = crate::syscall::signum::darwin_sig_to_host(n)
            && !crate::syscall::signum::is_fault_signal(host)
        {
            // SAFETY: valid signal number and sigset.
            unsafe { libc::sigaddset(std::ptr::addr_of_mut!(set), host) };
        }
    }
    set
}

/// Whether a guest handler is currently registered for Darwin signal `dsig`.
#[must_use]
pub fn is_active(dsig: i32) -> bool {
    usize::try_from(dsig)
        .ok()
        .and_then(|i| HANDLER.get(i))
        .is_some_and(|a| a.load(Ordering::Acquire) > 1)
}

/// Marks Darwin signal `dsig` as no longer having a guest handler.
pub fn clear(dsig: i32) {
    if let Some(a) = usize::try_from(dsig).ok().and_then(|i| HANDLER.get(i)) {
        a.store(0, Ordering::Release);
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod imp {
    use super::host_sigset;
    use super::{
        DARWIN_SA_NODEFER, DARWIN_SA_RESETHAND, FLAGS, HANDLER, KH_SIG_PENDING, MASK, NSIG,
        PEND_PID, PEND_UID,
    };
    use crate::syscall::signum::host_sig_to_darwin;
    use crate::thread::tls::GUEST_TLS_MAGIC;
    use std::sync::atomic::Ordering;

    /// Size of a Darwin `siginfo_t` on arm64.
    const DARWIN_SIGINFO_SIZE: usize = 104;
    /// Darwin `ucontext_t` placeholder: header (56) + `mcontext64` (816).
    const DARWIN_UCONTEXT_WORDS: usize = 112;
    /// `SI_USER` on Darwin.
    const DARWIN_SI_USER: i32 = 0x10001;

    /// Host `SA_SIGINFO` handler. Must stay free of host TLS, locks and heap.
    pub(super) unsafe extern "C" fn host_handler(
        host_sig: libc::c_int,
        info: *mut libc::siginfo_t,
        ctx: *mut libc::c_void,
    ) {
        let Some(dsig) = host_sig_to_darwin(host_sig) else {
            return;
        };
        let Ok(idx) = usize::try_from(dsig) else {
            return;
        };
        if idx >= NSIG {
            return;
        }
        let (pid, uid) = if info.is_null() {
            (0, 0)
        } else {
            // SAFETY: kernel-provided siginfo for the duration of the handler.
            unsafe { ((*info).si_pid(), (*info).si_uid()) }
        };
        let pid = u32::try_from(pid).unwrap_or(0);

        if interrupted_guest_code(ctx) {
            call_guest(idx, pid, uid, false);
        } else {
            if let Some(p) = PEND_PID.get(idx) {
                p.store(pid, Ordering::Relaxed);
            }
            if let Some(u) = PEND_UID.get(idx) {
                u.store(uid, Ordering::Relaxed);
            }
            KH_SIG_PENDING.fetch_or(
                1_u32.checked_shl(dsig.unsigned_abs()).unwrap_or(0),
                Ordering::AcqRel,
            );
        }
    }

    /// True when the interrupted thread was running guest code on its own
    /// stack: guest TLS live and `SP` outside the host hypercall stack.
    fn interrupted_guest_code(ctx: *mut libc::c_void) -> bool {
        if ctx.is_null() {
            return false;
        }
        let tp = crate::cpu::read_tpidr_el0();
        let Ok(addr) = usize::try_from(tp) else {
            return false;
        };
        if addr == 0 {
            return false;
        }
        // SAFETY: TPIDR points at the guest TLS block or the host TCB; both are
        // mapped and at least 8 bytes long. Same probe `kh_tls_enter_host` does.
        let magic = unsafe { core::ptr::with_exposed_provenance::<u64>(addr).read_volatile() };
        if magic != GUEST_TLS_MAGIC {
            return false;
        }
        // SAFETY: guest TLS layout is fixed (`thread::tls`).
        let alt_top = unsafe {
            core::ptr::with_exposed_provenance::<u64>(
                addr.saturating_add(crate::thread::tls::GUEST_TLS_ALT_TOP_OFF),
            )
            .read_volatile()
        };
        // SAFETY: kernel-provided ucontext.
        let sp = unsafe { (*ctx.cast::<libc::ucontext_t>()).uc_mcontext.sp };
        let low = alt_top.saturating_sub(crate::thread::HOST_ALT_STACK_BYTES);
        !(alt_top != 0 && sp > low && sp <= alt_top)
    }

    /// Runs the guest handler for Darwin signal `idx`.
    ///
    /// `emulate_mask`: apply the handler mask by hand (deferred delivery runs
    /// outside the kernel's handler frame).
    pub(super) fn call_guest(idx: usize, pid: u32, uid: u32, emulate_mask: bool) {
        let (Some(h), Some(m), Some(f)) = (HANDLER.get(idx), MASK.get(idx), FLAGS.get(idx)) else {
            return;
        };
        let handler = h.load(Ordering::Acquire);
        if handler <= 1 {
            return;
        }
        let Ok(handler) = usize::try_from(handler) else {
            return;
        };
        let flags = i32::from_ne_bytes(f.load(Ordering::Relaxed).to_ne_bytes());
        let Ok(signo) = i32::try_from(idx) else {
            return;
        };

        let mut info = [0_u8; DARWIN_SIGINFO_SIZE];
        put(&mut info, 0, &signo.to_le_bytes());
        put(&mut info, 8, &DARWIN_SI_USER.to_le_bytes());
        put(&mut info, 12, &pid.to_le_bytes());
        put(&mut info, 16, &uid.to_le_bytes());
        let mut uctx = [0_u64; DARWIN_UCONTEXT_WORDS];
        // `uc_mcontext` points just past the 56-byte header, inside the buffer.
        let mcontext = crate::host::ptr_addr_u64(uctx_ptr_plus(&uctx, 56));
        if let Some(p) = uctx.get_mut(6) {
            *p = mcontext;
        }

        let mut saved = None;
        if emulate_mask {
            let mut block = host_sigset(m.load(Ordering::Relaxed));
            if flags & DARWIN_SA_NODEFER == 0 {
                // SAFETY: valid sigset.
                unsafe {
                    if let Some(host) = crate::syscall::signum::darwin_sig_to_host(signo) {
                        libc::sigaddset(std::ptr::addr_of_mut!(block), host);
                    }
                }
            }
            saved = raw_sigprocmask(libc::SIG_BLOCK, &block);
        }

        // SAFETY: the guest registered this address as a handler; the Darwin
        // and AAPCS64 argument registers agree for three scalar arguments.
        let f: extern "C" fn(i32, *mut u8, *mut u64) = unsafe { core::mem::transmute(handler) };
        f(signo, info.as_mut_ptr(), uctx.as_mut_ptr());

        if flags & DARWIN_SA_RESETHAND != 0 {
            h.store(0, Ordering::Release);
        }
        if let Some(old) = saved {
            let _ = raw_sigprocmask_set(&old);
        }
    }

    fn uctx_ptr_plus(buf: &[u64; DARWIN_UCONTEXT_WORDS], bytes: usize) -> *mut u8 {
        buf.as_ptr().cast_mut().cast::<u8>().wrapping_add(bytes)
    }

    fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
        if let Some(dst) = buf.get_mut(at..at.saturating_add(bytes.len())) {
            dst.copy_from_slice(bytes);
        }
    }

    /// `rt_sigprocmask` via raw `svc`: libc would write host `errno` through the
    /// guest `TPIDR_EL0`. Returns the previous mask.
    fn raw_sigprocmask(how: libc::c_int, set: &libc::sigset_t) -> Option<libc::sigset_t> {
        // SAFETY: zeroed sigset is valid.
        let mut old: libc::sigset_t = unsafe { std::mem::zeroed() };
        let rc: i64;
        // SAFETY: Linux aarch64 `rt_sigprocmask` (135): kernel reads/writes the
        // first 8 bytes of both sets.
        unsafe {
            core::arch::asm!(
                "svc 0",
                in("x8") 135_u64,
                inlateout("x0") i64::from(how) => rc,
                in("x1") std::ptr::from_ref(set),
                in("x2") std::ptr::addr_of_mut!(old),
                in("x3") 8_u64,
                options(nostack),
            );
        }
        (rc == 0).then_some(old)
    }

    fn raw_sigprocmask_set(set: &libc::sigset_t) -> Option<libc::sigset_t> {
        raw_sigprocmask(libc::SIG_SETMASK, set)
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use imp::host_handler;

/// Runs every pending guest handler. Called from the hypercall exit path on the
/// guest stack with guest TLS live (never from host code).
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[unsafe(no_mangle)]
pub extern "C" fn kh_sig_deliver() {
    let pending = KH_SIG_PENDING.swap(0, Ordering::AcqRel);
    for idx in 1..NSIG {
        let Some(bit) = u32::try_from(idx).ok().and_then(|i| 1_u32.checked_shl(i)) else {
            continue;
        };
        if pending & bit == 0 {
            continue;
        }
        let pid = PEND_PID.get(idx).map_or(0, |a| a.load(Ordering::Relaxed));
        let uid = PEND_UID.get(idx).map_or(0, |a| a.load(Ordering::Relaxed));
        imp::call_guest(idx, pid, uid, true);
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
std::arch::global_asm!(
    r#"
    .text
    .align 2
    // Hypercall exit: deliver pending guest signals, preserving x0/x1/x30.
    .global kh_sig_check_ret
    .type kh_sig_check_ret, %function
kh_sig_check_ret:
    adrp x9, KH_SIG_PENDING
    ldr w9, [x9, :lo12:KH_SIG_PENDING]
    cbnz w9, 1f
    ret
1:
    sub sp, sp, #32
    stp x29, x30, [sp, #0]
    stp x0, x1, [sp, #16]
    bl kh_sig_deliver
    ldp x0, x1, [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #32
    ret
    .size kh_sig_check_ret, .-kh_sig_check_ret
    "#
);
