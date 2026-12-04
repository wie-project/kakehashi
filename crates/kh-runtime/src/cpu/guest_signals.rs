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
//! Synchronous faults (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`) arrive in the
//! translator's fault handler, which asks [`deliver_fault`] first. Linux fault
//! numbers and codes are translated to what a Darwin kernel reports (a
//! protection fault is `SIGBUS` there, an unmapped access `SIGSEGV` with
//! `SEGV_ACCERR`). The handler gets a real `ucontext` (registers, pc, sp) and
//! its edits are written back before the faulting thread resumes.
//!
//! `SA_ONSTACK` honours the per-thread `sigaltstack` kept in the guest TLS
//! block.
//!
//! Known limits: a handler for a signal that arrived inside a hypercall sees
//! only pc/sp/lr in its `ucontext` and cannot change them; `SA_RESTART` handlers run when the interrupted hypercall returns `EINTR`; the
//! guest syscall stub then retries the calls Darwin restarts (`core::sys`);
//! `siglongjmp` out of a deferred handler
//! leaves the handler mask applied; the fault signal is not shown as blocked
//! inside its own handler; NEON state is not part of the `ucontext`.
#![allow(unsafe_code)]
#![cfg_attr(
    not(all(target_arch = "aarch64", target_os = "linux")),
    allow(dead_code)
)]

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Number of Darwin signals (bit `n` = signal `n`, bit 0 unused).
const NSIG: usize = 32;

/// Darwin `sa_flags` we honour.
const DARWIN_SA_ONSTACK: i32 = 0x1;
pub(crate) const DARWIN_SA_RESTART: i32 = 0x2;
const DARWIN_SA_RESETHAND: i32 = 0x4;
const DARWIN_SA_NOCLDSTOP: i32 = 0x8;
const DARWIN_SA_NODEFER: i32 = 0x10;
const DARWIN_SA_NOCLDWAIT: i32 = 0x20;

static HANDLER: [AtomicU64; NSIG] = [const { AtomicU64::new(0) }; NSIG];
static MASK: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
static FLAGS: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
static PEND_PID: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
static PEND_UID: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
/// Darwin `si_code` of a deferred signal.
/// Host thread the signal was raised on: it is delivered by that thread only.
static PEND_TID: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];
static PEND_CODE: [AtomicU32; NSIG] = [const { AtomicU32::new(0) }; NSIG];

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
    if crate::syscall::signum::is_fault_signal(host_sig) {
        // The translator's fault handler stays installed and calls us.
        return Ok(());
    }

    // Never `SA_RESTART` on the host: an interrupted syscall must return `EINTR`
    // so the handler runs *before* the call is retried. The guest syscall stub
    // does the retry (see `kh_sig_deliver`) for `SA_RESTART` handlers.
    let mut host_flags = libc::SA_SIGINFO;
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

/// Offers a synchronous fault (`host_sig` with kernel `info` / `ctx`) to a
/// guest handler. Returns `true` when a guest handler ran and the faulting
/// thread should resume from the (possibly edited) context.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub(crate) fn deliver_fault(
    host_sig: i32,
    info: *mut libc::siginfo_t,
    ctx: *mut libc::c_void,
) -> bool {
    imp::deliver_fault(host_sig, info, ctx)
}

/// Non-Linux hosts never run guests.
#[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
pub(crate) fn deliver_fault(_: i32, _: *mut libc::siginfo_t, _: *mut libc::c_void) -> bool {
    false
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
// Fixed-size buffers indexed by constants (`uctx`, `info`); the arithmetic is on
// addresses and sizes that cannot overflow in a 64-bit address space.
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
mod imp {
    use super::host_sigset;
    use super::{
        DARWIN_SA_NODEFER, DARWIN_SA_ONSTACK, DARWIN_SA_RESETHAND, FLAGS, HANDLER, KH_SIG_PENDING,
        MASK, NSIG, PEND_CODE, PEND_PID, PEND_TID, PEND_UID,
    };
    use crate::syscall::signum::{darwin_sig_to_host, host_sig_to_darwin};
    use crate::thread::tls::{
        GUEST_TLS_ALT_TOP_OFF, GUEST_TLS_ALTSTACK_FLAGS_OFF, GUEST_TLS_ALTSTACK_SIZE_OFF,
        GUEST_TLS_ALTSTACK_SP_OFF, GUEST_TLS_MAGIC, GUEST_TLS_RESTART_OFF,
    };
    use std::sync::atomic::Ordering;

    /// Size of a Darwin `siginfo_t` on arm64.
    const DARWIN_SIGINFO_SIZE: usize = 104;
    /// Darwin `ucontext_t` (56-byte header) + `mcontext64` (808 bytes), in words.
    const DARWIN_UCONTEXT_WORDS: usize = 112;
    const MCONTEXT_BYTES: u64 = 808;
    /// Word indices inside the `ucontext` buffer (`mcontext` starts at word 7).
    const W_FAR: usize = 7;
    const W_X0: usize = 9;
    const W_FP: usize = 38;
    const W_LR: usize = 39;
    const W_SP: usize = 40;
    const W_PC: usize = 41;
    const W_CPSR: usize = 42;
    /// `si_code` Darwin reports for `kill` / `raise` (observed 0, not `SI_USER`).
    const DARWIN_SI_USER: i32 = 0;
    /// Darwin `SS_DISABLE`.
    const SS_DISABLE: u32 = 4;
    /// Space a kernel leaves below the interrupted `SP`.
    const RED_ZONE: u64 = 128;
    /// Linux `si_code` values (`<asm-generic/siginfo.h>`; not exported by `libc`).
    const SEGV_ACCERR: i32 = 2;
    const FPE_INTDIV: i32 = 1;
    const FPE_INTOVF: i32 = 2;
    const FPE_FLTDIV: i32 = 3;
    const FPE_FLTOVF: i32 = 4;
    const FPE_FLTUND: i32 = 5;
    const FPE_FLTRES: i32 = 6;
    /// `NZCV` bits of `pstate` (the only ones a handler may change).
    const NZCV: u64 = 0xf000_0000;

    unsafe extern "C" {
        /// Calls `f(a0, a1, a2)` with `SP` switched to `sp`; returns normally.
        fn kh_call_on_stack(f: usize, a0: i32, a1: *mut u8, a2: *mut u64, sp: u64);
    }

    /// Everything the guest handler needs to know about one delivery.
    pub(super) struct Delivery {
        pub(super) idx: usize,
        pub(super) pid: u32,
        pub(super) uid: u32,
        /// Darwin `si_code`.
        pub(super) code: i32,
        /// Darwin `si_addr`.
        pub(super) addr: u64,
        /// Apply the handler mask by hand (deferred delivery).
        pub(super) emulate_mask: bool,
        /// Synchronous fault: unblock the signal, run on a fresh stack.
        pub(super) from_fault: bool,
        /// Kernel context of the interrupted code (null when deferred).
        pub(super) ctx: *mut libc::ucontext_t,
        /// Used when `ctx` is null: where the hypercall returns to.
        pub(super) pc: u64,
        pub(super) sp: u64,
    }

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
        let (pid, uid, code) = if info.is_null() {
            (0, 0, DARWIN_SI_USER)
        } else {
            // SAFETY: kernel-provided siginfo for the duration of the handler.
            unsafe {
                (
                    (*info).si_pid(),
                    (*info).si_uid(),
                    darwin_user_code((*info).si_code),
                )
            }
        };
        let pid = u32::try_from(pid).unwrap_or(0);

        if interrupted_guest_code(ctx) {
            call_guest(&Delivery {
                idx,
                pid,
                uid,
                code,
                addr: 0,
                emulate_mask: false,
                from_fault: false,
                ctx: ctx.cast(),
                pc: 0,
                sp: 0,
            });
        } else {
            if let Some(p) = PEND_PID.get(idx) {
                p.store(pid, Ordering::Relaxed);
            }
            if let Some(u) = PEND_UID.get(idx) {
                u.store(uid, Ordering::Relaxed);
            }
            if let Some(c) = PEND_CODE.get(idx) {
                c.store(u32::from_ne_bytes(code.to_ne_bytes()), Ordering::Relaxed);
            }
            if let Some(t) = PEND_TID.get(idx) {
                t.store(super::host_tid(), Ordering::Relaxed);
            }
            KH_SIG_PENDING.fetch_or(
                1_u32.checked_shl(dsig.unsigned_abs()).unwrap_or(0),
                Ordering::AcqRel,
            );
        }
    }

    /// Darwin `si_code` for a signal sent by a process (`kill`, `raise`, ...).
    fn darwin_user_code(host_code: i32) -> i32 {
        match host_code {
            -1 => 0x10002, // SI_QUEUE
            -2 => 0x10003, // SI_TIMER
            // `kill`, `raise` and `pthread_kill` all report 0 on Darwin.
            _ => DARWIN_SI_USER,
        }
    }

    /// Guest TLS block of the interrupted thread, when it was running guest code.
    fn guest_tls_addr() -> Option<usize> {
        let tp = crate::cpu::read_tpidr_el0();
        let addr = usize::try_from(tp).ok().filter(|a| *a != 0)?;
        // SAFETY: TPIDR points at the guest TLS block or the host TCB; both are
        // mapped and at least 8 bytes long. Same probe `kh_tls_enter_host` does.
        let magic = unsafe { core::ptr::with_exposed_provenance::<u64>(addr).read_volatile() };
        (magic == GUEST_TLS_MAGIC).then_some(addr)
    }

    /// True when the interrupted thread was running guest code on its own
    /// stack: guest TLS live and `SP` outside the host hypercall stack.
    fn interrupted_guest_code(ctx: *mut libc::c_void) -> bool {
        if ctx.is_null() {
            return false;
        }
        let Some(addr) = guest_tls_addr() else {
            return false;
        };
        // SAFETY: guest TLS layout is fixed (`thread::tls`).
        let alt_top = unsafe {
            core::ptr::with_exposed_provenance::<u64>(addr.saturating_add(GUEST_TLS_ALT_TOP_OFF))
                .read_volatile()
        };
        // SAFETY: kernel-provided ucontext.
        let sp = unsafe { (*ctx.cast::<libc::ucontext_t>()).uc_mcontext.sp };
        let low = alt_top.saturating_sub(crate::thread::HOST_ALT_STACK_BYTES);
        !(alt_top != 0 && sp > low && sp <= alt_top)
    }

    /// Whether the guest handler for `idx` was installed with `SA_RESTART`.
    pub(super) fn wants_restart(idx: usize) -> bool {
        FLAGS.get(idx).is_some_and(|f| {
            i32::from_ne_bytes(f.load(Ordering::Relaxed).to_ne_bytes()) & super::DARWIN_SA_RESTART
                != 0
        })
    }

    /// Tells the guest syscall stub whether to retry the interrupted call.
    pub(super) fn set_restart(on: bool) {
        if let Some(tls) = guest_tls_addr() {
            // SAFETY: slot inside the guest TLS block (`thread::tls`).
            unsafe {
                core::ptr::with_exposed_provenance_mut::<u32>(tls + GUEST_TLS_RESTART_OFF)
                    .write_volatile(u32::from(on));
            }
        }
    }

    /// `(base, size, flags)` of the thread's guest `sigaltstack`.
    fn altstack(tls: usize) -> (u64, u64, u32) {
        // SAFETY: slots inside the guest TLS block (`thread::tls`).
        unsafe {
            (
                core::ptr::with_exposed_provenance::<u64>(tls + GUEST_TLS_ALTSTACK_SP_OFF)
                    .read_volatile(),
                core::ptr::with_exposed_provenance::<u64>(tls + GUEST_TLS_ALTSTACK_SIZE_OFF)
                    .read_volatile(),
                core::ptr::with_exposed_provenance::<u32>(tls + GUEST_TLS_ALTSTACK_FLAGS_OFF)
                    .read_volatile(),
            )
        }
    }

    /// Offers a synchronous fault to a guest handler (see [`super::deliver_fault`]).
    pub(super) fn deliver_fault(
        host_sig: i32,
        info: *mut libc::siginfo_t,
        ctx: *mut libc::c_void,
    ) -> bool {
        if info.is_null() {
            return false;
        }
        if !interrupted_guest_code(ctx) {
            return defer_user_fault(host_sig, info);
        }
        // SAFETY: kernel-provided siginfo / ucontext for the running handler.
        let (hcode, haddr, pid, uid, pc) = unsafe {
            let uc = &*ctx.cast::<libc::ucontext_t>();
            let code = (*info).si_code;
            let user = code <= 0;
            (
                code,
                if user {
                    0
                } else {
                    u64::try_from((*info).si_addr().addr()).unwrap_or(0)
                },
                if user { (*info).si_pid() } else { 0 },
                if user { (*info).si_uid() } else { 0 },
                uc.uc_mcontext.pc,
            )
        };
        let Some((dsig, dcode)) = darwin_fault(host_sig, hcode) else {
            return false;
        };
        let Ok(idx) = usize::try_from(dsig) else {
            return false;
        };
        if HANDLER
            .get(idx)
            .is_none_or(|h| h.load(Ordering::Acquire) <= 1)
        {
            return false;
        }
        let addr = if dsig == 4 { pc } else { haddr };
        call_guest(&Delivery {
            idx,
            pid: u32::try_from(pid).unwrap_or(0),
            uid,
            code: dcode,
            addr,
            emulate_mask: false,
            from_fault: true,
            ctx: ctx.cast(),
            pc: 0,
            sp: 0,
        });
        true
    }

    /// A fault signal sent by `kill` / `raise` while host code was running:
    /// remember it for the hypercall exit path, like any other signal.
    fn defer_user_fault(host_sig: i32, info: *mut libc::siginfo_t) -> bool {
        // SAFETY: kernel-provided siginfo for the running handler.
        let (code, pid, uid) = unsafe { ((*info).si_code, (*info).si_pid(), (*info).si_uid()) };
        if code > 0 {
            return false; // a genuine fault inside host code
        }
        let Some((dsig, dcode)) = darwin_fault(host_sig, code) else {
            return false;
        };
        let Ok(idx) = usize::try_from(dsig) else {
            return false;
        };
        if HANDLER
            .get(idx)
            .is_none_or(|h| h.load(Ordering::Acquire) <= 1)
        {
            return false;
        }
        if let Some(p) = PEND_PID.get(idx) {
            p.store(u32::try_from(pid).unwrap_or(0), Ordering::Relaxed);
        }
        if let Some(u) = PEND_UID.get(idx) {
            u.store(uid, Ordering::Relaxed);
        }
        if let Some(c) = PEND_CODE.get(idx) {
            c.store(u32::from_ne_bytes(dcode.to_ne_bytes()), Ordering::Relaxed);
        }
        if let Some(t) = PEND_TID.get(idx) {
            t.store(super::host_tid(), Ordering::Relaxed);
        }
        KH_SIG_PENDING.fetch_or(
            1_u32.checked_shl(dsig.unsigned_abs()).unwrap_or(0),
            Ordering::AcqRel,
        );
        true
    }

    /// Darwin `(signal, si_code)` for a Linux fault: protection faults are
    /// `SIGBUS` on Darwin, unmapped accesses `SIGSEGV` with `SEGV_ACCERR`.
    fn darwin_fault(host_sig: i32, code: i32) -> Option<(i32, i32)> {
        let user = code <= 0;
        Some(match host_sig {
            libc::SIGSEGV if !user && code == SEGV_ACCERR => (10, 1),
            libc::SIGSEGV => (11, 2),
            libc::SIGBUS => (10, 1),
            libc::SIGILL => (4, 2),
            libc::SIGFPE => (
                8,
                match code {
                    FPE_INTDIV => 7,
                    FPE_INTOVF => 8,
                    FPE_FLTDIV => 1,
                    FPE_FLTOVF => 2,
                    FPE_FLTUND => 3,
                    FPE_FLTRES => 4,
                    _ => 5,
                },
            ),
            _ => return None,
        })
    }

    /// Runs the guest handler for one delivery.
    pub(super) fn call_guest(d: &Delivery) {
        let idx = d.idx;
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
        put(&mut info, 8, &d.code.to_le_bytes());
        put(&mut info, 12, &d.pid.to_le_bytes());
        put(&mut info, 16, &d.uid.to_le_bytes());
        put(&mut info, 24, &d.addr.to_le_bytes());

        let tls = guest_tls_addr();
        let alt = tls.map_or((0, 0, SS_DISABLE), altstack);
        let cur_sp = if d.ctx.is_null() {
            d.sp
        } else {
            // SAFETY: kernel-provided ucontext.
            unsafe { (*d.ctx).uc_mcontext.sp }
        };
        let alt_on = alt.2 & SS_DISABLE == 0 && alt.1 > 0;
        let on_alt = alt_on && cur_sp > alt.0 && cur_sp <= alt.0.saturating_add(alt.1);

        let mut uctx = [0_u64; DARWIN_UCONTEXT_WORDS];
        fill_uctx(&mut uctx, d, alt, on_alt);

        // Where the handler runs: the alternate stack for `SA_ONSTACK`, a fresh
        // frame below the interrupted `SP` for faults (the host fault handler
        // runs on its own small stack), else right here.
        let new_sp = if flags & DARWIN_SA_ONSTACK != 0 && alt_on {
            Some(if on_alt {
                cur_sp.saturating_sub(RED_ZONE)
            } else {
                alt.0.saturating_add(alt.1)
            })
        } else if d.from_fault {
            Some(cur_sp.saturating_sub(RED_ZONE))
        } else {
            None
        }
        .map(|sp| sp & !15);

        let mut saved = None;
        if d.emulate_mask || d.from_fault {
            let mut block = host_sigset(m.load(Ordering::Relaxed));
            if flags & DARWIN_SA_NODEFER == 0
                && !d.from_fault
                && let Some(host) = darwin_sig_to_host(signo)
            {
                // SAFETY: valid sigset.
                unsafe { libc::sigaddset(std::ptr::addr_of_mut!(block), host) };
            }
            saved = raw_sigprocmask(libc::SIG_BLOCK, &block);
        }
        if d.from_fault {
            // A guest `siglongjmp` out of the handler must not leave the fault
            // signal blocked on the host (the kernel blocked it on entry).
            let mut own = host_sigset(0);
            if let Some(host) = darwin_sig_to_host(signo) {
                // SAFETY: valid sigset.
                unsafe { libc::sigaddset(std::ptr::addr_of_mut!(own), host) };
            }
            let _ = raw_sigprocmask(libc::SIG_UNBLOCK, &own);
        }
        if flags & DARWIN_SA_RESETHAND != 0 {
            // Reset at delivery: the handler may never return (`siglongjmp`).
            h.store(0, Ordering::Release);
        }

        if let Some(sp) = new_sp {
            // SAFETY: the guest registered this address as a handler; `sp` is
            // the guest's own stack or alternate stack.
            unsafe { kh_call_on_stack(handler, signo, info.as_mut_ptr(), uctx.as_mut_ptr(), sp) };
        } else {
            // SAFETY: the guest registered this address as a handler; the Darwin
            // and AAPCS64 argument registers agree for three scalar arguments.
            let f: extern "C" fn(i32, *mut u8, *mut u64) = unsafe { core::mem::transmute(handler) };
            f(signo, info.as_mut_ptr(), uctx.as_mut_ptr());
        }

        if !d.ctx.is_null() {
            apply_uctx(&uctx, d.ctx);
        }
        if d.emulate_mask
            && let Some(old) = saved
        {
            let _ = raw_sigprocmask(libc::SIG_SETMASK, &old);
        }
    }

    /// Builds the Darwin `ucontext_t` for the handler.
    fn fill_uctx(
        uctx: &mut [u64; DARWIN_UCONTEXT_WORDS],
        d: &Delivery,
        alt: (u64, u64, u32),
        on_alt: bool,
    ) {
        uctx[0] = u64::from(on_alt); // uc_onstack, uc_sigmask
        uctx[1] = alt.0; // uc_stack.ss_sp
        uctx[2] = alt.1; // uc_stack.ss_size
        uctx[3] = u64::from(if on_alt { 1 } else { alt.2 }); // uc_stack.ss_flags
        uctx[5] = MCONTEXT_BYTES;
        uctx[6] = crate::host::ptr_addr_u64(uctx_ptr_plus(uctx, 56));
        if d.ctx.is_null() {
            uctx[W_PC] = d.pc;
            uctx[W_LR] = d.pc;
            uctx[W_SP] = d.sp;
            return;
        }
        // SAFETY: kernel-provided ucontext.
        let m = unsafe { &(*d.ctx).uc_mcontext };
        for (i, r) in m.regs.iter().take(29).enumerate() {
            uctx[W_X0 + i] = *r;
        }
        uctx[W_FP] = m.regs[29];
        uctx[W_LR] = m.regs[30];
        uctx[W_SP] = m.sp;
        uctx[W_PC] = m.pc;
        uctx[W_CPSR] = m.pstate;
        if d.from_fault {
            uctx[W_FAR] = d.addr;
        }
    }

    /// Copies registers a handler edited back into the kernel context.
    fn apply_uctx(uctx: &[u64; DARWIN_UCONTEXT_WORDS], ctx: *mut libc::ucontext_t) {
        // SAFETY: kernel-provided ucontext, writable until the handler returns.
        let m = unsafe { &mut (*ctx).uc_mcontext };
        m.regs[..29].copy_from_slice(&uctx[W_X0..W_X0 + 29]);
        m.regs[29] = uctx[W_FP];
        m.regs[30] = uctx[W_LR];
        m.sp = uctx[W_SP];
        m.pc = uctx[W_PC];
        m.pstate = (m.pstate & !NZCV) | (uctx[W_CPSR] & NZCV);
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
    pub(super) fn raw_sigprocmask(
        how: libc::c_int,
        set: &libc::sigset_t,
    ) -> Option<libc::sigset_t> {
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
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use imp::host_handler;

/// Calling host thread id (raw syscall: usable inside a signal handler).
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn host_tid() -> u32 {
    // SAFETY: `gettid` takes no arguments and touches no memory.
    u32::try_from(unsafe { libc::syscall(libc::SYS_gettid) }).unwrap_or(0)
}

/// Runs every pending guest handler. Called from the hypercall exit path on the
/// guest stack with guest TLS live (never from host code). `lr` / `sp` are the
/// guest's return address and stack pointer at the hypercall site.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[unsafe(no_mangle)]
pub extern "C" fn kh_sig_deliver(lr: u64, sp: u64, ret: u64, err: u64) {
    let mut pending = KH_SIG_PENDING.swap(0, Ordering::AcqRel);
    // A signal raised on another thread (`pthread_kill`) waits for that thread.
    let me = host_tid();
    let mut foreign = 0_u32;
    for idx in 1..NSIG {
        let bit = u32::try_from(idx)
            .ok()
            .and_then(|i| 1_u32.checked_shl(i))
            .unwrap_or(0);
        let tid = PEND_TID.get(idx).map_or(0, |t| t.load(Ordering::Relaxed));
        if pending & bit != 0 && tid != 0 && tid != me {
            foreign |= bit;
        }
    }
    if foreign != 0 {
        pending &= !foreign;
        KH_SIG_PENDING.fetch_or(foreign, Ordering::AcqRel);
    }
    // The hypercall that is returning was interrupted (`EINTR`)?
    let interrupted = err != 0 && ret == 4;
    let mut restart = interrupted;
    for idx in 1..NSIG {
        let Some(bit) = u32::try_from(idx).ok().and_then(|i| 1_u32.checked_shl(i)) else {
            continue;
        };
        if pending & bit == 0 {
            continue;
        }
        if !imp::wants_restart(idx) {
            restart = false;
        }
        imp::call_guest(&imp::Delivery {
            idx,
            pid: PEND_PID.get(idx).map_or(0, |a| a.load(Ordering::Relaxed)),
            uid: PEND_UID.get(idx).map_or(0, |a| a.load(Ordering::Relaxed)),
            code: PEND_CODE.get(idx).map_or(0, |a| {
                i32::from_ne_bytes(a.load(Ordering::Relaxed).to_ne_bytes())
            }),
            addr: 0,
            emulate_mask: true,
            from_fault: false,
            ctx: std::ptr::null_mut(),
            pc: lr,
            sp,
        });
    }
    if interrupted {
        imp::set_restart(restart);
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
    ldp x2, x3, [sp, #16]
    mov x0, x30
    add x1, sp, #32
    bl kh_sig_deliver
    ldp x0, x1, [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #32
    ret
    .size kh_sig_check_ret, .-kh_sig_check_ret

    // kh_call_on_stack(f, a0, a1, a2, sp): call f(a0, a1, a2) on stack `sp`.
    .global kh_call_on_stack
    .type kh_call_on_stack, %function
kh_call_on_stack:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov sp, x4
    blr x9
    mov sp, x29
    ldp x29, x30, [sp], #16
    ret
    .size kh_call_on_stack, .-kh_call_on_stack
    "#
);
