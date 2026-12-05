//! Soft `sigprocmask` / `sigaction` — track guest state without disturbing host traps.

use crate::mem::registry_check_range;
use crate::process::{self, SoftSigAct};

use super::common::{
    EFAULT, EINVAL, EPERM, SyscallArgs, SyscallResult, guest_read_i32, guest_read_u32,
    guest_read_u64, guest_write, guest_write_u32, reg_as_i32,
};

/// Darwin `how` for `sigprocmask`.
const SIG_BLOCK: i32 = 1;
const SIG_UNBLOCK: i32 = 2;
const SIG_SETMASK: i32 = 3;

/// Darwin user-visible signal numbers we care about.
const SIGTRAP: i32 = 5;

/// Darwin `sigset_t` is 4 bytes (`__uint32_t`) in the classic ABI used by
/// `sigprocmask` on arm64 userland.
const SIGSET_SIZE: usize = 4;

/// Minimal Darwin `struct sigaction` we accept:
/// handler(8) + mask(4) + flags(4) = 16 bytes.
const SIGACTION_SIZE: usize = 16;

/// `sigprocmask(how, set, oset)`.
pub(crate) fn handle_sigprocmask(args: SyscallArgs) -> SyscallResult {
    let name = "sigprocmask";
    let how = reg_as_i32(args.x0);
    let set = args.x1;
    let oset = args.x2;

    if set != 0 && !registry_check_range(set, SIGSET_SIZE, false) {
        return SyscallResult::err(name, EFAULT);
    }
    if oset != 0 && !registry_check_range(oset, SIGSET_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }

    let new_bits = if set != 0 {
        Some(guest_read_u32(set))
    } else {
        None
    };

    let result = process::with_mut(|p| {
        let old = super::signum::current_mask_darwin(p.sig_mask());
        if let Some(bits) = new_bits {
            let updated = match how {
                SIG_BLOCK => old | bits,
                SIG_UNBLOCK => old & !bits,
                SIG_SETMASK => bits,
                _ => return Err(EINVAL),
            };
            p.set_sig_mask(updated);
            // Never touch host SIGTRAP — translator relies on it.
            let _ = SIGTRAP;
        }
        Ok(old)
    });

    // Apply to the calling host thread too, so blocking is real (pending
    // signals, inheritance across `posix_spawn`). Fault signals stay unblocked.
    if let (Ok(_), Some(bits)) = (&result, new_bits) {
        let how_host = match how {
            SIG_BLOCK => libc::SIG_BLOCK,
            SIG_UNBLOCK => libc::SIG_UNBLOCK,
            _ => libc::SIG_SETMASK,
        };
        if let Err(e) =
            crate::host::thread_sigmask(how_host, &super::signum::host_signals(bits, true))
        {
            tracing::debug!(errno = e, "host sigprocmask failed");
        }
    }

    match result {
        Ok(old) => {
            if oset != 0 {
                guest_write_u32(oset, old);
            }
            SyscallResult::ok(name, 0)
        }
        Err(errno) => SyscallResult::err(name, errno),
    }
}

/// `sigaction(sig, act, oact)`.
pub(crate) fn handle_sigaction(args: SyscallArgs) -> SyscallResult {
    let name = "sigaction";
    let sig = reg_as_i32(args.x0);
    if sig <= 0 || sig >= 32 {
        return SyscallResult::err(name, EINVAL);
    }
    // These two cannot be caught, ignored or even queried.
    if sig == 9 || sig == 17 {
        return SyscallResult::err(name, EINVAL);
    }
    // Protect the translator trap signal: refuse to install a guest handler.
    if sig == SIGTRAP && args.x1 != 0 {
        return SyscallResult::err(name, EPERM);
    }

    let act = args.x1;
    let oact = args.x2;

    if act != 0 && !registry_check_range(act, SIGACTION_SIZE, false) {
        return SyscallResult::err(name, EFAULT);
    }
    if oact != 0 && !registry_check_range(oact, SIGACTION_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }

    let idx = usize::try_from(sig).unwrap_or(0);
    let new_act = if act != 0 {
        Some(read_sigaction(act))
    } else {
        None
    };

    let old = process::with_mut(|p| {
        let mut prev = p.sigaction(idx).unwrap_or_else(SoftSigAct::zero);
        // `SA_RESETHAND` reset the handler at delivery time, outside this table.
        if prev.handler > DARWIN_SIG_IGN && !crate::cpu::guest_signals::is_active(sig) {
            prev = SoftSigAct::zero();
            let _ = p.set_sigaction(idx, prev);
        }
        if let Some(a) = new_act {
            let _ = p.set_sigaction(idx, a);
        }
        prev
    });

    if let Some(a) = new_act {
        apply_host_disposition(sig, a.handler);
        if a.handler > DARWIN_SIG_IGN
            && let Err(e) = install_guest_handler(sig, a)
        {
            // Roll back so `sigaction(oact)` does not report a handler we never installed.
            process::with_mut(|p| {
                let _ = p.set_sigaction(idx, old);
            });
            return SyscallResult::err(name, crate::errno::host_to_darwin(e));
        }
    }
    if oact != 0 {
        // Darwin never reports `SA_RESETHAND`, and `SA_NOCLDSTOP` / `SA_NOCLDWAIT`
        // only exist for `SIGCHLD`.
        let mut shown = old;
        shown.flags &= !DARWIN_SA_RESETHAND_BIT;
        if sig != 20 {
            shown.flags &= !(DARWIN_SA_NOCLDSTOP | DARWIN_SA_NOCLDWAIT);
        }
        write_sigaction(oact, shown);
    }
    SyscallResult::ok(name, 0)
}

const DARWIN_SA_RESETHAND_BIT: i32 = 0x4;
const DARWIN_SA_NOCLDSTOP: i32 = 0x8;
const DARWIN_SA_NOCLDWAIT: i32 = 0x20;

/// Darwin `SIG_DFL` / `SIG_IGN` handler values.
const DARWIN_SIG_DFL: u64 = 0;
const DARWIN_SIG_IGN: u64 = 1;

/// Mirrors `SIG_IGN` / `SIG_DFL` onto the host so ignoring is real (it is also
/// inherited across `exec`/spawn). Guest handlers are installed separately
/// (`install_guest_handler`). Fault signals are never touched.
fn apply_host_disposition(darwin_sig: i32, handler: u64) {
    let Some(host) = super::signum::darwin_sig_to_host(darwin_sig) else {
        return;
    };
    if super::signum::is_fault_signal(host) {
        // The host disposition stays ours; only forget the guest handler.
        if handler <= DARWIN_SIG_IGN {
            crate::cpu::guest_signals::clear(darwin_sig);
        }
        return;
    }
    if host == libc::SIGKILL || host == libc::SIGSTOP {
        return;
    }
    match handler {
        DARWIN_SIG_IGN => {
            crate::cpu::guest_signals::clear(darwin_sig);
            crate::host::set_signal_ignored(host, true);
        }
        DARWIN_SIG_DFL => {
            crate::cpu::guest_signals::clear(darwin_sig);
            crate::host::set_signal_ignored(host, false);
        }
        _ => {}
    }
}

/// Installs the host side of a guest handler. Fault signals keep the
/// translator's own host handler, which hands guest faults to the guest
/// handler first; `SIGKILL` / `SIGSTOP` cannot be caught.
fn install_guest_handler(darwin_sig: i32, act: SoftSigAct) -> Result<(), i32> {
    let host = super::signum::darwin_sig_to_host(darwin_sig).ok_or(libc::EINVAL)?;
    if host == libc::SIGKILL || host == libc::SIGSTOP {
        return Err(libc::EINVAL);
    }
    crate::cpu::guest_signals::install(darwin_sig, host, act.handler, act.mask, act.flags)
}

fn read_sigaction(addr: u64) -> SoftSigAct {
    let raw = guest_read_u64(addr);
    // arm64e guests store the handler signed; real handlers sit above SIG_IGN.
    let handler = if raw > DARWIN_SIG_IGN && raw != u64::MAX {
        crate::host::strip_ptrauth_ia(raw)
    } else {
        raw
    };
    SoftSigAct {
        handler,
        mask: guest_read_u32(addr.wrapping_add(8)),
        flags: guest_read_i32(addr.wrapping_add(12)),
    }
}

fn write_sigaction(addr: u64, act: SoftSigAct) {
    let mut raw = [0_u8; SIGACTION_SIZE];
    if let Some(slot) = raw.get_mut(..8) {
        slot.copy_from_slice(&act.handler.to_le_bytes());
    }
    if let Some(slot) = raw.get_mut(8..12) {
        slot.copy_from_slice(&act.mask.to_le_bytes());
    }
    if let Some(slot) = raw.get_mut(12..16) {
        slot.copy_from_slice(&act.flags.to_le_bytes());
    }
    guest_write(addr, &raw);
}

/// `sigpending(set)`: signals raised while blocked, as a Darwin mask.
pub(crate) fn handle_sigpending(args: SyscallArgs) -> SyscallResult {
    let name = "sigpending";
    let set = args.x0;
    if set == 0 || !registry_check_range(set, SIGSET_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let bits = crate::host::pending_signals()
        .unwrap_or_default()
        .into_iter()
        .filter_map(super::signum::host_sig_to_darwin)
        .filter_map(|d| 1_u32.checked_shl(u32::try_from(d.saturating_sub(1)).unwrap_or(32)))
        .fold(0_u32, |a, b| a | b);
    guest_write_u32(set, bits);
    SyscallResult::ok(name, 0)
}

/// `sigsuspend(mask)`: the mask arrives by value; always ends `-1` / `EINTR`.
pub(crate) fn handle_sigsuspend(args: SyscallArgs) -> SyscallResult {
    let name = "sigsuspend";
    let bits = u32::try_from(args.x0 & 0xffff_ffff).unwrap_or(0);
    let errno = crate::host::sigsuspend(&super::signum::host_signals(bits, true));
    SyscallResult::err(name, crate::errno::host_to_darwin(errno))
}

/// `__sigwait(set, sig*)`: waits for one of the signals; `0` or an errno.
pub(crate) fn handle_sigwait(args: SyscallArgs) -> SyscallResult {
    let name = "__sigwait";
    let (set, out) = (args.x0, args.x1);
    if set == 0 || !registry_check_range(set, SIGSET_SIZE, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let bits = guest_read_u32(set);
    match crate::host::sigwait(&super::signum::host_signals(bits, false)) {
        Ok(host) => {
            if out != 0 && registry_check_range(out, 4, true) {
                let d = super::signum::host_sig_to_darwin(host).unwrap_or(0);
                guest_write_u32(out, u32::try_from(d).unwrap_or(0));
            }
            SyscallResult::ok(name, 0)
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// `__pthread_kill(pthread, sig)`: `pthread` is the guest `pthread_t`, or 0
/// for the main thread. `ESRCH` for a thread that is gone.
pub(crate) fn handle_pthread_kill(args: SyscallArgs) -> SyscallResult {
    let name = "__pthread_kill";
    let sig = reg_as_i32(args.x1);
    if !(0..32).contains(&sig) {
        return SyscallResult::err(name, EINVAL);
    }
    let tid = if args.x0 == 0 {
        // The main thread's id is the process id.
        i32::try_from(std::process::id()).unwrap_or(0)
    } else if let Some(t) = crate::cpu::host_slot::tid_of_guest_pthread(args.x0) {
        t
    } else {
        return SyscallResult::err(name, 3); // ESRCH
    };
    let host = if sig == 0 {
        0
    } else if let Some(h) = super::signum::darwin_sig_to_host(sig) {
        h
    } else {
        return SyscallResult::ok(name, 0);
    };
    if host == libc::SIGTRAP {
        return SyscallResult::ok(name, 0);
    }
    match crate::host::tgkill(tid, host) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}
