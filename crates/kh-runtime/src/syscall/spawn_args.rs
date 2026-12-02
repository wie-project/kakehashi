//! `posix_spawn` file actions and attributes from guest `libSystem`.
//!
//! Guest layout (private contract with `kh-libsystem`'s `SpawnActions`,
//! `SpawnAction` and `SpawnAttr`, all little-endian):
//!
//! ```text
//! SpawnActions { len: u64, cap: u64, entries: u64 }            // 24 bytes
//! SpawnAction  { kind: u32, fd: i32, arg: i32, mode: u32, path: u64 } // 24 bytes
//! SpawnAttr    { flags: i32, pgroup: i32, sigmask: u32, sigdefault: u32 } // 16 bytes
//! ```
//!
//! Flag values come from the public `sys/spawn.h` constants; signal numbers are
//! Darwin's, translated to host numbers by name.
//!
//! Limits (reported as `EINVAL`, never ignored): file-action targets other than
//! stdio `0..=2` (a nested `kh` child only shares the stdio numbering with its
//! parent), and spawn flags with no host equivalent.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

use crate::bottle;
use crate::host::SpawnPlan;
use crate::mem::registry_check_range;
use crate::process;

use super::common::{
    EBADF, EFAULT, EINVAL, ENOENT, guest_read_i32, guest_read_u32, guest_read_u64,
};
use super::fd::darwin_to_host_open_flags;
use super::signum::darwin_sig_to_host;

const DARWIN_SPAWN_RESETIDS: i32 = 0x0001;
const DARWIN_SPAWN_SETPGROUP: i32 = 0x0002;
const DARWIN_SPAWN_SETSIGDEF: i32 = 0x0004;
const DARWIN_SPAWN_SETSIGMASK: i32 = 0x0008;
const DARWIN_SPAWN_SETSID: i32 = 0x0400;

const ACT_CLOSE: u32 = 1;
const ACT_DUP2: u32 = 2;
const ACT_OPEN: u32 = 3;

/// Upper bound on queued actions (guards a corrupt guest header).
const MAX_ACTIONS: u64 = 4096;
const ACTION_SIZE: u64 = 24;
const ATTR_SIZE: usize = 16;
const HEADER_SIZE: usize = 24;

/// One decoded file action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    Close {
        fd: i32,
    },
    Dup2 {
        src: i32,
        dst: i32,
    },
    Open {
        fd: i32,
        path: String,
        oflag: i32,
        mode: u32,
    },
}

/// Decoded `posix_spawnattr_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Attr {
    pub flags: i32,
    pub pgroup: i32,
    pub sigmask: u32,
    pub sigdefault: u32,
}

/// Host signals named by a Darwin 32-bit `sigset_t` (bit `n-1` = signal `n`).
///
/// With `for_mask`, the synchronous fault signals the nested translator relies
/// on (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`) are never blocked.
pub(crate) fn host_signals(bits: u32, for_mask: bool) -> Vec<i32> {
    let mut out = Vec::new();
    for bit in 0..31_u32 {
        if bits.checked_shr(bit).unwrap_or(0) & 1 == 0 {
            continue;
        }
        let Ok(n) = i32::try_from(bit.saturating_add(1)) else {
            continue;
        };
        let Some(host) = darwin_sig_to_host(n) else {
            continue;
        };
        if for_mask
            && matches!(
                host,
                libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE | libc::SIGTRAP
            )
        {
            continue;
        }
        out.push(host);
    }
    out
}

/// Darwin `POSIX_SPAWN_*` flags → host flags, or `Err(EINVAL)` if a set bit has
/// no host equivalent (`SETEXEC`, `START_SUSPENDED`, `SETSCHED*`, `CLOEXEC_DEFAULT`).
pub(crate) fn host_spawn_flags(darwin: i32) -> Result<i16, i64> {
    let mut rest = darwin;
    let mut host: i32 = 0;
    let table: [(i32, Option<i32>); 5] = [
        (DARWIN_SPAWN_RESETIDS, Some(libc::POSIX_SPAWN_RESETIDS)),
        (DARWIN_SPAWN_SETPGROUP, Some(libc::POSIX_SPAWN_SETPGROUP)),
        (DARWIN_SPAWN_SETSIGDEF, Some(libc::POSIX_SPAWN_SETSIGDEF)),
        (DARWIN_SPAWN_SETSIGMASK, Some(libc::POSIX_SPAWN_SETSIGMASK)),
        (DARWIN_SPAWN_SETSID, host_setsid_flag()),
    ];
    for (bit, mapped) in table {
        if rest & bit != 0 {
            host |= mapped.ok_or(EINVAL)?;
            rest &= !bit;
        }
    }
    if rest != 0 {
        return Err(EINVAL);
    }
    i16::try_from(host).map_err(|_| EINVAL)
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_wraps)] // same signature as the non-Linux stub
fn host_setsid_flag() -> Option<i32> {
    Some(libc::POSIX_SPAWN_SETSID.into())
}

#[cfg(not(target_os = "linux"))]
fn host_setsid_flag() -> Option<i32> {
    None
}

/// A decoded 24-byte action record: `(kind, fd, arg, mode, path_ptr)`.
type RawAction = (u32, i32, i32, u32, u64);

/// Decodes one action record; `None` for a short buffer or unknown `kind`.
pub(crate) fn decode_action(raw: &[u8]) -> Option<RawAction> {
    let word = |at: usize| -> Option<[u8; 4]> { raw.get(at..at.checked_add(4)?)?.try_into().ok() };
    let kind = u32::from_le_bytes(word(0)?);
    let fd = i32::from_le_bytes(word(4)?);
    let arg = i32::from_le_bytes(word(8)?);
    let mode = u32::from_le_bytes(word(12)?);
    let path = u64::from_le_bytes(raw.get(16..24)?.try_into().ok()?);
    matches!(kind, ACT_CLOSE | ACT_DUP2 | ACT_OPEN).then_some((kind, fd, arg, mode, path))
}

/// Reads the guest action list. `ptr == 0` → no actions.
pub(crate) fn read_actions(ptr: u64) -> Result<Vec<Action>, i64> {
    if ptr == 0 {
        return Ok(Vec::new());
    }
    if !registry_check_range(ptr, HEADER_SIZE, false) {
        return Err(EFAULT);
    }
    let len = guest_read_u64(ptr);
    let entries = guest_read_u64(ptr.wrapping_add(16));
    if len > MAX_ACTIONS {
        return Err(EINVAL);
    }
    let mut out = Vec::new();
    for i in 0..len {
        let at = entries.wrapping_add(i.wrapping_mul(ACTION_SIZE));
        if !registry_check_range(at, 24, false) {
            return Err(EFAULT);
        }
        let mut raw = [0_u8; 24];
        raw[..4].copy_from_slice(&guest_read_u32(at).to_le_bytes());
        raw[4..8].copy_from_slice(&guest_read_i32(at.wrapping_add(4)).to_le_bytes());
        raw[8..12].copy_from_slice(&guest_read_i32(at.wrapping_add(8)).to_le_bytes());
        raw[12..16].copy_from_slice(&guest_read_u32(at.wrapping_add(12)).to_le_bytes());
        raw[16..24].copy_from_slice(&guest_read_u64(at.wrapping_add(16)).to_le_bytes());
        let (kind, fd, arg, mode, path) = decode_action(&raw).ok_or(EINVAL)?;
        out.push(match kind {
            ACT_CLOSE => Action::Close { fd },
            ACT_DUP2 => Action::Dup2 { src: fd, dst: arg },
            _ => Action::Open {
                fd,
                path: bottle::read_c_string(path, 4096).ok_or(EFAULT)?,
                oflag: arg,
                mode,
            },
        });
    }
    Ok(out)
}

/// Reads the guest attribute block. `ptr == 0` → `None`.
pub(crate) fn read_attr(ptr: u64) -> Result<Option<Attr>, i64> {
    if ptr == 0 {
        return Ok(None);
    }
    if !registry_check_range(ptr, ATTR_SIZE, false) {
        return Err(EFAULT);
    }
    Ok(Some(Attr {
        flags: guest_read_i32(ptr),
        pgroup: guest_read_i32(ptr.wrapping_add(4)),
        sigmask: guest_read_u32(ptr.wrapping_add(8)),
        sigdefault: guest_read_u32(ptr.wrapping_add(12)),
    }))
}

/// Source fd as the host sees it: stdio is identity, other guest fds go through
/// the table.
fn host_fd(guest: i32) -> Result<i32, i64> {
    process::fd_get(guest).ok_or(EBADF)
}

fn stdio_target(fd: i32) -> Result<i32, i64> {
    if (0..=2).contains(&fd) {
        Ok(fd)
    } else {
        Err(EINVAL)
    }
}

/// Host plan plus the stdio descriptors the child must see as closed.
pub(crate) struct SpawnSetup {
    pub plan: Option<SpawnPlan>,
    /// Final set of closed stdio fds (applied by the nested `kh` via env).
    pub closed_stdio: Vec<i32>,
}

/// Closing the host stdio of a nested `kh` would let the translator itself
/// reuse fd 0..=2 for its own files. Stdio closes are therefore not applied on
/// the host; the child is told which ones the guest must treat as closed.
fn note_stdio(closed: &mut Vec<i32>, fd: i32, is_closed: bool) {
    closed.retain(|&c| c != fd);
    if is_closed {
        closed.push(fd);
    }
}

/// Builds the host plan; `plan` is `None` when there is nothing to apply.
pub(crate) fn build_plan(actions: &[Action], attr: Option<&Attr>) -> Result<SpawnSetup, i64> {
    let mut closed_stdio: Vec<i32> = Vec::new();
    if actions.is_empty() && attr.is_none() {
        return Ok(SpawnSetup {
            plan: None,
            closed_stdio,
        });
    }
    let host_err = crate::errno::host_to_darwin;
    let mut plan = SpawnPlan::new().map_err(host_err)?;
    for a in actions {
        match a {
            Action::Close { fd } => {
                if (0..=2).contains(fd) {
                    note_stdio(&mut closed_stdio, *fd, true);
                } else if let Some(h) = process::fd_get(*fd) {
                    // Unknown fds have nothing to close in the child.
                    plan.add_close(h).map_err(host_err)?;
                }
            }
            Action::Dup2 { src, dst } => {
                let target = stdio_target(*dst)?;
                plan.add_dup2(host_fd(*src)?, target).map_err(host_err)?;
                note_stdio(&mut closed_stdio, target, false);
            }
            Action::Open {
                fd,
                path,
                oflag,
                mode,
            } => {
                let target = stdio_target(*fd)?;
                let host_path = bottle::translate_path(path).map_err(|_| ENOENT)?;
                let c_path = CString::new(host_path.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
                let flags = darwin_to_host_open_flags(u64::from(oflag.cast_unsigned()));
                plan.add_open(target, &c_path, flags, *mode)
                    .map_err(host_err)?;
                note_stdio(&mut closed_stdio, target, false);
            }
        }
    }
    if let Some(at) = attr {
        let flags = host_spawn_flags(at.flags)?;
        let mask = if at.flags & DARWIN_SPAWN_SETSIGMASK != 0 {
            host_signals(at.sigmask, true)
        } else {
            Vec::new()
        };
        let def = if at.flags & DARWIN_SPAWN_SETSIGDEF != 0 {
            host_signals(at.sigdefault, false)
        } else {
            Vec::new()
        };
        plan.set_attr(flags, at.pgroup, &mask, &def)
            .map_err(host_err)?;
    }
    Ok(SpawnSetup {
        plan: Some(plan),
        closed_stdio,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sigset_bits_become_host_signals() {
        // Darwin bit (n - 1): SIGUSR1 = 30, SIGINT = 2, SIGEMT = 7 (dropped).
        let bits = (1_u32 << 29) | (1 << 1) | (1 << 6);
        let mut got = host_signals(bits, false);
        got.sort_unstable();
        let mut want = vec![libc::SIGUSR1, libc::SIGINT];
        want.sort_unstable();
        assert_eq!(got, want);
    }

    #[test]
    fn mask_never_blocks_fault_signals() {
        // SEGV(11), BUS(10), ILL(4), FPE(8), TRAP(5), USR1(30).
        let bits = (1_u32 << 10) | (1 << 9) | (1 << 3) | (1 << 7) | (1 << 4) | (1 << 29);
        assert_eq!(host_signals(bits, true), vec![libc::SIGUSR1]);
        assert_eq!(host_signals(bits, false).len(), 6);
    }

    #[test]
    fn flags_map_and_unsupported_flags_fail() {
        let want =
            i16::try_from(libc::POSIX_SPAWN_SETPGROUP | libc::POSIX_SPAWN_SETSIGDEF).unwrap();
        assert_eq!(host_spawn_flags(0x2 | 0x4), Ok(want));
        assert_eq!(host_spawn_flags(0), Ok(0));
        assert_eq!(host_spawn_flags(0x40), Err(EINVAL)); // SETEXEC
        assert_eq!(host_spawn_flags(0x80), Err(EINVAL)); // START_SUSPENDED
        assert_eq!(host_spawn_flags(0x4000), Err(EINVAL)); // CLOEXEC_DEFAULT
    }

    #[test]
    fn action_record_decodes() {
        let mut raw = [0_u8; 24];
        raw[..4].copy_from_slice(&2_u32.to_le_bytes());
        raw[4..8].copy_from_slice(&7_i32.to_le_bytes());
        raw[8..12].copy_from_slice(&1_i32.to_le_bytes());
        assert_eq!(decode_action(&raw), Some((2, 7, 1, 0, 0)));
        raw[..4].copy_from_slice(&9_u32.to_le_bytes());
        assert_eq!(decode_action(&raw), None);
        assert_eq!(decode_action(&raw[..10]), None);
    }

    #[test]
    fn non_stdio_targets_are_rejected() {
        assert_eq!(stdio_target(1), Ok(1));
        assert_eq!(stdio_target(3), Err(EINVAL));
        let acts = [Action::Dup2 { src: 1, dst: 5 }];
        assert_eq!(build_plan(&acts, None).err(), Some(EINVAL));
        let acts = [Action::Dup2 { src: 1, dst: 5 }];
        assert!(build_plan(&acts, None).is_err());
    }

    #[test]
    fn stdio_close_is_tracked_not_applied_and_reopened_by_dup2() {
        let setup = build_plan(&[Action::Close { fd: 0 }, Action::Close { fd: 2 }], None).unwrap();
        let mut closed = setup.closed_stdio;
        closed.sort_unstable();
        assert_eq!(closed, vec![0, 2]);
        // close(1) then dup2(2 -> 1): slot 1 is open again; 2 was never closed.
        let setup = build_plan(
            &[Action::Close { fd: 1 }, Action::Dup2 { src: 2, dst: 1 }],
            None,
        )
        .unwrap();
        assert_eq!(setup.closed_stdio, Vec::<i32>::new());
    }

    #[test]
    fn empty_request_needs_no_plan() {
        let setup = build_plan(&[], None).unwrap();
        assert!(setup.plan.is_none() && setup.closed_stdio.is_empty());
    }
}
