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
//! Descriptors ≥ 3: the guest fd table is simulated action by action (what the
//! child inherits, `FD_CLOEXEC`, `POSIX_SPAWN_CLOEXEC_DEFAULT`). The host child
//! gets the matching descriptors and a nested `kh` adopts them under their guest
//! numbers (`KAKEHASHI_ADOPT_FDS`). Stdio is shared by number.
//!
//! Limits (reported as `EINVAL`, never ignored): spawn flags with no host
//! equivalent (`SETSCHED*`; not even declared in the macOS SDK).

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
use super::signum::host_signals;

const DARWIN_SPAWN_RESETIDS: i32 = 0x0001;
const DARWIN_SPAWN_SETPGROUP: i32 = 0x0002;
const DARWIN_SPAWN_SETSIGDEF: i32 = 0x0004;
const DARWIN_SPAWN_SETSIGMASK: i32 = 0x0008;
const DARWIN_SPAWN_SETSID: i32 = 0x0400;
const DARWIN_SPAWN_CLOEXEC_DEFAULT: i32 = 0x4000;
/// Flags the caller (`handle_spawn_helper`) implements itself.
pub(crate) const DARWIN_SPAWN_SETEXEC: i32 = 0x0040;
pub(crate) const DARWIN_SPAWN_START_SUSPENDED: i32 = 0x0080;
/// Darwin `O_CLOEXEC`.
const DARWIN_O_CLOEXEC: i32 = 0x0100_0000;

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

/// Darwin `POSIX_SPAWN_*` flags → host flags, or `Err(EINVAL)` if a set bit has
/// no host equivalent (`SETSCHED*`). `SETEXEC` / `START_SUSPENDED` pass: the
/// spawn helper implements them.
pub(crate) fn host_spawn_flags(darwin: i32) -> Result<i16, i64> {
    // CLOEXEC_DEFAULT is handled by the fd simulation, not by the host.
    let mut rest = darwin
        & !(DARWIN_SPAWN_CLOEXEC_DEFAULT | DARWIN_SPAWN_SETEXEC | DARWIN_SPAWN_START_SUSPENDED);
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

/// Host plan, stdio the child must see as closed, and descriptors it inherits.
pub(crate) struct SpawnSetup {
    pub plan: Option<SpawnPlan>,
    /// Final set of closed stdio fds (applied by the nested `kh` via env).
    pub closed_stdio: Vec<i32>,
    /// `(guest fd, host fd in the child)` for inherited descriptors ≥ 3.
    pub adopt: Vec<(i32, i32)>,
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

/// One guest descriptor ≥ 3 in the simulated child table.
#[derive(Clone, Copy)]
struct Slot {
    /// Host fd that backs it in the child while the actions run.
    host: i32,
    /// Stays open across `exec` (no `FD_CLOEXEC`).
    inherit: bool,
    /// Physically inherited from the parent (needs an explicit close if dropped).
    physical: bool,
}

fn host_cloexec(host_fd: i32) -> bool {
    crate::host::fcntl_get(host_fd, libc::F_GETFD).is_some_and(|f| f & libc::FD_CLOEXEC != 0)
}

fn set_open(open: &mut [bool; 3], fd: i32, value: bool) {
    if let Some(slot) = usize::try_from(fd).ok().and_then(|i| open.get_mut(i)) {
        *slot = value;
    }
}

/// Builds the host plan and the child's descriptor table.
pub(crate) fn build_plan(actions: &[Action], attr: Option<&Attr>) -> Result<SpawnSetup, i64> {
    build_plan_with(
        actions,
        attr,
        &process::fd_snapshot(),
        process::fd_get,
        process::fd_is_cloexec,
    )
}

/// [`build_plan`] over an explicit parent table (`table`: guest ≥ 3 → host;
/// `stdio`: host fd of guest 0..=2 if open; `cloexec(guest, host)`: guest `FD_CLOEXEC`).
pub(crate) fn build_plan_with(
    actions: &[Action],
    attr: Option<&Attr>,
    table: &[(i32, i32)],
    stdio: impl Fn(i32) -> Option<i32>,
    cloexec: impl Fn(i32, i32) -> bool,
) -> Result<SpawnSetup, i64> {
    let host_err = crate::errno::host_to_darwin;
    let cloexec_default = attr.is_some_and(|a| a.flags & DARWIN_SPAWN_CLOEXEC_DEFAULT != 0);
    let mut plan = SpawnPlan::new().map_err(host_err)?;
    let mut used = false;
    let mut closed_stdio: Vec<i32> = Vec::new();
    let mut stdio_open = [false; 3];
    for fd in 0..=2_i32 {
        let open = stdio(fd).is_some() && !cloexec_default;
        set_open(&mut stdio_open, fd, open);
        if !open {
            closed_stdio.push(fd);
        }
    }
    // Fresh host numbers for descriptors created by the actions.
    let mut next_host = table
        .iter()
        .map(|&(_, h)| h)
        .max()
        .unwrap_or(2)
        .max(2)
        .saturating_add(1);
    let mut map: std::collections::BTreeMap<i32, Slot> = std::collections::BTreeMap::new();
    // Host descriptors that would leak into the child (no host FD_CLOEXEC) and
    // must be closed once the actions are done.
    let mut late_close: Vec<i32> = Vec::new();
    for &(g, h) in table {
        if !host_cloexec(h) {
            late_close.push(h);
        }
        if cloexec_default || cloexec(g, h) {
            map.insert(
                g,
                Slot {
                    host: h,
                    inherit: false,
                    physical: false,
                },
            );
        } else {
            // A private non-CLOEXEC copy: the original may be host-CLOEXEC.
            let x = next_host;
            next_host = next_host.saturating_add(1);
            plan.add_dup2(h, x).map_err(host_err)?;
            used = true;
            map.insert(
                g,
                Slot {
                    host: x,
                    inherit: true,
                    physical: true,
                },
            );
        }
    }
    let slot_open = |map: &std::collections::BTreeMap<i32, Slot>, stdio_open: &[bool; 3], fd| {
        if (0..=2).contains(&fd) {
            stdio_open
                .get(usize::try_from(fd).unwrap_or(3))
                .copied()
                .unwrap_or(false)
        } else {
            map.contains_key(&fd)
        }
    };
    for a in actions {
        used = true;
        match a {
            Action::Close { fd } => {
                if (0..=2).contains(fd) {
                    set_open(&mut stdio_open, *fd, false);
                    note_stdio(&mut closed_stdio, *fd, true);
                } else if let Some(old) = map.remove(fd)
                    && old.physical
                {
                    plan.add_close(old.host).map_err(host_err)?;
                }
            }
            Action::Dup2 { src, dst } => {
                if !slot_open(&map, &stdio_open, *src) || *dst < 0 || *dst >= GUEST_FD_MAX {
                    return Err(EBADF);
                }
                let src_host = if (0..=2).contains(src) {
                    stdio(*src).ok_or(EBADF)?
                } else {
                    map.get(src).map(|s| s.host).ok_or(EBADF)?
                };
                if src == dst {
                    continue; // Darwin leaves FD_CLOEXEC unchanged
                }
                if (0..=2).contains(dst) {
                    plan.add_dup2(src_host, *dst).map_err(host_err)?;
                    set_open(&mut stdio_open, *dst, true);
                    note_stdio(&mut closed_stdio, *dst, false);
                } else {
                    let x = next_host;
                    next_host = next_host.saturating_add(1);
                    plan.add_dup2(src_host, x).map_err(host_err)?;
                    if let Some(old) = map.insert(
                        *dst,
                        Slot {
                            host: x,
                            inherit: true,
                            physical: true,
                        },
                    ) && old.physical
                    {
                        plan.add_close(old.host).map_err(host_err)?;
                    }
                }
            }
            Action::Open {
                fd,
                path,
                oflag,
                mode,
            } => {
                if *fd < 0 || *fd >= GUEST_FD_MAX {
                    return Err(EBADF);
                }
                let host_path = bottle::translate_path(path).map_err(|_| ENOENT)?;
                let c_path = CString::new(host_path.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
                let flags = darwin_to_host_open_flags(u64::from(oflag.cast_unsigned()));
                if (0..=2).contains(fd) {
                    plan.add_open(*fd, &c_path, flags, *mode)
                        .map_err(host_err)?;
                    set_open(&mut stdio_open, *fd, true);
                    note_stdio(&mut closed_stdio, *fd, false);
                } else {
                    let x = next_host;
                    next_host = next_host.saturating_add(1);
                    plan.add_open(x, &c_path, flags, *mode).map_err(host_err)?;
                    if let Some(old) = map.insert(
                        *fd,
                        Slot {
                            host: x,
                            inherit: oflag & DARWIN_O_CLOEXEC == 0,
                            physical: true,
                        },
                    ) && old.physical
                    {
                        plan.add_close(old.host).map_err(host_err)?;
                    }
                }
            }
        }
    }
    if let Some(at) = attr {
        used = true;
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
    for h in late_close {
        plan.add_close(h).map_err(host_err)?;
        used = true;
    }
    let adopt = map
        .iter()
        .filter(|(_, s)| s.inherit)
        .map(|(&g, s)| (g, s.host))
        .collect();
    Ok(SpawnSetup {
        plan: used.then_some(plan),
        closed_stdio,
        adopt,
    })
}

/// Guest descriptor numbers are bounded by the table size.
const GUEST_FD_MAX: i32 = 1024;

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn flags_map_and_unsupported_flags_fail() {
        let want =
            i16::try_from(libc::POSIX_SPAWN_SETPGROUP | libc::POSIX_SPAWN_SETSIGDEF).unwrap();
        assert_eq!(host_spawn_flags(0x2 | 0x4), Ok(want));
        assert_eq!(host_spawn_flags(0), Ok(0));
        assert_eq!(host_spawn_flags(0x40), Ok(0)); // SETEXEC: handled by the caller
        assert_eq!(host_spawn_flags(0x80), Ok(0)); // START_SUSPENDED: handled by the caller
        assert_eq!(host_spawn_flags(0x10), Err(EINVAL)); // SETSCHEDPARAM
        assert_eq!(host_spawn_flags(0x4000), Ok(0)); // CLOEXEC_DEFAULT is simulated, not mapped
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

    fn std_open(fd: i32) -> Option<i32> {
        (0..=2).contains(&fd).then_some(fd)
    }

    #[test]
    fn dup2_onto_high_fd_is_adopted_under_its_guest_number() {
        let acts = [Action::Dup2 { src: 1, dst: 5 }];
        let setup = build_plan_with(&acts, None, &[], std_open, |_, _| false).unwrap();
        assert_eq!(setup.adopt.iter().map(|a| a.0).collect::<Vec<_>>(), vec![5]);
        assert!(setup.plan.is_some());
    }

    #[test]
    fn dup2_from_unknown_fd_is_ebadf() {
        let acts = [Action::Dup2 { src: 9, dst: 5 }];
        assert_eq!(
            build_plan_with(&acts, None, &[], std_open, |_, _| false).err(),
            Some(EBADF)
        );
        let acts = [Action::Dup2 { src: 1, dst: 5000 }];
        assert_eq!(
            build_plan_with(&acts, None, &[], std_open, |_, _| false).err(),
            Some(EBADF)
        );
    }

    #[test]
    fn closed_high_fd_is_not_adopted() {
        // Guest fd 7 backed by host fd 99 (not a real fd here: FD_CLOEXEC query fails → inheritable).
        let acts = [Action::Close { fd: 7 }];
        let setup = build_plan_with(&acts, None, &[(7, 99)], std_open, |_, _| false).unwrap();
        assert_eq!(setup.adopt, Vec::<(i32, i32)>::new());
        let setup = build_plan_with(&[], None, &[(7, 99)], std_open, |_, _| false).unwrap();
        // Inherited descriptors are re-dup'ed to a fresh host number (the original
        // may be host-CLOEXEC); the guest number stays 7.
        assert_eq!(setup.adopt.iter().map(|a| a.0).collect::<Vec<_>>(), vec![7]);
        assert_ne!(setup.adopt.first().map(|a| a.1), Some(99));
    }

    #[test]
    fn cloexec_default_drops_everything_not_reopened() {
        let attr = Attr {
            flags: DARWIN_SPAWN_CLOEXEC_DEFAULT,
            pgroup: 0,
            sigmask: 0,
            sigdefault: 0,
        };
        let setup = build_plan_with(&[], Some(&attr), &[(7, 99)], std_open, |_, _| false).unwrap();
        assert_eq!(setup.adopt, Vec::<(i32, i32)>::new());
        let mut closed = setup.closed_stdio;
        closed.sort_unstable();
        assert_eq!(closed, vec![0, 1, 2]);
    }

    #[test]
    fn stdio_close_is_tracked_not_applied_and_reopened_by_dup2() {
        let setup = build_plan_with(
            &[Action::Close { fd: 0 }, Action::Close { fd: 2 }],
            None,
            &[],
            std_open,
            |_, _| false,
        )
        .unwrap();
        let mut closed = setup.closed_stdio;
        closed.sort_unstable();
        assert_eq!(closed, vec![0, 2]);
        // close(1) then dup2(2 -> 1): slot 1 is open again; 2 was never closed.
        let setup = build_plan_with(
            &[Action::Close { fd: 1 }, Action::Dup2 { src: 2, dst: 1 }],
            None,
            &[],
            std_open,
            |_, _| false,
        )
        .unwrap();
        assert_eq!(setup.closed_stdio, Vec::<i32>::new());
    }

    #[test]
    fn empty_request_needs_no_plan() {
        let setup = build_plan_with(&[], None, &[], std_open, |_, _| false).unwrap();
        assert!(setup.plan.is_none() && setup.closed_stdio.is_empty() && setup.adopt.is_empty());
    }
}
