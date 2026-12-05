//! Path and stat-related BSD syscalls.

use crate::bottle::{self, translate_path};
use crate::mem::registry_check_range;

use crate::host;

use super::common::{
    EBADF, EEXIST, EFAULT, EINVAL, ENOENT, EPERM, ERANGE, SyscallArgs, SyscallResult, guest_write,
    reg_as_i64,
};
use super::fd::guest_to_host_fd;

/// `unlink` — path `x0`.
pub(crate) fn handle_unlink(args: SyscallArgs) -> SyscallResult {
    let name = "unlink";
    if !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_path) = translate_path(&path) else {
        return SyscallResult::err(name, ENOENT);
    };
    match std::fs::remove_file(&host_path) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SyscallResult::err(name, ENOENT),
        Err(_) => SyscallResult::err(name, EPERM),
    }
}

/// `chdir` — path `x0`. Host CWD is the process working directory (see getcwd).
pub(crate) fn handle_chdir(args: SyscallArgs) -> SyscallResult {
    let name = "chdir";
    if !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_path) = translate_path(&path) else {
        return SyscallResult::err(name, ENOENT);
    };
    match std::env::set_current_dir(&host_path) {
        Ok(()) => {
            tracing::debug!(guest = %path, host = %host_path.display(), "chdir ok");
            SyscallResult::ok(name, 0)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SyscallResult::err(name, ENOENT),
        Err(_) => SyscallResult::err(name, EPERM),
    }
}

/// Darwin `__getcwd` — buf `x0`, buflen `x1`. Writes guest absolute path + NUL.
///
/// Outside the bottle, path is under `/Volumes/linux/…` so open/mkdir still
/// resolve via the host bridge symlink.
pub(crate) fn handle_getcwd(args: SyscallArgs) -> SyscallResult {
    let name = "__getcwd";
    let Ok(buflen) = usize::try_from(args.x1) else {
        return SyscallResult::err(name, EINVAL);
    };
    if buflen == 0 {
        return SyscallResult::err(name, EINVAL);
    }
    if !registry_check_range(args.x0, buflen, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(guest) = bottle::guest_cwd_string() else {
        return SyscallResult::err(name, ENOENT);
    };
    tracing::debug!(
        guest = %guest,
        host = %std::env::current_dir().map_or_default(|p| p.display().to_string()),
        "getcwd"
    );
    let bytes = guest.as_bytes();
    // Need room for path + NUL.
    let need = bytes.len().saturating_add(1);
    if need > buflen {
        return SyscallResult::err(name, ERANGE);
    }
    guest_write(args.x0, bytes);
    guest_write(
        args.x0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(0)),
        &[0],
    );
    SyscallResult::ok(name, 0)
}

/// `mkdir` — path `x0`, mode `x1` (mode currently ignored; host umask applies).
pub(crate) fn handle_mkdir(args: SyscallArgs) -> SyscallResult {
    let name = "mkdir";
    if !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_path) = translate_path(&path) else {
        return SyscallResult::err(name, ENOENT);
    };
    // The guest passes the mode in `x1`; the process umask applies as usual.
    let mode = u32::try_from(args.x1 & 0o7777).unwrap_or(0o777);
    let made = {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(mode).create(&host_path)
    };
    match made {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => SyscallResult::err(name, EEXIST),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SyscallResult::err(name, ENOENT),
        Err(e) => match e.raw_os_error() {
            Some(os) => SyscallResult::err(name, crate::errno::host_to_darwin(os)),
            None => SyscallResult::err(name, EPERM),
        },
    }
}

/// `rmdir` — path `x0`.
pub(crate) fn handle_rmdir(args: SyscallArgs) -> SyscallResult {
    let name = "rmdir";
    if !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_path) = translate_path(&path) else {
        return SyscallResult::err(name, ENOENT);
    };
    match std::fs::remove_dir(&host_path) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SyscallResult::err(name, ENOENT),
        Err(_) => SyscallResult::err(name, EPERM),
    }
}

/// `rename` — from `x0`, to `x1`.
pub(crate) fn handle_rename(args: SyscallArgs) -> SyscallResult {
    let name = "rename";
    if !registry_check_range(args.x0, 1, false) || !registry_check_range(args.x1, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(from) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Some(to) = bottle::read_c_string(args.x1, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_from) = translate_path(&from) else {
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(host_to) = translate_path(&to) else {
        return SyscallResult::err(name, ENOENT);
    };
    match std::fs::rename(&host_from, &host_to) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SyscallResult::err(name, ENOENT),
        Err(_) => SyscallResult::err(name, EPERM),
    }
}

/// `readlink` — path `x0`, buf `x1`, count `x2` (no trailing NUL).
pub(crate) fn handle_readlink(args: SyscallArgs) -> SyscallResult {
    let name = "readlink";
    if !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let count = usize::try_from(args.x2).unwrap_or(0);
    if count > 0 && !registry_check_range(args.x1, count, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_path) = translate_path(&path) else {
        tracing::debug!(guest = %path, "readlink enoent (translate)");
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(c_path) = std::ffi::CString::new(host_path.as_os_str().as_encoded_bytes()) else {
        return SyscallResult::err(name, EFAULT);
    };
    let mut buf = vec![0_u8; count];
    match host::readlink_path(&c_path, &mut buf) {
        Ok(n) => {
            if let Some(slice) = buf.get(..n).filter(|s| !s.is_empty()) {
                guest_write(args.x1, slice);
            }
            tracing::debug!(guest = %path, host = %host_path.display(), n, "readlink ok");
            SyscallResult::ok(name, u64::try_from(n).unwrap_or(0))
        }
        Err(e) => {
            tracing::debug!(
                guest = %path,
                host = %host_path.display(),
                errno = e,
                "readlink err"
            );
            SyscallResult::err(name, crate::errno::host_to_darwin(e))
        }
    }
}

/// `symlink` — target `x0`, link path `x1` (both path-translated to host).
///
/// On Darwin the target string is often a guest-absolute path that dyld/the
/// kernel resolve in the same guest namespace. Under kh the host kernel follows
/// the symlink target as a **host** path, so a guest path like
/// `/Volumes/linux/out/foo` (or bottle `/Library/...`) must be stored as the
/// translated host path. Observed: modern `ld` `-lto_library` stages
/// `/tmp/ld-support-*/libLTO.dylib` → guest source; untranslated target made
/// `stat` of the link always ENOENT → infinite staging loop.
pub(crate) fn handle_symlink(args: SyscallArgs) -> SyscallResult {
    let name = "symlink";
    if !registry_check_range(args.x0, 1, false) || !registry_check_range(args.x1, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(target) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Some(link) = bottle::read_c_string(args.x1, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_target) = translate_path(&target) else {
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(host_link) = translate_path(&link) else {
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(c_target) = std::ffi::CString::new(host_target.as_os_str().as_encoded_bytes()) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(c_link) = std::ffi::CString::new(host_link.as_os_str().as_encoded_bytes()) else {
        return SyscallResult::err(name, EFAULT);
    };
    match host::symlink_path(&c_target, &c_link) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// `link` — existing `x0`, new name `x1` (hard link).
pub(crate) fn handle_link(args: SyscallArgs) -> SyscallResult {
    let name = "link";
    if !registry_check_range(args.x0, 1, false) || !registry_check_range(args.x1, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(existing) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Some(newpath) = bottle::read_c_string(args.x1, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_existing) = translate_path(&existing) else {
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(host_new) = translate_path(&newpath) else {
        return SyscallResult::err(name, ENOENT);
    };
    let Ok(c_existing) = std::ffi::CString::new(host_existing.as_os_str().as_encoded_bytes())
    else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(c_new) = std::ffi::CString::new(host_new.as_os_str().as_encoded_bytes()) else {
        return SyscallResult::err(name, EFAULT);
    };
    match host::link_path(&c_existing, &c_new) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// `ftruncate` — fd `x0`, length `x1`.
pub(crate) fn handle_ftruncate(args: SyscallArgs) -> SyscallResult {
    let name = "ftruncate";
    let Some(host_fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let len = reg_as_i64(args.x1);
    if len < 0 {
        return SyscallResult::err(name, EINVAL);
    }
    match host::ftruncate_fd(host_fd, len) {
        Some(()) => SyscallResult::ok(name, 0),
        None => SyscallResult::err(name, EBADF),
    }
}

/// `fchmod` — fd `x0`, mode `x1` (so guest `ld` can set `+x` on products).
pub(crate) fn handle_fchmod(args: SyscallArgs) -> SyscallResult {
    let name = "fchmod";
    let Some(host_fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let mode = u32::try_from(args.x1 & 0xFFFF).unwrap_or(0);
    match host::fchmod_fd(host_fd, mode) {
        Some(()) => SyscallResult::ok(name, 0),
        None => SyscallResult::err(name, EBADF),
    }
}

/// `fsync` — fd `x0`.
pub(crate) fn handle_fsync(args: SyscallArgs) -> SyscallResult {
    let name = "fsync";
    let Some(host_fd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    match host::fsync_fd(host_fd) {
        Some(()) => SyscallResult::ok(name, 0),
        None => SyscallResult::err(name, EBADF),
    }
}
