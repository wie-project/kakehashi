//! Process-related BSD syscalls (`exit`, identity, **spawn**).

#![allow(unsafe_code)] // fork/waitpid/execve + CString pointer arrays

use std::ffi::CString;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::bottle;
use crate::host;
use crate::mem::registry_check_range;

use super::common::{
    EFAULT, EINVAL, ENOENT, EPERM, SyscallArgs, SyscallResult, exit_status, guest_read_u64,
    guest_write, reg_as_i32,
};
use super::table::BsdSyscall;

/// `exit`.
pub(crate) fn handle_exit(args: SyscallArgs) -> SyscallResult {
    SyscallResult::exit(exit_status(args.x0))
}

/// `fork` / `vfork` — host `fork`; parent gets child pid, child gets 0.
#[allow(unsafe_code)] // thin fork wrapper
pub(crate) fn handle_fork(_args: SyscallArgs) -> SyscallResult {
    let name = "fork";
    match host::fork_process() {
        Ok(pid) => {
            if pid > 0 {
                crate::process::child_born();
                crate::process::child_pid_add(pid);
            } else if pid == 0 {
                // The child starts with no children of its own.
                crate::process::child_pids_clear();
                // `--expect-code` belongs to the top-level run, not to forked children.
                crate::cpu::trap::clear_expect_code();
            }
            tracing::debug!(pid, "fork");
            SyscallResult::ok(name, u64::try_from(pid).unwrap_or(0))
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// `wait4` — pid `x0`, status* `x1`, options `x2`, rusage* `x3` (ignored).
#[allow(unsafe_code)]
pub(crate) fn handle_wait4(args: SyscallArgs) -> SyscallResult {
    let name = "wait4";
    let pid = reg_as_i32(args.x0);
    let status_ptr = args.x1;
    let darwin_options = reg_as_i32(args.x2);
    if status_ptr != 0 && !registry_check_range(status_ptr, 4, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(options) = host_wait_options(darwin_options) else {
        return SyscallResult::err(name, EINVAL);
    };
    match host::wait4_rusage(pid, options) {
        Ok((wpid, status, rusage)) => {
            // wpid == 0 with WNOHANG: no child ready (not a reap).
            // A stop / continue report (`WUNTRACED`, `WCONTINUED`) is not a reap.
            let ended = status & 0xff != 0x7f && status != 0xffff;
            if wpid > 0 && ended {
                crate::process::child_reaped();
                crate::process::child_pid_remove(wpid);
            }
            if status_ptr != 0 {
                guest_write(
                    status_ptr,
                    &super::signum::host_wait_status_to_darwin(status).to_ne_bytes(),
                );
            }
            if args.x3 != 0 && registry_check_range(args.x3, 144, true) {
                let usage = if wpid > 0 { rusage } else { [0_i64; 18] };
                guest_write(args.x3, &super::ident::darwin_rusage(&usage));
            }
            SyscallResult::ok(name, u64::try_from(wpid).unwrap_or(0))
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// Darwin `wait4` option bits translated to the host values; `None` for bits
/// Darwin does not define for `wait4`.
fn host_wait_options(darwin: i32) -> Option<i32> {
    const WNOHANG: i32 = 0x1;
    const WUNTRACED: i32 = 0x2;
    const WCONTINUED: i32 = 0x10;
    const WNOWAIT: i32 = 0x20;
    if darwin & !(WNOHANG | WUNTRACED | WCONTINUED | WNOWAIT) != 0 {
        return None;
    }
    let mut host = 0;
    for (bit, host_bit) in [
        (WNOHANG, libc::WNOHANG),
        (WUNTRACED, libc::WUNTRACED),
        (WCONTINUED, libc::WCONTINUED),
        (WNOWAIT, libc::WNOWAIT),
    ] {
        if darwin & bit != 0 {
            host |= host_bit;
        }
    }
    Some(host)
}

/// `execve` — path `x0`, argv `x1`, envp `x2`.
///
/// Mach-O guests are re-executed as `kh run <host-path> -- <args…>` so the
/// child stays inside the translator. Scripts with a shebang use the bottle
/// interpreter when it exists as Mach-O; otherwise the host interpreter.
#[allow(unsafe_code)]
pub(crate) fn handle_execve(args: SyscallArgs) -> SyscallResult {
    let name = "execve";
    if args.x0 == 0 || !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Some(argv) = read_cstr_array(args.x1, 256) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Some(envp) = read_cstr_array(args.x2, 512) else {
        return SyscallResult::err(name, EFAULT);
    };
    // `exec` keeps open descriptors (without FD_CLOEXEC) and closed stdio.
    let envp = with_inherited_fds(envp);

    let Ok(host_path) = bottle::translate_path(&path) else {
        return SyscallResult::err(name, ENOENT);
    };
    if !host_path.is_file() {
        return SyscallResult::err(name, ENOENT);
    }

    tracing::debug!(
        guest = %path,
        host = %host_path.display(),
        argc = argv.len(),
        "execve"
    );
    // Darwin ssh from a copied macOS prefix links libcrypto (`OPENSSL_init_crypto`).
    // Product policy: host OpenSSH (same as the bottle ssh bridge).
    if let Some(host_ssh) = host_openssh_for(&path)
        && host_ssh.is_file()
    {
        tracing::debug!(guest = %path, host = %host_ssh.display(), "execve: host OpenSSH bridge");
        let err = reexec_direct(&host_ssh, &argv, &envp);
        return SyscallResult::err(name, crate::errno::host_to_darwin(err));
    }
    let err = if is_macho(&host_path) {
        reexec_kh_macho(&host_path, &argv, &envp)
    } else if let Some(script_err) = try_exec_script(&host_path, &argv, &envp) {
        script_err
    } else {
        // Last resort: direct host exec (native Linux binary in the bottle/bridge).
        reexec_direct(&host_path, &argv, &envp)
    };
    SyscallResult::err(name, crate::errno::host_to_darwin(err))
}

/// Env entries telling the next `kh` which descriptors this guest keeps across
/// `exec` (non-`FD_CLOEXEC` guest fds ≥ 3) and which stdio it has closed.
fn with_inherited_fds(mut envp: Vec<String>) -> Vec<String> {
    envp.retain(|e| {
        !e.starts_with("KAKEHASHI_ADOPT_FDS=") && !e.starts_with("KAKEHASHI_CLOSED_STDIO=")
    });
    let mut adopt: Vec<String> = Vec::new();
    for (g, h) in crate::process::fd_snapshot() {
        // Pin the guest's view, then make the host flag agree so the host `exec`
        // keeps exactly the descriptors the guest wants kept.
        let cloexec = crate::process::fd_is_cloexec(g, h);
        crate::process::fd_set_cloexec(g, cloexec);
        let flag = if cloexec { libc::FD_CLOEXEC } else { 0 };
        let _ = host::fcntl_set(h, libc::F_SETFD, flag);
        if !cloexec {
            adopt.push(format!("{g}:{h}"));
        }
    }
    if !adopt.is_empty() {
        envp.push(format!("KAKEHASHI_ADOPT_FDS={}", adopt.join(",")));
    }
    let closed: Vec<String> = (0..=2_i32)
        .filter(|&fd| crate::process::fd_get(fd).is_none())
        .map(|fd| fd.to_string())
        .collect();
    if !closed.is_empty() {
        envp.push(format!("KAKEHASHI_CLOSED_STDIO={}", closed.join(",")));
    }
    envp
}

fn read_cstr_array(ptr: u64, max: usize) -> Option<Vec<String>> {
    if ptr == 0 {
        // Empty env/argv is represented as a single NULL pointer at a valid address
        // in normal libc; a null array pointer means "use empty".
        return Some(Vec::new());
    }
    if !registry_check_range(ptr, 8, false) {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..max {
        let slot = ptr.wrapping_add(u64::try_from(i).unwrap_or(0).saturating_mul(8));
        if !registry_check_range(slot, 8, false) {
            return None;
        }
        let p = guest_read_u64(slot);
        if p == 0 {
            return Some(out);
        }
        let s = bottle::read_c_string(p, 1 << 16)?;
        out.push(s);
    }
    Some(out)
}

fn host_openssh_for(guest_path: &str) -> Option<std::path::PathBuf> {
    let base = std::path::Path::new(guest_path)
        .file_name()
        .and_then(|s| s.to_str())?;
    if !matches!(
        base,
        "ssh" | "scp" | "sftp" | "ssh-add" | "ssh-agent" | "ssh-keygen"
    ) {
        return None;
    }
    Some(std::path::PathBuf::from(format!("/usr/bin/{base}")))
}

fn is_macho(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0_u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    // MH_MAGIC_64 / MH_MAGIC, MH_CIGAM_*, FAT_MAGIC / FAT_CIGAM
    matches!(
        magic,
        [0xfe, 0xed, 0xfa, 0xcf | 0xce]
            | [0xcf | 0xce, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
    )
}

/// Whether the post-`execve` image is still a guest under `kh` or a host binary.
#[derive(Clone, Copy)]
enum ExecEnvKind {
    /// Nested `kh run` (Mach-O helper): keep guest `/Volumes/linux…` paths.
    NestedKh,
    /// Host ELF / host shell script: rewrite bridge paths so OpenSSH etc. see
    /// real host `HOME` (`~/.ssh`, `~/.gitconfig` layout on the host FS).
    HostNative,
}

fn inject_kh_env(envp: &[String], kind: ExecEnvKind) -> Vec<CString> {
    let mut out: Vec<CString> = Vec::with_capacity(envp.len().saturating_add(8));
    let mut have_data = false;
    let mut have_config = false;
    let mut have_root = false;
    for e in envp {
        let e = match kind {
            ExecEnvKind::NestedKh => e.clone(),
            ExecEnvKind::HostNative => rewrite_guest_bridge_env(e),
        };
        if e.starts_with("KAKEHASHI_DATA_DIR=") {
            have_data = true;
        }
        if e.starts_with("KAKEHASHI_CONFIG_DIR=") {
            have_config = true;
        }
        if e.starts_with("KAKEHASHI_ROOT=") {
            have_root = true;
        }
        if let Ok(c) = CString::new(e.as_str()) {
            out.push(c);
        }
    }
    // Nested `kh run` inherits the *guest* env (HOME=/Volumes/linux…). Host
    // `kh` then resolves config/data via $HOME and misses the real registry →
    // no bottle → hard unresolved CoreServices symbols. Always inject host
    // paths resolved in *this* process (still has the real host HOME / env).
    if !have_config {
        let cfg = std::env::var("KAKEHASHI_CONFIG_DIR")
            .ok()
            .or_else(|| bottle::config_dir().ok().map(|p| p.display().to_string()));
        if let Some(v) = cfg
            && let Ok(c) = CString::new(format!("KAKEHASHI_CONFIG_DIR={v}"))
        {
            out.push(c);
        }
    }
    if !have_data {
        let data = std::env::var("KAKEHASHI_DATA_DIR")
            .ok()
            .or_else(|| bottle::data_dir().ok().map(|p| p.display().to_string()));
        if let Some(v) = data
            && let Ok(c) = CString::new(format!("KAKEHASHI_DATA_DIR={v}"))
        {
            out.push(c);
        }
    }
    if !have_root {
        let root = std::env::var("KAKEHASHI_ROOT")
            .ok()
            .or_else(|| bottle::bottle_root().map(|p| p.display().to_string()))
            .or_else(|| {
                bottle::active_root()
                    .ok()
                    .flatten()
                    .map(|p| p.display().to_string())
            });
        if let Some(v) = root
            && let Ok(c) = CString::new(format!("KAKEHASHI_ROOT={v}"))
        {
            out.push(c);
        }
    }
    // Preserve log level for nested runs when guest env stripped it.
    if !envp.iter().any(|e| e.starts_with("KAKEHASHI_LOG="))
        && let Ok(v) = std::env::var("KAKEHASHI_LOG")
        && let Ok(c) = CString::new(format!("KAKEHASHI_LOG={v}"))
    {
        out.push(c);
    }
    // Nested re-exec (e.g. modern `ld` `-lto_library`, clang `-cc1`) drops the
    // host analysis flags unless we re-inject them. Without this, only the
    // outermost process dumps `KAKEHASHI_BOUNDARY_STATS`.
    for key in [
        "KAKEHASHI_BOUNDARY_STATS",
        "KAKEHASHI_FUTEX_STATS",
        "KAKEHASHI_HEAP_STATS",
        "KAKEHASHI_LOAD_TIMING",
        "KAKEHASHI_STRICT",
    ] {
        let prefix = format!("{key}=");
        if envp.iter().any(|e| e.starts_with(&prefix)) {
            continue;
        }
        if let Ok(v) = std::env::var(key)
            && let Ok(c) = CString::new(format!("{key}={v}"))
        {
            out.push(c);
        }
    }
    out
}

/// Map a single `KEY=value` entry: if `value` is a guest host-bridge path
/// (`/Volumes/linux…`), rewrite to the real host absolute path.
///
/// Only whole-value rewrites (not embedded substrings) so we never mangle
/// odd config strings. Used for host-native `execve` (OpenSSH, host shells).
fn rewrite_guest_bridge_env(entry: &str) -> String {
    let Some((key, val)) = entry.split_once('=') else {
        return entry.to_owned();
    };
    match guest_bridge_value_to_host(val) {
        Some(host) => format!("{key}={host}"),
        None => entry.to_owned(),
    }
}

fn guest_bridge_value_to_host(val: &str) -> Option<String> {
    const VOL: &str = "/Volumes/linux";
    if val == VOL {
        return Some("/".to_owned());
    }
    val.strip_prefix("/Volumes/linux/")
        .map(|rest| format!("/{rest}"))
}

fn env_ptrs(env: &[CString]) -> Vec<*const libc::c_char> {
    let mut v: Vec<*const libc::c_char> = env.iter().map(|c| c.as_ptr()).collect();
    v.push(core::ptr::null());
    v
}

/// True when `otool-classic` will `dlopen` `libLTO` for `LLVMCreateDisasm`.
///
/// Combined `-t`/`-x` plus `-v`/`-V` (and glued `-tv`) on arm64. The loader
/// seeds sibling `libLTO.dylib` at process start so the C API is already
/// mapped; mid-run bind of that image still faults.
#[must_use]
pub fn otool_classic_wants_llvm_disasm(host_path: &Path, argv: &[String]) -> bool {
    let Some(name) = host_path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name != "otool-classic" {
        return false;
    }
    otool_args_want_llvm_disasm(argv)
}

fn otool_args_want_llvm_disasm(argv: &[String]) -> bool {
    let mut text = false;
    let mut verbose = false;
    for a in argv {
        if a == "-t" || a == "-x" {
            text = true;
        }
        if a == "-v" || a == "-V" {
            verbose = true;
        }
        if matches!(a.as_str(), "-tv" | "-vt" | "-xv" | "-vx") {
            return true;
        }
    }
    text && verbose
}

fn reexec_kh_macho(host_path: &Path, argv: &[String], envp: &[String]) -> i32 {
    let Some((args_c, env_c)) = kh_run_argv_env(host_path, argv, envp) else {
        return libc::EINVAL;
    };
    let mut argv_ptrs: Vec<*const libc::c_char> = args_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());
    let env_ptrs = env_ptrs(&env_c);
    let Some(path0) = args_c.first() else {
        return libc::EINVAL;
    };
    // SAFETY: NUL-terminated argv/envp; path is CString.
    unsafe { host::execve_host(path0.as_c_str(), &argv_ptrs, &env_ptrs) }
}

/// Build `kh run <host_path> -- [guest argv without argv0]` + injected env.
///
/// Host path is already bottle-translated; the child opens it via `kh run`.
fn kh_run_argv_env(
    host_path: &Path,
    argv: &[String],
    envp: &[String],
) -> Option<(Vec<CString>, Vec<CString>)> {
    let kh = std::env::current_exe().ok()?;
    let kh_c = CString::new(kh.as_os_str().as_bytes()).ok()?;
    let path_c = CString::new(host_path.as_os_str().as_bytes()).ok()?;
    let run = CString::new("run").ok()?;
    let pass = CString::new("--passthrough-exit").ok()?;
    let dd = CString::new("--").ok()?;
    let mut args_c: Vec<CString> = vec![kh_c, run, path_c, pass, dd];
    for a in argv.iter().skip(1) {
        args_c.push(CString::new(a.as_str()).ok()?);
    }
    let env_c = inject_kh_env(envp, ExecEnvKind::NestedKh);
    Some((args_c, env_c))
}

/// Nested Mach-O spawn without forking the current guest address space.
///
/// Used by freestanding `posix_spawn` (`KH_HELPER_SPAWN`): host `posix_spawn` of
/// `kh run <path> -- …` so large CLT parents do not CoW-duplicate their maps.
pub(crate) fn spawn_kh_macho(
    host_path: &Path,
    argv: &[String],
    envp: &[String],
    plan: Option<&host::SpawnPlan>,
) -> Result<i32, i32> {
    let (args_c, env_c) = kh_run_argv_env(host_path, argv, envp).ok_or(libc::EINVAL)?;
    let mut argv_ptrs: Vec<*const libc::c_char> = args_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());
    let env_ptrs = env_ptrs(&env_c);
    let path0 = args_c.first().ok_or(libc::EINVAL)?;
    // SAFETY: NUL-terminated argv/envp live for the call; owned by `args_c`/`env_c`.
    let pid =
        unsafe { host::posix_spawn_host_with(path0.as_c_str(), &argv_ptrs, &env_ptrs, plan) }?;
    if pid > 0 {
        crate::process::child_born();
        crate::process::child_pid_add(pid);
    }
    Ok(pid)
}

/// `KH_HELPER_SPAWN`: direct nested spawn (path, argv, envp guest VAs).
///
/// Returns child pid on success. Avoids guest `fork` of multi-hundred-MiB images.
pub(crate) fn handle_spawn_helper(args: SyscallArgs) -> SyscallResult {
    let name = "kh_spawn";
    if args.x0 == 0 || !registry_check_range(args.x0, 1, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some(path) = bottle::read_c_string(args.x0, 4096) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Some(argv) = read_cstr_array(args.x1, 256) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Some(envp) = read_cstr_array(args.x2, 512) else {
        return SyscallResult::err(name, EFAULT);
    };
    let Ok(host_path) = bottle::translate_path(&path) else {
        return SyscallResult::err(name, ENOENT);
    };
    if !host_path.is_file() {
        return SyscallResult::err(name, ENOENT);
    }
    // x3 = file actions object, x4 = attribute object (0 = none).
    let mut spawn_flags = 0;
    let setup = match super::spawn_args::read_actions(args.x3).and_then(|actions| {
        let attr = super::spawn_args::read_attr(args.x4)?;
        spawn_flags = attr.map_or(0, |a| a.flags);
        super::spawn_args::build_plan(&actions, attr.as_ref())
    }) {
        Ok(s) => s,
        Err(errno) => return SyscallResult::err(name, errno),
    };
    let plan = setup.plan;
    // Tell a nested `kh` which stdio the guest closed (replaces any inherited value).
    let mut envp = envp;
    envp.retain(|e| !e.starts_with("KAKEHASHI_CLOSED_STDIO="));
    if !setup.closed_stdio.is_empty() {
        let list: Vec<String> = setup.closed_stdio.iter().map(i32::to_string).collect();
        envp.push(format!("KAKEHASHI_CLOSED_STDIO={}", list.join(",")));
    }
    // Descriptors ≥ 3 the nested `kh` adopts under their guest numbers.
    envp.retain(|e| !e.starts_with(crate::process::START_SUSPENDED_ENV));
    if spawn_flags & super::spawn_args::DARWIN_SPAWN_START_SUSPENDED != 0 {
        envp.push(format!("{}=1", crate::process::START_SUSPENDED_ENV));
    }
    envp.retain(|e| !e.starts_with("KAKEHASHI_ADOPT_FDS="));
    if !setup.adopt.is_empty() {
        let list: Vec<String> = setup
            .adopt
            .iter()
            .map(|(g, h)| format!("{g}:{h}"))
            .collect();
        envp.push(format!("KAKEHASHI_ADOPT_FDS={}", list.join(",")));
    }
    tracing::debug!(
        guest = %path,
        host = %host_path.display(),
        argc = argv.len(),
        "kh_spawn"
    );
    if !is_macho(&host_path) {
        // Non-Mach-O: fall back to host posix_spawn of the path directly
        // (script / ELF). Nested shell scripts still get HostNative env.
        return spawn_host_path(&host_path, &argv, &envp, plan.as_ref(), name);
    }
    match spawn_kh_macho(&host_path, &argv, &envp, plan.as_ref()) {
        Ok(pid) if spawn_flags & super::spawn_args::DARWIN_SPAWN_SETEXEC != 0 => {
            // `POSIX_SPAWN_SETEXEC` replaces this process. The new image runs as a
            // child here; we wait for it and end exactly as it does. (Only the
            // pid differs from a real exec.)
            let status = loop {
                match host::wait_pid(pid, 0) {
                    Ok((_, st)) => break st,
                    Err(e) if e == libc::EINTR => {}
                    Err(_) => host::exit_like(127 << 8),
                }
            };
            host::exit_like(status)
        }
        Ok(pid) => SyscallResult::ok(name, u64::try_from(pid).unwrap_or(0)),
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

fn spawn_host_path(
    host_path: &Path,
    argv: &[String],
    envp: &[String],
    plan: Option<&host::SpawnPlan>,
    name: &'static str,
) -> SyscallResult {
    let Ok(path_c) = CString::new(host_path.as_os_str().as_bytes()) else {
        return SyscallResult::err(name, EINVAL);
    };
    let mut args_c: Vec<CString> = Vec::new();
    if argv.is_empty() {
        args_c.push(path_c.clone());
    } else {
        for a in argv {
            match CString::new(a.as_str()) {
                Ok(c) => args_c.push(c),
                Err(_) => return SyscallResult::err(name, EINVAL),
            }
        }
    }
    let env_c = inject_kh_env(envp, ExecEnvKind::HostNative);
    let mut argv_ptrs: Vec<*const libc::c_char> = args_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());
    let env_ptrs = env_ptrs(&env_c);
    match unsafe { host::posix_spawn_host_with(path_c.as_c_str(), &argv_ptrs, &env_ptrs, plan) } {
        Ok(pid) => {
            if pid > 0 {
                crate::process::child_born();
                crate::process::child_pid_add(pid);
            }
            SyscallResult::ok(name, u64::try_from(pid).unwrap_or(0))
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

fn try_exec_script(host_path: &Path, argv: &[String], envp: &[String]) -> Option<i32> {
    let Ok(mut f) = std::fs::File::open(host_path) else {
        return Some(libc::ENOENT);
    };
    let mut head = [0_u8; 256];
    let n = f.read(&mut head).unwrap_or(0);
    let bytes = head.get(..n)?;
    if bytes.first().copied() != Some(b'#') || bytes.get(1).copied() != Some(b'!') {
        return None; // not a script
    }
    let line_end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len());
    let line = bytes.get(2..line_end)?;
    let line = std::str::from_utf8(line).ok()?.trim();
    if line.is_empty() {
        return Some(libc::ENOEXEC);
    }
    // Optional: "#!/usr/bin/env bash" → interpreter env, arg bash
    let mut parts = line.split_whitespace();
    let interp = parts.next()?;
    let interp_arg = parts.next();

    let host_interp = map_interpreter(interp);
    let Ok(interp_c) = CString::new(host_interp.as_os_str().as_bytes()) else {
        return Some(libc::EINVAL);
    };
    let Ok(script_c) = CString::new(host_path.as_os_str().as_bytes()) else {
        return Some(libc::EINVAL);
    };

    let mut args_c: Vec<CString> = vec![interp_c];
    if let Some(a) = interp_arg
        && let Ok(c) = CString::new(a)
    {
        args_c.push(c);
    }
    args_c.push(script_c);
    for a in argv.iter().skip(1) {
        if let Ok(c) = CString::new(a.as_str()) {
            args_c.push(c);
        }
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = args_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());
    // Host shell + host script path (or nested Mach-O handled below).
    let env_c = inject_kh_env(envp, ExecEnvKind::HostNative);
    let env_ptrs = env_ptrs(&env_c);

    // If interpreter is itself Mach-O in the bottle, re-exec via kh.
    if is_macho(&host_interp) {
        let mut nested_argv = vec![host_interp.display().to_string()];
        if let Some(a) = interp_arg {
            nested_argv.push(a.to_owned());
        }
        nested_argv.push(host_path.display().to_string());
        for a in argv.iter().skip(1) {
            nested_argv.push(a.clone());
        }
        return Some(reexec_kh_macho(&host_interp, &nested_argv, envp));
    }

    let path0 = args_c.first()?;
    Some(unsafe { host::execve_host(path0.as_c_str(), &argv_ptrs, &env_ptrs) })
}

/// Resolve a shebang interpreter to a host path.
///
/// Prefer the bottle file when it exists so `#!/bin/sh` stays Darwin `sh`
/// under `kh`. Fall back to the guest path as a host path (no bottle, or
/// the prefix was not copied).
fn map_interpreter(guest: &str) -> PathBuf {
    if let Ok(translated) = bottle::translate_path(guest)
        && translated.is_file()
    {
        return translated;
    }
    PathBuf::from(guest)
}

fn reexec_direct(host_path: &Path, argv: &[String], envp: &[String]) -> i32 {
    let Ok(path_c) = CString::new(host_path.as_os_str().as_bytes()) else {
        return libc::EINVAL;
    };
    let mut args_c: Vec<CString> = Vec::new();
    if argv.is_empty() {
        args_c.push(path_c.clone());
    } else {
        for a in argv {
            match CString::new(a.as_str()) {
                Ok(c) => args_c.push(c),
                Err(_) => return libc::EINVAL,
            }
        }
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = args_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());
    // Host OpenSSH / other native ELFs: real host HOME for keys and config.
    let env_c = inject_kh_env(envp, ExecEnvKind::HostNative);
    let env_ptrs = env_ptrs(&env_c);
    unsafe { host::execve_host(path_c.as_c_str(), &argv_ptrs, &env_ptrs) }
}

/// `setsid` — host new session (git maintenance detaches).
pub(crate) fn handle_setsid() -> SyscallResult {
    let name = "setsid";
    // SAFETY: well-defined; may fail if already session leader.
    let rc = unsafe { libc::setsid() };
    if rc < 0 {
        SyscallResult::err(
            name,
            crate::errno::host_to_darwin(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(1),
            ),
        )
    } else {
        SyscallResult::ok(name, u64::try_from(rc).unwrap_or(0))
    }
}

/// `setpgid`.
pub(crate) fn handle_setpgid(args: SyscallArgs) -> SyscallResult {
    let name = "setpgid";
    let pid = reg_as_i32(args.x0);
    let pgid = reg_as_i32(args.x1);
    // SAFETY: host setpgid.
    let rc = unsafe { libc::setpgid(pid, pgid) };
    if rc < 0 {
        SyscallResult::err(
            name,
            crate::errno::host_to_darwin(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(1),
            ),
        )
    } else {
        SyscallResult::ok(name, 0)
    }
}

/// `getpgrp`.
pub(crate) fn handle_getpgrp() -> SyscallResult {
    let name = "getpgrp";
    // SAFETY: host getpgrp.
    let rc = unsafe { libc::getpgrp() };
    if rc < 0 {
        SyscallResult::err(
            name,
            crate::errno::host_to_darwin(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(1),
            ),
        )
    } else {
        SyscallResult::ok(name, u64::try_from(rc).unwrap_or(0))
    }
}

/// `kill` — pid `x0`, Darwin signal `x1`.
///
/// Delivery is real: the Darwin signal is translated and sent through the host,
/// so blocked / ignored / default-action semantics, and the exit status the
/// parent sees, come from the kernel. Targets are limited to this process and
/// its own unreaped children (and their process groups).
///
/// Not supported yet: guest signal handlers are never invoked, so a
/// `kill(getpid(), sig)` with a guest handler installed is a logged no-op.
pub(crate) fn handle_kill(args: SyscallArgs) -> SyscallResult {
    let name = "kill";
    let pid = reg_as_i32(args.x0);
    let sig = reg_as_i32(args.x1);
    if !(0..32).contains(&sig) {
        return SyscallResult::err(name, EINVAL);
    }
    let host_sig = if sig == 0 {
        0
    } else if let Some(h) = super::signum::darwin_sig_to_host(sig) {
        h
    } else if sig == 29 {
        return SyscallResult::ok(name, 0); // SIGINFO: ignored by default
    } else {
        return SyscallResult::err(name, EINVAL); // SIGEMT: no host equivalent
    };
    let to_errno = |e: i32| crate::errno::host_to_darwin(e);

    // SAFETY: plain libc query.
    let self_pid = unsafe { libc::getpid() };
    if pid == self_pid || pid == 0 {
        if sig == 0 {
            return SyscallResult::ok(name, 0);
        }
        // The translator owns SIGTRAP; raising it would look like a guest `brk`.
        if host_sig == libc::SIGTRAP {
            return SyscallResult::ok(name, 0);
        }
        let handler = crate::process::with_mut(|p| {
            p.sigaction(usize::try_from(sig).unwrap_or(0))
                .map_or(0, |a| a.handler)
        });
        // A caught signal reaches the guest handler on return from this call.
        if handler <= 1 {
            host::disable_core_dumps();
        }
        return match host::raise_signal(host_sig) {
            Ok(()) => SyscallResult::ok(name, 0),
            Err(e) => SyscallResult::err(name, to_errno(e)),
        };
    }
    let own_group = pid < -1 && pid.saturating_neg() == host::own_pgrp();
    let owned = own_group
        || (pid > 0 && crate::process::child_pid_known(pid))
        || (pid < -1 && crate::process::child_pid_known(pid.saturating_neg()));
    if !owned {
        // Existence checks are harmless; a missing process is `ESRCH`.
        if sig == 0 || host::kill_pid(pid, 0).is_err_and(|e| e == libc::ESRCH) {
            return match host::kill_pid(pid, 0) {
                Ok(()) => SyscallResult::ok(name, 0),
                Err(e) => SyscallResult::err(name, to_errno(e)),
            };
        }
        // Guest must not signal arbitrary host processes.
        return SyscallResult::err(name, EPERM);
    }
    match host::kill_pid(pid, host_sig) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => SyscallResult::err(name, to_errno(e)),
    }
}

/// `setuid` and friends, applied to the host process.
pub(crate) fn handle_set_id(call: BsdSyscall, args: SyscallArgs) -> SyscallResult {
    // Ids are 32-bit; the upper half of the register is not part of them.
    let first = reg_as_i32(args.x0).cast_unsigned();
    let second = reg_as_i32(args.x1).cast_unsigned();
    // SAFETY: these calls take plain integers.
    let rc = unsafe {
        match call {
            BsdSyscall::Setuid => libc::setuid(first),
            BsdSyscall::Setgid => libc::setgid(first),
            BsdSyscall::Seteuid => libc::seteuid(first),
            BsdSyscall::Setegid => libc::setegid(first),
            BsdSyscall::Setreuid => libc::setreuid(first, second),
            BsdSyscall::Setregid => libc::setregid(first, second),
            _ => -1,
        }
    };
    let name = call.name();
    if rc < 0 {
        let host = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        SyscallResult::err(name, crate::errno::host_to_darwin(host))
    } else {
        SyscallResult::ok(name, 0)
    }
}

/// `getuid` — host real user id (must match file owners for git safe.directory).
#[allow(unsafe_code)]
pub(crate) fn handle_getuid() -> SyscallResult {
    // SAFETY: host getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    SyscallResult::ok("getuid", u64::from(uid))
}

/// `geteuid`.
#[allow(unsafe_code)]
pub(crate) fn handle_geteuid() -> SyscallResult {
    let uid = unsafe { libc::geteuid() };
    SyscallResult::ok("geteuid", u64::from(uid))
}

/// `getgid`.
#[allow(unsafe_code)]
pub(crate) fn handle_getgid() -> SyscallResult {
    let gid = unsafe { libc::getgid() };
    SyscallResult::ok("getgid", u64::from(gid))
}

/// `getegid`.
#[allow(unsafe_code)]
pub(crate) fn handle_getegid() -> SyscallResult {
    let gid = unsafe { libc::getegid() };
    SyscallResult::ok("getegid", u64::from(gid))
}

pub(crate) fn handle_getpid() -> SyscallResult {
    SyscallResult::ok("getpid", u64::from(std::process::id()))
}

/// `getppid` — parent of the host process (same identity as guest under kh).
#[allow(unsafe_code)] // thin libc wrapper; no safer std equivalent
pub(crate) fn handle_getppid() -> SyscallResult {
    // SAFETY: `getppid` is always defined and has no preconditions.
    let ppid = unsafe { libc::getppid() };
    // A parent of 0 (the translator running as container init) reads as init.
    SyscallResult::ok("getppid", u64::try_from(ppid).unwrap_or(1).max(1))
}

/// `issetugid` — always 0 (not setuid in the translator).
pub(crate) fn handle_issetugid() -> SyscallResult {
    SyscallResult::ok("issetugid", 0)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod bridge_env_tests {
    use super::{guest_bridge_value_to_host, rewrite_guest_bridge_env};

    #[test]
    fn rewrites_home_under_volumes_linux() {
        assert_eq!(
            rewrite_guest_bridge_env("HOME=/Volumes/linux/root"),
            "HOME=/root"
        );
        assert_eq!(
            rewrite_guest_bridge_env("HOME=/Volumes/linux/Users/me"),
            "HOME=/Users/me"
        );
        assert_eq!(
            guest_bridge_value_to_host("/Volumes/linux"),
            Some("/".into())
        );
    }

    #[test]
    fn map_interpreter_prefers_bottle_file() {
        use super::map_interpreter;
        let _g = crate::process::test_lock();
        let tmp = std::env::temp_dir().join(format!(
            "kh-interp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        drop(std::fs::remove_dir_all(&tmp));
        std::fs::create_dir_all(tmp.join("bin")).expect("mkdir");
        let sh = tmp.join("bin/sh");
        std::fs::write(&sh, b"not-a-real-sh").expect("write sh");
        crate::bottle::set_bottle_root(Some(tmp.clone()));
        assert_eq!(map_interpreter("/bin/sh"), sh);
        crate::bottle::set_bottle_root(None);
        drop(std::fs::remove_dir_all(&tmp));
    }

    #[test]
    fn map_interpreter_falls_back_to_guest_path() {
        use super::map_interpreter;
        let _g = crate::process::test_lock();
        crate::bottle::set_bottle_root(None);
        assert_eq!(
            map_interpreter("/bin/sh"),
            std::path::PathBuf::from("/bin/sh")
        );
    }

    #[test]
    fn leaves_guest_only_and_host_paths() {
        assert_eq!(
            rewrite_guest_bridge_env("PATH=/usr/bin:/bin"),
            "PATH=/usr/bin:/bin"
        );
        assert_eq!(rewrite_guest_bridge_env("HOME=/var/root"), "HOME=/var/root");
        // Embedded bridge substring must not be rewritten.
        assert_eq!(
            rewrite_guest_bridge_env("NOTE=see /Volumes/linux/tmp later"),
            "NOTE=see /Volumes/linux/tmp later"
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod otool_disasm_flag_tests {
    use super::{otool_args_want_llvm_disasm, otool_classic_wants_llvm_disasm};
    use std::path::Path;

    #[test]
    fn detects_text_plus_verbose() {
        assert!(otool_args_want_llvm_disasm(&[
            "otool-classic".into(),
            "-t".into(),
            "-v".into(),
            "a".into()
        ]));
        assert!(otool_args_want_llvm_disasm(&["-tv".into(), "a".into()]));
        assert!(otool_args_want_llvm_disasm(&["-x".into(), "-V".into()]));
        assert!(!otool_args_want_llvm_disasm(&["-t".into(), "a".into()]));
        assert!(!otool_args_want_llvm_disasm(&["-h".into(), "a".into()]));
    }

    #[test]
    fn only_classic_binary() {
        let argv = ["-t".into(), "-v".into()];
        assert!(otool_classic_wants_llvm_disasm(
            Path::new("/usr/bin/otool-classic"),
            &argv
        ));
        assert!(!otool_classic_wants_llvm_disasm(
            Path::new("/usr/bin/otool"),
            &argv
        ));
    }
}

#[cfg(test)]
mod wait_option_tests {
    use super::host_wait_options;

    #[test]
    fn wait4_options_are_translated_to_host_values() {
        assert_eq!(host_wait_options(0), Some(0));
        assert_eq!(host_wait_options(0x1), Some(libc::WNOHANG));
        assert_eq!(
            host_wait_options(0x1 | 0x2 | 0x10),
            Some(libc::WNOHANG | libc::WUNTRACED | libc::WCONTINUED)
        );
        assert_eq!(host_wait_options(0x20), Some(libc::WNOWAIT));
        // Darwin defines no other wait4 option bits.
        assert_eq!(host_wait_options(0x8), None);
        assert_eq!(host_wait_options(0x4000_0000), None);
    }
}
