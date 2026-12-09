//! Host OS primitives and fat Mach-O helpers.
//!
//! The **only** crate-level home for most libc I/O and
//! memory syscalls used by the translator.
//!
//! Call sites should prefer these wrappers so `unsafe` does not scatter across
//! BSD handlers. Each function documents the ownership / validity contract.
#![allow(unsafe_code)]

pub mod fat_thin;
#[cfg(target_os = "linux")]
pub mod xattr;
#[cfg(not(target_os = "linux"))]
#[path = "xattr_stub.rs"]
pub mod xattr;

/// Sign `value` with a process pointer-auth key (0=IA, 1=IB, 2=DA, 3=DB).
///
/// Arm64e chained fixups store authenticated GOT/DATA slots. The guest later
/// runs `AUT*`; signing here uses the same process keys so that succeeds.
#[must_use]
pub fn ptrauth_sign(value: u64, discriminator: u64, key: u8) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: live `kh run` is Apple Silicon (FEAT_PAuth).
        unsafe { ptrauth_sign_paca(value, discriminator, key) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (discriminator, key);
        value
    }
}

/// `paca` is not on by default for `aarch64-unknown-linux-gnu`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "paca", enable = "pacg")]
unsafe fn ptrauth_sign_paca(value: u64, discriminator: u64, key: u8) -> u64 {
    let mut ptr = value;
    // SAFETY: PAC* only rewrites the destination register.
    unsafe {
        match key {
            0 => core::arch::asm!(
                "pacia {ptr}, {disc}",
                ptr = inout(reg) ptr,
                disc = in(reg) discriminator,
                options(nomem, nostack, preserves_flags)
            ),
            1 => core::arch::asm!(
                "pacib {ptr}, {disc}",
                ptr = inout(reg) ptr,
                disc = in(reg) discriminator,
                options(nomem, nostack, preserves_flags)
            ),
            2 => core::arch::asm!(
                "pacda {ptr}, {disc}",
                ptr = inout(reg) ptr,
                disc = in(reg) discriminator,
                options(nomem, nostack, preserves_flags)
            ),
            3 => core::arch::asm!(
                "pacdb {ptr}, {disc}",
                ptr = inout(reg) ptr,
                disc = in(reg) discriminator,
                options(nomem, nostack, preserves_flags)
            ),
            _ => {}
        }
    }
    ptr
}

/// Blend a slot address into a 16-bit diversity (Apple `ptrauth` mix).
#[must_use]
pub fn ptrauth_blend(slot_va: u64, diversity: u16) -> u64 {
    (slot_va & 0x0000_ffff_ffff_ffff) | (u64::from(diversity) << 48)
}

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::ptr;

/// Linux `MAP_FIXED_NOREPLACE` (do not clobber existing maps).
#[cfg(target_os = "linux")]
pub const MAP_FIXED_NOREPLACE: libc::c_int = 0x100_000;

/// Preferred fixed-map flag for this host.
#[must_use]
pub fn fixed_map_flag() -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        MAP_FIXED_NOREPLACE
    }
    #[cfg(not(target_os = "linux"))]
    {
        libc::MAP_FIXED
    }
}

/// Host page size in bytes, or `None` if `sysconf` fails.
#[must_use]
pub fn page_size() -> Option<usize> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` returns a scalar; no memory is touched.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw <= 0 {
        return None;
    }
    usize::try_from(raw).ok()
}

/// Physical page count from `sysconf(_SC_PHYS_PAGES)`, when available.
#[must_use]
pub fn phys_pages() -> Option<u64> {
    // SAFETY: scalar sysconf; no memory is touched.
    let raw = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    if raw <= 0 {
        return None;
    }
    u64::try_from(raw).ok()
}

/// Best-effort host RAM size in bytes.
#[must_use]
pub fn phys_mem_bytes() -> u64 {
    match (phys_pages(), page_size()) {
        (Some(pages), Some(page)) => {
            let s = u64::try_from(page).unwrap_or(0);
            pages.saturating_mul(s).max(64 * 1024 * 1024)
        }
        _ => 8 * 1024 * 1024 * 1024, // 8 GiB fallback
    }
}

/// Close a host file descriptor. Errors are ignored (best-effort cleanup).
pub fn close_fd(fd: RawFd) {
    // SAFETY: caller owned `fd` and will not use it after this call.
    unsafe {
        let _ = libc::close(fd);
    }
}

/// Duplicate a host fd. Returns the new fd or `None` on failure.
#[must_use]
pub fn dup_fd(fd: RawFd) -> Option<RawFd> {
    // SAFETY: `fd` is a live host descriptor.
    let rc = unsafe { libc::dup(fd) };
    if rc < 0 { None } else { Some(rc) }
}

/// `dup2(old, new)` on the host. Returns `new` or `None` on failure.
#[must_use]
pub fn dup2_fd(old: RawFd, new: RawFd) -> Option<RawFd> {
    // SAFETY: both fds are valid host descriptors for the duration of the call.
    let rc = unsafe { libc::dup2(old, new) };
    if rc < 0 { None } else { Some(rc) }
}

/// Host `fork`. Returns `Ok(pid)` where pid is 0 in the child, or `Err(errno)`.
pub fn fork_process() -> Result<i32, i32> {
    // SAFETY: Linux fork; only the calling thread is duplicated.
    let rc = unsafe { libc::fork() };
    if rc < 0 { Err(last_errno()) } else { Ok(rc) }
}

/// Host `waitpid`. Returns `(pid, status)` or `Err(errno)`. `pid == 0` with
/// `WNOHANG` means no child ready.
pub fn wait_pid(pid: i32, options: i32) -> Result<(i32, i32), i32> {
    let mut status: libc::c_int = 0;
    // SAFETY: status is stack-local; waitpid is well-defined.
    let rc = unsafe { libc::waitpid(pid, &raw mut status, options) };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok((rc, status))
    }
}

/// Host `execve` with owned C strings (never returns on success).
///
/// # Safety
///
/// `argv` and `envp` must be NULL-terminated arrays of valid C strings; this
/// process image is replaced on success.
pub unsafe fn execve_host(
    path: &std::ffi::CStr,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
) -> i32 {
    // SAFETY: caller guarantees NUL-terminated argv/envp; path is a CStr.
    let rc = unsafe { libc::execve(path.as_ptr(), argv.as_ptr().cast(), envp.as_ptr().cast()) };
    let _ = rc;
    last_errno()
}

/// Host `posix_spawn` without forking this process's address space.
///
/// Prefer this over guest `fork`+`execve` when the parent has large mappings
/// (CLT tools): CoW of a 100+ MiB guest image is pure tax before the child
/// replaces itself with nested `kh`.
///
/// # Safety
///
/// `argv` / `envp` must be NULL-terminated C string pointer arrays (as for
/// `execve`). On success returns the child pid; on failure returns `Err(errno)`.
pub unsafe fn posix_spawn_host(
    path: &std::ffi::CStr,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
) -> Result<i32, i32> {
    // SAFETY: forwarded contract.
    unsafe { posix_spawn_host_with(path, argv, envp, None) }
}

/// [`posix_spawn_host`] with optional file actions / attributes.
///
/// # Safety
///
/// Same as [`posix_spawn_host`].
pub unsafe fn posix_spawn_host_with(
    path: &std::ffi::CStr,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
    plan: Option<&SpawnPlan>,
) -> Result<i32, i32> {
    let mut pid: libc::pid_t = 0;
    let (fa, attr) = plan.map_or((core::ptr::null(), core::ptr::null()), |p| {
        (&raw const p.fa, &raw const p.attr)
    });
    // Linux libc wants `*const *mut c_char`; our slices are `*const *const`.
    // SAFETY: argv/envp are live NUL-terminated arrays for the duration of the
    // call; `fa`/`attr` are null or point into a live `SpawnPlan`.
    let rc = unsafe {
        libc::posix_spawn(
            &raw mut pid,
            path.as_ptr(),
            fa,
            attr,
            argv.as_ptr().cast_mut().cast(),
            envp.as_ptr().cast_mut().cast(),
        )
    };
    if rc != 0 { Err(rc) } else { Ok(pid) }
}

/// Applies `how` (`libc::SIG_BLOCK` / `SIG_UNBLOCK` / `SIG_SETMASK`) to the
/// calling thread's signal mask. Pending unblocked signals are delivered before
/// this returns.
pub fn thread_sigmask(how: i32, signals: &[i32]) -> Result<(), i32> {
    // SAFETY: `set` is a local, filled before use; the old mask is not requested.
    unsafe {
        let mut set: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for &sig in signals {
            libc::sigaddset(&raw mut set, sig);
        }
        let rc = libc::pthread_sigmask(how, &raw const set, core::ptr::null_mut());
        if rc == 0 { Ok(()) } else { Err(rc) }
    }
}

/// Host signal numbers currently blocked on the calling thread (`None` if the
/// mask cannot be read).
pub fn blocked_signals() -> Option<Vec<i32>> {
    // SAFETY: `cur` is a local; a null `set` only queries the mask.
    unsafe {
        let mut cur: libc::sigset_t = core::mem::zeroed();
        if libc::pthread_sigmask(libc::SIG_BLOCK, core::ptr::null(), &raw mut cur) != 0 {
            return None;
        }
        Some(
            (1..64)
                .filter(|&sig| libc::sigismember(&raw const cur, sig) == 1)
                .collect(),
        )
    }
}

/// Host signal numbers pending for the calling thread or the process.
pub fn pending_signals() -> Option<Vec<i32>> {
    // SAFETY: `cur` is a local filled by `sigpending`.
    unsafe {
        let mut cur: libc::sigset_t = core::mem::zeroed();
        if libc::sigpending(&raw mut cur) != 0 {
            return None;
        }
        Some(
            (1..64)
                .filter(|&sig| libc::sigismember(&raw const cur, sig) == 1)
                .collect(),
        )
    }
}

/// `sigsuspend`: waits with the mask `signals` until a handled signal arrives.
/// Returns the errno (`EINTR` after a handler ran).
pub fn sigsuspend(signals: &[i32]) -> i32 {
    // SAFETY: `set` is a local, filled before use.
    unsafe {
        let mut set: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for &sig in signals {
            libc::sigaddset(&raw mut set, sig);
        }
        libc::sigsuspend(&raw const set);
    }
    last_errno()
}

/// `sigwait` on a set of host signals; returns the signal taken.
pub fn sigwait(signals: &[i32]) -> Result<i32, i32> {
    // SAFETY: `set` is a local, filled before use.
    unsafe {
        let mut set: libc::sigset_t = core::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for &sig in signals {
            libc::sigaddset(&raw mut set, sig);
        }
        let mut got: libc::c_int = 0;
        let rc = libc::sigwait(&raw const set, &raw mut got);
        if rc == 0 { Ok(got) } else { Err(rc) }
    }
}

/// Sends `sig` to the host thread `tid` of this process (`sig` 0 only checks).
pub fn tgkill(tid: i32, sig: i32) -> Result<(), i32> {
    // SAFETY: plain syscall on a thread id of this process.
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, sig) };
    #[cfg(not(target_os = "linux"))]
    let rc = {
        let _ = (tid, sig);
        -1_i64
    };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `(interval_sec, interval_usec, value_sec, value_usec)` of an interval timer.
pub type ItimerSpec = (i64, i64, i64, i64);

/// Host `setitimer` (`which`: 0 real, 1 virtual, 2 prof). With `new = None`
/// only reads the timer (`getitimer`). Returns the previous setting.
// `timeval` / `timespec` field widths differ per target (`time_t`, `suseconds_t`).
#[allow(clippy::as_conversions, clippy::useless_conversion)]
#[allow(clippy::cast_possible_truncation)]
pub fn itimer(which: i32, new: Option<ItimerSpec>) -> Result<ItimerSpec, i32> {
    let host_which = match which {
        0 => libc::ITIMER_REAL,
        1 => libc::ITIMER_VIRTUAL,
        2 => libc::ITIMER_PROF,
        _ => return Err(libc::EINVAL),
    };
    // SAFETY: zeroed itimerval is valid; both calls get live local pointers.
    unsafe {
        let mut old: libc::itimerval = core::mem::zeroed();
        let rc = if let Some((is, iu, vs, vu)) = new {
            let mut n: libc::itimerval = core::mem::zeroed();
            n.it_interval.tv_sec = is as _;
            n.it_interval.tv_usec = iu as _;
            n.it_value.tv_sec = vs as _;
            n.it_value.tv_usec = vu as _;
            libc::setitimer(host_which, &raw const n, &raw mut old)
        } else {
            libc::getitimer(host_which, &raw mut old)
        };
        if rc != 0 {
            return Err(last_errno());
        }
        Ok((
            i64::from(old.it_interval.tv_sec),
            i64::from(old.it_interval.tv_usec),
            i64::from(old.it_value.tv_sec),
            i64::from(old.it_value.tv_usec),
        ))
    }
}

/// Host `nanosleep`. On `EINTR` returns the unslept `(sec, nsec)`.
#[allow(clippy::as_conversions, clippy::useless_conversion)]
pub fn nanosleep(sec: i64, nsec: i64) -> Result<(), (i32, i64, i64)> {
    // SAFETY: zeroed timespecs are valid; pointers are live locals.
    unsafe {
        let mut req: libc::timespec = core::mem::zeroed();
        req.tv_sec = sec as _;
        req.tv_nsec = nsec as _;
        let mut rem: libc::timespec = core::mem::zeroed();
        if libc::nanosleep(&raw const req, &raw mut rem) == 0 {
            Ok(())
        } else {
            Err((last_errno(), i64::from(rem.tv_sec), i64::from(rem.tv_nsec)))
        }
    }
}

/// Stops the calling process until `SIGCONT` (a `POSIX_SPAWN_START_SUSPENDED` child).
pub fn stop_self() {
    // SAFETY: plain signal to ourselves.
    unsafe {
        libc::raise(libc::SIGSTOP);
    }
}

/// Ends this process the way a reaped child ended (`status` is a host wait
/// status): same exit code, or the same fatal signal. Never returns.
pub fn exit_like(status: i32) -> ! {
    // SAFETY: restoring the default action and re-raising a fatal signal, then
    // `_exit`; no Rust state is used afterwards.
    unsafe {
        if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            libc::signal(sig, libc::SIG_DFL);
            let mut set: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            libc::sigaddset(&raw mut set, sig);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, core::ptr::null_mut());
            libc::raise(sig);
            libc::_exit(128_i32.saturating_add(sig))
        }
        libc::_exit(libc::WEXITSTATUS(status))
    }
}

/// Sets a host signal disposition to ignore (`true`) or default (`false`).
pub fn set_signal_ignored(sig: i32, ignore: bool) {
    let handler = if ignore { libc::SIG_IGN } else { libc::SIG_DFL };
    // SAFETY: SIG_IGN/SIG_DFL are always valid handlers; callers never pass the
    // translator's fault signals (see `signum::is_fault_signal`).
    unsafe {
        libc::signal(sig, handler);
    }
}

/// Disables core dumps for this process (Darwin writes none by default; a Linux
/// host would otherwise litter `core` files when a guest aborts).
pub fn disable_core_dumps() {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid rlimit; lowering the limit is always permitted.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &raw const zero);
    }
}

/// Sends `sig` to the calling process (blocked → pending, ignored → dropped,
/// default action applied by the kernel).
pub fn raise_signal(sig: i32) -> Result<(), i32> {
    // SAFETY: plain libc call.
    let rc = unsafe { libc::raise(sig) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// The process group this process leads or belongs to.
pub fn own_pgrp() -> i32 {
    // SAFETY: plain libc query.
    unsafe { libc::getpgrp() }
}

/// `kill(2)` on a host pid / process group (negative pid). Caller has checked
/// that the target belongs to this guest.
pub fn kill_pid(pid: i32, sig: i32) -> Result<(), i32> {
    // SAFETY: plain libc call; target authorised by the caller.
    let rc = unsafe { libc::kill(pid, sig) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Owned host `posix_spawn` file actions and attributes (destroyed on drop).
pub struct SpawnPlan {
    fa: libc::posix_spawn_file_actions_t,
    attr: libc::posix_spawnattr_t,
}

fn spawn_rc(rc: libc::c_int) -> Result<(), i32> {
    if rc == 0 { Ok(()) } else { Err(rc) }
}

impl SpawnPlan {
    /// Empty plan. `Err(errno)` if the host cannot allocate.
    pub fn new() -> Result<Self, i32> {
        // SAFETY: both objects are initialised below before any other use; on
        // partial failure the initialised one is destroyed.
        unsafe {
            let mut fa: libc::posix_spawn_file_actions_t = core::mem::zeroed();
            spawn_rc(libc::posix_spawn_file_actions_init(&raw mut fa))?;
            let mut attr: libc::posix_spawnattr_t = core::mem::zeroed();
            if let Err(e) = spawn_rc(libc::posix_spawnattr_init(&raw mut attr)) {
                libc::posix_spawn_file_actions_destroy(&raw mut fa);
                return Err(e);
            }
            Ok(Self { fa, attr })
        }
    }

    /// Child closes `fd`.
    pub fn add_close(&mut self, fd: i32) -> Result<(), i32> {
        // SAFETY: `self.fa` is initialised.
        spawn_rc(unsafe { libc::posix_spawn_file_actions_addclose(&raw mut self.fa, fd) })
    }

    /// Child `dup2(src, dst)`.
    pub fn add_dup2(&mut self, src: i32, dst: i32) -> Result<(), i32> {
        // SAFETY: `self.fa` is initialised.
        spawn_rc(unsafe { libc::posix_spawn_file_actions_adddup2(&raw mut self.fa, src, dst) })
    }

    /// Child opens `path` onto `fd`.
    #[allow(clippy::unnecessary_fallible_conversions)] // `mode_t` width differs per host
    pub fn add_open(
        &mut self,
        fd: i32,
        path: &std::ffi::CStr,
        flags: i32,
        mode: u32,
    ) -> Result<(), i32> {
        let mode = libc::mode_t::try_from(mode).map_err(|_| libc::EINVAL)?;
        // SAFETY: `self.fa` is initialised; libc copies `path`.
        spawn_rc(unsafe {
            libc::posix_spawn_file_actions_addopen(&raw mut self.fa, fd, path.as_ptr(), flags, mode)
        })
    }

    /// Host `POSIX_SPAWN_*` flag bits plus the data they refer to.
    pub fn set_attr(
        &mut self,
        host_flags: i16,
        pgroup: i32,
        sigmask: &[i32],
        sigdefault: &[i32],
    ) -> Result<(), i32> {
        // SAFETY: `self.attr` is initialised; sigsets are local and filled before use.
        unsafe {
            spawn_rc(libc::posix_spawnattr_setflags(
                &raw mut self.attr,
                host_flags,
            ))?;
            spawn_rc(libc::posix_spawnattr_setpgroup(&raw mut self.attr, pgroup))?;
            let mut set: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            for &sig in sigmask {
                libc::sigaddset(&raw mut set, sig);
            }
            spawn_rc(libc::posix_spawnattr_setsigmask(
                &raw mut self.attr,
                &raw const set,
            ))?;
            libc::sigemptyset(&raw mut set);
            for &sig in sigdefault {
                libc::sigaddset(&raw mut set, sig);
            }
            spawn_rc(libc::posix_spawnattr_setsigdefault(
                &raw mut self.attr,
                &raw const set,
            ))
        }
    }
}

impl Drop for SpawnPlan {
    fn drop(&mut self) {
        // SAFETY: both were initialised in `new` and are destroyed exactly once.
        unsafe {
            libc::posix_spawn_file_actions_destroy(&raw mut self.fa);
            libc::posix_spawnattr_destroy(&raw mut self.attr);
        }
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn socklen_of(len: usize) -> Option<libc::socklen_t> {
    libc::socklen_t::try_from(len).ok()
}

/// `pipe(2)` — returns `(read_fd, write_fd)` or `None` on failure.
///
/// Both ends are set `O_NONBLOCK|O_CLOEXEC`. Freestanding curl/c-ares often
/// `poll` then `read` the wakeup pipe; a **blocking** host pipe deadlocks the
/// single-threaded guest when nothing is readable yet (tier1 hang).
///
/// Darwin default is blocking; guest-visible semantics are tracked in
/// [`crate::process::fd_guest_nonblock`]. I/O waits on `EAGAIN` until the guest
/// sets `O_NONBLOCK` via `fcntl`. Nested helpers also call
/// [`crate::process::normalize_stdio_pipes_blocking`] so inherited command
/// pipes behave as Darwin blocking stdin/stdout.
#[must_use]
pub fn pipe_fds() -> Option<(RawFd, RawFd)> {
    let mut fds = [0_i32; 2];
    // Prefer pipe2 when available (Linux).
    #[cfg(target_os = "linux")]
    {
        // SAFETY: stack buffer of two ints for the kernel to fill.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return None;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: stack buffer of two ints for the kernel to fill.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return None;
        }
        for fd in fds {
            set_nonblock(fd);
            // SAFETY: freshly created pipe ends.
            unsafe {
                let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
    }
    match (fds.first().copied(), fds.get(1).copied()) {
        (Some(r), Some(w)) => Some((r, w)),
        _ => None,
    }
}

/// Block until `fd` is readable, hung-up, or errored. `timeout_ms` as in
/// `poll(2)` (`-1` = forever). Returns `true` if any interesting revent.
#[must_use]
pub fn poll_fd_readable(fd: RawFd, timeout_ms: i32) -> bool {
    poll_fd(fd, libc::POLLIN, timeout_ms)
}

/// Block until `fd` is writable, hung-up, or errored.
#[must_use]
pub fn poll_fd_writable(fd: RawFd, timeout_ms: i32) -> bool {
    poll_fd(fd, libc::POLLOUT, timeout_ms)
}

/// Like [`poll_fd_readable`] with no timeout, but returns `None` when a guest
/// signal handler is waiting to run (the caller reports `EINTR`).
#[must_use]
pub fn poll_fd_readable_intr(fd: RawFd) -> Option<bool> {
    poll_fd_intr(fd, libc::POLLIN)
}

/// Writable counterpart of [`poll_fd_readable_intr`].
#[must_use]
pub fn poll_fd_writable_intr(fd: RawFd) -> Option<bool> {
    poll_fd_intr(fd, libc::POLLOUT)
}

fn poll_fd_intr(fd: RawFd, events: libc::c_short) -> Option<bool> {
    poll_fd_intr_timeout(fd, events, -1)
}

/// Wait for a socket to become readable or writable for at most `timeout_ms`
/// (`-1` = forever). `None` means a guest signal handler is due (report `EINTR`);
/// `Some(false)` means the wait timed out.
#[must_use]
pub fn poll_fd_wait_intr(fd: RawFd, write: bool, timeout_ms: i32) -> Option<bool> {
    let events = if write { libc::POLLOUT } else { libc::POLLIN };
    poll_fd_intr_timeout(fd, events, timeout_ms)
}

fn poll_fd_intr_timeout(fd: RawFd, events: libc::c_short, timeout_ms: i32) -> Option<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        // SAFETY: single pollfd on the stack; fd is a live host descriptor.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                if crate::cpu::guest_signals::KH_SIG_PENDING
                    .load(std::sync::atomic::Ordering::Acquire)
                    != 0
                {
                    return None;
                }
                continue;
            }
            return Some(false);
        }
        let interest = events | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
        return Some(rc > 0 && pfd.revents & interest != 0);
    }
}

/// Block until `fd` is readable **or** writable (TLS may need both).
#[must_use]
pub fn poll_fd_io(fd: RawFd, timeout_ms: i32) -> bool {
    poll_fd(fd, libc::POLLIN | libc::POLLOUT, timeout_ms)
}

fn poll_fd(fd: RawFd, events: libc::c_short, timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        // SAFETY: single pollfd on the stack; fd is a live host descriptor.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
            return false;
        }
        if rc == 0 {
            return false;
        }
        let interest = events | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
        return pfd.revents & interest != 0;
    }
}

/// Mark a host fd non-blocking (best-effort).
fn set_nonblock(fd: RawFd) {
    // SAFETY: live fd from socket/accept/pipe.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
}

/// Clear host `O_NONBLOCK` (best-effort). Used for nested-helper stdio pipes.
pub fn clear_nonblock(fd: RawFd) {
    // SAFETY: live fd.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
    }
}

/// `true` when `fd` is a FIFO/pipe (`S_IFIFO`).
#[must_use]
pub fn fd_is_fifo(fd: RawFd) -> bool {
    // SAFETY: fstat on a live fd.
    unsafe {
        let mut st: libc::stat = core::mem::zeroed();
        if libc::fstat(fd, &raw mut st) != 0 {
            return false;
        }
        (st.st_mode & libc::S_IFMT) == libc::S_IFIFO
    }
}

/// `socket(domain, type, protocol)` — host libc. Returns the host fd or the host errno.
///
/// Sockets are forced `O_NONBLOCK`. Curl/c-ares (and the multi interface)
/// expect non-blocking I/O; a blocking `recv` on a keep-alive TCP socket after
/// the response body is complete hangs the guest forever (clean-exit G3).
pub fn socket(domain: libc::c_int, ty: libc::c_int, protocol: libc::c_int) -> Result<RawFd, i32> {
    // SAFETY: standard socket(2). Strip Darwin-only type flags if any sneak in;
    // Linux SOCK_NONBLOCK/CLOEXEC bits differ and are applied via fcntl below.
    let ty_plain = ty & 0xf;
    let rc = unsafe { libc::socket(domain, ty_plain, protocol) };
    if rc < 0 {
        return Err(last_errno());
    }
    set_nonblock(rc);
    // SAFETY: freshly created socket.
    unsafe {
        let _ = libc::fcntl(rc, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    Ok(rc)
}

/// `socketpair(domain, type, protocol, sv[2])`.
pub fn socketpair(
    domain: libc::c_int,
    ty: libc::c_int,
    protocol: libc::c_int,
) -> Result<(RawFd, RawFd), i32> {
    let mut sv = [0_i32; 2];
    let ty_plain = ty & 0xf;
    // SAFETY: stack pair for the kernel to fill.
    let rc = unsafe { libc::socketpair(domain, ty_plain, protocol, sv.as_mut_ptr()) };
    if rc != 0 {
        return Err(last_errno());
    }
    set_nonblock(sv[0]);
    set_nonblock(sv[1]);
    // SAFETY: freshly created sockets.
    unsafe {
        let _ = libc::fcntl(sv[0], libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(sv[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    Ok((sv[0], sv[1]))
}

/// `connect(fd, sockaddr_bytes)`.
pub fn connect(fd: RawFd, addr: &[u8]) -> Result<(), i32> {
    let Some(len) = socklen_of(addr.len()) else {
        return Err(libc::EINVAL);
    };
    // SAFETY: `addr` is a valid host buffer for `len` bytes.
    let rc = unsafe { libc::connect(fd, addr.as_ptr().cast(), len) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `bind(fd, sockaddr_bytes)`.
pub fn bind(fd: RawFd, addr: &[u8]) -> Result<(), i32> {
    let Some(len) = socklen_of(addr.len()) else {
        return Err(libc::EINVAL);
    };
    // SAFETY: `addr` is a valid host buffer for `len` bytes.
    let rc = unsafe { libc::bind(fd, addr.as_ptr().cast(), len) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `listen(fd, backlog)`.
pub fn listen(fd: RawFd, backlog: libc::c_int) -> Result<(), i32> {
    // SAFETY: live socket fd.
    let rc = unsafe { libc::listen(fd, backlog) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `accept(fd)` — peer address discarded (curl client path rarely needs it).
pub fn accept(fd: RawFd) -> Result<RawFd, i32> {
    // SAFETY: live listening socket; null addr is allowed by accept(2).
    let rc = unsafe { libc::accept(fd, ptr::null_mut(), ptr::null_mut()) };
    if rc < 0 {
        Err(last_errno())
    } else {
        set_nonblock(rc);
        Ok(rc)
    }
}

/// `accept` with peer sockaddr written into `addr_out` (truncated to buffer len).
///
/// Returns `(new_fd, bytes_written_into_addr_out)`.
pub fn accept_addr(fd: RawFd, addr_out: &mut [u8]) -> Result<(RawFd, usize), i32> {
    let mut alen = socklen_of(addr_out.len()).unwrap_or(0);
    // SAFETY: live socket; `addr_out` is writable for `alen` bytes.
    let rc = unsafe { libc::accept(fd, addr_out.as_mut_ptr().cast(), ptr::addr_of_mut!(alen)) };
    if rc < 0 {
        return Err(last_errno());
    }
    set_nonblock(rc);
    let n = usize::try_from(alen).unwrap_or(0).min(addr_out.len());
    Ok((rc, n))
}

/// `setsockopt(fd, level, optname, value_bytes)`.
pub fn setsockopt(
    fd: RawFd,
    level: libc::c_int,
    optname: libc::c_int,
    value: &[u8],
) -> Result<(), i32> {
    let Some(len) = socklen_of(value.len()) else {
        return Err(libc::EINVAL);
    };
    // SAFETY: live socket; value buffer valid for `len` bytes.
    let rc = unsafe { libc::setsockopt(fd, level, optname, value.as_ptr().cast(), len) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `getsockopt` — writes into `value`, returns updated length.
pub fn getsockopt(
    fd: RawFd,
    level: libc::c_int,
    optname: libc::c_int,
    value: &mut [u8],
) -> Result<usize, i32> {
    let mut len = socklen_of(value.len()).unwrap_or(0);
    // SAFETY: live socket; value buffer writable.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            optname,
            value.as_mut_ptr().cast(),
            ptr::addr_of_mut!(len),
        )
    };
    if rc == 0 {
        Ok(usize::try_from(len).unwrap_or(0).min(value.len()))
    } else {
        Err(last_errno())
    }
}

/// `shutdown(fd, how)`.
pub fn shutdown(fd: RawFd, how: libc::c_int) -> Result<(), i32> {
    // SAFETY: live socket fd.
    let rc = unsafe { libc::shutdown(fd, how) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `sendto` / `send` — optional peer address bytes.
pub fn sendto(
    fd: RawFd,
    buf: &[u8],
    flags: libc::c_int,
    addr: Option<&[u8]>,
) -> Result<usize, i32> {
    let (ap, alen) = if let Some(a) = addr {
        let Some(len) = socklen_of(a.len()) else {
            return Err(libc::EINVAL);
        };
        (a.as_ptr().cast(), len)
    } else {
        (ptr::null(), 0)
    };
    // SAFETY: live fd; buffer valid; optional sockaddr.
    let n = unsafe { libc::sendto(fd, buf.as_ptr().cast(), buf.len(), flags, ap, alen) };
    if n < 0 {
        Err(last_errno())
    } else {
        usize::try_from(n).map_err(|_| libc::EIO)
    }
}

/// `recvfrom` / `recv` — optional peer address out-buffer.
///
/// Returns `(bytes_read, peer_addr_len)` when `addr_out` is `Some`.
pub fn recvfrom(
    fd: RawFd,
    buf: &mut [u8],
    flags: libc::c_int,
    addr_out: Option<&mut [u8]>,
) -> Result<(usize, usize), i32> {
    let (n, peer_len) = if let Some(a) = addr_out {
        let mut alen = socklen_of(a.len()).unwrap_or(0);
        // SAFETY: live fd; buffers valid.
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                flags,
                a.as_mut_ptr().cast(),
                ptr::addr_of_mut!(alen),
            )
        };
        (n, usize::try_from(alen).unwrap_or(0).min(a.len()))
    } else {
        // SAFETY: live fd; buffer valid; null peer.
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                flags,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        (n, 0)
    };
    if n < 0 {
        Err(last_errno())
    } else {
        let nr = usize::try_from(n).map_err(|_| libc::EIO)?;
        Ok((nr, peer_len))
    }
}

/// `getsockname(fd, addr_out)`.
pub fn getsockname(fd: RawFd, addr_out: &mut [u8]) -> Result<usize, i32> {
    let mut alen = socklen_of(addr_out.len()).unwrap_or(0);
    // SAFETY: live socket; buffer writable for `alen` bytes.
    let rc =
        unsafe { libc::getsockname(fd, addr_out.as_mut_ptr().cast(), ptr::addr_of_mut!(alen)) };
    if rc == 0 {
        Ok(usize::try_from(alen).unwrap_or(0).min(addr_out.len()))
    } else {
        Err(last_errno())
    }
}

/// `getpeername(fd, addr_out)`.
pub fn getpeername(fd: RawFd, addr_out: &mut [u8]) -> Result<usize, i32> {
    let mut alen = socklen_of(addr_out.len()).unwrap_or(0);
    // SAFETY: live socket; buffer writable for `alen` bytes.
    let rc =
        unsafe { libc::getpeername(fd, addr_out.as_mut_ptr().cast(), ptr::addr_of_mut!(alen)) };
    if rc == 0 {
        Ok(usize::try_from(alen).unwrap_or(0).min(addr_out.len()))
    } else {
        Err(last_errno())
    }
}

/// What `recvmsg` returned besides the data.
#[derive(Debug, Clone, Copy, Default)]
pub struct RecvMsg {
    pub len: usize,
    pub name_len: usize,
    pub control_len: usize,
    pub flags: i32,
}

/// `sendmsg` with one data buffer, an optional name and raw (host-format) ancillary data.
#[allow(clippy::useless_conversion)] // msghdr field widths differ between host libcs
pub fn sendmsg_bytes(
    fd: RawFd,
    name: Option<&[u8]>,
    data: &[u8],
    control: &[u8],
    flags: libc::c_int,
) -> Result<usize, i32> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: zero is a valid msghdr; the fields below are filled before use.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    if let Some(n) = name {
        msg.msg_name = n.as_ptr().cast_mut().cast();
        msg.msg_namelen = socklen_of(n.len()).ok_or(libc::EINVAL)?;
    }
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !control.is_empty() {
        msg.msg_control = control.as_ptr().cast_mut().cast();
        msg.msg_controllen = control.len().try_into().unwrap_or_default();
    }
    // SAFETY: `msg` points at buffers that outlive the call.
    let n = unsafe { libc::sendmsg(fd, &raw const msg, flags) };
    if n < 0 {
        Err(last_errno())
    } else {
        usize::try_from(n).map_err(|_| libc::EIO)
    }
}

/// `recvmsg` into one data buffer, an optional name buffer and a control buffer.
#[allow(clippy::useless_conversion)] // msghdr field widths differ between host libcs
pub fn recvmsg_bytes(
    fd: RawFd,
    data: &mut [u8],
    name: &mut [u8],
    control: &mut [u8],
    flags: libc::c_int,
) -> Result<RecvMsg, i32> {
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: zero is a valid msghdr; the fields below are filled before use.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    if !name.is_empty() {
        msg.msg_name = name.as_mut_ptr().cast();
        msg.msg_namelen = socklen_of(name.len()).unwrap_or(0);
    }
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !control.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len().try_into().unwrap_or_default();
    }
    // SAFETY: `msg` points at buffers that outlive the call.
    let n = unsafe { libc::recvmsg(fd, &raw mut msg, flags) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(RecvMsg {
        len: usize::try_from(n).map_err(|_| libc::EIO)?,
        name_len: usize::try_from(msg.msg_namelen)
            .unwrap_or(0)
            .min(name.len()),
        control_len: usize::try_from(msg.msg_controllen)
            .unwrap_or(0)
            .min(control.len()),
        flags: msg.msg_flags,
    })
}

/// Socket timeout (`SO_RCVTIMEO` / `SO_SNDTIMEO`) in milliseconds; `-1` when unset.
#[must_use]
#[allow(clippy::useless_conversion)] // timeval field widths differ between host libcs
pub fn sock_timeout_ms(fd: RawFd, write: bool) -> i32 {
    let opt = if write {
        libc::SO_SNDTIMEO
    } else {
        libc::SO_RCVTIMEO
    };
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut len = socklen_of(std::mem::size_of::<libc::timeval>()).unwrap_or(0);
    // SAFETY: `tv` is a writable timeval of `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            (&raw mut tv).cast(),
            ptr::addr_of_mut!(len),
        )
    };
    if rc != 0 || (tv.tv_sec == 0 && tv.tv_usec == 0) {
        return -1;
    }
    let ms = i64::from(tv.tv_sec)
        .saturating_mul(1000)
        .saturating_add(i64::from(tv.tv_usec).checked_div(1000).unwrap_or(0));
    i32::try_from(ms.max(1)).unwrap_or(i32::MAX)
}

/// Host `SO_TYPE` of a socket (`None` if `fd` is not a socket).
#[must_use]
pub fn sock_type(fd: RawFd) -> Option<i32> {
    let mut v: libc::c_int = 0;
    let mut len = socklen_of(std::mem::size_of::<libc::c_int>()).unwrap_or(0);
    // SAFETY: `v` is a writable int.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut v).cast(),
            ptr::addr_of_mut!(len),
        )
    };
    (rc == 0).then_some(v)
}

/// True when the socket has a peer (`getpeername` succeeds).
#[must_use]
pub fn sock_connected(fd: RawFd) -> bool {
    let mut buf = [0_u8; 128];
    getpeername(fd, &mut buf).is_ok()
}

/// Number of bytes waiting in the receive queue (`FIONREAD`).
#[must_use]
pub fn sock_nread(fd: RawFd) -> i32 {
    let mut n: libc::c_int = 0;
    // SAFETY: FIONREAD writes one int.
    let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut n) };
    if rc == 0 { n } else { 0 }
}

/// Deliver `SIGPIPE` to the calling thread (a send on a closed pipe or socket).
pub fn raise_sigpipe() {
    // SAFETY: raising a standard signal on the current thread.
    unsafe {
        libc::raise(libc::SIGPIPE);
    }
}

/// `poll(fds, timeout_ms)` — empty slice sleeps / checks timeout only.
pub fn poll(fds: &mut [libc::pollfd], timeout: libc::c_int) -> Result<i32, i32> {
    let nfds = libc::nfds_t::try_from(fds.len()).unwrap_or(0);
    // SAFETY: `fds` is a valid pollfd array of `nfds` entries (or empty).
    let rc = unsafe {
        libc::poll(
            if fds.is_empty() {
                ptr::null_mut()
            } else {
                fds.as_mut_ptr()
            },
            nfds,
            timeout,
        )
    };
    if rc < 0 { Err(last_errno()) } else { Ok(rc) }
}

/// `lseek` on a host fd.
pub fn lseek_fd(fd: RawFd, offset: i64, whence: libc::c_int) -> Result<i64, i32> {
    // SAFETY: live fd; whence is a SEEK_* constant.
    let rc = unsafe { libc::lseek(fd, offset, whence) };
    if rc < 0 { Err(last_errno()) } else { Ok(rc) }
}

/// `fcntl` with no extra arg (`F_GETFD` / `F_GETFL`).
pub fn fcntl_get(fd: RawFd, cmd: libc::c_int) -> Option<i32> {
    // SAFETY: live fd; cmd is a valid fcntl command.
    let rc = unsafe { libc::fcntl(fd, cmd) };
    if rc < 0 { None } else { Some(rc) }
}

/// `fcntl` with one integer arg (`F_SETFD` / `F_SETFL` / `F_DUPFD`).
pub fn fcntl_set(fd: RawFd, cmd: libc::c_int, arg: libc::c_int) -> Option<i32> {
    // SAFETY: live fd; cmd/arg match the fcntl ABI.
    let rc = unsafe { libc::fcntl(fd, cmd, arg) };
    if rc < 0 { None } else { Some(rc) }
}

/// True when `fd` refers to a character device.
#[must_use]
pub fn is_char_device(fd: RawFd) -> bool {
    fstat_fd(fd).is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFCHR)
}

/// True when `fd` refers to a FIFO (pipe) or a socket.
#[must_use]
pub fn is_fifo_or_socket(fd: RawFd) -> bool {
    fstat_fd(fd).is_some_and(|st| {
        let t = st.st_mode & libc::S_IFMT;
        t == libc::S_IFIFO || t == libc::S_IFSOCK
    })
}

/// Host `(F_RDLCK, F_UNLCK, F_WRLCK)` as the `struct flock` field type
/// (`c_short` there, but `c_int` constants on Linux).
#[must_use]
#[allow(clippy::useless_conversion, clippy::unnecessary_fallible_conversions)]
pub fn host_lock_types() -> (i16, i16, i16) {
    (
        i16::try_from(libc::F_RDLCK).unwrap_or(0),
        i16::try_from(libc::F_UNLCK).unwrap_or(2),
        i16::try_from(libc::F_WRLCK).unwrap_or(1),
    )
}

/// Builds a host `struct flock` (pid 0).
#[must_use]
pub fn new_flock(l_type: i16, l_whence: i16, l_start: i64, l_len: i64) -> libc::flock {
    // SAFETY: an all-zero `struct flock` is valid; the fields are set below.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = l_type;
    lock.l_whence = l_whence;
    lock.l_start = l_start;
    lock.l_len = l_len;
    lock
}

/// `fcntl` record locking (`F_GETLK` / `F_SETLK` / `F_SETLKW`); returns the host `errno`.
pub fn fcntl_lock(fd: RawFd, cmd: libc::c_int, lock: &mut libc::flock) -> Result<(), i32> {
    // SAFETY: live fd; `lock` is a valid `struct flock` for the call.
    let rc = unsafe { libc::fcntl(fd, cmd, std::ptr::from_mut(lock)) };
    if rc < 0 { Err(last_errno()) } else { Ok(()) }
}

/// `fcntl(fd, F_DUPFD[_CLOEXEC], min)`; returns the new host fd or the host `errno`.
pub fn fcntl_dupfd(fd: RawFd, min: libc::c_int) -> Result<RawFd, i32> {
    // SAFETY: live fd.
    let rc = unsafe { libc::fcntl(fd, libc::F_DUPFD, min) };
    if rc < 0 { Err(last_errno()) } else { Ok(rc) }
}

/// `flock(fd, op)`; returns the host `errno` on failure.
pub fn flock_fd(fd: RawFd, op: libc::c_int) -> Result<(), i32> {
    // SAFETY: live fd.
    zero_or_errno(unsafe { libc::flock(fd, op) })
}

/// `open(path, flags, mode)` — prefers libc over `std::fs::OpenOptions` so
/// directories open with `O_RDONLY` (archive walks) and we avoid extra syscalls.
pub fn open_path(path: &std::ffi::CStr, flags: libc::c_int, mode: libc::c_uint) -> Option<RawFd> {
    // SAFETY: path is a valid C string for the duration of the call.
    let rc = unsafe { libc::open(path.as_ptr(), flags, mode) };
    if rc < 0 { None } else { Some(rc) }
}

/// Open a directory as `O_RDONLY|O_DIRECTORY|O_CLOEXEC` (bottle root dirfd, B1).
pub fn open_directory(path: &std::ffi::CStr) -> Option<RawFd> {
    open_path(
        path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )
}

/// `openat(dirfd, path, flags, mode)`.
pub fn openat(
    dirfd: RawFd,
    path: &std::ffi::CStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> Option<RawFd> {
    // SAFETY: dirfd live; path is a valid C string for the duration of the call.
    let rc = unsafe { libc::openat(dirfd, path.as_ptr(), flags, mode) };
    if rc < 0 { None } else { Some(rc) }
}

/// `mkdirat(dirfd, path, mode)` — returns `Ok(())` on success or `EEXIST`.
pub fn mkdirat(dirfd: RawFd, path: &std::ffi::CStr, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: dirfd live; path is a valid C string for the duration of the call.
    let rc = unsafe { libc::mkdirat(dirfd, path.as_ptr(), mode) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        Ok(())
    } else {
        Err(err)
    }
}

/// `fstatat(dirfd, path, …)` — used by B1 bottle-relative `stat`/`lstat`.
pub fn fstatat(dirfd: RawFd, path: &std::ffi::CStr, no_follow: bool) -> Option<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let flags = if no_follow {
        libc::AT_SYMLINK_NOFOLLOW
    } else {
        0
    };
    // SAFETY: dirfd live; path valid C string; stack `stat` buffer.
    let rc = unsafe { libc::fstatat(dirfd, path.as_ptr(), std::ptr::addr_of_mut!(st), flags) };
    if rc == 0 { Some(st) } else { None }
}

/// `faccessat(dirfd, path, F_OK, 0)` — existence check without full path build.
pub fn faccessat_ok(dirfd: RawFd, path: &std::ffi::CStr) -> bool {
    // SAFETY: dirfd live; path valid C string.
    let rc = unsafe { libc::faccessat(dirfd, path.as_ptr(), libc::F_OK, 0) };
    rc == 0
}

/// Write bytes to a host fd (`write(2)`).
pub fn write_fd(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    // SAFETY: fd live; buffer valid for `data.len()` bytes.
    let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(n).map_err(|_| io::Error::other("write returned out-of-range count"))
}

/// Read bytes from a host fd (`read(2)`).
pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    // SAFETY: fd live; buffer valid for `buf.len()` bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(n).map_err(|_| io::Error::other("read returned out-of-range count"))
}

/// `fstat` into a host `stat` buffer.
pub fn fstat_fd(fd: RawFd) -> Option<libc::stat> {
    // SAFETY: live fd; stack buffer is valid for the duration of the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, std::ptr::addr_of_mut!(st)) };
    if rc == 0 { Some(st) } else { None }
}

/// `ftruncate(fd, length)`; returns the host `errno` on failure.
pub fn ftruncate_fd(fd: RawFd, length: i64) -> Result<(), i32> {
    // SAFETY: plain syscall on a descriptor value.
    let rc = unsafe { libc::ftruncate(fd, length) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `fchmod(fd, mode)`; returns the host `errno` on failure.
pub fn fchmod_fd(fd: RawFd, mode: u32) -> Result<(), i32> {
    let mode = libc::mode_t::try_from(mode & 0o7777).unwrap_or(0);
    // SAFETY: plain syscall on a descriptor value.
    let rc = unsafe { libc::fchmod(fd, mode) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `fsync(fd)`; returns the host `errno` on failure.
pub fn fsync_fd(fd: RawFd) -> Result<(), i32> {
    // SAFETY: plain syscall on a descriptor value.
    let rc = unsafe { libc::fsync(fd) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

fn zero_or_errno(rc: libc::c_int) -> Result<(), i32> {
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `unlinkat(dirfd, path, 0)` or, with `dir`, `unlinkat(.., AT_REMOVEDIR)`.
pub fn unlinkat(dirfd: RawFd, path: &std::ffi::CStr, dir: bool) -> Result<(), i32> {
    let flags = if dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: valid C string and descriptor for the duration of the call.
    zero_or_errno(unsafe { libc::unlinkat(dirfd, path.as_ptr(), flags) })
}

/// `mkdirat(dirfd, path, mode)`.
pub fn mkdirat_errno(dirfd: RawFd, path: &std::ffi::CStr, mode: u32) -> Result<(), i32> {
    let mode = libc::mode_t::try_from(mode & 0o7777).unwrap_or(0o777);
    // SAFETY: valid C string and descriptor for the duration of the call.
    zero_or_errno(unsafe { libc::mkdirat(dirfd, path.as_ptr(), mode) })
}

/// `renameat(from_fd, from, to_fd, to)`.
pub fn renameat(
    from_fd: RawFd,
    from: &std::ffi::CStr,
    to_fd: RawFd,
    to: &std::ffi::CStr,
) -> Result<(), i32> {
    // SAFETY: valid C strings and descriptors for the duration of the call.
    zero_or_errno(unsafe { libc::renameat(from_fd, from.as_ptr(), to_fd, to.as_ptr()) })
}

/// `readlinkat(dirfd, path, buf)`; a zero-length buffer still reports errors.
pub fn readlinkat(dirfd: RawFd, path: &std::ffi::CStr, count: usize) -> Result<Vec<u8>, i32> {
    let mut buf = vec![0_u8; count.max(1)];
    // SAFETY: valid C string; buffer writable for `buf.len()` bytes.
    let n = unsafe { libc::readlinkat(dirfd, path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(last_errno());
    }
    buf.truncate(usize::try_from(n).unwrap_or(0).min(count));
    Ok(buf)
}

/// `linkat(from_fd, from, to_fd, to, flags)` (hard link); `follow` resolves a
/// final symlink in `from` (`AT_SYMLINK_FOLLOW`).
pub fn linkat(
    from_fd: RawFd,
    from: &std::ffi::CStr,
    to_fd: RawFd,
    to: &std::ffi::CStr,
    follow: bool,
) -> Result<(), i32> {
    let flags = if follow { libc::AT_SYMLINK_FOLLOW } else { 0 };
    // SAFETY: valid C strings and descriptors for the duration of the call.
    zero_or_errno(unsafe { libc::linkat(from_fd, from.as_ptr(), to_fd, to.as_ptr(), flags) })
}

/// `symlinkat(target, dirfd, path)`.
pub fn symlinkat(target: &std::ffi::CStr, dirfd: RawFd, path: &std::ffi::CStr) -> Result<(), i32> {
    // SAFETY: valid C strings and descriptor for the duration of the call.
    zero_or_errno(unsafe { libc::symlinkat(target.as_ptr(), dirfd, path.as_ptr()) })
}

/// `truncate` through an `openat` so the path may be dirfd-relative.
pub fn truncate_at(dirfd: RawFd, path: &std::ffi::CStr, length: i64) -> Result<(), i32> {
    // SAFETY: valid C string and descriptor; the fd opened here is closed below.
    let fd = unsafe { libc::openat(dirfd, path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_errno());
    }
    let r = ftruncate_fd(fd, length);
    // SAFETY: `fd` was opened above and is closed exactly once.
    unsafe { libc::close(fd) };
    r
}

/// `fchownat(dirfd, path, uid, gid, flags)`; `u32::MAX` leaves an id unchanged.
pub fn fchownat_path(
    dirfd: RawFd,
    path: &std::ffi::CStr,
    uid: u32,
    gid: u32,
    nofollow: bool,
) -> Result<(), i32> {
    let flags = if nofollow {
        libc::AT_SYMLINK_NOFOLLOW
    } else {
        0
    };
    // SAFETY: valid C string and descriptor for the duration of the call.
    zero_or_errno(unsafe { libc::fchownat(dirfd, path.as_ptr(), uid, gid, flags) })
}

/// `fchown(fd, uid, gid)`.
pub fn fchown_fd(fd: RawFd, uid: u32, gid: u32) -> Result<(), i32> {
    // SAFETY: plain syscall on a descriptor value.
    zero_or_errno(unsafe { libc::fchown(fd, uid, gid) })
}

/// `fchdir(fd)`.
pub fn fchdir_fd(fd: RawFd) -> Result<(), i32> {
    // SAFETY: plain syscall on a descriptor value.
    zero_or_errno(unsafe { libc::fchdir(fd) })
}

/// `chdir` to a directory given as `dirfd` + relative path.
pub fn chdir_at(dirfd: RawFd, path: &std::ffi::CStr) -> Result<(), i32> {
    // SAFETY: valid C string and descriptor; the fd opened here is closed below.
    let fd = unsafe {
        libc::openat(
            dirfd,
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(last_errno());
    }
    let r = fchdir_fd(fd);
    // SAFETY: `fd` was opened above and is closed exactly once.
    unsafe { libc::close(fd) };
    r
}

/// Sets the process umask and returns the previous one.
#[must_use]
#[allow(clippy::useless_conversion)] // `mode_t` is `u16` on macOS, `u32` on Linux
pub fn set_umask(mask: u32) -> u32 {
    let mask = libc::mode_t::try_from(mask & 0o777).unwrap_or(0o022);
    // SAFETY: `umask` cannot fail.
    let old = unsafe { libc::umask(mask) };
    u32::from(old)
}

/// Host `timespec` pair for `utimensat`; `None` means "set both to now".
pub type HostTimes = Option<[libc::timespec; 2]>;

/// `utimensat(dirfd, path, times, flags)`.
pub fn utimensat_path(
    dirfd: RawFd,
    path: &std::ffi::CStr,
    times: &HostTimes,
    nofollow: bool,
) -> Result<(), i32> {
    let flags = if nofollow {
        libc::AT_SYMLINK_NOFOLLOW
    } else {
        0
    };
    let ptr = times.as_ref().map_or(std::ptr::null(), |t| t.as_ptr());
    // SAFETY: valid C string; `ptr` is null or points at two timespecs.
    zero_or_errno(unsafe { libc::utimensat(dirfd, path.as_ptr(), ptr, flags) })
}

/// `futimens(fd, times)`.
pub fn futimens_fd(fd: RawFd, times: &HostTimes) -> Result<(), i32> {
    let ptr = times.as_ref().map_or(std::ptr::null(), |t| t.as_ptr());
    // SAFETY: `ptr` is null or points at two timespecs.
    zero_or_errno(unsafe { libc::futimens(fd, ptr) })
}

/// Host `isatty(3)`.
#[must_use]
pub fn isatty(fd: RawFd) -> bool {
    // SAFETY: live fd; `isatty` only inspects the file kind.
    unsafe { libc::isatty(fd) != 0 }
}

/// Host `tcgetattr`.
pub fn tcgetattr(fd: RawFd) -> Result<libc::termios, i32> {
    // SAFETY: live fd; stack `termios` is valid for the call.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::tcgetattr(fd, std::ptr::addr_of_mut!(t)) };
    if rc == 0 { Ok(t) } else { Err(last_errno()) }
}

/// Host `tcsetattr`.
pub fn tcsetattr(fd: RawFd, actions: libc::c_int, termios: &libc::termios) -> Result<(), i32> {
    // SAFETY: live fd; `termios` lives for the call.
    let rc = unsafe { libc::tcsetattr(fd, actions, std::ptr::from_ref(termios)) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Host `tcdrain`.
pub fn tcdrain(fd: RawFd) -> Result<(), i32> {
    // SAFETY: live fd.
    let rc = unsafe { libc::tcdrain(fd) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Host `tcflush`.
pub fn tcflush(fd: RawFd, queue: libc::c_int) -> Result<(), i32> {
    // SAFETY: live fd; `queue` is a `TC*FLUSH` constant.
    let rc = unsafe { libc::tcflush(fd, queue) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Host window size via `TIOCGWINSZ`.
pub fn tiocgwinsz(fd: RawFd) -> Result<libc::winsize, i32> {
    // SAFETY: live fd; stack `winsize` is valid for the call.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, std::ptr::addr_of_mut!(ws)) };
    if rc == 0 { Ok(ws) } else { Err(last_errno()) }
}

/// Host `TIOCSWINSZ`.
pub fn tiocswinsz(fd: RawFd, ws: &libc::winsize) -> Result<(), i32> {
    // SAFETY: live fd; `ws` lives for the call.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, std::ptr::from_ref(ws)) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Host ioctl that writes an `int` (`TIOCGPGRP`, `FIONREAD`, …).
pub fn ioctl_get_int(fd: RawFd, request: libc::c_ulong) -> Result<i32, i32> {
    // SAFETY: live fd; stack `int` matches the ioctl ABI.
    let mut v: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, request, std::ptr::addr_of_mut!(v)) };
    if rc == 0 { Ok(v) } else { Err(last_errno()) }
}

/// Host ioctl that reads an `int` (`TIOCSPGRP`, `FIONBIO`, …).
pub fn ioctl_set_int(fd: RawFd, request: libc::c_ulong, value: i32) -> Result<(), i32> {
    let mut v = value;
    // SAFETY: live fd; stack `int` matches the ioctl ABI.
    let rc = unsafe { libc::ioctl(fd, request, std::ptr::addr_of_mut!(v)) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Host ioctl without an argument (`TIOCEXCL`, `TIOCSBRK`, …).
pub fn ioctl_none(fd: RawFd, request: libc::c_ulong) -> Result<(), i32> {
    // SAFETY: live fd; the request takes no argument.
    let rc = unsafe { libc::ioctl(fd, request) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Whether `fd` is the host `/dev/null` character device.
#[must_use]
pub fn is_dev_null(fd: RawFd) -> bool {
    // SAFETY: zeroed `stat` is a valid out-parameter; `fd` may be any number.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &raw mut st) };
    rc == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFCHR
        && libc::major(st.st_rdev) == 1
        && libc::minor(st.st_rdev) == 3
}

/// Host `TIOCSCTTY` (`steal` is the request argument).
#[allow(clippy::useless_conversion)] // the request type differs per host
pub fn tiocsctty(fd: RawFd, steal: i32) -> Result<(), i32> {
    // SAFETY: live fd; the argument is an integer.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSCTTY.into(), libc::c_int::from(steal)) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Host `tcgetsid`.
pub fn tcgetsid(fd: RawFd) -> Result<i32, i32> {
    // SAFETY: live fd.
    let rc = unsafe { libc::tcgetsid(fd) };
    if rc >= 0 { Ok(rc) } else { Err(last_errno()) }
}

/// Host `tcflow`.
pub fn tcflow(fd: RawFd, action: libc::c_int) -> Result<(), i32> {
    // SAFETY: live fd; `action` is a `TC*` constant.
    let rc = unsafe { libc::tcflow(fd, action) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Number of the slave of a pty master (`TIOCGPTN`); `ENOTTY` for other fds.
#[cfg(target_os = "linux")]
pub fn pty_number(fd: RawFd) -> Result<u32, i32> {
    let mut n: libc::c_uint = 0;
    // SAFETY: live fd; stack `unsigned int` matches the ioctl ABI.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGPTN, std::ptr::addr_of_mut!(n)) };
    if rc == 0 { Ok(n) } else { Err(last_errno()) }
}

/// Number of the slave of a pty master (not available off Linux).
#[cfg(not(target_os = "linux"))]
pub fn pty_number(_fd: RawFd) -> Result<u32, i32> {
    Err(libc::ENOTTY)
}

/// Unlock the slave of a pty master (`TIOCSPTLCK`).
#[cfg(target_os = "linux")]
pub fn pty_unlock(fd: RawFd) -> Result<(), i32> {
    let off: libc::c_int = 0;
    // SAFETY: live fd; stack `int` matches the ioctl ABI.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSPTLCK, std::ptr::from_ref(&off)) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Unlock the slave of a pty master (not available off Linux).
#[cfg(not(target_os = "linux"))]
pub fn pty_unlock(_fd: RawFd) -> Result<(), i32> {
    Err(libc::ENOTTY)
}

/// Host `wait4` with resource usage of the reaped child.
pub fn wait4_rusage(pid: i32, options: i32) -> Result<(i32, i32, [i64; 18]), i32> {
    let mut status: libc::c_int = 0;
    // SAFETY: zeroed `rusage` is a valid value; both outputs are stack-local.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::wait4(pid, &raw mut status, options, &raw mut ru) };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok((rc, status, rusage_array(&ru)))
    }
}

/// Host `cfgetispeed`.
#[must_use]
pub fn cfgetispeed(termios: &libc::termios) -> libc::speed_t {
    // SAFETY: `termios` is a filled host structure.
    unsafe { libc::cfgetispeed(termios) }
}

/// Host `cfgetospeed`.
#[must_use]
pub fn cfgetospeed(termios: &libc::termios) -> libc::speed_t {
    // SAFETY: `termios` is a filled host structure.
    unsafe { libc::cfgetospeed(termios) }
}

/// Host `cfsetispeed`.
pub fn cfsetispeed(termios: &mut libc::termios, speed: libc::speed_t) -> Result<(), i32> {
    // SAFETY: `termios` is a valid host structure.
    let rc = unsafe { libc::cfsetispeed(termios, speed) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Host `cfsetospeed`.
pub fn cfsetospeed(termios: &mut libc::termios, speed: libc::speed_t) -> Result<(), i32> {
    // SAFETY: `termios` is a valid host structure.
    let rc = unsafe { libc::cfsetospeed(termios, speed) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `readlink(path)` into `buf` (no trailing NUL). Returns bytes written or host errno.
pub fn readlink_path(path: &std::ffi::CStr, buf: &mut [u8]) -> Result<usize, i32> {
    if buf.is_empty() {
        return Ok(0);
    }
    // SAFETY: path is a valid C string; buffer is writable for `buf.len()`.
    let n = unsafe { libc::readlink(path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    usize::try_from(n).map_err(|_| libc::EIO)
}

/// `symlink(target, linkpath)`.
pub fn symlink_path(target: &std::ffi::CStr, linkpath: &std::ffi::CStr) -> Result<(), i32> {
    // SAFETY: both are valid C strings for the duration of the call.
    let rc = unsafe { libc::symlink(target.as_ptr(), linkpath.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO))
    }
}

/// `link(existing, newpath)` hard link.
pub fn link_path(existing: &std::ffi::CStr, newpath: &std::ffi::CStr) -> Result<(), i32> {
    // SAFETY: both are valid C strings for the duration of the call.
    let rc = unsafe { libc::link(existing.as_ptr(), newpath.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO))
    }
}

/// Host `gettimeofday` (timezone ignored).
pub fn gettimeofday() -> Option<libc::timeval> {
    // SAFETY: stack timeval; null tz pointer is allowed.
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::gettimeofday(std::ptr::addr_of_mut!(tv), ptr::null_mut()) };
    if rc == 0 { Some(tv) } else { None }
}

/// Host `clock_gettime`.
pub fn clock_gettime(clock_id: libc::clockid_t) -> Option<libc::timespec> {
    // SAFETY: stack timespec; clock_id is a host constant.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(clock_id, std::ptr::addr_of_mut!(ts)) };
    if rc == 0 { Some(ts) } else { None }
}

/// Read-only file-backed mapping of an entire file (lazy page faults).
///
/// Used by the loader to parse and fill guest segments without
/// `fs::read` of multi‑hundred‑MiB containers (demand-paged I/O).
///
/// Dropping unmaps the range. Safe for concurrent shared reads only while
/// this owner is alive (not `Sync`; single-threaded load path).
pub struct MappedFile {
    ptr: *mut u8,
    len: usize,
}

impl std::fmt::Debug for MappedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MappedFile")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

// SAFETY: unique owner of the mapping; no interior mutation after create.
unsafe impl Send for MappedFile {}

impl MappedFile {
    /// `mmap` the whole file `PROT_READ` / `MAP_PRIVATE`. Empty files yield a
    /// zero-length mapping (`as_slice` is empty).
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let len_u64 = file.metadata()?.len();
        let len = usize::try_from(len_u64)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file too large to map"))?;
        if len == 0 {
            return Ok(Self {
                ptr: ptr::null_mut(),
                len: 0,
            });
        }
        let fd = file.as_raw_fd();
        // Lazy faults: do **not** use MAP_POPULATE — parse only needs headers;
        // segment fill touches only file-backed ranges.
        let Some(base) = mmap(None, len, libc::PROT_READ, libc::MAP_PRIVATE, fd, 0) else {
            return Err(io::Error::last_os_error());
        };
        // Mapping keeps its own reference; fd may close with `file` drop.
        Ok(Self { ptr: base, len })
    }

    /// Byte view of the mapped file (or empty).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            return &[];
        }
        // SAFETY: mapping is live, PROT_READ, length is exact file size.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Mapped length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the file was empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            let _ = munmap(self.ptr, self.len);
            self.ptr = ptr::null_mut();
            self.len = 0;
        }
    }
}

/// Anonymous or file-backed `mmap`. Returns host base or `None` on failure.
///
/// When `fixed_addr` is `Some(va)`, the call uses that as the address hint
/// (combine with [`fixed_map_flag`] / `MAP_FIXED` as appropriate).
#[must_use]
pub fn mmap(
    fixed_addr: Option<u64>,
    len: usize,
    prot: libc::c_int,
    flags: libc::c_int,
    fd: RawFd,
    offset: i64,
) -> Option<*mut u8> {
    if len == 0 {
        return None;
    }
    let addr = fixed_addr.map_or(ptr::null_mut(), u64_as_void_ptr);
    // SAFETY: length non-zero; flags/prot valid combinations; fd matches flags;
    // `addr` is either null or a page-aligned VA for fixed placement.
    let raw = unsafe { libc::mmap(addr, len, prot, flags, fd, offset) };
    if raw == libc::MAP_FAILED {
        None
    } else {
        Some(raw.cast())
    }
}

/// `munmap` a mapping previously returned by [`mmap`].
pub fn munmap(ptr: *mut u8, len: usize) -> bool {
    if ptr.is_null() || len == 0 {
        return true;
    }
    // SAFETY: ptr/len came from a successful mmap owned by the caller.
    let rc = unsafe { libc::munmap(ptr.cast(), len) };
    rc == 0
}

/// `mprotect` on a host mapping range.
pub fn mprotect(ptr: *mut u8, len: usize, prot: libc::c_int) -> bool {
    if ptr.is_null() || len == 0 {
        return true;
    }
    // SAFETY: range is a live mapping owned by the caller.
    let rc = unsafe { libc::mprotect(ptr.cast(), len, prot) };
    rc == 0
}

/// `msync` on a host mapping range.
pub fn msync(ptr: *mut u8, len: usize, flags: libc::c_int) -> bool {
    if ptr.is_null() || len == 0 {
        return true;
    }
    // SAFETY: range is a live mapping; flags are MS_* bits.
    let rc = unsafe { libc::msync(ptr.cast(), len, flags) };
    rc == 0
}

/// Pointer address as `u64` (identity guest/host model helpers).
#[must_use]
pub fn ptr_addr_u64(p: *mut u8) -> u64 {
    u64::try_from(p.addr()).unwrap_or(0)
}

/// `u64` address → void pointer (fixed mmap hints).
#[must_use]
pub fn u64_as_void_ptr(addr: u64) -> *mut libc::c_void {
    let u = usize::try_from(addr).unwrap_or(0);
    ptr::with_exposed_provenance_mut::<u8>(u).cast()
}

// ── directory streams (for guest readdir) ───────────────────────────────────

/// Opaque host directory stream (`DIR*`).
#[derive(Debug)]
pub struct HostDir {
    ptr: *mut libc::DIR,
}

// SAFETY: process-wide guest model serializes dir mutation under ProcessState
// write lock; readers never touch `HostDir`.
unsafe impl Send for HostDir {}
// SAFETY: same as `Send` — exclusive dir use under write lock only.
unsafe impl Sync for HostDir {}

impl HostDir {
    /// Open a directory stream on a **duplicate** of `host_fd` (does not own `host_fd`).
    pub fn open_dup(host_fd: RawFd) -> Result<Self, i32> {
        // SAFETY: dup of a live host FD.
        let dup = unsafe { libc::dup(host_fd) };
        if dup < 0 {
            return Err(last_errno_i32());
        }
        // SAFETY: fdopendir takes ownership of `dup`.
        let dir = unsafe { libc::fdopendir(dup) };
        if dir.is_null() {
            let err = last_errno_i32();
            // SAFETY: close the unused dup on failure.
            unsafe {
                libc::close(dup);
            }
            return Err(err);
        }
        Ok(Self { ptr: dir })
    }

    /// Rewinds the stream to the first entry.
    pub fn rewind(&mut self) {
        // SAFETY: `ptr` from fdopendir.
        unsafe { libc::rewinddir(self.ptr) };
    }

    /// Opaque position of the next entry (`telldir`).
    #[must_use]
    pub fn tell(&mut self) -> i64 {
        // SAFETY: `ptr` from fdopendir.
        unsafe { libc::telldir(self.ptr) }
    }

    /// Moves the stream to a position returned by [`HostDir::tell`].
    pub fn seek(&mut self, pos: i64) {
        // SAFETY: `ptr` from fdopendir; `pos` is an opaque cookie.
        unsafe { libc::seekdir(self.ptr, libc::c_long::try_from(pos).unwrap_or(0)) };
    }

    /// Next entry: `(name_bytes, d_type, inode)`. `None` at end of stream.
    pub fn read_next(&mut self) -> Option<(Vec<u8>, u8, u64)> {
        use std::ffi::CStr;
        loop {
            // SAFETY: `ptr` from fdopendir; readdir is the iterator.
            let ent = unsafe { libc::readdir(self.ptr) };
            if ent.is_null() {
                return None;
            }
            // SAFETY: ent valid until next readdir/closedir.
            let d_type = unsafe { (*ent).d_type };
            #[allow(clippy::useless_conversion)] // `d_ino` is `u32` on some hosts
            let ino = u64::from(unsafe { (*ent).d_ino });
            let name_ptr = unsafe { (*ent).d_name.as_ptr() };
            let name = unsafe { CStr::from_ptr(name_ptr) };
            let bytes = name.to_bytes().to_vec();
            if bytes.is_empty() {
                continue;
            }
            return Some((bytes, d_type, ino));
        }
    }
}

impl Drop for HostDir {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: owns DIR* from fdopendir.
            unsafe {
                let _ = libc::closedir(self.ptr);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

fn last_errno_i32() -> i32 {
    let raw = io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(1)
        .unsigned_abs();
    i32::try_from(raw).unwrap_or(1)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod spawn_plan_tests {
    use super::*;
    use std::ffi::CString;

    fn spawn_echo(plan: &SpawnPlan) -> libc::pid_t {
        let path = CString::new("/bin/echo").unwrap();
        let a0 = CString::new("echo").unwrap();
        let a1 = CString::new("hi").unwrap();
        let argv = [a0.as_ptr(), a1.as_ptr(), core::ptr::null()];
        let envp = [core::ptr::null()];
        // SAFETY: NUL-terminated arrays backed by live CStrings.
        unsafe { posix_spawn_host_with(&path, &argv, &envp, Some(plan)) }.expect("spawn")
    }

    #[test]
    fn dup2_action_redirects_child_stdout_into_a_pipe() {
        let mut fds = [0_i32; 2];
        // SAFETY: `fds` has room for two descriptors.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (r, w) = (fds[0], fds[1]);
        let mut plan = SpawnPlan::new().unwrap();
        plan.add_dup2(w, 1).unwrap();
        plan.add_close(r).unwrap();
        let pid = spawn_echo(&plan);
        // SAFETY: both fds are open and owned by this test.
        unsafe { libc::close(w) };
        let mut buf = [0_u8; 16];
        // SAFETY: `buf` is valid for 16 bytes.
        let n = unsafe { libc::read(r, buf.as_mut_ptr().cast(), buf.len()) };
        let mut st = 0;
        // SAFETY: waiting on our own child; closing our own fd.
        unsafe {
            libc::waitpid(pid, &raw mut st, 0);
            libc::close(r);
        }
        assert_eq!(n, 3);
        assert_eq!(&buf[..3], b"hi\n");
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
    }

    #[test]
    fn setpgroup_attribute_puts_child_in_its_own_group() {
        let mut plan = SpawnPlan::new().unwrap();
        let flags = i16::try_from(libc::POSIX_SPAWN_SETPGROUP).unwrap();
        plan.set_attr(flags, 0, &[], &[]).unwrap();
        let pid = spawn_echo(&plan);
        // SAFETY: querying/reaping our own child.
        let pgid = unsafe { libc::getpgid(pid) };
        let mut st = 0;
        unsafe { libc::waitpid(pid, &raw mut st, 0) };
        // The child may already be reaped-able (pgid -1) only if it exited and
        // was collected; getpgid before waitpid sees it as a zombie.
        assert_eq!(pgid, pid);
    }
}

/// File metadata in a platform-neutral shape (what a Darwin `stat64` needs).
#[derive(Debug, Clone, Copy, Default)]
pub struct HostStat {
    pub dev: (u32, u32),
    pub mode: u32,
    pub nlink: u64,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub rdev: (u32, u32),
    /// `(seconds, nanoseconds)`.
    pub atime: (i64, i64),
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
    /// Birth time when the host reports one.
    pub btime: Option<(i64, i64)>,
    pub size: u64,
    pub blocks: u64,
    pub blksize: u32,
}

/// Stat of `path` relative to `dirfd` (`AT_SYMLINK_NOFOLLOW` through `nofollow`).
/// With `empty_path`, `path` is ignored and `dirfd` itself is described.
/// Returns the host `errno` on failure.
pub fn stat_at(
    dirfd: RawFd,
    path: &std::ffi::CStr,
    nofollow: bool,
    empty_path: bool,
) -> Result<HostStat, i32> {
    #[cfg(target_os = "linux")]
    {
        let mut flags = 0;
        if nofollow {
            flags |= libc::AT_SYMLINK_NOFOLLOW;
        }
        if empty_path {
            flags |= libc::AT_EMPTY_PATH;
        }
        // SAFETY: zeroed `statx` is a valid output buffer; arguments are valid for the call.
        unsafe {
            let mut st: libc::statx = std::mem::zeroed();
            let rc = libc::statx(
                dirfd,
                path.as_ptr(),
                flags,
                libc::STATX_BASIC_STATS | libc::STATX_BTIME,
                std::ptr::addr_of_mut!(st),
            );
            if rc != 0 {
                return Err(last_errno());
            }
            let ts = |t: libc::statx_timestamp| (t.tv_sec, i64::from(t.tv_nsec));
            Ok(HostStat {
                dev: (st.stx_dev_major, st.stx_dev_minor),
                mode: u32::from(st.stx_mode),
                nlink: u64::from(st.stx_nlink),
                ino: st.stx_ino,
                uid: st.stx_uid,
                gid: st.stx_gid,
                rdev: (st.stx_rdev_major, st.stx_rdev_minor),
                atime: ts(st.stx_atime),
                mtime: ts(st.stx_mtime),
                ctime: ts(st.stx_ctime),
                btime: (st.stx_mask & libc::STATX_BTIME != 0).then(|| ts(st.stx_btime)),
                size: st.stx_size,
                blocks: st.stx_blocks,
                blksize: st.stx_blksize,
            })
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Development hosts (macOS): same shape from `fstatat`.
        let mut flags = 0;
        if nofollow {
            flags |= libc::AT_SYMLINK_NOFOLLOW;
        }
        // SAFETY: zeroed `stat` is a valid output buffer; arguments are valid.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            // No AT_EMPTY_PATH off Linux: an empty path means "the fd itself".
            let rc = if empty_path && path.to_bytes().is_empty() {
                libc::fstat(dirfd, std::ptr::addr_of_mut!(st))
            } else {
                libc::fstatat(dirfd, path.as_ptr(), std::ptr::addr_of_mut!(st), flags)
            };
            if rc != 0 {
                return Err(last_errno());
            }
            let split = |d: libc::dev_t| {
                (
                    u32::try_from(libc::major(d)).unwrap_or(0),
                    u32::try_from(libc::minor(d)).unwrap_or(0),
                )
            };
            Ok(HostStat {
                dev: split(st.st_dev),
                mode: u32::from(st.st_mode),
                nlink: u64::from(st.st_nlink),
                ino: st.st_ino,
                uid: st.st_uid,
                gid: st.st_gid,
                rdev: split(st.st_rdev),
                atime: (st.st_atime, st.st_atime_nsec),
                mtime: (st.st_mtime, st.st_mtime_nsec),
                ctime: (st.st_ctime, st.st_ctime_nsec),
                btime: None,
                size: u64::try_from(st.st_size).unwrap_or(0),
                blocks: u64::try_from(st.st_blocks).unwrap_or(0),
                blksize: u32::try_from(st.st_blksize).unwrap_or(4096),
            })
        }
    }
}

/// `faccessat(dirfd, path, mode, flags)`; returns the host `errno` on failure.
pub fn faccessat_mode(
    dirfd: RawFd,
    path: &std::ffi::CStr,
    mode: i32,
    flags: i32,
) -> Result<(), i32> {
    // SAFETY: valid C string and descriptor for the duration of the call.
    let rc = unsafe { libc::faccessat(dirfd, path.as_ptr(), mode, flags) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// File system statistics in a platform-neutral shape.
#[derive(Debug, Clone, Default)]
pub struct HostFsStat {
    /// Fundamental block size.
    pub bsize: u64,
    /// Preferred I/O size.
    pub iosize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    /// Linux mount flags (`ST_RDONLY` = 1, `ST_NOSUID` = 2, `ST_NODEV` = 4, `ST_NOEXEC` = 8).
    pub flags: u64,
    /// Linux `f_type` magic (0 when unknown).
    pub magic: i64,
}

#[allow(clippy::useless_conversion)] // field widths differ per platform
fn fs_stat_from(st: &libc::statfs) -> HostFsStat {
    #[cfg(target_os = "linux")]
    {
        HostFsStat {
            bsize: u64::try_from(st.f_frsize).unwrap_or(0),
            iosize: u64::try_from(st.f_bsize).unwrap_or(0),
            blocks: st.f_blocks,
            bfree: st.f_bfree,
            bavail: st.f_bavail,
            files: st.f_files,
            ffree: st.f_ffree,
            flags: 0,
            magic: i64::from(st.f_type),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        HostFsStat {
            bsize: u64::from(st.f_bsize),
            iosize: u64::try_from(st.f_iosize).unwrap_or(0),
            blocks: st.f_blocks,
            bfree: st.f_bfree,
            bavail: st.f_bavail,
            files: st.f_files,
            ffree: st.f_ffree,
            flags: 0,
            magic: 0,
        }
    }
}

/// `fstatfs(fd)`; returns the host `errno` on failure.
pub fn fstatfs_fd(fd: RawFd) -> Result<HostFsStat, i32> {
    // SAFETY: zeroed `statfs` is a valid output buffer; `fd` is passed through.
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        let rc = libc::fstatfs(fd, std::ptr::addr_of_mut!(st));
        if rc == 0 {
            Ok(fs_stat_from(&st))
        } else {
            Err(last_errno())
        }
    }
}

/// `statfs` of a path relative to `dirfd`.
pub fn statfs_at(dirfd: RawFd, path: &std::ffi::CStr) -> Result<HostFsStat, i32> {
    #[cfg(target_os = "linux")]
    let open_flags = libc::O_PATH | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let open_flags = libc::O_RDONLY | libc::O_CLOEXEC;
    // SAFETY: valid C string; the temporary descriptor is closed before returning.
    unsafe {
        let fd = libc::openat(dirfd, path.as_ptr(), open_flags);
        if fd < 0 {
            return Err(last_errno());
        }
        let r = fstatfs_fd(fd);
        libc::close(fd);
        r
    }
}

/// `mkfifoat(dirfd, path, mode)`; returns the host `errno` on failure.
pub fn mkfifoat(dirfd: RawFd, path: &std::ffi::CStr, mode: u32) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: valid C string and descriptor for the duration of the call.
        let rc = unsafe { libc::mkfifoat(dirfd, path.as_ptr(), mode) };
        if rc == 0 { Ok(()) } else { Err(last_errno()) }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dirfd, path, mode);
        Err(libc::ENOSYS)
    }
}

/// `fchmodat(dirfd, path, mode, 0)`; returns the host `errno` on failure.
pub fn fchmodat_path(dirfd: RawFd, path: &std::ffi::CStr, mode: u32) -> Result<(), i32> {
    let mode = libc::mode_t::try_from(mode).unwrap_or(0);
    // SAFETY: valid C string and descriptor for the duration of the call.
    let rc = unsafe { libc::fchmodat(dirfd, path.as_ptr(), mode, 0) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// `fchmodat(dirfd, path, mode, flags)` with optional `AT_SYMLINK_NOFOLLOW`.
pub fn fchmodat_flags(
    dirfd: RawFd,
    path: &std::ffi::CStr,
    mode: u32,
    nofollow: bool,
) -> Result<(), i32> {
    let mode = libc::mode_t::try_from(mode).unwrap_or(0);
    let flags = if nofollow {
        libc::AT_SYMLINK_NOFOLLOW
    } else {
        0
    };
    // SAFETY: valid C string and descriptor for the duration of the call.
    let rc = unsafe { libc::fchmodat(dirfd, path.as_ptr(), mode, flags) };
    if rc == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Strips the pointer-authentication signature (`XPACI`) from a guest code pointer.
///
/// arm64e guests store function pointers signed; the translator runs guest code
/// natively and never authenticates, so it must jump to the plain address.
#[must_use]
pub fn strip_ptrauth_ia(ptr: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let mut p = ptr;
        // SAFETY: `XPACI` only rewrites its register operand.
        unsafe {
            // `XPACLRI` (hint #7) works on the link register and is a NOP on cores
            // without pointer authentication, so no `pauth` target feature is needed.
            std::arch::asm!(
                "mov x30, {p}",
                "hint #7",
                "mov {p}, x30",
                p = inout(reg) p,
                out("lr") _,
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

/// Supplementary group ids (`getgroups`); at most `cap` entries are returned.
pub fn getgroups_host(cap: usize) -> Result<Vec<u32>, i32> {
    // SAFETY: a NULL list with size 0 only queries the count.
    let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if n < 0 {
        return Err(last_errno());
    }
    let mut list = vec![libc::gid_t::default(); usize::try_from(n).unwrap_or(0)];
    if list.is_empty() {
        return Ok(Vec::new());
    }
    // SAFETY: `list` has room for `n` ids.
    let got = unsafe { libc::getgroups(n, list.as_mut_ptr()) };
    if got < 0 {
        return Err(last_errno());
    }
    list.truncate(usize::try_from(got).unwrap_or(0).min(cap));
    Ok(list)
}

/// `getpgid(pid)`.
pub fn getpgid_host(pid: i32) -> Result<i32, i32> {
    // SAFETY: no pointers involved.
    let r = unsafe { libc::getpgid(pid) };
    if r < 0 { Err(last_errno()) } else { Ok(r) }
}

/// `getpriority(which, who)`: the nice value (-20..=19).
#[cfg(target_os = "linux")]
#[allow(clippy::useless_conversion)] // the type of `which` differs between libc targets
pub fn getpriority_host(which: i32, who: u32) -> Result<i32, i32> {
    // The raw call returns `20 - nice`, so -1 is not ambiguous.
    // SAFETY: plain integers.
    let r = unsafe { libc::syscall(libc::SYS_getpriority, which, who) };
    if r < 0 {
        Err(last_errno())
    } else {
        Ok(20_i32.saturating_sub(i32::try_from(r).unwrap_or(20)))
    }
}

/// `getpriority` on a host without the raw call (never used to run guests).
#[cfg(not(target_os = "linux"))]
pub fn getpriority_host(_which: i32, _who: u32) -> Result<i32, i32> {
    Err(libc::ENOSYS)
}

/// `setpriority(which, who, prio)`.
#[cfg(target_os = "linux")]
pub fn setpriority_host(which: i32, who: u32, prio: i32) -> Result<(), i32> {
    // SAFETY: plain integers.
    let r = unsafe { libc::syscall(libc::SYS_setpriority, which, who, prio) };
    if r < 0 { Err(last_errno()) } else { Ok(()) }
}

/// `setpriority` on a host without the raw call (never used to run guests).
#[cfg(not(target_os = "linux"))]
pub fn setpriority_host(_which: i32, _who: u32, _prio: i32) -> Result<(), i32> {
    Err(libc::ENOSYS)
}

/// `getsid(pid)`.
pub fn getsid_host(pid: i32) -> Result<i32, i32> {
    // SAFETY: no pointers involved.
    let r = unsafe { libc::getsid(pid) };
    if r < 0 { Err(last_errno()) } else { Ok(r) }
}

/// `getrusage(who)` as `[utime_s, utime_us, stime_s, stime_us, maxrss_kb,
/// ixrss, idrss, isrss, minflt, majflt, nswap, inblock, oublock, msgsnd,
/// msgrcv, nsignals, nvcsw, nivcsw]`.
/// Widens a platform-sized counter (the libc field types differ per target).
fn wide<T: Into<i64>>(v: T) -> i64 {
    v.into()
}

pub fn getrusage_host(who: i32) -> Result<[i64; 18], i32> {
    // SAFETY: zeroed `rusage` is a valid out-parameter.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `ru` is a valid out-parameter.
    let r = unsafe { libc::getrusage(who, &raw mut ru) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(rusage_array(&ru))
}

fn rusage_array(ru: &libc::rusage) -> [i64; 18] {
    [
        wide(ru.ru_utime.tv_sec),
        wide(ru.ru_utime.tv_usec),
        wide(ru.ru_stime.tv_sec),
        wide(ru.ru_stime.tv_usec),
        wide(ru.ru_maxrss),
        wide(ru.ru_ixrss),
        wide(ru.ru_idrss),
        wide(ru.ru_isrss),
        wide(ru.ru_minflt),
        wide(ru.ru_majflt),
        wide(ru.ru_nswap),
        wide(ru.ru_inblock),
        wide(ru.ru_oublock),
        wide(ru.ru_msgsnd),
        wide(ru.ru_msgrcv),
        wide(ru.ru_nsignals),
        wide(ru.ru_nvcsw),
        wide(ru.ru_nivcsw),
    ]
}
