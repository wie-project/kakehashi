//! `system`, `popen`, `pclose`: commands run by `/bin/sh`. Behaviour follows
//! `tests/golden/shellio`.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, Ordering};

use super::posix::{self, close, dup2, execve, fork, waitpid};
use super::stdio_buf::{fclose, fdopen, fileno};
use crate::kh_core::errno;
use crate::kh_core::heap::{free, malloc};
use crate::kh_core::helpers::KH_HELPER_YIELD;
use crate::kh_core::sys;

const EINTR: i32 = 4;
const EINVAL: i32 = 22;
const SIGINT: c_int = 2;
const SIGQUIT: c_int = 3;
const SIGCHLD: u32 = 20;
const SIG_IGN: usize = 1;
const SIG_BLOCK: c_int = 1;
const SIG_SETMASK: c_int = 3;
const AF_UNIX: c_int = 1;
const SOCK_STREAM: c_int = 1;
const F_SETFL: c_int = 4;

const SHELL: &core::ffi::CStr = c"/bin/sh";

/// Darwin `struct sigaction`.
#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    handler: usize,
    mask: u32,
    flags: c_int,
}

/// Child side: become `sh -c command`.
unsafe fn exec_shell(command: *const c_char) -> ! {
    let argv = [c"sh".as_ptr(), c"-c".as_ptr(), command, core::ptr::null()];
    // SAFETY: NULL terminated vectors; `_exit` ends the child if `execve` fails.
    unsafe {
        posix::soft_env_seed_defaults();
        let env = posix::environ.cast_const().cast();
        let _ = execve(SHELL.as_ptr(), argv.as_ptr(), env);
        crate::kh_core::process::exit_now(127)
    }
}

/// Wait for `pid`, retrying interrupted waits; -1 on failure.
unsafe fn wait_for(pid: c_int) -> c_int {
    let mut status = 0;
    loop {
        // SAFETY: valid status slot.
        if unsafe { waitpid(pid, &raw mut status, 0) } == pid {
            return status;
        }
        if errno::get_errno() != EINTR {
            return -1;
        }
    }
}

/// C `system` → nlist `_system`: `SIGINT` and `SIGQUIT` are ignored and
/// `SIGCHLD` blocked while the command runs.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn system(command: *const c_char) -> c_int {
    if command.is_null() {
        // SAFETY: static path.
        return c_int::from(unsafe { posix::access(SHELL.as_ptr(), 1) } == 0);
    }
    let ignore = SigAction {
        handler: SIG_IGN,
        mask: 0,
        flags: 0,
    };
    let mut saved = [ignore; 2];
    let child_mask: u32 = 1 << (SIGCHLD - 1);
    let mut old_mask: u32 = 0;
    // SAFETY: every pointer is to a local of the Darwin layout.
    unsafe {
        let [old_int, old_quit] = &mut saved;
        let act = (&raw const ignore).cast::<c_void>();
        let _ = posix::sigaction(SIGINT, act, core::ptr::from_mut(old_int).cast());
        let _ = posix::sigaction(SIGQUIT, act, core::ptr::from_mut(old_quit).cast());
        let _ = posix::sigprocmask(
            SIG_BLOCK,
            (&raw const child_mask).cast(),
            (&raw mut old_mask).cast(),
        );
        let restore = |saved: &[SigAction; 2]| {
            let [int, quit] = saved;
            let _ = posix::sigaction(
                SIGINT,
                core::ptr::from_ref(int).cast(),
                core::ptr::null_mut(),
            );
            let _ = posix::sigaction(
                SIGQUIT,
                core::ptr::from_ref(quit).cast(),
                core::ptr::null_mut(),
            );
            let _ = posix::sigprocmask(
                SIG_SETMASK,
                (&raw const old_mask).cast(),
                core::ptr::null_mut(),
            );
        };
        let pid = fork();
        if pid == 0 {
            restore(&saved);
            exec_shell(command);
        }
        let status = if pid < 0 { -1 } else { wait_for(pid) };
        let error = errno::get_errno();
        restore(&saved);
        errno::set_errno(error);
        status
    }
}

/// An open `popen` stream and its child.
struct Pipe {
    stream: *mut c_void,
    pid: c_int,
    next: *mut Pipe,
}

static mut PIPES: *mut Pipe = core::ptr::null_mut();
static PIPES_LOCK: AtomicBool = AtomicBool::new(false);

fn lock() {
    while PIPES_LOCK.swap(true, Ordering::Acquire) {
        // SAFETY: plain yield trap.
        let _ = unsafe { sys::helper1(KH_HELPER_YIELD, 0) };
    }
}

fn unlock() {
    PIPES_LOCK.store(false, Ordering::Release);
}

/// C `popen` → nlist `_popen`. Modes are exactly `r`, `w` and `r+`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn popen(command: *const c_char, mode: *const c_char) -> *mut c_void {
    let mode = if mode.is_null() {
        &[][..]
    } else {
        // SAFETY: guest C string.
        unsafe { core::ffi::CStr::from_ptr(mode) }.to_bytes()
    };
    if command.is_null() || !matches!(mode, b"r" | b"w" | b"r+") {
        errno::set_errno(EINVAL);
        return core::ptr::null_mut();
    }
    let duplex = mode == b"r+";
    let reading = mode != b"w";
    let mut fds = [0_i32; 2];
    // SAFETY: two descriptor slots.
    let made = unsafe {
        if duplex {
            super::net::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.as_mut_ptr())
        } else {
            super::net::pipe(fds.as_mut_ptr())
        }
    };
    if made != 0 {
        return core::ptr::null_mut();
    }
    let [first, second] = fds;
    if duplex {
        // The runtime hands sockets out non-blocking; streams and the shell
        // expect them to wait.
        for fd in fds {
            // SAFETY: fresh descriptor.
            let _ = unsafe { posix::kh_fcntl_impl(fd, F_SETFL, 0) };
        }
    }
    // A pipe reads from its first descriptor and writes to its second.
    let (mine, theirs) = if reading {
        (first, second)
    } else {
        (second, first)
    };
    // SAFETY: fresh node; list entries stay valid while the lock is held.
    unsafe {
        let node = malloc(size_of::<Pipe>()).cast::<Pipe>();
        let stream = if node.is_null() {
            core::ptr::null_mut()
        } else {
            fdopen(mine, mode.as_ptr().cast())
        };
        if stream.is_null() {
            let _ = close(first);
            let _ = close(second);
            free(node.cast());
            return core::ptr::null_mut();
        }
        lock();
        let pid = fork();
        if pid == 0 {
            // Streams of other commands do not belong to this one.
            let mut other = PIPES;
            while !other.is_null() {
                let _ = close(fileno((*other).stream));
                other = (*other).next;
            }
            let _ = close(mine);
            let target = c_int::from(reading);
            if theirs != target {
                let _ = dup2(theirs, target);
                let _ = close(theirs);
            }
            if duplex {
                let _ = dup2(target, 0);
            }
            exec_shell(command);
        }
        let _ = close(theirs);
        if pid < 0 {
            unlock();
            let _ = fclose(stream);
            free(node.cast());
            return core::ptr::null_mut();
        }
        node.write(Pipe {
            stream,
            pid,
            next: PIPES,
        });
        PIPES = node;
        unlock();
        stream
    }
}

/// Darwin `popen$DARWIN_EXTSN` (what `_DARWIN_C_SOURCE` programs link).
#[unsafe(export_name = "popen$DARWIN_EXTSN")]
pub(crate) unsafe extern "C" fn popen_darwin_extsn(
    command: *const c_char,
    mode: *const c_char,
) -> *mut c_void {
    unsafe { popen(command, mode) }
}

/// C `pclose` → nlist `_pclose`: -1 for a stream `popen` did not open.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pclose(stream: *mut c_void) -> c_int {
    // SAFETY: list nodes are only touched under the lock.
    unsafe {
        lock();
        let mut link = &raw mut PIPES;
        while !(*link).is_null() && (**link).stream != stream {
            link = &raw mut (**link).next;
        }
        let node = *link;
        if node.is_null() {
            unlock();
            return -1;
        }
        *link = (*node).next;
        unlock();
        let pid = (*node).pid;
        free(node.cast());
        let _ = fclose(stream);
        wait_for(pid)
    }
}
