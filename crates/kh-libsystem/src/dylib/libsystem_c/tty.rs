//! Pseudo terminals and terminal control: `openpty`, `forkpty`, `login_tty`,
//! `posix_openpt`, `grantpt`, `unlockpt`, `ptsname`, `tcgetsid`, `tcflow`,
//! `tcsendbreak`.
//!
//! Behaviour follows `tests/golden/tty` (recorded on macOS). They are built
//! from the terminal ioctls the runtime understands, the way libSystem builds
//! them on macOS.

use core::ffi::{c_char, c_int, c_void};

use crate::kh_core::errno;
use crate::kh_core::sys;

const EINVAL: i32 = 22;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_DUP2: u32 = 90;

const O_RDWR: c_int = 0x2;
const O_NOCTTY: c_int = 0x2_0000;

/// Darwin `TIOCPTYGRANT` / `TIOCPTYGNAME` / `TIOCPTYUNLK`.
const TIOCPTYGRANT: u64 = 0x2000_7454;
const TIOCPTYGNAME: u64 = 0x4080_7453;
const TIOCPTYUNLK: u64 = 0x2000_7452;
/// Darwin `TIOCSCTTY`, `TIOCGSID`, `TIOCSTOP`, `TIOCSTART`, `TIOCSBRK`, `TIOCCBRK`.
const TIOCSCTTY: u64 = 0x2000_7461;
const TIOCGSID: u64 = 0x4004_7463;
const TIOCSTOP: u64 = 0x2000_746f;
const TIOCSTART: u64 = 0x2000_746e;
const TIOCSBRK: u64 = 0x2000_747b;
const TIOCCBRK: u64 = 0x2000_747a;
/// Darwin `TIOCSWINSZ`.
const TIOCSWINSZ: u64 = 0x8008_7467;

const TCOOFF: c_int = 1;
const TCOON: c_int = 2;
const TCIOFF: c_int = 3;
const TCION: c_int = 4;
const TCSAFLUSH: c_int = 2;

/// Index of `VSTART` / `VSTOP` in Darwin `c_cc`, and the "disabled" value.
const VSTART: usize = 12;
const VSTOP: usize = 13;
const VDISABLE: u8 = 0xff;
const CC_OFFSET: usize = 32;

fn ptr_u64(p: *const c_void) -> u64 {
    u64::try_from(p.addr()).unwrap_or(0)
}

fn ret_int(ret: isize) -> c_int {
    if ret < 0 {
        errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(1));
        -1
    } else {
        c_int::try_from(ret).unwrap_or(c_int::MAX)
    }
}

fn ioctl(fd: c_int, req: u64, arg: u64) -> isize {
    unsafe { sys::syscall3(SYS_IOCTL, u64::from(fd.cast_unsigned()), req, arg) }
}

fn close(fd: c_int) {
    unsafe { sys::syscall1(SYS_CLOSE, u64::from(fd.cast_unsigned())) };
}

/// C `posix_openpt` → nlist `_posix_openpt`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn posix_openpt(oflag: c_int) -> c_int {
    ret_int(unsafe {
        sys::syscall3(
            SYS_OPEN,
            ptr_u64(c"/dev/ptmx".as_ptr().cast()),
            u64::from(oflag.cast_unsigned()),
            0,
        )
    })
}

/// C `grantpt` → nlist `_grantpt`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn grantpt(fd: c_int) -> c_int {
    ret_int(ioctl(fd, TIOCPTYGRANT, 0)).min(0)
}

/// C `unlockpt` → nlist `_unlockpt`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn unlockpt(fd: c_int) -> c_int {
    ret_int(ioctl(fd, TIOCPTYUNLK, 0)).min(0)
}

static mut PTSNAME_BUF: [u8; 128] = [0; 128];

/// Fills `buf` with the slave path of the master `fd`.
fn slave_name(fd: c_int, buf: &mut [u8; 128]) -> c_int {
    ret_int(ioctl(fd, TIOCPTYGNAME, ptr_u64(buf.as_mut_ptr().cast()))).min(0)
}

/// C `ptsname` → nlist `_ptsname`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ptsname(fd: c_int) -> *mut c_char {
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(PTSNAME_BUF) };
    if slave_name(fd, buf) < 0 {
        return core::ptr::null_mut();
    }
    buf.as_mut_ptr().cast()
}

/// C `openpty` → nlist `_openpty`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn openpty(
    amaster: *mut c_int,
    aslave: *mut c_int,
    name: *mut c_char,
    termp: *const c_void,
    winp: *const c_void,
) -> c_int {
    let master = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
    if master < 0 {
        return -1;
    }
    let mut path = [0_u8; 128];
    if unsafe { grantpt(master) } < 0
        || unsafe { unlockpt(master) } < 0
        || slave_name(master, &mut path) < 0
    {
        close(master);
        return -1;
    }
    let slave = ret_int(unsafe {
        sys::syscall3(
            SYS_OPEN,
            ptr_u64(path.as_ptr().cast()),
            u64::from((O_RDWR | O_NOCTTY).cast_unsigned()),
            0,
        )
    });
    if slave < 0 {
        close(master);
        return -1;
    }
    if !termp.is_null() && unsafe { crate::dylib::misc::tcsetattr(slave, TCSAFLUSH, termp) } < 0 {
        close(master);
        close(slave);
        return -1;
    }
    if !winp.is_null() {
        let _ = ioctl(slave, TIOCSWINSZ, ptr_u64(winp));
    }
    if !name.is_null() {
        let len = path.iter().position(|&b| b == 0).unwrap_or(path.len());
        unsafe {
            core::ptr::copy_nonoverlapping(path.as_ptr(), name.cast::<u8>(), len.saturating_add(1));
        };
    }
    unsafe {
        amaster.write(master);
        aslave.write(slave);
    }
    0
}

/// C `login_tty` → nlist `_login_tty`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn login_tty(fd: c_int) -> c_int {
    if unsafe { super::posix::setsid() } < 0 {
        return -1;
    }
    if ioctl(fd, TIOCSCTTY, 0) < 0 {
        return -1;
    }
    for target in 0..3_u64 {
        unsafe { sys::syscall2(SYS_DUP2, u64::from(fd.cast_unsigned()), target) };
    }
    if fd > 2 {
        close(fd);
    }
    0
}

/// C `forkpty` → nlist `_forkpty`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn forkpty(
    amaster: *mut c_int,
    name: *mut c_char,
    termp: *const c_void,
    winp: *const c_void,
) -> c_int {
    let mut master = -1;
    let mut slave = -1;
    if unsafe { openpty(&raw mut master, &raw mut slave, name, termp, winp) } < 0 {
        return -1;
    }
    let pid = unsafe { super::posix::fork() };
    if pid < 0 {
        close(master);
        close(slave);
        return -1;
    }
    if pid == 0 {
        close(master);
        if unsafe { login_tty(slave) } < 0 {
            unsafe { sys::syscall1(SYS_EXIT, 1) };
        }
        return 0;
    }
    unsafe { amaster.write(master) };
    close(slave);
    pid
}

/// C `tcgetsid` → nlist `_tcgetsid`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tcgetsid(fd: c_int) -> c_int {
    let mut sid: c_int = 0;
    if ret_int(ioctl(
        fd,
        TIOCGSID,
        ptr_u64(core::ptr::from_mut(&mut sid).cast()),
    )) < 0
    {
        return -1;
    }
    sid
}

/// Writes one control character to `fd` unless it is disabled.
fn put_cc(fd: c_int, idx: usize) -> c_int {
    let mut termios = [0_u8; 72];
    if unsafe { crate::dylib::misc::tcgetattr(fd, termios.as_mut_ptr().cast()) } < 0 {
        return -1;
    }
    let c = termios
        .get(CC_OFFSET.saturating_add(idx))
        .copied()
        .unwrap_or(VDISABLE);
    if c == VDISABLE {
        return 0;
    }
    ret_int(unsafe {
        sys::syscall3(
            SYS_WRITE,
            u64::from(fd.cast_unsigned()),
            ptr_u64(core::ptr::from_ref(&c).cast()),
            1,
        )
    })
    .min(0)
}

/// C `tcflow` → nlist `_tcflow`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tcflow(fd: c_int, action: c_int) -> c_int {
    match action {
        TCOOFF => ret_int(ioctl(fd, TIOCSTOP, 0)).min(0),
        TCOON => ret_int(ioctl(fd, TIOCSTART, 0)).min(0),
        TCIOFF => put_cc(fd, VSTOP),
        TCION => put_cc(fd, VSTART),
        _ => {
            errno::set_errno(EINVAL);
            -1
        }
    }
}

/// C `tcsendbreak` → nlist `_tcsendbreak`: a break of about 0.4 s.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn tcsendbreak(fd: c_int, _duration: c_int) -> c_int {
    if ret_int(ioctl(fd, TIOCSBRK, 0)) < 0 {
        return -1;
    }
    let ts: [i64; 2] = [0, 400_000_000];
    let _ = unsafe { super::posix::nanosleep(ts.as_ptr().cast(), core::ptr::null_mut()) };
    ret_int(ioctl(fd, TIOCCBRK, 0)).min(0)
}
