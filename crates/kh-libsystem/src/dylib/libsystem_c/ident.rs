//! Process identity and system configuration: ids, groups and sessions,
//! resource limits and usage, `sysconf`/`pathconf`/`confstr`, `uname`,
//! hostname, terminal names, and the passwd and group databases.
//!
//! Values follow `tests/golden/procid` (recorded on macOS). The user and group
//! databases are small and compiled in: macOS resolves them through the
//! directory service, which a bottle does not have.

// Table indices are bounded by construction; sizes are small.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::as_conversions,
    clippy::unreadable_literal
)]

use core::ffi::{c_char, c_int, c_void};

use crate::kh_core::errno;
use crate::kh_core::sys;

const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EBADF: i32 = 9;
const ENOMEM: i32 = 12;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;
const ENOENT: i32 = 2;
const ERANGE: i32 = 34;

const SYS_GETGROUPS: u32 = 79;
const SYS_GETPRIORITY: u32 = 100;
const SYS_SETPRIORITY: u32 = 96;
const EACCES: i32 = 13;
const SYS_GETRUSAGE: u32 = 117;
const SYS_GETPGID: u32 = 151;
const SYS_GETRLIMIT: u32 = 194;
const SYS_SETRLIMIT: u32 = 195;
const SYS_ISSETUGID: u32 = 327;
const SYS_GETSID: u32 = 310;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTLBYNAME: u32 = 274;
const SYS_CLOCK_GETTIME: u32 = 266;
/// Darwin `CLOCK_MONOTONIC`.
const CLOCK_MONOTONIC: u64 = 6;
/// Darwin `TIOCGETA` (`_IOR('t', 19, struct termios)`, arm64 size 72).
const TIOCGETA: u64 = 0x4048_7413;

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

fn fail<T: From<i8>>(e: i32) -> T {
    errno::set_errno(e);
    T::from(-1)
}

// ── ids ─────────────────────────────────────────────────────────────────────

/// C `getpgid` → nlist `_getpgid`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpgid(pid: c_int) -> c_int {
    ret_int(unsafe { sys::syscall1(SYS_GETPGID, u64::from(pid.cast_unsigned())) })
}

/// C `getsid` → nlist `_getsid`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getsid(pid: c_int) -> c_int {
    ret_int(unsafe { sys::syscall1(SYS_GETSID, u64::from(pid.cast_unsigned())) })
}

/// C `issetugid` → nlist `_issetugid`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn issetugid() -> c_int {
    ret_int(unsafe { sys::syscall0(SYS_ISSETUGID) })
}

/// C `getgroups` → nlist `_getgroups` (a negative size reads as a count query,
/// as on macOS).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getgroups(size: c_int, list: *mut u32) -> c_int {
    if size < 0 {
        return 0;
    }
    ret_int(unsafe {
        sys::syscall2(
            SYS_GETGROUPS,
            u64::from(size.cast_unsigned()),
            ptr_u64(list.cast()),
        )
    })
}

/// Darwin `getgroups$DARWIN_EXTSN` alias.
#[unsafe(export_name = "getgroups$DARWIN_EXTSN")]
pub(crate) unsafe extern "C" fn getgroups_extsn(size: c_int, list: *mut u32) -> c_int {
    unsafe { getgroups(size, list) }
}

// ── resource limits and usage ───────────────────────────────────────────────

/// C `getrlimit` → nlist `_getrlimit`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getrlimit(resource: c_int, rlp: *mut c_void) -> c_int {
    ret_int(unsafe {
        sys::syscall2(
            SYS_GETRLIMIT,
            u64::from(resource.cast_unsigned()),
            ptr_u64(rlp),
        )
    })
}

/// C `setrlimit` → nlist `_setrlimit`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setrlimit(resource: c_int, rlp: *const c_void) -> c_int {
    ret_int(unsafe {
        sys::syscall2(
            SYS_SETRLIMIT,
            u64::from(resource.cast_unsigned()),
            ptr_u64(rlp),
        )
    })
}

/// C `getrusage` → nlist `_getrusage`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getrusage(who: c_int, usage: *mut c_void) -> c_int {
    ret_int(unsafe {
        sys::syscall2(
            SYS_GETRUSAGE,
            u64::from(who.cast_unsigned()),
            ptr_u64(usage),
        )
    })
}

/// Soft `RLIMIT_NOFILE`.
fn nofile_soft() -> i64 {
    let mut rl = [0_u64; 2];
    if unsafe { getrlimit(8, rl.as_mut_ptr().cast()) } < 0 {
        return 256;
    }
    i64::try_from(rl[0])
        .unwrap_or(i64::MAX)
        .min(i64::from(c_int::MAX))
}

/// C `getdtablesize` → nlist `_getdtablesize` (the soft `RLIMIT_NOFILE`).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getdtablesize() -> c_int {
    c_int::try_from(nofile_soft()).unwrap_or(c_int::MAX)
}

/// C `times` → nlist `_times`: ticks of 1/100 s.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn times(buffer: *mut u64) -> i64 {
    fn ticks(who: c_int) -> (u64, u64) {
        let mut ru = [0_i64; 18];
        if unsafe { getrusage(who, ru.as_mut_ptr().cast()) } < 0 {
            return (0, 0);
        }
        // `timeval`: i64 seconds then i32 microseconds (+ padding).
        let conv = |sec: i64, usec_word: i64| {
            let usec = usec_word & 0xffff_ffff;
            u64::try_from(sec * 100 + usec / 10_000).unwrap_or(0)
        };
        (conv(ru[0], ru[1]), conv(ru[2], ru[3]))
    }
    if !buffer.is_null() {
        let (u, s) = ticks(0);
        let (cu, cs) = ticks(-1);
        unsafe {
            buffer.write(u);
            buffer.add(1).write(s);
            buffer.add(2).write(cu);
            buffer.add(3).write(cs);
        }
    }
    let mut ts = [0_i64; 2];
    if unsafe {
        sys::syscall2(
            SYS_CLOCK_GETTIME,
            CLOCK_MONOTONIC,
            ptr_u64(ts.as_mut_ptr().cast()),
        )
    } < 0
    {
        return -1;
    }
    ts[0] * 100 + ts[1] / 10_000_000
}

// ── sysconf / pathconf / confstr ────────────────────────────────────────────

/// `sysconf` names not answered from the table below.
const DYN: i64 = i64::MIN;
/// `sysconf` names Darwin rejects with `EINVAL`.
const EI: i64 = i64::MIN + 1;

/// Darwin `sysconf(0..=125)` as recorded on macOS; `DYN` entries are computed.
const SC_TABLE: [i64; 126] = [
    EI, 1048576, DYN, 100, 16, DYN, 200112, 1, 200112, 99, 2048, 99, 1000, 2, 32, 2048, 255,
    200112, 200112, 200112, 200112, -1, 200112, 200112, 200112, 200112, 1048576, 255, -1, 16384,
    -1, -1, 200112, -1, -1, -1, -1, -1, 200112, -1, -1, -1, 90, 90, -1, -1, -1, 200112, -1, 87381,
    32767, -1, -1, EI, EI, EI, 1024, DYN, DYN, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 4096, 4096,
    4096, 255, 255, -1, -1, 200112, 200112, 200112, 200112, -1, -1, 200112, 200112, -1, 4, 512, -1,
    -1, -1, 200112, 200112, -1, 16384, -1, -1, 200112, -1, -1, -1, -1, 255, -1, -1, -1, 1, 1,
    2147483647, 1, 1, -1, -1, -1, 1, -1, 1, 600, EI, 200112, -1, 32, 4, -1, -1, 1, 1,
];

fn sysctl_u64(name: &[u8]) -> u64 {
    let mut v = 0_u64;
    let mut len = 8_usize;
    let r = unsafe {
        sys::syscall6(
            SYS_SYSCTLBYNAME,
            ptr_u64(name.as_ptr().cast()),
            ptr_u64(core::ptr::addr_of_mut!(v).cast()),
            ptr_u64(core::ptr::addr_of_mut!(len).cast()),
            0,
            0,
            0,
        )
    };
    if r < 0 { 0 } else { v }
}

/// C `sysconf` → nlist `_sysconf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sysconf(name: c_int) -> i64 {
    // `_SC_PHYS_PAGES`.
    if name == 200 {
        let mem = sysctl_u64(b"hw.memsize\0");
        return i64::try_from(mem / 16_384).unwrap_or(i64::MAX);
    }
    let Some(&v) = usize::try_from(name).ok().and_then(|i| SC_TABLE.get(i)) else {
        return fail(EINVAL);
    };
    match v {
        EI => fail(EINVAL),
        DYN => match name {
            2 => 2666,
            5 => nofile_soft(),
            57 | 58 => {
                let n = unsafe { sys::helper0(crate::KH_HELPER_NCPU) };
                if n > 0 {
                    i64::try_from(n).unwrap_or(1)
                } else {
                    1
                }
            }
            _ => fail(EINVAL),
        },
        v => v,
    }
}

/// `pathconf` value for `name`; `fifo` is true for pipes (several names do not
/// apply to them).
fn pc_value(name: c_int, fifo: bool) -> Option<i64> {
    let (v, not_fifo) = match name {
        1 => (32_767, false),
        4 | 10 => (255, true),
        5 => (1024, true),
        6 => (512, false),
        7 => (200_112, false),
        8 => (200_112, true),
        11 => (0, true),
        12 => (1, true),
        13 | 15..=17 => (1, false),
        14 | 19 | 25 => (0, false),
        18 => (56, true),
        20 | 22 | 23 => (4096, false),
        21 => (65_536, false),
        24 => (255, false),
        _ => return None,
    };
    if fifo && not_fifo { None } else { Some(v) }
}

fn pc_finish(name: c_int, st: &[u8; 144]) -> i64 {
    let mode = u16::from_le_bytes([st[4], st[5]]);
    match pc_value(name, mode & 0o170_000 == 0o010_000) {
        Some(v) => v,
        None => fail(EINVAL),
    }
}

/// C `pathconf` → nlist `_pathconf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pathconf(path: *const c_char, name: c_int) -> i64 {
    if path.is_null() {
        return fail(EFAULT);
    }
    let mut st = [0_u8; 144];
    if unsafe { super::posix::stat(path, st.as_mut_ptr().cast()) } < 0 {
        return -1;
    }
    pc_finish(name, &st)
}

/// C `fpathconf` → nlist `_fpathconf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn fpathconf(fd: c_int, name: c_int) -> i64 {
    let mut st = [0_u8; 144];
    if unsafe { super::posix::fstat(fd, st.as_mut_ptr().cast()) } < 0 {
        return -1;
    }
    pc_finish(name, &st)
}

// ── uname / hostname ────────────────────────────────────────────────────────

const HOSTNAME: &[u8] = b"kakehashi\0";

/// C `gethostname` → nlist `_gethostname`: truncates silently, as macOS does.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn gethostname(name: *mut c_char, len: usize) -> c_int {
    if name.is_null() {
        return fail(EFAULT);
    }
    if len == 0 {
        return 0;
    }
    let n = HOSTNAME.len().min(len);
    unsafe {
        core::ptr::copy_nonoverlapping(HOSTNAME.as_ptr(), name.cast::<u8>(), n);
        *name.add(n - 1) = 0;
    }
    0
}

fn put_field(base: *mut u8, index: usize, s: &[u8]) {
    unsafe {
        let dst = base.add(index * 256);
        core::ptr::write_bytes(dst, 0, 256);
        core::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len().min(255));
    }
}

/// C `uname` → nlist `_uname`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn uname(name: *mut c_void) -> c_int {
    if name.is_null() {
        return fail(EFAULT);
    }
    let base = name.cast::<u8>();
    put_field(base, 0, b"Darwin");
    put_field(base, 1, &HOSTNAME[..HOSTNAME.len() - 1]);
    put_field(base, 2, b"24.0.0");
    put_field(base, 3, b"Darwin Kernel Version 24.0.0: kakehashi");
    put_field(base, 4, b"arm64");
    0
}

// ── terminals ───────────────────────────────────────────────────────────────

/// `0`, `EBADF` or `ENOTTY` for `fd`.
fn tty_status(fd: c_int) -> i32 {
    let mut termios = [0_u8; 72];
    let r = unsafe {
        sys::syscall3(
            SYS_IOCTL,
            u64::from(fd.cast_unsigned()),
            TIOCGETA,
            ptr_u64(termios.as_mut_ptr().cast()),
        )
    };
    if r >= 0 {
        0
    } else if i32::try_from(r.saturating_neg()).unwrap_or(0) == EBADF {
        EBADF
    } else {
        ENOTTY
    }
}

const TTY_PATH: &[u8; 9] = b"/dev/tty\0";

/// C `ttyname` → nlist `_ttyname`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ttyname(fd: c_int) -> *mut c_char {
    let st = tty_status(fd);
    if st != 0 {
        errno::set_errno(st);
        return core::ptr::null_mut();
    }
    TTY_PATH.as_ptr().cast_mut().cast()
}

/// C `ttyname_r` → nlist `_ttyname_r` (returns the error number).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ttyname_r(fd: c_int, buf: *mut c_char, len: usize) -> c_int {
    let st = tty_status(fd);
    if st != 0 {
        return st;
    }
    if buf.is_null() || len < TTY_PATH.len() {
        return ERANGE;
    }
    unsafe { core::ptr::copy_nonoverlapping(TTY_PATH.as_ptr(), buf.cast::<u8>(), TTY_PATH.len()) };
    0
}

/// C `ctermid` → nlist `_ctermid`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn ctermid(buf: *mut c_char) -> *mut c_char {
    if buf.is_null() {
        return TTY_PATH.as_ptr().cast_mut().cast();
    }
    unsafe { core::ptr::copy_nonoverlapping(TTY_PATH.as_ptr(), buf.cast::<u8>(), TTY_PATH.len()) };
    buf
}

// ── sysctlnametomib ─────────────────────────────────────────────────────────

const MIB_NAMES: &[(&[u8], &[i32])] = &[
    (b"kern.ostype", &[1, 1]),
    (b"kern.osrelease", &[1, 2]),
    (b"kern.version", &[1, 4]),
    (b"kern.argmax", &[1, 8]),
    (b"kern.hostname", &[1, 10]),
    (b"hw.machine", &[6, 1]),
    (b"hw.model", &[6, 2]),
    (b"hw.ncpu", &[6, 3]),
    (b"hw.byteorder", &[6, 4]),
    (b"hw.pagesize", &[6, 115]),
    (b"hw.memsize", &[6, 24]),
    (b"hw.availcpu", &[6, 25]),
];

/// C `sysctlnametomib` → nlist `_sysctlnametomib`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sysctlnametomib(
    name: *const c_char,
    mibp: *mut c_int,
    sizep: *mut usize,
) -> c_int {
    if name.is_null() || mibp.is_null() || sizep.is_null() {
        return fail(EFAULT);
    }
    let len = unsafe { super::stdio::strlen(name) };
    let given = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), len) };
    for (n, mib) in MIB_NAMES {
        if *n == given {
            if unsafe { *sizep } < mib.len() {
                return fail(ENOMEM);
            }
            for (i, m) in mib.iter().enumerate() {
                unsafe { *mibp.add(i) = *m };
            }
            unsafe { *sizep = mib.len() };
            return 0;
        }
    }
    fail(ENOENT)
}

// ── user and group databases ────────────────────────────────────────────────

/// Darwin `struct passwd`.
#[repr(C)]
#[allow(clippy::struct_field_names)]
pub(crate) struct Passwd {
    pw_name: *mut c_char,
    pw_passwd: *mut c_char,
    pw_uid: u32,
    pw_gid: u32,
    pw_change: i64,
    pw_class: *mut c_char,
    pw_gecos: *mut c_char,
    pw_dir: *mut c_char,
    pw_shell: *mut c_char,
    pw_expire: i64,
}

/// Darwin `struct group`.
#[repr(C)]
#[allow(clippy::struct_field_names)]
pub(crate) struct Group {
    gr_name: *mut c_char,
    gr_passwd: *mut c_char,
    gr_gid: u32,
    gr_mem: *mut *mut c_char,
}

#[derive(Clone, Copy)]
struct PwRec<'a> {
    name: &'a [u8],
    gecos: &'a [u8],
    dir: &'a [u8],
    shell: &'a [u8],
    uid: u32,
    gid: u32,
}

const NOBODY: u32 = 0xffff_fffe;

const PW_DB: [PwRec<'static>; 3] = [
    PwRec {
        name: b"nobody",
        gecos: b"Unprivileged User",
        dir: b"/var/empty",
        shell: b"/usr/bin/false",
        uid: NOBODY,
        gid: NOBODY,
    },
    PwRec {
        name: b"root",
        gecos: b"System Administrator",
        dir: b"/var/root",
        shell: b"/bin/sh",
        uid: 0,
        gid: 0,
    },
    PwRec {
        name: b"daemon",
        gecos: b"System Services",
        dir: b"/var/root",
        shell: b"/usr/bin/false",
        uid: 1,
        gid: 1,
    },
];

/// Scratch for the calling user's own record (name and home from the
/// environment), used when its uid is not in [`PW_DB`].
struct SelfRec {
    name: [u8; 64],
    name_len: usize,
    dir: [u8; 256],
    dir_len: usize,
}

fn env_bytes(key: &core::ffi::CStr, dst: &mut [u8]) -> usize {
    let p = unsafe { super::posix::getenv(key.as_ptr()) };
    if p.is_null() {
        return 0;
    }
    let n = unsafe { super::stdio::strlen(p) }.min(dst.len());
    unsafe { core::ptr::copy_nonoverlapping(p.cast::<u8>(), dst.as_mut_ptr(), n) };
    n
}

fn self_rec() -> SelfRec {
    let mut s = SelfRec {
        name: [0; 64],
        name_len: 0,
        dir: [0; 256],
        dir_len: 0,
    };
    s.name_len = env_bytes(c"USER", &mut s.name);
    if s.name_len == 0 {
        s.name_len = env_bytes(c"LOGNAME", &mut s.name);
    }
    s.dir_len = env_bytes(c"HOME", &mut s.dir);
    if s.name_len == 0 {
        s.name[..4].copy_from_slice(b"user");
        s.name_len = 4;
    }
    if s.dir_len == 0 {
        s.dir[..9].copy_from_slice(b"/var/root");
        s.dir_len = 9;
    }
    s
}

fn self_as_rec(s: &SelfRec) -> PwRec<'_> {
    PwRec {
        name: &s.name[..s.name_len],
        gecos: &s.name[..s.name_len],
        dir: &s.dir[..s.dir_len],
        shell: b"/bin/zsh",
        uid: unsafe { super::posix::getuid() },
        gid: unsafe { super::posix::getgid() },
    }
}

/// Entry `i` of the passwd database (the calling user last, if not listed).
fn nth_pw(i: usize, me: &SelfRec) -> Option<PwRec<'_>> {
    if let Some(r) = PW_DB.get(i) {
        return Some(*r);
    }
    let mine = self_as_rec(me);
    (i == PW_DB.len() && !PW_DB.iter().any(|r| r.uid == mine.uid)).then_some(mine)
}

fn find_pw<'a>(me: &'a SelfRec, uid: Option<u32>, name: Option<&[u8]>) -> Option<PwRec<'a>> {
    (0..=PW_DB.len())
        .filter_map(|i| nth_pw(i, me))
        .find(|r| uid.is_some_and(|u| r.uid == u) || name.is_some_and(|n| r.name == n))
}

/// Bytes of `rec` strings plus NULs.
fn pw_need(rec: &PwRec<'_>) -> usize {
    rec.name.len() + 2 + 1 + rec.gecos.len() + 1 + rec.dir.len() + 1 + rec.shell.len() + 1 + 1
}

/// Copies `rec` into `buf`/`out`; false when `buf` is too small.
unsafe fn pack_pw(rec: &PwRec<'_>, buf: *mut u8, len: usize, out: *mut Passwd) -> bool {
    if buf.is_null() || len < pw_need(rec) {
        return false;
    }
    let mut at = 0_usize;
    let mut put = |s: &[u8]| -> *mut c_char {
        let p = unsafe { buf.add(at) };
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
            *p.add(s.len()) = 0;
        }
        at += s.len() + 1;
        p.cast()
    };
    let name = put(rec.name);
    let passwd = put(b"*");
    let class = put(b"");
    let gecos = put(rec.gecos);
    let dir = put(rec.dir);
    let shell = put(rec.shell);
    unsafe {
        out.write(Passwd {
            pw_name: name,
            pw_passwd: passwd,
            pw_uid: rec.uid,
            pw_gid: rec.gid,
            pw_change: 0,
            pw_class: class,
            pw_gecos: gecos,
            pw_dir: dir,
            pw_shell: shell,
            pw_expire: 0,
        });
    }
    true
}

const SLOTS: usize = 8;
const SLOT_BYTES: usize = 640;
static mut PW_STORE: [Passwd; SLOTS] = [const {
    Passwd {
        pw_name: core::ptr::null_mut(),
        pw_passwd: core::ptr::null_mut(),
        pw_uid: 0,
        pw_gid: 0,
        pw_change: 0,
        pw_class: core::ptr::null_mut(),
        pw_gecos: core::ptr::null_mut(),
        pw_dir: core::ptr::null_mut(),
        pw_shell: core::ptr::null_mut(),
        pw_expire: 0,
    }
}; SLOTS];
static mut PW_BYTES: [[u8; SLOT_BYTES]; SLOTS] = [[0; SLOT_BYTES]; SLOTS];
static mut PW_NEXT: usize = 0;
static mut PW_IDX: usize = 0;

/// Fills the next static passwd slot (a ring, so consecutive results differ).
unsafe fn pw_static(rec: &PwRec<'_>) -> *mut c_void {
    unsafe {
        let slot = PW_NEXT % SLOTS;
        PW_NEXT = PW_NEXT.wrapping_add(1);
        let bytes = core::ptr::addr_of_mut!(PW_BYTES)
            .cast::<[u8; SLOT_BYTES]>()
            .add(slot);
        let out = core::ptr::addr_of_mut!(PW_STORE).cast::<Passwd>().add(slot);
        if pack_pw(rec, bytes.cast(), SLOT_BYTES, out) {
            out.cast()
        } else {
            core::ptr::null_mut()
        }
    }
}

/// C `getpwuid` → nlist `_getpwuid`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpwuid(uid: u32) -> *mut c_void {
    let me = self_rec();
    match find_pw(&me, Some(uid), None) {
        Some(r) => unsafe { pw_static(&r) },
        None => core::ptr::null_mut(),
    }
}

/// C `getpwnam` → nlist `_getpwnam`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpwnam(name: *const c_char) -> *mut c_void {
    if name.is_null() {
        return core::ptr::null_mut();
    }
    let n = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), super::stdio::strlen(name)) };
    let me = self_rec();
    match find_pw(&me, None, Some(n)) {
        Some(r) => unsafe { pw_static(&r) },
        None => core::ptr::null_mut(),
    }
}

unsafe fn pw_r(
    rec: Option<PwRec<'_>>,
    pwd: *mut Passwd,
    buf: *mut c_char,
    len: usize,
    result: *mut *mut Passwd,
) -> c_int {
    unsafe { *result = core::ptr::null_mut() };
    let Some(rec) = rec else { return 0 };
    if unsafe { pack_pw(&rec, buf.cast(), len, pwd) } {
        unsafe { *result = pwd };
        0
    } else {
        ERANGE
    }
}

/// C `getpwuid_r` → nlist `_getpwuid_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpwuid_r(
    uid: u32,
    pwd: *mut Passwd,
    buf: *mut c_char,
    len: usize,
    result: *mut *mut Passwd,
) -> c_int {
    let me = self_rec();
    unsafe { pw_r(find_pw(&me, Some(uid), None), pwd, buf, len, result) }
}

/// C `getpwnam_r` → nlist `_getpwnam_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpwnam_r(
    name: *const c_char,
    pwd: *mut Passwd,
    buf: *mut c_char,
    len: usize,
    result: *mut *mut Passwd,
) -> c_int {
    if name.is_null() {
        unsafe { *result = core::ptr::null_mut() };
        return 0;
    }
    let n = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), super::stdio::strlen(name)) };
    let me = self_rec();
    unsafe { pw_r(find_pw(&me, None, Some(n)), pwd, buf, len, result) }
}

/// C `setpwent` → nlist `_setpwent`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setpwent() {
    unsafe { PW_IDX = 0 };
}

/// C `endpwent` → nlist `_endpwent`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn endpwent() {
    unsafe { PW_IDX = 0 };
}

/// C `getpwent` → nlist `_getpwent`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpwent() -> *mut c_void {
    let me = self_rec();
    let i = unsafe { PW_IDX };
    match nth_pw(i, &me) {
        Some(r) => {
            unsafe { PW_IDX = i + 1 };
            unsafe { pw_static(&r) }
        }
        None => core::ptr::null_mut(),
    }
}

/// C `getlogin` → nlist `_getlogin`: the name of the calling user.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getlogin() -> *mut c_char {
    let uid = unsafe { super::posix::getuid() };
    let p = unsafe { getpwuid(uid) }.cast::<Passwd>();
    if p.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { (*p).pw_name }
    }
}

#[derive(Clone, Copy)]
struct GrRec {
    name: &'static [u8],
    gid: u32,
    members: &'static [&'static [u8]],
}

const GR_DB: [GrRec; 10] = [
    GrRec {
        name: b"nobody",
        gid: NOBODY,
        members: &[],
    },
    GrRec {
        name: b"wheel",
        gid: 0,
        members: &[b"root"],
    },
    GrRec {
        name: b"daemon",
        gid: 1,
        members: &[b"root"],
    },
    GrRec {
        name: b"kmem",
        gid: 2,
        members: &[b"root"],
    },
    GrRec {
        name: b"sys",
        gid: 3,
        members: &[b"root"],
    },
    GrRec {
        name: b"tty",
        gid: 4,
        members: &[b"root"],
    },
    GrRec {
        name: b"operator",
        gid: 5,
        members: &[b"root"],
    },
    GrRec {
        name: b"everyone",
        gid: 12,
        members: &[],
    },
    GrRec {
        name: b"staff",
        gid: 20,
        members: &[b"root"],
    },
    GrRec {
        name: b"admin",
        gid: 80,
        members: &[b"root"],
    },
];

fn find_gr(gid: Option<u32>, name: Option<&[u8]>) -> Option<GrRec> {
    GR_DB
        .iter()
        .copied()
        .find(|g| gid.is_some_and(|x| g.gid == x) || name.is_some_and(|n| g.name == n))
}

fn gr_need(g: &GrRec) -> usize {
    8 + g.name.len()
        + 1
        + 2
        + (g.members.len() + 1) * 8
        + g.members.iter().map(|m| m.len() + 1).sum::<usize>()
}

unsafe fn pack_gr(g: &GrRec, buf: *mut u8, len: usize, out: *mut Group) -> bool {
    if buf.is_null() || len < gr_need(g) {
        return false;
    }
    // Pointer array first (8-aligned), strings after it.
    let pad = (8 - (buf.addr() % 8)) % 8;
    // `pad` aligns the pointer array to 8 bytes.
    #[allow(clippy::cast_ptr_alignment)]
    let vec = unsafe { buf.add(pad) }.cast::<*mut c_char>();
    let mut at = pad + (g.members.len() + 1) * 8;
    let mut put = |s: &[u8]| -> *mut c_char {
        let p = unsafe { buf.add(at) };
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
            *p.add(s.len()) = 0;
        }
        at += s.len() + 1;
        p.cast()
    };
    let name = put(g.name);
    let passwd = put(b"*");
    for (i, m) in g.members.iter().enumerate() {
        unsafe { *vec.add(i) = put(m) };
    }
    unsafe {
        *vec.add(g.members.len()) = core::ptr::null_mut();
        out.write(Group {
            gr_name: name,
            gr_passwd: passwd,
            gr_gid: g.gid,
            gr_mem: vec,
        });
    }
    true
}

static mut GR_STORE: [Group; SLOTS] = [const {
    Group {
        gr_name: core::ptr::null_mut(),
        gr_passwd: core::ptr::null_mut(),
        gr_gid: 0,
        gr_mem: core::ptr::null_mut(),
    }
}; SLOTS];
static mut GR_BYTES: [[u8; SLOT_BYTES]; SLOTS] = [[0; SLOT_BYTES]; SLOTS];
static mut GR_NEXT: usize = 0;

unsafe fn gr_static(g: &GrRec) -> *mut c_void {
    unsafe {
        let slot = GR_NEXT % SLOTS;
        GR_NEXT = GR_NEXT.wrapping_add(1);
        let bytes = core::ptr::addr_of_mut!(GR_BYTES)
            .cast::<[u8; SLOT_BYTES]>()
            .add(slot);
        let out = core::ptr::addr_of_mut!(GR_STORE).cast::<Group>().add(slot);
        if pack_gr(g, bytes.cast(), SLOT_BYTES, out) {
            out.cast()
        } else {
            core::ptr::null_mut()
        }
    }
}

/// C `getgrgid` → nlist `_getgrgid`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getgrgid(gid: u32) -> *mut c_void {
    match find_gr(Some(gid), None) {
        Some(g) => unsafe { gr_static(&g) },
        None => core::ptr::null_mut(),
    }
}

/// C `getgrnam` → nlist `_getgrnam`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getgrnam(name: *const c_char) -> *mut c_void {
    if name.is_null() {
        return core::ptr::null_mut();
    }
    let n = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), super::stdio::strlen(name)) };
    match find_gr(None, Some(n)) {
        Some(g) => unsafe { gr_static(&g) },
        None => core::ptr::null_mut(),
    }
}

unsafe fn gr_r(
    rec: Option<GrRec>,
    grp: *mut Group,
    buf: *mut c_char,
    len: usize,
    result: *mut *mut Group,
) -> c_int {
    unsafe { *result = core::ptr::null_mut() };
    let Some(rec) = rec else { return 0 };
    if unsafe { pack_gr(&rec, buf.cast(), len, grp) } {
        unsafe { *result = grp };
        0
    } else {
        ERANGE
    }
}

/// C `getgrgid_r` → nlist `_getgrgid_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getgrgid_r(
    gid: u32,
    grp: *mut Group,
    buf: *mut c_char,
    len: usize,
    result: *mut *mut Group,
) -> c_int {
    unsafe { gr_r(find_gr(Some(gid), None), grp, buf, len, result) }
}

/// C `getgrnam_r` → nlist `_getgrnam_r`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getgrnam_r(
    name: *const c_char,
    grp: *mut Group,
    buf: *mut c_char,
    len: usize,
    result: *mut *mut Group,
) -> c_int {
    if name.is_null() {
        unsafe { *result = core::ptr::null_mut() };
        return 0;
    }
    let n = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), super::stdio::strlen(name)) };
    unsafe { gr_r(find_gr(None, Some(n)), grp, buf, len, result) }
}

#[allow(dead_code)]
const _: (i32, i32) = (EPERM, ESRCH);

// ── scheduling priority ─────────────────────────────────────────────────────

/// C `getpriority` → nlist `_getpriority`. The runtime answers `nice + 20`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpriority(which: c_int, who: u32) -> c_int {
    let r = unsafe {
        sys::syscall2(
            SYS_GETPRIORITY,
            u64::from(which.cast_unsigned()),
            u64::from(who),
        )
    };
    if r < 0 {
        errno::set_errno(i32::try_from(r.saturating_neg()).unwrap_or(EINVAL));
        -1
    } else {
        c_int::try_from(r).unwrap_or(20) - 20
    }
}

/// C `setpriority` → nlist `_setpriority`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setpriority(which: c_int, who: u32, prio: c_int) -> c_int {
    ret_int(unsafe {
        sys::syscall3(
            SYS_SETPRIORITY,
            u64::from(which.cast_unsigned()),
            u64::from(who),
            u64::from(prio.cast_unsigned()),
        )
    })
}

/// C `nice` → nlist `_nice`: adds `incr` to the nice value (clamped to -20..=19)
/// and returns the new value.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn nice(incr: c_int) -> c_int {
    errno::set_errno(0);
    let cur = unsafe { getpriority(0, 0) };
    if cur == -1 && errno::get_errno() != 0 {
        return -1;
    }
    let new = cur.saturating_add(incr).clamp(-20, 19);
    if unsafe { setpriority(0, 0, new) } < 0 {
        // Raising a priority without privilege is `EPERM` here, `EACCES` for setpriority.
        if errno::get_errno() == EACCES {
            errno::set_errno(EPERM);
        }
        return -1;
    }
    new
}

// ── group lists ─────────────────────────────────────────────────────────────

/// Group ids of `name` with `basegid` first, as macOS lists them: the user's
/// groups (those of this process for the current user) and `everyone` (12).
fn group_list(name: *const c_char, basegid: u32, out: &mut [u32; 64]) -> usize {
    let mut n = 0_usize;
    let mut push = |g: u32, n: &mut usize| {
        if *n < out.len() && !out.iter().take(*n).any(|&x| x == g) {
            out[*n] = g;
            *n += 1;
        }
    };
    push(basegid, &mut n);
    let me = unsafe { getpwuid(crate::dylib::libsystem_c::posix::getuid()) };
    let current = !name.is_null() && !me.is_null() && {
        // `struct passwd` starts with `pw_name`.
        let pw_name = unsafe { me.cast::<*const c_char>().read() };
        !pw_name.is_null()
            && unsafe { core::ffi::CStr::from_ptr(pw_name) == core::ffi::CStr::from_ptr(name) }
    };
    if current {
        let mut groups = [0_u32; 64];
        let got = unsafe { getgroups(64, groups.as_mut_ptr()) };
        for &g in groups.iter().take(usize::try_from(got).unwrap_or(0)) {
            push(g, &mut n);
        }
    }
    push(12, &mut n);
    n
}

/// C `getgrouplist` → nlist `_getgrouplist`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getgrouplist(
    name: *const c_char,
    basegid: c_int,
    groups: *mut c_int,
    ngroups: *mut c_int,
) -> c_int {
    if groups.is_null() || ngroups.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let mut list = [0_u32; 64];
    let n = group_list(name, basegid.cast_unsigned(), &mut list);
    let cap = usize::try_from(unsafe { ngroups.read() }).unwrap_or(0);
    let stored = n.min(cap);
    for (i, g) in list.iter().take(stored).enumerate() {
        unsafe { groups.add(i).write(g.cast_signed()) };
    }
    unsafe { ngroups.write(c_int::try_from(stored).unwrap_or(0)) };
    if n > cap { -1 } else { 0 }
}

/// C `getgrouplist_2` → nlist `_getgrouplist_2` (allocates the list; the caller frees it).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getgrouplist_2(
    name: *const c_char,
    basegid: u32,
    groups: *mut *mut u32,
) -> c_int {
    if groups.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let mut list = [0_u32; 64];
    let n = group_list(name, basegid, &mut list);
    let buf = unsafe { crate::kh_core::heap::malloc(n * 4) }.cast::<u32>();
    if buf.is_null() {
        errno::set_errno(ENOMEM);
        return -1;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(list.as_ptr(), buf, n);
        groups.write(buf);
    }
    c_int::try_from(n).unwrap_or(0)
}

/// C `initgroups` → nlist `_initgroups`: only a privileged process may change its groups.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn initgroups(_name: *const c_char, _basegid: c_int) -> c_int {
    if unsafe { crate::dylib::libsystem_c::posix::getuid() } != 0 {
        errno::set_errno(EPERM);
        return -1;
    }
    0
}

/// C `getaudit_addr` → nlist `_getaudit_addr`: no audit session.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getaudit_addr(info: *mut c_void, len: c_int) -> c_int {
    if info.is_null() || len < 0 {
        errno::set_errno(EINVAL);
        return -1;
    }
    unsafe { core::ptr::write_bytes(info.cast::<u8>(), 0, usize::try_from(len).unwrap_or(0)) };
    0
}
