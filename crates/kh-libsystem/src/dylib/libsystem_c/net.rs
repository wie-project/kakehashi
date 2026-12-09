//! Socket / DNS surface for curl G3 (trace-first).

use core::ffi::{c_int, c_void};

use crate::kh_core::errno;
use crate::kh_core::sys::{
    self, SYS_ACCEPT, SYS_BIND, SYS_CONNECT, SYS_GETPEERNAME, SYS_GETSOCKNAME, SYS_GETSOCKOPT,
    SYS_LISTEN, SYS_PIPE, SYS_POLL, SYS_RECVFROM, SYS_RECVMSG, SYS_SELECT, SYS_SENDMSG, SYS_SENDTO,
    SYS_SETSOCKOPT, SYS_SHUTDOWN, SYS_SOCKET, SYS_SOCKETPAIR,
};

const EFAULT: i32 = 14;
const EINVAL: i32 = 22;

#[inline]
fn ptr_u64(p: *const c_void) -> u64 {
    u64::try_from(p.addr()).unwrap_or(0)
}

#[inline]
fn apply_ret(ret: isize) -> isize {
    if ret < 0 {
        errno::set_errno(i32::try_from(ret.saturating_neg()).unwrap_or(1));
    }
    ret
}

#[inline]
fn ret_c_int(ret: isize) -> c_int {
    let r = apply_ret(ret);
    if r < 0 {
        -1
    } else {
        c_int::try_from(r).unwrap_or(c_int::MAX)
    }
}

/// POSIX `ssize_t`: success length, error always `-1` + errno (not `-errno`).
#[inline]
fn ret_ssize(ret: isize) -> isize {
    let r = apply_ret(ret);
    if r < 0 { -1 } else { r }
}

/// Soft PRNG state for `arc4random*` (not crypto-grade; curl init + clang temps).
static mut ARC4_STATE: u64 = 0x4B48_4152_4334_0001;

#[inline]
fn arc4_next_u32() -> u32 {
    // SAFETY: freestanding; races only scramble the stream.
    let mut state = unsafe { core::ptr::addr_of_mut!(ARC4_STATE).read_volatile() };
    if state == 0 {
        state = 0x4B48_4152_4334_0001;
    }
    // xorshift64*
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    unsafe {
        core::ptr::addr_of_mut!(ARC4_STATE).write_volatile(state);
    }
    u32::try_from(state >> 32).unwrap_or_else(|_| u32::try_from(state & 0xffff_ffff).unwrap_or(0))
}

/// C `arc4random` → nlist `_arc4random` (Apple clang temp names).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn arc4random() -> u32 {
    arc4_next_u32()
}

/// C `arc4random_uniform` → nlist `_arc4random_uniform`.
#[unsafe(no_mangle)]
#[allow(clippy::arithmetic_side_effects)] // modular range reduction
pub(crate) unsafe extern "C" fn arc4random_uniform(upper_bound: u32) -> u32 {
    if upper_bound <= 1 {
        return 0;
    }
    let min = upper_bound.wrapping_neg() % upper_bound;
    loop {
        let r = arc4_next_u32();
        if r >= min {
            return r % upper_bound;
        }
    }
}

/// C `arc4random_buf`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn arc4random_buf(buf: *mut c_void, nbytes: usize) {
    if buf.is_null() || nbytes == 0 {
        return;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), nbytes) };
    for b in out.iter_mut() {
        *b = u8::try_from(arc4_next_u32() & 0xff).unwrap_or(0);
    }
}

/// C `getentropy` → nlist `_getentropy` (rustup TLS / rustls).
///
/// Darwin rejects `buflen > 256`. Soft fill via [`arc4random_buf`].
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getentropy(buf: *mut c_void, buflen: usize) -> c_int {
    if buflen > 256 {
        errno::set_errno(EINVAL);
        return -1;
    }
    if buflen > 0 && buf.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    unsafe { arc4random_buf(buf, buflen) };
    0
}

/// C `pipe` → nlist `_pipe` (first G3 missing call).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn pipe(fildes: *mut c_int) -> c_int {
    if fildes.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let ret = unsafe { sys::syscall1(SYS_PIPE, ptr_u64(fildes.cast())) };
    ret_c_int(ret)
}

/// C `socket`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int {
    let ret = unsafe {
        sys::syscall3(
            SYS_SOCKET,
            u64::from(domain.cast_unsigned()),
            u64::from(ty.cast_unsigned()),
            u64::from(protocol.cast_unsigned()),
        )
    };
    ret_c_int(ret)
}

/// C `socketpair`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn socketpair(
    domain: c_int,
    ty: c_int,
    protocol: c_int,
    sv: *mut c_int,
) -> c_int {
    if sv.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let ret = unsafe {
        sys::syscall6(
            SYS_SOCKETPAIR,
            u64::from(domain.cast_unsigned()),
            u64::from(ty.cast_unsigned()),
            u64::from(protocol.cast_unsigned()),
            ptr_u64(sv.cast()),
            0,
            0,
        )
    };
    ret_c_int(ret)
}

/// C `connect`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int {
    let ret = unsafe {
        sys::syscall3(
            SYS_CONNECT,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(addr),
            u64::from(addrlen),
        )
    };
    ret_c_int(ret)
}

/// C `bind`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int {
    let ret = unsafe {
        sys::syscall3(
            SYS_BIND,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(addr),
            u64::from(addrlen),
        )
    };
    ret_c_int(ret)
}

/// C `listen`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn listen(sockfd: c_int, backlog: c_int) -> c_int {
    let ret = unsafe {
        sys::syscall2(
            SYS_LISTEN,
            u64::from(sockfd.cast_unsigned()),
            u64::from(backlog.cast_unsigned()),
        )
    };
    ret_c_int(ret)
}

/// C `accept`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn accept(
    sockfd: c_int,
    addr: *mut c_void,
    addrlen: *mut u32,
) -> c_int {
    let ret = unsafe {
        sys::syscall3(
            SYS_ACCEPT,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(addr),
            ptr_u64(addrlen.cast()),
        )
    };
    ret_c_int(ret)
}

/// C `setsockopt`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn setsockopt(
    sockfd: c_int,
    level: c_int,
    optname: c_int,
    optval: *const c_void,
    optlen: u32,
) -> c_int {
    let ret = unsafe {
        sys::syscall6(
            SYS_SETSOCKOPT,
            u64::from(sockfd.cast_unsigned()),
            u64::from(level.cast_unsigned()),
            u64::from(optname.cast_unsigned()),
            ptr_u64(optval),
            u64::from(optlen),
            0,
        )
    };
    ret_c_int(ret)
}

/// C `getsockopt`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getsockopt(
    sockfd: c_int,
    level: c_int,
    optname: c_int,
    optval: *mut c_void,
    optlen: *mut u32,
) -> c_int {
    let ret = unsafe {
        sys::syscall6(
            SYS_GETSOCKOPT,
            u64::from(sockfd.cast_unsigned()),
            u64::from(level.cast_unsigned()),
            u64::from(optname.cast_unsigned()),
            ptr_u64(optval),
            ptr_u64(optlen.cast()),
            0,
        )
    };
    ret_c_int(ret)
}

/// C `shutdown`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn shutdown(sockfd: c_int, how: c_int) -> c_int {
    let ret = unsafe {
        sys::syscall2(
            SYS_SHUTDOWN,
            u64::from(sockfd.cast_unsigned()),
            u64::from(how.cast_unsigned()),
        )
    };
    ret_c_int(ret)
}

/// C `getsockname`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getsockname(
    sockfd: c_int,
    addr: *mut c_void,
    addrlen: *mut u32,
) -> c_int {
    let ret = unsafe {
        sys::syscall3(
            SYS_GETSOCKNAME,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(addr),
            ptr_u64(addrlen.cast()),
        )
    };
    ret_c_int(ret)
}

/// C `getpeername`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getpeername(
    sockfd: c_int,
    addr: *mut c_void,
    addrlen: *mut u32,
) -> c_int {
    let ret = unsafe {
        sys::syscall3(
            SYS_GETPEERNAME,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(addr),
            ptr_u64(addrlen.cast()),
        )
    };
    ret_c_int(ret)
}

/// C `sendto`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sendto(
    sockfd: c_int,
    buf: *const c_void,
    len: usize,
    flags: c_int,
    dest: *const c_void,
    addrlen: u32,
) -> isize {
    if buf.is_null() && len > 0 {
        errno::set_errno(EFAULT);
        return -1;
    }
    let ret = unsafe {
        sys::syscall6(
            SYS_SENDTO,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(buf),
            u64::try_from(len).unwrap_or(0),
            u64::from(flags.cast_unsigned()),
            ptr_u64(dest),
            u64::from(addrlen),
        )
    };
    ret_ssize(ret)
}

/// C `send`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn send(
    sockfd: c_int,
    buf: *const c_void,
    len: usize,
    flags: c_int,
) -> isize {
    unsafe { sendto(sockfd, buf, len, flags, core::ptr::null(), 0) }
}

/// C `sendmsg` → nlist `_sendmsg` (HTTP/3 / UDP paths).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sendmsg(sockfd: c_int, msg: *const c_void, flags: c_int) -> isize {
    if msg.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let ret = unsafe {
        sys::syscall3(
            SYS_SENDMSG,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(msg),
            u64::from(flags.cast_unsigned()),
        )
    };
    ret_ssize(ret)
}

/// C `recvmsg` → nlist `_recvmsg`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn recvmsg(sockfd: c_int, msg: *mut c_void, flags: c_int) -> isize {
    if msg.is_null() {
        errno::set_errno(EFAULT);
        return -1;
    }
    let ret = unsafe {
        sys::syscall3(
            SYS_RECVMSG,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(msg),
            u64::from(flags.cast_unsigned()),
        )
    };
    ret_ssize(ret)
}

/// Darwin `connectx` → fall back to `connect` on the destination endpoint.
///
/// Used by TCP Fast Open / multipath paths; enough for curl `--tcp-fastopen`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn connectx(
    socket: c_int,
    endpoints: *const c_void,
    _associd: u32,
    _flags: u32,
    _iov: *const c_void,
    _iovcnt: u32,
    len: *mut usize,
    _connid: *mut u32,
) -> c_int {
    if endpoints.is_null() {
        errno::set_errno(EINVAL);
        return -1;
    }
    // Darwin sa_endpoints_t (arm64 LP64):
    //   u32 sae_srcif; pad; sockaddr* sae_srcaddr; u32 sae_srcaddrlen; pad;
    //   sockaddr* sae_dstaddr; u32 sae_dstaddrlen; pad;
    // Offsets: dstaddr @ 24, dstlen @ 32.
    let base = endpoints.cast::<u8>();
    // SAFETY: guest endpoints buffer; read unaligned pointer + length.
    let dst = unsafe {
        let mut raw = [0_u8; 8];
        core::ptr::copy_nonoverlapping(base.add(24), raw.as_mut_ptr(), 8);
        let addr = usize::from_le_bytes(raw);
        core::ptr::with_exposed_provenance::<c_void>(addr)
    };
    let dstlen = unsafe {
        let mut raw = [0_u8; 4];
        core::ptr::copy_nonoverlapping(base.add(32), raw.as_mut_ptr(), 4);
        u32::from_le_bytes(raw)
    };
    if dst.is_null() || dstlen == 0 {
        errno::set_errno(EINVAL);
        return -1;
    }
    let rc = unsafe { connect(socket, dst, dstlen) };
    if rc == 0 && !len.is_null() {
        unsafe {
            len.write(0);
        }
    }
    rc
}

/// C `recvfrom`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn recvfrom(
    sockfd: c_int,
    buf: *mut c_void,
    len: usize,
    flags: c_int,
    src: *mut c_void,
    addrlen: *mut u32,
) -> isize {
    if buf.is_null() && len > 0 {
        errno::set_errno(EFAULT);
        return -1;
    }
    let ret = unsafe {
        sys::syscall6(
            SYS_RECVFROM,
            u64::from(sockfd.cast_unsigned()),
            ptr_u64(buf),
            u64::try_from(len).unwrap_or(0),
            u64::from(flags.cast_unsigned()),
            ptr_u64(src),
            ptr_u64(addrlen.cast()),
        )
    };
    ret_ssize(ret)
}

/// C `recv`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn recv(
    sockfd: c_int,
    buf: *mut c_void,
    len: usize,
    flags: c_int,
) -> isize {
    unsafe {
        recvfrom(
            sockfd,
            buf,
            len,
            flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// C `poll`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn poll(fds: *mut c_void, nfds: u32, timeout: c_int) -> c_int {
    let ret = unsafe {
        sys::syscall3(
            SYS_POLL,
            ptr_u64(fds),
            u64::from(nfds),
            u64::from(timeout.cast_unsigned()),
        )
    };
    ret_c_int(ret)
}

/// C `select`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn select(
    nfds: c_int,
    readfds: *mut c_void,
    writefds: *mut c_void,
    exceptfds: *mut c_void,
    timeout: *mut c_void,
) -> c_int {
    let ret = unsafe {
        sys::syscall6(
            SYS_SELECT,
            u64::from(nfds.cast_unsigned()),
            ptr_u64(readfds),
            ptr_u64(writefds),
            ptr_u64(exceptfds),
            ptr_u64(timeout),
            0,
        )
    };
    ret_c_int(ret)
}

/// Darwin `select$DARWIN_EXTSN` alias.
#[unsafe(export_name = "select$DARWIN_EXTSN")]
pub(crate) unsafe extern "C" fn select_darwin_extsn(
    nfds: c_int,
    readfds: *mut c_void,
    writefds: *mut c_void,
    exceptfds: *mut c_void,
    timeout: *mut c_void,
) -> c_int {
    unsafe { select(nfds, readfds, writefds, exceptfds, timeout) }
}

/// C `si_destination_compare` → nlist `_si_destination_compare`.
///
/// Apple libinfo export (re-exported by libSystem). Public headers do not
/// document the arity; callers use either two `sockaddr *` (qsort) or
/// `(sa1, salen1, sa2, salen2)`. A socklen is never a userland pointer, so
/// we pick the pair from the registers.
///
/// Returns `<0` / `0` / `>0` like `memcmp` (family, then address bytes).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn si_destination_compare(
    sa1: *const u8,
    a: u64,
    sa2_or_unused: *const u8,
    _b: u64,
) -> c_int {
    let sa2 = if looks_like_guest_ptr(a) {
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(a).unwrap_or(0))
    } else {
        sa2_or_unused
    };
    unsafe { sockaddr_cmp(sa1, sa2) }
}

fn looks_like_guest_ptr(x: u64) -> bool {
    // socklen_t for inet/inet6 is 16..28; sockaddr_un is ≤ 106.
    x > 256 && x < (1_u64 << 48)
}

unsafe fn sockaddr_cmp(a: *const u8, b: *const u8) -> c_int {
    if a.is_null() || b.is_null() {
        return if a.is_null() && b.is_null() {
            0
        } else if a.is_null() {
            -1
        } else {
            1
        };
    }
    // Darwin `sockaddr`: sa_len, sa_family, sa_data[].
    let (fa, la) = unsafe { sockaddr_fam_len(a) };
    let (fb, lb) = unsafe { sockaddr_fam_len(b) };
    if fa != fb {
        return c_int::from(i16::from(fa).saturating_sub(i16::from(fb)));
    }
    let n = usize::from(la.min(lb)).max(2);
    unsafe {
        for i in 0..n {
            let ca = *a.add(i);
            let cb = *b.add(i);
            if ca != cb {
                return c_int::from(i16::from(ca).saturating_sub(i16::from(cb)));
            }
        }
    }
    c_int::from(i16::from(la).saturating_sub(i16::from(lb)))
}

unsafe fn sockaddr_fam_len(sa: *const u8) -> (u8, u8) {
    unsafe {
        let slen = *sa;
        let fam = *sa.add(1);
        let fallback = if fam == 30 { 28 } else { 16 };
        let len = if slen == 0 { fallback } else { slen };
        (fam, len)
    }
}
