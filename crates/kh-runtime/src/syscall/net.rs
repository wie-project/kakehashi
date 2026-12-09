//! BSD socket / poll surface for curl G3 (trace-first).
//!
//! Darwin sockaddr_in uses `sa_len` + `sa_family` (bytes 0–1). Linux uses
//! `sa_family_t` (u16) at offset 0. AF_INET6 numbers also differ (Darwin 30 vs
//! Linux 10). Option numbers are translated for the common curl set.

use crate::host;
use crate::mem::registry_check_range;

use super::common::{
    EBADF, EFAULT, EINVAL, ENOMEM, EPERM, SyscallArgs, SyscallResult, guest_slice, guest_slice_mut,
    guest_write, guest_write_u32, reg_as_i32,
};
use super::fd::{alloc_guest_fd_inheritable, guest_to_host_fd};

/// Darwin `AF_*` (subset).
const DARWIN_AF_UNIX: i32 = 1;
const DARWIN_AF_INET: i32 = 2;
const DARWIN_AF_INET6: i32 = 30;

/// Darwin `SOCK_*` (match Linux for stream/dgram/raw).
const DARWIN_SOCK_STREAM: i32 = 1;
const DARWIN_SOCK_DGRAM: i32 = 2;
const DARWIN_SOCK_RAW: i32 = 3;
/// Darwin `SOCK_NONBLOCK` (not Linux `04000`).
const DARWIN_SOCK_NONBLOCK: i32 = 0x2000_0000;

/// Darwin `SOL_SOCKET`.
const DARWIN_SOL_SOCKET: i32 = 0xffff;

/// Common Darwin `SO_*` (subset used by curl).
const DARWIN_SO_REUSEADDR: i32 = 0x0004;
const DARWIN_SO_KEEPALIVE: i32 = 0x0008;
const DARWIN_SO_LINGER: i32 = 0x0080;
const DARWIN_SO_NOSIGPIPE: i32 = 0x1022;
const DARWIN_SO_RCVTIMEO: i32 = 0x1006;
const DARWIN_SO_SNDTIMEO: i32 = 0x1005;
const DARWIN_SO_ERROR: i32 = 0x1007;
const DARWIN_SO_TYPE: i32 = 0x1008;
const DARWIN_SO_RCVBUF: i32 = 0x1002;
const DARWIN_SO_SNDBUF: i32 = 0x1001;

/// Darwin `IPPROTO_*` / TCP.
const DARWIN_IPPROTO_TCP: i32 = 6;
const DARWIN_IPPROTO_IP: i32 = 0;
const DARWIN_IPPROTO_IPV6: i32 = 41;
const DARWIN_TCP_NODELAY: i32 = 0x01;
const DARWIN_IP_TOS: i32 = 3;
const DARWIN_IPV6_TCLASS: i32 = 36;

fn net_log(msg: &str) {
    // Success-path chatter only at debug (`kh -vv` / `KAKEHASHI_LOG=debug`).
    tracing::debug!(target: "kh_runtime::syscall::net", "{msg}");
}

const DARWIN_EINPROGRESS: i64 = 36;
const DARWIN_ETIMEDOUT: i64 = 60;
const DARWIN_EAFNOSUPPORT: i64 = 47;

fn darwin_af_to_host(af: i32) -> Option<libc::c_int> {
    match af {
        0 => Some(libc::AF_UNSPEC),
        DARWIN_AF_UNIX => Some(libc::AF_UNIX),
        DARWIN_AF_INET => Some(libc::AF_INET),
        DARWIN_AF_INET6 => Some(libc::AF_INET6),
        _ => None,
    }
}

fn host_af_to_darwin(af: i32) -> i32 {
    if af == libc::AF_INET {
        DARWIN_AF_INET
    } else if af == libc::AF_INET6 {
        DARWIN_AF_INET6
    } else if af == libc::AF_UNIX {
        DARWIN_AF_UNIX
    } else if af == libc::AF_UNSPEC {
        0
    } else {
        af
    }
}

fn darwin_socktype_to_host(ty: i32) -> Option<libc::c_int> {
    let base = ty & 0xff;
    match base {
        DARWIN_SOCK_STREAM => Some(libc::SOCK_STREAM),
        DARWIN_SOCK_DGRAM => Some(libc::SOCK_DGRAM),
        DARWIN_SOCK_RAW => Some(libc::SOCK_RAW),
        0 => Some(0),
        _ => None,
    }
}

fn put_u8(buf: &mut [u8], idx: usize, v: u8) {
    if let Some(slot) = buf.get_mut(idx) {
        *slot = v;
    }
}

fn copy_range(dst: &mut [u8], dst_off: usize, src: &[u8]) {
    if let Some(d) = dst.get_mut(dst_off..dst_off.saturating_add(src.len()))
        && d.len() == src.len()
    {
        d.copy_from_slice(src);
    }
}

/// Translate Darwin sockaddr bytes for host libc (AF rewrite).
///
/// May **grow** `buf` for `AF_UNIX` so bottle path translation is not truncated.
fn darwin_sockaddr_to_host(buf: &mut Vec<u8>) -> Result<(), i64> {
    if buf.len() < 2 {
        return Err(EINVAL);
    }
    // XNU: byte0 = sa_len, byte1 = sa_family.
    let sa_family = i32::from(*buf.get(1).unwrap_or(&0));
    match sa_family {
        DARWIN_AF_INET if buf.len() >= 8 => {
            let port = [*buf.get(2).unwrap_or(&0), *buf.get(3).unwrap_or(&0)];
            let addr = [
                *buf.get(4).unwrap_or(&0),
                *buf.get(5).unwrap_or(&0),
                *buf.get(6).unwrap_or(&0),
                *buf.get(7).unwrap_or(&0),
            ];
            buf.fill(0);
            let fam = u16::try_from(libc::AF_INET).unwrap_or(2).to_ne_bytes();
            put_u8(buf, 0, *fam.first().unwrap_or(&0));
            put_u8(buf, 1, *fam.get(1).unwrap_or(&0));
            put_u8(buf, 2, port[0]);
            put_u8(buf, 3, port[1]);
            put_u8(buf, 4, addr[0]);
            put_u8(buf, 5, addr[1]);
            put_u8(buf, 6, addr[2]);
            put_u8(buf, 7, addr[3]);
            Ok(())
        }
        DARWIN_AF_INET6 if buf.len() >= 28 => {
            let port = [*buf.get(2).unwrap_or(&0), *buf.get(3).unwrap_or(&0)];
            let flow = [
                *buf.get(4).unwrap_or(&0),
                *buf.get(5).unwrap_or(&0),
                *buf.get(6).unwrap_or(&0),
                *buf.get(7).unwrap_or(&0),
            ];
            let mut addr = [0_u8; 16];
            if let Some(src) = buf.get(8..24) {
                addr.copy_from_slice(src);
            }
            let scope = [
                *buf.get(24).unwrap_or(&0),
                *buf.get(25).unwrap_or(&0),
                *buf.get(26).unwrap_or(&0),
                *buf.get(27).unwrap_or(&0),
            ];
            buf.fill(0);
            let fam = u16::try_from(libc::AF_INET6).unwrap_or(10).to_ne_bytes();
            put_u8(buf, 0, *fam.first().unwrap_or(&0));
            put_u8(buf, 1, *fam.get(1).unwrap_or(&0));
            put_u8(buf, 2, port[0]);
            put_u8(buf, 3, port[1]);
            copy_range(buf, 4, &flow);
            copy_range(buf, 8, &addr);
            copy_range(buf, 24, &scope);
            Ok(())
        }
        DARWIN_AF_UNIX | 0 => {
            // Darwin: sa_len @0, sa_family @1, sun_path @2…
            // Linux:  sa_family u16 @0, sun_path @2…
            // Note: some guests leave sun_len=0 and pass the real size as
            // connect()'s addrlen only — prefer buffer length then.
            let sa_len = usize::from(*buf.first().unwrap_or(&0));
            let path_end = if sa_len > 2 {
                sa_len.min(buf.len())
            } else {
                buf.len()
            };
            let path_bytes = buf.get(2..path_end).unwrap_or(&[]).to_vec();
            // NUL-terminated guest path (may be abstract if first byte is 0).
            let is_abstract = path_bytes.first().copied() == Some(0);
            let host_path = if is_abstract {
                path_bytes
            } else {
                let cstr_end = path_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(path_bytes.len());
                let guest = String::from_utf8_lossy(path_bytes.get(..cstr_end).unwrap_or(&[]));
                if let Ok(p) = crate::bottle::translate_path(guest.as_ref()) {
                    let mut b = p.into_os_string().into_encoded_bytes();
                    b.push(0);
                    b
                } else {
                    let mut b = path_bytes;
                    if !b.ends_with(&[0]) {
                        b.push(0);
                    }
                    b
                }
            };
            // Linux sockaddr_un is typically 110 bytes; **grow** the buffer so
            // translated bottle paths are not truncated to Darwin sa_len.
            let need = 2usize
                .saturating_add(host_path.len())
                .max(buf.len())
                .min(110);
            let mut out = vec![0_u8; need];
            let fam = u16::try_from(libc::AF_UNIX).unwrap_or(1).to_ne_bytes();
            put_u8(&mut out, 0, *fam.first().unwrap_or(&0));
            put_u8(&mut out, 1, *fam.get(1).unwrap_or(&0));
            let copy_n = host_path.len().min(out.len().saturating_sub(2));
            if let Some(dst) = out.get_mut(2..2usize.saturating_add(copy_n)) {
                dst.copy_from_slice(host_path.get(..copy_n).unwrap_or(&[]));
            }
            *buf = out;
            Ok(())
        }
        _ => Err(EPERM),
    }
}

/// Darwin `sockaddr_un` is 106 bytes; an unnamed one is reported as 16.
const DARWIN_SUN_LEN: usize = 106;
const DARWIN_SUN_UNNAMED_LEN: usize = 16;

/// Host sockaddr bytes → the Darwin form (`sa_len`, `sa_family`, …).
///
/// The result's length is what Darwin reports as the address length, which
/// can differ from the host's (an unnamed unix socket is 2 bytes there, 16 here).
fn host_sockaddr_to_darwin(buf: &[u8]) -> Vec<u8> {
    let mut out = buf.to_vec();
    if out.len() < 2 {
        return out;
    }
    let host_af = i32::from(u16::from_ne_bytes([
        *out.first().unwrap_or(&0),
        *out.get(1).unwrap_or(&0),
    ]));
    let darwin_af = host_af_to_darwin(host_af);
    if darwin_af == DARWIN_AF_INET && out.len() >= 8 {
        out.truncate(16);
        out.resize(16, 0);
        put_u8(&mut out, 0, 16);
        put_u8(&mut out, 1, u8::try_from(DARWIN_AF_INET).unwrap_or(2));
    } else if darwin_af == DARWIN_AF_INET6 && out.len() >= 28 {
        // flowinfo, address and scope id keep their positions; only the first
        // two bytes change.
        out.truncate(28);
        put_u8(&mut out, 0, 28);
        put_u8(&mut out, 1, u8::try_from(DARWIN_AF_INET6).unwrap_or(30));
    } else if darwin_af == DARWIN_AF_UNIX {
        let path = out.get(2..).unwrap_or(&[]);
        if path.is_empty() {
            out = vec![0_u8; DARWIN_SUN_UNNAMED_LEN];
        } else {
            let abstract_name = path.first().copied() == Some(0);
            let end = if abstract_name {
                path.len()
            } else {
                path.iter().position(|&b| b == 0).unwrap_or(path.len())
            };
            let mut guest_path = path.get(..end).unwrap_or(&[]).to_vec();
            if !abstract_name && let Some(root) = crate::bottle::bottle_root() {
                let root = root.into_os_string().into_encoded_bytes();
                if let Some(rest) = guest_path.strip_prefix(root.as_slice()) {
                    guest_path = if rest.is_empty() {
                        b"/".to_vec()
                    } else {
                        rest.to_vec()
                    };
                }
            }
            out = vec![0_u8; DARWIN_SUN_LEN];
            let n = guest_path.len().min(DARWIN_SUN_LEN.saturating_sub(2));
            copy_range(&mut out, 2, guest_path.get(..n).unwrap_or(&[]));
        }
        let total = u8::try_from(out.len()).unwrap_or(106);
        put_u8(&mut out, 0, total);
        put_u8(&mut out, 1, u8::try_from(DARWIN_AF_UNIX).unwrap_or(1));
    }
    out
}

/// Write a Darwin sockaddr to the guest and report its full length, like
/// `accept`/`getsockname` do: the buffer gets at most the guest's length, the
/// length field gets the length the address needs.
fn write_sockaddr_out(addr_ptr: u64, len_ptr: u64, host_addr: &[u8]) {
    let darwin = host_sockaddr_to_darwin(host_addr);
    let cap = usize::try_from(read_u32_at(len_ptr)).unwrap_or(0);
    let n = darwin.len().min(cap);
    if n > 0 && addr_ptr != 0 && registry_check_range(addr_ptr, n, true) {
        guest_write(addr_ptr, darwin.get(..n).unwrap_or(&[]));
    }
    guest_write_u32(len_ptr, u32::try_from(darwin.len()).unwrap_or(0));
}

fn read_u32_at(ptr: u64) -> u32 {
    if ptr == 0 || !registry_check_range(ptr, 4, false) {
        return 0;
    }
    u32::from_le_bytes(guest_slice(ptr, 4).try_into().unwrap_or([0; 4]))
}

/// How a Darwin socket option reads back.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OptKind {
    /// Plain pass-through value.
    Value,
    /// Boolean: Darwin reports the option's own bit (`SO_REUSEADDR` reads 4).
    Flag(i32),
    /// Emulated in the runtime (`SO_NOSIGPIPE`).
    NoSigpipe,
    /// Not available through `getsockopt` on Darwin (`SO_ACCEPTCONN`).
    Unsupported,
    /// `SO_NREAD`: bytes waiting to be read.
    Nread,
    /// Darwin `SO_SNDLOWAT` default (the host cannot change it).
    SndLowat,
}

/// A Darwin option resolved to the host's level and name.
struct SockOpt {
    level: libc::c_int,
    name: libc::c_int,
    kind: OptKind,
}

/// Why a Darwin option could not be mapped.
enum OptError {
    /// Unknown protocol level or option for this level: Darwin `EINVAL`.
    Invalid,
    /// Unknown option at a known level: Darwin `ENOPROTOOPT`.
    NoOpt,
}

// Linux option numbers the `libc` crate only defines when built for Linux; the
// runtime executes guests on Linux hosts only, so the values are written out.
const HOST_TCP_CORK: i32 = 3;
const HOST_TCP_KEEPIDLE: i32 = 4;
const HOST_IP_OPTIONS: i32 = 4;
const HOST_IP_RECVOPTS: i32 = 6;
const HOST_IP_RETOPTS: i32 = 7;
const HOST_IPV6_ADD_MEMBERSHIP: i32 = 20;
const HOST_IPV6_DROP_MEMBERSHIP: i32 = 21;

const DARWIN_SO_DEBUG: i32 = 0x0001;
const DARWIN_SO_ACCEPTCONN: i32 = 0x0002;
const DARWIN_SO_DONTROUTE: i32 = 0x0010;
const DARWIN_SO_BROADCAST: i32 = 0x0020;
const DARWIN_SO_OOBINLINE: i32 = 0x0100;
const DARWIN_SO_REUSEPORT: i32 = 0x0200;
const DARWIN_SO_TIMESTAMP: i32 = 0x0400;
const DARWIN_SO_SNDLOWAT: i32 = 0x1003;
const DARWIN_SO_RCVLOWAT: i32 = 0x1004;
const DARWIN_SO_NREAD: i32 = 0x1020;
const DARWIN_SO_SNDLOWAT_DEFAULT: i32 = 2048;

const DARWIN_TCP_MAXSEG: i32 = 0x02;
const DARWIN_TCP_NOPUSH: i32 = 0x04;
const DARWIN_TCP_KEEPALIVE: i32 = 0x10;
const DARWIN_TCP_KEEPINTVL: i32 = 0x101;
const DARWIN_TCP_KEEPCNT: i32 = 0x102;
/// Bit `TCP_NODELAY` reads back as on Darwin.
const DARWIN_TCP_NODELAY_BIT: i32 = 0x04;
/// Bit `TCP_NOPUSH` reads back as on Darwin.
const DARWIN_TCP_NOPUSH_BIT: i32 = 0x1000;

const DARWIN_IP_OPTIONS: i32 = 1;
const DARWIN_IP_HDRINCL: i32 = 2;
const DARWIN_IP_TTL: i32 = 4;
const DARWIN_IP_RECVOPTS: i32 = 5;
const DARWIN_IP_RETOPTS: i32 = 8;
const DARWIN_IP_MULTICAST_IF: i32 = 9;
const DARWIN_IP_MULTICAST_TTL: i32 = 10;
const DARWIN_IP_MULTICAST_LOOP: i32 = 11;
const DARWIN_IP_ADD_MEMBERSHIP: i32 = 12;
const DARWIN_IP_DROP_MEMBERSHIP: i32 = 13;
const DARWIN_IP_RECVDSTADDR: i32 = 7;
const DARWIN_IP_RECVTTL: i32 = 24;
const DARWIN_IP_PKTINFO: i32 = 26;

const DARWIN_IPV6_UNICAST_HOPS: i32 = 4;
const DARWIN_IPV6_MULTICAST_IF: i32 = 9;
const DARWIN_IPV6_MULTICAST_HOPS: i32 = 10;
const DARWIN_IPV6_MULTICAST_LOOP: i32 = 11;
const DARWIN_IPV6_JOIN_GROUP: i32 = 12;
const DARWIN_IPV6_LEAVE_GROUP: i32 = 13;
const DARWIN_IPV6_V6ONLY: i32 = 27;
const DARWIN_IPV6_RECVTCLASS: i32 = 35;
const DARWIN_IPV6_RECVPKTINFO: i32 = 61;
const DARWIN_IPV6_PKTINFO: i32 = 46;

const fn so(name: libc::c_int, kind: OptKind) -> SockOpt {
    SockOpt {
        level: libc::SOL_SOCKET,
        name,
        kind,
    }
}

const fn at(level: libc::c_int, name: libc::c_int, kind: OptKind) -> SockOpt {
    SockOpt { level, name, kind }
}

fn map_sockopt(level: i32, optname: i32) -> Result<SockOpt, OptError> {
    use OptKind::{Flag, NoSigpipe, Nread, SndLowat, Unsupported, Value};
    if level == DARWIN_SOL_SOCKET {
        return Ok(match optname {
            DARWIN_SO_DEBUG => so(libc::SO_DEBUG, Flag(DARWIN_SO_DEBUG)),
            DARWIN_SO_ACCEPTCONN => so(libc::SO_ACCEPTCONN, Unsupported),
            DARWIN_SO_REUSEADDR => so(libc::SO_REUSEADDR, Flag(DARWIN_SO_REUSEADDR)),
            DARWIN_SO_KEEPALIVE => so(libc::SO_KEEPALIVE, Flag(DARWIN_SO_KEEPALIVE)),
            DARWIN_SO_DONTROUTE => so(libc::SO_DONTROUTE, Flag(DARWIN_SO_DONTROUTE)),
            DARWIN_SO_BROADCAST => so(libc::SO_BROADCAST, Flag(DARWIN_SO_BROADCAST)),
            DARWIN_SO_OOBINLINE => so(libc::SO_OOBINLINE, Flag(DARWIN_SO_OOBINLINE)),
            DARWIN_SO_REUSEPORT => so(libc::SO_REUSEPORT, Flag(DARWIN_SO_REUSEPORT)),
            DARWIN_SO_TIMESTAMP => so(libc::SO_TIMESTAMP, Flag(DARWIN_SO_TIMESTAMP)),
            DARWIN_SO_LINGER => so(libc::SO_LINGER, Value),
            DARWIN_SO_SNDBUF => so(libc::SO_SNDBUF, Value),
            DARWIN_SO_RCVBUF => so(libc::SO_RCVBUF, Value),
            DARWIN_SO_SNDLOWAT => so(libc::SO_SNDLOWAT, SndLowat),
            DARWIN_SO_RCVLOWAT => so(libc::SO_RCVLOWAT, Value),
            DARWIN_SO_SNDTIMEO => so(libc::SO_SNDTIMEO, Value),
            DARWIN_SO_RCVTIMEO => so(libc::SO_RCVTIMEO, Value),
            DARWIN_SO_ERROR => so(libc::SO_ERROR, Value),
            DARWIN_SO_TYPE => so(libc::SO_TYPE, Value),
            DARWIN_SO_NREAD => so(0, Nread),
            DARWIN_SO_NOSIGPIPE => so(0, NoSigpipe),
            _ => return Err(OptError::NoOpt),
        });
    }
    if level == DARWIN_IPPROTO_TCP {
        return Ok(match optname {
            DARWIN_TCP_NODELAY => at(
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                Flag(DARWIN_TCP_NODELAY_BIT),
            ),
            DARWIN_TCP_MAXSEG => at(libc::IPPROTO_TCP, libc::TCP_MAXSEG, Value),
            DARWIN_TCP_NOPUSH => at(
                libc::IPPROTO_TCP,
                HOST_TCP_CORK,
                Flag(DARWIN_TCP_NOPUSH_BIT),
            ),
            DARWIN_TCP_KEEPALIVE => at(libc::IPPROTO_TCP, HOST_TCP_KEEPIDLE, Value),
            DARWIN_TCP_KEEPINTVL => at(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, Value),
            DARWIN_TCP_KEEPCNT => at(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, Value),
            _ => return Err(OptError::NoOpt),
        });
    }
    if level == DARWIN_IPPROTO_IP {
        return Ok(match optname {
            DARWIN_IP_OPTIONS => at(libc::IPPROTO_IP, HOST_IP_OPTIONS, Value),
            DARWIN_IP_HDRINCL => at(libc::IPPROTO_IP, libc::IP_HDRINCL, Value),
            DARWIN_IP_TOS => at(libc::IPPROTO_IP, libc::IP_TOS, Value),
            DARWIN_IP_TTL => at(libc::IPPROTO_IP, libc::IP_TTL, Value),
            DARWIN_IP_RECVOPTS => at(libc::IPPROTO_IP, HOST_IP_RECVOPTS, Value),
            DARWIN_IP_RETOPTS => at(libc::IPPROTO_IP, HOST_IP_RETOPTS, Value),
            DARWIN_IP_MULTICAST_IF => at(libc::IPPROTO_IP, libc::IP_MULTICAST_IF, Value),
            DARWIN_IP_MULTICAST_TTL => at(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, Value),
            DARWIN_IP_MULTICAST_LOOP => at(libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, Value),
            DARWIN_IP_ADD_MEMBERSHIP => at(libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, Value),
            DARWIN_IP_DROP_MEMBERSHIP => at(libc::IPPROTO_IP, libc::IP_DROP_MEMBERSHIP, Value),
            DARWIN_IP_RECVTTL => at(libc::IPPROTO_IP, libc::IP_RECVTTL, Value),
            DARWIN_IP_RECVDSTADDR | DARWIN_IP_PKTINFO => {
                at(libc::IPPROTO_IP, libc::IP_PKTINFO, Value)
            }
            _ => return Err(OptError::NoOpt),
        });
    }
    if level == DARWIN_IPPROTO_IPV6 {
        return Ok(match optname {
            DARWIN_IPV6_UNICAST_HOPS => at(libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, Value),
            DARWIN_IPV6_MULTICAST_IF => at(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, Value),
            DARWIN_IPV6_MULTICAST_HOPS => at(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, Value),
            DARWIN_IPV6_MULTICAST_LOOP => at(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, Value),
            DARWIN_IPV6_JOIN_GROUP => at(libc::IPPROTO_IPV6, HOST_IPV6_ADD_MEMBERSHIP, Value),
            DARWIN_IPV6_LEAVE_GROUP => at(libc::IPPROTO_IPV6, HOST_IPV6_DROP_MEMBERSHIP, Value),
            DARWIN_IPV6_V6ONLY => at(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, Value),
            DARWIN_IPV6_TCLASS => at(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, Value),
            DARWIN_IPV6_RECVTCLASS => at(libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, Value),
            DARWIN_IPV6_RECVPKTINFO => at(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, Value),
            DARWIN_IPV6_PKTINFO => at(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, Value),
            _ => return Err(OptError::Invalid),
        });
    }
    Err(OptError::Invalid)
}

/// Guest fds (by host fd) with `SO_NOSIGPIPE` set. Cleared whenever a socket is
/// created, so a reused descriptor number starts clean.
static NOSIGPIPE: std::sync::Mutex<Vec<std::os::fd::RawFd>> = std::sync::Mutex::new(Vec::new());

fn nosigpipe_lock() -> std::sync::MutexGuard<'static, Vec<std::os::fd::RawFd>> {
    NOSIGPIPE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn nosigpipe_set(hfd: std::os::fd::RawFd, on: bool) {
    let mut set = nosigpipe_lock();
    set.retain(|&fd| fd != hfd);
    if on {
        set.push(hfd);
    }
}

pub(super) fn nosigpipe_get(hfd: std::os::fd::RawFd) -> bool {
    nosigpipe_lock().contains(&hfd)
}

/// Darwin `MSG_*` bits that matter, and their Linux values.
const DARWIN_MSG_OOB: i32 = 0x1;
const DARWIN_MSG_PEEK: i32 = 0x2;
const DARWIN_MSG_DONTROUTE: i32 = 0x4;
const DARWIN_MSG_EOR: i32 = 0x8;
const DARWIN_MSG_TRUNC: i32 = 0x10;
const DARWIN_MSG_CTRUNC: i32 = 0x20;
const DARWIN_MSG_WAITALL: i32 = 0x40;
const DARWIN_MSG_DONTWAIT: i32 = 0x80;
const DARWIN_MSG_NOSIGNAL: i32 = 0x0008_0000;

/// Darwin `MSG_*` flags → host flags (unknown bits are dropped).
fn msgflags_to_host(flags: i32) -> i32 {
    let table = [
        (DARWIN_MSG_OOB, libc::MSG_OOB),
        (DARWIN_MSG_PEEK, libc::MSG_PEEK),
        (DARWIN_MSG_DONTROUTE, libc::MSG_DONTROUTE),
        (DARWIN_MSG_EOR, libc::MSG_EOR),
        (DARWIN_MSG_WAITALL, libc::MSG_WAITALL),
        (DARWIN_MSG_DONTWAIT, libc::MSG_DONTWAIT),
    ];
    table
        .iter()
        .filter(|(darwin, _)| flags & darwin != 0)
        .fold(0, |acc, (_, host)| acc | host)
}

/// Host `msg_flags` returned by `recvmsg` → Darwin bits.
fn msgflags_to_darwin(flags: i32) -> i32 {
    let table = [
        (libc::MSG_OOB, DARWIN_MSG_OOB),
        (libc::MSG_EOR, DARWIN_MSG_EOR),
        (libc::MSG_TRUNC, DARWIN_MSG_TRUNC),
        (libc::MSG_CTRUNC, DARWIN_MSG_CTRUNC),
    ];
    table
        .iter()
        .filter(|(host, _)| flags & host != 0)
        .fold(0, |acc, (_, darwin)| acc | darwin)
}

fn process_close_orphan(gfd: i32, host_fd: std::os::fd::RawFd) {
    let _ = crate::process::fd_take(gfd);
    host::close_fd(host_fd);
}

/// `pipe` — fildes pointer in `x0` (two `int`s).
pub(crate) fn handle_pipe(args: SyscallArgs) -> SyscallResult {
    let name = "pipe";
    net_log("pipe");
    if args.x0 == 0 || !registry_check_range(args.x0, 8, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let Some((r, w)) = host::pipe_fds() else {
        return SyscallResult::err(name, EPERM);
    };
    let Some(gr) = alloc_guest_fd_inheritable(r) else {
        host::close_fd(r);
        host::close_fd(w);
        return SyscallResult::err(name, ENOMEM);
    };
    let Some(gw) = alloc_guest_fd_inheritable(w) else {
        host::close_fd(w);
        process_close_orphan(gr, r);
        return SyscallResult::err(name, ENOMEM);
    };
    guest_write_u32(args.x0, gr.cast_unsigned());
    guest_write_u32(args.x0.wrapping_add(4), gw.cast_unsigned());
    net_log(&format!("pipe -> gfd {gr},{gw}"));
    SyscallResult::ok(name, 0)
}

const DARWIN_ENOTCONN: i64 = 57;
const DARWIN_EMSGSIZE: i64 = 40;
/// Largest UDP payload over IPv4.
const MAX_UDP_PAYLOAD: usize = 65_507;
const DARWIN_EISCONN: i64 = 56;
const DARWIN_EALREADY: i64 = 37;
const DARWIN_EDESTADDRREQ: i64 = 39;
const DARWIN_EPROTONOSUPPORT: i64 = 43;
const DARWIN_EPROTOTYPE: i64 = 41;
const DARWIN_ENOPROTOOPT: i64 = 42;
const DARWIN_EPIPE: i64 = 32;
const DARWIN_EINTR_NET: i64 = 4;
const DARWIN_IPPROTO_UDP: i32 = 17;

/// Darwin errno for a host errno (`SyscallResult::err` argument).
fn derr(name: &'static str, host_errno: i32) -> SyscallResult {
    SyscallResult::err(name, crate::errno::host_to_darwin(host_errno))
}

/// Checks `socket`/`socketpair` arguments the way Darwin reports them.
fn check_socket_args(
    domain: i32,
    ty: i32,
    protocol: i32,
) -> Result<(libc::c_int, libc::c_int), i64> {
    let host_af = darwin_af_to_host(domain).ok_or(DARWIN_EAFNOSUPPORT)?;
    let host_ty = darwin_socktype_to_host(ty).ok_or(DARWIN_EPROTONOSUPPORT)?;
    let base = ty & 0xff;
    if (base == DARWIN_SOCK_STREAM && protocol == DARWIN_IPPROTO_UDP)
        || (base == DARWIN_SOCK_DGRAM && protocol == DARWIN_IPPROTO_TCP)
    {
        return Err(DARWIN_EPROTOTYPE);
    }
    Ok((host_af, host_ty))
}

/// `socketpair` — domain, type, protocol, int sv[2] out.
pub(crate) fn handle_socketpair(args: SyscallArgs) -> SyscallResult {
    let name = "socketpair";
    let domain = reg_as_i32(args.x0);
    let ty = reg_as_i32(args.x1);
    let protocol = reg_as_i32(args.x2);
    net_log(&format!(
        "socketpair domain={domain} ty={ty} proto={protocol}"
    ));
    if args.x3 == 0 || !registry_check_range(args.x3, 8, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let (host_af, host_ty) = match check_socket_args(domain, ty, protocol) {
        Ok(v) => v,
        Err(e) => return SyscallResult::err(name, e),
    };
    let (a, b) = match host::socketpair(host_af, host_ty, protocol) {
        Ok(v) => v,
        Err(e) => return derr(name, e),
    };
    nosigpipe_set(a, false);
    nosigpipe_set(b, false);
    let Some(ga) = alloc_guest_fd_inheritable(a) else {
        host::close_fd(a);
        host::close_fd(b);
        return SyscallResult::err(name, ENOMEM);
    };
    let Some(gb) = alloc_guest_fd_inheritable(b) else {
        host::close_fd(b);
        process_close_orphan(ga, a);
        return SyscallResult::err(name, ENOMEM);
    };
    // Host forces O_NONBLOCK; guest must see nonblock so keep-alive EAGAIN
    // is not turned into an infinite blocking wait.
    crate::process::fd_set_guest_nonblock(ga, true);
    crate::process::fd_set_guest_nonblock(gb, true);
    guest_write_u32(args.x3, ga.cast_unsigned());
    guest_write_u32(args.x3.wrapping_add(4), gb.cast_unsigned());
    net_log(&format!("socketpair -> gfd {ga},{gb}"));
    SyscallResult::ok(name, 0)
}

/// `socket` — domain, type, protocol.
pub(crate) fn handle_socket(args: SyscallArgs) -> SyscallResult {
    let name = "socket";
    let domain = reg_as_i32(args.x0);
    let ty = reg_as_i32(args.x1);
    let protocol = reg_as_i32(args.x2);
    net_log(&format!("socket domain={domain} ty={ty} proto={protocol}"));
    let (host_af, host_ty) = match check_socket_args(domain, ty, protocol) {
        Ok(v) => v,
        Err(e) => return SyscallResult::err(name, e),
    };
    let hfd = match host::socket(host_af, host_ty, protocol) {
        Ok(fd) => fd,
        Err(e) => return derr(name, e),
    };
    nosigpipe_set(hfd, false);
    if let Some(g) = alloc_guest_fd_inheritable(hfd) {
        // Darwin sockets start blocking. Host fd is O_NONBLOCK; read/write
        // emulate blocking until the guest fcntl's O_NONBLOCK (curl multi).
        // rustup/rust std uses blocking `connect` — do not advertise
        // O_NONBLOCK here or F_GETFL + EINPROGRESS fails without kevent.
        let guest_nb = ty & DARWIN_SOCK_NONBLOCK != 0;
        crate::process::fd_set_guest_nonblock(g, guest_nb);
        net_log(&format!("socket -> gfd {g}"));
        SyscallResult::ok(name, u64::try_from(g).unwrap_or(0))
    } else {
        host::close_fd(hfd);
        SyscallResult::err(name, ENOMEM)
    }
}

/// Reads a guest sockaddr and converts it for the host; `Err` is a Darwin errno.
fn read_guest_sockaddr(ptr: u64, len: usize) -> Result<Vec<u8>, i64> {
    if len == 0 || len > 256 {
        return Err(EINVAL);
    }
    if ptr == 0 || !registry_check_range(ptr, len, false) {
        return Err(EFAULT);
    }
    let mut buf = guest_slice(ptr, len).to_vec();
    // `sa_len` (byte 0) must cover the address the family needs.
    let sa_len = usize::from(*buf.first().unwrap_or(&0));
    let need = match i32::from(*buf.get(1).unwrap_or(&0)) {
        DARWIN_AF_INET => 16,
        DARWIN_AF_INET6 => 28,
        _ => 0,
    };
    if need != 0 && (len < need || sa_len < need) {
        return Err(EINVAL);
    }
    darwin_sockaddr_to_host(&mut buf)?;
    Ok(buf)
}

/// Host fds whose non-blocking `connect` returned `EINPROGRESS`: the next
/// `connect` on them reports `EISCONN` on Darwin, where Linux says 0 once.
static CONNECTING: std::sync::Mutex<Vec<std::os::fd::RawFd>> = std::sync::Mutex::new(Vec::new());

fn connecting_lock() -> std::sync::MutexGuard<'static, Vec<std::os::fd::RawFd>> {
    CONNECTING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `connect`.
pub(crate) fn handle_connect(args: SyscallArgs) -> SyscallResult {
    let name = "connect";
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        net_log("connect EBADF");
        return SyscallResult::err(name, EBADF);
    };
    let Ok(len) = usize::try_from(args.x2) else {
        return SyscallResult::err(name, EINVAL);
    };
    if args.x1 == 0 {
        return SyscallResult::err(name, EINVAL);
    }
    net_log(&format!("connect hfd={hfd} len={len}"));
    crate::process::set_last_tcp_gfd(reg_as_i32(args.x0));
    let addr = match read_guest_sockaddr(args.x1, len) {
        Ok(a) => a,
        Err(e) => return SyscallResult::err(name, e),
    };
    let gfd = reg_as_i32(args.x0);
    let was_connecting = connecting_lock().contains(&hfd);
    let res = host::connect(hfd, &addr);
    if was_connecting {
        // The earlier non-blocking connect is finished (or failed) by now.
        connecting_lock().retain(|&fd| fd != hfd);
        return match res {
            Ok(()) | Err(libc::EISCONN) => SyscallResult::err(name, DARWIN_EISCONN),
            Err(libc::EALREADY) => {
                connecting_lock().push(hfd);
                SyscallResult::err(name, DARWIN_EALREADY)
            }
            Err(e) => derr(name, e),
        };
    }
    match res {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(libc::EINPROGRESS) => {
            if crate::process::fd_guest_nonblock(gfd) {
                connecting_lock().push(hfd);
                SyscallResult::err(name, DARWIN_EINPROGRESS.unsigned_abs().cast_signed())
            } else {
                let r = complete_blocking_connect(name, hfd);
                if !r.error {
                    // Leave the host socket in the connected state.
                    let _ = host::connect(hfd, &addr);
                }
                r
            }
        }
        Err(e) => derr(name, e),
    }
}

/// Host sockets are O_NONBLOCK; a blocking guest `connect` must wait out
/// `EINPROGRESS` (rustup / rust std) instead of returning it as a hard error.
fn complete_blocking_connect(name: &'static str, hfd: std::os::fd::RawFd) -> SyscallResult {
    if !host::poll_fd_writable(hfd, -1) {
        return SyscallResult::err(name, DARWIN_ETIMEDOUT);
    }
    let mut errbuf = [0_u8; 4];
    match host::getsockopt(hfd, libc::SOL_SOCKET, libc::SO_ERROR, &mut errbuf) {
        Ok(_) => {
            let e = i32::from_le_bytes(errbuf);
            if e == 0 || e == libc::EISCONN {
                net_log("connect blocking complete ok");
                SyscallResult::ok(name, 0)
            } else {
                net_log(&format!("connect blocking so_error={e}"));
                SyscallResult::err(name, crate::errno::host_to_darwin(e))
            }
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// `bind`.
pub(crate) fn handle_bind(args: SyscallArgs) -> SyscallResult {
    let name = "bind";
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let Ok(len) = usize::try_from(args.x2) else {
        return SyscallResult::err(name, EINVAL);
    };
    if args.x1 == 0 {
        return SyscallResult::err(name, DARWIN_EDESTADDRREQ);
    }
    match read_guest_sockaddr(args.x1, len) {
        Ok(addr) => match host::bind(hfd, &addr) {
            Ok(()) => SyscallResult::ok(name, 0),
            Err(e) => derr(name, e),
        },
        Err(e) => SyscallResult::err(name, e),
    }
}

/// `listen`.
pub(crate) fn handle_listen(args: SyscallArgs) -> SyscallResult {
    let name = "listen";
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let backlog = reg_as_i32(args.x1);
    match host::listen(hfd, backlog) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// Runs a non-blocking host operation, waiting out `EAGAIN` when the guest
/// descriptor is blocking (and honouring `SO_RCVTIMEO`/`SO_SNDTIMEO`).
///
/// Errors are host errno values; `EINTR` means a guest signal handler is due.
fn blocking<T>(
    gfd: i32,
    hfd: std::os::fd::RawFd,
    write: bool,
    dontwait: bool,
    mut op: impl FnMut() -> Result<T, i32>,
) -> Result<T, i32> {
    loop {
        match op() {
            Err(e)
                if (e == libc::EAGAIN || e == libc::EWOULDBLOCK)
                    && !dontwait
                    && !crate::process::fd_guest_nonblock(gfd) =>
            {
                let timeout = host::sock_timeout_ms(hfd, write);
                match host::poll_fd_wait_intr(hfd, write, timeout) {
                    None => return Err(libc::EINTR),
                    Some(false) if timeout >= 0 => return Err(libc::EAGAIN),
                    Some(_) => {}
                }
            }
            other => return other,
        }
    }
}

/// `accept` — optional sockaddr out in x1, len ptr in x2.
pub(crate) fn handle_accept(args: SyscallArgs) -> SyscallResult {
    let name = "accept";
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let gfd = reg_as_i32(args.x0);
    let want_addr = args.x1 != 0 && args.x2 != 0;
    if want_addr && !registry_check_range(args.x2, 4, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let mut addr_buf = vec![0_u8; 128];
    let result = blocking(gfd, hfd, false, false, || {
        if want_addr {
            host::accept_addr(hfd, &mut addr_buf)
        } else {
            host::accept(hfd).map(|fd| (fd, 0))
        }
    });
    match result {
        Ok((new_h, n)) => {
            nosigpipe_set(new_h, false);
            if want_addr {
                write_sockaddr_out(args.x1, args.x2, addr_buf.get(..n).unwrap_or(&[]));
            }
            if let Some(g) = alloc_guest_fd_inheritable(new_h) {
                crate::process::fd_set_guest_nonblock(g, false);
                SyscallResult::ok(name, u64::try_from(g).unwrap_or(0))
            } else {
                host::close_fd(new_h);
                SyscallResult::err(name, ENOMEM)
            }
        }
        Err(libc::EINTR) => SyscallResult::err(name, DARWIN_EINTR_NET),
        Err(e) => derr(name, e),
    }
}

/// Darwin `struct timeval` is `{ i64 sec; i32 usec; pad }`, Linux `{ i64; i64 }`.
fn timeval_to_host(guest: &[u8]) -> [u8; 16] {
    let mut out = [0_u8; 16];
    out[..8].copy_from_slice(guest.get(..8).unwrap_or(&[0; 8]));
    let usec = i64::from(read_i32_le(guest, 8));
    out[8..].copy_from_slice(&usec.to_ne_bytes());
    out
}

fn timeval_to_darwin(host_tv: &[u8]) -> [u8; 16] {
    let mut out = [0_u8; 16];
    out[..8].copy_from_slice(host_tv.get(..8).unwrap_or(&[0; 8]));
    let usec = i64::from_ne_bytes(
        host_tv
            .get(8..16)
            .unwrap_or(&[0; 8])
            .try_into()
            .unwrap_or([0; 8]),
    );
    out[8..12].copy_from_slice(&i32::try_from(usec).unwrap_or(0).to_ne_bytes());
    out
}

/// `IP_HDRINCL` only exists on raw sockets on Darwin.
fn hdrincl_unsupported(opt: &SockOpt, hfd: std::os::fd::RawFd) -> bool {
    opt.level == libc::IPPROTO_IP
        && opt.name == libc::IP_HDRINCL
        && host::sock_type(hfd) != Some(libc::SOCK_RAW)
}

fn is_timeout_opt(opt: &SockOpt) -> bool {
    opt.level == libc::SOL_SOCKET
        && (opt.name == libc::SO_RCVTIMEO || opt.name == libc::SO_SNDTIMEO)
}

fn opt_error(e: &OptError) -> i64 {
    match e {
        OptError::Invalid => EINVAL,
        OptError::NoOpt => DARWIN_ENOPROTOOPT,
    }
}

/// `setsockopt`.
pub(crate) fn handle_setsockopt(args: SyscallArgs) -> SyscallResult {
    let name = "setsockopt";
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let level = reg_as_i32(args.x1);
    let optname = reg_as_i32(args.x2);
    let Ok(optlen) = usize::try_from(args.x4) else {
        return SyscallResult::err(name, EINVAL);
    };
    let opt = match map_sockopt(level, optname) {
        Ok(o) => o,
        Err(e) => return SyscallResult::err(name, opt_error(&e)),
    };
    if hdrincl_unsupported(&opt, hfd) {
        return SyscallResult::err(name, DARWIN_ENOPROTOOPT);
    }
    if optlen > 0 && args.x3 == 0 {
        return SyscallResult::err(name, EFAULT);
    }
    if optlen > 0 && !registry_check_range(args.x3, optlen, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let value: &[u8] = if optlen == 0 {
        &[]
    } else {
        guest_slice(args.x3, optlen)
    };
    match opt.kind {
        OptKind::NoSigpipe => {
            if value.len() < 4 {
                return SyscallResult::err(name, EINVAL);
            }
            nosigpipe_set(hfd, read_i32_le(value, 0) != 0);
            SyscallResult::ok(name, 0)
        }
        OptKind::Unsupported | OptKind::Nread | OptKind::SndLowat => {
            SyscallResult::err(name, DARWIN_ENOPROTOOPT)
        }
        _ => {
            let converted;
            let value = if is_timeout_opt(&opt) && value.len() >= 16 {
                converted = timeval_to_host(value);
                &converted[..]
            } else {
                value
            };
            match host::setsockopt(hfd, opt.level, opt.name, value) {
                Ok(()) => SyscallResult::ok(name, 0),
                Err(e) => derr(name, e),
            }
        }
    }
}

/// `getsockopt`.
pub(crate) fn handle_getsockopt(args: SyscallArgs) -> SyscallResult {
    let name = "getsockopt";
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let level = reg_as_i32(args.x1);
    let optname = reg_as_i32(args.x2);
    if args.x4 == 0 || !registry_check_range(args.x4, 4, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let optlen = u32::from_le_bytes(guest_slice(args.x4, 4).try_into().unwrap_or([0, 0, 0, 0]));
    let Ok(len_us) = usize::try_from(optlen) else {
        return SyscallResult::err(name, EINVAL);
    };
    if args.x3 == 0 || !registry_check_range(args.x3, len_us.max(1), true) {
        return SyscallResult::err(name, EFAULT);
    }
    let opt = match map_sockopt(level, optname) {
        Ok(o) => o,
        Err(e) => return SyscallResult::err(name, opt_error(&e)),
    };
    if hdrincl_unsupported(&opt, hfd) {
        return SyscallResult::err(name, DARWIN_ENOPROTOOPT);
    }
    // Integer results are written truncated to the caller's length, as Darwin does.
    let write_int = |v: i32| {
        let bytes = v.to_ne_bytes();
        let n = len_us.min(4);
        guest_write(args.x3, bytes.get(..n).unwrap_or(&[]));
        guest_write_u32(args.x4, u32::try_from(n).unwrap_or(0));
        SyscallResult::ok(name, 0)
    };
    match opt.kind {
        OptKind::Unsupported => return SyscallResult::err(name, DARWIN_ENOPROTOOPT),
        OptKind::NoSigpipe => return write_int(i32::from(nosigpipe_get(hfd))),
        OptKind::Nread => return write_int(host::sock_nread(hfd)),
        OptKind::SndLowat => return write_int(DARWIN_SO_SNDLOWAT_DEFAULT),
        _ => {}
    }
    let mut local = [0_u8; 256];
    let want = len_us.min(local.len());
    let host_len = if is_timeout_opt(&opt) {
        want.max(16)
    } else {
        want
    }
    .min(local.len());
    let Some(tmp) = local.get_mut(..host_len) else {
        return SyscallResult::err(name, EINVAL);
    };
    match host::getsockopt(hfd, opt.level, opt.name, tmp) {
        Ok(n) => {
            let n = n.min(host_len);
            if opt.name == libc::SO_ERROR && opt.level == libc::SOL_SOCKET && n >= 4 {
                // Linux `SO_ERROR` is a host errno; guests compare Darwin numbers
                // (`EINPROGRESS` 36 vs Linux 115).
                let host_e = i32::from_ne_bytes(
                    tmp.get(..4).unwrap_or(&[0; 4]).try_into().unwrap_or([0; 4]),
                );
                let dar = if host_e == 0 {
                    0
                } else {
                    i32::try_from(crate::errno::host_to_darwin(host_e)).unwrap_or(host_e)
                };
                return write_int(dar);
            }
            if let OptKind::Flag(mask) = opt.kind
                && n >= 1
            {
                let mut full = [0_u8; 4];
                for (dst, src) in full.iter_mut().zip(tmp.iter().take(n)) {
                    *dst = *src;
                }
                let v = i32::from_ne_bytes(full);
                return write_int(if v != 0 { mask } else { 0 });
            }
            if is_timeout_opt(&opt) && n >= 16 {
                let darwin = timeval_to_darwin(tmp);
                guest_write(args.x3, darwin.get(..len_us.min(16)).unwrap_or(&[]));
                guest_write_u32(args.x4, u32::try_from(len_us.min(16)).unwrap_or(0));
                return SyscallResult::ok(name, 0);
            }
            guest_write(args.x3, tmp.get(..n).unwrap_or(&[]));
            guest_write_u32(args.x4, u32::try_from(n).unwrap_or(0));
            net_log(&format!("getsockopt level={level} opt={optname} n={n}"));
            SyscallResult::ok(name, 0)
        }
        Err(e) => derr(name, e),
    }
}

/// `shutdown`.
pub(crate) fn handle_shutdown(args: SyscallArgs) -> SyscallResult {
    let name = "shutdown";
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let how = reg_as_i32(args.x1);
    match host::shutdown(hfd, how) {
        Ok(()) => SyscallResult::ok(name, 0),
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

fn handle_sockname(
    name: &'static str,
    args: SyscallArgs,
    op: impl FnOnce(std::os::fd::RawFd, &mut [u8]) -> Result<usize, i32>,
) -> SyscallResult {
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    if args.x1 == 0 || args.x2 == 0 || !registry_check_range(args.x2, 4, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let mut buf = vec![0_u8; 128];
    match op(hfd, &mut buf) {
        Ok(n) => {
            write_sockaddr_out(args.x1, args.x2, buf.get(..n).unwrap_or(&[]));
            SyscallResult::ok(name, 0)
        }
        Err(e) => derr(name, e),
    }
}

/// `getsockname`.
pub(crate) fn handle_getsockname(args: SyscallArgs) -> SyscallResult {
    handle_sockname("getsockname", args, host::getsockname)
}

/// `getpeername`.
pub(crate) fn handle_getpeername(args: SyscallArgs) -> SyscallResult {
    handle_sockname("getpeername", args, host::getpeername)
}

/// Turns a failed host send into the Darwin error, raising `SIGPIPE` the way
/// Darwin does (the host calls use `MSG_NOSIGNAL` so the decision is ours).
fn send_error(hfd: std::os::fd::RawFd, darwin_flags: i32, e: i32) -> i64 {
    if e == libc::EPIPE {
        let stream = host::sock_type(hfd) == Some(libc::SOCK_STREAM);
        if stream && !host::sock_connected(hfd) {
            return DARWIN_ENOTCONN;
        }
        if darwin_flags & DARWIN_MSG_NOSIGNAL == 0 && !nosigpipe_get(hfd) {
            host::raise_sigpipe();
        }
        return DARWIN_EPIPE;
    }
    crate::errno::host_to_darwin(e)
}

/// `sendto` (also used for send with addr=null).
pub(crate) fn handle_sendto(args: SyscallArgs) -> SyscallResult {
    let name = "sendto";
    net_log(&format!(
        "sendto gfd={} len={} flags={:#x} alen={}",
        reg_as_i32(args.x0),
        args.x2,
        args.x3,
        args.x5
    ));
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let gfd = reg_as_i32(args.x0);
    let Ok(len) = usize::try_from(args.x2) else {
        return SyscallResult::err(name, EINVAL);
    };
    if len > 0 && (args.x1 == 0 || !registry_check_range(args.x1, len, false)) {
        return SyscallResult::err(name, EFAULT);
    }
    let flags = reg_as_i32(args.x3);
    let host_flags = msgflags_to_host(flags) | libc::MSG_NOSIGNAL;
    let buf = if len == 0 {
        &[][..]
    } else {
        guest_slice(args.x1, len)
    };
    let Ok(alen) = usize::try_from(args.x5) else {
        return SyscallResult::err(name, EINVAL);
    };
    let addr = if args.x4 != 0 && alen > 0 {
        match read_guest_sockaddr(args.x4, alen) {
            Ok(a) => Some(a),
            Err(e) => return SyscallResult::err(name, e),
        }
    } else {
        None
    };
    if addr.is_some() && host::sock_type(hfd) == Some(libc::SOCK_DGRAM) && host::sock_connected(hfd)
    {
        // The size is checked before the destination, as on Darwin.
        let e = if len > MAX_UDP_PAYLOAD {
            DARWIN_EMSGSIZE
        } else {
            DARWIN_EISCONN
        };
        return SyscallResult::err(name, e);
    }
    let result = blocking(gfd, hfd, true, flags & DARWIN_MSG_DONTWAIT != 0, || {
        host::sendto(hfd, buf, host_flags, addr.as_deref())
    });
    match result {
        Ok(n) => {
            net_log(&format!("sendto -> n={n}"));
            SyscallResult::ok(name, u64::try_from(n).unwrap_or(0))
        }
        Err(libc::EINTR) => SyscallResult::err(name, DARWIN_EINTR_NET),
        Err(e) => {
            net_log(&format!("sendto err={e}"));
            SyscallResult::err(name, send_error(hfd, flags, e))
        }
    }
}

/// Receives into `buf`; with `MSG_WAITALL` on a blocking stream socket keeps
/// reading until the buffer is full, the peer closes, or an error stops it.
fn recv_blocking(
    gfd: i32,
    hfd: std::os::fd::RawFd,
    buf: &mut [u8],
    darwin_flags: i32,
    mut addr: Option<&mut [u8]>,
) -> Result<(usize, usize), i32> {
    let dontwait = darwin_flags & DARWIN_MSG_DONTWAIT != 0;
    let waitall = darwin_flags & DARWIN_MSG_WAITALL != 0
        && !crate::process::fd_guest_nonblock(gfd)
        && !dontwait
        && host::sock_type(hfd) == Some(libc::SOCK_STREAM);
    let host_flags = msgflags_to_host(darwin_flags) & !libc::MSG_WAITALL;
    let mut got = 0_usize;
    let mut peer = 0_usize;
    loop {
        let rest = buf.get_mut(got..).unwrap_or(&mut []);
        let r = blocking(gfd, hfd, false, dontwait, || {
            host::recvfrom(hfd, rest, host_flags, addr.as_deref_mut())
        });
        match r {
            Ok((n, p)) => {
                got = got.saturating_add(n);
                peer = p;
                if !waitall || n == 0 || got >= buf.len() {
                    return Ok((got, peer));
                }
            }
            Err(e) => {
                return if got > 0 { Ok((got, peer)) } else { Err(e) };
            }
        }
    }
}

/// `recvfrom`.
pub(crate) fn handle_recvfrom(args: SyscallArgs) -> SyscallResult {
    let name = "recvfrom";
    net_log(&format!(
        "recvfrom gfd={} len={} flags={:#x}",
        reg_as_i32(args.x0),
        args.x2,
        args.x3
    ));
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let gfd = reg_as_i32(args.x0);
    let Ok(len) = usize::try_from(args.x2) else {
        return SyscallResult::err(name, EINVAL);
    };
    if len > 0 && (args.x1 == 0 || !registry_check_range(args.x1, len, true)) {
        return SyscallResult::err(name, EFAULT);
    }
    let flags = reg_as_i32(args.x3);
    let buf = if len == 0 {
        &mut [][..]
    } else {
        guest_slice_mut(args.x1, len)
    };
    let want_addr = args.x4 != 0 && args.x5 != 0;
    if want_addr && !registry_check_range(args.x5, 4, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let mut abuf = vec![0_u8; if want_addr { 128 } else { 0 }];
    let result = recv_blocking(
        gfd,
        hfd,
        buf,
        flags,
        if want_addr {
            Some(abuf.as_mut_slice())
        } else {
            None
        },
    );
    match result {
        Ok((n, peer)) => {
            if want_addr {
                write_sockaddr_out(args.x4, args.x5, abuf.get(..peer).unwrap_or(&[]));
            }
            net_log(&format!("recvfrom -> n={n}"));
            SyscallResult::ok(name, u64::try_from(n).unwrap_or(0))
        }
        Err(libc::EINTR) => SyscallResult::err(name, DARWIN_EINTR_NET),
        Err(e) => {
            net_log(&format!("recvfrom err={e}"));
            derr(name, e)
        }
    }
}

/// Darwin arm64 `struct msghdr` size / field offsets (LP64).
const MSGHDR_SIZE: usize = 48;
const MSG_NAME_OFF: usize = 0;
const MSG_NAMELEN_OFF: usize = 8;
const MSG_IOV_OFF: usize = 16;
const MSG_IOVLEN_OFF: usize = 24;
const MSG_CONTROL_OFF: usize = 32;
const MSG_CONTROLLEN_OFF: usize = 40;
const MSG_FLAGS_OFF: usize = 44;

/// Darwin `cmsghdr` is `{ u32 len; i32 level; i32 type }` and data follows at 12.
const DARWIN_CMSG_HDR: usize = 12;
const DARWIN_SCM_RIGHTS: i32 = 1;
/// Linux `cmsghdr` is `{ u64 len; i32 level; i32 type }`.
const HOST_CMSG_HDR: usize = 16;

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    let b = buf.get(off..off.saturating_add(4)).unwrap_or(&[0; 4]);
    u32::from_le_bytes(b.try_into().unwrap_or([0; 4]))
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let b = buf.get(off..off.saturating_add(8)).unwrap_or(&[0; 8]);
    u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))
}

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    let b = buf.get(off..off.saturating_add(4)).unwrap_or(&[0; 4]);
    i32::from_le_bytes(b.try_into().unwrap_or([0; 4]))
}

fn align4(n: usize) -> usize {
    n.saturating_add(3) & !3
}

fn align8(n: usize) -> usize {
    n.saturating_add(7) & !7
}

/// Gather guest iovec into a host buffer (cap 256 KiB for HTTP/3 datagrams).
fn gather_iov(iov_ptr: u64, iovlen: i32) -> Result<Vec<u8>, i64> {
    if iovlen < 0 {
        return Err(EINVAL);
    }
    if iovlen == 0 || iov_ptr == 0 {
        return Ok(Vec::new());
    }
    let n = usize::try_from(iovlen).unwrap_or(0);
    let bytes = n.saturating_mul(16);
    if !registry_check_range(iov_ptr, bytes, false) {
        return Err(EFAULT);
    }
    let iov = guest_slice(iov_ptr, bytes);
    let mut out = Vec::new();
    for i in 0..n {
        let base_off = i.saturating_mul(16);
        let base = read_u64_le(iov, base_off);
        let len = read_u64_le(iov, base_off.saturating_add(8));
        let Ok(l) = usize::try_from(len) else {
            return Err(EINVAL);
        };
        if l == 0 {
            continue;
        }
        if out.len().saturating_add(l) > 256 * 1024 {
            return Err(ENOMEM);
        }
        if base == 0 || !registry_check_range(base, l, false) {
            return Err(EFAULT);
        }
        out.extend_from_slice(guest_slice(base, l));
    }
    Ok(out)
}

/// Scatter host buffer into guest iovec; returns bytes written.
fn scatter_iov(iov_ptr: u64, iovlen: i32, data: &[u8]) -> Result<usize, i64> {
    if iovlen < 0 {
        return Err(EINVAL);
    }
    if iovlen == 0 || iov_ptr == 0 || data.is_empty() {
        return Ok(0);
    }
    let n = usize::try_from(iovlen).unwrap_or(0);
    let bytes = n.saturating_mul(16);
    if !registry_check_range(iov_ptr, bytes, false) {
        return Err(EFAULT);
    }
    let iov = guest_slice(iov_ptr, bytes);
    let mut copied = 0_usize;
    for i in 0..n {
        if copied >= data.len() {
            break;
        }
        let base_off = i.saturating_mul(16);
        let base = read_u64_le(iov, base_off);
        let len = read_u64_le(iov, base_off.saturating_add(8));
        let Ok(l) = usize::try_from(len) else {
            return Err(EINVAL);
        };
        if l == 0 || base == 0 {
            continue;
        }
        if !registry_check_range(base, l, true) {
            return Err(EFAULT);
        }
        let take = l.min(data.len().saturating_sub(copied));
        if let Some(chunk) = data.get(copied..copied.saturating_add(take)) {
            guest_write(base, chunk);
            copied = copied.saturating_add(take);
        }
    }
    Ok(copied)
}

/// Darwin ancillary data → Linux. Only `SCM_RIGHTS` is carried over (the guest
/// descriptors become host descriptors); other message types are dropped.
fn control_to_host(ctrl: &[u8]) -> Result<Vec<u8>, i64> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos.saturating_add(DARWIN_CMSG_HDR) <= ctrl.len() {
        let len = usize::try_from(read_u32_le(ctrl, pos)).unwrap_or(0);
        if len < DARWIN_CMSG_HDR || pos.saturating_add(len) > ctrl.len() {
            return Err(EINVAL);
        }
        let level = read_i32_le(ctrl, pos.saturating_add(4));
        let ty = read_i32_le(ctrl, pos.saturating_add(8));
        if level == DARWIN_SOL_SOCKET && ty == DARWIN_SCM_RIGHTS {
            let data = ctrl
                .get(pos.saturating_add(DARWIN_CMSG_HDR)..pos.saturating_add(len))
                .unwrap_or(&[]);
            let mut fds = Vec::new();
            for chunk in data.as_chunks::<4>().0 {
                let gfd = u64::from(u32::from_le_bytes(*chunk));
                fds.push(guest_to_host_fd(gfd).ok_or(EBADF)?);
            }
            let body = fds.len().saturating_mul(4);
            let total = HOST_CMSG_HDR.saturating_add(body);
            out.extend_from_slice(&u64::try_from(total).unwrap_or(0).to_ne_bytes());
            out.extend_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
            out.extend_from_slice(&libc::SCM_RIGHTS.to_ne_bytes());
            for fd in &fds {
                out.extend_from_slice(&fd.to_ne_bytes());
            }
            out.resize(align8(out.len()), 0);
        }
        pos = pos.saturating_add(align4(len));
    }
    Ok(out)
}

/// Linux ancillary data received → Darwin buffer of at most `cap` bytes.
///
/// Returns the Darwin bytes and whether anything had to be dropped. Received
/// descriptors become guest descriptors.
fn control_to_darwin(host_ctrl: &[u8], cap: usize) -> (Vec<u8>, bool) {
    let mut out: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut pos = 0_usize;
    while pos.saturating_add(HOST_CMSG_HDR) <= host_ctrl.len() {
        let len = usize::try_from(read_u64_le(host_ctrl, pos)).unwrap_or(0);
        if len < HOST_CMSG_HDR || pos.saturating_add(len) > host_ctrl.len() {
            break;
        }
        let level = read_i32_le(host_ctrl, pos.saturating_add(8));
        let ty = read_i32_le(host_ctrl, pos.saturating_add(12));
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS {
            let data = host_ctrl
                .get(pos.saturating_add(HOST_CMSG_HDR)..pos.saturating_add(len))
                .unwrap_or(&[]);
            let fds: Vec<i32> = data
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| i32::from_ne_bytes(*c))
                .collect();
            let total = DARWIN_CMSG_HDR.saturating_add(fds.len().saturating_mul(4));
            if out.len().saturating_add(total) > cap {
                truncated = true;
                for fd in fds {
                    host::close_fd(fd);
                }
            } else {
                out.extend_from_slice(&u32::try_from(total).unwrap_or(0).to_le_bytes());
                out.extend_from_slice(&DARWIN_SOL_SOCKET.to_le_bytes());
                out.extend_from_slice(&DARWIN_SCM_RIGHTS.to_le_bytes());
                for fd in fds {
                    nosigpipe_set(fd, false);
                    let g = alloc_guest_fd_inheritable(fd).unwrap_or(-1);
                    if g >= 0 {
                        crate::process::fd_set_guest_nonblock(g, false);
                    } else {
                        host::close_fd(fd);
                    }
                    out.extend_from_slice(&g.to_le_bytes());
                }
                out.resize(align4(out.len()), 0);
            }
        }
        pos = pos.saturating_add(align8(len));
    }
    (out, truncated)
}

/// `sendmsg` — gather iov, optional name and ancillary data → host `sendmsg`.
pub(crate) fn handle_sendmsg(args: SyscallArgs) -> SyscallResult {
    let name = "sendmsg";
    net_log(&format!("sendmsg gfd={}", reg_as_i32(args.x0)));
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let gfd = reg_as_i32(args.x0);
    if args.x1 == 0 || !registry_check_range(args.x1, MSGHDR_SIZE, false) {
        return SyscallResult::err(name, EFAULT);
    }
    let hdr = guest_slice(args.x1, MSGHDR_SIZE);
    let msg_name = read_u64_le(hdr, MSG_NAME_OFF);
    let msg_namelen = read_u32_le(hdr, MSG_NAMELEN_OFF);
    let msg_iov = read_u64_le(hdr, MSG_IOV_OFF);
    let msg_iovlen = read_i32_le(hdr, MSG_IOVLEN_OFF);
    let msg_control = read_u64_le(hdr, MSG_CONTROL_OFF);
    let msg_controllen = usize::try_from(read_u32_le(hdr, MSG_CONTROLLEN_OFF)).unwrap_or(0);
    let flags = reg_as_i32(args.x2);
    let host_flags = msgflags_to_host(flags) | libc::MSG_NOSIGNAL;

    let body = match gather_iov(msg_iov, msg_iovlen) {
        Ok(b) => b,
        Err(e) => return SyscallResult::err(name, e),
    };
    let control = if msg_control != 0 && msg_controllen > 0 {
        if !registry_check_range(msg_control, msg_controllen, false) {
            return SyscallResult::err(name, EFAULT);
        }
        match control_to_host(guest_slice(msg_control, msg_controllen)) {
            Ok(c) => c,
            Err(e) => return SyscallResult::err(name, e),
        }
    } else {
        Vec::new()
    };
    let addr = if msg_name != 0 && msg_namelen > 0 {
        let Ok(alen) = usize::try_from(msg_namelen) else {
            return SyscallResult::err(name, EINVAL);
        };
        match read_guest_sockaddr(msg_name, alen) {
            Ok(a) => Some(a),
            Err(e) => return SyscallResult::err(name, e),
        }
    } else {
        None
    };
    let result = blocking(gfd, hfd, true, flags & DARWIN_MSG_DONTWAIT != 0, || {
        host::sendmsg_bytes(hfd, addr.as_deref(), &body, &control, host_flags)
    });
    match result {
        Ok(n) => {
            net_log(&format!("sendmsg -> n={n}"));
            SyscallResult::ok(name, u64::try_from(n).unwrap_or(0))
        }
        Err(libc::EINTR) => SyscallResult::err(name, DARWIN_EINTR_NET),
        Err(e) => {
            net_log(&format!("sendmsg err={e}"));
            SyscallResult::err(name, send_error(hfd, flags, e))
        }
    }
}

/// `recvmsg` — host `recvmsg` into one buffer, scattered to the iov; name and
/// ancillary data are translated back.
pub(crate) fn handle_recvmsg(args: SyscallArgs) -> SyscallResult {
    let name = "recvmsg";
    net_log(&format!("recvmsg gfd={}", reg_as_i32(args.x0)));
    let Some(hfd) = guest_to_host_fd(args.x0) else {
        return SyscallResult::err(name, EBADF);
    };
    let gfd = reg_as_i32(args.x0);
    if args.x1 == 0 || !registry_check_range(args.x1, MSGHDR_SIZE, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let hdr = guest_slice(args.x1, MSGHDR_SIZE);
    let msg_name = read_u64_le(hdr, MSG_NAME_OFF);
    let msg_namelen = usize::try_from(read_u32_le(hdr, MSG_NAMELEN_OFF)).unwrap_or(0);
    let msg_iov = read_u64_le(hdr, MSG_IOV_OFF);
    let msg_iovlen = read_i32_le(hdr, MSG_IOVLEN_OFF);
    let msg_control = read_u64_le(hdr, MSG_CONTROL_OFF);
    let msg_controllen = usize::try_from(read_u32_le(hdr, MSG_CONTROLLEN_OFF)).unwrap_or(0);
    let flags = reg_as_i32(args.x2);

    // Total capacity from iov (cap 256 KiB).
    let mut cap = 0_usize;
    if msg_iovlen > 0 && msg_iov != 0 {
        let n = usize::try_from(msg_iovlen).unwrap_or(0);
        let bytes = n.saturating_mul(16);
        if registry_check_range(msg_iov, bytes, false) {
            let iov = guest_slice(msg_iov, bytes);
            for i in 0..n {
                let l = read_u64_le(iov, i.saturating_mul(16).saturating_add(8));
                cap = cap.saturating_add(usize::try_from(l).unwrap_or(0));
            }
        }
    }
    cap = cap.min(256 * 1024);
    let mut buf = vec![0_u8; cap];
    let want_name = msg_name != 0 && msg_namelen > 0;
    if want_name && !registry_check_range(msg_name, msg_namelen, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let want_control = msg_control != 0 && msg_controllen > 0;
    if want_control && !registry_check_range(msg_control, msg_controllen, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let mut name_buf = vec![0_u8; if want_name { 128 } else { 0 }];
    let mut ctrl_buf = vec![
        0_u8;
        if want_control {
            msg_controllen.saturating_mul(2).max(64)
        } else {
            0
        }
    ];
    let host_flags = msgflags_to_host(flags);
    let result = blocking(gfd, hfd, false, flags & DARWIN_MSG_DONTWAIT != 0, || {
        host::recvmsg_bytes(hfd, &mut buf, &mut name_buf, &mut ctrl_buf, host_flags)
    });
    match result {
        Ok(got) => {
            let data = buf.get(..got.len.min(buf.len())).unwrap_or(&[]);
            if let Err(e) = scatter_iov(msg_iov, msg_iovlen, data) {
                return SyscallResult::err(name, e);
            }
            let namelen_addr = args
                .x1
                .saturating_add(u64::try_from(MSG_NAMELEN_OFF).unwrap_or(0));
            if want_name {
                if got.name_len == 0 {
                    guest_write_u32(namelen_addr, 0);
                } else {
                    write_sockaddr_out(
                        msg_name,
                        namelen_addr,
                        name_buf.get(..got.name_len).unwrap_or(&[]),
                    );
                }
            }
            let mut out_flags = msgflags_to_darwin(got.flags);
            if want_control {
                let (darwin_ctrl, dropped) = control_to_darwin(
                    ctrl_buf.get(..got.control_len).unwrap_or(&[]),
                    msg_controllen,
                );
                guest_write(msg_control, &darwin_ctrl);
                guest_write_u32(
                    args.x1
                        .saturating_add(u64::try_from(MSG_CONTROLLEN_OFF).unwrap_or(0)),
                    u32::try_from(darwin_ctrl.len()).unwrap_or(0),
                );
                if dropped {
                    out_flags |= DARWIN_MSG_CTRUNC;
                }
            }
            guest_write_u32(
                args.x1
                    .saturating_add(u64::try_from(MSG_FLAGS_OFF).unwrap_or(0)),
                out_flags.cast_unsigned(),
            );
            net_log(&format!("recvmsg -> n={}", got.len));
            SyscallResult::ok(name, u64::try_from(got.len).unwrap_or(0))
        }
        Err(libc::EINTR) => SyscallResult::err(name, DARWIN_EINTR_NET),
        Err(e) => {
            net_log(&format!("recvmsg err={e}"));
            derr(name, e)
        }
    }
}

/// Linux `POLLRDHUP` (peer closed its end).
const HOST_POLLRDHUP: i16 = 0x2000;

/// Darwin `struct pollfd` matches Linux: `{ int fd; short events; short revents; }`.
/// Largest `nfds` Darwin `poll` accepts.
const POLL_MAX_FDS: i32 = 10_240;

pub(crate) fn handle_poll(args: SyscallArgs) -> SyscallResult {
    let name = "poll";
    let nfds = reg_as_i32(args.x1);
    if nfds < 0 {
        return SyscallResult::err(name, EINVAL);
    }
    let timeout = reg_as_i32(args.x2);
    if nfds > POLL_MAX_FDS {
        return SyscallResult::err(name, EINVAL);
    }
    net_log(&format!("poll nfds={nfds} timeout={timeout}"));
    if nfds == 0 {
        return match host::poll(&mut [], timeout) {
            Ok(n) => SyscallResult::ok(name, u64::try_from(n).unwrap_or(0)),
            Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
        };
    }
    let Ok(n_us) = usize::try_from(nfds) else {
        return SyscallResult::err(name, EINVAL);
    };
    let bytes = n_us.saturating_mul(8);
    if args.x0 == 0 || !registry_check_range(args.x0, bytes, true) {
        return SyscallResult::err(name, EFAULT);
    }
    let guest = guest_slice_mut(args.x0, bytes);
    let mut host_fds = Vec::with_capacity(n_us);
    let mut guest_fds = Vec::with_capacity(n_us);
    let mut invalid: Vec<bool> = Vec::with_capacity(n_us);
    for i in 0..n_us {
        let off = i.saturating_mul(8);
        let gfd_bytes = guest.get(off..off.saturating_add(4)).unwrap_or(&[0; 4][..]);
        let gfd = i32::from_le_bytes(gfd_bytes.try_into().unwrap_or([0; 4]));
        let ev_bytes = guest
            .get(off.saturating_add(4)..off.saturating_add(6))
            .unwrap_or(&[0; 2][..]);
        let events = i16::from_le_bytes(ev_bytes.try_into().unwrap_or([0; 2]));
        let mapped = if gfd < 0 {
            None
        } else {
            guest_to_host_fd(u64::from(gfd.cast_unsigned()))
        };
        // A descriptor that is not open reports POLLNVAL; a negative one is ignored.
        invalid.push(gfd >= 0 && mapped.is_none());
        // No requested events: Darwin reports nothing, the host would still say POLLHUP.
        let host_fd = if events == 0 {
            -1
        } else {
            mapped.unwrap_or(-1)
        };
        net_log(&format!(
            "poll[{i}] gfd={gfd} hfd={host_fd} events={events:#x}"
        ));
        guest_fds.push(gfd);
        host_fds.push(libc::pollfd {
            fd: host_fd,
            // Darwin reports `POLLHUP` once the peer has closed; Linux only says so
            // through `POLLRDHUP`, so ask for it whenever the caller asks for anything.
            events: if host_fd >= 0 {
                events | HOST_POLLRDHUP
            } else {
                events
            },
            revents: 0,
        });
    }
    match host::poll(&mut host_fds, timeout) {
        Ok(mut n) => {
            for (i, h) in host_fds.iter_mut().enumerate() {
                if invalid.get(i).copied().unwrap_or(false) {
                    h.revents = libc::POLLNVAL;
                    n = n.saturating_add(1);
                } else {
                    if h.revents & HOST_POLLRDHUP != 0 {
                        h.revents |= libc::POLLHUP;
                    }
                    h.revents &= !HOST_POLLRDHUP;
                    if h.revents & libc::POLLHUP != 0 && h.events & libc::POLLIN != 0 {
                        // Darwin reports a hung-up reader as readable too.
                        h.revents |= libc::POLLIN;
                    }
                }
                let off = i.saturating_mul(8).saturating_add(6);
                let rev = h.revents.to_le_bytes();
                if let Some(slot) = guest.get_mut(off) {
                    *slot = *rev.first().unwrap_or(&0);
                }
                if let Some(slot) = guest.get_mut(off.saturating_add(1)) {
                    *slot = *rev.get(1).unwrap_or(&0);
                }
                if h.revents != 0 {
                    net_log(&format!(
                        "poll revents gfd={} rev={:#x}",
                        guest_fds.get(i).copied().unwrap_or(-1),
                        h.revents
                    ));
                }
            }
            net_log(&format!("poll -> n={n}"));
            SyscallResult::ok(name, u64::try_from(n).unwrap_or(0))
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

/// Darwin `kevent` — `x0` kq, `x1` changelist, `x2` nchanges, `x3` eventlist,
/// `x4` nevents, `x5` timespec* (NULL = wait forever).
///
/// Host-owned watch table so mio tokens survive a `dup`'d kqueue and the
/// I/O thread can actually see WRITE with a non-zero `udata`.
pub(crate) fn handle_kevent(args: SyscallArgs) -> SyscallResult {
    let name = "kevent";
    let nchanges = reg_as_i32(args.x2);
    let nevents = reg_as_i32(args.x4);
    let changelist = args.x1;
    let eventlist = args.x3;
    let timeout_va = args.x5;
    if nchanges < 0 || nevents < 0 {
        return SyscallResult::err(name, EINVAL);
    }

    let mut receipts = 0_usize;
    let max_out = usize::try_from(nevents).unwrap_or(0);
    if nchanges > 0 {
        let n = usize::try_from(nchanges).unwrap_or(0);
        let bytes = n.saturating_mul(KEV_SIZE);
        if changelist == 0 || !registry_check_range(changelist, bytes, false) {
            return SyscallResult::err(name, EFAULT);
        }
        let raw = guest_slice(changelist, bytes);
        for i in 0..n {
            let off = i.saturating_mul(KEV_SIZE);
            let ev = raw.get(off..off.saturating_add(KEV_SIZE)).unwrap_or(&[]);
            let ident = read_kev_u64(ev, 0);
            let filter = read_kev_i16(ev, 8);
            let flags = read_kev_u16(ev, 10);
            let fflags = read_kev_u32(ev, 12);
            let udata = read_kev_u64(ev, 24);
            if apply_host_kevent(ident, filter, flags, fflags, udata) {
                poke_kq_wake();
            }
            let slot = kev_slot(eventlist, receipts);
            if flags & EV_RECEIPT != 0
                && eventlist != 0
                && receipts < max_out
                && registry_check_range(slot, KEV_SIZE, true)
            {
                write_host_kevent(slot, ident, filter, EV_ERROR, fflags, 0, udata);
                receipts = receipts.saturating_add(1);
            }
            net_log(&format!(
                "kevent ch ident={ident} filt={filter} fl={flags:#x} ff={fflags:#x} udata={udata:#x}"
            ));
        }
        if receipts > 0 {
            net_log(&format!("kevent receipts={receipts}"));
            return SyscallResult::ok(name, u64::try_from(receipts).unwrap_or(0));
        }
    }

    if nevents == 0 || eventlist == 0 {
        return SyscallResult::ok(name, 0);
    }

    let timeout_ms = timespec_va_to_ms(timeout_va);
    match wait_host_kevent(eventlist, max_out, timeout_ms) {
        Ok(n) => {
            net_log(&format!("kevent -> n={n}"));
            SyscallResult::ok(name, u64::try_from(n).unwrap_or(0))
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

const KEV_SIZE: usize = 32;
const EVFILT_READ: i16 = -1;
const EVFILT_WRITE: i16 = -2;
const EVFILT_USER: i16 = -10;
const EV_ADD: u16 = 0x0001;
const EV_DELETE: u16 = 0x0002;
const EV_CLEAR: u16 = 0x0020;
const EV_RECEIPT: u16 = 0x0040;
const EV_EOF: u16 = 0x8000;
const EV_ERROR: u16 = 0x4000;
const NOTE_TRIGGER: u32 = 0x0100_0000;

const W_LIVE: u8 = 1;
const W_ARMED: u8 = 2;
const W_TRIGGERED: u8 = 4;

#[derive(Clone, Copy)]
struct HostKqWatch {
    bits: u8,
    ident: u64,
    filter: i16,
    flags: u16,
    fflags: u32,
    udata: u64,
}

impl HostKqWatch {
    fn live(self) -> bool {
        self.bits & W_LIVE != 0
    }
    fn armed(self) -> bool {
        self.bits & W_ARMED != 0
    }
    fn triggered(self) -> bool {
        self.bits & W_TRIGGERED != 0
    }
    fn set(&mut self, mask: u8, on: bool) {
        if on {
            self.bits |= mask;
        } else {
            self.bits &= !mask;
        }
    }
}

fn new_watch(
    ident: u64,
    filter: i16,
    flags: u16,
    fflags: u32,
    udata: u64,
    triggered: bool,
) -> HostKqWatch {
    let mut bits = W_LIVE | W_ARMED;
    if triggered {
        bits |= W_TRIGGERED;
    }
    HostKqWatch {
        bits,
        ident,
        filter,
        flags,
        fflags,
        udata,
    }
}

static HOST_KQ: std::sync::Mutex<Vec<HostKqWatch>> = std::sync::Mutex::new(Vec::new());

fn host_kq_lock() -> std::sync::MutexGuard<'static, Vec<HostKqWatch>> {
    HOST_KQ
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Host pipe that unblocks a parked `kevent` wait when `NOTE_TRIGGER` arrives
/// on another thread (tokio `Handle::unpark` / `wake_arc_raw`).
fn kq_wake_fds() -> Option<(i32, i32)> {
    static PIPE: std::sync::OnceLock<Option<(i32, i32)>> = std::sync::OnceLock::new();
    *PIPE.get_or_init(host::pipe_fds)
}

fn poke_kq_wake() {
    if let Some((_, w)) = kq_wake_fds() {
        drop(host::write_fd(w, &[1_u8]));
    }
}

fn drain_kq_wake(rfd: i32) {
    let mut buf = [0_u8; 32];
    while matches!(host::read_fd(rfd, &mut buf), Ok(n) if n > 0) {}
}

/// Returns true if a waiter must be woken (`NOTE_TRIGGER`).
fn apply_host_kevent(ident: u64, filter: i16, flags: u16, fflags: u32, udata: u64) -> bool {
    let trigger = filter == EVFILT_USER && fflags & NOTE_TRIGGER != 0;
    let mut g = host_kq_lock();
    if flags & EV_DELETE != 0 {
        for w in g.iter_mut() {
            if w.live() && w.ident == ident && w.filter == filter {
                w.set(W_LIVE | W_TRIGGERED, false);
            }
        }
        return false;
    }
    if flags & EV_ADD != 0 {
        if let Some(w) = g
            .iter_mut()
            .find(|w| w.live() && w.ident == ident && w.filter == filter)
        {
            // A later `EV_ADD|NOTE_TRIGGER` is a poke: keep the original
            // `udata`/`EV_CLEAR` from `Driver::new` (rustup ident=0, udata=0).
            if !trigger {
                w.flags = flags;
                w.fflags = fflags;
                w.udata = udata;
            }
            w.set(W_ARMED, true);
            if trigger {
                w.set(W_TRIGGERED, true);
            }
            return trigger;
        }
        if let Some(w) = g.iter_mut().find(|w| !w.live()) {
            *w = new_watch(ident, filter, flags, fflags & !NOTE_TRIGGER, udata, trigger);
            return trigger;
        }
        g.push(new_watch(
            ident,
            filter,
            flags,
            fflags & !NOTE_TRIGGER,
            udata,
            trigger,
        ));
        return trigger;
    }
    if trigger {
        for w in g.iter_mut() {
            if w.live() && w.ident == ident && w.filter == EVFILT_USER {
                w.set(W_TRIGGERED, true);
            }
        }
        return true;
    }
    false
}

fn snapshot_rw_watches() -> Vec<HostKqWatch> {
    host_kq_lock()
        .iter()
        .copied()
        .filter(|w| w.live() && w.armed() && (w.filter == EVFILT_READ || w.filter == EVFILT_WRITE))
        .collect()
}

fn has_user_watch() -> bool {
    host_kq_lock()
        .iter()
        .any(|w| w.live() && w.filter == EVFILT_USER)
}

fn take_triggered_user() -> Vec<HostKqWatch> {
    let mut out = Vec::new();
    for w in host_kq_lock().iter_mut() {
        if w.live() && w.filter == EVFILT_USER && w.triggered() {
            out.push(*w);
            if w.flags & EV_CLEAR != 0 {
                w.set(W_TRIGGERED, false);
            }
        }
    }
    out
}

fn wait_host_kevent(eventlist: u64, max_out: usize, timeout_ms: i32) -> Result<usize, i32> {
    let snaps = snapshot_rw_watches();
    let user_live = has_user_watch();
    let user_ready = host_kq_lock()
        .iter()
        .any(|w| w.live() && w.filter == EVFILT_USER && w.triggered());
    let wake = kq_wake_fds();

    if snaps.is_empty() && !user_live {
        // No interest at all — do not sleep forever (empty kq hung rustup).
        return Ok(0);
    }

    let mut host_fds = Vec::with_capacity(snaps.len().saturating_add(1));
    for w in &snaps {
        let gfd = i32::try_from(w.ident).unwrap_or(-1);
        let hfd = guest_to_host_fd(u64::from(gfd.cast_unsigned())).unwrap_or(-1);
        let events = if w.filter == EVFILT_WRITE {
            libc::POLLOUT
        } else {
            libc::POLLIN
        };
        host_fds.push(libc::pollfd {
            fd: hfd,
            events,
            revents: 0,
        });
    }
    let wake_idx = if user_live {
        if let Some((rfd, _)) = wake {
            host_fds.push(libc::pollfd {
                fd: rfd,
                events: libc::POLLIN,
                revents: 0,
            });
            Some(host_fds.len().saturating_sub(1))
        } else {
            None
        }
    } else {
        None
    };

    let wait_ms = if user_ready { 0 } else { timeout_ms };
    if host_fds.is_empty() {
        return Ok(0);
    }
    let nready = host::poll(&mut host_fds, wait_ms)?;
    if let Some(i) = wake_idx
        && let Some(h) = host_fds.get(i)
        && h.revents != 0
        && let Some((rfd, _)) = wake
    {
        drain_kq_wake(rfd);
    }

    let mut out_n = 0_usize;
    for w in take_triggered_user() {
        if out_n >= max_out {
            break;
        }
        let slot = kev_slot(eventlist, out_n);
        if !registry_check_range(slot, KEV_SIZE, true) {
            break;
        }
        let ev_flags = w.flags & EV_CLEAR;
        write_host_kevent(slot, w.ident, w.filter, ev_flags, NOTE_TRIGGER, 0, w.udata);
        net_log(&format!(
            "kevent out ident={} filt={} fl={:#x} data=0 udata={:#x}",
            w.ident, w.filter, ev_flags, w.udata
        ));
        out_n = out_n.saturating_add(1);
    }

    if nready == 0 && out_n == 0 {
        return Ok(0);
    }

    for (i, h) in host_fds.iter().enumerate() {
        if out_n >= max_out || h.revents == 0 {
            continue;
        }
        if wake_idx == Some(i) {
            continue;
        }
        let Some(w) = snaps.get(i) else {
            continue;
        };
        let mut ev_flags = w.flags & EV_CLEAR;
        if h.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            ev_flags |= EV_EOF;
            if h.revents & libc::POLLERR != 0 {
                ev_flags |= EV_ERROR;
            }
        }
        let data = if h.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            0_i64
        } else if w.filter == EVFILT_WRITE {
            65_536
        } else {
            1
        };
        let slot = kev_slot(eventlist, out_n);
        if !registry_check_range(slot, KEV_SIZE, true) {
            break;
        }
        write_host_kevent(slot, w.ident, w.filter, ev_flags, w.fflags, data, w.udata);
        disarm_watch(w.ident, w.filter);
        net_log(&format!(
            "kevent out ident={} filt={} fl={:#x} data={data} udata={:#x}",
            w.ident, w.filter, ev_flags, w.udata
        ));
        out_n = out_n.saturating_add(1);
    }
    Ok(out_n)
}

/// After a guest `write`/`send`, EV_CLEAR WRITE can fire again (send buffer).
pub(crate) fn rearm_kevent_write(gfd: i32) {
    let ident = u64::from(gfd.cast_unsigned());
    let mut g = HOST_KQ
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for w in g.iter_mut() {
        if w.live() && w.ident == ident && w.filter == EVFILT_WRITE {
            w.set(W_ARMED, true);
        }
    }
}

fn disarm_watch(ident: u64, filter: i16) {
    let mut g = HOST_KQ
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for w in g.iter_mut() {
        if w.live() && w.ident == ident && w.filter == filter && w.flags & EV_CLEAR != 0 {
            w.set(W_ARMED, false);
        }
    }
}

fn timespec_va_to_ms(va: u64) -> i32 {
    if va == 0 || !registry_check_range(va, 16, false) {
        return -1;
    }
    let raw = guest_slice(va, 16);
    let sec = i64::from_le_bytes(
        raw.get(..8)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 8]),
    );
    let nsec = i64::from_le_bytes(
        raw.get(8..16)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 8]),
    );
    let ms = sec
        .saturating_mul(1000)
        .saturating_add(nsec.saturating_div(1_000_000));
    if ms <= 0 {
        0
    } else {
        i32::try_from(ms).unwrap_or(i32::MAX)
    }
}

fn kev_slot(eventlist: u64, index: usize) -> u64 {
    let off = u64::try_from(index.saturating_mul(KEV_SIZE)).unwrap_or(0);
    eventlist.wrapping_add(off)
}

fn write_host_kevent(
    dst: u64,
    ident: u64,
    filter: i16,
    flags: u16,
    fflags: u32,
    data: i64,
    udata: u64,
) {
    let mut buf = [0_u8; KEV_SIZE];
    copy_at(&mut buf, 0, &ident.to_le_bytes());
    copy_at(&mut buf, 8, &filter.to_le_bytes());
    copy_at(&mut buf, 10, &flags.to_le_bytes());
    copy_at(&mut buf, 12, &fflags.to_le_bytes());
    copy_at(&mut buf, 16, &data.to_le_bytes());
    copy_at(&mut buf, 24, &udata.to_le_bytes());
    guest_write(dst, &buf);
}

fn copy_at(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(src.len())) {
        dst.copy_from_slice(src);
    }
}

fn read_kev_u64(ev: &[u8], off: usize) -> u64 {
    ev.get(off..off.saturating_add(8))
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fn read_kev_u32(ev: &[u8], off: usize) -> u32 {
    ev.get(off..off.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn read_kev_u16(ev: &[u8], off: usize) -> u16 {
    ev.get(off..off.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

fn read_kev_i16(ev: &[u8], off: usize) -> i16 {
    i16::from_le_bytes(read_kev_u16(ev, off).to_le_bytes())
}

/// Minimal `select` via `poll` (guest FDs are not host FDs).
pub(crate) fn handle_select(args: SyscallArgs) -> SyscallResult {
    let name = "select";
    let nfds = reg_as_i32(args.x0);
    net_log(&format!("select nfds={nfds}"));
    if nfds < 0 {
        return SyscallResult::err(name, EINVAL);
    }
    if args.x4 != 0 && !timeval_valid(args.x4) {
        return SyscallResult::err(name, EINVAL);
    }
    let timeout_ms = timeval_to_ms(args.x4);
    if nfds == 0 {
        return match host::poll(&mut [], timeout_ms) {
            Ok(n) => SyscallResult::ok(name, u64::try_from(n).unwrap_or(0)),
            Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
        };
    }

    let set_bytes = usize::try_from(nfds)
        .unwrap_or(0)
        .saturating_add(31)
        .saturating_div(32)
        .saturating_mul(4);
    let read_bits = read_fdset(args.x1, set_bytes);
    let write_bits = read_fdset(args.x2, set_bytes);
    let except_bits = read_fdset(args.x3, set_bytes);

    let mut pollfds = Vec::new();
    let mut map: Vec<(i32, i16)> = Vec::new();
    for g in 0..nfds {
        let mut ev: i16 = 0;
        if bit_set(&read_bits, g) {
            ev |= libc::POLLIN;
        }
        if bit_set(&write_bits, g) {
            ev |= libc::POLLOUT;
        }
        if bit_set(&except_bits, g) {
            ev |= libc::POLLPRI;
        }
        if ev == 0 {
            continue;
        }
        let host_fd = guest_to_host_fd(u64::from(g.cast_unsigned())).unwrap_or(-1);
        pollfds.push(libc::pollfd {
            fd: host_fd,
            events: ev,
            revents: 0,
        });
        map.push((g, ev));
    }

    match host::poll(&mut pollfds, timeout_ms) {
        Ok(_n) => {
            clear_fdset(args.x1, set_bytes);
            clear_fdset(args.x2, set_bytes);
            clear_fdset(args.x3, set_bytes);
            let mut ready = 0_i32;
            let polhin = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
            let polhout = libc::POLLOUT;
            let polhpri = libc::POLLPRI | libc::POLLERR;
            for (i, h) in pollfds.iter().enumerate() {
                if h.revents == 0 {
                    continue;
                }
                let Some(&(g, _)) = map.get(i) else {
                    continue;
                };
                if h.revents & polhin != 0 && bit_set(&read_bits, g) {
                    set_bit(args.x1, g);
                    ready = ready.saturating_add(1);
                }
                if h.revents & polhout != 0 && bit_set(&write_bits, g) {
                    set_bit(args.x2, g);
                    ready = ready.saturating_add(1);
                }
                if h.revents & polhpri != 0 && bit_set(&except_bits, g) {
                    set_bit(args.x3, g);
                    ready = ready.saturating_add(1);
                }
            }
            SyscallResult::ok(name, u64::try_from(ready).unwrap_or(0))
        }
        Err(e) => SyscallResult::err(name, crate::errno::host_to_darwin(e)),
    }
}

fn read_fdset(ptr: u64, bytes: usize) -> Vec<u8> {
    if ptr == 0 || bytes == 0 || !registry_check_range(ptr, bytes, false) {
        return Vec::new();
    }
    guest_slice(ptr, bytes).to_vec()
}

fn clear_fdset(ptr: u64, bytes: usize) {
    if ptr == 0 || bytes == 0 || !registry_check_range(ptr, bytes, true) {
        return;
    }
    guest_slice_mut(ptr, bytes).fill(0);
}

fn bit_set(bits: &[u8], fd: i32) -> bool {
    if fd < 0 || bits.is_empty() {
        return false;
    }
    let Ok(u) = usize::try_from(fd) else {
        return false;
    };
    let byte = u >> 3;
    let bit = u & 7;
    bits.get(byte).is_some_and(|b| {
        b & (1_u8
            .checked_shl(u32::try_from(bit).unwrap_or(0))
            .unwrap_or(0))
            != 0
    })
}

fn set_bit(ptr: u64, fd: i32) {
    if ptr == 0 || fd < 0 {
        return;
    }
    let Ok(u) = usize::try_from(fd) else {
        return;
    };
    let byte = u >> 3;
    let bit = u & 7;
    let Ok(byte_u64) = u64::try_from(byte) else {
        return;
    };
    let va = ptr.wrapping_add(byte_u64);
    if !registry_check_range(va, 1, true) {
        return;
    }
    let p = guest_slice_mut(va, 1);
    if let Some(slot) = p.first_mut() {
        *slot |= 1_u8
            .checked_shl(u32::try_from(bit).unwrap_or(0))
            .unwrap_or(0);
    }
}

/// Darwin rejects a negative field or microseconds of a second or more.
fn timeval_valid(ptr: u64) -> bool {
    if !registry_check_range(ptr, 16, false) {
        return true;
    }
    let sec = i64::from_le_bytes(guest_slice(ptr, 8).try_into().unwrap_or([0; 8]));
    let usec = i32::from_le_bytes(
        guest_slice(ptr.wrapping_add(8), 4)
            .try_into()
            .unwrap_or([0; 4]),
    );
    sec >= 0 && (0..1_000_000).contains(&usec)
}

fn timeval_to_ms(ptr: u64) -> i32 {
    if ptr == 0 {
        return -1; // infinite
    }
    if !registry_check_range(ptr, 16, false) {
        return 0;
    }
    // Darwin timeval: time_t (i64) + suseconds_t (i32) + pad → 16 bytes on arm64.
    let sec = i64::from_le_bytes(guest_slice(ptr, 8).try_into().unwrap_or([0; 8]));
    let usec = i32::from_le_bytes(
        guest_slice(ptr.wrapping_add(8), 4)
            .try_into()
            .unwrap_or([0; 4]),
    );
    let ms = sec
        .saturating_mul(1000)
        .saturating_add(i64::from(usec).saturating_add(999).saturating_div(1000));
    i32::try_from(ms).unwrap_or(i32::MAX)
}
