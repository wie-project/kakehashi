//! Address text and name resolution: `inet_*`, service lookup, `getaddrinfo`,
//! `getnameinfo`, interface names and `getifaddrs`.
//!
//! Behaviour is the one recorded from macOS by the oracle `sockets`. Names that
//! are not literals or `localhost` are resolved by the runtime helper.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::cast_ptr_alignment,
    clippy::ptr_as_ptr
)]

use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicUsize, Ordering};

use super::services::{Proto, SERVICES};
use crate::dylib::libsystem_c::stdio::bzero;
use crate::kh_core::errno;
use crate::kh_core::heap::{free, malloc};
use crate::kh_core::helpers::KH_HELPER_GETADDRINFO;
use crate::kh_core::sys;

const AF_INET: c_int = 2;
const AF_INET6: c_int = 30;
const AF_UNSPEC: c_int = 0;

const ENOSPC: i32 = 28;
const ENXIO: i32 = 6;
const EAFNOSUPPORT: i32 = 47;

const EAI_FAIL: c_int = 4;
const EAI_FAMILY: c_int = 5;
const EAI_MEMORY: c_int = 6;
const EAI_NONAME: c_int = 8;
const EAI_BADHINTS: c_int = 12;
const EAI_OVERFLOW: c_int = 14;

const AI_PASSIVE: c_int = 0x1;
const AI_CANONNAME: c_int = 0x2;
const AI_NUMERICHOST: c_int = 0x4;
const AI_NUMERICSERV: c_int = 0x1000;
/// A bit the resolver rejects as "no name" when set.
const AI_REJECTED_BIT: c_int = 0x0100_0000;

const NI_NUMERICHOST: c_int = 0x2;
const NI_NAMEREQD: c_int = 0x4;
const NI_NUMERICSERV: c_int = 0x8;
const NI_DGRAM: c_int = 0x10;
const NI_NUMERICSCOPE: c_int = 0x20;

const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOCK_RAW: c_int = 3;
const IPPROTO_TCP: c_int = 6;
const IPPROTO_UDP: c_int = 17;

/// Interface that exists here, as on Darwin.
const LOOPBACK_NAME: &[u8] = b"lo0";
const LOOPBACK_INDEX: u32 = 1;

/// # Safety
/// `p` must be NUL terminated.
unsafe fn cstr<'a>(p: *const c_char) -> &'a [u8] {
    unsafe { CStr::from_ptr(p) }.to_bytes()
}

// ── inet_aton / inet_addr / inet_ntoa ────────────────────────────────────────

/// BSD `inet_aton` parsing: one to four numbers (decimal, `0x` hex, `0` octal)
/// where the last one fills the remaining bytes. Returns the host-order value.
fn aton(s: &[u8]) -> Option<u32> {
    let mut i = 0_usize;
    let mut parts = [0_u32; 3];
    let mut np = 0_usize;
    let val = loop {
        let mut c = *s.get(i)?;
        if !c.is_ascii_digit() {
            return None;
        }
        let mut base = 10_u32;
        if c == b'0' {
            i += 1;
            c = s.get(i).copied().unwrap_or(0);
            if c == b'x' || c == b'X' {
                base = 16;
                i += 1;
                c = s.get(i).copied().unwrap_or(0);
                if !c.is_ascii_hexdigit() {
                    return None;
                }
            } else {
                base = 8;
            }
        }
        let mut val = 0_u32;
        loop {
            let d = if c.is_ascii_digit() {
                if base == 8 && (c == b'8' || c == b'9') {
                    return None;
                }
                u32::from(c - b'0')
            } else if base == 16 && c.is_ascii_hexdigit() {
                u32::from(c.to_ascii_lowercase() - b'a') + 10
            } else {
                break;
            };
            val = val.wrapping_mul(base).wrapping_add(d);
            i += 1;
            c = s.get(i).copied().unwrap_or(0);
        }
        if c == b'.' {
            if np >= 3 {
                return None;
            }
            *parts.get_mut(np)? = val;
            np += 1;
            i += 1;
        } else {
            if c != 0 && !c.is_ascii_whitespace() {
                return None;
            }
            break val;
        }
    };
    if parts.iter().take(np).any(|&p| p > 0xff) {
        return None;
    }
    let p = |k: usize| parts.get(k).copied().unwrap_or(0);
    match np {
        0 => Some(val),
        1 if val <= 0x00ff_ffff => Some((p(0) << 24) | val),
        2 if val <= 0xffff => Some((p(0) << 24) | (p(1) << 16) | val),
        3 if val <= 0xff => Some((p(0) << 24) | (p(1) << 16) | (p(2) << 8) | val),
        _ => None,
    }
}

/// C `inet_aton`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn inet_aton(cp: *const c_char, addr: *mut u32) -> c_int {
    if cp.is_null() {
        return 0;
    }
    match aton(unsafe { cstr(cp) }) {
        Some(v) => {
            if !addr.is_null() {
                unsafe { addr.write(v.to_be()) };
            }
            1
        }
        None => 0,
    }
}

/// C `inet_addr`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn inet_addr(cp: *const c_char) -> u32 {
    if cp.is_null() {
        return u32::MAX;
    }
    aton(unsafe { cstr(cp) }).map_or(u32::MAX, u32::to_be)
}

/// Pointer to a lazily allocated buffer that outlives the call (`inet_ntoa`, `servent`).
fn static_block(slot: &AtomicUsize, size: usize) -> *mut u8 {
    let cur = slot.load(Ordering::Acquire);
    if cur != 0 {
        return core::ptr::with_exposed_provenance_mut(cur);
    }
    let p = unsafe { malloc(size) }.cast::<u8>();
    if p.is_null() {
        return p;
    }
    unsafe { bzero(p.cast(), size) };
    match slot.compare_exchange(0, p.addr(), Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => p,
        Err(existing) => {
            unsafe { free(p.cast()) };
            core::ptr::with_exposed_provenance_mut(existing)
        }
    }
}

static NTOA_BUF: AtomicUsize = AtomicUsize::new(0);

/// C `inet_ntoa` (`struct in_addr` is passed by value).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn inet_ntoa(addr: u32) -> *const c_char {
    let buf = static_block(&NTOA_BUF, 16);
    if buf.is_null() {
        return core::ptr::null();
    }
    let mut tmp = [0_u8; 16];
    let n = fmt_v4(&mut tmp, addr.to_ne_bytes());
    unsafe {
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf, n);
        buf.add(n).write(0);
    }
    buf.cast_const().cast()
}

// ── inet_pton / inet_ntop ────────────────────────────────────────────────────

/// Strict dotted quad: four decimal numbers of one to three digits, each at most 255.
fn pton4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0_u8; 4];
    let mut idx = 0_usize;
    let mut val = 0_u32;
    let mut digits = 0_usize;
    let mut seen = false;
    for &c in s {
        if c.is_ascii_digit() {
            val = val * 10 + u32::from(c - b'0');
            digits += 1;
            if digits > 3 || val > 255 {
                return None;
            }
            seen = true;
        } else if c == b'.' && seen && idx < 3 {
            *out.get_mut(idx)? = u8::try_from(val).ok()?;
            idx += 1;
            val = 0;
            digits = 0;
            seen = false;
        } else {
            return None;
        }
    }
    if !seen || idx != 3 {
        return None;
    }
    *out.get_mut(3)? = u8::try_from(val).ok()?;
    Some(out)
}

/// RFC 4291 text form, with an optional dotted-quad tail.
fn pton6(s: &[u8]) -> Option<[u8; 16]> {
    let mut out = [0_u8; 16];
    let mut pos = 0_usize; // next byte of `out`
    let mut gap: Option<usize> = None; // position where `::` stood
    let mut i = 0_usize;
    if s.first() == Some(&b':') {
        if s.get(1) != Some(&b':') {
            return None;
        }
        i = 1;
    }
    let mut group_start = i;
    let mut val = 0_u32;
    let mut digits = 0_usize;
    let mut seen_hex = false;
    while i < s.len() {
        let c = *s.get(i)?;
        i += 1;
        if let Some(d) = char::from(c).to_digit(16) {
            val = (val << 4) | d;
            digits += 1;
            if digits > 4 {
                return None;
            }
            seen_hex = true;
            continue;
        }
        if c == b':' {
            group_start = i;
            if !seen_hex {
                if gap.is_some() {
                    return None;
                }
                gap = Some(pos);
                continue;
            }
            if i >= s.len() {
                return None;
            }
            if pos + 2 > 16 {
                return None;
            }
            *out.get_mut(pos)? = u8::try_from(val >> 8).ok()?;
            *out.get_mut(pos + 1)? = u8::try_from(val & 0xff).ok()?;
            pos += 2;
            seen_hex = false;
            digits = 0;
            val = 0;
            continue;
        }
        if c == b'.' && pos + 4 <= 16 {
            let v4 = pton4(s.get(group_start..)?)?;
            out.get_mut(pos..pos + 4)?.copy_from_slice(&v4);
            pos += 4;
            seen_hex = false;
            break;
        }
        return None;
    }
    if seen_hex {
        if pos + 2 > 16 {
            return None;
        }
        *out.get_mut(pos)? = u8::try_from(val >> 8).ok()?;
        *out.get_mut(pos + 1)? = u8::try_from(val & 0xff).ok()?;
        pos += 2;
    }
    if let Some(g) = gap {
        if pos == 16 {
            return None;
        }
        let tail = pos - g;
        for k in 0..tail {
            *out.get_mut(15 - k)? = *out.get(pos - 1 - k)?;
            *out.get_mut(pos - 1 - k)? = 0;
        }
        // Bytes before the gap stay; the ones between were cleared above.
    } else if pos != 16 {
        return None;
    }
    Some(out)
}

fn push(buf: &mut [u8], at: usize, b: u8) -> usize {
    if let Some(slot) = buf.get_mut(at) {
        *slot = b;
    }
    at + 1
}

fn push_dec(buf: &mut [u8], mut at: usize, v: u32) -> usize {
    let mut div = 1_000_000_000_u32;
    let mut started = false;
    while div > 0 {
        let digit = v / div % 10;
        if digit != 0 || started || div == 1 {
            at = push(buf, at, b'0' + u8::try_from(digit).unwrap_or(0));
            started = true;
        }
        div /= 10;
    }
    at
}

/// Writes dotted-quad text, returns its length.
fn fmt_v4(buf: &mut [u8], a: [u8; 4]) -> usize {
    let mut n = 0;
    for (i, b) in a.iter().enumerate() {
        if i > 0 {
            n = push(buf, n, b'.');
        }
        n = push_dec(buf, n, u32::from(*b));
    }
    n
}

fn push_hex(buf: &mut [u8], mut at: usize, v: u16) -> usize {
    let mut started = false;
    for shift in [12_u32, 8, 4, 0] {
        let nib = u8::try_from((v >> shift) & 0xf).unwrap_or(0);
        if nib != 0 || started || shift == 0 {
            at = push(buf, at, b"0123456789abcdef"[usize::from(nib)]);
            started = true;
        }
    }
    at
}

/// RFC 5952-style text: the longest run of two or more zero groups becomes `::`,
/// and `::a.b.c.d` / `::ffff:a.b.c.d` keep a dotted tail.
fn fmt_v6(buf: &mut [u8], a: [u8; 16]) -> usize {
    let mut words = [0_u16; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = (u16::from(a[i * 2]) << 8) | u16::from(a[i * 2 + 1]);
    }
    // Longest run of zero words (first wins ties).
    let (mut best_base, mut best_len) = (usize::MAX, 0_usize);
    let (mut cur_base, mut cur_len) = (usize::MAX, 0_usize);
    for (i, &w) in words.iter().enumerate() {
        if w == 0 {
            if cur_base == usize::MAX {
                cur_base = i;
                cur_len = 1;
            } else {
                cur_len += 1;
            }
            if cur_len > best_len {
                best_base = cur_base;
                best_len = cur_len;
            }
        } else {
            cur_base = usize::MAX;
            cur_len = 0;
        }
    }
    if best_len < 2 {
        best_base = usize::MAX;
    }
    let mut n = 0_usize;
    let mut i = 0_usize;
    while i < 8 {
        if best_base != usize::MAX && i >= best_base && i < best_base + best_len {
            if i == best_base {
                n = push(buf, n, b':');
            }
            i += 1;
            continue;
        }
        if i != 0 {
            n = push(buf, n, b':');
        }
        let tail_v4 =
            i == 6 && best_base == 0 && (best_len == 6 || (best_len == 5 && words[5] == 0xffff));
        if tail_v4 {
            n += fmt_v4(
                buf.get_mut(n..).unwrap_or(&mut []),
                [a[12], a[13], a[14], a[15]],
            );
            return n;
        }
        n = push_hex(buf, n, words[i]);
        i += 1;
    }
    if best_base != usize::MAX && best_base + best_len == 8 {
        n = push(buf, n, b':');
    }
    n
}

/// C `inet_pton`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn inet_pton(
    af: c_int,
    src: *const c_char,
    dst: *mut c_void,
) -> c_int {
    if af != AF_INET && af != AF_INET6 {
        errno::set_errno(EAFNOSUPPORT);
        return -1;
    }
    if src.is_null() || dst.is_null() {
        return 0;
    }
    let s = unsafe { cstr(src) };
    if af == AF_INET {
        match pton4(s) {
            Some(a) => {
                unsafe { core::ptr::copy_nonoverlapping(a.as_ptr(), dst.cast::<u8>(), 4) };
                1
            }
            None => 0,
        }
    } else {
        match pton6(s) {
            Some(a) => {
                unsafe { core::ptr::copy_nonoverlapping(a.as_ptr(), dst.cast::<u8>(), 16) };
                1
            }
            None => 0,
        }
    }
}

/// C `inet_ntop`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn inet_ntop(
    af: c_int,
    src: *const c_void,
    dst: *mut c_char,
    size: u32,
) -> *const c_char {
    let mut buf = [0_u8; 64];
    let n = match af {
        AF_INET => {
            let mut a = [0_u8; 4];
            unsafe { core::ptr::copy_nonoverlapping(src.cast::<u8>(), a.as_mut_ptr(), 4) };
            fmt_v4(&mut buf, a)
        }
        AF_INET6 => {
            let mut a = [0_u8; 16];
            unsafe { core::ptr::copy_nonoverlapping(src.cast::<u8>(), a.as_mut_ptr(), 16) };
            fmt_v6(&mut buf, a)
        }
        _ => {
            errno::set_errno(EAFNOSUPPORT);
            return core::ptr::null();
        }
    };
    if n + 1 > usize::try_from(size).unwrap_or(0) {
        errno::set_errno(ENOSPC);
        return core::ptr::null();
    }
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.cast::<u8>(), n);
        dst.add(n).cast::<u8>().write(0);
    }
    dst.cast_const()
}

// ── services ─────────────────────────────────────────────────────────────────

/// The protocol argument of a service lookup.
enum ProtoArg {
    /// No protocol given.
    Any,
    /// `"tcp"` or `"udp"`.
    One(Proto),
    /// Any other text.
    Unknown,
}

impl ProtoArg {
    const fn filter(&self) -> Option<Proto> {
        match self {
            Self::One(p) => Some(*p),
            Self::Any | Self::Unknown => None,
        }
    }
}

fn proto_of(name: *const c_char) -> ProtoArg {
    if name.is_null() {
        return ProtoArg::Any;
    }
    match unsafe { cstr(name) } {
        b"tcp" => ProtoArg::One(Proto::Tcp),
        b"udp" => ProtoArg::One(Proto::Udp),
        _ => ProtoArg::Unknown,
    }
}

fn service_by_name(name: &[u8], proto: Option<Proto>) -> Option<(u16, Proto, &'static str)> {
    SERVICES
        .iter()
        .filter(|(_, p, _, _)| proto.is_none_or(|want| want == *p))
        .find(|(_, _, n, aliases)| {
            n.as_bytes() == name || aliases.iter().any(|a| a.as_bytes() == name)
        })
        .map(|&(port, p, n, _)| (port, p, n))
}

fn service_by_port(port: u16, proto: Option<Proto>) -> Option<(Proto, &'static str)> {
    SERVICES
        .iter()
        .filter(|(pt, p, _, _)| *pt == port && proto.is_none_or(|want| want == *p))
        .map(|&(_, p, n, _)| (p, n))
        .next()
}

/// Darwin `struct servent`: `{ char *s_name; char **s_aliases; int s_port; char *s_proto; }`.
const SERVENT_SIZE: usize = 32;
/// The entry, the alias list terminator and room for both strings.
const SERVENT_BLOCK: usize = SERVENT_SIZE + 8 + 64;
static SERVENT_BUF: AtomicUsize = AtomicUsize::new(0);

fn fill_servent(name: &str, port: u16, proto: Proto) -> *mut c_void {
    let base = static_block(&SERVENT_BUF, SERVENT_BLOCK);
    if base.is_null() {
        return core::ptr::null_mut();
    }
    let aliases_off = SERVENT_SIZE;
    let name_off = SERVENT_SIZE + 8;
    let proto_off = name_off + 52;
    unsafe {
        bzero(base.cast(), SERVENT_BLOCK);
        let name_bytes = name.as_bytes();
        let n = name_bytes.len().min(50);
        core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), base.add(name_off), n);
        core::ptr::copy_nonoverlapping(proto.name().as_ptr(), base.add(proto_off), 3);
        let put_ptr = |off: usize, p: *mut u8| {
            core::ptr::copy_nonoverlapping(p.addr().to_le_bytes().as_ptr(), base.add(off), 8);
        };
        put_ptr(0, base.add(name_off));
        put_ptr(8, base.add(aliases_off));
        base.add(16)
            .cast::<i32>()
            .write_unaligned(i32::from(port.to_be()));
        put_ptr(24, base.add(proto_off));
    }
    base.cast()
}

/// C `getservbyname`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getservbyname(
    name: *const c_char,
    proto: *const c_char,
) -> *mut c_void {
    if name.is_null() {
        return core::ptr::null_mut();
    }
    // An unknown protocol name searches every protocol, as on Darwin.
    let want = proto_of(proto).filter();
    match service_by_name(unsafe { cstr(name) }, want) {
        Some((port, p, n)) => fill_servent(n, port, p),
        None => core::ptr::null_mut(),
    }
}

/// C `getservbyport` (`port` is in network byte order).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getservbyport(port: c_int, proto: *const c_char) -> *mut c_void {
    let arg = proto_of(proto);
    if matches!(arg, ProtoArg::Unknown) {
        return core::ptr::null_mut();
    }
    let want = arg.filter();
    let host_port = u16::from_be(u16::try_from(port & 0xffff).unwrap_or(0));
    match service_by_port(host_port, want) {
        Some((p, n)) => fill_servent(n, host_port, p),
        None => core::ptr::null_mut(),
    }
}

/// `in6addr_any` (data symbol).
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub(crate) static in6addr_any: [u8; 16] = [0; 16];

/// `in6addr_loopback` (data symbol).
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub(crate) static in6addr_loopback: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

// ── gai_strerror ─────────────────────────────────────────────────────────────

/// C `gai_strerror`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn gai_strerror(code: c_int) -> *const c_char {
    let s: &[u8] = match code {
        1 => b"Address family for nodename not supported\0",
        2 => b"Temporary failure in name resolution\0",
        3 => b"Invalid value for ai_flags\0",
        4 => b"Non-recoverable failure in name resolution\0",
        5 => b"ai_family not supported\0",
        6 => b"Memory allocation failure\0",
        7 => b"No address associated with nodename\0",
        8 => b"nodename nor servname provided, or not known\0",
        9 => b"servname not supported for ai_socktype\0",
        10 => b"ai_socktype not supported\0",
        11 => b"System error\0",
        12 => b"Bad hints\0",
        13 => b"ai_protocol not supported\0",
        14 => b"argument buffer overflow\0",
        _ => b"Unknown error\0",
    };
    s.as_ptr().cast()
}

// ── interface names ──────────────────────────────────────────────────────────

/// C `if_nametoindex`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn if_nametoindex(name: *const c_char) -> u32 {
    if !name.is_null() && unsafe { cstr(name) } == LOOPBACK_NAME {
        return LOOPBACK_INDEX;
    }
    errno::set_errno(ENXIO);
    0
}

/// C `if_indextoname`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn if_indextoname(index: u32, name: *mut c_char) -> *mut c_char {
    if index == LOOPBACK_INDEX && !name.is_null() {
        unsafe {
            core::ptr::copy_nonoverlapping(
                LOOPBACK_NAME.as_ptr(),
                name.cast::<u8>(),
                LOOPBACK_NAME.len(),
            );
            name.add(LOOPBACK_NAME.len()).cast::<u8>().write(0);
        }
        return name;
    }
    errno::set_errno(ENXIO);
    core::ptr::null_mut()
}

/// C `if_nameindex`: `struct if_nameindex { unsigned if_index; char *if_name; }` array.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn if_nameindex() -> *mut c_void {
    // Two 16-byte entries (the second ends the list), then the name.
    let total = 32 + 4;
    let raw = unsafe { malloc(total) }.cast::<u8>();
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    unsafe {
        bzero(raw.cast(), total);
        raw.cast::<u32>().write_unaligned(LOOPBACK_INDEX);
        let name = raw.add(32);
        core::ptr::copy_nonoverlapping(LOOPBACK_NAME.as_ptr(), name, LOOPBACK_NAME.len());
        core::ptr::copy_nonoverlapping(name.addr().to_le_bytes().as_ptr(), raw.add(8), 8);
    }
    raw.cast()
}

/// C `if_freenameindex`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn if_freenameindex(list: *mut c_void) {
    if !list.is_null() {
        unsafe { free(list) };
    }
}

// ── getifaddrs ───────────────────────────────────────────────────────────────

/// Darwin `struct ifaddrs` is 56 bytes: next, name, flags, addr, netmask, dstaddr, data.
const IFADDRS_SIZE: usize = 56;
const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;
const IFF_MULTICAST: u32 = 0x8000;
const LINK_LEN: usize = 20;
const IN_LEN: usize = 16;
const IN6_LEN: usize = 28;

fn sockaddr_v4(addr: [u8; 4]) -> [u8; IN_LEN] {
    let mut sa = [0_u8; IN_LEN];
    sa[0] = 16;
    sa[1] = 2;
    sa[4..8].copy_from_slice(&addr);
    sa
}

fn sockaddr_v6(addr: [u8; 16], scope: u32) -> [u8; IN6_LEN] {
    let mut sa = [0_u8; IN6_LEN];
    sa[0] = 28;
    sa[1] = 30;
    sa[8..24].copy_from_slice(&addr);
    sa[24..28].copy_from_slice(&scope.to_ne_bytes());
    sa
}

/// C `getifaddrs`: the loopback interface as Darwin lists it
/// (link, IPv4, `::1` and `fe80::1%lo0`).
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getifaddrs(out: *mut *mut c_void) -> c_int {
    if out.is_null() {
        errno::set_errno(14);
        return -1;
    }
    let mut link = [0_u8; LINK_LEN];
    link[0] = 20;
    link[1] = 18; // AF_LINK
    link[2] = 1; // sdl_index
    link[4] = 0x18; // IFT_LOOP
    link[5] = 3; // sdl_nlen
    link[8..11].copy_from_slice(LOOPBACK_NAME);
    let v4 = sockaddr_v4([127, 0, 0, 1]);
    let v4_mask = sockaddr_v4([255, 0, 0, 0]);
    let mut lo6 = [0_u8; 16];
    lo6[15] = 1;
    let mut ll6 = [0_u8; 16];
    ll6[0] = 0xfe;
    ll6[1] = 0x80;
    ll6[15] = 1;
    let v6_lo = sockaddr_v6(lo6, 0);
    let v6_lo_mask = sockaddr_v6([0xff; 16], 0);
    let v6_ll = sockaddr_v6(ll6, LOOPBACK_INDEX);
    let mut ll_mask = [0xff_u8; 16];
    for b in ll_mask.iter_mut().skip(8) {
        *b = 0;
    }
    let v6_ll_mask = sockaddr_v6(ll_mask, 0);
    let flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST;

    let nodes = 4_usize;
    let name_off = IFADDRS_SIZE * nodes;
    let data_off = name_off + 4;
    let data_len = LINK_LEN + 2 * IN_LEN + 4 * IN6_LEN;
    let total = data_off + data_len;
    let raw = unsafe { malloc(total) }.cast::<u8>();
    if raw.is_null() {
        errno::set_errno(12);
        return -1;
    }
    unsafe {
        bzero(raw.cast(), total);
        core::ptr::copy_nonoverlapping(
            LOOPBACK_NAME.as_ptr(),
            raw.add(name_off),
            LOOPBACK_NAME.len(),
        );
        let mut cursor = data_off;
        let mut place = |bytes: &[u8]| -> *mut u8 {
            let p = raw.add(cursor);
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
            cursor += bytes.len();
            p
        };
        let entries: [(&[u8], Option<&[u8]>); 4] = [
            (&link[..], None),
            (&v4[..], Some(&v4_mask[..])),
            (&v6_lo[..], Some(&v6_lo_mask[..])),
            (&v6_ll[..], Some(&v6_ll_mask[..])),
        ];
        for (i, &(addr, mask)) in entries.iter().enumerate() {
            let node = raw.add(i * IFADDRS_SIZE);
            let addr_p = place(addr);
            let mask_p = mask.map(&mut place);
            let put = |off: usize, p: *mut u8| {
                core::ptr::copy_nonoverlapping(p.addr().to_le_bytes().as_ptr(), node.add(off), 8);
            };
            if i + 1 < nodes {
                put(0, raw.add((i + 1) * IFADDRS_SIZE));
            }
            put(8, raw.add(name_off));
            node.add(16).cast::<u32>().write_unaligned(flags);
            put(24, addr_p);
            if let Some(m) = mask_p {
                put(32, m);
            }
        }
        out.write(raw.cast());
    }
    0
}

/// C `freeifaddrs`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn freeifaddrs(list: *mut c_void) {
    if !list.is_null() {
        unsafe { free(list) };
    }
}

// ── getaddrinfo ──────────────────────────────────────────────────────────────

/// Darwin `struct addrinfo` (LP64).
#[repr(C)]
struct AddrInfo {
    ai_flags: c_int,
    ai_family: c_int,
    ai_socktype: c_int,
    ai_protocol: c_int,
    ai_addrlen: u32,
    pad: u32,
    ai_canonname: *mut c_char,
    ai_addr: *mut c_void,
    ai_next: *mut AddrInfo,
}

#[derive(Clone, Copy)]
enum Ip {
    V4([u8; 4]),
    V6([u8; 16], u32),
}

/// One answer record from the runtime helper (16-byte header + sockaddr).
const HELPER_REC: usize = 48;
const HELPER_MAX: usize = 16;

fn helper_lookup(node: &CStr, family: c_int, out: &mut [Ip; HELPER_MAX]) -> usize {
    let size = 4 + HELPER_MAX * HELPER_REC;
    let buf = unsafe { malloc(size) }.cast::<u8>();
    if buf.is_null() {
        return 0;
    }
    unsafe { bzero(buf.cast(), size) };
    let zero = b"0\0";
    let ret = unsafe {
        sys::syscall6(
            KH_HELPER_GETADDRINFO,
            node.as_ptr().addr() as u64,
            zero.as_ptr().addr() as u64,
            u64::from(family.cast_unsigned()),
            buf.addr() as u64,
            size as u64,
            1,
        )
    };
    let mut n = 0_usize;
    if ret >= 0 {
        let count = usize::try_from(unsafe { buf.cast::<u32>().read_unaligned() }).unwrap_or(0);
        for i in 0..count.min(HELPER_MAX) {
            let rec = unsafe { buf.add(4 + i * HELPER_REC) };
            let fam = unsafe { rec.cast::<u32>().read_unaligned() };
            let sa = unsafe { core::slice::from_raw_parts(rec.add(16), 32) };
            let ip = if fam == 2 {
                Ip::V4([sa[4], sa[5], sa[6], sa[7]])
            } else {
                let mut a = [0_u8; 16];
                a.copy_from_slice(&sa[8..24]);
                Ip::V6(a, 0)
            };
            if let Some(slot) = out.get_mut(n) {
                *slot = ip;
                n += 1;
            }
        }
    }
    unsafe { free(buf.cast()) };
    n
}

/// A service given as text.
enum Port {
    /// A number in range.
    Number(u16),
    /// Digits, but more than 65535.
    TooBig,
    /// Not a number: look it up by name.
    Name,
}

/// Service number from text: optional leading blanks, then digits only.
fn parse_port(s: &[u8]) -> Port {
    let mut t = s;
    while let [b' ' | b'\t' | b'\n', rest @ ..] = t {
        t = rest;
    }
    if t.is_empty() || !t.iter().all(u8::is_ascii_digit) {
        return Port::Name;
    }
    let mut v = 0_u32;
    for &c in t {
        v = v.saturating_mul(10).saturating_add(u32::from(c - b'0'));
    }
    u16::try_from(v).map_or(Port::TooBig, Port::Number)
}

unsafe fn alloc_ai(
    ip: Ip,
    port: u16,
    socktype: c_int,
    protocol: c_int,
    canon: Option<&[u8]>,
) -> *mut AddrInfo {
    let ai = unsafe { malloc(core::mem::size_of::<AddrInfo>()) }.cast::<AddrInfo>();
    let (sa_len, family) = match ip {
        Ip::V4(_) => (IN_LEN, AF_INET),
        Ip::V6(..) => (IN6_LEN, AF_INET6),
    };
    let sa = unsafe { malloc(sa_len) }.cast::<u8>();
    if ai.is_null() || sa.is_null() {
        unsafe {
            if !ai.is_null() {
                free(ai.cast());
            }
            if !sa.is_null() {
                free(sa.cast());
            }
        }
        return core::ptr::null_mut();
    }
    unsafe {
        bzero(ai.cast(), core::mem::size_of::<AddrInfo>());
        bzero(sa.cast(), sa_len);
        match ip {
            Ip::V4(a) => {
                sa.write(16);
                sa.add(1).write(2);
                sa.add(2).write((port >> 8) as u8);
                sa.add(3).write((port & 0xff) as u8);
                core::ptr::copy_nonoverlapping(a.as_ptr(), sa.add(4), 4);
            }
            Ip::V6(a, scope) => {
                sa.write(28);
                sa.add(1).write(30);
                sa.add(2).write((port >> 8) as u8);
                sa.add(3).write((port & 0xff) as u8);
                core::ptr::copy_nonoverlapping(a.as_ptr(), sa.add(8), 16);
                sa.add(24).cast::<u32>().write_unaligned(scope);
            }
        }
        (*ai).ai_family = family;
        (*ai).ai_socktype = socktype;
        (*ai).ai_protocol = protocol;
        (*ai).ai_addrlen = sa_len as u32;
        (*ai).ai_addr = sa.cast();
        if let Some(name) = canon {
            let c = malloc(name.len() + 1).cast::<u8>();
            if !c.is_null() {
                core::ptr::copy_nonoverlapping(name.as_ptr(), c, name.len());
                c.add(name.len()).write(0);
                (*ai).ai_canonname = c.cast();
            }
        }
    }
    ai
}

/// C `getaddrinfo`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const c_void,
    res: *mut *mut c_void,
) -> c_int {
    if res.is_null() {
        return EAI_FAIL;
    }
    unsafe { res.write(core::ptr::null_mut()) };
    let (mut flags, mut family, mut socktype, mut protocol) = (0, AF_UNSPEC, 0, 0);
    if !hints.is_null() {
        let h = hints.cast::<c_int>();
        unsafe {
            flags = h.read_unaligned();
            family = h.add(1).read_unaligned();
            socktype = h.add(2).read_unaligned();
            protocol = h.add(3).read_unaligned();
        }
    }
    if family != AF_UNSPEC && family != AF_INET && family != AF_INET6 {
        return EAI_FAMILY;
    }
    if !(0..=SOCK_RAW).contains(&socktype) {
        return EAI_BADHINTS;
    }
    if protocol != 0 && protocol != IPPROTO_TCP && protocol != IPPROTO_UDP {
        return EAI_BADHINTS;
    }
    if (socktype == SOCK_STREAM && protocol == IPPROTO_UDP)
        || (socktype == SOCK_DGRAM && protocol == IPPROTO_TCP)
    {
        return EAI_BADHINTS;
    }
    if flags & AI_REJECTED_BIT != 0 {
        return EAI_NONAME;
    }
    // A raw socket type asks for nothing in particular here.
    if socktype == SOCK_RAW {
        socktype = 0;
    }
    if socktype == 0 {
        socktype = match protocol {
            IPPROTO_TCP => SOCK_STREAM,
            IPPROTO_UDP => SOCK_DGRAM,
            _ => 0,
        };
    }

    let node_bytes: Option<&CStr> = if node.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(node) }).filter(|c| !c.to_bytes().is_empty())
    };
    let service_bytes: Option<&[u8]> = if service.is_null() {
        None
    } else {
        Some(unsafe { cstr(service) }).filter(|s| !s.is_empty())
    };
    if node_bytes.is_none() && service_bytes.is_none() {
        return EAI_NONAME;
    }

    // Socket types to produce: datagram first, then stream.
    let types: [Option<(c_int, c_int)>; 2] = match socktype {
        SOCK_STREAM => [None, Some((SOCK_STREAM, IPPROTO_TCP))],
        SOCK_DGRAM => [Some((SOCK_DGRAM, IPPROTO_UDP)), None],
        _ => [
            Some((SOCK_DGRAM, IPPROTO_UDP)),
            Some((SOCK_STREAM, IPPROTO_TCP)),
        ],
    };

    // Service: a number, or a name known for the wanted protocols.
    let mut ports = [None::<u16>; 2];
    match service_bytes {
        None => ports = [Some(0), Some(0)],
        Some(s) => match parse_port(s) {
            Port::Number(p) => ports = [Some(p), Some(p)],
            Port::TooBig => return EAI_NONAME,
            Port::Name => {
                if flags & AI_NUMERICSERV != 0 {
                    return EAI_NONAME;
                }
                for (slot, ty) in ports.iter_mut().zip(types.iter()) {
                    if let Some((_, proto)) = ty {
                        let want = if *proto == IPPROTO_TCP {
                            Proto::Tcp
                        } else {
                            Proto::Udp
                        };
                        *slot = service_by_name(s, Some(want)).map(|(p, _, _)| p);
                    }
                }
                if ports
                    .iter()
                    .zip(types.iter())
                    .all(|(p, t)| p.is_none() || t.is_none())
                {
                    return EAI_NONAME;
                }
            }
        },
    }

    // Addresses.
    let mut addrs = [Ip::V4([0; 4]); HELPER_MAX + 2];
    let mut n = 0_usize;
    let mut canon: Option<&[u8]> = None;
    let want4 = family == AF_UNSPEC || family == AF_INET;
    let want6 = family == AF_UNSPEC || family == AF_INET6;
    let mut push_ip = |ip: Ip, n: &mut usize| {
        if let Some(slot) = addrs.get_mut(*n) {
            *slot = ip;
            *n += 1;
        }
    };
    match node_bytes {
        None => {
            let loop4 = Ip::V4([127, 0, 0, 1]);
            let any4 = Ip::V4([0; 4]);
            let (mut loop6, mut any6) = ([0_u8; 16], [0_u8; 16]);
            loop6[15] = 1;
            any6[0] = 0;
            let v6 = |a: [u8; 16]| Ip::V6(a, 0);
            if flags & AI_PASSIVE != 0 {
                if want6 {
                    push_ip(v6(any6), &mut n);
                }
                if want4 {
                    push_ip(any4, &mut n);
                }
            } else {
                if want4 {
                    push_ip(loop4, &mut n);
                }
                if want6 {
                    push_ip(v6(loop6), &mut n);
                }
            }
        }
        Some(name) => {
            let bytes = name.to_bytes();
            if let Some(v) = aton(bytes) {
                if family == AF_INET6 {
                    if flags & AI_NUMERICHOST != 0 {
                        return EAI_NONAME;
                    }
                    let mut a = [0_u8; 16];
                    a[10] = 0xff;
                    a[11] = 0xff;
                    a[12..16].copy_from_slice(&v.to_be_bytes());
                    push_ip(Ip::V6(a, 0), &mut n);
                } else {
                    push_ip(Ip::V4(v.to_be_bytes()), &mut n);
                }
            } else if let Some(a) = pton6_scoped(bytes) {
                if family == AF_INET {
                    return EAI_NONAME;
                }
                push_ip(Ip::V6(a.0, a.1), &mut n);
            } else if flags & AI_NUMERICHOST != 0 {
                return EAI_NONAME;
            } else if bytes.eq_ignore_ascii_case(b"localhost")
                || bytes.eq_ignore_ascii_case(b"localhost.")
            {
                let mut l6 = [0_u8; 16];
                l6[15] = 1;
                if want6 {
                    push_ip(Ip::V6(l6, 0), &mut n);
                }
                if want4 {
                    push_ip(Ip::V4([127, 0, 0, 1]), &mut n);
                }
                canon = Some(b"localhost");
            } else {
                let mut found = [Ip::V4([0; 4]); HELPER_MAX];
                let k = helper_lookup(name, family, &mut found);
                for ip in found.iter().take(k) {
                    let keep = match ip {
                        Ip::V4(_) => want4,
                        Ip::V6(..) => want6,
                    };
                    if keep {
                        push_ip(*ip, &mut n);
                    }
                }
                canon = Some(bytes);
            }
        }
    }
    if n == 0 {
        return EAI_NONAME;
    }

    let mut head: *mut AddrInfo = core::ptr::null_mut();
    let mut tail: *mut AddrInfo = core::ptr::null_mut();
    let mut first = true;
    for ip in addrs.iter().take(n) {
        for (slot, ty) in types.iter().enumerate() {
            let Some((st, proto)) = ty else { continue };
            let Some(port) = ports.get(slot).copied().flatten() else {
                continue;
            };
            let want_canon = if first && flags & AI_CANONNAME != 0 {
                canon
            } else {
                None
            };
            let ai = unsafe { alloc_ai(*ip, port, *st, *proto, want_canon) };
            if ai.is_null() {
                unsafe { freeaddrinfo(head.cast()) };
                return EAI_MEMORY;
            }
            first = false;
            if head.is_null() {
                head = ai;
            } else {
                unsafe { (*tail).ai_next = ai };
            }
            tail = ai;
        }
    }
    if head.is_null() {
        return EAI_NONAME;
    }
    unsafe { res.write(head.cast()) };
    0
}

/// An IPv6 literal with an optional `%scope` (an interface name or a number).
fn pton6_scoped(s: &[u8]) -> Option<([u8; 16], u32)> {
    match s.iter().position(|&c| c == b'%') {
        None => pton6(s).map(|a| (a, 0)),
        Some(at) => {
            let addr = pton6(s.get(..at)?)?;
            let scope = s.get(at + 1..)?;
            let id = if scope == LOOPBACK_NAME {
                LOOPBACK_INDEX
            } else if !scope.is_empty() && scope.iter().all(u8::is_ascii_digit) {
                scope.iter().fold(0_u32, |v, &c| {
                    v.saturating_mul(10).saturating_add(u32::from(c - b'0'))
                })
            } else {
                return None;
            };
            Some((addr, id))
        }
    }
}

/// C `freeaddrinfo`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn freeaddrinfo(res: *mut c_void) {
    let mut cur = res.cast::<AddrInfo>();
    while !cur.is_null() {
        unsafe {
            let next = (*cur).ai_next;
            if !(*cur).ai_addr.is_null() {
                free((*cur).ai_addr);
            }
            if !(*cur).ai_canonname.is_null() {
                free((*cur).ai_canonname.cast());
            }
            free(cur.cast());
            cur = next;
        }
    }
}

// ── getnameinfo ──────────────────────────────────────────────────────────────

fn copy_out(dst: *mut c_char, cap: u32, text: &[u8]) -> bool {
    if text.len() + 1 > usize::try_from(cap).unwrap_or(0) {
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), dst.cast::<u8>(), text.len());
        dst.add(text.len()).cast::<u8>().write(0);
    }
    true
}

/// C `getnameinfo`.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn getnameinfo(
    sa: *const c_void,
    _salen: u32,
    host: *mut c_char,
    hostlen: u32,
    serv: *mut c_char,
    servlen: u32,
    flags: c_int,
) -> c_int {
    if sa.is_null() {
        return EAI_FAIL;
    }
    let base = sa.cast::<u8>();
    let family = c_int::from(unsafe { base.add(1).read() });
    if family != AF_INET && family != AF_INET6 {
        return EAI_FAMILY;
    }
    let port = u16::from_be_bytes(unsafe { [base.add(2).read(), base.add(3).read()] });

    if !host.is_null() && hostlen > 0 {
        let mut text = [0_u8; 80];
        let mut a16 = [0_u8; 16];
        let (is_loopback, len) = if family == AF_INET {
            let a = unsafe {
                [
                    base.add(4).read(),
                    base.add(5).read(),
                    base.add(6).read(),
                    base.add(7).read(),
                ]
            };
            (a[0] == 127, fmt_v4(&mut text, a))
        } else {
            unsafe { core::ptr::copy_nonoverlapping(base.add(8), a16.as_mut_ptr(), 16) };
            let mut n = fmt_v6(&mut text, a16);
            let scope = unsafe { base.add(24).cast::<u32>().read_unaligned() };
            if scope != 0 {
                n = push(&mut text, n, b'%');
                if scope == LOOPBACK_INDEX && flags & NI_NUMERICSCOPE == 0 {
                    for &c in LOOPBACK_NAME {
                        n = push(&mut text, n, c);
                    }
                } else {
                    n = push_dec(&mut text, n, scope);
                }
            }
            let mut l = [0_u8; 16];
            l[15] = 1;
            (a16 == l, n)
        };
        let numeric = flags & NI_NUMERICHOST != 0;
        let out: &[u8] = if !numeric && is_loopback {
            b"localhost"
        } else if flags & NI_NAMEREQD != 0 {
            return EAI_NONAME;
        } else {
            text.get(..len).unwrap_or(&[])
        };
        if !copy_out(host, hostlen, out) {
            return EAI_OVERFLOW;
        }
    } else if flags & NI_NAMEREQD != 0 && flags & NI_NUMERICHOST != 0 {
        return EAI_NONAME;
    }

    if !serv.is_null() && servlen > 0 {
        let mut text = [0_u8; 8];
        let by_name = if flags & NI_NUMERICSERV == 0 {
            let want = if flags & NI_DGRAM != 0 {
                Proto::Udp
            } else {
                Proto::Tcp
            };
            service_by_port(port, Some(want)).map(|(_, n)| n)
        } else {
            None
        };
        let out: &[u8] = if let Some(n) = by_name {
            n.as_bytes()
        } else {
            let n = push_dec(&mut text, 0, u32::from(port));
            text.get(..n).unwrap_or(&[])
        };
        if !copy_out(serv, servlen, out) {
            return EAI_OVERFLOW;
        }
    }
    0
}
