//! Host-helper IDs for freestanding → `kh-runtime` boundary.

/// Host-helper id for `_puts` (must match `kh_runtime` helpers).
pub const KH_HELPER_PUTS: u32 = 0x4B48_0001;
/// Host-helper id for minimal `_printf` (literal format only).
pub const KH_HELPER_PRINTF: u32 = 0x4B48_0002;
/// Host-helper id for `readdir` next entry.
pub const KH_HELPER_READDIR: u32 = 0x4B48_0003;
/// Host-helper id for directory stream control (rewind, tell, seek).
pub const KH_HELPER_DIRCTL: u32 = 0x4B48_001A;
/// Host-helper id for `sched_yield` / pthread backoff.
pub const KH_HELPER_YIELD: u32 = 0x4B48_0004;
/// Host-helper id for online CPU count (`sysconf(_SC_NPROCESSORS_ONLN)`).
pub const KH_HELPER_NCPU: u32 = 0x4B48_0005;
/// Host-helper id: park while `*u32 == expected` (futex wait).
pub const KH_HELPER_PARK: u32 = 0x4B48_0006;
/// Host-helper id: wake park waiters on a `u32` address.
pub const KH_HELPER_WAKE: u32 = 0x4B48_0007;
/// Host-helper id: `getaddrinfo` → packed sockaddr list in guest buffer.
pub const KH_HELPER_GETADDRINFO: u32 = 0x4B48_0008;
/// Host-helper id: TLS cert chain verify against bottle CA bundle.
pub const KH_HELPER_VERIFY_CERT: u32 = 0x4B48_0009;
/// Host-helper id: guest HOME path (`/Volumes/linux…` or `/var/root`) into buffer.
pub const KH_HELPER_GUEST_HOME: u32 = 0x4B48_000A;
/// Host-helper id: non-zero when host wants freestanding heap stats dump.
pub const KH_HELPER_HEAP_STATS_ON: u32 = 0x4B48_000B;
/// Host-helper id: HTTP(S) perform for freestanding libcurl (`KhHttpReq` in guest).
pub const KH_HELPER_HTTP: u32 = 0x4B48_000C;
/// Host-helper id: host `getenv` into guest buffer (seed `GIT_*` after re-exec).
pub const KH_HELPER_GETENV: u32 = 0x4B48_000D;
/// Host-helper id: POSIX `regcomp` (pattern VA, Darwin cflags, out `[handle,nsub]`).
pub const KH_HELPER_REGCOMP: u32 = 0x4B48_000E;
/// Host-helper id: POSIX `regexec` (guest VA of packed request).
pub const KH_HELPER_REGEXEC: u32 = 0x4B48_000F;
/// Host-helper id: POSIX `regfree` (handle).
pub const KH_HELPER_REGFREE: u32 = 0x4B48_0010;
/// Host-helper id: TCP (+ rustls) connect → guest FD for freestanding libcurl.
/// Flags: bit0 verify peer; bit1 plain TCP only (`http://`).
pub const KH_HELPER_TLS_CONNECT: u32 = 0x4B48_0011;
/// Host-helper id: guest main executable path for `_NSGetExecutablePath`.
pub const KH_HELPER_EXECUTABLE_PATH: u32 = 0x4B48_0012;
/// Host-helper id: `dlopen` → handle into the runtime mapped-image table.
pub const KH_HELPER_DLOPEN: u32 = 0x4B48_0013;
/// Host-helper id: `dlsym` → guest VA from a `dlopen` handle / `RTLD_DEFAULT`.
pub const KH_HELPER_DLSYM: u32 = 0x4B48_0014;
/// Host-helper id: `posix_spawn` without forking the guest address space.
pub const KH_HELPER_SPAWN: u32 = 0x4B48_0015;
/// Host-helper id: main stack `[top, size]` for `pthread_get_stack*_np`.
pub const KH_HELPER_MAIN_STACK: u32 = 0x4B48_0016;
/// Host-helper id: copy Darwin TLV template for a `tlv_descriptor` VA.
pub const KH_HELPER_TLV_COPY: u32 = 0x4B48_0017;
/// Host-helper id: packed guest argv (`u32 argc` + C strings).
pub const KH_HELPER_ARGV: u32 = 0x4B48_0018;
/// Host-helper id: rustls wrap on an existing connected guest TCP fd.
pub const KH_HELPER_TLS_WRAP: u32 = 0x4B48_0019;
/// Host-helper id: unwind sections of the image containing a code address.
pub const KH_HELPER_UNWIND_IMAGE: u32 = 0x4B48_001B;
