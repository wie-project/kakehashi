//! Host (Linux) `errno` → Darwin `errno` translation.
//!
//! Linux and Darwin agree on the first ~34 values and diverge afterwards
//! (`ENOTEMPTY` is 39 on Linux and 66 on Darwin, `ETIMEDOUT` 110 vs 60, …).
//! Every syscall handler that surfaces a host failure to the guest MUST go
//! through [`host_to_darwin`]; never pass a host errno through numerically.
//!
//! Darwin numbers follow the public `errno(2)` manual page. The table is
//! written against `libc::E*` names so it is also correct (identity) when the
//! crate is compiled for a Darwin host, e.g. for dry-load tooling and tests.

/// Darwin `EIO`: fallback for host errors that have no Darwin counterpart.
pub const DARWIN_EIO: i64 = 5;

/// `(host errno, Darwin errno)`. First match wins, so aliases that share a
/// host value on Linux (`EOPNOTSUPP` / `ENOTSUP`, `EAGAIN` / `EWOULDBLOCK`)
/// list the preferred Darwin meaning first.
const TABLE: &[(i32, i64)] = &[
    (libc::EPERM, 1),
    (libc::ENOENT, 2),
    (libc::ESRCH, 3),
    (libc::EINTR, 4),
    (libc::EIO, 5),
    (libc::ENXIO, 6),
    (libc::E2BIG, 7),
    (libc::ENOEXEC, 8),
    (libc::EBADF, 9),
    (libc::ECHILD, 10),
    (libc::EDEADLK, 11),
    (libc::ENOMEM, 12),
    (libc::EACCES, 13),
    (libc::EFAULT, 14),
    (libc::ENOTBLK, 15),
    (libc::EBUSY, 16),
    (libc::EEXIST, 17),
    (libc::EXDEV, 18),
    (libc::ENODEV, 19),
    (libc::ENOTDIR, 20),
    (libc::EISDIR, 21),
    (libc::EINVAL, 22),
    (libc::ENFILE, 23),
    (libc::EMFILE, 24),
    (libc::ENOTTY, 25),
    (libc::ETXTBSY, 26),
    (libc::EFBIG, 27),
    (libc::ENOSPC, 28),
    (libc::ESPIPE, 29),
    (libc::EROFS, 30),
    (libc::EMLINK, 31),
    (libc::EPIPE, 32),
    (libc::EDOM, 33),
    (libc::ERANGE, 34),
    (libc::EAGAIN, 35),
    (libc::EWOULDBLOCK, 35),
    (libc::EINPROGRESS, 36),
    (libc::EALREADY, 37),
    (libc::ENOTSOCK, 38),
    (libc::EDESTADDRREQ, 39),
    (libc::EMSGSIZE, 40),
    (libc::EPROTOTYPE, 41),
    (libc::ENOPROTOOPT, 42),
    (libc::EPROTONOSUPPORT, 43),
    (libc::ESOCKTNOSUPPORT, 44),
    // Sockets are the dominant source of this code on Linux; Darwin file
    // operations report ENOTSUP (45) but the two cannot be told apart here.
    (libc::EOPNOTSUPP, 102),
    (libc::ENOTSUP, 45),
    (libc::EPFNOSUPPORT, 46),
    (libc::EAFNOSUPPORT, 47),
    (libc::EADDRINUSE, 48),
    (libc::EADDRNOTAVAIL, 49),
    (libc::ENETDOWN, 50),
    (libc::ENETUNREACH, 51),
    (libc::ENETRESET, 52),
    (libc::ECONNABORTED, 53),
    (libc::ECONNRESET, 54),
    (libc::ENOBUFS, 55),
    (libc::EISCONN, 56),
    (libc::ENOTCONN, 57),
    (libc::ESHUTDOWN, 58),
    (libc::ETOOMANYREFS, 59),
    (libc::ETIMEDOUT, 60),
    (libc::ECONNREFUSED, 61),
    (libc::ELOOP, 62),
    (libc::ENAMETOOLONG, 63),
    (libc::EHOSTDOWN, 64),
    (libc::EHOSTUNREACH, 65),
    (libc::ENOTEMPTY, 66),
    (libc::EUSERS, 68),
    (libc::EDQUOT, 69),
    (libc::ESTALE, 70),
    (libc::EREMOTE, 71),
    (libc::ENOLCK, 77),
    (libc::ENOSYS, 78),
    (libc::EOVERFLOW, 84),
    (libc::ECANCELED, 89),
    (libc::EIDRM, 90),
    (libc::ENOMSG, 91),
    (libc::EILSEQ, 92),
    (libc::EBADMSG, 94),
    (libc::EMULTIHOP, 95),
    (libc::ENODATA, 96),
    (libc::ENOLINK, 97),
    (libc::ENOSR, 98),
    (libc::ENOSTR, 99),
    (libc::EPROTO, 100),
    (libc::ETIME, 101),
    (libc::ENOTRECOVERABLE, 104),
    (libc::EOWNERDEAD, 105),
];

/// Translates a host errno to the positive Darwin errno the guest expects.
///
/// Values with no Darwin equivalent (Linux-only codes such as `ERESTART`) and
/// non-positive inputs become `EIO`; this is logged at `debug` so a missing
/// mapping is visible rather than silently turned into a wrong error.
#[must_use]
pub fn host_to_darwin(host: i32) -> i64 {
    if host > 0
        && let Some(&(_, darwin)) = TABLE.iter().find(|&&(h, _)| h == host)
    {
        return darwin;
    }
    tracing::debug!(
        host_errno = host,
        "no Darwin errno for host errno; using EIO"
    );
    DARWIN_EIO
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_entries_match_darwin_values() {
        assert_eq!(host_to_darwin(libc::ENOENT), 2);
        assert_eq!(host_to_darwin(libc::EACCES), 13);
        assert_eq!(host_to_darwin(libc::EAGAIN), 35);
        assert_eq!(host_to_darwin(libc::ENOTEMPTY), 66);
        assert_eq!(host_to_darwin(libc::ELOOP), 62);
        assert_eq!(host_to_darwin(libc::ENAMETOOLONG), 63);
        assert_eq!(host_to_darwin(libc::ENOSYS), 78);
        assert_eq!(host_to_darwin(libc::ETIMEDOUT), 60);
        assert_eq!(host_to_darwin(libc::ECONNREFUSED), 61);
        assert_eq!(host_to_darwin(libc::EINPROGRESS), 36);
        assert_eq!(host_to_darwin(libc::EADDRINUSE), 48);
        assert_eq!(host_to_darwin(libc::EDEADLK), 11);
        assert_eq!(host_to_darwin(libc::EOVERFLOW), 84);
    }

    #[test]
    fn non_positive_and_unknown_become_eio() {
        assert_eq!(host_to_darwin(0), DARWIN_EIO);
        assert_eq!(host_to_darwin(-4), DARWIN_EIO);
        assert_eq!(host_to_darwin(i32::MAX), DARWIN_EIO);
    }

    /// The numbers that actually differ on a Linux host (asm-generic values).
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_literal_values() {
        assert_eq!(host_to_darwin(39), 66); // ENOTEMPTY
        assert_eq!(host_to_darwin(40), 62); // ELOOP
        assert_eq!(host_to_darwin(36), 63); // ENAMETOOLONG
        assert_eq!(host_to_darwin(38), 78); // ENOSYS
        assert_eq!(host_to_darwin(110), 60); // ETIMEDOUT
        assert_eq!(host_to_darwin(111), 61); // ECONNREFUSED
        assert_eq!(host_to_darwin(115), 36); // EINPROGRESS
        assert_eq!(host_to_darwin(98), 48); // EADDRINUSE
        assert_eq!(host_to_darwin(11), 35); // EAGAIN
        assert_eq!(host_to_darwin(35), 11); // EDEADLK
        assert_eq!(host_to_darwin(512), DARWIN_EIO); // ERESTARTSYS-class
    }
}
