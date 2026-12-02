//! Darwin ↔ host signal numbers and `wait` status translation.
//!
//! Darwin numbers signals differently from Linux (`SIGUSR1` is 30 vs 10,
//! `SIGCHLD` 20 vs 17, ...). Anything that crosses the boundary as a number
//! (wait status, signal sets, `kill`) must go through this module.

/// Darwin signal number → host signal number (`None`: no host equivalent).
pub(crate) fn darwin_sig_to_host(n: i32) -> Option<i32> {
    Some(match n {
        1 => libc::SIGHUP,
        2 => libc::SIGINT,
        3 => libc::SIGQUIT,
        4 => libc::SIGILL,
        5 => libc::SIGTRAP,
        6 => libc::SIGABRT,
        8 => libc::SIGFPE,
        9 => libc::SIGKILL,
        10 => libc::SIGBUS,
        11 => libc::SIGSEGV,
        12 => libc::SIGSYS,
        13 => libc::SIGPIPE,
        14 => libc::SIGALRM,
        15 => libc::SIGTERM,
        16 => libc::SIGURG,
        17 => libc::SIGSTOP,
        18 => libc::SIGTSTP,
        19 => libc::SIGCONT,
        20 => libc::SIGCHLD,
        21 => libc::SIGTTIN,
        22 => libc::SIGTTOU,
        23 => libc::SIGIO,
        24 => libc::SIGXCPU,
        25 => libc::SIGXFSZ,
        26 => libc::SIGVTALRM,
        27 => libc::SIGPROF,
        28 => libc::SIGWINCH,
        30 => libc::SIGUSR1,
        31 => libc::SIGUSR2,
        // 7 = SIGEMT, 29 = SIGINFO: Darwin only.
        _ => return None,
    })
}

/// Host signal number → Darwin signal number (`None`: no Darwin equivalent).
pub(crate) fn host_sig_to_darwin(host: i32) -> Option<i32> {
    (1..=31).find(|&n| darwin_sig_to_host(n) == Some(host))
}

/// Translates a host `wait` status to the Darwin encoding.
///
/// Both systems use the same layout (exit code in bits 8..16, terminating
/// signal in bits 0..7, `0x80` core flag, `0x7f` low byte for stopped), so only
/// the signal number changes. A host signal with no Darwin equivalent is kept
/// as is.
pub(crate) fn host_wait_status_to_darwin(status: i32) -> i32 {
    let low = status & 0x7f;
    if low == 0 {
        return status; // exited
    }
    if status & 0xff == 0x7f {
        // Stopped: stop signal in bits 8..16.
        let sig = (status >> 8) & 0xff;
        let darwin = host_sig_to_darwin(sig).unwrap_or(sig);
        return (status & !0xff00) | ((darwin & 0xff) << 8);
    }
    let darwin = host_sig_to_darwin(low).unwrap_or(low);
    (status & !0x7f) | (darwin & 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_signal_numbers_translate_by_name() {
        assert_eq!(darwin_sig_to_host(30), Some(libc::SIGUSR1));
        assert_eq!(darwin_sig_to_host(31), Some(libc::SIGUSR2));
        assert_eq!(darwin_sig_to_host(20), Some(libc::SIGCHLD));
        assert_eq!(darwin_sig_to_host(17), Some(libc::SIGSTOP));
        assert_eq!(darwin_sig_to_host(10), Some(libc::SIGBUS));
        assert_eq!(darwin_sig_to_host(7), None);
        assert_eq!(darwin_sig_to_host(29), None);
        assert_eq!(darwin_sig_to_host(0), None);
    }

    #[test]
    fn host_numbers_map_back_to_darwin() {
        assert_eq!(host_sig_to_darwin(libc::SIGUSR1), Some(30));
        assert_eq!(host_sig_to_darwin(libc::SIGCHLD), Some(20));
        assert_eq!(host_sig_to_darwin(libc::SIGKILL), Some(9));
        assert_eq!(host_sig_to_darwin(libc::SIGSEGV), Some(11));
    }

    #[test]
    fn wait_status_signal_numbers_are_translated() {
        // Exit codes pass through untouched.
        assert_eq!(host_wait_status_to_darwin(0), 0);
        assert_eq!(host_wait_status_to_darwin(3 << 8), 3 << 8);
        // Killed by SIGUSR1 (+ core flag): Darwin reports 30.
        assert_eq!(host_wait_status_to_darwin(libc::SIGUSR1), 30);
        assert_eq!(
            host_wait_status_to_darwin(libc::SIGSEGV | 0x80),
            0x0b | 0x80
        );
        // Stopped by SIGSTOP: Darwin SIGSTOP is 17.
        assert_eq!(
            host_wait_status_to_darwin((libc::SIGSTOP << 8) | 0x7f),
            (17 << 8) | 0x7f
        );
    }
}
