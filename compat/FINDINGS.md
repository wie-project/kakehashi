# Silent-failure findings (first registry pass)

Found by classifying exported symbols whose body is a constant, empty or an
identity (`compat/symbols.tsv`, status `soft-stub`). Each of these makes a guest
carry on as if the call worked. Ordered by risk of **wrong results without any
message**. Rows marked fixed list what changed; the rest is untouched.

| Risk | Symbol(s) | What happens today |
| --- | --- | --- |
| ~~High~~ fixed (partial) | `posix_spawn_file_actions_*`, `posix_spawnattr_*` | Now recorded and applied by the host (stdio targets 0-2, subset of flags; others fail with `EINVAL`). Oracle: `tests/golden/spawn`. |
| ~~High~~ fixed (partial) | `kill`, `raise`, `abort`, `signal`, `sigaction`, `sigprocmask`, `sigaltstack` | Signals are real: Darwin numbers are translated, `SIG_IGN`/`SIG_DFL` and the thread mask are mirrored on the host, `kill`/`raise`/`abort` are delivered by the kernel. Guest handlers run (`cpu/guest_signals.rs`) for every catchable signal, including the faults `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE` with Darwin numbering (a protection fault is `SIGBUS` there, an unmapped access `SIGSEGV`/`SEGV_ACCERR`), a real `ucontext` whose register edits are written back, and `SA_ONSTACK` on a per-thread `sigaltstack` (stack-overflow recovery works). `sigprocmask` reports the real thread mask. Oracle: `tests/golden/signals`, `tests/golden/sigfault`. `SA_RESTART` is real: handlers run when the blocking call returns `EINTR`, then the guest syscall stub retries read/write/wait4/accept/...; `poll`/`select`/`nanosleep` stay `EINTR` as on Darwin (`tests/golden/sigrestart`). **Still missing:** the fault signal is not shown blocked inside its own handler, no NEON state in `ucontext`, a handler for a signal that arrived inside a hypercall sees only pc/sp/lr, `pthread_kill` only reaches the calling thread. |
| Fixed | default `SIGPIPE` | The host runtime now restores the default action at guest start, so a guest that never touched `SIGPIPE` dies like on Darwin (`sigpipe_default_kills` matches the golden). A guest that inherits an *ignored* SIGPIPE from a parent guest loses it across a nested `kh`. |
| ~~High~~ fixed | `/bin/sleep 1` | Cause: `sscanf` had no `%lf`, ignored field width, truncated `%ld` to 32 bits and never returned EOF (-1). Rewritten; oracle: `tests/golden/sscanf` (16/16). The `ar:` prefix was a hard-coded program name in `warn`/`err`; fixed (uses `getprogname()`). |
| ~~High~~ fixed | `printf` family: `%f %e %g %a`, flags, precision | Floats printed the format text; integer precision, `+`/space/`#`, `hh`/`h`, `%n` and `*` negative width were missing; `printf`/`fprintf` silently cut output at 4095 bytes. Rewritten with exact bignum digit generation (half-even on the true value). Oracle: `tests/golden/printf` (111 scenarios, all match). |
| Fixed | `wait4` signal numbers | Status word is now translated Linux→Darwin (`syscall/signum.rs`). |
| High (partly fixed) | `__tlv_atexit` | `atexit`/`__cxa_atexit` now run at exit (oracle:atexit); TLS destructors still never run. Anything relying on exit-time cleanup or flushing is lost. |
| High | `chmod`, `utime`, `utimes`, `utimensat`, `futimes`, `lutimes`, `setxattr`, `fsetxattr` | Report success, change nothing (modes, mtimes, xattrs). Affects `git`, `curl -R`, archive extraction. |
| High | `objc_msgSend`, `objc_msgSendSuper2`, `objc_getClass`, `objc_opt_*`, `OBJC_CLASS_$_NS*` | Every message returns nil; any Objective-C code silently does nothing. |
| Medium | `flockfile`, `ftrylockfile`, `funlockfile`, `os_lock_lock/unlock` | No locking; races under multiple guest threads. |
| Medium | `setitimer`, `alarm`, `setrlimit`, `setpriority`, `mlock`, `posix_madvise` | Succeed without effect (no timers, limits or pinning). |
| Medium | `locale::has_facet` (always true), `thread::hardware_concurrency` (fixed 1), `uselocale` (null) | Plausible but wrong values. |
| Low | `dlclose`, `dladdr`, `backtrace*`, `kdebug_*`, `os_signpost_*`, `xpc_*`, `xar_*`, `FSEventStream*`, `_dyld_*image*` | Diagnostics / optional services; absence is mostly invisible. |

Classifier limits: it only sees bodies that are literally constant/empty/identity,
plus a doc-comment keyword pass. About 130 further functions mention "soft" or
"stub" in comments but have real logic and stay `unreviewed` until read.
| Fixed | `alarm`, `setitimer`, `getitimer`, `nanosleep`, `usleep`, `sleep` | All six were stubs (`sleep(3)` returned at once, no `SIGALRM` ever fired). They are real now (host interval timers, host `nanosleep`); `sleep`/`usleep` interrupted by a handler return the remaining time / `EINTR`. A guest that relied on the old instant sleep now waits the real time. |
| Fixed | `waitpid(WUNTRACED)` | A stop report was treated as a reap, so the child was forgotten and `kill(child, SIGCONT)` failed with `EPERM`. Only exits / fatal signals reap now. |
| Fixed (partial) | `posix_spawn` `SETEXEC`, `START_SUSPENDED` | No longer `EINVAL`; see `tests/golden/spawnflags`. `SETEXEC` keeps the caller alive as a waiting parent of the new image (pid differs). |
| Fixed | thread exit: `_tlv_atexit`, `pthread_key_create` destructors, `pthread_exit` | Thread-local destructors were never run (`_tlv_atexit` was a soft stub) and key destructors were ignored. `pthread_exit` from a worker ended the whole process with status 0; it now ends only that thread and passes its value to `pthread_join`. Order matches Darwin: thread-locals (newest first), then key destructors; the main thread runs its thread-locals at `exit`. Guests whose destructors flush or free state now run them. |
| Fixed | `warn`/`err` family, `strerror`, `tmpfile` & co. | Every `warn`/`err` message started with the literal `ar:` and was cut at 1 KiB; `err*` skipped `atexit` handlers; `strerror` knew ~60 of 107 messages; `tmpfile`, `tmpnam`, `tempnam`, `mktemp`, `warnc`, `errc`, `verrc`, `vwarnc` did not exist (calling them was a missing-symbol crash). `mkdir` ignored its mode and reported every failure as `EPERM`. All recorded in `tests/golden/errmsg`. Not fixed: stdio buffering modes (`setvbuf` full buffering is not honoured, so output order around `err` differs). |
