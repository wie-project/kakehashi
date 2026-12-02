# Silent-failure findings (first registry pass)

Found by classifying exported symbols whose body is a constant, empty or an
identity (`compat/symbols.tsv`, status `soft-stub`). Each of these makes a guest
carry on as if the call worked. Ordered by risk of **wrong results without any
message**. Rows marked fixed list what changed; the rest is untouched.

| Risk | Symbol(s) | What happens today |
| --- | --- | --- |
| ~~High~~ fixed (partial) | `posix_spawn_file_actions_*`, `posix_spawnattr_*` | Now recorded and applied by the host (stdio targets 0-2, subset of flags; others fail with `EINVAL`). Oracle: `tests/golden/spawn`. |
| ~~High~~ fixed (partial) | `kill`, `raise`, `abort`, `signal`, `sigaction`, `sigprocmask` | Signals are now real: Darwin numbers are translated, `SIG_IGN`/`SIG_DFL` and the thread mask are mirrored on the host, `kill`/`raise`/`abort` are delivered by the kernel (blocked → pending, default action, death by signal seen by the parent), targets limited to self and own children. Oracle: `tests/golden/signals`. Guest signal *handlers* now run (`cpu/guest_signals.rs`): directly when guest code is interrupted, otherwise at the next hypercall return. **Still missing:** `SA_ONSTACK`/`sigaltstack`, a real `ucontext` (zeroed placeholder), handlers for fault signals (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`), `sigprocmask` does not show the handler mask from inside a handler, `SA_RESTART` delays delivery until the interrupted syscall returns, default `SIGPIPE` still ignored by the host runtime. |
| High | default `SIGPIPE` | Rust's runtime ignores `SIGPIPE`, so a guest that never touched it gets `EPIPE` instead of dying (Darwin kills it). Known diff in `tests/golden/signals/known-diffs.txt`. Fixing it means restoring the default at guest start and auditing host-side writes. |
| ~~High~~ fixed | `/bin/sleep 1` | Cause: `sscanf` had no `%lf`, ignored field width, truncated `%ld` to 32 bits and never returned EOF (-1). Rewritten; oracle: `tests/golden/sscanf` (16/16). The `ar:` prefix in the message is a separate, still open progname issue. |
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
