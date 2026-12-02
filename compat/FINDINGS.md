# Silent-failure findings (first registry pass)

Found by classifying exported symbols whose body is a constant, empty or an
identity (`compat/symbols.tsv`, status `soft-stub`). Each of these makes a guest
carry on as if the call worked. Ordered by risk of **wrong results without any
message**. Rows marked fixed list what changed; the rest is untouched.

| Risk | Symbol(s) | What happens today |
| --- | --- | --- |
| ~~High~~ fixed (partial) | `posix_spawn_file_actions_*`, `posix_spawnattr_*` | Now recorded and applied by the host (stdio targets 0-2, subset of flags; others fail with `EINVAL`). Oracle: `tests/golden/spawn`. |
| High | `wait4` status / `kill` / `sigaction` signal numbers | `wait4` status is translated since the spawn work. `kill` and signal sets elsewhere still need the Darwin↔host numbering from `syscall/signum.rs`; unverified. |
| High | `atexit`, `__tlv_atexit` | Handlers and TLS destructors never run. Anything relying on exit-time cleanup or flushing is lost. |
| High | `chmod`, `utime`, `utimes`, `utimensat`, `futimes`, `lutimes`, `setxattr`, `fsetxattr` | Report success, change nothing (modes, mtimes, xattrs). Affects `git`, `curl -R`, archive extraction. |
| High | `objc_msgSend`, `objc_msgSendSuper2`, `objc_getClass`, `objc_opt_*`, `OBJC_CLASS_$_NS*` | Every message returns nil; any Objective-C code silently does nothing. |
| Medium | `flockfile`, `ftrylockfile`, `funlockfile`, `os_lock_lock/unlock` | No locking; races under multiple guest threads. |
| Medium | `setitimer`, `alarm`, `setrlimit`, `setpriority`, `mlock`, `posix_madvise` | Succeed without effect (no timers, limits or pinning). |
| Medium | `locale::has_facet` (always true), `thread::hardware_concurrency` (fixed 1), `uselocale` (null) | Plausible but wrong values. |
| Low | `dlclose`, `dladdr`, `backtrace*`, `kdebug_*`, `os_signpost_*`, `xpc_*`, `xar_*`, `FSEventStream*`, `_dyld_*image*` | Diagnostics / optional services; absence is mostly invisible. |

Classifier limits: it only sees bodies that are literally constant/empty/identity,
plus a doc-comment keyword pass. About 130 further functions mention "soft" or
"stub" in comments but have real logic and stay `unreviewed` until read.
