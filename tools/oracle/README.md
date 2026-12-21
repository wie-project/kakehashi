# macOS oracle

Small C programs that record **how real macOS behaves**, so the Linux
implementation can be checked against facts instead of guesses. Results are
committed under `tests/golden/<scenario>/darwin.json`.

```bash
./tools/oracle/run.sh          # all scenarios (macOS only)
./tools/oracle/run.sh errno    # one scenario
git diff tests/golden/         # review what changed
```

Rules: scenarios observe behaviour only (return values, errno, struct fields);
no Apple code is read or copied. Regenerate goldens deliberately and note the
macOS version (the script prints it). See [`docs/legal-method.md`](../../docs/legal-method.md).

| Scenario | Golden | Checked by |
| --- | --- | --- |
| `errno` | Darwin errno constants + 15 failing-call scenarios | `kh_runtime::errno` unit test (constants). Scenario replay on Linux: not yet |
| `printf` | every conversion, flags, width/precision, float rounding, inf/nan, truncation (in-process `snprintf`) | `replay-docker.sh printf` (122 scenarios) |
| `wide` | `setlocale` names/categories/env, charsets (UTF-8, ASCII, Latin-1, C), `mbrtowc`/`wcrtomb`/..., wide `printf`/`scanf` with Cyrillic, CJK, emoji, positional args, locale numbers (18 locales) | `replay-docker.sh wide` (138 scenarios) |
| `localedata` | `localeconv` monetary fields, `nl_langinfo` (time/messages/monetary/numeric items, `CODESET`) per category, 32 locales incl. ISO8859-x/KOI8-R/CP1251, single-byte charsets map bytes to `wchar_t` 1:1, | `replay-docker.sh localedata` (130 scenarios) |
| `mbcs` | multi-byte charsets (EUC-JP/KR/CN, GB2312, CP949, Big5, Shift-JIS, GBK, GB18030): whole 1- and 2-byte space and 3-/4-byte samples as hashes, `wcrtomb` sweep, split decoding, `mblen`/`btowc`, printf/scanf | `replay-docker.sh mbcs` (136 scenarios) |
| `ctype` | `isw*`/`isalpha`-family, `towlower`/`towupper`/`towctrans`, `wcwidth`, `nextwctype` in 31 locales (C, ASCII, UTF-8, ISO8859-x, KOI8, CP125x, EUC, Big5, SJIS, GBK, GB18030, ...), as hashes over wchar_t 0..0x40000, the EUC-JP block and a sparse sweep | `replay-docker.sh ctype` (124 scenarios) |
| `stdioalias` | `getc`/`putc` function forms, `fileno`, `fseeko`/`ftello` past 2 GiB and error codes, `getdelim`, `fopen`/`fdopen`/`freopen` mode strings (`x`, `b`, `+`), `getwchar`/`putwchar` through the locale charset, `__srget`/`__swbuf` | `replay-docker.sh stdioalias` (60 scenarios) |
| `sigmisc` | `abort` (handler/blocked/ignored), `raise`/`kill` values, `alarm`/`getitimer`/`usleep`/`pause`, `signal`/`bsd_signal`, `sigaction` readback and handler masks, `sigprocmask`/`pthread_sigmask`, `sigpending`/`sigsuspend`/`sigwait`, `killpg`/`siginterrupt`/`strsignal`, `pthread_kill` to other threads | `replay-docker.sh sigmisc` (18 scenarios) |
| `tmpkey` | `tmpnam` (counter name, static buffer), `tempnam` (directory fallbacks, `$TMPDIR` ignored, prefix rules), `pthread_key_create`/`delete`/`getspecific`/`setspecific` (numbering from 258, 510-key limit, reuse, invalid keys, destructor rounds) | `replay-docker.sh tmpkey` (10 scenarios) |
| `strmem` | string/memory primitives: compare family (sign), `strcpy`/`strncpy`/`stpncpy`/`strncat`, `strlcpy`/`strlcat` return values and truncation, `strnlen`/`strdup`/`strndup`, search (`strchr` with wrapped ints, `strstr`, `strcasestr`, `strnstr`, `memchr`, `memmem`), `strtok`/`strsep`/`strtok_r`, `mem*`/`bcopy`/`memset_s`/`memset_pattern*`, `ffs`/`fls`, `atoi`/`atol`/`atoll` | `replay-docker.sh strmem` (9 scenarios) |
| `strnum` | `strtol`/`strtoll`/`strtoul`/`strtoull`/`strtoimax`/`strtoumax`/`strtoq`/`strtouq`: bases, prefixes, signs, white space, overflow value and errno, end pointers, invalid bases | `replay-docker.sh strnum` (7 scenarios) |
| `fsstat` | `stat`/`lstat`/`fstat`/`fstatat` (fields, times, links, special files, errno per failure), `access`/`faccessat`, `chmod` effects, `statfs`/`fstatfs`/`getfsstat`/`statvfs`/`fstatvfs` (layout and relations), `mkfifo` | `replay-docker.sh fsstat` (9 scenarios) |
| `fsops` | `mkdir`/`rmdir`/`unlink`/`remove`/`rename`/`link`/`symlink`/`readlink` (errno per failure, trailing slashes), `truncate`/`ftruncate`, `chdir`/`fchdir`/`getcwd`, `umask`, `chmod` family, `chown` family (own ids), `utimes`/`futimes`/`futimens`/`utimensat`/`lutimes`, `fsync` | `replay-docker.sh fsops` (9 scenarios) |
| `fsat` | `open`/`openat` (flags, errno, special files), `unlinkat`/`linkat`/`renameat`/`symlinkat`/`readlinkat`/`mkdirat`, `utime`, `realpath` | `replay-docker.sh fsat` (5 scenarios) |
| `fdio` | `close`/`dup`/`dup2`/`pipe`/`read`/`write`/`readv`/`writev`/`pread`/`pwrite`/`lseek`/`fcntl` (flags, `F_DUPFD`, `F_GETPATH`, record locks)/`flock`/`isatty`, directory streams (`opendir`, `readdir`, `rewinddir`, `telldir`/`seekdir`, `fdopendir`, `scandir`) | `replay-docker.sh fdio` (9 scenarios) |
| `memenv` | heap (`malloc` family, `posix_memalign`, `valloc`, `malloc_size`), environment (`getenv`, `setenv`, `putenv`, `unsetenv`, `environ`), `rand`/`random`/`*rand48` sequences, `arc4random`, `getentropy`, `getopt`/`getopt_long`, clocks and sleeping | `replay-docker.sh memenv` (5 scenarios) |
| `procid` | process and user identity (`getpid`, `getuid`, groups, `setpgid`, `setsid`, `getsid`), `getrlimit`/`setrlimit` (incl. descriptor limit effects), `getrusage`, `times`, `sysconf` names 0..125, `pathconf`/`fpathconf`, `confstr`, `uname`, `gethostname`, passwd and group lookups (`getpw*`, `getgr*`, `_r`, `getpwent`), `ttyname`, `sysctl`/`sysctlbyname`/`sysctlnametomib`, `getprogname` | `replay-docker.sh procid` (13 scenarios) |
| `tty` | pty creation (`openpty`, `forkpty`, `posix_openpt`/`grantpt`/`unlockpt`/`ptsname`), termios defaults, `cfmakeraw`, speeds and error cases, `tcsetattr`/`tcflush`/`tcflow`/`tcsendbreak`, window size, line discipline on a pty (echo, `ICRNL`/`ONLCR`, erase/kill/`^D`, `VMIN`/`VTIME`, `FIONREAD`), `ioctl` on ordinary descriptors, controlling terminal and foreground group (`TIOCSCTTY`, `tcgetpgrp`/`tcsetpgrp`/`tcgetsid`, `^C`/`^\` delivery, `SIGWINCH`, background read), `poll`/`select` (incl. `EINTR`, `select$DARWIN_EXTSN`), `wait`/`wait3`/`wait4`/`waitpid` (stop/continue statuses, rusage), `fork`/`vfork`/`pthread_atfork`, `setjmp`/`longjmp` mask handling |
| `datetime` | `gmtime`/`localtime`/`mktime`/`timegm`, `TZ` (zone names, POSIX rules, bad values), `asctime`/`ctime`, `strftime`/`wcsftime` in several locales, `strptime`, the clocks |
| `lsfmt` | `strmode`, `humanize_number`, `strtonum`, `fflagstostr`, `user_from_uid`/`group_from_gid` |
| `match` | `fnmatch` with its flags, `regcomp`/`regexec`/`regerror` (BRE, ERE, back-references, `REG_*` flags, subexpression positions, errors, UTF-8), character classes per locale |
| `paths` | `basename`/`dirname` (and `_r`), `mkpath_np`, `setmode`/`getmode`, `getbsize`, `qsort`/`qsort_r`/`qsort_b`/`bsearch` |
| `fts` | `fts_open`/`fts_read`/`fts_children`/`fts_set`/`fts_close`: order, `fts_info`, paths and working directory, logical/physical/`FOLLOW`/`SKIP`/`AGAIN`, directories without permission (replayed as the user in `tests/golden/fts/replay-user`) |
| `shellio` | `system`, `popen`/`pclose`, `fgetln`, `getchar`, `wcsdup`, `creat`, `rpmatch`, `strtofflags`, `devname`, `sys_signame`, `lchflags`, `undelete` |
| `setid` | `setuid`, `setgid`, `seteuid`, `setegid`, `setreuid`, `setregid` as an ordinary user |
| `glob` | `glob`/`globfree` with their flags, the error callback |
| `copyfile` | `copyfile`/`fcopyfile` (flags, links, trees, callbacks, state) and `removefile` |
| `pthreads` | thread life cycle (join/detach errors, many detached threads), identity, attributes, names, cancel settings, scheduling queries, `pthread_once` |
| `locks` | mutex types, static initializers and misuse, condition variables, rwlocks, contention, `os_unfair_lock`, Mach and dispatch semaphores, `dispatch_once` |
| `dispatch` | the Blocks runtime, serial, concurrent, global and main queues, barriers, targets, suspension, groups, `dispatch_apply`, misuse traps |
| `dsource` | `dispatch_after` and sources: timer, data add/or, read, write, signal, on a queue and under `dispatch_main` |
| `digest` | `CCDigest` (MD5, SHA-1, SHA-256, errors) and the `ccdigest` calls and context size Apple `ld` relies on |
| `cxxstring` (C++) | `std::string` members: size, capacity, whether `data()` moved, self-referencing arguments |
| `cxxbase` (C++) | `std::string` at/substring/insert/replace, `to_string`, `stoi`, `error_code` messages and categories, `operator new` and `new_handler`, `shared_ptr` counts, `dynamic_cast` and `typeid`, the exception classes (`what()`, copies, sizes), `system_error`, typeinfo names of fundamental types (no throwing) |
| `cxxsync` (C++) | `mutex`, `recursive_mutex`, `condition_variable` (wait, timed wait), `thread`, `call_once`, the clocks, `random_device` |
| `cxxmisc` (C++) | `shared_ptr`/`weak_ptr` counts and `get_deleter`, `error_category` virtuals, prime bucket counts of unordered containers, `std::sort` for every arithmetic type, function-local statics (also retried and threaded), pure virtual call and `__libcpp_verbose_abort` messages |
| `cxxdemangle` (C++) | `__cxa_demangle` on functions, templates, operators, special and local names, lambdas, types and `typeid` names, the status codes and the buffer protocol |
| `cxxfs` (C++) | `std::filesystem`: path decomposition, editing, `lexically_*` and component iteration; status, size, links, `canonical`/`weakly_canonical`, create/remove/rename/copy, directory iterators, times, permissions and the error codes and `what()` text of `filesystem_error` |
| `cxxio` (C++) | iostreams: integer and float formatting with flags, width and fill, string streams, `>>` parsing and state bits, `get`/`getline`/`ignore`/`peek`/`seekg`, file streams, `cout` through a redirected fd. Fails under `kh` until iostream and locale are rebuilt |
| `cxxexc` (C++) | what a program sees when it throws: library errors (`out_of_range`, `stoi` family, `bad_alloc`, `length_error`, `system_error`), catch matching by type (class, base, virtual base, pointers, `void*`), rethrow, nested catch, destructors on unwind, values in callee-saved registers, a throw through `qsort`, `exception_ptr`, and `terminate` behaviour |
| `collname` (C++) | `std::__get_collation_name`: POSIX charset names and single letters, as the string it returns |
| `sockets` | sockets on loopback (TCP, UDP, unix, descriptor passing), option values, error codes, `poll` on closed peers, `inet_*` text conversion, `getaddrinfo`/`getnameinfo`, services, `lo0` interface data | `replay-docker.sh sockets` (12 scenarios) |
| `wstr` | wide strings and memory, multibyte conversion with state, wide stdio with orientation, signal sets, `log2`/`log10`/`modf`, uuid text, `perror` | `replay-docker.sh wstr` (9 scenarios) |
| `libm` | `math.h` over special and ordinary arguments (`double`, `float`, `long double`), integer conversions, remainders and scaling, 6000-argument hashes per function; compared to 12 digits (5 for `float`) | `replay-docker.sh libm` (10 scenarios) |
| `procprio` | `nice`, `getpriority`/`setpriority` (clamping, errors for another user), `mktemp`, `getgrouplist`/`getgrouplist_2` | `replay-docker.sh procprio` (4 scenarios, as `nobody`) |
| `xattr` | `getxattr`/`setxattr`/`listxattr`/`removexattr` and `f*` forms: flags, sizes, names, errors, order | `replay-docker.sh xattr` (`big`, `link` are known diffs) |
| `flock` | `flockfile`/`ftrylockfile`/`funlockfile`: recursion, exclusion between threads | `replay-docker.sh flock` |
| `fmtcheck` | `fmtcheck(3)`: integer/float/char/string/pointer/`%n` compatibility, length modifiers, `*` width/precision, fewer/more conversions, invalid directives | `replay-docker.sh fmtcheck` (7 scenarios) |
| `chk_progname` | fortified `___stpncpy_chk`, `___strlcat_chk`, `___strncat_chk` (normal, truncation, NUL-padding, exact-fit, unlimited `dstlen`, `SIGTRAP` overflow) and `_NSGetProgname` | `replay-docker.sh chk_progname` (13 scenarios) |
| `memstream` | `open_memstream`, `fmemopen` (all modes, limits, errors), `funopen` | `replay-docker.sh memstream` |
| `fscanf` | `fscanf`/`vfscanf`/`scanf` on files and a pipe: what is consumed and what is pushed back | `replay-docker.sh fscanf` |
| `misc2` | `curl_strequal`, `lcong48`/`seed48`, `newlocale`/`nl_langinfo_l`, `fcntl` commands beyond the basic ones | `replay-docker.sh misc2` (the probe links `-lcurl`: see `misc2.ldflags`) |
| `strtod` | `strtod`/`strtof`/`strtold`/`atof`: rounding ties, subnormals, ERANGE, hex, inf/nan payloads, 800+ digit inputs | `replay-docker.sh strtod` (98 scenarios) |
| `sscanf` | conversions, widths, lengths, EOF return value (in-process) | `replay-docker.sh sscanf` (26 scenarios) |
| `atexit` | `atexit`, `__cxa_atexit`, `__cxa_finalize`, destructor attribute, order, `exit`/`_exit`/`abort`, handlers registering handlers, `exit` inside a handler, exit status of the child | `replay-docker.sh atexit` (12 scenarios) |
| `signals` | `kill`/`raise`/`abort`/`signal`/SIGPIPE seen through the exit status of children | `replay-docker.sh signals` (24 scenarios, incl. handler delivery) |
| `sigfault` | `SIGSEGV`/`SIGBUS`/`SIGILL` handlers (signal and `si_code` as Darwin reports them, `si_addr`, `ucontext` registers and write-back, `siglongjmp` out), `sigaltstack` (limits, errors, `SS_ONSTACK`), `SA_ONSTACK`, stack-overflow recovery, handler masks, `si_code` of `kill`/`raise` | `replay-docker.sh sigfault` (28 scenarios) |
| `sigrestart` | `SIGALRM` (setitimer) interrupting `read`, `waitpid`, `poll`, `select`, `nanosleep`, `sleep`, with and without `SA_RESTART`; handler runs before the call returns | `replay-docker.sh sigrestart` (10 scenarios) |
| `stdiobuf` | buffer sizes per file type (threshold probes on files and pipes), custom/`setbuffer` buffers, line/unbuffered modes, `fflush`/`fclose`/`freopen`/`fseek` flush points, `exit` vs `_exit`, stdout/stderr ordering, read-ahead (`ftell` vs descriptor offset), sticky EOF, `ungetc` depth, error flags and `errno` for wrong-direction use | `replay-docker.sh stdiobuf` (40 scenarios) |
| `errmsg` | full `strerror` table (-1..110), `strerror_r`, `warn`/`err` family (program name, errno text, exit status, atexit, long messages), `tmpfile`, `tmpnam`, `tempnam`, `mktemp`, `mkstemp`, `mkdtemp` | `replay-docker.sh errmsg` (22 scenarios) |
| `tlv` | `_tlv_atexit` (C++ `thread_local` / Rust `thread_local!`) and pthread key destructors at thread return, `pthread_exit`, `exit`; order, nesting, main thread, `_exit` | `replay-docker.sh tlv` (14 scenarios) |
| `spawnflags` | `POSIX_SPAWN_SETEXEC` (replaces the process, failure returns, exit status, file actions), `POSIX_SPAWN_START_SUSPENDED` (stopped until `SIGCONT`) | `replay-docker.sh spawnflags` (7 scenarios, 1 known diff: pid of a SETEXEC image) |
| `spawn` | `posix_spawn` file actions on any fd, inheritance/CLOEXEC, CLOEXEC_DEFAULT, process group, signal mask/default, failure return | Host plumbing: `host::spawn_plan_tests`, `spawn_args::tests`. Guest end-to-end replay: see below |

## Replaying a scenario under `kh` (end to end)

Scenario programs are ordinary Mach-O executables, so the same binary runs in the
Linux guest and its JSON is diffed against the golden file. Needs Docker
(OrbStack/Colima) and this Mac's `/bin`, `/sbin`, `/usr/bin` (read only, copied
into a Docker volume, never into the repo):

```bash
./scripts/docker-smoke.sh                 # builds the kakehashi:smoke image
./tools/oracle/docker-bottle.sh           # once: bottle + macOS prefix in a volume
./tools/oracle/replay-docker.sh spawn     # build, run under kh, diff vs golden
```

Status: `spawn` 14/14 scenarios match; `signals` 23/24 (known diff: default `SIGPIPE`,
listed in `tests/golden/signals/known-diffs.txt`). Not wired into CI: it needs a
macOS prefix.
