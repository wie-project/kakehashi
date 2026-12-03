/* Oracle scenario: synchronous fault signals (SIGSEGV/SIGBUS/SIGILL) delivered
 * to guest handlers, the alternate signal stack, and the ucontext a handler
 * sees. Every scenario runs in a child (re-exec of this binary) so a crash
 * only costs that scenario; the parent records output and how it ended.
 */
#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <pthread.h>
#include <unistd.h>

extern char **environ;
static int first = 1;
static char self_path[1024];

static void run_self(const char *name, const char *mode) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  char *argv[] = {self_path, (char *)mode, NULL};
  pid_t pid; int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
  close(p[1]);
  char buf[1024] = {0}; size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0; waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", name, rc);
  for (char *c = buf; *c; c++) { if (*c == '\n') printf("\\n"); else putchar(*c); }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}

/* Handlers report with write(2). */
static void say(const char *fmt, ...) {
  char b[256]; va_list ap; va_start(ap, fmt);
  int n = vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  if (n > 0) write(1, b, (size_t)n);
}

static sigjmp_buf jb;
static volatile int hits;
static char *alt_base; static size_t alt_size;
static char *fault_base; /* when set, si_addr is printed relative to it */

static int on_alt(void) {
  char here; return alt_base && &here >= alt_base && &here < alt_base + alt_size;
}

static void h_report(int sig, siginfo_t *si, void *u) {
  (void)u; hits++;
  say("sig=%d signo=%d code=%d addr=%lx\n", sig, si->si_signo, si->si_code,
      (unsigned long)((char *)si->si_addr - fault_base));
  siglongjmp(jb, 1);
}

static void h_report_alt(int sig, siginfo_t *si, void *u) {
  (void)u; hits++;
  stack_t cur; sigaltstack(NULL, &cur);
  say("sig=%d code=%d on_alt=%d ss_flags=%d\n", sig, si->si_code, on_alt(), cur.ss_flags);
  siglongjmp(jb, 1);
}

static void install(int sig, void (*h)(int, siginfo_t *, void *), int flags, sigset_t *mask) {
  struct sigaction sa; memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = h; sa.sa_flags = SA_SIGINFO | flags;
  if (mask) sa.sa_mask = *mask; else sigemptyset(&sa.sa_mask);
  sigaction(sig, &sa, NULL);
}

static void set_alt(size_t sz) {
  alt_size = sz; alt_base = malloc(sz);
  stack_t ss = {.ss_sp = alt_base, .ss_size = sz, .ss_flags = 0};
  if (sigaltstack(&ss, NULL) != 0) say("sigaltstack failed errno=%d\n", errno);
}

/* --- handlers that edit the interrupted context --- */
static volatile unsigned long seen_x9, seen_far;
static volatile int seen_pc_ok;
static void h_skip(int sig, siginfo_t *si, void *u) {
  (void)sig; (void)si;
  ucontext_t *uc = u;
  seen_x9 = uc->uc_mcontext->__ss.__x[9];
  seen_far = uc->uc_mcontext->__es.__far;
  seen_pc_ok = uc->uc_mcontext->__ss.__pc != 0;
  uc->uc_mcontext->__ss.__x[12] = 0x77;
  uc->uc_mcontext->__ss.__pc += 4;
  hits++;
}
static void h_skip_ill(int sig, siginfo_t *si, void *u) {
  ucontext_t *uc = u; hits++;
  say("sig=%d code=%d pc_is_addr=%d\n", sig, si->si_code,
      (unsigned long)si->si_addr == uc->uc_mcontext->__ss.__pc);
  uc->uc_mcontext->__ss.__pc += 4;
}

static volatile int sink;
static int recurse(int n) {
  volatile char buf[4096]; buf[0] = (char)n;
  return recurse(n + 1) + buf[0];
}

static void h_usr1_mask(int sig, siginfo_t *si, void *u) {
  (void)sig; (void)si; (void)u;
  sigset_t cur; sigprocmask(SIG_BLOCK, NULL, &cur);
  say("in_handler usr1=%d usr2=%d int=%d\n", sigismember(&cur, SIGUSR1),
      sigismember(&cur, SIGUSR2), sigismember(&cur, SIGINT));
}
static void h_change_alt(int sig, siginfo_t *si, void *u) {
  (void)sig; (void)si; (void)u;
  static char other[40000];
  stack_t ns = {.ss_sp = other, .ss_size = sizeof other, .ss_flags = 0};
  errno = 0; int rc = sigaltstack(&ns, NULL); int e = errno;
  stack_t d = {.ss_sp = NULL, .ss_size = 0, .ss_flags = SS_DISABLE};
  errno = 0; int rc2 = sigaltstack(&d, NULL); int e2 = errno;
  say("change=%d/%d disable=%d/%d\n", rc, e, rc2, e2);
}
static void h_code(int sig, siginfo_t *si, void *u) {
  (void)u;
  say("sig=%d code=%d pid_ok=%d\n", sig, si->si_code, si->si_pid == getpid());
}
static void h_pc(int sig, siginfo_t *si, void *u) {
  (void)sig; (void)si;
  ucontext_t *uc = u;
  say("pc_nonzero=%d sp_nonzero=%d mcontext_ok=%d\n", uc->uc_mcontext->__ss.__pc != 0,
      uc->uc_mcontext->__ss.__sp != 0, uc->uc_mcontext != NULL);
}

static int child_main(const char *mode) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!strcmp(mode, "segv_basic")) {
    install(SIGSEGV, h_report, 0, NULL);
    if (!sigsetjmp(jb, 1)) { *(volatile int *)0x10 = 1; }
    say("recovered hits=%d\n", hits);
    return 0;
  }
  if (!strcmp(mode, "segv_read_high")) {
    install(SIGSEGV, h_report, 0, NULL);
    if (!sigsetjmp(jb, 1)) { sink = *(volatile int *)0x1234568; }
    say("recovered\n");
    return 0;
  }
  if (!strcmp(mode, "segv_three_times")) {
    install(SIGSEGV, h_report, 0, NULL);
    for (int i = 0; i < 3; i++) {
      if (!sigsetjmp(jb, 1)) { *(volatile int *)(long)(0x100 * (i + 1)) = 1; }
    }
    say("recovered hits=%d\n", hits);
    return 0;
  }
  if (!strcmp(mode, "segv_accerr")) {
    install(SIGSEGV, h_report, 0, NULL); install(SIGBUS, h_report, 0, NULL);
    char *p = mmap(NULL, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    fault_base = p;
    if (!sigsetjmp(jb, 1)) { p[5] = 1; }
    say("recovered base_ok=%d\n", p != MAP_FAILED);
    return 0;
  }
  if (!strcmp(mode, "segv_write_readonly")) {
    install(SIGSEGV, h_report, 0, NULL); install(SIGBUS, h_report, 0, NULL);
    char *p = mmap(NULL, 16384, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
    fault_base = p;
    if (!sigsetjmp(jb, 1)) { p[9] = 1; }
    say("recovered\n");
    return 0;
  }
  if (!strcmp(mode, "segv_skip_insn")) {
    install(SIGSEGV, h_skip, 0, NULL);
    long out = 0, x12 = 0;
    __asm__ volatile("mov x9, #0x1234\n mov x10, #0\n ldr w11, [x10]\n mov %0, #42\n mov %1, x12"
                     : "=r"(out), "=r"(x12) :: "x9", "x10", "x11", "x12", "memory");
    say("out=%ld x12=%lx hits=%d x9=%lx far=%lx pc_ok=%d\n", out, (unsigned long)x12, hits,
        seen_x9, seen_far, seen_pc_ok);
    return 0;
  }
  if (!strcmp(mode, "sigill_skip")) {
    install(SIGILL, h_skip_ill, 0, NULL);
    long out = 0;
    __asm__ volatile(".inst 0x00000000\n mov %0, #9" : "=r"(out) :: "memory");
    say("out=%ld\n", out);
    return 0;
  }
  if (!strcmp(mode, "sigbus_truncated")) {
    install(SIGBUS, h_report, 0, NULL);
    char path[] = "/tmp/khsigfaultXXXXXX";
    int fd = mkstemp(path); unlink(path);
    ftruncate(fd, 16384);
    char *p = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ftruncate(fd, 0);
    fault_base = p;
    if (!sigsetjmp(jb, 1)) { p[3] = 1; }
    say("recovered\n");
    return 0;
  }
  if (!strcmp(mode, "segv_raise")) {
    install(SIGSEGV, h_report, 0, NULL);
    if (!sigsetjmp(jb, 1)) { raise(SIGSEGV); }
    say("recovered\n");
    return 0;
  }
  if (!strcmp(mode, "segv_kill_self")) {
    install(SIGSEGV, h_report, 0, NULL);
    if (!sigsetjmp(jb, 1)) { kill(getpid(), SIGSEGV); }
    say("recovered\n");
    return 0;
  }
  if (!strcmp(mode, "segv_default_kills")) {
    *(volatile int *)0 = 1;
    say("survived\n");
    return 0;
  }
  if (!strcmp(mode, "segv_after_reset_to_default")) {
    install(SIGSEGV, h_report, 0, NULL);
    if (!sigsetjmp(jb, 1)) { *(volatile int *)0x10 = 1; }
    signal(SIGSEGV, SIG_DFL);
    *(volatile int *)0x10 = 1;
    say("survived\n");
    return 0;
  }
  if (!strcmp(mode, "segv_resethand")) {
    install(SIGSEGV, h_report, SA_RESETHAND, NULL);
    if (!sigsetjmp(jb, 1)) { *(volatile int *)0x10 = 1; }
    struct sigaction cur; sigaction(SIGSEGV, NULL, &cur);
    say("reset_to_dfl=%d\n", cur.sa_handler == SIG_DFL);
    *(volatile int *)0x10 = 1;
    say("survived\n");
    return 0;
  }
  if (!strcmp(mode, "altstack_default")) {
    stack_t cur; memset(&cur, 0x55, sizeof cur);
    int rc = sigaltstack(NULL, &cur);
    say("rc=%d flags=%d sp_null=%d size=%zu\n", rc, cur.ss_flags, cur.ss_sp == NULL, cur.ss_size);
    return 0;
  }
  if (!strcmp(mode, "altstack_constants")) {
    say("MINSIGSTKSZ=%d SIGSTKSZ=%d SS_ONSTACK=%d SS_DISABLE=%d SA_ONSTACK=%d\n", MINSIGSTKSZ,
        SIGSTKSZ, SS_ONSTACK, SS_DISABLE, SA_ONSTACK);
    return 0;
  }
  if (!strcmp(mode, "altstack_set_query")) {
    set_alt(65536);
    stack_t cur; memset(&cur, 0, sizeof cur);
    int rc = sigaltstack(NULL, &cur);
    say("rc=%d flags=%d sp_ok=%d size=%zu\n", rc, cur.ss_flags, cur.ss_sp == alt_base, cur.ss_size);
    return 0;
  }
  if (!strcmp(mode, "altstack_old_returned")) {
    set_alt(65536);
    char *other = malloc(40000);
    stack_t ns = {.ss_sp = other, .ss_size = 40000, .ss_flags = 0}, old;
    memset(&old, 0, sizeof old);
    int rc = sigaltstack(&ns, &old);
    say("rc=%d old_sp_ok=%d old_size=%zu old_flags=%d\n", rc, old.ss_sp == alt_base, old.ss_size,
        old.ss_flags);
    return 0;
  }
  if (!strcmp(mode, "altstack_errors")) {
    char *b = malloc(100000);
    stack_t s;
    s = (stack_t){.ss_sp = b, .ss_size = 1000, .ss_flags = 0};
    errno = 0; int r1 = sigaltstack(&s, NULL); int e1 = errno;
    s = (stack_t){.ss_sp = b, .ss_size = MINSIGSTKSZ - 1, .ss_flags = 0};
    errno = 0; int r2 = sigaltstack(&s, NULL); int e2 = errno;
    s = (stack_t){.ss_sp = b, .ss_size = MINSIGSTKSZ, .ss_flags = 0};
    errno = 0; int r3 = sigaltstack(&s, NULL); int e3 = errno;
    s = (stack_t){.ss_sp = b, .ss_size = 65536, .ss_flags = 0x100};
    errno = 0; int r4 = sigaltstack(&s, NULL); int e4 = errno;
    s = (stack_t){.ss_sp = b, .ss_size = 65536, .ss_flags = SS_ONSTACK};
    errno = 0; int r5 = sigaltstack(&s, NULL); int e5 = errno;
    s = (stack_t){.ss_sp = b, .ss_size = 65536, .ss_flags = SS_DISABLE};
    errno = 0; int r6 = sigaltstack(&s, NULL); int e6 = errno;
    s = (stack_t){.ss_sp = NULL, .ss_size = 0, .ss_flags = SS_DISABLE};
    errno = 0; int r7 = sigaltstack(&s, NULL); int e7 = errno;
    say("small=%d/%d min-1=%d/%d min=%d/%d badflag=%d/%d onstack_flag=%d/%d disable_big=%d/%d disable_zero=%d/%d\n", r1,
        e1, r2, e2, r3, e3, r4, e4, r5, e5, r6, e6, r7, e7);
    return 0;
  }
  if (!strcmp(mode, "altstack_disable")) {
    set_alt(65536);
    stack_t d = {.ss_sp = alt_base, .ss_size = 65536, .ss_flags = SS_DISABLE};
    int rc = sigaltstack(&d, NULL);
    stack_t cur; memset(&cur, 0x55, sizeof cur); sigaltstack(NULL, &cur);
    say("rc=%d flags_after=%d sp_null=%d size=%zu\n", rc, cur.ss_flags, cur.ss_sp == NULL, cur.ss_size);
    return 0;
  }
  if (!strcmp(mode, "altstack_handler_uses_it")) {
    set_alt(65536);
    install(SIGUSR1, h_report_alt, SA_ONSTACK, NULL);
    if (!sigsetjmp(jb, 1)) { raise(SIGUSR1); }
    stack_t cur; sigaltstack(NULL, &cur);
    say("after flags=%d\n", cur.ss_flags);
    return 0;
  }
  if (!strcmp(mode, "altstack_ignored_without_flag")) {
    set_alt(65536);
    install(SIGUSR1, h_report_alt, 0, NULL);
    if (!sigsetjmp(jb, 1)) { raise(SIGUSR1); }
    say("done\n");
    return 0;
  }
  if (!strcmp(mode, "altstack_segv_handler")) {
    set_alt(65536);
    install(SIGSEGV, h_report_alt, SA_ONSTACK, NULL);
    if (!sigsetjmp(jb, 1)) { *(volatile int *)0x10 = 1; }
    say("recovered\n");
    return 0;
  }
  if (!strcmp(mode, "stack_overflow_recovery")) {
    set_alt(65536);
    install(SIGSEGV, h_report_alt, SA_ONSTACK, NULL);
    if (!sigsetjmp(jb, 1)) { sink = recurse(0); }
    say("recovered after overflow\n");
    return 0;
  }
  if (!strcmp(mode, "altstack_change_while_on_it")) {
    set_alt(65536);
    install(SIGUSR1, h_change_alt, SA_ONSTACK, NULL);
    raise(SIGUSR1);
    say("done\n");
    return 0;
  }
  if (!strcmp(mode, "mask_in_handler")) {
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIGUSR2);
    install(SIGUSR1, h_usr1_mask, 0, &m);
    raise(SIGUSR1);
    sigset_t cur; sigprocmask(SIG_BLOCK, NULL, &cur);
    say("after usr1=%d usr2=%d\n", sigismember(&cur, SIGUSR1), sigismember(&cur, SIGUSR2));
    return 0;
  }
  if (!strcmp(mode, "mask_in_handler_nodefer")) {
    install(SIGUSR1, h_usr1_mask, SA_NODEFER, NULL);
    raise(SIGUSR1);
    return 0;
  }
  if (!strcmp(mode, "code_kill_self")) {
    install(SIGUSR1, h_code, 0, NULL);
    kill(getpid(), SIGUSR1);
    return 0;
  }
  if (!strcmp(mode, "code_pthread_kill")) {
    install(SIGUSR1, h_code, 0, NULL);
    pthread_kill(pthread_self(), SIGUSR1);
    return 0;
  }
  if (!strcmp(mode, "ucontext_has_pc")) {
    install(SIGUSR1, h_pc, 0, NULL);
    raise(SIGUSR1);
    return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child_main(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {
    "segv_basic", "segv_read_high", "segv_three_times", "segv_accerr", "segv_write_readonly",
    "segv_skip_insn", "sigill_skip", "sigbus_truncated", "segv_raise", "segv_kill_self",
    "segv_default_kills", "segv_after_reset_to_default", "segv_resethand", "altstack_default",
    "altstack_constants", "altstack_set_query", "altstack_old_returned", "altstack_errors",
    "altstack_disable", "altstack_handler_uses_it", "altstack_ignored_without_flag",
    "altstack_segv_handler", "stack_overflow_recovery", "altstack_change_while_on_it", "mask_in_handler",
    "mask_in_handler_nodefer", "ucontext_has_pc", "code_kill_self", "code_pthread_kill", NULL};
  for (int i = 0; modes[i]; i++) run_self(modes[i], modes[i]);
  printf("\n  ]\n}\n");
  return 0;
}
