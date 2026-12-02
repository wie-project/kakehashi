/* Oracle scenario: signal delivery to the calling process and to children.
 *
 * Each child is `sh -c` running a builtin `kill` on itself; the parent records
 * how the child ended. Signal numbers are Darwin numbers.
 */
#include <errno.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <pthread.h>
#include <unistd.h>

extern char **environ;
static int first = 1;

static char self_path[1024];

static void run_prog(const char *name, const char *path, char **argv) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  pid_t pid; int rc = posix_spawn(&pid, path, &fa, NULL, argv, environ);
  close(p[1]);
  char buf[64] = {0}; size_t n = 0; ssize_t r;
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

static void run_sh(const char *name, const char *script) {
  char *argv[] = {"sh", "-c", (char *)script, NULL};
  run_prog(name, "/bin/sh", argv);
}

static void run_self(const char *name, const char *mode) {
  char *argv[] = {self_path, (char *)mode, NULL};
  run_prog(name, self_path, argv);
}


/* Handlers report with write(2): no stdio inside a signal handler. */
static volatile sig_atomic_t hits;
static volatile int last_sig, last_pid_ok, last_signo_field;
static void h_plain(int sig) { hits++; last_sig = sig; }
static void h_info(int sig, siginfo_t *si, void *uc) {
  (void)uc; hits++; last_sig = sig;
  last_signo_field = si ? si->si_signo : -1;
  last_pid_ok = si && si->si_pid == getpid();
}
static void *killer(void *arg) { (void)arg; kill(getpid(), SIGUSR1); return NULL; }

static int handler_mode(const char *mode) {
  if (!strcmp(mode, "h_raise")) {
    signal(SIGUSR2, h_plain);
    raise(SIGUSR2);
    printf("hits=%d sig=%d\n", (int)hits, last_sig);
    return 0;
  }
  if (!strcmp(mode, "h_kill_self_twice")) {
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_handler = h_plain; sigaction(SIGUSR1, &sa, NULL);
    kill(getpid(), SIGUSR1); kill(getpid(), SIGUSR1);
    printf("hits=%d\n", (int)hits);
    return 0;
  }
  if (!strcmp(mode, "h_siginfo")) {
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = h_info; sa.sa_flags = SA_SIGINFO; sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    printf("hits=%d sig=%d signo_field=%d pid_ok=%d\n", (int)hits, last_sig, last_signo_field, last_pid_ok);
    return 0;
  }
  if (!strcmp(mode, "h_blocked_then_unblocked")) {
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_handler = h_plain; sigaction(SIGUSR1, &sa, NULL);
    sigset_t set, old; sigemptyset(&set); sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, &old);
    raise(SIGUSR1);
    printf("while_blocked=%d\n", (int)hits);
    sigprocmask(SIG_SETMASK, &old, NULL);
    printf("after_unblock=%d\n", (int)hits);
    return 0;
  }
  if (!strcmp(mode, "h_resethand")) {
    struct sigaction sa, cur; memset(&sa, 0, sizeof sa);
    sa.sa_handler = h_plain; sa.sa_flags = SA_RESETHAND; sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    sigaction(SIGUSR1, NULL, &cur);
    printf("hits=%d reset_to_dfl=%d\n", (int)hits, cur.sa_handler == SIG_DFL);
    raise(SIGUSR1); /* default action now: terminates */
    printf("survived\n");
    return 0;
  }
  if (!strcmp(mode, "h_old_action_returned")) {
    struct sigaction sa, old; memset(&sa, 0, sizeof sa);
    sa.sa_handler = h_plain; sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);
    sigaction(SIGUSR1, NULL, &old);
    printf("handler_ok=%d restart=%d\n", old.sa_handler == h_plain, (old.sa_flags & SA_RESTART) != 0);
    return 0;
  }
  if (!strcmp(mode, "h_from_other_thread")) {
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_handler = h_plain; sigaction(SIGUSR1, &sa, NULL);
    pthread_t t; pthread_create(&t, NULL, killer, NULL);
    for (long i = 0; i < 400000000L && !hits; i++) { __asm__ volatile(""); }
    pthread_join(t, NULL);
    printf("hits=%d\n", (int)hits);
    return 0;
  }
  return -1;
}

/* Child modes: exercise libc signal()/abort()/SIGPIPE inside the guest. */
static int child_main(const char *mode) {
  setvbuf(stdout, NULL, _IONBF, 0); /* output must survive death by signal */
  { int r = handler_mode(mode); if (r >= 0) return r; }
  if (!strcmp(mode, "abort")) { abort(); }
  if (!strcmp(mode, "signal_ign")) {
    void (*old)(int) = signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    printf("old_is_dfl=%d survived\n", old == SIG_DFL);
    return 0;
  }
  if (!strcmp(mode, "signal_returns_previous")) {
    signal(SIGUSR2, SIG_IGN);
    void (*old)(int) = signal(SIGUSR2, SIG_DFL);
    printf("previous_is_ign=%d\n", old == SIG_IGN);
    return 0;
  }
  if (!strcmp(mode, "sigpipe_ignored")) {
    signal(SIGPIPE, SIG_IGN);
    int p[2]; pipe(p); close(p[0]);
    errno = 0; ssize_t n = write(p[1], "x", 1);
    printf("write=%zd errno=%d\n", n, errno);
    return 0;
  }
  if (!strcmp(mode, "sigpipe_default")) {
    int p[2]; pipe(p); close(p[0]);
    write(p[1], "x", 1);
    printf("survived\n");
    return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child_main(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  run_sh("self_kill_hup",  "kill -HUP $$; echo survived");
  run_sh("self_kill_int",  "kill -INT $$; echo survived");
  run_sh("self_kill_quit", "kill -QUIT $$; echo survived");
  run_sh("self_kill_abrt", "kill -ABRT $$; echo survived");
  run_sh("self_kill_alrm", "kill -ALRM $$; echo survived");
  run_sh("self_kill_term", "kill -TERM $$; echo survived");
  run_sh("self_kill_usr1", "kill -USR1 $$; echo survived");
  run_sh("self_kill_usr2", "kill -USR2 $$; echo survived");
  run_sh("self_kill_ignored_by_trap", "trap '' USR1; kill -USR1 $$; echo survived");
  run_sh("self_kill_zero", "kill -0 $$; echo alive");
  run_sh("self_kill_chld_default_ignored", "kill -CHLD $$; echo survived");
  run_self("libc_abort", "abort");
  run_self("libc_signal_ignore", "signal_ign");
  run_self("libc_signal_returns_previous", "signal_returns_previous");
  run_self("sigpipe_ignored_gives_epipe", "sigpipe_ignored");
  run_self("sigpipe_default_kills", "sigpipe_default");
  run_self("handler_raise", "h_raise");
  run_self("handler_kill_self_twice", "h_kill_self_twice");
  run_self("handler_siginfo", "h_siginfo");
  run_self("handler_blocked_then_unblocked", "h_blocked_then_unblocked");
  run_self("handler_resethand", "h_resethand");
  run_self("handler_old_action_returned", "h_old_action_returned");
  run_self("handler_from_other_thread", "h_from_other_thread");
  run_sh("kill_foreign_pid_denied", "kill -TERM 1 2>/dev/null; echo rc=$?");
  printf("\n  ]\n}\n");
  return 0;
}
