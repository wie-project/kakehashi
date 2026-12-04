/* Oracle scenario: return values, errno and side effects of the signal calls
 * that `signals` / `sigfault` / `sigrestart` only exercise in passing: abort,
 * raise, kill, alarm, getitimer/setitimer, usleep/pause, signal/bsd_signal,
 * sigaction readback and handler masks, sigprocmask, pthread_sigmask and
 * pthread_kill. Each mode runs in a child; the parent records its output and
 * how it ended.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
extern void (*bsd_signal(int, void (*)(int)))(int);
static int first = 1;
static char self_path[1024];

static void run_self(const char *mode) {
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
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", mode, rc);
  for (char *c = buf; *c; c++) { if (*c == '\n') printf("\\n"); else if (*c == '"') printf("\\\""); else putchar(*c); }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}

static volatile sig_atomic_t hits;
static volatile int handler_blocks_usr1, handler_blocks_usr2;
static volatile pthread_t handler_thread;
static void h_plain(int sig) { (void)sig; hits++; }
static void h_mask(int sig) {
  (void)sig; hits++;
  sigset_t cur; sigprocmask(SIG_BLOCK, NULL, &cur);
  handler_blocks_usr1 = sigismember(&cur, SIGUSR1); handler_blocks_usr2 = sigismember(&cur, SIGUSR2);
}
static void h_thread(int sig) { (void)sig; hits++; handler_thread = pthread_self(); }
static void h_abort(int sig) { (void)sig; write(1, "handler ran\n", 12); }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }

static void *sleeper(void *arg) {
  (void)arg; struct timespec ts = {3, 0}, rem = {0, 0};
  double t0 = now(); int r = nanosleep(&ts, &rem); int e = errno; double dt = now() - t0;
  printf("sleeper: rc=%d errno=%d early=%d hits=%d same_thread=%d\n", r, e, dt < 2.0, (int)hits, pthread_equal(handler_thread, pthread_self()));
  return NULL;
}

/* Blocks SIGUSR1 itself, lets pthread_kill pend, then unblocks: the handler must run here. */
static void *blocker(void *arg) {
  (void)arg; sigset_t s; sigemptyset(&s); sigaddset(&s, SIGUSR1); pthread_sigmask(SIG_BLOCK, &s, NULL);
  usleep(800000); int before = (int)hits; sigset_t p; sigpending(&p); int pending = sigismember(&p, SIGUSR1);
  pthread_sigmask(SIG_UNBLOCK, &s, NULL);
  printf("worker: before=%d pending=%d after=%d same_thread=%d\n", before, pending, (int)hits, pthread_equal(handler_thread, pthread_self()));
  return NULL;
}

static int child(const char *m) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!strcmp(m, "abort_handler_returns")) { signal(SIGABRT, h_abort); abort(); printf("survived\n"); return 0; }
  if (!strcmp(m, "abort_blocked")) { sigset_t s; sigemptyset(&s); sigaddset(&s, SIGABRT); sigprocmask(SIG_BLOCK, &s, NULL); abort(); printf("survived\n"); return 0; }
  if (!strcmp(m, "abort_ignored")) { signal(SIGABRT, SIG_IGN); abort(); printf("survived\n"); return 0; }
  if (!strcmp(m, "raise_values")) {
    signal(SIGUSR1, SIG_IGN);
    errno = 0; int a = raise(0), ea = errno; errno = 0; int b = raise(-1), eb = errno; errno = 0; int c = raise(32), ec = errno; errno = 0; int d = raise(SIGUSR1), ed = errno;
    printf("raise0=%d/%d raise-1=%d/%d raise32=%d/%d raise_ignored=%d/%d\n", a, ea, b, eb, c, ec, d, ed); return 0;
  }
  if (!strcmp(m, "kill_values")) {
    errno = 0; int a = kill(getpid(), 0), ea = errno; errno = 0; int b = kill(getpid(), 32), eb = errno; errno = 0; int c = kill(getpid(), -3), ec = errno;
    errno = 0; int d = kill(999999, 0), ed = errno; errno = 0; int e = kill(999999, SIGTERM), ee = errno; errno = 0; int f = kill(getppid(), 0), ef = errno;
    printf("self0=%d/%d sig32=%d/%d sig-3=%d/%d nopid0=%d/%d nopidTERM=%d/%d parent0=%d/%d\n", a, ea, b, eb, c, ec, d, ed, e, ee, f, ef); return 0;
  }
  if (!strcmp(m, "alarm_values")) {
    unsigned a = alarm(10), b = alarm(3), c = alarm(0), d = alarm(0);
    signal(SIGALRM, h_plain); alarm(1); double t0 = now(); int r = pause(); int e = errno; double dt = now() - t0;
    printf("first=%u second=%u cancel=%u again=%u pause=%d errno=%d hits=%d elapsed_ok=%d\n", a, b, c, d, r, e, (int)hits, dt > 0.8 && dt < 1.6); return 0;
  }
  if (!strcmp(m, "itimer_values")) {
    struct itimerval v = {{2, 500000}, {5, 250000}}, old, cur; errno = 0;
    int a = setitimer(ITIMER_REAL, &v, &old); int b = getitimer(ITIMER_REAL, &cur);
    int vs = cur.it_value.tv_sec, vok = cur.it_value.tv_sec == 5 || cur.it_value.tv_sec == 4;
    struct itimerval zero = {{0, 0}, {0, 0}}, prev; int c = setitimer(ITIMER_REAL, &zero, &prev);
    errno = 0; int d = getitimer(7, &cur), ed = errno; errno = 0; int e = setitimer(ITIMER_REAL, NULL, &cur), ee = errno;
    struct itimerval bad = {{0, 2000000}, {0, 0}}; errno = 0; int f = setitimer(ITIMER_REAL, &bad, NULL), ef = errno;
    printf("set=%d old=%ld.%d/%ld.%d get=%d interval=%ld.%d value_sec_ok=%d(%d) clear=%d prev_interval=%ld.%d badwhich=%d/%d nullnew=%d/%d badusec=%d/%d\n", a,
           (long)old.it_value.tv_sec, (int)old.it_value.tv_usec, (long)old.it_interval.tv_sec, (int)old.it_interval.tv_usec, b, (long)cur.it_interval.tv_sec,
           (int)cur.it_interval.tv_usec, vok, vs, c, (long)prev.it_interval.tv_sec, (int)prev.it_interval.tv_usec, d, ed, e, ee, f, ef); return 0;
  }
  if (!strcmp(m, "usleep_values")) {
    int a = usleep(1000), b = usleep(0), c = usleep(1100000);
    signal(SIGALRM, h_plain); alarm(1); double t0 = now(); errno = 0; int d = usleep(3000000), e = errno; double dt = now() - t0;
    printf("short=%d zero=%d over1s=%d interrupted=%d errno=%d early=%d hits=%d\n", a, b, c, d, e, dt < 1.8, (int)hits); return 0;
  }
  if (!strcmp(m, "signal_values")) {
    errno = 0; void (*a)(int) = signal(SIGKILL, h_plain); int ea = errno; errno = 0; void (*b)(int) = signal(SIGSTOP, SIG_IGN); int eb = errno;
    errno = 0; void (*c)(int) = signal(0, h_plain); int ec = errno; errno = 0; void (*d)(int) = signal(32, h_plain); int ed = errno;
    void (*e)(int) = signal(SIGUSR1, h_plain); void (*f)(int) = signal(SIGUSR1, SIG_IGN); void (*g)(int) = bsd_signal(SIGUSR1, SIG_DFL); void (*h)(int) = bsd_signal(SIGUSR1, h_plain);
    struct sigaction cur; sigaction(SIGUSR1, NULL, &cur);
    printf("kill=%d/%d stop=%d/%d zero=%d/%d s32=%d/%d first_dfl=%d prev_handler=%d bsd_prev_ign=%d bsd_prev_dfl=%d restart_flag=%d\n", a == SIG_ERR, ea, b == SIG_ERR, eb, c == SIG_ERR, ec,
           d == SIG_ERR, ed, e == SIG_DFL, f == h_plain, g == SIG_IGN, h == SIG_DFL, (cur.sa_flags & SA_RESTART) != 0); return 0;
  }
  if (!strcmp(m, "sigaction_values")) {
    struct sigaction sa, got; memset(&sa, 0, sizeof sa); sa.sa_handler = h_plain;
    errno = 0; int a = sigaction(SIGKILL, &sa, NULL), ea = errno; errno = 0; int b = sigaction(SIGSTOP, &sa, NULL), eb = errno;
    errno = 0; int c = sigaction(0, &sa, NULL), ec = errno; errno = 0; int d = sigaction(32, &sa, NULL), ed = errno; errno = 0; int e = sigaction(SIGKILL, NULL, &got), ee = errno;
    sigemptyset(&sa.sa_mask); sigaddset(&sa.sa_mask, SIGUSR2); sigaddset(&sa.sa_mask, SIGINT); sa.sa_flags = SA_RESTART | SA_NODEFER | SA_RESETHAND | SA_NOCLDSTOP;
    sigaction(SIGUSR1, &sa, NULL); memset(&got, 0, sizeof got); sigaction(SIGUSR1, NULL, &got);
    printf("kill=%d/%d stop=%d/%d zero=%d/%d s32=%d/%d getkill=%d/%d flags=%x usr2=%d int=%d usr1=%d term=%d\n", a, ea, b, eb, c, ec, d, ed, e, ee, got.sa_flags & 0xff,
           sigismember(&got.sa_mask, SIGUSR2), sigismember(&got.sa_mask, SIGINT), sigismember(&got.sa_mask, SIGUSR1), sigismember(&got.sa_mask, SIGTERM));
    { struct sigaction c, g2; memset(&c, 0, sizeof c); c.sa_handler = h_plain; c.sa_flags = SA_NOCLDSTOP | SA_NOCLDWAIT | SA_RESETHAND | SA_ONSTACK;
      sigaction(SIGCHLD, &c, NULL); memset(&g2, 0, sizeof g2); sigaction(SIGCHLD, NULL, &g2);
      printf("chld flags=%x\n", g2.sa_flags & 0xff);
      c.sa_handler = SIG_IGN; c.sa_flags = SA_RESTART; sigaction(SIGUSR2, &c, NULL); memset(&g2, 0, sizeof g2); sigaction(SIGUSR2, NULL, &g2);
      printf("ign readback: ign=%d flags=%x\n", g2.sa_handler == SIG_IGN, g2.sa_flags & 0xff); signal(SIGCHLD, SIG_DFL); signal(SIGUSR2, SIG_DFL); }
    struct sigaction s2; memset(&s2, 0, sizeof s2); s2.sa_handler = h_mask; sigemptyset(&s2.sa_mask); sigaddset(&s2.sa_mask, SIGUSR2);
    sigaction(SIGUSR1, &s2, NULL); raise(SIGUSR1);
    printf("inside default: usr1_blocked=%d usr2_blocked=%d\n", handler_blocks_usr1, handler_blocks_usr2);
    s2.sa_flags = SA_NODEFER; sigaction(SIGUSR1, &s2, NULL); raise(SIGUSR1);
    printf("inside nodefer: usr1_blocked=%d usr2_blocked=%d\n", handler_blocks_usr1, handler_blocks_usr2);
    sigset_t cur; sigprocmask(SIG_BLOCK, NULL, &cur);
    printf("after: usr1_blocked=%d usr2_blocked=%d\n", sigismember(&cur, SIGUSR1), sigismember(&cur, SIGUSR2)); return 0;
  }
  if (!strcmp(m, "sigprocmask_values")) {
    sigset_t s, old, cur, pend; sigemptyset(&s); sigaddset(&s, SIGUSR1); sigaddset(&s, SIGKILL); sigaddset(&s, SIGSTOP);
    errno = 0; int a = sigprocmask(99, &s, NULL), ea = errno; int b = sigprocmask(SIG_BLOCK, &s, &old);
    sigprocmask(SIG_BLOCK, NULL, &cur);
    int mu = sigismember(&cur, SIGUSR1), mk = sigismember(&cur, SIGKILL), ms = sigismember(&cur, SIGSTOP);
    signal(SIGUSR1, h_plain); raise(SIGUSR1); sigpending(&pend); int p1 = sigismember(&pend, SIGUSR1), hb = (int)hits;
    sigset_t u; sigemptyset(&u); sigaddset(&u, SIGUSR1); int c = sigprocmask(SIG_UNBLOCK, &u, NULL); sigpending(&pend);
    sigset_t only; sigemptyset(&only); sigaddset(&only, SIGUSR2); int d = sigprocmask(SIG_SETMASK, &only, &old); int old_had_usr1 = sigismember(&old, SIGUSR1);
    sigprocmask(SIG_BLOCK, NULL, &cur); int s2 = sigismember(&cur, SIGUSR2), s1 = sigismember(&cur, SIGUSR1);
    int e = pthread_sigmask(99, &s, NULL); int f = pthread_sigmask(SIG_SETMASK, &only, NULL); errno = 0;
    printf("badhow=%d/%d block=%d usr1=%d kill=%d stop=%d pending=%d hits_blocked=%d unblock=%d hits_after=%d pend_after=%d setmask=%d old_usr1=%d usr2=%d usr1_now=%d pthread_bad=%d pthread_ok=%d errno_untouched=%d\n",
           a, ea, b, mu, mk, ms, p1, hb, c, (int)hits, sigismember(&pend, SIGUSR1), d, old_had_usr1, s2, s1, e, f, errno == 0); return 0;
  }
  if (!strcmp(m, "pthread_kill_values")) {
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = h_thread; sigaction(SIGUSR1, &sa, NULL);
    int a = pthread_kill(pthread_self(), 0), b = pthread_kill(pthread_self(), 32), c = pthread_kill(pthread_self(), -1);
    errno = 0; int d = pthread_kill(pthread_self(), SIGUSR1);
    printf("self0=%d sig32=%d neg=%d self_usr1=%d hits=%d same=%d errno_untouched=%d\n", a, b, c, d, (int)hits, pthread_equal(handler_thread, pthread_self()), errno == 0);
    hits = 0; pthread_t t; pthread_create(&t, NULL, sleeper, NULL); usleep(300000);
    int e = pthread_kill(t, SIGUSR1); pthread_join(t, NULL);
    printf("main: kill_other=%d hits=%d handler_not_main=%d\n", e, (int)hits, !pthread_equal(handler_thread, pthread_self())); return 0;
  }
  if (!strcmp(m, "strsignal_values")) {
    for (int i = -1; i <= 33; i++) printf("%d=%s;", i, strsignal(i));
    printf("\n"); return 0;
  }
  if (!strcmp(m, "siginterrupt_killpg")) {
    errno = 0; int r = siginterrupt(SIGUSR1, 1); int e1 = errno; struct sigaction sa; sigaction(SIGUSR1, NULL, &sa); int r1 = (sa.sa_flags & SA_RESTART) != 0;
    siginterrupt(SIGUSR1, 0); sigaction(SIGUSR1, NULL, &sa); int r0 = (sa.sa_flags & SA_RESTART) != 0;
    errno = 0; int b = siginterrupt(0, 1), eb = errno;
    errno = 0; int g0 = killpg(0, 0), eg0 = errno; errno = 0; int g1 = killpg(999999, 0), eg1 = errno; errno = 0; int g2 = killpg(-5, 0), eg2 = errno;
    setpgid(0, 0); signal(SIGUSR2, h_plain); int g3 = killpg(getpgrp(), SIGUSR2);
    printf("interrupt=%d/%d restart_after1=%d restart_after0=%d bad=%d/%d killpg0=%d/%d nopg=%d/%d neg=%d/%d own=%d hits=%d\n", r, e1, r1, r0, b, eb, g0, eg0, g1, eg1, g2, eg2, g3, (int)hits); return 0;
  }
  if (!strcmp(m, "sigsuspend_values")) {
    signal(SIGALRM, h_plain); sigset_t block, wait; sigemptyset(&block); sigaddset(&block, SIGALRM); sigprocmask(SIG_BLOCK, &block, NULL);
    sigemptyset(&wait); alarm(1); double t0 = now(); errno = 0; int r = sigsuspend(&wait); int e = errno; double dt = now() - t0;
    sigset_t cur; sigprocmask(SIG_BLOCK, NULL, &cur);
    printf("rc=%d errno=%d hits=%d elapsed_ok=%d alrm_blocked_again=%d\n", r, e, (int)hits, dt > 0.8 && dt < 1.8, sigismember(&cur, SIGALRM));
    /* a signal that was already pending is delivered at once */
    hits = 0; sigprocmask(SIG_BLOCK, &block, NULL); raise(SIGALRM); t0 = now(); r = sigsuspend(&wait); dt = now() - t0;
    printf("pending: rc=%d hits=%d fast=%d\n", r, (int)hits, dt < 0.5);
    return 0;
  }
  if (!strcmp(m, "sigwait_values")) {
    sigset_t s; sigemptyset(&s); sigaddset(&s, SIGUSR1); sigaddset(&s, SIGUSR2); sigprocmask(SIG_BLOCK, &s, NULL);
    raise(SIGUSR2); int got = 0; errno = 0; int r = sigwait(&s, &got); sigset_t pend; sigpending(&pend);
    printf("rc=%d sig=%d errno_untouched=%d pending_after=%d\n", r, got, errno == 0, sigismember(&pend, SIGUSR2));
    sigset_t a; sigemptyset(&a); sigaddset(&a, SIGALRM); sigprocmask(SIG_BLOCK, &a, NULL); alarm(1);
    double t0 = now(); r = sigwait(&a, &got); double dt = now() - t0;
    printf("timer: rc=%d sig=%d waited=%d\n", r, got, dt > 0.8 && dt < 1.8);
    return 0;
  }
  if (!strcmp(m, "thread_signal_routing")) {
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = h_thread; sigaction(SIGUSR1, &sa, NULL);
    pthread_t t; pthread_create(&t, NULL, blocker, NULL); usleep(300000);
    int r = pthread_kill(t, SIGUSR1); pthread_join(t, NULL);
    printf("main: kill=%d hits=%d on_worker=%d\n", r, (int)hits, !pthread_equal(handler_thread, pthread_self()));
    errno = 0; int g = pthread_kill(t, 0); printf("after_join: %s\n", g == 0 || g == 3 ? "ok" : "bad");
    hits = 0; sigset_t s; sigemptyset(&s); sigaddset(&s, SIGUSR1); pthread_sigmask(SIG_BLOCK, &s, NULL); raise(SIGUSR1); int pend = hits;
    pthread_sigmask(SIG_UNBLOCK, &s, NULL); printf("raise_blocked_main: before=%d after=%d same=%d\n", pend, (int)hits, pthread_equal(handler_thread, pthread_self()));
    return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {"abort_handler_returns", "abort_blocked", "abort_ignored", "raise_values", "kill_values", "alarm_values", "itimer_values",
                         "usleep_values", "signal_values", "sigaction_values", "sigprocmask_values", "pthread_kill_values", "strsignal_values", "siginterrupt_killpg", "sigsuspend_values", "sigwait_values", "thread_signal_routing"};
  for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) run_self(modes[i]);
  printf("\n  ]\n}\n");
  return 0;
}
