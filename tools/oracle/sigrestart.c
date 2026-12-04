/* Oracle scenario: signals interrupting blocking calls, with and without
 * SA_RESTART. A timer signal arrives while the main thread blocks; a helper
 * thread (or child) finishes the wait later. Each scenario runs in a child.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
static int first = 1;
static char self_path[1024];

static void run_self(const char *mode) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  char *argv[] = {self_path, (char *)mode, NULL};
  pid_t pid; int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
  close(p[1]);
  char buf[512] = {0}; size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0; waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", mode, rc);
  for (char *c = buf; *c; c++) { if (*c == '\n') printf("\\n"); else putchar(*c); }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}

static void say(const char *fmt, ...) {
  char b[256]; va_list ap; va_start(ap, fmt);
  int n = vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  if (n > 0) write(1, b, (size_t)n);
}

static volatile int hits;
static int pfd[2];
static void h(int s) { (void)s; hits++; }
static void *writer(void *a) {
  (void)a; usleep(700000); write(pfd[1], "x", 1); return NULL;
}
static void install(int sig, int flags) {
  struct sigaction sa; memset(&sa, 0, sizeof sa);
  sa.sa_handler = h; sa.sa_flags = flags; sigemptyset(&sa.sa_mask);
  sigaction(sig, &sa, NULL);
}

static int read_case(int flags) {
  pipe(pfd);
  install(SIGALRM, flags);
  pthread_t t; pthread_create(&t, NULL, writer, NULL);
  alarm(1); /* fires after the writer has already written: use setitimer instead */
  return 0;
}

static int child_main(const char *m) {
  setvbuf(stdout, NULL, _IONBF, 0);
  struct itimerval it = {{0, 0}, {0, 200000}}; /* SIGALRM after 200 ms */
  char c;
  if (!strcmp(m, "read_restart") || !strcmp(m, "read_norestart")) {
    pipe(pfd);
    install(SIGALRM, !strcmp(m, "read_restart") ? SA_RESTART : 0);
    pthread_t t; pthread_create(&t, NULL, writer, NULL);
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0; ssize_t n = read(pfd[0], &c, 1); int e = errno;
    say("read=%zd errno=%d hits=%d\n", n, n < 0 ? e : 0, hits);
    return 0;
  }
  if (!strcmp(m, "waitpid_restart") || !strcmp(m, "waitpid_norestart")) {
    install(SIGALRM, !strcmp(m, "waitpid_restart") ? SA_RESTART : 0);
    pid_t pid; char *argv[] = {"sh", "-c", "sleep 1", NULL};
    posix_spawn(&pid, "/bin/sh", NULL, NULL, argv, environ);
    setitimer(ITIMER_REAL, &it, NULL);
    int st = 0; errno = 0; pid_t r = waitpid(pid, &st, 0); int e = errno;
    say("waitpid_ok=%d errno=%d hits=%d\n", r == pid, r < 0 ? e : 0, hits);
    if (r < 0) waitpid(pid, &st, 0);
    return 0;
  }
  if (!strcmp(m, "poll_restart")) { /* poll is never restarted */
    pipe(pfd);
    install(SIGALRM, SA_RESTART);
    struct pollfd p = {pfd[0], POLLIN, 0};
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0; int r = poll(&p, 1, 3000); int e = errno;
    say("poll=%d errno=%d hits=%d\n", r, r < 0 ? e : 0, hits);
    return 0;
  }
  if (!strcmp(m, "select_restart")) {
    pipe(pfd);
    install(SIGALRM, SA_RESTART);
    fd_set s; FD_ZERO(&s); FD_SET(pfd[0], &s);
    struct timeval tv = {3, 0};
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0; int r = select(pfd[0] + 1, &s, NULL, NULL, &tv); int e = errno;
    say("select=%d errno=%d hits=%d\n", r, r < 0 ? e : 0, hits);
    return 0;
  }
  if (!strcmp(m, "nanosleep_restart")) { /* nanosleep is never restarted */
    install(SIGALRM, SA_RESTART);
    struct timespec ts = {2, 0}, rem = {0, 0};
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0; int r = nanosleep(&ts, &rem); int e = errno;
    say("nanosleep=%d errno=%d hits=%d rem_positive=%d\n", r, r < 0 ? e : 0, hits,
        rem.tv_sec > 0 || rem.tv_nsec > 0);
    return 0;
  }
  if (!strcmp(m, "sleep_returns_remaining")) {
    install(SIGALRM, SA_RESTART);
    setitimer(ITIMER_REAL, &it, NULL);
    unsigned left = sleep(3);
    say("left=%u hits=%d\n", left, hits);
    return 0;
  }
  if (!strcmp(m, "handler_runs_before_return")) {
    pipe(pfd);
    install(SIGALRM, SA_RESTART);
    pthread_t t; pthread_create(&t, NULL, writer, NULL);
    setitimer(ITIMER_REAL, &it, NULL);
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    read(pfd[0], &c, 1);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    say("hits=%d waited_for_writer=%d\n", hits, ms >= 600);
    return 0;
  }
  if (!strcmp(m, "two_signals_restart")) {
    pipe(pfd);
    install(SIGALRM, SA_RESTART);
    install(SIGUSR1, SA_RESTART);
    pthread_t t; pthread_create(&t, NULL, writer, NULL);
    setitimer(ITIMER_REAL, &it, NULL);
    struct itimerval it2 = {{0, 0}, {0, 0}};
    (void)it2;
    errno = 0; ssize_t n = read(pfd[0], &c, 1);
    say("read=%zd hits=%d\n", n, hits);
    return 0;
  }
  if (!strcmp(m, "mixed_flags")) { /* the signal that interrupts has no SA_RESTART */
    pipe(pfd);
    install(SIGALRM, 0);
    pthread_t t; pthread_create(&t, NULL, writer, NULL);
    setitimer(ITIMER_REAL, &it, NULL);
    errno = 0; ssize_t n = read(pfd[0], &c, 1); int e = errno;
    ssize_t n2 = read(pfd[0], &c, 1); /* now restart: reads the byte */
    say("first=%zd errno=%d second=%zd hits=%d\n", n, n < 0 ? e : 0, n2, hits);
    return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  (void)read_case;
  if (argc > 1) return child_main(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {"read_restart", "read_norestart", "waitpid_restart", "waitpid_norestart",
    "poll_restart", "select_restart", "nanosleep_restart", "sleep_returns_remaining",
    "handler_runs_before_return", "mixed_flags", NULL};
  for (int i = 0; modes[i]; i++) run_self(modes[i]);
  printf("\n  ]\n}\n");
  return 0;
}
