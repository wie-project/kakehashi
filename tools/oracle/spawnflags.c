/* Oracle scenario: posix_spawn flags without a Linux counterpart:
 * POSIX_SPAWN_SETEXEC, POSIX_SPAWN_START_SUSPENDED, POSIX_SPAWN_SETSCHEDPARAM,
 * POSIX_SPAWN_SETSCHEDULER. Scenarios that replace the process run in a child.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
static int first = 1;
static char self_path[1024];

#include <stdarg.h>
static void emit(const char *name, const char *text) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (const char *c = text; *c; c++) { if (*c == '\n') printf("\\n"); else putchar(*c); }
  printf("\"}");
  first = 0;
}

static void run_child(const char *name, const char *mode) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  char *argv[] = {self_path, (char *)mode, NULL};
  pid_t pid; posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
  close(p[1]);
  char buf[512] = {0}; size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  int st = 0; waitpid(pid, &st, 0);
  char out[640];
  snprintf(out, sizeof out, "%s|%s %d", buf, WIFEXITED(st) ? "exit" : "sig",
           WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
  emit(name, out);
}

static int child_main(const char *m) {
  setvbuf(stdout, NULL, _IONBF, 0);
  char *echo_hi[] = {"echo", "hi", NULL};
  if (!strcmp(m, "setexec_runs_and_replaces")) {
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETEXEC);
    int rc = posix_spawn(NULL, "/bin/echo", NULL, &at, echo_hi, environ);
    printf("not replaced rc=%d\n", rc);
    return 3;
  }
  if (!strcmp(m, "setexec_exit_status")) {
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETEXEC);
    char *a[] = {"sh", "-c", "exit 9", NULL};
    posix_spawn(NULL, "/bin/sh", NULL, &at, a, environ);
    return 3;
  }
  if (!strcmp(m, "setexec_failure_returns")) {
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETEXEC);
    int rc = posix_spawn(NULL, "/nonexistent/prog", NULL, &at, echo_hi, environ);
    printf("rc=%d survived\n", rc);
    return 0;
  }
  if (!strcmp(m, "setexec_file_actions")) {
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addclose(&fa, 1);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETEXEC);
    char *a[] = {"sh", "-c", "exit 5", NULL};
    posix_spawn(NULL, "/bin/sh", &fa, &at, a, environ);
    return 3;
  }
  if (!strcmp(m, "setexec_pid_kept")) {
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETEXEC);
    char buf[64]; snprintf(buf, sizeof buf, "test $PPID_WAS = $$ && echo same || echo different");
    char env[64]; snprintf(env, sizeof env, "PPID_WAS=%d", getpid());
    char *envp[] = {env, NULL};
    char *a[] = {"sh", "-c", buf, NULL};
    posix_spawn(NULL, "/bin/sh", NULL, &at, a, envp);
    return 3;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child_main(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {"setexec_runs_and_replaces", "setexec_exit_status",
    "setexec_failure_returns", "setexec_file_actions", "setexec_pid_kept", NULL};
  for (int i = 0; modes[i]; i++) run_child(modes[i], modes[i]);

  char *echo_hi[] = {"echo", "hi", NULL};
  char buf[256];
  { /* START_SUSPENDED: child is stopped until SIGCONT */
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_START_SUSPENDED);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/echo", &fa, &at, echo_hi, environ);
    int st = 0; pid_t w = waitpid(pid, &st, WUNTRACED);
    int stopped = w == pid && WIFSTOPPED(st);
    (void)0;
    kill(pid, SIGCONT);
    waitpid(pid, &st, 0);
    snprintf(buf, sizeof buf, "rc=%d stopped=%d exit=%d", rc, stopped,
             WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    emit("start_suspended", buf);
  }
  { /* START_SUSPENDED: still stopped after a delay */
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_START_SUSPENDED);
    char *sl[] = {"sh", "-c", "exit 4", NULL};
    pid_t pid; posix_spawn(&pid, "/bin/sh", NULL, &at, sl, environ);
    struct timespec ts = {0, 300000000}; nanosleep(&ts, NULL);
    int st = 0; pid_t w = waitpid(pid, &st, WNOHANG | WUNTRACED);
    int stopped = w == pid && WIFSTOPPED(st);
    kill(pid, SIGCONT);
    waitpid(pid, &st, 0);
    snprintf(buf, sizeof buf, "stopped_after_delay=%d exit=%d", stopped, WEXITSTATUS(st));
    emit("start_suspended_holds", buf);
  }
  printf("\n  ]\n}\n");
  return 0;
}
