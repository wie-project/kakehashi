/* Oracle scenario: posix_spawn file actions and attributes.
 *
 * Records what a spawned child observes (output, exit status, process group,
 * signal disposition) so the Linux implementation can be checked against it.
 * Signal numbers are Darwin numbers.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int first = 1;
static void emit_begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\"", first ? "" : ",", name);
  first = 0;
}
static void emit_end(void) { printf("}"); }

static void json_str(const char *k, const char *v) {
  printf(", \"%s\": \"", k);
  for (; *v; v++) {
    if (*v == '\n') printf("\\n");
    else if (*v == '"' || *v == '\\') printf("\\%c", *v);
    else putchar(*v);
  }
  putchar('"');
}

static void read_all(int fd, char *buf, size_t cap) {
  size_t n = 0; ssize_t r;
  while (n + 1 < cap && (r = read(fd, buf + n, cap - 1 - n)) > 0) n += (size_t)r;
  buf[n] = 0;
}

static void wait_report(pid_t pid) {
  int st = 0;
  waitpid(pid, &st, 0);
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
}

int main(void) {
  char *echo_hi[] = {"echo", "hi", NULL};
  printf("{\n  \"scenarios\": [");

  { /* dup2 child stdout onto a pipe */
    int p[2]; pipe(p);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, p[1], 1);
    posix_spawn_file_actions_addclose(&fa, p[0]);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/echo", &fa, NULL, echo_hi, environ);
    close(p[1]);
    char buf[64] = {0}; read_all(p[0], buf, sizeof buf);
    emit_begin("dup2_stdout_to_pipe"); printf(", \"rc\": %d", rc); json_str("output", buf);
    wait_report(pid); emit_end();
    close(p[0]); posix_spawn_file_actions_destroy(&fa);
  }

  { /* open a file onto stdout */
    char path[] = "/tmp/kh-oracle-spawn-XXXXXX"; int fd = mkstemp(path); close(fd);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/echo", &fa, NULL, echo_hi, environ);
    int st; waitpid(pid, &st, 0);
    char buf[64] = {0}; fd = open(path, O_RDONLY); read(fd, buf, sizeof buf - 1); close(fd);
    emit_begin("addopen_stdout_to_file"); printf(", \"rc\": %d", rc); json_str("file_content", buf);
    printf(", \"exit\": %d", WEXITSTATUS(st)); emit_end();
    unlink(path); posix_spawn_file_actions_destroy(&fa);
  }

  { /* closed stdin */
    char *cat[] = {"cat", NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addclose(&fa, 0);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/cat", &fa, NULL, cat, environ);
    emit_begin("close_stdin"); printf(", \"rc\": %d", rc); wait_report(pid); emit_end();
    posix_spawn_file_actions_destroy(&fa);
  }

  { /* new process group; the child blocks on an open pipe until killed */
    int p[2]; pipe(p);
    char *cat[] = {"cat", NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, p[0], 0);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&at, 0);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/cat", &fa, &at, cat, environ);
    emit_begin("setpgroup_new_group"); printf(", \"rc\": %d, \"child_pgid_is_child_pid\": %s",
                                              rc, getpgid(pid) == pid ? "true" : "false");
    kill(pid, SIGKILL); wait_report(pid); emit_end();
    close(p[0]); close(p[1]); posix_spawnattr_destroy(&at); posix_spawn_file_actions_destroy(&fa);
  }

  { /* inherited blocked signal vs SETSIGMASK + SETSIGDEF */
    char *sh[] = {"sh", "-c", "kill -USR1 $$; echo alive", NULL};
    sigset_t blk; sigemptyset(&blk); sigaddset(&blk, SIGUSR1);
    sigprocmask(SIG_BLOCK, &blk, NULL);

    int p[2]; pipe(p);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, p[1], 1);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", &fa, NULL, sh, environ);
    close(p[1]); char buf[64] = {0}; read_all(p[0], buf, sizeof buf); close(p[0]);
    emit_begin("inherits_blocked_sigusr1"); printf(", \"rc\": %d", rc); json_str("output", buf);
    wait_report(pid); emit_end();

    sigset_t none; sigemptyset(&none);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setsigdefault(&at, &blk);
    posix_spawn_file_actions_t nul; posix_spawn_file_actions_init(&nul);
    posix_spawn_file_actions_addopen(&nul, 1, "/dev/null", O_WRONLY, 0);
    rc = posix_spawn(&pid, "/bin/sh", &nul, &at, sh, environ);
    emit_begin("setsigmask_setsigdef_usr1"); printf(", \"rc\": %d", rc);
    wait_report(pid); emit_end();
    posix_spawnattr_destroy(&at);
  }


  { /* a plain (non-CLOEXEC) fd keeps its number in the child */
    int p[2]; pipe(p);
    char cmd[64]; snprintf(cmd, sizeof cmd, "echo viafd >&%d", p[1]);
    char *sh[] = {"sh", "-c", cmd, NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", &fa, NULL, sh, environ);
    close(p[1]); char buf[64] = {0}; read_all(p[0], buf, sizeof buf); close(p[0]);
    emit_begin("inherits_plain_fd"); printf(", \"rc\": %d", rc); json_str("output", buf);
    wait_report(pid); emit_end();
  }

  { /* FD_CLOEXEC fd is closed in the child; the redirection fails */
    int p[2]; pipe(p); fcntl(p[1], F_SETFD, FD_CLOEXEC);
    int q[2]; pipe(q);
    char cmd[96]; snprintf(cmd, sizeof cmd, "echo x >&%d; echo rc=$?", p[1]);
    char *sh[] = {"sh", "-c", cmd, NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, q[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", &fa, NULL, sh, environ);
    close(q[1]); close(p[1]); char buf[64] = {0}; read_all(q[0], buf, sizeof buf);
    emit_begin("cloexec_fd_not_inherited"); printf(", \"rc\": %d", rc); json_str("output", buf);
    wait_report(pid); emit_end();
  }

  { /* addclose of an inherited fd number above stdio */
    int p[2]; pipe(p);
    int q[2]; pipe(q);
    char cmd[96]; snprintf(cmd, sizeof cmd, "echo x >&%d; echo rc=$?", p[1]);
    char *sh[] = {"sh", "-c", cmd, NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, q[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addclose(&fa, p[1]);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", &fa, NULL, sh, environ);
    close(q[1]); close(p[1]); char buf[64] = {0}; read_all(q[0], buf, sizeof buf);
    emit_begin("addclose_high_fd"); printf(", \"rc\": %d", rc); json_str("output", buf);
    wait_report(pid); emit_end();
  }

  { /* adddup2 onto a fd number above stdio */
    int p[2]; pipe(p); fcntl(p[1], F_SETFD, FD_CLOEXEC);
    char *sh[] = {"sh", "-c", "echo viafd7 >&7", NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, p[1], 7);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", &fa, NULL, sh, environ);
    close(p[1]); char buf[64] = {0}; read_all(p[0], buf, sizeof buf); close(p[0]);
    emit_begin("dup2_to_fd7"); printf(", \"rc\": %d", rc); json_str("output", buf);
    wait_report(pid); emit_end();
  }

  { /* addopen onto a fd number above stdio */
    char path[] = "/tmp/kh-oracle-spawn-XXXXXX"; int fd = mkstemp(path); close(fd);
    char *sh[] = {"sh", "-c", "echo viafd8 >&8", NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 8, path, O_WRONLY | O_TRUNC, 0644);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", &fa, NULL, sh, environ);
    int st; waitpid(pid, &st, 0);
    char buf[64] = {0}; fd = open(path, O_RDONLY); read(fd, buf, sizeof buf - 1); close(fd);
    emit_begin("addopen_fd8"); printf(", \"rc\": %d", rc); json_str("file_content", buf);
    printf(", \"exit\": %d", WEXITSTATUS(st)); emit_end(); unlink(path);
  }

  { /* POSIX_SPAWN_CLOEXEC_DEFAULT: nothing is inherited unless an action says so */
    int p[2]; pipe(p);
    int q[2]; pipe(q);
    char cmd[96]; snprintf(cmd, sizeof cmd, "echo x >&%d; echo rc=$?", p[1]);
    char *sh[] = {"sh", "-c", cmd, NULL};
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, q[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_CLOEXEC_DEFAULT);
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", &fa, &at, sh, environ);
    close(q[1]); close(p[1]); char buf[64] = {0}; read_all(q[0], buf, sizeof buf);
    emit_begin("cloexec_default_flag"); printf(", \"rc\": %d", rc); json_str("output", buf);
    wait_report(pid); emit_end();
  }

  { /* bad source fd */
    int q[2]; pipe(q); close(q[0]); close(q[1]);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, q[1], 7);
    pid_t pid; char *x[] = {"echo", NULL};
    int rc = posix_spawn(&pid, "/bin/echo", &fa, NULL, x, environ);
    emit_begin("dup2_bad_source"); printf(", \"rc\": %d", rc); emit_end();
  }

  { /* failure reporting */
    pid_t pid = -7; char *x[] = {"x", NULL};
    errno = 0;
    int rc = posix_spawn(&pid, "/nonexistent/kh-oracle", NULL, NULL, x, environ);
    emit_begin("spawn_missing_binary"); printf(", \"rc\": %d, \"errno_unchanged\": %s", rc,
                                               errno == 0 ? "true" : "false");
    emit_end();
  }

  printf("\n  ]\n}\n");
  return 0;
}
