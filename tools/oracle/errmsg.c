/* Oracle scenario: error messages (strerror table, BSD err/warn family with the
 * program name) and temporary files (tmpfile, tmpnam, tempnam, mktemp, mkstemp).
 * Children print to stderr/stdout; the runner replaces the program name.
 */
#define _DARWIN_C_SOURCE
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static int first = 1;
static char self_path[1024];

static void run_self(const char *mode) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  posix_spawn_file_actions_adddup2(&fa, p[1], 2);
  char *argv[] = {self_path, (char *)mode, NULL};
  pid_t pid; int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
  close(p[1]);
  static char buf[16384]; memset(buf, 0, sizeof buf); size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0; waitpid(pid, &st, 0);
  const char *base = strrchr(self_path, '/'); base = base ? base + 1 : self_path;
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", mode, rc);
  for (char *c = buf; *c;) {
    if (!strncmp(c, base, strlen(base))) { printf("<prog>"); c += strlen(base); continue; }
    if (*c == '\n') printf("\\n"); else if (*c == '"' || *c == '\\') printf("\\%c", *c); else putchar(*c);
    c++;
  }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}

static void at_exit(void) { fputs("atexit ran\n", stderr); }

static int child_main(const char *m) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!strcmp(m, "strerror_table")) {
    for (int i = -1; i <= 110; i++) printf("%d=%s\n", i, strerror(i));
    return 0;
  }
  if (!strcmp(m, "strerror_r_results")) {
    char b[64]; int r = strerror_r(2, b, sizeof b); printf("ok=%d %s\n", r, b);
    char s[8]; r = strerror_r(2, s, sizeof s); printf("small=%d errno=%d\n", r, r ? errno : 0);
    r = strerror_r(9999, b, sizeof b); printf("unknown=%d %s\n", r, b);
    return 0;
  }
  if (!strcmp(m, "warn_with_errno")) { errno = ENOENT; warn("cannot open %s", "file.txt"); return 0; }
  if (!strcmp(m, "warn_null_fmt")) { errno = EACCES; warn(NULL); return 0; }
  if (!strcmp(m, "warnx")) { warnx("value %d is bad", 42); return 0; }
  if (!strcmp(m, "warnx_null")) { warnx(NULL); return 0; }
  if (!strcmp(m, "warnc")) { warnc(EPIPE, "write failed"); return 0; }
  if (!strcmp(m, "warn_unknown_errno")) { errno = 9999; warn("odd"); return 0; }
  if (!strcmp(m, "warn_long_message")) { errno = EINVAL; char big[1500]; memset(big, 'x', sizeof big - 1); big[sizeof big - 1] = 0; warn("%s", big); return 0; }
  if (!strcmp(m, "err_exit_status")) { atexit(at_exit); errno = EBADF; err(3, "fatal %s", "thing"); }
  if (!strcmp(m, "errx_exit_status")) { atexit(at_exit); errx(4, "fatal %d", 7); }
  if (!strcmp(m, "errc_exit")) { errc(5, ENOMEM, "alloc"); }
  if (!strcmp(m, "warn_float_format")) { errno = EINVAL; warn("%5.2f|%-4d|%s", 3.14159, 7, "x"); return 0; }
  if (!strcmp(m, "err_flushes_stdout")) { printf("buffered "); fflush(NULL); setvbuf(stdout, NULL, _IOFBF, 256); printf("pending"); errx(1, "bye"); }
  if (!strcmp(m, "tmpfile_roundtrip")) {
    FILE *f = tmpfile(); if (!f) { printf("null errno=%d\n", errno); return 1; }
    fputs("hello tmp", f); rewind(f);
    char b[32] = {0}; fgets(b, sizeof b, f);
    struct stat st; fstat(fileno(f), &st);
    printf("read=%s nlink=%d mode=%o regular=%d\n", b, (int)st.st_nlink, st.st_mode & 0777, S_ISREG(st.st_mode));
    fclose(f); return 0;
  }
  if (!strcmp(m, "tmpfile_distinct")) {
    FILE *a = tmpfile(), *b = tmpfile();
    fputs("A", a); fputs("B", b); rewind(a); rewind(b);
    printf("%c%c distinct=%d\n", fgetc(a), fgetc(b), a != b && fileno(a) != fileno(b));
    return 0;
  }
  if (!strcmp(m, "tmpfile_rw_seek")) {
    FILE *f = tmpfile(); for (int i = 0; i < 1000; i++) fprintf(f, "%04d\n", i);
    fseek(f, 5 * 100, SEEK_SET); char b[8] = {0}; fgets(b, sizeof b, f);
    long end = (fseek(f, 0, SEEK_END), ftell(f));
    printf("at500=%s end=%ld\n", b, end); return 0;
  }
  if (!strcmp(m, "mkstemp_basic")) {
    char t[] = "/tmp/khXXXXXX"; int fd = mkstemp(t);
    struct stat st; fstat(fd, &st);
    printf("fd_ok=%d prefix=%.7s len=%zu x_replaced=%d mode=%o\n", fd >= 3, t, strlen(t), strcmp(t, "/tmp/khXXXXXX") != 0, st.st_mode & 0777);
    unlink(t); return 0;
  }
  if (!strcmp(m, "mkstemp_bad_template")) {
    char t[] = "/tmp/khXXXXX"; errno = 0; int fd = mkstemp(t);
    printf("fd_ok=%d errno=%d\n", fd >= 3, errno); return 0;
  }
  if (!strcmp(m, "mkdtemp_basic")) {
    char t[] = "/tmp/khdXXXXXX"; char *r = mkdtemp(t); struct stat st;
    printf("ok=%d dir=%d mode=%o\n", r == t, stat(t, &st) == 0 && S_ISDIR(st.st_mode), st.st_mode & 0777);
    rmdir(t); return 0;
  }
  if (!strcmp(m, "tempnam_prefix")) {
    char *p = tempnam("/tmp", "kh"); printf("%s\n", p && !strncmp(p, "/tmp/kh", 7) ? "tmp/kh..." : p ? p : "NULL"); free(p); return 0;
  }
  if (!strcmp(m, "tmpnam_buf")) {
    char b[L_tmpnam]; char *p = tmpnam(b); printf("same=%d len_ok=%d\n", p == b, p && strlen(p) > 5); return 0;
  }
  if (!strcmp(m, "mktemp_basic")) {
    char t[] = "/tmp/khmXXXXXX"; char *r = mktemp(t); printf("same=%d replaced=%d\n", r == t, strchr(t + 8, 'X') == NULL); return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child_main(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {"strerror_table", "strerror_r_results", "warn_with_errno", "warn_null_fmt",
    "warnx", "warnx_null", "warnc", "warn_unknown_errno", "warn_long_message", "err_exit_status",
    "errx_exit_status", "errc_exit", "err_flushes_stdout", "warn_float_format", "tmpfile_roundtrip",
    "tmpfile_distinct", "tmpfile_rw_seek", "mkstemp_basic", "mkstemp_bad_template", "mkdtemp_basic",
    "tempnam_prefix", "tmpnam_buf", "mktemp_basic", NULL};
  for (int i = 0; modes[i]; i++) run_self(modes[i]);
  printf("\n  ]\n}\n");
  return 0;
}
