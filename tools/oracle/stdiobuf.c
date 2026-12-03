/* Oracle scenario: stdio buffering. Streams write to a pipe or file the probe
 * also writes to directly (a marker byte), so the order in the result shows
 * exactly when buffered data reached the descriptor.
 */
#define _DARWIN_C_SOURCE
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

static void run_self(const char *mode, const char *arg) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  posix_spawn_file_actions_adddup2(&fa, p[1], 2);
  char *argv[] = {self_path, (char *)mode, (char *)arg, NULL};
  pid_t pid; int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
  close(p[1]);
  static char buf[16384]; memset(buf, 0, sizeof buf); size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0; waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", mode, rc);
  for (char *c = buf; *c; c++) { if (*c == '\n') printf("\\n"); else if (*c == '"' || *c == '\\') printf("\\%c", *c); else putchar(*c); }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}

/* Where did the marker land? Writes `n` bytes through `f`, then a raw '|' to
 * `fd`, closes, and reports how many data bytes preceded the marker. */
static void say(const char *fmt, ...) {
  char b[512]; va_list ap; va_start(ap, fmt);
  int n = vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  if (n > 0) write(1, b, (size_t)n);
}

static long marker_pos(const char *data) {
  const char *m = strchr(data, '|');
  return m ? (long)(m - data) : -1;
}

/* Run `body(f, rawfd)` on a fresh stream over a file or pipe; return everything
 * that ended up in the descriptor. */
typedef void (*body_fn)(FILE *, int, long);
static void trial(const char *kind, const char *mode, body_fn body, long param, char *out, size_t cap) {
  int rfd = -1, wfd; char path[] = "/tmp/khsbXXXXXX";
  if (!strcmp(kind, "pipe")) { int p[2]; pipe(p); rfd = p[0]; wfd = p[1]; }
  else { wfd = mkstemp(path); }
  FILE *f = fdopen(wfd, mode);
  body(f, wfd, param);
  fclose(f);
  size_t n = 0; ssize_t r;
  if (rfd >= 0) { while (n + 1 < cap && (r = read(rfd, out + n, cap - 1 - n)) > 0) n += (size_t)r; close(rfd); }
  else { int fd = open(path, O_RDONLY); while (n + 1 < cap && (r = read(fd, out + n, cap - 1 - n)) > 0) n += (size_t)r; close(fd); unlink(path); }
  out[n] = 0;
}

static void b_fwrite_marker(FILE *f, int fd, long n) {
  char *a = malloc((size_t)n); memset(a, 'a', (size_t)n); fwrite(a, 1, (size_t)n, f); free(a);
  write(fd, "|", 1);
}

static void thresholds(const char *kind) {
  static const long ns[] = {1, 100, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 8191, 8192, 8193, 16384, 16385};
  static char out[40000];
  for (size_t i = 0; i < sizeof ns / sizeof *ns; i++) {
    if (!strcmp(kind, "pipe") && ns[i] > 16385) continue;
    trial(kind, "w", b_fwrite_marker, ns[i], out, sizeof out);
    say("%ld:%ld ", ns[i], marker_pos(out));
  }
  say("\n");
}

static void b_custom(FILE *f, int fd, long n) {
  static char mine[100]; setvbuf(f, mine, _IOFBF, sizeof mine);
  b_fwrite_marker(f, fd, n);
}
static void b_line(FILE *f, int fd, long n) {
  (void)n; setvbuf(f, NULL, _IOLBF, 0);
  fputs("ab\ncd", f); write(fd, "|", 1);
  fputs("ef", f); write(fd, "|", 1);
  fputs("\n", f); write(fd, "|", 1);
  fputs("x\ny\nz", f); write(fd, "|", 1);
}
static void b_unbuf(FILE *f, int fd, long n) {
  (void)n; setvbuf(f, NULL, _IONBF, 0);
  fputc('a', f); write(fd, "|", 1); fputs("bc", f); write(fd, "|", 1); fwrite("de", 1, 2, f); write(fd, "|", 1);
}
static void b_fflush(FILE *f, int fd, long n) {
  (void)n; fputs("ab", f); fflush(f); write(fd, "|", 1); fputs("cd", f); write(fd, "|", 1);
  fflush(NULL); write(fd, "|", 1);
}
static void b_fseek_flush(FILE *f, int fd, long n) {
  (void)n; fputs("abc", f); write(fd, "|", 1); fseek(f, 0, SEEK_SET); write(fd, "|", 1);
  fputs("Z", f); write(fd, "|", 1); long t = ftell(f); char b[32]; snprintf(b, sizeof b, "{tell=%ld}", t); write(fd, b, strlen(b));
}
static void b_setbuf_null(FILE *f, int fd, long n) {
  (void)n; setbuf(f, NULL); fputs("a", f); write(fd, "|", 1);
}
static void b_setlinebuf(FILE *f, int fd, long n) {
  (void)n; setlinebuf(f); fputs("a\nb", f); write(fd, "|", 1);
}
static void b_setbuffer(FILE *f, int fd, long n) {
  (void)n; static char buf[16]; setbuffer(f, buf, sizeof buf); fwrite("0123456789ABCDEFGHIJ", 1, 20, f); write(fd, "|", 1);
}
static void b_fpurge(FILE *f, int fd, long n) {
  (void)n; fputs("lost", f); fpurge(f); fputs("kept", f); write(fd, "|", 1);
}

static int child_main(const char *m, const char *arg) {
  (void)arg;
  if (!strcmp(m, "threshold_file")) { thresholds("file"); return 0; }
  if (!strcmp(m, "threshold_pipe")) { thresholds("pipe"); return 0; }
  static char out[40000];
  if (!strcmp(m, "custom_buffer_100")) {
    static const long ns[] = {1, 99, 100, 101, 199, 200, 250};
    for (size_t i = 0; i < sizeof ns / sizeof *ns; i++) { trial("file", "w", b_custom, ns[i], out, sizeof out); say("%ld:%ld ", ns[i], marker_pos(out)); }
    say("\n"); return 0;
  }
  struct { const char *name; body_fn fn; const char *kind; } bodies[] = {
    {"line_buffered", b_line, "file"}, {"unbuffered", b_unbuf, "file"}, {"fflush_order", b_fflush, "file"},
    {"fseek_flushes", b_fseek_flush, "file"}, {"setbuf_null", b_setbuf_null, "file"},
    {"setlinebuf", b_setlinebuf, "file"}, {"setbuffer_16", b_setbuffer, "file"}, {"fpurge", b_fpurge, "file"},
    {"line_buffered_pipe", b_line, "pipe"}};
  for (size_t i = 0; i < sizeof bodies / sizeof *bodies; i++)
    if (!strcmp(m, bodies[i].name)) { trial(bodies[i].kind, "w", bodies[i].fn, 0, out, sizeof out); say("%s\n", out); return 0; }

  if (!strcmp(m, "stdout_pipe_is_buffered")) { printf("a"); write(1, "b", 1); printf("c"); return 0; }
  if (!strcmp(m, "stderr_unbuffered")) { fprintf(stderr, "e"); write(2, "|", 1); fprintf(stderr, "f"); return 0; }
  if (!strcmp(m, "stdout_stderr_order")) { printf("o1 "); fprintf(stderr, "e1 "); printf("o2 "); fprintf(stderr, "e2 "); return 0; }
  if (!strcmp(m, "puts_putchar_buffered")) { puts("p"); putchar('q'); write(1, "|", 1); fputs("r", stdout); return 0; }
  if (!strcmp(m, "exit_flushes_exit")) { printf("by exit"); exit(3); }
  if (!strcmp(m, "exit_skips_underscore_exit")) { printf("lost"); write(1, "|", 1); _exit(0); }
  if (!strcmp(m, "return_from_main_flushes")) { printf("by return"); return 4; }
  if (!strcmp(m, "setvbuf_stdout_unbuffered")) { setvbuf(stdout, NULL, _IONBF, 0); printf("a"); write(1, "|", 1); printf("b"); return 0; }
  if (!strcmp(m, "setvbuf_stdout_line")) { setvbuf(stdout, NULL, _IOLBF, 0); printf("a\nb"); write(1, "|", 1); return 0; }
  if (!strcmp(m, "setvbuf_results")) {
    FILE *f = tmpfile(); char b[64];
    errno = 0; int r1 = setvbuf(f, b, 7, sizeof b); int e1 = errno;
    errno = 0; int r2 = setvbuf(f, b, _IOFBF, 0); int e2 = errno;
    errno = 0; int r3 = setvbuf(f, NULL, _IOFBF, 0); int e3 = errno;
    fputs("x", f);
    errno = 0; int r4 = setvbuf(f, b, _IOFBF, sizeof b); int e4 = errno;
    say("badmode=%d/%d size0=%d/%d null=%d/%d after_io=%d/%d\n", r1, e1, r2, e2, r3, e3, r4, e4); return 0;
  }
  if (!strcmp(m, "fflush_return_values")) {
    int rfd0 = open("/tmp/khsb_r", O_CREAT | O_RDWR, 0600); write(rfd0, "x", 1); close(rfd0); FILE *r = fopen("/tmp/khsb_r", "r"); int a = fflush(r); unlink("/tmp/khsb_r");
    int fd = open("/tmp/khsb_ro", O_CREAT | O_WRONLY, 0600); FILE *w = fdopen(fd, "w"); fputs("x", w); close(fd);
    errno = 0; int b2 = fflush(w); int e = errno; unlink("/tmp/khsb_ro");
    say("read_stream=%d closed_fd=%d errno=%d ferror=%d\n", a, b2, e, ferror(w) != 0); return 0;
  }
  if (!strcmp(m, "read_block_and_ftell")) {
    char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path); write(fd, "line1\nline2\nline3\n", 18); lseek(fd, 0, SEEK_SET);
    FILE *f = fdopen(fd, "r"); char b[32]; fgets(b, sizeof b, f);
    say("got=%s ftell=%ld fd_pos=%ld\n", strtok(b, "\n"), ftell(f), (long)lseek(fd, 0, SEEK_CUR));
    unlink(path); return 0;
  }
  if (!strcmp(m, "pipe_read_slurps")) {
    int p[2]; pipe(p); write(p[1], "first\nsecond\nthird\n", 19);
    FILE *f = fdopen(p[0], "r"); char b[32]; fgets(b, sizeof b, f);
    fcntl(p[0], F_SETFL, O_NONBLOCK); char rest[64]; ssize_t n = read(p[0], rest, sizeof rest);
    say("raw_left=%zd\n", n); return 0;
  }
  if (!strcmp(m, "ungetc_depth")) {
    FILE *f = tmpfile(); fputs("xyz", f); rewind(f);
    int ok = 0; for (int i = 0; i < 40; i++) if (ungetc('A' + (i % 26), f) != EOF) ok++;
    say("ungetc_ok=%d\n", ok); return 0;
  }
  if (!strcmp(m, "eof_is_sticky")) {
    char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path); write(fd, "ab", 2); lseek(fd, 0, SEEK_SET);
    FILE *f = fdopen(fd, "r"); char b[8]; fgets(b, sizeof b, f); int c1 = fgetc(f);
    write(fd, "cd", 2); lseek(fd, 2, SEEK_SET); /* more data now exists past the old end */
    int c2 = fgetc(f); int eof = feof(f); clearerr(f); int c3 = fgetc(f);
    say("c1=%d c2=%d feof=%d after_clearerr=%d\n", c1, c2, eof, c3); unlink(path); return 0;
  }
  if (!strcmp(m, "write_then_read_rplus")) {
    char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path); FILE *f = fdopen(fd, "r+");
    fputs("hello world", f); fseek(f, 6, SEEK_SET); char b[16] = {0}; fgets(b, sizeof b, f);
    say("read=%s\n", b); unlink(path); return 0;
  }
  if (!strcmp(m, "append_mode")) {
    char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path); write(fd, "0123456789", 10); close(fd);
    FILE *f = fopen(path, "a"); fputs("AB", f); int fd2 = open(path, O_WRONLY | O_APPEND); write(fd2, "Z", 1); close(fd2); fclose(f);
    char b[32] = {0}; int r = open(path, O_RDONLY); read(r, b, 31); say("%s\n", b); unlink(path); return 0;
  }
  if (!strcmp(m, "fread_fwrite_counts")) {
    FILE *f = tmpfile(); size_t w = fwrite("abcdefghij", 3, 3, f); rewind(f);
    char b[20] = {0}; size_t r = fread(b, 4, 5, f);
    say("w=%zu r=%zu b=%s feof=%d\n", w, r, b, feof(f) != 0); return 0;
  }
  if (!strcmp(m, "write_to_readonly")) {
    int rfd0 = open("/tmp/khsb_r", O_CREAT | O_RDWR, 0600); write(rfd0, "x", 1); close(rfd0); FILE *f = fopen("/tmp/khsb_r", "r"); unlink("/tmp/khsb_r"); errno = 0; int r = fputs("x", f); int e = errno; int err = ferror(f) != 0;
    say("fputs=%d errno=%d ferror=%d\n", r, e, err); return 0;
  }
  if (!strcmp(m, "read_from_writeonly")) {
    FILE *f = tmpfile(); FILE *w = fdopen(dup(fileno(f)), "w"); errno = 0; int c = fgetc(w); int e = errno;
    say("fgetc=%d errno=%d ferror=%d\n", c, e, ferror(w) != 0); return 0;
  }
  if (!strcmp(m, "ftell_with_pending")) {
    char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path); FILE *f = fdopen(fd, "w");
    fputs("12345", f); long t = ftell(f); struct stat st; fstat(fd, &st);
    say("ftell=%ld on_disk=%lld\n", t, (long long)st.st_size); unlink(path); return 0;
  }
  if (!strcmp(m, "fgets_semantics")) {
    FILE *f = tmpfile(); fputs("ab\ncd", f); rewind(f); char b[8];
    char *a = fgets(b, 1, f); int one = a != NULL;
    char *c = fgets(b, 2, f); int two = c && b[0] == 'a' && b[1] == 0;
    char *d = fgets(b, 8, f); char *e = fgets(b, 8, f); char *g = fgets(b, 8, f);
    say("n1_null=%d n2=%d line=%d last=%d eof_null=%d\n", !one, two, d && !strcmp(d, "b\n"), e && !strcmp(e, "cd"), g == NULL); return 0;
  }
  if (!strcmp(m, "getline_basic")) {
    FILE *f = tmpfile(); fputs("one\ntwo", f); rewind(f); char *l = NULL; size_t cap = 0;
    ssize_t a = getline(&l, &cap, f); ssize_t b = getline(&l, &cap, f); ssize_t c = getline(&l, &cap, f);
    say("%zd %zd %zd\n", a, b, c); return 0;
  }
  if (!strcmp(m, "freopen_flushes")) {
    char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path); FILE *f = fdopen(fd, "w"); fputs("pending", f);
    FILE *g = freopen("/dev/null", "w", f); char b[32] = {0}; int r = open(path, O_RDONLY); read(r, b, 31);
    say("file=%s same=%d\n", b, g == f); unlink(path); return 0;
  }
  if (!strcmp(m, "fclose_flushes")) {
    char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path); FILE *f = fdopen(fd, "w"); fputs("data", f);
    struct stat st; fstat(fd, &st); long before = (long)st.st_size; fclose(f);
    int r = open(path, O_RDONLY); fstat(r, &st); say("before=%ld after=%lld\n", before, (long long)st.st_size); unlink(path); return 0;
  }
  if (!strcmp(m, "fflush_null_all")) {
    char p1[] = "/tmp/khsbXXXXXX", p2[] = "/tmp/khsbXXXXXX"; int a = mkstemp(p1), b = mkstemp(p2);
    FILE *fa = fdopen(a, "w"), *fb = fdopen(b, "w"); fputs("AA", fa); fputs("BBB", fb); fflush(NULL);
    struct stat s1, s2; fstat(a, &s1); fstat(b, &s2); say("%lld %lld\n", (long long)s1.st_size, (long long)s2.st_size);
    unlink(p1); unlink(p2); return 0;
  }
  if (!strcmp(m, "fprintf_buffered")) { fprintf(stdout, "x%d", 1); write(1, "|", 1); fprintf(stdout, "y\n"); return 0; }
  if (!strcmp(m, "large_fwrite_passthrough")) {
    static char big[100000]; memset(big, 'k', sizeof big); char path[] = "/tmp/khsbXXXXXX"; int fd = mkstemp(path);
    FILE *f = fdopen(fd, "w"); fwrite(big, 1, sizeof big, f); struct stat st; fstat(fd, &st);
    say("on_disk_before_flush>=65536:%d\n", st.st_size >= 65536); unlink(path); return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child_main(argv[1], argc > 2 ? argv[2] : "");
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {"threshold_file", "threshold_pipe", "custom_buffer_100", "line_buffered",
    "line_buffered_pipe", "unbuffered", "fflush_order", "fseek_flushes", "setbuf_null", "setlinebuf",
    "setbuffer_16", "fpurge", "stdout_pipe_is_buffered", "stderr_unbuffered", "stdout_stderr_order",
    "puts_putchar_buffered", "exit_flushes_exit", "exit_skips_underscore_exit", "return_from_main_flushes",
    "setvbuf_stdout_unbuffered", "setvbuf_stdout_line", "setvbuf_results", "fflush_return_values",
    "read_block_and_ftell", "pipe_read_slurps", "ungetc_depth", "eof_is_sticky", "write_then_read_rplus",
    "append_mode", "fread_fwrite_counts", "write_to_readonly", "read_from_writeonly", "ftell_with_pending",
    "fgets_semantics", "getline_basic", "freopen_flushes", "fclose_flushes", "fflush_null_all",
    "fprintf_buffered", "large_fwrite_passthrough", NULL};
  for (int i = 0; modes[i]; i++) run_self(modes[i], "");
  printf("\n  ]\n}\n");
  return 0;
}
