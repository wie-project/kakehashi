/* Oracle scenario (chk_progname): fortified ___stpncpy_chk, ___strlcat_chk,
 * ___strncat_chk bounds checks and _NSGetProgname. */
#define _DARWIN_C_SOURCE
#include <crt_externs.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char *__stpncpy_chk(char *dst, const char *src, size_t len, size_t dstlen);
extern size_t __strlcat_chk(char *dst, const char *src, size_t dstsize, size_t dstlen);
extern char *__strncat_chk(char *dst, const char *src, size_t n, size_t dstlen);

static int outfd = -1;
static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  char line[2048];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  if (n > (int)sizeof line - 1) n = (int)sizeof line - 1;
  if (n > 0) write(outfd, line, (size_t)n);
}

static void run(const char *name, void (*fn)(void), unsigned limit) {
  static int first = 1;
  int p[2];
  if (pipe(p) != 0) exit(1);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    close(p[0]);
    outfd = p[1];
    alarm(limit);
    fn();
    _exit(0);
  }
  close(p[1]);
  static char buf[16384];
  size_t n = 0;
  ssize_t r;
  while (n < sizeof buf && (r = read(p[0], buf + n, sizeof buf - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0;
  waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)buf[i];
    if (c == '\n') printf("\\n");
    else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c);
    else putchar(c);
  }
  printf("\"");
  if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  else if (WEXITSTATUS(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  printf("}");
  first = 0;
}

static void dump_bytes(const char *label, const char *buf, size_t n, ptrdiff_t off) {
  P("%s: off=%td bytes=", label, off);
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)buf[i];
    if (c == 0) P("\\0");
    else if (c >= 0x20 && c <= 0x7e) P("%c", c);
    else P("\\x%02x", c);
  }
  P("\n");
}

static void s_stpncpy_ok(void) {
  char buf[16];
  char *r;

  memset(buf, 'X', sizeof buf);
  r = __stpncpy_chk(buf, "hi", 4, 8);
  dump_bytes("normal", buf, 6, r - buf);

  memset(buf, 'X', sizeof buf);
  r = __stpncpy_chk(buf, "abcdef", 3, 8);
  dump_bytes("trunc", buf, 6, r - buf);

  memset(buf, 'X', sizeof buf);
  r = __stpncpy_chk(buf, "a", 6, 8);
  dump_bytes("pad", buf, 8, r - buf);

  memset(buf, 'X', sizeof buf);
  r = __stpncpy_chk(buf, "abc", 5, 5);
  dump_bytes("exact", buf, 7, r - buf);

  memset(buf, 'X', sizeof buf);
  r = __stpncpy_chk(buf, "xyz", 0, 0);
  dump_bytes("zero", buf, 3, r - buf);

  memset(buf, 'X', sizeof buf);
  r = __stpncpy_chk(buf, "hi", 5, (size_t)-1);
  dump_bytes("unlim", buf, 7, r - buf);
}

static void s_stpncpy_ovf_long(void) {
  char buf[16];
  memset(buf, 'X', sizeof buf);
  (void)__stpncpy_chk(buf, "abcdef", 5, 4);
  P("survived\n");
}

static void s_stpncpy_ovf_short(void) {
  char buf[16];
  memset(buf, 'X', sizeof buf);
  (void)__stpncpy_chk(buf, "a", 5, 4);
  P("survived\n");
}

static void s_strlcat_ok(void) {
  char buf[16];
  size_t r;

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strlcat_chk(buf, "cd", 8, 8);
  P("normal: rc=%zu str=%s\n", r, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strlcat_chk(buf, "cdefg", 5, 5);
  P("trunc: rc=%zu str=%s\n", r, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "abcdef");
  r = __strlcat_chk(buf, "xy", 3, 6);
  P("dstsize_le_dlen: rc=%zu str=%s\n", r, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strlcat_chk(buf, "cd", 0, 0);
  P("zero: rc=%zu str=%s\n", r, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strlcat_chk(buf, "cdef", 5, (size_t)-1);
  P("unlim: rc=%zu str=%s\n", r, buf);
}

static void s_strlcat_ovf_fits(void) {
  char buf[16];
  strcpy(buf, "ab");
  (void)__strlcat_chk(buf, "cd", 10, 6);
  P("survived\n");
}

static void s_strlcat_ovf_empty(void) {
  char buf[16];
  strcpy(buf, "ab");
  (void)__strlcat_chk(buf, "", 10, 6);
  P("survived\n");
}

static void s_strlcat_ovf_unterm(void) {
  char buf[16];
  strcpy(buf, "abcdef");
  (void)__strlcat_chk(buf, "xy", 5, 3);
  P("survived\n");
}

static void s_strncat_ok(void) {
  char buf[16];
  char *r;

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strncat_chk(buf, "cd", 4, 8);
  P("normal: same=%d str=%s\n", r == buf, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strncat_chk(buf, "cdef", 2, 8);
  P("n_lt_src: same=%d str=%s\n", r == buf, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "abcd");
  r = __strncat_chk(buf, "xyz", 0, 5);
  P("n_zero: same=%d str=%s\n", r == buf, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strncat_chk(buf, "cd", 100, 5);
  P("exact: same=%d str=%s\n", r == buf, buf);

  memset(buf, 'X', sizeof buf);
  strcpy(buf, "ab");
  r = __strncat_chk(buf, "cdef", 3, (size_t)-1);
  P("unlim: same=%d str=%s\n", r == buf, buf);
}

static void s_strncat_ovf_plus1(void) {
  char buf[16];
  strcpy(buf, "ab");
  (void)__strncat_chk(buf, "cde", 100, 5);
  P("survived\n");
}

static void s_strncat_ovf_n_trunc(void) {
  char buf[16];
  strcpy(buf, "ab");
  (void)__strncat_chk(buf, "cdefg", 3, 5);
  P("survived\n");
}

static void s_strncat_ovf_n0(void) {
  char buf[16];
  strcpy(buf, "abcd");
  (void)__strncat_chk(buf, "x", 0, 4);
  P("survived\n");
}

static void s_strncat_ovf_zero_dstlen(void) {
  char buf[16];
  strcpy(buf, "");
  (void)__strncat_chk(buf, "", 0, 0);
  P("survived\n");
}

static void s_nsgetprogname(void) {
  char **p1 = _NSGetProgname();
  P("nonnull=%d\n", p1 != NULL);
  P("eq_initial=%d\n", p1 != NULL && *p1 != NULL && strcmp(*p1, getprogname()) == 0);

  setprogname("zzprog");
  char **p2 = _NSGetProgname();
  P("stable_1=%d\n", p1 == p2);
  P("after_plain=%s eq=%d\n", *p2, strcmp(*p2, getprogname()) == 0);

  setprogname("/a/b/mytool");
  char **p3 = _NSGetProgname();
  P("stable_2=%d\n", p1 == p3);
  P("after_path=%s eq=%d\n", *p3, strcmp(*p3, getprogname()) == 0);

  static char custom[] = "custom_prog";
  *p3 = custom;
  P("after_direct=%s\n", getprogname());
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  run("stpncpy_ok", s_stpncpy_ok, 5);
  run("stpncpy_ovf_long", s_stpncpy_ovf_long, 5);
  run("stpncpy_ovf_short", s_stpncpy_ovf_short, 5);
  run("strlcat_ok", s_strlcat_ok, 5);
  run("strlcat_ovf_fits", s_strlcat_ovf_fits, 5);
  run("strlcat_ovf_empty", s_strlcat_ovf_empty, 5);
  run("strlcat_ovf_unterm", s_strlcat_ovf_unterm, 5);
  run("strncat_ok", s_strncat_ok, 5);
  run("strncat_ovf_plus1", s_strncat_ovf_plus1, 5);
  run("strncat_ovf_n_trunc", s_strncat_ovf_n_trunc, 5);
  run("strncat_ovf_n0", s_strncat_ovf_n0, 5);
  run("strncat_ovf_zero_dstlen", s_strncat_ovf_zero_dstlen, 5);
  run("nsgetprogname", s_nsgetprogname, 5);
  printf("\n  ]\n}\n");
  return 0;
}
