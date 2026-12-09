/* Oracle scenario (fscanf): fscanf/vfscanf on streams: what is consumed and what is left. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <sys/resource.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <wchar.h>
#include <wctype.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

/* Output goes straight to the parent's pipe, so a scenario that crashes or hangs
 * still reports what it printed before. */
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

/* Each scenario runs in a child with a time limit, so a hang or a crash is a
 * result like any other. */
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





static FILE *mk(const char *text) {
  FILE *f = tmpfile();
  fputs(text, f);
  rewind(f);
  return f;
}
static void rest(FILE *f) {
  char b[64] = {0};
  size_t n = fread(b, 1, sizeof b - 1, f);
  P("rest '"); for (size_t i = 0; i < n; i++) { if (b[i] == '\n') P("\\n"); else P("%c", b[i]); } P("'\n");
}

static void s_ints(void) {
  FILE *f = mk("12 -7 0x1f 077 +5\nnext");
  int a = 0, b = 0, c = 0, d = 0, e = 0;
  P("r=%d ", fscanf(f, "%d %d %i %i %d", &a, &b, &c, &d, &e)); P("%d %d %d %d %d\n", a, b, c, d, e);
  rest(f);
  f = mk("42abc");
  a = 0; P("r=%d a=%d\n", fscanf(f, "%d", &a), a); rest(f);
  f = mk("abc");
  a = 7; P("r=%d a=%d\n", fscanf(f, "%d", &a), a); rest(f);
  f = mk("");
  a = 7; P("empty r=%d\n", fscanf(f, "%d", &a));
  f = mk("   \n  ");
  a = 7; P("blank r=%d\n", fscanf(f, "%d", &a));
  f = mk("123456789");
  a = 0; b = 0; P("width r=%d %d %d\n", fscanf(f, "%3d%2d", &a, &b), a, b); rest(f);
  f = mk("1 2 3");
  a = 0; P("suppress r=%d ", fscanf(f, "%*d %*d %d", &a)); P("%d\n", a);
  f = mk("-");
  a = 7; P("lone sign r=%d a=%d\n", fscanf(f, "%d", &a), a); rest(f);
  f = mk("99999999999");
  long long ll = 0; P("ll r=%d %lld\n", fscanf(f, "%lld", &ll), ll);
  f = mk("255 ff 777");
  unsigned u = 0, x = 0, o = 0; P("uxo r=%d %u %u %u\n", fscanf(f, "%u %x %o", &u, &x, &o), u, x, o);
}

static void s_floats(void) {
  FILE *f = mk("3.5 -2e3 .25 inf nan 0x1p3 1e 7");
  double a = 0, b = 0, c = 0, d = 0, e = 0, g = 0;
  P("r=%d ", fscanf(f, "%lf %lf %lf %lf %lf %lf", &a, &b, &c, &d, &e, &g));
  P("%g %g %g %g %d %g\n", a, b, c, d, e != e, g);
  rest(f);
  f = mk("1.5.5");
  a = 0; P("r=%d %g\n", fscanf(f, "%lf", &a), a); rest(f);
  f = mk("2.5e+");
  a = 0; P("r=%d %g\n", fscanf(f, "%lf", &a), a); rest(f);
  f = mk("12.5kg");
  float fl = 0; char u[8] = {0}; P("r=%d %g ", fscanf(f, "%f%7s", &fl, u), fl); P("%s\n", u);
}

static void s_strings(void) {
  FILE *f = mk("hello world  foo\nbar");
  char a[16] = {0}, b[16] = {0}, c[16] = {0}, d[16] = {0};
  P("r=%d %s|%s|%s|%s\n", fscanf(f, "%15s %15s %15s %15s", a, b, c, d), a, b, c, d);
  f = mk("abcdefgh");
  memset(a, 0, sizeof a); memset(b, 0, sizeof b);
  P("width r=%d %s|%s\n", fscanf(f, "%3s%3s", a, b), a, b); rest(f);
  f = mk("key=value;rest");
  memset(a, 0, sizeof a); memset(b, 0, sizeof b);
  P("set r=%d ", fscanf(f, "%[a-z]=%[^;]", a, b)); P("%s|%s\n", a, b); rest(f);
  f = mk("abc");
  P("c r=%d ", fscanf(f, "%c%c", &a[0], &a[1])); P("%c%c\n", a[0], a[1]); rest(f);
  f = mk("  xy");
  memset(a, 0, sizeof a); P("c3 r=%d '%s'\n", fscanf(f, "%3c", a), a);
  f = mk("   xy");
  memset(a, 0, sizeof a); P("space c r=%d '%.1s'\n", fscanf(f, " %c", a), a); rest(f);
  f = mk("]x");
  memset(a, 0, sizeof a); P("set ] r=%d '%s'\n", fscanf(f, "%[]x]", a), a);
  f = mk("");
  P("eof s r=%d\n", fscanf(f, "%s", a));
  f = mk("abc");
  P("nomatch set r=%d\n", fscanf(f, "%[0-9]", a)); rest(f);
}

static void s_literals(void) {
  FILE *f = mk("id:17 name=bob");
  int id = 0; char n[16] = {0};
  P("r=%d ", fscanf(f, "id:%d name=%15s", &id, n)); P("%d %s\n", id, n);
  f = mk("id:17");
  id = 0; P("mismatch r=%d id=%d\n", fscanf(f, "ix:%d", &id), id); rest(f);
  f = mk("a b");
  P("lit space r=%d\n", fscanf(f, "a   b")); rest(f);
  f = mk("%5");
  id = 0; P("pct r=%d id=%d\n", fscanf(f, "%%%d", &id), id);
  f = mk("12 34");
  int a = 0, b = 0, cnt = 0; P("n r=%d ", fscanf(f, "%d%n %d%n", &a, &cnt, &b, &id)); P("%d %d %d %d\n", a, cnt, b, id);
  f = mk("1,2,3");
  a = b = id = 0; P("commas r=%d %d %d %d\n", fscanf(f, "%d,%d,%d", &a, &b, &id), a, b, id);
}

static void s_lines(void) {
  FILE *f = mk("1 2\n3 4\n5");
  int a, b, total = 0, n = 0;
  while (fscanf(f, "%d %d", &a, &b) == 2) { total += a + b; n++; }
  P("pairs %d total %d feof %d ferror %d\n", n, total, feof(f) != 0, ferror(f) != 0);
  f = mk("x\ny\n");
  char l[8]; int k = 0;
  while (fscanf(f, "%7[^\n]%*c", l) == 1) { P("line '%s'\n", l); k++; }
  P("lines %d\n", k);
  f = mk("abc def");
  char w[8];
  P("pos before %ld ", ftell(f)); fscanf(f, "%7s", w); P("after %ld\n", ftell(f));
  P("next %c\n", fgetc(f));
  f = mk("77x");
  int v = 0; fscanf(f, "%d", &v); P("pushback %c ", fgetc(f)); P("then %d\n", fgetc(f));
}

static int vwrap(FILE *f, const char *fmt, ...) { va_list ap; va_start(ap, fmt); int r = vfscanf(f, fmt, ap); va_end(ap); return r; }
static void s_v(void) {
  FILE *f = mk("5 six");
  int a = 0; char s[8] = {0};
  P("vfscanf r=%d ", vwrap(f, "%d %7s", &a, s)); P("%d %s\n", a, s);
}

static void s_stdin(void) {
  int a = 0, b = 0;
  int p[2]; if (pipe(p) != 0) return;
  const char *in = "4 5\n x\nword\n";
  write(p[1], in, strlen(in)); close(p[1]); dup2(p[0], 0); close(p[0]);
  P("scanf r=%d ", scanf("%d %d", &a, &b)); P("%d %d\n", a, b);
  P("next %d\n", getchar());
  char s[16] = {0};
  P("scanf2 r=%d ", scanf("%15s", s)); P("%s\n", s);
  P("eof %d\n", scanf("%d", &a));
}

int main(void) {
  printf("{\n  \"fscanf\": [");
  run("ints", s_ints, 10);
  run("floats", s_floats, 10);
  run("strings", s_strings, 10);
  run("literals", s_literals, 10);
  run("lines", s_lines, 10);
  run("v", s_v, 10);
  run("stdin", s_stdin, 10);
  printf("\n  ]\n}\n");
  return 0;
}
