/* Oracle scenario (wstr): wide strings and memory, multibyte conversion with state,
 * wide stdio, signal sets, math helpers, uuid text, perror. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <locale.h>
#include <math.h>
#include <uuid/uuid.h>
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



static void showw(const char *tag, const wchar_t *w, size_t n) {
  P("%s:", tag);
  for (size_t i = 0; i < n; i++) P(" %lx", (unsigned long)w[i]);
  P("\n");
}
/* Keep the compiler from folding calls on literals: the probe asks the library. */
__attribute__((noinline)) static const wchar_t *opaque(const wchar_t *p) { volatile const wchar_t *v = p; return (const wchar_t *)v; }
#define W(s) opaque(L##s)

static void s_wcs(void) {
  wchar_t a[40], b[40];
  P("wcslen %zu %zu %zu\n", wcslen(W("")), wcslen(W("abc")), wcslen(W("héllo 世界")));
  wcscpy(a, W("hello"));
  P("wcscpy ret-same %d\n", wcscpy(b, a) == b);
  wcscat(a, W(" world"));
  showw("wcscat", a, wcslen(a) + 1);
  wmemset(b, 0x7f, 10);
  P("wcsncpy ret-same %d\n", wcsncpy(b, W("ab"), 6) == b);
  showw("wcsncpy pad", b, 8);
  wmemset(b, 0x7f, 10);
  wcsncpy(b, W("abcdef"), 3);
  showw("wcsncpy trunc", b, 5);
  wcscpy(b, W("xy"));
  wcsncat(b, W("12345"), 3);
  showw("wcsncat", b, 7);
  P("wcscmp %d %d %d %d\n", wcscmp(W("a"), W("a")) == 0, wcscmp(W("a"), W("b")) < 0, wcscmp(W("b"), W("a")) > 0, wcscmp(W("ab"), W("a")) > 0);
  P("wcscmp big %d %d\n", wcscmp(W("\xffff"), W("a")) > 0, wcscmp(W("\U00010000"), W("\xffff")) > 0);
  P("wcscmp result %d %d %d\n", wcscmp(W("a"), W("c")), wcscmp(W("c"), W("a")), wcscmp(W("abc"), W("abd")));
  P("wcsncmp %d %d %d\n", wcsncmp(W("abcd"), W("abxx"), 2), wcsncmp(W("abcd"), W("abxx"), 3) < 0, wcsncmp(W("a"), W("b"), 0));
  P("wcscoll %d %d %d\n", wcscoll(W("a"), W("a")), wcscoll(W("a"), W("b")) < 0, wcscoll(W("b"), W("a")) > 0);
  const wchar_t *s = W("hello world");
  P("wcschr %ld %ld %ld\n", (long)(wcschr(s, L'o') - s), (long)(wcschr(s, L'\0') - s), wcschr(s, L'z') == NULL ? -1L : 0L);
  P("wcsrchr %ld %ld %ld\n", (long)(wcsrchr(s, L'o') - s), (long)(wcsrchr(s, L'\0') - s), wcsrchr(s, L'z') == NULL ? -1L : 0L);
  P("wcsstr %ld %ld %ld %ld\n", (long)(wcsstr(s, W("wor")) - s), (long)(wcsstr(s, W("")) - s), wcsstr(s, W("xyz")) == NULL ? -1L : 0L, (long)(wcsstr(s, W("d")) - s));
  P("wcsspn %zu %zu %zu\n", wcsspn(W("aabbcc"), W("ab")), wcsspn(W("xyz"), W("ab")), wcscspn(W("hello"), W("lo")));
  P("wcspbrk %ld %d\n", (long)(wcspbrk(s, W("wr")) - s), wcspbrk(s, W("xyz")) == NULL);
  wchar_t tok[] = L"a,b;;c";
  wchar_t *save, *t = wcstok(tok, W(",;"), &save);
  while (t) { P("tok %ls\n", t); t = wcstok(NULL, W(",;"), &save); }
  P("wcsdup %ls\n", wcsdup(W("dup")));
  P("wcslcpy %zu %zu\n", wcslcpy(a, W("abcdefgh"), 4), wcslcat(a, W("xyz"), 6));
  showw("wcslcpy buf", a, 6);
  P("wcswidth %d %d %d %d\n", wcswidth(W("abc"), 3), wcswidth(W("abc"), 2), wcswidth(W("世界"), 2), wcswidth(W("a\x01"), 2));
  P("wcswidth zero %d %d\n", wcswidth(W(""), 5), wcswidth(W("abc"), 0));
  P("wcwidth %d %d %d %d\n", wcwidth(L'a'), wcwidth(0), wcwidth(7), wcwidth(0x300));
}

static void s_wmem(void) {
  wchar_t a[10], b[10];
  for (int i = 0; i < 10; i++) a[i] = (wchar_t)(100 + i);
  P("wmemcpy ret %d\n", wmemcpy(b, a, 5) == b);
  showw("wmemcpy", b, 5);
  wmemmove(a + 2, a, 5);
  showw("wmemmove fwd", a, 8);
  for (int i = 0; i < 10; i++) a[i] = (wchar_t)(100 + i);
  wmemmove(a, a + 3, 5);
  showw("wmemmove back", a, 8);
  P("wmemchr %ld %d\n", (long)(wmemchr(a, 105, 8) - a), wmemchr(a, 999, 8) == NULL);
  P("wmemchr zero %d\n", wmemchr(a, a[0], 0) == NULL);
  P("wmemcmp %d %d %d %d\n", wmemcmp(a, a, 5), wmemcmp(a, a + 1, 3) < 0, wmemcmp(a + 1, a, 3) > 0, wmemcmp(a, a + 1, 0));
  wchar_t x[2] = {0x7fffffff, 0}, y[2] = {-1, 0};
  P("wmemcmp sign %d\n", wmemcmp(x, y, 1));
  P("wmemset %d\n", wmemset(b, 9, 3) == b);
  showw("wmemset", b, 4);
  P("wcscmp signed %d\n", wcscmp(y, x));
}

static void s_conv(void) {
  setlocale(LC_CTYPE, "C");
  P("C btowc %lx %lx %lx\n", (unsigned long)btowc('a'), (unsigned long)btowc(0xe9), (unsigned long)btowc(EOF));
  P("C wctob %d %d %d\n", wctob(L'a'), wctob(0xe9), wctob(0x100));
  setlocale(LC_CTYPE, "en_US.UTF-8");
  P("U8 btowc %lx %lx %lx %lx\n", (unsigned long)btowc('a'), (unsigned long)btowc(0xe9), (unsigned long)btowc(0), (unsigned long)btowc(EOF));
  P("U8 wctob %d %d %d %d\n", wctob(L'a'), wctob(0xe9), wctob(0x4e16), wctob(0));
  mbstate_t st;
  memset(&st, 0, sizeof st);
  P("mbsinit %d %d\n", mbsinit(&st), mbsinit(NULL));
  P("mbrlen %zd", mbrlen("a", 1, &st));
  P(" %zd", mbrlen("\xe4\xb8\x96", 3, &st));
  P(" %zd", mbrlen("", 1, &st));
  P(" %zd", mbrlen("\xe4\xb8", 2, &st));
  P(" insttate %d", mbsinit(&st));
  P(" %zd", mbrlen("\x96", 1, &st));
  P(" %zd err %d\n", mbrlen("\xff", 1, &st), errno == EILSEQ);
  memset(&st, 0, sizeof st);
  P("mbrlen zero-n %zd\n", mbrlen("a", 0, &st));
  wchar_t w = 0;
  P("mbtowc %d", mbtowc(&w, "\xc3\xa9", 4)); P(" %lx", (unsigned long)w);
  P(" %d", mbtowc(&w, "", 1)); P(" %d", mbtowc(&w, "\xff", 1)); P(" %d", mbtowc(&w, "\xe4\xb8", 2));
  P(" %d", mbtowc(&w, "x", 0)); P(" null:%d", mbtowc(NULL, "x", 1)); P(" reset:%d\n", mbtowc(NULL, NULL, 0));
  char out[8];
  memset(out, 0x55, sizeof out);
  P("wctomb %d", wctomb(out, 0xe9)); P(" %02x%02x", (unsigned char)out[0], (unsigned char)out[1]);
  P(" %d", wctomb(out, 0x10000)); P(" %d", wctomb(out, 0x110000)); P(" %d", wctomb(out, 0xd800));
  P(" %d", wctomb(out, 0)); P(" null:%d\n", wctomb(NULL, 0));
  const char *src = "h\xc3\xa9llo";
  wchar_t dst[8];
  memset(&st, 0, sizeof st);
  const char *p = src;
  size_t n = mbsrtowcs(dst, &p, 8, &st);
  P("mbsrtowcs %zd src-null %d\n", (ssize_t)n, p == NULL);
  showw("dst", dst, n + 1);
  p = src;
  n = mbsrtowcs(dst, &p, 2, &st);
  P("mbsrtowcs limited %zd advanced %ld\n", (ssize_t)n, (long)(p - src));
  p = src;
  n = mbsrtowcs(NULL, &p, 0, &st);
  P("mbsrtowcs count %zd unchanged %d\n", (ssize_t)n, p == src);
  const char *bad = "ab\xffzz";
  p = bad;
  n = mbsrtowcs(dst, &p, 8, &st);
  P("mbsrtowcs bad %zd stopped-at %ld errno %d\n", (ssize_t)n, (long)(p - bad), errno == EILSEQ);
  const wchar_t *ws = L"hé世";
  char mb[16];
  memset(&st, 0, sizeof st);
  const wchar_t *q = ws;
  n = wcsrtombs(mb, &q, 16, &st);
  P("wcsrtombs %zd q-null %d bytes", (ssize_t)n, q == NULL);
  for (size_t i = 0; i <= n && i < 8; i++) P(" %02x", (unsigned char)mb[i]);
  P("\n");
  q = ws;
  n = wcsrtombs(mb, &q, 3, &st);
  P("wcsrtombs limited %zd advanced %ld\n", (ssize_t)n, (long)(q - ws));
}

static void s_widestdio(void) {
  setlocale(LC_CTYPE, "en_US.UTF-8");
  char path[64];
  snprintf(path, sizeof path, "/tmp/khwstr-oracle");
  FILE *f = fopen(path, "w");
  P("fputwc %lx %lx %lx\n", (unsigned long)fputwc(L'a', f), (unsigned long)fputwc(0xe9, f), (unsigned long)fputwc(0x4e16, f));
  P("putwc %lx\n", (unsigned long)putwc(L'z', f));
  P("fputws %d\n", fputws(L"\U0001F600!", f) >= 0);
  P("orientation %d\n", fwide(f, 0));
  fclose(f);
  f = fopen(path, "r");
  long size = 0;
  fseek(f, 0, SEEK_END); size = ftell(f); fseek(f, 0, SEEK_SET);
  P("bytes %ld\n", size);
  wint_t c;
  P("fgetwc");
  while ((c = fgetwc(f)) != WEOF) P(" %lx", (unsigned long)c);
  P("\n");
  P("eof %d err %d\n", feof(f) != 0, ferror(f) != 0);
  rewind(f);
  c = getwc(f);
  P("getwc %lx\n", (unsigned long)c);
  P("ungetwc %lx\n", (unsigned long)ungetwc(0x4e16, f));
  P("after unget %lx %lx\n", (unsigned long)getwc(f), (unsigned long)getwc(f));
  P("ungetwc WEOF %lx\n", (unsigned long)ungetwc(WEOF, f));
  wchar_t line[8];
  rewind(f);
  P("fgetws %d len %zu\n", fgetws(line, 4, f) != NULL, wcslen(line));
  showw("line", line, wcslen(line));
  fclose(f);
  f = fopen(path, "w");
  fputc('x', f);
  P("mixed fputwc %lx\n", (unsigned long)fputwc(L'y', f));
  fclose(f);
  f = fopen(path, "w");
  fwrite("\xff\xfe", 1, 2, f);
  fclose(f);
  f = fopen(path, "r");
  errno = 0;
  c = fgetwc(f);
  P("invalid %lx errno %d\n", (unsigned long)c, errno == EILSEQ);
  fclose(f);
  unlink(path);
}

static void s_sigset(void) {
  sigset_t s;
  P("sigemptyset %d", sigemptyset(&s));
  P(" empty %d", sigismember(&s, SIGINT));
  P(" add %d", sigaddset(&s, SIGINT)); P(" %d", sigaddset(&s, SIGTERM));
  P(" member %d %d %d", sigismember(&s, SIGINT), sigismember(&s, SIGTERM), sigismember(&s, SIGHUP));
  P(" del %d", sigdelset(&s, SIGINT)); P(" now %d\n", sigismember(&s, SIGINT));
  P("sigfillset %d", sigfillset(&s));
  P(" all %d %d %d %d\n", sigismember(&s, SIGHUP), sigismember(&s, SIGKILL), sigismember(&s, SIGUSR2), sigismember(&s, 31));
  errno = 0;
  P("bad %d err %d", sigaddset(&s, 0), errno == EINVAL);
  errno = 0; P(" %d err %d", sigaddset(&s, 32), errno == EINVAL);
  errno = 0; P(" %d err %d", sigaddset(&s, -1), errno == EINVAL);
  errno = 0; P(" %d err %d", sigdelset(&s, 99), errno == EINVAL);
  errno = 0; P(" %d err %d", sigismember(&s, 0), errno == EINVAL);
  errno = 0; P(" %d err %d\n", sigismember(&s, 65), errno == EINVAL);
  unsigned int raw;
  sigemptyset(&s); sigaddset(&s, SIGINT); sigaddset(&s, SIGSEGV); sigaddset(&s, 31);
  memcpy(&raw, &s, sizeof raw);
  P("raw %08x size %zu\n", raw, sizeof s);
  sigfillset(&s);
  memcpy(&raw, &s, sizeof raw);
  P("raw full %08x\n", raw);
}

static void s_math(void) {
  P("imaxabs %jd %jd %jd %jd\n", imaxabs(-5), imaxabs(5), imaxabs(0), imaxabs(INTMAX_MIN + 1));
  P("log2 %.17g %.17g %.17g %.17g\n", log2(8.0), log2(1.0), log2(10.0), log2(0.5));
  P("log2 special %.17g %.17g %.17g %d\n", log2(0.0), log2(-1.0), log2(INFINITY), isnan(log2(NAN)));
  P("log10 %.17g %.17g %.17g %.17g\n", log10(1000.0), log10(1.0), log10(2.0), log10(0.001));
  P("log10 special %.17g %.17g %.17g\n", log10(0.0), log10(-1.0), log10(INFINITY));
  double ip;
  P("modf %.17g", modf(3.75, &ip)); P(" %.17g", ip);
  P(" %.17g", modf(-3.75, &ip)); P(" %.17g", ip);
  P(" %.17g", modf(5.0, &ip)); P(" %.17g", ip);
  P(" %.17g", modf(INFINITY, &ip)); P(" %.17g", ip);
  P(" %d", isnan(modf(NAN, &ip))); P(" %d", isnan(ip));
  double z = modf(-0.0, &ip); P(" signs %d %d\n", signbit(z) != 0, signbit(ip) != 0);
  errno = 0; log2(0.0); P("errno log2(0) %d\n", errno);
  errno = 0; log10(-1.0); P("errno log10(-1) %d\n", errno);
  P("log2 exact %d %d\n", log2(1024.0) == 10.0, log2(0x1p-1074) == -1074.0);
  P("log10 ranges %.17g %.17g\n", log10(1e300), log10(5e-324));
}

static double from_bits(unsigned long long b) { double d; memcpy(&d, &b, 8); return d; }

static void s_logsweep(void) {
  /* Bit patterns of log2/log10 over many arguments, as hashes. */
  unsigned long long h2 = 1469598103934665603ULL, h10 = h2;
  unsigned long long state = 88172645463325252ULL;
  for (int i = 0; i < 20000; i++) {
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    unsigned long long mant = state & 0x000fffffffffffffULL;
    double x;
    if (i % 4 == 0) x = from_bits(mant | ((unsigned long long)(1023 + (int)(state >> 52) % 200 - 100) << 52));
    else if (i % 4 == 1) x = (double)(i + 1) * 0.37;
    else if (i % 4 == 2) x = 1.0 + (double)(state >> 40) / 1e9;
    else x = from_bits(mant | ((unsigned long long)(1 + (state >> 52) % 2046) << 52));
    double a = log2(x), b = log10(x);
    /* macOS is within one unit in the last place, not always the nearest one:
     * compare 14 significant digits. */
    char ta[40], tb[40];
    snprintf(ta, sizeof ta, "%.14g", a); snprintf(tb, sizeof tb, "%.14g", b);
    for (char *c = ta; *c; c++) h2 = (h2 ^ (unsigned char)*c) * 1099511628211ULL;
    for (char *c = tb; *c; c++) h10 = (h10 ^ (unsigned char)*c) * 1099511628211ULL;
  }
  P("log2 hash %016llx\nlog10 hash %016llx\n", h2, h10);
  int exact2 = 0;
  for (int k = -1022; k <= 1023; k++) if (log2(from_bits((unsigned long long)(k + 1023) << 52)) == (double)k) exact2++;
  P("exact powers %d\n", exact2);
  for (int i = 0; i < 40; i++) {
    double x = from_bits(0x3ff0000000000000ULL + (unsigned long long)i * 0x0000123456789abcULL);
    double a = log2(x), b = log10(x);
    P("%d %.15g %.15g\n", i, a, b);
  }
}

static void s_uuid(void) {
  uuid_t u;
  for (int i = 0; i < 16; i++) u[i] = (unsigned char)(i * 17 + 0xab);
  char s[40];
  memset(s, 'x', sizeof s);
  uuid_unparse(u, s);
  P("unparse %s len %zu\n", s, strlen(s));
  uuid_unparse_upper(u, s);
  P("upper %s\n", s);
  uuid_unparse_lower(u, s);
  P("lower %s\n", s);
  uuid_t z;
  uuid_clear(z);
  uuid_unparse(z, s);
  P("clear %s null %d\n", s, uuid_is_null(z));
  uuid_t p;
  P("parse %d", uuid_parse("12345678-9abc-def0-1234-56789abcdef0", p));
  P(" %d", memcmp(p, (unsigned char[]){0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0}, 16));
  P(" bad %d %d %d\n", uuid_parse("not-a-uuid", p), uuid_parse("12345678-9abc-def0-1234-56789abcdeg0", p), uuid_parse("", p));
  uuid_t r1, r2;
  uuid_generate_random(r1); uuid_generate_random(r2);
  P("random version %d variant %d differ %d\n", r1[6] >> 4, r1[8] >> 6, memcmp(r1, r2, 16) != 0);
  uuid_generate(r1);
  P("generate version %d variant %d\n", r1[6] >> 4, r1[8] >> 6);
  uuid_t c1, c2;
  memset(c1, 1, 16); memset(c2, 2, 16);
  P("compare %d %d %d\n", uuid_compare(c1, c2) < 0, uuid_compare(c2, c1) > 0, uuid_compare(c1, c1));
  uuid_copy(c2, c1);
  P("copy %d\n", memcmp(c1, c2, 16));
}

static void s_perror(void) {
  errno = ENOENT;
  fflush(stderr);
  dup2(outfd, 2);
  perror("prefix");
  errno = EACCES; perror(NULL);
  errno = 0; perror("zero");
  errno = 9999; perror("big");
  errno = EINVAL; perror("");
}

int main(void) {
  printf("{\n  \"wstr\": [");
  run("wcs", s_wcs, 10);
  run("wmem", s_wmem, 10);
  run("conv", s_conv, 10);
  run("wide-stdio", s_widestdio, 10);
  run("sigset", s_sigset, 10);
  run("math", s_math, 10);
  run("logsweep", s_logsweep, 20);
  run("uuid", s_uuid, 10);
  run("perror", s_perror, 10);
  printf("\n  ]\n}\n");
  return 0;
}
