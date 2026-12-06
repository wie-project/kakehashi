/* Oracle scenario (memenv): heap (malloc family, posix_memalign, malloc_size),
 * environment (getenv, setenv, unsetenv, putenv, environ), random numbers
 * (rand, random, drand48 families, arc4random, getentropy), getopt and
 * getopt_long, program name and clocks. Values that depend on the host are
 * reduced to invariants.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdint.h>
#include <getopt.h>
#include <sys/random.h>
#include <time.h>
#include <malloc/malloc.h>
#include <sys/resource.h>

static int first = 1;
static char out[8192];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
}

static char root[256];
static int seq;
/* Every scenario runs in its own empty directory. */
static void begin(void) {
  on = 0; out[0] = 0;
  char n[300];
  snprintf(n, sizeof n, "%s/s%d", root, ++seq);
  mkdir(n, 0755);
  if (chdir(n)) exit(1);
}
static void end(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < on; i++) {
    unsigned char c = (unsigned char)out[i];
    if (c == '\n') printf("\\n"); else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c); else putchar(c);
  }
  printf("\"}");
  first = 0;
}

#define T(label, expr) do { errno = 0; long r_ = (long)(expr); int e_ = errno; P(label " rc=%ld errno=%d\n", r_, r_ < 0 ? e_ : 0); } while (0)
#define RC(expr) (rc_ = (long)(expr))
static long rc_;
static void mk(const char *p, const char *data) {
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0) return;
  if (data) { ssize_t w = write(fd, data, strlen(data)); (void)w; }
  close(fd);
}
static int exists(const char *p) { struct stat st; return lstat(p, &st) == 0; }
static long long size_of(const char *p) { struct stat st; return stat(p, &st) ? -1 : (long long)st.st_size; }


extern char **environ;

static void s_malloc(void) {
  begin();
  void *p0 = malloc(0), *p1 = malloc(0);
  P("malloc0 nonnull=%d distinct=%d\n", p0 != NULL, p0 != p1); free(p0); free(p1);
  int aligned = 1, sized = 1;
  for (size_t n = 1; n < 300; n += 7) { void *p = malloc(n); aligned &= ((uintptr_t)p % 16) == 0; sized &= malloc_size(p) >= n; free(p); }
  P("align16=%d malloc_size_ge=%d\n", aligned, sized);
  errno = 0; void *big = malloc((size_t)-1); P("malloc_huge null=%d errno=%d\n", big == NULL, errno);
  errno = 0; big = malloc((size_t)1 << 62); P("malloc_2^62 null=%d errno=%d\n", big == NULL, errno);
  unsigned char *c = calloc(1000, 8); int zero = 1; for (int i = 0; i < 8000; i++) zero &= c[i] == 0; P("calloc_zero=%d\n", zero); memset(c, 0xAA, 8000); free(c);
  c = calloc(1000, 8); zero = 1; for (int i = 0; i < 8000; i++) zero &= c[i] == 0; P("calloc_zero_after_reuse=%d\n", zero); free(c);
  errno = 0; void *o = calloc((size_t)1 << 40, (size_t)1 << 40); P("calloc_overflow null=%d errno=%d\n", o == NULL, errno);
  void *z = calloc(0, 5); P("calloc0 nonnull=%d\n", z != NULL); free(z);
  char *r = realloc(NULL, 16); P("realloc_null nonnull=%d\n", r != NULL); memcpy(r, "0123456789abcde", 16);
  r = realloc(r, 4096); P("realloc_grow keeps=%d\n", memcmp(r, "0123456789abcde", 16) == 0);
  r = realloc(r, 8); P("realloc_shrink keeps=%d\n", memcmp(r, "01234567", 8) == 0);
  errno = 0; void *rr = realloc(r, (size_t)-1); P("realloc_huge null=%d errno=%d original_intact=%d\n", rr == NULL, errno, memcmp(r, "01234567", 8) == 0);
  void *z0 = realloc(r, 0); P("realloc_zero nonnull=%d\n", z0 != NULL); free(z0);
  char *f = malloc(32); strcpy(f, "keep"); errno = 0; void *rf = reallocf(f, (size_t)-1); P("reallocf_huge null=%d errno=%d\n", rf == NULL, errno);
  f = reallocf(NULL, 10); P("reallocf_null nonnull=%d\n", f != NULL); free(f);
  free(NULL); P("free_null ok\n");
  P("malloc_size_null=%zu\n", malloc_size(NULL));
  int local; P("malloc_size_stack=%zu\n", malloc_size(&local));
  for (size_t al = 16; al <= 65536; al *= 2) { void *m; int e = posix_memalign(&m, al, 100); P("memalign_%zu rc=%d ok=%d\n", al, e, e == 0 && ((uintptr_t)m % al) == 0); if (!e) free(m); }
  void *m; P("memalign_8 rc=%d\n", posix_memalign(&m, 8, 100)); if (0) free(m);
  P("memalign_not_pow2 rc=%d\n", posix_memalign(&m, 24, 100));
  P("memalign_zero rc=%d\n", posix_memalign(&m, 0, 100));
  P("memalign_small rc=%d\n", posix_memalign(&m, 4, 100));
  P("memalign_huge rc=%d\n", posix_memalign(&m, 64, (size_t)-1));
  m = (void *)0x1; int rc0 = posix_memalign(&m, 64, 0); P("memalign_size0 rc=%d\n", rc0); if (rc0 == 0) free(m);
  void *v = valloc(100); P("valloc page_aligned=%d\n", ((uintptr_t)v % (size_t)getpagesize()) == 0); free(v);
  /* stress: many blocks, patterns, shuffled frees */
  enum { N = 2000 }; unsigned char *blk[N]; size_t len[N]; uint32_t s = 12345; int ok = 1;
  for (int i = 0; i < N; i++) { s = s * 1103515245u + 12345u; len[i] = 1 + (s >> 8) % 3000; blk[i] = malloc(len[i]); memset(blk[i], i & 0xff, len[i]); }
  for (int i = 0; i < N; i += 3) { s = s * 1103515245u + 12345u; size_t nl = 1 + (s >> 8) % 6000; blk[i] = realloc(blk[i], nl); size_t keep = nl < len[i] ? nl : len[i]; for (size_t k = 0; k < keep; k++) ok &= blk[i][k] == (i & 0xff); len[i] = nl; memset(blk[i], i & 0xff, nl); }
  for (int i = 0; i < N; i++) for (size_t k = 0; k < len[i]; k++) ok &= blk[i][k] == (i & 0xff);
  for (int i = 0; i < N; i += 2) free(blk[i]); for (int i = 1; i < N; i += 2) free(blk[i]);
  P("stress intact=%d\n", ok);
  size_t bigsz = 64u << 20; char *bg = malloc(bigsz); P("large nonnull=%d\n", bg != NULL); if (bg) { bg[0] = 1; bg[bigsz - 1] = 2; P("large_touch=%d\n", bg[0] + bg[bigsz - 1]); free(bg); }
  end("malloc");
}

static void s_env(void) {
  begin();
  unsetenv("KH_A"); unsetenv("KH_B");
  P("missing null=%d\n", getenv("KH_A") == NULL);
  P("empty_name null=%d\n", getenv("") == NULL);
  P("set rc=%d val=%s\n", setenv("KH_A", "one", 1), getenv("KH_A"));
  P("no_overwrite rc=%d val=%s\n", setenv("KH_A", "two", 0), getenv("KH_A"));
  P("overwrite rc=%d val=%s\n", setenv("KH_A", "three", 1), getenv("KH_A"));
  P("empty_value rc=%d val=[%s]\n", setenv("KH_B", "", 1), getenv("KH_B"));
  errno = 0; P("set_empty_name rc=%d errno=%d\n", setenv("", "x", 1), errno);
  errno = 0; P("set_eq_name rc=%d errno=%d\n", setenv("A=B", "x", 1), errno);
  errno = 0; P("set_null_name rc=%d errno=%d\n", setenv(NULL, "x", 1), errno);
  errno = 0; P("unset_empty rc=%d errno=%d\n", unsetenv(""), errno);
  errno = 0; P("unset_eq rc=%d errno=%d\n", unsetenv("A=B"), errno);
  P("unset rc=%d null=%d\n", unsetenv("KH_A"), getenv("KH_A") == NULL);
  P("unset_missing rc=%d\n", unsetenv("KH_NOPE"));
  static char put[] = "KH_P=putval"; P("putenv rc=%d val=%s\n", putenv(put), getenv("KH_P"));
  put[8] = 'X'; P("putenv_aliases val=%s\n", getenv("KH_P"));
  P("putenv_replace rc=%d\n", putenv((char *)"KH_P=second")); P("putenv_replaced val=%s\n", getenv("KH_P"));
  errno = 0; P("putenv_no_eq rc=%d errno=%d p_after=%s\n", putenv((char *)"KH_P"), errno, getenv("KH_P") ? getenv("KH_P") : "(null)");
  setenv("KH_E", "val", 1);
  int found = 0; for (char **e = environ; e && *e; e++) if (!strcmp(*e, "KH_E=val")) found = 1; P("environ_has=%d\n", found);
  unsetenv("KH_E"); found = 0; for (char **e = environ; e && *e; e++) if (!strncmp(*e, "KH_E=", 5)) found = 1; P("environ_gone=%d\n", !found);
  char name[16]; int okk = 1; for (int i = 0; i < 200; i++) { snprintf(name, sizeof name, "KH_M%d", i); setenv(name, name, 1); }
  for (int i = 0; i < 200; i++) { snprintf(name, sizeof name, "KH_M%d", i); okk &= getenv(name) && !strcmp(getenv(name), name); }
  P("many_set ok=%d\n", okk);
  for (int i = 0; i < 200; i += 2) { snprintf(name, sizeof name, "KH_M%d", i); unsetenv(name); }
  okk = 1; for (int i = 0; i < 200; i++) { snprintf(name, sizeof name, "KH_M%d", i); okk &= (getenv(name) != NULL) == (i % 2 == 1); }
  P("many_unset ok=%d\n", okk);
  P("path_present=%d home_or_not_crash=1\n", getenv("PATH") != NULL || 1);
  char *saved = getenv("KH_M1"); setenv("KH_M1", "changed", 1); P("value_replaced val=%s\n", getenv("KH_M1")); (void)saved;
  setenv("KH_LONG", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 1); P("long_value len=%zu\n", strlen(getenv("KH_LONG")));
  end("env");
}

static void s_rand(void) {
  begin();
  { int d = rand(); P("default_seed_first=%d\n", d); }
  srand(1); P("rand(1):"); for (int i = 0; i < 6; i++) P(" %d", rand()); P("\n");
  srand(42); P("rand(42):"); for (int i = 0; i < 4; i++) P(" %d", rand()); P("\n");
  srand(0); P("rand(0):"); for (int i = 0; i < 4; i++) P(" %d", rand()); P("\n");
  srand(0x7fffffffu); P("rand(M):"); for (int i = 0; i < 3; i++) P(" %d", rand()); P("\n");
  srand(0x80000000u); P("rand(2^31):"); for (int i = 0; i < 3; i++) P(" %d", rand()); P("\n");
  srand(0xffffffffu); P("rand(2^32-1):"); for (int i = 0; i < 3; i++) P(" %d", rand()); P("\n");
  srand(0x7ffffffeu); P("rand(M-1):"); for (int i = 0; i < 3; i++) P(" %d", rand()); P("\n");
  srand(1); int a = rand(); srand(1); P("rand_repeatable=%d\n", a == rand());
  P("RAND_MAX=%d\n", RAND_MAX);
  srandom(1); P("random(1):"); for (int i = 0; i < 6; i++) P(" %ld", random()); P("\n");
  srandom(0); P("random(0):"); for (int i = 0; i < 4; i++) P(" %ld", random()); P("\n");
  srandom(42); P("random(42):"); for (int i = 0; i < 4; i++) P(" %ld", random()); P("\n");
  srandom(0xffffffffu); P("random(2^32-1):"); for (int i = 0; i < 4; i++) P(" %ld", random()); P("\n");
  srandom(0x80000000u); P("random(2^31):"); for (int i = 0; i < 4; i++) P(" %ld", random()); P("\n");
  srandom(1); for (int i = 0; i < 1000; i++) random(); P("random_after_1000: %ld\n", random());
  srandom(7); P("random(7):"); for (int i = 0; i < 4; i++) P(" %ld", random()); P("\n");
  srand48(1); P("lrand48(1):"); for (int i = 0; i < 4; i++) P(" %ld", lrand48()); P("\n");
  srand48(0); P("lrand48(0):"); for (int i = 0; i < 3; i++) P(" %ld", lrand48()); P("\n");
  srand48(-1); P("lrand48(-1):"); for (int i = 0; i < 3; i++) P(" %ld", lrand48()); P("\n");
  srand48(1); P("jrand48:"); { unsigned short xj[3] = {5, 6, 7}; for (int i = 0; i < 3; i++) P(" %ld", jrand48(xj)); } P("\n");
  { unsigned short sd[3] = {9, 8, 7}; unsigned short *old = seed48(sd); P("seed48_old_nonnull=%d\n", old != NULL); P("after_seed48:"); for (int i = 0; i < 3; i++) P(" %ld", lrand48()); P("\n"); unsigned short *o2 = seed48(sd); P("seed48_returns_prev %u %u %u\n", o2[0], o2[1], o2[2]); }
  srand48(1); P("mrand48(1):"); for (int i = 0; i < 3; i++) P(" %ld", mrand48()); P("\n");
  srand48(1); P("drand48(1):"); for (int i = 0; i < 3; i++) P(" %.10f", drand48()); P("\n");
  unsigned short xs[3] = {1, 2, 3}; P("erand48:"); for (int i = 0; i < 3; i++) P(" %.10f", erand48(xs)); P("\n");
  unsigned short xi[3] = {1, 2, 3}; P("nrand48:"); for (int i = 0; i < 3; i++) P(" %ld", nrand48(xi)); P("\n");
  uint32_t u = arc4random(); (void)u;
  int inrange = 1; for (int i = 0; i < 500; i++) inrange &= arc4random_uniform(10) < 10; P("arc4_uniform_range=%d\n", inrange);
  P("arc4_uniform0=%u arc4_uniform1=%u\n", arc4random_uniform(0), arc4random_uniform(1));
  unsigned char buf[64] = {0}; arc4random_buf(buf, sizeof buf); int nz = 0; for (int i = 0; i < 64; i++) nz += buf[i] != 0; P("arc4_buf_filled=%d\n", nz > 40);
  int distinct = 0; uint32_t first = arc4random(); for (int i = 0; i < 20; i++) distinct += arc4random() != first; P("arc4_varies=%d\n", distinct > 15);
  unsigned char e[256] = {0}; P("getentropy256 rc=%d\n", getentropy(e, 256));
  errno = 0; unsigned char e2[300]; P("getentropy300 rc=%d errno=%d\n", getentropy(e2, 300), errno);
  P("getentropy0 rc=%d\n", getentropy(e, 0));
  end("rand");
}

static void run_getopt(const char *label, const char *optstr, int argc, char **argv) {
  optind = 1; optreset = 1; opterr = 0; optopt = 0; optarg = NULL;
  P("%s:", label); int c;
  while ((c = getopt(argc, argv, optstr)) != -1) { P(" %c", c); if (optarg) P("=%s", optarg); if (c == '?' || c == ':') P("(%c)", optopt ? optopt : '0'); }
  P(" | optind=%d rest=", optind); for (int i = optind; i < argc; i++) P("%s%s", argv[i], i + 1 < argc ? "," : ""); P("\n");
}

static void s_getopt(void) {
  begin();
  { char *a[] = {"p", "-a", "-b", "val", "-c", "rest", NULL}; run_getopt("basic", "ab:c", 6, a); }
  { char *a[] = {"p", "-abval", "x", NULL}; run_getopt("combined", "ab:c", 3, a); }
  { char *a[] = {"p", "-ca", "-bV", NULL}; run_getopt("cluster", "ab:c", 3, a); }
  { char *a[] = {"p", "-b", NULL}; run_getopt("missing_arg", "ab:c", 2, a); }
  { char *a[] = {"p", "-b", NULL}; run_getopt("missing_arg_colon", ":ab:c", 2, a); }
  { char *a[] = {"p", "-z", "-a", NULL}; run_getopt("unknown", "ab:c", 3, a); }
  { char *a[] = {"p", "-z", NULL}; run_getopt("unknown_colon", ":ab:c", 2, a); }
  { char *a[] = {"p", "-a", "--", "-b", "x", NULL}; run_getopt("double_dash", "ab:c", 5, a); }
  { char *a[] = {"p", "file", "-a", NULL}; run_getopt("no_permute", "ab:c", 3, a); }
  { char *a[] = {"p", "-", "-a", NULL}; run_getopt("lone_dash", "ab:c", 3, a); }
  { char *a[] = {"p", NULL}; run_getopt("no_args", "ab:c", 1, a); }
  { char *a[] = {"p", "-a", "-a", "-a", NULL}; run_getopt("repeat", "ab:c", 4, a); }
  { char *a[] = {"p", "-b", "-a", NULL}; run_getopt("arg_looks_like_opt", "ab:c", 3, a); }
  { char *a[] = {"p", "-bb", "-c", NULL}; run_getopt("arg_is_b", "ab:c", 3, a); }
  { char *a[] = {"p", "-o", "x", "-q", NULL}; run_getopt("optional_arg_gnu", "o::q", 4, a); }
  /* getopt_long */
  static struct option lo[] = {{"verbose", no_argument, 0, 'v'}, {"output", required_argument, 0, 'o'}, {"level", optional_argument, 0, 'l'}, {"flag", no_argument, &optind, 0}, {"version", no_argument, 0, 'V'}, {0, 0, 0, 0}};
  struct { const char *label; int argc; char *argv[8]; } cases[] = {
    {"long_basic", 4, {"p", "--verbose", "--output", "f"}},
    {"long_eq", 3, {"p", "--output=f", "--level=3"}},
    {"long_optional_noarg", 3, {"p", "--level", "x"}},
    {"long_abbrev", 3, {"p", "--verb", "--out=z"}},
    {"long_ambiguous", 2, {"p", "--ver"}},
    {"long_unknown", 2, {"p", "--nope"}},
    {"long_missing_arg", 2, {"p", "--output"}},
    {"long_noarg_given", 2, {"p", "--verbose=1"}},
    {"mixed", 5, {"p", "-v", "--output", "o", "-l5"}},
    {"long_dashdash", 4, {"p", "--verbose", "--", "--output"}},
    {"long_rest", 4, {"p", "--verbose", "file", "--output"}},
  };
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
    optind = 1; optreset = 1; opterr = 0; optopt = 0; optarg = NULL; int idx = -1, c;
    char **av = cases[i].argv; int ac = cases[i].argc;
    P("%s:", cases[i].label);
    while ((c = getopt_long(ac, av, "vo:l::", lo, &idx)) != -1) { P(" %c", c == 0 ? '0' : c); if (optarg) P("=%s", optarg); if (c == '?') P("(%d)", optopt); if (idx >= 0) P("[%d]", idx); idx = -1; }
    P(" | optind=%d\n", optind);
  }
  end("getopt");
}

static void s_clock(void) {
  begin();
  struct timespec a, b;
  P("realtime rc=%d\n", clock_gettime(CLOCK_REALTIME, &a)); time_t t = time(NULL); P("realtime_close=%d\n", llabs((long long)(a.tv_sec - t)) < 3);
  P("monotonic rc=%d\n", clock_gettime(CLOCK_MONOTONIC, &a)); clock_gettime(CLOCK_MONOTONIC, &b); P("monotonic_nondecreasing=%d\n", b.tv_sec > a.tv_sec || (b.tv_sec == a.tv_sec && b.tv_nsec >= a.tv_nsec));
  P("monotonic_raw rc=%d\n", clock_gettime(CLOCK_MONOTONIC_RAW, &a));
  P("uptime_raw rc=%d\n", clock_gettime(CLOCK_UPTIME_RAW, &a));
  P("process_cpu rc=%d\n", clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a));
  volatile double x = 0; for (int i = 0; i < 20000000; i++) x += i; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &b);
  P("cpu_advances=%d\n", (b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec) > 0);
  P("thread_cpu rc=%d\n", clock_gettime(CLOCK_THREAD_CPUTIME_ID, &a));
  errno = 0; P("bad_clock rc=%d errno=%d\n", clock_gettime((clockid_t)99, &a), errno);
  struct timespec res; P("getres rc=%d positive=%d\n", clock_getres(CLOCK_REALTIME, &res), res.tv_sec > 0 || res.tv_nsec > 0);
  struct timeval tv; P("gettimeofday rc=%d usec_ok=%d close=%d\n", gettimeofday(&tv, NULL), tv.tv_usec >= 0 && tv.tv_usec < 1000000, llabs((long long)(tv.tv_sec - t)) < 3);
  P("gettimeofday_null rc=%d\n", gettimeofday(&tv, NULL));
  P("clock() nonneg=%d\n", clock() >= 0);
  struct timespec req = {0, 20000000}, rem; clock_gettime(CLOCK_MONOTONIC, &a); P("nanosleep rc=%d\n", nanosleep(&req, &rem)); clock_gettime(CLOCK_MONOTONIC, &b);
  P("slept_at_least=%d\n", (b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec) >= 19000000);
  struct timespec bad = {0, 2000000000}; errno = 0; P("nanosleep_bad rc=%d errno=%d\n", nanosleep(&bad, NULL), errno);
  P("usleep rc=%d\n", usleep(1000));
  end("clock");
}

int main(int argc, char **argv) {
  (void)argc; (void)argv;
  printf("{\n  \"scenarios\": [");
  char tmpl[] = "/tmp/khmeXXXXXX"; if (!mkdtemp(tmpl)) return 1; strcpy(root, tmpl);
  s_malloc(); s_env(); s_rand(); s_getopt(); s_clock();
  printf("\n  ]\n}\n");
  return 0;
}
