/* Oracle scenario (paths): basename/dirname, mkpath_np, setmode/getmode,
 * getbsize, qsort/qsort_r/qsort_b/bsearch.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libgen.h>
#include <sys/stat.h>

static int first = 1;
static char out[65536];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
}
static void begin(void) { on = 0; out[0] = 0; }
static void end(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < on; i++) {
    unsigned char c = (unsigned char)out[i];
    if (c == '\n') printf("\\n");
    else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c);
    else putchar(c);
  }
  printf("\"}");
  fflush(stdout);
  first = 0;
}


static const char *const PATHS[] = {"", "/", "//", "///", "a", "a/", "a//", "/a", "//a", "/a/",
                                    "a/b", "a//b", "a/b/", "/a/b/c", ".", "..", "./a", "a/.",
                                    "a/..", "../..", "  ", "/ /"};

static void s_base(void) {
  begin();
  for (size_t i = 0; i <= sizeof PATHS / sizeof *PATHS; i++) {
    const char *p = i < sizeof PATHS / sizeof *PATHS ? PATHS[i] : NULL;
    char a[64], b[64], r1[1024], r2[1024];
    snprintf(a, sizeof a, "%s", p ? p : "");
    snprintf(b, sizeof b, "%s", p ? p : "");
    errno = 0;
    char *x = basename(p ? a : NULL), *y = dirname(p ? b : NULL);
    P("[%s] base=[%s] dir=[%s] same=%d%d", p ? p : "NULL", x ? x : "NULL", y ? y : "NULL",
      p && !strcmp(a, p), p && !strcmp(b, p));
    char *bx = basename_r(p, r1), *dx = dirname_r(p, r2);
    P(" r=[%s] [%s]\n", bx ? bx : "NULL", dx ? dx : "NULL");
  }
  char big[2000];
  memset(big, 'a', sizeof big);
  big[1999] = 0;
  errno = 0;
  char *x = basename(big);
  P("big base %d errno=%d\n", x == NULL, x ? 0 : errno);
  errno = 0;
  x = dirname(big);
  P("big dir [%s] errno=%d\n", x ? x : "NULL", x ? 0 : errno);
  end("basename_dirname");
}

static void mp(const char *path, mode_t mode) {
  errno = 0;
  int r = mkpath_np(path, mode);
  struct stat st;
  int m = stat(path, &st) ? -1 : (int)(st.st_mode & 07777);
  P("[%s] %o -> %d mode=%o\n", path, mode, r, m);
}

static void s_mkpath(void) {
  begin();
  char dir[] = "/tmp/kh-paths-XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return;
  umask(022);
  mp("a/b/c", 0755);
  mp("a/b/c", 0755);
  mp("a//d/", 0700);
  mp("e", 0);
  FILE *f = fopen("file", "w");
  fclose(f);
  mp("file", 0755);
  mp("file/x", 0755);
  mp("", 0755);
  mp("/", 0755);
  struct stat st;
  stat("a/d", &st);
  stat("a", &st);
  P("parent mode=%o\n", st.st_mode & 07777);
  mp("p/q", 0);
  stat("p", &st);
  P("parent of mode 0: %o\n", st.st_mode & 07777);
  umask(0777);
  mp("s/t", 0750);
  stat("s", &st);
  P("parent under umask 777: %o\n", st.st_mode & 07777);
  umask(022);
  end("mkpath_np");
  chmod("p/q", 0700); rmdir("p/q"); rmdir("p"); chmod("s", 0700); chmod("s/t", 0700); rmdir("s/t"); rmdir("s"); rmdir("a/b/c"); rmdir("a/b"); rmdir("a/d"); rmdir("a"); rmdir("e"); unlink("file");
  chdir("/");
  rmdir(dir);
}

static void s_setmode(void) {
  static const char *const specs[] = {
      "0", "7", "644", "0755", "7777", "10000", "8", "75x", "", "u", "+", "-", "=", "u+x", "u-w", "g=r",
      "o=", "a+rwx", "+x", "-w", "=rw", "+X", "a+X", "u+s", "g+s", "o+s", "+s", "u+t", "+t", "o+t",
      "u=g", "g=u", "o=u", "g+u", "o-g", "u=rwx,g=rx,o=", "a=,u+r", "ug+rw", "u+r-w+x", "u+q",
      "z+r", "u+x,", ",u+x", "u+x,,g+x", "++x", "u=rwxst", "go-rwx", "a-x+X"};
  static const mode_t modes[] = {0, 0644, 0755, 0100600, 040000, 040750, 04711, 07777, 0001};
  begin();
  umask(022);
  for (size_t i = 0; i < sizeof specs / sizeof *specs; i++) {
    errno = 0;
    void *set = setmode(specs[i]);
    P("[%s]", specs[i]);
    if (!set) {
      P(" NULL\n");
      continue;
    }
    for (size_t m = 0; m < sizeof modes / sizeof *modes; m++) P(" %o", getmode(set, modes[m]));
    P("\n");
    free(set);
  }
  umask(077);
  for (size_t i = 0; i < 3; i++) {
    const char *s = i == 0 ? "+rwx" : i == 1 ? "=rw" : "-r";
    void *set = setmode(s);
    P("umask77 [%s] %o %o\n", s, getmode(set, 0), getmode(set, 0777));
    free(set);
  }
  P("umask kept %o\n", umask(022));
  end("setmode");
}

static void s_bsize(void) {
  static const char *const values[] = {NULL, "", "512", "1024", "1k", "K", "k", "2M", "1G", "g", "100",
                                       "1000000", "2g", "5x", "x", "-1", "0", "0k", "1kb", " 4k",
                                       "4096", "3072", "1048576", "1073741824"};
  begin();
  for (size_t i = 0; i < sizeof values / sizeof *values; i++) {
    if (values[i]) setenv("BLOCKSIZE", values[i], 1);
    else unsetenv("BLOCKSIZE");
    int len = -1;
    long bs = -1;
    fflush(stdout);
    char *h = getbsize(&len, &bs);
    P("[%s] -> [%s] len=%d bs=%ld\n", values[i] ? values[i] : "NULL", h, len, bs);
  }
  unsetenv("BLOCKSIZE");
  end("getbsize");
}

static int calls_ok = 1;
static int cmp_int(const void *a, const void *b) {
  int x = *(const int *)a, y = *(const int *)b;
  return x < y ? -1 : x > y;
}
static int cmp_thunk(void *t, const void *a, const void *b) {
  return *(int *)t * cmp_int(a, b);
}
struct rec { int key; char pad[13]; };
static int cmp_rec(const void *a, const void *b) {
  return cmp_int(&((const struct rec *)a)->key, &((const struct rec *)b)->key);
}

static unsigned check(const int *v, size_t n, int dir) {
  unsigned h = 0;
  for (size_t i = 0; i < n; i++) {
    h = h * 31 + (unsigned)v[i];
    if (i && dir * (v[i] - v[i - 1]) < 0) calls_ok = 0;
  }
  return h;
}

static void s_sort(void) {
  static int v[200000];
  static const size_t sizes[] = {0, 1, 2, 7, 100, 5000, 200000};
  begin();
  for (size_t s = 0; s < sizeof sizes / sizeof *sizes; s++) {
    size_t n = sizes[s];
    for (size_t i = 0; i < n; i++) v[i] = (int)(i * 2654435761u % 1000003);
    qsort(v, n, sizeof *v, cmp_int);
    unsigned a = check(v, n, 1);
    int down = -1;
    qsort_r(v, n, sizeof *v, &down, cmp_thunk);
    unsigned b = check(v, n, -1);
    qsort_b(v, n, sizeof *v, ^(const void *x, const void *y) { return cmp_int(x, y); });
    P("n=%zu %u %u %u ok=%d\n", n, a, b, check(v, n, 1), calls_ok);
  }
  struct rec r[50];
  for (int i = 0; i < 50; i++) {
    r[i].key = (i * 37) % 50;
    snprintf(r[i].pad, sizeof r[i].pad, "r%d", r[i].key);
  }
  qsort(r, 50, sizeof *r, cmp_rec);
  for (int i = 0; i < 50; i += 7) P("%s ", r[i].pad);
  P("\n");
  int odd[] = {1, 3, 5, 7, 9, 11, 13};
  for (int key = 0; key <= 14; key++) {
    int *f = bsearch(&key, odd, 7, sizeof *odd, cmp_int);
    P("%d:%d ", key, f ? (int)(f - odd) : -1);
  }
  int key = 1;
  P("\nempty=%d\n", bsearch(&key, odd, 0, sizeof *odd, cmp_int) == NULL);
  end("sort");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_base();
  s_mkpath();
  s_setmode();
  s_bsize();
  s_sort();
  printf("\n  ]\n}\n");
  return 0;
}
