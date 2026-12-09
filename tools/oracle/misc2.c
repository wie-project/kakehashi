/* Oracle scenario (misc2): curl_strequal, lcong48, nl_langinfo_l, chflags, fcntl commands. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <langinfo.h>
#include <locale.h>
#include <xlocale.h>
#include <curl/curl.h>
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





static void s_strequal(void) {
  const char *a[] = {"abc", "ABC", "abd", "", "Abc ", "abc", "a", "A", "straße", "STRASSE"};
  P("strequal:");
  for (unsigned i = 0; i < 10; i++) for (unsigned j = 0; j < 10; j++) P(" %d", curl_strequal(a[i], a[j]));
  P("\nstrnequal:");
  for (unsigned i = 0; i < 10; i++) for (unsigned j = 0; j < 10; j++) for (size_t n = 0; n < 5; n += 2) P(" %d", curl_strnequal(a[i], a[j], n));
  P("\n");
}

static void s_lcong48(void) {
  unsigned short p[7] = {0x330e, 0xabcd, 0x1234, 0x5deec, 0xe66d, 0xb, 0};
  p[3] = 0xe66d; p[4] = 0xdeec; p[5] = 5; p[6] = 0xb;
  lcong48(p);
  P("lrand48:"); for (int i = 0; i < 5; i++) P(" %ld", lrand48()); P("\n");
  P("drand48: %.12f\n", drand48());
  unsigned short q[7] = {1, 2, 3, 0x1111, 0x2222, 0x3333, 0x44};
  lcong48(q);
  P("custom:"); for (int i = 0; i < 4; i++) P(" %ld", mrand48()); P("\n");
  unsigned short s[3] = {7, 8, 9};
  unsigned short *old = seed48(s);
  P("seed48 old:"); for (int i = 0; i < 3; i++) P(" %u", old[i]); P("\n");
  P("after seed48: %ld\n", lrand48());
  unsigned short x[3] = {0x330e, 0xabcd, 0x1234};
  P("nrand48 %ld jrand48 %ld erand48 %.10f\n", nrand48(x), jrand48(x), erand48(x));
}

static void s_langinfo(void) {
  locale_t l = newlocale(LC_ALL_MASK, "C", NULL);
  P("C codeset '%s' radix '%s' d_fmt '%s'\n", nl_langinfo_l(CODESET, l), nl_langinfo_l(RADIXCHAR, l), nl_langinfo_l(D_FMT, l));
  locale_t u = newlocale(LC_ALL_MASK, "en_US.UTF-8", NULL);
  P("en_US %d\n", u != NULL);
  if (u) P("codeset '%s' day1 '%s' abmon1 '%s' d_t_fmt '%s' yes '%s'\n", nl_langinfo_l(CODESET, u), nl_langinfo_l(DAY_1, u), nl_langinfo_l(ABMON_1, u), nl_langinfo_l(D_T_FMT, u), nl_langinfo_l(YESEXPR, u));
  locale_t de = newlocale(LC_ALL_MASK, "de_DE.UTF-8", NULL);
  if (de) P("de day1 '%s' radix '%s' thousep '%s'\n", nl_langinfo_l(DAY_1, de), nl_langinfo_l(RADIXCHAR, de), nl_langinfo_l(THOUSEP, de));
  P("global C codeset '%s'\n", nl_langinfo(CODESET));
  P("global vs locale_t: '%s' '%s'\n", nl_langinfo(DAY_1), de ? nl_langinfo_l(DAY_1, de) : "-");
  setlocale(LC_ALL, "de_DE.UTF-8");
  P("after setlocale global day1 '%s' with C locale_t '%s'\n", nl_langinfo(DAY_1), nl_langinfo_l(DAY_1, l));
  { locale_t d = de ? duplocale(de) : NULL; P("dup %d day1 '%s'\n", d != NULL, d ? nl_langinfo_l(DAY_1, d) : "-"); if (d) freelocale(d); }
  { errno = 0; locale_t bad = newlocale(LC_ALL_MASK, "xx_YY.nope", NULL); P("bad name %d err %d\n", bad != NULL, errno); }
  { locale_t m = newlocale(LC_TIME_MASK, "de_DE.UTF-8", NULL); P("time only codeset '%s' yes '%s' crncy '%s'\n", nl_langinfo_l(CODESET, m), nl_langinfo_l(YESEXPR, m), nl_langinfo_l(CRNCYSTR, m));
    locale_t mm = newlocale(LC_MESSAGES_MASK, "de_DE.UTF-8", NULL); P("messages only: codeset '%s' radix '%s' day1 '%s' yes '%s'\n", nl_langinfo_l(CODESET, mm), nl_langinfo_l(RADIXCHAR, mm), nl_langinfo_l(DAY_1, mm), nl_langinfo_l(YESEXPR, mm));
    locale_t mc = newlocale(LC_CTYPE_MASK, "de_DE.UTF-8", NULL); P("ctype only: codeset '%s' radix '%s' day1 '%s'\n", nl_langinfo_l(CODESET, mc), nl_langinfo_l(RADIXCHAR, mc), nl_langinfo_l(DAY_1, mc));
    locale_t mn = newlocale(LC_NUMERIC_MASK, "de_DE.UTF-8", NULL); P("numeric only: codeset '%s' radix '%s' day1 '%s'\n", nl_langinfo_l(CODESET, mn), nl_langinfo_l(RADIXCHAR, mn), nl_langinfo_l(DAY_1, mn));
    P("time only: day1 '%s' radix '%s'\n", nl_langinfo_l(DAY_1, m), nl_langinfo_l(RADIXCHAR, m));
    locale_t m2 = newlocale(LC_NUMERIC_MASK, "de_DE.UTF-8", m); P("plus numeric: day1 '%s' radix '%s'\n", nl_langinfo_l(DAY_1, m2), nl_langinfo_l(RADIXCHAR, m2)); freelocale(m2); }
  P("LC_GLOBAL_LOCALE '%s'\n", nl_langinfo_l(DAY_1, LC_GLOBAL_LOCALE));
}

static char tp[64];
static void mkf(void) { snprintf(tp, sizeof tp, "/tmp/khchflags.%d", (int)getpid()); unlink(tp); close(open(tp, O_CREAT | O_RDWR, 0644)); }
static const char *numname(int e) { static char b[16]; snprintf(b, sizeof b, "E%d", e); return b; }
static const char *en(int e) { return e == 0 ? "none" : e == ENOTSUP ? "ENOTSUP" : e == EPERM ? "EPERM" : e == EINVAL ? "EINVAL" : e == ENOENT ? "ENOENT" : e == EBADF ? "EBADF" : e == EOPNOTSUPP ? "EOPNOTSUPP" : e == EACCES ? "EACCES" : e == ENOTTY ? "ENOTTY" : e == ESRCH ? "ESRCH" : e == EEXIST ? "EEXIST" : numname(e); }
#define ENUM(e) (e)
#define R(call) do { errno = 0; long _r = (long)(call); P("%s -> %ld err %s\n", #call, _r, en(_r < 0 ? errno : 0)); } while (0)
static void s_fcntl(void) {
  mkf();
  int fd = open(tp, O_RDWR);
  R(fcntl(fd, F_GETOWN));
  R(fcntl(fd, F_SETOWN, getpid()));
  R(fcntl(fd, F_GETOWN) == getpid());
  R(fcntl(fd, 9999));
  R(fcntl(fd, 9999, 0));
  R(fcntl(fd, F_SETSIZE, 100));
  struct stat st; fstat(fd, &st); P("size %lld\n", (long long)st.st_size);
  fstore_t fs = {F_ALLOCATECONTIG, F_PEOFPOSMODE, 0, 4096, 0};
  R(fcntl(fd, F_PREALLOCATE, &fs));
  P("allocated %d\n", fs.fst_bytesalloc >= 0);
  R(fcntl(fd, F_RDAHEAD, 1));
  R(fcntl(fd, F_NOCACHE, 1));
  R(fcntl(fd, F_FULLFSYNC));
  R(fcntl(fd, F_GETPATH_NOFIRMLINK, tp));
  struct radvisory ra = {0, 100};
  R(fcntl(fd, F_RDADVISE, &ra));
  R(fcntl(fd, F_THAW_FS));
  R(fcntl(fd, F_BARRIERFSYNC));
  R(fcntl(fd, F_GETPROTECTIONCLASS));
  R(fcntl(fd, F_SETPROTECTIONCLASS, 0));
  R(fcntl(fd, F_GETNOSIGPIPE));
  R(fcntl(fd, F_SETNOSIGPIPE, 1));
  R(fcntl(fd, F_GETNOSIGPIPE));
  R(fcntl(fd, F_GETLKPID));
  R(fcntl(fd, F_SETLKWTIMEOUT));
  R(fcntl(fd, F_ADDFILESIGS));
  R(fcntl(-1, F_GETFD));
  R(fcntl(fd, F_DUPFD, -1));
  R(fcntl(fd, F_DUPFD, 100000));
  close(fd);
  unlink(tp);
}

int main(void) {
  printf("{\n  \"misc2\": [");
  run("strequal", s_strequal, 10);
  run("lcong48", s_lcong48, 10);
  run("langinfo", s_langinfo, 10);
  run("fcntl", s_fcntl, 10);
  printf("\n  ]\n}\n");
  return 0;
}
