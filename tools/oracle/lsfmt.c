/* Oracle scenario (lsfmt): the BSD formatting helpers `ls -l` and friends
 * use: strmode, humanize_number, strtonum, fflagstostr/strtofflags.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* humanize_number lives in libutil and the SDK ships no header for it; the
 * prototype and constants are the ones the BSD manual page documents. */
int humanize_number(char *, size_t, int64_t, const char *, int, int);
#define HN_DECIMAL 0x01
#define HN_NOSPACE 0x02
#define HN_B 0x04
#define HN_DIVISOR_1000 0x08
#define HN_GETSCALE 0x10
#define HN_AUTOSCALE 0x20
asm(".linker_option \"-lutil\"");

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

static void s_strmode(void) {
  static const int types[] = {0, S_IFIFO, S_IFCHR, S_IFDIR, S_IFBLK, S_IFREG, S_IFLNK, S_IFSOCK,
                              S_IFWHT, 0030000};
  static const int perms[] = {0,     0777,  0755,  0644,  01777, 01776, 02755,
                              02745, 04755, 04655, 07777, 07000, 0421};
  begin();
  for (size_t t = 0; t < sizeof types / sizeof *types; t++) {
    P("%o:", types[t]);
    for (size_t p = 0; p < sizeof perms / sizeof *perms; p++) {
      char buf[16];
      memset(buf, '#', sizeof buf);
      strmode(types[t] | perms[p], buf);
      P(" [%s]", buf);
    }
    P("\n");
  }
  end("strmode");
}

static void hn(size_t len, int64_t v, const char *suffix, int scale, int flags) {
  char buf[64];
  memset(buf, '#', sizeof buf);
  buf[63] = 0;
  errno = 0;
  int r = humanize_number(buf, len, v, suffix, scale, flags);
  P("len=%zu v=%lld s=[%s] scale=%d f=%d -> %d [%s]\n", len, (long long)v, suffix, scale, flags, r,
    r < 0 || (scale & HN_GETSCALE) ? "" : buf);
}

static void s_humanize(void) {
  static const int64_t vals[] = {0,      1,         9,          10,         999,       1000,
                                 1023,   1024,      1025,       1535,       1536,      10188,
                                 10189,  10240,     1048575,    1048576,    1500000,   999999999,
                                 1LL << 30, 1LL << 40, 1LL << 50, 1LL << 62, INT64_MAX, -1,
                                 -1536,  -1048576};
  static const int flags[] = {0, HN_DECIMAL, HN_NOSPACE, HN_B, HN_DECIMAL | HN_B | HN_NOSPACE,
                              HN_DIVISOR_1000, HN_DIVISOR_1000 | HN_DECIMAL | HN_B};
  begin();
  for (size_t f = 0; f < sizeof flags / sizeof *flags; f++)
    for (size_t i = 0; i < sizeof vals / sizeof *vals; i++)
      hn(5, vals[i], "", HN_AUTOSCALE, flags[f]);
  end("humanize_auto");

  begin();
  for (size_t len = 0; len <= 9; len++) {
    hn(len, 123456789, "", HN_AUTOSCALE, 0);
    hn(len, 123456789, "B", HN_AUTOSCALE, HN_DECIMAL);
    hn(len, -5, "", HN_AUTOSCALE, HN_NOSPACE);
  }
  for (int scale = 0; scale <= 7; scale++) {
    hn(8, 123456789, "", scale, 0);
    hn(8, 123456789, "i", scale, HN_DECIMAL);
  }
  hn(5, 123456789, "", HN_GETSCALE, 0);
  hn(5, 5, "", HN_GETSCALE, 0);
  hn(8, 100, "xyz", HN_AUTOSCALE, 0);
  hn(8, 1536, "/s", HN_AUTOSCALE, HN_DECIMAL | HN_B);
  end("humanize_edges");
}

static void tn(const char *s, long long lo, long long hi) {
  const char *err = (const char *)-1;
  errno = 0;
  long long v = strtonum(s, lo, hi, &err);
  int e = errno;
  P("[%s] %lld..%lld -> %lld err=%s errno=%d\n", s, lo, hi, v, err ? err : "(null)", err ? e : 0);
}

static void s_strtonum(void) {
  begin();
  tn("5", 0, 10);
  tn("  +7", 0, 10);
  tn("-3", -5, 5);
  tn("11", 0, 10);
  tn("-1", 0, 10);
  tn("", 0, 10);
  tn("x", 0, 10);
  tn("5x", 0, 10);
  tn("5 ", 0, 10);
  tn("0x10", 0, 100);
  tn("010", 0, 100);
  tn("99999999999999999999", 0, 10);
  tn("-99999999999999999999", 0, 10);
  tn("5", 10, 0);
  errno = 42;
  long long v = strtonum("3", 0, 10, NULL);
  P("nullerr %lld errno=%d\n", v, errno);
  end("strtonum");
}

static void s_fflags(void) {
  static const unsigned long f[] = {0,          UF_NODUMP,    UF_IMMUTABLE, UF_APPEND,
                                    UF_OPAQUE,  UF_HIDDEN,    UF_COMPRESSED, UF_TRACKED,
                                    UF_DATAVAULT, SF_ARCHIVED, SF_IMMUTABLE, SF_APPEND,
                                    SF_RESTRICTED, SF_NOUNLINK, SF_DATALESS, SF_FIRMLINK,
                                    UF_HIDDEN | UF_APPEND | SF_ARCHIVED, 0xffffffffUL};
  begin();
  for (size_t i = 0; i < sizeof f / sizeof *f; i++) {
    char *s = fflagstostr(f[i]);
    P("%lx [%s]\n", f[i], s ? s : "NULL");
    free(s);
  }
  end("fflagstostr");
}

static void s_names(void) {
  begin();
  struct passwd *held = getpwuid(1);
  char before[64];
  snprintf(before, sizeof before, "%s", held ? held->pw_name : "-");
  const char *u = user_from_uid(0, 0), *g = group_from_gid(0, 0);
  P("root %s %s\n", u ? u : "NULL", g ? g : "NULL");
  P("kept=%d\n", held && !strcmp(held->pw_name, before));
  u = user_from_uid(54321, 0);
  g = group_from_gid(54321, 0);
  P("unknown %s %s\n", u ? u : "NULL", g ? g : "NULL");
  P("nouser %d %d\n", user_from_uid(54321, 1) == NULL, group_from_gid(54321, 1) == NULL);
  end("names");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_strmode();
  s_humanize();
  s_strtonum();
  s_fflags();
  s_names();
  printf("\n  ]\n}\n");
  return 0;
}
