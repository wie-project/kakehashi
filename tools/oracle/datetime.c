/* Oracle scenario (datetime): calendar time as `ls`, `date` and `git log` use
 * it: gmtime/localtime/mktime/timegm, TZ handling (zone names, POSIX rules,
 * bad values), asctime/ctime, strftime in several locales, strptime and the
 * clocks. Timestamps stay in ranges where tzdata releases agree.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <mach/mach_time.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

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

static void ptm(const char *label, const struct tm *tm) {
  if (!tm) {
    P("%s NULL errno=%d\n", label, errno);
    return;
  }
  P("%s %d-%d-%d %d:%d:%d w=%d y=%d dst=%d off=%ld zone=%s\n", label, tm->tm_year, tm->tm_mon,
    tm->tm_mday, tm->tm_hour, tm->tm_min, tm->tm_sec, tm->tm_wday, tm->tm_yday, tm->tm_isdst,
    tm->tm_gmtoff, tm->tm_zone ? tm->tm_zone : "(null)");
}

static struct tm mk(int y, int mon, int d, int h, int mi, int s, int dst) {
  struct tm t;
  memset(&t, 0, sizeof t);
  t.tm_year = y - 1900;
  t.tm_mon = mon;
  t.tm_mday = d;
  t.tm_hour = h;
  t.tm_min = mi;
  t.tm_sec = s;
  t.tm_isdst = dst;
  return t;
}

static void zone(const char *tz) {
  if (tz) setenv("TZ", tz, 1);
  else unsetenv("TZ");
  tzset();
}

static const long long STAMPS[] = {
    0, 1, -1, 59, 86399, 86400, -86400, 951782400LL /* 2000-02-29 */, 1000000000LL,
    1173596399LL, 1173596400LL, 1194155999LL, 1194156000LL, 1700000000LL, 2147483647LL,
    2147483648LL, 4102444800LL, 7258118400LL, -2208988800LL, -62135596800LL, 253402300800LL,
};

static void s_gmtime(void) {
  begin();
  for (size_t i = 0; i < sizeof STAMPS / sizeof *STAMPS; i++) {
    time_t t = (time_t)STAMPS[i];
    struct tm tm;
    P("%lld", STAMPS[i]);
    errno = 0;
    ptm("", gmtime_r(&t, &tm));
  }
  time_t big[] = {(time_t)LLONG_MAX, (time_t)LLONG_MIN, (time_t)67767976233446399LL};
  for (int i = 0; i < 3; i++) {
    errno = 0;
    struct tm *p = gmtime(&big[i]);
    P("big%d %s errno=%d\n", i, p ? "ok" : "NULL", p ? 0 : errno);
    errno = 0;
    p = localtime(&big[i]);
    P("lbig%d %s errno=%d\n", i, p ? "ok" : "NULL", p ? 0 : errno);
  }
  time_t z = 0;
  struct tm *a = gmtime(&z), *b = localtime(&z);
  P("static_shared=%d\n", a == b);
  end("gmtime");
}

static const char *const ZONES[] = {
    "UTC", "", "America/New_York", "Europe/Moscow", "Asia/Kolkata", "Australia/Lord_Howe",
    ":Europe/London", "America/Sao_Paulo", "Pacific/Chatham", "EST5EDT",
    "EST5EDT,M3.2.0,M11.1.0", "CET-1CEST,M3.5.0,M10.5.0/3", "<+03>-3", "XXX-5:30",
    "AAA3BBB,J60/2,J300/2", "AAA3BBB,60,300", "NZST-12NZDT,M9.5.0,M4.1.0/3", "Bad/Zone", "QQ",
    "ABC",
};

static void s_zones(void) {
  static const long long at[] = {0, 946684800LL, 1173596399LL, 1173596400LL, 1194155999LL,
                                 1194156000LL, 1215000000LL, 1700000000LL, 1720000000LL,
                                 4118000000LL};
  for (size_t z = 0; z < sizeof ZONES / sizeof *ZONES; z++) {
    begin();
    zone(ZONES[z]);
    P("name0=%s name1=%s timezone=%ld daylight=%d\n", tzname[0], tzname[1], timezone, daylight);
    for (size_t i = 0; i < sizeof at / sizeof *at; i++) {
      time_t t = (time_t)at[i];
      struct tm tm;
      P("%lld", at[i]);
      ptm("", localtime_r(&t, &tm));
      time_t back = mktime(&tm);
      P(" back=%d\n", back == t);
    }
    char name[64];
    snprintf(name, sizeof name, "zone%02zu", z);
    end(name);
  }
}

static void mkt(const char *label, struct tm t) {
  errno = 0;
  time_t r = mktime(&t);
  P("%s r=%lld errno=%d", label, (long long)r, r == -1 ? errno : 0);
  ptm("", &t);
}

static void s_mktime(void) {
  begin();
  zone("America/New_York");
  mkt("plain", mk(2007, 5, 15, 12, 30, 45, -1));
  mkt("gap_unknown", mk(2007, 2, 11, 2, 30, 0, -1));
  mkt("gap_std", mk(2007, 2, 11, 2, 30, 0, 0));
  mkt("gap_dst", mk(2007, 2, 11, 2, 30, 0, 1));
  mkt("fold_unknown", mk(2007, 10, 4, 1, 30, 0, -1));
  mkt("fold_std", mk(2007, 10, 4, 1, 30, 0, 0));
  mkt("fold_dst", mk(2007, 10, 4, 1, 30, 0, 1));
  mkt("summer_as_std", mk(2007, 6, 1, 12, 0, 0, 0));
  mkt("winter_as_dst", mk(2007, 0, 1, 12, 0, 0, 1));
  mkt("sec70", mk(2020, 0, 1, 0, 0, 70, -1));
  mkt("negsec", mk(2020, 0, 1, 0, 0, -1, -1));
  mkt("min_hour", mk(2020, 0, 1, 25, 61, 0, -1));
  mkt("mon13", mk(2020, 13, 1, 0, 0, 0, -1));
  mkt("monneg", mk(2020, -1, 1, 0, 0, 0, -1));
  mkt("day0", mk(2021, 2, 0, 0, 0, 0, -1));
  mkt("day400", mk(2021, 0, 400, 0, 0, 0, -1));
  mkt("before_epoch", mk(1969, 11, 31, 18, 59, 59, -1));
  mkt("y1900", mk(1900, 0, 1, 0, 0, 0, -1));
  mkt("huge_year", mk(INT_MAX, 0, 1, 0, 0, 0, -1));
  struct tm t = mk(2007, 5, 15, 12, 30, 45, 1);
  time_t g = timegm(&t);
  P("timegm=%lld", (long long)g);
  ptm("", &t);
  t = mk(2007, 5, 15, 12, 30, 45, 1);
  g = timelocal(&t);
  P("timelocal=%lld", (long long)g);
  ptm("", &t);
  zone("UTC");
  mkt("utc_neg1", mk(1969, 11, 31, 23, 59, 59, -1));
  mkt("utc_dst1", mk(2020, 0, 1, 0, 0, 0, 1));
  zone("Europe/Moscow");
  mkt("msk_dst1", mk(2020, 0, 1, 12, 0, 0, 1));
  mkt("msk_gap", mk(2010, 2, 28, 2, 30, 0, -1));
  zone("Asia/Kolkata");
  mkt("ist_dst1", mk(2020, 0, 1, 12, 0, 0, 1));
  zone("Australia/Lord_Howe");
  mkt("lh_fold", mk(2007, 2, 25, 1, 45, 0, -1));
  mkt("lh_gap", mk(2007, 9, 28, 2, 15, 0, -1));
  end("mktime");
}

static void s_asctime(void) {
  begin();
  zone("Europe/Moscow");
  long long at[] = {0, 1700000000LL, -62135596800LL, 253402300799LL, 253402300800LL};
  for (int i = 0; i < 5; i++) {
    time_t t = (time_t)at[i];
    char buf[64];
    errno = 0;
    char *p = ctime(&t);
    P("ctime %s", p ? p : "NULL\n");
    p = ctime_r(&t, buf);
    P("ctime_r %s", p ? p : "NULL\n");
  }
  struct tm t = mk(2024, 0, 5, 3, 4, 5, 0);
  t.tm_wday = 9;
  t.tm_mon = 14;
  char buf[64];
  char *p = asctime_r(&t, buf);
  P("bad_fields %s", p ? p : "NULL\n");
  t = mk(5, 0, 5, 3, 4, 5, 0);
  p = asctime(&t);
  P("year5 %s", p ? p : "NULL\n");
  P("difftime %.1f %.1f\n", difftime(10, 3), difftime(3, 10));
  end("asctime");
}

static void sf(const char *fmt, const struct tm *tm) {
  char buf[256];
  memset(buf, '#', sizeof buf);
  size_t n = strftime(buf, sizeof buf, fmt, tm);
  buf[sizeof buf - 1] = 0;
  P("[%s] %zu [%s]\n", fmt, n, n ? buf : "");
}

static const char *const SPECS = "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ+%10";

static void s_strftime(void) {
  begin();
  zone("America/New_York");
  time_t t = 1700000000LL;
  struct tm tm;
  localtime_r(&t, &tm);
  for (const char *c = SPECS; *c; c++) {
    char f[3] = {'%', *c, 0};
    sf(f, &tm);
  }
  end("strftime_all");

  begin();
  struct tm e = mk(2005, 0, 1, 0, 5, 9, 0); /* Saturday, ISO week 53 of 2004 */
  time_t et = timegm(&e);
  gmtime_r(&et, &e);
  static const char *const F[] = {
      "%-d|%_d|%0d|%d", "%-m|%_m|%0e", "%-H|%_H|%-M|%-S", "%-j|%_j|%j", "%-y|%_y|%Y|%-Y",
      "%Ec|%EC|%Ex|%EX|%Ey|%EY", "%Od|%Oe|%OH|%OI|%Om|%OM|%OS|%Ou|%OU|%OV|%Ow|%OW|%Oy|%OB",
      "%G-W%V-%u|%g", "%U|%W|%w", "%^a|%#a|%10Y|%5d", "%I %l %p", "%s|%z|%Z", "%C|%y",
      "plain text", "tail %", "%", "%E", "%O", "%-", "%%%%", "",
  };
  for (size_t i = 0; i < sizeof F / sizeof *F; i++) sf(F[i], &e);
  end("strftime_flags");

  begin();
  struct tm w = mk(2024, 11, 30, 23, 59, 60, 0); /* ISO week 1 of 2025 */
  w.tm_wday = 1;
  w.tm_yday = 364;
  sf("%G-W%V %g|%S|%j", &w);
  struct tm neg = mk(-5, 0, 1, 0, 0, 0, 0);
  sf("%Y|%C|%y|%F|%G", &neg);
  struct tm far = mk(12345, 0, 1, 13, 0, 0, 0);
  sf("%Y|%C|%y|%F|%D", &far);
  struct tm odd = mk(2020, 0, 1, 0, 0, 0, 0);
  odd.tm_wday = 8;
  odd.tm_mon = 12;
  sf("%a|%A|%b|%B|%p", &odd);
  struct tm z = mk(2020, 0, 1, 0, 0, 0, 0);
  z.tm_gmtoff = -12600;
  z.tm_zone = (char *)"ZZZ";
  sf("%z %Z", &z);
  z.tm_gmtoff = 20700;
  z.tm_zone = NULL;
  z.tm_isdst = -1;
  sf("%z [%Z]", &z);
  char small[8];
  memset(small, '#', sizeof small);
  size_t n = strftime(small, 5, "%Y", &w);
  P("fit n=%zu %.8s\n", n, small);
  errno = 0;
  n = strftime(small, 4, "%Y", &w);
  P("nofit n=%zu errno=%d\n", n, errno);
  n = strftime(small, 0, "%Y", &w);
  P("zero n=%zu\n", n);
  char big[2048], fmt[600];
  memset(fmt, 'x', 500);
  fmt[500] = 0;
  P("long n=%zu\n", strftime(big, sizeof big, fmt, &w));
  wchar_t wbuf[64];
  n = wcsftime(wbuf, 64, L"%Y-%m-%d %A \x44f", &w);
  P("wcsftime n=%zu", n);
  for (size_t i = 0; i < n; i++) P(" %x", (unsigned)wbuf[i]);
  P("\n");
  P("wnofit n=%zu\n", wcsftime(wbuf, 4, L"%Y", &w));
  end("strftime_edges");

  static const char *const LOCALES[] = {"C", "en_US.UTF-8", "ru_RU.UTF-8", "de_DE.UTF-8",
                                        "ja_JP.UTF-8", "fr_FR.ISO8859-1", "zh_CN.UTF-8"};
  begin();
  struct tm l = mk(2024, 2, 5, 15, 7, 9, 0);
  time_t lt = timegm(&l);
  gmtime_r(&lt, &l);
  for (size_t i = 0; i < sizeof LOCALES / sizeof *LOCALES; i++) {
    P("%s %s\n", LOCALES[i], setlocale(LC_ALL, LOCALES[i]) ? "set" : "fail");
    sf("%a %A %b %B %p", &l);
    sf("%c", &l);
    sf("%x|%X|%r", &l);
    sf("%Ec|%Ex|%EX|%OB|%h|%v|%+", &l);
  }
  setlocale(LC_ALL, "C");
  end("strftime_locale");
}

static void sp(const char *in, const char *fmt) {
  struct tm tm;
  memset(&tm, 0, sizeof tm);
  const char *r = strptime(in, fmt, &tm);
  P("[%s][%s] ", in, fmt);
  if (!r) {
    P("NULL\n");
    return;
  }
  P("rest=[%s] %d-%d-%d %d:%d:%d w=%d y=%d dst=%d off=%ld\n", r, tm.tm_year, tm.tm_mon, tm.tm_mday,
    tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_wday, tm.tm_yday, tm.tm_isdst, tm.tm_gmtoff);
}

static void s_strptime(void) {
  begin();
  zone("UTC");
  sp("2024-03-05 15:07:09", "%Y-%m-%d %H:%M:%S");
  sp("2024-03-05T15:07:09Z tail", "%FT%TZ");
  sp("Tue Mar  5 15:07:09 2024", "%a %b %d %H:%M:%S %Y");
  sp("tuesday MARCH 5", "%A %B %e");
  sp("03/05/24", "%D");
  sp("69 68", "%y %y");
  sp("69", "%y");
  sp("68", "%y");
  sp("20 24", "%C %y");
  sp("3:07 PM", "%I:%M %p");
  sp("12:00 am", "%l:%M %p");
  sp("15:07", "%R");
  sp("03:07:09 PM", "%r");
  sp("065", "%j");
  sp("2024 065", "%Y %j");
  sp("2024 10 2", "%Y %U %w");
  sp("1700000000", "%s");
  sp("-05:30", "%z");
  sp("Z", "%z");
  sp("UTC", "%Z");
  sp("MSK", "%Z");
  sp("  7\t\n8", "%H %M");
  sp("7x", "%H");
  sp("25", "%H");
  sp("13", "%m");
  sp("0", "%d");
  sp("32", "%d");
  sp("61", "%S");
  sp("abc", "abc");
  sp("abd", "abc");
  sp("100%", "100%%");
  sp("123", "%Q");
  sp("2024", "%EY");
  sp("05", "%Od");
  sp("", "%Y");
  sp("12345-01", "%Y-%m");
  sp("03/05/2024 15:07", "%x");
  sp("Tue Mar  5 15:07:09 2024", "%c");
  sp("15:07:09", "%X");
  setlocale(LC_ALL, "ru_RU.UTF-8");
  sp("\xd0\xbc\xd0\xb0\xd1\x80\xd1\x82\xd0\xb0 2024", "%B %Y");
  setlocale(LC_ALL, "C");
  end("strptime");
}

static void s_extra(void) {
  begin();
  zone("America/New_York");
  struct tm e = mk(2005, 0, 2, 3, 4, 5, 0);
  e.tm_wday = 0;
  e.tm_yday = 1;
  for (const char *fl = "-_0"; *fl; fl++) {
    P("flag %c:", *fl);
    for (const char *c = SPECS; *c; c++) {
      char f[4] = {'%', *fl, *c, 0}, buf[128];
      size_t n = strftime(buf, sizeof buf, f, &e);
      P(" %c=[%s]", *c, n ? buf : "");
    }
    P("\n");
  }
  static const char *const F[] = {"%E-d", "%-Ed", "%--d", "%-_d", "%_-d", "%0-d", "%E%", "%OEd",
                                  "%EEd", "%Oq", "%E-", "%-%"};
  for (size_t i = 0; i < sizeof F / sizeof *F; i++) sf(F[i], &e);
  struct tm z = mk(2007, 6, 1, 12, 0, 0, 0);
  z.tm_zone = NULL;
  sf("%z|%Z|%s", &z);
  z.tm_isdst = 1;
  sf("%z|%Z|%s", &z);
  z.tm_isdst = -1;
  sf("%z|%Z|%s", &z);
  struct tm v = mk(2021, 0, 5, 0, 0, 0, 0);
  v.tm_wday = 2;
  v.tm_yday = 4;
  sf("%-V|%_V|%0V|%-U|%-W|%-u|%-w|%-C|%0y|%_Y", &v);
  z.tm_isdst = 5;
  z.tm_zone = (char *)"";
  sf("%z|[%Z]|%+", &z);
  struct tm y;
  memset(&y, 0, sizeof y);
  y.tm_year = -1900;
  sf("%Y|%C|%y|%F|%G|%g", &y);
  y.tm_year = -1899;
  sf("%Y|%C|%y|%F", &y);
  y.tm_year = -1999;
  sf("%Y|%C|%y|%F", &y);
  y.tm_year = -2000;
  sf("%Y|%C|%y|%F", &y);
  y.tm_year = INT_MAX;
  sf("%Y|%C|%y", &y);
  setlocale(LC_ALL, "ru_RU.UTF-8");
  wchar_t wb[64];
  struct tm w = mk(2024, 2, 5, 0, 0, 0, 0);
  size_t n = wcsftime(wb, 64, L"%B \x44f %Y", &w);
  P("wcsftime n=%zu", n);
  for (size_t i = 0; i < n; i++) P(" %x", (unsigned)wb[i]);
  P("\n");
  setlocale(LC_ALL, "C");
  n = wcsftime(wb, 64, L"%Y-%m-%d", &w);
  P("wcsftime_ascii n=%zu first=%x\n", n, n ? (unsigned)wb[0] : 0);
  end("strftime_more");

  begin();
  zone("America/New_York");
  sp("1700000000", "%s");
  sp("2024-03-05 15:07:09 +0300", "%Y-%m-%d %H:%M:%S %z");
  sp("2024-07-05 15:07:09 -0800", "%Y-%m-%d %H:%M:%S %z");
  sp("2024-07-05 15:07:09 +0000", "%Y-%m-%d %H:%M:%S %z");
  sp("2024-07-05 15:07:09 GMT", "%Y-%m-%d %H:%M:%S %Z");
  sp("2024-07-05 15:07:09 EDT", "%Y-%m-%d %H:%M:%S %Z");
  sp("2024-07-05 15:07:09 EST", "%Y-%m-%d %H:%M:%S %Z");
  sp("2024-07-05 15:07:09 UTC", "%Y-%m-%d %H:%M:%S %Z");
  sp("2024", "%Y-%m");
  sp("2024-", "%Y-%m");
  sp("", "x%Y");
  sp("", " ");
  sp("5", "%d %m");
  sp("5 ", "%d %m");
  sp("a b", "a   b");
  sp("a     b", "a b");
  sp("ab", "a b");
  sp(" 7", "%e");
  sp(" 7", "%d");
  sp("7", "  %d");
  sp("+7", "%d");
  sp("-7", "%Y");
  sp("007", "%d");
  sp("2024 2 29", "%Y %m %d");
  sp("2023 2 29", "%Y %m %d");
  sp("2024 12", "%Y %m");
  sp("12 31", "%m %d");
  sp("2024 53 0", "%Y %W %w");
  sp("2024 10", "%Y %U");
  sp("2024 5", "%G %V");
  sp("7", "%u");
  sp("0", "%u");
  sp("Wed", "%a");
  sp("Wednes", "%A");
  sp("Septem", "%B");
  sp("Sept", "%b");
  sp("13:00", "%I:%M");
  sp("PM 3", "%p %I");
  sp("15 PM", "%H %p");
  sp("3 pm", "%H %p");
  sp("\n\t x", "%n%tx");
  sp("Tue, 05 Mar 2024 15:07:09", "%a, %d %b %Y %T");
  sp("05-Mar-2024", "%v");
  sp("  7", "%d");
  sp(" 7", "%H");
  sp(" 7", "%m");
  sp(" 7", "%M");
  sp(" 2024", "%Y");
  sp("abc", "%Y");
  sp(" 7", "%S");
  sp(" 7", "%y");
  sp(" 7", "%C");
  sp(" 7", "%j");
  sp(" 7", "%I");
  sp("", "%M");
  sp("", "%y");
  sp("", "%a");
  sp("\n", "%n");
  sp(" x", "%tx");
  sp("2024-03-05", "%Y-%m-%d %H");
  sp("03 05", "%m %d");
  sp("2024 Mar", "%Y %h");
  sp("Tue Mar  5 15:07:09 EST 2024", "%+");
  end("strptime_more");
}

static void s_clocks(void) {
  begin();
  zone("UTC");
  clockid_t ids[] = {CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW,
                     CLOCK_MONOTONIC_RAW_APPROX, CLOCK_UPTIME_RAW, CLOCK_UPTIME_RAW_APPROX,
                     CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID, (clockid_t)99};
  for (int i = 0; i < 9; i++) {
    struct timespec a, b, r;
    errno = 0;
    int rc = clock_gettime(ids[i], &a);
    int e = rc ? errno : 0;
    int rc2 = clock_gettime(ids[i], &b);
    errno = 0;
    int rr = clock_getres(ids[i], &r);
    int er = rr ? errno : 0;
    int mono = !rc && !rc2 && (b.tv_sec > a.tv_sec || (b.tv_sec == a.tv_sec && b.tv_nsec >= a.tv_nsec));
    P("id=%d rc=%d errno=%d mono=%d res=%d errno=%d small=%d\n", (int)ids[i], rc, e, mono, rr, er,
      !rr && r.tv_sec == 0 && r.tv_nsec > 0);
    errno = 0;
    uint64_t ns = clock_gettime_nsec_np(ids[i]);
    P(" nsec_np nonzero=%d errno=%d\n", ns != 0, ns ? 0 : errno);
  }
  time_t t = time(NULL), t2;
  struct timeval tv;
  struct timezone tz;
  gettimeofday(&tv, &tz);
  struct timespec ts;
  int g = timespec_get(&ts, TIME_UTC);
  time_t r = time(&t2);
  P("time_close=%d out=%d tsget=%d close=%d\n", llabs((long long)(tv.tv_sec - t)) <= 1, r == t2, g,
    llabs((long long)(ts.tv_sec - t)) <= 1);
  P("after2020=%d\n", t > 1577836800);
  mach_timebase_info_data_t tb;
  int k = mach_timebase_info(&tb);
  uint64_t m1 = mach_absolute_time();
  usleep(20000);
  uint64_t m2 = mach_absolute_time();
  double ms = (double)(m2 - m1) * tb.numer / tb.denom / 1e6;
  P("timebase=%d nonzero=%d slept=%d\n", k, tb.numer != 0 && tb.denom != 0, ms >= 19 && ms < 2000);
  end("clocks");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_gmtime();
  s_zones();
  s_mktime();
  s_asctime();
  s_strftime();
  s_strptime();
  s_extra();
  s_clocks();
  printf("\n  ]\n}\n");
  return 0;
}
