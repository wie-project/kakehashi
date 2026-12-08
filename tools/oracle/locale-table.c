/* Generator (not a scenario): emits the table of locale names macOS accepts and
 * their LC_NUMERIC, LC_MONETARY and nl_langinfo facts, the standalone month
 * names (%OB) and the %+ format, as Rust, for
 * kh-libsystem's locale_table.rs.
 *   clang -o /tmp/lt tools/oracle/locale-table.c && /tmp/lt >
 * crates/.../locale_table.rs Names come from the directory listing of
 * /usr/share/locale (file names only); facts come from setlocale()+localeconv()
 * on the Mac.
 */
#include <dirent.h>
#include <langinfo.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int cmp(const void *a, const void *b) {
  return strcmp(*(const char **)a, *(const char **)b);
}

#define MAXL 400
#define CAP 32768

static void app(char *dst, size_t cap, const char *s) {
  strncat(dst, s, cap - strlen(dst) - 1);
}
static void abytes_z(char *dst, size_t cap, const char *s, int nul) {
  app(dst, cap, "&[");
  for (const char *p = s; *p; p++) {
    char t[8];
    snprintf(t, sizeof t, "%s%u", p == s ? "" : ",", (unsigned char)*p);
    app(dst, cap, t);
  }
  if (nul)
    app(dst, cap, *s ? ",0" : "0");
  app(dst, cap, "]");
}
static void abytes(char *dst, size_t cap, const char *s) {
  abytes_z(dst, cap, s, 0);
}
static int intern(char keys[][CAP], int *n, const char *k) {
  for (int i = 0; i < *n; i++)
    if (!strcmp(keys[i], k))
      return i;
  strcpy(keys[*n], k);
  return (*n)++;
}

static void subst(char *s, size_t cap, const char *what, const char *token) {
  if (!*what)
    return;
  for (char *p = s; (p = strstr(p, what));) {
    char tail[1024];
    snprintf(tail, sizeof tail, "%s", p + strlen(what));
    snprintf(p, cap - (size_t)(p - s), "%s%s", token, tail);
    p += strlen(token);
  }
}

static struct tm sample(int year, int mon, int day, int wday, int hour) {
  struct tm t;
  memset(&t, 0, sizeof t);
  t.tm_year = year - 1900;
  t.tm_mon = mon;
  t.tm_mday = day;
  t.tm_wday = wday;
  t.tm_hour = hour;
  t.tm_min = 25;
  t.tm_sec = 36;
  t.tm_zone = (char *)"QQQ";
  return t;
}

/* The %+ format of the current locale, recovered from its output for one date
 * and checked against a second one. Exits when it cannot be recovered. */
static void date_fmt(char *fmt, size_t cap, const char *name) {
  struct tm a = sample(2003, 10, 7, 5, 14);
  char out[512];
  strftime(out, sizeof out, "%+", &a);
  snprintf(fmt, cap, "%s", out);
  static const char *const ORDERS[][15] = {
      {"%Y", "%Z", "%H", "%M", "%S", "%A", "%B", "%OB", "%a", "%b", "%e", "%d", "%y", "%m"},
      /* the abbreviated month is padded and the full one is not (ko_KR) */
      {"%Y", "%Z", "%H", "%M", "%S", "%b", "%A", "%a", "%e", "%d"},
      /* a month number followed by a month word (zh_CN.eucCN) */
      {"%Y", "%Z", "%H", "%M", "%S", "%_m", "%A", "%a", "%e", "%d"},
  };
  struct tm b = sample(2011, 3, 24, 0, 9);
  char want[512], got[512];
  strftime(want, sizeof want, "%+", &b);
  for (size_t o = 0; o < sizeof ORDERS / sizeof *ORDERS; o++) {
    snprintf(fmt, cap, "%s", out);
    for (size_t i = 0; i < 15 && ORDERS[o][i]; i++) {
      char part[256];
      strftime(part, sizeof part, ORDERS[o][i], &a);
      subst(fmt, cap, part, ORDERS[o][i]);
    }
    strftime(got, sizeof got, fmt, &b);
    if (!strcmp(want, got))
      return;
  }
  fprintf(stderr, "%s: cannot recover %%+: [%s] vs [%s] from [%s]\n", name, want, got, fmt);
  exit(1);
}

int main(void) {
  static char names[MAXL][64];
  const char *list[MAXL];
  int n = 0;
  DIR *d = opendir("/usr/share/locale");
  for (struct dirent *e; d && (e = readdir(d));) {
    if (e->d_name[0] == '.' || n >= MAXL)
      continue;
    strncpy(names[n], e->d_name, 63);
    list[n] = names[n];
    n++;
  }
  qsort(list, (size_t)n, sizeof *list, cmp);
  int cnt = 0;
  static char mons[MAXL][CAP];
  static char infos[MAXL][CAP];
  int nm = 0, ni = 0;
  static char rows[MAXL][2048];
  for (int i = 0; i < n; i++) {
    if (!setlocale(LC_ALL, list[i]))
      continue;
    struct lconv *lc = localeconv();
    char m[CAP] = "";
    char t[32];
    const char *strs[] = {lc->int_curr_symbol,   lc->currency_symbol,
                          lc->mon_decimal_point, lc->mon_thousands_sep,
                          lc->mon_grouping,      lc->positive_sign,
                          lc->negative_sign};
    app(m, sizeof m, "(");
    for (int k = 0; k < 7; k++) {
      abytes(m, sizeof m, strs[k]);
      app(m, sizeof m, ", ");
    }
    const signed char *c = (const signed char *)&lc->int_frac_digits;
    app(m, sizeof m, "[");
    for (int k = 0; k < 14; k++) {
      snprintf(t, sizeof t, "%s%d", k ? ", " : "", c[k]);
      app(m, sizeof m, t);
    }
    app(m, sizeof m, "])");
    char f[CAP] = "[";
    for (int it = 1; it <= 57; it++) {
      if (it > 1)
        app(f, sizeof f, ", ");
      abytes_z(f, sizeof f, nl_langinfo(it), 1);
    }
    for (int mon = 0; mon < 12; mon++) {
      struct tm tm = sample(2003, mon, 7, 5, 14);
      char month[256];
      if (!strftime(month, sizeof month, "%OB", &tm))
        month[0] = 0;
      app(f, sizeof f, ", ");
      abytes_z(f, sizeof f, month, 1);
    }
    /* What strftime prints for %p, and the %r layout it uses: unlike
     * nl_langinfo it leaves them empty where the locale has none. */
    struct tm am = sample(2003, 10, 7, 5, 3), pm = sample(2003, 10, 7, 5, 14);
    char half[2][256] = {"", ""}, r[256] = "";
    if (!strftime(half[0], sizeof half[0], "%p", &am))
      half[0][0] = 0;
    if (!strftime(half[1], sizeof half[1], "%p", &pm))
      half[1][0] = 0;
    if (strftime(r, sizeof r, "%r", &pm)) {
      char want[256];
      strftime(want, sizeof want, nl_langinfo(T_FMT_AMPM), &pm);
      if (strcmp(r, want)) {
        fprintf(stderr, "%s: %%r [%s] is not T_FMT_AMPM [%s]\n", list[i], r, want);
        return 1;
      }
    }
    char plus[1024];
    date_fmt(plus, sizeof plus, list[i]);
    app(f, sizeof f, ", ");
    abytes_z(f, sizeof f, plus, 1);
    for (int k = 0; k < 2; k++) {
      app(f, sizeof f, ", ");
      abytes_z(f, sizeof f, half[k], 1);
    }
    app(f, sizeof f, ", ");
    abytes_z(f, sizeof f, *r ? nl_langinfo(T_FMT_AMPM) : "", 1);
    app(f, sizeof f, "]");
    int a = intern(mons, &nm, m), b = intern(infos, &ni, f);
    snprintf(rows[cnt], sizeof rows[cnt], "    (\"%s\", ", list[i]);
    abytes(rows[cnt], sizeof rows[cnt], lc->decimal_point);
    app(rows[cnt], sizeof rows[cnt], ", ");
    abytes(rows[cnt], sizeof rows[cnt], lc->thousands_sep);
    app(rows[cnt], sizeof rows[cnt], ", ");
    abytes(rows[cnt], sizeof rows[cnt], lc->grouping);
    snprintf(t, sizeof t, ", %d, %d),\n", a, b);
    app(rows[cnt], sizeof rows[cnt], t);
    cnt++;
    setlocale(LC_ALL, "C");
  }
  printf(
      "#![cfg_attr(rustfmt, rustfmt::skip)]\n//! Generated by "
      "tools/oracle/locale-table.c from a macOS host: locale names the\n"
      "//! platform accepts and their `LC_NUMERIC`, `LC_MONETARY` and "
      "`nl_langinfo`\n"
      "//! facts. Do not edit by hand.\n\n"
      "/// `(name, decimal_point, thousands_sep, grouping, monetary index, "
      "langinfo index)`.\n"
      "pub(crate) type LocaleRow = (&'static str, &'static [u8], &'static "
      "[u8], &'static [u8], usize, usize);\n\n"
      "/// `LC_MONETARY`: the seven string fields of `struct lconv` in order\n"
      "/// (`int_curr_symbol` .. `negative_sign`), then the 14 numeric "
      "fields.\n"
      "pub(crate) type MonRow = (\n"
      "    &'static [u8], &'static [u8], &'static [u8], &'static [u8], "
      "&'static [u8], &'static [u8], &'static [u8],\n"
      "    [i8; 14],\n);\n\n"
      "/// `nl_langinfo` items 1..=57 (`D_T_FMT` .. `D_MD_ORDER`), then the 12\n"
      "/// standalone month names (`%%OB`), the `%%+` format, and what\n"
      "/// `strftime` uses for `%%p` (am, pm) and `%%r`.\n"
      "/// Every entry is NUL-terminated so `nl_langinfo` can hand out stable "
      "pointers.\n"
      "pub(crate) type InfoRow = [&'static [u8]; 73];\n\n"
      "pub(crate) const MONETARY: &[MonRow] = &[\n");
  for (int i = 0; i < nm; i++)
    printf("    %s,\n", mons[i]);
  printf("];\n\npub(crate) const LANGINFO: &[InfoRow] = &[\n");
  for (int i = 0; i < ni; i++)
    printf("    %s,\n", infos[i]);
  printf("];\n\npub(crate) const LOCALES: &[LocaleRow] = &[\n");
  for (int i = 0; i < cnt; i++)
    fputs(rows[i], stdout);
  printf("];\n");
  return 0;
}
