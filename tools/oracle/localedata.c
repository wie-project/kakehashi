/* Oracle scenario: per-category locale data. LC_MONETARY through localeconv(),
 * LC_TIME / LC_MESSAGES / LC_MONETARY through nl_langinfo(), the codeset name,
 * and single-byte charsets (bytes map to wchar_t of the same value).
 * All strings are reported as hex so any bytes stay valid JSON.
 */
#include <langinfo.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int first = 1;
static void begin(const char *name) { printf("%s\n    {\"scenario\": \"%s\"", first ? "" : ",", name); first = 0; }
static void hex(const char *k, const char *b, size_t n) {
  printf(", \"%s\": \"", k);
  for (size_t i = 0; i < n; i++) printf("%02x", (unsigned char)b[i]);
  printf("\"");
}
static void hexs(const char *k, const char *s) { hex(k, s, strlen(s)); }
static void end(void) { printf("}"); }

static const char *LOCALES[] = {"C", "en_US.UTF-8", "en_GB.UTF-8", "de_DE.UTF-8", "de_CH.UTF-8", "fr_FR.UTF-8",
  "fr_CA.UTF-8", "ru_RU.UTF-8", "ja_JP.UTF-8", "zh_CN.UTF-8", "ko_KR.UTF-8", "ar_EG.UTF-8", "he_IL.UTF-8",
  "hi_IN.UTF-8", "th_TH.UTF-8", "tr_TR.UTF-8", "pt_BR.UTF-8", "es_MX.UTF-8", "sv_SE.UTF-8", "nl_NL.UTF-8",
  "pl_PL.UTF-8", "uk_UA.UTF-8", "fi_FI.UTF-8", "en_US.ISO8859-1", "en_US.ISO8859-15", "ru_RU.KOI8-R",
  "ru_RU.CP1251", "ru_RU.ISO8859-5", "el_GR.ISO8859-7", "tr_TR.ISO8859-9", "pl_PL.ISO8859-2", "en_US.US-ASCII"};

static void money(const char *loc) {
  char name[96];
  setlocale(LC_ALL, loc);
  struct lconv *l = localeconv();
  snprintf(name, sizeof name, "money_%s", loc);
  begin(name);
  hexs("int_curr_symbol", l->int_curr_symbol); hexs("currency_symbol", l->currency_symbol);
  hexs("mon_decimal_point", l->mon_decimal_point); hexs("mon_thousands_sep", l->mon_thousands_sep);
  hexs("mon_grouping", l->mon_grouping); hexs("positive_sign", l->positive_sign); hexs("negative_sign", l->negative_sign);
  printf(", \"nums\": [%d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d]",
         l->int_frac_digits, l->frac_digits, l->p_cs_precedes, l->p_sep_by_space, l->n_cs_precedes, l->n_sep_by_space,
         l->p_sign_posn, l->n_sign_posn, l->int_p_cs_precedes, l->int_n_cs_precedes, l->int_p_sep_by_space,
         l->int_n_sep_by_space, l->int_p_sign_posn, l->int_n_sign_posn);
  end();
}

static void langinfo(const char *loc) {
  char name[96];
  setlocale(LC_ALL, loc);
  /* time: items 1..49 and 57; messages: 52..55; money: 56; codeset: 0; numeric: 50, 51 */
  for (int group = 0; group < 3; group++) {
    int lo = group == 0 ? 1 : group == 1 ? 45 : 50, hi = group == 0 ? 44 : group == 1 ? 49 : 57;
    snprintf(name, sizeof name, "info%d_%s", group, loc);
    begin(name);
    printf(", \"items\": [");
    for (int it = lo; it <= hi; it++) {
      printf("%s\"", it == lo ? "" : ", ");
      for (const char *p = nl_langinfo(it); *p; p++) printf("%02x", (unsigned char)*p);
      printf("\"");
    }
    printf("]");
    end();
  }
  snprintf(name, sizeof name, "codeset_%s", loc);
  begin(name); hexs("codeset", nl_langinfo(CODESET)); printf(", \"mb_cur_max\": %d", (int)MB_CUR_MAX); end();
}

static void single_byte(const char *loc) {
  char name[96];
  if (!setlocale(LC_ALL, loc)) return;
  mbstate_t st; memset(&st, 0, sizeof st);
  unsigned sum = 0; int bad = 0; char out[8];
  for (int b = 1; b < 256; b++) {
    wchar_t wc = 0; char c = (char)b; memset(&st, 0, sizeof st);
    size_t r = mbrtowc(&wc, &c, 1, &st);
    if (r != 1 || (unsigned)wc != (unsigned)b) bad++;
    memset(&st, 0, sizeof st);
    size_t w = wcrtomb(out, (wchar_t)b, &st);
    if (w != 1 || (unsigned char)out[0] != b) bad++;
    sum += (unsigned)wc;
  }
  memset(&st, 0, sizeof st);
  size_t over = wcrtomb(out, (wchar_t)0x100, &st);
  snprintf(name, sizeof name, "bytes_%s", loc);
  begin(name); printf(", \"mismatches\": %d, \"sum\": %u, \"wc_100_rc\": %ld, \"mb_cur_max\": %d", bad, sum, (long)over, (int)MB_CUR_MAX); end();
}

static void per_category(void) {
  setlocale(LC_ALL, "C");
  setlocale(LC_TIME, "ru_RU.UTF-8");
  begin("cat_time_only"); hexs("day1", nl_langinfo(DAY_1)); hexs("yesstr", nl_langinfo(YESSTR));
  hexs("crncystr", nl_langinfo(CRNCYSTR)); hexs("currency", localeconv()->currency_symbol); end();
  setlocale(LC_MESSAGES, "ru_RU.UTF-8");
  begin("cat_plus_messages"); hexs("day1", nl_langinfo(DAY_1)); hexs("yesstr", nl_langinfo(YESSTR)); end();
  setlocale(LC_MONETARY, "de_DE.UTF-8");
  begin("cat_plus_monetary"); hexs("crncystr", nl_langinfo(CRNCYSTR)); hexs("currency", localeconv()->currency_symbol);
  hexs("decimal", localeconv()->decimal_point); end();
  setlocale(LC_NUMERIC, "de_DE.UTF-8");
  begin("cat_plus_numeric"); hexs("radix", nl_langinfo(RADIXCHAR)); hexs("thousep", nl_langinfo(THOUSEP));
  hexs("decimal", localeconv()->decimal_point); end();
  setlocale(LC_ALL, "C");
  begin("cat_back_to_c"); hexs("day1", nl_langinfo(DAY_1)); hexs("crncystr", nl_langinfo(CRNCYSTR));
  hexs("currency", localeconv()->currency_symbol); printf(", \"frac\": %d", localeconv()->frac_digits); end();
  /* a failed setlocale leaves everything as it was */
  setlocale(LC_ALL, "ru_RU.UTF-8");
  const char *r = setlocale(LC_ALL, "xx_NOPE.UTF-8");
  begin("failed_set_keeps_data"); printf(", \"ok\": %s", r ? "true" : "false"); hexs("day1", nl_langinfo(DAY_1)); end();
  setlocale(LC_ALL, "C");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  for (unsigned i = 0; i < sizeof LOCALES / sizeof *LOCALES; i++) { money(LOCALES[i]); langinfo(LOCALES[i]); }
  for (unsigned i = 0; i < sizeof LOCALES / sizeof *LOCALES; i++) single_byte(LOCALES[i]);
  per_category();
  const char *multibyte[] = {"ja_JP.eucJP", "zh_TW.Big5", "ko_KR.eucKR", "ja_JP.SJIS"};
  for (unsigned i = 0; i < 4; i++) {
    const char *r = setlocale(LC_ALL, multibyte[i]);
    char name[64]; snprintf(name, sizeof name, "multibyte_%s", multibyte[i]);
    begin(name); printf(", \"ok\": %s, \"mb_cur_max\": %d", r ? "true" : "false", r ? (int)MB_CUR_MAX : 0); end();
    setlocale(LC_ALL, "C");
  }
  printf("\n  ]\n}\n");
  return 0;
}
