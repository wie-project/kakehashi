/* Oracle scenario: locale-dependent text conversion and wide printf/scanf.
 * In-process; bytes are reported as hex so invalid output stays valid JSON.
 * Covers ASCII, Cyrillic, CJK and an emoji (4-byte UTF-8).
 */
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
static void end(void) { printf("}"); }

static const wchar_t *W[] = {L"A", L"é", L"я", L"世", L"\U0001F600"};
static const char *N[] = {"ascii", "latin_e_acute", "cyrillic_ya", "cjk_shi", "emoji"};

static void conversions(const char *tag) {
  char name[64], buf[16];
  for (int i = 0; i < 5; i++) {
    mbstate_t st; memset(&st, 0, sizeof st);
    size_t n = wcrtomb(buf, W[i][0], &st);
    snprintf(name, sizeof name, "%s_wcrtomb_%s", tag, N[i]);
    begin(name); printf(", \"rc\": %ld", (long)n); if (n != (size_t)-1) hex("bytes", buf, n); end();
  }
  /* decode a UTF-8 string byte sequence */
  const char *utf8 = "\xd0\x9f\xd1\x80\xd0\xb8";     /* При */
  mbstate_t st; memset(&st, 0, sizeof st);
  wchar_t wc = 0; size_t n = mbrtowc(&wc, utf8, 6, &st);
  snprintf(name, sizeof name, "%s_mbrtowc_cyrillic", tag);
  begin(name); printf(", \"rc\": %ld, \"wc\": %ld", (long)n, (long)wc); end();
  const char *cjk = "\xe4\xb8\x96\xe7\x95\x8c";       /* 世界 */
  wchar_t out[8]; size_t cnt = mbstowcs(out, cjk, 8);
  snprintf(name, sizeof name, "%s_mbstowcs_cjk", tag);
  begin(name); printf(", \"rc\": %ld, \"first\": %ld", (long)cnt, (long)out[0]); end();
  char mb[32]; size_t back = wcstombs(mb, L"Привет", sizeof mb);
  snprintf(name, sizeof name, "%s_wcstombs_cyrillic", tag);
  begin(name); printf(", \"rc\": %ld", (long)back); if (back != (size_t)-1) hex("bytes", mb, back); end();
  snprintf(name, sizeof name, "%s_mblen_cjk", tag);
  begin(name); printf(", \"rc\": %d, \"mb_cur_max\": %d", mblen(cjk, 3), (int)MB_CUR_MAX); end();
}

static void printing(const char *tag) {
  char b[128]; int n; char name[64];
#define P(nm, ...) do { n = snprintf(b, sizeof b, __VA_ARGS__); snprintf(name, sizeof name, "%s_%s", tag, nm); \
    begin(name); printf(", \"rc\": %d", n); hex("bytes", b, n < 0 ? 0 : (size_t)(n < 127 ? n : 127)); end(); } while (0)
  P("ls_cyrillic", "%ls", L"Привет");
  P("ls_cjk", "%ls", L"世界");
  P("ls_mixed", "[%ls|%ls]", L"abc", L"яЯ");
  P("lc_cyrillic", "%lc", (wint_t)0x044f);
  P("lc_cjk", "%lc", (wint_t)0x4e16);
  P("lc_emoji", "%lc", (wint_t)0x1F600);
  P("ls_width", "[%8ls]", L"Привет");
  P("ls_left_width", "[%-8ls]", L"Привет");
  P("ls_prec", "[%.4ls]", L"Привет");
  P("ls_prec_cjk", "[%.4ls]", L"世界");
  P("s_utf8_passthrough", "%s", "Привет 世界");
  P("s_utf8_width", "[%12s]", "Привет");
  P("s_utf8_prec", "[%.4s]", "Привет");
  P("capital_S", "%S", L"Дом");
  P("capital_C", "%C", (wint_t)0x4e16);
  P("positional", "%2$s-%1$d", 5, "x");
  P("positional_repeat", "%1$d %1$d %2$s", 7, "y");
  P("positional_width", "[%1$*2$d]", 42, 6);
  P("grouping_flag", "%'d", 1234567);
}

static void scanning(const char *tag) {
  char name[64]; wchar_t ws[16]; wchar_t wc; char s[32]; int n;
  memset(ws, 0, sizeof ws);
  n = sscanf("\xd0\x9f\xd1\x80\xd0\xb8 rest", "%ls", ws);
  snprintf(name, sizeof name, "%s_scan_ls_cyrillic", tag);
  begin(name); printf(", \"rc\": %d, \"w0\": %ld, \"w1\": %ld, \"w2\": %ld", n, (long)ws[0], (long)ws[1], (long)ws[2]); end();
  wc = 0; n = sscanf("\xe4\xb8\x96\xe7\x95\x8c", "%lc", &wc);
  snprintf(name, sizeof name, "%s_scan_lc_cjk", tag);
  begin(name); printf(", \"rc\": %d, \"wc\": %ld", n, (long)wc); end();
  memset(s, 0, sizeof s);
  n = sscanf("\xd0\x9f\xd1\x80 \xd0\xb8", "%31s", s);
  snprintf(name, sizeof name, "%s_scan_s_utf8", tag);
  begin(name); printf(", \"rc\": %d", n); hex("bytes", s, strlen(s)); end();
  memset(s, 0, sizeof s);
  n = sscanf("\xd0\x9f\xd1\x80\xd0\xb8!", "%31[^!]", s);
  snprintf(name, sizeof name, "%s_scan_scanset_utf8", tag);
  begin(name); printf(", \"rc\": %d", n); hex("bytes", s, strlen(s)); end();
  memset(ws, 0, sizeof ws);
  n = sscanf("\xd0\x9f\xd1\x80!", "%l[^!]", ws);
  snprintf(name, sizeof name, "%s_scan_wscanset", tag);
  begin(name); printf(", \"rc\": %d, \"w0\": %ld, \"w1\": %ld", n, (long)ws[0], (long)ws[1]); end();
  wc = 0; n = sscanf("\xd1\x8f", "%1lc", &wc);
  snprintf(name, sizeof name, "%s_scan_lc_width1", tag);
  begin(name); printf(", \"rc\": %d, \"wc\": %ld", n, (long)wc); end();
  memset(ws, 0, sizeof ws);
  n = sscanf("\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2", "%2ls", ws);
  snprintf(name, sizeof name, "%s_scan_ls_width2", tag);
  begin(name); printf(", \"rc\": %d, \"w0\": %ld, \"w1\": %ld, \"w2\": %ld", n, (long)ws[0], (long)ws[1], (long)ws[2]); end();
  memset(s, 0, sizeof s);
  n = sscanf("\xd0\x9f\xd1\x80\xd0\xb8", "%3s", s);
  snprintf(name, sizeof name, "%s_scan_s_width3_bytes", tag);
  begin(name); printf(", \"rc\": %d", n); hex("bytes", s, strlen(s)); end();
  int a = -1, b2 = -1; n = sscanf("5 6", "%2$d %1$d", &a, &b2);
  snprintf(name, sizeof name, "%s_scan_positional", tag);
  begin(name); printf(", \"rc\": %d, \"a\": %d, \"b\": %d", n, a, b2); end();
}

static void charset_modes(void) {
  const char *modes[] = {"en_US.US-ASCII", "en_US.ISO8859-1"};
  for (int m = 0; m < 2; m++) {
    char tag[24]; snprintf(tag, sizeof tag, "m%d", m);
    setlocale(LC_ALL, modes[m]);
    char name[64], buf[8];
    mbstate_t st; memset(&st, 0, sizeof st);
    size_t n = wcrtomb(buf, 0xe9, &st);
    snprintf(name, sizeof name, "%s_wcrtomb_e_acute", tag);
    begin(name); printf(", \"rc\": %ld", (long)n); if (n != (size_t)-1) hex("bytes", buf, n); end();
    memset(&st, 0, sizeof st);
    wchar_t wc = 0; n = mbrtowc(&wc, "\xe9", 1, &st);
    snprintf(name, sizeof name, "%s_mbrtowc_0xe9", tag);
    begin(name); printf(", \"rc\": %ld, \"wc\": %ld", (long)n, (long)wc); end();
    char b[32]; int k = snprintf(b, sizeof b, "%lc|%ls", (wint_t)0xe9, L"\u00e9a");
    snprintf(name, sizeof name, "%s_printf_latin", tag);
    begin(name); printf(", \"rc\": %d", k); hex("bytes", b, k < 0 ? 0 : (size_t)k); end();
    setlocale(LC_ALL, "C");
  }
}

static void locale_names(void) {
  const char *names[] = {"POSIX", "C.UTF-8", "en_US", "en_US.ISO8859-1", "en_US.US-ASCII", "en_US.utf8",
                         "ru_RU.UTF-8", "ja_JP.UTF-8", "xx_NOPE.UTF-8", "en_US.BOGUS", "en", "UTF-8", "de_DE.UTF-8"};
  char name[64];
  for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
    const char *r = setlocale(LC_ALL, names[i]);
    snprintf(name, sizeof name, "name_%s", names[i]);
    begin(name); printf(", \"ok\": %s, \"returned\": \"%s\", \"mb_cur_max\": %d", r ? "true" : "false", r ? r : "", (int)MB_CUR_MAX); end();
    setlocale(LC_ALL, "C");
  }
  { /* "" reads LC_ALL / LC_CTYPE / LANG from the environment */
    unsetenv("LC_ALL"); unsetenv("LC_CTYPE"); unsetenv("LANG");
    const char *r = setlocale(LC_ALL, "");
    begin("empty_no_env"); printf(", \"returned\": \"%s\"", r ? r : "(null)"); end();
    setenv("LANG", "ru_RU.UTF-8", 1);
    r = setlocale(LC_ALL, "");
    begin("empty_lang"); printf(", \"returned\": \"%s\", \"mb_cur_max\": %d", r ? r : "(null)", (int)MB_CUR_MAX); end();
    setenv("LC_CTYPE", "en_US.UTF-8", 1);
    r = setlocale(LC_ALL, "");
    begin("empty_lang_and_lc_ctype"); printf(", \"returned\": \"%s\"", r ? r : "(null)"); end();
    setenv("LC_ALL", "C", 1);
    r = setlocale(LC_ALL, "");
    begin("empty_lc_all_wins"); printf(", \"returned\": \"%s\"", r ? r : "(null)"); end();
    unsetenv("LC_ALL"); unsetenv("LC_CTYPE"); unsetenv("LANG");
    setlocale(LC_ALL, "C");
  }
  { /* single category */
    setlocale(LC_ALL, "C");
    const char *r = setlocale(LC_CTYPE, "en_US.UTF-8");
    begin("ctype_only"); printf(", \"returned\": \"%s\", \"all\": \"%s\", \"numeric\": \"%s\", \"mb_cur_max\": %d",
                                r ? r : "", setlocale(LC_ALL, NULL), setlocale(LC_NUMERIC, NULL), (int)MB_CUR_MAX); end();
    setlocale(LC_ALL, "C");
  }
  const char *num[] = {"C", "en_US.UTF-8", "en_GB.UTF-8", "de_DE.UTF-8", "fr_FR.UTF-8", "ru_RU.UTF-8", "ja_JP.UTF-8",
                       "zh_CN.UTF-8", "es_ES.UTF-8", "it_IT.UTF-8", "pt_BR.UTF-8", "pl_PL.UTF-8", "uk_UA.UTF-8",
                       "ko_KR.UTF-8", "nl_NL.UTF-8", "sv_SE.UTF-8", "de_CH.UTF-8", "en_IN.UTF-8"};
  for (unsigned i = 0; i < sizeof num / sizeof *num; i++) {
    setlocale(LC_ALL, num[i]);
    struct lconv *lc = localeconv();
    snprintf(name, sizeof name, "numeric_%s", num[i]);
    begin(name); printf(", \"decimal_point\": \"%s\"", lc->decimal_point);
    hex("thousands_sep_hex", lc->thousands_sep, strlen(lc->thousands_sep));
    hex("grouping_hex", lc->grouping, strlen(lc->grouping)); end();
    char b[64]; int n = snprintf(b, sizeof b, "%'.2f", 1234567.891);
    snprintf(name, sizeof name, "fmt_%s", num[i]);
    begin(name); hex("bytes", b, (size_t)n); end();
    setlocale(LC_ALL, "C");
  }
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  begin("default_locale_name"); printf(", \"name\": \"%s\"", setlocale(LC_ALL, NULL)); end();
  conversions("c"); printing("c"); scanning("c");
  const char *r = setlocale(LC_ALL, "en_US.UTF-8");
  begin("set_utf8_locale"); printf(", \"ok\": %s, \"name\": \"%s\"", r ? "true" : "false", r ? r : ""); end();
  conversions("utf8"); printing("utf8"); scanning("utf8");
  r = setlocale(LC_ALL, "xx_NOPE.UTF-8");
  begin("set_unknown_locale"); printf(", \"ok\": %s", r ? "true" : "false"); end();
  begin("back_to_c"); printf(", \"name\": \"%s\"", setlocale(LC_ALL, "C")); end();
  charset_modes();
  locale_names();
  printf("\n  ]\n}\n");
  return 0;
}
