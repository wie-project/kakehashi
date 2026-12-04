/* Oracle scenario: <ctype.h> and <wctype.h> per locale: character classes,
 * case maps and wcwidth. Hashes cover wchar_t 0..0x40000, the EUC-JP three-byte
 * block and a sparse sweep of the rest; the narrow functions cover 0..255.
 */
#include <ctype.h>
#include <locale.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

static int first = 1;
static void begin(const char *name) { printf("%s\n    {\"scenario\": \"%s\"", first ? "" : ",", name); first = 0; }
static void end(void) { printf("}"); }
static unsigned long long h;
static void mix(unsigned long long v) { h = (h ^ v) * 1099511628211ULL; }

static unsigned wmask(wint_t c) {
  return (iswalnum(c) != 0) | (iswalpha(c) != 0) << 1 | (iswblank(c) != 0) << 2 | (iswcntrl(c) != 0) << 3 |
         (iswdigit(c) != 0) << 4 | (iswgraph(c) != 0) << 5 | (iswlower(c) != 0) << 6 | (iswprint(c) != 0) << 7 |
         (iswpunct(c) != 0) << 8 | (iswspace(c) != 0) << 9 | (iswupper(c) != 0) << 10 | (iswxdigit(c) != 0) << 11;
}
static unsigned nmask(int c) {
  return (isalnum(c) != 0) | (isalpha(c) != 0) << 1 | (isblank(c) != 0) << 2 | (iscntrl(c) != 0) << 3 |
         (isdigit(c) != 0) << 4 | (isgraph(c) != 0) << 5 | (islower(c) != 0) << 6 | (isprint(c) != 0) << 7 |
         (ispunct(c) != 0) << 8 | (isspace(c) != 0) << 9 | (isupper(c) != 0) << 10 | (isxdigit(c) != 0) << 11;
}
static void one(wint_t c) { mix(wmask(c)); mix(towlower(c)); mix(towupper(c)); mix((unsigned)wcwidth((wchar_t)c)); }

static const char *LOCALES[] = {"C", "en_US.US-ASCII", "en_US.UTF-8", "ru_RU.UTF-8", "ja_JP.UTF-8", "tr_TR.UTF-8",
  "el_GR.UTF-8", "en_US.ISO8859-1", "ca_ES.ISO8859-1", "en_US.ISO8859-15", "pl_PL.ISO8859-2", "ru_RU.ISO8859-5",
  "el_GR.ISO8859-7", "tr_TR.ISO8859-9", "lt_LT.ISO8859-13", "ru_RU.KOI8-R", "uk_UA.KOI8-U", "ru_RU.CP1251",
  "ru_RU.CP866", "ja_JP.eucJP", "ko_KR.eucKR", "zh_CN.eucCN", "zh_TW.Big5", "ja_JP.SJIS", "zh_CN.GBK",
  "zh_CN.GB18030", "zh_HK.Big5HKSCS", "kk_KZ.PT154", "hy_AM.ARMSCII-8", "hi_IN.ISCII-DEV", "be_BY.CP1131"};

int main(void) {
  printf("{\n  \"scenarios\": [");
  for (unsigned i = 0; i < sizeof LOCALES / sizeof *LOCALES; i++) {
    char name[96];
    if (!setlocale(LC_ALL, LOCALES[i])) { snprintf(name, sizeof name, "refused_%s", LOCALES[i]); begin(name); end(); continue; }
    snprintf(name, sizeof name, "wide_%s", LOCALES[i]); begin(name);
    h = 1469598103934665603ULL;
    for (unsigned long c = 0; c < 0x40000; c++) one((wint_t)c);
    for (unsigned long c = 0x8f0000; c < 0x900000; c++) one((wint_t)c);
    for (unsigned long c = 0x40000; c < 0x1100000; c += 0x77) one((wint_t)c);
    for (unsigned long c = 0x1100000; c < 0xfffffff0UL; c += 0x10001) one((wint_t)c);
    one((wint_t)-1); one(WEOF);
    printf(", \"hash\": \"%016llx\"", h); end();
    snprintf(name, sizeof name, "narrow_%s", LOCALES[i]); begin(name);
    h = 1469598103934665603ULL;
    for (int c = -1; c < 256; c++) { mix(nmask(c)); mix((unsigned)tolower(c)); mix((unsigned)toupper(c)); }
    printf(", \"hash\": \"%016llx\", \"e9\": [%d, %d, %d]", h, isalpha(0xe9) != 0, tolower(0xc9), toupper(0xe9)); end();
    snprintf(name, sizeof name, "iswctype_%s", LOCALES[i]); begin(name);
    h = 1469598103934665603ULL;
    const char *cls[] = {"alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"};
    for (int k = 0; k < 12; k++) { wctype_t t = wctype(cls[k]); for (unsigned long c = 0; c < 0x500; c++) mix(iswctype((wint_t)c, t) != 0); }
    wctrans_t lo = wctrans("tolower"), up = wctrans("toupper");
    for (unsigned long c = 0; c < 0x500; c++) { mix(towctrans((wint_t)c, lo)); mix(towctrans((wint_t)c, up)); }
    printf(", \"hash\": \"%016llx\", \"bogus\": %d", h, (int)wctype("bogus")); end();
    snprintf(name, sizeof name, "next_%s", LOCALES[i]); begin(name);
    h = 1469598103934665603ULL;
    const char *nc[] = {"alpha", "digit", "upper", "lower", "print", "punct", "blank", "alnum", "space", "xdigit"};
    long total = 0;
    for (int k = 0; k < 10; k++) {
      wctype_t t = wctype(nc[k]);
      long steps = 0;
      for (wint_t c = nextwctype((wint_t)-1, t); c != (wint_t)-1 && steps < 3000000; c = nextwctype(c, t)) { mix(c); steps++; }
      mix((unsigned long long)steps); total += steps;
    }
    wctype_t al = wctype("alpha");
    printf(", \"hash\": \"%016llx\", \"total\": %ld, \"edges\": [%d, %d, %d, %d, %d, %d]", h, total,
           (int)nextwctype(0x10ffff, al), (int)nextwctype(0x10fffe, wctype("print")), (int)nextwctype(0x8effff, al),
           (int)nextwctype(0x7fffffff, al), (int)nextwctype(-5, al), (int)nextwctype(0, 0)); end();
    setlocale(LC_ALL, "C");
  }
  printf("\n  ]\n}\n");
  return 0;
}
