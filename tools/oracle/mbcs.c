/* Oracle scenario: multi-byte LC_CTYPE charsets (EUC-JP, EUC-KR, EUC-CN, GB2312,
 * CP949, Big5, Shift-JIS, GBK, GB18030). wchar_t is the character's bytes packed
 * big-endian, not Unicode. Dense sweeps are reported as FNV-1a hashes so the
 * whole 1- and 2-byte space is compared, plus explicit samples.
 */
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int first = 1;
static void begin(const char *name) { printf("%s\n    {\"scenario\": \"%s\"", first ? "" : ",", name); first = 0; }
static void end(void) { printf("}"); }
static unsigned long long h;
static void mix(unsigned long long v) { h ^= v; h *= 1099511628211ULL; }

static const char *SETS[] = {"ja_JP.eucJP", "ko_KR.eucKR", "zh_CN.eucCN", "zh_CN.GB2312", "ko_KR.CP949",
                             "zh_TW.Big5", "ja_JP.SJIS", "zh_CN.GBK", "zh_CN.GB18030"};

static size_t dec(const unsigned char *b, size_t n, wchar_t *w) {
  mbstate_t st; memset(&st, 0, sizeof st); *w = 0; return mbrtowc(w, (const char *)b, n, &st);
}
static void hexb(const char *k, const unsigned char *b, size_t n) {
  printf(", \"%s\": \"", k); for (size_t i = 0; i < n; i++) printf("%02x", b[i]); printf("\"");
}

static void sweep(const char *loc) {
  char name[96]; wchar_t w;
  snprintf(name, sizeof name, "dec12_%s", loc); begin(name);
  h = 1469598103934665603ULL;
  for (int a = 0; a < 256; a++) {
    unsigned char b1[1] = {(unsigned char)a};
    size_t r = dec(b1, 1, &w); mix(r); mix((unsigned)w);
    for (int c = 0; c < 256; c++) { unsigned char b2[2] = {(unsigned char)a, (unsigned char)c}; r = dec(b2, 2, &w); mix(r); mix((unsigned)w); }
  }
  printf(", \"hash\": \"%016llx\"", h); end();
  snprintf(name, sizeof name, "dec34_%s", loc); begin(name);
  h = 1469598103934665603ULL;
  const unsigned char leads[] = {0x00, 0x40, 0x81, 0x8e, 0x8f, 0x90, 0xa1, 0xb0, 0xfe};
  for (unsigned i = 0; i < sizeof leads; i++) for (int b = 0; b < 256; b++) for (int c = 0; c < 256; c++) {
    unsigned char t[3] = {leads[i], (unsigned char)b, (unsigned char)c}; size_t r = dec(t, 3, &w); mix(r); mix((unsigned)w);
    for (int d = 0x2f; d < 0x3b; d++) { unsigned char q[4] = {leads[i], (unsigned char)b, (unsigned char)c, (unsigned char)d}; r = dec(q, 4, &w); mix(r); mix((unsigned)w); }
  }
  printf(", \"hash\": \"%016llx\"", h); end();
  snprintf(name, sizeof name, "enc_%s", loc); begin(name);
  h = 1469598103934665603ULL; char o[8]; mbstate_t st;
  for (unsigned long x = 0; x < 0x30000; x++) { memset(&st, 0, sizeof st); size_t r = wcrtomb(o, (wchar_t)x, &st); mix(r); if (r < 8) for (size_t i = 0; i < r; i++) mix((unsigned char)o[i]); }
  for (unsigned hi = 0; hi < 128; hi++) for (unsigned m = 0; m < 256; m += 1) for (unsigned lo = 0; lo < 256; lo += 5) {
    unsigned long x = ((unsigned long)hi << 24) | (m << 16) | (lo << 8) | 0x30;
    memset(&st, 0, sizeof st); size_t r = wcrtomb(o, (wchar_t)x, &st); mix(r); if (r < 8) for (size_t i = 0; i < r; i++) mix((unsigned char)o[i]); }
  printf(", \"hash\": \"%016llx\"", h); end();
  /* wchar_t values with the top bit set */
  snprintf(name, sizeof name, "encneg_%s", loc); begin(name);
  h = 1469598103934665603ULL;
  for (unsigned hi = 128; hi < 256; hi++) for (unsigned m = 0; m < 256; m += 3) for (unsigned lo = 0; lo < 256; lo += 1) {
    unsigned long x = ((unsigned long)hi << 24) | (m << 16) | (lo << 8) | (m ^ lo);
    memset(&st, 0, sizeof st); size_t r = wcrtomb(o, (wchar_t)x, &st); mix(r); if (r < 8) for (size_t i = 0; i < r; i++) mix((unsigned char)o[i]); }
  printf(", \"hash\": \"%016llx\"", h); end();
}

static void samples(const char *loc) {
  char name[96]; wchar_t w; size_t r;
  /* mblen/mbtowc keep a pending character between calls and a charset change
   * does not clear it, so start each charset clean. */
  mblen(NULL, 0); mbtowc(NULL, NULL, 0);
  /* incremental decoding across calls */
  unsigned char s[4]; int n = 0; const char *seqs[] = {"a4a2", "8fb0a1", "81308130", "8140", "82a0"};
  for (unsigned k = 0; k < 5; k++) {
    n = 0; for (const char *p = seqs[k]; p[0] && p[1]; p += 2) { char t[3] = {p[0], p[1], 0}; s[n++] = (unsigned char)strtol(t, 0, 16); }
    mbstate_t st; memset(&st, 0, sizeof st); w = 0; int steps = 0; long last = 0; size_t tot = 0;
    for (int i = 0; i < n; i++) { r = mbrtowc(&w, (const char *)s + i, 1, &st); steps++; last = (long)r; if (r != (size_t)-2) { tot = r; break; } }
    snprintf(name, sizeof name, "incr_%s_%s", seqs[k], loc);
    begin(name); printf(", \"steps\": %d, \"last\": %ld, \"w\": %u, \"mbsinit\": %d", steps, last, (unsigned)w, mbsinit(&st)); (void)tot; end();
  }
  /* strings */
  const unsigned char text[] = {'a', 0xa4, 0xa2, 'b', 0xb0, 0xa1, 0};
  wchar_t out[16]; memset(out, 0, sizeof out);
  size_t cnt = mbstowcs(out, (const char *)text, 16);
  snprintf(name, sizeof name, "mbstowcs_%s", loc);
  begin(name); printf(", \"rc\": %ld, \"w\": [%u, %u, %u, %u, %u]", (long)cnt, (unsigned)out[0], (unsigned)out[1], (unsigned)out[2], (unsigned)out[3], (unsigned)out[4]); end();
  char back[32]; size_t bn = wcstombs(back, out, sizeof back);
  snprintf(name, sizeof name, "wcstombs_%s", loc);
  begin(name); printf(", \"rc\": %ld", (long)bn); if (bn != (size_t)-1) hexb("bytes", (unsigned char *)back, bn); end();
  snprintf(name, sizeof name, "mblen_%s", loc);
  begin(name); printf(", \"ascii\": %d, \"two\": %d, \"cut\": %d, \"nul\": %d, \"mb_cur_max\": %d", mblen("a", 1), mblen((const char *)text + 1, 2), mblen((const char *)text + 1, 1), mblen("", 1), (int)MB_CUR_MAX); end();
  snprintf(name, sizeof name, "btowc_%s", loc);
  begin(name); printf(", \"a\": %d, \"c3\": %d, \"80\": %d, \"a1\": %d, \"e0\": %d, \"b1\": %d, \"wctob_41\": %d, \"wctob_a4a2\": %d",
                     (int)btowc('a'), (int)btowc(0xc3), (int)btowc(0x80), (int)btowc(0xa1), (int)btowc(0xe0), (int)btowc(0xb1), wctob(0x41), wctob(0xa4a2)); end();
  /* printf / scanf through the charset */
  char b[64]; int k = snprintf(b, sizeof b, "[%ls|%lc]", out, (wint_t)out[1]);
  snprintf(name, sizeof name, "printf_%s", loc);
  begin(name); printf(", \"rc\": %d", k); hexb("bytes", (unsigned char *)b, k < 0 ? 0 : (size_t)k); end();
  wchar_t sc[8] = {0}; int sn = sscanf((const char *)text, "%ls", sc);
  snprintf(name, sizeof name, "scanf_%s", loc);
  begin(name); printf(", \"rc\": %d, \"w\": [%u, %u, %u, %u]", sn, (unsigned)sc[0], (unsigned)sc[1], (unsigned)sc[2], (unsigned)sc[3]); end();
  snprintf(name, sizeof name, "codeset_%s", loc);
  begin(name); printf(", \"codeset\": \"%s\"", loc + strlen(loc) - (strchr(loc, '.') ? strlen(strchr(loc, '.') + 1) : 0)); end();
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  for (unsigned i = 0; i < sizeof SETS / sizeof *SETS; i++) {
    if (!setlocale(LC_ALL, SETS[i])) { char name[64]; snprintf(name, sizeof name, "refused_%s", SETS[i]); begin(name); end(); continue; }
    sweep(SETS[i]); samples(SETS[i]);
    setlocale(LC_ALL, "C");
  }
  printf("\n  ]\n}\n");
  return 0;
}
