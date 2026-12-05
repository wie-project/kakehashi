/* Oracle scenario: string and memory primitives (strcmp family, strl*, strn*,
 * search, tokenizers, mem*). Records return values (including magnitudes of
 * comparison results), truncation, padding and edge cases such as empty
 * needles, '\0' as the searched character and bytes above 0x7f.
 * Everything runs in-process; each scenario is one JSON row.
 */
#define _DARWIN_C_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>

static int first = 1;
static char out[8192];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
static void P(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
}

static void begin(void) { on = 0; out[0] = 0; }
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

static const char *off(const char *base, const char *p) {
  static char ring[8][32];
  static int k;
  char *b = ring[k++ & 7];
  if (!p) return "NULL";
  snprintf(b, 32, "+%ld", (long)(p - base));
  return b;
}

static int sg(int v) { return (v > 0) - (v < 0); }

static void s_compare(void) {
  begin();
  const char *a = "abc", *b = "abd", *e = "", *hi = "\xff", *lo = "\x01";
  P("strcmp lt=%d gt=%d eq=%d empty=%d,%d hi=%d lo=%d\n", sg(strcmp(a, b)), sg(strcmp(b, a)), sg(strcmp(a, a)), sg(strcmp(e, a)), sg(strcmp(a, e)), sg(strcmp(hi, lo)), sg(strcmp(lo, hi)));
  P("strcmp prefix=%d,%d far=%d\n", sg(strcmp("ab", "abc")), sg(strcmp("abc", "ab")), sg(strcmp("a", "z")));
  P("strncmp n0=%d n2=%d n3=%d n9=%d hi=%d\n", sg(strncmp(a, b, 0)), sg(strncmp(a, b, 2)), sg(strncmp(a, b, 3)), sg(strncmp(a, b, 9)), sg(strncmp(hi, lo, 1)));
  P("memcmp eq=%d lt=%d gt=%d n0=%d hi=%d far=%d\n", sg(memcmp("abc", "abc", 3)), sg(memcmp("abc", "abd", 3)), sg(memcmp("abd", "abc", 3)), sg(memcmp("x", "y", 0)), sg(memcmp("\xff", "\x01", 1)), sg(memcmp("\x00\x05", "\x00\x01", 2)));
  P("strcasecmp eq=%d lt=%d gt=%d mixed=%d empty=%d hi=%d\n", strcasecmp("ABC", "abc"), strcasecmp("abc", "abd"), strcasecmp("abd", "ABC"), strcasecmp("Abc", "aBD"), strcasecmp("", "a"), strcasecmp("\xe9", "\xc9"));
  P("strncasecmp n0=%d n2=%d n3=%d far=%d\n", strncasecmp("a", "b", 0), strncasecmp("ABx", "aby", 2), strncasecmp("ABx", "aby", 3), strncasecmp("A", "z", 1));
  P("strcoll=%d,%d,%d\n", sg(strcoll("a", "b")), sg(strcoll("b", "a")), sg(strcoll("a", "a")));
  P("bcmp eq=%d ne=%d\n", bcmp("abc", "abc", 3), bcmp("abc", "abd", 3) != 0);
  end("compare");
}

static void s_copy(void) {
  begin();
  char buf[16];
  memset(buf, 'x', sizeof buf);
  char *r = strcpy(buf, "hi"); P("strcpy ret_is_dst=%d len=%zu next=%c\n", r == buf, strlen(buf), buf[3]);
  memset(buf, 'x', sizeof buf);
  r = strncpy(buf, "hi", 6); P("strncpy pad ret_is_dst=%d bytes=%d,%d,%d,%d,%d,%d,%c\n", r == buf, buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6]);
  memset(buf, 'x', sizeof buf);
  r = strncpy(buf, "hello", 3); P("strncpy trunc term=%d bytes=%c%c%c%c\n", buf[3] == 0, buf[0], buf[1], buf[2], buf[3]);
  memset(buf, 'x', sizeof buf);
  r = stpcpy(buf, "abc"); P("stpcpy ret=%s len=%zu\n", off(buf, r), strlen(buf));
  memset(buf, 'x', sizeof buf);
  r = stpncpy(buf, "ab", 5); P("stpncpy short ret=%s bytes=%d,%d,%d,%d,%d,%c\n", off(buf, r), buf[0], buf[1], buf[2], buf[3], buf[4], buf[5]);
  memset(buf, 'x', sizeof buf);
  r = stpncpy(buf, "abcdef", 3); P("stpncpy trunc ret=%s b3=%c\n", off(buf, r), buf[3]);
  memset(buf, 0, sizeof buf); strcpy(buf, "ab");
  r = strcat(buf, "cd"); P("strcat ret_is_dst=%d %s\n", r == buf, buf);
  memset(buf, 0, sizeof buf); strcpy(buf, "ab");
  r = strncat(buf, "cdef", 2); P("strncat %s len=%zu nul=%d\n", buf, strlen(buf), buf[4] == 0);
  r = strncat(buf, "zz", 0); P("strncat0 %s\n", buf);
  end("copy");
}

static void s_strl(void) {
  begin();
  char buf[8];
  memset(buf, 'x', sizeof buf);
  size_t n = strlcpy(buf, "abc", sizeof buf); P("strlcpy fit n=%zu %s b4=%d\n", n, buf, buf[4]);
  memset(buf, 'x', sizeof buf);
  n = strlcpy(buf, "abcdefghij", sizeof buf); P("strlcpy trunc n=%zu %s len=%zu\n", n, buf, strlen(buf));
  memset(buf, 'x', sizeof buf);
  n = strlcpy(buf, "abc", 0); P("strlcpy size0 n=%zu b0=%c\n", n, buf[0]);
  memset(buf, 'x', sizeof buf);
  n = strlcpy(buf, "abc", 1); P("strlcpy size1 n=%zu b0=%d b1=%c\n", n, buf[0], buf[1]);
  memset(buf, 'x', sizeof buf);
  n = strlcpy(buf, "abcdefg", 8); P("strlcpy exact n=%zu %s\n", n, buf);
  memset(buf, 0, sizeof buf); strcpy(buf, "ab");
  n = strlcat(buf, "cd", sizeof buf); P("strlcat fit n=%zu %s\n", n, buf);
  n = strlcat(buf, "efghij", sizeof buf); P("strlcat trunc n=%zu %s len=%zu\n", n, buf, strlen(buf));
  memset(buf, 'x', sizeof buf);
  n = strlcat(buf, "ab", sizeof buf); P("strlcat unterminated n=%zu b0=%c\n", n, buf[0]);
  memset(buf, 0, sizeof buf); strcpy(buf, "abc");
  n = strlcat(buf, "zz", 0); P("strlcat size0 n=%zu %s\n", n, buf);
  n = strlcat(buf, "zz", 3); P("strlcat size_eq_len n=%zu %s\n", n, buf);
  n = strlcat(buf, "zz", 4); P("strlcat size_len_plus1 n=%zu %s\n", n, buf);
  end("strl");
}

static void s_len(void) {
  begin();
  P("strlen=%zu,%zu\n", strlen(""), strlen("hello"));
  P("strnlen=%zu,%zu,%zu,%zu\n", strnlen("hello", 3), strnlen("hello", 5), strnlen("hello", 99), strnlen("hello", 0));
  char raw[4] = {'a', 'b', 'c', 'd'};
  P("strnlen_unterminated=%zu\n", strnlen(raw, 4));
  char *d = strdup("copy"); P("strdup %s %d\n", d, d != NULL); free(d);
  d = strdup(""); P("strdup_empty len=%zu\n", strlen(d)); free(d);
  d = strndup("hello", 3); P("strndup3 %s len=%zu\n", d, strlen(d)); free(d);
  d = strndup("hi", 10); P("strndup_long %s\n", d); free(d);
  d = strndup("hello", 0); P("strndup0 len=%zu\n", strlen(d)); free(d);
  end("len");
}

static void s_search(void) {
  begin();
  const char *s = "hello, world";
  P("strchr l=%s o=%s nul=%s missing=%s\n", off(s, strchr(s, 'l')), off(s, strchr(s, 'o')), off(s, strchr(s, 0)), off(s, strchr(s, 'z')));
  P("strrchr l=%s o=%s nul=%s missing=%s\n", off(s, strrchr(s, 'l')), off(s, strrchr(s, 'o')), off(s, strrchr(s, 0)), off(s, strrchr(s, 'z')));
  P("strchr_int_wrap=%s,%s\n", off(s, strchr(s, 'l' + 256)), off(s, strchr(s, 'l' | 0x1000)));
  P("index=%s rindex=%s\n", off(s, index(s, 'w')), off(s, rindex(s, 'o')));
  const char *h = "\xe9x\xe9";
  P("strchr_high=%s strrchr_high=%s\n", off(h, strchr(h, 0xe9)), off(h, strrchr(h, 0xe9)));
  P("strstr mid=%s start=%s end=%s missing=%s empty=%s long=%s\n", off(s, strstr(s, "lo, w")), off(s, strstr(s, "hello")), off(s, strstr(s, "world")), off(s, strstr(s, "xyz")), off(s, strstr(s, "")), off(s, strstr("ab", "abc")));
  P("strcasestr=%s,%s,%s\n", off(s, strcasestr(s, "WORLD")), off(s, strcasestr(s, "")), off(s, strcasestr(s, "nope")));
  P("strnstr=%s,%s,%s\n", off(s, strnstr(s, "world", 12)), off(s, strnstr(s, "world", 11)), off(s, strnstr(s, "", 3)));
  P("strpbrk=%s,%s,%s\n", off(s, strpbrk(s, "ow")), off(s, strpbrk(s, "xyz")), off(s, strpbrk(s, "")));
  P("strspn=%zu,%zu,%zu,%zu\n", strspn("aabbc", "ab"), strspn("xyz", "ab"), strspn("abc", ""), strspn("", "ab"));
  P("strcspn=%zu,%zu,%zu,%zu\n", strcspn("hello", "lo"), strcspn("hello", "z"), strcspn("hello", ""), strcspn("", "a"));
  const char m[] = "ab\0cd\0ef";
  P("memchr=%s,%s,%s,%s\n", off(m, memchr(m, 'c', 8)), off(m, memchr(m, 'f', 8)), off(m, memchr(m, 'f', 7)), off(m, memchr(m, 'a', 0)));
  P("memchr_zero=%s memchr_high=%s\n", off(m, memchr(m, 0, 8)), off("\xff\xfe", memchr("\xff\xfe", 0xfe, 2)));
  P("memmem=%s,%s,%s,%s\n", off(m, memmem(m, 8, "cd", 2)), off(m, memmem(m, 8, "", 0)), off(m, memmem(m, 3, "cd", 2)), off(m, memmem(m, 8, "\0e", 2)));
  end("search");
}

static void s_tok(void) {
  begin();
  char a[] = "  a,b;;c  ";
  char *t = strtok(a, " ,;"); int i = 0;
  while (t) { P("tok%d=[%s] ", i++, t); t = strtok(NULL, " ,;"); }
  P("\nafter_end=%s\n", strtok(NULL, " ,;") ? "tok" : "NULL");
  char e[] = ",,,"; P("only_delims=%s\n", strtok(e, ",") ? "tok" : "NULL");
  char c[] = "a b"; strtok(c, " "); P("change_delim=[%s]\n", strtok(NULL, "b"));
  char s1[] = "a,,b,"; char *p = s1, *f; i = 0;
  while ((f = strsep(&p, ","))) { P("sep%d=[%s] ", i++, f); }
  P("\nfinal_p=%s\n", p ? "set" : "NULL");
  char s2[] = "abc"; p = s2; f = strsep(&p, ""); P("sep_empty_delims=[%s] p=%s\n", f, p ? "set" : "NULL");
  char s3[] = "x;y"; p = s3; f = strsep(&p, ";"); P("sep_first=[%s] rest=[%s] sep_nul=%d\n", f, p, s3[1]);
  char s4[] = "a:b:c"; char *save; char *u = strtok_r(s4, ":", &save); P("strtok_r %s ", u); u = strtok_r(NULL, ":", &save); P("%s ", u); u = strtok_r(NULL, ":", &save); P("%s ", u); u = strtok_r(NULL, ":", &save); P("%s\n", u ? u : "NULL");
  end("tokenize");
}

static void s_mem(void) {
  begin();
  unsigned char b[16];
  memset(b, 0xaa, sizeof b);
  void *r = memset(b, 0x11, 4); P("memset ret_is_dst=%d b3=%02x b4=%02x\n", r == b, b[3], b[4]);
  memset(b, 0x1ff, 3); P("memset_int_trunc b0=%02x\n", b[0]);
  memset(b, 7, 0); P("memset0 b0=%02x\n", b[0]);
  memset(b, 0xaa, sizeof b); bzero(b, 3); P("bzero b2=%02x b3=%02x\n", b[2], b[3]);
  memset(b, 0xaa, sizeof b); r = memcpy(b, "abcd", 4); P("memcpy ret_is_dst=%d %c%c%c%c b4=%02x\n", r == b, b[0], b[1], b[2], b[3], b[4]);
  memcpy(b, "x", 0); P("memcpy0 b0=%c\n", b[0]);
  memcpy(b, "0123456789", 10);
  r = memmove(b + 2, b, 6); P("memmove_fwd ret=%d %.8s\n", r == b + 2, b);
  memcpy(b, "0123456789", 10);
  memmove(b, b + 2, 6); P("memmove_back %.8s\n", b);
  memcpy(b, "0123456789", 10); memmove(b, b, 5); P("memmove_self %.5s\n", b);
  memcpy(b, "0123456789", 10); bcopy(b, b + 1, 4); P("bcopy_overlap %.6s\n", b);
  char dst[8]; int rc = (int)memset_s(dst, sizeof dst, 'q', 3); P("memset_s ok=%d d0=%c d3=%d\n", rc, dst[0], dst[3] == 'q');
  rc = (int)memset_s(dst, 4, 'q', 8); P("memset_s_too_big=%d\n", rc);
  rc = (int)memset_s(NULL, 4, 'q', 2); P("memset_s_null=%d\n", rc);
  unsigned char pat[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  unsigned char buf[40]; memset(buf, 0xee, sizeof buf);
  memset_pattern16(buf, pat, 35); P("memset_pattern16 b0=%d b15=%d b16=%d b34=%d b35=%02x\n", buf[0], buf[15], buf[16], buf[34], buf[35]);
  memset_pattern4(buf, "wxyz", 6); P("memset_pattern4 %.6s\n", (char *)buf);
  memset_pattern8(buf, "abcdefgh", 10); P("memset_pattern8 %.10s\n", (char *)buf);
  end("mem");
}

static void s_ffs(void) {
  begin();
  P("ffs=%d,%d,%d,%d,%d\n", ffs(0), ffs(1), ffs(8), ffs(-1), ffs((int)0x80000000));
  P("fls=%d,%d,%d,%d,%d\n", fls(0), fls(1), fls(8), fls(-1), fls(0x40000000));
  P("ffsl=%d,%d flsl=%d,%d\n", ffsl(0), ffsl(1L << 40), flsl(0), flsl(1L << 40));
  P("ffsll=%d flsll=%d\n", ffsll(1LL << 50), flsll(1LL << 50));
  end("bits");
}

static void s_atoi(void) {
  begin();
  P("atoi=%d,%d,%d,%d,%d,%d,%d\n", atoi("42"), atoi("  -7x"), atoi("+5"), atoi("abc"), atoi(""), atoi("2147483647"), atoi("2147483648"));
  P("atoi_big=%d atoi_neg=%d atoi_hex=%d\n", atoi("99999999999"), atoi("-2147483649"), atoi("0x10"));
  P("atol=%ld,%ld atoll=%lld\n", atol("123456789012"), atol("-1"), atoll("9223372036854775807"));
  P("atoll_over=%lld\n", atoll("9223372036854775808"));
  end("atoi");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_compare(); s_copy(); s_strl(); s_len(); s_search(); s_tok(); s_mem(); s_ffs(); s_atoi();
  printf("\n  ]\n}\n");
  return 0;
}
