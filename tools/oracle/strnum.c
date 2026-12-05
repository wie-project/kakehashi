/* Oracle scenario: integer parsing (strtol, strtoll, strtoul, strtoull,
 * strtoimax, strtoumax, strtoq, strtouq): bases, prefixes, signs, white space,
 * overflow (value, errno), end pointers and invalid bases.
 */
#define _DARWIN_C_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>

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



#define TL(fn, str, base) do { char *e = NULL; errno = 0; long long v = (long long)fn(str, &e, base); \
  P("%s(\"%s\",%d)=%lld end=%ld errno=%d\n", #fn, str, base, v, (long)(e - (str)), errno); } while (0)
#define TU(fn, str, base) do { char *e = NULL; errno = 0; unsigned long long v = (unsigned long long)fn(str, &e, base); \
  P("%s(\"%s\",%d)=%llu end=%ld errno=%d\n", #fn, str, base, v, (long)(e - (str)), errno); } while (0)

static void s_bases(void) {
  begin();
  TL(strtol, "123", 10); TL(strtol, "123", 0); TL(strtol, "0123", 0); TL(strtol, "0x1f", 0); TL(strtol, "0X1F", 16);
  TL(strtol, "0x1f", 10); TL(strtol, "1f", 16); TL(strtol, "zz", 36); TL(strtol, "ZZ", 36); TL(strtol, "101", 2);
  TL(strtol, "0b101", 0); TL(strtol, "0b101", 2); TL(strtol, "129", 8); TL(strtol, "08", 0); TL(strtol, "0", 0);
  TL(strtol, "-0", 10); TL(strtol, "0x", 16); TL(strtol, "0x", 0); TL(strtol, "0xg", 16); TL(strtol, "0x-1", 16);
  end("bases");
}

static void s_ws_sign(void) {
  begin();
  TL(strtol, "  42", 10); TL(strtol, "\t\n\v\f\r 42", 10); TL(strtol, "+42", 10); TL(strtol, "-42", 10);
  TL(strtol, "- 42", 10); TL(strtol, "+-42", 10); TL(strtol, "42abc", 10); TL(strtol, "abc", 10); TL(strtol, "", 10);
  TL(strtol, "   ", 10); TL(strtol, "-", 10); TL(strtol, "+", 10); TL(strtol, "4 2", 10); TL(strtol, "\xa0" "42", 10);
  TL(strtol, "1,000", 10); TL(strtol, "1_0", 10); TL(strtol, "00012", 10); TL(strtol, "-0x10", 0);
  end("space_sign");
}

static void s_range(void) {
  begin();
  TL(strtol, "9223372036854775807", 10); TL(strtol, "9223372036854775808", 10);
  TL(strtol, "-9223372036854775808", 10); TL(strtol, "-9223372036854775809", 10);
  TL(strtol, "99999999999999999999999", 10); TL(strtol, "-99999999999999999999999", 10);
  TL(strtol, "0x7fffffffffffffff", 16); TL(strtol, "0x8000000000000000", 16); TL(strtol, "0xffffffffffffffff", 0);
  TL(strtoll, "9223372036854775808", 10); TL(strtoll, "-9223372036854775809", 10);
  TL(strtoimax, "9223372036854775808", 10); TL(strtoq, "-9223372036854775809", 10);
  TL(strtol, "99999999999999999999abc", 10);
  end("range");
}

static void s_unsigned(void) {
  begin();
  TU(strtoul, "18446744073709551615", 10); TU(strtoul, "18446744073709551616", 10); TU(strtoul, "-1", 10);
  TU(strtoul, "-2", 10); TU(strtoul, "-18446744073709551615", 10); TU(strtoul, "-18446744073709551616", 10);
  TU(strtoul, "+5", 10); TU(strtoul, "0xffffffffffffffff", 16); TU(strtoul, "0x10000000000000000", 16);
  TU(strtoul, "-0", 10); TU(strtoul, "  7", 10); TU(strtoul, "abc", 16); TU(strtoul, "", 10);
  TU(strtoull, "18446744073709551616", 10); TU(strtoull, "-1", 10); TU(strtoumax, "18446744073709551616", 10);
  TU(strtouq, "-1", 10); TU(strtoull, "777", 8); TU(strtoull, "0777", 0);
  end("unsigned");
}

static void s_invalid_base(void) {
  begin();
  TL(strtol, "10", 1); TL(strtol, "10", 37); TL(strtol, "10", -1); TL(strtol, "10", 100);
  TU(strtoul, "10", 1); TU(strtoul, "10", 37);
  TL(strtol, "", 1); TL(strtol, "10", 36);
  end("invalid_base");
}

static void s_endptr(void) {
  begin();
  char *e = (char *)0x1;
  errno = 0; long v = strtol("12ab", NULL, 10); P("null_endp=%ld errno=%d\n", v, errno);
  const char *s = "  -77rest"; errno = 0; v = strtol(s, &e, 10); P("rest=%ld end_off=%ld tail=%s\n", v, (long)(e - s), e);
  s = "xyz"; e = NULL; strtol(s, &e, 10); P("no_digits_end_is_start=%d\n", e == s);
  s = "0x"; e = NULL; strtol(s, &e, 16); P("0x_end_off=%ld\n", (long)(e - s));
  s = "0xz"; e = NULL; strtol(s, &e, 0); P("0xz_end_off=%ld\n", (long)(e - s));
  s = "999999999999999999999zz"; e = NULL; errno = 0; strtol(s, &e, 10); P("overflow_end_off=%ld errno=%d\n", (long)(e - s), errno);
  errno = 77; strtol("5", NULL, 10); P("errno_kept_on_success=%d\n", errno);
  errno = 77; strtol("abc", NULL, 10); P("errno_on_no_digits=%d\n", errno);
  end("endptr");
}

static void s_digits(void) {
  begin();
  const char *d = "0123456789abcdefghijklmnopqrstuvwxyz";
  for (int b = 2; b <= 36; b += 7) {
    char s[40]; snprintf(s, sizeof s, "%.*s", b, d);
    TL(strtol, s, b);
  }
  TL(strtol, "7fffffff", 16); TL(strtol, "80000000", 16); TL(strtol, "-80000000", 16);
  TL(strtol, "zzzzzzzzzzzzz", 36); TL(strtol, "1y2p0ij32e8e7", 36); TL(strtol, "1y2p0ij32e8e8", 36);
  TL(strtol, "Ff", 16); TL(strtol, "g", 16); TL(strtol, "G", 17);
  end("digits");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_bases(); s_ws_sign(); s_range(); s_unsigned(); s_invalid_base(); s_endptr(); s_digits();
  printf("\n  ]\n}\n");
  return 0;
}
