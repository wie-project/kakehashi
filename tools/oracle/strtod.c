/* Oracle scenario: strtod / strtof / strtold / atof. In-process.
 * Reports the value as raw IEEE bits (exact), the end offset and errno.
 */
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int first = 1;

static void jstr(const char *s) {
  for (; *s; s++) {
    if (*s == '"' || *s == '\\') putchar('\\');
    else if (*s == '\n') { printf("\\n"); continue; }
    else if (*s == '\t') { printf("\\t"); continue; }
    putchar(*s);
  }
}

static void row_d(const char *name, const char *in) {
  char *end = NULL; errno = 0;
  double v = strtod(in, &end); int e = errno; uint64_t b; memcpy(&b, &v, 8);
  printf("%s\n    {\"scenario\": \"d_%s\", \"input\": \"", first ? "" : ",", name); jstr(in);
  printf("\", \"bits\": \"%016llx\", \"end\": %ld, \"errno\": %d}", (unsigned long long)b, (long)(end - in), e);
  first = 0;
}
static void row_f(const char *name, const char *in) {
  char *end = NULL; errno = 0;
  float v = strtof(in, &end); int e = errno; uint32_t b; memcpy(&b, &v, 4);
  printf("%s\n    {\"scenario\": \"f_%s\", \"input\": \"", first ? "" : ",", name); jstr(in);
  printf("\", \"bits\": \"%08x\", \"end\": %ld, \"errno\": %d}", b, (long)(end - in), e);
  first = 0;
}

int main(void) {
  static char big[1200];
  printf("{\n  \"scenarios\": [");
  row_d("0", "0");
  row_d("1", "0.1");
  row_d("2", "1e23");
  row_d("3", "9007199254740993");
  row_d("4", "9007199254740992.9999999999999999999");
  row_d("5", "2.2250738585072011e-308");
  row_d("6", "2.2250738585072014e-308");
  row_d("7", "4.9e-324");
  row_d("8", "2.4703282292062327e-324");
  row_d("9", "2.4703282292062328e-324");
  row_d("10", "1e-400");
  row_d("11", "1e400");
  row_d("12", "-1e400");
  row_d("13", "1.7976931348623157e308");
  row_d("14", "1.7976931348623159e308");
  row_d("15", "123456789012345678901234567890");
  row_d("16", "0.000001");
  row_d("17", "3.141592653589793238462643383279");
  row_d("18", "1e22");
  row_d("19", "1e-5");
  row_d("20", "  \t\n 12abc");
  row_d("21", "+7");
  row_d("22", "-0");
  row_d("23", "-0.0e5");
  row_d("24", ".5");
  row_d("25", "5.");
  row_d("26", ".");
  row_d("27", "+.e5");
  row_d("28", "1e");
  row_d("29", "1e+");
  row_d("30", "1e5x");
  row_d("31", "1E5");
  row_d("32", "- 5");
  row_d("33", "0x1.8p1");
  row_d("34", "0x.8");
  row_d("35", "0xp1");
  row_d("36", "0x");
  row_d("37", "0X1P-1074");
  row_d("38", "0x1p-1075");
  row_d("39", "0x1.fffffffffffffp1023");
  row_d("40", "0x1p1024");
  row_d("41", "0xA.8");
  row_d("42", "inf");
  row_d("43", "-Infinity");
  row_d("44", "INFINITY");
  row_d("45", "infin");
  row_d("46", "nan");
  row_d("47", "NAN");
  row_d("48", "nan(123)");
  row_d("49", "nan(abc_9)x");
  row_d("50", "nan(");
  row_d("51", "-nan");
  row_d("52", "1_000");
  row_d("53", "1,5");
  row_d("54", "00012.5000");
  row_d("55", "0.1000000000000000055511151231257827021181583404541015625");
  row_d("56", "0.10000000000000000555111512312578270211815834045410156250000000000000001");
  row_d("57", "1.00000000000000011102230246251565404236316680908203125");
  row_d("58", "1.00000000000000011102230246251565404236316680908203124");
  row_d("59", "0.0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000005");
  row_d("60", "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
  row_d("61", "5e-324");
  row_d("62", "7e-324");
  row_d("63", "3e-324");
  row_d("64", "1e-323");
  row_d("nan_hex_payload", "nan(0x10)");
  row_d("nan_octal_payload", "nan(010)");
  row_d("nan_mixed_payload", "nan(12abc)");
  row_d("nan_wrapping_payload", "nan(9999999999999999999999)");
  row_d("nan_signed_payload", "nan(-5)");
  row_d("nan_spaces_inside", "nan( 5)");
  row_d("nan_dash_inside", "nan(a-b)");
  row_d("nan_nested_paren", "nan(a(b)c)");
  row_d("nan_unterminated", "nan(x");
  row_f("nan_payload", "nan(77)");
  row_f("0", "0.1");
  row_f("1", "16777217");
  row_f("2", "16777219");
  row_f("3", "3.4028235e38");
  row_f("4", "3.4028236e38");
  row_f("5", "3.4028237e38");
  row_f("6", "1e-45");
  row_f("7", "7e-46");
  row_f("8", "1e-46");
  row_f("9", "1.17549435e-38");
  row_f("10", "0x1.fffffep127");
  row_f("11", "0x1p128");
  row_f("12", "inf");
  row_f("13", "nan");
  row_f("14", "1.5e");
  row_f("15", "340282356779733661637539395458142568447");
  row_f("16", "340282356779733661637539395458142568448");
  { /* 1000 digits: only the first ~770 matter, the rest is a sticky bit */
    memset(big, '1', 1000); big[1000] = 0; row_d("thousand_ones", big);
    strcpy(big, "0."); memset(big + 2, '0', 900); strcpy(big + 902, "1"); row_d("zeros_then_one", big);
    strcpy(big, "1"); memset(big + 1, '0', 800); big[801] = 0; strcat(big, "e-800"); row_d("one_e800_e_minus_800", big);
  }
  { char *end; errno = 0; long double ld = strtold("2.5", &end); printf("%s\n    {\"scenario\": \"strtold\", \"ok\": %s, \"end\": %ld}", first ? "" : ",", ld == 2.5L ? "true" : "false", (long)(end - "2.5")); first = 0; }
  { errno = 0; double v = atof("  3.25xyz"); printf(",\n    {\"scenario\": \"atof\", \"ok\": %s}", v == 3.25 ? "true" : "false"); }
  { errno = 0; double v = atof("1e400"); printf(",\n    {\"scenario\": \"atof_overflow\", \"inf\": %s}", isinf(v) ? "true" : "false"); }
  printf("\n  ]\n}\n");
  return 0;
}
