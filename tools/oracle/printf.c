/* Oracle scenario: printf-family formatting (in-process snprintf; no children). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int first = 1;
static char long_buf[600];

static void row(const char *name, int rc, const char *out) {
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", name, rc);
  for (const char *c = out; *c; c++) {
    if (*c == '"' || *c == '\\') putchar('\\');
    putchar(*c);
  }
  printf("\"}");
  first = 0;
}

#define C(name, fmt, ...) do { char b[1400]; int n = snprintf(b, sizeof b, fmt, __VA_ARGS__); row(name, n, b); } while (0)

int main(void) {
  char *long_str = long_buf;
  for (int i = 0; i < 599; i++) long_buf[i] = 'a' + i % 26;
  long_buf[599] = 0;
  printf("{\n  \"scenarios\": [");
  C("d_plain", "%d", -42);
  C("d_plus", "%+d", 42);
  C("d_space", "% d", 42);
  C("d_width", "[%6d]", 42);
  C("d_left", "[%-6d]", 42);
  C("d_zero", "[%06d]", -42);
  C("d_prec", "[%.5d]", 42);
  C("d_prec_width", "[%8.5d]", -42);
  C("d_prec_zero_value", "[%.0d]", 0);
  C("d_prec_overrides_zero_flag", "[%08.3d]", 5);
  C("d_star", "[%*d]", 5, 42);
  C("d_star_neg_width", "[%*d]", -5, 42);
  C("ld", "%ld", -123456789012L);
  C("lld", "%lld", -9223372036854775807LL-1);
  C("hd", "%hd", (short)-5);
  C("hhd", "%hhd", (signed char)200);
  C("hu_wrap", "%hu", 70000);
  C("zu", "%zu", (size_t)18446744073709551615UL);
  C("jd", "%jd", (intmax_t)-7);
  C("u_max", "%u", 4294967295u);
  C("o_alt", "%#o", 8);
  C("o_zero_alt", "%#o", 0);
  C("x_alt", "%#x", 255);
  C("x_alt_zero", "%#x", 0);
  C("X_alt_width", "[%#10X]", 255);
  C("x_zero_pad_alt", "[%#010x]", 255);
  C("x_prec", "[%.4x]", 10);
  C("c_basic", "%c", 65);
  C("c_width", "[%3c]", 65);
  C("c_left", "[%-3c]", 65);
  C("s_basic", "%s", "abc");
  C("s_prec", "%.2s", "abcdef");
  C("s_width", "[%6s]", "abc");
  C("s_left", "[%-6s]", "abc");
  C("s_prec_star", "%.*s", 2, "abcdef");
  C("s_null", "%s", (char*)0);
  C("s_zero_flag", "[%05s]", "ab");
  C("p_null", "%p", (void*)0);
  C("p_value", "%p", (void*)0x1234);
  C("pct", "100%%", 0);
  C("f_basic", "%f", 3.14159);
  C("f_prec0", "%.0f", 2.5);
  C("f_prec0_b", "%.0f", 3.5);
  C("f_prec0_alt", "%#.0f", 3.0);
  C("f_prec3", "%.3f", 2.0005);
  C("f_round_half_even", "%.1f", 0.25);
  C("f_round_up", "%.1f", 0.35);
  C("f_neg", "%f", -1.5);
  C("f_zero", "%f", 0.0);
  C("f_neg_zero", "%f", -0.0);
  C("f_small", "%f", 0.000001);
  C("f_tiny", "%f", 1e-10);
  C("f_big", "%f", 1e15);
  C("f_huge", "%.0f", 1e22);
  C("f_width", "[%10.2f]", 3.14159);
  C("f_left", "[%-10.2f]", 3.14159);
  C("f_zero_pad", "[%010.2f]", -3.14159);
  C("f_plus", "%+.2f", 3.14159);
  C("f_space", "% .2f", 3.14159);
  C("f_carry", "%.2f", 9.999);
  C("f_one_third", "%.20f", 1.0/3);
  C("f_exact_tie_big", "%.0f", 0.5);
  C("f_denormal", "%.3e", 5e-324);
  C("f_max", "%.0f", 1.7976931348623157e308);
  C("e_basic", "%e", 12345.6789);
  C("e_upper", "%E", 12345.6789);
  C("e_prec0", "%.0e", 12345.6789);
  C("e_zero", "%e", 0.0);
  C("e_small", "%e", 0.000123);
  C("e_carry", "%.2e", 9.999);
  C("e_big_exp", "%e", 1e100);
  C("e_neg_exp3", "%e", 1e-100);
  C("g_basic", "%g", 3.14159);
  C("g_int", "%g", 100.0);
  C("g_large", "%g", 1234567.0);
  C("g_sci_threshold", "%g", 100000.0);
  C("g_small", "%g", 0.0001);
  C("g_smaller", "%g", 0.00001);
  C("g_prec", "%.3g", 1234.5678);
  C("g_alt", "%#g", 1.5);
  C("g_prec0", "%.0g", 5.5);
  C("G_upper", "%G", 1e-10);
  C("g_zero", "%g", 0.0);
  C("g_trailing", "%g", 0.5);
  C("g_17", "%.17g", 0.1);
  C("g_inf", "%g", 1.0/0);
  C("f_inf", "%f", 1.0/0);
  C("f_neg_inf", "%f", -1.0/0);
  C("F_inf_upper", "%F", 1.0/0);
  C("f_nan", "%f", 0.0/0);
  C("f_inf_width", "[%8f]", 1.0/0);
  C("f_inf_zero_flag", "[%08f]", 1.0/0);
  C("f_inf_plus", "%+f", 1.0/0);
  C("a_one", "%a", 1.0);
  C("a_half", "%a", 0.5);
  C("a_pi", "%a", 3.14159);
  C("a_zero", "%a", 0.0);
  C("Lf", "%Lf", (long double)2.5);
  C("mixed", "%s=%d (%5.1f%%)", "x", 7, 99.5);
  C("long_string", "%s", long_str);
  C("a_prec0_carry", "%.0a", 1.9);
  C("a_prec1_carry", "%.1a", 1.99999);
  C("a_prec2", "%.2a", 1.0);
  C("a_prec3_round", "%.3a", 3.14159);
  C("a_prec20_pad", "%.20a", 0.1);
  C("a_prec0_tie_even", "%.0a", 1.5);
  C("a_tie_down_1", "%.1a", 1.09375);
  C("a_tie_down_2", "%.1a", 1.03125);
  C("a_tie_down_3", "%.1a", 1.15625);
  C("a_prec0_below_half", "%.0a", 2.5);
  C("a_prec0_above_half", "%.0a", 3.5);
  C("a_alt_prec0", "%#.0a", 1.0);
  C("a_width_prec", "[%10.2a]", 1.5);
  C("a_left", "[%-12a]", 2.0);
  C("A_upper", "%A", 255.5);
  C("a_denormal", "%a", 5e-324);
  C("a_big", "%a", 1e300);
  C("a_neg_zero", "%a", -0.0);
  { char *p = NULL; int n = asprintf(&p, "%5000d|%s", 7, "end");
    row("asprintf_long", n, p ? p + 4990 : "(null)"); free(p); }
  { FILE *f = fopen("/tmp/kh-oracle-fprintf", "w+"); int n = fprintf(f, "%6000d", 1); fflush(f); long sz = ftell(f); fclose(f); unlink("/tmp/kh-oracle-fprintf");
    char b[32]; snprintf(b, sizeof b, "ftell=%ld", sz); row("fprintf_long_not_truncated", n, b); }
  { char b[8]; int n = snprintf(b, sizeof b, "%s", "truncated-output"); row("truncation_rc_and_nul", n, b); }
  { int cnt = -1; char b[32]; snprintf(b, sizeof b, "abc%nde", &cnt); row("percent_n", cnt, b); }
  printf("\n  ]\n}\n");
  return 0;
}
