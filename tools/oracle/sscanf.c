/* Oracle scenario: sscanf conversions and return values (in-process, no children). */
#include <stdio.h>
#include <string.h>

static int first = 1;
static void row(const char *name, int rc, const char *detail) {
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"detail\": \"%s\"}", first ? "" : ",", name, rc, detail);
  first = 0;
}

int main(void) {
  char d[96]; double f; int i; unsigned u; long l; char c, s[32]; int n;
  printf("{\n  \"scenarios\": [");
  c = 'x'; f = -1; n = sscanf("1", "%lf%c", &f, &c);
  snprintf(d, sizeof d, "f1000=%ld c=%d", (long)(f*1000), c); row("lf_then_char_at_end", n, d);
  c = 'x'; f = -1; n = sscanf("1.5m", "%lf%c", &f, &c);
  snprintf(d, sizeof d, "f1000=%ld c=%c", (long)(f*1000), c); row("lf_then_char_unit", n, d);
  f = -1; n = sscanf("0.1", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_fraction", n, d);
  f = -1; n = sscanf("abc", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_no_digits", n, d);
  f = -1; n = sscanf("1e3", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_exponent", n, d);
  f = -1; n = sscanf("  -2.5", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_leading_space_negative", n, d);
  f = -1; n = sscanf("0x1.8p+1", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_hex_float", n, d);
  f = -1; n = sscanf("0x10", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_hex_integer_form", n, d);
  f = 0; n = sscanf("inf", "%lf", &f);
  snprintf(d, sizeof d, "isinf=%d", f > 1e308); row("lf_inf", n, d);
  f = 0; n = sscanf("-Infinity", "%lf", &f);
  snprintf(d, sizeof d, "isneginf=%d", f < -1e308); row("lf_neg_infinity", n, d);
  f = 0; n = sscanf("nan", "%lf", &f);
  snprintf(d, sizeof d, "isnan=%d", f != f); row("lf_nan", n, d);
  { float g = -1; n = sscanf("2.5", "%f", &g); snprintf(d, sizeof d, "f1000=%ld", (long)(g*1000)); row("f_float_target", n, d); }
  f = -1; n = sscanf("1e", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_dangling_exponent", n, d);
  f = -1; n = sscanf(".5", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_leading_dot", n, d);
  f = -1; n = sscanf("5.", "%lf", &f);
  snprintf(d, sizeof d, "f1000=%ld", (long)(f*1000)); row("lf_trailing_dot", n, d);
  f = -1; n = sscanf("1.5e2x", "%lf%c", &f, &c);
  snprintf(d, sizeof d, "f1000=%ld c=%c", (long)(f*1000), c); row("lf_then_garbage_char", n, d);
  i = -1; n = sscanf("42", "%d", &i);
  snprintf(d, sizeof d, "i=%d", i); row("d_simple", n, d);
  i = -1; n = sscanf("-17xyz", "%d", &i);
  snprintf(d, sizeof d, "i=%d", i); row("d_stops_at_garbage", n, d);
  u = 0; n = sscanf("ff", "%x", &u);
  snprintf(d, sizeof d, "u=%u", u); row("x_hex", n, d);
  l = 0; n = sscanf("123456789012", "%ld", &l);
  snprintf(d, sizeof d, "l=%ld", l); row("ld_long", n, d);
  s[0] = 0; n = sscanf("hello world", "%31s", s);
  snprintf(d, sizeof d, "s=%s", s); row("s_word", n, d);
  i = -1; s[0] = 0; n = sscanf("7 apples", "%d %31s", &i, s);
  snprintf(d, sizeof d, "i=%d s=%s", i, s); row("d_space_s", n, d);
  n = sscanf("", "%d", &i);
  snprintf(d, sizeof d, "%s", ""); row("empty_input_is_eof", n, d);
  i = -1; n = sscanf("12", "%1d", &i);
  snprintf(d, sizeof d, "i=%d", i); row("d_width_one", n, d);
  i = -1; n = sscanf("5%", "%d%%", &i);
  snprintf(d, sizeof d, "i=%d", i); row("percent_literal", n, d);
  i = -1; n = sscanf("9", "%*d%d", &i);
  snprintf(d, sizeof d, "i=%d", i); row("assignment_suppression", n, d);
  printf("\n  ]\n}\n");
  return 0;
}
