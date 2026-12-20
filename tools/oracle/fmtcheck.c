/* Oracle scenario (fmtcheck): BSD fmtcheck(3) format compatibility and validation. */
#define _DARWIN_C_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* Output goes straight to the parent's pipe, so a scenario that crashes or hangs
 * still reports what it printed before. */
static int outfd = -1;
static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  char line[2048];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  if (n > (int)sizeof line - 1) n = (int)sizeof line - 1;
  if (n > 0) write(outfd, line, (size_t)n);
}

/* Each scenario runs in a child with a time limit, so a hang or a crash is a
 * result like any other. */
static void run(const char *name, void (*fn)(void), unsigned limit) {
  static int first = 1;
  int p[2];
  if (pipe(p) != 0) exit(1);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    close(p[0]);
    outfd = p[1];
    alarm(limit);
    fn();
    _exit(0);
  }
  close(p[1]);
  static char buf[16384];
  size_t n = 0;
  ssize_t r;
  while (n < sizeof buf && (r = read(p[0], buf + n, sizeof buf - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0;
  waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)buf[i];
    if (c == '\n') printf("\\n");
    else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c);
    else putchar(c);
  }
  printf("\"");
  if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  else if (WEXITSTATUS(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  printf("}");
  first = 0;
}

/* Copy into distinct buffers so identical literals never alias to the same pointer. */
static void chk(const char *label, const char *suspect, const char *def) {
  char sbuf[256], dbuf[256];
  const char *sp = suspect ? (strcpy(sbuf, suspect), sbuf) : NULL;
  const char *dp = def ? (strcpy(dbuf, def), dbuf) : NULL;
  const char *r = fmtcheck(sp, dp);
  const char *which = "other";
  if (r == NULL) which = "null";
  else if (r == sp) which = "suspect";
  else if (r == dp) which = "default";
  P("%s: %s\n", label, which);
}

static void s_basic_and_null(void) {
  chk("null_suspect", NULL, "%d");
  chk("null_both", NULL, NULL);
  chk("empty_both", "", "");
  chk("plain_text", "hello", "world");
  chk("pct_pct", "100%% ok", "plain");
  chk("pct_pct_both", "%%", "%%%%");
  chk("exact_match", "%d %s", "%d %s");
  chk("man_example",
      "%p %o %30s %#llx %-10.*e %n",
      "This number %lu %d%% and string %s has %qd numbers and %.*g floats (%n)");
}

static void s_integers(void) {
  chk("d_vs_i", "%d", "%i");
  chk("d_vs_o", "%d", "%o");
  chk("d_vs_u", "%d", "%u");
  chk("d_vs_x", "%d", "%x");
  chk("d_vs_X", "%d", "%X");
  chk("hd_vs_d", "%hd", "%d");
  chk("hhd_vs_d", "%hhd", "%d");
  chk("hhd_vs_hd", "%hhd", "%hd");
  chk("ld_vs_d", "%ld", "%d");
  chk("lld_vs_ld", "%lld", "%ld");
  chk("lld_vs_qd", "%lld", "%qd");
  chk("jd_vs_ju", "%jd", "%ju");
  chk("td_vs_tu", "%td", "%tu");
  chk("zd_vs_zu", "%zd", "%zu");
  chk("jd_vs_lld", "%jd", "%lld");
  chk("jd_vs_ld", "%jd", "%ld");
  chk("td_vs_ld", "%td", "%ld");
  chk("zd_vs_ld", "%zd", "%ld");
  chk("jd_vs_td", "%jd", "%td");
  chk("td_vs_zd", "%td", "%zd");
  chk("D_vs_ld", "%D", "%ld");
  chk("O_vs_lo", "%O", "%lo");
  chk("U_vs_lu", "%U", "%lu");
  chk("D_vs_d", "%D", "%d");
  chk("lD_vs_ld", "%lD", "%ld");
  chk("hD_vs_ld", "%hD", "%ld");
}

static void s_chars_strings_ptrs(void) {
  chk("c_vs_d", "%c", "%d");
  chk("lc_vs_lc", "%lc", "%lc");
  chk("lc_vs_c", "%lc", "%c");
  chk("lc_vs_d", "%lc", "%d");
  chk("C_vs_lc", "%C", "%lc");
  chk("C_vs_c", "%C", "%c");
  chk("hhc_vs_c", "%hhc", "%c");
  chk("hc_vs_c", "%hc", "%c");
  chk("s_vs_s", "%s", "%s");
  chk("ls_vs_ls", "%ls", "%ls");
  chk("ls_vs_s", "%ls", "%s");
  chk("S_vs_ls", "%S", "%ls");
  chk("S_vs_s", "%S", "%s");
  chk("p_vs_p", "%p", "%p");
  chk("p_vs_ld", "%p", "%ld");
  chk("p_vs_lu", "%p", "%lu");
  chk("p_vs_lx", "%p", "%lx");
  chk("p_vs_llu", "%p", "%llu");
  chk("p_vs_d", "%p", "%d");
  chk("p_vs_jd", "%p", "%jd");
  chk("p_vs_zd", "%p", "%zd");
  chk("p_vs_td", "%p", "%td");
  chk("p_vs_s", "%p", "%s");
  chk("p_vs_n", "%p", "%n");
  chk("s_vs_d", "%s", "%d");
}

static void s_floats(void) {
  chk("e_vs_f", "%e", "%f");
  chk("E_vs_F", "%E", "%F");
  chk("g_vs_G", "%g", "%G");
  chk("a_vs_A", "%a", "%A");
  chk("a_vs_f", "%a", "%f");
  chk("lf_vs_f", "%lf", "%f");
  chk("la_vs_a", "%la", "%a");
  chk("le_vs_e", "%le", "%e");
  chk("lg_vs_g", "%lg", "%g");
  chk("Lf_vs_f", "%Lf", "%f");
  chk("Lf_vs_Le", "%Lf", "%Le");
  chk("Lf_vs_Lg", "%Lf", "%Lg");
  chk("La_vs_Lf", "%La", "%Lf");
  chk("LF_vs_Lf", "%LF", "%Lf");
  chk("llf_vs_Lf", "%llf", "%Lf");
  chk("qf_vs_Lf", "%qf", "%Lf");
  chk("f_vs_d", "%f", "%d");
  chk("f_vs_ld", "%f", "%ld");
}

static void s_n_specifier(void) {
  chk("n_vs_n", "%n", "%n");
  chk("n_vs_d", "%n", "%d");
  chk("n_vs_s", "%n", "%s");
  chk("hn_vs_hn", "%hn", "%hn");
  chk("hn_vs_n", "%hn", "%n");
  chk("hhn_vs_hhn", "%hhn", "%hhn");
  chk("hhn_vs_n", "%hhn", "%n");
  chk("hhn_vs_hn", "%hhn", "%hn");
  chk("ln_vs_ln", "%ln", "%ln");
  chk("ln_vs_n", "%ln", "%n");
  chk("lln_vs_lln", "%lln", "%lln");
  chk("lln_vs_ln", "%lln", "%ln");
  chk("lln_vs_qn", "%lln", "%qn");
  chk("jn_vs_jn", "%jn", "%jn");
  chk("jn_vs_lln", "%jn", "%lln");
  chk("jn_vs_ln", "%jn", "%ln");
  chk("tn_vs_tn", "%tn", "%tn");
  chk("tn_vs_ln", "%tn", "%ln");
  chk("zn_vs_zn", "%zn", "%zn");
  chk("zn_vs_ln", "%zn", "%ln");
  chk("jn_vs_tn", "%jn", "%tn");
  chk("tn_vs_zn", "%tn", "%zn");
}

static void s_flags_width_prec(void) {
  chk("flags_ignored", "%#0- +'10.5d", "%d");
  chk("empty_prec", "%.d", "%d");
  chk("prec_dot_only_f", "%.f", "%f");
  chk("prec_dot_only_s", "%.s", "%s");
  chk("zero_after_dot", "%.05d", "%d");
  chk("star_d_vs_star_i", "%*d", "%*i");
  chk("star_neg", "%-*d", "%*d");
  chk("prec_d_vs_prec_i", "%.*d", "%.*i");
  chk("star_prec_f_vs_g", "%*.*f", "%*.*g");
  chk("star_d_vs_prec_d", "%*d", "%.*d");
  chk("star_d_vs_star_prec_d", "%*d", "%*.*d");
  chk("star_d_vs_d_d", "%*d", "%d %d");
  chk("star_prec_vs_d_s", "%.*s", "%d %s");
  chk("star_width_mismatch", "%*s", "%s");
  chk("star_d_vs_star_d_s", "%*d", "%*d %s");
  chk("d_vs_d_star_d", "%d", "%d %*d");
  chk("flags_before_pct", "%-%", "");
  chk("width_before_pct", "%5%", "");
  chk("zero_before_pct", "%0%", "");
  chk("dot_before_pct", "%.%", "");
}

static void s_arity_and_invalid(void) {
  chk("fewer_1_vs_2", "%d", "%d %s");
  chk("fewer_0_vs_1", "", "%d");
  chk("more_2_vs_1", "%d %s", "%d");
  chk("more_1_vs_0", "%d", "");
  chk("empty_suspect_bad_def", "", "%k");
  chk("good_suspect_bad_def_2", "%d", "%d %k");
  chk("trailing_pct", "abc%", "abc");
  chk("unknown_spec", "%k", "%d");
  chk("unknown_spec_vs_empty", "%k", "");
  chk("dangling_h", "%h", "%d");
  chk("dangling_l", "%l", "%ld");
  chk("dangling_ll", "%ll", "%lld");
  chk("dangling_width", "%10", "%d");
  chk("dangling_prec", "%.", "%d");
  chk("dangling_star", "%*", "%d");
  chk("positional", "%1$d", "%d");
  chk("positional_both", "%1$d", "%1$d");
  chk("percent_m", "%m", "");
  chk("bad_default", "%d", "%k");
  chk("triple_l", "%llld", "%lld");
  chk("triple_h", "%hhhd", "%d");
  chk("minus_after_w", "%10-d", "%d");
  chk("double_dot", "%..5d", "%d");
  chk("star_after_w", "%5*d", "%*d");
  chk("w_after_star", "%*5d", "%*d");
  chk("dot_star_w", "%.*5d", "%.*d");
  chk("flag_after_dot", "%.-d", "%d");
  chk("L_on_int", "%Ld", "%lld");
  chk("L_on_n", "%Ln", "%n");
  chk("h_on_f", "%hf", "%f");
  chk("h_on_s", "%hs", "%s");
  chk("l_on_p", "%lp", "%p");
  chk("ll_on_s", "%lls", "%s");
  chk("j_on_f", "%jf", "%f");
  chk("t_on_s", "%ts", "%s");
  chk("z_on_s", "%zs", "%s");
}

int main(void) {
  printf("{\n  \"fmtcheck\": [");
  run("basic_and_null", s_basic_and_null, 10);
  run("integers", s_integers, 10);
  run("chars_strings_ptrs", s_chars_strings_ptrs, 10);
  run("floats", s_floats, 10);
  run("n_specifier", s_n_specifier, 10);
  run("flags_width_prec", s_flags_width_prec, 10);
  run("arity_and_invalid", s_arity_and_invalid, 10);
  printf("\n  ]\n}\n");
  return 0;
}
