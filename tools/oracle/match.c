/* Oracle scenario (match): fnmatch and POSIX regcomp/regexec/regerror. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fnmatch.h>
#include <locale.h>
#include <regex.h>

static int first = 1;
static char out[262144];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
}
static void begin(void) { on = 0; out[0] = 0; }
static void end(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < on; i++) {
    unsigned char c = (unsigned char)out[i];
    if (c == '\n') printf("\\n");
    else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c);
    else putchar(c);
  }
  printf("\"}");
  fflush(stdout);
  first = 0;
}


static void fm(const char *p, const char *s) {
  static const int flags[] = {0, FNM_NOESCAPE, FNM_PATHNAME, FNM_PERIOD, FNM_PATHNAME | FNM_PERIOD,
                              FNM_CASEFOLD, FNM_LEADING_DIR | FNM_PATHNAME};
  P("[%s] [%s]:", p, s);
  for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) P(" %d", fnmatch(p, s, flags[i]));
  P("\n");
}

static void s_fnmatch(void) {
  static const char *const pairs[][2] = {
      {"", ""}, {"", "a"}, {"a", ""}, {"*", ""}, {"*", "abc"}, {"?", ""}, {"??", "ab"}, {"a*c", "abbbc"},
      {"a*c", "abbbd"}, {"*a*b*", "xxaxxbxx"}, {"*.c", "x/y.c"}, {"*/*.c", "x/y.c"}, {"x?y", "x/y"},
      {"x[/]y", "x/y"}, {"*", ".hidden"}, {"?hidden", ".hidden"}, {"[.]hidden", ".hidden"},
      {".*", ".hidden"}, {"a/*", "a/.b"}, {"a/.*", "a/.b"}, {"*", "a/b"}, {"a", "a/b"}, {"a*", "abc/d"},
      {"[abc]", "b"}, {"[abc]", "d"}, {"[a-c]", "b"}, {"[!a-c]", "b"}, {"[!a-c]", "d"}, {"[^a-c]", "d"},
      {"[c-a]", "b"}, {"[]a]", "]"}, {"[!]a]", "]"}, {"[a-]", "-"}, {"[-a]", "-"}, {"[", "["},
      {"a[b", "a[b"}, {"[]", "[]"}, {"[[:digit:]]", "5"}, {"[[:alpha:]]*", "Ab1"}, {"[![:space:]]", " "},
      {"[[:nope:]]", "n"}, {"[[.a.]]", "a"}, {"[[=a=]]", "a"}, {"\\*", "*"}, {"\\*", "a"}, {"a\\", "a\\"},
      {"a\\", "a"}, {"\\[a]", "[a]"}, {"[\\]]", "]"}, {"ABC", "abc"}, {"[A-Z]", "q"}, {"**/x", "a/b/x"},
      {"a/**", "a/b/c"}, {"abc", "abc/def"}, {"a*/f", "abc/def/f"}, {"*[0-9]", "v12"}, {"a[", "a"}, {"a[b", "a"}, {"a\\", ""}, {"ab\\", "a"}, {"a?\\", "a"},
  };
  begin();
  for (size_t i = 0; i < sizeof pairs / sizeof *pairs; i++) fm(pairs[i][0], pairs[i][1]);
  end("fnmatch_c");
  setlocale(LC_ALL, "en_US.UTF-8");
  begin();
  fm("?", "\xc3\xa9");
  fm("??", "\xc3\xa9");
  fm("[\xc3\xa9]", "\xc3\xa9");
  fm("[[:alpha:]]", "\xc3\xa9");
  fm("\xc3\x89", "\xc3\xa9");
  fm("*\xa9", "\xc3\xa9");
  fm("?", "\xff");
  end("fnmatch_utf8");
  setlocale(LC_ALL, "C");
}

static void rx(const char *pat, int cflags, const char *s, int eflags) {
  regex_t re;
  P("%s[%s]c%d [%s]", cflags & REG_EXTENDED ? "E" : "B", pat, cflags, s);
  if (eflags) P("e%d", eflags);
  int r = regcomp(&re, pat, cflags);
  if (r) {
    P(" comp=%d\n", r);
    return;
  }
  regmatch_t m[10];
  for (int i = 0; i < 10; i++) m[i].rm_so = m[i].rm_eo = -7;
  if (eflags & REG_STARTEND) {
    m[0].rm_so = 2;
    m[0].rm_eo = (regoff_t)strlen(s) - 1;
  }
  r = regexec(&re, s, 10, m, eflags);
  P(" n=%zu r=%d", re.re_nsub, r);
  if (!r)
    for (size_t i = 0; i <= re.re_nsub + 1 && i < 10; i++)
      P(" %lld,%lld", (long long)m[i].rm_so, (long long)m[i].rm_eo);
  P("\n");
  regfree(&re);
}
#define E(p, s) rx(p, REG_EXTENDED, s, 0)
#define B(p, s) rx(p, 0, s, 0)

/* Which classes each character is in: 0 = member, 1 = not (regexec codes). */
static void classes(const char *const *chars, size_t n) {
  static const char *const names[] = {"alnum", "alpha", "blank", "cntrl", "digit", "graph",
                                      "lower", "print", "punct", "space", "upper", "xdigit"};
  for (size_t c = 0; c < sizeof names / sizeof *names; c++) {
    char pattern[32];
    snprintf(pattern, sizeof pattern, "^[[:%s:]]$", names[c]);
    regex_t re;
    if (regcomp(&re, pattern, REG_EXTENDED | REG_NOSUB)) continue;
    P("%s:", names[c]);
    for (size_t i = 0; i < n; i++) P(" %d", regexec(&re, chars[i], 0, NULL, 0));
    P("\n");
    regfree(&re);
  }
}

static void s_classes(void) {
  static const char *const bytes[] = {"a", "5", " ", "\x85", "\xa0", "\xc9", "\xe9", "\xd7", "\xbf"};
  static const char *const wide[] = {"\xc3\xa9",     "\xc2\xa0",     "\xc2\xa9",     "\xd0\x96",
                                     "\xe2\x80\x83", "\xe2\x82\xac", "\xd9\xa3",     "\xc2\x85",
                                     "\xe2\x80\x94", "\xc2\xab",     "\xe4\xb8\xad", "\xf0\x9f\x98\x80"};
  static const char *const locales[] = {"C", "en_US.UTF-8", "en_US.ISO8859-1"};
  for (size_t l = 0; l < 3; l++) {
    setlocale(LC_ALL, locales[l]);
    begin();
    if (l == 1) classes(wide, sizeof wide / sizeof *wide);
    else classes(bytes, sizeof bytes / sizeof *bytes);
    regex_t re;
    if (!regcomp(&re, "\xc9", REG_ICASE)) {
      P("icase %d %d\n", regexec(&re, "\xe9", 0, NULL, 0), fnmatch("\xc9", "\xe9", FNM_CASEFOLD));
      regfree(&re);
    }
    if (!regcomp(&re, "[[:<:]]a", 0)) {
      P("word %d %d\n", regexec(&re, "\xe9" "a", 0, NULL, 0), regexec(&re, "\xc3\xa9" "a", 0, NULL, 0));
      regfree(&re);
    }
    end(l == 0 ? "classes_c" : l == 1 ? "classes_utf8" : "classes_latin1");
  }
  setlocale(LC_ALL, "C");
}

static void s_regex(void) {
  begin();
  E("abc", "xxabcxx"); E("a.c", "abc"); E("a*", "baaa"); E("a*", "aaab"); E("a+", "baaa");
  E("a?b", "aab"); E("^a", "ba"); E("a$", "ab"); E("a|ab", "xab"); E("ab|abcd|abc", "abcde");
  E("(a|ab)(c|bcd)(d*)", "abcd"); E("(a*)(a*)", "aaa"); E("(a*)*", "b"); E("(a*)+", "b");
  E("(a|b)*", "abab"); E("(a)|(b)", "b"); E("(.*)(.*)", "xyz"); E("(a*?)", "aaa");
  E("x(a|b|c)+y", "xabcy"); E("((a)(b))", "ab"); E("(a(b)?)+", "aba"); E("(ab|a)(bc|c)", "abc");
  E("(a|bcd)*(d*)", "abcdd"); E("(week|wee)(night|knights)", "weeknights");
  E("a{2}", "aaa"); E("a{2,}", "aaaa"); E("a{1,2}", "aaaa"); E("a{0}b", "ab"); E("a{,2}", "aa");
  E("a{2,1}", "aa"); E("a{256}", "a"); E("a{", "a{"); E("a{x}", "a{x}"); E("{1}", "x");
  E("[a-z]+", "ABcdEF"); E("[^a-z]+", "abCDef"); E("[[:digit:]]+", "ab12cd"); E("[]a]+", "x]a]");
  E("[^]a]+", "]axy"); E("[a-]+", "x-a"); E("[[:nope:]]", "a"); E("[z-a]", "a"); E("[a", "a");
  E("[[.a.]-c]+", "abcd"); E("[[=a=]]", "a"); E("[[.ab.]]", "a"); E("[\\]", "\\");
  E("\\.", "a.b"); E("a\\", "a"); E("\\d", "d5"); E("\\w+", " ab_1 "); E("\\s", "a b"); E("\\b", "ab");
  E("\\<ab\\>", "x ab y"); E("[[:<:]]ab[[:>:]]", "x ab y"); E("(a)\\1", "aa"); E("*a", "a"); E("a**", "aa");
  E("a+*", "aa"); E("(*a)", "a"); E("a|*b", "b"); E("|a", "a"); E("a|", "a"); E("a||b", "b");
  E("()", "a"); E("()a", "a"); E("(", "a"); E(")", "a)"); E("a)", "a)"); E("", "abc"); E("^*", "*");
  E("a^b", "a^b"); E("a$b", "a$b"); E("(^a)", "a"); E("(a$)", "a"); E("^$", ""); E(".", "\n");
  E("[^x]", "\n"); E("a.*b", "a1b2b3"); E("(a+|b)*c", "aababc");
  end("regex_ere");

  begin();
  B("abc", "xabcx"); B("a+", "a+"); B("a?", "a?"); B("a|b", "a|b"); B("a\\+", "aaa"); B("a\\?", "b");
  B("a\\|b", "b"); B("(a)", "(a)"); B("\\(a\\)", "a"); B("a{2}", "a{2}"); B("a\\{2\\}", "aaa");
  B("a\\{1,\\}", "aa"); B("\\(a*\\)b\\1", "aabaa"); B("\\(.\\)\\1", "abbc");
  B("\\(a\\)\\(b\\)\\2\\1", "abba"); B("\\1", "a"); B("\\(a\\1\\)", "a"); B("*a", "*a"); B("^*", "*");
  B("a*", "aaa"); B("\\(*a\\)", "*a"); B("a^", "a^"); B("$a", "$a"); B("^a$", "a");
  B("\\(^a\\)", "a"); B("\\(a$\\)", "a"); B("\\(", "a"); B("\\)", "a"); B("a\\{1", "a");
  B("a\\{3,2\\}", "a"); B("[0-9]\\{3\\}-[0-9]*", "tel 555-12 x"); B("\\([^/]*\\)/\\(.*\\)", "a/b/c");
  B("\\<a", "ba a"); B("\\w\\+", "  hi  "); B("", "x");
  end("regex_bre");

  begin();
  rx("AbC", REG_EXTENDED | REG_ICASE, "xxabc", 0);
  rx("[a-z]+", REG_EXTENDED | REG_ICASE, "ABC", 0);
  rx("a.c", REG_EXTENDED | REG_NEWLINE, "a\nc", 0);
  rx("a[^x]c", REG_EXTENDED | REG_NEWLINE, "a\nc", 0);
  rx("^b$", REG_EXTENDED | REG_NEWLINE, "a\nb\nc", 0);
  rx("^b$", REG_EXTENDED, "a\nb\nc", 0);
  rx("(a)(b)", REG_EXTENDED | REG_NOSUB, "ab", 0);
  rx("^a", REG_EXTENDED, "a", REG_NOTBOL);
  rx("a$", REG_EXTENDED, "a", REG_NOTEOL);
  rx("^a", REG_EXTENDED | REG_NEWLINE, "x\na", REG_NOTBOL);
  rx("[a-z]+", REG_EXTENDED, "abcdef", REG_STARTEND);
  rx("^c", REG_EXTENDED, "abcdef", REG_STARTEND);
  rx("e$", REG_EXTENDED, "abcdef", REG_STARTEND);
  rx("a.b(c)", REG_NOSPEC, "a.b(c)", 0);
  rx("a", REG_NOSPEC | REG_EXTENDED, "a", 0);
  end("regex_flags");

  setlocale(LC_ALL, "en_US.UTF-8");
  begin();
  E("^.$", "\xc3\xa9"); E("^..$", "\xc3\xa9"); E("[\xc3\xa9]+", "x\xc3\xa9\xc3\xa9y");
  E("[[:alpha:]]+", "1caf\xc3\xa9 2"); rx("\xc3\x89", REG_ICASE, "\xc3\xa9", 0); E("a.b", "a\xff" "b");
  end("regex_utf8");
  setlocale(LC_ALL, "C");

  begin();
  for (int code = 0; code <= 18; code++) {
    char buf[128], small[5];
    size_t n = regerror(code, NULL, buf, sizeof buf);
    regerror(code, NULL, small, sizeof small);
    P("%d %zu [%s] [%s] %zu\n", code, n, buf, small, regerror(code, NULL, NULL, 0));
  }
  end("regerror");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_fnmatch();
  s_regex();
  s_classes();
  printf("\n  ]\n}\n");
  return 0;
}
