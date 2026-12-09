// Oracle scenario (collname): std::__get_collation_name, the libc++ helper behind
// `[[.name.]]` in a regex. For each POSIX portable-charset name (public
// standard), the length and bytes of the string it returns.
#include <cstdio>
#include <string>

namespace std { inline namespace __1 { string __get_collation_name(const char *); } }

static const char *names[] = {
  "NUL", "SOH", "STX", "ETX", "EOT", "ENQ", "ACK", "alert", "BEL", "backspace", "BS", "tab", "HT",
  "newline", "LF", "vertical-tab", "VT", "form-feed", "FF", "carriage-return", "CR", "SO", "SI",
  "DLE", "DC1", "DC2", "DC3", "DC4", "NAK", "SYN", "ETB", "CAN", "EM", "SUB", "ESC", "IS4", "FS",
  "IS3", "GS", "IS2", "RS", "IS1", "US", "space", "exclamation-mark", "quotation-mark",
  "number-sign", "dollar-sign", "percent-sign", "ampersand", "apostrophe", "left-parenthesis",
  "right-parenthesis", "asterisk", "plus-sign", "comma", "hyphen", "hyphen-minus", "period",
  "full-stop", "slash", "solidus", "zero", "one", "two", "three", "four", "five", "six", "seven",
  "eight", "nine", "colon", "semicolon", "less-than-sign", "equals-sign", "greater-than-sign",
  "question-mark", "commercial-at", "left-square-bracket", "backslash", "reverse-solidus",
  "right-square-bracket", "circumflex", "circumflex-accent", "underscore", "low-line",
  "grave-accent", "left-brace", "left-curly-bracket", "vertical-line", "right-brace",
  "right-curly-bracket", "tilde", "DEL", "A", "B", "Z", "a", "b", "z", "0", "9", ".", "-", "ch",
  "ae", "", "x1", "Space", "NUL ", "delete", "escape", "nul", "null", "DC5", "RS ", "AB", "TAB",
};

int main() {
  printf("{\n  \"collname\": [\n    {\"scenario\": \"names\", \"output\": \"");
  for (const char *n : names) {
    std::string s = std::__get_collation_name(n);
    printf("%s: %zu", n, s.size());
    for (unsigned char c : s) printf(" %02x", c);
    printf("\\n");
  }
  printf("\"},\n    {\"scenario\": \"single\", \"output\": \"");
  for (int c = 1; c < 256; c++) {
    char n[2] = {(char)c, 0};
    std::string s = std::__get_collation_name(n);
    if (s.size()) printf("%02x -> %zu %02x\\n", c, s.size(), (unsigned char)s[0]);
  }
  printf("\"}\n  ]\n}\n");
  return 0;
}
