// Oracle scenario (cxxexc): C++ exceptions, thrown and caught: out_of_range from
// std::string, stoi failures, bad_alloc from operator new, bad_weak_ptr, and
// catch matching by type (pointers, enums, base classes, multiple inheritance).
#include <cerrno>
#include <cstdio>
#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <system_error>
#include <future>
#include <typeinfo>

static int first = 1;
static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end() { printf("\"}"); }
static void show(const char *what, const std::string &s) {
  printf("%s: %zu %zu '", what, s.size(), s.capacity());
  for (size_t i = 0; i < s.size() && i < 90; i++) {
    char c = s[i];
    putchar(c >= 32 && c < 127 && c != '"' && c != '\\' ? c : '?');
  }
  printf("'\\n");
}

// A message as printable JSON text: other bytes appear as \\xNN.
static std::string q(const std::string &m) {
  std::string r;
  for (unsigned char c : m) {
    char b[8];
    if (c >= 32 && c < 127 && c != '"' && c != '\\') r += (char)c;
    else { snprintf(b, sizeof b, "\\\\x%02x", c); r += b; }
  }
  return r;
}

template <class F> static void trap(const char *what, F f) {
  try {
    f();
    printf("%s: ok\\n", what);
  } catch (const std::exception &e) {
    printf("%s: %s\\n", what, q(e.what()).c_str());
  } catch (...) {
    printf("%s: other\\n", what);
  }
}

static volatile size_t huge = (size_t)1 << 62;
static volatile size_t maxed = (size_t)-1;
static int handler_calls;
static void handler() {
  handler_calls++;
  std::set_new_handler(nullptr);
}

struct Probe {
  static int alive;
  Probe() { alive++; }
  ~Probe() { alive--; }
};
int Probe::alive;

struct Base { virtual ~Base() {} };
struct Mid : Base {};
struct Side { virtual ~Side() {} };
struct Multi : Mid, Side {};
enum Color { Red, Green };

int main() {
  printf("{\n  \"cxxexc\": [");

  begin("string");
  {
    std::string s = "hello";
    trap("at9", [&] { (void)s.at(9); });
    const std::string &c = s;
    trap("cat5", [&] { (void)c.at(5); });
    trap("sub9", [&] { std::string t(s, 9, 1); });
    std::string a = "x";
    trap("append9", [&] { a.append(s, 9, 1); });
    std::string v = "abc";
    trap("replace9", [&] { v.replace(9, 1, "x"); });
  }
  end();

  begin("stoi");
  {
    trap("empty", [] { (void)std::stoi(""); });
    trap("alpha", [] { (void)std::stoi("abc"); });
    trap("big", [] { (void)std::stoi("99999999999"); });
    trap("neg big", [] { (void)std::stoi("-99999999999"); });
    trap("edge", [] { (void)std::stoi("2147483648"); });
  }
  end();

  begin("new");
  {
    trap("big", [] { char *x = new char[huge]; delete[] x; });
    trap("big array", [] { char *x = new char[maxed]; delete[] x; });
    std::set_new_handler(handler);
    trap("big with handler", [] { char *x = new char[huge]; delete[] x; });
    printf("handler calls %d\\n", handler_calls);
    printf("handler reset %d\\n", std::get_new_handler() == nullptr);
  }
  end();

  begin("weak");
  {
    std::weak_ptr<Probe> w2;
    {
      std::shared_ptr<Probe> tmp = std::make_shared<Probe>();
      w2 = tmp;
    }
    trap("bad weak", [&] { std::shared_ptr<Probe> x(w2); });
  }
  end();

  begin("catch");
  {
    try { throw "literal"; } catch (const char *s) { printf("const char* %s\\n", s); }
    try { throw (const char *)"x"; } catch (char *) { printf("char*\\n"); } catch (const char *) { printf("const char*\\n"); }
    try { throw 42; } catch (int i) { printf("int %d\\n", i); }
    try { throw Red; } catch (Color c) { printf("enum %d\\n", c); }
    try { throw Multi(); } catch (const Side &) { printf("side\\n"); }
    try { throw Mid(); } catch (const Base &) { printf("base\\n"); }
    try { throw Multi(); } catch (const Mid &) { printf("mid\\n"); }
    try { throw std::bad_alloc(); } catch (const std::exception &e) { printf("bad_alloc %s\\n", e.what()); }
    try { throw std::runtime_error("rt"); } catch (const std::logic_error &) { printf("logic\\n"); } catch (const std::runtime_error &e) { printf("runtime %s\\n", e.what()); }
    try { throw (const wchar_t *)L"w"; } catch (const wchar_t *) { printf("wchar\\n"); }
    try { try { throw 1; } catch (int) { throw 2; } } catch (int i) { printf("rethrown %d\\n", i); }
    try { try { throw 7; } catch (...) { throw; } } catch (int i) { printf("rethrow %d\\n", i); }
    Base *plain = new Base;
    trap("cast ref", [&] { (void)dynamic_cast<Mid &>(*plain); });
    delete plain;
    struct Cleanup { ~Cleanup() { printf("unwound\\n"); } };
    try { Cleanup c; throw 3; } catch (int) { printf("after unwind\\n"); }
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
