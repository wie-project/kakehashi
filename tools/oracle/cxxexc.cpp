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
#include <random>
#include <future>
#include <typeinfo>
#include <cstdlib>
#include <exception>
#include <functional>
#include <mutex>
#include <thread>
#include <unistd.h>
#include <sys/wait.h>
#include <vector>
#include <optional>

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


struct Counted {
  static int live, copies;
  int v;
  Counted(int x = 0) : v(x) { live++; }
  Counted(const Counted &o) : v(o.v) { live++; copies++; }
  ~Counted() { live--; }
};
int Counted::live, Counted::copies;

struct Raii {
  int id;
  explicit Raii(int i) : id(i) {}
  ~Raii() { printf("~%d ", id); }
};

__attribute__((noinline)) static void deep(int n) {
  Raii r(n);
  if (n == 0) throw std::runtime_error("bottom");
  deep(n - 1);
}

__attribute__((noinline)) static int mix(int a, int b, double d) {
  // Values live across the throw in callee-saved registers.
  volatile int keep = a * 3 + b;
  Raii r(99);
  if (a > 0) throw keep;
  return (int)d;
}

static int boom_cmp(const void *, const void *) { throw std::logic_error("from comparator"); }

struct VBase { virtual ~VBase() {} int v = 1; };
struct VA : virtual VBase {};
struct VB : virtual VBase {};
struct VD : VA, VB {};

static void thrower_terminate() { printf("terminate handler ran\\n"); _exit(0); }

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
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

  begin("unwind");
  {
    try { deep(5); } catch (const std::exception &e) { printf("\\ncaught %s\\n", e.what()); }
    try { printf("mix %d\\n", mix(0, 5, 2.5)); mix(4, 5, 2.5); } catch (int k) { printf("\\nkept %d\\n", k); }
    {
      Counted c1(1);
      try {
        try { throw Counted(7); }
        catch (Counted c) { printf("by value %d live %d copies %d\\n", c.v, Counted::live, Counted::copies); throw; }
      } catch (Counted &c) { printf("by ref %d\\n", c.v); }
      printf("after live %d\\n", Counted::live);
    }
    try { throw 1; } catch (...) { printf("catch all\\n"); }
    try { try { throw 5; } catch (int) { throw std::string("inner"); } } catch (const std::string &s) { printf("replaced %s\\n", s.c_str()); }
    try {
      try { throw 1; } catch (int) {
        try { throw 2; } catch (int j) { printf("nested %d\\n", j); }
        throw;
      }
    } catch (int i) { printf("rethrown %d\\n", i); }
    printf("uncaught %d\\n", (int)std::uncaught_exceptions());
    struct Probe2 { ~Probe2() { printf("in dtor uncaught %d\\n", (int)std::uncaught_exceptions()); } };
    try { Probe2 p; throw 1; } catch (int) {}
    int arr[3] = {3, 1, 2};
    try { qsort(arr, 3, sizeof(int), boom_cmp); } catch (const std::logic_error &e) { printf("through qsort: %s\\n", e.what()); }
  }
  end();

  begin("convert");
  {
    VD d;
    try { throw d; } catch (const VBase &b) { printf("virtual base %d\\n", b.v); }
    try { throw d; } catch (const VA &) { printf("vA\\n"); }
    VD *pd = new VD;
    try { throw pd; } catch (VBase *b) { printf("ptr to vbase %d same %d\\n", b->v, (void *)b == (void *)static_cast<VBase *>(pd)); }
    int x = 4;
    try { throw &x; } catch (void *p) { printf("void* %d\\n", p == &x); }
    try { throw &x; } catch (const int *p) { printf("const int* %d\\n", *p); }
    try { throw (const int *)&x; } catch (int *) { printf("wrongly int*\\n"); } catch (...) { printf("const int* not caught as int*\\n"); }
    try { throw nullptr; } catch (std::nullptr_t) { printf("nullptr_t\\n"); } catch (...) { printf("other\\n"); }
    try { throw (long)5; } catch (int) { printf("int\\n"); } catch (long l) { printf("long %ld\\n", l); }
    try { throw 3.5f; } catch (double) { printf("double\\n"); } catch (float f) { printf("float %.1f\\n", f); }
    std::exception_ptr ep;
    try { throw std::runtime_error("saved"); } catch (...) { ep = std::current_exception(); }
    try { std::rethrow_exception(ep); } catch (const std::runtime_error &e) { printf("exception_ptr %s\\n", e.what()); }
    delete pd;
  }
  end();

  begin("library");
  {
    trap("stol", [] { (void)std::stol("zz"); });
    trap("stoul big", [] { (void)std::stoul("99999999999999999999999"); });
    trap("stod", [] { (void)std::stod("x"); });
    trap("stod range", [] { (void)std::stod("1e999"); });
    trap("stoll", [] { (void)std::stoll(""); });
    std::string s;
    trap("resize", [&] { s.resize((size_t)-8); });
    std::vector<int> v;
    trap("vec at", [&] { (void)v.at(3); });
    trap("vec reserve", [&] { v.reserve((size_t)-1); });
    trap("function", [] { std::function<void()> f; f(); });
    trap("optional", [] { std::optional<int> o; (void)o.value(); });
    trap("typeid", [] { Base *b = nullptr; (void)typeid(*b); });
    trap("join twice", [] { std::thread t([] {}); t.join(); t.join(); });
    trap("relock", [] { std::mutex m; std::unique_lock<std::mutex> l(m); l.lock(); });
    trap("unlock", [] { std::mutex m; std::unique_lock<std::mutex> l(m, std::defer_lock); l.unlock(); });
    trap("bad random", [] { std::random_device rd("/nonexistent/device"); (void)rd(); });
    trap("system_error", [] { throw std::system_error(ENOENT, std::generic_category(), "open"); });
    std::thread t([] {
      try { throw 5; } catch (int i) { printf("thread caught %d\\n", i); }
    });
    t.join();
  }
  end();

  begin("terminate");
  {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      std::set_terminate(thrower_terminate);
      throw 42;
    }
    int st = 0;
    waitpid(pid, &st, 0);
    printf("child exited %d\\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    for (int which = 0; which < 3; which++) {
      int p[2];
      pipe(p);
      pid = fork();
      if (pid == 0) {
        dup2(p[1], 2);
        if (which == 0) throw std::runtime_error("unhandled");
        if (which == 1) {
          auto f = []() noexcept { throw 1; };
          f();
        }
        struct Odd {};
        throw Odd();
      }
      close(p[1]);
      char buf[256];
      size_t got = 0;
      ssize_t n;
      while (got < sizeof buf - 1 && (n = read(p[0], buf + got, sizeof buf - 1 - got)) > 0) got += (size_t)n;
      buf[got] = 0;
      waitpid(pid, &st, 0);
      printf("%s signal %d said '", which == 0 ? "uncaught" : which == 1 ? "noexcept" : "odd", WIFSIGNALED(st) ? WTERMSIG(st) : 0);
      for (char *c = buf; *c; c++) {
        if (*c == '\n') printf("\\\\n");
        else putchar(*c);
      }
      printf("'\\n");
      close(p[0]);
    }
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
