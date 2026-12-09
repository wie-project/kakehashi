// Oracle scenario (cxxmisc): small libc++ and C++ ABI pieces behind ordinary
// templates: shared/weak count release and deleter lookup, error_category
// virtuals, unordered container growth (prime bucket counts), std::sort of
// builtin types, function-local statics, pure virtual and verbose abort.
#include <algorithm>
#include <__verbose_abort>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <sys/wait.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <cerrno>

static int first = 1;
static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end() { printf("\"}"); }

struct Tracked {
  static int alive;
  Tracked() { alive++; }
  ~Tracked() { alive--; }
};
int Tracked::alive;

struct CountDel {
  static int calls;
  void operator()(Tracked *p) const { calls++; delete p; }
};
int CountDel::calls;

struct Self : std::enable_shared_from_this<Self> {
  int v = 5;
};

struct MyCat : std::error_category {
  const char *name() const noexcept override { return "mycat"; }
  std::string message(int ev) const override { return "my error " + std::to_string(ev); }
  std::error_condition default_error_condition(int ev) const noexcept override {
    return ev == 1 ? std::error_condition(ENOENT, std::generic_category())
                   : std::error_condition(ev, *this);
  }
};

struct Counted {
  static int made;
  Counted() { made++; }
};
int Counted::made;
static Counted &once_a() { static Counted c; return c; }
static int fail_first = 1;
struct Flaky {
  Flaky() {
    if (fail_first) {
      fail_first = 0;
      throw 7;
    }
    Counted::made += 100;
  }
};
static void flaky() { static Flaky f; (void)f; }

struct Abs {
  virtual void f() = 0;
  Abs() { call(); }
  void call() { f(); }
};
struct Impl : Abs {
  void f() override {}
};

static unsigned long long lcg = 12345;
static unsigned long long next() {
  lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
  return lcg >> 33;
}

template <class T> static void sorted(const char *what, int n) {
  std::vector<T> v;
  for (int i = 0; i < n; i++) v.push_back((T)next());
  std::sort(v.begin(), v.end());
  unsigned long long h = 0;
  for (T x : v) h = h * 131 + (unsigned long long)x;
  printf("%s n=%d ok=%d hash=%llu\\n", what, n, (int)std::is_sorted(v.begin(), v.end()), h);
}

template <class T> static void sorted_arr(const char *what, int n) {
  T *a = new T[n];
  for (int i = 0; i < n; i++) a[i] = (T)next();
  std::sort(a, a + n);
  unsigned long long h = 0;
  for (int i = 0; i < n; i++) h = h * 131 + (unsigned long long)a[i];
  printf("%s n=%d ok=%d hash=%llu\\n", what, n, (int)std::is_sorted(a, a + n), h);
  delete[] a;
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  printf("{\n  \"cxxmisc\": [");

  begin("counts");
  {
    std::shared_ptr<Tracked> a = std::make_shared<Tracked>();
    std::weak_ptr<Tracked> w = a;
    printf("alive %d use %ld expired %d\\n", Tracked::alive, a.use_count(), (int)w.expired());
    {
      std::shared_ptr<Tracked> b = a;
      std::weak_ptr<Tracked> w2 = w;
      printf("copy use %ld weak-lock %ld\\n", a.use_count(), w2.lock().use_count());
    }
    printf("after use %ld\\n", a.use_count());
    a.reset();
    printf("reset alive %d expired %d lock %d\\n", Tracked::alive, (int)w.expired(),
           (int)(w.lock() != nullptr));
    std::shared_ptr<Tracked> d(new Tracked, CountDel());
    CountDel *got = std::get_deleter<CountDel>(d);
    printf("deleter %d wrong %d\\n", got != nullptr,
           std::get_deleter<std::default_delete<Tracked>>(d) != nullptr);
    d.reset();
    printf("calls %d alive %d\\n", CountDel::calls, Tracked::alive);
    std::shared_ptr<Self> s = std::make_shared<Self>();
    std::shared_ptr<Self> t = s->shared_from_this();
    printf("from_this %d use %ld\\n", (int)(s == t), s.use_count());
    std::weak_ptr<Self> wk = s->weak_from_this();
    printf("weak_from %d\\n", (int)!wk.expired());
    std::shared_ptr<void> vp(new int(4), [](void *p) { delete (int *)p; });
    std::shared_ptr<void> vp2 = vp;
    printf("void use %ld\\n", vp.use_count());
  }
  end();

  begin("category");
  {
    MyCat c;
    std::error_code e1(1, c), e2(2, c);
    printf("name %s msg %s\\n", e1.category().name(), e2.message().c_str());
    printf("cond1 %s %d\\n", e1.default_error_condition().category().name(),
           e1.default_error_condition().value());
    printf("cond2 %s %d\\n", e2.default_error_condition().category().name(),
           e2.default_error_condition().value());
    printf("eq enoent %d eq other %d\\n", (int)(e1 == std::errc::no_such_file_or_directory),
           (int)(e2 == std::errc::no_such_file_or_directory));
    printf("cmp %d %d\\n", (int)(c == c), (int)(c < std::generic_category() || std::generic_category() < c));
    std::error_code sys(ENOENT, std::system_category());
    printf("sys==generic %d\\n", (int)(sys == std::error_condition(ENOENT, std::generic_category())));
    printf("gen equiv %d %d\\n", (int)std::generic_category().equivalent(ENOENT, std::error_condition(ENOENT, std::generic_category())),
           (int)std::system_category().equivalent(sys, ENOENT));
    printf("gen equiv ec %d\\n", (int)std::generic_category().equivalent(sys, ENOENT));
    printf("sys cond %s %d\\n", std::system_category().default_error_condition(EPERM).category().name(),
           std::system_category().default_error_condition(EPERM).value());
    printf("ordering %d\\n", (int)(std::less<const std::error_category *>()(&std::generic_category(), &std::system_category()) ||
                                   std::less<const std::error_category *>()(&std::system_category(), &std::generic_category())));
    std::error_category *p = new MyCat;
    delete p;
    printf("deleted\\n");
  }
  end();

  begin("buckets");
  {
    std::unordered_set<int> s;
    size_t last = s.bucket_count();
    printf("empty %zu\\n", last);
    for (int i = 0; i < 3000; i++) {
      s.insert(i * 7);
      if (s.bucket_count() != last) {
        last = s.bucket_count();
        printf("n=%zu -> %zu\\n", s.size(), last);
      }
    }
    std::unordered_map<std::string, int> m;
    m.reserve(100);
    printf("reserve100 %zu\\n", m.bucket_count());
    m.rehash(1000);
    printf("rehash1000 %zu\\n", m.bucket_count());
    m.rehash(0);
    printf("rehash0 %zu\\n", m.bucket_count());
    std::unordered_set<int> big;
    big.reserve(100000);
    printf("reserve100000 %zu\\n", big.bucket_count());
    std::unordered_set<int> two(1);
    printf("ctor1 %zu\\n", two.bucket_count());
    std::unordered_set<int> forty(40);
    printf("ctor40 %zu\\n", forty.bucket_count());
    for (size_t n : {2, 3, 4, 5, 13, 14, 28, 29, 112, 113, 8000, 10000}) {
      std::unordered_set<int> t(n);
      printf("ctor%zu %zu\\n", n, t.bucket_count());
    }
  }
  end();

  begin("sort");
  {
    sorted<int>("vec int", 1000);
    sorted<int>("vec int small", 5);
    sorted<unsigned>("vec unsigned", 700);
    sorted<char>("vec char", 500);
    sorted<unsigned short>("vec ushort", 900);
    sorted<unsigned long long>("vec ull", 800);
    sorted<long long>("vec ll", 800);
    sorted<signed char>("vec schar", 300);
    sorted<unsigned char>("vec uchar", 300);
    sorted<short>("vec short", 700);
    sorted<long>("vec long", 600);
    sorted<unsigned long>("vec ulong", 600);
    sorted<wchar_t>("vec wchar", 400);
    sorted<float>("vec float", 500);
    sorted<double>("vec double", 500);
    sorted<long double>("vec ldouble", 200);
    sorted_arr<int>("arr int", 257);
    sorted_arr<unsigned>("arr unsigned", 33);
    sorted_arr<char>("arr char", 129);
    sorted_arr<unsigned short>("arr ushort", 1000);
    sorted_arr<unsigned long long>("arr ull", 31);
    std::vector<int> z(100, 7);
    std::sort(z.begin(), z.end());
    printf("equal ok %d\\n", (int)std::is_sorted(z.begin(), z.end()));
    std::vector<int> d;
    for (int i = 0; i < 200; i++) d.push_back(200 - i);
    std::sort(d.begin(), d.end());
    printf("reverse ok %d first %d last %d\\n", (int)std::is_sorted(d.begin(), d.end()), d[0], d[199]);
  }
  end();

  begin("statics");
  {
    once_a();
    once_a();
    printf("made %d\\n", Counted::made);
    try {
      flaky();
    } catch (int v) {
      printf("first threw %d\\n", v);
    }
    flaky();
    flaky();
    printf("made %d\\n", Counted::made);
    std::vector<std::thread> ts;
    static int shots;
    for (int i = 0; i < 4; i++)
      ts.emplace_back([] {
        static int v = (usleep(2000), ++shots);
        (void)v;
      });
    for (auto &t : ts) t.join();
    printf("shots %d\\n", shots);
  }
  end();

  begin("aborts");
  {
    fflush(stdout);
    int st = 0;
    pid_t pid = fork();
    if (pid == 0) {
      close(2);
      Impl i;
      _exit(0);
    }
    waitpid(pid, &st, 0);
    printf("pure virtual signal %d exit %d\\n", WIFSIGNALED(st) ? WTERMSIG(st) : 0,
           WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    for (int which = 0; which < 2; which++) {
      int p[2];
      pipe(p);
      pid = fork();
      if (pid == 0) {
        dup2(p[1], 2);
        if (which == 0) {
          Impl i;
        } else {
          std::__libcpp_verbose_abort("assertion %s failed: %d\n", "x > 0", 42);
        }
        _exit(0);
      }
      close(p[1]);
      char buf[256];
      size_t got = 0;
      ssize_t n;
      while (got < sizeof buf - 1 && (n = read(p[0], buf + got, sizeof buf - 1 - got)) > 0) got += (size_t)n;
      buf[got] = 0;
      waitpid(pid, &st, 0);
      printf("%s signal %d said '", which == 0 ? "pure" : "verbose", WIFSIGNALED(st) ? WTERMSIG(st) : 0);
      for (char *c = buf; *c; c++) {
        if (*c == '\n') printf("\\\\n");
        else putchar(*c);
      }
      printf("'\\n");
      close(p[0]);
    }
    printf("hardware_concurrency ok %d\\n",
           (int)(std::thread::hardware_concurrency() == (unsigned)sysconf(_SC_NPROCESSORS_ONLN)));
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
