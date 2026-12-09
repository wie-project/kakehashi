// Oracle scenario (cxxbase): libc++ pieces a C++ program reaches through plain
// library calls: the remaining std::string members, to_string, stoi,
// error_code and the three categories, operator new/delete, set_new_handler,
// shared_ptr/weak_ptr counts and RTTI-driven exception matching.
#include <cerrno>
#include <cstdio>
#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <system_error>
#include <future>
#include <typeinfo>
#include <ios>
#include <cerrno>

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
  setvbuf(stdout, nullptr, _IONBF, 0);
  printf("{\n  \"cxxbase\": [");

  begin("string-at");
  {
    std::string s = "hello";
    printf("at1: %c\\n", s.at(1));
    const std::string &c = s;
    std::string t(s, 1, 3);
    show("sub", t);
    std::string u(s, 2);
    show("sub2", u);
    std::string a = "x";
    a.append(s, 1, 2);
    show("append", a);
    a.append(s, 3, std::string::npos);
    show("append npos", a);
    std::string v = "abc";
    v.insert(v.begin() + 1, 'Z');
    show("insert", v);
    v.insert(v.end(), '!');
    show("insert end", v);
    v.replace(1, 2, "QQQQ");
    show("replace", v);
    v.replace(0, 100, "short");
    show("replace all", v);
    std::string w = std::string("pre") + std::string("fix");
    show("plus", w);
    w = "left" + w;
    show("cstr plus", w);
    std::string big(40, 'q');
    big = "tiny" + big;
    show("cstr plus big", big);
    std::string cp(big);
    show("copy", cp);
    std::string sh = "short";
    std::string cps(sh);
    show("copy short", cps);
    std::string g;
    g.reserve(5);
    for (int i = 0; i < 70; i++) g.push_back('a');
    show("grown", g);
  }
  end();

  begin("to-string");
  {
    printf("int %s %s %s\\n", std::to_string(0).c_str(), std::to_string(-123).c_str(),
           std::to_string(2147483647).c_str());
    printf("uint %s\\n", std::to_string(4294967295u).c_str());
    printf("long %s %s\\n", std::to_string(-9223372036854775807L - 1).c_str(),
           std::to_string(9223372036854775807L).c_str());
    printf("ulong %s\\n", std::to_string(18446744073709551615UL).c_str());
    printf("ll %s ull %s\\n", std::to_string(-5LL).c_str(), std::to_string(77ULL).c_str());
    printf("float %s %s %s %s\\n", std::to_string(1.5f).c_str(), std::to_string(0.1f).c_str(),
           std::to_string(1e10f).c_str(), std::to_string(-0.0f).c_str());
    printf("double %s %s %s %s\\n", std::to_string(3.14159265358979).c_str(),
           std::to_string(1e-7).c_str(), std::to_string(1e20).c_str(),
           std::to_string(123456789.123456789).c_str());
    double zero = 0.0;
    printf("special %s %s %s\\n", std::to_string(1.0 / zero).c_str(),
           std::to_string(-1.0 / zero).c_str(), std::to_string(zero / zero).c_str());
    show("len", std::to_string(1e300));
  }
  end();

  begin("stoi");
  {
    size_t pos = 99;
    int v = std::stoi("42", &pos);
    printf("42: %d %zu\\n", v, pos);
    v = std::stoi("  -17xyz", &pos);
    printf("ws: %d %zu\\n", v, pos);
    v = std::stoi("ff", &pos, 16);
    printf("hex: %d %zu\\n", v, pos);
    v = std::stoi("0x1f", &pos, 0);
    printf("auto: %d %zu\\n", v, pos);
    v = std::stoi("077", &pos, 0);
    printf("oct: %d %zu\\n", v, pos);
    v = std::stoi("12", nullptr);
    printf("nopos: %d\\n", v);
    printf("min %d\\n", std::stoi("-2147483648"));
  }
  end();

  begin("error-code");
  {
    const int codes[] = {0, 1, 2, 13, 17, 22, 35, 60, 78, 95, 106, 107, 108, 109, 255, 256, 1000, 9999, 100000, -1, -5, -1000};
    for (int c : codes) {
      std::error_code g(c, std::generic_category());
      std::error_code s(c, std::system_category());
      printf("%d: g '%s' s '%s'\\n", c, q(g.message()).c_str(), q(s.message()).c_str());
    }
    printf("names %s %s %s\\n", std::generic_category().name(), std::system_category().name(),
           std::future_category().name());
    for (int c = 1; c <= 4; c++)
      printf("future %d '%s'\\n", c, q(std::future_category().message(c)).c_str());
    printf("future 0 '%s' 9 '%s'\\n", q(std::future_category().message(0)).c_str(),
           q(std::future_category().message(9)).c_str());
    std::error_condition ec = std::system_category().default_error_condition(ENOENT);
    printf("sys cond: %d %s\\n", ec.value(), ec.category().name());
    ec = std::system_category().default_error_condition(9999);
    printf("sys cond unknown: %d %s\\n", ec.value(), ec.category().name());
    for (int c : {-1, 0, 1, 106, 107, 108, 255, 1000}) {
      ec = std::system_category().default_error_condition(c);
      printf("sys cond %d: %d %s\\n", c, ec.value(), ec.category().name());
    }
    ec = std::generic_category().default_error_condition(ENOENT);
    printf("gen cond: %d %s\\n", ec.value(), ec.category().name());
    ec = std::future_category().default_error_condition(2);
    printf("fut cond: %d %s\\n", ec.value(), ec.category().name());
    std::error_code a(ENOENT, std::system_category());
    printf("eq: %d %d %d\\n", a == std::errc::no_such_file_or_directory,
           a == std::error_condition(ENOENT, std::generic_category()),
           a == std::error_condition(EACCES, std::generic_category()));
    std::error_code b(ENOENT, std::generic_category());
    printf("eq2: %d %d\\n", a == b, b == std::error_condition(ENOENT, std::system_category()));
    printf("same: %d %d\\n", &std::generic_category() == &std::generic_category(),
           &std::system_category() == &std::generic_category());
    std::system_error se(std::make_error_code(std::errc::permission_denied), "ctx");
    printf("what: %s\\n", se.what());
    std::system_error se2(ENOENT, std::generic_category());
    printf("what2: %s\\n", se2.what());
  }
  end();

  begin("new-delete");
  {
    int *p = new int(5);
    printf("new %d\\n", *p);
    delete p;
    char *a = new char[16];
    delete[] a;
    int *n = new (std::nothrow) int(7);
    printf("nothrow %d\\n", *n);
    delete n;
    char *big = new (std::nothrow) char[huge];
    printf("nothrow big %s\\n", big ? "got" : "null");
    struct alignas(64) Al { char c; };
    Al *al = new Al;
    printf("align64 %d\\n", (int)((size_t)al % 64));
    delete al;
    Al *aa = new Al[3];
    printf("align64 array %d\\n", (int)((size_t)aa % 64));
    delete[] aa;
    Al *an = new (std::nothrow) Al;
    printf("align64 nothrow %d\\n", (int)((size_t)an % 64));
    delete an;
    printf("handler get null: %d\\n", std::get_new_handler() == nullptr);
    std::new_handler old = std::set_new_handler(handler);
    printf("old null: %d, get ok: %d\\n", old == nullptr, std::get_new_handler() == handler);
    char *bh = new (std::nothrow) char[huge];
    printf("nothrow with handler %s\\n", bh ? "got" : "null");
    printf("handler calls %d\\n", handler_calls);
    printf("handler reset %d\\n", std::get_new_handler() == nullptr);
    Probe *arr = new Probe[4];
    printf("alive %d\\n", Probe::alive);
    delete[] arr;
    printf("alive %d\\n", Probe::alive);
    std::bad_alloc ba;
    printf("bad_alloc %s\\n", ba.what());
    std::bad_array_new_length bl;
    printf("bad_array_new_length %s\\n", bl.what());
    printf("nothrow tag %d\\n", &std::nothrow == &std::nothrow);
  }
  end();

  begin("shared");
  {
    std::shared_ptr<Probe> sp = std::make_shared<Probe>();
    std::weak_ptr<Probe> wp = sp;
    printf("count %ld alive %d expired %d\\n", sp.use_count(), Probe::alive, (int)wp.expired());
    {
      std::shared_ptr<Probe> two = wp.lock();
      printf("locked %ld %ld\\n", sp.use_count(), two.use_count());
    }
    printf("after %ld\\n", sp.use_count());
    sp.reset();
    printf("reset alive %d expired %d lock %d\\n", Probe::alive, (int)wp.expired(),
           (int)(wp.lock() != nullptr));
    std::shared_ptr<Probe> d(new Probe, [](Probe *p) { delete p; });
    printf("deleter alive %d\\n", Probe::alive);
    d.reset();
    printf("deleter alive %d\\n", Probe::alive);
    std::weak_ptr<Probe> w2;
    {
      std::shared_ptr<Probe> tmp = std::make_shared<Probe>();
      w2 = tmp;
      std::weak_ptr<Probe> w3 = w2;
      printf("weak copies %ld\\n", w3.use_count());
    }
    printf("w2 expired %d\\n", (int)w2.expired());
    std::shared_ptr<int> ip(new int(3));
    std::shared_ptr<void> vp = ip;
    printf("void %ld\\n", ip.use_count());
    auto dp = std::get_deleter<void (*)(int *)>(ip);
    printf("get_deleter %d\\n", dp == nullptr);
  }
  end();

  begin("rtti");
  {
    Base *b = new Multi;
    printf("cast side %d\\n", dynamic_cast<Side *>(b) != nullptr);
    printf("cast mid %d\\n", dynamic_cast<Mid *>(b) != nullptr);
    Base *plain = new Base;
    printf("cast fail %d\\n", dynamic_cast<Mid *>(plain) != nullptr);
    printf("typeid eq %d %d\\n", typeid(*b) == typeid(Multi), typeid(*b) == typeid(Mid));
    printf("typeid names %s %s\\n", typeid(Multi).name(), typeid(int).name());
    printf("before %d\\n", typeid(Base).before(typeid(Mid)) != typeid(Mid).before(typeid(Base)));
    delete b;
    delete plain;
    printf("terminate %d\\n", std::get_terminate() != nullptr);
  }
  end();

  begin("classes");
  {
    std::exception e;
    printf("exception %s %zu\\n", e.what(), sizeof e);
    std::bad_exception be;
    printf("bad_exception %s\\n", be.what());
    std::bad_cast bc;
    printf("bad_cast %s\\n", bc.what());
    std::bad_typeid bt;
    printf("bad_typeid %s\\n", bt.what());
    std::bad_weak_ptr bw;
    printf("bad_weak_ptr %s\\n", bw.what());
    std::logic_error le("logic");
    std::domain_error de(std::string("domain"));
    std::invalid_argument ia("invalid");
    std::length_error ln("length");
    std::out_of_range oor("range");
    std::runtime_error re(std::string("runtime ") + std::string(40, 'x'));
    std::range_error rg("rng");
    std::overflow_error of("over");
    std::underflow_error uf("under");
    printf("what %s %s %s %s %s %s %s %s %s\\n", le.what(), de.what(), ia.what(), ln.what(), oor.what(),
           re.what(), rg.what(), of.what(), uf.what());
    printf("sizes %zu %zu %zu %zu\\n", sizeof le, sizeof re, sizeof(std::system_error), sizeof(std::error_code));
    std::runtime_error copy(re);
    printf("copy shares %d\\n", copy.what() == re.what());
    std::runtime_error assigned("other");
    assigned = re;
    printf("assign shares %d %s\\n", assigned.what() == re.what(), assigned.what());
    const std::exception &base = oor;
    printf("virtual %s %d\\n", base.what(), typeid(base) == typeid(std::out_of_range));
    printf("hierarchy %d %d %d\\n", dynamic_cast<const std::logic_error *>(&base) != nullptr,
           dynamic_cast<const std::runtime_error *>(&base) != nullptr,
           dynamic_cast<const std::out_of_range *>(&base) != nullptr);
    std::system_error s1(std::make_error_code(std::errc::file_exists));
    std::system_error s2(std::make_error_code(std::errc::file_exists), std::string("with string"));
    std::system_error s3(EEXIST, std::system_category(), "with cstr");
    std::system_error s4(0, std::generic_category(), "ok");
    std::system_error s5(0, std::generic_category());
    printf("system_error '%s' '%s' '%s' '%s' '%s'\\n", s1.what(), s2.what(), s3.what(), s4.what(), s5.what());
    printf("code %d %s\\n", s3.code().value(), s3.code().category().name());
    const std::runtime_error &sre = s3;
    printf("is runtime %d\\n", dynamic_cast<const std::system_error *>(&sre) != nullptr);
    std::ios_base::failure *none = nullptr;
    (void)none;
  }
  end();

  begin("typeinfo");
  {
    printf("names %s %s %s %s %s\\n", typeid(int).name(), typeid(const char *).name(), typeid(char *).name(),
           typeid(double).name(), typeid(std::bad_alloc).name());
    printf("more %s %s %s %s %s\\n", typeid(unsigned long).name(), typeid(void *).name(), typeid(bool).name(),
           typeid(char16_t).name(), typeid(long long).name());
    printf("eq %d %d %d\\n", typeid(int) == typeid(int), typeid(int) == typeid(unsigned), typeid(char *) == typeid(const char *));
    printf("hash %d\\n", typeid(int).hash_code() == typeid(int).hash_code());
    printf("exception names %s %s\\n", typeid(std::exception).name(), typeid(std::system_error).name());
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
