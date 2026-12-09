// Freestanding C++ classes the libc++ / libc++abi dylibs export: the standard
// exception hierarchy, std::type_info, typeinfo objects for the fundamental
// types and the three error categories. Compiled without any C++ library
// (-ffreestanding -nostdinc++ -fno-exceptions); the class layouts follow the
// Itanium C++ ABI and what a macOS program expects of sizeof/offsets.
//
// Behaviour of the messages comes from tests/golden/cxxbase (oracle).

typedef unsigned long size_t;

extern "C" {
void *malloc(size_t);
void free(void *);
size_t strlen(const char *);
void *memcpy(void *, const void *, size_t);
char *strerror(int);
long strtol(const char *, char **, int);
unsigned long strtoul(const char *, char **, int);
long long strtoll(const char *, char **, int);
unsigned long long strtoull(const char *, char **, int);
double strtod(const char *, char **);
float strtof(const char *, char **);
int *__error(void);
int snprintf(char *, size_t, const char *, ...);
void *__cxa_allocate_exception(size_t);
[[noreturn]] void __cxa_throw(void *, const void *, void (*)(void *));
}

inline void *operator new(size_t, void *p) noexcept { return p; }
extern "C" [[noreturn]] void __kh_throw_out_of_range(const char *);
extern "C" [[noreturn]] void __kh_throw_invalid_argument(const char *);
extern "C" [[noreturn]] void __kh_throw_length_error(const char *);

// ── type_info and the typeinfo objects of the fundamental types ─────────────

namespace std {
class type_info {
 public:
  virtual ~type_info();
  const char *__type_name;
};
type_info::~type_info() {}
}  // namespace std

extern "C" {
// Zero-filled vtables owned by rtti.rs; their addresses tell the kinds apart.
extern const void *_ZTVN10__cxxabiv123__fundamental_type_infoE[];
extern const void *_ZTVN10__cxxabiv119__pointer_type_infoE[];
}

namespace {
struct FundTI {
  const void *vptr;
  const char *name;
};
struct PtrTI {
  const void *vptr;
  const char *name;
  unsigned flags;
  const void *pointee;
};
}  // namespace

#define VPTR(table) (reinterpret_cast<const void *>(&(table)[2]))

// _ZTI<c> for a builtin plus the pointer, const pointer to it.
#define BUILTIN(code)                                                                  \
  extern "C" const FundTI _ZTI##code;                                                   \
  extern "C" const FundTI _ZTI##code = {VPTR(_ZTVN10__cxxabiv123__fundamental_type_infoE), #code}; \
  extern "C" const PtrTI _ZTIP##code;                                                   \
  extern "C" const PtrTI _ZTIP##code = {VPTR(_ZTVN10__cxxabiv119__pointer_type_infoE), "P" #code, 0, &_ZTI##code}; \
  extern "C" const PtrTI _ZTIPK##code;                                                  \
  extern "C" const PtrTI _ZTIPK##code = {VPTR(_ZTVN10__cxxabiv119__pointer_type_infoE), "PK" #code, 1, &_ZTI##code};

BUILTIN(v) BUILTIN(w) BUILTIN(b) BUILTIN(c) BUILTIN(a) BUILTIN(h) BUILTIN(s) BUILTIN(t)
BUILTIN(i) BUILTIN(j) BUILTIN(l) BUILTIN(m) BUILTIN(x) BUILTIN(y) BUILTIN(n) BUILTIN(o)
BUILTIN(f) BUILTIN(d) BUILTIN(e) BUILTIN(Ds) BUILTIN(Di) BUILTIN(Du) BUILTIN(Dn)

// ── the string layout (alternate layout, 24 bytes) ──────────────────────────

namespace std {
inline namespace __1 {
template <class> struct char_traits;
template <class> class allocator;
template <class C, class T = char_traits<C>, class A = allocator<C>>
class basic_string {
 public:
  unsigned char rep[24];
};
typedef basic_string<char> string;
}  // namespace __1
}  // namespace std

namespace {
using std::string;

const char *str_data(const string &s, size_t &n) {
  const unsigned char *b = s.rep;
  if (b[23] & 0x80) {
    n = *reinterpret_cast<const size_t *>(b + 8);
    return *reinterpret_cast<const char *const *>(b);
  }
  n = b[23] & 0x7f;
  return reinterpret_cast<const char *>(b);
}

// The usable capacity libc++ asks for when a string of `n` characters is built.
size_t recommend(size_t n) {
  if (n < 23) return 22;
  size_t guess = ((n + 1 + 7) & ~size_t(7)) - 1;
  if (guess == 23) guess += 1;
  return guess;
}

void str_make(string *out, const char *s, size_t n) {
  unsigned char *b = out->rep;
  if (n <= 22) {
    for (int i = 0; i < 24; i++) b[i] = 0;
    memcpy(b, s, n);
    b[23] = static_cast<unsigned char>(n);
    return;
  }
  size_t cap = recommend(n);
  char *p = static_cast<char *>(malloc(cap + 1));
  memcpy(p, s, n);
  p[n] = 0;
  *reinterpret_cast<char **>(b) = p;
  *reinterpret_cast<size_t *>(b + 8) = n;
  *reinterpret_cast<size_t *>(b + 16) = (cap + 1) | (size_t(1) << 63);
}

void str_free(string &s) {
  if (s.rep[23] & 0x80) free(*reinterpret_cast<char **>(s.rep));
}

// A message shared between copies of an exception object.
char *msg_make(const char *s, size_t n) {
  long *p = static_cast<long *>(malloc(sizeof(long) + n + 1));
  *p = 1;
  char *t = reinterpret_cast<char *>(p + 1);
  memcpy(t, s, n);
  t[n] = 0;
  return t;
}
long *msg_hdr(const char *m) { return reinterpret_cast<long *>(const_cast<char *>(m)) - 1; }
void msg_hold(const char *m) { __atomic_add_fetch(msg_hdr(m), 1, __ATOMIC_RELAXED); }
void msg_drop(const char *m) {
  if (__atomic_sub_fetch(msg_hdr(m), 1, __ATOMIC_ACQ_REL) == 0) free(msg_hdr(m));
}
}  // namespace

// ── exceptions ──────────────────────────────────────────────────────────────

namespace std {

class exception {
 public:
  exception() noexcept;
  exception(const exception &) noexcept;
  exception &operator=(const exception &) noexcept;
  virtual ~exception() noexcept;
  virtual const char *what() const noexcept;
};
exception::exception() noexcept {}
exception::exception(const exception &) noexcept {}
exception &exception::operator=(const exception &) noexcept { return *this; }
exception::~exception() noexcept {}
const char *exception::what() const noexcept { return "std::exception"; }

class bad_exception : public exception {
 public:
  bad_exception() noexcept;
  ~bad_exception() noexcept override;
  const char *what() const noexcept override;
};
bad_exception::bad_exception() noexcept {}
bad_exception::~bad_exception() noexcept {}
const char *bad_exception::what() const noexcept { return "std::bad_exception"; }

class bad_alloc : public exception {
 public:
  bad_alloc() noexcept;
  bad_alloc(const bad_alloc &) noexcept;
  bad_alloc &operator=(const bad_alloc &) noexcept;
  ~bad_alloc() noexcept override;
  const char *what() const noexcept override;
};
bad_alloc::bad_alloc() noexcept {}
bad_alloc::bad_alloc(const bad_alloc &) noexcept {}
bad_alloc &bad_alloc::operator=(const bad_alloc &) noexcept { return *this; }
bad_alloc::~bad_alloc() noexcept {}
const char *bad_alloc::what() const noexcept { return "std::bad_alloc"; }

class bad_array_new_length : public bad_alloc {
 public:
  bad_array_new_length() noexcept;
  ~bad_array_new_length() noexcept override;
  const char *what() const noexcept override;
};
bad_array_new_length::bad_array_new_length() noexcept {}
bad_array_new_length::~bad_array_new_length() noexcept {}
const char *bad_array_new_length::what() const noexcept { return "bad_array_new_length"; }

class bad_cast : public exception {
 public:
  bad_cast() noexcept;
  ~bad_cast() noexcept override;
  const char *what() const noexcept override;
};
bad_cast::bad_cast() noexcept {}
bad_cast::~bad_cast() noexcept {}
const char *bad_cast::what() const noexcept { return "std::bad_cast"; }

class bad_typeid : public exception {
 public:
  bad_typeid() noexcept;
  ~bad_typeid() noexcept override;
  const char *what() const noexcept override;
};
bad_typeid::bad_typeid() noexcept {}
bad_typeid::~bad_typeid() noexcept {}
const char *bad_typeid::what() const noexcept { return "std::bad_typeid"; }

class bad_optional_access : public exception {
 public:
  bad_optional_access() noexcept;
  ~bad_optional_access() noexcept override;
  const char *what() const noexcept override;
};
bad_optional_access::bad_optional_access() noexcept {}
bad_optional_access::~bad_optional_access() noexcept {}
const char *bad_optional_access::what() const noexcept { return "bad_optional_access"; }

class bad_variant_access : public exception {
 public:
  bad_variant_access() noexcept;
  ~bad_variant_access() noexcept override;
  const char *what() const noexcept override;
};
bad_variant_access::bad_variant_access() noexcept {}
bad_variant_access::~bad_variant_access() noexcept {}
const char *bad_variant_access::what() const noexcept { return "bad_variant_access"; }

class bad_any_cast : public bad_cast {
 public:
  bad_any_cast() noexcept;
  ~bad_any_cast() noexcept override;
  const char *what() const noexcept override;
};
bad_any_cast::bad_any_cast() noexcept {}
bad_any_cast::~bad_any_cast() noexcept {}
const char *bad_any_cast::what() const noexcept { return "bad any cast"; }

// logic_error and runtime_error keep one pointer to a shared, counted message.
class logic_error : public exception {
  const char *__imp_;

 public:
  explicit logic_error(const string &);
  explicit logic_error(const char *);
  logic_error(const logic_error &) noexcept;
  logic_error &operator=(const logic_error &) noexcept;
  ~logic_error() noexcept override;
  const char *what() const noexcept override;
};
logic_error::logic_error(const string &s) {
  size_t n;
  const char *d = str_data(s, n);
  __imp_ = msg_make(d, n);
}
logic_error::logic_error(const char *s) { __imp_ = msg_make(s, strlen(s)); }
logic_error::logic_error(const logic_error &o) noexcept : exception(o), __imp_(o.__imp_) { msg_hold(__imp_); }
logic_error &logic_error::operator=(const logic_error &o) noexcept {
  if (this != &o) {
    msg_hold(o.__imp_);
    msg_drop(__imp_);
    __imp_ = o.__imp_;
  }
  return *this;
}
logic_error::~logic_error() noexcept { msg_drop(__imp_); }
const char *logic_error::what() const noexcept { return __imp_; }

// The derived logic errors add only constructors and the destructor.
#define LOGIC_CHILD(Name)                                    \
  class Name : public logic_error {                          \
   public:                                                   \
    explicit Name(const string &);                           \
    explicit Name(const char *);                             \
    Name(const Name &) noexcept;                             \
    ~Name() noexcept override;                               \
  };                                                         \
  Name::Name(const string &s) : logic_error(s) {}            \
  Name::Name(const char *s) : logic_error(s) {}              \
  Name::Name(const Name &o) noexcept : logic_error(o) {}     \
  Name::~Name() noexcept {}

LOGIC_CHILD(domain_error)
LOGIC_CHILD(invalid_argument)
LOGIC_CHILD(length_error)
LOGIC_CHILD(out_of_range)

class runtime_error : public exception {
  const char *__imp_;

 public:
  explicit runtime_error(const string &);
  explicit runtime_error(const char *);
  runtime_error(const runtime_error &) noexcept;
  runtime_error &operator=(const runtime_error &) noexcept;
  ~runtime_error() noexcept override;
  const char *what() const noexcept override;
  // Used by system_error: replace the message after the base was built.
  void __set(const char *m) { msg_drop(__imp_); __imp_ = m; }
};
runtime_error::runtime_error(const string &s) {
  size_t n;
  const char *d = str_data(s, n);
  __imp_ = msg_make(d, n);
}
runtime_error::runtime_error(const char *s) { __imp_ = msg_make(s, strlen(s)); }
runtime_error::runtime_error(const runtime_error &o) noexcept : exception(o), __imp_(o.__imp_) { msg_hold(__imp_); }
runtime_error &runtime_error::operator=(const runtime_error &o) noexcept {
  if (this != &o) {
    msg_hold(o.__imp_);
    msg_drop(__imp_);
    __imp_ = o.__imp_;
  }
  return *this;
}
runtime_error::~runtime_error() noexcept { msg_drop(__imp_); }
const char *runtime_error::what() const noexcept { return __imp_; }

#define RUNTIME_CHILD(Name)                                    \
  class Name : public runtime_error {                          \
   public:                                                     \
    explicit Name(const string &);                             \
    explicit Name(const char *);                               \
    Name(const Name &) noexcept;                               \
    ~Name() noexcept override;                                 \
  };                                                           \
  Name::Name(const string &s) : runtime_error(s) {}            \
  Name::Name(const char *s) : runtime_error(s) {}              \
  Name::Name(const Name &o) noexcept : runtime_error(o) {}     \
  Name::~Name() noexcept {}

RUNTIME_CHILD(range_error)
RUNTIME_CHILD(overflow_error)
RUNTIME_CHILD(underflow_error)

}  // namespace std

// ── error categories ────────────────────────────────────────────────────────

namespace std {
inline namespace __1 {

class error_category;
struct error_condition {
  int __v;
  const error_category *__c;
};
struct error_code {
  int __v;
  const error_category *__c;
  string message() const;
};

class error_category {
 public:
  constexpr error_category() noexcept {}
  virtual ~error_category() noexcept;
  virtual const char *name() const noexcept = 0;
  virtual error_condition default_error_condition(int) const noexcept;
  virtual bool equivalent(int, const error_condition &) const noexcept;
  virtual bool equivalent(const error_code &, int) const noexcept;
  virtual string message(int) const = 0;
};

error_category::~error_category() noexcept {}
error_condition error_category::default_error_condition(int ev) const noexcept { return {ev, this}; }
bool error_category::equivalent(int code, const error_condition &cond) const noexcept {
  error_condition mine = default_error_condition(code);
  return mine.__c == cond.__c && mine.__v == cond.__v;
}
bool error_category::equivalent(const error_code &code, int cond) const noexcept {
  return code.__c == this && code.__v == cond;
}
string error_code::message() const { return __c->message(__v); }

}  // namespace __1
}  // namespace std

namespace {
using namespace std;

string errno_message(int ev, const char *unspecified) {
  string r;
  char buf[48];
  if (ev < 0) {
    // "Unknown error " and the number
    const char *p = "Unknown error ";
    size_t n = 0;
    while (p[n]) { buf[n] = p[n]; n++; }
    char digits[16];
    int d = 0;
    long v = -static_cast<long>(ev);
    while (v > 0) { digits[d++] = static_cast<char>('0' + v % 10); v /= 10; }
    buf[n++] = '-';
    while (d > 0) buf[n++] = digits[--d];
    str_make(&r, buf, n);
    return r;
  }
  if (ev > 107) {
    str_make(&r, unspecified, strlen(unspecified));
    return r;
  }
  const char *m = strerror(ev);
  str_make(&r, m, strlen(m));
  return r;
}

class generic_cat final : public error_category {
 public:
  constexpr generic_cat() noexcept {}
  const char *name() const noexcept override { return "generic"; }
  string message(int ev) const override { return errno_message(ev, "unspecified generic_category error"); }
};

class system_cat final : public error_category {
 public:
  constexpr system_cat() noexcept {}
  const char *name() const noexcept override { return "system"; }
  error_condition default_error_condition(int ev) const noexcept override;
  string message(int ev) const override { return errno_message(ev, "unspecified system_category error"); }
};

class future_cat final : public error_category {
 public:
  constexpr future_cat() noexcept {}
  const char *name() const noexcept override { return "future"; }
  string message(int ev) const override {
    const char *m;
    switch (ev) {
      case 1: m = "The future has already been retrieved from the promise or packaged_task."; break;
      case 2: m = "The state of the promise has already been set."; break;
      case 3: m = "Operation not permitted on an object without an associated state."; break;
      case 0:
      case 4: m = "The associated promise has been destructed prior to the associated state becoming ready."; break;
      default: m = "unspecified future_errc value\n"; break;
    }
    string r;
    str_make(&r, m, strlen(m));
    return r;
  }
};

constinit const generic_cat g_generic __attribute__((no_destroy)) {};
constinit const system_cat g_system __attribute__((no_destroy)) {};
constinit const future_cat g_future __attribute__((no_destroy)) {};

error_condition system_cat::default_error_condition(int ev) const noexcept {
  if (ev <= 107) return {ev, &g_generic};
  return {ev, this};
}
}  // namespace

namespace std {
inline namespace __1 {
const error_category &generic_category() noexcept { return g_generic; }
const error_category &system_category() noexcept { return g_system; }
const error_category &future_category() noexcept { return g_future; }
}  // namespace __1
}  // namespace std

// ── system_error and bad_weak_ptr ───────────────────────────────────────────

namespace std {
inline namespace __1 {

class system_error : public runtime_error {
  error_code __ec_;

 public:
  system_error(error_code, const string &);
  system_error(error_code, const char *);
  system_error(error_code);
  system_error(int, const error_category &, const string &);
  system_error(int, const error_category &, const char *);
  system_error(int, const error_category &);
  ~system_error() noexcept override;
};

namespace {
// "<what>: <message>", or just the message when what is empty.
const char *compose(const char *what, size_t wn, const error_code &ec) {
  if (ec.__v == 0) return msg_make(what, wn);
  string m = ec.message();
  size_t mn;
  const char *md = str_data(m, mn);
  size_t total = (wn ? wn + 2 : 0) + mn;
  char *out = static_cast<char *>(malloc(total + 1));
  size_t at = 0;
  if (wn) {
    memcpy(out, what, wn);
    out[wn] = ':';
    out[wn + 1] = ' ';
    at = wn + 2;
  }
  memcpy(out + at, md, mn);
  out[total] = 0;
  str_free(m);
  char *shared = msg_make(out, total);
  free(out);
  return shared;
}
}  // namespace

system_error::system_error(error_code ec, const string &w) : runtime_error(""), __ec_(ec) {
  size_t n;
  const char *d = str_data(w, n);
  __set(compose(d, n, ec));
}
system_error::system_error(error_code ec, const char *w) : runtime_error(""), __ec_(ec) {
  __set(compose(w, strlen(w), ec));
}
system_error::system_error(error_code ec) : runtime_error(""), __ec_(ec) { __set(compose("", 0, ec)); }
system_error::system_error(int ev, const error_category &c, const string &w)
    : system_error(error_code{ev, &c}, w) {}
system_error::system_error(int ev, const error_category &c, const char *w)
    : system_error(error_code{ev, &c}, w) {}
system_error::system_error(int ev, const error_category &c) : system_error(error_code{ev, &c}) {}
system_error::~system_error() noexcept {}

class bad_function_call : public exception {
 public:
  bad_function_call() noexcept;
  ~bad_function_call() noexcept override;
  const char *what() const noexcept override;
};
bad_function_call::bad_function_call() noexcept {}
bad_function_call::~bad_function_call() noexcept {}
const char *bad_function_call::what() const noexcept { return "std::bad_function_call"; }

class bad_weak_ptr : public exception {
 public:
  bad_weak_ptr() noexcept;
  ~bad_weak_ptr() noexcept override;
  const char *what() const noexcept override;
};
bad_weak_ptr::bad_weak_ptr() noexcept {}
bad_weak_ptr::~bad_weak_ptr() noexcept {}
const char *bad_weak_ptr::what() const noexcept { return "bad_weak_ptr"; }

}  // namespace __1
}  // namespace std

// ── std::to_string for floating point: "%f" ─────────────────────────────────

namespace {
string fmt_float(double v) {
  char small[64];
  int n = snprintf(small, sizeof small, "%f", v);
  string r;
  if (n < static_cast<int>(sizeof small)) {
    str_make(&r, small, static_cast<size_t>(n));
    return r;
  }
  char *big = static_cast<char *>(malloc(static_cast<size_t>(n) + 1));
  snprintf(big, static_cast<size_t>(n) + 1, "%f", v);
  str_make(&r, big, static_cast<size_t>(n));
  free(big);
  return r;
}
}  // namespace

namespace std {
inline namespace __1 {
string to_string(double v) { return fmt_float(v); }
string to_string(float v) { return fmt_float(static_cast<double>(v)); }
}  // namespace __1
}  // namespace std

// ── __throw_system_error ────────────────────────────────────────────────────

namespace {
void destroy_system_error(void *p) { static_cast<std::system_error *>(p)->~system_error(); }
}  // namespace

namespace std {
inline namespace __1 {
[[noreturn]] void __throw_system_error(int ev, const char *what_arg) {
  void *p = __cxa_allocate_exception(sizeof(system_error));
  new (p) system_error(error_code{ev, &g_system}, what_arg);
  __cxa_throw(p, &typeid(system_error), destroy_system_error);
}
}  // namespace __1
}  // namespace std

// ── throwing helpers for the Rust side and for libc++ members ───────────────

namespace {
template <class T>
void destroy_exc(void *p) {
  static_cast<T *>(p)->~T();
}
template <class T, class... A>
[[noreturn]] void raise(A... a) {
  void *p = __cxa_allocate_exception(sizeof(T));
  new (p) T(a...);
  __cxa_throw(p, &typeid(T), destroy_exc<T>);
}
}  // namespace

extern "C" {
[[noreturn]] void __kh_throw_bad_alloc() { raise<std::bad_alloc>(); }
[[noreturn]] void __kh_throw_bad_array_new_length() { raise<std::bad_array_new_length>(); }
[[noreturn]] void __kh_throw_out_of_range(const char *m) { raise<std::out_of_range, const char *>(m); }
[[noreturn]] void __kh_throw_invalid_argument(const char *m) { raise<std::invalid_argument, const char *>(m); }
[[noreturn]] void __kh_throw_length_error(const char *m) { raise<std::length_error, const char *>(m); }
[[noreturn]] void __cxa_bad_cast() { raise<std::bad_cast>(); }
[[noreturn]] void __cxa_bad_typeid() { raise<std::bad_typeid>(); }
}

namespace std {
inline namespace __1 {
template <bool>
struct __basic_string_common {
  [[noreturn]] void __throw_length_error() const;
  [[noreturn]] void __throw_out_of_range() const;
};
template <>
void __basic_string_common<true>::__throw_length_error() const { __kh_throw_length_error("basic_string"); }
template <>
void __basic_string_common<true>::__throw_out_of_range() const { __kh_throw_out_of_range("basic_string"); }

template <bool>
struct __vector_base_common {
  [[noreturn]] void __throw_length_error() const;
  [[noreturn]] void __throw_out_of_range() const;
};
template <>
void __vector_base_common<true>::__throw_length_error() const { __kh_throw_length_error("vector"); }
template <>
void __vector_base_common<true>::__throw_out_of_range() const { __kh_throw_out_of_range("vector"); }
}  // namespace __1
}  // namespace std

// ── std::stoi and friends ───────────────────────────────────────────────────

namespace std {
inline namespace __1 {

namespace {
template <class R, class F>
R convert(const char *name, const string &str, size_t *idx, F parse) {
  size_t n;
  const char *p = str_data(str, n);
  char *end;
  int saved = *__error();
  *__error() = 0;
  R r = parse(p, &end);
  int err = *__error();
  *__error() = saved;
  if (end == p) {
    char msg[32];
    size_t i = 0;
    for (const char *q = name; *q; q++) msg[i++] = *q;
    for (const char *q = ": no conversion"; *q; q++) msg[i++] = *q;
    msg[i] = 0;
    __kh_throw_invalid_argument(msg);
  }
  if (err == 34 /* ERANGE */) {
    char msg[32];
    size_t i = 0;
    for (const char *q = name; *q; q++) msg[i++] = *q;
    for (const char *q = ": out of range"; *q; q++) msg[i++] = *q;
    msg[i] = 0;
    __kh_throw_out_of_range(msg);
  }
  if (idx) *idx = static_cast<size_t>(end - p);
  return r;
}
}  // namespace

int stoi(const string &s, size_t *idx, int base) {
  long r = convert<long>("stoi", s, idx, [&](const char *p, char **e) { return strtol(p, e, base); });
  if (r < -2147483647L - 1 || r > 2147483647L) __kh_throw_out_of_range("stoi: out of range");
  return static_cast<int>(r);
}
long stol(const string &s, size_t *idx, int base) {
  return convert<long>("stol", s, idx, [&](const char *p, char **e) { return strtol(p, e, base); });
}
unsigned long stoul(const string &s, size_t *idx, int base) {
  return convert<unsigned long>("stoul", s, idx, [&](const char *p, char **e) { return strtoul(p, e, base); });
}
long long stoll(const string &s, size_t *idx, int base) {
  return convert<long long>("stoll", s, idx, [&](const char *p, char **e) { return strtoll(p, e, base); });
}
unsigned long long stoull(const string &s, size_t *idx, int base) {
  return convert<unsigned long long>("stoull", s, idx, [&](const char *p, char **e) { return strtoull(p, e, base); });
}
float stof(const string &s, size_t *idx) {
  return convert<float>("stof", s, idx, [&](const char *p, char **e) { return strtof(p, e); });
}
double stod(const string &s, size_t *idx) {
  return convert<double>("stod", s, idx, [&](const char *p, char **e) { return strtod(p, e); });
}
long double stold(const string &s, size_t *idx) {
  return convert<long double>("stold", s, idx, [&](const char *p, char **e) { return strtod(p, e); });
}
}  // namespace __1
}  // namespace std
