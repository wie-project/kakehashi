// Freestanding std::filesystem for arm64 macOS guests: the parts libc++ keeps
// in its dylib (path parsing, file operations, directory iterators,
// filesystem_error). The header-visible object layouts are the ones a program
// compiled against the SDK expects; behaviour, error codes and message texts
// are recorded in tests/golden/cxxfs (oracle).
//
// Everything is built on the C library of the dylib: stat, mkdir, opendir...

typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned long uintmax_t;
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned u32;
typedef long i64;
typedef unsigned long u64;
typedef __int128 i128;
typedef long intmax_t;

extern "C" {
void *malloc(size_t);
void *realloc(void *, size_t);
void free(void *);
size_t strlen(const char *);
int strcmp(const char *, const char *);
void *memcpy(void *, const void *, size_t);
void *memmove(void *, const void *, size_t);
int memcmp(const void *, const void *, size_t);
char *strerror(int);
char *getenv(const char *);
int *__error(void);
char *getcwd(char *, size_t);
int chdir(const char *);
char *realpath(const char *, char *);
int mkdir(const char *, unsigned short);
int rmdir(const char *);
int unlink(const char *);
int remove(const char *);
int rename(const char *, const char *);
int link(const char *, const char *);
int symlink(const char *, const char *);
ssize_t readlink(const char *, char *, size_t);
int truncate(const char *, i64);
int chmod(const char *, unsigned short);
int fchmodat(int, const char *, unsigned short, int);
int utimensat(int, const char *, const void *, int);
int open(const char *, int, ...);
int close(int);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
int fchmod(int, unsigned short);
void *opendir(const char *);
void *readdir(void *);
int closedir(void *);
int stat(const char *, void *);
int lstat(const char *, void *);
int fstat(int, void *);
int statfs(const char *, void *);
void *__cxa_allocate_exception(size_t);
[[noreturn]] void __cxa_throw(void *, const void *, void (*)(void *));
}

inline void *operator new(size_t, void *p) noexcept { return p; }

namespace std {
class type_info {
 public:
  virtual ~type_info();
  const char *__type_name;
};
}  // namespace std

// ── library types as the SDK headers lay them out ───────────────────────────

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

class exception {
 public:
  exception() noexcept;
  exception(const exception &) noexcept;
  virtual ~exception() noexcept;
  virtual const char *what() const noexcept;
};
class runtime_error : public exception {
  const char *__imp_;

 public:
  explicit runtime_error(const string &);
  explicit runtime_error(const char *);
  runtime_error(const runtime_error &) noexcept;
  ~runtime_error() noexcept override;
  const char *what() const noexcept override;
};
}  // namespace std

namespace std {
inline namespace __1 {


template <class C, class T = char_traits<C>>
class basic_string_view {
 public:
  const C *__data;
  size_t __size;
};

template <intmax_t N, intmax_t D>
struct ratio {};

namespace chrono {
template <class Rep, class Period>
class duration {
 public:
  Rep __rep_;
};
template <class Clock, class Dur>
class time_point {
 public:
  Dur __d_;
};
}  // namespace chrono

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
  virtual ~error_category() noexcept;
  virtual const char *name() const noexcept = 0;
  virtual error_condition default_error_condition(int) const noexcept;
  virtual bool equivalent(int, const error_condition &) const noexcept;
  virtual bool equivalent(const error_code &, int) const noexcept;
  virtual string message(int) const = 0;
};
const error_category &generic_category() noexcept;

class system_error : public runtime_error {
  error_code __ec_;

 public:
  system_error(error_code, const string &);
  system_error(error_code, const char *);
  ~system_error() noexcept override;
  const error_code &code() const noexcept { return __ec_; }
};

// ── shared_ptr control blocks (ABI of libc++'s __shared_weak_count) ─────────

class __shared_count {
 protected:
  long __shared_owners_;
  virtual ~__shared_count();

 public:
  explicit __shared_count(long refs = 0) noexcept : __shared_owners_(refs) {}
  virtual void __on_zero_shared() noexcept = 0;
};
class __shared_weak_count : private __shared_count {
  long __shared_weak_owners_;

 public:
  bool __release_shared() noexcept;
  explicit __shared_weak_count(long refs = 0) noexcept : __shared_count(refs), __shared_weak_owners_(refs) {}

 protected:
  ~__shared_weak_count() override;

 public:
  virtual void __on_zero_shared_weak() noexcept = 0;
};

// A control block that owns one T made in place.
template <class T>
class __attribute__((visibility("hidden"))) __kh_block final : public __shared_weak_count {
  alignas(16) unsigned char buf[sizeof(T)];

 public:
  __kh_block() : __shared_weak_count(0) {}
  T *get() { return reinterpret_cast<T *>(buf); }
  void __on_zero_shared() noexcept override { get()->~T(); }
  void __on_zero_shared_weak() noexcept override {
    this->~__kh_block();
    free(this);
  }
  ~__kh_block() override {}
};

struct __kh_shared {
  void *ptr;
  __shared_weak_count *ctl;
};

template <class T>
T *make_block(__kh_shared *out) {
  void *mem = malloc(sizeof(__kh_block<T>));
  __kh_block<T> *b = new (mem) __kh_block<T>();
  out->ptr = b->get();
  out->ctl = b;
  return b->get();
}

namespace __fs {
namespace filesystem {

enum class file_type : signed char { none = 0, not_found = -1, regular = 1, directory = 2, symlink = 3, block = 4, character = 5, fifo = 6, socket = 7, unknown = 8 };
enum class perms : unsigned {
  none = 0,
  owner_all = 0700,
  group_all = 070,
  others_all = 07,
  all = 0777,
  set_uid = 04000,
  set_gid = 02000,
  sticky_bit = 01000,
  mask = 07777,
  unknown = 0xFFFF,
};
enum class perm_options : unsigned char { replace = 1, add = 2, remove = 4, nofollow = 8 };
enum class copy_options : unsigned short {
  none = 0,
  skip_existing = 1,
  overwrite_existing = 2,
  update_existing = 4,
  recursive = 8,
  copy_symlinks = 0x10,
  skip_symlinks = 0x20,
  directories_only = 0x40,
  create_symlinks = 0x80,
  create_hard_links = 0x100,
  __in_recursive_copy = 0x200,
};
enum class directory_options : unsigned char { none = 0, follow_directory_symlink = 1, skip_permission_denied = 2 };

struct _FilesystemClock;
typedef chrono::time_point<_FilesystemClock, chrono::duration<i128, ratio<1, 1000000000>>> file_time_type;

class file_status {
 public:
  file_type __ft_;
  perms __prms_;
  file_status(file_type t, perms p) : __ft_(t), __prms_(p) {}
  ~file_status() {}
};

struct space_info {
  uintmax_t capacity;
  uintmax_t free;
  uintmax_t available;
};

class path {
 public:
  string __pn_;
  typedef basic_string_view<char> __string_view;

  class iterator;

  int __compare(__string_view) const;
  __string_view __root_name() const;
  __string_view __root_directory() const;
  __string_view __root_path_raw() const;
  __string_view __relative_path() const;
  __string_view __parent_path() const;
  __string_view __filename() const;
  __string_view __stem() const;
  __string_view __extension() const;
  path lexically_normal() const;
  path lexically_relative(const path &) const;
  iterator begin() const;
  iterator end() const;
  path &replace_extension(const path &);
};
class path::iterator {
 public:
  path __stashed_elem_;
  const path *__path_ptr_;
  path::__string_view __entry_;
  u8 __state_;
  iterator &__increment();
  iterator &__decrement();
};
size_t hash_value(const path &) noexcept;

}  // namespace filesystem
}  // namespace __fs
}  // namespace __1
}  // namespace std

using namespace std::__fs::filesystem;
using std::__kh_shared;
using std::error_code;
using std::string;

// ── strings in the std::string layout ───────────────────────────────────────

namespace {

const size_t kLongBit = size_t(1) << 63;

const char *sdata(const unsigned char *b, size_t &n) {
  if (b[23] & 0x80) {
    n = *reinterpret_cast<const size_t *>(b + 8);
    return *reinterpret_cast<const char *const *>(b);
  }
  n = b[23] & 0x7f;
  return reinterpret_cast<const char *>(b);
}

size_t recommend(size_t n) {
  if (n < 23) return 22;
  size_t guess = ((n + 1 + 7) & ~size_t(7)) - 1;
  if (guess == 23) guess += 1;
  return guess;
}

// Build a string in fresh storage.
void sinit(unsigned char *b, const char *s, size_t n) {
  if (n <= 22) {
    for (int i = 0; i < 24; i++) b[i] = 0;
    memcpy(b, s, n);
    b[23] = static_cast<u8>(n);
    return;
  }
  size_t cap = recommend(n);
  char *p = static_cast<char *>(malloc(cap + 1));
  memcpy(p, s, n);
  p[n] = 0;
  *reinterpret_cast<char **>(b) = p;
  *reinterpret_cast<size_t *>(b + 8) = n;
  *reinterpret_cast<size_t *>(b + 16) = (cap + 1) | kLongBit;
}

void sfree(unsigned char *b) {
  if (b[23] & 0x80) free(*reinterpret_cast<char **>(b));
}

// Replace the contents; the source may point into the old contents.
void sset(unsigned char *b, const char *s, size_t n) {
  unsigned char fresh[24];
  sinit(fresh, s, n);
  sfree(b);
  memcpy(b, fresh, 24);
}

struct Buf {
  char *p = nullptr;
  size_t n = 0, cap = 0;
  ~Buf() { free(p); }
  void add(const char *s, size_t k) {
    if (n + k + 1 > cap) {
      cap = (n + k + 1) * 2;
      p = static_cast<char *>(realloc(p, cap));
    }
    memcpy(p + n, s, k);
    n += k;
    p[n] = 0;
  }
  void add(char c) { add(&c, 1); }
  void add(const char *s) { add(s, strlen(s)); }
  const char *c_str() {
    if (!p) add("", 0);
    return p;
  }
};

struct View {
  const char *p;
  size_t n;
};

View view_of(const path &p) {
  size_t n;
  const char *d = sdata(p.__pn_.rep, n);
  return {d, n};
}
const char *cstr(const path &p) { return view_of(p).p; }

path make_path(const char *s, size_t n) {
  path r;
  sinit(r.__pn_.rep, s, n);
  return r;
}
path make_path(Buf &b) { return make_path(b.c_str(), b.n); }
path make_path(const char *s) { return make_path(s, strlen(s)); }
void path_free(path &p) { sfree(p.__pn_.rep); }

// ── path text analysis (POSIX: no root name, one root directory) ────────────

struct Text {
  const char *s;
  size_t n;
  bool rooted() const { return n > 0 && s[0] == '/'; }
  // Where the relative part starts (after the root directory and its slashes).
  size_t rel() const {
    size_t i = 0;
    if (rooted())
      while (i < n && s[i] == '/') i++;
    return i;
  }
  // The start of the last filename (or n for a trailing separator / no filename).
  size_t last_start() const {
    size_t r = rel();
    if (r >= n || s[n - 1] == '/') return n;
    size_t i = n;
    while (i > r && s[i - 1] != '/') i--;
    return i;
  }
};

typedef path::__string_view SV;
SV sv(const char *p, size_t n) { return SV{p, n}; }

struct Elem {
  const char *p;
  size_t n;
};

// All elements of a path: the root directory, the filenames and, for a
// trailing separator, one empty element.
struct Elems {
  Elem *e;
  size_t count;
  Elems(Text t) {
    e = static_cast<Elem *>(malloc((t.n + 2) * sizeof(Elem)));
    count = 0;
    size_t i = 0;
    if (t.rooted()) {
      e[count++] = {t.s, 1};
      i = t.rel();
    }
    while (i < t.n) {
      size_t j = i;
      while (j < t.n && t.s[j] != '/') j++;
      e[count++] = {t.s + i, j - i};
      if (j >= t.n) break;
      size_t k = j;
      while (k < t.n && t.s[k] == '/') k++;
      if (k >= t.n) {
        e[count++] = {t.s + j, 0};
        break;
      }
      i = k;
    }
  }
  ~Elems() { free(e); }
};

bool eq(Elem a, const char *lit) {
  size_t n = strlen(lit);
  return a.n == n && memcmp(a.p, lit, n) == 0;
}

int cmp_bytes(const char *a, size_t an, const char *b, size_t bn) {
  size_t m = an < bn ? an : bn;
  int r = m ? memcmp(a, b, m) : 0;
  if (r) return r < 0 ? -1 : 1;
  return an < bn ? -1 : an > bn ? 1 : 0;
}

}  // namespace

namespace std {
inline namespace __1 {
namespace __fs {
namespace filesystem {

path::__string_view path::__root_name() const {
  View v = view_of(*this);
  return sv(v.p, 0);
}
path::__string_view path::__root_directory() const {
  Text t{view_of(*this).p, view_of(*this).n};
  return sv(t.s, t.rooted() ? 1 : 0);
}
path::__string_view path::__root_path_raw() const { return __root_directory(); }
path::__string_view path::__relative_path() const {
  Text t{view_of(*this).p, view_of(*this).n};
  size_t r = t.rel();
  return sv(t.s + r, t.n - r);
}
path::__string_view path::__parent_path() const {
  Text t{view_of(*this).p, view_of(*this).n};
  if (t.n == 0) return sv(t.s, 0);
  size_t r = t.rel();
  if (r >= t.n) return sv(t.s, t.n);
  size_t end = t.last_start();
  if (end >= t.n) end = t.n;
  while (end > r && t.s[end - 1] == '/') end--;
  return sv(t.s, end);
}
path::__string_view path::__filename() const {
  Text t{view_of(*this).p, view_of(*this).n};
  size_t st = t.last_start();
  return sv(t.s + st, t.n - st);
}
static void split_name(SV f, size_t &stem_n) {
  stem_n = f.__size;
  if ((f.__size == 1 && f.__data[0] == '.') || (f.__size == 2 && f.__data[0] == '.' && f.__data[1] == '.')) return;
  size_t i = f.__size;
  while (i > 0 && f.__data[i - 1] != '.') i--;
  if (i > 1) stem_n = i - 1;
}
path::__string_view path::__stem() const {
  SV f = __filename();
  size_t sn;
  split_name(f, sn);
  return sv(f.__data, sn);
}
path::__string_view path::__extension() const {
  SV f = __filename();
  size_t sn;
  split_name(f, sn);
  return sv(f.__data + sn, f.__size - sn);
}

int path::__compare(__string_view other) const {
  View a = view_of(*this);
  Text ta{a.p, a.n}, tb{other.__data, other.__size};
  if (ta.rooted() != tb.rooted()) return ta.rooted() ? 1 : -1;
  Elems ea(ta), eb(tb);
  size_t i = 0;
  for (; i < ea.count && i < eb.count; i++) {
    int c = cmp_bytes(ea.e[i].p, ea.e[i].n, eb.e[i].p, eb.e[i].n);
    if (c) return c;
  }
  if (ea.count == eb.count) return 0;
  return ea.count < eb.count ? -1 : 1;
}

size_t hash_value(const path &p) noexcept {
  View v = view_of(p);
  Elems es(Text{v.p, v.n});
  u64 h = 1469598103934665603ULL;
  for (size_t i = 0; i < es.count; i++) {
    for (size_t k = 0; k < es.e[i].n; k++) h = (h ^ static_cast<u8>(es.e[i].p[k])) * 1099511628211ULL;
    h = (h ^ 0xff) * 1099511628211ULL;
  }
  return h;
}

path &path::replace_extension(const path &repl) {
  SV ext = __extension();
  View me = view_of(*this);
  Buf b;
  b.add(me.p, me.n - ext.__size);
  View r = view_of(repl);
  if (r.n && r.p[0] != '.') b.add('.');
  b.add(r.p, r.n);
  sset(__pn_.rep, b.c_str(), b.n);
  return *this;
}

// ── iteration over components ───────────────────────────────────────────────

enum { kSingular = 0, kBeforeBegin = 1, kRootName = 2, kRootDir = 3, kFilenames = 4, kTrailingSep = 5, kAtEnd = 6 };

namespace {
void set_current(path::iterator &it, const char *p, size_t n, u8 state) {
  it.__entry_ = sv(p, n);
  it.__state_ = state;
  sset(it.__stashed_elem_.__pn_.rep, p, n);
}
void set_end(path::iterator &it, const path *owner) {
  View v = view_of(*owner);
  it.__path_ptr_ = owner;
  it.__entry_ = sv(v.p + v.n, 0);
  it.__state_ = kAtEnd;
  sset(it.__stashed_elem_.__pn_.rep, "", 0);
}
}  // namespace

path::iterator path::begin() const {
  iterator it;
  sinit(it.__stashed_elem_.__pn_.rep, "", 0);
  it.__path_ptr_ = this;
  View v = view_of(*this);
  if (v.n == 0) {
    set_end(it, this);
    return it;
  }
  if (v.p[0] == '/') {
    set_current(it, v.p, 1, kRootDir);
    return it;
  }
  size_t j = 0;
  while (j < v.n && v.p[j] != '/') j++;
  set_current(it, v.p, j, kFilenames);
  return it;
}

path::iterator path::end() const {
  iterator it;
  sinit(it.__stashed_elem_.__pn_.rep, "", 0);
  set_end(it, this);
  return it;
}

path::iterator &path::iterator::__increment() {
  View v = view_of(*__path_ptr_);
  Text t{v.p, v.n};
  size_t pos = static_cast<size_t>(__entry_.__data - v.p);
  switch (__state_) {
    case kRootDir: {
      size_t r = t.rel();
      if (r >= t.n) {
        set_end(*this, __path_ptr_);
        break;
      }
      size_t j = r;
      while (j < t.n && t.s[j] != '/') j++;
      set_current(*this, t.s + r, j - r, kFilenames);
      break;
    }
    case kFilenames: {
      size_t after = pos + __entry_.__size;
      if (after >= t.n) {
        set_end(*this, __path_ptr_);
        break;
      }
      size_t k = after;
      while (k < t.n && t.s[k] == '/') k++;
      if (k >= t.n) {
        set_current(*this, t.s + after, 0, kTrailingSep);
        break;
      }
      size_t j = k;
      while (j < t.n && t.s[j] != '/') j++;
      set_current(*this, t.s + k, j - k, kFilenames);
      break;
    }
    default:
      set_end(*this, __path_ptr_);
      break;
  }
  return *this;
}

path::iterator &path::iterator::__decrement() {
  View v = view_of(*__path_ptr_);
  Text t{v.p, v.n};
  size_t r = t.rel();
  size_t pos = static_cast<size_t>(__entry_.__data - v.p);
  size_t file_end;  // end of the filename to step back onto
  switch (__state_) {
    case kAtEnd:
      if (t.n == 0) return *this;
      if (r >= t.n) {
        set_current(*this, t.s, 1, kRootDir);
        return *this;
      }
      if (t.s[t.n - 1] == '/') {
        size_t k = t.n;
        while (k > r && t.s[k - 1] == '/') k--;
        set_current(*this, t.s + k, 0, kTrailingSep);
        return *this;
      }
      file_end = t.n;
      break;
    case kTrailingSep:
      file_end = pos;
      break;
    case kFilenames: {
      if (pos <= r) {
        if (t.rooted()) set_current(*this, t.s, 1, kRootDir);
        return *this;
      }
      size_t k = pos;
      while (k > r && t.s[k - 1] == '/') k--;
      file_end = k;
      break;
    }
    default:
      return *this;
  }
  size_t st = file_end;
  while (st > r && t.s[st - 1] != '/') st--;
  set_current(*this, t.s + st, file_end - st, kFilenames);
  return *this;
}

// ── lexical operations ──────────────────────────────────────────────────────

path path::lexically_normal() const {
  View v = view_of(*this);
  if (v.n == 0) return make_path("", 0);
  Text t{v.p, v.n};
  Elems es(t);
  Elem *out = static_cast<Elem *>(malloc((es.count + 1) * sizeof(Elem)));
  size_t on = 0;
  bool rooted = t.rooted();
  bool trailing = false;
  for (size_t i = rooted ? 1 : 0; i < es.count; i++) {
    Elem e = es.e[i];
    bool last = i + 1 == es.count;
    if (e.n == 0) {
      trailing = true;
      continue;
    }
    if (eq(e, ".")) {
      if (last) trailing = true;
      continue;
    }
    if (eq(e, "..")) {
      if (on > 0 && !eq(out[on - 1], "..")) {
        on--;
        if (last) trailing = true;
      } else if (!rooted) {
        out[on++] = e;
      }
      continue;
    }
    out[on++] = e;
  }
  Buf b;
  if (rooted) b.add('/');
  for (size_t i = 0; i < on; i++) {
    if (i) b.add('/');
    b.add(out[i].p, out[i].n);
  }
  if (trailing && on > 0 && !eq(out[on - 1], "..")) b.add('/');
  if (b.n == 0) b.add('.');
  free(out);
  return make_path(b);
}

path path::lexically_relative(const path &base) const {
  View a = view_of(*this), b = view_of(base);
  Text ta{a.p, a.n}, tb{b.p, b.n};
  if (ta.rooted() != tb.rooted()) return make_path("", 0);
  Elems ea(ta), eb(tb);
  size_t i = 0;
  while (i < ea.count && i < eb.count && ea.e[i].n == eb.e[i].n && memcmp(ea.e[i].p, eb.e[i].p, ea.e[i].n) == 0) i++;
  if (i == ea.count && i == eb.count) return make_path(".");
  long n = 0;
  for (size_t k = i; k < eb.count; k++) {
    if (eb.e[k].n == 0 || eq(eb.e[k], ".")) continue;
    if (eq(eb.e[k], ".."))
      n--;
    else
      n++;
  }
  if (n < 0) return make_path("", 0);
  if (n == 0 && (i == ea.count || ea.e[i].n == 0)) return make_path(".");
  Buf out;
  for (long k = 0; k < n; k++) {
    if (out.n) out.add('/');
    out.add("..");
  }
  for (size_t k = i; k < ea.count; k++) {
    if (out.n && out.p[out.n - 1] != '/') out.add('/');
    out.add(ea.e[k].p, ea.e[k].n);
  }
  return make_path(out);
}

}  // namespace filesystem
}  // namespace __fs
}  // namespace __1
}  // namespace std

// ── filesystem_error ────────────────────────────────────────────────────────

namespace std {
inline namespace __1 {
namespace __fs {
namespace filesystem {

class filesystem_error : public system_error {
 public:
  struct _Storage {
    path __p1_;
    path __p2_;
    string __what_;
  };
  ~filesystem_error() override;
  const char *what() const noexcept override { return static_cast<_Storage *>(__storage_.ptr)->__what_.rep[23] & 0x80 ? *reinterpret_cast<const char *const *>(static_cast<_Storage *>(__storage_.ptr)->__what_.rep) : reinterpret_cast<const char *>(static_cast<_Storage *>(__storage_.ptr)->__what_.rep); }
  void __create_what(int num_paths);
  filesystem_error(const char *what, const path *p1, const path *p2, error_code ec);

  __kh_shared __storage_;
};

filesystem_error::filesystem_error(const char *what, const path *p1, const path *p2, error_code ec)
    : system_error(ec, what) {
  _Storage *s = make_block<_Storage>(&__storage_);
  sinit(s->__p1_.__pn_.rep, "", 0);
  sinit(s->__p2_.__pn_.rep, "", 0);
  sinit(s->__what_.rep, "", 0);
  int num = 0;
  if (p1) {
    View v = view_of(*p1);
    sset(s->__p1_.__pn_.rep, v.p, v.n);
    num = 1;
  }
  if (p2) {
    View v = view_of(*p2);
    sset(s->__p2_.__pn_.rep, v.p, v.n);
    num = 2;
  }
  __create_what(num);
}

filesystem_error::~filesystem_error() {
  if (__storage_.ctl) __storage_.ctl->__release_shared();
}

static void add_quoted(Buf &b, const path &p) {
  View v = view_of(p);
  b.add('"');
  for (size_t i = 0; i < v.n; i++) {
    if (v.p[i] == '"' || v.p[i] == '\\') b.add('\\');
    b.add(v.p[i]);
  }
  b.add('"');
}

void filesystem_error::__create_what(int num) {
  _Storage *s = static_cast<_Storage *>(__storage_.ptr);
  Buf b;
  b.add("filesystem error: ");
  b.add(runtime_error::what());
  if (num >= 1) {
    b.add(" [");
    add_quoted(b, s->__p1_);
    b.add(']');
  }
  if (num >= 2) {
    b.add(" [");
    add_quoted(b, s->__p2_);
    b.add(']');
  }
  sset(s->__what_.rep, b.c_str(), b.n);
}

}  // namespace filesystem
}  // namespace __fs
}  // namespace __1
}  // namespace std

namespace {

error_code errno_code(int e) { return error_code{e, &std::generic_category()}; }

[[noreturn]] void throw_error(const char *what, const path *p1, const path *p2, int e) {
  void *mem = __cxa_allocate_exception(sizeof(filesystem_error));
  new (mem) filesystem_error(what, p1, p2, errno_code(e));
  __cxa_throw(mem, &typeid(filesystem_error), [](void *p) { static_cast<filesystem_error *>(p)->~filesystem_error(); });
}

// libc++'s ErrorHandler: errors go to the error_code when one is given,
// otherwise they are thrown.
struct Err {
  const char *what;
  error_code *ec;
  const path *p1;
  const path *p2;
  Err(const char *w, error_code *e, const path *a = nullptr, const path *b = nullptr) : what(w), ec(e), p1(a), p2(b) {
    if (ec) *ec = error_code{0, &std::generic_category()};
  }
  void fail(int e) const {
    if (ec) {
      *ec = errno_code(e);
      return;
    }
    Buf msg;
    msg.add("in ");
    msg.add(what);
    throw_error(msg.c_str(), p1, p2, e);
  }
  template <class T>
  T report(int e, T ret) const {
    fail(e);
    return ret;
  }
};

int cur_errno() { return *__error(); }

// ── stat, as the SDK's struct stat for arm64 macOS ──────────────────────────

struct timespec_ {
  i64 sec;
  i64 nsec;
};
struct Stat {
  int dev;
  u16 mode;
  u16 nlink;
  u64 ino;
  u32 uid;
  u32 gid;
  int rdev;
  timespec_ atim;
  timespec_ mtim;
  timespec_ ctim;
  timespec_ btim;
  i64 size;
  i64 blocks;
  int blksize;
  u32 flags;
  u32 gen;
  int lspare;
  i64 qspare[2];
};

file_type type_of(u16 mode) {
  switch (mode & 0170000) {
    case 0100000: return file_type::regular;
    case 0040000: return file_type::directory;
    case 0120000: return file_type::symlink;
    case 0060000: return file_type::block;
    case 0020000: return file_type::character;
    case 0010000: return file_type::fifo;
    case 0140000: return file_type::socket;
  }
  return file_type::unknown;
}

bool exists_t(file_type t) { return t != file_type::none && t != file_type::not_found; }

// stat or lstat; the status is known when the type is not `none`.
file_status status_of(const path &p, bool follow, Stat *st, int *err) {
  Stat local;
  if (!st) st = &local;
  int r = follow ? stat(cstr(p), st) : lstat(cstr(p), st);
  if (r == 0) {
    *err = 0;
    return file_status(type_of(st->mode), static_cast<perms>(st->mode & 07777));
  }
  *err = cur_errno();
  if (*err == 2 || *err == 20) return file_status(file_type::not_found, perms::unknown);
  return file_status(file_type::none, perms::unknown);
}

file_type ftype(const path &p, bool follow = true) {
  int e;
  return status_of(p, follow, nullptr, &e).__ft_;
}

path join(const path &a, const path &b) {
  View x = view_of(a), y = view_of(b);
  if (y.n && y.p[0] == '/') return make_path(y.p, y.n);
  Buf o;
  o.add(x.p, x.n);
  if (x.n && x.p[x.n - 1] != '/') o.add('/');
  o.add(y.p, y.n);
  return make_path(o);
}

path cwd(const Err &err, bool &ok) {
  char buf[1024];
  if (!getcwd(buf, sizeof buf)) {
    ok = false;
    err.fail(cur_errno());
    return make_path("", 0);
  }
  ok = true;
  return make_path(buf);
}

path current_dir_noerr() {
  char buf[1024];
  if (!getcwd(buf, sizeof buf)) return make_path("", 0);
  return make_path(buf);
}

path file_name_of(const path &p) {
  SV f = p.__filename();
  return make_path(f.__data, f.__size);
}

}  // namespace

// ── operations ──────────────────────────────────────────────────────────────

namespace std {
inline namespace __1 {
namespace __fs {
namespace filesystem {

file_status __status(const path &p, error_code *ec) {
  Err err("status", ec, &p);
  Stat st;
  int e;
  file_status r = status_of(p, true, &st, &e);
  if (e) {
    if (ec) {
      *ec = errno_code(e);
    } else if (r.__ft_ == file_type::none) {
      err.fail(e);
    }
  }
  return r;
}

file_status __symlink_status(const path &p, error_code *ec) {
  Err err("symlink_status", ec, &p);
  Stat st;
  int e;
  file_status r = status_of(p, false, &st, &e);
  if (e) {
    if (ec) {
      *ec = errno_code(e);
    } else if (r.__ft_ == file_type::none) {
      err.fail(e);
    }
  }
  return r;
}

uintmax_t __file_size(const path &p, error_code *ec) {
  Err err("file_size", ec, &p);
  Stat st;
  if (stat(cstr(p), &st) != 0) return err.report(cur_errno(), uintmax_t(-1));
  file_type t = type_of(st.mode);
  if (t != file_type::regular) return err.report(t == file_type::directory ? 21 : 45, uintmax_t(-1));
  return static_cast<uintmax_t>(st.size);
}

uintmax_t __hard_link_count(const path &p, error_code *ec) {
  Err err("hard_link_count", ec, &p);
  Stat st;
  if (stat(cstr(p), &st) != 0) return err.report(cur_errno(), uintmax_t(-1));
  return st.nlink;
}

bool __equivalent(const path &p1, const path &p2, error_code *ec) {
  Err err("equivalent", ec, &p1, &p2);
  Stat s1, s2;
  int e1, e2;
  file_status f1 = status_of(p1, true, &s1, &e1);
  file_status f2 = status_of(p2, true, &s2, &e2);
  bool x1 = exists_t(f1.__ft_), x2 = exists_t(f2.__ft_);
  bool o1 = x1 && f1.__ft_ != file_type::regular && f1.__ft_ != file_type::directory && f1.__ft_ != file_type::symlink;
  bool o2 = x2 && f2.__ft_ != file_type::regular && f2.__ft_ != file_type::directory && f2.__ft_ != file_type::symlink;
  if ((!x1 && !x2) || (o1 && o2)) return err.report(45, false);
  if (!x1 || !x2) return false;
  return s1.dev == s2.dev && s1.ino == s2.ino;
}

path __read_symlink(const path &p, error_code *ec) {
  Err err("read_symlink", ec, &p);
  char buf[1024];
  ssize_t n = readlink(cstr(p), buf, sizeof buf);
  if (n < 0) return err.report(cur_errno(), make_path("", 0));
  return make_path(buf, static_cast<size_t>(n));
}

void __create_hard_link(const path &from, const path &to, error_code *ec) {
  Err err("create_hard_link", ec, &from, &to);
  if (link(cstr(from), cstr(to)) != 0) err.fail(cur_errno());
}

void __create_symlink(const path &from, const path &to, error_code *ec) {
  Err err("create_symlink", ec, &from, &to);
  if (symlink(cstr(from), cstr(to)) != 0) err.fail(cur_errno());
}

void __create_directory_symlink(const path &from, const path &to, error_code *ec) {
  Err err("create_directory_symlink", ec, &from, &to);
  if (symlink(cstr(from), cstr(to)) != 0) err.fail(cur_errno());
}

static bool make_dir(const path &p, unsigned short mode, const Err &err) {
  if (mkdir(cstr(p), mode) == 0) return true;
  int e = cur_errno();
  if (e != 17) return err.report(e, false);
  if (ftype(p) != file_type::directory) return err.report(17, false);
  return false;
}

bool __create_directory(const path &p, error_code *ec) {
  Err err("create_directory", ec, &p);
  return make_dir(p, 0777, err);
}

bool __create_directory(const path &p, const path &attrs, error_code *ec) {
  Err err("create_directory", ec, &p, &attrs);
  Stat st;
  if (stat(cstr(attrs), &st) != 0) return err.report(cur_errno(), false);
  return make_dir(p, st.mode, err);
}

bool __create_directories(const path &p, error_code *ec) {
  Err err("create_directories", ec, &p);
  int e;
  file_status st = status_of(p, true, nullptr, &e);
  if (st.__ft_ == file_type::none) return err.report(e, false);
  if (st.__ft_ == file_type::directory) return false;
  if (exists_t(st.__ft_)) return err.report(17, false);
  path parent = make_path(p.__parent_path().__data, p.__parent_path().__size);
  bool ok = true;
  if (view_of(parent).n) {
    int pe;
    file_status pst = status_of(parent, true, nullptr, &pe);
    if (!exists_t(pst.__ft_)) {
      error_code sub{0, &std::generic_category()};
      __create_directories(parent, &sub);
      if (sub.__v) {
        err.fail(sub.__v);
        ok = false;
      }
    } else if (pst.__ft_ != file_type::directory) {
      err.fail(20);
      ok = false;
    }
  }
  path_free(parent);
  if (!ok) return false;
  if (mkdir(cstr(p), 0777) == 0) return true;
  int me = cur_errno();
  if (me == 17 && ftype(p) == file_type::directory) return false;
  return err.report(me, false);
}

bool __remove(const path &p, error_code *ec) {
  Err err("remove", ec, &p);
  if (remove(cstr(p)) == 0) return true;
  int e = cur_errno();
  if (e == 2) return false;
  return err.report(e, false);
}

static uintmax_t remove_tree(const char *name, int *err) {
  Stat st;
  if (lstat(name, &st) != 0) {
    int e = cur_errno();
    if (e != 2) *err = e;
    return 0;
  }
  uintmax_t count = 0;
  if (type_of(st.mode) == file_type::directory) {
    void *d = opendir(name);
    if (!d) {
      *err = cur_errno();
      return 0;
    }
    // Collect the names first: removal while reading may skip entries.
    struct Name {
      char *s;
      Name *next;
    };
    Name *head = nullptr;
    struct Ent {
      u64 ino, seekoff;
      u16 reclen, namlen;
      u8 type;
      char name[1024];
    };
    while (Ent *ent = static_cast<Ent *>(readdir(d))) {
      if ((ent->name[0] == '.' && ent->name[1] == 0) || (ent->name[0] == '.' && ent->name[1] == '.' && ent->name[2] == 0))
        continue;
      Buf full;
      full.add(name);
      full.add('/');
      full.add(ent->name);
      Name *n = static_cast<Name *>(malloc(sizeof(Name)));
      size_t l = strlen(full.c_str());
      n->s = static_cast<char *>(malloc(l + 1));
      memcpy(n->s, full.c_str(), l + 1);
      n->next = head;
      head = n;
    }
    closedir(d);
    while (head) {
      Name *n = head;
      head = n->next;
      count += remove_tree(n->s, err);
      free(n->s);
      free(n);
    }
    if (*err) return count;
    if (rmdir(name) != 0) {
      *err = cur_errno();
      return count;
    }
    return count + 1;
  }
  if (unlink(name) != 0) {
    *err = cur_errno();
    return 0;
  }
  return 1;
}

uintmax_t __remove_all(const path &p, error_code *ec) {
  Err err("remove_all", ec, &p);
  int e = 0;
  uintmax_t n = remove_tree(cstr(p), &e);
  if (e) return err.report(e, uintmax_t(-1));
  return n;
}

void __rename(const path &from, const path &to, error_code *ec) {
  Err err("rename", ec, &from, &to);
  if (rename(cstr(from), cstr(to)) != 0) err.fail(cur_errno());
}

void __resize_file(const path &p, uintmax_t size, error_code *ec) {
  Err err("resize_file", ec, &p);
  if (truncate(cstr(p), static_cast<i64>(size)) != 0) err.fail(cur_errno());
}

void __copy_symlink(const path &from, const path &to, error_code *ec) {
  Err err("copy_symlink", ec, &from, &to);
  error_code sub{0, &std::generic_category()};
  path target = __read_symlink(from, &sub);
  if (sub.__v) {
    path_free(target);
    err.fail(sub.__v);
    return;
  }
  __create_symlink(target, to, &sub);
  path_free(target);
  if (sub.__v) err.fail(sub.__v);
}

bool __copy_file(const path &from, const path &to, copy_options opt, error_code *ec) {
  // The paths are reported in the order (to, from), as libc++ does.
  Err err("copy_file", ec, &to, &from);
  Stat fs_, ts;
  int fe, te;
  file_status fst = status_of(from, true, &fs_, &fe);
  if (!exists_t(fst.__ft_)) return err.report(fe ? fe : 2, false);
  if (fst.__ft_ != file_type::regular) return err.report(45, false);
  file_status tst = status_of(to, true, &ts, &te);
  unsigned o = static_cast<unsigned>(opt);
  if (exists_t(tst.__ft_)) {
    if (tst.__ft_ != file_type::regular) return err.report(45, false);
    if (fs_.dev == ts.dev && fs_.ino == ts.ino) return err.report(17, false);
    if (o & 1) return false;  // skip_existing
    if (o & 2) {
    } else if (o & 4) {  // update_existing: only when the source is newer
      bool newer = fs_.mtim.sec > ts.mtim.sec || (fs_.mtim.sec == ts.mtim.sec && fs_.mtim.nsec > ts.mtim.nsec);
      if (!newer) return false;
    } else {
      return err.report(17, false);
    }
  } else if (tst.__ft_ == file_type::none) {
    return err.report(te, false);
  }
  int in = open(cstr(from), 0 /*O_RDONLY*/);
  if (in < 0) return err.report(cur_errno(), false);
  int out = open(cstr(to), 0x0001 | 0x0200 | 0x0400, static_cast<unsigned>(fs_.mode & 0777));  // WRONLY|CREAT|TRUNC
  if (out < 0) {
    int e = cur_errno();
    close(in);
    return err.report(e, false);
  }
  fchmod(out, static_cast<unsigned short>(fs_.mode & 07777));
  char buf[16384];
  int fail = 0;
  for (;;) {
    ssize_t n = read(in, buf, sizeof buf);
    if (n < 0) {
      fail = cur_errno();
      break;
    }
    if (n == 0) break;
    ssize_t off = 0;
    while (off < n) {
      ssize_t w = write(out, buf + off, static_cast<size_t>(n - off));
      if (w < 0) {
        fail = cur_errno();
        break;
      }
      off += w;
    }
    if (fail) break;
  }
  close(in);
  close(out);
  if (fail) return err.report(fail, false);
  return true;
}

path __current_path(error_code *ec) {
  Err err("current_path", ec);
  char buf[1024];
  if (!getcwd(buf, sizeof buf)) return err.report(cur_errno(), make_path("", 0));
  return make_path(buf);
}

void __current_path(const path &p, error_code *ec) {
  Err err("current_path", ec, &p);
  if (chdir(cstr(p)) != 0) err.fail(cur_errno());
}

path __absolute(const path &p, error_code *ec) {
  Err err("absolute", ec, &p);
  View v = view_of(p);
  if (v.n && v.p[0] == '/') return make_path(v.p, v.n);
  bool ok;
  path c = cwd(err, ok);
  if (!ok) return make_path("", 0);
  path r = join(c, p);
  path_free(c);
  return r;
}

path __canonical(const path &p, error_code *ec) {
  path c = current_dir_noerr();
  Err err("canonical", ec, &p, &c);
  error_code sub{0, &std::generic_category()};
  path abs = __absolute(p, &sub);
  char buf[1024];
  char *r = realpath(cstr(abs), buf);
  path_free(abs);
  if (!r) {
    int e = cur_errno();
    path res = err.report(e, make_path("", 0));
    path_free(c);
    return res;
  }
  path_free(c);
  return make_path(buf);
}

path __weakly_canonical(const path &p, error_code *ec) {
  Err err("weakly_canonical", ec, &p);
  View v = view_of(p);
  if (v.n == 0) return make_path("", 0);
  Elems es(Text{v.p, v.n});
  // The longest prefix of existing components.
  Buf prefix;
  size_t i = 0;
  for (; i < es.count; i++) {
    if (es.e[i].n == 0) break;
    Buf next;
    next.add(prefix.p ? prefix.p : "", prefix.n);
    if (i == 0 && v.p[0] == '/') {
      next.add('/');
    } else {
      if (next.n && next.p[next.n - 1] != '/') next.add('/');
      next.add(es.e[i].p, es.e[i].n);
    }
    path np = make_path(next);
    int e;
    file_status st = status_of(np, true, nullptr, &e);
    path_free(np);
    if (!exists_t(st.__ft_)) {
      if (st.__ft_ == file_type::none) return err.report(e, make_path("", 0));
      break;
    }
    prefix.n = 0;
    prefix.add(next.c_str(), next.n);
  }
  Buf result;
  if (prefix.n) {
    path pp = make_path(prefix);
    error_code sub{0, &std::generic_category()};
    path c = __canonical(pp, &sub);
    path_free(pp);
    if (sub.__v) {
      path_free(c);
      return err.report(sub.__v, make_path("", 0));
    }
    View cv = view_of(c);
    result.add(cv.p, cv.n);
    path_free(c);
  }
  for (; i < es.count; i++) {
    if (es.e[i].n == 0) {
      if (result.n && result.p[result.n - 1] != '/') result.add('/');
      continue;
    }
    if (result.n && result.p[result.n - 1] != '/') result.add('/');
    result.add(es.e[i].p, es.e[i].n);
  }
  path joined = make_path(result);
  path norm = joined.lexically_normal();
  path_free(joined);
  return norm;
}

path __temp_directory_path(error_code *ec) {
  Err err("temp_directory_path", ec);
  const char *dir = nullptr;
  static const char *const names[] = {"TMPDIR", "TMP", "TEMP", "TEMPDIR"};
  for (const char *name : names) {
    const char *v = getenv(name);
    if (v && *v) {
      dir = v;
      break;
    }
  }
  path p = make_path(dir ? dir : "/tmp");
  Stat st;
  if (stat(cstr(p), &st) != 0) {
    int e = cur_errno();
    path_free(p);
    return err.report(e, make_path("", 0));
  }
  if (type_of(st.mode) != file_type::directory) {
    path_free(p);
    return err.report(20, make_path("", 0));
  }
  return p;
}

file_time_type __last_write_time(const path &p, error_code *ec) {
  Err err("last_write_time", ec, &p);
  Stat st;
  file_time_type none;
  none.__d_.__rep_ = static_cast<i128>(static_cast<unsigned __int128>(1) << 127);
  if (stat(cstr(p), &st) != 0) return err.report(cur_errno(), none);
  file_time_type t;
  t.__d_.__rep_ = static_cast<i128>(st.mtim.sec) * 1000000000 + st.mtim.nsec;
  return t;
}

void __last_write_time(const path &p, file_time_type tp, error_code *ec) {
  Err err("last_write_time", ec, &p);
  i128 ns = tp.__d_.__rep_;
  i128 secs = ns / 1000000000;
  i128 rem = ns % 1000000000;
  if (rem < 0) {
    rem += 1000000000;
    secs -= 1;
  }
  if (secs > static_cast<i128>(0x7fffffffffffffffLL) || secs < static_cast<i128>(-0x7fffffffffffffffLL)) return err.fail(75);
  timespec_ ts[2];
  ts[0] = {0, (1 << 30) - 2};  // UTIME_OMIT
  ts[1] = {static_cast<i64>(secs), static_cast<i64>(rem)};
  if (utimensat(-2 /*AT_FDCWD*/, cstr(p), ts, 0) != 0) err.fail(cur_errno());
}

void __permissions(const path &p, perms prms, perm_options opts, error_code *ec) {
  Err err("permissions", ec, &p);
  unsigned o = static_cast<unsigned>(opts);
  unsigned modes = (o & 1 ? 1 : 0) + (o & 2 ? 1 : 0) + (o & 4 ? 1 : 0);
  if (modes != 1) return err.fail(22);
  bool follow = !(o & 8);
  unsigned mode = static_cast<unsigned>(prms) & 07777;
  if (o & (2 | 4)) {
    Stat st;
    int e;
    file_status cur = status_of(p, follow, &st, &e);
    if (!exists_t(cur.__ft_)) return err.fail(e ? e : 2);
    unsigned have = static_cast<unsigned>(cur.__prms_) & 07777;
    mode = (o & 2) ? (have | mode) : (have & ~mode);
  }
  if (fchmodat(-2, cstr(p), static_cast<unsigned short>(mode), follow ? 0 : 0x20 /*AT_SYMLINK_NOFOLLOW*/) != 0)
    err.fail(cur_errno());
}

space_info __space(const path &p, error_code *ec) {
  Err err("space", ec, &p);
  struct StatFs {
    u32 bsize;
    int iosize;
    u64 blocks, bfree, bavail;
    char rest[4096];
  } sf;
  space_info r{uintmax_t(-1), uintmax_t(-1), uintmax_t(-1)};
  if (statfs(cstr(p), &sf) != 0) {
    err.fail(cur_errno());
    return r;
  }
  r.capacity = sf.blocks * sf.bsize;
  r.free = sf.bfree * sf.bsize;
  r.available = sf.bavail * sf.bsize;
  return r;
}

}  // namespace filesystem
}  // namespace __fs
}  // namespace __1
}  // namespace std

// ── directories ─────────────────────────────────────────────────────────────

namespace std {
inline namespace __1 {
namespace __fs {
namespace filesystem {

// What directory_entry caches (the SDK's __cached_data).
struct __cached_data {
  uintmax_t __size_;
  uintmax_t __nlink_;
  file_time_type __write_time_;
  perms __sym_perms_;
  perms __non_sym_perms_;
  file_type __type_;
  u8 __cache_type_;
};

enum { kEmpty = 0, kIterSymlink = 1, kIterNonSymlink = 2, kRefreshSymlink = 3, kRefreshSymlinkUnresolved = 4, kRefreshNonSymlink = 5 };

class directory_entry {
 public:
  path __p_;
  __cached_data __data_;
  error_code __do_refresh() noexcept;
};

class __dir_stream;

class directory_iterator {
 public:
  __kh_shared __imp_;
  directory_iterator(const path &, error_code *, directory_options = directory_options::none);
  directory_iterator &__increment(error_code *ec = nullptr);
  const directory_entry &__dereference() const;
};

class recursive_directory_iterator {
 public:
  __kh_shared __imp_;
  bool __rec_;
  recursive_directory_iterator(const path &, directory_options, error_code *);
  const directory_entry &__dereference() const;
  bool __try_recursion(error_code *);
  void __advance(error_code *ec = nullptr);
  recursive_directory_iterator &__increment(error_code *ec = nullptr);
  void __pop(error_code *ec = nullptr);
  directory_options options() const;
  int depth() const;
};

}  // namespace filesystem
}  // namespace __fs
}  // namespace __1
}  // namespace std

namespace {

void reset_cache(__cached_data &d) {
  d.__cache_type_ = kEmpty;
  d.__type_ = file_type::none;
  d.__sym_perms_ = d.__non_sym_perms_ = perms::unknown;
  d.__size_ = d.__nlink_ = uintmax_t(-1);
  d.__write_time_.__d_.__rep_ = static_cast<i128>(static_cast<unsigned __int128>(1) << 127);
}

void fill_from_stat(__cached_data &d, const Stat &st) {
  d.__type_ = type_of(st.mode);
  d.__non_sym_perms_ = static_cast<perms>(st.mode & 07777);
  d.__size_ = static_cast<uintmax_t>(st.size);
  d.__nlink_ = st.nlink;
  d.__write_time_.__d_.__rep_ = static_cast<i128>(st.mtim.sec) * 1000000000 + st.mtim.nsec;
}

struct DirStream {
  void *dir;
  path root;
  directory_entry entry;
  ~DirStream() {
    if (dir) closedir(dir);
    path_free(root);
    path_free(entry.__p_);
  }
};

void init_stream(DirStream *s, void *dir, const path &root) {
  s->dir = dir;
  View r = view_of(root);
  sinit(s->root.__pn_.rep, r.p, r.n);
  sinit(s->entry.__p_.__pn_.rep, "", 0);
  reset_cache(s->entry.__data_);
}

struct Ent {
  u64 ino, seekoff;
  u16 reclen, namlen;
  u8 type;
  char name[1024];
};

// Step to the next entry other than "." and ".."; false at the end.
bool read_next(DirStream *s, int *err) {
  *err = 0;
  for (;;) {
    *__error() = 0;
    Ent *e = static_cast<Ent *>(readdir(s->dir));
    if (!e) {
      *err = cur_errno();
      return false;
    }
    if (e->name[0] == '.' && (e->name[1] == 0 || (e->name[1] == '.' && e->name[2] == 0))) continue;
    View r = view_of(s->root);
    Buf b;
    b.add(r.p, r.n);
    if (r.n && r.p[r.n - 1] != '/') b.add('/');
    b.add(e->name);
    sset(s->entry.__p_.__pn_.rep, b.c_str(), b.n);
    reset_cache(s->entry.__data_);
    file_type t = file_type::none;
    switch (e->type) {
      case 1: t = file_type::fifo; break;
      case 2: t = file_type::character; break;
      case 4: t = file_type::directory; break;
      case 6: t = file_type::block; break;
      case 8: t = file_type::regular; break;
      case 10: t = file_type::symlink; break;
      case 12: t = file_type::socket; break;
      default: break;
    }
    if (t != file_type::none) {
      s->entry.__data_.__type_ = t;
      s->entry.__data_.__cache_type_ = t == file_type::symlink ? kIterSymlink : kIterNonSymlink;
    }
    return true;
  }
}

void release(__kh_shared &sh) {
  if (sh.ctl) sh.ctl->__release_shared();
  sh.ptr = nullptr;
  sh.ctl = nullptr;
}

struct RecImp {
  directory_options opts;
  DirStream **stack;
  size_t n;
  ~RecImp() {
    for (size_t i = 0; i < n; i++) {
      stack[i]->~DirStream();
      free(stack[i]);
    }
    free(stack);
  }
};

DirStream *new_stream(void *dir, const path &root) {
  DirStream *s = static_cast<DirStream *>(malloc(sizeof(DirStream)));
  new (s) DirStream();
  init_stream(s, dir, root);
  return s;
}

void push_stream(RecImp *imp, DirStream *s) {
  imp->stack = static_cast<DirStream **>(realloc(imp->stack, (imp->n + 1) * sizeof(DirStream *)));
  imp->stack[imp->n++] = s;
}

RecImp *rec_of(const __kh_shared &sh) { return static_cast<RecImp *>(sh.ptr); }

}  // namespace

namespace std {
inline namespace __1 {
namespace __fs {
namespace filesystem {

error_code directory_entry::__do_refresh() noexcept {
  reset_cache(__data_);
  Stat lst;
  if (lstat(cstr(__p_), &lst) != 0) return errno_code(cur_errno());
  if (type_of(lst.mode) != file_type::symlink) {
    fill_from_stat(__data_, lst);
    __data_.__cache_type_ = kRefreshNonSymlink;
    return errno_code(0);
  }
  __data_.__sym_perms_ = static_cast<perms>(lst.mode & 07777);
  Stat tst;
  if (stat(cstr(__p_), &tst) == 0) {
    fill_from_stat(__data_, tst);
    __data_.__cache_type_ = kRefreshSymlink;
  } else {
    __data_.__cache_type_ = kRefreshSymlinkUnresolved;
  }
  return errno_code(0);
}

directory_iterator::directory_iterator(const path &p, error_code *ec, directory_options opts) {
  __imp_.ptr = nullptr;
  __imp_.ctl = nullptr;
  Err err("directory_iterator::directory_iterator(...)", ec, &p);
  void *d = opendir(cstr(p));
  if (!d) {
    int e = cur_errno();
    if (e == 13 && (static_cast<unsigned>(opts) & 2)) return;
    err.fail(e);
    return;
  }
  DirStream *s = make_block<DirStream>(&__imp_);
  new (s) DirStream();
  init_stream(s, d, p);
  int e;
  if (!read_next(s, &e)) {
    release(__imp_);
    if (e) err.fail(e);
  }
}

directory_iterator &directory_iterator::__increment(error_code *ec) {
  Err err("directory_iterator::operator++()", ec);
  DirStream *s = static_cast<DirStream *>(__imp_.ptr);
  int e;
  if (!read_next(s, &e)) {
    release(__imp_);
    if (e) err.fail(e);
  }
  return *this;
}

const directory_entry &directory_iterator::__dereference() const {
  return static_cast<DirStream *>(__imp_.ptr)->entry;
}

recursive_directory_iterator::recursive_directory_iterator(const path &p, directory_options opts, error_code *ec) {
  __imp_.ptr = nullptr;
  __imp_.ctl = nullptr;
  __rec_ = true;
  Err err("recursive_directory_iterator", ec, &p);
  void *d = opendir(cstr(p));
  if (!d) {
    int e = cur_errno();
    if (e == 13 && (static_cast<unsigned>(opts) & 2)) return;
    err.fail(e);
    return;
  }
  RecImp *imp = make_block<RecImp>(&__imp_);
  imp->opts = opts;
  imp->stack = nullptr;
  imp->n = 0;
  DirStream *s = new_stream(d, p);
  push_stream(imp, s);
  int e;
  if (!read_next(s, &e)) {
    release(__imp_);
    if (e) err.fail(e);
  }
}

const directory_entry &recursive_directory_iterator::__dereference() const {
  RecImp *imp = rec_of(__imp_);
  return imp->stack[imp->n - 1]->entry;
}

directory_options recursive_directory_iterator::options() const { return rec_of(__imp_)->opts; }
int recursive_directory_iterator::depth() const { return static_cast<int>(rec_of(__imp_)->n) - 1; }

bool recursive_directory_iterator::__try_recursion(error_code *ec) {
  Err err("recursive_directory_iterator::operator++()", ec);
  RecImp *imp = rec_of(__imp_);
  const directory_entry &cur = imp->stack[imp->n - 1]->entry;
  bool follow = static_cast<unsigned>(imp->opts) & 1;
  int e;
  file_status st = status_of(cur.__p_, follow, nullptr, &e);
  if (st.__ft_ != file_type::directory) return false;
  void *d = opendir(cstr(cur.__p_));
  if (!d) {
    int oe = cur_errno();
    if (oe == 13 && (static_cast<unsigned>(imp->opts) & 2)) return false;
    err.fail(oe);
    return false;
  }
  DirStream *s = new_stream(d, cur.__p_);
  int re;
  if (!read_next(s, &re)) {
    s->~DirStream();
    free(s);
    if (re) err.fail(re);
    return false;
  }
  push_stream(imp, s);
  __rec_ = true;
  return true;
}

void recursive_directory_iterator::__advance(error_code *ec) {
  Err err("recursive_directory_iterator::operator++()", ec);
  RecImp *imp = rec_of(__imp_);
  while (imp->n > 0) {
    int e;
    if (read_next(imp->stack[imp->n - 1], &e)) return;
    if (e) {
      err.fail(e);
      return;
    }
    DirStream *top = imp->stack[--imp->n];
    top->~DirStream();
    free(top);
  }
  release(__imp_);
}

recursive_directory_iterator &recursive_directory_iterator::__increment(error_code *ec) {
  if (ec) *ec = errno_code(0);
  if (__rec_) {
    if (__try_recursion(ec) || (ec && ec->__v)) return *this;
  }
  __rec_ = true;
  __advance(ec);
  return *this;
}

void recursive_directory_iterator::__pop(error_code *ec) {
  if (ec) *ec = errno_code(0);
  RecImp *imp = rec_of(__imp_);
  DirStream *top = imp->stack[--imp->n];
  top->~DirStream();
  free(top);
  if (imp->n == 0) {
    release(__imp_);
    return;
  }
  __rec_ = true;
  __advance(ec);
}

bool __fs_is_empty(const path &p, error_code *ec) {
  Err err("is_empty", ec, &p);
  Stat st;
  int e;
  file_status s = status_of(p, true, &st, &e);
  if (e) return err.report(e, false);
  if (s.__ft_ == file_type::directory) {
    void *d = opendir(cstr(p));
    if (!d) return err.report(cur_errno(), false);
    bool empty = true;
    while (Ent *ent = static_cast<Ent *>(readdir(d))) {
      if (ent->name[0] == '.' && (ent->name[1] == 0 || (ent->name[1] == '.' && ent->name[2] == 0))) continue;
      empty = false;
      break;
    }
    closedir(d);
    return empty;
  }
  if (s.__ft_ == file_type::regular) return st.size == 0;
  return err.report(45, false);
}

void __copy(const path &from, const path &to, copy_options opt, error_code *ec) {
  Err err("copy", ec, &from, &to);
  unsigned o = static_cast<unsigned>(opt);
  bool sym_from = o & (0x10 | 0x20 | 0x80);
  bool sym_to = o & (0x20 | 0x80);
  Stat fst, tst;
  int fe, te;
  file_status f = status_of(from, !sym_from, &fst, &fe);
  if (fe) return err.fail(fe);
  file_status t = status_of(to, !sym_to, &tst, &te);
  if (t.__ft_ == file_type::none) return err.fail(te);
  auto other = [](file_type x) {
    return exists_t(x) && x != file_type::regular && x != file_type::directory && x != file_type::symlink;
  };
  bool same = exists_t(f.__ft_) && exists_t(t.__ft_) && fst.dev == tst.dev && fst.ino == tst.ino;
  if (!exists_t(f.__ft_) || other(f.__ft_) || other(t.__ft_) ||
      (f.__ft_ == file_type::directory && t.__ft_ == file_type::regular) || same)
    return err.fail(45);
  if (f.__ft_ == file_type::symlink) {
    if (o & 0x20) return;
    if (!exists_t(t.__ft_) && (o & 0x10)) return __copy_symlink(from, to, ec);
    return err.fail(22);
  }
  if (f.__ft_ == file_type::regular) {
    if (o & 0x40) return;
    if (o & 0x80) return __create_symlink(from, to, ec);
    if (o & 0x100) return __create_hard_link(from, to, ec);
    if (t.__ft_ == file_type::directory) {
      path name = file_name_of(from);
      path dest = join(to, name);
      path_free(name);
      __copy_file(from, dest, opt, ec);
      path_free(dest);
      return;
    }
    __copy_file(from, to, opt, ec);
    return;
  }
  // A directory.
  if (o & (0x80 | 0x100)) return err.fail(21);
  if ((o & 8) || o == 0) {
    if (!exists_t(t.__ft_)) {
      error_code sub{0, &std::generic_category()};
      __create_directory(to, from, &sub);
      if (sub.__v) return err.fail(sub.__v);
    }
    void *d = opendir(cstr(from));
    if (!d) return err.fail(cur_errno());
    DirStream *s = new_stream(d, from);
    int e;
    while (read_next(s, &e)) {
      path name = file_name_of(s->entry.__p_);
      path dest = join(to, name);
      path_free(name);
      path src = make_path(cstr(s->entry.__p_));
      __copy(src, dest, static_cast<copy_options>(o | 0x200), ec);
      path_free(src);
      path_free(dest);
      if (ec && ec->__v) break;
    }
    s->~DirStream();
    free(s);
    if (e && !(ec && ec->__v)) err.fail(e);
  }
}

}  // namespace filesystem
}  // namespace __fs
}  // namespace __1
}  // namespace std

// ── 128-bit division (the compiler-rt entry points a guest links against) ───
//
// Shift and subtract, written without any 128-bit `/` or `%` so the compiler
// does not call back into these functions.

typedef unsigned __int128 u128;

static u128 udivmod128(u128 n, u128 d, u128 *rem) {
  u128 q = 0, r = 0;
  for (int i = 127; i >= 0; i--) {
    r = (r << 1) | ((n >> i) & 1);
    if (r >= d) {
      r -= d;
      q |= static_cast<u128>(1) << i;
    }
  }
  if (rem) *rem = r;
  return q;
}

extern "C" {
u128 __udivti3(u128 a, u128 b) { return udivmod128(a, b, nullptr); }
u128 __umodti3(u128 a, u128 b) {
  u128 r;
  udivmod128(a, b, &r);
  return r;
}
i128 __divti3(i128 a, i128 b) {
  bool neg = (a < 0) != (b < 0);
  u128 ua = a < 0 ? -static_cast<u128>(a) : static_cast<u128>(a);
  u128 ub = b < 0 ? -static_cast<u128>(b) : static_cast<u128>(b);
  u128 q = udivmod128(ua, ub, nullptr);
  return static_cast<i128>(neg ? -q : q);
}
i128 __modti3(i128 a, i128 b) {
  u128 ua = a < 0 ? -static_cast<u128>(a) : static_cast<u128>(a);
  u128 ub = b < 0 ? -static_cast<u128>(b) : static_cast<u128>(b);
  u128 r;
  udivmod128(ua, ub, &r);
  return static_cast<i128>(a < 0 ? -r : r);
}
}
