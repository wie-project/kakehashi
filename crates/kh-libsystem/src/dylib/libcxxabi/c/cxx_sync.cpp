// Freestanding libc++ threading classes: mutex, recursive_mutex,
// condition_variable, thread and random_device. The objects embed the
// pthread types at offset 0, as the headers a macOS program is compiled
// against expect. Behaviour is checked by tests/golden/cxxsync.

typedef unsigned long size_t;
typedef long long ll;

extern "C" {
int pthread_mutex_lock(void *);
int pthread_mutex_trylock(void *);
int pthread_mutex_unlock(void *);
int pthread_mutex_destroy(void *);
int pthread_mutex_init(void *, const void *);
int pthread_mutexattr_init(void *);
int pthread_mutexattr_settype(void *, int);
int pthread_mutexattr_destroy(void *);
int pthread_cond_wait(void *, void *);
int pthread_cond_timedwait(void *, void *, const void *);
int pthread_cond_signal(void *);
int pthread_cond_broadcast(void *);
int pthread_cond_destroy(void *);
int pthread_join(void *, void **);
int pthread_detach(void *);
int pthread_key_create(unsigned long *, void (*)(void *));
unsigned arc4random(void);
void free(void *);
}

namespace std {
inline namespace __1 {
[[noreturn]] void __throw_system_error(int, const char *);
}
[[noreturn]] void terminate() noexcept;
}  // namespace std

namespace std {
inline namespace __1 {

constexpr int kRecursive = 2;  // PTHREAD_MUTEX_RECURSIVE

class mutex {
  unsigned char __m_[64];

 public:
  void lock();
  bool try_lock() noexcept;
  void unlock() noexcept;
  ~mutex();
};
void mutex::lock() {
  int ec = pthread_mutex_lock(__m_);
  if (ec) __throw_system_error(ec, "mutex lock failed");
}
bool mutex::try_lock() noexcept { return pthread_mutex_trylock(__m_) == 0; }
void mutex::unlock() noexcept { pthread_mutex_unlock(__m_); }
mutex::~mutex() { pthread_mutex_destroy(__m_); }

class recursive_mutex {
  unsigned char __m_[64];

 public:
  recursive_mutex();
  ~recursive_mutex();
  void lock();
  bool try_lock() noexcept;
  void unlock() noexcept;
};
recursive_mutex::recursive_mutex() {
  unsigned long attr[2];
  int ec = pthread_mutexattr_init(attr);
  if (ec) __throw_system_error(ec, "recursive_mutex constructor failed");
  pthread_mutexattr_settype(attr, kRecursive);
  ec = pthread_mutex_init(__m_, attr);
  pthread_mutexattr_destroy(attr);
  if (ec) __throw_system_error(ec, "recursive_mutex constructor failed");
}
recursive_mutex::~recursive_mutex() { pthread_mutex_destroy(__m_); }
void recursive_mutex::lock() {
  int ec = pthread_mutex_lock(__m_);
  if (ec) __throw_system_error(ec, "recursive_mutex lock failed");
}
bool recursive_mutex::try_lock() noexcept { return pthread_mutex_trylock(__m_) == 0; }
void recursive_mutex::unlock() noexcept { pthread_mutex_unlock(__m_); }

template <class M>
class unique_lock {
 public:
  M *__m_;
  bool __owns_;
};

template <long N, long D = 1>
struct ratio {};

namespace chrono {
template <class Rep, class Period = ratio<1>>
class duration {
 public:
  Rep __rep_;
};
class system_clock;
template <class Clock, class Duration>
class time_point {
 public:
  Duration __d_;
};
}  // namespace chrono

class condition_variable {
  unsigned char __cv_[48];

 public:
  ~condition_variable();
  void notify_one() noexcept;
  void notify_all() noexcept;
  void wait(unique_lock<mutex> &);
  void __do_timed_wait(unique_lock<mutex> &,
                       chrono::time_point<chrono::system_clock, chrono::duration<long long, ratio<1, 1000000000>>>) noexcept;
};
condition_variable::~condition_variable() { pthread_cond_destroy(__cv_); }
void condition_variable::notify_one() noexcept { pthread_cond_signal(__cv_); }
void condition_variable::notify_all() noexcept { pthread_cond_broadcast(__cv_); }
void condition_variable::wait(unique_lock<mutex> &lk) {
  if (!lk.__owns_) __throw_system_error(1, "condition_variable::wait: mutex not locked");
  int ec = pthread_cond_wait(__cv_, lk.__m_);
  if (ec) __throw_system_error(ec, "condition_variable wait failed");
}
void condition_variable::__do_timed_wait(
    unique_lock<mutex> &lk,
    chrono::time_point<chrono::system_clock, chrono::duration<long long, ratio<1, 1000000000>>> tp) noexcept {
  if (!lk.__owns_) __throw_system_error(1, "condition_variable::timed wait: mutex not locked");
  long long ns = tp.__d_.__rep_;
  // Far-future deadlines are clamped the way libc++ does: about 100 years from now is enough.
  const long long kMax = 4102444800LL * 1000000000LL;
  if (ns > kMax) ns = kMax;
  if (ns < 0) ns = 0;
  struct {
    long sec;
    long nsec;
  } ts = {static_cast<long>(ns / 1000000000LL), static_cast<long>(ns % 1000000000LL)};
  int ec = pthread_cond_timedwait(__cv_, lk.__m_, &ts);
  if (ec != 0 && ec != 60 /* ETIMEDOUT */) __throw_system_error(ec, "condition_variable timed_wait failed");
}

// ── thread ──────────────────────────────────────────────────────────────────

class thread {
  void *__t_;

 public:
  ~thread();
  void join();
  void detach();
};
thread::~thread() {
  if (__t_ != nullptr) std::terminate();
}
void thread::join() {
  int ec = 22;  // EINVAL
  if (__t_ != nullptr) {
    ec = pthread_join(__t_, nullptr);
    if (ec == 0) __t_ = nullptr;
  }
  if (ec) __throw_system_error(ec, "thread::join failed");
}
void thread::detach() {
  int ec = 22;
  if (__t_ != nullptr) {
    ec = pthread_detach(__t_);
    if (ec == 0) __t_ = nullptr;
  }
  if (ec) __throw_system_error(ec, "thread::detach failed");
}

// Per-thread data a std::thread's start routine installs for the new thread.
class __thread_struct {
  void *__p_;

 public:
  __thread_struct();
  ~__thread_struct();
};
__thread_struct::__thread_struct() : __p_(nullptr) {}
__thread_struct::~__thread_struct() {}

struct __thread_specific_ptr {
  unsigned long __key_;
};

namespace {
void thread_data_free(void *p) {
  if (!p) return;
  static_cast<__thread_struct *>(p)->~__thread_struct();
  free(p);
}
}  // namespace

__thread_specific_ptr &__thread_local_data() {
  static __thread_specific_ptr data;
  static int state;  // 0 new, 1 creating, 2 ready
  if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != 2) {
    int expected = 0;
    if (__atomic_compare_exchange_n(&state, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
      pthread_key_create(&data.__key_, thread_data_free);
      __atomic_store_n(&state, 2, __ATOMIC_RELEASE);
    } else {
      while (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != 2) {
      }
    }
  }
  return data;
}

// ── random_device ───────────────────────────────────────────────────────────

template <class> struct char_traits;
template <class> class allocator;
template <class C, class T = char_traits<C>, class A = allocator<C>>
class basic_string {
 public:
  unsigned char rep[24];
};

class random_device {
  int __f_;

 public:
  explicit random_device(const basic_string<char> &);
  ~random_device();
  unsigned operator()();
  double entropy() const noexcept;
};
random_device::random_device(const basic_string<char> &) : __f_(-1) {}
random_device::~random_device() {}
unsigned random_device::operator()() { return arc4random(); }
double random_device::entropy() const noexcept { return 32.0; }

}  // namespace __1
}  // namespace std
