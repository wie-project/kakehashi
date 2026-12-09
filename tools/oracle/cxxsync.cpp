// Oracle scenario (cxxsync): the libc++ threading pieces: mutex, recursive_mutex,
// condition_variable, thread, this_thread::sleep_for, call_once, the clocks and
// random_device. Outputs are made deterministic (counts, orderings, comparisons).
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <ctime>
#include <mutex>
#include <random>
#include <thread>
#include <vector>

static int first = 1;
static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end() { printf("\"}"); }

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  printf("{\n  \"cxxsync\": [");

  begin("mutex");
  {
    std::mutex m;
    long counter = 0;
    std::vector<std::thread> ts;
    for (int i = 0; i < 4; i++)
      ts.emplace_back([&] {
        for (int k = 0; k < 2000; k++) {
          std::lock_guard<std::mutex> g(m);
          counter++;
        }
      });
    for (auto &t : ts) t.join();
    printf("counter %ld\\n", counter);
    printf("try_lock %d\\n", (int)m.try_lock());
    printf("try_lock again %d\\n", (int)m.try_lock());
    m.unlock();
    std::unique_lock<std::mutex> u(m);
    printf("owns %d\\n", (int)u.owns_lock());
    u.unlock();
    printf("owns %d\\n", (int)u.owns_lock());
  }
  end();

  begin("recursive");
  {
    std::recursive_mutex m;
    m.lock();
    m.lock();
    printf("depth2 try %d\\n", (int)m.try_lock());
    m.unlock();
    m.unlock();
    m.unlock();
    bool other = true;
    m.lock();
    std::thread t([&] { other = m.try_lock(); if (other) m.unlock(); });
    t.join();
    printf("other thread got it while held: %d\\n", (int)other);
    m.unlock();
    std::thread t2([&] { other = m.try_lock(); if (other) m.unlock(); });
    t2.join();
    printf("after release: %d\\n", (int)other);
    long total = 0;
    std::vector<std::thread> ts;
    for (int i = 0; i < 3; i++)
      ts.emplace_back([&] {
        for (int k = 0; k < 1000; k++) {
          std::lock_guard<std::recursive_mutex> a(m);
          std::lock_guard<std::recursive_mutex> b(m);
          total++;
        }
      });
    for (auto &t : ts) t.join();
    printf("total %ld\\n", total);
  }
  end();

  begin("condvar");
  {
    std::mutex m;
    std::condition_variable cv;
    bool ready = false;
    int stage = 0;
    std::thread t([&] {
      std::unique_lock<std::mutex> l(m);
      cv.wait(l, [&] { return ready; });
      stage = 1;
      cv.notify_all();
    });
    {
      std::lock_guard<std::mutex> g(m);
      ready = true;
    }
    cv.notify_one();
    {
      std::unique_lock<std::mutex> l(m);
      cv.wait(l, [&] { return stage == 1; });
    }
    t.join();
    printf("stage %d\\n", stage);
    std::unique_lock<std::mutex> l(m);
    auto st = cv.wait_for(l, std::chrono::milliseconds(20));
    printf("wait_for timeout %d\\n", (int)(st == std::cv_status::timeout));
    bool got = cv.wait_for(l, std::chrono::milliseconds(20), [] { return false; });
    printf("wait_for pred %d\\n", (int)got);
    auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(20);
    st = cv.wait_until(l, until);
    printf("wait_until %d\\n", (int)(st == std::cv_status::timeout));
    l.unlock();
    int woke = 0;
    bool go = false;
    std::vector<std::thread> ws;
    for (int i = 0; i < 4; i++)
      ws.emplace_back([&] {
        std::unique_lock<std::mutex> g(m);
        cv.wait(g, [&] { return go; });
        woke++;
      });
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    {
      std::lock_guard<std::mutex> g(m);
      go = true;
    }
    cv.notify_all();
    for (auto &w : ws) w.join();
    printf("woke %d\\n", woke);
  }
  end();

  begin("thread");
  {
    std::thread empty;
    printf("empty joinable %d\\n", (int)empty.joinable());
    std::thread::id none = empty.get_id();
    std::thread t([] {});
    printf("joinable %d id differs %d\\n", (int)t.joinable(), (int)(t.get_id() != none));
    t.join();
    printf("after join %d\\n", (int)t.joinable());
    std::thread::id main_id = std::this_thread::get_id();
    std::thread::id other;
    std::thread t2([&] { other = std::this_thread::get_id(); });
    t2.join();
    printf("ids differ %d\\n", (int)(other != main_id));
    int value = 0;
    std::thread t3([&value](int a, int b) { value = a * b; }, 6, 7);
    t3.join();
    printf("args %d\\n", value);
    static volatile int done;
    std::thread t4([] { std::this_thread::sleep_for(std::chrono::milliseconds(30)); done = 1; });
    t4.detach();
    printf("detached joinable %d\\n", (int)t4.joinable());
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    printf("detached ran %d\\n", (int)done);
    printf("hw>0 %d\\n", (int)(std::thread::hardware_concurrency() > 0));
    std::this_thread::yield();
  }
  end();

  begin("sleep-clocks");
  {
    auto a = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto b = std::chrono::steady_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count();
    printf("slept >=50 %d <500 %d\\n", (int)(ms >= 50), (int)(ms < 500));
    std::this_thread::sleep_for(std::chrono::nanoseconds(0));
    std::this_thread::sleep_for(std::chrono::seconds(-1));
    printf("nonpositive sleep returns\\n");
    printf("steady monotonic %d\\n", (int)(std::chrono::steady_clock::now() >= b));
    printf("steady is_steady %d\\n", (int)std::chrono::steady_clock::is_steady);
    auto n = std::chrono::system_clock::now();
    std::time_t t0 = std::time(nullptr);
    std::time_t t1 = std::chrono::system_clock::to_time_t(n);
    printf("system near time() %d\\n", (int)(t1 - t0 >= -1 && t1 - t0 <= 1));
    auto back = std::chrono::system_clock::from_time_t(1700000000);
    printf("roundtrip %ld\\n", (long)std::chrono::system_clock::to_time_t(back));
    auto neg = std::chrono::system_clock::from_time_t(-86400);
    printf("negative %ld\\n", (long)std::chrono::system_clock::to_time_t(neg));
    auto since = std::chrono::duration_cast<std::chrono::microseconds>(back.time_since_epoch()).count();
    printf("micros %lld\\n", (long long)since);
    auto sys_us = std::chrono::duration_cast<std::chrono::microseconds>(n.time_since_epoch()).count();
    printf("system now plausible %d\\n", (int)(sys_us > 1600000000LL * 1000000));
    printf("high_res %d\\n", (int)(std::chrono::high_resolution_clock::now().time_since_epoch().count() > 0));
  }
  end();

  begin("once");
  {
    std::once_flag flag;
    int calls = 0;
    std::vector<std::thread> ts;
    for (int i = 0; i < 6; i++) ts.emplace_back([&] { std::call_once(flag, [&] { calls++; }); });
    for (auto &t : ts) t.join();
    printf("calls %d\\n", calls);
    std::call_once(flag, [&] { calls += 10; });
    printf("again %d\\n", calls);
    std::once_flag f2;
    std::call_once(f2, [&](int x) { calls += x; }, 5);
    printf("with arg %d\\n", calls);
  }
  end();

  begin("random");
  {
    std::random_device rd;
    printf("min %u max %u\\n", rd.min(), rd.max());
    unsigned a = rd(), b = rd(), c = rd(), d = rd();
    printf("varies %d\\n", (int)(a != b || b != c || c != d));
    std::random_device zero("/dev/zero");
    printf("token ignored %d\\n", (int)(zero() != 0 || zero() != 0 || zero() != 0));
    std::random_device urand("/dev/urandom");
    printf("urandom %d\\n", (int)(urand() != urand() || urand() != urand()));
    printf("entropy %.1f\\n", rd.entropy());
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(1, 6);
    int in = 1;
    for (int i = 0; i < 100; i++) { int v = dist(gen); if (v < 1 || v > 6) in = 0; }
    printf("dist in range %d\\n", in);
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
