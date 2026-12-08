/* Oracle scenario (dispatch): the Blocks runtime, serial, concurrent, global
 * and main queues, barriers, groups and dispatch_apply. */
#define _DARWIN_C_SOURCE
#include <Block.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static char out[16384];
static size_t on;
static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
  if (on >= sizeof out) on = sizeof out - 1;
}

/* Each scenario runs in a child with a time limit, so a hang or a crash is a
 * result like any other. */
static int out_fd;
/* For scenarios that end inside a callback. */
static void finish(void) {
  write(out_fd, out, on);
  _exit(0);
}
static void run(const char *name, void (*fn)(void), unsigned limit) {
  static int first = 1;
  int p[2];
  if (pipe(p) != 0) exit(1);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    close(p[0]);
    alarm(limit);
    out_fd = p[1];
    fn();
    write(p[1], out, on);
    _exit(0);
  }
  close(p[1]);
  static char buf[16384];
  size_t n = 0;
  ssize_t r;
  while (n < sizeof buf && (r = read(p[0], buf + n, sizeof buf - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0;
  waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)buf[i];
    if (c == '\n') printf("\\n");
    else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c);
    else putchar(c);
  }
  printf("\"");
  if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  else if (WEXITSTATUS(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  printf("}");
  first = 0;
}

static long ms_since(const struct timeval *a) {
  struct timeval b;
  gettimeofday(&b, NULL);
  return (b.tv_sec - a->tv_sec) * 1000 + (b.tv_usec - a->tv_usec) / 1000;
}

static dispatch_semaphore_t sem(long n) { return dispatch_semaphore_create(n); }
static void down(dispatch_semaphore_t s) { dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER); }
static void up(dispatch_semaphore_t s) { dispatch_semaphore_signal(s); }
static long up_to(dispatch_semaphore_t s, int ms) {
  return dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, (int64_t)ms * 1000000));
}

typedef int (^IntBlock)(void);
static IntBlock make_counter(int start) {
  __block int n = start;
  int step = 2;
  IntBlock inner = ^{ n += step; return n; };
  return Block_copy(^{ return inner(); });
}
static void s_blocks(void) {
  IntBlock a = make_counter(10), b = make_counter(100);
  int a1 = a(), a2 = a(), b1 = b();
  P("counters %d %d %d\n", a1, a2, b1);
  IntBlock again = Block_copy(a);
  Block_release(a);
  P("after release %d\n", again());
  Block_release(again);
  Block_release(b);
  __block int shared = 1;
  void (^bump)(void) = ^{ shared++; };
  void (^heap)(void) = Block_copy(bump);
  heap();
  bump();
  shared++;
  P("shared %d\n", shared);
  Block_release(heap);
  void (^global)(void) = ^{};
  P("global stays %d\n", Block_copy(global) == global);
  int captured = 5;
  void (^local)(void) = ^{ (void)captured; };
  void (^copy)(void) = Block_copy(local);
  P("stack moves %d heap stays %d\n", (void *)copy != (void *)local, Block_copy(copy) == copy);
}

static void s_serial(void) {
  dispatch_queue_t q = dispatch_queue_create("serial", NULL);
  static char order[64];
  __block int n = 0, running = 0, most = 0, other_thread = 0, on_main = 0;
  pthread_t me = pthread_self();
  for (int i = 0; i < 40; i++)
    dispatch_async(q, ^{
      if (++running > most) most = running;
      usleep(500);
      order[n++] = (char)('A' + i % 26);
      other_thread += !pthread_equal(me, pthread_self());
      on_main += pthread_main_np();
      running--;
    });
  __block int same = 0;
  dispatch_sync(q, ^{ same = pthread_equal(me, pthread_self()) != 0; });
  P("order %s\n", order);
  P("most at once %d off thread %d on main %d\n", most, other_thread, on_main);
  P("sync on caller %d\n", same);
  dispatch_sync(q, ^{ same = pthread_equal(me, pthread_self()) != 0; });
  P("idle sync on caller %d\n", same);
  dispatch_release(q);
}

static void s_concurrent(void) {
  dispatch_queue_t q = dispatch_queue_create("both", DISPATCH_QUEUE_CONCURRENT);
  dispatch_semaphore_t a = sem(0), b = sem(0), done = sem(0);
  __block long ra = -1, rb = -1;
  dispatch_async(q, ^{ up(a); ra = up_to(b, 2000); up(done); });
  dispatch_async(q, ^{ up(b); rb = up_to(a, 2000); up(done); });
  down(done);
  down(done);
  P("met %ld %ld\n", ra, rb);
  __block int before = 0, at_barrier = -1, after = 0, saw_barrier = 0;
  __block int barrier_done = 0;
  for (int i = 0; i < 8; i++)
    dispatch_async(q, ^{ usleep(5000); __sync_fetch_and_add(&before, 1); });
  dispatch_barrier_async(q, ^{ at_barrier = before; usleep(5000); barrier_done = 1; });
  for (int i = 0; i < 8; i++)
    dispatch_async(q, ^{
      __sync_fetch_and_add(&saw_barrier, barrier_done);
      __sync_fetch_and_add(&after, 1);
    });
  dispatch_barrier_sync(q, ^{});
  P("barrier saw %d, later %d of %d after it\n", at_barrier, saw_barrier, after);
  __block int sync_ran = 0;
  dispatch_sync(q, ^{ sync_ran = 1; });
  P("sync %d\n", sync_ran);
  dispatch_release(q);
}

static void s_global(void) {
  long ids[] = {DISPATCH_QUEUE_PRIORITY_DEFAULT, DISPATCH_QUEUE_PRIORITY_HIGH,
                DISPATCH_QUEUE_PRIORITY_LOW, DISPATCH_QUEUE_PRIORITY_BACKGROUND,
                0x21, 0x19, 0x15, 0x11, 0x09, 99};
  for (int i = 0; i < 10; i++) {
    dispatch_queue_t q = dispatch_get_global_queue(ids[i], 0);
    P("%ld: %d %s\n", ids[i], q != NULL, q ? dispatch_queue_get_label(q) : "-");
  }
  P("same %d\n", dispatch_get_global_queue(0, 0) == dispatch_get_global_queue(0, 0));
  dispatch_queue_t g = dispatch_get_global_queue(0, 0);
  dispatch_semaphore_t done = sem(0), gate = sem(0);
  pthread_t me = pthread_self();
  __block int off = 0, main_np = -1, blocked_int = -1, blocked_term = -1, blocked_segv = -1;
  dispatch_async(g, ^{
    sigset_t set;
    pthread_sigmask(SIG_BLOCK, NULL, &set);
    blocked_int = sigismember(&set, SIGINT);
    blocked_term = sigismember(&set, SIGTERM);
    blocked_segv = sigismember(&set, SIGSEGV);
    off = !pthread_equal(me, pthread_self());
    main_np = pthread_main_np();
    up(done);
  });
  down(done);
  P("async off thread %d main %d\n", off, main_np);
  P("worker blocks int %d term %d segv %d\n", blocked_int, blocked_term, blocked_segv);
  __block int sync_same = 0;
  dispatch_sync(g, ^{ sync_same = pthread_equal(me, pthread_self()) != 0; });
  P("sync on caller %d\n", sync_same);
  /* Blocked blocks must not stop later ones. */
  for (int i = 0; i < 24; i++) dispatch_async(g, ^{ down(gate); up(done); });
  dispatch_async(g, ^{
    for (int i = 0; i < 24; i++) up(gate);
  });
  int finished = 0;
  for (int i = 0; i < 24; i++) finished += up_to(done, 5000) == 0;
  P("blocked blocks finished %d\n", finished);
}

static char key_a, key_b;
static void finalizer(void *c) { P("finalizer %s\n", (char *)c); }
static void context_dtor(void *c) { P("specific gone %s\n", (char *)c); }

static void s_labels(void) {
  dispatch_queue_t m = dispatch_get_main_queue();
  dispatch_queue_t q = dispatch_queue_create("com.example.q", NULL);
  dispatch_queue_t anon = dispatch_queue_create(NULL, NULL);
  P("main %s\n", dispatch_queue_get_label(m));
  P("queue %s anonymous '%s'\n", dispatch_queue_get_label(q), dispatch_queue_get_label(anon));
  P("current %s\n", dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL));
  dispatch_sync(q, ^{ P("inside %s\n", dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL)); });
  dispatch_queue_set_specific(q, &key_a, "A", context_dtor);
  P("get %s other %d\n", (char *)dispatch_queue_get_specific(q, &key_a),
    dispatch_queue_get_specific(q, &key_b) == NULL);
  P("outside %d\n", dispatch_get_specific(&key_a) == NULL);
  dispatch_sync(q, ^{ P("inside %s\n", (char *)dispatch_get_specific(&key_a)); });
  dispatch_semaphore_t done = sem(0);
  dispatch_async(q, ^{
    P("async %s\n", (char *)dispatch_get_specific(&key_a));
    dispatch_assert_queue(q);
    dispatch_assert_queue_not(m);
    up(done);
  });
  down(done);
  dispatch_queue_set_specific(q, &key_a, "B", context_dtor);
  usleep(50000);
  dispatch_set_context(anon, "ctx");
  P("context %s\n", (char *)dispatch_get_context(anon));
  dispatch_set_finalizer_f(anon, finalizer);
  dispatch_release(anon);
  usleep(100000);
}

static void add_one(void *c) { __sync_fetch_and_add((int *)c, 1); }
static void s_functions(void) {
  dispatch_queue_t q = dispatch_queue_create("f", NULL);
  static int n;
  dispatch_async_f(q, &n, add_one);
  dispatch_sync_f(q, &n, add_one);
  P("two %d\n", n);
  dispatch_barrier_async_f(q, &n, add_one);
  dispatch_barrier_sync_f(q, &n, add_one);
  P("four %d\n", n);
  dispatch_async_and_wait(q, ^{ n++; });
  P("five %d\n", n);
  dispatch_block_t b = dispatch_block_create(0, ^{ n += 10; });
  dispatch_async(q, b);
  dispatch_sync(q, ^{});
  b();
  Block_release(b);
  P("block_create %d\n", n);
}

static void s_suspend(void) {
  dispatch_queue_t q = dispatch_queue_create("s", NULL);
  __block int ran = 0;
  dispatch_suspend(q);
  dispatch_async(q, ^{ ran++; });
  usleep(50000);
  P("suspended ran %d\n", ran);
  dispatch_suspend(q);
  dispatch_resume(q);
  usleep(50000);
  P("once resumed ran %d\n", ran);
  dispatch_resume(q);
  usleep(50000);
  P("twice resumed ran %d\n", ran);
  dispatch_queue_attr_t attr = dispatch_queue_attr_make_initially_inactive(DISPATCH_QUEUE_SERIAL);
  dispatch_queue_t i = dispatch_queue_create("i", attr);
  dispatch_async(i, ^{ ran++; });
  usleep(50000);
  P("inactive ran %d\n", ran);
  dispatch_activate(i);
  usleep(50000);
  P("activated ran %d\n", ran);
  dispatch_queue_t c = dispatch_queue_create(
      "c", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_CONCURRENT, QOS_CLASS_UTILITY, 0));
  dispatch_semaphore_t a = sem(0), b = sem(0);
  __block long met = -1;
  dispatch_async(c, ^{ up(a); met = up_to(b, 2000); up(a); });
  dispatch_async(c, ^{ up(b); });
  down(a);
  down(a);
  P("qos attr stays concurrent %ld\n", met);
}

static void s_target(void) {
  dispatch_queue_t low = dispatch_queue_create("low", NULL);
  dispatch_queue_t a = dispatch_queue_create_with_target("a", NULL, low);
  dispatch_queue_t b = dispatch_queue_create("b", NULL);
  dispatch_set_target_queue(b, low);
  __block int running = 0, most = 0, total = 0;
  void (^work)(void) = ^{
    int now = __sync_add_and_fetch(&running, 1);
    if (now > most) most = now;
    usleep(2000);
    total++;
    __sync_sub_and_fetch(&running, 1);
  };
  for (int i = 0; i < 10; i++) {
    dispatch_async(a, work);
    dispatch_async(b, work);
  }
  dispatch_sync(a, ^{});
  dispatch_sync(b, ^{});
  P("total %d most at once %d\n", total, most);
}

static void s_group(void) {
  dispatch_queue_t g = dispatch_get_global_queue(0, 0);
  dispatch_group_t group = dispatch_group_create();
  P("empty wait %ld\n", dispatch_group_wait(group, DISPATCH_TIME_NOW));
  __block int n = 0;
  for (int i = 0; i < 20; i++)
    dispatch_group_async(group, g, ^{ usleep(2000); __sync_fetch_and_add(&n, 1); });
  long r = dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
  P("wait %ld done %d\n", r, n);
  dispatch_group_enter(group);
  struct timeval start;
  gettimeofday(&start, NULL);
  r = dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 60000000));
  long waited = ms_since(&start);
  P("busy %d waited %d\n", r != 0, waited >= 55 && waited < 500);
  dispatch_semaphore_t done = sem(0);
  __block int seen = -1;
  dispatch_group_async(group, g, ^{ usleep(20000); n = 100; });
  dispatch_group_notify(group, g, ^{ seen = n; up(done); });
  P("not yet %d\n", up_to(done, 60) != 0);
  dispatch_group_leave(group);
  P("notified %ld saw %d\n", up_to(done, 2000), seen);
  dispatch_group_notify(group, g, ^{ up(done); });
  P("notify empty %ld\n", up_to(done, 2000));
  static int f;
  dispatch_group_async_f(group, g, &f, add_one);
  dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
  dispatch_group_notify_f(group, g, &f, add_one);
  usleep(50000);
  P("functions %d\n", f);
  dispatch_release(group);
}

static void s_apply(void) {
  static int hits[200];
  __block int off = 0;
  pthread_t me = pthread_self();
  dispatch_semaphore_t a = sem(0), b = sem(0);
  __block long met = -1;
  dispatch_apply(200, dispatch_get_global_queue(0, 0), ^(size_t i) { hits[i]++; });
  int once = 0;
  for (int i = 0; i < 200; i++) once += hits[i] == 1;
  P("global once %d\n", once);
  dispatch_apply(2, dispatch_get_global_queue(0, 0), ^(size_t i) {
    if (i == 0) { up(a); met = up_to(b, 2000); }
    else { up(b); (void)up_to(a, 2000); }
  });
  P("parallel %ld\n", met);
  static char order[16];
  __block int n = 0;
  dispatch_queue_t q = dispatch_queue_create("a", NULL);
  dispatch_apply(8, q, ^(size_t i) {
    order[n++] = (char)('0' + i);
    off += !pthread_equal(me, pthread_self());
  });
  P("serial %s off thread %d\n", order, off);
  dispatch_apply(0, q, ^(size_t i) { P("never %zu\n", i); });
  dispatch_apply(3, DISPATCH_APPLY_AUTO, ^(size_t i) { __sync_fetch_and_add(&hits[i], 1); });
  P("auto %d %d %d\n", hits[0], hits[1], hits[2]);
}

static void s_nested(void) {
  dispatch_queue_t q = dispatch_queue_create("n", NULL);
  dispatch_queue_t other = dispatch_queue_create("o", NULL);
  dispatch_semaphore_t done = sem(0);
  dispatch_async(q, ^{
    dispatch_async(q, ^{ P("second\n"); up(done); });
    dispatch_sync(other, ^{ P("other\n"); });
    P("first\n");
  });
  down(done);
}

static void s_main(void) {
  dispatch_queue_t m = dispatch_get_main_queue();
  pthread_t me = pthread_self();
  dispatch_async(m, ^{
    P("one, same thread %d main_np %d\n", pthread_equal(me, pthread_self()) != 0, pthread_main_np());
  });
  usleep(30000);
  P("before dispatch_main\n");
  dispatch_async(dispatch_get_global_queue(0, 0), ^{
    dispatch_sync(m, ^{ P("sync from worker, main_np %d\n", pthread_main_np()); });
    dispatch_async(m, ^{
      dispatch_queue_t q = dispatch_queue_create("t", NULL);
      dispatch_set_target_queue(q, m);
      dispatch_async(q, ^{
        P("targeted, main_np %d\n", pthread_main_np());
        finish();
      });
    });
  });
  dispatch_main();
}

static void s_sync_self(void) {
  dispatch_queue_t q = dispatch_queue_create("x", NULL);
  dispatch_sync(q, ^{ dispatch_sync(q, ^{}); });
}
static void s_sync_main(void) { dispatch_sync(dispatch_get_main_queue(), ^{}); }
static void s_group_unbalanced(void) { dispatch_group_leave(dispatch_group_create()); }
static void s_assert_fails(void) { dispatch_assert_queue(dispatch_get_main_queue()); dispatch_assert_queue(dispatch_queue_create("z", NULL)); }

int main(void) {
  printf("{\n  \"dispatch\": [");
  run("blocks", s_blocks, 5);
  run("serial", s_serial, 10);
  run("concurrent", s_concurrent, 10);
  run("global", s_global, 20);
  run("labels", s_labels, 10);
  run("functions", s_functions, 5);
  run("suspend", s_suspend, 10);
  run("target", s_target, 10);
  run("group", s_group, 10);
  run("apply", s_apply, 10);
  run("nested", s_nested, 5);
  run("main-queue", s_main, 5);
  run("sync-self", s_sync_self, 3);
  run("sync-main-from-main", s_sync_main, 3);
  run("group-unbalanced", s_group_unbalanced, 3);
  run("assert-queue-fails", s_assert_fails, 3);
  printf("\n  ]\n}\n");
  return 0;
}
