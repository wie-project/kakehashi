/* Oracle scenario (dsource): dispatch_after and dispatch sources (timer,
 * data, read, write, signal). */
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
  static int p[2];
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
#define MS(n) ((uint64_t)(n) * 1000000)

static void note(void *c) { P("function after\n"); up((dispatch_semaphore_t)c); }
static void s_after(void) {
  dispatch_queue_t q = dispatch_queue_create("a", NULL);
  dispatch_semaphore_t done = sem(0);
  struct timeval start;
  gettimeofday(&start, NULL);
  __block long waited = 0;
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, MS(120)), q, ^{ P("late\n"); up(done); });
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, MS(60)), q, ^{
    waited = ms_since(&start);
    P("early\n");
    up(done);
  });
  dispatch_after(DISPATCH_TIME_NOW, q, ^{ P("now\n"); up(done); });
  down(done);
  down(done);
  down(done);
  P("waited %d\n", waited >= 55 && waited < 500);
  dispatch_after_f(dispatch_walltime(NULL, MS(20)), q, done, note);
  down(done);
}

static void s_timer(void) {
  dispatch_queue_t q = dispatch_queue_create("t", NULL);
  dispatch_semaphore_t done = sem(0);
  dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
  __block int fired = 0;
  __block unsigned long data = 0;
  struct timeval start;
  dispatch_source_set_event_handler(t, ^{
    data = dispatch_source_get_data(t);
    if (++fired == 3) {
      dispatch_source_cancel(t);
      up(done);
    }
  });
  dispatch_source_set_cancel_handler(t, ^{ P("cancel handler\n"); up(done); });
  gettimeofday(&start, NULL);
  dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, MS(40)), MS(30), 0);
  P("not resumed %d\n", up_to(done, 120) != 0 && fired == 0);
  /* Count the time from here: the first start has passed. */
  dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, MS(40)), MS(30), 0);
  gettimeofday(&start, NULL);
  dispatch_resume(t);
  down(done);
  long waited = ms_since(&start);
  down(done);
  P("fired %d data at least one %d waited %d\n", fired, data >= 1, waited >= 50 && waited < 1000);
  P("testcancel %d\n", dispatch_source_testcancel(t) != 0);
  usleep(100000);
  P("stays %d\n", fired);
  dispatch_release(t);

  dispatch_source_t one = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
  __block int n = 0;
  dispatch_source_set_event_handler(one, ^{ n++; up(done); });
  dispatch_source_set_timer(one, DISPATCH_TIME_NOW, DISPATCH_TIME_FOREVER, 0);
  dispatch_activate(one);
  down(done);
  usleep(80000);
  P("one shot %d\n", n);
  dispatch_source_set_timer(one, dispatch_time(DISPATCH_TIME_NOW, MS(10)), DISPATCH_TIME_FOREVER, 0);
  down(done);
  P("rearmed %d\n", n);
  dispatch_source_cancel(one);
}

static void s_coalesce(void) {
  dispatch_queue_t q = dispatch_queue_create("c", NULL);
  dispatch_semaphore_t done = sem(0), gate = sem(0);
  dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
  __block unsigned long first = 0;
  dispatch_source_set_event_handler(t, ^{
    if (!first) {
      first = dispatch_source_get_data(t);
      dispatch_source_cancel(t);
      up(done);
    }
  });
  dispatch_async(q, ^{ down(gate); });
  dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, MS(10)), MS(20), 0);
  dispatch_resume(t);
  usleep(150000);
  up(gate);
  down(done);
  P("timer expirations added up %d\n", first >= 4);

  dispatch_source_t add = dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_ADD, 0, 0, q);
  dispatch_source_t bits = dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_OR, 0, 0, q);
  dispatch_source_set_event_handler(add, ^{ P("add %lu\n", dispatch_source_get_data(add)); up(done); });
  dispatch_source_set_event_handler(bits, ^{ P("or %lu\n", dispatch_source_get_data(bits)); up(done); });
  dispatch_resume(add);
  dispatch_resume(bits);
  dispatch_async(q, ^{ down(gate); });
  dispatch_source_merge_data(add, 2);
  dispatch_source_merge_data(add, 3);
  up(gate);
  down(done);
  dispatch_async(q, ^{ down(gate); });
  dispatch_source_merge_data(bits, 1);
  dispatch_source_merge_data(bits, 5);
  up(gate);
  down(done);
  dispatch_source_merge_data(add, 0);
  P("zero fires %d\n", up_to(done, 100) == 0);
  dispatch_source_merge_data(add, 7);
  down(done);
}

static void s_read(void) {
  static int p[2];
  pipe(p);
  fcntl(p[0], F_SETFL, O_NONBLOCK);
  dispatch_queue_t q = dispatch_queue_create("r", NULL);
  dispatch_semaphore_t done = sem(0);
  dispatch_source_t r = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)p[0], 0, q);
  P("handle %d mask %lu\n", (int)dispatch_source_get_handle(r) == p[0], dispatch_source_get_mask(r));
  dispatch_source_set_event_handler(r, ^{
    unsigned long avail = dispatch_source_get_data(r);
    char b[64] = {0};
    ssize_t n = read(p[0], b, 4);
    P("avail %lu read %zd '%s'\n", avail, n, b);
    if (n == 0) dispatch_source_cancel(r);
    up(done);
  });
  dispatch_source_set_cancel_handler(r, ^{
    close(p[0]);
    P("cancelled\n");
    up(done);
  });
  dispatch_resume(r);
  P("quiet %d\n", up_to(done, 60) != 0);
  write(p[1], "abcdef", 6);
  down(done);
  down(done);
  P("quiet %d\n", up_to(done, 60) != 0);
  close(p[1]);
  down(done);
  down(done);
}

static void s_write(void) {
  static int p[2];
  pipe(p);
  dispatch_queue_t q = dispatch_queue_create("w", NULL);
  dispatch_semaphore_t done = sem(0);
  dispatch_source_t w = dispatch_source_create(DISPATCH_SOURCE_TYPE_WRITE, (uintptr_t)p[1], 0, q);
  __block int n = 0;
  dispatch_source_set_event_handler(w, ^{
    if (n++ == 0) {
      P("writable %d\n", dispatch_source_get_data(w) > 0);
      write(p[1], "x", 1);
      dispatch_source_cancel(w);
      up(done);
    }
  });
  dispatch_resume(w);
  down(done);
  char c = 0;
  read(p[0], &c, 1);
  P("got %c\n", c);
}

static void s_signal(void) {
  dispatch_queue_t q = dispatch_queue_create("s", NULL);
  dispatch_semaphore_t done = sem(0), gate = sem(0);
  signal(SIGUSR1, SIG_IGN);
  dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGUSR1, 0, q);
  __block unsigned long total = 0;
  dispatch_source_set_event_handler(s, ^{
    total += dispatch_source_get_data(s);
    up(done);
  });
  P("handle %d\n", (int)dispatch_source_get_handle(s));
  dispatch_resume(s);
  usleep(50000);
  kill(getpid(), SIGUSR1);
  down(done);
  P("count %lu\n", total);
  /* While the queue is busy; how they add up is not fixed. */
  total = 0;
  dispatch_async(q, ^{ down(gate); });
  kill(getpid(), SIGUSR1);
  usleep(20000);
  kill(getpid(), SIGUSR1);
  usleep(20000);
  up(gate);
  down(done);
  while (up_to(done, 80) == 0) {}
  P("while busy at least one %d at most two %d\n", total >= 1, total <= 2);
  dispatch_source_cancel(s);
  usleep(30000);
  kill(getpid(), SIGUSR1);
  P("after cancel %d\n", up_to(done, 60) != 0);
}

static void s_main_timer(void) {
  dispatch_source_t t =
      dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
  __block int n = 0;
  dispatch_source_set_event_handler(t, ^{
    P("tick %d main_np %d\n", ++n, pthread_main_np());
    if (n == 3) finish();
  });
  dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, MS(10)), MS(10), 0);
  dispatch_resume(t);
  dispatch_main();
}

int main(void) {
  printf("{\n  \"dsource\": [");
  run("after", s_after, 5);
  run("timer", s_timer, 10);
  run("coalesce", s_coalesce, 10);
  run("read", s_read, 10);
  run("write", s_write, 5);
  run("signal", s_signal, 10);
  run("main-timer", s_main_timer, 5);
  printf("\n  ]\n}\n");
  return 0;
}
