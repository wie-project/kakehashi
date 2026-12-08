/* Oracle scenario (pthreads): thread life cycle, identity, attributes, names,
 * cancel state, scheduling queries and pthread_once. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
static void run(const char *name, void (*fn)(void), unsigned limit) {
  static int first = 1;
  int p[2];
  if (pipe(p) != 0) exit(1);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    close(p[0]);
    alarm(limit);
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

static void *ret_arg(void *a) { return a; }
static void *exit_arg(void *a) { pthread_exit(a); }
static void *sleep_then(void *a) { usleep(50000); return a; }

static void s_join(void) {
  pthread_t t;
  void *v = NULL;
  P("create %d\n", pthread_create(&t, NULL, ret_arg, (void *)7));
  int rc = pthread_join(t, &v);
  P("join %d %ld\n", rc, (long)v);
  P("join again %d\n", pthread_join(t, &v));
  P("detach joined %d\n", pthread_detach(t));
  pthread_create(&t, NULL, exit_arg, (void *)9);
  rc = pthread_join(t, NULL);
  P("join no value %d\n", rc);
  pthread_create(&t, NULL, exit_arg, (void *)11);
  rc = pthread_join(t, &v);
  P("exit value %d %ld\n", rc, (long)v);
  P("join self %d\n", pthread_join(pthread_self(), NULL));
}

static void s_detach(void) {
  pthread_t t;
  pthread_create(&t, NULL, sleep_then, NULL);
  P("detach %d\n", pthread_detach(t));
  P("detach again %d\n", pthread_detach(t));
  P("join detached %d\n", pthread_join(t, NULL));
  usleep(150000);
  P("join gone %d\n", pthread_join(t, NULL));
  P("detach gone %d\n", pthread_detach(t));
}

static void s_many_detached(void) {
  pthread_attr_t a;
  pthread_attr_init(&a);
  pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&a, 64 * 1024 * 1024);
  int failed = 0;
  for (int i = 0; i < 400; i++) {
    pthread_t t;
    if (pthread_create(&t, &a, ret_arg, NULL) != 0) failed++;
    if (i % 8 == 7) usleep(2000);
  }
  usleep(200000);
  P("failed %d\n", failed);
}

static pthread_t main_thread;
static void *identity(void *a) {
  uint64_t by_null = 0, by_self = 0, of_main = 0;
  P("equal main %d\n", pthread_equal(pthread_self(), main_thread) != 0);
  P("main_np %d\n", pthread_main_np());
  int r1 = pthread_threadid_np(NULL, &by_null);
  int r2 = pthread_threadid_np(pthread_self(), &by_self);
  pthread_threadid_np(main_thread, &of_main);
  P("threadid %d %d same %d nonzero %d differs from main %d\n", r1, r2, by_null == by_self,
    by_null != 0, by_null != of_main);
  P("mach port nonzero %d differs %d\n", pthread_mach_thread_np(pthread_self()) != 0,
    pthread_mach_thread_np(pthread_self()) != pthread_mach_thread_np(main_thread));
  return a;
}

static void s_identity(void) {
  main_thread = pthread_self();
  uint64_t a = 0, b = 0;
  P("main_np %d\n", pthread_main_np());
  P("threadid null %d\n", pthread_threadid_np(NULL, &a));
  pthread_threadid_np(pthread_self(), &b);
  P("main same %d\n", a == b && a != 0);
  P("equal self %d\n", pthread_equal(pthread_self(), pthread_self()) != 0);
  pthread_t t;
  pthread_create(&t, NULL, identity, NULL);
  pthread_join(t, NULL);
}

struct seen { size_t size; size_t room; int inside; };
static void *stack_facts(void *a) {
  struct seen *s = a;
  char here;
  char *top = pthread_get_stackaddr_np(pthread_self());
  s->size = pthread_get_stacksize_np(pthread_self());
  s->inside = &here < top && &here >= top - s->size;
  return NULL;
}

static void with_stack(const pthread_attr_t *a, const char *label) {
  struct seen s = {0, 0, 0};
  pthread_t t;
  int rc = pthread_create(&t, a, stack_facts, &s);
  if (rc == 0) pthread_join(t, NULL);
  P("%s create %d size %zu inside %d\n", label, rc, s.size, s.inside);
}

static void s_attr(void) {
  pthread_attr_t a;
  int state = -1, policy = -1, inherit = -1, scope = -1;
  size_t size = 0, guard = 0;
  struct sched_param sp = {0};
  P("init %d\n", pthread_attr_init(&a));
  int r = pthread_attr_getdetachstate(&a, &state);
  P("detachstate %d %d\n", r, state);
  r = pthread_attr_getstacksize(&a, &size);
  P("stacksize %d %zu\n", r, size);
  r = pthread_attr_getguardsize(&a, &guard);
  P("guardsize %d %zu\n", r, guard);
  r = pthread_attr_getschedpolicy(&a, &policy);
  P("policy %d %d\n", r, policy);
  r = pthread_attr_getinheritsched(&a, &inherit);
  P("inherit %d %d\n", r, inherit);
  r = pthread_attr_getscope(&a, &scope);
  P("scope %d %d\n", r, scope);
  r = pthread_attr_getschedparam(&a, &sp);
  P("param %d %d\n", r, sp.sched_priority);
  P("stack_min %d\n", (int)PTHREAD_STACK_MIN);
  P("set small %d\n", pthread_attr_setstacksize(&a, 4096));
  P("set odd %d\n", pthread_attr_setstacksize(&a, 100000));
  P("set zero %d\n", pthread_attr_setstacksize(&a, 0));
  P("set min %d\n", pthread_attr_setstacksize(&a, PTHREAD_STACK_MIN));
  P("bad detachstate %d\n", pthread_attr_setdetachstate(&a, 99));
  P("scope process %d\n", pthread_attr_setscope(&a, PTHREAD_SCOPE_PROCESS));
  P("guard set %d\n", pthread_attr_setguardsize(&a, 32768));
  pthread_attr_getguardsize(&a, &guard);
  P("guard now %zu\n", guard);
  pthread_attr_setstacksize(&a, 1 << 20);
  pthread_attr_getstacksize(&a, &size);
  P("stacksize now %zu\n", size);
  with_stack(NULL, "default");
  with_stack(&a, "1M");
  pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
  pthread_attr_getdetachstate(&a, &state);
  P("detachstate now %d\n", state);
  pthread_t t;
  r = pthread_create(&t, &a, sleep_then, NULL);
  P("create detached %d\n", r);
  P("join it %d\n", pthread_join(t, NULL));
  P("destroy %d\n", pthread_attr_destroy(&a));
  P("create destroyed %d\n", pthread_create(&t, &a, ret_arg, NULL));
  P("main stack big %d\n", pthread_get_stacksize_np(pthread_self()) >= 4u << 20);
}

static void *names_thread(void *a) {
  char b[128] = "?";
  int r = pthread_getname_np(pthread_self(), b, sizeof b);
  P("new thread name %d '%s'\n", r, b);
  r = pthread_setname_np("worker one");
  P("set %d\n", r);
  pthread_getname_np(pthread_self(), b, sizeof b);
  P("get '%s'\n", b);
  usleep(100000);
  return a;
}

static void s_names(void) {
  char b[128] = "?";
  int r = pthread_getname_np(pthread_self(), b, sizeof b);
  P("main %d '%s'\n", r, b);
  P("set main %d\n", pthread_setname_np("boss"));
  pthread_getname_np(pthread_self(), b, sizeof b);
  P("main '%s'\n", b);
  char small[4] = "zzz";
  r = pthread_getname_np(pthread_self(), small, sizeof small);
  P("small %d '%s'\n", r, small);
  r = pthread_getname_np(pthread_self(), b, 0);
  P("zero size %d\n", r);
  char l63[64], l64[65];
  memset(l63, 'a', 63);
  l63[63] = 0;
  memset(l64, 'b', 64);
  l64[64] = 0;
  P("63 chars %d\n", pthread_setname_np(l63));
  P("64 chars %d\n", pthread_setname_np(l64));
  pthread_getname_np(pthread_self(), b, sizeof b);
  P("kept length %zu first %c\n", strlen(b), b[0]);
  pthread_t t;
  pthread_create(&t, NULL, names_thread, NULL);
  usleep(40000);
  pthread_getname_np(t, b, sizeof b);
  P("seen from main '%s'\n", b);
  pthread_join(t, NULL);
}

static void s_cancel_state(void) {
  int old = -1;
  P("enable %d disable %d deferred %d async %d\n", PTHREAD_CANCEL_ENABLE, PTHREAD_CANCEL_DISABLE,
    PTHREAD_CANCEL_DEFERRED, PTHREAD_CANCEL_ASYNCHRONOUS);
  int r = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old);
  P("state %d old %d\n", r, old);
  r = pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &old);
  P("state %d old %d\n", r, old);
  r = pthread_setcancelstate(12345, &old);
  P("bad state %d\n", r);
  r = pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, &old);
  P("type %d old %d\n", r, old);
  r = pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &old);
  P("type %d old %d\n", r, old);
  r = pthread_setcanceltype(12345, &old);
  P("bad type %d\n", r);
}

static void s_sched(void) {
  struct sched_param sp = {0};
  int policy = -1;
  int r = pthread_getschedparam(pthread_self(), &policy, &sp);
  P("getschedparam %d policy %d prio %d\n", r, policy, sp.sched_priority);
  P("other %d fifo %d rr %d\n", SCHED_OTHER, SCHED_FIFO, SCHED_RR);
  P("min %d max %d\n", sched_get_priority_min(SCHED_OTHER), sched_get_priority_max(SCHED_OTHER));
  P("setschedparam same %d\n", pthread_setschedparam(pthread_self(), policy, &sp));
  P("concurrency %d\n", pthread_getconcurrency());
  P("set concurrency %d\n", pthread_setconcurrency(4));
  P("concurrency %d\n", pthread_getconcurrency());
  P("negative %d\n", pthread_setconcurrency(-1));
  P("yield %d\n", sched_yield());
}

static int once_runs;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static void once_fn(void) { usleep(20000); __sync_fetch_and_add(&once_runs, 1); }
static void *once_thread(void *a) {
  int r = pthread_once(&once, once_fn);
  return (void *)(long)(r == 0 && once_runs == 1);
}

static void s_once(void) {
  pthread_t t[8];
  int good = 0;
  for (int i = 0; i < 8; i++) pthread_create(&t[i], NULL, once_thread, NULL);
  for (int i = 0; i < 8; i++) {
    void *v;
    pthread_join(t[i], &v);
    good += (int)(long)v;
  }
  int r = pthread_once(&once, once_fn);
  P("runs %d saw it done %d again %d\n", once_runs, good, r);
}

int main(void) {
  printf("{\n  \"pthreads\": [");
  run("join", s_join, 5);
  run("detach", s_detach, 5);
  run("many-detached", s_many_detached, 20);
  run("identity", s_identity, 5);
  run("attr", s_attr, 5);
  run("names", s_names, 5);
  run("cancel-state", s_cancel_state, 5);
  run("sched", s_sched, 5);
  run("once", s_once, 5);
  printf("\n  ]\n}\n");
  return 0;
}
