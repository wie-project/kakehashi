/* Oracle scenario (locks): mutex types and misuse, condition variables, rwlocks,
 * os_unfair_lock, Mach and dispatch semaphores, dispatch_once. */
#define _DARWIN_C_SOURCE
#include <dispatch/dispatch.h>
#include <errno.h>
#include <mach/mach.h>
#include <mach/semaphore.h>
#include <mach/task.h>
#include <os/lock.h>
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

static long ms_since(const struct timeval *a) {
  struct timeval b;
  gettimeofday(&b, NULL);
  return (b.tv_sec - a->tv_sec) * 1000 + (b.tv_usec - a->tv_usec) / 1000;
}

/* Run `fn` on another thread and return its result. */
struct call { int (*fn)(void *); void *arg; int result; };
static void *call_thread(void *a) {
  struct call *c = a;
  c->result = c->fn(c->arg);
  return NULL;
}
static int elsewhere(int (*fn)(void *), void *arg) {
  struct call c = {fn, arg, -999};
  pthread_t t;
  pthread_create(&t, NULL, call_thread, &c);
  pthread_join(t, NULL);
  return c.result;
}
static int try_m(void *m) {
  int r = pthread_mutex_trylock(m);
  if (r == 0) pthread_mutex_unlock(m);
  return r;
}
static int unlock_m(void *m) { return pthread_mutex_unlock(m); }

static void make(pthread_mutex_t *m, int type) {
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_settype(&a, type);
  pthread_mutex_init(m, &a);
  pthread_mutexattr_destroy(&a);
}

static void exercise(pthread_mutex_t *m, int relock) {
  int a = pthread_mutex_lock(m);
  int b = pthread_mutex_trylock(m);
  P("lock %d trylock %d other %d\n", a, b, elsewhere(try_m, m));
  if (b == 0) pthread_mutex_unlock(m);
  if (relock) {
    a = pthread_mutex_lock(m);
    P("relock %d\n", a);
    if (a == 0) pthread_mutex_unlock(m);
  }
  P("destroy held %d\n", pthread_mutex_destroy(m));
  P("unlock by other %d\n", elsewhere(unlock_m, m));
  a = pthread_mutex_unlock(m);
  P("unlock %d\n", a);
  P("unlock unheld %d\n", pthread_mutex_unlock(m));
}

static void s_mutex_normal(void) {
  pthread_mutex_t m;
  P("init %d\n", pthread_mutex_init(&m, NULL));
  exercise(&m, 0);
}
static void s_mutex_errorcheck(void) {
  pthread_mutex_t m;
  make(&m, PTHREAD_MUTEX_ERRORCHECK);
  exercise(&m, 1);
  P("destroy %d\n", pthread_mutex_destroy(&m));
  P("lock destroyed %d\n", pthread_mutex_lock(&m));
}
static void s_mutex_recursive(void) {
  pthread_mutex_t m;
  make(&m, PTHREAD_MUTEX_RECURSIVE);
  int a = pthread_mutex_lock(&m), b = pthread_mutex_lock(&m), c = pthread_mutex_trylock(&m);
  P("lock %d %d %d other %d\n", a, b, c, elsewhere(try_m, &m));
  a = pthread_mutex_unlock(&m);
  b = pthread_mutex_unlock(&m);
  P("unlock %d %d other %d\n", a, b, elsewhere(try_m, &m));
  P("unlock by other %d\n", elsewhere(unlock_m, &m));
  a = pthread_mutex_unlock(&m);
  P("unlock %d other %d\n", a, elsewhere(try_m, &m));
  P("unlock unheld %d\n", pthread_mutex_unlock(&m));
}

static pthread_mutex_t st_normal = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t st_check = PTHREAD_ERRORCHECK_MUTEX_INITIALIZER;
static pthread_mutex_t st_rec = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;
static void s_mutex_static(void) {
  int a = pthread_mutex_lock(&st_normal);
  P("normal %d trylock %d\n", a, pthread_mutex_trylock(&st_normal));
  a = pthread_mutex_lock(&st_check);
  P("errorcheck %d relock %d\n", a, pthread_mutex_lock(&st_check));
  a = pthread_mutex_lock(&st_rec);
  P("recursive %d relock %d\n", a, pthread_mutex_lock(&st_rec));
}
static void s_mutex_relock_normal(void) {
  pthread_mutex_t m;
  pthread_mutex_init(&m, NULL);
  pthread_mutex_lock(&m);
  pthread_mutex_lock(&m);
}
static void s_mutexattr(void) {
  pthread_mutexattr_t a;
  int type = -1, shared = -1;
  P("init %d\n", pthread_mutexattr_init(&a));
  int r = pthread_mutexattr_gettype(&a, &type);
  P("gettype %d %d\n", r, type);
  P("bad type %d\n", pthread_mutexattr_settype(&a, 99));
  r = pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
  pthread_mutexattr_gettype(&a, &type);
  P("recursive %d %d\n", r, type);
  r = pthread_mutexattr_getpshared(&a, &shared);
  P("getpshared %d %d\n", r, shared);
  P("shared %d bad %d\n", pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED),
    pthread_mutexattr_setpshared(&a, 99));
  P("destroy %d\n", pthread_mutexattr_destroy(&a));
  pthread_mutex_t m;
  P("init with destroyed %d\n", pthread_mutex_init(&m, &a));
  pthread_condattr_t c;
  P("condattr init %d\n", pthread_condattr_init(&c));
  r = pthread_condattr_getpshared(&c, &shared);
  P("getpshared %d %d\n", r, shared);
  P("shared %d bad %d\n", pthread_condattr_setpshared(&c, PTHREAD_PROCESS_PRIVATE),
    pthread_condattr_setpshared(&c, 99));
  P("destroy %d\n", pthread_condattr_destroy(&c));
}

static pthread_mutex_t cm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int waiting, woken, go;
static void *waiter(void *a) {
  (void)a;
  pthread_mutex_lock(&cm);
  waiting++;
  while (!go) pthread_cond_wait(&cv, &cm);
  woken++;
  pthread_mutex_unlock(&cm);
  return NULL;
}
static void *one_shot(void *a) {
  (void)a;
  pthread_mutex_lock(&cm);
  waiting++;
  pthread_cond_wait(&cv, &cm);
  woken++;
  pthread_mutex_unlock(&cm);
  return NULL;
}
static void gather(int n) {
  for (;;) {
    pthread_mutex_lock(&cm);
    int w = waiting;
    pthread_mutex_unlock(&cm);
    if (w == n) break;
    usleep(1000);
  }
}
static void s_cond_wake(void) {
  pthread_t t[4];
  for (int i = 0; i < 4; i++) pthread_create(&t[i], NULL, one_shot, NULL);
  gather(4);
  P("signal %d\n", pthread_cond_signal(&cv));
  usleep(80000);
  P("woken at least one %d not all %d\n", woken >= 1, woken < 4);
  P("broadcast %d\n", pthread_cond_broadcast(&cv));
  for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
  P("woken %d\n", woken);
  waiting = woken = 0;
  for (int i = 0; i < 4; i++) pthread_create(&t[i], NULL, waiter, NULL);
  gather(4);
  pthread_mutex_lock(&cm);
  go = 1;
  pthread_cond_broadcast(&cv);
  pthread_mutex_unlock(&cm);
  for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
  P("predicate woken %d\n", woken);
  P("signal nobody %d destroy %d\n", pthread_cond_signal(&cv), pthread_cond_destroy(&cv));
  P("signal destroyed %d\n", pthread_cond_signal(&cv));
}

static void s_cond_timed(void) {
  struct timeval start;
  struct timespec past = {1, 0}, bad = {0, 2000000000}, rel = {0, 60000000};
  pthread_mutex_lock(&cm);
  P("past %d\n", pthread_cond_timedwait(&cv, &cm, &past));
  P("held after %d\n", elsewhere(try_m, &cm));
  P("bad nsec %d\n", pthread_cond_timedwait(&cv, &cm, &bad));
  gettimeofday(&start, NULL);
  struct timespec until = {start.tv_sec, start.tv_usec * 1000 + 60000000};
  if (until.tv_nsec >= 1000000000) { until.tv_sec++; until.tv_nsec -= 1000000000; }
  int r;
  while ((r = pthread_cond_timedwait(&cv, &cm, &until)) == 0) {}
  long ms = ms_since(&start);
  P("absolute %d waited %d\n", r, ms >= 55 && ms < 500);
  gettimeofday(&start, NULL);
  r = pthread_cond_timedwait_relative_np(&cv, &cm, &rel);
  ms = ms_since(&start);
  P("relative %d waited %d\n", r, ms >= 55 && ms < 500);
  rel.tv_nsec = 0;
  P("relative zero %d\n", pthread_cond_timedwait_relative_np(&cv, &cm, &rel));
  pthread_mutex_unlock(&cm);
  pthread_mutex_t m;
  make(&m, PTHREAD_MUTEX_ERRORCHECK);
  rel.tv_nsec = 1000000;
  P("unheld errorcheck %d\n", pthread_cond_timedwait_relative_np(&cv, &m, &rel));
}

static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static int try_rd(void *l) {
  int r = pthread_rwlock_tryrdlock(l);
  if (r == 0) pthread_rwlock_unlock(l);
  return r;
}
static int try_wr(void *l) {
  int r = pthread_rwlock_trywrlock(l);
  if (r == 0) pthread_rwlock_unlock(l);
  return r;
}
static void probe_rw(pthread_rwlock_t *l) {
  int a = pthread_rwlock_rdlock(l);
  P("rd %d other rd %d wr %d\n", a, elsewhere(try_rd, l), elsewhere(try_wr, l));
  a = pthread_rwlock_rdlock(l);
  P("rd again %d\n", a);
  a = pthread_rwlock_unlock(l);
  P("unlock %d other wr %d\n", a, elsewhere(try_wr, l));
  a = pthread_rwlock_unlock(l);
  P("unlock %d other wr %d\n", a, elsewhere(try_wr, l));
  a = pthread_rwlock_wrlock(l);
  P("wr %d other rd %d wr %d\n", a, elsewhere(try_rd, l), elsewhere(try_wr, l));
  P("own tryrd %d trywr %d\n", pthread_rwlock_tryrdlock(l), pthread_rwlock_trywrlock(l));
  P("own wr %d\n", pthread_rwlock_wrlock(l));
  P("own rd %d\n", pthread_rwlock_rdlock(l));
  a = pthread_rwlock_unlock(l);
  P("unlock %d other wr %d\n", a, elsewhere(try_wr, l));
  P("unlock unheld %d\n", pthread_rwlock_unlock(l));
}
static void s_rw_static(void) { probe_rw(&rw); }
static void s_rw_init(void) {
  pthread_rwlock_t l;
  P("init %d\n", pthread_rwlock_init(&l, NULL));
  probe_rw(&l);
  P("destroy %d\n", pthread_rwlock_destroy(&l));
  P("rd destroyed %d\n", pthread_rwlock_rdlock(&l));
}

static int writer_in, readers_in;
static void *writer(void *a) {
  (void)a;
  pthread_rwlock_wrlock(&rw);
  writer_in = 1;
  usleep(30000);
  pthread_rwlock_unlock(&rw);
  return NULL;
}
static void *late_reader(void *a) {
  (void)a;
  pthread_rwlock_rdlock(&rw);
  readers_in = writer_in;
  pthread_rwlock_unlock(&rw);
  return NULL;
}
static void s_rw_waiting_writer(void) {
  pthread_t w, r;
  pthread_rwlock_rdlock(&rw);
  pthread_create(&w, NULL, writer, NULL);
  usleep(30000);
  P("writer waits %d\n", writer_in == 0);
  P("tryrd with writer waiting %d\n", elsewhere(try_rd, &rw));
  pthread_create(&r, NULL, late_reader, NULL);
  usleep(30000);
  pthread_rwlock_unlock(&rw);
  pthread_join(w, NULL);
  pthread_join(r, NULL);
  P("writer ran %d reader came after %d\n", writer_in, readers_in);
}

static long counter;
static pthread_mutex_t hm = PTHREAD_MUTEX_INITIALIZER;
static os_unfair_lock hu = OS_UNFAIR_LOCK_INIT;
static pthread_rwlock_t hw = PTHREAD_RWLOCK_INITIALIZER;
static void *hammer(void *a) {
  long kind = (long)a;
  for (int i = 0; i < 20000; i++) {
    if (kind == 0) pthread_mutex_lock(&hm);
    else if (kind == 1) os_unfair_lock_lock(&hu);
    else pthread_rwlock_wrlock(&hw);
    counter++;
    if (kind == 0) pthread_mutex_unlock(&hm);
    else if (kind == 1) os_unfair_lock_unlock(&hu);
    else pthread_rwlock_unlock(&hw);
  }
  return NULL;
}
static void s_contention(void) {
  for (long kind = 0; kind < 3; kind++) {
    pthread_t t[8];
    counter = 0;
    for (int i = 0; i < 8; i++) pthread_create(&t[i], NULL, hammer, (void *)kind);
    for (int i = 0; i < 8; i++) pthread_join(t[i], NULL);
    P("kind %ld total %ld\n", kind, counter);
  }
}

static int try_u(void *l) {
  bool ok = os_unfair_lock_trylock(l);
  if (ok) os_unfair_lock_unlock(l);
  return ok;
}
static void s_unfair(void) {
  os_unfair_lock l = OS_UNFAIR_LOCK_INIT;
  os_unfair_lock_lock(&l);
  P("other %d own %d\n", elsewhere(try_u, &l), os_unfair_lock_trylock(&l));
  os_unfair_lock_assert_owner(&l);
  os_unfair_lock_unlock(&l);
  os_unfair_lock_assert_not_owner(&l);
  P("free %d\n", elsewhere(try_u, &l));
}

static semaphore_t ms;
static void *mach_waiter(void *a) {
  (void)a;
  return (void *)(long)semaphore_wait(ms);
}
static void s_mach_semaphore(void) {
  mach_timespec_t none = {0, 0}, some = {0, 60000000};
  struct timeval start;
  P("create %d\n", semaphore_create(mach_task_self(), &ms, SYNC_POLICY_FIFO, 2));
  int a = semaphore_wait(ms), b = semaphore_wait(ms);
  P("wait %d %d\n", a, b);
  P("empty %d\n", semaphore_timedwait(ms, none));
  gettimeofday(&start, NULL);
  int r = semaphore_timedwait(ms, some);
  long ms_waited = ms_since(&start);
  P("timed %d waited %d\n", r, ms_waited >= 55 && ms_waited < 500);
  a = semaphore_signal(ms);
  b = semaphore_timedwait(ms, none);
  P("signal %d take %d\n", a, b);
  P("signal_all %d\n", semaphore_signal_all(ms));
  P("nothing stored %d\n", semaphore_timedwait(ms, none));
  pthread_t t[3];
  for (int i = 0; i < 3; i++) pthread_create(&t[i], NULL, mach_waiter, NULL);
  usleep(50000);
  P("signal_all %d\n", semaphore_signal_all(ms));
  for (int i = 0; i < 3; i++) {
    void *v;
    pthread_join(t[i], &v);
    P("woke %ld\n", (long)v);
  }
  P("nothing stored %d\n", semaphore_timedwait(ms, none));
  pthread_create(&t[0], NULL, mach_waiter, NULL);
  usleep(50000);
  P("destroy %d\n", semaphore_destroy(mach_task_self(), ms));
  void *v;
  pthread_join(t[0], &v);
  P("waiter got %ld\n", (long)v);
  P("after destroy wait %d signal %d destroy %d\n", semaphore_wait(ms), semaphore_signal(ms),
    semaphore_destroy(mach_task_self(), ms));
  semaphore_t x;
  P("negative %d\n", semaphore_create(mach_task_self(), &x, SYNC_POLICY_FIFO, -1));
  int made = 0;
  static semaphore_t many[600];
  for (int i = 0; i < 600; i++) made += semaphore_create(mach_task_self(), &many[i], 0, 0) == 0;
  P("six hundred %d\n", made);
}

static dispatch_semaphore_t ds;
static void *ds_waiter(void *a) {
  (void)a;
  return (void *)(long)dispatch_semaphore_wait(ds, DISPATCH_TIME_FOREVER);
}
static void s_dispatch_semaphore(void) {
  struct timeval start;
  ds = dispatch_semaphore_create(0);
  dispatch_semaphore_t other = dispatch_semaphore_create(2);
  P("made %d %d\n", ds != NULL, other != NULL && other != ds);
  P("negative %d\n", dispatch_semaphore_create(-1) == NULL);
  P("empty now %d\n", dispatch_semaphore_wait(ds, DISPATCH_TIME_NOW) != 0);
  long a = dispatch_semaphore_wait(other, DISPATCH_TIME_NOW);
  long b = dispatch_semaphore_wait(other, DISPATCH_TIME_NOW);
  long c = dispatch_semaphore_wait(other, DISPATCH_TIME_NOW);
  P("two units %d %d %d\n", a == 0, b == 0, c != 0);
  gettimeofday(&start, NULL);
  long r = dispatch_semaphore_wait(ds, dispatch_time(DISPATCH_TIME_NOW, 60000000));
  long ms_waited = ms_since(&start);
  P("timed %d waited %d\n", r != 0, ms_waited >= 55 && ms_waited < 500);
  gettimeofday(&start, NULL);
  r = dispatch_semaphore_wait(ds, dispatch_walltime(NULL, 60000000));
  ms_waited = ms_since(&start);
  P("wall %d waited %d\n", r != 0, ms_waited >= 55 && ms_waited < 500);
  P("signal nobody %ld\n", dispatch_semaphore_signal(ds));
  P("take %ld\n", dispatch_semaphore_wait(ds, DISPATCH_TIME_NOW));
  pthread_t t;
  pthread_create(&t, NULL, ds_waiter, NULL);
  usleep(50000);
  P("signal waiter %d\n", dispatch_semaphore_signal(ds) != 0);
  void *v;
  pthread_join(t, &v);
  P("waiter got %ld\n", (long)v);
  P("forever is all ones %d now is zero %d\n", DISPATCH_TIME_FOREVER == ~0ull, DISPATCH_TIME_NOW == 0);
  P("later is later %d\n", dispatch_time(DISPATCH_TIME_NOW, 2000000000) >
                               dispatch_time(DISPATCH_TIME_NOW, 1000000000));
  P("forever stays %d\n", dispatch_time(DISPATCH_TIME_FOREVER, 5) == DISPATCH_TIME_FOREVER);
  /* Releasing a semaphore below its starting value traps, so give back. */
  dispatch_semaphore_signal(other);
  dispatch_semaphore_signal(other);
  dispatch_release(ds);
  dispatch_release(other);
}

static dispatch_once_t token, token_f;
static int blocks, funcs;
static void once_f(void *c) { usleep(20000); funcs += *(int *)c; }
static void *once_thread(void *a) {
  static int step = 1;
  dispatch_once(&token, ^{
    usleep(20000);
    __sync_fetch_and_add(&blocks, 1);
  });
  int saw = blocks == 1;
  dispatch_once_f(&token_f, &step, once_f);
  (void)a;
  return (void *)(long)(saw && funcs == 1);
}
static void s_dispatch_once(void) {
  pthread_t t[8];
  int good = 0;
  for (int i = 0; i < 8; i++) pthread_create(&t[i], NULL, once_thread, NULL);
  for (int i = 0; i < 8; i++) {
    void *v;
    pthread_join(t[i], &v);
    good += (int)(long)v;
  }
  P("blocks %d funcs %d saw %d\n", blocks, funcs, good);
}

int main(void) {
  printf("{\n  \"locks\": [");
  run("mutex-normal", s_mutex_normal, 5);
  run("mutex-errorcheck", s_mutex_errorcheck, 5);
  run("mutex-recursive", s_mutex_recursive, 5);
  run("mutex-static", s_mutex_static, 5);
  run("mutex-relock-normal", s_mutex_relock_normal, 1);
  run("mutexattr", s_mutexattr, 5);
  run("cond-wake", s_cond_wake, 5);
  run("cond-timed", s_cond_timed, 5);
  run("rwlock-static", s_rw_static, 5);
  run("rwlock-init", s_rw_init, 5);
  run("rwlock-waiting-writer", s_rw_waiting_writer, 5);
  run("contention", s_contention, 30);
  run("unfair-lock", s_unfair, 5);
  run("mach-semaphore", s_mach_semaphore, 10);
  run("dispatch-semaphore", s_dispatch_semaphore, 10);
  run("dispatch-once", s_dispatch_once, 5);
  printf("\n  ]\n}\n");
  return 0;
}
