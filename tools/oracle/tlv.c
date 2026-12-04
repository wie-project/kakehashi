/* Oracle scenario: thread-local destructors (`_tlv_atexit`, what C++
 * thread_local / Rust thread_local! register) and pthread key destructors,
 * run at thread exit, `pthread_exit` and process exit.
 */
#define _DARWIN_C_SOURCE
#include <mach-o/dyld.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
extern void _tlv_atexit(void (*)(void *), void *);
static int first = 1;
static char self_path[1024];

static void run_self(const char *mode) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  char *argv[] = {self_path, (char *)mode, NULL};
  pid_t pid; int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
  close(p[1]);
  char buf[512] = {0}; size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0; waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", mode, rc);
  for (char *c = buf; *c; c++) { if (*c == '\n') printf("\\n"); else putchar(*c); }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}

static void say(const char *fmt, ...) {
  char b[256]; va_list ap; va_start(ap, fmt);
  int n = vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  if (n > 0) write(1, b, (size_t)n);
}

static void dtor(void *o) { say("dtor %ld\n", (long)o); }
static void dtor_same(void *o) { say("same %d\n", o == (void *)&first); }
static void dtor_nested(void *o) { say("outer %ld\n", (long)o); _tlv_atexit(dtor, (void *)((long)o + 100)); }
static void at_exit(void) { say("atexit\n"); }
static pthread_key_t key;
static void key_dtor(void *o) { say("key %ld\n", (long)o); }

static void *t_two(void *a) { (void)a; _tlv_atexit(dtor, (void *)1); _tlv_atexit(dtor, (void *)2); say("thread body\n"); return (void *)7; }
static void *t_none(void *a) { (void)a; say("thread body\n"); return NULL; }
static void *t_exit(void *a) { (void)a; _tlv_atexit(dtor, (void *)5); pthread_exit((void *)9); }
static void *t_nested(void *a) { (void)a; _tlv_atexit(dtor_nested, (void *)1); return NULL; }
static void *t_key(void *a) { (void)a; pthread_setspecific(key, (void *)3); _tlv_atexit(dtor, (void *)4); return NULL; }
static void *t_key_only(void *a) { (void)a; pthread_setspecific(key, (void *)6); return NULL; }
static void *t_lots(void *a) { (void)a; for (long i = 1; i <= 5; i++) _tlv_atexit(dtor, (void *)i); return NULL; }
static void *t_same_obj(void *a) { (void)a; _tlv_atexit(dtor_same, &first); _tlv_atexit(dtor_same, &first); return NULL; }

static int child_main(const char *m) {
  void *ret = NULL; pthread_t t;
  if (!strcmp(m, "thread_dtors_before_join")) {
    pthread_create(&t, NULL, t_two, NULL); pthread_join(t, &ret);
    say("joined ret=%ld\n", (long)ret); return 0;
  }
  if (!strcmp(m, "thread_without_dtors")) {
    pthread_create(&t, NULL, t_none, NULL); pthread_join(t, &ret); say("joined\n"); return 0;
  }
  if (!strcmp(m, "pthread_exit_runs_dtors")) {
    pthread_create(&t, NULL, t_exit, NULL); pthread_join(t, &ret);
    say("joined ret=%ld\n", (long)ret); return 0;
  }
  if (!strcmp(m, "pthread_exit_does_not_end_process")) {
    pthread_create(&t, NULL, t_exit, NULL); pthread_join(t, &ret);
    say("main still running\n"); return 0;
  }
  if (!strcmp(m, "nested_registration")) {
    pthread_create(&t, NULL, t_nested, NULL); pthread_join(t, NULL); return 0;
  }
  if (!strcmp(m, "key_and_tlv_order")) {
    pthread_key_create(&key, key_dtor);
    pthread_create(&t, NULL, t_key, NULL); pthread_join(t, NULL); return 0;
  }
  if (!strcmp(m, "key_destructor_only")) {
    pthread_key_create(&key, key_dtor);
    pthread_create(&t, NULL, t_key_only, NULL); pthread_join(t, NULL); say("joined\n"); return 0;
  }
  if (!strcmp(m, "five_dtors_order")) {
    pthread_create(&t, NULL, t_lots, NULL); pthread_join(t, NULL); return 0;
  }
  if (!strcmp(m, "same_object_twice")) {
    pthread_create(&t, NULL, t_same_obj, NULL); pthread_join(t, NULL); return 0;
  }
  if (!strcmp(m, "main_thread_return")) {
    atexit(at_exit); _tlv_atexit(dtor, (void *)1); say("main body\n"); return 0;
  }
  if (!strcmp(m, "main_thread_exit")) {
    atexit(at_exit); _tlv_atexit(dtor, (void *)1); say("main body\n"); exit(0);
  }
  if (!strcmp(m, "main_pthread_exit")) {
    atexit(at_exit); _tlv_atexit(dtor, (void *)1); say("main body\n"); pthread_exit(NULL);
  }
  if (!strcmp(m, "main_abort_skips")) {
    _tlv_atexit(dtor, (void *)1); say("main body\n"); _exit(0);
  }
  if (!strcmp(m, "two_threads_independent")) {
    pthread_t a, b;
    pthread_create(&a, NULL, t_two, NULL); pthread_join(a, NULL);
    pthread_create(&b, NULL, t_lots, NULL); pthread_join(b, NULL); return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child_main(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {"thread_dtors_before_join", "thread_without_dtors", "pthread_exit_runs_dtors",
    "pthread_exit_does_not_end_process", "nested_registration", "key_and_tlv_order",
    "key_destructor_only", "five_dtors_order", "same_object_twice", "main_thread_return",
    "main_thread_exit", "main_pthread_exit", "main_abort_skips", "two_threads_independent", NULL};
  for (int i = 0; modes[i]; i++) run_self(modes[i]);
  printf("\n  ]\n}\n");
  return 0;
}
