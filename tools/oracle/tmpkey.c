/* Oracle scenario: temporary names (tmpnam, tempnam) and thread-specific data
 * keys (pthread_key_create/delete, getspecific/setspecific): name shapes,
 * directory fallbacks, key numbering, limits, reuse and destructor rounds.
 * Each mode runs in a child; the parent records its output.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static int first = 1;
static char self_path[1024];

static void run_self(const char *mode) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  char *argv[] = {self_path, (char *)mode, NULL};
  pid_t pid; int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
  close(p[1]);
  char buf[2048] = {0}; size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0; waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", mode, rc);
  for (char *c = buf; *c; c++) { if (*c == '\n') printf("\\n"); else if (*c == '"') printf("\\\""); else putchar(*c); }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}


/* Replace the random tail so names compare across runs. */
static void shape(const char *p, const char *label) {
  if (!p) { printf("%s: NULL errno=%d\n", label, errno); return; }
  char b[600]; strncpy(b, p, sizeof b - 1); b[sizeof b - 1] = 0;
  size_t n = strlen(b), i = n;
  while (i > 0 && b[i - 1] != '/' && b[i - 1] != '.' && n - i < 20) i--;
  printf("%s: len=%zu head=%.*s tail_len=%zu\n", label, n, (int)(i), b, n - i);
}

static int nkeys_dtor;
static void kd(void *o) { printf("dtor %ld\n", (long)o); fflush(stdout); nkeys_dtor++; }
static pthread_key_t kr;
static int rounds;
static void kd_rearm(void *o) { rounds++; printf("round %d val %ld\n", rounds, (long)o); fflush(stdout); pthread_setspecific(kr, (void *)((long)o + 1)); }
static void *t_set(void *a) { pthread_setspecific(*(pthread_key_t *)a, (void *)9); return NULL; }
static void *t_get(void *a) { printf("other_thread_sees=%ld\n", (long)pthread_getspecific(*(pthread_key_t *)a)); return NULL; }
static void *t_rearm(void *a) { (void)a; pthread_setspecific(kr, (void *)1); return NULL; }

static int child(const char *m) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (!strcmp(m, "tmpnam_shape")) {
    char b[L_tmpnam]; char *p = tmpnam(b); shape(p, "buf"); printf("same_buf=%d L_tmpnam=%d P_tmpdir=%s\n", p == b, L_tmpnam, P_tmpdir);
    char *a = tmpnam(NULL), *c = tmpnam(NULL); printf("static_same=%d distinct_buf=%d\n", a == c, strcmp(b, a) != 0);
    shape(a, "static"); struct stat st; printf("exists=%d\n", stat(a, &st) == 0);
    char b2[L_tmpnam]; tmpnam(b2); printf("buf_names_differ=%d\n", strcmp(b, b2) != 0);
    return 0;
  }
  if (!strcmp(m, "tempnam_dirs")) {
    unsetenv("TMPDIR"); char *p;
    p = tempnam(NULL, "ab"); shape(p, "null_dir"); free(p);
    p = tempnam("", "ab"); shape(p, "empty_dir"); free(p);
    p = tempnam("/tmp", NULL); shape(p, "null_prefix"); free(p);
    p = tempnam("/tmp", ""); shape(p, "empty_prefix"); free(p);
    p = tempnam("/tmp/", "ab"); shape(p, "slash_dir"); free(p);
    p = tempnam("/nonexistent_dir_kh", "ab"); shape(p, "missing_dir"); free(p);
    p = tempnam("/etc/passwd", "ab"); shape(p, "file_dir"); free(p);
    p = tempnam("/tmp", "abcdefghijklmnop"); shape(p, "long_prefix"); free(p);
    setenv("TMPDIR", "/tmp", 1); p = tempnam(NULL, "ab"); shape(p, "env_dir"); free(p);
    setenv("TMPDIR", "/nonexistent_dir_kh", 1); p = tempnam(NULL, "ab"); shape(p, "env_missing"); free(p);
    setenv("TMPDIR", "/tmp/", 1); p = tempnam(NULL, "ab"); shape(p, "env_slash"); free(p);
    return 0;
  }
  if (!strcmp(m, "tempnam_unique")) {
    char *a = tempnam("/tmp", "u"), *b = tempnam("/tmp", "u"); printf("distinct=%d\n", strcmp(a, b) != 0);
    struct stat st; printf("exists=%d\n", stat(a, &st) == 0); return 0;
  }
  if (!strcmp(m, "key_numbers")) {
    pthread_key_t a, b, c; int r1 = pthread_key_create(&a, NULL), r2 = pthread_key_create(&b, NULL), r3 = pthread_key_create(&c, kd);
    printf("rc=%d,%d,%d first=%lu step=%ld,%ld\n", r1, r2, r3, (unsigned long)a, (long)b - (long)a, (long)c - (long)b);
    return 0;
  }
  if (!strcmp(m, "key_limit")) {
    pthread_key_t k; int n = 0, rc = 0; unsigned long lo = ~0ul, hi = 0;
    for (;;) { rc = pthread_key_create(&k, NULL); if (rc) break; n++; if (k < lo) lo = k; if (k > hi) hi = k; }
    printf("created=%d rc=%d lo=%lu hi=%lu max=512\n", n, rc, lo, hi);
    pthread_key_delete(hi); rc = pthread_key_create(&k, NULL); printf("after_delete rc=%d reused=%d\n", rc, k == hi);
    return 0;
  }
  if (!strcmp(m, "key_values")) {
    pthread_key_t k; pthread_key_create(&k, NULL);
    printf("initial=%ld\n", (long)pthread_getspecific(k));
    printf("set=%d get=%ld\n", pthread_setspecific(k, (void *)5), (long)pthread_getspecific(k));
    pthread_t t; pthread_create(&t, NULL, t_get, &k); pthread_join(t, NULL);
    pthread_create(&t, NULL, t_set, &k); pthread_join(t, NULL); printf("main_after_thread_set=%ld\n", (long)pthread_getspecific(k));
    return 0;
  }
  if (!strcmp(m, "key_invalid")) {
    pthread_key_t bad = 99999; errno = 0;
    printf("set_big=%d get_big=%ld del_big=%d\n", pthread_setspecific(bad, (void *)1), (long)pthread_getspecific(bad), pthread_key_delete(bad));
    unsigned long odd[] = {0, 258, 767, 768, 100000};
    for (unsigned i = 0; i < sizeof odd / sizeof *odd; i++) {
      pthread_key_t o = odd[i]; printf("key %lu: set=%d del=%d\n", odd[i], pthread_setspecific(o, (void *)1), pthread_key_delete(o));
    }
    pthread_key_t unused = 400; printf("set_unused=%d get_unused=%ld del_unused=%d\n", pthread_setspecific(unused, (void *)1), (long)pthread_getspecific(unused), pthread_key_delete(unused));
    pthread_key_t k; pthread_key_create(&k, NULL);
    printf("del=%d del_again=%d set_deleted=%d get_deleted=%ld errno_untouched=%d\n", pthread_key_delete(k), pthread_key_delete(k), pthread_setspecific(k, (void *)1), (long)pthread_getspecific(k), errno == 0);
    return 0;
  }
  if (!strcmp(m, "key_reuse")) {
    pthread_key_t k, k2; pthread_key_create(&k, NULL); pthread_setspecific(k, (void *)7);
    pthread_key_delete(k); pthread_key_create(&k2, NULL);
    printf("reused=%d value_after_reuse=%ld\n", k == k2, (long)pthread_getspecific(k2));
    pthread_t t; pthread_key_t k3; pthread_key_create(&k3, NULL); pthread_create(&t, NULL, t_set, &k3); pthread_join(t, NULL);
    pthread_key_delete(k3); pthread_key_t k4; pthread_key_create(&k4, NULL); printf("k4_same=%d\n", k4 == k3);
    pthread_create(&t, NULL, t_get, &k4); pthread_join(t, NULL);
    return 0;
  }
  if (!strcmp(m, "key_destructor")) {
    pthread_key_t k; pthread_key_create(&k, kd); pthread_t t;
    pthread_create(&t, NULL, t_set, &k); pthread_join(t, NULL); printf("after_join dtors=%d\n", nkeys_dtor);
    pthread_key_t z; pthread_key_create(&z, kd); pthread_setspecific(z, (void *)3); pthread_key_delete(z); printf("delete_does_not_call dtors=%d\n", nkeys_dtor);
    pthread_key_t n; pthread_key_create(&n, kd); pthread_create(&t, NULL, t_get, &n); pthread_join(t, NULL); printf("null_value_skipped dtors=%d\n", nkeys_dtor);
    return 0;
  }
  if (!strcmp(m, "key_dtor_rounds")) {
    pthread_key_create(&kr, kd_rearm); pthread_t t; pthread_create(&t, NULL, t_rearm, NULL); pthread_join(t, NULL);
    printf("rounds=%d iterations=4\n", rounds);
    return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  const char *modes[] = {"tmpnam_shape", "tempnam_dirs", "tempnam_unique", "key_numbers", "key_limit", "key_values", "key_invalid", "key_reuse", "key_destructor", "key_dtor_rounds"};
  for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) run_self(modes[i]);
  printf("\n  ]\n}\n");
  return 0;
}
