/* Oracle scenario: process-exit handlers (atexit, destructor attribute).
 * Each child mode prints from its handlers; the parent records output and status.
 */
#include <errno.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static int first = 1;

static char self_path[1024];

static void run_prog(const char *name, const char *path, char **argv) {
  int p[2]; pipe(p);
  posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, p[1], 1);
  pid_t pid; int rc = posix_spawn(&pid, path, &fa, NULL, argv, environ);
  close(p[1]);
  char buf[128] = {0}; size_t n = 0; ssize_t r;
  while (n + 1 < sizeof buf && (r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) n += (size_t)r;
  close(p[0]);
  int st = 0; waitpid(pid, &st, 0);
  printf("%s\n    {\"scenario\": \"%s\", \"rc\": %d, \"output\": \"", first ? "" : ",", name, rc);
  for (char *c = buf; *c; c++) { if (*c == '\n') printf("\\n"); else putchar(*c); }
  printf("\"");
  if (WIFEXITED(st)) printf(", \"exit\": %d", WEXITSTATUS(st));
  else if (WIFSIGNALED(st)) printf(", \"signal\": %d", WTERMSIG(st));
  printf("}");
  first = 0;
}


static void run_self(const char *name, const char *mode) {
  char *argv[] = {self_path, (char *)mode, NULL};
  run_prog(name, self_path, argv);
}

static void a(void) { printf("a "); }
static void b(void) { printf("b "); }
static void c(void) { printf("c "); }
static void nested(void) { printf("nested "); atexit(c); }
static void quit7(void) { printf("quit7 "); exit(7); }
extern int __cxa_atexit(void (*)(void *), void *, void *);
extern void __cxa_finalize(void *);
static char dso_a, dso_b;
static void say(void *arg) { printf("%s ", (const char *)arg); }
static void dtor(void) __attribute__((destructor));
static int want_dtor;
static void dtor(void) { if (want_dtor) printf("dtor "); }

static int child_main(const char *mode) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!strcmp(mode, "lifo")) { atexit(a); atexit(b); atexit(c); return 3; }
  if (!strcmp(mode, "exit_call")) { atexit(a); atexit(b); exit(5); }
  if (!strcmp(mode, "underscore_exit")) { atexit(a); _exit(6); }
  if (!strcmp(mode, "abort")) { atexit(a); abort(); }
  if (!strcmp(mode, "registers_during_exit")) { atexit(a); atexit(nested); exit(0); }
  if (!strcmp(mode, "many")) {
    int ok = 0; for (int i = 0; i < 100; i++) ok += atexit(a) == 0;
    printf("registered=%d\n", ok); exit(0);
  }
  if (!strcmp(mode, "exit_inside_handler")) { atexit(a); atexit(quit7); exit(1); }
  if (!strcmp(mode, "dtor_attr")) { want_dtor = 1; atexit(a); return 0; }
  if (!strcmp(mode, "cxa_order_and_arg")) {
    __cxa_atexit(say, "one", &dso_a); __cxa_atexit(say, "two", &dso_a); __cxa_atexit(say, "three", &dso_a);
    return 0;
  }
  if (!strcmp(mode, "finalize_by_dso")) {
    __cxa_atexit(say, "a1", &dso_a); __cxa_atexit(say, "b1", &dso_b); __cxa_atexit(say, "a2", &dso_a);
    __cxa_finalize(&dso_a);
    printf("| ");
    __cxa_finalize(&dso_a); /* already gone: nothing runs */
    printf("| ");
    return 0; /* b1 runs at exit */
  }
  if (!strcmp(mode, "finalize_all")) {
    __cxa_atexit(say, "x", &dso_a); __cxa_atexit(say, "y", &dso_b); atexit(a);
    __cxa_finalize(0);
    printf("| ");
    exit(0);
  }
  if (!strcmp(mode, "finalize_registers_more")) {
    __cxa_atexit(say, "late", &dso_b);
    __cxa_finalize(&dso_b);
    __cxa_atexit(say, "after", &dso_a);
    return 0;
  }
  return 2;
}

int main(int argc, char **argv) {
  if (argc > 1) return child_main(argv[1]);
  uint32_t sz = sizeof self_path; _NSGetExecutablePath(self_path, &sz);
  printf("{\n  \"scenarios\": [");
  run_self("lifo_on_return", "lifo");
  run_self("exit_runs_handlers", "exit_call");
  run_self("underscore_exit_skips", "underscore_exit");
  run_self("abort_skips", "abort");
  run_self("handler_registers_handler", "registers_during_exit");
  run_self("many_registrations", "many");
  run_self("exit_inside_handler", "exit_inside_handler");
  run_self("destructor_attribute_order", "dtor_attr");
  run_self("cxa_atexit_order_and_arg", "cxa_order_and_arg");
  run_self("finalize_by_dso", "finalize_by_dso");
  run_self("finalize_all", "finalize_all");
  run_self("finalize_then_register", "finalize_registers_more");
  printf("\n  ]\n}\n");
  return 0;
}
