/* Oracle scenario (flock): flockfile/ftrylockfile/funlockfile: recursion and exclusion between threads. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <sys/resource.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <wchar.h>
#include <wctype.h>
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

/* Output goes straight to the parent's pipe, so a scenario that crashes or hangs
 * still reports what it printed before. */
static int outfd = -1;
static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  char line[2048];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  if (n > (int)sizeof line - 1) n = (int)sizeof line - 1;
  if (n > 0) write(outfd, line, (size_t)n);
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
    outfd = p[1];
    alarm(limit);
    fn();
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





static FILE *f;
static volatile int started, got, tried;

static void *try_thread(void *a) {
  (void)a;
  tried = ftrylockfile(f);
  if (tried == 0) funlockfile(f);
  started = 1;
  return NULL;
}

static void *put_thread(void *a) {
  (void)a;
  started = 1;
  fputc('X', f);   /* must wait for the holder */
  got = 1;
  return NULL;
}

static void *getc_thread(void *a) {
  (void)a;
  started = 1;
  flockfile(f);
  fputc('Y', f);
  fputc('Z', f);
  funlockfile(f);
  got = 1;
  return NULL;
}

static void s_recursive(void) {
  f = tmpfile();
  flockfile(f);
  flockfile(f);
  P("trylock while held %d\n", ftrylockfile(f));
  fputs("abc", f);
  funlockfile(f);
  funlockfile(f);
  started = 0;
  pthread_t t;
  pthread_create(&t, NULL, try_thread, NULL);
  pthread_join(t, NULL);
  P("other thread, still held once: %s\n", tried != 0 ? "busy" : "free");
  funlockfile(f);
  started = 0;
  pthread_create(&t, NULL, try_thread, NULL);
  pthread_join(t, NULL);
  P("other thread, after last unlock: %s\n", tried != 0 ? "busy" : "free");
  P("unlocked trylock %d\n", ftrylockfile(f));
  funlockfile(f);
  rewind(f);
  char b[16] = {0};
  P("content '%s'\n", fgets(b, sizeof b, f) ? b : "");
}

static void s_exclusion(void) {
  f = tmpfile();
  started = got = 0;
  flockfile(f);
  pthread_t t;
  pthread_create(&t, NULL, put_thread, NULL);
  while (!started) usleep(1000);
  usleep(150000);
  P("blocked while held: %d\n", got == 0);
  fputc('a', f);
  fputc('b', f);
  funlockfile(f);
  pthread_join(t, NULL);
  P("finished %d\n", got);
  rewind(f);
  char b[16] = {0};
  P("content '%s'\n", fgets(b, sizeof b, f) ? b : "");
}

static void s_atomic_block(void) {
  f = tmpfile();
  started = got = 0;
  flockfile(f);
  pthread_t t;
  pthread_create(&t, NULL, getc_thread, NULL);
  while (!started) usleep(1000);
  usleep(100000);
  fputs("123", f);
  usleep(50000);
  fputs("456", f);
  funlockfile(f);
  pthread_join(t, NULL);
  rewind(f);
  char b[16] = {0};
  P("content '%s'\n", fgets(b, sizeof b, f) ? b : "");
}

static void s_stdio_inside(void) {
  f = tmpfile();
  flockfile(f);
  fprintf(f, "%d-%s", 7, "x");
  fputs("|", f);
  putc('c', f);
  fflush(f);
  long p = ftell(f);
  P("ftell inside %ld\n", p);
  funlockfile(f);
  rewind(f);
  char b[16] = {0};
  P("content '%s'\n", fgets(b, sizeof b, f) ? b : "");
}

int main(void) {
  printf("{\n  \"flock\": [");
  run("recursive", s_recursive, 10);
  run("exclusion", s_exclusion, 10);
  run("atomic_block", s_atomic_block, 10);
  run("stdio_inside", s_stdio_inside, 10);
  printf("\n  ]\n}\n");
  return 0;
}
