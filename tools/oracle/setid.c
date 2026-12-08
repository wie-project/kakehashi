/* Oracle scenario (setid): setuid, seteuid, setgid, setegid, setreuid, setregid as an
 * ordinary user. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int first = 1;
static char out[131072];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
}
static void begin(void) { on = 0; out[0] = 0; }
static void end(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < on; i++) {
    unsigned char c = (unsigned char)out[i];
    if (c == '\n') printf("\\n");
    else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c);
    else putchar(c);
  }
  printf("\"}");
  fflush(stdout);
  first = 0;
}



static void put_file(const char *p, const char *text) {
  int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  write(fd, text, strlen(text));
  close(fd);
}
static const char *slurp(const char *p) {
  static char b[4][256];
  static int n;
  char *s = b[n = (n + 1) % 4];
  int fd = open(p, O_RDONLY);
  if (fd < 0) return "<none>";
  ssize_t got = read(fd, s, 255);
  close(fd);
  s[got < 0 ? 0 : got] = 0;
  return s;
}
static char WORK[64];
static void enter_work(const char *tag) {
  snprintf(WORK, sizeof WORK, "/tmp/kh-%s-XXXXXX", tag);
  if (!mkdtemp(WORK) || chdir(WORK)) exit(1);
  umask(022);
}
static void leave_work(void) {
  chdir("/");
  char cmd[128];
  snprintf(cmd, sizeof cmd, "%s", WORK);
  pid_t pid = fork();
  if (!pid) {
    execl("/bin/rm", "rm", "-rf", cmd, (char *)0);
    _exit(127);
  }
  waitpid(pid, 0, 0);
}

#define T(call)                                       \
  do {                                                \
    errno = 0;                                        \
    int r = call;                                     \
    P("%s -> %d %d\n", #call, r, r ? errno : 0);      \
  } while (0)

static void s_ids(void) {
  uid_t u = getuid();
  gid_t g = getgid();
  begin();
  T(setuid(u));
  T(setuid(0));
  T(setuid(u + 1));
  T(seteuid(u));
  T(seteuid(0));
  T(setgid(g));
  T(setgid(0));
  T(setegid(g));
  T(setegid(0));
  T(setreuid(-1, -1));
  T(setreuid(u, u));
  T(setreuid(0, -1));
  T(setreuid(-1, 0));
  T(setregid(-1, -1));
  T(setregid(g, g));
  T(setregid(0, -1));
  P("unchanged %d\n", getuid() == u && geteuid() == u && getgid() == g && getegid() == g);
  end("ordinary_user");
}

int main(void) {
  enter_work("setid");
  printf("{\n  \"scenarios\": [");
  s_ids();
  printf("\n  ]\n}\n");
  fflush(stdout);
  leave_work();
  return 0;
}
