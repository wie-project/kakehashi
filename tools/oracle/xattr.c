/* Oracle scenario (xattr): extended attributes: set/get/list/remove, flags, sizes, errors. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <sys/xattr.h>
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





static char path[64];
static int mk(void) {
  snprintf(path, sizeof path, "/tmp/khxattr.%d", (int)getpid());
  unlink(path);
  int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
  return fd;
}
static const char *en(int e) {
  switch (e) {
    case 0: return "none"; case ENOENT: return "ENOENT"; case EEXIST: return "EEXIST";
    case ERANGE: return "ERANGE"; case EINVAL: return "EINVAL"; case ENOTSUP: return "ENOTSUP";
    case EBADF: return "EBADF"; case EPERM: return "EPERM"; case EFAULT: return "EFAULT";
    case ENAMETOOLONG: return "ENAMETOOLONG"; case 93: return "ENOATTR"; case ENOTDIR: return "ENOTDIR";
    default: return "other";
  }
}
#define R(call) do { errno = 0; long _r = (long)(call); P("%s -> %ld err %s\n", #call, _r, en(_r < 0 ? errno : 0)); } while (0)

/* Names of the attributes except the ones macOS adds by itself. */
static void names(const char *what, int fd) {
  char buf[1024];
  ssize_t n = fd >= 0 ? flistxattr(fd, buf, sizeof buf, 0) : listxattr(path, buf, sizeof buf, 0);
  if (n < 0) { P("%s list failed %s\n", what, en(errno)); return; }
  P("%s list:", what);
  size_t cnt = 0;
  for (ssize_t i = 0; i < n;) {
    const char *s = buf + i;
    if (strncmp(s, "com.apple.provenance", 20) != 0) { P(" [%s]", s); cnt++; }
    i += (ssize_t)strlen(s) + 1;
  }
  P(" count %zu\n", cnt);
}

static void s_basic(void) {
  int fd = mk();
  R(setxattr(path, "user.a", "hello", 5, 0, 0));
  char b[64] = {0};
  R(getxattr(path, "user.a", b, sizeof b, 0, 0));
  P("value '%.5s'\n", b);
  R(getxattr(path, "user.a", NULL, 0, 0, 0));
  R(getxattr(path, "user.a", b, 3, 0, 0));
  R(getxattr(path, "user.nope", b, sizeof b, 0, 0));
  R(setxattr(path, "plain", "xyz", 3, 0, 0));
  R(getxattr(path, "plain", b, sizeof b, 0, 0));
  R(setxattr(path, "com.apple.test", "q", 1, 0, 0));
  names("after set", -1);
  R(removexattr(path, "plain", 0));
  R(removexattr(path, "plain", 0));
  names("after remove", -1);
  R(setxattr(path, "empty", "", 0, 0, 0));
  R(getxattr(path, "empty", b, sizeof b, 0, 0));
  R(getxattr(path, "empty", NULL, 0, 0, 0));
  close(fd); unlink(path);
}

static void s_flags(void) {
  int fd = mk();
  R(setxattr(path, "k", "1", 1, 0, XATTR_CREATE));
  R(setxattr(path, "k", "2", 1, 0, XATTR_CREATE));
  R(setxattr(path, "k", "3", 1, 0, XATTR_REPLACE));
  R(setxattr(path, "other", "4", 1, 0, XATTR_REPLACE));
  R(setxattr(path, "k", "56", 2, 0, XATTR_CREATE | XATTR_REPLACE));
  char b[16] = {0};
  R(getxattr(path, "k", b, sizeof b, 0, 0));
  P("value '%s'\n", b);
  R(setxattr(path, "k", "1", 1, 0, 0x100));
  R(setxattr(path, "k", "1", 1, 5, 0));
  R(getxattr(path, "k", b, sizeof b, 5, 0));
  close(fd); unlink(path);
}

static void s_names(void) {
  int fd = mk();
  char longn[300]; memset(longn, 'n', sizeof longn); longn[299] = 0;
  char n127[128]; memset(n127, 'a', 127); n127[127] = 0;
  char n128[129]; memset(n128, 'b', 128); n128[128] = 0;
  R(setxattr(path, "", "1", 1, 0, 0));
  R(setxattr(path, longn, "1", 1, 0, 0));
  R(setxattr(path, n127, "1", 1, 0, 0));
  R(setxattr(path, n128, "1", 1, 0, 0));
  R(getxattr(path, "", NULL, 0, 0, 0));
  R(getxattr(path, n128, NULL, 0, 0, 0));
  R(setxattr(path, "with space.and-dots", "1", 1, 0, 0));
  R(setxattr(path, "utf8-\xc3\xa9", "1", 1, 0, 0));
  R(setxattr(path, NULL, "1", 1, 0, 0));
  R(setxattr(NULL, "a", "1", 1, 0, 0));
  close(fd); unlink(path);
}

static void s_fd(void) {
  int fd = mk();
  R(fsetxattr(fd, "f1", "abc", 3, 0, 0));
  char b[16] = {0};
  R(fgetxattr(fd, "f1", b, sizeof b, 0, 0));
  P("value '%s'\n", b);
  R(getxattr(path, "f1", b, sizeof b, 0, 0));
  names("fd", fd);
  R(fremovexattr(fd, "f1", 0));
  R(fremovexattr(fd, "f1", 0));
  R(fgetxattr(-1, "f1", b, sizeof b, 0, 0));
  R(fsetxattr(-1, "f1", "x", 1, 0, 0));
  R(flistxattr(-1, b, sizeof b, 0));
  close(fd);
  R(fgetxattr(fd, "f1", b, sizeof b, 0, 0));
  unlink(path);
}

static void s_list(void) {
  int fd = mk();
  names("empty", -1);
  setxattr(path, "zeta", "1", 1, 0, 0);
  setxattr(path, "alpha", "2", 1, 0, 0);
  setxattr(path, "mid", "3", 1, 0, 0);
  names("three", -1);
  char b[1024];
  ssize_t n = listxattr(path, NULL, 0, 0);
  P("size query ok %d\n", n >= (ssize_t)strlen("zeta") + 1 + 6 + 4);
  R(listxattr(path, b, 2, 0));
  R(listxattr("/tmp/khxattr.nosuchfile", b, sizeof b, 0));
  R(getxattr("/tmp/khxattr.nosuchfile", "a", b, sizeof b, 0, 0));
  R(setxattr("/tmp/khxattr.nosuchfile", "a", "1", 1, 0, 0));
  R(removexattr("/tmp/khxattr.nosuchfile", "a", 0));
  close(fd); unlink(path);
}

static void s_big(void) {
  int fd = mk();
  static char v[60000], g[60000];
  memset(v, 'v', sizeof v);
  R(setxattr(path, "small", v, 1000, 0, 0));
  R(getxattr(path, "small", g, sizeof g, 0, 0));
  P("match %d\n", memcmp(v, g, 1000) == 0);
  R(setxattr(path, "mid", v, 4000, 0, 0));
  R(getxattr(path, "mid", g, sizeof g, 0, 0));
  R(setxattr(path, "big", v, 60000, 0, 0));
  R(getxattr(path, "big", NULL, 0, 0, 0));
  for (int i = 0; i < 20; i++) {
    char nm[16]; snprintf(nm, sizeof nm, "many%02d", i);
    if (setxattr(path, nm, "x", 1, 0, 0) != 0) { P("many%02d failed %s\n", i, en(errno)); break; }
  }
  names("many", -1);
  close(fd); unlink(path);
}

static void s_dir(void) {
  char d[64];
  snprintf(d, sizeof d, "/tmp/khxattr.d%d", (int)getpid());
  rmdir(d); mkdir(d, 0755);
  R(setxattr(d, "dkey", "dv", 2, 0, 0));
  char b[16] = {0};
  R(getxattr(d, "dkey", b, sizeof b, 0, 0));
  P("value '%s'\n", b);
  int fd = open(d, O_RDONLY);
  R(fgetxattr(fd, "dkey", b, sizeof b, 0, 0));
  R(fremovexattr(fd, "dkey", 0));
  close(fd);
  rmdir(d);
}

static void s_link(void) {
  int fd = mk();
  char l[64];
  snprintf(l, sizeof l, "/tmp/khxattr.l%d", (int)getpid());
  unlink(l); symlink(path, l);
  R(setxattr(path, "target", "T", 1, 0, 0));
  char b[16] = {0};
  R(getxattr(l, "target", b, sizeof b, 0, 0));
  R(getxattr(l, "target", b, sizeof b, 0, XATTR_NOFOLLOW));
  R(setxattr(l, "onlink", "L", 1, 0, XATTR_NOFOLLOW));
  R(getxattr(l, "onlink", b, sizeof b, 0, XATTR_NOFOLLOW));
  R(getxattr(path, "onlink", b, sizeof b, 0, 0));
  R(listxattr(l, NULL, 0, XATTR_NOFOLLOW) >= 0 ? 1 : -1);
  unlink(l); close(fd); unlink(path);
}

int main(void) {
  printf("{\n  \"xattr\": [");
  run("basic", s_basic, 10);
  run("flags", s_flags, 10);
  run("names", s_names, 10);
  run("fd", s_fd, 10);
  run("list", s_list, 10);
  run("big", s_big, 10);
  run("dir", s_dir, 10);
  run("link", s_link, 10);
  printf("\n  ]\n}\n");
  return 0;
}
