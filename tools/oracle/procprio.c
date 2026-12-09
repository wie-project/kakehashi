/* Oracle scenario (procprio): nice/getpriority/setpriority, mktemp, group lists. */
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




extern int getgrouplist_2(const char *, gid_t, gid_t **);

static void s_nice(void) {
  errno = 0; P("nice(0) %d err %d\n", nice(0), errno);
  errno = 0; P("nice(3) %d err %d\n", nice(3), errno);
  errno = 0; P("nice(0) %d\n", nice(0));
  errno = 0; P("nice(2) %d\n", nice(2));
  errno = 0; int r = nice(-1); P("nice(-1) %d err %s\n", r, errno == EPERM ? "EPERM" : errno == EACCES ? "EACCES" : errno ? "other" : "none");
  errno = 0; P("nice(100) %d err %d\n", nice(100), errno);
  errno = 0; P("nice(0) %d\n", nice(0));
  errno = 0; P("nice(-5) %d err %d\n", nice(-5), errno == EPERM);
}

static void s_priority(void) {
  errno = 0; P("get self %d err %d\n", getpriority(PRIO_PROCESS, 0), errno);
  errno = 0; P("get pid %d\n", getpriority(PRIO_PROCESS, getpid()));
  errno = 0; P("set 4 %d err %d\n", setpriority(PRIO_PROCESS, 0, 4), errno);
  errno = 0; P("get %d\n", getpriority(PRIO_PROCESS, 0));
  errno = 0; P("set 100 %d\n", setpriority(PRIO_PROCESS, 0, 100));
  errno = 0; P("get %d\n", getpriority(PRIO_PROCESS, 0));
  errno = 0; int r = setpriority(PRIO_PROCESS, 0, -3); P("set -3 %d err %s\n", r, errno == EPERM ? "EPERM" : errno == EACCES ? "EACCES" : errno ? "other" : "none");
  errno = 0; r = setpriority(PRIO_PROCESS, 0, 100); P("set 100 %d\n", r);
  errno = 0; r = getpriority(99, 0); P("bad which %d err %s\n", r, errno == EINVAL ? "EINVAL" : errno ? "other" : "none");
  errno = 0; r = setpriority(99, 0, 0); P("bad which set %d err %s\n", r, errno == EINVAL ? "EINVAL" : errno ? "other" : "none");
  errno = 0; r = getpriority(PRIO_PROCESS, 999999); P("no such pid %d err %s\n", r, errno == ESRCH ? "ESRCH" : errno ? "other" : "none");
  errno = 0; r = setpriority(PRIO_PROCESS, 999999, 0); P("set no such pid %d err %s\n", r, errno == ESRCH ? "ESRCH" : errno ? "other" : "none");
  errno = 0; r = getpriority(PRIO_PGRP, 0); P("pgrp %d err %d\n", r, errno);
  errno = 0; r = getpriority(PRIO_USER, (id_t)getuid()); P("user %d err %d\n", r, errno);
}

static void s_mktemp(void) {
  char a[] = "fooXXXXXX", b[] = "XXXXXX", c[] = "fooXXX", d[] = "noX", e[] = "abcXXXXXXdef", f[] = "", g[] = "/tmp/khmk.XXXXXXXXXX";
  char *r = mktemp(a);
  int ok = 1; for (int i = 3; i < 9; i++) ok &= (a[i] >= '0' && a[i] <= '9') || (a[i] >= 'a' && a[i] <= 'z') || (a[i] >= 'A' && a[i] <= 'Z');
  P("a ret-same %d prefix '%.3s' len %zu alnum %d changed %d\n", r == a, a, strlen(a), ok, memcmp(a + 3, "XXXXXX", 6) != 0);
  r = mktemp(b); P("b len %zu changed %d same %d\n", strlen(b), strcmp(b, "XXXXXX") != 0, r == b);
  errno = 0; r = mktemp(c); P("c prefix '%.3s' len %zu err %d null %d\n", c, strlen(c), errno, r == NULL);
  errno = 0; r = mktemp(d); P("d prefix '%.2s' len %zu err %d null %d\n", d, strlen(d), errno, r == NULL);
  r = mktemp(e); P("e prefix '%.3s' suffix '%s' len %zu\n", e, e + 9, strlen(e));
  errno = 0; r = mktemp(f); P("empty '%s' err %d null %d\n", f, errno == EINVAL, r == NULL);
  r = mktemp(g); struct stat st; P("g len %zu exists %d\n", strlen(g), stat(g, &st) == 0);
  char h1[] = "xxXXXXXX", h2[] = "xxXXXXXX"; mktemp(h1); mktemp(h2); P("distinct %d\n", strcmp(h1, h2) != 0);
}

static void s_groups(void) {
  struct passwd *pw = getpwuid(getuid());
  const char *name = pw ? pw->pw_name : "nobody";
  gid_t *g = NULL;
  int n = getgrouplist_2(name, (gid_t)getgid(), &g);
  int has = 0; for (int i = 0; i < n; i++) if (g && g[i] == getgid()) has = 1;
  P("getgrouplist_2 count>0 %d has-basegid %d first-is-base %d array %d\n", n > 0, has, n > 0 && g && g[0] == getgid(), g != NULL);
  free(g);
  gid_t *g2 = NULL;
  n = getgrouplist_2("no-such-user-xyz", 4242, &g2);
  P("unknown user count %d first %d\n", n, n > 0 && g2 ? (int)g2[0] : -1);
  free(g2);
  int list[64]; int cnt = 64;
  int rc = getgrouplist(name, (int)getgid(), list, &cnt);
  P("getgrouplist rc %d count>0 %d first %d\n", rc, cnt > 0, cnt > 0 && list[0] == (int)getgid());
  int small[1]; int c1 = 1;
  rc = getgrouplist("no-such-user-xyz", 4242, small, &c1); P("small rc %d count %d\n", rc, c1);
  P("getgroups count>0 %d\n", getgroups(0, NULL) >= 0);
}

int main(void) {
  printf("{\n  \"procprio\": [");
  run("nice", s_nice, 10);
  run("priority", s_priority, 10);
  run("mktemp", s_mktemp, 10);
  run("groups", s_groups, 10);
  printf("\n  ]\n}\n");
  return 0;
}
