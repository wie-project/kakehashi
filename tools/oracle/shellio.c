/* Oracle scenario (shellio): system, popen/pclose, fgetln, getchar, wcsdup, creat, rpmatch,
 * strtofflags, devname, sys_signame, lchflags, undelete. */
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
#include <wchar.h>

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

static void st(const char *label, int r) {
  int e = errno;
  if (r == -1) P("%s -> -1 errno=%d\n", label, e);
  else if (WIFSIGNALED(r)) P("%s -> signal %d\n", label, WTERMSIG(r));
  else P("%s -> exit %d\n", label, WEXITSTATUS(r));
}
static volatile sig_atomic_t ints;
static void on_int(int s) { (void)s; ints++; }

static void s_system(void) {
  begin();
  P("null %d\n", system(NULL) != 0);
  st("exit3", system("exit 3"));
  st("write", system("echo hello > sys.txt"));
  P("[%s]\n", slurp("sys.txt"));
  st("missing", system("nosuchcommand_kh 2>/dev/null"));
  st("kill", system("kill -TERM $$"));
  st("empty", system(""));
  signal(SIGINT, on_int);
  signal(SIGQUIT, SIG_DFL);
  st("int-parent", system("kill -INT $PPID; kill -QUIT $PPID; exit 5"));
  struct sigaction sa;
  sigaction(SIGINT, NULL, &sa);
  P("ints=%d restored=%d\n", (int)ints, sa.sa_handler == on_int);
  signal(SIGINT, SIG_DFL);
  setenv("KH_X", "from-env", 1);
  st("env", system("printf %s \"$KH_X\" > env.txt"));
  P("[%s]\n", slurp("env.txt"));
  end("system");
}

static void s_popen(void) {
  begin();
  char line[128];
  errno = 0;
  FILE *f = popen("echo one; echo two; exit 4", "r");
  P("open %d cloexec=%d\n", f != NULL, f ? fcntl(fileno(f), F_GETFD) : -9);
  while (f && fgets(line, sizeof line, f)) P("read %s", line);
  st("close", f ? pclose(f) : -1);
  f = popen("cat > w.txt", "w");
  if (f) fputs("written\n", f);
  st("w", f ? pclose(f) : -1);
  P("[%s]\n", slurp("w.txt"));
  f = popen("read x; echo got $x", "r+");
  if (f) {
    fputs("ping\n", f);
    fflush(f);
    P("duplex %s", fgets(line, sizeof line, f) ? line : "NULL\n");
    st("r+", pclose(f));
  }
  static const char *const modes[] = {"", "x", "rw", "wr", "re", "we", "r+e", "rb", "er", "a"};
  for (size_t i = 0; i < sizeof modes / sizeof *modes; i++) {
    errno = 0;
    f = popen("exit 0", modes[i]);
    if (!f) {
      P("mode [%s] NULL errno=%d\n", modes[i], errno);
      continue;
    }
    P("mode [%s] cloexec=%d acc=%d ", modes[i], fcntl(fileno(f), F_GETFD), fcntl(fileno(f), F_GETFL) & O_ACCMODE);
    st("close", pclose(f));
  }
  FILE *a = popen("cat > a.txt", "w");
  FILE *b = popen("cat > b.txt", "w");
  fputs("A", a);
  fputs("B", b);
  st("first-closed-first", pclose(a));
  st("second", pclose(b));
  P("[%s][%s]\n", slurp("a.txt"), slurp("b.txt"));
  errno = 0;
  FILE *plain = fopen("a.txt", "r");
  st("pclose-plain", pclose(plain));
  end("popen");
}

static void lines(const char *path) {
  FILE *f = fopen(path, "r");
  size_t len = 99;
  char *l;
  P("%s:", path);
  while ((l = fgetln(f, &len))) {
    if (len > 40) P(" len=%zu last=%d", len, l[len - 1]);
    else {
      P(" %zu<", len);
      for (size_t i = 0; i < len; i++)
        if (l[i] >= 32) P("%c", l[i]);
        else P("^%d", l[i]);
      P(">");
    }
  }
  P(" end len=%zu eof=%d err=%d\n", len, !!feof(f), !!ferror(f));
  fclose(f);
}

static void s_lines(void) {
  begin();
  put_file("l1", "a\nbb\n\nlast");
  put_file("l2", "");
  put_file("l3", "x\n");
  int fd = open("l4", O_CREAT | O_WRONLY, 0644);
  write(fd, "n\0m\ny\n", 6);
  close(fd);
  FILE *f = fopen("l5", "w");
  for (int i = 0; i < 20000; i++) fputc('q', f);
  fputs("\nz\n", f);
  fclose(f);
  lines("l1");
  lines("l2");
  lines("l3");
  lines("l4");
  lines("l5");
  f = fopen("l1", "r");
  char first[8];
  fgets(first, sizeof first, f);
  ungetc('U', f);
  size_t len = 0;
  char *l = fgetln(f, &len);
  P("after ungetc %zu %.*s", len, (int)len, l);
  fclose(f);
  f = fopen("l6", "w");
  errno = 0;
  l = fgetln(f, &len);
  P("write-only %d errno=%d err=%d\n", l == NULL, errno, !!ferror(f));
  fclose(f);
  int in = open("l3", O_RDONLY);
  dup2(in, 0);
  close(in);
  int c;
  P("getchar:");
  while ((c = getchar()) != EOF) P(" %d", c);
  P(" eof=%d again=%d\n", !!feof(stdin), getchar());
  wchar_t *w = wcsdup(L"wide");
  P("wcsdup %zu %d\n", wcslen(w), wcscmp(w, L"wide"));
  free(w);
  end("lines");
}

static void s_misc(void) {
  begin();
  put_file("c", "old contents");
  int fd = creat("c", 0600);
  char ch;
  errno = 0;
  int r = (int)read(fd, &ch, 1);
  P("creat %d read=%d errno=%d size=%zu\n", fd >= 0, r, errno, strlen(slurp("c")));
  close(fd);
  fd = creat("new", 0777);
  struct stat sb;
  fstat(fd, &sb);
  P("mode %o\n", sb.st_mode & 07777);
  close(fd);
  static const char *const answers[] = {"y", "Y", "yes", "Yes please", "n", "N", "no", "maybe", "", " y", "1", "ny", "yn"};
  for (size_t i = 0; i < sizeof answers / sizeof *answers; i++) P("rp[%s]=%d ", answers[i], rpmatch(answers[i]));
  P("\n");
  end("creat_rpmatch");
}

static void s_flags(void) {
  static const char *const specs[] = {"", "uchg", "nouchg", "schg,nodump", "dump", "nodump", "uappnd uchg", "sappend",
                                      "uimmutable", "arch", "archived", "opaque", "noopaque", "hidden", "nohidden",
                                      "sunlnk", "simmutable", "uappend", "sappnd", "schange", "uchange", "restricted",
                                      "bogus", "uchg,bogus", "no", "uchg,,hidden", " uchg\t", "UCHG", "compressed",
                                      "datavault", "dataless", "tracked", "uunlnk", "ssimmutable", "hid"};
  begin();
  for (size_t i = 0; i < sizeof specs / sizeof *specs; i++) {
    char buf[64];
    snprintf(buf, sizeof buf, "%s", specs[i]);
    char *p = buf;
    unsigned long set = 7777, clr = 7777;
    int r = strtofflags(&p, &set, &clr);
    P("[%s] -> %d set=%lx clr=%lx%s%s\n", specs[i], r, set, clr, r ? " bad=" : "", r ? p : "");
  }
  unsigned long only = 1;
  char u[] = "uchg";
  char *p = u;
  P("nullptrs %d\n", strtofflags(&p, NULL, NULL));
  p = u;
  P("setonly %d %lx\n", strtofflags(&p, &only, NULL), only);
  end("strtofflags");
}

static void s_dev(void) {
  static const char *const nodes[] = {"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"};
  begin();
  for (size_t i = 0; i < sizeof nodes / sizeof *nodes; i++) {
    struct stat sb;
    if (stat(nodes[i], &sb)) continue;
    const char *n = devname(sb.st_rdev, S_IFCHR);
    P("%s %s\n", nodes[i], n ? n : "NULL");
  }
  const char *n = devname((dev_t)-1, S_IFCHR);
  P("nodev %s\n", n ? n : "NULL");
  for (int i = 0; i < NSIG; i++) P("%d:%s ", i, sys_signame[i] ? sys_signame[i] : "NULL");
  P("\n");
  put_file("f", "x");
  symlink("f", "ln");
  errno = 0;
  P("lchflags %d %d\n", lchflags("ln", 0), errno);
  errno = 0;
  int r = lchflags("missing", 0);
  P("lchflags-missing %d %d\n", r, errno);
  errno = 0;
  r = undelete("missing");
  P("undelete-missing %d %d\n", r, errno);
  errno = 0;
  r = undelete("f");
  P("undelete-existing %d %d\n", r, errno);
  end("devname_signame");
}

int main(void) {
  enter_work("shellio");
  printf("{\n  \"scenarios\": [");
  s_system();
  s_popen();
  s_lines();
  s_misc();
  s_flags();
  s_dev();
  printf("\n  ]\n}\n");
  fflush(stdout);
  leave_work();
  return 0;
}
