/* Oracle scenario (copyfile): copyfile, fcopyfile, the state object and removefile. */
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
#include <copyfile.h>
#include <removefile.h>
#include <sys/time.h>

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

/* One line describing a path without following a final link. */
static void show(const char *p) {
  struct stat sb;
  if (lstat(p, &sb)) {
    P("  %s: missing\n", p);
    return;
  }
  char link[128];
  ssize_t n;
  if (S_ISLNK(sb.st_mode)) {
    n = readlink(p, link, sizeof link - 1);
    link[n < 0 ? 0 : n] = 0;
    P("  %s: link %s\n", p, link);
  } else if (S_ISDIR(sb.st_mode)) {
    P("  %s: dir %o old=%d\n", p, sb.st_mode & 07777, sb.st_mtime == 1000000);
  } else {
    P("  %s: %s %o old=%d size=%lld [%s]\n", p, S_ISREG(sb.st_mode) ? "file" : "other", sb.st_mode & 07777,
      sb.st_mtime == 1000000, (long long)sb.st_size, slurp(p));
  }
}
static void age(const char *p) {
  struct timeval t[2] = {{1000000, 0}, {1000000, 0}};
  utimes(p, t);
}
static void reset(void) {
  system("chmod -R u+rwx s d out* 2>/dev/null; rm -rf s d out*");
  mkdir("s", 0750);
  put_file("s/f", "contents of f");
  chmod("s/f", 0640);
  put_file("s/x", "exec");
  chmod("s/x", 0751);
  mkdir("s/sub", 0700);
  put_file("s/sub/g", "g");
  symlink("f", "s/lf");
  symlink("sub", "s/lsub");
  symlink("gone", "s/dangling");
  age("s/f");
  age("s/x");
  age("s/sub/g");
  age("s/sub");
  age("s");
  put_file("d", "previous destination, longer than the source");
  chmod("d", 0600);
}
static void cf(const char *from, const char *to, copyfile_flags_t flags) {
  errno = 0;
  int r = copyfile(from, to, NULL, flags);
  int e = errno;
  P("copyfile(%s,%s,%x) -> %d errno=%d\n", from ? from : "NULL", to ? to : "NULL", flags, r, r < 0 ? e : 0);
  if (to) show(to);
}

static void s_files(void) {
  begin();
  static const copyfile_flags_t flags[] = {COPYFILE_DATA, COPYFILE_STAT, COPYFILE_XATTR, COPYFILE_ACL,
                                           COPYFILE_METADATA, COPYFILE_ALL};
  for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
    reset();
    cf("s/f", "out", flags[i]);
    cf("s/f", "d", flags[i]);
  }
  reset();
  cf("s/x", "out", COPYFILE_DATA);
  cf("s/f", "d", COPYFILE_ALL | COPYFILE_EXCL);
  cf("s/f", "out2", COPYFILE_ALL | COPYFILE_EXCL);
  cf("s/f", "d", COPYFILE_DATA | COPYFILE_UNLINK);
  reset();
  link("d", "out-hard");
  cf("s/f", "d", COPYFILE_DATA | COPYFILE_UNLINK);
  show("out-hard");
  cf("missing", "out3", COPYFILE_ALL);
  cf("s/f", "nodir/out", COPYFILE_ALL);
  cf("s/f", "s/f", COPYFILE_ALL);
  cf("s/f", "s", COPYFILE_DATA);
  cf("s", "out4", COPYFILE_DATA);
  cf("s", "out5", COPYFILE_ALL);
  cf("s/f", NULL, COPYFILE_ALL);
  cf(NULL, "out6", COPYFILE_ALL);
  cf("s/f", "out7", 0);
  end("files");
}

static void s_links(void) {
  begin();
  reset();
  cf("s/lf", "out", COPYFILE_ALL);
  cf("s/lf", "out2", COPYFILE_ALL | COPYFILE_NOFOLLOW_SRC);
  cf("s/dangling", "out3", COPYFILE_ALL);
  cf("s/dangling", "out4", COPYFILE_ALL | COPYFILE_NOFOLLOW);
  symlink("d", "out5");
  cf("s/f", "out5", COPYFILE_DATA);
  show("d");
  reset();
  symlink("d", "out6");
  cf("s/f", "out6", COPYFILE_DATA | COPYFILE_NOFOLLOW_DST);
  show("d");
  end("links");
}

static void s_check_move(void) {
  begin();
  reset();
  static const copyfile_flags_t flags[] = {COPYFILE_DATA, COPYFILE_STAT, COPYFILE_ACL};
  for (size_t i = 0; i < sizeof flags / sizeof *flags; i++)
    P("check %x -> %x\n", flags[i], copyfile("s/f", NULL, NULL, flags[i] | COPYFILE_CHECK));
  cf("s/f", "out", COPYFILE_DATA | COPYFILE_MOVE);
  show("s/f");
  end("check_move");
}

static void tree(const char *root) {
  static const char *const names[] = {"", "/f", "/x", "/sub", "/sub/g", "/lf", "/lsub", "/dangling", "/s", "/s/f"};
  for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
    char p[128];
    snprintf(p, sizeof p, "%s%s", root, names[i]);
    show(p);
  }
}

/* A dangling link stops a following walk at a point that depends on the
 * directory order, so it gets its own scenario. */
static void reset_tree(void) {
  reset();
  unlink("s/dangling");
}

static void s_recursive(void) {
  begin();
  reset_tree();
  cf("s", "out", COPYFILE_ALL | COPYFILE_RECURSIVE);
  tree("out");
  reset_tree();
  mkdir("out", 0755);
  cf("s", "out", COPYFILE_ALL | COPYFILE_RECURSIVE);
  tree("out");
  reset_tree();
  mkdir("out", 0755);
  cf("s/", "out", COPYFILE_ALL | COPYFILE_RECURSIVE);
  tree("out");
  reset_tree();
  cf("s", "out", COPYFILE_DATA | COPYFILE_RECURSIVE);
  tree("out");
  reset_tree();
  cf("s/f", "out", COPYFILE_ALL | COPYFILE_RECURSIVE);
  reset();
  cf("s", "out2", COPYFILE_ALL | COPYFILE_RECURSIVE | COPYFILE_NOFOLLOW);
  tree("out2");
  reset();
  system("rm -rf s/f s/x s/sub s/lf s/lsub");
  cf("s", "out3", COPYFILE_ALL | COPYFILE_RECURSIVE);
  end("recursive");
}

static void fc(const char *label, int from, int to, copyfile_flags_t flags) {
  errno = 0;
  int r = fcopyfile(from, to, NULL, flags);
  P("%s -> %d errno=%d from_at=%lld to_at=%lld\n", label, r, r < 0 ? errno : 0, (long long)lseek(from, 0, SEEK_CUR),
    (long long)lseek(to, 0, SEEK_CUR));
}

static void s_fcopy(void) {
  begin();
  reset();
  int in = open("s/f", O_RDONLY), out = open("out", O_CREAT | O_RDWR, 0600);
  fc("data", in, out, COPYFILE_DATA);
  show("out");
  lseek(in, 5, SEEK_SET);
  lseek(out, 3, SEEK_SET);
  fc("offsets", in, out, COPYFILE_DATA);
  show("out");
  fc("stat", in, out, COPYFILE_STAT);
  show("out");
  fc("xattr", in, out, COPYFILE_XATTR | COPYFILE_ACL);
  close(out);
  out = open("d", O_RDWR);
  lseek(in, 0, SEEK_SET);
  fc("longer-destination", in, out, COPYFILE_DATA);
  show("d");
  fc("bad-from", -1, out, COPYFILE_DATA);
  fc("bad-to", in, -1, COPYFILE_DATA);
  close(out);
  out = open("d", O_RDONLY);
  fc("readonly-to", in, out, COPYFILE_DATA);
  fc("readonly-stat", in, out, COPYFILE_STAT);
  fc("readonly-xattr", in, out, COPYFILE_XATTR | COPYFILE_ACL);
  close(out);
  close(in);
  mkdir("out-dir", 0700);
  in = open("s", O_RDONLY);
  out = open("out-dir", O_RDONLY);
  fc("dir-xattr", in, out, COPYFILE_XATTR | COPYFILE_ACL);
  fc("dir-stat", in, out, COPYFILE_STAT);
  show("out-dir");
  fc("dir-data", in, out, COPYFILE_DATA);
  close(out);
  close(in);
  end("fcopyfile");
}

static int cb_answer_dir, cb_answer_file;
static const char *cb_only;
static int status(int what, int stage, copyfile_state_t s, const char *src, const char *dst, void *ctx) {
  if (what == COPYFILE_COPY_DATA || what == COPYFILE_COPY_XATTR) {
    if (what == COPYFILE_COPY_DATA && stage == COPYFILE_PROGRESS) {
      off_t copied = -1;
      copyfile_state_get(s, COPYFILE_STATE_COPIED, &copied);
      P("    progress copied=%lld\n", (long long)copied);
    }
    return COPYFILE_CONTINUE;
  }
  P("    cb what=%d stage=%d %s -> %s ctx=%d\n", what, stage, src ? src : "NULL", dst ? dst : "NULL", *(int *)ctx);
  if (cb_only && src && strstr(src, cb_only) && stage == COPYFILE_START)
    return what == COPYFILE_RECURSE_DIR ? cb_answer_dir : cb_answer_file;
  return COPYFILE_CONTINUE;
}

static void s_state(void) {
  begin();
  reset();
  copyfile_state_t s = copyfile_state_alloc();
  int fd = 5, bs = 5;
  off_t copied = 5;
  char *name = "x";
  P("fresh get %d fd=%d\n", copyfile_state_get(s, COPYFILE_STATE_SRC_FD, &fd), fd);
  P("fresh dst %d fd=%d\n", copyfile_state_get(s, COPYFILE_STATE_DST_FD, &fd), fd);
  P("fresh copied %d %lld\n", copyfile_state_get(s, COPYFILE_STATE_COPIED, &copied), (long long)copied);
  P("fresh name %d %s\n", copyfile_state_get(s, COPYFILE_STATE_SRC_FILENAME, &name), name ? name : "NULL");
  P("run %d\n", copyfile("s/f", "out", s, COPYFILE_DATA));
  copyfile_state_get(s, COPYFILE_STATE_COPIED, &copied);
  copyfile_state_get(s, COPYFILE_STATE_SRC_FILENAME, &name);
  P("copied %lld src=%s", (long long)copied, name ? name : "NULL");
  copyfile_state_get(s, COPYFILE_STATE_DST_FILENAME, &name);
  P(" dst=%s", name ? name : "NULL");
  copyfile_state_get(s, COPYFILE_STATE_SRC_FD, &fd);
  P(" srcfd_open=%d\n", fd >= 0 && fcntl(fd, F_GETFD) >= 0);
  errno = 0;
  int r = copyfile_state_get(s, 999, &bs);
  P("unknown get %d %d\n", r, errno);
  errno = 0;
  r = copyfile_state_set(s, 999, &bs);
  P("unknown set %d %d\n", r, errno);
  P("free %d free-null %d\n", copyfile_state_free(s), copyfile_state_free(NULL));

  int ctx = 42;
  for (int round = 0; round < 4; round++) {
    reset();
    system("rm -rf s/lf s/lsub s/dangling s/x");
    s = copyfile_state_alloc();
    copyfile_state_set(s, COPYFILE_STATE_STATUS_CB, (const void *)status);
    copyfile_state_set(s, COPYFILE_STATE_STATUS_CTX, &ctx);
    cb_only = round == 0 ? NULL : round == 1 ? "sub" : round == 2 ? "s/f" : "s/f";
    cb_answer_dir = round == 1 ? COPYFILE_SKIP : COPYFILE_CONTINUE;
    cb_answer_file = round == 3 ? COPYFILE_QUIT : COPYFILE_SKIP;
    if (round == 1) cb_answer_file = COPYFILE_CONTINUE;
    errno = 0;
    r = copyfile("s", "out", s, COPYFILE_DATA | COPYFILE_RECURSIVE);
    P("  round %d -> %d errno=%d f=%d g=%d\n", round, r, r < 0 ? errno : 0, !access("out/f", 0), !access("out/sub/g", 0));
    copyfile_state_free(s);
  }
  reset();
  s = copyfile_state_alloc();
  copyfile_state_set(s, COPYFILE_STATE_STATUS_CB, (const void *)status);
  copyfile_state_set(s, COPYFILE_STATE_STATUS_CTX, &ctx);
  cb_only = NULL;
  P("single %d\n", copyfile("s/f", "out", s, COPYFILE_DATA));
  copyfile_state_free(s);
  end("state");
}

static void rm(const char *path, removefile_flags_t flags) {
  errno = 0;
  int r = removefile(path, NULL, flags);
  int e = errno;
  struct stat sb;
  P("removefile(%s,%x) -> %d errno=%d left=%d\n", path, flags, r, r ? e : 0, !lstat(path, &sb));
}

static int rm_answer;
static const char *rm_only;
static int confirm(removefile_state_t s, const char *path, void *ctx) {
  const char *tail = strstr(path, "s");
  P("    confirm %s ctx=%d\n", tail ? tail : path, *(int *)ctx);
  return rm_only && strstr(path, rm_only) ? rm_answer : REMOVEFILE_PROCEED;
}
static int on_error(removefile_state_t s, const char *path, void *ctx) {
  int e = -1;
  removefile_state_get(s, REMOVEFILE_STATE_ERRNO, &e);
  P("    error %s errno=%d\n", strstr(path, "s") ? strstr(path, "s") : path, e);
  return rm_answer;
}

static void s_remove(void) {
  begin();
  reset();
  rm("s/f", 0);
  rm("s/lsub", REMOVEFILE_RECURSIVE);
  P("sub kept=%d\n", !access("s/sub/g", 0));
  rm("s/sub", 0);
  rm("missing", 0);
  rm("missing", REMOVEFILE_RECURSIVE);
  mkdir("s/empty", 0755);
  rm("s/empty", 0);
  rm("s", REMOVEFILE_RECURSIVE | REMOVEFILE_KEEP_PARENT);
  P("kept parent empty=%d\n", rmdir("s") == 0);
  reset();
  rm("s", REMOVEFILE_RECURSIVE);
  reset();
  rm("s/f", REMOVEFILE_KEEP_PARENT);
  rm("s", REMOVEFILE_RECURSIVE | REMOVEFILE_SECURE_1_PASS);
  int ctx = 7;
  for (int round = 0; round < 3; round++) {
    reset();
    system("rm -rf s/lf s/lsub s/dangling s/x");
    removefile_state_t s = removefile_state_alloc();
    removefile_state_set(s, REMOVEFILE_STATE_CONFIRM_CALLBACK, (const void *)confirm);
    removefile_state_set(s, REMOVEFILE_STATE_CONFIRM_CONTEXT, &ctx);
    rm_only = round == 0 ? NULL : round == 1 ? "sub" : "/f";
    rm_answer = round == 2 ? REMOVEFILE_STOP : REMOVEFILE_SKIP;
    errno = 0;
    int r = removefile("s", s, REMOVEFILE_RECURSIVE);
    P("  round %d -> %d errno=%d f=%d g=%d\n", round, r, r ? errno : 0, !access("s/f", 0), !access("s/sub/g", 0));
    removefile_state_free(s);
  }
  for (int round = 0; round < 2; round++) {
    reset();
    system("rm -rf s/lf s/lsub s/dangling s/x");
    chmod("s/sub", 0500);
    removefile_state_t s = removefile_state_alloc();
    removefile_state_set(s, REMOVEFILE_STATE_ERROR_CALLBACK, (const void *)on_error);
    removefile_state_set(s, REMOVEFILE_STATE_ERROR_CONTEXT, &ctx);
    rm_answer = round ? REMOVEFILE_STOP : REMOVEFILE_PROCEED;
    errno = 0;
    int r = removefile("s", s, REMOVEFILE_RECURSIVE);
    P("  error round %d -> %d errno=%d f=%d g=%d\n", round, r, r ? errno : 0, !access("s/f", 0), !access("s/sub/g", 0));
    removefile_state_free(s);
    chmod("s/sub", 0700);
  }
  reset();
  chmod("s/sub", 0500);
  rm("s", REMOVEFILE_RECURSIVE);
  chmod("s/sub", 0700);
  end("removefile");
}


#include <sys/xattr.h>
static void listx(const char *p) {
  char b[1024];
  ssize_t n = listxattr(p, b, sizeof b, 0);
  P("xattrs(%s):", p);
  if (n < 0) { P(" error %d\n", errno); return; }
  for (ssize_t i = 0; i < n; i += (ssize_t)strlen(b + i) + 1) {
    if (strncmp(b + i, "com.apple.provenance", 20) == 0) continue;
    char v[64] = {0};
    ssize_t m = getxattr(p, b + i, v, sizeof v - 1, 0, 0);
    P(" %s=%.*s", b + i, (int)(m < 0 ? 0 : m), v);
  }
  P("\n");
}
static void s_xattr(void) {
  begin();
  put_file("xs", "data");
  setxattr("xs", "first", "one", 3, 0, 0);
  setxattr("xs", "second", "two", 3, 0, 0);
  static const copyfile_flags_t flags[] = {COPYFILE_DATA, COPYFILE_XATTR, COPYFILE_METADATA, COPYFILE_ALL, COPYFILE_STAT};
  for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
    unlink("xd");
    P("flags %x -> %d\n", flags[i], copyfile("xs", "xd", NULL, flags[i]));
    listx("xd");
    P("data '%s'\n", slurp("xd"));
  }
  put_file("xe", "old");
  setxattr("xe", "stale", "x", 1, 0, 0);
  P("over existing -> %d\n", copyfile("xs", "xe", NULL, COPYFILE_ALL));
  listx("xe");
  mkdir("xdir", 0755);
  setxattr("xdir", "dk", "dv", 2, 0, 0);
  rmdir("xdir2");
  P("dir -> %d\n", copyfile("xdir", "xdir2", NULL, COPYFILE_ALL));
  listx("xdir2");
  unlink("xl"); symlink("xs", "xl");
  unlink("xl2");
  P("link -> %d\n", copyfile("xl", "xl2", NULL, COPYFILE_ALL | COPYFILE_NOFOLLOW));
  P("fcopyfile ");
  int a = open("xs", O_RDONLY), b = open("xf", O_WRONLY | O_CREAT | O_TRUNC, 0644);
  P("-> %d\n", fcopyfile(a, b, NULL, COPYFILE_ALL));
  close(a); close(b);
  listx("xf");
  unlink("xmoved");
  P("move -> %d\n", copyfile("xs", "xmoved", NULL, COPYFILE_ALL | COPYFILE_MOVE));
  listx("xmoved");
  end("xattr");
}

int main(void) {
  enter_work("copyfile");
  printf("{\n  \"scenarios\": [");
  s_files();
  s_links();
  s_check_move();
  s_recursive();
  s_fcopy();
  s_state();
  s_remove();
  s_xattr();
  printf("\n  ]\n}\n");
  fflush(stdout);
  leave_work();
  return 0;
}
