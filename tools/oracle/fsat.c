/* Oracle scenario (fsat): open and openat flags and errno, the *at namespace
 * calls (unlinkat, renameat, linkat, symlinkat, readlinkat, mkdirat), utime and
 * realpath. Same harness as fsops.c. Original header follows.
 * namespace and metadata-changing file operations (mkdir,
 * rmdir, unlink, remove, rename, link, symlink, readlink, truncate, ftruncate,
 * chdir, getcwd, umask, chmod family, chown family, utimes family, fsync).
 * Each call is exercised on its success path and on the failure kinds that
 * differ between systems; the result is the return value, errno and the
 * observable file system state. Work happens in a fresh temporary directory.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <utime.h>

static int first = 1;
static char out[8192];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void P(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
}

static char root[256];
static int seq;
/* Every scenario runs in its own empty directory. */
static void begin(void) {
  on = 0; out[0] = 0;
  char n[300];
  snprintf(n, sizeof n, "%s/s%d", root, ++seq);
  mkdir(n, 0755);
  if (chdir(n)) exit(1);
}
static void end(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  for (size_t i = 0; i < on; i++) {
    unsigned char c = (unsigned char)out[i];
    if (c == '\n') printf("\\n"); else if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20 || c > 0x7e) printf("\\u%04x", c); else putchar(c);
  }
  printf("\"}");
  first = 0;
}

#define T(label, expr) do { errno = 0; long r_ = (long)(expr); int e_ = errno; P(label " rc=%ld errno=%d\n", r_, r_ < 0 ? e_ : 0); } while (0)
#define RC(expr) (rc_ = (long)(expr))
static long rc_;
static void mk(const char *p, const char *data) {
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0) return;
  if (data) { ssize_t w = write(fd, data, strlen(data)); (void)w; }
  close(fd);
}
static int exists(const char *p) { struct stat st; return lstat(p, &st) == 0; }


static const char *kind(int fd) { struct stat st; if (fstat(fd, &st)) return "bad"; return S_ISDIR(st.st_mode) ? "dir" : S_ISREG(st.st_mode) ? "reg" : "other"; }

static void s_open(void) {
  begin();
  umask(022);
  T("open_missing", open("zz", O_RDONLY));
  int fd = open("f", O_WRONLY | O_CREAT, 0640); P("create fd_ok=%d\n", fd >= 3);
  struct stat st; fstat(fd, &st); P("create_mode=%o size=%lld\n", st.st_mode & 07777, (long long)st.st_size);
  write(fd, "hello", 5); close(fd);
  T("open_excl_existing", open("f", O_WRONLY | O_CREAT | O_EXCL, 0600));
  fd = open("f", O_WRONLY | O_CREAT, 0600); fstat(fd, &st); P("creat_existing_keeps size=%lld mode=%o\n", (long long)st.st_size, st.st_mode & 07777); close(fd);
  fd = open("f", O_WRONLY | O_TRUNC); fstat(fd, &st); P("trunc size=%lld\n", (long long)st.st_size);
  write(fd, "ab", 2); close(fd);
  fd = open("f", O_WRONLY | O_APPEND); write(fd, "cd", 2); lseek(fd, 0, SEEK_SET); write(fd, "ef", 2); close(fd);
  char b[16] = {0}; fd = open("f", O_RDONLY); ssize_t n = read(fd, b, sizeof b); P("append n=%zd data=%s\n", n, b); close(fd);
  fd = open("f", O_RDONLY); P("write_on_rdonly rc=%zd errno=%d\n", write(fd, "x", 1), errno); close(fd);
  fd = open("f", O_WRONLY); P("read_on_wronly rc=%zd errno=%d\n", read(fd, b, 1), errno); close(fd);
  mkdir("d", 0755);
  T("open_dir_wronly", open("d", O_WRONLY));
  T("open_dir_rdwr", open("d", O_RDWR));
  fd = open("d", O_RDONLY); P("open_dir_rdonly kind=%s\n", fd >= 0 ? kind(fd) : "fail"); P("read_dir rc=%zd errno=%d\n", read(fd, b, 1), errno); close(fd);
  T("open_creat_dir", open("d", O_WRONLY | O_CREAT, 0644));
  T("open_directory_on_file", open("f", O_RDONLY | O_DIRECTORY));
  fd = open("d", O_RDONLY | O_DIRECTORY); P("open_directory_ok=%d\n", fd >= 0); close(fd);
  T("open_under_file", open("f/x", O_RDONLY));
  T("open_creat_under_file", open("f/x", O_WRONLY | O_CREAT, 0644));
  T("open_creat_missing_parent", open("no/x", O_WRONLY | O_CREAT, 0644));
  T("open_empty", open("", O_RDONLY));
  T("open_long", open("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", O_RDONLY));
  symlink("f", "sl"); symlink("loopb", "loopa"); symlink("loopa", "loopb"); symlink("nowhere", "dang");
  fd = open("sl", O_RDONLY); P("open_symlink ok=%d\n", fd >= 0); close(fd);
  T("open_nofollow_symlink", open("sl", O_RDONLY | O_NOFOLLOW));
  fd = open("f", O_RDONLY | O_NOFOLLOW); P("open_nofollow_regular ok=%d\n", fd >= 0); close(fd);
  T("open_loop", open("loopa", O_RDONLY));
  T("open_dangling", open("dang", O_RDONLY));
  fd = open("dang", O_WRONLY | O_CREAT, 0644); P("open_creat_through_dangling fd_ok=%d target_exists=%d\n", fd >= 0, exists("nowhere")); if (fd >= 0) close(fd);
  symlink("nowhere3", "dang3"); T("open_excl_dangling", open("dang3", O_WRONLY | O_CREAT | O_EXCL, 0644));
  symlink("f", "sl2"); T("open_excl_symlink", open("sl2", O_WRONLY | O_CREAT | O_EXCL, 0644));
  T("open_trailing_slash_file", open("f/", O_RDONLY));
  fd = open("d/", O_RDONLY); P("open_trailing_slash_dir ok=%d\n", fd >= 0); close(fd);
  fd = open("f", O_RDONLY | O_CLOEXEC); P("cloexec=%d\n", fcntl(fd, F_GETFD) & FD_CLOEXEC); close(fd);
  fd = open("f", O_RDONLY); P("no_cloexec=%d\n", fcntl(fd, F_GETFD) & FD_CLOEXEC); close(fd);
  fd = open("g", O_WRONLY | O_CREAT | O_EXCL, 0777); fstat(fd, &st); P("excl_create_mode=%o\n", st.st_mode & 07777); close(fd);
  fd = open("h", O_RDWR | O_CREAT | O_TRUNC, 0644); P("rw_create ok=%d\n", fd >= 0); close(fd);
  T("open_bad_access", open("f", 3));
  fd = open("f", O_RDONLY | O_SYNC); P("o_sync ok=%d\n", fd >= 0); close(fd);
  fd = open("/dev/null", O_RDWR); P("dev_null kind=%s write=%zd read=%zd\n", kind(fd), write(fd, "abc", 3), read(fd, b, 4)); close(fd);
  fd = open("/dev/zero", O_RDONLY); memset(b, 1, 4); ssize_t z = read(fd, b, 4); P("dev_zero read=%zd zeros=%d\n", z, b[0] == 0 && b[3] == 0); close(fd);
  fd = open("/dev/urandom", O_RDONLY); P("dev_urandom read=%zd\n", read(fd, b, 8)); close(fd);
  end("open");
}

static void s_openat(void) {
  begin();
  mkdir("d", 0755); mk("d/f", "in-d"); mk("top", "top");
  int dfd = open("d", O_RDONLY);
  int fd = openat(dfd, "f", O_RDONLY); char b[16] = {0}; ssize_t n = fd >= 0 ? read(fd, b, 15) : -1; P("openat_rel ok=%d data=%.*s\n", fd >= 0, (int)(n < 0 ? 0 : n), b); if (fd >= 0) close(fd);
  fd = openat(dfd, "/dev/null", O_RDONLY); P("openat_abs_ignores_dirfd ok=%d\n", fd >= 0); if (fd >= 0) close(fd);
  fd = openat(AT_FDCWD, "top", O_RDONLY); P("openat_cwd ok=%d\n", fd >= 0); if (fd >= 0) close(fd);
  T("openat_missing", openat(dfd, "zz", O_RDONLY));
  fd = openat(dfd, "../top", O_RDONLY); P("openat_dotdot ok=%d\n", fd >= 0); if (fd >= 0) close(fd);
  fd = openat(dfd, "new", O_WRONLY | O_CREAT | O_EXCL, 0600); P("openat_create ok=%d in_d=%d\n", fd >= 0, exists("d/new")); if (fd >= 0) close(fd);
  T("openat_excl_existing", openat(dfd, "new", O_WRONLY | O_CREAT | O_EXCL, 0600));
  T("openat_badfd", openat(-1, "f", O_RDONLY));
  T("openat_closed_fd", openat(999, "f", O_RDONLY));
  int ffd = open("top", O_RDONLY);
  T("openat_file_dirfd", openat(ffd, "x", O_RDONLY));
  T("openat_empty_path", openat(dfd, "", O_RDONLY));
  T("openat_under_file", openat(dfd, "f/x", O_RDONLY));
  symlink("f", "d/sl");
  T("openat_nofollow", openat(dfd, "sl", O_RDONLY | O_NOFOLLOW));
  fd = openat(dfd, ".", O_RDONLY); P("openat_dot kind=%s\n", fd >= 0 ? kind(fd) : "fail"); if (fd >= 0) close(fd);
  close(ffd); close(dfd);
  end("openat");
}

static void s_at_ops(void) {
  begin();
  umask(022);
  mkdir("d", 0755); mk("d/a", "A"); mk("top", "T");
  int dfd = open("d", O_RDONLY);
  P("mkdirat rc=%d exists=%d\n", mkdirat(dfd, "sub", 0755), exists("d/sub"));
  T("mkdirat_again", mkdirat(dfd, "sub", 0755));
  T("mkdirat_cwd", mkdirat(AT_FDCWD, "cd", 0755));
  T("mkdirat_badfd", mkdirat(-1, "x", 0755));
  struct stat st; stat("d/sub", &st); P("mkdirat_mode=%o\n", st.st_mode & 07777);
  P("symlinkat rc=%d\n", symlinkat("a", dfd, "sl")); char buf[32]; ssize_t n = readlinkat(dfd, "sl", buf, sizeof buf); P("readlinkat n=%zd text=%.*s\n", n, (int)(n < 0 ? 0 : n), buf);
  T("symlinkat_exists", symlinkat("a", dfd, "sl"));
  n = readlinkat(dfd, "a", buf, sizeof buf); P("readlinkat_nonlink n=%zd errno=%d\n", n, n < 0 ? errno : 0);
  n = readlinkat(dfd, "zz", buf, sizeof buf); P("readlinkat_missing n=%zd errno=%d\n", n, n < 0 ? errno : 0);
  n = readlinkat(-1, "sl", buf, sizeof buf); P("readlinkat_badfd n=%zd errno=%d\n", n, n < 0 ? errno : 0);
  P("linkat rc=%d\n", linkat(dfd, "a", dfd, "hard", 0)); stat("d/a", &st); P("linkat_nlink=%d\n", (int)st.st_nlink);
  T("linkat_exists", linkat(dfd, "a", dfd, "hard", 0));
  T("linkat_missing", linkat(dfd, "zz", dfd, "h2", 0));
  P("linkat_cross rc=%d\n", linkat(dfd, "a", AT_FDCWD, "cross", 0));
  P("linkat_symlink_nofollow rc=%d\n", linkat(dfd, "sl", dfd, "lnk", 0)); lstat("d/lnk", &st); P("linkat_nofollow_type=%o\n", st.st_mode & S_IFMT);
  P("linkat_follow rc=%d\n", linkat(dfd, "sl", dfd, "lnk2", AT_SYMLINK_FOLLOW)); lstat("d/lnk2", &st); P("linkat_follow_type=%o\n", st.st_mode & S_IFMT);
  T("linkat_badfd", linkat(-1, "a", dfd, "h3", 0));
  P("renameat rc=%d moved=%d\n", renameat(dfd, "a", dfd, "b"), exists("d/b") && !exists("d/a"));
  P("renameat_cross rc=%d\n", renameat(dfd, "b", AT_FDCWD, "moved")); 
  T("renameat_missing", renameat(dfd, "zz", dfd, "y"));
  T("renameat_badfd", renameat(-1, "moved", dfd, "y"));
  T("renameat_dir_over_file", renameat(dfd, "sub", AT_FDCWD, "top"));
  T("unlinkat_missing", unlinkat(dfd, "zz", 0));
  T("unlinkat_dir_noflag", unlinkat(dfd, "sub", 0));
  T("unlinkat_file_removedir", unlinkat(dfd, "hard", AT_REMOVEDIR));
  mk("d/sub/x", "x");
  T("unlinkat_nonempty_dir", unlinkat(dfd, "sub", AT_REMOVEDIR));
  P("unlinkat_file rc=%d gone=%d\n", unlinkat(dfd, "sub/x", 0), !exists("d/sub/x"));
  P("unlinkat_dir rc=%d gone=%d\n", unlinkat(dfd, "sub", AT_REMOVEDIR), !exists("d/sub"));
  P("unlinkat_cwd rc=%d\n", unlinkat(AT_FDCWD, "top", 0));
  T("unlinkat_badfd", unlinkat(-1, "sl", 0));
  P("unlinkat_symlink rc=%d\n", unlinkat(dfd, "sl", 0));
  close(dfd);
  end("at_ops");
}

static void s_utime(void) {
  begin();
  mk("f", "x");
  struct utimbuf ub = {1000000000, 1100000000};
  struct stat st;
  P("utime rc=%d\n", utime("f", &ub)); stat("f", &st);
  P("atime=%lld mtime=%lld\n", (long long)st.st_atime, (long long)st.st_mtime);
  time_t t0 = time(NULL);
  P("utime_null rc=%d\n", utime("f", NULL)); stat("f", &st);
  P("null_is_now %d\n", llabs((long long)(st.st_mtime - t0)) < 10);
  T("utime_missing", utime("zz", &ub));
  T("utime_under_file", utime("f/x", &ub));
  end("utime");
}

static void s_realpath(void) {
  begin();
  char base[PATH_MAX]; getcwd(base, sizeof base);
  mkdir("d", 0755); mkdir("d/e", 0755); mk("d/f", "x"); symlink("d/e", "ln"); symlink("d/f", "lf"); symlink("loopb", "loopa"); symlink("loopa", "loopb"); symlink("nowhere", "dang");
  char out[PATH_MAX];
  char *r = realpath("d/e/../f", out); P("dotdot ok=%d same=%d\n", r == out, r && strcmp(out, strcat(strcpy((char[PATH_MAX + 16]){0}, base), "/d/f")) == 0);
  char exp[PATH_MAX + 16];
  r = realpath("ln", out); snprintf(exp, sizeof exp, "%s/d/e", base); P("symlink_dir same=%d\n", r && !strcmp(out, exp));
  r = realpath("lf", out); snprintf(exp, sizeof exp, "%s/d/f", base); P("symlink_file same=%d\n", r && !strcmp(out, exp));
  r = realpath(".", out); P("dot same=%d\n", r && !strcmp(out, base));
  r = realpath("d/./e/", out); snprintf(exp, sizeof exp, "%s/d/e", base); P("trailing_slash same=%d\n", r && !strcmp(out, exp));
  r = realpath("d//e", out); P("double_slash same=%d\n", r && !strcmp(out, exp));
  r = realpath("/", out); P("root %s\n", r ? out : "NULL");
  r = realpath("d/e/../../d/f", out); snprintf(exp, sizeof exp, "%s/d/f", base); P("updown same=%d\n", r && !strcmp(out, exp));
  r = realpath("d/f", NULL); P("alloc ok=%d same=%d\n", r != NULL, r && !strcmp(r, exp)); free(r);
  errno = 0; r = realpath("zz", out); P("missing null=%d errno=%d\n", r == NULL, errno);
  errno = 0; r = realpath("d/zz/x", out); P("missing_mid null=%d errno=%d\n", r == NULL, errno);
  errno = 0; r = realpath("d/f/x", out); P("under_file null=%d errno=%d\n", r == NULL, errno);
  errno = 0; r = realpath("", out); P("empty null=%d errno=%d\n", r == NULL, errno);
  errno = 0; r = realpath(NULL, out); P("null_path null=%d errno=%d\n", r == NULL, errno);
  errno = 0; r = realpath("loopa", out); P("loop null=%d errno=%d\n", r == NULL, errno);
  errno = 0; r = realpath("dang", out); P("dangling null=%d errno=%d\n", r == NULL, errno);
  end("realpath");
}

int main(void) {
  char tmpl[] = "/tmp/khatXXXXXX"; if (!mkdtemp(tmpl)) return 1; strcpy(root, tmpl);
  printf("{\n  \"scenarios\": [");
  s_open(); s_openat(); s_at_ops(); s_utime(); s_realpath();
  printf("\n  ]\n}\n");
  return 0;
}
