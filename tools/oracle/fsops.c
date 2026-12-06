/* Oracle scenario: namespace and metadata-changing file operations (mkdir,
 * rmdir, unlink, remove, rename, link, symlink, readlink, truncate, ftruncate,
 * chdir, getcwd, umask, chmod family, chown family, utimes family, fsync).
 * Each call is exercised on its success path and on the failure kinds that
 * differ between systems; the result is the return value, errno and the
 * observable file system state. Work happens in a fresh temporary directory.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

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
static long long size_of(const char *p) { struct stat st; return stat(p, &st) ? -1 : (long long)st.st_size; }

static void s_mkdir_rmdir(void) {
  begin();
  umask(022);
  T("mkdir", mkdir("d", 0755));
  T("mkdir_again", mkdir("d", 0755));
  T("mkdir_missing_parent", mkdir("nope/x", 0755));
  mk("f", "x");
  T("mkdir_under_file", mkdir("f/x", 0755));
  T("mkdir_on_file", mkdir("f", 0755));
  T("mkdir_empty", mkdir("", 0755));
  RC(mkdir("ts/", 0755)); P("mkdir_trailing_slash rc=%ld exists=%d\n", rc_, exists("ts"));
  struct stat st; stat("d", &st); P("mkdir_mode=%o\n", st.st_mode & 07777);
  T("mkdir_long", mkdir("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 0755));
  mk("d/in", "x");
  T("rmdir_nonempty", rmdir("d"));
  unlink("d/in");
  RC(rmdir("d")); P("rmdir rc=%ld exists=%d\n", rc_, exists("d"));
  T("rmdir_missing", rmdir("d"));
  T("rmdir_file", rmdir("f"));
  T("rmdir_dot", rmdir("."));
  T("rmdir_under_file", rmdir("f/x"));
  mkdir("sd", 0755);
  P("rmdir_trailing_slash rc=%d\n", rmdir("sd/"));
  symlink("ts", "tl");
  T("rmdir_symlink", rmdir("tl"));
  end("mkdir_rmdir");
}

static void s_unlink(void) {
  begin();
  mk("a", "x");
  RC(unlink("a")); P("unlink rc=%ld exists=%d\n", rc_, exists("a"));
  T("unlink_missing", unlink("a"));
  mkdir("dir", 0755);
  T("unlink_dir", unlink("dir"));
  mk("f", "x");
  T("unlink_under_file", unlink("f/x"));
  T("unlink_trailing_slash_on_file", unlink("f/"));
  T("unlink_empty", unlink(""));
  symlink("f", "sl"); unlink("sl");
  P("unlink_symlink_keeps_target=%d link_gone=%d\n", exists("f"), !exists("sl"));
  symlink("nowhere", "dang");
  P("unlink_dangling rc=%d\n", unlink("dang"));
  int fd = open("f", O_RDWR); unlink("f");
  char b[4]; ssize_t w = write(fd, "abc", 3); lseek(fd, 0, SEEK_SET); ssize_t r = read(fd, b, 4);
  P("open_unlinked_still_usable write=%zd read=%zd\n", w, r); close(fd);
  mk("g", "x"); RC(remove("g")); P("remove_file rc=%ld exists=%d\n", rc_, exists("g"));
  mkdir("h", 0755); RC(remove("h")); P("remove_dir rc=%ld exists=%d\n", rc_, exists("h"));
  mkdir("h2", 0755); mk("h2/x", "x"); T("remove_nonempty_dir", remove("h2"));
  T("remove_missing", remove("zz"));
  end("unlink");
}

static void s_rename(void) {
  begin();
  mk("a", "AAA"); mk("b", "BB");
  RC(rename("a", "b")); P("rename rc=%ld a_exists=%d b_size=%lld\n", rc_, exists("a"), size_of("b"));
  T("rename_missing", rename("a", "c"));
  P("rename_same rc=%d\n", rename("b", "b"));
  mkdir("d1", 0755); mkdir("d2", 0755); mk("d2/x", "x"); mk("f", "x");
  T("file_over_dir", rename("f", "d1"));
  T("dir_over_file", rename("d1", "f"));
  T("dir_over_nonempty", rename("d1", "d2"));
  unlink("d2/x");
  RC(rename("d2", "d1")); P("dir_over_empty rc=%ld d2_gone=%d d1_rmdir=%d\n", rc_, !exists("d2"), rmdir("d1"));
  mkdir("e1", 0755); mkdir("e2", 0755);
  P("dir_over_empty_dir rc=%d\n", rename("e1", "e2"));
  mkdir("p", 0755); mkdir("p/q", 0755);
  T("dir_into_self", rename("p", "p/q/p"));
  T("missing_dest_parent", rename("f", "no/such/f"));
  T("empty_src", rename("", "zzz"));
  T("src_under_file", rename("f/x", "zzz"));
  mk("t", "T"); symlink("t", "ln");
  RC(rename("ln", "ln2")); P("rename_symlink rc=%ld target_kept=%d\n", rc_, exists("t"));
  struct stat st; lstat("ln2", &st); P("moved_type=%o\n", st.st_mode & S_IFMT);
  T("file_trailing_slash", rename("t/", "t2"));
  end("rename");
}

static void s_links(void) {
  begin();
  mk("t", "hello");
  P("link rc=%d\n", link("t", "h1"));
  struct stat a, b; stat("t", &a); stat("h1", &b);
  P("link_same_ino=%d nlink=%d\n", a.st_ino == b.st_ino, (int)a.st_nlink);
  T("link_exists", link("t", "h1"));
  T("link_missing", link("zz", "h2"));
  mkdir("d", 0755);
  T("link_dir", link("d", "dl"));
  T("link_missing_parent", link("t", "no/h"));
  T("link_under_file", link("t/x", "h3"));
  unlink("t"); stat("h1", &a); P("link_survives_unlink size=%lld nlink=%d\n", size_of("h1"), (int)a.st_nlink);

  P("symlink rc=%d\n", symlink("h1", "s1"));
  T("symlink_exists", symlink("h1", "s1"));
  T("symlink_missing_parent", symlink("h1", "no/s"));
  T("symlink_empty_name", symlink("h1", ""));
  P("symlink_dangling rc=%d\n", symlink("does-not-exist", "s3"));
  lstat("s1", &a); P("symlink_size=%lld type=%o\n", (long long)a.st_size, a.st_mode & S_IFMT);
  char buf[64];
  memset(buf, 'Z', sizeof buf);
  ssize_t n = readlink("s1", buf, sizeof buf);
  P("readlink n=%zd text=%.*s next=%c\n", n, (int)n, buf, buf[2]);
  memset(buf, 'Z', sizeof buf);
  n = readlink("s1", buf, 1); P("readlink_short n=%zd c=%c next=%c\n", n, buf[0], buf[1]);
  n = readlink("s1", buf, 0); P("readlink_zero n=%zd errno=%d\n", n, n < 0 ? errno : 0);
  n = readlink("h1", buf, sizeof buf); P("readlink_nonlink n=%zd\n", n);
  n = readlink("zz", buf, sizeof buf); P("readlink_missing n=%zd\n", n);
  n = readlink("", buf, sizeof buf); P("readlink_empty n=%zd\n", n);
  n = readlink("h1/x", buf, sizeof buf); P("readlink_under_file n=%zd\n", n);
  n = readlink("s3", buf, sizeof buf); P("readlink_dangling n=%zd text=%.*s\n", n, (int)n, buf);
  symlink("loopb", "loopa"); symlink("loopa", "loopb");
  T("open_loop", open("loopa", O_RDONLY));
  T("stat_loop", stat("loopa", &a));
  end("links");
}

static void s_truncate(void) {
  begin();
  mk("f", "0123456789");
  RC(truncate("f", 4)); P("truncate_shrink rc=%ld size=%lld\n", rc_, size_of("f"));
  RC(truncate("f", 100)); P("truncate_grow rc=%ld size=%lld\n", rc_, size_of("f"));
  int fd = open("f", O_RDONLY); char c; ssize_t r = pread(fd, &c, 1, 2); char z; pread(fd, &z, 1, 50);
  P("data_kept=%d grown_is_zero=%d\n", r == 1 && c == '2', z == 0); close(fd);
  RC(truncate("f", 0)); P("truncate_zero rc=%ld size=%lld\n", rc_, size_of("f"));
  T("truncate_negative", truncate("f", -1));
  T("truncate_missing", truncate("zz", 1));
  mkdir("d", 0755);
  T("truncate_dir", truncate("d", 1));
  T("truncate_under_file", truncate("f/x", 1));
  T("truncate_empty", truncate("", 1));
  symlink("f", "sl"); RC(truncate("sl", 7)); P("truncate_symlink rc=%ld size=%lld\n", rc_, size_of("f"));
  fd = open("f", O_RDWR);
  RC(ftruncate(fd, 20)); P("ftruncate rc=%ld size=%lld\n", rc_, size_of("f"));
  off_t pos = lseek(fd, 0, SEEK_CUR); P("ftruncate_keeps_offset pos=%lld\n", (long long)pos);
  T("ftruncate_negative", ftruncate(fd, -5));
  close(fd);
  fd = open("f", O_RDONLY);
  T("ftruncate_readonly", ftruncate(fd, 1));
  close(fd);
  T("ftruncate_badfd", ftruncate(-1, 1));
  T("ftruncate_closed", ftruncate(fd, 1));
  int dfd = open("d", O_RDONLY);
  T("ftruncate_dir", ftruncate(dfd, 1));
  close(dfd);
  int p[2]; pipe(p);
  T("ftruncate_pipe", ftruncate(p[1], 1));
  end("truncate");
}

static void s_cwd(void) {
  begin();
  char base[1024]; getcwd(base, sizeof base);
  mkdir("sub", 0755); mk("file", "x");
  P("chdir rc=%d\n", chdir("sub"));
  char cur[1024]; char *g = getcwd(cur, sizeof cur);
  size_t bl = strlen(base);
  P("getcwd ok=%d prefix_is_base=%d suffix=%s\n", g == cur, strncmp(cur, base, bl) == 0, cur + bl);
  RC(chdir("..")); getcwd(cur, sizeof cur); P("chdir_up rc=%ld same=%d\n", rc_, strcmp(cur, base) == 0);
  T("chdir_missing", chdir("zz"));
  T("chdir_file", chdir("file"));
  T("chdir_empty", chdir(""));
  T("chdir_under_file", chdir("file/x"));
  getcwd(cur, sizeof cur); P("chdir_failure_keeps_cwd=%d\n", strcmp(cur, base) == 0);
  size_t need = strlen(base) + 1;
  char small[1024];
  errno = 0; char *s = getcwd(small, need - 1);
  P("getcwd_too_small null=%d\n", s == NULL);
  errno = 0; s = getcwd(small, need);
  P("getcwd_exact null=%d\n", s == NULL);
  errno = 0; s = getcwd(small, 0);
  P("getcwd_zero null=%d\n", s == NULL);
  s = getcwd(NULL, 0);
  P("getcwd_alloc ok=%d same=%d\n", s != NULL, s && strcmp(s, base) == 0); free(s);
  s = getcwd(NULL, 1); P("getcwd_alloc_tiny null=%d same=%d\n", s == NULL, s && strcmp(s, base) == 0); free(s);
  s = getcwd(NULL, need - 1); P("getcwd_alloc_small null=%d same=%d\n", s == NULL, s && strcmp(s, base) == 0); free(s);
  s = getcwd(NULL, need + 10); P("getcwd_alloc_big ok=%d\n", s != NULL); free(s);
  int fd = open("sub", O_RDONLY);
  P("fchdir rc=%d\n", fchdir(fd));
  getcwd(cur, sizeof cur); P("fchdir_suffix=%s\n", cur + bl);
  close(fd); chdir(base);
  fd = open("file", O_RDONLY);
  T("fchdir_file", fchdir(fd));
  close(fd);
  T("fchdir_badfd", fchdir(-1));
  int dfd = open(".", O_RDONLY);
  chdir("sub"); P("relative_open_after_chdir fd_ok=%d\n", open("../file", O_RDONLY) >= 0);
  fchdir(dfd); close(dfd);
  end("cwd");
}

static void s_umask(void) {
  begin();
  mode_t old = umask(077);
  (void)old;
  P("umask_returns_set_value prev=%o\n", umask(077));
  P("umask_roundtrip prev=%o\n", umask(022));
  P("umask_roundtrip2 prev=%o\n", umask(0));
  P("umask_high_bits prev=%o\n", umask((mode_t)0777777));
  P("umask_masked prev=%o\n", umask(022));
  struct stat st;
  umask(077); mkdir("d", 0777); stat("d", &st); P("mkdir_077 mode=%o\n", st.st_mode & 07777);
  mk("f", "x"); stat("f", &st); P("create_0666_077 mode=%o\n", st.st_mode & 07777);
  umask(0); mkdir("d0", 0777); stat("d0", &st); P("mkdir_000 mode=%o\n", st.st_mode & 07777);
  int fd = open("f0", O_CREAT | O_WRONLY, 0640); fstat(fd, &st); P("open_creat_0640_000 mode=%o\n", st.st_mode & 07777); close(fd);
  umask(027); fd = open("f1", O_CREAT | O_WRONLY, 0777); fstat(fd, &st); P("open_creat_0777_027 mode=%o\n", st.st_mode & 07777); close(fd);
  mkfifo("ff", 0666); stat("ff", &st); P("mkfifo_0666_027 mode=%o\n", st.st_mode & 07777);
  umask(022);
  chmod("f", 0600);
  umask(0777); chmod("f", 0644); stat("f", &st); P("chmod_ignores_umask mode=%o\n", st.st_mode & 07777);
  umask(022);
  end("umask");
}

static void s_chmod_chown(void) {
  begin();
  umask(022);
  mk("f", "x"); mkdir("d", 0755);
  struct stat st;
  P("chmod rc=%d\n", chmod("f", 0640)); stat("f", &st); P("mode=%o\n", st.st_mode & 07777);
  P("chmod_high_bits rc=%d\n", chmod("f", 0170644)); stat("f", &st); P("mode_after_high=%o type=%o\n", st.st_mode & 07777, st.st_mode & S_IFMT);
  T("chmod_missing", chmod("zz", 0644));
  T("chmod_under_file", chmod("f/x", 0644));
  T("chmod_empty", chmod("", 0644));
  symlink("f", "sl"); chmod("sl", 0600); stat("f", &st); P("chmod_follows_symlink mode=%o\n", st.st_mode & 07777);
  chmod("d", 0700); stat("d", &st); P("chmod_dir mode=%o\n", st.st_mode & 07777); chmod("d", 0755);
  int fd = open("f", O_RDWR);
  P("fchmod rc=%d\n", fchmod(fd, 0604)); fstat(fd, &st); P("fchmod_mode=%o\n", st.st_mode & 07777);
  T("fchmod_badfd", fchmod(-1, 0644));
  close(fd);
  T("fchmod_closed", fchmod(fd, 0644));
  P("fchmodat rc=%d\n", fchmodat(AT_FDCWD, "f", 0611, 0)); stat("f", &st); P("fchmodat_mode=%o\n", st.st_mode & 07777);
  int dfd = open(".", O_RDONLY);
  P("fchmodat_dirfd rc=%d\n", fchmodat(dfd, "f", 0622, 0)); stat("f", &st); P("fchmodat_dirfd_mode=%o\n", st.st_mode & 07777);
  T("fchmodat_missing", fchmodat(dfd, "zz", 0644, 0));
  P("fchmodat_nofollow_file rc=%d\n", fchmodat(dfd, "f", 0633, AT_SYMLINK_NOFOLLOW)); stat("f", &st); P("fchmodat_nofollow_mode=%o\n", st.st_mode & 07777);
  T("fchmodat_badflag", fchmodat(dfd, "f", 0644, 0x4000));
  T("fchmodat_badfd", fchmodat(-1, "f", 0644, 0));
  close(dfd);

  uid_t u = getuid(); gid_t g = getgid();
  P("chown_self rc=%d\n", chown("f", u, g));
  P("chown_noop rc=%d\n", chown("f", (uid_t)-1, (gid_t)-1));
  T("chown_missing", chown("zz", u, g));
  T("chown_under_file", chown("f/x", u, g));
  P("lchown_self rc=%d\n", lchown("sl", u, g));
  fd = open("f", O_RDWR);
  P("fchown_self rc=%d\n", fchown(fd, u, g));
  T("fchown_badfd", fchown(-1, u, g));
  close(fd);
  P("fchownat_self rc=%d\n", fchownat(AT_FDCWD, "f", u, g, 0));
  stat("f", &st); P("owner_kept uid=%d gid=%d\n", st.st_uid == u, st.st_gid == g);

  P("chflags rc=%d\n", chflags("f", 0));
  fd = open("f", O_RDWR); P("fchflags rc=%d\n", fchflags(fd, 0)); close(fd);

  fd = open("f", O_RDWR);
  P("fsync rc=%d\n", fsync(fd));
  close(fd); fd = open("d", O_RDONLY); RC(fsync(fd)); P("fsync_ro_dir rc=%ld\n", rc_);
  close(fd);
  T("fsync_badfd", fsync(-1));
  T("fsync_closed", fsync(fd));
  int p[2]; pipe(p);
  T("fsync_pipe", fsync(p[0]));
  end("chmod_chown");
}

static long long ns(struct timespec t) { return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }

static void s_utimes(void) {
  begin();
  mk("f", "x"); mkdir("d", 0755);
  struct stat st;
  struct timeval tv[2] = {{1000000000, 123456}, {1100000000, 654321}};
  P("utimes rc=%d\n", utimes("f", tv));
  stat("f", &st);
  P("atime=%lld mtime=%lld\n", ns(st.st_atimespec), ns(st.st_mtimespec));
  T("utimes_missing", utimes("zz", tv));
  T("utimes_under_file", utimes("f/x", tv));
  P("utimes_dir rc=%d\n", utimes("d", tv));
  stat("d", &st); P("dir_mtime=%lld\n", ns(st.st_mtimespec));
  struct timeval before_now; gettimeofday(&before_now, NULL);
  RC(utimes("f", NULL)); P("utimes_null rc=%ld\n", rc_); stat("f", &st);
  P("null_is_now recent=%d\n", st.st_mtimespec.tv_sec >= before_now.tv_sec - 2 && st.st_mtimespec.tv_sec <= before_now.tv_sec + 5);

  int fd = open("f", O_RDWR);
  struct timeval tv2[2] = {{1200000000, 1}, {1300000000, 2}};
  P("futimes rc=%d\n", futimes(fd, tv2));
  fstat(fd, &st); P("futimes atime=%lld mtime=%lld\n", ns(st.st_atimespec), ns(st.st_mtimespec));
  T("futimes_badfd", futimes(-1, tv2));
  struct timespec ts[2] = {{1400000000, 111}, {1500000000, 222}};
  P("futimens rc=%d\n", futimens(fd, ts));
  fstat(fd, &st); P("futimens atime=%lld mtime=%lld\n", ns(st.st_atimespec), ns(st.st_mtimespec));
  struct timespec om[2] = {{0, UTIME_OMIT}, {1600000000, 5}};
  P("futimens_omit_atime rc=%d\n", futimens(fd, om));
  fstat(fd, &st); P("omit atime=%lld mtime=%lld\n", ns(st.st_atimespec), ns(st.st_mtimespec));
  struct timespec om2[2] = {{1700000000, 7}, {0, UTIME_OMIT}};
  P("futimens_omit_mtime rc=%d\n", futimens(fd, om2));
  fstat(fd, &st); P("omit2 atime=%lld mtime=%lld\n", ns(st.st_atimespec), ns(st.st_mtimespec));
  struct timespec now[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
  time_t t0 = time(NULL);
  P("futimens_now rc=%d\n", futimens(fd, now));
  fstat(fd, &st); P("now recent_a=%d recent_m=%d\n", llabs((long long)(st.st_atimespec.tv_sec - t0)) < 10, llabs((long long)(st.st_mtimespec.tv_sec - t0)) < 10);
  P("futimens_null rc=%d\n", futimens(fd, NULL));
  close(fd);

  struct timespec ts3[2] = {{1800000000, 9}, {1900000000, 10}};
  P("utimensat rc=%d\n", utimensat(AT_FDCWD, "f", ts3, 0));
  stat("f", &st); P("utimensat atime=%lld mtime=%lld\n", ns(st.st_atimespec), ns(st.st_mtimespec));
  int dfd = open(".", O_RDONLY);
  struct timespec ts4[2] = {{1810000000, 1}, {1910000000, 2}};
  P("utimensat_dirfd rc=%d\n", utimensat(dfd, "f", ts4, 0));
  stat("f", &st); P("utimensat_dirfd mtime=%lld\n", ns(st.st_mtimespec));
  T("utimensat_missing", utimensat(dfd, "zz", ts4, 0));
  T("utimensat_badfd", utimensat(-1, "f", ts4, 0));
  symlink("f", "sl");
  struct timespec ts5[2] = {{1820000000, 3}, {1920000000, 4}};
  P("utimensat_nofollow rc=%d\n", utimensat(dfd, "sl", ts5, AT_SYMLINK_NOFOLLOW));
  lstat("sl", &st); P("link_mtime=%lld\n", ns(st.st_mtimespec));
  stat("f", &st); P("target_unchanged=%d\n", ns(st.st_mtimespec) == 1910000000LL * 1000000000LL + 2);
  P("utimensat_follow rc=%d\n", utimensat(dfd, "sl", ts5, 0));
  stat("f", &st); P("target_changed=%d\n", ns(st.st_mtimespec) == 1920000000LL * 1000000000LL + 4);
  P("lutimes rc=%d\n", lutimes("sl", tv));
  lstat("sl", &st); P("lutimes link_mtime=%lld\n", ns(st.st_mtimespec));
  close(dfd);
  end("utimes");
}

int main(void) {
  char tmpl[] = "/tmp/khopsXXXXXX"; if (!mkdtemp(tmpl)) return 1; strcpy(root, tmpl);
  printf("{\n  \"scenarios\": [");
  s_mkdir_rmdir(); s_unlink(); s_rename(); s_links(); s_truncate(); s_cwd(); s_umask(); s_chmod_chown(); s_utimes();
  printf("\n  ]\n}\n");
  return 0;
}
