/* Oracle scenario (fdio): descriptors (close, dup, dup2, pipe, read, write,
 * readv, writev, pread, pwrite, lseek, fcntl, flock, isatty) and directory
 * streams (opendir, readdir, closedir, ...). Originally fsat: open and openat flags and errno, the *at namespace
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
#include <dirent.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <stddef.h>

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



static const char *kind(int fd) { struct stat st; if (fstat(fd, &st)) return "bad"; return S_ISDIR(st.st_mode) ? "dir" : S_ISREG(st.st_mode) ? "reg" : S_ISFIFO(st.st_mode) ? "fifo" : "other"; }

static void s_close_dup(void) {
  begin();
  mk("f", "0123456789");
  T("close_bad", close(-1));
  T("close_unopened", close(500));
  int fd = open("f", O_RDONLY);
  T("close", close(fd));
  T("close_twice", close(fd));
  fd = open("f", O_RDONLY);
  char b[8] = {0}; read(fd, b, 3);
  int d = dup(fd); P("dup ok=%d differs=%d\n", d >= 0, d != fd);
  ssize_t n = read(d, b, 2); b[2] = 0; P("dup_shares_offset n=%zd data=%s\n", n, b);
  off_t o = lseek(fd, 0, SEEK_CUR); P("offset_after=%lld\n", (long long)o);
  P("dup_cloexec_cleared=%d\n", (fcntl(fd, F_SETFD, FD_CLOEXEC), fcntl(dup(fd), F_GETFD) & FD_CLOEXEC));
  T("dup_bad", dup(-1));
  T("dup_closed", dup(499));
  int e = open("f", O_RDONLY);
  P("dup2 rc_is_target=%d\n", dup2(fd, e) == e);
  n = read(e, b, 1); P("dup2_shares_offset byte=%c\n", b[0]);
  P("dup2_same rc_is_fd=%d\n", dup2(fd, fd) == fd);
  T("dup2_same_bad", dup2(498, 498));
  T("dup2_bad_src", dup2(-1, 20));
  T("dup2_bad_dst", dup2(fd, -1));
  int hi = dup2(fd, 30); P("dup2_high rc=%d\n", hi);
  P("dup2_high_kind=%s\n", kind(30));
  T("dup2_beyond_limit", dup2(fd, 1 << 20));
  close(30);
  int pfd[2]; pipe(pfd);
  dup2(pfd[1], 31); write(31, "z", 1); read(pfd[0], b, 1); P("dup2_pipe byte=%c\n", b[0]);
  close(31); close(pfd[0]); close(pfd[1]);
  fcntl(e, F_SETFD, FD_CLOEXEC); dup2(e, 32); P("dup2_clears_cloexec=%d\n", fcntl(32, F_GETFD));
  end("close_dup");
}

static void s_lowest(void) {
  begin();
  mk("f", "x");
  int a = open("f", O_RDONLY), b = open("f", O_RDONLY), c = open("f", O_RDONLY);
  P("consecutive=%d\n", b == a + 1 && c == b + 1);
  close(b); int r = open("f", O_RDONLY); P("reuse_hole=%d\n", r == b);
  close(a); close(r); int r2 = open("f", O_RDONLY); P("reuse_lowest=%d\n", r2 == a);
  int d = dup(c); P("dup_next=%d\n", d == c + 1 || d == a + 1);
  close(d); close(r2);
  int x = open("f", O_RDONLY); close(x); int y = dup(c); P("dup_lowest=%d\n", y == x);
  int p[2]; close(y); pipe(p); P("pipe_lowest=%d consecutive=%d\n", p[0] == x, p[1] == p[0] + 1);
  close(p[0]); close(p[1]);
  int m = fcntl(c, F_DUPFD, 40); P("dupfd_min exact=%d\n", m == 40);
  int m2 = fcntl(c, F_DUPFD, 40); P("dupfd_min_next=%d\n", m2 == 41);
  close(m); int m3 = fcntl(c, F_DUPFD, 40); P("dupfd_min_reuse=%d\n", m3 == 40);
  int low = open("f", O_RDONLY); P("low_unaffected_by_high=%d\n", low < 40);
  int s0 = dup(0); P("dup_stdin_lowest=%d\n", s0 < 40);
  end("lowest");
}

static void s_pipe(void) {
  begin();
  signal(SIGPIPE, SIG_IGN);
  int p[2]; P("pipe rc=%d distinct=%d\n", pipe(p), p[0] != p[1]);
  P("kinds %s %s\n", kind(p[0]), kind(p[1]));
  P("cloexec %d %d\n", fcntl(p[0], F_GETFD) & FD_CLOEXEC, fcntl(p[1], F_GETFD) & FD_CLOEXEC);
  char b[16] = {0};
  P("write n=%zd\n", write(p[1], "hello", 5));
  P("read n=%zd data=%s\n", read(p[0], b, 16), b);
  P("write_to_read_end rc=%zd errno=%d\n", write(p[0], "x", 1), errno);
  P("read_from_write_end rc=%zd errno=%d\n", read(p[1], b, 1), errno);
  write(p[1], "ab", 2); close(p[1]);
  P("drain n=%zd\n", read(p[0], b, 16));
  P("eof n=%zd\n", read(p[0], b, 16));
  P("eof_again n=%zd\n", read(p[0], b, 16));
  close(p[0]);
  pipe(p); close(p[0]);
  P("epipe rc=%zd errno=%d\n", write(p[1], "x", 1), errno);
  close(p[1]);
  pipe(p); fcntl(p[0], F_SETFL, O_NONBLOCK);
  P("nonblock_empty rc=%zd errno=%d\n", read(p[0], b, 1), errno);
  P("getfl_nonblock=%d\n", (fcntl(p[0], F_GETFL) & O_NONBLOCK) != 0);
  P("lseek_pipe rc=%lld errno=%d\n", (long long)lseek(p[0], 0, SEEK_CUR), errno);
  P("pread_pipe rc=%zd errno=%d\n", pread(p[0], b, 1, 0), errno);
  /* fill the pipe until EAGAIN: capacity is at least 4096 and a multiple of 1 */
  fcntl(p[1], F_SETFL, O_NONBLOCK);
  char blk[4096]; memset(blk, 1, sizeof blk); long total = 0; ssize_t w;
  while ((w = write(p[1], blk, sizeof blk)) > 0) total += w;
  P("full errno=%d cap_at_least_4096=%d\n", errno, total >= 4096);
  close(p[0]); close(p[1]);
  end("pipe");
}

static void s_rw(void) {
  begin();
  mk("f", "abcdefghij");
  int fd = open("f", O_RDWR); char b[32] = {0};
  P("read0 n=%zd\n", read(fd, b, 0));
  P("write0 n=%zd\n", write(fd, "", 0));
  P("read_at_start n=%zd data=%.4s\n", read(fd, b, 4), b);
  lseek(fd, 0, SEEK_END);
  P("read_at_eof n=%zd\n", read(fd, b, 4));
  P("write_extends n=%zd size=%lld\n", write(fd, "KL", 2), (long long)lseek(fd, 0, SEEK_END));
  lseek(fd, 20, SEEK_SET); write(fd, "Z", 1);
  lseek(fd, 12, SEEK_SET); memset(b, 7, sizeof b); read(fd, b, 4); P("hole_zero=%d\n", b[0] == 0 && b[3] == 0);
  close(fd);
  fd = open("f", O_RDONLY);
  P("write_rdonly rc=%zd errno=%d\n", write(fd, "x", 1), errno); close(fd);
  fd = open("f", O_WRONLY);
  P("read_wronly rc=%zd errno=%d\n", read(fd, b, 1), errno); close(fd);
  P("read_badfd rc=%zd errno=%d\n", read(-1, b, 1), errno);
  P("write_badfd rc=%zd errno=%d\n", write(-1, "x", 1), errno);
  P("read_closed rc=%zd errno=%d\n", read(777, b, 1), errno);
  mkdir("d", 0755); fd = open("d", O_RDONLY);
  P("read_dir rc=%zd errno=%d\n", read(fd, b, 1), errno);
  close(fd);
  fd = open("/dev/null", O_RDWR);
  P("null_write n=%zd\n", write(fd, "abc", 3)); P("null_read n=%zd\n", read(fd, b, 3)); close(fd);
  fd = open("/dev/zero", O_RDONLY); memset(b, 9, 8); P("zero_read n=%zd all=%d\n", read(fd, b, 8), (b[0] | b[7]) == 0); close(fd);
  fd = open("f", O_RDWR); memset(b, 0, sizeof b);
  struct iovec v[3] = {{b, 2}, {b + 2, 0}, {b + 2, 3}};
  P("readv n=%zd data=%s\n", readv(fd, v, 3), b);
  struct iovec w[3] = {{"AA", 2}, {"", 0}, {"BBB", 3}};
  lseek(fd, 0, SEEK_SET); P("writev n=%zd\n", writev(fd, w, 3));
  memset(b, 0, sizeof b); pread(fd, b, 8, 0); P("after_writev=%s\n", b);
  P("readv_zero_cnt n=%zd errno=%d\n", readv(fd, v, 0), errno);
  P("writev_zero_cnt n=%zd errno=%d\n", writev(fd, w, 0), errno);
  P("readv_neg_cnt rc=%zd errno=%d\n", readv(fd, v, -1), errno);
  P("writev_badfd rc=%zd errno=%d\n", writev(-1, w, 3), errno);
  P("readv_bad_fd rc=%zd errno=%d\n", readv(-1, v, 1), errno);
  lseek(fd, 0, SEEK_SET);
  struct iovec s2[2] = {{b, 4}, {b + 4, 4}}; ssize_t sn = readv(fd, s2, 2); P("readv_split n=%zd\n", sn);
  close(fd);
  end("rw");
}

static void s_pread(void) {
  begin();
  mk("f", "0123456789");
  int fd = open("f", O_RDWR); char b[16] = {0};
  lseek(fd, 2, SEEK_SET);
  P("pread n=%zd data=%.3s\n", pread(fd, b, 3, 5), b);
  P("offset_unchanged=%lld\n", (long long)lseek(fd, 0, SEEK_CUR));
  P("pread_eof n=%zd\n", pread(fd, b, 3, 10));
  P("pread_past_eof n=%zd\n", pread(fd, b, 3, 100));
  P("pread_short n=%zd\n", pread(fd, b, 5, 8));
  P("pread_neg_off rc=%zd errno=%d\n", pread(fd, b, 1, -1), errno);
  P("pwrite n=%zd\n", pwrite(fd, "XY", 2, 3));
  P("offset_unchanged2=%lld\n", (long long)lseek(fd, 0, SEEK_CUR));
  memset(b, 0, sizeof b); pread(fd, b, 10, 0); P("content=%s\n", b);
  P("pwrite_extend n=%zd size=%lld\n", pwrite(fd, "Q", 1, 14), (long long)lseek(fd, 0, SEEK_END));
  P("pwrite_neg rc=%zd errno=%d\n", pwrite(fd, "x", 1, -5), errno);
  P("pread_badfd rc=%zd errno=%d\n", pread(-1, b, 1, 0), errno);
  P("pwrite_badfd rc=%zd errno=%d\n", pwrite(-1, "x", 1, 0), errno);
  close(fd);
  fd = open("f", O_RDONLY);
  P("pwrite_rdonly rc=%zd errno=%d\n", pwrite(fd, "x", 1, 0), errno); close(fd);
  fd = open("f", O_WRONLY);
  P("pread_wronly rc=%zd errno=%d\n", pread(fd, b, 1, 0), errno); close(fd);
  end("pread");
}

static void s_lseek(void) {
  begin();
  mk("f", "0123456789");
  int fd = open("f", O_RDWR);
  P("set=%lld cur=%lld\n", (long long)lseek(fd, 4, SEEK_SET), (long long)lseek(fd, 2, SEEK_CUR));
  P("end=%lld end_neg=%lld\n", (long long)lseek(fd, 0, SEEK_END), (long long)lseek(fd, -3, SEEK_END));
  P("past_end=%lld\n", (long long)lseek(fd, 100, SEEK_SET));
  char b[4]; P("read_past_end n=%zd\n", read(fd, b, 4));
  P("neg rc=%lld errno=%d\n", (long long)lseek(fd, -1, SEEK_SET), errno);
  P("neg_cur rc=%lld errno=%d\n", (long long)lseek(fd, -500, SEEK_CUR), errno);
  P("pos_after_fail=%lld\n", (long long)lseek(fd, 0, SEEK_CUR));
  P("bad_whence rc=%lld errno=%d\n", (long long)lseek(fd, 0, 77), errno);
  P("badfd rc=%lld errno=%d\n", (long long)lseek(-1, 0, SEEK_SET), errno);
  P("hole=%lld\n", (long long)lseek(fd, 0, SEEK_HOLE));
  lseek(fd, 0, SEEK_SET);
  long long dpos = lseek(fd, 0, SEEK_DATA); P("data=%lld\n", dpos);
  P("data_at_eof rc=%lld errno=%d\n", (long long)lseek(fd, 10, SEEK_DATA), errno);
  P("append_seek_write: ");
  close(fd);
  fd = open("f", O_WRONLY | O_APPEND); lseek(fd, 0, SEEK_SET); write(fd, "!", 1); P("size=%lld\n", (long long)lseek(fd, 0, SEEK_END));
  close(fd);
  int dfd = open(".", O_RDONLY);
  P("dir_seek rc=%d\n", lseek(dfd, 0, SEEK_SET) >= 0); close(dfd);
  int fifo[2]; pipe(fifo);
  P("pipe_seek rc=%lld errno=%d\n", (long long)lseek(fifo[0], 0, SEEK_SET), errno);
  fd = open("/dev/null", O_RDONLY); P("null_seek rc=%lld\n", (long long)lseek(fd, 5, SEEK_SET)); close(fd);
  end("lseek");
}

static void s_fcntl(void) {
  begin();
  mk("f", "x");
  int fd = open("f", O_RDWR | O_APPEND);
  P("getfl acc=%d append=%d nonblock=%d\n", fcntl(fd, F_GETFL) & O_ACCMODE, (fcntl(fd, F_GETFL) & O_APPEND) != 0, (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0);
  P("setfl_nonblock rc=%d\n", fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK));
  P("after nonblock=%d append=%d acc=%d\n", (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0, (fcntl(fd, F_GETFL) & O_APPEND) != 0, fcntl(fd, F_GETFL) & O_ACCMODE);
  fcntl(fd, F_SETFL, 0); P("cleared append=%d acc=%d\n", (fcntl(fd, F_GETFL) & O_APPEND) != 0, fcntl(fd, F_GETFL) & O_ACCMODE);
  P("getfd=%d\n", fcntl(fd, F_GETFD));
  P("setfd rc=%d now=%d\n", fcntl(fd, F_SETFD, FD_CLOEXEC), fcntl(fd, F_GETFD));
  fcntl(fd, F_SETFD, 0);
  int d = fcntl(fd, F_DUPFD, 10); P("dupfd ge10=%d kind=%s cloexec=%d\n", d >= 10, kind(d), fcntl(d, F_GETFD));
  int d2 = fcntl(fd, F_DUPFD_CLOEXEC, 10); P("dupfd_cloexec ge10=%d distinct=%d cloexec=%d\n", d2 >= 10, d2 != d, fcntl(d2, F_GETFD));
  T("fcntl_badfd", fcntl(-1, F_GETFL));
  T("fcntl_closed", fcntl(666, F_GETFD));
  T("dupfd_neg", fcntl(fd, F_DUPFD, -1));
  T("dupfd_huge", fcntl(fd, F_DUPFD, 1 << 20));
  char path[1024] = {0}; char want[1024]; realpath("f", want);
  P("getpath rc=%d match=%d\n", fcntl(fd, F_GETPATH, path), strcmp(path, want) == 0);
  T("getpath_badfd", fcntl(-1, F_GETPATH, path));
  P("fullfsync rc=%d\n", fcntl(fd, F_FULLFSYNC));
  P("nocache rc=%d\n", fcntl(fd, F_NOCACHE, 1));
  P("rdahead rc=%d\n", fcntl(fd, F_RDAHEAD, 1));
  struct flock fl = {0}; fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = 0; fl.l_len = 0;
  P("setlk rc=%d\n", fcntl(fd, F_SETLK, &fl));
  struct flock q = {0}; q.l_type = F_WRLCK; q.l_whence = SEEK_SET;
  P("getlk_same_process rc=%d type_unlck=%d\n", fcntl(fd, F_GETLK, &q), q.l_type == F_UNLCK);
  fl.l_type = F_UNLCK; P("unlock rc=%d\n", fcntl(fd, F_SETLK, &fl));
  fl.l_type = F_RDLCK; P("rdlck rc=%d\n", fcntl(fd, F_SETLK, &fl));
  fl.l_type = F_UNLCK; fcntl(fd, F_SETLK, &fl);
  int ro = open("f", O_RDONLY); fl.l_type = F_WRLCK; T("wrlck_on_rdonly", fcntl(ro, F_SETLK, &fl)); close(ro);
  /* Children report through a pipe: `kh run` folds nonzero exit codes. */
  struct { const char *label; int mode; } cases[3] = {{"child_lock_free", 0}, {"child_lock_blocked", 1}, {"child_getlk", 2}};
  for (int i = 0; i < 3; i++) {
    if (i == 1) { fl.l_type = F_WRLCK; fcntl(fd, F_SETLK, &fl); }
    int rp[2]; pipe(rp);
    int pid = fork();
    if (pid == 0) {
      close(rp[0]);
      int c = open("f", O_RDWR); struct flock cl = {0}; cl.l_type = F_WRLCK; cl.l_whence = SEEK_SET;
      char out = 'X';
      if (cases[i].mode == 2) { fcntl(c, F_GETLK, &cl); out = cl.l_type == F_WRLCK ? 'W' : cl.l_type == F_UNLCK ? 'U' : 'O'; }
      else { int r = fcntl(c, F_SETLK, &cl); int e = errno; out = r == 0 ? 'L' : (e == EAGAIN ? 'A' : e == EACCES ? 'C' : '?'); }
      write(rp[1], &out, 1); _exit(0);
    }
    close(rp[1]); char got = '-'; read(rp[0], &got, 1); close(rp[0]);
    int st; waitpid(pid, &st, 0);
    P("%s result=%c\n", cases[i].label, got);
  }
  end("fcntl");
}

static void s_flock(void) {
  begin();
  mk("f", "x");
  int a = open("f", O_RDWR), b = open("f", O_RDWR);
  P("ex rc=%d\n", flock(a, LOCK_EX));
  T("ex_conflict_nb", flock(b, LOCK_EX | LOCK_NB));
  T("sh_conflict_nb", flock(b, LOCK_SH | LOCK_NB));
  P("ex_again_same_fd rc=%d\n", flock(a, LOCK_EX | LOCK_NB));
  P("unlock rc=%d\n", flock(a, LOCK_UN));
  P("sh_a rc=%d\n", flock(a, LOCK_SH));
  P("sh_b rc=%d\n", flock(b, LOCK_SH | LOCK_NB));
  T("upgrade_conflict", flock(a, LOCK_EX | LOCK_NB));
  flock(b, LOCK_UN); P("upgrade_ok rc=%d\n", flock(a, LOCK_EX | LOCK_NB));
  close(a); P("released_on_close rc=%d\n", flock(b, LOCK_EX | LOCK_NB));
  T("badfd", flock(-1, LOCK_EX));
  int p[2]; pipe(p); T("pipe", flock(p[0], LOCK_EX | LOCK_NB));
  end("flock");
}

static void s_isatty(void) {
  begin();
  mk("f", "x");
  int fd = open("f", O_RDONLY);
  P("file rc=%d errno=%d\n", isatty(fd), errno);
  int p[2]; pipe(p); errno = 0;
  P("pipe rc=%d errno=%d\n", isatty(p[0]), errno);
  int n = open("/dev/null", O_RDONLY); errno = 0;
  P("null rc=%d errno=%d\n", isatty(n), errno);
  errno = 0; P("badfd rc=%d errno=%d\n", isatty(-1), errno);
  errno = 0; P("closed rc=%d errno=%d\n", isatty(888), errno);
  end("isatty");
}

static int cmpstr(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void s_dir(void) {
  begin();
  mkdir("d", 0755); mk("d/a", "x"); mk("d/b", "yy"); mkdir("d/sub", 0755); symlink("a", "d/ln"); mkfifo("d/ff", 0644);
  DIR *dp = opendir("d"); P("opendir ok=%d\n", dp != NULL);
  char *names[64]; int cnt = 0; unsigned char types[64]; int namlen_ok = 1, reclen_ok = 1, ino_ok = 1;
  struct dirent *e;
  while ((e = readdir(dp))) {
    names[cnt] = strdup(e->d_name); types[cnt] = e->d_type; cnt++;
    namlen_ok &= e->d_namlen == strlen(e->d_name); reclen_ok &= e->d_reclen >= offsetof(struct dirent, d_name) + e->d_namlen + 1 && e->d_reclen % 4 == 0; ino_ok &= e->d_ino != 0;
  }
  P("count=%d namlen_ok=%d reclen_ok=%d ino_nonzero=%d\n", cnt, namlen_ok, reclen_ok, ino_ok);
  char *sorted[64]; memcpy(sorted, names, sizeof(char *) * cnt); qsort(sorted, cnt, sizeof *sorted, cmpstr);
  for (int i = 0; i < cnt; i++) { int k = 0; while (strcmp(names[k], sorted[i])) k++; P("%s type=%d\n", sorted[i], types[k]); }
  errno = 0; P("end rc=%d errno=%d\n", readdir(dp) == NULL, errno);
  rewinddir(dp); int again = 0; while (readdir(dp)) again++; P("rewind count=%d\n", again);
  P("sizeof_dirent=%zu off_ino=%zu off_seekoff=%zu off_reclen=%zu off_namlen=%zu off_type=%zu off_name=%zu\n", sizeof(struct dirent), offsetof(struct dirent, d_ino), offsetof(struct dirent, d_seekoff), offsetof(struct dirent, d_reclen), offsetof(struct dirent, d_namlen), offsetof(struct dirent, d_type), offsetof(struct dirent, d_name));
  rewinddir(dp); readdir(dp); long pos = telldir(dp); struct dirent *after = readdir(dp); char first_after[256]; strcpy(first_after, after ? after->d_name : "");
  readdir(dp); seekdir(dp, pos); after = readdir(dp); P("seekdir_restores=%d\n", after && !strcmp(after->d_name, first_after));
  int fd = dirfd(dp); P("dirfd kind=%s\n", fd >= 0 ? kind(fd) : "bad");
  P("closedir rc=%d\n", closedir(dp));
  errno = 0; P("opendir_missing null=%d errno=%d\n", opendir("zz") == NULL, errno);
  errno = 0; P("opendir_file null=%d errno=%d\n", opendir("d/a") == NULL, errno);
  errno = 0; P("opendir_empty null=%d errno=%d\n", opendir("") == NULL, errno);
  errno = 0; P("opendir_under_file null=%d errno=%d\n", opendir("d/a/x") == NULL, errno);
  errno = 0; P("opendir_symlink_to_file null=%d errno=%d\n", opendir("d/ln") == NULL, errno);
  symlink("d", "dl"); dp = opendir("dl"); P("opendir_symlink_dir ok=%d\n", dp != NULL); if (dp) closedir(dp);
  mkdir("many", 0755); char nm[64]; for (int i = 0; i < 700; i++) { snprintf(nm, sizeof nm, "many/file_with_a_longer_name_%04d", i); mk(nm, NULL); }
  dp = opendir("many"); int total = 0, dots = 0; while ((e = readdir(dp))) { if (e->d_name[0] == '.') dots++; else total++; } closedir(dp);
  P("many total=%d dots=%d\n", total, dots);
  mkdir("e", 0755); dp = opendir("e"); int c = 0; while (readdir(dp)) c++; P("empty count=%d\n", c); closedir(dp);
  dp = opendir("d"); readdir(dp); unlink("d/a"); int rest = 0; while (readdir(dp)) rest++; P("unlink_during_scan ok=%d\n", rest >= 3); closedir(dp);
  int dfd = open("d", O_RDONLY); dp = fdopendir(dfd); P("fdopendir ok=%d\n", dp != NULL); if (dp) { int k = 0; while (readdir(dp)) k++; P("fdopendir count=%d\n", k); closedir(dp); P("fd_closed_by_closedir errno=%d\n", (errno = 0, close(dfd), errno)); }
  int ffd = open("d/b", O_RDONLY); errno = 0; dp = fdopendir(ffd); P("fdopendir_file null=%d errno=%d\n", dp == NULL, errno); close(ffd);
  struct dirent **list; int n = scandir("d", &list, NULL, alphasort); P("scandir n=%d\n", n); for (int i = 0; i < n; i++) { P("  %s\n", list[i]->d_name); free(list[i]); } free(list);
  end("dir");
}

int main(void) {
  char tmpl[] = "/tmp/khfdXXXXXX"; if (!mkdtemp(tmpl)) return 1; strcpy(root, tmpl);
  printf("{\n  \"scenarios\": [");
  s_close_dup(); s_lowest(); s_pipe(); s_rw(); s_pread(); s_lseek(); s_fcntl(); s_flock(); s_isatty(); s_dir();
  printf("\n  ]\n}\n");
  return 0;
}
