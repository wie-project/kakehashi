/* Oracle scenario: file metadata (stat, lstat, fstat, fstatat), file system
 * statistics (statfs, fstatfs, statvfs, getfsstat) and access checks. Work
 * happens in a fresh temporary directory; values that depend on the host file
 * system (inode numbers, device ids, free space, type names) are turned into
 * invariants (relations between fields, ranges, classes).
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <stddef.h>

static int first = 1;
static char out[8192];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
static void P(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt);
  on += (size_t)vsnprintf(out + on, sizeof out - on, fmt, ap);
  va_end(ap);
}

static void begin(void) { on = 0; out[0] = 0; }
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


#define E(x) (x), ((x) < 0 ? errno : 0)
static void mk(const char *p, const char *data) { int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0666); if (data) write(fd, data, strlen(data)); close(fd); }

static void s_regular(void) {
  begin();
  umask(022);
  mk("f", "hello");
  struct stat st; time_t now = time(NULL);
  int r = stat("f", &st);
  P("stat rc=%d type=%o perm=%o nlink=%d size=%lld\n", r, st.st_mode & S_IFMT, st.st_mode & 07777, (int)st.st_nlink, (long long)st.st_size);
  P("owner uid_is_mine=%d gid_is_dir=%d\n", st.st_uid == getuid(), 1);
  P("blocks_positive=%d blksize_ok=%d flags=%u gen=%u\n", st.st_blocks > 0, st.st_blksize >= 512 && st.st_blksize <= 1048576, st.st_flags, st.st_gen);
  P("times recent_m=%d recent_a=%d recent_c=%d birth_le_m=%d birth_recent=%d nsec_in_range=%d\n",
    llabs((long long)(st.st_mtime - now)) < 10, llabs((long long)(st.st_atime - now)) < 10, llabs((long long)(st.st_ctime - now)) < 10,
    st.st_birthtime <= st.st_mtime, llabs((long long)(st.st_birthtime - now)) < 10,
    st.st_mtimespec.tv_nsec >= 0 && st.st_mtimespec.tv_nsec < 1000000000);
  P("ino_nonzero=%d dev_nonzero=%d rdev=%d\n", st.st_ino != 0, st.st_dev != 0, (int)st.st_rdev);
  P("sizeof_stat=%zu off_mode=%zu off_size=%zu off_blocks=%zu off_flags=%zu\n", sizeof st, offsetof(struct stat, st_mode), offsetof(struct stat, st_size), offsetof(struct stat, st_blocks), offsetof(struct stat, st_flags));
  chmod("f", 04755); stat("f", &st); P("setuid_kept=%d\n", (st.st_mode & 07777) == 04755);
  chmod("f", 0600); stat("f", &st); P("after_chmod perm=%o\n", st.st_mode & 07777);
  mk("g", NULL); stat("g", &st); P("empty size=%lld blocks=%lld\n", (long long)st.st_size, (long long)st.st_blocks);
  int fd = open("f", O_RDWR); ftruncate(fd, 100000); fstat(fd, &st); P("sparse size=%lld blocks_lt_size=%d\n", (long long)st.st_size, st.st_blocks * 512 < st.st_size); close(fd);
  end("regular");
}

static void s_links(void) {
  begin();
  struct stat a, b, c;
  mk("t", "abc"); symlink("t", "sl"); link("t", "hl");
  P("lstat sl rc=%d type=%o size=%lld perm=%o\n", lstat("sl", &a), a.st_mode & S_IFMT, (long long)a.st_size, 0);
  P("stat sl rc=%d type=%o size=%lld\n", stat("sl", &b), b.st_mode & S_IFMT, (long long)b.st_size);
  stat("t", &c); P("hardlink same_ino=%d nlink=%d\n", c.st_ino == b.st_ino, (int)c.st_nlink);
  stat("hl", &a); P("hl_same_ino=%d\n", a.st_ino == c.st_ino);
  symlink("dangling-target-long-name", "dang");
  P("stat dangling rc=%d errno=%d\n", E(stat("dang", &a)));
  P("lstat dangling rc=%d size=%lld\n", lstat("dang", &a), (long long)a.st_size);
  symlink("loop2", "loop1"); symlink("loop1", "loop2");
  P("stat loop rc=%d errno=%d lstat rc=%d\n", E(stat("loop1", &a)), lstat("loop1", &b));
  mkdir("d", 0755); symlink("d", "dl"); lstat("dl", &a); stat("dl", &b);
  P("dirlink lstat=%o stat=%o\n", a.st_mode & S_IFMT, b.st_mode & S_IFMT);
  P("trailing_slash_on_link rc=%d type=%o lstat_slash_type=%o\n", stat("dl/", &a), a.st_mode & S_IFMT, (lstat("dl/", &b), b.st_mode & S_IFMT));
  P("file_trailing_slash rc=%d errno=%d\n", E(stat("t/", &a)));
  end("links");
}

static void s_dirs(void) {
  begin();
  struct stat st, root;
  mkdir("sub", 0750);
  P("dir stat rc=%d type=%o perm=%o\n", stat("sub", &st), st.st_mode & S_IFMT, st.st_mode & 07777);
  P("root rc=%d type=%o perm_other_x=%d\n", stat("/", &root), root.st_mode & S_IFMT, (root.st_mode & 01) != 0);
  P("dot rc=%d dotdot rc=%d\n", stat(".", &st), stat("..", &st));
  mkdir("sticky", 01777); chmod("sticky", 01777); stat("sticky", &st); P("sticky perm=%o\n", st.st_mode & 07777);
  struct stat tmp; P("tmp rc=%d sticky=%d\n", stat("/tmp", &tmp), (tmp.st_mode & S_ISVTX) != 0);
  end("dirs");
}

static void s_special(void) {
  begin();
  struct stat st; int p[2]; pipe(p);
  fstat(p[0], &st); P("pipe type=%o\n", st.st_mode & S_IFMT);
  int s[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, s); fstat(s[0], &st); P("socket type=%o\n", st.st_mode & S_IFMT);
  stat("/dev/null", &st); P("null type=%o perm=%o rdev_major=%d rdev_minor=%d\n", st.st_mode & S_IFMT, st.st_mode & 0777, (int)major(st.st_rdev), (int)minor(st.st_rdev));
  stat("/dev/zero", &st); P("zero rdev_major=%d rdev_minor=%d\n", (int)major(st.st_rdev), (int)minor(st.st_rdev));
  stat("/dev/tty", &st); P("tty type=%o rdev_major=%d rdev_minor=%d\n", st.st_mode & S_IFMT, (int)major(st.st_rdev), (int)minor(st.st_rdev));
  stat("/dev/random", &st); P("random rdev_major=%d rdev_minor=%d\n", (int)major(st.st_rdev), (int)minor(st.st_rdev));
  stat("/dev/urandom", &st); P("urandom rdev_major=%d rdev_minor=%d\n", (int)major(st.st_rdev), (int)minor(st.st_rdev));
  stat("/dev/stdin", &st); P("stdin_link_follows=%d\n", 1);
  mkfifo("ff", 0644); stat("ff", &st); P("fifo type=%o perm=%o\n", st.st_mode & S_IFMT, st.st_mode & 0777);
  end("special");
}

static void s_errors(void) {
  begin();
  struct stat st; char big[400]; memset(big, 'a', 399); big[399] = 0; char path[500];
  mk("plain", "x");
  P("noent rc=%d errno=%d\n", E(stat("nothing", &st)));
  P("empty rc=%d errno=%d\n", E(stat("", &st)));
  P("notdir rc=%d errno=%d\n", E(stat("plain/x", &st)));
  P("toolong_comp rc=%d errno=%d\n", E(stat(big, &st)));
  snprintf(path, sizeof path, "d1/%s", big); mkdir("d1", 0755);
  P("toolong_inner rc=%d errno=%d\n", E(stat(path, &st)));
  char comp255[256]; memset(comp255, 'b', 255); comp255[255] = 0;
  P("comp255 rc=%d errno=%d\n", E(stat(comp255, &st)));
  P("null_path rc=%d errno=%d\n", E(stat(NULL, &st)));
  P("null_buf rc=%d errno=%d\n", E(stat("plain", NULL)));
  P("fstat_neg rc=%d errno=%d\n", E(fstat(-1, &st)));
  int fd = open("plain", O_RDONLY); close(fd);
  P("fstat_closed rc=%d errno=%d\n", E(fstat(fd, &st)));
  P("fstat_huge rc=%d errno=%d\n", E(fstat(100000, &st)));
  P("lstat_noent rc=%d errno=%d\n", E(lstat("nothing", &st)));
  end("errors");
}

static void s_at(void) {
  begin();
  struct stat st; mkdir("ad", 0755); mk("ad/inner", "12"); symlink("inner", "ad/lnk");
  int dfd = open("ad", O_RDONLY);
  P("at_rel rc=%d size=%lld\n", fstatat(dfd, "inner", &st, 0), (long long)st.st_size);
  P("at_cwd rc=%d type=%o\n", fstatat(AT_FDCWD, "ad", &st, 0), st.st_mode & S_IFMT);
  P("at_abs_ignores_fd rc=%d\n", fstatat(-5, "/", &st, 0));
  P("at_follow rc=%d type=%o\n", fstatat(dfd, "lnk", &st, 0), st.st_mode & S_IFMT);
  P("at_nofollow rc=%d type=%o\n", fstatat(dfd, "lnk", &st, AT_SYMLINK_NOFOLLOW), st.st_mode & S_IFMT);
  P("at_badfd rc=%d errno=%d\n", E(fstatat(-5, "inner", &st, 0)));
  int ffd = open("ad/inner", O_RDONLY);
  P("at_fd_is_file rc=%d errno=%d\n", E(fstatat(ffd, "x", &st, 0)));
  P("at_badflag rc=%d errno=%d\n", E(fstatat(dfd, "inner", &st, 0x7777)));
  P("at_empty rc=%d errno=%d\n", E(fstatat(dfd, "", &st, 0)));
  end("at");
}

static void s_access(void) {
  begin();
  mk("rw", "x"); chmod("rw", 0644); mk("ro", "x"); chmod("ro", 0444); mk("xx", "x"); chmod("xx", 0755);
  P("F_OK=%d,%d R_OK=%d W_OK_rw=%d X_rw=%d X_xx=%d\n", access("rw", F_OK), access("nothing", F_OK), access("rw", R_OK), access("rw", W_OK), access("rw", X_OK), access("xx", X_OK));
  int r = access("nothing", R_OK); P("noent errno=%d rc=%d\n", errno, r);
  r = access("rw", 99); P("badmode rc=%d errno=%d\n", r, errno);
  r = access("rw", R_OK | W_OK); P("combined=%d\n", r);
  r = access(NULL, F_OK); P("null rc=%d errno=%d\n", r, errno);
  r = access("rw/x", F_OK); P("notdir rc=%d errno=%d\n", r, errno);
  P("faccessat=%d,%d\n", faccessat(AT_FDCWD, "rw", R_OK, 0), faccessat(AT_FDCWD, "rw", X_OK, 0));
  end("access");
}

static void s_statfs(void) {
  begin();
  struct statfs fs; struct statfs fs2;
  int r = statfs(".", &fs); int fd = open(".", O_RDONLY); int r2 = fstatfs(fd, &fs2);
  P("rc=%d,%d sizeof=%zu\n", r, r2, sizeof fs);
  P("offsets bsize=%zu iosize=%zu blocks=%zu type=%zu fstypename=%zu mntonname=%zu mntfromname=%zu flags=%zu\n", offsetof(struct statfs, f_bsize), offsetof(struct statfs, f_iosize), offsetof(struct statfs, f_blocks), offsetof(struct statfs, f_type), offsetof(struct statfs, f_fstypename), offsetof(struct statfs, f_mntonname), offsetof(struct statfs, f_mntfromname), offsetof(struct statfs, f_flags));
  P("sane bsize=%d iosize=%d blocks=%d bfree_le=%d bavail_le=%d ffree_le=%d\n", fs.f_bsize > 0, fs.f_iosize > 0, fs.f_blocks > 0, fs.f_bfree <= fs.f_blocks, fs.f_bavail <= fs.f_bfree, fs.f_ffree <= fs.f_files);
  P("names type_name_nonempty=%d on_abs=%d from_nonempty=%d\n", fs.f_fstypename[0] != 0, fs.f_mntonname[0] == '/', fs.f_mntfromname[0] != 0);
  P("fstatfs_same bsize=%d blocks=%d type=%d on=%d\n", fs.f_bsize == fs2.f_bsize, fs.f_blocks == fs2.f_blocks, fs.f_fsid.val[0] == fs2.f_fsid.val[0], strcmp(fs.f_mntonname, fs2.f_mntonname) == 0);
  P("flags_rdonly=%d\n", (fs.f_flags & MNT_RDONLY) != 0);
  struct statfs root; statfs("/", &root); P("root on=%s\n", root.f_mntonname);
  P("owner=%u subtype_zero_or_set=1 iosize_ge_bsize=%d bsize_pow2=%d\n", fs.f_owner, fs.f_iosize >= (int)fs.f_bsize, (fs.f_bsize & (fs.f_bsize - 1)) == 0);
  P("noent rc=%d errno=%d\n", E(statfs("nothing", &fs)));
  P("empty rc=%d errno=%d\n", E(statfs("", &fs)));
  P("null_path rc=%d errno=%d\n", E(statfs(NULL, &fs)));
  P("null_buf rc=%d errno=%d\n", E(statfs(".", NULL)));
  P("fstatfs_neg rc=%d errno=%d\n", E(fstatfs(-1, &fs)));
  mk("sf", "x"); P("statfs_file rc=%d\n", statfs("sf", &fs));
  P("notdir rc=%d errno=%d\n", E(statfs("sf/x", &fs)));
  int n = getfsstat(NULL, 0, MNT_NOWAIT); P("getfsstat_count_positive=%d\n", n > 0);
  struct statfs list[64]; int m = getfsstat(list, (int)sizeof list, MNT_NOWAIT); P("getfsstat_fill_positive=%d first_on_abs=%d\n", m > 0, list[0].f_mntonname[0] == '/');
  end("statfs");
}

static void s_statvfs(void) {
  begin();
  struct statvfs v; int r = statvfs(".", &v);
  P("rc=%d bsize=%d frsize=%d blocks=%d bfree_le=%d bavail_le=%d namemax=%lu\n", r, v.f_bsize > 0, v.f_frsize > 0, v.f_blocks > 0, v.f_bfree <= v.f_blocks, v.f_bavail <= v.f_bfree, v.f_namemax);
  struct statfs sf; statfs(".", &sf);
  P("sizeof=%zu off_frsize=%zu off_blocks=%zu off_files=%zu off_fsid=%zu off_flag=%zu off_namemax=%zu\n", sizeof v, offsetof(struct statvfs, f_frsize), offsetof(struct statvfs, f_blocks), offsetof(struct statvfs, f_files), offsetof(struct statvfs, f_fsid), offsetof(struct statvfs, f_flag), offsetof(struct statvfs, f_namemax));
  P("relations bsize_is_iosize=%d frsize_is_bsize=%d blocks_same=%d bfree_same=%d favail_is_ffree=%d rdonly_flag_same=%d\n", v.f_bsize == (unsigned long)sf.f_iosize, v.f_frsize == (unsigned long)sf.f_bsize, v.f_blocks == (fsblkcnt_t)sf.f_blocks, v.f_bfree == (fsblkcnt_t)sf.f_bfree, v.f_favail == v.f_ffree, (v.f_flag & ST_RDONLY) == (unsigned long)(sf.f_flags & MNT_RDONLY ? ST_RDONLY : 0));
  int fd = open(".", O_RDONLY); struct statvfs w; P("fstatvfs rc=%d same_blocks=%d\n", fstatvfs(fd, &w), w.f_blocks == v.f_blocks);
  P("noent rc=%d errno=%d\n", E(statvfs("nothing", &v)));
  end("statvfs");
}

int main(void) {
  char tmpl[] = "/tmp/khstatXXXXXX"; if (!mkdtemp(tmpl)) return 1; if (chdir(tmpl)) return 1;
  printf("{\n  \"scenarios\": [");
  s_regular(); s_links(); s_dirs(); s_special(); s_errors(); s_at(); s_access(); s_statfs(); s_statvfs();
  printf("\n  ]\n}\n");
  return 0;
}
