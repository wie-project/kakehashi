/* Oracle scenario (procid): process and user identity (getpid, getuid, groups,
 * process groups and sessions), resource limits and usage, sysconf, pathconf,
 * confstr, uname, hostname, passwd and group lookups, times, ttyname, sysctl.
 * Values that depend on the host or the user are reduced to invariants.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int first = 1;
static char out[16384];
static size_t on;

static void P(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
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
#define T(label, expr) do { errno = 0; long r_ = (long)(expr); int e_ = errno; P(label " rc=%ld errno=%d\n", r_, r_ < 0 ? e_ : 0); } while (0)

/* Runs fn in a forked child and returns what it wrote to the pipe. */
static void in_child(void (*fn)(void), char *buf, size_t n) {
  int p[2]; if (pipe(p)) return;
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) { close(p[0]); on = 0; out[0] = 0; fn(); ssize_t w_ = write(p[1], out, on); (void)w_; _exit(0); }
  close(p[1]);
  size_t got = 0; ssize_t r;
  while (got + 1 < n && (r = read(p[0], buf + got, n - 1 - got)) > 0) got += (size_t)r;
  buf[got] = 0; close(p[0]);
  int st; waitpid(pid, &st, 0);
}

static void s_ids(void) {
  begin();
  P("pid_pos=%d ppid_pos=%d pid_stable=%d\n", getpid() > 0, getppid() > 0, getpid() == getpid());
  P("uid_eq_euid=%d gid_eq_egid=%d\n", getuid() == geteuid(), getgid() == getegid());
  P("pgrp_eq_pgid0=%d pgid_self_pos=%d sid_pos=%d\n", getpgrp() == getpgid(0), getpgid(getpid()) > 0, getsid(0) > 0);
  P("sid_eq_sidpid=%d\n", getsid(0) == getsid(getpid()));
  T("getpgid(99999999)", getpgid(99999999));
  T("getsid(99999999)", getsid(99999999));
  T("getpgid(-1)", getpgid(-1));
  T("setpgid(0,-1)", setpgid(0, -1));
  T("setpgid(99999999,0)", setpgid(99999999, 0));
  int n = getgroups(0, NULL);
  P("ngroups_ge0=%d\n", n >= 0);
  gid_t g[64];
  if (n > 0 && n <= 64) T("getgroups(n)", getgroups(n, g) == n ? 1 : -1);
  if (n > 1) T("getgroups(too small)", getgroups(1, g) == 1 ? 1 : (errno == EINVAL ? -1 : -2));
  else P("getgroups(too small) rc=-1 errno=22\n");
  T("getgroups(-1)", getgroups(-1, g));
  T("issetugid", issetugid());
  end("ids");
}

static void c_session(void) {
  pid_t me = getpid();
  P("setsid=%d ", setsid() == me);
  P("pgrp=%d sid=%d ", getpgrp() == me, getsid(0) == me);
  errno = 0; int r = setsid(); P("again=%d errno=%d ", r, errno);
  errno = 0; r = setpgid(0, 1); P("setpgid_other=%d errno=%d\n", r, errno);
}
static void c_group(void) {
  pid_t me = getpid();
  P("setpgid=%d pgrp=%d ", setpgid(0, 0), getpgrp() == me);
  pid_t kid = fork();
  if (kid == 0) { pause(); _exit(0); }
  P("kid_in_our_group=%d ", getpgid(kid) == me);
  errno = 0; int r = setpgid(kid, kid); P("kid_new_group=%d ", r);
  P("kid_pgid=%d ", getpgid(kid) == kid);
  errno = 0; r = setpgid(kid, getpgrp());
  P("kid_back=%d errno=%d\n", r, r ? errno : 0);
  kill(kid, SIGKILL); int st; waitpid(kid, &st, 0);
}
static void s_session(void) {
  begin();
  char buf[512];
  in_child(c_session, buf, sizeof buf); P("session: %s", buf);
  in_child(c_group, buf, sizeof buf); P("group: %s", buf);
  end("session");
}

static const char *rname(int r) {
  switch (r) {
    case RLIMIT_CPU: return "CPU"; case RLIMIT_FSIZE: return "FSIZE"; case RLIMIT_DATA: return "DATA";
    case RLIMIT_STACK: return "STACK"; case RLIMIT_CORE: return "CORE"; case RLIMIT_RSS: return "RSS";
    case RLIMIT_MEMLOCK: return "MEMLOCK"; case RLIMIT_NPROC: return "NPROC"; case RLIMIT_NOFILE: return "NOFILE";
    default: return "?";
  }
}
static void c_rlimit(void) {
  struct rlimit rl;
  getrlimit(RLIMIT_NOFILE, &rl);
  rlim_t old_max = rl.rlim_max;
  P("old_cur_le_max=%d ", rl.rlim_cur <= rl.rlim_max);
  struct rlimit n = {64, old_max};
  errno = 0; int r = setrlimit(RLIMIT_NOFILE, &n); P("lower=%d ", r);
  getrlimit(RLIMIT_NOFILE, &rl); P("now_cur=%llu same_max=%d ", (unsigned long long)rl.rlim_cur, rl.rlim_max == old_max);
  P("dtablesize=%d sysconf_open=%ld ", getdtablesize(), sysconf(_SC_OPEN_MAX));
  errno = 0; r = dup2(0, 70); P("dup2_70=%d errno=%d ", r, r < 0 ? errno : 0);
  errno = 0; r = fcntl(0, F_DUPFD, 70); P("dupfd_70=%d errno=%d ", r, r < 0 ? errno : 0);
  r = dup2(0, 63); P("dup2_63=%d ", r); if (r >= 0) close(r);
  struct rlimit bad = {100, 50};
  errno = 0; r = setrlimit(RLIMIT_NOFILE, &bad); P("cur_gt_max=%d errno=%d ", r, r ? errno : 0);
  struct rlimit big = {64, old_max};
  struct rlimit low = {64, 128};
  setrlimit(RLIMIT_NOFILE, &low);
  big.rlim_max = 4096;
  errno = 0; r = setrlimit(RLIMIT_NOFILE, &big); P("raise_max=%d errno=%d ", r, r ? errno : 0);
  P("\n");
}
static void s_rlimit(void) {
  begin();
  int rs[] = {RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_RSS, RLIMIT_MEMLOCK, RLIMIT_NPROC, RLIMIT_NOFILE};
  for (size_t i = 0; i < sizeof rs / sizeof rs[0]; i++) {
    struct rlimit rl; errno = 0;
    int r = getrlimit(rs[i], &rl);
    P("%s rc=%d cur_le_max=%d cur_inf=%d max_inf=%d\n", rname(rs[i]), r, rl.rlim_cur <= rl.rlim_max,
      rl.rlim_cur == RLIM_INFINITY, rl.rlim_max == RLIM_INFINITY);
  }
  struct rlimit rl;
  T("getrlimit(99)", getrlimit(99, &rl));
  T("getrlimit(-1)", getrlimit(-1, &rl));
  T("setrlimit(99)", setrlimit(99, &rl));
  getrlimit(RLIMIT_STACK, &rl);
  P("stack_cur_ge_1MB=%d\n", rl.rlim_cur >= (1 << 20));
  getrlimit(RLIMIT_NOFILE, &rl);
  P("nofile_cur_ge_256=%d sysconf_eq=%d\n", rl.rlim_cur >= 256, (rlim_t)sysconf(_SC_OPEN_MAX) == rl.rlim_cur);
  char buf[512];
  in_child(c_rlimit, buf, sizeof buf); P("child: %s", buf);
  end("rlimit");
}

static void s_rusage(void) {
  begin();
  struct rusage ru; memset(&ru, 0xAA, sizeof ru);
  T("getrusage(SELF)", getrusage(RUSAGE_SELF, &ru));
  P("self: utime_ok=%d stime_ok=%d maxrss_pos=%d usec_lt_1e6=%d\n", ru.ru_utime.tv_sec >= 0 && ru.ru_utime.tv_usec >= 0,
    ru.ru_stime.tv_sec >= 0, ru.ru_maxrss > 0, ru.ru_utime.tv_usec < 1000000);
  T("getrusage(CHILDREN)", getrusage(RUSAGE_CHILDREN, &ru));
  T("getrusage(99)", getrusage(99, &ru));
  T("getrusage(-2)", getrusage(-2, &ru));
  /* Burn CPU, then user time must have advanced. */
  struct rusage a, b; getrusage(RUSAGE_SELF, &a);
  volatile unsigned long x = 0; for (unsigned long i = 0; i < 80000000UL; i++) x += i;
  getrusage(RUSAGE_SELF, &b);
  long da = a.ru_utime.tv_sec * 1000000L + a.ru_utime.tv_usec, db = b.ru_utime.tv_sec * 1000000L + b.ru_utime.tv_usec;
  P("utime_advances=%d\n", db > da);
  /* A child that burns CPU shows up in RUSAGE_CHILDREN after wait. */
  pid_t pid = fork();
  if (pid == 0) { volatile unsigned long y = 0; for (unsigned long i = 0; i < 80000000UL; i++) y += i; _exit(0); }
  int st; waitpid(pid, &st, 0);
  struct rusage c; getrusage(RUSAGE_CHILDREN, &c);
  P("child_utime_pos=%d\n", c.ru_utime.tv_sec > 0 || c.ru_utime.tv_usec > 0);
  struct tms t; clock_t r = times(&t);
  P("times_ret_pos=%d utime_pos=%d cutime_pos=%d clk_tck=%ld\n", r > 0, t.tms_utime > 0, t.tms_cutime > 0, sysconf(_SC_CLK_TCK));
  clock_t r2 = times(&t); P("times_monotonic=%d\n", r2 >= r);
  end("rusage");
}

static void s_sysconf(void) {
  begin();
  /* Names whose value does not depend on the machine. */
  for (int n = 0; n <= 125; n++) {
    if (n == _SC_CHILD_MAX || n == _SC_NPROCESSORS_CONF || n == _SC_NPROCESSORS_ONLN || n == _SC_OPEN_MAX ||
        n == _SC_PHYS_PAGES) continue;
    errno = 0; long v = sysconf(n);
    P("sc%d=%ld%s\n", n, v, v == -1 ? (errno ? " (err)" : " (unlimited)") : "");
    if (v == -1 && errno) P("sc%d_errno=%d\n", n, errno);
  }
  P("nproc_ge1=%d phys_pos=%d\n", sysconf(_SC_NPROCESSORS_ONLN) >= 1 && sysconf(_SC_NPROCESSORS_CONF) >= 1, sysconf(_SC_PHYS_PAGES) > 0);
  T("sysconf(-1)", sysconf(-1));
  T("sysconf(100000)", sysconf(100000));
  P("pagesize=%d sc_page=%ld\n", getpagesize(), sysconf(_SC_PAGESIZE));
  end("sysconf");
}

static void s_pathconf(void) {
  begin();
  char dir[] = "/tmp/khpcXXXXXX"; if (!mkdtemp(dir)) return;
  char file[300], fifo[300], miss[300];
  snprintf(file, sizeof file, "%s/f", dir); snprintf(fifo, sizeof fifo, "%s/p", dir); snprintf(miss, sizeof miss, "%s/none", dir);
  int fd = open(file, O_CREAT | O_WRONLY, 0644); mkfifo(fifo, 0644);
  for (int n = 0; n <= 25; n++) {
    errno = 0; long d = pathconf(dir, n); int ed = errno;
    errno = 0; long f = pathconf(file, n); int ef = errno;
    errno = 0; long p = pathconf(fifo, n); int ep = errno;
    errno = 0; long fd_ = fpathconf(fd, n); int efd = errno;
    P("pc%d dir=%ld/%d file=%ld/%d fifo=%ld/%d fd=%ld/%d\n", n, d, d < 0 ? ed : 0, f, f < 0 ? ef : 0, p, p < 0 ? ep : 0, fd_, fd_ < 0 ? efd : 0);
  }
  T("pathconf(missing)", pathconf(miss, _PC_NAME_MAX));
  T("pathconf(NULL)", pathconf(NULL, _PC_NAME_MAX));
  T("pathconf(\"\")", pathconf("", _PC_NAME_MAX));
  T("fpathconf(-1)", fpathconf(-1, _PC_NAME_MAX));
  T("fpathconf(bad name)", fpathconf(fd, 999));
  close(fd); unlink(file); unlink(fifo); rmdir(dir);
  end("pathconf");
}

static void s_confstr(void) {
  begin();
  char buf[512];
  for (int n = 0; n <= 3; n++) {
    errno = 0; size_t r = confstr(n, buf, sizeof buf);
    P("cs%d rc=%zu str=%s errno=%d\n", n, r, r ? buf : "-", r ? 0 : errno);
  }
  size_t need = confstr(_CS_PATH, NULL, 0); P("need=%zu\n", need);
  memset(buf, 'x', sizeof buf); size_t r = confstr(_CS_PATH, buf, 5);
  P("trunc rc=%zu buf=%s\n", r, buf);
  memset(buf, 'x', sizeof buf); r = confstr(_CS_PATH, buf, 0); P("len0 rc=%zu first=%c\n", r, buf[0]);
  errno = 0; r = confstr(9999, buf, sizeof buf); P("bad rc=%zu errno=%d\n", r, errno);
  errno = 0; r = confstr(65537, buf, sizeof buf);
  size_t l = strlen(buf);
  P("usertemp rc_eq_len1=%d prefix=%d suffix=%d\n", r == l + 1, strncmp(buf, "/var/folders/", 13) == 0, l > 3 && strcmp(buf + l - 3, "/T/") == 0);
  r = confstr(65538, buf, sizeof buf); l = strlen(buf);
  P("usercache prefix=%d suffix=%d\n", strncmp(buf, "/var/folders/", 13) == 0, l > 3 && strcmp(buf + l - 3, "/C/") == 0);
  end("confstr");
}

static void s_uname(void) {
  begin();
  struct utsname u; memset(&u, 0, sizeof u);
  T("uname", uname(&u));
  P("sysname=%s machine=%s\n", u.sysname, u.machine);
  P("nodename_nonempty=%d release_nonempty=%d version_prefix=%d release_dotted=%d\n", u.nodename[0] != 0, u.release[0] != 0,
    strncmp(u.version, "Darwin Kernel Version", 21) == 0, strchr(u.release, '.') != NULL);
  P("field_size=%zu\n", sizeof u.sysname);
  char h[256];
  T("gethostname", gethostname(h, sizeof h));
  P("host_eq_nodename=%d\n", strcmp(h, u.nodename) == 0);
  char s[2] = "x"; errno = 0;
  int r = gethostname(s, 1); P("short rc=%d errno=%d nul=%d\n", r, r ? errno : 0, s[0] == 0);
  size_t hl = strlen(h); char t[256]; memset(t, 'z', sizeof t);
  errno = 0; r = gethostname(t, hl); P("exact_minus1 rc=%d errno=%d\n", r, r ? errno : 0);
  errno = 0; r = gethostname(t, hl + 1); P("exact rc=%d errno=%d\n", r, r ? errno : 0);
  end("uname");
}

static void pw(const char *tag, struct passwd *p) {
  if (!p) { P("%s: null errno=%d\n", tag, errno); return; }
  P("%s: name=%s passwd=%s uid=%u gid=%u class=%s gecos=%s dir=%s shell=%s change=%ld expire=%ld\n", tag, p->pw_name, p->pw_passwd,
    p->pw_uid, p->pw_gid, p->pw_class, p->pw_gecos, p->pw_dir, p->pw_shell, (long)p->pw_change, (long)p->pw_expire);
}
static void s_passwd(void) {
  begin();
  errno = 0; pw("root_by_uid", getpwuid(0));
  errno = 0; pw("root_by_name", getpwnam("root"));
  errno = 0; pw("nobody", getpwnam("nobody"));
  errno = 0; pw("uid_nobody", getpwuid((uid_t)-2));
  errno = 0; pw("missing_name", getpwnam("khnosuchuser"));
  errno = 0; pw("missing_uid", getpwuid(31999));
  errno = 0; pw("empty_name", getpwnam(""));
  struct passwd *me = getpwuid(getuid());
  P("self_found=%d self_uid_ok=%d self_dir_abs=%d\n", me != NULL, me && me->pw_uid == getuid(), me && me->pw_dir && me->pw_dir[0] == '/');
  struct passwd *a = getpwuid(0), *b = getpwnam("nobody");
  P("static_shared=%d\n", a == b);
  struct passwd res, *rp; char buf[1024];
  int r = getpwnam_r("root", &res, buf, sizeof buf, &rp);
  P("r_root rc=%d found=%d name=%s uid=%u in_buf=%d\n", r, rp == &res, rp ? res.pw_name : "-", rp ? res.pw_uid : 99,
    rp && res.pw_name >= buf && res.pw_name < buf + sizeof buf);
  r = getpwuid_r(0, &res, buf, sizeof buf, &rp); P("r_uid0 rc=%d found=%d dir=%s\n", r, rp == &res, rp ? res.pw_dir : "-");
  r = getpwnam_r("khnosuchuser", &res, buf, sizeof buf, &rp); P("r_missing rc=%d found=%d\n", r, rp != NULL);
  r = getpwuid_r(31999, &res, buf, sizeof buf, &rp); P("r_missing_uid rc=%d found=%d\n", r, rp != NULL);
  r = getpwnam_r("root", &res, buf, 4, &rp); P("r_small rc=%d found=%d\n", r, rp != NULL);
  r = getpwnam_r("root", &res, buf, 0, &rp); P("r_zero rc=%d found=%d\n", r, rp != NULL);
  /* iteration */
  setpwent(); int n = 0, saw_root = 0, saw_nobody = 0; struct passwd *e;
  while ((e = getpwent()) && n < 1000) { n++; if (!strcmp(e->pw_name, "root")) saw_root++; if (!strcmp(e->pw_name, "nobody")) saw_nobody++; }
  P("iter n_ge2=%d root=%d nobody=%d\n", n >= 2, saw_root >= 1, saw_nobody >= 1);
  int n2 = 0; setpwent(); while (getpwent() && n2 < 1000) n2++;
  P("rewind_same=%d\n", n == n2);
  endpwent();
  e = getpwent(); P("after_end_first=%d\n", e != NULL);
  endpwent();
  end("passwd");
}

static void gr(const char *tag, struct group *g) {
  if (!g) { P("%s: null errno=%d\n", tag, errno); return; }
  P("%s: name=%s passwd=%s gid=%u\n", tag, g->gr_name, g->gr_passwd, g->gr_gid);
}
static void s_group(void) {
  begin();
  errno = 0; gr("wheel", getgrgid(0));
  errno = 0; gr("wheel_name", getgrnam("wheel"));
  errno = 0; gr("nobody", getgrnam("nobody"));
  errno = 0; gr("staff", getgrnam("staff"));
  errno = 0; gr("missing", getgrnam("khnosuchgroup"));
  errno = 0; gr("missing_gid", getgrgid(31999));
  struct group res, *rp; char buf[1024];
  int r = getgrnam_r("wheel", &res, buf, sizeof buf, &rp); P("r_wheel rc=%d found=%d gid=%u\n", r, rp == &res, rp ? res.gr_gid : 99);
  r = getgrgid_r(20, &res, buf, sizeof buf, &rp); P("r_gid20 rc=%d found=%d name=%s\n", r, rp == &res, rp ? res.gr_name : "-");
  r = getgrnam_r("khnosuchgroup", &res, buf, sizeof buf, &rp); P("r_missing rc=%d found=%d\n", r, rp != NULL);
  r = getgrnam_r("wheel", &res, buf, 2, &rp); P("r_small rc=%d found=%d\n", r, rp != NULL);
  end("group");
}

static void s_tty(void) {
  begin();
  int fd = open("/dev/null", O_RDONLY);
  errno = 0; char *n = ttyname(fd); P("ttyname(null) null=%d errno=%d\n", n == NULL, n ? 0 : errno);
  errno = 0; n = ttyname(-1); P("ttyname(-1) null=%d errno=%d\n", n == NULL, n ? 0 : errno);
  errno = 0; n = ttyname(9999); P("ttyname(9999) null=%d errno=%d\n", n == NULL, n ? 0 : errno);
  char buf[64];
  P("ttyname_r(null) rc=%d\n", ttyname_r(fd, buf, sizeof buf));
  P("ttyname_r(-1) rc=%d\n", ttyname_r(-1, buf, sizeof buf));
  T("isatty(null)", isatty(fd));
  T("isatty(-1)", isatty(-1));
  int p[2]; pipe(p);
  T("isatty(pipe)", isatty(p[0]));
  P("ttyname(pipe) null=%d\n", ttyname(p[0]) == NULL);
  P("ctermid=%s\n", ctermid(NULL));
  close(fd); close(p[0]); close(p[1]);
  end("tty");
}

static void sy(const char *name) {
  char buf[256]; size_t len = sizeof buf; errno = 0;
  int r = sysctlbyname(name, buf, &len, NULL, 0);
  if (r) { P("%s rc=-1 errno=%d\n", name, errno); return; }
  if (len == 4) { int v; memcpy(&v, buf, 4); P("%s len=4 val=%d\n", name, v); }
  else if (len == 8) { long long v; memcpy(&v, buf, 8); P("%s len=8 positive=%d\n", name, v > 0); }
  else P("%s len=%zu str=%s\n", name, len, buf);
}
static void s_sysctl(void) {
  begin();
  const char *stable[] = {"kern.ostype", "hw.machine", "hw.pagesize", "hw.byteorder", "hw.optional.arm64", "hw.cachelinesize",
                          "hw.packages", "hw.logicalcpu_max > 0", "kern.maxproc > 0", NULL};
  const char *names[] = {"kern.ostype", "hw.machine", "hw.pagesize", "hw.byteorder", "hw.optional.arm64", "hw.cachelinesize",
                         "hw.pagesize32", "hw.cputype", "hw.cpusubtype", "hw.optional.floatingpoint", NULL};
  (void)stable;
  for (int i = 0; names[i]; i++) sy(names[i]);
  const char *nonzero[] = {"hw.ncpu", "hw.memsize", "hw.activecpu", "hw.physicalcpu", "hw.logicalcpu", "kern.argmax",
                           "kern.maxfilesperproc", "kern.maxfiles", "kern.maxproc", "kern.osrelease", "kern.version",
                           "kern.hostname", "kern.osversion", "hw.l1dcachesize", "kern.boottime", "hw.model", "kern.osproductversion", NULL};
  for (int i = 0; nonzero[i]; i++) {
    char buf[512]; size_t len = sizeof buf; errno = 0;
    int r = sysctlbyname(nonzero[i], buf, &len, NULL, 0);
    P("%s ok=%d len_pos=%d\n", nonzero[i], r == 0, r == 0 && len > 0);
  }
  size_t len = 0; errno = 0; int r = sysctlbyname("kern.ostype", NULL, &len, NULL, 0);
  P("size_query rc=%d len=%zu\n", r, len);
  char small[3]; len = sizeof small; errno = 0; r = sysctlbyname("kern.ostype", small, &len, NULL, 0);
  P("small rc=%d errno=%d len=%zu\n", r, r ? errno : 0, len);
  len = 0; errno = 0; r = sysctlbyname("kern.ostype", small, &len, NULL, 0); P("zero_len rc=%d errno=%d len=%zu\n", r, r ? errno : 0, len);
  char buf[64]; len = sizeof buf; errno = 0;
  r = sysctlbyname("no.such.name", buf, &len, NULL, 0); P("missing rc=%d errno=%d\n", r, r ? errno : 0);
  len = sizeof buf; errno = 0;
  r = sysctlbyname("kern.ostype", buf, &len, "x", 1); P("write_ro rc=%d errno=%d\n", r, r ? errno : 0);
  /* numeric mib */
  int mib[2] = {CTL_KERN, KERN_OSTYPE}; len = sizeof buf; errno = 0;
  r = sysctl(mib, 2, buf, &len, NULL, 0); P("mib_ostype rc=%d str=%s\n", r, r ? "-" : buf);
  mib[0] = CTL_HW; mib[1] = HW_PAGESIZE; int ps = 0; len = sizeof ps; errno = 0;
  r = sysctl(mib, 2, &ps, &len, NULL, 0); P("mib_pagesize rc=%d val=%d len=%zu\n", r, ps, len);
  mib[1] = HW_NCPU; int nc = 0; len = sizeof nc; r = sysctl(mib, 2, &nc, &len, NULL, 0); P("mib_ncpu rc=%d pos=%d\n", r, nc > 0);
  mib[1] = HW_MACHINE; len = sizeof buf; r = sysctl(mib, 2, buf, &len, NULL, 0); P("mib_machine rc=%d str=%s\n", r, r ? "-" : buf);
  mib[0] = 9999; len = sizeof buf; errno = 0; r = sysctl(mib, 2, buf, &len, NULL, 0); P("mib_bad rc=%d errno=%d\n", r, r ? errno : 0);
  int mn[CTL_MAXNAME]; size_t mnl = CTL_MAXNAME; errno = 0;
  r = sysctlnametomib("hw.pagesize", mn, &mnl); P("nametomib rc=%d len=%zu m0=%d m1=%d\n", r, mnl, r ? 0 : mn[0], r ? 0 : mn[1]);
  mnl = CTL_MAXNAME; errno = 0; r = sysctlnametomib("no.such", mn, &mnl); P("nametomib_missing rc=%d errno=%d\n", r, r ? errno : 0);
  end("sysctl");
}

static void s_progname(void) {
  begin();
  P("progname_nonempty=%d\n", getprogname() && getprogname()[0]);
  setprogname("zzprog");
  P("after_set=%s\n", getprogname());
  setprogname("/a/b/c");
  P("after_path=%s\n", getprogname());
  end("progname");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_ids(); s_session(); s_rlimit(); s_rusage(); s_sysconf(); s_pathconf(); s_confstr(); s_uname();
  s_passwd(); s_group(); s_tty(); s_sysctl(); s_progname();
  printf("\n  ]\n}\n");
  return 0;
}
