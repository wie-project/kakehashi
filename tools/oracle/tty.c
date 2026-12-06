/* Oracle scenario (tty): what an interactive shell or TUI needs from the
 * kernel: pty creation, termios (defaults, raw mode, speeds, errors), line
 * discipline behaviour (echo, ICRNL/ONLCR, ^C, ^D, canonical reads), window
 * size, controlling terminal and foreground group, ioctl on non-terminals,
 * poll/select, wait*, fork/vfork and setjmp. Everything runs on ptys made
 * here, so it does not depend on how the probe was started. Host-dependent
 * values (device names, pids) are reduced to invariants.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <util.h>

#define ISSET(fd, set) (!!FD_ISSET((fd), (set)))
extern int select_ext(int, fd_set *, fd_set *, fd_set *, struct timeval *) __asm("_select$DARWIN_EXTSN");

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
  fflush(stdout);
  first = 0;
}
#define T(label, expr) do { errno = 0; long r_ = (long)(expr); int e_ = errno; P(label " rc=%ld errno=%d\n", r_, r_ < 0 ? e_ : 0); } while (0)

/* Runs fn in a forked child and returns what it wrote to the pipe. */
static void in_child(void (*fn)(void), char *buf, size_t n) {
  int p[2]; if (pipe(p)) return;
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) { close(p[0]); on = 0; out[0] = 0; alarm(20); fn(); ssize_t w_ = write(p[1], out, on); (void)w_; _exit(0); }
  close(p[1]);
  size_t got = 0; ssize_t r;
  while (got + 1 < n && (r = read(p[0], buf + got, n - 1 - got)) > 0) got += (size_t)r;
  buf[got] = 0; close(p[0]);
  int st; waitpid(pid, &st, 0);
}
static void child_scenario(const char *name, void (*fn)(void)) {
  static char buf[16384];
  in_child(fn, buf, sizeof buf);
  begin(); P("%s", buf); end(name);
}

static void hex(const char *b, ssize_t n) { for (ssize_t i = 0; i < n; i++) P("%02x", (unsigned char)b[i]); }
/* One read from fd, waiting at most ms for data. Prints "none" or the hex bytes. */
static void rd(const char *label, int fd, int ms) {
  struct pollfd pf = {fd, POLLIN, 0};
  char buf[256]; ssize_t n;
  if (poll(&pf, 1, ms) <= 0) { P("%s none\n", label); return; }
  n = read(fd, buf, sizeof buf);
  P("%s n=%zd ", label, n); if (n > 0) hex(buf, n); P("\n");
}
static void dump(const char *l, const struct termios *t) {
  P("%s iflag=%lx oflag=%lx cflag=%lx lflag=%lx ispeed=%lu ospeed=%lu cc=", l, (unsigned long)t->c_iflag,
    (unsigned long)t->c_oflag, (unsigned long)t->c_cflag, (unsigned long)t->c_lflag, (unsigned long)t->c_ispeed,
    (unsigned long)t->c_ospeed);
  for (int i = 0; i < NCCS; i++) P("%02x", t->c_cc[i]);
  P("\n");
}
/* Reads and drops whatever the master has queued within ms. */
static void drain(int fd, int ms) {
  char b[256]; struct pollfd pf = {fd, POLLIN, 0};
  while (poll(&pf, 1, ms) > 0) { ssize_t r_ = read(fd, b, sizeof b); if (r_ <= 0) break; }
}
static int dev_prefix(const char *s) { return s && strncmp(s, "/dev/", 5) == 0; }

/* ---- pty creation ---- */
static void s_open(void) {
  begin();
  int m = -1, s = -1; char nm[128]; memset(nm, 0, sizeof nm);
  T("openpty", openpty(&m, &s, nm, NULL, NULL));
  P("name_dev=%d fds_distinct=%d\n", dev_prefix(nm), m != s && m > 2 && s > 2);
  P("isatty m=%d s=%d\n", isatty(m), isatty(s));
  P("ttyname_s_dev=%d\n", dev_prefix(ttyname(s)));
  P("cloexec m=%d s=%d\n", (fcntl(m, F_GETFD) & FD_CLOEXEC) != 0, (fcntl(s, F_GETFD) & FD_CLOEXEC) != 0);
  close(m); close(s);

  int fd = posix_openpt(O_RDWR | O_NOCTTY);
  P("posix_openpt ok=%d isatty=%d\n", fd >= 0, isatty(fd));
  T("grantpt", grantpt(fd)); T("unlockpt", unlockpt(fd));
  char *pn = ptsname(fd);
  P("ptsname_dev=%d\n", dev_prefix(pn));
  int sl = pn ? open(pn, O_RDWR | O_NOCTTY) : -1;
  P("open_slave ok=%d isatty=%d\n", sl >= 0, sl >= 0 ? isatty(sl) : -1);
  int pp[2]; if (pipe(pp)) return;
  errno = 0; char *x = ptsname(pp[0]); P("ptsname_pipe null=%d errno=%d\n", x == NULL, x ? 0 : errno);
  T("grantpt(pipe)", grantpt(pp[0])); T("unlockpt(pipe)", unlockpt(pp[0]));
  T("grantpt(-1)", grantpt(-1)); T("unlockpt(-1)", unlockpt(-1));
  errno = 0; x = ptsname(-1); P("ptsname(-1) null=%d errno=%d\n", x == NULL, x ? 0 : errno);
  if (sl >= 0) close(sl);
  close(fd);

  int d = open("/dev/ptmx", O_RDWR | O_NOCTTY);
  P("open_ptmx ok=%d isatty=%d\n", d >= 0, d >= 0 ? isatty(d) : -1);
  if (d >= 0) close(d);
  int tt = open("/dev/tty", O_RDWR | O_NOCTTY);
  if (tt >= 0) close(tt);
  end("pty_open");
}

static void forkpty_body(void) {
  begin();
  int m; char nm[64];
  pid_t pid = forkpty(&m, nm, NULL, NULL);
  if (pid < 0) { P("forkpty failed errno=%d\n", errno); return; }
  if (pid == 0) {
    char msg[200];
    int tt = open("/dev/tty", O_RDWR);
    int n = snprintf(msg, sizeof msg, "child isatty=%d%d%d leader=%d ctty=%d fg=%d\n", isatty(0), isatty(1), isatty(2),
                     getsid(0) == getpid(), tt >= 0, tcgetpgrp(0) == getpgrp());
    ssize_t w_ = write(1, msg, (size_t)n); (void)w_;
    _exit(3);
  }
  P("parent name_dev=%d\n", dev_prefix(nm));
  char all[512]; size_t got = 0;
  for (;;) {
    struct pollfd pf = {m, POLLIN, 0};
    if (poll(&pf, 1, 2000) <= 0) break;
    ssize_t r = read(m, all + got, sizeof all - 1 - got);
    if (r <= 0) break;
    got += (size_t)r;
  }
  all[got] = 0;
  P("output n=%zu text=", got);
  for (size_t i = 0; i < got; i++) { if (all[i] == '\r') P("\\r"); else if (all[i] == '\n') P("\\n"); else P("%c", all[i]); }
  P("\n");
  int st = 0; waitpid(pid, &st, 0);
  P("child exited=%d code=%d\n", WIFEXITED(st), WEXITSTATUS(st));
}

/* ---- termios ---- */
static void s_termios(void) {
  begin();
  struct termios t;
  P("sizes termios=%zu tcflag=%zu speed=%zu nccs=%d\n", sizeof t, sizeof(tcflag_t), sizeof(speed_t), NCCS);
  memset(&t, 0, sizeof t); cfmakeraw(&t); dump("makeraw_zero", &t);
  memset(&t, 0xff, sizeof t); cfmakeraw(&t); dump("makeraw_ones", &t);
  memset(&t, 0, sizeof t);
  P("speed_set i=%d o=%d\n", cfsetispeed(&t, B9600), cfsetospeed(&t, B38400));
  P("speed_get i=%lu o=%lu\n", (unsigned long)cfgetispeed(&t), (unsigned long)cfgetospeed(&t));
  P("setspeed=%d i=%lu o=%lu\n", cfsetspeed(&t, B115200), (unsigned long)cfgetispeed(&t), (unsigned long)cfgetospeed(&t));
  P("odd_speed=%d o=%lu\n", cfsetospeed(&t, 12345), (unsigned long)cfgetospeed(&t));
  P("consts B0=%d B50=%d B9600=%d B19200=%d B38400=%d B57600=%d B115200=%d B230400=%d\n", B0, B50, B9600, B19200, B38400, B57600, B115200, B230400);

  int m, s; if (openpty(&m, &s, NULL, NULL, NULL)) { P("openpty failed\n"); end("termios"); return; }
  struct termios d; T("tcgetattr(slave)", tcgetattr(s, &d)); dump("slave_default", &d);
  struct termios dm; T("tcgetattr(master)", tcgetattr(m, &dm)); P("master_eq_slave=%d\n", memcmp(&d.c_cc, &dm.c_cc, NCCS) == 0 && d.c_lflag == dm.c_lflag);

  struct termios r = d; cfmakeraw(&r);
  T("tcsetattr(NOW,raw)", tcsetattr(s, TCSANOW, &r));
  struct termios g; tcgetattr(s, &g); dump("raw_readback", &g);
  P("raw_flags_kept=%d\n", g.c_iflag == r.c_iflag && g.c_oflag == r.c_oflag && g.c_lflag == r.c_lflag && (g.c_cflag & CSIZE) == CS8);
  T("tcsetattr(DRAIN,default)", tcsetattr(s, TCSADRAIN, &d));
  tcgetattr(s, &g); P("restored=%d\n", (g.c_lflag & ~(tcflag_t)PENDIN) == d.c_lflag && g.c_iflag == d.c_iflag);
  T("tcsetattr(FLUSH,default)", tcsetattr(s, TCSAFLUSH, &d));

  struct termios sp = d; cfsetspeed(&sp, B38400); T("tcsetattr(38400)", tcsetattr(s, TCSANOW, &sp));
  tcgetattr(s, &g); P("speed38400 i=%lu o=%lu\n", (unsigned long)g.c_ispeed, (unsigned long)g.c_ospeed);
  sp = d; cfsetspeed(&sp, B115200); T("tcsetattr(115200)", tcsetattr(s, TCSANOW, &sp));
  tcgetattr(s, &g); P("speed115200 i=%lu o=%lu\n", (unsigned long)g.c_ispeed, (unsigned long)g.c_ospeed);
  tcsetattr(s, TCSANOW, &d);

  struct termios vm = d; vm.c_cc[VMIN] = 5; vm.c_cc[VTIME] = 7; vm.c_cc[VERASE] = 8; vm.c_cc[VINTR] = 0x1f;
  tcsetattr(s, TCSANOW, &vm); tcgetattr(s, &g);
  P("cc_roundtrip min=%d time=%d erase=%d intr=%d\n", g.c_cc[VMIN], g.c_cc[VTIME], g.c_cc[VERASE], g.c_cc[VINTR]);
  vm.c_cc[VEOF] = _POSIX_VDISABLE; vm.c_cc[VSUSP] = _POSIX_VDISABLE; tcsetattr(s, TCSANOW, &vm); tcgetattr(s, &g);
  P("cc_disabled eof=%02x susp=%02x\n", g.c_cc[VEOF], g.c_cc[VSUSP]);
  tcsetattr(s, TCSANOW, &d);

  struct termios fl = d;
  fl.c_lflag &= ~(tcflag_t)(ECHO | ICANON | ISIG | IEXTEN); fl.c_iflag &= ~(tcflag_t)(IXON | ICRNL);
  fl.c_oflag &= ~(tcflag_t)ONLCR; fl.c_lflag |= ECHOKE | TOSTOP | NOFLSH;
  tcsetattr(s, TCSANOW, &fl); tcgetattr(s, &g);
  P("flags echo=%d icanon=%d isig=%d iexten=%d ixon=%d icrnl=%d onlcr=%d tostop=%d noflsh=%d echoke=%d\n",
    !!(g.c_lflag & ECHO), !!(g.c_lflag & ICANON), !!(g.c_lflag & ISIG), !!(g.c_lflag & IEXTEN), !!(g.c_iflag & IXON),
    !!(g.c_iflag & ICRNL), !!(g.c_oflag & ONLCR), !!(g.c_lflag & TOSTOP), !!(g.c_lflag & NOFLSH), !!(g.c_lflag & ECHOKE));
  struct termios cf = d; cf.c_cflag &= ~(tcflag_t)CSIZE; cf.c_cflag |= CS7 | PARENB | PARODD | CSTOPB | CLOCAL;
  tcsetattr(s, TCSANOW, &cf); tcgetattr(s, &g);
  /* a Linux pty forces CS8 and no parity, so only the other bits are compared */
  P("cflag parodd=%d cstopb=%d clocal=%d cread=%d hupcl=%d\n",
    !!(g.c_cflag & PARODD), !!(g.c_cflag & CSTOPB), !!(g.c_cflag & CLOCAL), !!(g.c_cflag & CREAD), !!(g.c_cflag & HUPCL));
  struct termios xf = d; xf.c_iflag |= INPCK | ISTRIP | IGNBRK | PARMRK | IXOFF | IXANY | INLCR | IGNCR | IMAXBEL;
  xf.c_oflag |= OCRNL | ONOCR | ONLRET;
  tcsetattr(s, TCSANOW, &xf); tcgetattr(s, &g);
  P("misc iflag=%lx oflag=%lx\n", (unsigned long)(g.c_iflag & (INPCK | ISTRIP | IGNBRK | PARMRK | IXOFF | IXANY | INLCR | IGNCR | IMAXBEL)),
    (unsigned long)(g.c_oflag & (OCRNL | ONOCR | ONLRET | OPOST | ONLCR)));
  tcsetattr(s, TCSANOW, &d);

  int pp[2]; if (pipe(pp)) return;
  struct termios z;
  T("tcgetattr(-1)", tcgetattr(-1, &z)); T("tcgetattr(pipe)", tcgetattr(pp[0], &z)); T("tcgetattr(99)", tcgetattr(99, &z));
  T("tcsetattr(pipe)", tcsetattr(pp[0], TCSANOW, &d)); T("tcsetattr(-1)", tcsetattr(-1, TCSANOW, &d));
  T("tcsetattr(bad action)", tcsetattr(s, 99, &d)); T("tcsetattr(action -1)", tcsetattr(s, -1, &d));
  T("tcdrain(slave)", tcdrain(s)); T("tcdrain(pipe)", tcdrain(pp[0])); T("tcdrain(-1)", tcdrain(-1));
  T("tcflush(in)", tcflush(s, TCIFLUSH)); T("tcflush(out)", tcflush(s, TCOFLUSH)); T("tcflush(both)", tcflush(s, TCIOFLUSH));
  T("tcflush(bad)", tcflush(s, 9)); T("tcflush(pipe)", tcflush(pp[0], TCIFLUSH)); T("tcflush(-1)", tcflush(-1, TCIFLUSH));
  T("tcflow(OOFF)", tcflow(s, TCOOFF)); T("tcflow(OON)", tcflow(s, TCOON)); T("tcflow(IOFF)", tcflow(s, TCIOFF));
  T("tcflow(ION)", tcflow(s, TCION)); T("tcflow(bad)", tcflow(s, 99)); T("tcflow(pipe)", tcflow(pp[0], TCOON));
  T("tcsendbreak(slave)", tcsendbreak(s, 0)); T("tcsendbreak(pipe)", tcsendbreak(pp[0], 0));
  close(m); close(s);
  end("termios");
}

/* ---- window size ---- */
static void s_winsize(void) {
  begin();
  int m, s; if (openpty(&m, &s, NULL, NULL, NULL)) { P("openpty failed\n"); end("winsize"); return; }
  struct winsize w; memset(&w, 0x55, sizeof w);
  T("TIOCGWINSZ(fresh)", ioctl(s, TIOCGWINSZ, &w));
  /* the fresh size is 0x0 on macOS; kh reports 24x80 there on purpose, so it is not compared */
  struct winsize set = {40, 132, 1056, 800};
  T("TIOCSWINSZ(master)", ioctl(m, TIOCSWINSZ, &set));
  memset(&w, 0, sizeof w); T("TIOCGWINSZ(slave)", ioctl(s, TIOCGWINSZ, &w));
  P("slave row=%u col=%u xp=%u yp=%u\n", w.ws_row, w.ws_col, w.ws_xpixel, w.ws_ypixel);
  memset(&w, 0, sizeof w); T("TIOCGWINSZ(master)", ioctl(m, TIOCGWINSZ, &w));
  P("master row=%u col=%u\n", w.ws_row, w.ws_col);
  set.ws_row = 10; set.ws_col = 20; T("TIOCSWINSZ(slave)", ioctl(s, TIOCSWINSZ, &set));
  memset(&w, 0, sizeof w); ioctl(m, TIOCGWINSZ, &w); P("after_slave_set row=%u col=%u\n", w.ws_row, w.ws_col);
  struct winsize big = {65535, 65535, 0, 0}; T("TIOCSWINSZ(big)", ioctl(s, TIOCSWINSZ, &big));
  memset(&w, 0, sizeof w); ioctl(s, TIOCGWINSZ, &w); P("big row=%u col=%u\n", w.ws_row, w.ws_col);
  int pp[2]; if (pipe(pp)) return;
  T("TIOCGWINSZ(pipe)", ioctl(pp[0], TIOCGWINSZ, &w)); T("TIOCSWINSZ(pipe)", ioctl(pp[0], TIOCSWINSZ, &set));
  T("TIOCGWINSZ(-1)", ioctl(-1, TIOCGWINSZ, &w));
  int dn = open("/dev/null", O_RDWR); T("TIOCGWINSZ(/dev/null)", ioctl(dn, TIOCGWINSZ, &w)); close(dn);
  close(m); close(s);
  end("winsize");
}

/* ---- line discipline ---- */
static void s_ldisc(void) {
  begin();
  int m, s; if (openpty(&m, &s, NULL, NULL, NULL)) { P("openpty failed\n"); end("ldisc"); return; }
  char b[64]; ssize_t n;
  /* canonical mode, ECHO and ICRNL as left by openpty */
  n = write(m, "hello\r", 6); P("write_master=%zd\n", n);
  rd("echo", m, 500);
  rd("slave_line", s, 500);
  n = write(m, "abc", 3); (void)n;
  rd("echo_partial", m, 500);
  int fl = fcntl(s, F_GETFL); fcntl(s, F_SETFL, fl | O_NONBLOCK);
  errno = 0; n = read(s, b, sizeof b); P("canon_incomplete rc=%zd errno=%d\n", n, n < 0 ? errno : 0);
  n = write(m, "\x04", 1); (void)n;
  { char dr[64]; struct pollfd dp = {m, POLLIN, 0}; if (poll(&dp, 1, 200) > 0) { ssize_t r_ = read(m, dr, sizeof dr); (void)r_; } } /* the ^D echo differs on Linux */
  errno = 0; n = read(s, b, sizeof b); P("after_eof rc=%zd %s", n, ""); if (n > 0) hex(b, n); P("\n");
  n = write(m, "\x04", 1); (void)n;
  errno = 0; usleep(100000); n = read(s, b, sizeof b); P("eof_empty rc=%zd errno=%d\n", n, n < 0 ? errno : 0);
  fcntl(s, F_SETFL, fl);
  /* output processing */
  drain(m, 150);
  n = write(s, "a\nb\n", 4); (void)n; rd("onlcr", m, 500);
  /* erase and kill */
  n = write(m, "abX\x7f" "c\r", 6); (void)n; rd("echo_erase", m, 500); rd("slave_erase", s, 500);
  n = write(m, "junk\x15ok\r", 8); (void)n; drain(m, 150); /* the kill echo differs on Linux */ rd("slave_kill", s, 500);
  n = write(m, "a\x17" "b\r", 4); (void)n; rd("echo_werase", m, 500); rd("slave_werase", s, 500);
  /* literal next and control echo */
  n = write(m, "x\x16\x03y\r", 6); (void)n; rd("echo_lnext", m, 500); rd("slave_lnext", s, 500);
  n = write(m, "\x01\r", 2); (void)n; rd("echo_ctl", m, 500); rd("slave_ctl", s, 500);

  /* raw mode with VMIN/VTIME */
  struct termios t, orig; tcgetattr(s, &orig); t = orig; cfmakeraw(&t); t.c_cc[VMIN] = 1; t.c_cc[VTIME] = 0;
  tcsetattr(s, TCSANOW, &t);
  n = write(m, "ab", 2); (void)n; usleep(50000);
  int avail = -1; T("FIONREAD(slave)", ioctl(s, FIONREAD, &avail)); P("avail=%d\n", avail);
  T("tcflush(in)", tcflush(s, TCIFLUSH));
  avail = -1; ioctl(s, FIONREAD, &avail); P("avail_after_flush=%d\n", avail);
  n = write(m, "xyz", 3); (void)n; rd("raw_read", s, 500);
  t.c_cc[VMIN] = 3; t.c_cc[VTIME] = 0; tcsetattr(s, TCSANOW, &t);
  n = write(m, "12", 2); (void)n; rd("min3_short", s, 150);
  n = write(m, "3", 1); (void)n; rd("min3_full", s, 500);
  t.c_cc[VMIN] = 0; t.c_cc[VTIME] = 2; tcsetattr(s, TCSANOW, &t);
  struct timespec a, c; clock_gettime(CLOCK_MONOTONIC, &a);
  n = read(s, b, sizeof b); clock_gettime(CLOCK_MONOTONIC, &c);
  double ms = (double)(c.tv_sec - a.tv_sec) * 1e3 + (double)(c.tv_nsec - a.tv_nsec) / 1e6;
  P("vtime rc=%zd waited_ok=%d\n", n, ms >= 150 && ms < 1000);
  t.c_cc[VMIN] = 1; t.c_cc[VTIME] = 0; tcsetattr(s, TCSANOW, &t);
  /* no echo in raw: master sees nothing */
  n = write(m, "q", 1); (void)n; rd("raw_noecho", m, 150); rd("raw_slave", s, 300);
  n = write(s, "\n", 1); (void)n; rd("raw_out", m, 300);
  T("TIOCOUTQ", ioctl(s, TIOCOUTQ, &avail));
  tcsetattr(s, TCSANOW, &orig);
  /* ICRNL / INLCR / IGNCR input maps */
  struct termios x = orig; x.c_lflag &= ~(tcflag_t)(ICANON | ECHO); x.c_cc[VMIN] = 1; x.c_iflag &= ~(tcflag_t)ICRNL; x.c_iflag |= INLCR;
  tcsetattr(s, TCSANOW, &x); n = write(m, "a\nb\r", 4); (void)n; rd("inlcr", s, 300);
  x.c_iflag &= ~(tcflag_t)INLCR; x.c_iflag |= IGNCR; tcsetattr(s, TCSANOW, &x); n = write(m, "a\rb", 3); (void)n; rd("igncr", s, 300);
  x.c_iflag &= ~(tcflag_t)IGNCR; x.c_iflag |= ISTRIP; tcsetattr(s, TCSANOW, &x); n = write(m, "\xe1", 1); (void)n; rd("istrip", s, 300);
  /* flow control characters with IXON are swallowed */
  x.c_iflag &= ~(tcflag_t)ISTRIP; x.c_iflag |= IXON; tcsetattr(s, TCSANOW, &x);
  n = write(m, "a\x13" "b\x11" "c", 5); (void)n; rd("ixon", s, 300);
  /* slave closed: master sees hangup */
  close(s);
  struct pollfd pf = {m, POLLIN, 0}; int pr = poll(&pf, 1, 300); P("master_after_close poll=%d hup=%d\n", pr, !!(pf.revents & POLLHUP));
  errno = 0; n = read(m, b, sizeof b); P("master_read_after_close eof_or_eio=%d\n", n == 0 || (n < 0 && errno == EIO));
  close(m);
  end("ldisc");
}

/* ---- ioctl on ordinary descriptors ---- */
static void s_ioctl(void) {
  begin();
  int p[2]; if (pipe(p)) return;
  int fd = open("/dev/null", O_RDWR); int v = 0;
  T("FIONREAD(pipe,empty)", ioctl(p[0], FIONREAD, &v)); P("v=%d\n", v);
  { ssize_t w_ = write(p[1], "12345", 5); (void)w_; }
  T("FIONREAD(pipe)", ioctl(p[0], FIONREAD, &v)); P("v=%d\n", v);
  char tmp[] = "/tmp/khttyXXXXXX"; int f = mkstemp(tmp); { ssize_t w_ = write(f, "0123456789", 10); (void)w_; }
  lseek(f, 4, SEEK_SET); v = -1; T("FIONREAD(file)", ioctl(f, FIONREAD, &v)); P("v=%d\n", v);
  T("FIONREAD(-1)", ioctl(-1, FIONREAD, &v));
  v = 1; T("FIONBIO(on)", ioctl(p[0], FIONBIO, &v)); P("nonblock=%d\n", !!(fcntl(p[0], F_GETFL) & O_NONBLOCK));
  { char b[16]; errno = 0; ssize_t r = read(p[0], b, 5); r = read(p[0], b, 5); P("empty_read rc=%zd errno=%d\n", r, r < 0 ? errno : 0); }
  v = 0; T("FIONBIO(off)", ioctl(p[0], FIONBIO, &v)); P("nonblock=%d\n", !!(fcntl(p[0], F_GETFL) & O_NONBLOCK));
  T("FIOCLEX", ioctl(p[0], FIOCLEX)); P("cloexec=%d\n", (fcntl(p[0], F_GETFD) & FD_CLOEXEC) != 0);
  T("FIONCLEX", ioctl(p[0], FIONCLEX)); P("cloexec=%d\n", (fcntl(p[0], F_GETFD) & FD_CLOEXEC) != 0);
  struct termios t; pid_t pg = 0; struct winsize w;
  T("TIOCGETA(file)", ioctl(f, TIOCGETA, &t)); T("TIOCGETA(null)", ioctl(fd, TIOCGETA, &t)); T("TIOCGETA(pipe)", ioctl(p[0], TIOCGETA, &t));
  T("TIOCGPGRP(file)", ioctl(f, TIOCGPGRP, &pg));
  T("TIOCGWINSZ(file)", ioctl(f, TIOCGWINSZ, &w)); T("TIOCOUTQ(file)", ioctl(f, TIOCOUTQ, &v));
  T("TIOCEXCL(file)", ioctl(f, TIOCEXCL)); T("TIOCNXCL(file)", ioctl(f, TIOCNXCL));
  T("TIOCSCTTY(file)", ioctl(f, TIOCSCTTY, 0)); T("TIOCNOTTY(file)", ioctl(f, TIOCNOTTY));
  T("ioctl(bad fd)", ioctl(1234, FIONREAD, &v)); T("ioctl(-1)", ioctl(-1, TIOCGETA, &t));
  T("ioctl(unknown)", ioctl(p[0], _IO('z', 99), 0));
  int m, s; if (openpty(&m, &s, NULL, NULL, NULL) == 0) {
    int d = -1; T("TIOCGETD", ioctl(s, TIOCGETD, &d)); P("ldisc=%d\n", d);
    int mb = -1; T("TIOCMGET(pty)", ioctl(s, TIOCMGET, &mb));
    T("TIOCEXCL(pty)", ioctl(s, TIOCEXCL)); T("TIOCNXCL(pty)", ioctl(s, TIOCNXCL));
    T("TIOCPKT(master)", ({ int on1 = 1; ioctl(m, TIOCPKT, &on1); })); { int off = 0; ioctl(m, TIOCPKT, &off); }
    int sz = -1; T("TIOCOUTQ(pty)", ioctl(s, TIOCOUTQ, &sz)); P("outq=%d\n", sz);
    T("TIOCGPGRP(slave,noctty)", ioctl(s, TIOCGPGRP, &pg));
    close(m); close(s);
  }
  close(f); unlink(tmp); close(fd);
  end("ioctl_misc");
}

/* ---- controlling terminal, foreground group, ^C ---- */
static volatile sig_atomic_t hits_int, hits_quit, hits_winch;
static void h_int(int sig) { (void)sig; hits_int++; }
static void h_quit(int sig) { (void)sig; hits_quit++; }
static void h_winch(int sig) { (void)sig; hits_winch++; }
static void wait_hits(volatile sig_atomic_t *h, int want) { for (int i = 0; i < 100 && *h < want; i++) usleep(10000); }

static void job_body(void) {
  begin();
  signal(SIGHUP, SIG_IGN); /* closing the master hangs up the session leader */
  if (setsid() < 0) { P("setsid failed\n"); return; }
  int m, s; if (openpty(&m, &s, NULL, NULL, NULL)) { P("openpty failed\n"); return; }
  int pp[2]; if (pipe(pp)) return;
  T("tcgetpgrp(noctty)", tcgetpgrp(s));
  T("tcgetsid(noctty)", tcgetsid(s));
  T("open(/dev/tty,noctty)", open("/dev/tty", O_RDWR));
  T("TIOCSCTTY", ioctl(s, TIOCSCTTY, 0));
  P("fg_is_pgrp=%d\n", tcgetpgrp(s) == getpgrp());
  P("sid_is_sid=%d\n", tcgetsid(s) == getsid(0));
  T("tcsetpgrp(self)", tcsetpgrp(s, getpgrp()));
  T("tcsetpgrp(bad)", tcsetpgrp(s, 99999999));
  T("tcsetpgrp(neg)", tcsetpgrp(s, -5));
  T("tcgetpgrp(pipe)", tcgetpgrp(pp[0])); T("tcgetpgrp(-1)", tcgetpgrp(-1));
  T("tcsetpgrp(pipe)", tcsetpgrp(pp[0], getpgrp())); T("tcgetsid(pipe)", tcgetsid(pp[0])); T("tcgetsid(-1)", tcgetsid(-1));
  P("tcgetpgrp(master) pos=%d\n", tcgetpgrp(m) > 0);
  int tt = open("/dev/tty", O_RDWR | O_NOCTTY); P("dev_tty ok=%d isatty=%d\n", tt >= 0, tt >= 0 ? isatty(tt) : -1);
  struct termios a, b2; if (tt >= 0) { tcgetattr(tt, &a); tcgetattr(s, &b2); P("dev_tty_same_termios=%d\n", a.c_lflag == b2.c_lflag && a.c_iflag == b2.c_iflag); }

  struct sigaction sa; memset(&sa, 0, sizeof sa); sigemptyset(&sa.sa_mask);
  sa.sa_handler = h_int; sigaction(SIGINT, &sa, NULL);
  sa.sa_handler = h_quit; sigaction(SIGQUIT, &sa, NULL);
  sa.sa_handler = h_winch; sigaction(SIGWINCH, &sa, NULL);
  ssize_t n = write(m, "\x03", 1); (void)n; wait_hits(&hits_int, 1);
  P("sigint hits=%d\n", (int)hits_int); rd("echo_intr", m, 300);
  n = write(m, "\x1c", 1); (void)n; wait_hits(&hits_quit, 1);
  P("sigquit hits=%d\n", (int)hits_quit); rd("echo_quit", m, 300);
  /* ISIG off: ^C is data */
  struct termios t; tcgetattr(s, &t); struct termios keep = t; t.c_lflag &= ~(tcflag_t)(ISIG | ICANON | ECHO); t.c_cc[VMIN] = 1; tcsetattr(s, TCSANOW, &t);
  n = write(m, "\x03", 1); (void)n; usleep(50000); P("isig_off hits=%d\n", (int)hits_int); rd("intr_as_data", s, 300);
  /* NOFLSH / custom VINTR */
  t = keep; t.c_cc[VINTR] = 0x1f; tcsetattr(s, TCSANOW, &t); n = write(m, "\x1f", 1); (void)n; wait_hits(&hits_int, 2);
  P("custom_vintr hits=%d\n", (int)hits_int);
  tcsetattr(s, TCSANOW, &keep);
  /* SIGWINCH on size change */
  struct winsize ws = {30, 100, 0, 0}; ioctl(m, TIOCSWINSZ, &ws); wait_hits(&hits_winch, 1); P("winch hits=%d\n", (int)hits_winch);
  ioctl(m, TIOCSWINSZ, &ws); usleep(50000); P("winch_same_size hits=%d\n", (int)hits_winch);
  /* background group reading: a child in a new group */
  pid_t c = fork();
  if (c == 0) {
    setpgid(0, 0); char bb[8]; signal(SIGTTIN, SIG_IGN);
    errno = 0; ssize_t r = read(s, bb, sizeof bb); _exit(r < 0 ? errno : 100);
  }
  setpgid(c, c); int st; waitpid(c, &st, 0);
  P("bg_read exited=%d errno=%d\n", WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  /* hand foreground to the child group and back */
  pid_t g = fork();
  if (g == 0) { setpgid(0, 0); pause(); _exit(0); }
  setpgid(g, g); usleep(50000);
  signal(SIGTTOU, SIG_IGN);
  T("tcsetpgrp(child group)", tcsetpgrp(s, g)); P("fg_is_child=%d\n", tcgetpgrp(s) == g);
  T("tcsetpgrp(back)", tcsetpgrp(s, getpgrp())); P("fg_is_self=%d\n", tcgetpgrp(s) == getpgrp());
  kill(g, SIGKILL); waitpid(g, &st, 0);
  close(m); close(s);
}
static void s_job(void) { child_scenario("job", job_body); }

/* ---- poll and select ---- */
static void on_alrm(int sig) { (void)sig; }
static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6; }
static void s_poll(void) {
  begin();
  int p[2]; if (pipe(p)) return;
  struct pollfd f[2];
  f[0] = (struct pollfd){p[0], POLLIN, 0};
  T("poll(empty pipe)", poll(f, 1, 0)); P("revents=%x\n", f[0].revents);
  { ssize_t w_ = write(p[1], "x", 1); (void)w_; }
  f[0].revents = 0; T("poll(data)", poll(f, 1, 0)); P("revents=%x\n", f[0].revents);
  f[1] = (struct pollfd){p[1], POLLOUT, 0}; f[0].events = POLLIN | POLLOUT; f[0].revents = 0;
  T("poll(two)", poll(f, 2, 0)); P("revents=%x %x\n", f[0].revents, f[1].revents);
  { char b; ssize_t r_ = read(p[0], &b, 1); (void)r_; }
  close(p[1]);
  f[0] = (struct pollfd){p[0], POLLIN, 0}; T("poll(hup)", poll(f, 1, 0)); P("revents=%x\n", f[0].revents);
  struct pollfd bad[3] = {{999, POLLIN, 0}, {-1, POLLIN, 7}, {p[0], POLLIN, 0}};
  T("poll(nval)", poll(bad, 3, 0)); P("revents=%x %x %x\n", bad[0].revents, bad[1].revents, bad[2].revents);
  T("poll(NULL,0,0)", poll(NULL, 0, 0));
  double a = now_ms(); T("poll(NULL,0,60)", poll(NULL, 0, 60)); P("slept_ok=%d\n", now_ms() - a >= 50 && now_ms() - a < 1000);
  a = now_ms(); f[0] = (struct pollfd){p[0], 0, 0}; poll(f, 1, 40); P("no_events_wait ok=%d\n", now_ms() - a >= 30);
  char tmp[] = "/tmp/khpollXXXXXX"; int fd = mkstemp(tmp);
  f[0] = (struct pollfd){fd, POLLIN | POLLOUT, 0}; T("poll(file)", poll(f, 1, 0)); P("revents=%x\n", f[0].revents);
  close(fd); unlink(tmp);
  T("poll(nfds huge)", poll(f, 100000, 0));
  /* interrupted */
  struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_alrm; sigemptyset(&sa.sa_mask); sigaction(SIGALRM, &sa, NULL);
  struct itimerval it = {{0, 0}, {0, 60000}}; setitimer(ITIMER_REAL, &it, NULL);
  a = now_ms(); T("poll(EINTR)", poll(NULL, 0, 5000)); P("quick=%d\n", now_ms() - a < 2000);
  struct itimerval z; memset(&z, 0, sizeof z); setitimer(ITIMER_REAL, &z, NULL);
  /* pty master readiness */
  int m, s; if (openpty(&m, &s, NULL, NULL, NULL) == 0) {
    struct pollfd pm[2] = {{m, POLLIN, 0}, {s, POLLIN | POLLOUT, 0}};
    T("poll(pty idle)", poll(pm, 2, 0)); P("revents=%x %x\n", pm[0].revents, pm[1].revents);
    { ssize_t w_ = write(m, "ab\r", 3); (void)w_; }
    usleep(50000); pm[0].revents = pm[1].revents = 0;
    T("poll(pty data)", poll(pm, 2, 0)); P("revents=%x %x\n", pm[0].revents, pm[1].revents);
    close(s); pm[0].revents = 0; pm[0].events = POLLIN | POLLOUT;
    int r = poll(pm, 1, 200); P("master_slave_closed r=%d hup=%d\n", r, !!(pm[0].revents & POLLHUP));
    close(m);
  }
  end("poll");
}

static void s_select(void) {
  begin();
  int p[2]; if (pipe(p)) return;
  fd_set r, w, e; struct timeval tv;
  FD_ZERO(&r); FD_SET(p[0], &r); tv.tv_sec = 0; tv.tv_usec = 0;
  T("select(empty)", select(p[0] + 1, &r, NULL, NULL, &tv)); P("isset=%d\n", ISSET(p[0], &r));
  { ssize_t w_ = write(p[1], "x", 1); (void)w_; }
  FD_ZERO(&r); FD_SET(p[0], &r); FD_ZERO(&w); FD_SET(p[1], &w); FD_ZERO(&e); FD_SET(p[0], &e);
  tv.tv_sec = 0; tv.tv_usec = 0;
  int mx = p[1] > p[0] ? p[1] : p[0];
  T("select(r+w)", select(mx + 1, &r, &w, &e, &tv)); P("r=%d w=%d e=%d\n", ISSET(p[0], &r), ISSET(p[1], &w), ISSET(p[0], &e));
  FD_ZERO(&r); FD_SET(p[0], &r); tv.tv_sec = 0; tv.tv_usec = 70000;
  T("select(timeout kept)", select(p[0] + 1, &r, NULL, NULL, &tv)); P("tv_unchanged=%d\n", tv.tv_sec == 0 && tv.tv_usec == 70000);
  { char b; ssize_t r_ = read(p[0], &b, 1); (void)r_; }
  FD_ZERO(&r); FD_SET(p[0], &r); tv.tv_sec = 0; tv.tv_usec = 60000; double a = now_ms();
  T("select(timeout)", select(p[0] + 1, &r, NULL, NULL, &tv)); P("waited=%d isset=%d\n", now_ms() - a >= 50 && now_ms() - a < 1000, ISSET(p[0], &r));
  tv.tv_sec = 0; tv.tv_usec = 40000; a = now_ms(); T("select(nfds 0)", select(0, NULL, NULL, NULL, &tv)); P("waited=%d\n", now_ms() - a >= 30);
  FD_ZERO(&r); FD_SET(77, &r); tv.tv_sec = 0; tv.tv_usec = 0; T("select(bad fd)", select(78, &r, NULL, NULL, &tv));
  FD_ZERO(&r); tv.tv_sec = 0; tv.tv_usec = 0; T("select(nfds -1)", select(-1, &r, NULL, NULL, &tv));
  T("select(nfds 1025)", select(1025, &r, NULL, NULL, &tv));
  tv.tv_sec = 0; tv.tv_usec = -1; T("select(neg usec)", select(0, NULL, NULL, NULL, &tv));
  tv.tv_sec = -1; tv.tv_usec = 0; T("select(neg sec)", select(0, NULL, NULL, NULL, &tv));
  tv.tv_sec = 0; tv.tv_usec = 1000000; T("select(usec 1e6)", select(0, NULL, NULL, NULL, &tv));
  /* extended select */
  size_t nb = 2000 / 8; void *big = calloc(1, nb + 16);
  tv.tv_sec = 0; tv.tv_usec = 0; T("select_ext(2000)", select_ext(2000, big, NULL, NULL, &tv));
  free(big);
  int fd = open("/dev/null", O_RDWR); FD_ZERO(&r); FD_ZERO(&w); FD_SET(fd, &r); FD_SET(fd, &w); tv.tv_sec = 0; tv.tv_usec = 0;
  T("select(/dev/null)", select(fd + 1, &r, &w, NULL, &tv)); P("r=%d w=%d\n", ISSET(fd, &r), ISSET(fd, &w)); close(fd);
  close(p[1]); FD_ZERO(&r); FD_SET(p[0], &r); tv.tv_sec = 0; tv.tv_usec = 0;
  T("select(eof)", select(p[0] + 1, &r, NULL, NULL, &tv)); P("isset=%d\n", ISSET(p[0], &r));
  /* interrupted */
  struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_alrm; sigemptyset(&sa.sa_mask); sigaction(SIGALRM, &sa, NULL);
  int q[2]; if (pipe(q)) return;
  struct itimerval it = {{0, 0}, {0, 60000}}; setitimer(ITIMER_REAL, &it, NULL);
  FD_ZERO(&r); FD_SET(q[0], &r); a = now_ms(); T("select(EINTR)", select(q[0] + 1, &r, NULL, NULL, NULL)); P("quick=%d isset=%d\n", now_ms() - a < 2000, ISSET(q[0], &r));
  /* select on a pty */
  int m, s; if (openpty(&m, &s, NULL, NULL, NULL) == 0) {
    FD_ZERO(&r); FD_ZERO(&w); FD_SET(m, &r); FD_SET(s, &w); tv.tv_sec = 0; tv.tv_usec = 0;
    int mxx = m > s ? m : s; T("select(pty idle)", select(mxx + 1, &r, &w, NULL, &tv)); P("m_r=%d s_w=%d\n", ISSET(m, &r), ISSET(s, &w));
    { ssize_t w_ = write(s, "o", 1); (void)w_; } usleep(50000);
    FD_ZERO(&r); FD_SET(m, &r); tv.tv_sec = 0; tv.tv_usec = 0; T("select(pty out)", select(m + 1, &r, NULL, NULL, &tv)); P("m_r=%d\n", ISSET(m, &r));
    close(m); close(s);
  }
  end("select");
}

/* ---- wait family ---- */
static void s_wait(void) {
  begin();
  int st = 0; pid_t p;
  T("wait(nochild)", wait(&st)); T("waitpid(nochild,WNOHANG)", waitpid(-1, &st, WNOHANG)); T("wait3(nochild)", wait3(&st, WNOHANG, NULL));
  T("wait4(nochild)", wait4(-1, &st, 0, NULL)); T("waitpid(self)", waitpid(getpid(), &st, 0));
  p = fork(); if (p == 0) _exit(7);
  P("exit7 matched=%d ", waitpid(p, &st, 0) == p); P("exited=%d code=%d signaled=%d raw=%x\n", WIFEXITED(st), WEXITSTATUS(st), WIFSIGNALED(st), st);
  T("waitpid(again)", waitpid(p, &st, 0));
  p = fork(); if (p == 0) { signal(SIGTERM, SIG_DFL); kill(getpid(), SIGTERM); pause(); _exit(0); }
  waitpid(p, &st, 0); P("sigterm signaled=%d sig_ok=%d raw=%x\n", WIFSIGNALED(st), WTERMSIG(st) == SIGTERM, st);
  p = fork(); if (p == 0) { kill(getpid(), SIGKILL); pause(); _exit(0); }
  waitpid(p, &st, 0); P("sigkill signaled=%d sig=%d raw=%x\n", WIFSIGNALED(st), WTERMSIG(st), st);
  p = fork(); if (p == 0) { kill(getpid(), SIGUSR1); pause(); _exit(0); }
  waitpid(p, &st, 0); P("sigusr1 signaled=%d sig_ok=%d raw_lowbyte=%x\n", WIFSIGNALED(st), WTERMSIG(st) == SIGUSR1, st & 0x7f);
  p = fork(); if (p == 0) { kill(getpid(), SIGINT); pause(); _exit(0); }
  waitpid(p, &st, 0); P("sigint signaled=%d sig_ok=%d\n", WIFSIGNALED(st), WTERMSIG(st) == SIGINT);
  p = fork(); if (p == 0) { kill(getpid(), SIGSEGV); pause(); _exit(0); }
  waitpid(p, &st, 0); P("sigsegv signaled=%d sig_ok=%d\n", WIFSIGNALED(st), WTERMSIG(st) == SIGSEGV);
  p = fork(); if (p == 0) { pause(); _exit(0); }
  T("waitpid(running,WNOHANG)", waitpid(p, &st, WNOHANG)); kill(p, SIGTERM); waitpid(p, &st, 0);
  /* job control statuses */
  p = fork(); if (p == 0) { kill(getpid(), SIGSTOP); _exit(5); }
  P("stop reported=%d ", waitpid(p, &st, WUNTRACED) == p);
  P("stopped=%d sig_ok=%d exited=%d signaled=%d continued=%d raw=%x\n", WIFSTOPPED(st), WSTOPSIG(st) == SIGSTOP, WIFEXITED(st), WIFSIGNALED(st), WIFCONTINUED(st), st);
  T("waitpid(stopped,WNOHANG)", waitpid(p, &st, WNOHANG));
  P("tstp_check "); P("\n");
  kill(p, SIGCONT);
  P("cont reported=%d ", waitpid(p, &st, WCONTINUED) == p);
  P("continued=%d stopped=%d exited=%d raw=%x\n", WIFCONTINUED(st), WIFSTOPPED(st), WIFEXITED(st), st);
  P("final reaped=%d ", waitpid(p, &st, 0) == p); P("exited=%d code=%d\n", WIFEXITED(st), WEXITSTATUS(st));
  /* wait4 / wait3 resource usage */
  p = fork(); if (p == 0) { volatile long x = 0; for (long i = 0; i < 2000000; i++) x += i; _exit(1); }
  struct rusage ru; memset(&ru, 0xff, sizeof ru);
  T("wait4(rusage)", wait4(p, &st, 0, &ru) == p ? 0 : -1);
  P("rusage filled=%d utime_ok=%d maxrss_pos=%d\n", ru.ru_utime.tv_sec != -1, ru.ru_utime.tv_sec >= 0 && ru.ru_utime.tv_usec >= 0 && ru.ru_utime.tv_usec < 1000000, ru.ru_maxrss > 0);
  p = fork(); if (p == 0) _exit(2);
  memset(&ru, 0xff, sizeof ru); T("wait3(rusage)", wait3(&st, 0, &ru) == p ? 0 : -1); P("code=%d\n", WEXITSTATUS(st));
  p = fork(); if (p == 0) _exit(0);
  T("waitpid(NULL status)", waitpid(p, NULL, 0) == p ? 0 : -1);
  p = fork(); if (p == 0) _exit(0);
  T("wait(NULL)", wait(NULL) == p ? 0 : -1);
  /* invalid options and groups */
  T("waitpid(bad options)", waitpid(-1, &st, 0x4000000));
  p = fork(); if (p == 0) { setpgid(0, 0); _exit(4); }
  setpgid(p, p); usleep(20000);
  T("waitpid(other group)", waitpid(0, &st, WNOHANG)); T("waitpid(-pgid)", waitpid(-p, &st, 0) == p ? 0 : -1); P("code=%d\n", WEXITSTATUS(st));
  T("waitpid(99999999)", waitpid(99999999, &st, WNOHANG));
  /* any child, several */
  int cnt = 0; for (int i = 0; i < 4; i++) { p = fork(); if (p == 0) _exit(i); }
  int sum = 0; while ((p = wait(&st)) > 0) { cnt++; sum += WEXITSTATUS(st); } P("any_child count=%d sum=%d final_errno=%d\n", cnt, sum, errno);
  /* interrupted wait */
  struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_alrm; sigemptyset(&sa.sa_mask); sigaction(SIGALRM, &sa, NULL);
  p = fork(); if (p == 0) { pause(); _exit(0); }
  struct itimerval it = {{0, 0}, {0, 60000}}; setitimer(ITIMER_REAL, &it, NULL);
  T("waitpid(EINTR)", waitpid(p, &st, 0)); kill(p, SIGKILL); waitpid(p, &st, 0);
  end("wait");
}

/* ---- fork ---- */
static int order_n; static char order[64];
static void at_prepare(void) { order[order_n++] = 'p'; }
static void at_parent(void) { order[order_n++] = 'P'; }
static void at_child(void) { order[order_n++] = 'C'; }
static int mutated = 1;
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static pid_t vfork_(void) { return vfork(); }
static void fork_body(void) {
  begin();
  pthread_atfork(at_prepare, at_parent, at_child);
  int pp[2]; if (pipe(pp)) return;
  sigset_t bl, cur; sigemptyset(&bl); sigaddset(&bl, SIGUSR1); sigprocmask(SIG_BLOCK, &bl, NULL); kill(getpid(), SIGUSR1);
  pid_t pid = fork();
  if (pid == 0) {
    mutated = 2; order[order_n] = 0;
    sigprocmask(SIG_BLOCK, NULL, &cur); sigset_t pend; sigpending(&pend);
    char m[256]; int n = snprintf(m, sizeof m, "child ppid_ok=%d order=%s mutated=%d blocked=%d pending=%d fd_ok=%d\n", getppid() > 1, order, mutated,
                                   sigismember(&cur, SIGUSR1), sigismember(&pend, SIGUSR1), write(pp[1], "", 0) == 0);
    ssize_t w_ = write(pp[1], m, (size_t)n); (void)w_; _exit(9);
  }
  order[order_n] = 0;
  char b[256] = {0}; close(pp[1]); ssize_t r = read(pp[0], b, sizeof b - 1); (void)r;
  int st; waitpid(pid, &st, 0);
  P("%s", b); P("parent pid_pos=%d order=%s mutated=%d exited=%d code=%d\n", pid > 0, order, mutated, WIFEXITED(st), WEXITSTATUS(st));
  sigset_t pend; sigpending(&pend); P("parent_pending=%d\n", sigismember(&pend, SIGUSR1));
  pid = vfork_(); if (pid == 0) _exit(11);
  waitpid(pid, &st, 0); P("vfork exited=%d code=%d\n", WIFEXITED(st), WEXITSTATUS(st));
  pid = fork(); if (pid == 0) { pid_t g = fork(); if (g == 0) _exit(13); int s2; waitpid(g, &s2, 0); _exit(WEXITSTATUS(s2) + 1); }
  waitpid(pid, &st, 0); P("nested code=%d\n", WEXITSTATUS(st));
  /* exit status truncation */
  pid = fork(); if (pid == 0) _exit(300); waitpid(pid, &st, 0); P("exit300 code=%d\n", WEXITSTATUS(st));
  pid = fork(); if (pid == 0) exit(-1); waitpid(pid, &st, 0); P("exit-1 code=%d\n", WEXITSTATUS(st));
  /* pids and groups after fork */
  int q[2]; if (pipe(q)) return;
  pid = fork();
  if (pid == 0) { char m[128]; int n = snprintf(m, sizeof m, "pid_differs=%d same_pgrp=%d same_sid=%d\n", getpid() != getppid(), getpgrp() == getpgid(getppid()), getsid(0) == getsid(getppid())); ssize_t w_ = write(q[1], m, (size_t)n); (void)w_; _exit(0); }
  close(q[1]); { char mb[128] = {0}; ssize_t r2 = read(q[0], mb, sizeof mb - 1); (void)r2; P("%s", mb); }
  waitpid(pid, &st, 0);
  end("fork");
}
static void s_fork(void) { child_scenario("fork", fork_body); }

/* ---- setjmp / longjmp ---- */
static jmp_buf jb;
static void deep(int n, int val) { if (n == 0) longjmp(jb, val); deep(n - 1, val); }
static void s_setjmp(void) {
  begin();
  P("sizeof jmp_buf=%zu sigjmp_buf=%zu\n", sizeof(jmp_buf), sizeof(sigjmp_buf));
  volatile int local = 10; int r = setjmp(jb);
  if (r == 0) { local = 20; P("first r=%d\n", r); longjmp(jb, 0); }
  else if (r == 1) { P("after longjmp(0) r=%d local=%d\n", r, local); }
  r = setjmp(jb); if (r == 0) deep(5, 42); P("deep r=%d\n", r);
  r = setjmp(jb); if (r == 0) deep(0, -3); P("negative r=%d\n", r);
  /* setjmp saves the mask, _setjmp does not */
  sigset_t usr1, cur; sigemptyset(&usr1); sigaddset(&usr1, SIGUSR1);
  sigprocmask(SIG_BLOCK, &usr1, NULL);
  if (setjmp(jb) == 0) { sigprocmask(SIG_UNBLOCK, &usr1, NULL); longjmp(jb, 1); }
  sigprocmask(SIG_BLOCK, NULL, &cur); P("setjmp restores mask: usr1_blocked=%d\n", sigismember(&cur, SIGUSR1));
  sigprocmask(SIG_UNBLOCK, &usr1, NULL);
  if (_setjmp(jb) == 0) { sigprocmask(SIG_BLOCK, &usr1, NULL); _longjmp(jb, 1); }
  sigprocmask(SIG_BLOCK, NULL, &cur); P("_setjmp keeps mask: usr1_blocked=%d\n", sigismember(&cur, SIGUSR1));
  sigprocmask(SIG_UNBLOCK, &usr1, NULL);
  r = _setjmp(jb); if (r == 0) _longjmp(jb, 9); P("_longjmp r=%d\n", r);
  sigjmp_buf sj; r = sigsetjmp(sj, 1); if (r == 0) siglongjmp(sj, 4); P("siglongjmp r=%d\n", r);
  end("setjmp");
}

int main(void) {
  printf("{\n  \"scenarios\": [");
  s_open(); child_scenario("forkpty", forkpty_body); s_termios(); s_winsize(); s_ldisc(); s_ioctl(); s_job(); s_poll(); s_select(); s_wait(); s_fork(); s_setjmp();
  printf("\n  ]\n}\n");
  return 0;
}
