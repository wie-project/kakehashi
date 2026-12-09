/* Oracle scenario (sockets): loopback sockets, errors, options, message passing,
 * address text conversion and name resolution. */
#define _DARWIN_C_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/uio.h>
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


static const char *en(int e) {
  switch (e) {
    case 0: return "ok";
    case EAGAIN: return "EAGAIN";
    case EBADF: return "EBADF";
    case ECONNREFUSED: return "ECONNREFUSED";
    case EADDRINUSE: return "EADDRINUSE";
    case EAFNOSUPPORT: return "EAFNOSUPPORT";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    case ENOTSOCK: return "ENOTSOCK";
    case ENOTCONN: return "ENOTCONN";
    case EDESTADDRREQ: return "EDESTADDRREQ";
    case EISCONN: return "EISCONN";
    case EINPROGRESS: return "EINPROGRESS";
    case EPIPE: return "EPIPE";
    case EINVAL: return "EINVAL";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case EPROTONOSUPPORT: return "EPROTONOSUPPORT";
    case EPROTOTYPE: return "EPROTOTYPE";
    case EFAULT: return "EFAULT";
    case EMSGSIZE: return "EMSGSIZE";
    case ENOENT: return "ENOENT";
    case ECONNRESET: return "ECONNRESET";
    case EACCES: return "EACCES";
    case EADDRNOTAVAIL: return "EADDRNOTAVAIL";
    case ESOCKTNOSUPPORT: return "ESOCKTNOSUPPORT";
    case ENOBUFS: return "ENOBUFS";
    case EALREADY: return "EALREADY";
    case ENOSPC: return "ENOSPC";
    case ENXIO: return "ENXIO";
    default: return "other";
  }
}
#define R(call) do { errno = 0; long r_ = (long)(call); P("%s -> %ld %s\n", #call, r_, r_ < 0 ? en(errno) : "ok"); } while (0)

static void addr4(struct sockaddr_in *a, const char *ip, int port) {
  memset(a, 0, sizeof *a);
  a->sin_len = sizeof *a;
  a->sin_family = AF_INET;
  a->sin_port = htons((unsigned short)port);
  inet_pton(AF_INET, ip, &a->sin_addr);
}
static void show_sa(const char *tag, struct sockaddr_storage *s, socklen_t len) {
  char buf[64] = "";
  if (s->ss_family == AF_INET) {
    struct sockaddr_in *a = (struct sockaddr_in *)s;
    inet_ntop(AF_INET, &a->sin_addr, buf, sizeof buf);
    P("%s: len %d fam %d sa_len %d addr %s port %s\n", tag, (int)len, s->ss_family, s->ss_len, buf, a->sin_port ? "set" : "0");
  } else if (s->ss_family == AF_INET6) {
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)s;
    inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf);
    P("%s: len %d fam %d sa_len %d addr %s port %s\n", tag, (int)len, s->ss_family, s->ss_len, buf, a->sin6_port ? "set" : "0");
  } else if (s->ss_family == AF_UNIX) {
    struct sockaddr_un *a = (struct sockaddr_un *)s;
    P("%s: len %d fam %d sa_len %d path '%s'\n", tag, (int)len, s->ss_family, s->ss_len, a->sun_path);
  } else {
    P("%s: len %d fam %d sa_len %d\n", tag, (int)len, s->ss_family, s->ss_len);
  }
}
static void sockinfo(const char *tag, int fd, int peer) {
  struct sockaddr_storage s;
  memset(&s, 0xaa, sizeof s);
  socklen_t l = sizeof s;
  errno = 0;
  int r = peer ? getpeername(fd, (struct sockaddr *)&s, &l) : getsockname(fd, (struct sockaddr *)&s, &l);
  if (r < 0) P("%s: fail %s\n", tag, en(errno));
  else show_sa(tag, &s, l);
}
static int listener(struct sockaddr_in *bound) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in a;
  addr4(&a, "127.0.0.1", 0);
  bind(s, (struct sockaddr *)&a, sizeof a);
  listen(s, 8);
  socklen_t l = sizeof *bound;
  getsockname(s, (struct sockaddr *)bound, &l);
  return s;
}
static int geti(int fd, int lvl, int opt) {
  int v = -12345;
  socklen_t l = sizeof v;
  if (getsockopt(fd, lvl, opt, &v, &l) < 0) return -(int)errno - 100000;
  return v;
}

static void s_unix_pair(void) {
  int sv[2];
  R(socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
  sockinfo("name", sv[0], 0);
  sockinfo("peer", sv[0], 1);
  P("type %d domain-less accept %d error %d\n", geti(sv[0], SOL_SOCKET, SO_TYPE), geti(sv[0], SOL_SOCKET, SO_ACCEPTCONN), geti(sv[0], SOL_SOCKET, SO_ERROR));
  char b[16];
  R(send(sv[0], "hello", 5, 0));
  R(recv(sv[1], b, sizeof b, 0));
  P("got '%.5s'\n", b);
  R(recv(sv[1], b, sizeof b, MSG_DONTWAIT));
  R(shutdown(sv[0], SHUT_WR));
  R(recv(sv[1], b, sizeof b, 0));
  signal(SIGPIPE, SIG_IGN);
  R(send(sv[0], "x", 1, 0));
  R(shutdown(sv[0], 99));
  close(sv[1]);
  R(send(sv[0], "x", 1, 0));
  R(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv));
  R(send(sv[0], "dgram", 5, 0));
  R(recv(sv[1], b, 3, 0));
  P("dgram '%.3s'\n", b);
  R(socketpair(AF_INET, SOCK_STREAM, 0, sv));
  R(socketpair(AF_UNIX, 77, 0, sv));
}

static void s_tcp(void) {
  struct sockaddr_in la;
  int ls = listener(&la);
  sockinfo("listener", ls, 0);
  P("acceptconn %d type %d\n", geti(ls, SOL_SOCKET, SO_ACCEPTCONN), geti(ls, SOL_SOCKET, SO_TYPE));
  int c = socket(AF_INET, SOCK_STREAM, 0);
  R(connect(c, (struct sockaddr *)&la, sizeof la));
  struct sockaddr_storage s; socklen_t l = sizeof s;
  int a = accept(ls, (struct sockaddr *)&s, &l);
  show_sa("accepted peer", &s, l);
  sockinfo("client name", c, 0);
  sockinfo("client peer", c, 1);
  sockinfo("server name", a, 0);
  char b[64];
  R(send(c, "0123456789", 10, 0));
  R(recv(a, b, 4, MSG_PEEK));
  P("peek '%.4s'\n", b);
  R(recv(a, b, 4, 0));
  R(recv(a, b, 6, MSG_WAITALL));
  P("waitall '%.6s'\n", b);
  R(recv(a, b, 4, MSG_DONTWAIT));
  R(connect(c, (struct sockaddr *)&la, sizeof la));
  R(listen(c, 1));
  R(send(a, "bye", 3, 0));
  close(a);
  R(recv(c, b, sizeof b, 0));
  R(recv(c, b, sizeof b, 0));
  close(c);
  struct sockaddr_in cl;
  addr4(&cl, "127.0.0.1", 1);
  int c2 = socket(AF_INET, SOCK_STREAM, 0);
  R(connect(c2, (struct sockaddr *)&cl, sizeof cl));
  int b2 = socket(AF_INET, SOCK_STREAM, 0);
  R(bind(b2, (struct sockaddr *)&la, sizeof la));
  struct sockaddr_in wrong = la;
  wrong.sin_len = 3;
  R(connect(c2, (struct sockaddr *)&wrong, sizeof wrong));
  wrong = la; wrong.sin_family = AF_UNIX;
  R(bind(b2, (struct sockaddr *)&wrong, sizeof wrong));
}

static void s_errors(void) {
  char b[8];
  R(socket(999, SOCK_STREAM, 0));
  R(socket(AF_INET, 999, 0));
  R(socket(AF_INET, SOCK_STREAM, 99));
  R(socket(AF_INET, SOCK_DGRAM, IPPROTO_TCP));
  int fd = open("/dev/null", O_RDONLY);
  R(getsockopt(fd, SOL_SOCKET, SO_TYPE, b, &(socklen_t){4}));
  R(send(fd, "x", 1, 0));
  R(recv(-1, b, 1, 0));
  R(bind(-1, NULL, 0));
  int s = socket(AF_INET, SOCK_STREAM, 0);
  R(send(s, "x", 1, 0));
  R(recv(s, b, 1, 0));
  R(getpeername(s, (struct sockaddr *)b, &(socklen_t){8}));
  R(shutdown(s, SHUT_RD));
  R(accept(s, NULL, NULL));
  R(listen(s, 1));
  fcntl(s, F_SETFL, O_NONBLOCK);
  R(accept(s, NULL, NULL));
  R(setsockopt(s, 12345, SO_REUSEADDR, &(int){1}, 4));
  R(setsockopt(s, SOL_SOCKET, 12345, &(int){1}, 4));
  R(getsockopt(s, SOL_SOCKET, 12345, b, &(socklen_t){4}));
  R(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &(int){1}, 1));
  R(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, NULL, 4));
  R(bind(s, NULL, 16));
  R(connect(s, NULL, 16));
  int d = socket(AF_INET, SOCK_DGRAM, 0);
  R(send(d, "x", 1, 0));
  R(recv(d, b, 1, MSG_DONTWAIT));
  struct sockaddr_in a;
  addr4(&a, "127.0.0.1", 0);
  R(sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof a));
  R(listen(d, 1));
  R(accept(d, NULL, NULL));
  R(recv(s, b, 1, 0x7fff0000));
  struct sockaddr_in far; addr4(&far, "203.0.113.1", 9);
  int u = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in me; addr4(&me, "8.8.8.8", 0);
  R(bind(u, (struct sockaddr *)&me, sizeof me));
}

static void s_nonblocking(void) {
  struct sockaddr_in la;
  int ls = listener(&la);
  int c = socket(AF_INET, SOCK_STREAM, 0);
  fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK);
  R(connect(c, (struct sockaddr *)&la, sizeof la));
  struct pollfd p = {c, POLLOUT, 0};
  R(poll(&p, 1, 2000));
  P("revents out %d err %d\n", !!(p.revents & POLLOUT), geti(c, SOL_SOCKET, SO_ERROR));
  R(connect(c, (struct sockaddr *)&la, sizeof la));
  int a = accept(ls, NULL, NULL);
  char b[8];
  R(recv(c, b, 8, 0));
  p.events = POLLIN; p.revents = 0;
  R(poll(&p, 1, 0));
  close(a);
  p.events = POLLIN; p.revents = 0;
  R(poll(&p, 1, 1000));
  P("after close in %d hup %d\n", !!(p.revents & POLLIN), !!(p.revents & POLLHUP));
  R(recv(c, b, 8, 0));
  struct sockaddr_in dead; addr4(&dead, "127.0.0.1", 1);
  int d = socket(AF_INET, SOCK_STREAM, 0);
  fcntl(d, F_SETFL, O_NONBLOCK);
  int r = connect(d, (struct sockaddr *)&dead, sizeof dead);
  P("dead connect %s\n", r < 0 ? en(errno) : "ok");
  struct pollfd q = {d, POLLOUT, 0};
  poll(&q, 1, 2000);
  P("dead error %s\n", en(geti(d, SOL_SOCKET, SO_ERROR)));
  P("dead error again %s\n", en(geti(d, SOL_SOCKET, SO_ERROR)));
}

static void s_udp(void) {
  int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in x; addr4(&x, "127.0.0.1", 0);
  R(bind(a, (struct sockaddr *)&x, sizeof x));
  struct sockaddr_in ax; socklen_t l = sizeof ax;
  getsockname(a, (struct sockaddr *)&ax, &l);
  sockinfo("a", a, 0);
  R(sendto(b, "datagram", 8, 0, (struct sockaddr *)&ax, sizeof ax));
  char buf[32];
  struct sockaddr_storage from; socklen_t fl = sizeof from;
  R(recvfrom(a, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl));
  show_sa("from", &from, fl);
  sockinfo("b autobound", b, 0);
  R(sendto(b, "0123456789", 10, 0, (struct sockaddr *)&ax, sizeof ax));
  struct iovec iv = {buf, 4};
  struct msghdr m; memset(&m, 0, sizeof m);
  m.msg_iov = &iv; m.msg_iovlen = 1;
  R(recvmsg(a, &m, 0));
  P("flags trunc %d len %d\n", !!(m.msg_flags & MSG_TRUNC), (int)m.msg_namelen);
  R(sendto(b, "peek", 4, 0, (struct sockaddr *)&ax, sizeof ax));
  fl = sizeof from;
  R(recvfrom(a, buf, 2, MSG_PEEK, (struct sockaddr *)&from, &fl));
  R(recvfrom(a, buf, 32, 0, NULL, NULL));
  R(connect(b, (struct sockaddr *)&ax, sizeof ax));
  R(send(b, "conn", 4, 0));
  R(recv(a, buf, 32, 0));
  sockinfo("b peer", b, 1);
  P("bcast %d\n", geti(a, SOL_SOCKET, SO_BROADCAST));
  R(setsockopt(a, SOL_SOCKET, SO_BROADCAST, &(int){1}, 4));
  P("bcast %d\n", geti(a, SOL_SOCKET, SO_BROADCAST));
  struct sockaddr_in none; addr4(&none, "127.0.0.1", 0);
  R(sendto(b, "x", 1, 0, (struct sockaddr *)&none, sizeof none));
  char huge[70000];
  R(sendto(b, huge, sizeof huge, 0, (struct sockaddr *)&ax, sizeof ax));
}

static void s_options(void) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  P("defaults: reuseaddr %d keepalive %d nodelay %d linger-on %d error %d type %d\n", geti(s, SOL_SOCKET, SO_REUSEADDR), geti(s, SOL_SOCKET, SO_KEEPALIVE), geti(s, IPPROTO_TCP, TCP_NODELAY), 0, geti(s, SOL_SOCKET, SO_ERROR), geti(s, SOL_SOCKET, SO_TYPE));
  P("bufs positive: snd %d rcv %d\n", geti(s, SOL_SOCKET, SO_SNDBUF) > 0, geti(s, SOL_SOCKET, SO_RCVBUF) > 0);
  int one = 1;
  R(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, 4));
  R(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, 4));
  R(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, 4));
  R(setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, 4));
  R(setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, 4));
  P("after: reuseaddr %d keepalive %d nodelay %d reuseport %d nosigpipe %d\n", geti(s, SOL_SOCKET, SO_REUSEADDR), geti(s, SOL_SOCKET, SO_KEEPALIVE), geti(s, IPPROTO_TCP, TCP_NODELAY), geti(s, SOL_SOCKET, SO_REUSEPORT), geti(s, SOL_SOCKET, SO_NOSIGPIPE));
  R(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &(int){0}, 4));
  R(setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &(int){5}, 4));
  P("zero/five: reuseaddr %d keepalive %d\n", geti(s, SOL_SOCKET, SO_REUSEADDR), geti(s, SOL_SOCKET, SO_KEEPALIVE));
  R(setsockopt(s, SOL_SOCKET, SO_DONTROUTE, &one, 4));
  R(setsockopt(s, SOL_SOCKET, SO_OOBINLINE, &one, 4));
  R(setsockopt(s, SOL_SOCKET, SO_TIMESTAMP, &one, 4));
  P("dontroute %d oobinline %d timestamp %d\n", geti(s, SOL_SOCKET, SO_DONTROUTE), geti(s, SOL_SOCKET, SO_OOBINLINE), geti(s, SOL_SOCKET, SO_TIMESTAMP));
  P("lowat snd %d rcv %d\n", geti(s, SOL_SOCKET, SO_SNDLOWAT), geti(s, SOL_SOCKET, SO_RCVLOWAT));
  R(setsockopt(s, SOL_SOCKET, SO_RCVLOWAT, &(int){4}, 4));
  P("rcvlowat %d\n", geti(s, SOL_SOCKET, SO_RCVLOWAT));
  int sz = 65536;
  R(setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sz, 4));
  P("sndbuf >= 65536: %d\n", geti(s, SOL_SOCKET, SO_SNDBUF) >= 65536);
  struct linger lg = {1, 5};
  R(setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof lg));
  struct linger g2 = {0, 0}; socklen_t gl = sizeof g2;
  R(getsockopt(s, SOL_SOCKET, SO_LINGER, &g2, &gl));
  P("linger %d %d len %d\n", g2.l_onoff != 0, g2.l_linger, (int)gl);
  struct timeval tv = {2, 500000};
  R(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv));
  struct timeval t2 = {9, 9}; socklen_t tl = sizeof t2;
  R(getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &t2, &tl));
  P("rcvtimeo %ld.%06d len %d\n", (long)t2.tv_sec, (int)t2.tv_usec, (int)tl);
  socklen_t small = 2; char two[4] = {0};
  R(getsockopt(s, SOL_SOCKET, SO_TYPE, two, &small));
  P("short buffer len %d\n", (int)small);
  socklen_t big = 64; char bb[64];
  R(getsockopt(s, SOL_SOCKET, SO_TYPE, bb, &big));
  P("big buffer len %d\n", (int)big);
  P("tcp maxseg positive %d\n", geti(s, IPPROTO_TCP, TCP_MAXSEG) > 0);
  R(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &one, 4));
  R(setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &one, 4));
  R(setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &one, 4));
  int un = socket(AF_UNIX, SOCK_STREAM, 0);
  int ip = socket(AF_INET, SOCK_DGRAM, 0);
  R(setsockopt(ip, IPPROTO_IP, IP_TTL, &(int){33}, 4));
  P("ttl %d\n", geti(ip, IPPROTO_IP, IP_TTL));
  R(setsockopt(ip, IPPROTO_IP, IP_TOS, &(int){0x10}, 4));
  P("tos %d\n", geti(ip, IPPROTO_IP, IP_TOS));
  R(setsockopt(ip, IPPROTO_IP, IP_MULTICAST_TTL, &(unsigned char){3}, 1));
  P("mcast ttl %d loop %d\n", geti(ip, IPPROTO_IP, IP_MULTICAST_TTL), geti(ip, IPPROTO_IP, IP_MULTICAST_LOOP));
  R(setsockopt(ip, IPPROTO_IP, IP_RECVDSTADDR, &one, 4));
  R(setsockopt(ip, IPPROTO_IP, IP_RECVTTL, &one, 4));
  R(setsockopt(ip, IPPROTO_IP, IP_PKTINFO, &one, 4));
  P("hdrincl-on-dgram %d\n", geti(ip, IPPROTO_IP, IP_HDRINCL));
  int s6 = socket(AF_INET6, SOCK_STREAM, 0);
  P("inet6 socket %d v6only %d\n", s6 >= 0, s6 >= 0 ? geti(s6, IPPROTO_IPV6, IPV6_V6ONLY) : -1);
  R(setsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4));
  R(setsockopt(s6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &(int){12}, 4));
  P("v6 hops %d\n", geti(s6, IPPROTO_IPV6, IPV6_UNICAST_HOPS));
  R(setsockopt(s6, IPPROTO_IPV6, IPV6_TCLASS, &(int){0x20}, 4));
  P("tclass %d\n", geti(s6, IPPROTO_IPV6, IPV6_TCLASS));
  P("tcp keepalive %d intvl %d cnt %d\n", geti(s, IPPROTO_TCP, TCP_KEEPALIVE), geti(s, IPPROTO_TCP, TCP_KEEPINTVL), geti(s, IPPROTO_TCP, TCP_KEEPCNT));
  R(setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &(int){77}, 4));
  R(setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &(int){11}, 4));
  R(setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &(int){3}, 4));
  P("tcp keepalive %d intvl %d cnt %d\n", geti(s, IPPROTO_TCP, TCP_KEEPALIVE), geti(s, IPPROTO_TCP, TCP_KEEPINTVL), geti(s, IPPROTO_TCP, TCP_KEEPCNT));
  R(setsockopt(s, IPPROTO_TCP, TCP_NOPUSH, &one, 4));
  P("nopush %d\n", geti(s, IPPROTO_TCP, TCP_NOPUSH));
  R(setsockopt(s, IPPROTO_TCP, 9999, &one, 4));
  R(setsockopt(s, IPPROTO_IP, 9999, &one, 4));
  R(setsockopt(s, IPPROTO_IPV6, 9999, &one, 4));
  R(setsockopt(un, SOL_SOCKET, SO_NOSIGPIPE, &one, 4));
  P("unix nosigpipe %d\n", geti(un, SOL_SOCKET, SO_NOSIGPIPE));
  R(setsockopt(un, IPPROTO_TCP, TCP_NODELAY, &one, 4));
  P("v6only %d\n", geti(s6, IPPROTO_IPV6, IPV6_V6ONLY));
  int nr = geti(s, SOL_SOCKET, SO_NREAD);
  P("nread %d\n", nr);
}

static void s_unix_path(void) {
  char path[64];
  snprintf(path, sizeof path, "/tmp/khsock-oracle");
  unlink(path);
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a; memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strcpy(a.sun_path, path);
  a.sun_len = sizeof a;
  R(bind(s, (struct sockaddr *)&a, sizeof a));
  struct sockaddr_storage n; socklen_t l = sizeof n;
  getsockname(s, (struct sockaddr *)&n, &l);
  struct sockaddr_un *un = (struct sockaddr_un *)&n;
  P("bound: len %d fam %d sa_len %d path-matches %d\n", (int)l, n.ss_family, n.ss_len, strcmp(un->sun_path, path) == 0);
  R(listen(s, 4));
  int c = socket(AF_UNIX, SOCK_STREAM, 0);
  R(connect(c, (struct sockaddr *)&a, sizeof a));
  l = sizeof n;
  accept(s, (struct sockaddr *)&n, &l);
  show_sa("accepted", &n, l);
  sockinfo("client name", c, 0);
  sockinfo("client peer", c, 1);
  sockinfo("server side name", s, 0);
  int s2 = socket(AF_UNIX, SOCK_STREAM, 0);
  R(bind(s2, (struct sockaddr *)&a, sizeof a));
  int c2 = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un none; memset(&none, 0, sizeof none);
  none.sun_family = AF_UNIX; none.sun_len = sizeof none;
  strcpy(none.sun_path, "/tmp/khsock-missing-xyz");
  R(connect(c2, (struct sockaddr *)&none, sizeof none));
  unlink(path);
  int c3 = socket(AF_UNIX, SOCK_STREAM, 0);
  R(connect(c3, (struct sockaddr *)&a, sizeof a));
  /* pass a descriptor */
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  int pp[2]; pipe(pp);
  char cbuf[CMSG_SPACE(sizeof(int))]; memset(cbuf, 0, sizeof cbuf);
  struct iovec iv = {"F", 1};
  struct msghdr m; memset(&m, 0, sizeof m);
  m.msg_iov = &iv; m.msg_iovlen = 1; m.msg_control = cbuf; m.msg_controllen = sizeof cbuf;
  struct cmsghdr *ch = CMSG_FIRSTHDR(&m);
  ch->cmsg_level = SOL_SOCKET; ch->cmsg_type = SCM_RIGHTS; ch->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(ch), &pp[1], sizeof(int));
  R(sendmsg(sv[0], &m, 0));
  char rb[4]; struct iovec riv = {rb, 4};
  char rc[CMSG_SPACE(sizeof(int))]; memset(rc, 0, sizeof rc);
  struct msghdr rm; memset(&rm, 0, sizeof rm);
  rm.msg_iov = &riv; rm.msg_iovlen = 1; rm.msg_control = rc; rm.msg_controllen = sizeof rc;
  R(recvmsg(sv[1], &rm, 0));
  struct cmsghdr *rh = CMSG_FIRSTHDR(&rm);
  P("cmsg %d level %d type %d len-ok %d ctrunc %d\n", rh != NULL, rh ? rh->cmsg_level == SOL_SOCKET : -1, rh ? rh->cmsg_type == SCM_RIGHTS : -1, rh ? rh->cmsg_len == CMSG_LEN(sizeof(int)) : -1, !!(rm.msg_flags & MSG_CTRUNC));
  if (rh) {
    int got; memcpy(&got, CMSG_DATA(rh), sizeof got);
    R(write(got, "via-passed-fd", 13));
    char r2[32] = {0};
    R(read(pp[0], r2, 31));
    P("read back '%s'\n", r2);
  }
  /* scatter/gather */
  struct iovec two[2] = {{"ab", 2}, {"cdef", 4}};
  struct msghdr gm; memset(&gm, 0, sizeof gm);
  gm.msg_iov = two; gm.msg_iovlen = 2;
  R(sendmsg(sv[0], &gm, 0));
  char g[8] = {0};
  R(recv(sv[1], g, 8, 0));
  P("gathered '%s'\n", g);
}

static void s_inet_text(void) {
  static const char *v4[] = {"1.2.3.4", "0.0.0.0", "255.255.255.255", "256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.04", " 1.2.3.4", "1.2.3.4 ", "1.2.3.4x", "", "a.b.c.d", "0x1.2.3.4", "1..2.3", "127.1"};
  for (unsigned i = 0; i < sizeof v4 / sizeof *v4; i++) {
    unsigned char b[4] = {9, 9, 9, 9};
    int r = inet_pton(AF_INET, v4[i], b);
    P("pton4 '%s' = %d %d.%d.%d.%d\n", v4[i], r, b[0], b[1], b[2], b[3]);
  }
  static const char *v6[] = {"::1", "::", "1::", "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "1:::2", "12345::", "g::", ":1", "1:", "::1.2.3", "[::1]", "1:2:3:4:5:6:1.2.3.4", "::0:1:2", ""};
  for (unsigned i = 0; i < sizeof v6 / sizeof *v6; i++) {
    unsigned char b[16]; memset(b, 7, 16);
    int r = inet_pton(AF_INET6, v6[i], b);
    char t[64] = "";
    if (r == 1) inet_ntop(AF_INET6, b, t, sizeof t);
    P("pton6 '%s' = %d '%s'\n", v6[i], r, t);
  }
  unsigned char raw[16] = {0};
  char t[64];
  R(inet_pton(99, "1.2.3.4", raw));
  R(inet_ntop(99, raw, t, sizeof t) != NULL ? 0 : -1);
  P("ntop af 99 err %s\n", en(errno));
  unsigned char a4[4] = {10, 0, 0, 1};
  char sm[8];
  P("ntop small '%s' err %s\n", inet_ntop(AF_INET, a4, sm, 7) ? "ok" : "null", en(errno));
  P("ntop exact '%s'\n", inet_ntop(AF_INET, a4, sm, 8) ? sm : "null");
  P("ntop 6 buf: %s\n", inet_ntop(AF_INET6, raw, sm, 3) ? "ok" : en(errno));
  unsigned char cases[][16] = {
    {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}, {0x20,1,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},
    {0,0,0,0,0,0,0,0,0,0,0xff,0xff,1,2,3,4}, {0,0,0,0,0,0,0,0,0,0,0,0,1,2,3,4},
    {1,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1}, {0x20,1,0,0,0,0,0,1,0,0,0,0,0,0,0,0},
    {0,1,0,0,0,2,0,0,0,3,0,0,0,4,0,0}, {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1},
    {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},
    {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2}, {0,0,0,0,0,0,0,0,0,0,0xff,0xff,0,0,0,1},
    {0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0}, {0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0},
  };
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
    inet_ntop(AF_INET6, cases[i], t, sizeof t);
    P("ntop6 %s\n", t);
  }
  P("sizes %d %d\n", INET_ADDRSTRLEN, INET6_ADDRSTRLEN);
  struct in_addr ia;
  static const char *an[] = {"1.2.3.4", "0x7f.1", "127.1", "junk", "1.2.3.4 ", "1.2.3.4 x", "1.2.3.4x", "0x", "0xg", "08", "010", "1.2.3.4.5", "256", "4294967295", "4294967296", "1.2.65536", "1.2.65535", "", ".1", "1.", "1..2", "0x7f000001", "017700000001", "1.2.3", "1.65536", "255.255.255.256", "-1", "+1", "1.2.3.-4", "\t1.2.3.4", "1.2.3.4\n"};
  for (unsigned i = 0; i < sizeof an / sizeof *an; i++) {
    ia.s_addr = 0xdeadbeef;
    int r = inet_aton(an[i], &ia);
    P("aton '%s' = %d %08x\n", an[i], r, r ? (unsigned)ntohl(ia.s_addr) : 0u);
  }
  P("addr '1.2.3.4' %u 'bad' %u '127.1' %u '' %u '255.255.255.255' %u\n", (unsigned)inet_addr("1.2.3.4"), (unsigned)inet_addr("bad"), (unsigned)inet_addr("127.1"), (unsigned)inet_addr(""), (unsigned)inet_addr("255.255.255.255"));
  P("ntoa %s\n", inet_ntoa((struct in_addr){htonl(0x01020304)}));
}

static const char *fam(int f) { return f == AF_INET ? "inet" : f == AF_INET6 ? "inet6" : f == AF_UNSPEC ? "unspec" : "other"; }
static void show_ai(const char *tag, const char *host, const char *serv, const struct addrinfo *h) {
  struct addrinfo *res = NULL;
  int r = getaddrinfo(host, serv, h, &res);
  if (r) { P("%s: rc %d '%s'\n", tag, r, gai_strerror(r)); return; }
  int n = 0;
  for (struct addrinfo *p = res; p; p = p->ai_next) {
    char hb[64] = "", sb[16] = "";
    getnameinfo(p->ai_addr, p->ai_addrlen, hb, sizeof hb, sb, sizeof sb, NI_NUMERICHOST | NI_NUMERICSERV);
    P("%s[%d]: fam %s type %d proto %d flags %d addrlen %d sa_len %d host %s serv %s canon %s\n", tag, n++, fam(p->ai_family), p->ai_socktype, p->ai_protocol, p->ai_flags, (int)p->ai_addrlen, p->ai_addr->sa_len, hb, sb, p->ai_canonname ? p->ai_canonname : "-");
  }
  freeaddrinfo(res);
}
static void s_resolve(void) {
  struct addrinfo h;
  memset(&h, 0, sizeof h);
  show_ai("numeric", "127.0.0.1", "80", NULL);
  h.ai_socktype = SOCK_STREAM;
  show_ai("stream", "127.0.0.1", "80", &h);
  h.ai_socktype = SOCK_DGRAM;
  show_ai("dgram", "127.0.0.1", "53", &h);
  memset(&h, 0, sizeof h); h.ai_family = AF_INET6; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_NUMERICHOST;
  show_ai("v6", "::1", "443", &h);
  show_ai("v6 for v4", "127.0.0.1", "80", &h);
  memset(&h, 0, sizeof h); h.ai_family = AF_INET; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_PASSIVE;
  show_ai("passive", NULL, "8080", &h);
  h.ai_flags = 0;
  show_ai("loopback", NULL, "8080", &h);
  h.ai_flags = AI_PASSIVE; h.ai_family = AF_UNSPEC;
  show_ai("passive any", NULL, "8080", &h);
  memset(&h, 0, sizeof h); h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_NUMERICHOST;
  show_ai("numerichost name", "localhost", "80", &h);
  show_ai("bad numeric", "999.1.1.1", "80", &h);
  memset(&h, 0, sizeof h); h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_NUMERICSERV;
  show_ai("numericserv name", "127.0.0.1", "http", &h);
  memset(&h, 0, sizeof h); h.ai_socktype = SOCK_STREAM; h.ai_family = AF_INET;
  show_ai("service name", "127.0.0.1", "http", &h);
  show_ai("service https", "127.0.0.1", "https", &h);
  show_ai("service unknown", "127.0.0.1", "nosuchservice", &h);
  show_ai("service number", "127.0.0.1", "65535", &h);
  show_ai("service too big", "127.0.0.1", "65536", &h);
  show_ai("no host no serv", NULL, NULL, &h);
  show_ai("empty host", "", "80", &h);
  show_ai("canon", "127.0.0.1", NULL, &(struct addrinfo){.ai_flags = AI_CANONNAME, .ai_family = AF_INET, .ai_socktype = SOCK_STREAM});
  show_ai("bad family", "127.0.0.1", "80", &(struct addrinfo){.ai_family = 99});
  show_ai("bad socktype", "127.0.0.1", "80", &(struct addrinfo){.ai_socktype = 99});
  show_ai("bad flags", "127.0.0.1", "80", &(struct addrinfo){.ai_flags = 0x7fff0000});
  show_ai("stream with udp proto", "127.0.0.1", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM, .ai_protocol = IPPROTO_UDP});
  show_ai("v4mapped", "1.2.3.4", "80", &(struct addrinfo){.ai_family = AF_INET6, .ai_flags = AI_V4MAPPED, .ai_socktype = SOCK_STREAM});
  show_ai("v6 scope", "fe80::1%lo0", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST});
  show_ai("zero hints", "127.0.0.1", "80", &(struct addrinfo){0});
  show_ai("null hints no service", "127.0.0.1", NULL, NULL);
  show_ai("service name any type", "127.0.0.1", "http", NULL);
  show_ai("service domain any type", "127.0.0.1", "domain", NULL);
  show_ai("service name dgram", "127.0.0.1", "http", &(struct addrinfo){.ai_socktype = SOCK_DGRAM});
  show_ai("service dgram only", "127.0.0.1", "tftp", &(struct addrinfo){0});
  show_ai("loopback any", NULL, "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("passive any dgram", NULL, "80", &(struct addrinfo){.ai_socktype = SOCK_DGRAM, .ai_flags = AI_PASSIVE});
  show_ai("raw", "127.0.0.1", "80", &(struct addrinfo){.ai_socktype = SOCK_RAW});
  show_ai("proto only tcp", "127.0.0.1", "80", &(struct addrinfo){.ai_protocol = IPPROTO_TCP});
  show_ai("proto only udp", "127.0.0.1", "80", &(struct addrinfo){.ai_protocol = IPPROTO_UDP});
  show_ai("proto 99", "127.0.0.1", "80", &(struct addrinfo){.ai_protocol = 99});
  show_ai("unix family", "127.0.0.1", "80", &(struct addrinfo){.ai_family = AF_UNIX});
  show_ai("v6 literal v4 family", "::1", "80", &(struct addrinfo){.ai_family = AF_INET, .ai_socktype = SOCK_STREAM});
  show_ai("v6 any", "::1", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("v6 zero", "::", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("localhost v4", "localhost", "80", &(struct addrinfo){.ai_family = AF_INET, .ai_socktype = SOCK_STREAM});
  show_ai("localhost v6", "localhost", "80", &(struct addrinfo){.ai_family = AF_INET6, .ai_socktype = SOCK_STREAM});
  show_ai("name with dot", "localhost.", "80", &(struct addrinfo){.ai_family = AF_INET, .ai_socktype = SOCK_STREAM});
  show_ai("port 0", "127.0.0.1", "0", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("port leading zero", "127.0.0.1", "080", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("port space", "127.0.0.1", " 80", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("port junk", "127.0.0.1", "80x", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("port neg", "127.0.0.1", "-1", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("empty service", "127.0.0.1", "", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("host dotted junk", "1.2.3", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST});
  show_ai("host short form", "127.1", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST});
  show_ai("host hex", "0x7f.1", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST});
  show_ai("v6 bracket", "[::1]", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST});
  show_ai("v4 mapped literal", "::ffff:1.2.3.4", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM});
  show_ai("v4mapped no flag", "1.2.3.4", "80", &(struct addrinfo){.ai_family = AF_INET6, .ai_socktype = SOCK_STREAM});
  show_ai("v4mapped all", "1.2.3.4", "80", &(struct addrinfo){.ai_family = AF_INET6, .ai_flags = AI_V4MAPPED | AI_ALL, .ai_socktype = SOCK_STREAM});
  show_ai("canon name", "localhost", NULL, &(struct addrinfo){.ai_flags = AI_CANONNAME, .ai_family = AF_INET, .ai_socktype = SOCK_STREAM});
  for (int bit = 0; bit < 31; bit++) {
    char tag[32]; snprintf(tag, sizeof tag, "flag bit %d", bit);
    show_ai(tag, "127.0.0.1", "80", &(struct addrinfo){.ai_flags = 1 << bit, .ai_family = AF_INET, .ai_socktype = SOCK_STREAM});
  }
  struct addrinfo *res = NULL;
  getaddrinfo("localhost", "80", &(struct addrinfo){.ai_socktype = SOCK_STREAM}, &res);
  int has4 = 0, has6 = 0, other = 0;
  for (struct addrinfo *p = res; p; p = p->ai_next) {
    char hb[64];
    getnameinfo(p->ai_addr, p->ai_addrlen, hb, sizeof hb, NULL, 0, NI_NUMERICHOST);
    if (p->ai_family == AF_INET && !strcmp(hb, "127.0.0.1")) has4 = 1;
    else if (p->ai_family == AF_INET6 && !strcmp(hb, "::1")) has6 = 1;
    else other = 1;
  }
  P("localhost: v4 %d v6 %d other %d\n", has4, has6, other);
  if (res) freeaddrinfo(res);
  P("gai_strerror:\n");
  for (int e = -1; e <= 16; e++) P("  %d '%s'\n", e, gai_strerror(e));
  P("consts %d %d %d %d %d %d\n", EAI_AGAIN, EAI_BADFLAGS, EAI_FAIL, EAI_FAMILY, EAI_MEMORY, EAI_NONAME);
  P("consts %d %d %d %d\n", EAI_SERVICE, EAI_SOCKTYPE, EAI_OVERFLOW, EAI_SYSTEM);
}

static void s_nameinfo(void) {
  struct sockaddr_in a; addr4(&a, "127.0.0.1", 8080);
  char h[64], s[32];
  memset(h, 'x', sizeof h);
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, sizeof h, s, sizeof s, NI_NUMERICHOST | NI_NUMERICSERV));
  P("'%s' '%s'\n", h, s);
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, 5, s, sizeof s, NI_NUMERICHOST | NI_NUMERICSERV));
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, sizeof h, s, 2, NI_NUMERICHOST | NI_NUMERICSERV));
  R(getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, s, sizeof s, NI_NUMERICSERV));
  P("serv only '%s'\n", s);
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, sizeof h, NULL, 0, NI_NUMERICHOST));
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, sizeof h, s, sizeof s, 0x7fff0000));
  R(getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, NULL, 0, 0));
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, sizeof h, NULL, 0, NI_NAMEREQD | NI_NUMERICHOST));
  struct sockaddr_in a80; addr4(&a80, "127.0.0.1", 80);
  R(getnameinfo((struct sockaddr *)&a80, sizeof a80, NULL, 0, s, sizeof s, 0));
  P("port 80 '%s'\n", s);
  struct sockaddr_in a53; addr4(&a53, "127.0.0.1", 53);
  R(getnameinfo((struct sockaddr *)&a53, sizeof a53, NULL, 0, s, sizeof s, NI_DGRAM));
  P("udp 53 '%s'\n", s);
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, sizeof h, s, sizeof s, 0));
  P("reverse '%s' '%s'\n", h, s);
  R(getnameinfo((struct sockaddr *)&a, sizeof a, h, sizeof h, s, sizeof s, NI_NAMEREQD));
  P("namereq '%s'\n", h);
  struct sockaddr_in6 a6; memset(&a6, 0, sizeof a6);
  a6.sin6_len = sizeof a6; a6.sin6_family = AF_INET6; a6.sin6_port = htons(443); a6.sin6_addr = in6addr_loopback;
  R(getnameinfo((struct sockaddr *)&a6, sizeof a6, h, sizeof h, s, sizeof s, NI_NUMERICHOST));
  P("v6 '%s' '%s'\n", h, s);
  struct sockaddr_in6 ll = a6; inet_pton(AF_INET6, "fe80::1", &ll.sin6_addr); ll.sin6_scope_id = if_nametoindex("lo0");
  R(getnameinfo((struct sockaddr *)&ll, sizeof ll, h, sizeof h, s, sizeof s, NI_NUMERICHOST | NI_NUMERICSERV));
  P("scoped '%s'\n", h);
  struct sockaddr_un un; memset(&un, 0, sizeof un); un.sun_family = AF_UNIX; un.sun_len = sizeof un;
  R(getnameinfo((struct sockaddr *)&un, sizeof un, h, sizeof h, s, sizeof s, 0));
  struct sockaddr_in bad = a; bad.sin_family = 99;
  R(getnameinfo((struct sockaddr *)&bad, sizeof bad, h, sizeof h, s, sizeof s, 0));
  R(getnameinfo((struct sockaddr *)&a, 3, h, sizeof h, s, sizeof s, 0));
  R(getnameinfo(NULL, 0, h, sizeof h, s, sizeof s, 0));
  struct servent *se = getservbyname("http", "tcp");
  P("getservbyname http tcp: %s %d %s\n", se ? se->s_name : "null", se ? ntohs((unsigned short)se->s_port) : 0, se ? se->s_proto : "");
  se = getservbyname("domain", "udp");
  P("domain udp: %s %d\n", se ? se->s_name : "null", se ? ntohs((unsigned short)se->s_port) : 0);
  se = getservbyname("http", "udp");
  P("http udp: %s\n", se ? "found" : "null");
  se = getservbyname("nosuch", "tcp");
  P("nosuch: %s\n", se ? "found" : "null");
  se = getservbyport(htons(443), "tcp");
  P("port 443: %s\n", se ? se->s_name : "null");
  se = getservbyport(htons(22), "tcp");
  P("port 22 tcp: %s %s\n", se ? se->s_name : "null", se ? se->s_proto : "");
  se = getservbyport(htons(22), "nosuch");
  P("port 22 bad proto: %s\n", se ? "found" : "null");
  se = getservbyname("http", "nosuch");
  P("http bad proto: %s\n", se ? "found" : "null");
}

static const char *svc[] = {"echo", "discard", "systat", "daytime", "qotd", "chargen", "ftp-data", "ftp", "ssh", "telnet", "smtp", "time", "whois", "domain", "bootps", "bootpc", "tftp", "gopher", "finger", "http", "www", "kerberos", "pop3", "sunrpc", "ntp", "imap", "imap2", "snmp", "ldap", "https", "submission", "syslog", "printer", "rtsp", "imaps", "pop3s", "ldaps", "ftps", "telnets", "nfs", "rsync", "mysql", "postgresql", "x11", "irc", "ircs", "socks", "nntp", "netbios-ns", "netbios-dgm", "netbios-ssn", "microsoft-ds", "login", "shell", "exec", "cmd", "talk", "ntalk", "uucp", "route", "who", "bgp", "ipp", "git", "svn", "mdns", "http-alt", "radius", "ldp", "afpovertcp", "smtps", "ssdp", "sip", "sips", "rdp", "ms-wbt-server", "vnc", "redis", "mongodb", "memcache", "kpasswd", "krb5", "nosuch", "ssh2", "http2"};
static void s_services(void) {
  static const char *pr[] = {"tcp", "udp"};
  for (unsigned i = 0; i < sizeof svc / sizeof *svc; i++) {
    P("%s:", svc[i]);
    for (int k = 0; k < 2; k++) {
      struct servent *e = getservbyname(svc[i], pr[k]);
      if (e) P(" %d/%s/%s", ntohs((unsigned short)e->s_port), e->s_proto, e->s_name); else P(" -");
    }
    P("\n");
  }
  static const int ports[] = {7, 9, 11, 13, 17, 19, 20, 21, 22, 23, 25, 37, 43, 53, 67, 68, 69, 70, 79, 80, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 162, 179, 389, 443, 445, 465, 513, 514, 515, 517, 520, 548, 554, 587, 631, 636, 873, 993, 995, 1080, 2049, 3306, 3389, 5060, 5432, 5900, 6379, 6667, 8080, 9418, 27017, 12345, 0};
  for (unsigned i = 0; i < sizeof ports / sizeof *ports; i++) {
    P("port %d:", ports[i]);
    for (int k = 0; k < 2; k++) {
      struct servent *e = getservbyport(htons((unsigned short)ports[i]), pr[k]);
      if (e) P(" %s/%s", e->s_name, e->s_proto); else P(" -");
    }
    P("\n");
  }
}

static void s_ifaces(void) {
  P("lo0 index %d\n", if_nametoindex("lo0") > 0);
  P("nosuch index %u err %s\n", if_nametoindex("nosuch0"), en(errno));
  char nm[IF_NAMESIZE] = "";
  unsigned i = if_nametoindex("lo0");
  P("name of lo0: %s\n", if_indextoname(i, nm) ? nm : "null");
  P("name of 99999: %s err %s\n", if_indextoname(99999, nm) ? nm : "null", en(errno));
  struct ifaddrs *ifa;
  R(getifaddrs(&ifa));
  int lo4 = 0, lo6 = 0, lolink = 0;
  for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
    if (strcmp(p->ifa_name, "lo0") != 0 || !p->ifa_addr) continue;
    P("lo0 entry fam %d flags up %d loopback %d running %d mask %s\n", p->ifa_addr->sa_family, !!(p->ifa_flags & IFF_UP), !!(p->ifa_flags & IFF_LOOPBACK), !!(p->ifa_flags & IFF_RUNNING), p->ifa_netmask ? "yes" : "no");
    if (p->ifa_addr->sa_family == AF_INET) {
      lo4++;
      char t[32]; inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, t, sizeof t);
      P("  v4 %s sa_len %d\n", t, p->ifa_addr->sa_len);
      if (p->ifa_netmask) { inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_netmask)->sin_addr, t, sizeof t); P("  mask %s\n", t); }
    }
    if (p->ifa_addr->sa_family == AF_INET6) lo6++;
    if (p->ifa_addr->sa_family == AF_LINK) lolink++;
  }
  P("lo0: v4 %d v6>0 %d link %d\n", lo4, lo6 > 0, lolink);
  freeifaddrs(ifa);
  struct if_nameindex *ni = if_nameindex();
  int found = 0;
  for (struct if_nameindex *p = ni; p && p->if_index; p++) if (!strcmp(p->if_name, "lo0")) found = 1;
  P("if_nameindex has lo0 %d\n", found);
  if_freenameindex(ni);
}

int main(void) {
  printf("{\n  \"sockets\": [");
  run("unix-pair", s_unix_pair, 10);
  run("unix-path", s_unix_path, 10);
  run("tcp", s_tcp, 10);
  run("errors", s_errors, 10);
  run("nonblocking", s_nonblocking, 10);
  run("udp", s_udp, 10);
  run("options", s_options, 10);
  run("inet-text", s_inet_text, 10);
  run("resolve", s_resolve, 20);
  run("nameinfo", s_nameinfo, 20);
  run("services", s_services, 20);
  run("interfaces", s_ifaces, 10);
  printf("\n  ]\n}\n");
  return 0;
}
