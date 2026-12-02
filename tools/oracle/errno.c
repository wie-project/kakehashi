/* Oracle scenario: Darwin errno values.
 *
 * Build and run on macOS (see run.sh); writes JSON to stdout:
 *   constants : errno name -> value, from the SDK headers
 *   scenarios : failing call -> errno name -> value, observed on this machine
 * Facts about behaviour only; no code from Apple is involved.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define NAMES(X) \
  X(EPERM) X(ENOENT) X(ESRCH) X(EINTR) X(EIO) X(ENXIO) X(E2BIG) X(ENOEXEC) X(EBADF) \
  X(ECHILD) X(EDEADLK) X(ENOMEM) X(EACCES) X(EFAULT) X(ENOTBLK) X(EBUSY) X(EEXIST) \
  X(EXDEV) X(ENODEV) X(ENOTDIR) X(EISDIR) X(EINVAL) X(ENFILE) X(EMFILE) X(ENOTTY) \
  X(ETXTBSY) X(EFBIG) X(ENOSPC) X(ESPIPE) X(EROFS) X(EMLINK) X(EPIPE) X(EDOM) X(ERANGE) \
  X(EAGAIN) X(EINPROGRESS) X(EALREADY) X(ENOTSOCK) X(EDESTADDRREQ) X(EMSGSIZE) \
  X(EPROTOTYPE) X(ENOPROTOOPT) X(EPROTONOSUPPORT) X(ESOCKTNOSUPPORT) X(EOPNOTSUPP) \
  X(ENOTSUP) X(EPFNOSUPPORT) X(EAFNOSUPPORT) X(EADDRINUSE) X(EADDRNOTAVAIL) X(ENETDOWN) \
  X(ENETUNREACH) X(ENETRESET) X(ECONNABORTED) X(ECONNRESET) X(ENOBUFS) X(EISCONN) \
  X(ENOTCONN) X(ESHUTDOWN) X(ETOOMANYREFS) X(ETIMEDOUT) X(ECONNREFUSED) X(ELOOP) \
  X(ENAMETOOLONG) X(EHOSTDOWN) X(EHOSTUNREACH) X(ENOTEMPTY) X(EUSERS) X(EDQUOT) \
  X(ESTALE) X(EREMOTE) X(ENOLCK) X(ENOSYS) X(EOVERFLOW) X(ECANCELED) X(EIDRM) X(ENOMSG) \
  X(EILSEQ) X(EBADMSG) X(EMULTIHOP) X(ENODATA) X(ENOLINK) X(ENOSR) X(ENOSTR) X(EPROTO) \
  X(ETIME) X(ENOTRECOVERABLE) X(EOWNERDEAD)

static const char *name_of(int e) {
#define CASE(n) if (e == n) return #n;
  NAMES(CASE)
#undef CASE
  return "?";
}

static int first = 1;
static void scenario(const char *what) {
  int e = errno;
  printf("%s\n    {\"scenario\": \"%s\", \"errno_name\": \"%s\", \"errno\": %d}",
         first ? "" : ",", what, name_of(e), e);
  first = 0;
}

int main(void) {
  char dir[] = "/tmp/kh-oracle-XXXXXX";
  if (!mkdtemp(dir)) return 1;
  char p[1024];

  printf("{\n  \"constants\": {");
  int c = 1;
#define PRINT(n) printf("%s\n    \"%s\": %d", c ? "" : ",", #n, n); c = 0;
  NAMES(PRINT)
#undef PRINT
  printf("\n  },\n  \"scenarios\": [");

  errno = 0; open("/nonexistent/kh-oracle", O_RDONLY); scenario("open_missing");

  snprintf(p, sizeof p, "%s/d", dir); mkdir(p, 0700);
  errno = 0; mkdir(p, 0700); scenario("mkdir_existing");

  snprintf(p, sizeof p, "%s/d/f", dir); close(open(p, O_CREAT | O_WRONLY, 0600));
  snprintf(p, sizeof p, "%s/d", dir);
  errno = 0; rmdir(p); scenario("rmdir_nonempty");
  errno = 0; open(p, O_WRONLY); scenario("open_dir_for_write");
  errno = 0; unlink(p); scenario("unlink_directory");

  snprintf(p, sizeof p, "%s/d/f/x", dir);
  errno = 0; open(p, O_RDONLY); scenario("open_through_file");

  char a[1024], b[1024];
  snprintf(a, sizeof a, "%s/la", dir); snprintf(b, sizeof b, "%s/lb", dir);
  symlink(b, a); symlink(a, b);
  errno = 0; open(a, O_RDONLY); scenario("open_symlink_loop");

  char longname[300]; memset(longname, 'a', 299); longname[299] = 0;
  snprintf(p, sizeof p, "%s/%s", dir, longname);
  errno = 0; open(p, O_RDONLY); scenario("open_name_too_long");

  errno = 0; close(-1); scenario("close_bad_fd");
  errno = 0; read(-1, a, 1); scenario("read_bad_fd");

  snprintf(p, sizeof p, "%s/d/f", dir);
  int fd = open(p, O_RDONLY);
  struct winsize ws;
  errno = 0; ioctl(fd, TIOCGWINSZ, &ws); scenario("ioctl_winsz_on_file");
  close(fd);

  errno = 0; getcwd(a, 1); scenario("getcwd_small_buffer");

  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
  sa.sin_len = sizeof sa; sa.sin_family = AF_INET; sa.sin_port = htons(1);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  errno = 0; connect(s, (struct sockaddr *)&sa, sizeof sa); scenario("connect_refused");
  close(s);

  errno = 0; chdir("/nonexistent/kh-oracle"); scenario("chdir_missing");
  errno = 0; rename("/nonexistent/a", "/nonexistent/b"); scenario("rename_missing");

  printf("\n  ]\n}\n");

  snprintf(a, sizeof a, "rm -rf %s", dir); system(a);
  return 0;
}
