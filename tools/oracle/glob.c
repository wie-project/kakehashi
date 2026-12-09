/* Oracle scenario (glob): glob and globfree with their flags. */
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
#include <glob.h>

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

static void g(const char *pattern, int flags) {
  glob_t gl;
  memset(&gl, 0, sizeof gl);
  gl.gl_offs = 2;
  errno = 0;
  int r = glob(pattern, flags, NULL, &gl);
  P("[%s] f=%x -> %d c=%zu m=%d gf=%x:", pattern, flags, r, gl.gl_pathc, gl.gl_matchc, gl.gl_flags);
  size_t off = flags & GLOB_DOOFFS ? 2 : 0;
  for (size_t i = 0; i < off + gl.gl_pathc && gl.gl_pathv; i++) P(" %s", gl.gl_pathv[i] ? gl.gl_pathv[i] : "NULL");
  if (gl.gl_pathv) P(" |%d", gl.gl_pathv[off + gl.gl_pathc] == NULL);
  P("\n");
  globfree(&gl);
}

static void s_basic(void) {
  static const char *const pats[] = {"*", ".*", "*.c", "?.c", "[ab].c", "[!a].c", "dir/*", "*/*", "d*/", "*/",
                                     "a.c", "nofile", "no*match", "dir", "dir/", "dir//*", "lnk/*", "dang*", "",
                                     "\\*", "s\\?x", "s?x", "[", "a[", "./*.c", "dir/../*.c", "*/x.c", "*/.*",
                                     "{a,b}.c", "~", "sp ace", "\\a.c", "a.c/", "file/*"};
  begin();
  for (size_t i = 0; i < sizeof pats / sizeof *pats; i++) g(pats[i], 0);
  end("plain");
}

static void s_flags(void) {
  begin();
  g("*", GLOB_MARK);
  g("lnk", GLOB_MARK);
  g("dir", GLOB_MARK);
  g("dir//", GLOB_MARK);
  g("no*", GLOB_NOCHECK);
  g("nofile", GLOB_NOCHECK);
  g("no\\*x", GLOB_NOCHECK);
  g("no*", GLOB_NOMAGIC);
  g("nofile", GLOB_NOMAGIC);
  g("no\\*", GLOB_NOMAGIC);
  g("*.c", GLOB_DOOFFS);
  g("nofile", GLOB_DOOFFS);
  g("*.c", GLOB_NOSORT | GLOB_NOCHECK | GLOB_MARK ? GLOB_MARK : 0);
  g("\\a.c", GLOB_NOESCAPE);
  g("s\\?x", GLOB_NOESCAPE);
  g("{a,b}.c", GLOB_BRACE);
  g("{b,a,zz}.c", GLOB_BRACE);
  g("{b,a}*", GLOB_BRACE);
  g("{a,{b,Z}}.c", GLOB_BRACE);
  g("x{}y", GLOB_BRACE);
  g("{}", GLOB_BRACE);
  g("{a}.c", GLOB_BRACE);
  g("{a,b.c", GLOB_BRACE);
  g("{zz,yy}", GLOB_BRACE);
  g("{zz,yy}", GLOB_BRACE | GLOB_NOCHECK);
  g("dir/{x,y}.*", GLOB_BRACE);
  g("{dir,.}/*.h", GLOB_BRACE);
  g("br\\{a\\}ce", GLOB_BRACE);
  g("\\*", GLOB_NOCHECK | GLOB_QUOTE);
  g("*", GLOB_LIMIT);
  setenv("HOME", WORK, 1);
  glob_t gl;
  memset(&gl, 0, sizeof gl);
  int r = glob("~/a.c", GLOB_TILDE, NULL, &gl);
  P("tilde %d %zu %d\n", r, gl.gl_pathc, r == 0 && !strncmp(gl.gl_pathv[0], WORK, strlen(WORK)));
  globfree(&gl);
  g("~kh_no_such_user", GLOB_TILDE | GLOB_NOCHECK);
  g("~", 0);
  g("a~", GLOB_TILDE | GLOB_NOCHECK);
  end("flags");
}

static void s_append(void) {
  begin();
  glob_t gl;
  memset(&gl, 0, sizeof gl);
  gl.gl_offs = 1;
  int r = glob("*.c", GLOB_DOOFFS, NULL, &gl);
  P("%d %zu\n", r, gl.gl_pathc);
  r = glob("dir/*", GLOB_DOOFFS | GLOB_APPEND, NULL, &gl);
  P("%d %zu %d\n", r, gl.gl_pathc, gl.gl_matchc);
  r = glob("nofile*", GLOB_DOOFFS | GLOB_APPEND, NULL, &gl);
  P("%d %zu %d\n", r, gl.gl_pathc, gl.gl_matchc);
  r = glob("a.c", GLOB_DOOFFS | GLOB_APPEND, NULL, &gl);
  P("%d %zu %d:", r, gl.gl_pathc, gl.gl_matchc);
  for (size_t i = 0; i <= gl.gl_pathc; i++) P(" %s", gl.gl_pathv[i] ? gl.gl_pathv[i] : "NULL");
  P("\n");
  globfree(&gl);
  end("append");
}

static int stop_at;
static int on_error(const char *path, int e) {
  P("errfunc %s %d\n", path, e);
  return stop_at;
}

static void s_errors(void) {
  begin();
  mkdir("locked", 0755);
  put_file("locked/f", "");
  chmod("locked", 0);
  for (stop_at = 0; stop_at < 2; stop_at++)
    for (int flags = 0; flags <= GLOB_ERR; flags += GLOB_ERR) {
      glob_t gl;
      memset(&gl, 0, sizeof gl);
      int r = glob("*/*", flags, on_error, &gl);
      P("stop=%d f=%x -> %d c=%zu\n", stop_at, flags, r, gl.gl_pathc);
      globfree(&gl);
    }
  g("locked/*", 0);
  g("locked/*", GLOB_ERR);
  g("locked/*", GLOB_NOCHECK);
  g("missing/*", GLOB_ERR);
  g("file/*", GLOB_ERR);
  chmod("locked", 0755);
  unlink("locked/f");
  rmdir("locked");
  end("errors");
}


/* GLOB_ALTDIRFUNC over a made-up tree: /v has a.txt b.txt .h sub/, /v/sub has c.txt d.log. */
#include <dirent.h>
#include <sys/stat.h>
struct vdir { const char *const *names; int n, i; struct dirent ent; };
static const char *const V_ROOT[] = {".", "..", "a.txt", "b.txt", ".h", "sub", "bad"};
static const char *const V_SUB[] = {"c.txt", "d.log"};
static void *v_open(const char *p) {
  P("opendir(%s)\n", p);
  static struct vdir pool[8]; static int used;
  struct vdir *dp = &pool[used++ % 8];
  struct vdir d = {0};
  if (!strcmp(p, "/v") || !strcmp(p, "/v/")) { d.names = V_ROOT; d.n = 7; }
  else if (!strcmp(p, "/v/sub") || !strcmp(p, "/v/sub/")) { d.names = V_SUB; d.n = 2; }
  else if (!strncmp(p, "/x", 2)) { errno = EACCES; return NULL; }
  else { errno = ENOENT; return NULL; }
  d.i = 0;
  *dp = d;
  return dp;
}
static struct dirent *v_read(void *h) {
  struct vdir *d = h;
  if (d->i >= d->n) return NULL;
  memset(&d->ent, 0, sizeof d->ent);
  strcpy(d->ent.d_name, d->names[d->i++]);
  d->ent.d_namlen = (unsigned short)strlen(d->ent.d_name);
  return &d->ent;
}
static void v_close(void *h) { (void)h; P("closedir\n"); }
static int v_lstat(const char *p, struct stat *st) {
  P("lstat(%s)\n", p);
  memset(st, 0, sizeof *st);
  if (!strcmp(p, "/v") || !strcmp(p, "/v/sub") || !strcmp(p, "/v/") || !strcmp(p, "/v/sub/")) { st->st_mode = S_IFDIR | 0755; return 0; }
  if (!strncmp(p, "/v/", 3) && strcmp(p, "/v/bad") && strcmp(p, "/v/nothing")) { st->st_mode = S_IFREG | 0644; return 0; }
  errno = ENOENT; return -1;
}
static int v_stat(const char *p, struct stat *st) {
  P("stat(%s)\n", p);
  return v_lstat(p, st);
}
static void ga(const char *pattern, int flags) {
  glob_t gl;
  memset(&gl, 0, sizeof gl);
  gl.gl_opendir = v_open; gl.gl_readdir = v_read; gl.gl_closedir = v_close; gl.gl_lstat = v_lstat; gl.gl_stat = v_stat;
  int r = glob(pattern, flags | GLOB_ALTDIRFUNC, NULL, &gl);
  P("[%s] f=%x -> %d c=%zu:", pattern, flags, r, gl.gl_pathc);
  for (size_t i = 0; i < gl.gl_pathc; i++) P(" %s", gl.gl_pathv[i]);
  P("\n");
  globfree(&gl);
}
static void gb(const char *pattern, int flags, int ret) {
  glob_t gl;
  memset(&gl, 0, sizeof gl);
  gl.gl_opendir = v_open; gl.gl_readdir = v_read; gl.gl_closedir = v_close; gl.gl_lstat = v_lstat; gl.gl_stat = v_stat;
  int r = glob_b(pattern, flags | GLOB_ALTDIRFUNC, ^int(const char *p, int e) { P("block errfunc %s %d\n", p, e); return ret; }, &gl);
  P("glob_b [%s] f=%x -> %d c=%zu\n", pattern, flags, r, gl.gl_pathc);
  globfree(&gl);
}
static int ef(const char *p, int e) { P("errfunc %s %d\n", p, e); return 0; }
static void s_altdir(void) {
  { glob_t gl; memset(&gl, 0, sizeof gl); gl.gl_opendir = v_open; gl.gl_readdir = v_read; gl.gl_closedir = v_close; gl.gl_lstat = v_lstat; gl.gl_stat = v_stat;
    int r = glob("/x/*", GLOB_ALTDIRFUNC, ef, &gl); P("errfunc fn -> %d\n", r); globfree(&gl); }
  gb("/x/*", 0, 0);
  gb("/x/*", GLOB_ERR, 0);
  gb("/x/*", 0, 1);
  gb("/v/*.txt", 0, 0);
  ga("/v/*", 0);
  ga("/v/*.txt", 0);
  ga("/v/.*", 0);
  ga("/v/sub/*", 0);
  ga("/v/*/*", 0);
  ga("/v/*/", 0);
  ga("/v/a.txt", 0);
  ga("/v/nothing", 0);
  ga("/v/nothing", GLOB_NOCHECK);
  ga("/v/*", GLOB_MARK);
  ga("/w/*", 0);
  ga("/w/*", GLOB_ERR);
  ga("/v/s*/*.log", GLOB_NOSORT);
}

int main(void) {
  enter_work("glob");
  printf("{\n  \"scenarios\": [");
  static const char *const files[] = {"a.c", "b.c", "Z.c", "c.h", ".hidden", "s?x", "sax", "sp ace", "br{a}ce", "file",
                                      "dir/x.c", "dir/y.h", "dir/.z"};
  mkdir("dir", 0755);
  mkdir("empty", 0755);
  for (size_t i = 0; i < sizeof files / sizeof *files; i++) put_file(files[i], "");
  symlink("dir", "lnk");
  symlink("nowhere", "dangling");
  s_basic();
  s_flags();
  s_append();
  s_errors();
  begin(); s_altdir(); end("altdir");
  printf("\n  ]\n}\n");
  fflush(stdout);
  leave_work();
  return 0;
}
