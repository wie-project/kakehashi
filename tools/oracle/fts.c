/* Oracle scenario (fts): fts_open/read/children/set/close. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int first = 1;
static char out[65536];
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



static const char *info_name(int i) {
  static const char *const n[] = {"?",  "D",  "DC", "DEFAULT", "DNR", "DOT", "DP",    "ERR",
                                  "F",  "INIT", "NS", "NSOK",  "SL",  "SLNONE", "W"};
  return i >= 0 && i < 15 ? n[i] : "??";
}

static int by_name(const FTSENT **a, const FTSENT **b) { return strcmp((*a)->fts_name, (*b)->fts_name); }

static void show(const FTSENT *e) {
  struct stat st;
  int cwd_ok = lstat(e->fts_accpath, &st) == 0;
  P("%s %d [%s] [%s] [%s] len=%zu/%zu", info_name(e->fts_info), e->fts_level, e->fts_path,
    e->fts_accpath, e->fts_name, (size_t)e->fts_pathlen, (size_t)e->fts_namelen);
  if (e->fts_errno) P(" errno=%d", e->fts_errno);
  if (e->fts_info != FTS_NS && e->fts_info != FTS_DNR && e->fts_info != FTS_ERR) P(" acc=%d", cwd_ok);
  if (e->fts_parent && e->fts_level > 0) P(" parent=%s", e->fts_parent->fts_name);
  P("\n");
}

/* act: 1 = skip directory "b", 2 = follow links, 3 = again once, 4 = children */
static void walk(const char *label, char *const *roots, int options,
                 int (*cmp)(const FTSENT **, const FTSENT **), int act) {
  begin();
  errno = 0;
  FTS *f = fts_open(roots, options, cmp);
  if (!f) {
    P("open NULL errno=%d\n", errno);
    end(label);
    return;
  }
  int again = 0, guard = 0;
  if (act == 4) {
    for (FTSENT *c = fts_children(f, 0); c; c = c->fts_link) P("root-child %s %s\n", info_name(c->fts_info), c->fts_name);
  }
  FTSENT *e;
  while ((e = fts_read(f)) && guard++ < 200) {
    show(e);
    if (act == 1 && e->fts_info == FTS_D && !strcmp(e->fts_name, "b")) fts_set(f, e, FTS_SKIP);
    if (act == 2 && e->fts_info == FTS_SL) fts_set(f, e, FTS_FOLLOW);
    if (act == 3 && !again && !strcmp(e->fts_name, "one")) {
      again = 1;
      fts_set(f, e, FTS_AGAIN);
    }
    if (act == 4 && e->fts_info == FTS_D) {
      for (FTSENT *c = fts_children(f, 0); c; c = c->fts_link)
        P("  child %s %s level=%d\n", info_name(c->fts_info), c->fts_name, c->fts_level);
      errno = 7;
      if (e->fts_level == 1) {
        FTSENT *c = fts_children(f, FTS_NAMEONLY);
        P("  names %d [%s]\n", c != NULL, c ? c->fts_name : "");
      }
    }
  }
  int err = errno;
  P("done errno=%d close=%d\n", err, fts_close(f));
  char cwd[1024];
  P("cwd=%d\n", getcwd(cwd, sizeof cwd) && strstr(cwd, "kh-fts") && !strstr(cwd, "kh-fts/") ? 1 : 0);
  end(label);
}

static void touch(const char *p) { close(open(p, O_CREAT | O_WRONLY, 0644)); }

int main(void) {
  char dir[] = "/tmp/kh-fts-XXXXXX";
  if (!mkdtemp(dir) || chdir(dir)) return 1;
  umask(022);
  mkdir("t", 0755);
  mkdir("t/b", 0755);
  mkdir("t/b/deep", 0755);
  mkdir("t/empty", 0755);
  touch("t/a");
  touch("t/b/one");
  touch("t/b/deep/two");
  touch("t/c");
  symlink("b", "t/link");
  symlink("nowhere", "t/dangling");
  symlink("..", "t/b/up");
  symlink("t", "rootlink");
  /* Permissions only bite for an ordinary user: the replay runs as one. */
  mkdir("d", 0755);
  mkdir("d/closed", 0755);
  mkdir("d/listonly", 0755);
  mkdir("d/searchonly", 0755);
  touch("d/listonly/x");
  touch("d/searchonly/y");
  touch("d/z");
  chmod("d/closed", 0);
  chmod("d/listonly", 0444);
  chmod("d/searchonly", 0111);

  char *t[] = {"t", NULL};
  char *ts[] = {"t/", NULL};
  char *many[] = {"t/c", "t/b", "missing", "t/a", "rootlink", NULL};
  char *rl[] = {"rootlink", NULL};
  char *empty[] = {"", NULL};
  char *denied[] = {"d", NULL};
  char *denied_roots[] = {"d/closed", "d/listonly", "d/searchonly", "d/listonly/x", NULL};

  printf("{\n  \"scenarios\": [");
  walk("physical", t, FTS_PHYSICAL, by_name, 0);
  walk("logical", t, FTS_LOGICAL, by_name, 0);
  walk("nochdir", t, FTS_PHYSICAL | FTS_NOCHDIR, by_name, 0);
  walk("seedot", t, FTS_PHYSICAL | FTS_SEEDOT, by_name, 0);
  walk("nostat", t, FTS_PHYSICAL | FTS_NOSTAT, by_name, 0);
  walk("trailing_slash", ts, FTS_PHYSICAL, by_name, 0);
  walk("roots_unsorted", many, FTS_PHYSICAL, NULL, 1);
  walk("roots_sorted", many, FTS_PHYSICAL, by_name, 1);
  walk("rootlink", rl, FTS_PHYSICAL, by_name, 0);
  walk("comfollow", rl, FTS_PHYSICAL | FTS_COMFOLLOW, by_name, 0);
  walk("skip", t, FTS_PHYSICAL, by_name, 1);
  walk("follow", t, FTS_PHYSICAL, by_name, 2);
  walk("again", t, FTS_PHYSICAL, by_name, 3);
  walk("children", t, FTS_PHYSICAL, by_name, 4);
  walk("empty_root", empty, FTS_PHYSICAL, by_name, 0);
  walk("denied", denied, FTS_PHYSICAL, by_name, 0);
  walk("denied_nochdir", denied, FTS_PHYSICAL | FTS_NOCHDIR, by_name, 0);
  walk("denied_logical", denied, FTS_LOGICAL, by_name, 0);
  walk("denied_children", denied, FTS_PHYSICAL, by_name, 4);
  walk("denied_roots", denied_roots, FTS_PHYSICAL, by_name, 0);
  walk("no_options", t, 0, by_name, 1);
  printf("\n  ]\n}\n");

  unlink("rootlink"); unlink("t/b/up"); unlink("t/dangling"); unlink("t/link"); unlink("t/c");
  unlink("t/b/deep/two"); unlink("t/b/one"); unlink("t/a");
  rmdir("t/empty"); rmdir("t/b/deep"); rmdir("t/b"); rmdir("t");
  chmod("d/closed", 0755);
  chmod("d/listonly", 0755);
  chmod("d/searchonly", 0755);
  unlink("d/listonly/x"); unlink("d/searchonly/y"); unlink("d/z");
  rmdir("d/closed"); rmdir("d/listonly"); rmdir("d/searchonly"); rmdir("d");
  chdir("/");
  rmdir(dir);
  return 0;
}
