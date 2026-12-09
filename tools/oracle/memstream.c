/* Oracle scenario (memstream): open_memstream and fmemopen. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <sys/resource.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <wchar.h>
#include <wctype.h>
#include <fcntl.h>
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





#define SHOW(buf, n) do { P("[" ); for (size_t _i = 0; _i < (n); _i++) { unsigned char _c = (unsigned char)(buf)[_i]; if (_c >= 32 && _c < 127) P("%c", _c); else P("\\x%02x", _c); } P("]"); } while (0)

static void s_om_basic(void) {
  char *buf = (char *)0x1; size_t size = 99;
  FILE *f = open_memstream(&buf, &size);
  P("open %d\n", f != NULL);
  P("initial buf %s size %zu\n", buf == (char *)0x1 ? "untouched" : buf ? "set" : "null", size);
  fputs("hello", f);
  P("before flush size %zu\n", size);
  fflush(f);
  P("after flush size %zu buf ", size); SHOW(buf, size + 1); P("\n");
  fprintf(f, " world %d", 42);
  fclose(f);
  P("after close size %zu strlen %zu buf ", size, strlen(buf)); SHOW(buf, size + 1); P("\n");
  free(buf);
}

static void s_om_seek(void) {
  char *buf = NULL; size_t size = 0;
  FILE *f = open_memstream(&buf, &size);
  fputs("abcdef", f);
  P("ftell %ld\n", ftell(f));
  fseek(f, 2, SEEK_SET);
  fflush(f);
  P("after seek 2 size %zu buf ", size); SHOW(buf, size + 1); P("\n");
  fputs("XY", f);
  fflush(f);
  P("after overwrite size %zu buf ", size); SHOW(buf, size + 1); P("\n");
  fseek(f, 0, SEEK_END);
  fflush(f);
  P("after end size %zu buf ", size); SHOW(buf, size + 1); P("\n");
  fseek(f, 10, SEEK_SET);
  fputc('Z', f);
  fflush(f);
  P("after gap size %zu buf ", size); SHOW(buf, size + 1); P("\n");
  P("seek end %d tell %ld\n", fseek(f, 0, SEEK_END), ftell(f));
  P("seek neg %d\n", fseek(f, -100, SEEK_SET));
  rewind(f);
  fputc('R', f);
  fclose(f);
  P("closed size %zu buf ", size); SHOW(buf, size + 1); P("\n");
  free(buf);
}

static void s_om_big(void) {
  char *buf = NULL; size_t size = 0;
  FILE *f = open_memstream(&buf, &size);
  for (int i = 0; i < 20000; i++) fprintf(f, "line %d\n", i);
  fclose(f);
  P("size %zu strlen %zu last '%s'\n", size, strlen(buf), buf + size - 11);
  unsigned long h = 5381; for (size_t i = 0; i < size; i++) h = h * 33 + (unsigned char)buf[i];
  P("hash %lx\n", h);
  free(buf);
}

static void s_om_errors(void) {
  char *buf = NULL; size_t size = 0;
  errno = 0; FILE *f = open_memstream(NULL, &size); P("null buf %d err %d\n", f != NULL, errno);
  errno = 0; f = open_memstream(&buf, NULL); P("null size %d err %d\n", f != NULL, errno);
  f = open_memstream(&buf, &size);
  errno = 0; int c = fgetc(f); P("fgetc %d err %d eof %d\n", c, errno, feof(f) != 0);
  P("fileno %d\n", fileno(f));
  P("ferror %d\n", ferror(f) != 0);
  fclose(f);
  free(buf);
}

static void s_om_multi(void) {
  char *b1 = NULL, *b2 = NULL; size_t s1 = 0, s2 = 0;
  FILE *a = open_memstream(&b1, &s1), *b = open_memstream(&b2, &s2);
  fputs("one", a); fputs("two", b); fputs("three", a);
  fclose(a); fclose(b);
  P("a %zu %s b %zu %s\n", s1, b1, s2, b2);
  free(b1); free(b2);
}

static void s_fm_read(void) {
  char data[] = "hello\nworld 12 34\nend";
  FILE *f = fmemopen(data, sizeof data - 1, "r");
  P("open %d\n", f != NULL);
  char line[64];
  P("fgets '%s'", fgets(line, sizeof line, f) ? line : "NULL"); P("\n");
  P("ftell %ld\n", ftell(f));
  int a = 0, b = 0; char w[16];
  P("fscanf %d ", fscanf(f, "%15s %d %d", w, &a, &b)); P("%s %d %d\n", w, a, b);
  P("fgetc %d fgetc %d\n", fgetc(f), fgetc(f));
  char r[16] = {0}; size_t n = fread(r, 1, 10, f);
  P("fread %zu '%s' eof %d\n", n, r, feof(f) != 0);
  P("fgetc %d\n", fgetc(f));
  fseek(f, 0, SEEK_END); P("end tell %ld\n", ftell(f));
  fseek(f, -3, SEEK_END); P("fgets '%s'\n", fgets(line, sizeof line, f) ? line : "NULL");
  P("seek past %d\n", fseek(f, 1000, SEEK_SET));
  P("seek neg %d\n", fseek(f, -1, SEEK_SET));
  errno = 0; size_t wr = fwrite("x", 1, 1, f); fflush(f); P("write to r: %zu err %d\n", wr, errno);
  fclose(f);
}

static void s_fm_rw(void) {
  char data[16] = "abcdefghij";
  FILE *f = fmemopen(data, sizeof data, "r+");
  fputs("XYZ", f); fflush(f);
  P("after write: "); SHOW(data, 16); P("\n");
  fseek(f, 8, SEEK_SET); fputs("12345678", f); fflush(f);
  P("after overflow: "); SHOW(data, 16); P("\n");
  errno = 0; size_t w = fwrite("long long long long long", 1, 24, f); fflush(f);
  P("fwrite at end %zu err %d\n", w, errno);
  fseek(f, 0, SEEK_END); P("end tell %ld\n", ftell(f));
  rewind(f);
  char r[20] = {0}; size_t n = fread(r, 1, 19, f);
  P("read %zu: ", n); SHOW(r, n); P("\n");
  fclose(f);
  P("after close: "); SHOW(data, 16); P("\n");
}

static void s_fm_w(void) {
  char data[16]; memset(data, 'q', sizeof data);
  FILE *f = fmemopen(data, sizeof data, "w");
  P("after open w: "); SHOW(data, 16); P("\n");
  fputs("abc", f);
  P("before flush: "); SHOW(data, 6); P("\n");
  fflush(f);
  P("after flush: "); SHOW(data, 6); P("\n");
  fputs("de", f);
  fclose(f);
  P("after close: "); SHOW(data, 8); P("\n");
  memset(data, 'q', sizeof data);
  f = fmemopen(data, 5, "w");
  fputs("abcdefgh", f);
  fclose(f);
  P("small: "); SHOW(data, 8); P("\n");
  memset(data, 'q', sizeof data);
  f = fmemopen(data, 5, "w");
  errno = 0; size_t w = fwrite("abcde", 1, 5, f); fflush(f);
  P("exact fit %zu: ", w); SHOW(data, 8); P("\n");
  fclose(f);
}

static void s_fm_append(void) {
  char data[16] = "abc";
  FILE *f = fmemopen(data, sizeof data, "a");
  P("tell %ld\n", ftell(f));
  fputs("XY", f); fflush(f);
  P("after: "); SHOW(data, 8); P("\n");
  fseek(f, 0, SEEK_SET); fputs("Z", f); fflush(f);
  P("after seek+write: "); SHOW(data, 8); P("\n");
  fclose(f);
  char d2[16] = "abc";
  f = fmemopen(d2, sizeof d2, "a+");
  char r[16] = {0}; P("a+ read '%s' tell %ld\n", fgets(r, sizeof r, f) ? r : "NULL", ftell(f));
  fputs("++", f); fflush(f);
  P("after: "); SHOW(d2, 8); P("\n");
  fclose(f);
}

static void s_fm_null(void) {
  FILE *f = fmemopen(NULL, 32, "w+");
  P("open %d\n", f != NULL);
  fputs("hi there", f);
  rewind(f);
  char r[32] = {0};
  P("read '%s'\n", fgets(r, sizeof r, f) ? r : "NULL");
  fclose(f);
  errno = 0; f = fmemopen(NULL, 32, "r"); P("null r %d err %d\n", f != NULL, errno == EINVAL);
  if (f) fclose(f);
}

static void s_fm_errors(void) {
  char d[8] = "abc";
  errno = 0; FILE *f = fmemopen(d, 0, "r"); P("size 0 %d err %d\n", f != NULL, errno == EINVAL); if (f) fclose(f);
  errno = 0; f = fmemopen(d, 8, "z"); P("bad mode %d err %d\n", f != NULL, errno == EINVAL); if (f) fclose(f);
  errno = 0; f = fmemopen(d, 8, ""); P("empty mode %d err %d\n", f != NULL, errno == EINVAL); if (f) fclose(f);
  f = fmemopen(d, 8, "rb"); P("rb %d\n", f != NULL); if (f) { P("fileno %d\n", fileno(f)); fclose(f); }
  f = fmemopen(d, 8, "r+b"); P("r+b %d\n", f != NULL); if (f) fclose(f);
  f = fmemopen(d, 8, "wb+"); P("wb+ %d\n", f != NULL); if (f) fclose(f);
}


static char fo_store[256]; static int fo_len, fo_pos, fo_closed, fo_writes, fo_reads;
static int fo_read(void *c, char *b, int n) { (void)c; fo_reads++; int k = fo_len - fo_pos; if (k > n) k = n; if (k < 0) k = 0; memcpy(b, fo_store + fo_pos, (size_t)k); fo_pos += k; return k; }
static int fo_write(void *c, const char *b, int n) { (void)c; fo_writes++; memcpy(fo_store + fo_pos, b, (size_t)n); fo_pos += n; if (fo_pos > fo_len) fo_len = fo_pos; return n; }
static fpos_t fo_seek(void *c, fpos_t off, int how) { (void)c; fpos_t b = how == SEEK_SET ? 0 : how == SEEK_CUR ? fo_pos : fo_len; if (b + off < 0) { errno = EINVAL; return -1; } fo_pos = (int)(b + off); return fo_pos; }
static int fo_close(void *c) { (void)c; fo_closed++; return 0; }

static void s_funopen(void) {
  fo_len = fo_pos = fo_closed = fo_writes = fo_reads = 0;
  FILE *f = funopen(NULL, fo_read, fo_write, fo_seek, fo_close);
  P("open %d\n", f != NULL);
  fputs("hello world", f);
  P("writes before flush %d\n", fo_writes);
  fflush(f);
  P("writes after flush %d len %d\n", fo_writes, fo_len);
  fseek(f, 6, SEEK_SET);
  char b[16] = {0};
  P("read '%s' ", fgets(b, sizeof b, f) ? b : "NULL"); P("reads %d tell %ld\n", fo_reads, ftell(f));
  rewind(f);
  fputs("J", f);
  fclose(f);
  P("closed %d store '%.11s' len %d\n", fo_closed, fo_store, fo_len);
  errno = 0; f = funopen(NULL, NULL, NULL, NULL, NULL); P("no fns %d err %d\n", f != NULL, errno);
  fo_len = fo_pos = 0;
  f = funopen(NULL, fo_read, NULL, NULL, NULL);
  P("ro open %d tell %ld seek %d\n", f != NULL, ftell(f), fseek(f, 0, SEEK_SET));
  fclose(f);
}

int main(void) {
  printf("{\n  \"memstream\": [");
  run("om_basic", s_om_basic, 10);
  run("om_seek", s_om_seek, 10);
  run("om_big", s_om_big, 10);
  run("om_errors", s_om_errors, 10);
  run("om_multi", s_om_multi, 10);
  run("fm_read", s_fm_read, 10);
  run("fm_rw", s_fm_rw, 10);
  run("fm_w", s_fm_w, 10);
  run("fm_append", s_fm_append, 10);
  run("fm_null", s_fm_null, 10);
  run("fm_errors", s_fm_errors, 10);
  run("funopen", s_funopen, 10);
  printf("\n  ]\n}\n");
  return 0;
}
