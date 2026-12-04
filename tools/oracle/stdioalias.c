/* Oracle scenario: the individual stdio entry points that the buffering
 * scenario only reaches through macros or aliases: getc/putc (function form),
 * fileno, fseeko/ftello past 2 GiB, getdelim, fopen/fdopen/freopen mode
 * handling, getwchar/putwchar and the __srget/__swbuf backends.
 */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>

extern int __srget(FILE *);
extern int __swbuf(int, FILE *);

static int first = 1;
static void begin(const char *name) { printf("%s\n    {\"scenario\": \"%s\"", first ? "" : ",", name); first = 0; }
static void end(void) { printf("}"); }
static void hex(const char *k, const char *b, long n) {
  printf(", \"%s\": \"", k); for (long i = 0; i < n; i++) printf("%02x", (unsigned char)b[i]); printf("\"");
}
static char path[64];
static void mk(const char *content, size_t n) {
  strcpy(path, "/tmp/kh-sa-XXXXXX"); int fd = mkstemp(path); write(fd, content, n); close(fd);
}
static void slurp(const char *k) {
  char b[512]; int fd = open(path, O_RDONLY); long n = read(fd, b, sizeof b); close(fd); hex(k, b, n < 0 ? 0 : n);
}

int (*const pgetc)(FILE *) = getc;
int (*const pputc)(int, FILE *) = putc;

int main(void) {
  printf("{\n  \"scenarios\": [");
  { /* getc / putc function forms */
    mk("ab", 2); FILE *f = fopen(path, "r"); int a = pgetc(f), b = pgetc(f), c = pgetc(f), e = feof(f), c2 = pgetc(f); fclose(f);
    begin("getc_basic"); printf(", \"a\": %d, \"b\": %d, \"c\": %d, \"eof\": %d, \"again\": %d", a, b, c, e, c2); end();
    f = fopen(path, "r"); errno = 0; int r = pputc('x', f); int er = errno, fe = ferror(f); fclose(f);
    begin("putc_to_readonly"); printf(", \"rc\": %d, \"errno\": %d, \"ferror\": %d", r, er, fe); end();
    f = fopen(path, "w"); int w1 = pputc(0x141, f), w2 = pputc(-1, f); fclose(f);
    begin("putc_conversion"); printf(", \"w1\": %d, \"w2\": %d", w1, w2); slurp("file"); end(); unlink(path);
  }
  { /* fileno */
    mk("x", 1); FILE *f = fopen(path, "r");
    begin("fileno_std"); printf(", \"in\": %d, \"out\": %d, \"err\": %d, \"opened_gt2\": %d", fileno(stdin), fileno(stdout), fileno(stderr), fileno(f) > 2); end();
    fclose(f); errno = 0; FILE *n = NULL; (void)n;
    begin("fileno_dup"); FILE *g = fdopen(dup(1), "w"); printf(", \"ok\": %d", fileno(g) > 2); fclose(g); end(); unlink(path);
  }
  { /* fseeko / ftello with large offsets */
    mk("0123456789", 10); FILE *f = fopen(path, "r+");
    int r1 = fseeko(f, 5L * 1024 * 1024 * 1024, SEEK_SET); off_t t1 = ftello(f);
    int r2 = fseeko(f, -10, SEEK_END); off_t t2 = ftello(f); int c = fgetc(f);
    errno = 0; int r3 = fseeko(f, -1, SEEK_SET); int e3 = errno; off_t t3 = ftello(f);
    int r4 = fseeko(f, 3, SEEK_SET); int r5 = fseeko(f, 2, SEEK_CUR); off_t t5 = ftello(f); int c5 = fgetc(f);
    errno = 0; int r6 = fseeko(f, 0, 99); int e6 = errno;
    begin("fseeko_ftello"); printf(", \"far\": [%d, %lld], \"end\": [%d, %lld, %d], \"neg\": [%d, %d, %lld], \"cur\": [%d, %d, %lld, %d], \"bad_whence\": [%d, %d]",
      r1, (long long)t1, r2, (long long)t2, c, r3, e3, (long long)t3, r4, r5, (long long)t5, c5, r6, e6); end();
    fseeko(f, 5L * 1024 * 1024 * 1024, SEEK_SET); fputc('Z', f); fflush(f); struct stat st; fstat(fileno(f), &st);
    begin("fseeko_extends"); printf(", \"size\": %lld, \"pos\": %lld", (long long)st.st_size, (long long)ftello(f)); end();
    fclose(f); unlink(path);
  }
  { /* getdelim */
    mk("a,b,,c\nlast", 11); FILE *f = fopen(path, "r"); char *line = NULL; size_t cap = 0; char acc[256]; acc[0] = 0; int cnt = 0; ssize_t n;
    begin("getdelim_comma"); printf(", \"results\": [");
    while ((n = getdelim(&line, &cap, ',', f)) >= 0) { printf("%s[%ld, \"", cnt++ ? ", " : "", (long)n); for (ssize_t i = 0; i < n; i++) printf("%02x", (unsigned char)line[i]); printf("\"]"); }
    printf("], \"final\": %ld, \"cap_ok\": %d, \"eof\": %d", (long)n, cap >= 1, feof(f)); end();
    rewind(f); n = getdelim(&line, &cap, '\0', f);
    begin("getdelim_nul"); printf(", \"n\": %ld", (long)n); hex("data", line, n); end();
    errno = 0; n = getdelim(NULL, &cap, ',', f); int e1 = errno; errno = 0; n = getdelim(&line, NULL, ',', f); int e2 = errno;
    begin("getdelim_bad_args"); printf(", \"null_lineptr\": %d, \"null_n\": %d", e1, e2); end();
    free(line); fclose(f); unlink(path);
    char big[100000]; memset(big, 'q', sizeof big); big[sizeof big - 1] = '\n'; mk(big, sizeof big); f = fopen(path, "r"); line = NULL; cap = 0;
    n = getdelim(&line, &cap, '\n', f);
    begin("getdelim_large"); printf(", \"n\": %ld, \"cap_ge\": %d, \"last\": %d", (long)n, cap >= (size_t)n + 1, line[n - 1]); end();
    free(line); fclose(f); unlink(path);
    mk("", 0); f = fopen(path, "r"); line = NULL; cap = 0; n = getdelim(&line, &cap, '\n', f);
    begin("getdelim_empty_file"); printf(", \"n\": %ld, \"eof\": %d", (long)n, feof(f)); end(); free(line); fclose(f); unlink(path);
  }
  { /* fopen / fdopen / freopen modes */
    const char *modes[] = {"r", "w", "a", "r+", "w+", "a+", "rb", "wb", "r+b", "w+b", "wx", "w+x", "rx", "e", "", "q", "rw", "re", "we", "wxe", "r+x", "ab+", "a+b", "rbb", "ax", "a+x", "wbx", "w+bx", "xw", "r+bx"};
    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) {
      char name[64]; snprintf(name, sizeof name, "fopen_mode_%u_%s", i, modes[i][0] ? modes[i] : "empty");
      mk("data", 4); errno = 0; FILE *f = fopen(path, modes[i]); int e = errno;
      begin(name); printf(", \"ok\": %d, \"errno\": %d", f != NULL, f ? 0 : e);
      if (f) { int fl = fcntl(fileno(f), F_GETFL) & O_ACCMODE; int fd_flags = fcntl(fileno(f), F_GETFD); printf(", \"acc\": %d, \"cloexec\": %d", fl, fd_flags & FD_CLOEXEC); fclose(f); }
      slurp("file"); end(); unlink(path);
    }
    mk("data", 4); int fd = open(path, O_RDONLY);
    errno = 0; FILE *f = fdopen(fd, "w"); begin("fdopen_mode_mismatch"); printf(", \"ok\": %d, \"errno\": %d", f != NULL, f ? 0 : errno); end(); if (f) fclose(f); else close(fd);
    errno = 0; f = fdopen(-1, "r"); begin("fdopen_badfd"); printf(", \"ok\": %d, \"errno\": %d", f != NULL, errno); end();
    fd = open(path, O_RDWR); f = fdopen(fd, "a"); fputs("++", f); fclose(f); begin("fdopen_append"); slurp("file"); end();
    f = fopen(path, "r"); FILE *g = freopen(path, "w", f); fputs("new", g); fclose(g); begin("freopen_truncate"); slurp("file"); end();
    f = fopen(path, "r"); errno = 0; g = freopen("/nonexistent/x", "r", f); begin("freopen_fail"); printf(", \"ok\": %d, \"errno\": %d", g != NULL, errno); end();
    f = fopen(path, "r"); g = freopen(NULL, "r+", f); begin("freopen_null_path"); printf(", \"ok\": %d", g != NULL); if (g) { fputc('N', g); fflush(g); } slurp("file"); end(); if (g) fclose(g);
    unlink(path);
  }
  { /* __srget / __swbuf */
    mk("xyz", 3); FILE *f = fopen(path, "r"); int a = __srget(f); fclose(f);
    mk("", 0); f = fopen(path, "r"); int b = __srget(f);
    begin("srget_direct"); printf(", \"first\": %d, \"empty\": %d, \"eof\": %d", a, b, feof(f)); end(); fclose(f);
    mk("xyz", 3);
    f = fopen(path, "w"); int w = __swbuf('A', f), w2 = __swbuf(0x142, f); fclose(f);
    begin("swbuf_direct"); printf(", \"w\": %d, \"w2\": %d", w, w2); slurp("file"); end(); unlink(path);
  }
  { /* getwchar / putwchar through descriptors 0 and 1 */
    const char *loc[] = {"C", "en_US.UTF-8"};
    for (int l = 0; l < 2; l++) {
      char name[64]; setlocale(LC_ALL, loc[l]);
      mk("\xd0\x9f\xd1\x80\xff!", 7); int save0 = dup(0); int in = open(path, O_RDONLY); dup2(in, 0); close(in);
      wint_t w[5]; int er[5]; for (int k = 0; k < 5; k++) { errno = 0; w[k] = getwchar(); er[k] = errno; }
      snprintf(name, sizeof name, "getwchar_%s", loc[l]);
      begin(name); printf(", \"w\": [%lld, %lld, %lld, %lld, %lld], \"errno\": [%d, %d, %d, %d, %d], \"eof\": %d, \"ferror\": %d", (long long)w[0], (long long)w[1], (long long)w[2], (long long)w[3], (long long)w[4], er[0], er[1], er[2], er[3], er[4], feof(stdin), ferror(stdin)); end();
      dup2(save0, 0); close(save0); clearerr(stdin); unlink(path);
      mk("", 0); fflush(stdout); int save1 = dup(1); int out = open(path, O_WRONLY); dup2(out, 1); close(out);
      wint_t r1 = putwchar(L'A'), r2 = putwchar(0x41f), r3 = putwchar(0x1F600); errno = 0; wint_t r4 = putwchar(0x110000 + 5); int e4 = errno; fflush(stdout);
      int fe = ferror(stdout); dup2(save1, 1); close(save1); clearerr(stdout); (void)fe;
      snprintf(name, sizeof name, "putwchar_%s", loc[l]);
      begin(name); printf(", \"rc\": [%lld, %lld, %lld, %lld], \"errno\": %d, \"ferror\": %d", (long long)r1, (long long)r2, (long long)r3, (long long)r4, e4, ferror(stdout)); slurp("file"); end(); unlink(path);
    }
    setlocale(LC_ALL, "C");
  }
  printf("\n  ]\n}\n");
  return 0;
}
