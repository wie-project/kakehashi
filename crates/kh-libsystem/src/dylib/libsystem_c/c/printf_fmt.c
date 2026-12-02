/* Minimal freestanding *printf for Darwin curl/git G1–G3 (kh-libsystem).
 * Linked into libkh_libsystem.dylib via build.rs (cc).
 * Supports %s %d %i %u %o %x %X %c %p %% , width/0-pad, and precision
 * including %.*s / %*s (git pathspec / prefix_path / tree "%o %s").
 *
 * Why C (not Rust): stable Rust has no c_variadic; curl/git import snprintf /
 * fprintf with `...`. This file is freestanding (-ffreestanding) and only
 * calls Rust exports write / fileno / _exit — not host libc bodies.
 */

/* clangd/Zed: we intentionally redeclare printf-family without <stdio.h>. */
#pragma clang diagnostic ignored "-Wbuiltin-requires-header"

typedef unsigned long size_t;
typedef long ssize_t;
typedef int int32_t;
typedef long long int64_t;
typedef unsigned long long uint64_t;
typedef __builtin_va_list va_list;
#define va_start __builtin_va_start
#define va_arg __builtin_va_arg
#define va_end __builtin_va_end
#define va_copy __builtin_va_copy

extern ssize_t write(int fd, const void *buf, size_t nbyte);
extern int fileno(void *stream);

static void push_byte(char *dst, size_t cap, size_t *out_len, unsigned char b) {
  if (dst && cap > 0) {
    size_t idx = *out_len;
    if (idx + 1 < cap)
      dst[idx] = (char)b;
  }
  *out_len = *out_len + 1;
}

static void push_u64(char *dst, size_t cap, size_t *out_len, uint64_t v,
                     size_t width, int zero_pad, unsigned base, int upper) {
  char buf[32];
  size_t n = 0;
  if (v == 0) {
    buf[0] = '0';
    n = 1;
  } else {
    while (v > 0 && n < sizeof(buf)) {
      unsigned d = (unsigned)(v % base);
      if (d < 10)
        buf[n++] = (char)('0' + d);
      else
        buf[n++] = (char)((upper ? 'A' : 'a') + (d - 10));
      v /= base;
    }
  }
  size_t pad = width > n ? width - n : 0;
  unsigned char pad_byte = zero_pad ? '0' : ' ';
  for (size_t i = 0; i < pad; i++)
    push_byte(dst, cap, out_len, pad_byte);
  while (n > 0) {
    n--;
    push_byte(dst, cap, out_len, (unsigned char)buf[n]);
  }
}

static void push_i64(char *dst, size_t cap, size_t *out_len, int64_t v,
                     size_t width, int zero_pad) {
  if (v < 0) {
    push_byte(dst, cap, out_len, '-');
    push_u64(dst, cap, out_len, (uint64_t)(-v), width > 0 ? width - 1 : 0,
             zero_pad, 10, 0);
  } else {
    push_u64(dst, cap, out_len, (uint64_t)v, width, zero_pad, 10, 0);
  }
}

static size_t c_strlen(const char *s) {
  size_t n = 0;
  if (!s)
    return 0;
  while (s[n])
    n++;
  return n;
}

static int vsnprintf_impl(char *dst, size_t cap, const char *fmt, va_list ap) {
  size_t out_len = 0;
  size_t i = 0;
  if (!fmt)
    return -1;
  while (fmt[i]) {
    char ch = fmt[i++];
    if (ch != '%') {
      push_byte(dst, cap, &out_len, (unsigned char)ch);
      continue;
    }
    int zero_pad = 0;
    int left_just = 0;
    size_t width = 0;
    int prec = -1; /* -1 = unspecified */
    for (;;) {
      char f = fmt[i];
      if (f == '0') {
        zero_pad = 1;
        i++;
        continue;
      }
      if (f == '-') {
        left_just = 1;
        i++;
        continue;
      }
      if (f == '+' || f == ' ' || f == '#') {
        i++;
        continue;
      }
      break;
    }
    if (fmt[i] == '*') {
      /* %*s / %*d — width from next int arg */
      int w = va_arg(ap, int);
      if (w < 0)
        w = 0;
      width = (size_t)w;
      i++;
    } else {
      while (fmt[i] >= '0' && fmt[i] <= '9') {
        width = width * 10 + (size_t)(fmt[i] - '0');
        i++;
      }
    }
    if (fmt[i] == '.') {
      i++;
      if (fmt[i] == '*') {
        /* %.*s — precision from next int arg (critical for git prefix_path) */
        prec = va_arg(ap, int);
        if (prec < 0)
          prec = -1;
        i++;
      } else {
        prec = 0;
        while (fmt[i] >= '0' && fmt[i] <= '9') {
          prec = prec * 10 + (fmt[i] - '0');
          i++;
        }
      }
    }
    int long_mod = 0;
    for (;;) {
      char m = fmt[i];
      if (m == 'l') {
        long_mod = long_mod < 2 ? long_mod + 1 : 2;
        i++;
        continue;
      }
      /* BSD `q` = quad (long long) — CLT `ar` archive headers use %-10qd. */
      if (m == 'q') {
        long_mod = 2;
        i++;
        continue;
      }
      if (m == 'z' || m == 't' || m == 'h' || m == 'j') {
        if (m == 'z')
          long_mod = 3;
        i++;
        continue;
      }
      break;
    }
    char spec = fmt[i];
    if (!spec)
      break;
    i++;
    if (spec == '%') {
      push_byte(dst, cap, &out_len, '%');
    } else if (spec == 'c') {
      int c = va_arg(ap, int);
      push_byte(dst, cap, &out_len, (unsigned char)(c & 0xff));
    } else if (spec == 's') {
      const char *s = va_arg(ap, const char *);
      if (!s)
        s = "(null)";
      size_t n = c_strlen(s);
      if (prec >= 0 && (size_t)prec < n)
        n = (size_t)prec;
      size_t pad = width > n ? width - n : 0;
      /* right-justify (default): pad before; left (`%-`): pad after — ar headers */
      if (!left_just) {
        for (size_t p = 0; p < pad; p++)
          push_byte(dst, cap, &out_len, ' ');
      }
      for (size_t k = 0; k < n; k++)
        push_byte(dst, cap, &out_len, (unsigned char)s[k]);
      if (left_just) {
        for (size_t p = 0; p < pad; p++)
          push_byte(dst, cap, &out_len, ' ');
      }
    } else if (spec == 'd' || spec == 'i') {
      int64_t v;
      if (long_mod >= 2)
        v = va_arg(ap, long long);
      else if (long_mod == 1)
        v = va_arg(ap, long);
      else
        v = va_arg(ap, int);
      /* ar uses %-12ld etc.; left-just with spaces when `-` set */
      if (left_just && width > 0)
        zero_pad = 0;
      push_i64(dst, cap, &out_len, v, left_just ? 0 : width, zero_pad);
      if (left_just && width > 0) {
        size_t used = (v < 0) ? 1 : 0;
        uint64_t t = v < 0 ? (uint64_t)(-(v + 1)) + 1 : (uint64_t)v;
        if (t == 0)
          used++;
        while (t > 0) {
          used++;
          t /= 10;
        }
        if (width > used) {
          size_t p = width - used;
          for (size_t k = 0; k < p; k++)
            push_byte(dst, cap, &out_len, ' ');
        }
      }
    } else if (spec == 'u') {
      uint64_t v;
      if (long_mod >= 2)
        v = va_arg(ap, unsigned long long);
      else if (long_mod == 1 || long_mod == 3)
        v = va_arg(ap, unsigned long);
      else
        v = va_arg(ap, unsigned);
      push_u64(dst, cap, &out_len, v, left_just ? 0 : width, zero_pad, 10, 0);
      if (left_just && width > 0) {
        size_t used = 0;
        uint64_t t = v;
        if (t == 0)
          used = 1;
        while (t > 0) {
          used++;
          t /= 10;
        }
        if (width > used)
          for (size_t k = 0; k < width - used; k++)
            push_byte(dst, cap, &out_len, ' ');
      }
    } else if (spec == 'o') {
      /* Octal — git tree entries: strbuf_addf("%o %s%c", mode, path, 0) */
      uint64_t v;
      if (long_mod >= 2)
        v = va_arg(ap, unsigned long long);
      else if (long_mod == 1 || long_mod == 3)
        v = va_arg(ap, unsigned long);
      else
        v = va_arg(ap, unsigned);
      push_u64(dst, cap, &out_len, v, left_just ? 0 : width, zero_pad, 8, 0);
      if (left_just && width > 0) {
        size_t used = 0;
        uint64_t t = v;
        if (t == 0)
          used = 1;
        while (t > 0) {
          used++;
          t /= 8;
        }
        if (width > used)
          for (size_t k = 0; k < width - used; k++)
            push_byte(dst, cap, &out_len, ' ');
      }
    } else if (spec == 'x' || spec == 'X') {
      uint64_t v;
      if (long_mod >= 2)
        v = va_arg(ap, unsigned long long);
      else if (long_mod == 1 || long_mod == 3)
        v = va_arg(ap, unsigned long);
      else
        v = va_arg(ap, unsigned);
      push_u64(dst, cap, &out_len, v, left_just ? 0 : width, zero_pad, 16,
               spec == 'X');
      if (left_just && width > 0) {
        size_t used = 0;
        uint64_t t = v;
        if (t == 0)
          used = 1;
        while (t > 0) {
          used++;
          t /= 16;
        }
        if (width > used)
          for (size_t k = 0; k < width - used; k++)
            push_byte(dst, cap, &out_len, ' ');
      }
    } else if (spec == 'p') {
      void *p = va_arg(ap, void *);
      push_byte(dst, cap, &out_len, '0');
      push_byte(dst, cap, &out_len, 'x');
      push_u64(dst, cap, &out_len, (uint64_t)(size_t)p, 0, 0, 16, 0);
    } else {
      push_byte(dst, cap, &out_len, '%');
      push_byte(dst, cap, &out_len, (unsigned char)spec);
    }
  }
  if (dst && cap > 0) {
    size_t term = out_len < cap - 1 ? out_len : cap - 1;
    dst[term] = 0;
  }
  return (int)out_len;
}

int vsnprintf(char *dst, size_t cap, const char *fmt, va_list ap) {
  return vsnprintf_impl(dst, cap, fmt, ap);
}

int snprintf(char *dst, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf_impl(dst, cap, fmt, ap);
  va_end(ap);
  return n;
}

int __snprintf_chk(char *dst, size_t cap, int flag, size_t slen,
                   const char *fmt, ...) {
  (void)flag;
  (void)slen;
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf_impl(dst, cap, fmt, ap);
  va_end(ap);
  return n;
}

int __vsnprintf_chk(char *dst, size_t cap, int flag, size_t slen,
                    const char *fmt, va_list ap) {
  (void)flag;
  (void)slen;
  return vsnprintf_impl(dst, cap, fmt, ap);
}

/* Fortify `__sprintf_chk` — CLT `ar` / archive tools (trace-first). */
int __vsprintf_chk(char *dst, int flag, size_t slen, const char *fmt,
                   va_list ap) {
  (void)flag;
  size_t cap = slen;
  if (cap == 0)
    cap = (size_t)-1 / 2;
  return vsnprintf_impl(dst, cap, fmt, ap);
}

int __sprintf_chk(char *dst, int flag, size_t slen, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = __vsprintf_chk(dst, flag, slen, fmt, ap);
  va_end(ap);
  return n;
}

int vfprintf(void *stream, const char *fmt, va_list ap) {
  char buf[4096];
  int n = vsnprintf_impl(buf, sizeof(buf), fmt, ap);
  if (n < 0)
    return -1;
  size_t len = (size_t)n;
  if (len >= sizeof(buf))
    len = sizeof(buf) - 1;
  int fd = fileno(stream);
  if (fd < 0)
    return -1;
  ssize_t w = write(fd, buf, len);
  if (w < 0)
    return -1;
  return (int)w;
}

int fprintf(void *stream, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vfprintf(stream, fmt, ap);
  va_end(ap);
  return n;
}

/* Apple git --version: printf("git version %s\n", git_version_string); */
int printf(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  char buf[4096];
  int n = vsnprintf_impl(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0)
    return -1;
  size_t len = (size_t)n;
  if (len >= sizeof(buf))
    len = sizeof(buf) - 1;
  ssize_t w = write(1, buf, len);
  if (w < 0)
    return -1;
  return (int)w;
}

int vprintf(const char *fmt, va_list ap) {
  char buf[4096];
  int n = vsnprintf_impl(buf, sizeof(buf), fmt, ap);
  if (n < 0)
    return -1;
  size_t len = (size_t)n;
  if (len >= sizeof(buf))
    len = sizeof(buf) - 1;
  ssize_t w = write(1, buf, len);
  if (w < 0)
    return -1;
  return (int)w;
}

/* sprintf / asprintf — ld-classic and clang diagnostics (G4). */
extern void *malloc(size_t);
extern void free(void *);

int vsprintf(char *dst, const char *fmt, va_list ap) {
  /* Unbounded write; caller must size correctly (classic sprintf contract). */
  return vsnprintf_impl(dst, (size_t)-1 / 2, fmt, ap);
}

int sprintf(char *dst, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsprintf(dst, fmt, ap);
  va_end(ap);
  return n;
}

int vasprintf(char **ret, const char *fmt, va_list ap) {
  if (!ret)
    return -1;
  *ret = 0;
  char stack[4096];
  va_list ap2;
  va_copy(ap2, ap);
  int n = vsnprintf_impl(stack, sizeof(stack), fmt, ap2);
  va_end(ap2);
  if (n < 0)
    return -1;
  size_t need = (size_t)n + 1;
  char *p = (char *)malloc(need);
  if (!p)
    return -1;
  if ((size_t)n < sizeof(stack)) {
    size_t i;
    for (i = 0; i < need; i++)
      p[i] = stack[i];
  } else {
    int n2 = vsnprintf_impl(p, need, fmt, ap);
    if (n2 < 0) {
      free(p);
      return -1;
    }
  }
  *ret = p;
  return n;
}

int asprintf(char **ret, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vasprintf(ret, fmt, ap);
  va_end(ap);
  return n;
}

int putchar(int c) {
  unsigned char b = (unsigned char)(c & 0xff);
  if (write(1, &b, 1) < 0)
    return -1;
  return c & 0xff;
}

void __assert_rtn(const char *func, const char *file, int line,
                  const char *expr) {
  (void)func;
  (void)file;
  (void)line;
  (void)expr;
  const char msg[] = "[kh-libsystem] __assert_rtn\n";
  (void)write(2, msg, sizeof(msg) - 1);
  /* exit via guest _exit if linked; else spin */
  extern void _exit(int) __attribute__((noreturn));
  _exit(134);
}

/* ── BSD err/warn family (CLT `ar` / `ranlib`; public man err(3)) ─────────── */
extern void _exit(int) __attribute__((noreturn));
extern int *__error(void);

static void err_write(const char *pfx, const char *fmt, va_list ap, int with_errno) {
  char buf[1024];
  size_t n = 0;
  const char *p = pfx ? pfx : "tool";
  while (*p && n + 1 < sizeof(buf))
    buf[n++] = *p++;
  if (fmt && *fmt) {
    if (n + 2 < sizeof(buf)) {
      buf[n++] = ':';
      buf[n++] = ' ';
    }
    int m = vsnprintf_impl(buf + n, sizeof(buf) - n, fmt, ap);
    if (m > 0) {
      size_t add = (size_t)m;
      if (add >= sizeof(buf) - n)
        add = sizeof(buf) - n - 1;
      n += add;
    }
  }
  if (with_errno) {
    int *ep = __error();
    int e = ep ? *ep : 0;
    const char *es = "error";
    /* Soft short errno tag (no full strerror table yet). */
    if (e == 2)
      es = "No such file or directory";
    else if (e == 13)
      es = "Permission denied";
    else if (e == 17)
      es = "File exists";
    else if (e == 22)
      es = "Invalid argument";
    if (n + 2 < sizeof(buf)) {
      buf[n++] = ':';
      buf[n++] = ' ';
    }
    while (*es && n + 1 < sizeof(buf))
      buf[n++] = *es++;
  }
  if (n + 1 < sizeof(buf))
    buf[n++] = '\n';
  (void)write(2, buf, n);
}

void vwarn(const char *fmt, va_list ap) { err_write("ar", fmt, ap, 1); }
void vwarnx(const char *fmt, va_list ap) { err_write("ar", fmt, ap, 0); }

void warn(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vwarn(fmt, ap);
  va_end(ap);
}

void warnx(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vwarnx(fmt, ap);
  va_end(ap);
}

void verr(int eval, const char *fmt, va_list ap) {
  err_write("ar", fmt, ap, 1);
  _exit(eval);
}

void verrx(int eval, const char *fmt, va_list ap) {
  err_write("ar", fmt, ap, 0);
  _exit(eval);
}

void err(int eval, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  verr(eval, fmt, ap);
  va_end(ap);
  _exit(eval);
}

void errx(int eval, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  verrx(eval, fmt, ap);
  va_end(ap);
  _exit(eval);
}

/* ── Apple `_simple_vsprintf` (modern ld mach_o::Error) ─────────────────────
 *
 * Soft handle layout (must match extra_stubs.rs):
 *   struct { char *buf; size_t cap; size_t len; }  — 3× pointer-sized words.
 *
 * `_simple_salloc` / `_simple_string` / `_simple_sfree` live in Rust; this C
 * body formats with the same `vsnprintf_impl` used by fprintf so `va_list`
 * ABI matches Apple arm64 (Error C1 passes a stack va_list into here).
 */
int _simple_vsprintf(void *h, const char *fmt, va_list ap) {
  if (!h || !fmt)
    return -1;
  char stack[4096];
  int n = vsnprintf_impl(stack, sizeof(stack), fmt, ap);
  if (n < 0)
    return -1;
  size_t add = (size_t)n;
  if (add >= sizeof(stack))
    add = sizeof(stack) - 1;

  size_t *words = (size_t *)h;
  char *buf = (char *)words[0];
  size_t cap = words[1];
  size_t len = words[2];
  size_t need = len + add + 1;
  if (need > cap) {
    size_t ncap = cap < 64 ? 64 : cap;
    while (ncap < need) {
      size_t next = ncap * 2;
      if (next < ncap) {
        ncap = need;
        break;
      }
      ncap = next;
    }
    char *nbuf = (char *)malloc(ncap);
    if (!nbuf)
      return -1;
    if (buf && len > 0) {
      size_t i;
      for (i = 0; i < len; i++)
        nbuf[i] = buf[i];
    }
    if (buf)
      free(buf);
    buf = nbuf;
    cap = ncap;
    words[0] = (size_t)buf;
    words[1] = cap;
  }
  if (!buf)
    return -1;
  {
    size_t i;
    for (i = 0; i < add; i++)
      buf[len + i] = stack[i];
  }
  len += add;
  buf[len] = 0;
  words[2] = len;
  return n;
}

/* ── sscanf / vsscanf (Apple arm64 va_list — Rust fixed-arg ABI was wrong) ──
 *
 * Observed: modern `ld` `-flto` parses platform versions via sscanf
 * ("%u.%u.%u"). The Rust soft sscanf took a0..a3 as fixed args; the C
 * caller uses true variadic ABI → wrong outs / n=0 → version string
 * '15.0.\x18\x03' / "malformed version number".
 */
static int is_space_c(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

extern double strtod(const char *, char **);

static int digit_val(int c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return 99;
}

static int lower_c(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

enum { LEN_HH, LEN_H, LEN_NONE, LEN_L, LEN_LL, LEN_BIGL };

/* Does scanset `set` (the text after '[', up to the closing ']') contain c? */
static int in_scanset(const char *set, int neg, int c) {
  int hit = 0;
  size_t k = 0;
  if (set[k] == ']')
    k++; /* leading ']' is literal; handled by caller advancing past it */
  (void)k;
  for (size_t p = 0; set[p] && !(set[p] == ']' && p > 0); p++) {
    if (set[p + 1] == '-' && set[p + 2] && set[p + 2] != ']') {
      if ((unsigned char)c >= (unsigned char)set[p] && (unsigned char)c <= (unsigned char)set[p + 2])
        hit = 1;
      p += 2;
    } else if ((unsigned char)set[p] == (unsigned char)c) {
      hit = 1;
    }
  }
  return neg ? !hit : hit;
}

static void store_int(void *p, int len, unsigned long long v) {
  switch (len) {
  case LEN_HH: *(unsigned char *)p = (unsigned char)v; break;
  case LEN_H: *(unsigned short *)p = (unsigned short)v; break;
  case LEN_NONE: *(unsigned *)p = (unsigned)v; break;
  default: *(unsigned long long *)p = v; break;
  }
}

static int vsscanf_impl(const char *s, const char *fmt, va_list ap) {
  size_t si = 0;
  int assigned = 0;
  if (!s || !fmt)
    return -1;
  for (;;) {
    unsigned char f = (unsigned char)*fmt;
    int suppress = 0, len = LEN_NONE;
    size_t width = 0, rem;
    unsigned char spec;
    if (f == 0)
      break;
    if (is_space_c(f)) {
      while (is_space_c((unsigned char)*fmt))
        fmt++;
      while (is_space_c((unsigned char)s[si]))
        si++;
      continue;
    }
    if (f != '%') {
      if (s[si] == 0)
        goto input_fail;
      if ((unsigned char)s[si] != f)
        break;
      si++;
      fmt++;
      continue;
    }
    fmt++;
    if (*fmt == '*') {
      suppress = 1;
      fmt++;
    }
    while (*fmt >= '0' && *fmt <= '9')
      width = width * 10 + (size_t)(*fmt++ - '0');
    if (*fmt == 'h') {
      fmt++;
      len = LEN_H;
      if (*fmt == 'h') { fmt++; len = LEN_HH; }
    } else if (*fmt == 'l') {
      fmt++;
      len = LEN_L;
      if (*fmt == 'l') { fmt++; len = LEN_LL; }
    } else if (*fmt == 'L') {
      fmt++;
      len = LEN_BIGL;
    } else if (*fmt == 'z' || *fmt == 't' || *fmt == 'j' || *fmt == 'q') {
      fmt++;
      len = LEN_LL;
    }
    spec = (unsigned char)*fmt;
    if (spec == 0)
      break;
    fmt++;
    rem = width ? width : (size_t)-1;

    if (spec == '%') {
      while (is_space_c((unsigned char)s[si]))
        si++;
      if (s[si] == 0)
        goto input_fail;
      if (s[si] != '%')
        break;
      si++;
      continue;
    }
    if (spec == 'n') {
      if (!suppress)
        store_int(va_arg(ap, void *), len, (unsigned long long)si);
      continue;
    }
    if (spec == '[') {
      int neg = 0;
      const char *set;
      size_t n = 0;
      char *dst;
      if (*fmt == '^') { neg = 1; fmt++; }
      set = fmt;
      if (*fmt == ']') fmt++;
      while (*fmt && *fmt != ']')
        fmt++;
      if (*fmt == ']')
        fmt++;
      dst = suppress ? 0 : va_arg(ap, char *);
      if (s[si] == 0)
        goto input_fail;
      while (s[si] && n < rem && in_scanset(set, neg, (unsigned char)s[si])) {
        if (dst) dst[n] = s[si];
        n++;
        si++;
      }
      if (n == 0)
        break;
      if (dst) { dst[n] = 0; assigned++; }
      continue;
    }
    if (spec == 'c') {
      char *dst = suppress ? 0 : va_arg(ap, char *);
      size_t want = width ? width : 1, n;
      for (n = 0; n < want; n++)
        if (s[si + n] == 0)
          break;
      if (n == 0)
        goto input_fail;
      if (n < want)
        break;
      if (dst) {
        for (n = 0; n < want; n++)
          dst[n] = s[si + n];
        assigned++;
      }
      si += want;
      continue;
    }

    while (is_space_c((unsigned char)s[si]))
      si++;
    if (s[si] == 0)
      goto input_fail;

    if (spec == 's') {
      char *dst = suppress ? 0 : va_arg(ap, char *);
      size_t n = 0;
      while (s[si] && !is_space_c((unsigned char)s[si]) && n < rem) {
        if (dst) dst[n] = s[si];
        n++;
        si++;
      }
      if (dst) { dst[n] = 0; assigned++; }
      continue;
    }

    if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'o' || spec == 'x' || spec == 'X' ||
        spec == 'p') {
      int base = spec == 'o' ? 8 : (spec == 'x' || spec == 'X' || spec == 'p') ? 16 : spec == 'i' ? 0 : 10;
      int neg = 0, any = 0;
      unsigned long long acc = 0;
      size_t used = 0;
      if (rem && (s[si] == '-' || s[si] == '+')) {
        neg = s[si] == '-';
        si++;
        used++;
      }
      if (used < rem && s[si] == '0' && (base == 0 || base == 16) && lower_c(s[si + 1]) == 'x' &&
          digit_val((unsigned char)s[si + 2]) < 16 && used + 2 < rem + 0) {
        si += 2;
        used += 2;
        base = 16;
      } else if (base == 0) {
        base = (s[si] == '0') ? 8 : 10;
      }
      while (used < rem && s[si] && digit_val((unsigned char)s[si]) < base) {
        acc = acc * (unsigned)base + (unsigned)digit_val((unsigned char)s[si]);
        si++;
        used++;
        any = 1;
      }
      if (!any)
        break;
      if (neg)
        acc = (unsigned long long)(-(long long)acc);
      if (!suppress) {
        void *p = va_arg(ap, void *);
        if (spec == 'p')
          *(unsigned long long *)p = acc;
        else
          store_int(p, len, acc);
        assigned++;
      }
      continue;
    }

    if (spec == 'e' || spec == 'E' || spec == 'f' || spec == 'F' || spec == 'g' || spec == 'G' ||
        spec == 'a' || spec == 'A') {
      char tmp[128];
      size_t n = 0, used = 0;
      int digits = 0;
      char *end;
      double v;
#define TAKE() (tmp[n++] = s[si++], used++)
#define MORE() (used < rem && s[si] && n < sizeof tmp - 1)
      if (MORE() && (s[si] == '-' || s[si] == '+'))
        TAKE();
      if (MORE() && lower_c(s[si]) == 'i' && lower_c(s[si + 1]) == 'n' && lower_c(s[si + 2]) == 'f') {
        TAKE(); TAKE(); TAKE();
        digits = 1;
      } else if (MORE() && lower_c(s[si]) == 'n' && lower_c(s[si + 1]) == 'a' && lower_c(s[si + 2]) == 'n') {
        TAKE(); TAKE(); TAKE();
        digits = 1;
      } else {
        while (MORE() && s[si] >= '0' && s[si] <= '9') { TAKE(); digits = 1; }
        if (MORE() && s[si] == '.') {
          TAKE();
          while (MORE() && s[si] >= '0' && s[si] <= '9') { TAKE(); digits = 1; }
        }
        if (digits && MORE() && lower_c(s[si]) == 'e') {
          size_t save_n = n, save_si = si, save_used = used;
          int edig = 0;
          TAKE();
          if (MORE() && (s[si] == '-' || s[si] == '+'))
            TAKE();
          while (MORE() && s[si] >= '0' && s[si] <= '9') { TAKE(); edig = 1; }
          if (!edig) { n = save_n; si = save_si; used = save_used; }
        }
      }
#undef TAKE
#undef MORE
      if (!digits)
        break;
      tmp[n] = 0;
      v = strtod(tmp, &end);
      if (!suppress) {
        void *p = va_arg(ap, void *);
        if (len == LEN_L || len == LEN_BIGL || len == LEN_LL)
          *(double *)p = v;
        else
          *(float *)p = (float)v;
        assigned++;
      }
      continue;
    }
    /* unsupported conversion */
    break;
  }
  return assigned;
input_fail:
  return assigned ? assigned : -1;
}

int vsscanf(const char *s, const char *fmt, va_list ap) {
  return vsscanf_impl(s, fmt, ap);
}

int sscanf(const char *s, const char *fmt, ...) {
  va_list ap;
  int n;
  va_start(ap, fmt);
  n = vsscanf_impl(s, fmt, ap);
  va_end(ap);
  return n;
}
