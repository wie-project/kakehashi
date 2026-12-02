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
typedef unsigned int uint32_t;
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

static size_t c_strlen(const char *s) {
  size_t n = 0;
  if (!s)
    return 0;
  while (s[n])
    n++;
  return n;
}

/* ── exact binary64 → decimal digits (base-1e9 bignum) ───────────────────────
 * |v| = m·2^e. e >= 0: digits of m·2^e. e < 0: digits of m·5^k with the decimal
 * point k places from the right (m/2^k = m·5^k/10^k). Exact, so %f/%e/%g round
 * correctly (half-to-even on the true value) for every double, denormals too.
 */
#define BN_LIMBS 180
#define BN_BASE 1000000000u
typedef struct {
  uint32_t d[BN_LIMBS]; /* little endian, base 1e9 */
  int n;
} bn_t;

static void bn_mul_small(bn_t *a, uint32_t m) {
  uint64_t carry = 0;
  for (int i = 0; i < a->n; i++) {
    uint64_t t = (uint64_t)a->d[i] * m + carry;
    a->d[i] = (uint32_t)(t % BN_BASE);
    carry = t / BN_BASE;
  }
  while (carry && a->n < BN_LIMBS) {
    a->d[a->n++] = (uint32_t)(carry % BN_BASE);
    carry /= BN_BASE;
  }
}

/* Digits of |v| (finite, may be 0) into D (>= 800 bytes, no NUL); returns the
 * digit count, *pt = digits before the decimal point (may be <= 0 or > count). */
static int dec_digits(double v, char *D, int *pt) {
  union { double d; uint64_t u; } x;
  x.d = v;
  uint64_t frac = x.u & 0xfffffffffffffULL;
  int ex = (int)((x.u >> 52) & 0x7ff);
  uint64_t m;
  int e;
  bn_t a;
  int k = 0;
  if (ex == 0) {
    m = frac;
    e = -1074;
  } else {
    m = frac | (1ULL << 52);
    e = ex - 1075;
  }
  if (m == 0) {
    D[0] = '0';
    *pt = 1;
    return 1;
  }
  a.n = 0;
  while (m) {
    a.d[a.n++] = (uint32_t)(m % BN_BASE);
    m /= BN_BASE;
  }
  if (e >= 0) {
    while (e >= 29) {
      bn_mul_small(&a, 1u << 29);
      e -= 29;
    }
    if (e)
      bn_mul_small(&a, 1u << e);
  } else {
    int r = -e;
    k = r;
    while (r >= 13) {
      bn_mul_small(&a, 1220703125u); /* 5^13 */
      r -= 13;
    }
    while (r > 0) {
      bn_mul_small(&a, 5u);
      r--;
    }
  }
  int len = 0;
  {
    uint32_t top = a.d[a.n - 1];
    char t[10];
    int tn = 0;
    while (top) {
      t[tn++] = (char)('0' + top % 10);
      top /= 10;
    }
    while (tn)
      D[len++] = t[--tn];
    for (int i = a.n - 2; i >= 0; i--) {
      uint32_t limb = a.d[i];
      for (int p = 8; p >= 0; p--) {
        D[len + p] = (char)('0' + limb % 10);
        limb /= 10;
      }
      len += 9;
    }
  }
  *pt = len - k;
  return len;
}

/* Round digit string b[0..*len) to `keep` leading digits (half to even on the
 * exact value). Returns 1 if a carry added a new leading digit. */
static int round_digits(char *b, int *len, int keep) {
  int up = 0;
  if (keep >= *len)
    return 0;
  if (b[keep] > '5') {
    up = 1;
  } else if (b[keep] == '5') {
    int rest = 0;
    for (int j = keep + 1; j < *len; j++)
      if (b[j] != '0') {
        rest = 1;
        break;
      }
    up = rest ? 1 : (keep > 0 ? ((b[keep - 1] - '0') & 1) : 0);
  }
  *len = keep;
  if (up) {
    int j = keep - 1;
    while (j >= 0) {
      if (b[j] == '9') {
        b[j] = '0';
        j--;
      } else {
        b[j]++;
        break;
      }
    }
    if (j < 0) {
      for (int q = *len; q > 0; q--)
        b[q] = b[q - 1];
      b[0] = '1';
      (*len)++;
      return 1;
    }
  }
  return 0;
}

#define FLT_BUF 2400
#define FLT_PREC_MAX 1100

/* %f body (no sign) into out; returns length. */
static int fmt_f(char *out, double v, int prec, int alt) {
  char D[900];
  static const char zeros[1] = {'0'};
  (void)zeros;
  char buf[FLT_BUF];
  int pt, n = dec_digits(v, D, &pt);
  int len = 0, ipos, o = 0;
  if (prec > FLT_PREC_MAX)
    prec = FLT_PREC_MAX;
  if (pt <= 0) {
    buf[len++] = '0';
    for (int z = 0; z < -pt && len < FLT_BUF - 900; z++)
      buf[len++] = '0';
    ipos = 1;
    for (int q = 0; q < n; q++)
      buf[len++] = D[q];
  } else {
    for (int q = 0; q < n; q++)
      buf[len++] = D[q];
    for (int z = n; z < pt; z++)
      buf[len++] = '0';
    ipos = pt;
  }
  if (len > ipos + prec) {
    if (round_digits(buf, &len, ipos + prec))
      ipos++;
  }
  while (len < ipos + prec)
    buf[len++] = '0';
  for (int q = 0; q < ipos; q++)
    out[o++] = buf[q];
  if (prec > 0 || alt)
    out[o++] = '.';
  for (int q = ipos; q < ipos + prec; q++)
    out[o++] = buf[q];
  return o;
}

/* %e body; `upper` selects 'E'. Writes sig digits, '.', exponent. */
static int fmt_e(char *out, double v, int prec, int alt, int upper) {
  char D[900];
  int pt, n = dec_digits(v, D, &pt);
  int e10 = pt - 1, o = 0, keep, zero = (n == 1 && D[0] == '0');
  if (prec > FLT_PREC_MAX)
    prec = FLT_PREC_MAX;
  keep = prec + 1;
  if (zero)
    e10 = 0;
  if (n > keep) {
    if (round_digits(D, &n, keep)) {
      e10++;
      n = keep; /* "1000…": drop the extra digit */
    }
  }
  while (n < keep)
    D[n++] = '0';
  out[o++] = D[0];
  if (prec > 0 || alt)
    out[o++] = '.';
  for (int q = 1; q < keep; q++)
    out[o++] = D[q];
  out[o++] = upper ? 'E' : 'e';
  out[o++] = e10 < 0 ? '-' : '+';
  if (e10 < 0)
    e10 = -e10;
  if (e10 >= 100)
    out[o++] = (char)('0' + e10 / 100);
  out[o++] = (char)('0' + (e10 / 10) % 10);
  out[o++] = (char)('0' + e10 % 10);
  return o;
}

static int fmt_g(char *out, double v, int prec, int alt, int upper) {
  char D[900];
  int pt, n = dec_digits(v, D, &pt), P = prec < 0 ? 6 : (prec == 0 ? 1 : prec);
  int X = pt - 1, o, zero = (n == 1 && D[0] == '0');
  if (P > FLT_PREC_MAX)
    P = FLT_PREC_MAX;
  if (zero)
    X = 0;
  else if (n > P && round_digits(D, &n, P))
    X++;
  if (X < -4 || X >= P)
    o = fmt_e(out, v, P - 1, alt, upper);
  else
    o = fmt_f(out, v, P - 1 - X, alt);
  if (!alt) {
    int epos = o, dot = -1;
    for (int q = 0; q < o; q++) {
      if (out[q] == '.')
        dot = q;
      if (out[q] == 'e' || out[q] == 'E') {
        epos = q;
        break;
      }
    }
    if (dot >= 0) {
      int end = epos;
      while (end > dot + 1 && out[end - 1] == '0')
        end--;
      if (end == dot + 1)
        end = dot; /* drop the point too */
      for (int q = epos; q < o; q++)
        out[end + (q - epos)] = out[q];
      o = end + (o - epos);
    }
  }
  return o;
}

static int fmt_a(char *out, double v, int upper) {
  union { double d; uint64_t u; } x;
  x.d = v;
  uint64_t frac = x.u & 0xfffffffffffffULL;
  int ex = (int)((x.u >> 52) & 0x7ff), e, o = 0;
  const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
  out[o++] = '0';
  out[o++] = upper ? 'X' : 'x';
  if (ex == 0 && frac == 0) {
    out[o++] = '0';
    e = 0;
  } else {
    out[o++] = ex == 0 ? '0' : '1';
    e = ex == 0 ? -1022 : ex - 1023;
    if (frac) {
      int last = 12;
      while (last >= 0 && ((frac >> (4 * (12 - last))) & 0xf) == 0)
        last--;
      out[o++] = '.';
      for (int q = 0; q <= last; q++)
        out[o++] = hex[(frac >> (4 * (12 - q))) & 0xf];
    }
  }
  out[o++] = upper ? 'P' : 'p';
  out[o++] = e < 0 ? '-' : '+';
  if (e < 0)
    e = -e;
  if (e >= 1000)
    out[o++] = (char)('0' + e / 1000);
  if (e >= 100)
    out[o++] = (char)('0' + (e / 100) % 10);
  if (e >= 10)
    out[o++] = (char)('0' + (e / 10) % 10);
  out[o++] = (char)('0' + e % 10);
  return o;
}

/* Emit `prefix` + `zeros` zeros + body, padded to `width`. */
static void emit_field(char *dst, size_t cap, size_t *out_len, const char *prefix, size_t plen,
                       size_t zeros, const char *body, size_t blen, size_t width, int left,
                       int zero_pad) {
  size_t total = plen + zeros + blen;
  size_t pad = width > total ? width - total : 0;
  if (!left && !zero_pad)
    for (size_t p = 0; p < pad; p++)
      push_byte(dst, cap, out_len, ' ');
  for (size_t p = 0; p < plen; p++)
    push_byte(dst, cap, out_len, (unsigned char)prefix[p]);
  if (!left && zero_pad)
    zeros += pad;
  for (size_t p = 0; p < zeros; p++)
    push_byte(dst, cap, out_len, '0');
  for (size_t p = 0; p < blen; p++)
    push_byte(dst, cap, out_len, (unsigned char)body[p]);
  if (left)
    for (size_t p = 0; p < pad; p++)
      push_byte(dst, cap, out_len, ' ');
}

enum { M_HH = -2, M_H = -1, M_NONE = 0, M_L = 1, M_LL = 2, M_BIGL = 3 };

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
    int zero_pad = 0, left = 0, plus = 0, space = 0, alt = 0;
    size_t width = 0;
    int prec = -1; /* -1 = unspecified */
    for (;;) {
      char f = fmt[i];
      if (f == '0') zero_pad = 1;
      else if (f == '-') left = 1;
      else if (f == '+') plus = 1;
      else if (f == ' ') space = 1;
      else if (f == '#') alt = 1;
      else break;
      i++;
    }
    if (fmt[i] == '*') {
      int w = va_arg(ap, int);
      if (w < 0) {
        left = 1;
        w = -w;
      }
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
    int mod = M_NONE;
    for (;;) {
      char m = fmt[i];
      if (m == 'h') mod = mod == M_H ? M_HH : M_H;
      else if (m == 'l') mod = mod == M_L ? M_LL : M_L;
      else if (m == 'q' || m == 'j' || m == 'z' || m == 't') mod = M_LL;
      else if (m == 'L') mod = M_BIGL;
      else break;
      i++;
    }
    char spec = fmt[i];
    if (!spec)
      break;
    i++;
    /* BSD synonyms: %D %U %O are %ld %lu %lo. */
    if (spec == 'D') { spec = 'd'; mod = M_L; }
    else if (spec == 'U') { spec = 'u'; mod = M_L; }
    else if (spec == 'O') { spec = 'o'; mod = M_L; }

    if (spec == '%') {
      push_byte(dst, cap, &out_len, '%');
    } else if (spec == 'c') {
      char c = (char)va_arg(ap, int);
      emit_field(dst, cap, &out_len, "", 0, 0, &c, 1, width, left, zero_pad);
    } else if (spec == 's') {
      const char *s = va_arg(ap, const char *);
      if (!s)
        s = "(null)";
      size_t n = c_strlen(s);
      if (prec >= 0 && (size_t)prec < n)
        n = (size_t)prec;
      emit_field(dst, cap, &out_len, "", 0, 0, s, n, width, left, zero_pad);
    } else if (spec == 'n') {
      void *p = va_arg(ap, void *);
      if (mod == M_HH) *(signed char *)p = (signed char)out_len;
      else if (mod == M_H) *(short *)p = (short)out_len;
      else if (mod >= M_L) *(long long *)p = (long long)out_len;
      else *(int *)p = (int)out_len;
    } else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'o' || spec == 'x' ||
               spec == 'X' || spec == 'p') {
      uint64_t mag;
      int neg = 0;
      unsigned base = (spec == 'o') ? 8 : (spec == 'x' || spec == 'X' || spec == 'p') ? 16 : 10;
      char prefix[3];
      size_t plen = 0, zeros = 0;
      char digs[72];
      size_t nd = 0;
      if (spec == 'd' || spec == 'i') {
        int64_t v;
        if (mod >= M_L) v = va_arg(ap, long long);
        else v = va_arg(ap, int);
        if (mod == M_HH) v = (signed char)v;
        else if (mod == M_H) v = (short)v;
        neg = v < 0;
        mag = neg ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
      } else if (spec == 'p') {
        mag = (uint64_t)(size_t)va_arg(ap, void *);
        alt = 1;
      } else {
        if (mod >= M_L) mag = va_arg(ap, unsigned long long);
        else mag = va_arg(ap, unsigned);
        if (mod == M_HH) mag = (unsigned char)mag;
        else if (mod == M_H) mag = (unsigned short)mag;
      }
      if (prec >= 0)
        zero_pad = 0; /* precision disables the 0 flag for integers */
      if (!(prec == 0 && mag == 0)) {
        uint64_t t = mag;
        const char *hx = spec == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
        if (t == 0)
          digs[nd++] = '0';
        while (t) {
          digs[nd++] = hx[t % base];
          t /= base;
        }
      }
      if (spec == 'd' || spec == 'i') {
        if (neg) prefix[plen++] = '-';
        else if (plus) prefix[plen++] = '+';
        else if (space) prefix[plen++] = ' ';
      } else if (alt && (spec == 'x' || spec == 'X' || spec == 'p') && (mag != 0 || spec == 'p')) {
        prefix[plen++] = '0';
        prefix[plen++] = spec == 'X' ? 'X' : 'x';
      }
      if (prec >= 0 && (size_t)prec > nd)
        zeros = (size_t)prec - nd;
      if (spec == 'o' && alt && zeros == 0 && (nd == 0 || digs[nd - 1] != '0'))
        zeros = 1;
      {
        char body[72];
        for (size_t q = 0; q < nd; q++)
          body[q] = digs[nd - 1 - q];
        emit_field(dst, cap, &out_len, prefix, plen, zeros, body, nd, width, left, zero_pad);
      }
    } else if (spec == 'e' || spec == 'E' || spec == 'f' || spec == 'F' || spec == 'g' ||
               spec == 'G' || spec == 'a' || spec == 'A') {
      double v = va_arg(ap, double);
      union { double d; uint64_t u; } x;
      char body[FLT_BUF + 8];
      char sign = 0;
      int blen, upper = (spec == 'E' || spec == 'F' || spec == 'G' || spec == 'A');
      int special = 0;
      x.d = v;
      if (x.u >> 63)
        sign = '-';
      else if (plus)
        sign = '+';
      else if (space)
        sign = ' ';
      x.u &= ~(1ULL << 63);
      if ((x.u >> 52) == 0x7ff) {
        const char *w = (x.u & 0xfffffffffffffULL) ? (upper ? "NAN" : "nan") : (upper ? "INF" : "inf");
        blen = 3;
        body[0] = w[0]; body[1] = w[1]; body[2] = w[2];
        special = 1;
        if (w[0] == 'n' || w[0] == 'N')
          if (sign == '-')
            sign = (plus ? '+' : (space ? ' ' : 0)); /* nan sign: printed positive */
      } else {
        double av = x.d;
        if (spec == 'f' || spec == 'F')
          blen = fmt_f(body, av, prec < 0 ? 6 : prec, alt);
        else if (spec == 'e' || spec == 'E')
          blen = fmt_e(body, av, prec < 0 ? 6 : prec, alt, upper);
        else if (spec == 'g' || spec == 'G')
          blen = fmt_g(body, av, prec, alt, upper);
        else
          blen = fmt_a(body, av, upper);
      }
      emit_field(dst, cap, &out_len, &sign, sign ? 1 : 0, 0, body, (size_t)blen, width, left,
                 special ? 0 : zero_pad);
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

extern void *malloc(size_t);
extern void free(void *);

/* Format and write all of it to `fd` (no length cap; heap fallback for long output). */
static int emit_fd(int fd, const char *fmt, va_list ap) {
  char stack[1024];
  va_list ap2;
  char *p = stack;
  int n;
  size_t done = 0;
  va_copy(ap2, ap);
  n = vsnprintf_impl(stack, sizeof(stack), fmt, ap2);
  va_end(ap2);
  if (n < 0)
    return -1;
  if ((size_t)n >= sizeof(stack)) {
    p = (char *)malloc((size_t)n + 1);
    if (!p)
      return -1;
    vsnprintf_impl(p, (size_t)n + 1, fmt, ap);
  }
  while (done < (size_t)n) {
    ssize_t w = write(fd, p + done, (size_t)n - done);
    if (w <= 0) {
      if (p != stack)
        free(p);
      return -1;
    }
    done += (size_t)w;
  }
  if (p != stack)
    free(p);
  return n;
}

int vfprintf(void *stream, const char *fmt, va_list ap) {
  int fd = fileno(stream);
  if (fd < 0)
    return -1;
  return emit_fd(fd, fmt, ap);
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
  int n = emit_fd(1, fmt, ap);
  va_end(ap);
  return n;
}

int vprintf(const char *fmt, va_list ap) {
  return emit_fd(1, fmt, ap);
}

/* sprintf / asprintf — ld-classic and clang diagnostics (G4). */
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
