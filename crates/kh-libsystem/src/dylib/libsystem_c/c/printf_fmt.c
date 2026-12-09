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

#define FLT_CAP_GROUP 3600

/* ── locale / wide support (implemented in Rust: locale_state.rs, locale.rs) ── */
struct kh_lconv {
  char *decimal_point;
  char *thousands_sep;
  char *grouping;
};
extern struct kh_lconv *localeconv(void);
extern size_t wcrtomb(char *, int, void *);
extern size_t mbrtowc(int *, const char *, size_t, void *);
typedef struct { unsigned long long w[16]; } kh_mbstate_t; /* Darwin mbstate_t is 128 bytes */

/* Inserts the locale thousands separator into the digit run out[0..n) (n digits,
 * no sign) per `grouping`; returns the new length. `cap` is out's capacity. */
static size_t group_digits(char *out, size_t n, size_t cap) {
  struct kh_lconv *lc = localeconv();
  const char *grp = lc->grouping, *sep = lc->thousands_sep;
  size_t seplen = c_strlen(sep);
  char tmp[FLT_CAP_GROUP];
  size_t o = 0, count = 0, gi = 0;
  size_t size = (unsigned char)grp[0];
  if (!seplen || size == 0 || size == 127 || n <= size)
    return n;
  for (size_t k = n; k > 0; k--) {
    if (o + seplen + 1 >= sizeof tmp || o + seplen + 1 >= cap)
      return n;
    tmp[o++] = out[k - 1];
    count++;
    if (k > 1 && size != 127 && count == size) {
      for (size_t q = seplen; q > 0; q--)
        tmp[o++] = sep[q - 1]; /* reversed: the final reversal restores byte order */
      count = 0;
      if (grp[gi + 1] != 0) {
        gi++;
        size = (unsigned char)grp[gi];
      }
    }
  }
  for (size_t k = 0; k < o; k++)
    out[k] = tmp[o - 1 - k];
  return o;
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

/* %a body (no sign). Denormals are normalised ("0x1p-1074"); an explicit precision
 * rounds ties down, and a carry may make the leading digit 2 ("0x2p+0"). */
static int fmt_a(char *out, double v, int prec, int alt, int upper) {
  union { double d; uint64_t u; } x;
  const char *hex = upper ? "0123456789ABCDEF" : "0123456789abcdef";
  uint64_t frac, m;
  int ex, e, o = 0, nd;
  x.d = v;
  frac = x.u & 0xfffffffffffffULL;
  ex = (int)((x.u >> 52) & 0x7ff);
  out[o++] = '0';
  out[o++] = upper ? 'X' : 'x';
  if (ex == 0 && frac == 0) {
    m = 0;
    e = 0;
  } else if (ex == 0) {
    int sh = 0;
    m = frac;
    while (!(m & (1ULL << 52))) {
      m <<= 1;
      sh++;
    }
    e = -1022 - sh;
  } else {
    m = frac | (1ULL << 52);
    e = ex - 1023;
  }
  nd = prec < 0 ? 13 : prec;
  if (prec >= 0 && prec < 13) {
    int sh = 4 * (13 - prec);
    uint64_t q = m >> sh, rem = m & ((1ULL << sh) - 1), half = 1ULL << (sh - 1);
    if (rem > half) /* a tie rounds down, as macOS does */
      q++;
    m = q << sh; /* keep the digit positions: lead = bits above 52 */
  }
  {
    int lead = (int)(m >> 52);
    uint64_t f = m & 0xfffffffffffffULL;
    int shown = nd;
    if (prec < 0) {
      shown = 13;
      while (shown > 0 && ((f >> (4 * (13 - shown))) & 0xf) == 0)
        shown--;
    }
    out[o++] = (char)('0' + lead);
    if (shown > 0 || alt)
      out[o++] = '.';
    for (int q = 0; q < shown; q++)
      out[o++] = q < 13 ? hex[(f >> (4 * (12 - q))) & 0xf] : '0';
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
enum { T_NONE = 0, T_INT, T_LL, T_DBL, T_PTR };
#define KH_NL_ARGMAX 32

typedef union { long long i; double d; void *p; } kh_arg_t;

/* One parsed conversion specification. `*_idx` are 1-based `n$` positions
 * (0 = take the next argument). */
typedef struct {
  int arg_idx, width_idx, prec_idx;
  int zero_pad, left, plus, space, alt, group;
  int has_width_star, has_prec_star;
  size_t width;
  int prec; /* -1 unspecified */
  int mod;
  char conv;
} kh_spec_t;

static int parse_num(const char *fmt, size_t *i) {
  int v = 0;
  while (fmt[*i] >= '0' && fmt[*i] <= '9') {
    v = v * 10 + (fmt[*i] - '0');
    (*i)++;
  }
  return v;
}

/* Parses one conversion after '%' (fmt[*i] is the first char after it). */
static void parse_spec(const char *fmt, size_t *i, kh_spec_t *sp) {
  size_t k = *i;
  sp->arg_idx = sp->width_idx = sp->prec_idx = 0;
  sp->zero_pad = sp->left = sp->plus = sp->space = sp->alt = sp->group = 0;
  sp->has_width_star = sp->has_prec_star = 0;
  sp->width = 0;
  sp->prec = -1;
  sp->mod = M_NONE;
  /* `n$` */
  {
    size_t t = k;
    int n = parse_num(fmt, &t);
    if (t > k && fmt[t] == '$') {
      sp->arg_idx = n;
      k = t + 1;
    }
  }
  for (;;) {
    char f = fmt[k];
    if (f == '0') sp->zero_pad = 1;
    else if (f == '-') sp->left = 1;
    else if (f == '+') sp->plus = 1;
    else if (f == ' ') sp->space = 1;
    else if (f == '#') sp->alt = 1;
    else if (f == '\'') sp->group = 1;
    else break;
    k++;
  }
  if (fmt[k] == '*') {
    size_t t = ++k;
    int n = parse_num(fmt, &t);
    sp->has_width_star = 1;
    if (t > k && fmt[t] == '$') {
      sp->width_idx = n;
      k = t + 1;
    }
  } else {
    sp->width = (size_t)parse_num(fmt, &k);
  }
  if (fmt[k] == '.') {
    k++;
    if (fmt[k] == '*') {
      size_t t = ++k;
      int n = parse_num(fmt, &t);
      sp->has_prec_star = 1;
      if (t > k && fmt[t] == '$') {
        sp->prec_idx = n;
        k = t + 1;
      }
    } else {
      sp->prec = parse_num(fmt, &k);
    }
  }
  for (;;) {
    char m = fmt[k];
    if (m == 'h') sp->mod = sp->mod == M_H ? M_HH : M_H;
    else if (m == 'l') sp->mod = sp->mod == M_L ? M_LL : M_L;
    else if (m == 'q' || m == 'j' || m == 'z' || m == 't') sp->mod = M_LL;
    else if (m == 'L') sp->mod = M_BIGL;
    else break;
    k++;
  }
  sp->conv = fmt[k];
  if (sp->conv)
    k++;
  if (sp->conv == 'D') { sp->conv = 'd'; sp->mod = M_L; }
  else if (sp->conv == 'U') { sp->conv = 'u'; sp->mod = M_L; }
  else if (sp->conv == 'O') { sp->conv = 'o'; sp->mod = M_L; }
  else if (sp->conv == 'C') { sp->conv = 'c'; sp->mod = M_L; }
  else if (sp->conv == 'S') { sp->conv = 's'; sp->mod = M_L; }
  *i = k;
}

static int conv_arg_type(const kh_spec_t *sp) {
  switch (sp->conv) {
  case 'd': case 'i': case 'u': case 'o': case 'x': case 'X':
    return sp->mod >= M_L ? T_LL : T_INT;
  case 'c':
    return T_INT;
  case 'e': case 'E': case 'f': case 'F': case 'g': case 'G': case 'a': case 'A':
    return T_DBL;
  case 's': case 'p': case 'n':
    return T_PTR;
  default:
    return T_NONE;
  }
}

static int has_positional(const char *fmt) {
  for (size_t i = 0; fmt[i]; i++) {
    if (fmt[i] != '%')
      continue;
    if (fmt[i + 1] == '%') { i++; continue; }
    size_t t = i + 1;
    (void)parse_num(fmt, &t);
    if (t > i + 1 && fmt[t] == '$')
      return 1;
  }
  return 0;
}

/* Pre-scan for `n$` formats: records each position's type, then reads the
 * va_list once, in order, into `tbl`. Returns the highest position used. */
static int fetch_positional(const char *fmt, va_list *ap_in, kh_arg_t *tbl) {
  int types[KH_NL_ARGMAX] = {0};
  int maxidx = 0;
  size_t i = 0;
  while (fmt[i]) {
    if (fmt[i++] != '%')
      continue;
    if (fmt[i] == '%') { i++; continue; }
    kh_spec_t sp;
    parse_spec(fmt, &i, &sp);
    int ty = conv_arg_type(&sp);
    if (sp.arg_idx > 0 && sp.arg_idx <= KH_NL_ARGMAX && ty) {
      types[sp.arg_idx - 1] = ty;
      if (sp.arg_idx > maxidx) maxidx = sp.arg_idx;
    }
    if (sp.width_idx > 0 && sp.width_idx <= KH_NL_ARGMAX) {
      types[sp.width_idx - 1] = T_INT;
      if (sp.width_idx > maxidx) maxidx = sp.width_idx;
    }
    if (sp.prec_idx > 0 && sp.prec_idx <= KH_NL_ARGMAX) {
      types[sp.prec_idx - 1] = T_INT;
      if (sp.prec_idx > maxidx) maxidx = sp.prec_idx;
    }
  }
  for (int k = 0; k < maxidx; k++) {
    switch (types[k]) {
    case T_LL: tbl[k].i = va_arg(*ap_in, long long); break;
    case T_DBL: tbl[k].d = va_arg(*ap_in, double); break;
    case T_PTR: tbl[k].p = va_arg(*ap_in, void *); break;
    default: tbl[k].i = va_arg(*ap_in, int); break;
    }
  }
  return maxidx;
}

/* Wide string/char output: converts with the current LC_CTYPE. Returns the byte
 * count that fits `limit` bytes (whole characters only), or -1 on EILSEQ. */
static long wide_bytes(const int *ws, long nchars, long limit) {
  long bytes = 0;
  kh_mbstate_t st;
  for (int k = 0; k < (int)sizeof st / 8; k++) st.w[k] = 0;
  for (long k = 0; nchars < 0 ? ws[k] != 0 : k < nchars; k++) {
    char tmp[8];
    size_t n = wcrtomb(tmp, ws[k], &st);
    if (n == (size_t)-1)
      return -1;
    if (limit >= 0 && bytes + (long)n > limit)
      break;
    bytes += (long)n;
  }
  return bytes;
}

static int emit_wide(char *dst, size_t cap, size_t *out_len, const int *ws, long nchars, long nbytes,
                     size_t width, int left, int zero_pad) {
  size_t pad = width > (size_t)nbytes ? width - (size_t)nbytes : 0;
  kh_mbstate_t st;
  long done = 0;
  for (int k = 0; k < (int)sizeof st / 8; k++) st.w[k] = 0;
  if (!left)
    for (size_t p = 0; p < pad; p++)
      push_byte(dst, cap, out_len, zero_pad ? '0' : ' ');
  for (long k = 0; done < nbytes && (nchars < 0 ? ws[k] != 0 : k < nchars); k++) {
    char tmp[8];
    size_t n = wcrtomb(tmp, ws[k], &st);
    if (n == (size_t)-1)
      return -1;
    for (size_t b = 0; b < n; b++)
      push_byte(dst, cap, out_len, (unsigned char)tmp[b]);
    done += (long)n;
  }
  if (left)
    for (size_t p = 0; p < pad; p++)
      push_byte(dst, cap, out_len, ' ');
  return 0;
}

/* Replaces '.' by the locale decimal point and, with `group`, groups the integer
 * digits of a float body (digits up to the first non-digit). Returns new length. */
static int localize_float(char *body, int len, int group, size_t cap) {
  struct kh_lconv *lc = localeconv();
  size_t declen = c_strlen(lc->decimal_point);
  char tail[FLT_BUF + 16];
  int ip = 0, tl;
  while (ip < len && body[ip] >= '0' && body[ip] <= '9')
    ip++;
  tl = len - ip;
  if (tl < 0 || (size_t)tl >= sizeof tail)
    return len;
  for (int k = 0; k < tl; k++)
    tail[k] = body[ip + k];
  if (group)
    ip = (int)group_digits(body, (size_t)ip, cap);
  {
    int o = ip, k = 0;
    if (tl > 0 && tail[0] == '.' && !(declen == 1 && lc->decimal_point[0] == '.')) {
      for (size_t q = 0; q < declen && (size_t)o + 1 < cap; q++)
        body[o++] = lc->decimal_point[q];
      k = 1;
    }
    for (; k < tl && (size_t)o + 1 < cap; k++)
      body[o++] = tail[k];
    return o;
  }
}

static int vsnprintf_impl(char *dst, size_t cap, const char *fmt, va_list ap_in) {
  size_t out_len = 0;
  size_t i = 0;
  va_list ap;
  kh_arg_t tbl[KH_NL_ARGMAX];
  int posmode;
  if (!fmt)
    return -1;
  va_copy(ap, ap_in);
  posmode = has_positional(fmt);
  if (posmode)
    fetch_positional(fmt, &ap, tbl);
#define ARG_TBL(idx) (tbl[((idx) > 0 && (idx) <= KH_NL_ARGMAX ? (idx) : 1) - 1])
#define GET_INT(idx) (posmode ? (int)ARG_TBL(idx).i : va_arg(ap, int))
#define GET_LL(idx) (posmode ? ARG_TBL(idx).i : va_arg(ap, long long))
#define GET_DBL(idx) (posmode ? ARG_TBL(idx).d : va_arg(ap, double))
#define GET_PTR(idx) (posmode ? ARG_TBL(idx).p : va_arg(ap, void *))
  while (fmt[i]) {
    char ch = fmt[i++];
    kh_spec_t sp;
    size_t width;
    int prec, zero_pad, mod;
    if (ch != '%') {
      push_byte(dst, cap, &out_len, (unsigned char)ch);
      continue;
    }
    parse_spec(fmt, &i, &sp);
    if (!sp.conv)
      break;
    if (sp.conv == '%') {
      push_byte(dst, cap, &out_len, '%');
      continue;
    }
    width = sp.width;
    prec = sp.prec;
    zero_pad = sp.zero_pad;
    mod = sp.mod;
    if (sp.has_width_star) {
      int w = GET_INT(sp.width_idx);
      if (w < 0) {
        sp.left = 1;
        w = -w;
      }
      width = (size_t)w;
    }
    if (sp.has_prec_star) {
      prec = GET_INT(sp.prec_idx);
      if (prec < 0)
        prec = -1;
    }
    {
      char spec = sp.conv;
      int left = sp.left, plus = sp.plus, space = sp.space, alt = sp.alt;
      if (spec == 'c' && mod == M_L) {
        int wc = GET_INT(sp.arg_idx);
        long nb = wide_bytes(&wc, 1, -1);
        if (nb < 0 || emit_wide(dst, cap, &out_len, &wc, 1, nb, width, left, zero_pad) < 0) {
          va_end(ap);
          return -1;
        }
      } else if (spec == 'c') {
        char c = (char)GET_INT(sp.arg_idx);
        emit_field(dst, cap, &out_len, "", 0, 0, &c, 1, width, left, zero_pad);
      } else if (spec == 's' && mod == M_L) {
        const int *ws = (const int *)GET_PTR(sp.arg_idx);
        static const int null_ws[] = {'(', 'n', 'u', 'l', 'l', ')', 0};
        long nb;
        if (!ws)
          ws = null_ws;
        nb = wide_bytes(ws, -1, prec);
        if (nb < 0 || emit_wide(dst, cap, &out_len, ws, -1, nb, width, left, zero_pad) < 0) {
          va_end(ap);
          return -1;
        }
      } else if (spec == 's') {
        const char *s = (const char *)GET_PTR(sp.arg_idx);
        size_t n;
        if (!s)
          s = "(null)";
        n = c_strlen(s);
        if (prec >= 0 && (size_t)prec < n)
          n = (size_t)prec;
        emit_field(dst, cap, &out_len, "", 0, 0, s, n, width, left, zero_pad);
      } else if (spec == 'n') {
        void *p = GET_PTR(sp.arg_idx);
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
        char digs[72], body[384];
        size_t nd = 0;
        if (spec == 'd' || spec == 'i') {
          int64_t v = mod >= M_L ? GET_LL(sp.arg_idx) : (int64_t)GET_INT(sp.arg_idx);
          if (mod == M_HH) v = (signed char)v;
          else if (mod == M_H) v = (short)v;
          neg = v < 0;
          mag = neg ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
        } else if (spec == 'p') {
          mag = (uint64_t)(size_t)GET_PTR(sp.arg_idx);
          alt = 1;
        } else {
          mag = mod >= M_L ? (uint64_t)GET_LL(sp.arg_idx) : (uint64_t)(unsigned)GET_INT(sp.arg_idx);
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
        for (size_t q = 0; q < nd; q++)
          body[q] = digs[nd - 1 - q];
        if (sp.group && base == 10)
          nd = group_digits(body, nd, sizeof body);
        emit_field(dst, cap, &out_len, prefix, plen, zeros, body, nd, width, left, zero_pad);
      } else if (spec == 'e' || spec == 'E' || spec == 'f' || spec == 'F' || spec == 'g' ||
                 spec == 'G' || spec == 'a' || spec == 'A') {
        double v = GET_DBL(sp.arg_idx);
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
            blen = fmt_a(body, av, prec, alt, upper);
          blen = localize_float(body, blen, sp.group && spec != 'a' && spec != 'A', sizeof body);
        }
        emit_field(dst, cap, &out_len, &sign, sign ? 1 : 0, 0, body, (size_t)blen, width, left,
                   special ? 0 : zero_pad);
      } else {
        push_byte(dst, cap, &out_len, '%');
        push_byte(dst, cap, &out_len, (unsigned char)spec);
      }
    }
  }
  va_end(ap);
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

extern long kh_stream_write(void *stream, const char *data, size_t len);
extern void *__stdoutp;

/* Format and write all of it to `stream` (no length cap; heap fallback for long output). */
static int emit_stream(void *stream, const char *fmt, va_list ap) {
  char stack[1024];
  va_list ap2;
  char *p = stack;
  int n;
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
  long w = n ? kh_stream_write(stream, p, (size_t)n) : 0;
  if (p != stack)
    free(p);
  return w < 0 ? -1 : n;
}

int vfprintf(void *stream, const char *fmt, va_list ap) {
  if (!stream)
    return -1;
  return emit_stream(stream, fmt, ap);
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
  int n = emit_stream(__stdoutp, fmt, ap);
  va_end(ap);
  return n;
}

int vprintf(const char *fmt, va_list ap) {
  return emit_stream(__stdoutp, fmt, ap);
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

extern const char *getprogname(void);
extern char *strerror(int);
extern void exit(int) __attribute__((noreturn));
extern void *malloc(size_t);
extern void free(void *);

static size_t err_len(const char *s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}

/* "<prog>: [<message>][: <strerror(code)>]\n" in one write(2); no length limit. */
static void err_emit(const char *fmt, va_list ap, int use_code, int code) {
  const char *prog = getprogname();
  const char *es = use_code ? strerror(code) : 0;
  size_t pl = err_len(prog), el = es ? err_len(es) : 0;
  va_list ap2;
  va_copy(ap2, ap);
  int m = fmt ? vsnprintf_impl(0, 0, fmt, ap2) : 0;
  va_end(ap2);
  size_t ml = m > 0 ? (size_t)m : 0;
  size_t total = pl + 2 + ml + (es ? (fmt ? 2 : 0) + el : 0) + 1;
  char stack[512];
  char *buf = total + 1 <= sizeof stack ? stack : (char *)malloc(total + 1);
  if (!buf) return;
  size_t n = 0;
  for (size_t i = 0; i < pl; i++) buf[n++] = prog[i];
  buf[n++] = ':';
  buf[n++] = ' ';
  if (fmt) {
    vsnprintf_impl(buf + n, ml + 1, fmt, ap);
    n += ml;
  }
  if (es) {
    if (fmt) {
      buf[n++] = ':';
      buf[n++] = ' ';
    }
    for (size_t i = 0; i < el; i++) buf[n++] = es[i];
  }
  buf[n++] = '\n';
  (void)write(2, buf, n);
  if (buf != stack) free(buf);
}

void vwarnc(int code, const char *fmt, va_list ap) { err_emit(fmt, ap, 1, code); }
void vwarn(const char *fmt, va_list ap) {
  int e = *__error();
  err_emit(fmt, ap, 1, e);
}
void vwarnx(const char *fmt, va_list ap) { err_emit(fmt, ap, 0, 0); }

void warn(const char *fmt, ...) {
  int e = *__error();
  va_list ap;
  va_start(ap, fmt);
  err_emit(fmt, ap, 1, e);
  va_end(ap);
}

void warnc(int code, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  err_emit(fmt, ap, 1, code);
  va_end(ap);
}

void warnx(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  err_emit(fmt, ap, 0, 0);
  va_end(ap);
}

void verrc(int eval, int code, const char *fmt, va_list ap) {
  err_emit(fmt, ap, 1, code);
  exit(eval);
}

void verr(int eval, const char *fmt, va_list ap) {
  int e = *__error();
  err_emit(fmt, ap, 1, e);
  exit(eval);
}

void verrx(int eval, const char *fmt, va_list ap) {
  err_emit(fmt, ap, 0, 0);
  exit(eval);
}

void err(int eval, const char *fmt, ...) {
  int e = *__error();
  va_list ap;
  va_start(ap, fmt);
  err_emit(fmt, ap, 1, e);
  va_end(ap);
  exit(eval);
}

void errc(int eval, int code, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  err_emit(fmt, ap, 1, code);
  va_end(ap);
  exit(eval);
}

void errx(int eval, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  err_emit(fmt, ap, 0, 0);
  va_end(ap);
  exit(eval);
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

/* One multibyte character at s (current LC_CTYPE): bytes consumed, 0 at NUL,
 * -1 if illegal/incomplete. */
static int scan_wc(const char *s, int *wc) {
  kh_mbstate_t st;
  size_t avail = 0, n;
  for (int k = 0; k < (int)sizeof st / 8; k++) st.w[k] = 0;
  while (avail < 6 && s[avail])
    avail++;
  if (avail == 0) {
    *wc = 0;
    return 0;
  }
  n = mbrtowc(wc, s, avail, &st);
  if (n == (size_t)-1 || n == (size_t)-2)
    return -1;
  return (int)n;
}

/* Is wide character `wc` in the scanset text `set` (after '[', up to ']')? */
static int in_wscanset(const char *set, int neg, int wc) {
  int hit = 0;
  size_t p = 0;
  int first = 1;
  while (set[p] && !(set[p] == ']' && !first)) {
    int lo, hi, n = scan_wc(set + p, &lo);
    if (n <= 0)
      break;
    p += (size_t)n;
    first = 0;
    if (set[p] == '-' && set[p + 1] && set[p + 1] != ']') {
      int n2 = scan_wc(set + p + 1, &hi);
      if (n2 > 0) {
        if (wc >= lo && wc <= hi)
          hit = 1;
        p += 1 + (size_t)n2;
        continue;
      }
    }
    if (wc == lo)
      hit = 1;
  }
  return neg ? !hit : hit;
}

#define KH_SCAN_PTRS 32

/* Input of the scanner: a string, or a stream read one character at a time.
 * Characters read ahead of the last one used are pushed back when it ends. */
struct scanctx {
  const char *s;
  void *fp;
  char *buf;
  size_t len, cap;
};

extern int fgetc(void *);
extern int ungetc(int, void *);
extern void *realloc(void *, size_t);
extern void free(void *);
extern void flockfile(void *);
extern void funlockfile(void *);

/* Byte `i` of the input (0 at its end). */
static int scan_rd(struct scanctx *c, size_t i) {
  while (i >= c->len) {
    int ch = fgetc(c->fp);
    if (ch < 0)
      return 0;
    if (c->len + 2 > c->cap) {
      size_t nc = c->cap ? c->cap * 2 : 64;
      char *nb = realloc(c->buf, nc);
      if (!nb)
        return 0;
      c->buf = nb;
      c->cap = nc;
    }
    c->buf[c->len++] = (char)ch;
    c->buf[c->len] = 0;
  }
  return (unsigned char)c->buf[i];
}

/* Pointer to byte `i` with up to three more bytes read after it. */
static const char *scan_ptr(struct scanctx *c, size_t i) {
  scan_rd(c, i + 3);
  scan_rd(c, i);
  return c->buf ? c->buf + i : "";
}

/* Gives back what was read but not consumed. */
static void scan_finish(struct scanctx *c, size_t used) {
  if (!c->fp)
    return;
  for (size_t i = c->len; i > used; i--)
    ungetc((unsigned char)c->buf[i - 1], c->fp);
  free(c->buf);
}

static int vscan_impl(struct scanctx *sc, const char *fmt, va_list ap_in) {
  size_t si = 0;
  int assigned = 0;
  va_list ap;
  void *ptrs[KH_SCAN_PTRS];
  int posmode = 0;
  if (!sc || (!sc->s && !sc->fp) || !fmt)
    return -1;
  va_copy(ap, ap_in);
  /* `%n$…`: take all pointer arguments up front, in order. */
  {
    int maxidx = 0;
    for (const char *f = fmt; *f; f++) {
      if (*f != '%')
        continue;
      const char *t = f + 1;
      int v = 0;
      if (*t == '%') { f++; continue; }
      while (*t >= '0' && *t <= '9')
        v = v * 10 + (*t++ - '0');
      if (t > f + 1 && *t == '$' && v > maxidx)
        maxidx = v;
    }
    if (maxidx > 0) {
      posmode = 1;
      for (int k = 0; k < maxidx && k < KH_SCAN_PTRS; k++)
        ptrs[k] = va_arg(ap, void *);
    }
  }
#define RD(i) (sc->fp ? scan_rd(sc, (i)) : (unsigned char)sc->s[(i)])
#define PTR(i) (sc->fp ? scan_ptr(sc, (i)) : sc->s + (i))
#define NEXT_PTR(T) ((T)(posmode ? ptrs[(aidx > 0 && aidx <= KH_SCAN_PTRS ? aidx : 1) - 1] : va_arg(ap, void *)))
  for (;;) {
    unsigned char f = (unsigned char)*fmt;
    int suppress = 0, len = LEN_NONE, aidx = 0, wide;
    size_t width = 0, rem;
    unsigned char spec;
    if (f == 0)
      break;
    if (is_space_c(f)) {
      while (is_space_c((unsigned char)*fmt))
        fmt++;
      while (is_space_c((unsigned char)RD(si)))
        si++;
      continue;
    }
    if (f != '%') {
      if (RD(si) == 0)
        goto input_fail;
      if ((unsigned char)RD(si) != f)
        break;
      si++;
      fmt++;
      continue;
    }
    fmt++;
    {
      const char *t = fmt;
      int v = 0;
      while (*t >= '0' && *t <= '9')
        v = v * 10 + (*t++ - '0');
      if (t > fmt && *t == '$') {
        aidx = v;
        fmt = t + 1;
      }
    }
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
    if (spec == 'C') { spec = 'c'; len = LEN_L; }
    else if (spec == 'S') { spec = 's'; len = LEN_L; }
    wide = (len == LEN_L) && (spec == 'c' || spec == 's' || spec == '[');
    rem = width ? width : (size_t)-1;

    if (spec == '%') {
      while (is_space_c((unsigned char)RD(si)))
        si++;
      if (RD(si) == 0)
        goto input_fail;
      if (RD(si) != '%')
        break;
      si++;
      continue;
    }
    if (spec == 'n') {
      if (!suppress)
        store_int(NEXT_PTR(void *), len, (unsigned long long)si);
      continue;
    }
    if (spec == '[') {
      int neg = 0;
      const char *set;
      size_t n = 0;
      if (*fmt == '^') { neg = 1; fmt++; }
      set = fmt;
      if (*fmt == ']') fmt++;
      while (*fmt && *fmt != ']')
        fmt++;
      if (*fmt == ']')
        fmt++;
      if (RD(si) == 0) {
        if (!suppress) (void)NEXT_PTR(void *);
        goto input_fail;
      }
      if (wide) {
        int *wd = suppress ? 0 : NEXT_PTR(int *);
        size_t nch = 0;
        while (RD(si) && nch < rem) {
          int wc, k = scan_wc(PTR(si), &wc);
          if (k <= 0 || !in_wscanset(set, neg, wc))
            break;
          if (wd) wd[nch] = wc;
          nch++;
          si += (size_t)k;
        }
        if (nch == 0)
          break;
        if (wd) { wd[nch] = 0; assigned++; }
        continue;
      } else {
        char *dst = suppress ? 0 : NEXT_PTR(char *);
        while (RD(si) && n < rem && in_scanset(set, neg, (unsigned char)RD(si))) {
          if (dst) dst[n] = RD(si);
          n++;
          si++;
        }
        if (n == 0)
          break;
        if (dst) { dst[n] = 0; assigned++; }
        continue;
      }
    }
    if (spec == 'c') {
      if (wide) {
        int *wd = suppress ? 0 : NEXT_PTR(int *);
        size_t want = width ? width : 1, got = 0;
        size_t pos = si;
        while (got < want) {
          int wc, k = scan_wc(PTR(pos), &wc);
          if (k < 0)
            break;
          if (k == 0)
            break;
          if (wd) wd[got] = wc;
          got++;
          pos += (size_t)k;
        }
        if (got == 0 && RD(si) == 0)
          goto input_fail;
        if (got < want)
          break;
        si = pos;
        if (wd) assigned++;
        continue;
      } else {
        char *dst = suppress ? 0 : NEXT_PTR(char *);
        size_t want = width ? width : 1, n;
        for (n = 0; n < want; n++)
          if (RD(si + n) == 0)
            break;
        if (n == 0)
          goto input_fail;
        if (n < want)
          break;
        if (dst) {
          for (n = 0; n < want; n++)
            dst[n] = RD(si + n);
          assigned++;
        }
        si += want;
        continue;
      }
    }

    while (is_space_c((unsigned char)RD(si)))
      si++;
    if (RD(si) == 0)
      goto input_fail;

    if (spec == 's') {
      if (wide) {
        int *wd = suppress ? 0 : NEXT_PTR(int *);
        size_t nch = 0;
        while (RD(si) && !is_space_c((unsigned char)RD(si)) && nch < rem) {
          int wc, k = scan_wc(PTR(si), &wc);
          if (k <= 0)
            break;
          if (wd) wd[nch] = wc;
          nch++;
          si += (size_t)k;
        }
        if (nch == 0)
          break;
        if (wd) { wd[nch] = 0; assigned++; }
        continue;
      } else {
        char *dst = suppress ? 0 : NEXT_PTR(char *);
        size_t n = 0;
        while (RD(si) && !is_space_c((unsigned char)RD(si)) && n < rem) {
          if (dst) dst[n] = RD(si);
          n++;
          si++;
        }
        if (dst) { dst[n] = 0; assigned++; }
        continue;
      }
    }

    if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'o' || spec == 'x' || spec == 'X' ||
        spec == 'p') {
      int base = spec == 'o' ? 8 : (spec == 'x' || spec == 'X' || spec == 'p') ? 16 : spec == 'i' ? 0 : 10;
      int neg = 0, any = 0;
      unsigned long long acc = 0;
      size_t used = 0, start = si;
      if (rem && (RD(si) == '-' || RD(si) == '+')) {
        neg = RD(si) == '-';
        si++;
        used++;
      }
      if (used < rem && RD(si) == '0' && (base == 0 || base == 16) && lower_c(RD(si + 1)) == 'x' &&
          digit_val((unsigned char)RD(si + 2)) < 16 && used + 2 < rem + 0) {
        si += 2;
        used += 2;
        base = 16;
      } else if (base == 0) {
        base = (RD(si) == '0') ? 8 : 10;
      }
      while (used < rem && RD(si) && digit_val((unsigned char)RD(si)) < base) {
        acc = acc * (unsigned)base + (unsigned)digit_val((unsigned char)RD(si));
        si++;
        used++;
        any = 1;
      }
      if (!any) {
        si = start; /* a lone sign is left in the input */
        break;
      }
      if (neg)
        acc = (unsigned long long)(-(long long)acc);
      if (!suppress) {
        void *p = NEXT_PTR(void *);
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
      struct kh_lconv *lc = localeconv();
      const char *dp = lc->decimal_point;
      size_t dplen = c_strlen(dp);
#define TAKE() (tmp[n++] = RD(si++), used++)
#define MORE() (used < rem && RD(si) && n < sizeof tmp - 1)
#define AT_DP() (MORE() && dplen && RD(si) == dp[0] && (dplen == 1 || (RD(si + 1) == dp[1] && (dplen == 2 || RD(si + 2) == dp[2]))))
      if (MORE() && (RD(si) == '-' || RD(si) == '+'))
        TAKE();
      if (MORE() && lower_c(RD(si)) == 'i' && lower_c(RD(si + 1)) == 'n' && lower_c(RD(si + 2)) == 'f') {
        TAKE(); TAKE(); TAKE();
        digits = 1;
      } else if (MORE() && lower_c(RD(si)) == 'n' && lower_c(RD(si + 1)) == 'a' && lower_c(RD(si + 2)) == 'n') {
        TAKE(); TAKE(); TAKE();
        digits = 1;
      } else if (MORE() && RD(si) == '0' && lower_c(RD(si + 1)) == 'x' &&
                 (digit_val((unsigned char)RD(si + 2)) < 16 || RD(si + 2) == '.')) {
        /* hexadecimal floating constant */
        TAKE(); TAKE();
        while (MORE() && digit_val((unsigned char)RD(si)) < 16) { TAKE(); digits = 1; }
        if (AT_DP()) {
          si += dplen;
          used += dplen;
          tmp[n++] = '.';
          while (MORE() && digit_val((unsigned char)RD(si)) < 16) { TAKE(); digits = 1; }
        }
        if (digits && MORE() && lower_c(RD(si)) == 'p') {
          size_t save_n = n, save_si = si, save_used = used;
          int edig = 0;
          TAKE();
          if (MORE() && (RD(si) == '-' || RD(si) == '+'))
            TAKE();
          while (MORE() && RD(si) >= '0' && RD(si) <= '9') { TAKE(); edig = 1; }
          if (!edig) { n = save_n; si = save_si; used = save_used; }
        }
      } else {
        while (MORE() && RD(si) >= '0' && RD(si) <= '9') { TAKE(); digits = 1; }
        if (AT_DP()) {
          si += dplen; /* the locale's decimal point reads as '.' */
          used += dplen;
          tmp[n++] = '.';
          while (MORE() && RD(si) >= '0' && RD(si) <= '9') { TAKE(); digits = 1; }
        }
        if (digits && MORE() && lower_c(RD(si)) == 'e') {
          size_t save_n = n, save_si = si, save_used = used;
          int edig = 0;
          TAKE();
          if (MORE() && (RD(si) == '-' || RD(si) == '+'))
            TAKE();
          while (MORE() && RD(si) >= '0' && RD(si) <= '9') { TAKE(); edig = 1; }
          if (!edig) { n = save_n; si = save_si; used = save_used; }
        }
      }
#undef TAKE
#undef MORE
#undef AT_DP
      if (!digits)
        break;
      tmp[n] = 0;
      v = strtod(tmp, &end);
      if (!suppress) {
        void *p = NEXT_PTR(void *);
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
  va_end(ap);
  scan_finish(sc, si);
  return assigned;
input_fail:
  va_end(ap);
  scan_finish(sc, si);
  return assigned ? assigned : -1;
}

int vsscanf(const char *s, const char *fmt, va_list ap) {
  struct scanctx sc = {s, 0, 0, 0, 0};
  return vscan_impl(&sc, fmt, ap);
}

int sscanf(const char *s, const char *fmt, ...) {
  va_list ap;
  int n;
  struct scanctx sc = {s, 0, 0, 0, 0};
  va_start(ap, fmt);
  n = vscan_impl(&sc, fmt, ap);
  va_end(ap);
  return n;
}

int vfscanf(void *fp, const char *fmt, va_list ap) {
  struct scanctx sc = {0, fp, 0, 0, 0};
  int n;
  if (!fp)
    return -1;
  flockfile(fp);
  n = vscan_impl(&sc, fmt, ap);
  funlockfile(fp);
  return n;
}

int fscanf(void *fp, const char *fmt, ...) {
  va_list ap;
  int n;
  va_start(ap, fmt);
  n = vfscanf(fp, fmt, ap);
  va_end(ap);
  return n;
}

extern void *__stdinp;

int vscanf(const char *fmt, va_list ap) { return vfscanf(__stdinp, fmt, ap); }

int scanf(const char *fmt, ...) {
  va_list ap;
  int n;
  va_start(ap, fmt);
  n = vfscanf(__stdinp, fmt, ap);
  va_end(ap);
  return n;
}
