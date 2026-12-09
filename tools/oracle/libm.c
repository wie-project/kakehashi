/* Oracle scenario (libm): the C math library at special and ordinary arguments, float
 * variants, integer conversions, and hashes over many random arguments. */
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <locale.h>
#include <math.h>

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
  static char buf[1 << 20];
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




extern double __exp10(double);
extern double __sinpi(double);
extern double __cospi(double);
extern double __tanpi(double);
extern double lgamma_r(double, int *);

static const double V[] = {0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.0, -2.0, 3.0, 10.0, -10.0, 100.0, 0.1, 0.7, 1.5, 2.5, -2.5,
  1e-10, 1e-5, 1e10, 1e15, 1e22, 1e300, 1e-300, 5e-324, 2.2250738585072014e-308, 1.7976931348623157e308,
  3.141592653589793, 1.5707963267948966, 6.283185307179586, 0.7853981633974483, 710.0, -745.0, -750.0, 709.7, 40.0, 22.0, 6.0, 27.0, 171.0, 172.0, -171.5,
  4503599627370496.0, 9007199254740992.0, 123456.789, 0.3333333333333333, 1.0000000000000002, 0.9999999999999999,
  INFINITY, -INFINITY};
#define NV (sizeof V / sizeof *V)

/* Single precision: macOS is not always the nearest float, so compare five digits. */
static void pvf(double x) {
  if (isnan(x)) P(" nan"); else if (isinf(x)) P(x < 0 ? " -inf" : " inf");
  else P(" %.5g%s", x, (x == 0 && signbit(x)) ? "(-)" : "");
}

static void pv(double x) {
  if (isnan(x)) P(" nan"); else if (isinf(x)) P(x < 0 ? " -inf" : " inf");
  else P(" %.12g%s", x, (x == 0 && signbit(x)) ? "(-)" : "");
}

#define UNARY(f) do { P("%s:", #f); for (unsigned i = 0; i < NV; i++) pv(f(V[i])); P("\n"); } while (0)
#define UNARYN(f) do { P("%s:", #f); pv(f(NAN)); P("\n"); } while (0)

static void s_exp(void) {
  UNARY(exp); UNARY(exp2); UNARY(expm1); UNARY(__exp10); UNARY(log); UNARY(log2); UNARY(log10); UNARY(log1p);
  UNARYN(exp); UNARYN(log);
}

static void s_trig(void) {
  UNARY(sin); UNARY(cos); UNARY(tan); UNARY(asin); UNARY(acos); UNARY(atan);
  UNARY(__sinpi); UNARY(__cospi); UNARY(__tanpi);
  UNARYN(sin); UNARYN(atan);
}

static void s_hyper(void) {
  UNARY(sinh); UNARY(cosh); UNARY(tanh); UNARY(asinh); UNARY(acosh); UNARY(atanh);
}

static void s_special(void) {
  UNARY(erf); UNARY(erfc); UNARY(tgamma); UNARY(lgamma); UNARY(cbrt); UNARY(sqrt);
  int sg;
  P("lgamma_r:");
  for (unsigned i = 0; i < NV; i++) { double r = lgamma_r(V[i], &sg); pv(r); P("/%d", sg); }
  P("\n");
  for (int i = -8; i <= 8; i++) { double x = i * 0.5 + 0.25; P("gamma %g:", x); pv(tgamma(x)); pv(lgamma(x)); P(" sg%d\n", signgam); }
}

static void s_round(void) {
  UNARY(floor); UNARY(ceil); UNARY(trunc); UNARY(round); UNARY(rint); UNARY(nearbyint); UNARY(fabs); UNARY(logb);
  P("ilogb:");
  for (unsigned i = 0; i < NV; i++) P(" %d", ilogb(V[i]));
  P("\n");
  P("lround:"); for (unsigned i = 0; i < NV; i++) P(" %ld", lround(V[i])); P("\n");
  P("llround:"); for (unsigned i = 0; i < NV; i++) P(" %lld", llround(V[i])); P("\n");
  P("lrint:"); for (unsigned i = 0; i < NV; i++) P(" %ld", lrint(V[i])); P("\n");
  P("llrint:"); for (unsigned i = 0; i < NV; i++) P(" %lld", llrint(V[i])); P("\n");
  P("frexp:");
  for (unsigned i = 0; i < NV; i++) { int e; double m = frexp(V[i], &e); pv(m); P("/%d", e); }
  P("\n");
  P("modf:");
  for (unsigned i = 0; i < NV; i++) { double ip; double f = modf(V[i], &ip); pv(f); pv(ip); }
  P("\n");
  P("fpclassify:");
  for (unsigned i = 0; i < NV; i++) P(" %d", fpclassify(V[i]));
  P(" nan %d\n", fpclassify(NAN));
  P("flags:");
  for (unsigned i = 0; i < NV; i++) P(" %d%d%d%d", isfinite(V[i]), isinf(V[i]), isnormal(V[i]), signbit(V[i]) != 0);
  P("\n");
}

#define BINARY(f, A, NA, B, NB) do { P("%s:", #f); for (unsigned i = 0; i < NA; i++) for (unsigned j = 0; j < NB; j++) pv(f(A[i], B[j])); P("\n"); } while (0)
static const double W[] = {0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.0, -2.0, 3.0, -3.0, 10.0, 0.1, 1e300, 1e-300, 5e-324, 0.7, 2.5, 1e22, INFINITY, -INFINITY, NAN};
#define NW (sizeof W / sizeof *W)

static void s_binary(void) {
  BINARY(pow, W, NW, W, NW);
  BINARY(atan2, W, NW, W, NW);
}

static void s_binary2(void) {
  BINARY(fmod, W, NW, W, NW); BINARY(remainder, W, NW, W, NW); BINARY(hypot, W, NW, W, NW);
  BINARY(copysign, W, NW, W, NW); BINARY(fdim, W, NW, W, NW); BINARY(fmax, W, NW, W, NW);
  BINARY(fmin, W, NW, W, NW); BINARY(nextafter, W, NW, W, NW);
  P("remquo:");
  for (unsigned i = 0; i < NW; i++) for (unsigned j = 0; j < NW; j++) { int q = 99; double r = remquo(W[i], W[j], &q); pv(r); P("/%d", q); }
  P("\n");
  P("ldexp/scalbn:");
  static const int N[] = {0, 1, -1, 10, -10, 1023, -1022, -1074, 1024, -1075, 2000, -2200};
  for (unsigned i = 0; i < NV; i++) for (unsigned j = 0; j < sizeof N / sizeof *N; j++) { pv(ldexp(V[i], N[j])); pv(scalbn(V[i], N[j])); }
  P("\n");
  P("fma:");
  for (unsigned i = 0; i < NW; i++) for (unsigned j = 0; j < 6; j++) pv(fma(W[i], W[j], W[(i + j) % NW]));
  P("\n");
}

static void s_float(void) {
  static const float F[] = {0.0f, -0.0f, 1.0f, 0.5f, 2.0f, 10.0f, 0.1f, 1e-5f, 1e10f, 3.14159274f, 100.5f, 1e38f, 1e-38f, 1e-45f, 88.0f, -88.0f, INFINITY, -INFINITY, NAN};
#define NF (sizeof F / sizeof *F)
#define FU(f) do { P("%s:", #f); for (unsigned i = 0; i < NF; i++) pvf((double)f(F[i])); P("\n"); } while (0)
  FU(sinf); FU(cosf); FU(tanf); FU(asinf); FU(acosf); FU(atanf); FU(expf); FU(exp2f); FU(expm1f); FU(logf); FU(log2f); FU(log10f); FU(log1pf);
  FU(sinhf); FU(coshf); FU(tanhf); FU(sqrtf); FU(cbrtf); FU(floorf); FU(ceilf); FU(roundf); FU(truncf); FU(rintf); FU(fabsf); FU(erff); FU(tgammaf); FU(lgammaf);
  P("powf:"); for (unsigned i = 0; i < NF; i++) for (unsigned j = 0; j < NF; j++) pvf((double)powf(F[i], F[j])); P("\n");
  P("atan2f:"); for (unsigned i = 0; i < NF; i++) for (unsigned j = 0; j < NF; j++) pvf((double)atan2f(F[i], F[j])); P("\n");
  P("fmodf:"); for (unsigned i = 0; i < NF; i++) for (unsigned j = 0; j < NF; j++) pvf((double)fmodf(F[i], F[j])); P("\n");
  P("hypotf:"); for (unsigned i = 0; i < NF; i++) for (unsigned j = 0; j < NF; j++) pvf((double)hypotf(F[i], F[j])); P("\n");
  P("nextafterf:"); for (unsigned i = 0; i < NF; i++) for (unsigned j = 0; j < 4; j++) pvf((double)nextafterf(F[i], F[j])); P("\n");
  P("ldexpf/frexpf/modff:");
  for (unsigned i = 0; i < NF; i++) { int e; float ip; pvf((double)ldexpf(F[i], 5)); pvf((double)frexpf(F[i], &e)); P("/%d", e); pvf((double)modff(F[i], &ip)); pvf((double)ip); }
  P("\n");
  P("lroundf:"); for (unsigned i = 0; i < NF; i++) P(" %ld", lroundf(F[i])); P("\n");
  P("long double:");
  long double L = 0.7L;
  pvf((double)sinl(L)); pvf((double)expl(L)); pvf((double)logl(L)); pvf((double)powl(L, 3.0L)); pvf((double)floorl(2.5L)); pvf((double)sqrtl(2.0L)); P(" %zu\n", sizeof(long double));
}

static int ebits(double x) { unsigned long long b; memcpy(&b, &x, 8); return (int)((b >> 52) & 0x7ff) - 1023; }
static double fb(unsigned long long b) { double d; memcpy(&d, &b, 8); return d; }
/* A log-uniform argument built from bits, so the probe does not depend on the library under test. */
static double logarg(unsigned long long state, double lo, double hi) {
  int elo = ebits(lo), ehi = ebits(hi);
  int e = elo + (int)((state >> 52) % (unsigned)(ehi - elo + 1));
  double x = fb((state & 0x000fffffffffffffULL) | ((unsigned long long)(1023 + e) << 52));
  return x < lo ? lo : x > hi ? hi : x;
}

static void sweep(const char *name, double (*f)(double), double lo, double hi, int logscale) {
  unsigned long long h = 1469598103934665603ULL, state = 88172645463325252ULL;
  int nans = 0;
  for (int i = 0; i < 6000; i++) {
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    double u = (double)(state >> 11) / 9007199254740992.0;
    double x = logscale ? logarg(state, lo, hi) : lo + (hi - lo) * u;
    if (i % 5 == 0) x = -x;
    double y = f(x);
    char t[48];
    if (isnan(y)) { nans++; snprintf(t, sizeof t, "nan"); } else snprintf(t, sizeof t, "%.12g", y);
    for (char *c = t; *c; c++) h = (h ^ (unsigned char)*c) * 1099511628211ULL;
  }
  P("%s %016llx nans %d\n", name, h, nans);
}

static void s_sweep(void) {
  sweep("exp", exp, 1e-5, 700, 1); sweep("exp2", exp2, 1e-5, 1000, 1); sweep("expm1", expm1, 1e-8, 700, 1);
  sweep("log", log, 1e-300, 1e300, 1); sweep("log1p", log1p, 1e-12, 1e10, 1);
  sweep("sin", sin, 1e-8, 1e6, 1); sweep("cos", cos, 1e-8, 1e6, 1); sweep("tan", tan, 1e-8, 1e6, 1);
  sweep("sinbig", sin, 1e6, 1e300, 1); sweep("cosbig", cos, 1e6, 1e300, 1);
  sweep("asin", asin, 0.0, 0.9999, 0); sweep("acos", acos, 0.0, 0.9999, 0); sweep("atan", atan, 1e-8, 1e8, 1);
  sweep("sinh", sinh, 1e-8, 700, 1); sweep("cosh", cosh, 1e-8, 700, 1); sweep("tanh", tanh, 1e-8, 20, 1);
  sweep("asinh", asinh, 1e-8, 1e100, 1); sweep("acosh", acosh, 1.0000001, 1e100, 1); sweep("atanh", atanh, 1e-8, 0.99999, 1);
  sweep("cbrt", cbrt, 1e-300, 1e300, 1); sweep("erf", erf, 1e-8, 5.9, 1); sweep("erfc", erfc, 1e-8, 26, 1);
  sweep("tgamma", tgamma, 1e-3, 170, 1); sweep("lgamma", lgamma, 1e-3, 1e10, 1);
  sweep("tgammaneg", tgamma, 0.01, 30, 1);
  sweep("exp10", __exp10, 1e-5, 300, 1);
}

static void s_sweep2(void) {
  unsigned long long state = 88172645463325252ULL;
  unsigned long long hp = 1469598103934665603ULL, ha = hp, hh = hp, hf = hp;
  for (int i = 0; i < 6000; i++) {
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    double u = (double)(state >> 11) / 9007199254740992.0;
    state ^= state << 13; state ^= state >> 7; state ^= state << 17;
    double v = (double)(state >> 11) / 9007199254740992.0;
    double x = logarg(state, 0.001, 1e6), y = (v - 0.5) * 40; (void)u;
    double r[4] = {pow(x, y), atan2(y, x), hypot(x, y), fmod(x * 1000, y)};
    unsigned long long *hs[4] = {&hp, &ha, &hh, &hf};
    for (int k = 0; k < 4; k++) {
      char t[48]; snprintf(t, sizeof t, "%.12g", r[k]);
      for (char *c = t; *c; c++) *hs[k] = (*hs[k] ^ (unsigned char)*c) * 1099511628211ULL;
    }
  }
  P("pow %016llx atan2 %016llx hypot %016llx fmod %016llx\n", hp, ha, hh, hf);
}


extern int __isinff(float), __isnanf(float), __isfinitef(float), __isnormalf(float), __signbitf(float), __fpclassifyf(float);
extern int __isinfd(double), __isnand(double), __isfinited(double), __isnormald(double), __signbitd(double);

extern float lgammaf_r(float, int *);
extern long double lgammal_r(long double, int *);

static void s_float2(void) {
  static const float F[] = {0.0f, -0.0f, 1.0f, -1.0f, 0.5f, -0.5f, 2.0f, 10.0f, 0.1f, 1e-5f, 3.14159274f, 100.5f, 1e38f, 1e-38f, 1e-45f, 0.999f, 1.5f, 20.0f, INFINITY, -INFINITY, NAN};
#define NF2 (sizeof F / sizeof *F)
#define FU2(f) do { P("%s:", #f); for (unsigned i = 0; i < NF2; i++) pvf((double)f(F[i])); P("\n"); } while (0)
#define FB2(f) do { P("%s:", #f); for (unsigned i = 0; i < NF2; i++) for (unsigned j = 0; j < NF2; j++) pvf((double)f(F[i], F[j])); P("\n"); } while (0)
  FU2(acoshf); FU2(asinhf); FU2(atanhf); FU2(erfcf); FU2(__sinpif); FU2(__cospif); FU2(__tanpif); FU2(__exp10f); FU2(logbf); FU2(nearbyintf); FU2(exp2f);
  FB2(remainderf); FB2(fdimf); FB2(fmaxf); FB2(fminf); FB2(copysignf); FB2(nexttowardf);
  P("ilogbf:"); for (unsigned i = 0; i < NF2; i++) P(" %d", ilogbf(F[i])); P("\n");
  P("lrintf:"); for (unsigned i = 0; i < NF2; i++) P(" %ld", lrintf(F[i])); P("\n");
  P("llrintf:"); for (unsigned i = 0; i < NF2; i++) P(" %lld", llrintf(F[i])); P("\n");
  P("llroundf:"); for (unsigned i = 0; i < NF2; i++) P(" %lld", llroundf(F[i])); P("\n");
  P("remquof:"); for (unsigned i = 0; i < NF2; i++) for (unsigned j = 0; j < 8; j++) { int q = 99; float r = remquof(F[i], F[j], &q); pvf((double)r); P("/%d", q); } P("\n");
  P("fmaf:"); for (unsigned i = 0; i < NF2; i++) for (unsigned j = 0; j < 6; j++) pvf((double)fmaf(F[i], F[j], F[(i + j) % NF2])); P("\n");
  P("scalbnf:"); for (unsigned i = 0; i < NF2; i++) for (int n = -150; n <= 150; n += 50) { pvf((double)scalbnf(F[i], n)); pvf((double)scalblnf(F[i], n)); } P("\n");
  P("lgammaf_r:"); for (unsigned i = 0; i < NF2; i++) { int sg = 9; float r = lgammaf_r(F[i], &sg); pvf((double)r); P("/%d", sg); } P("\n");
  P("class f:"); for (unsigned i = 0; i < NF2; i++) P(" %d%d%d%d%d%d", __isinff(F[i]) != 0, __isnanf(F[i]) != 0, __isfinitef(F[i]) != 0, __isnormalf(F[i]) != 0, __signbitf(F[i]) != 0, __fpclassifyf(F[i])); P("\n");
  P("sincosf:"); for (unsigned i = 0; i < NF2; i++) { struct __float2 r = __sincosf_stret(F[i]); pvf((double)r.__sinval); pvf((double)r.__cosval); } P("\n");
}

static void s_double2(void) {
  P("class d:"); for (unsigned i = 0; i < NV; i++) P(" %d%d%d%d%d", __isinfd(V[i]) != 0, __isnand(V[i]) != 0, __isfinited(V[i]) != 0, __isnormald(V[i]) != 0, __signbitd(V[i]) != 0); P("\n");
  P("sincos:"); for (unsigned i = 0; i < NV; i++) { struct __double2 r = __sincos_stret(V[i]); pv(r.__sinval); pv(r.__cosval); } P("\n");
  P("scalbln:"); for (unsigned i = 0; i < NV; i++) for (long n = -2200; n <= 2200; n += 550) pv(scalbln(V[i], n)); P("\n");
  P("nexttoward:"); for (unsigned i = 0; i < NW; i++) for (unsigned j = 0; j < NW; j++) pv(nexttoward(W[i], (long double)W[j])); P("\n");
  P("nan:"); { double a = nan(""), b = nan("123"); unsigned long long ba, bb; memcpy(&ba, &a, 8); memcpy(&bb, &b, 8); float c = nanf(""); P(" %d %d %d %d %d", isnan(a), isnan(b), isnan(c), (ba >> 51) & 1, (bb & 0x7ffffffffffffULL) == 123); } P("\n");
  signgam = 0; lgamma(-0.5); P("signgam %d", signgam); lgamma(2.5); P(" %d", signgam); lgamma(-1.5); P(" %d\n", signgam);
}

static void s_ldbl(void) {
  static const long double X[] = {0.0L, -0.0L, 1.0L, -1.0L, 0.5L, -0.5L, 2.0L, 10.0L, 0.1L, 0.7L, 3.5L, -3.5L, 100.25L, 1e300L, 1e-300L, INFINITY, -INFINITY, NAN};
#define NX (sizeof X / sizeof *X)
#define LU(f) do { P("%s:", #f); for (unsigned i = 0; i < NX; i++) pv((double)f(X[i])); P("\n"); } while (0)
#define LB(f) do { P("%s:", #f); for (unsigned i = 0; i < NX; i++) for (unsigned j = 0; j < NX; j++) pv((double)f(X[i], X[j])); P("\n"); } while (0)
  LU(acosl); LU(asinl); LU(atanl); LU(acoshl); LU(asinhl); LU(atanhl); LU(cosl); LU(tanl); LU(coshl); LU(sinhl); LU(tanhl);
  LU(cbrtl); LU(ceill); LU(erfl); LU(erfcl); LU(exp2l); LU(expm1l); LU(fabsl); LU(lgammal); LU(tgammal);
  LU(log10l); LU(log1pl); LU(log2l); LU(logbl); LU(nearbyintl); LU(rintl); LU(roundl); LU(truncl);
  LB(atan2l); LB(copysignl); LB(fdiml); LB(fmaxl); LB(fminl); LB(fmodl); LB(hypotl); LB(nextafterl); LB(nexttowardl); LB(remainderl);
  P("lrintl:"); for (unsigned i = 0; i < NX; i++) P(" %ld", lrintl(X[i])); P("\n");
  P("llrintl:"); for (unsigned i = 0; i < NX; i++) P(" %lld", llrintl(X[i])); P("\n");
  P("lroundl:"); for (unsigned i = 0; i < NX; i++) P(" %ld", lroundl(X[i])); P("\n");
  P("llroundl:"); for (unsigned i = 0; i < NX; i++) P(" %lld", llroundl(X[i])); P("\n");
  P("ilogbl:"); for (unsigned i = 0; i < NX; i++) P(" %d", ilogbl(X[i])); P("\n");
  P("frexpl/modfl/ldexpl:"); for (unsigned i = 0; i < NX; i++) { int e; long double ip; pv((double)frexpl(X[i], &e)); P("/%d", e); pv((double)modfl(X[i], &ip)); pv((double)ip); pv((double)ldexpl(X[i], 7)); pv((double)scalbnl(X[i], -9)); pv((double)scalblnl(X[i], 11)); } P("\n");
  P("remquol:"); for (unsigned i = 0; i < NX; i++) for (unsigned j = 0; j < 8; j++) { int q = 99; long double r = remquol(X[i], X[j], &q); pv((double)r); P("/%d", q); } P("\n");
  P("fmal:"); for (unsigned i = 0; i < NX; i++) for (unsigned j = 0; j < 6; j++) pv((double)fmal(X[i], X[j], X[(i + j) % NX])); P("\n");
  P("lgammal_r:"); for (unsigned i = 0; i < NX; i++) { int sg = 9; long double r = lgammal_r(X[i], &sg); pv((double)r); P("/%d", sg); } P("\n");
  P("nanl:"); { long double a = nanl(""); P(" %d", isnan(a)); } P("\n");
}

int main(void) {
  printf("{\n  \"libm\": [");
  run("exp", s_exp, 20);
  run("trig", s_trig, 20);
  run("hyper", s_hyper, 20);
  run("special", s_special, 20);
  run("round", s_round, 20);
  run("binary", s_binary, 20);
  run("binary2", s_binary2, 20);
  run("float", s_float, 20);
  run("float2", s_float2, 20);
  run("double2", s_double2, 20);
  run("ldbl", s_ldbl, 20);
  run("sweep", s_sweep, 60);
  run("sweep2", s_sweep2, 60);
  printf("\n  ]\n}\n");
  return 0;
}
