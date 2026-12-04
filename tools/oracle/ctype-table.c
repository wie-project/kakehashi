/* Generator (not a scenario): the wide-character class, case-mapping and width
 * tables of one macOS locale.
 *   ctype-table <locale> hash   -> "<fnv hash of the whole table> <locale>"
 *   ctype-table <locale> rust   -> Rust data for locale_ctype.rs
 * Facts come from isw*(), towlower/upper() and wcwidth() over wchar_t
 * 0..0x110000 (Unicode) and 0x8f0000..0x8fffff (EUC-JP three-byte characters).
 * Everything else is unclassified, width -1 and maps to itself: a full sweep
 * of 0..0x1000000 and a sparse one up to 0xffffffff found nothing there.
 * Class bits 0..10: alpha cntrl digit graph lower punct space upper xdigit
 * blank print (the platform's _CTYPE_* flags, probed through iswctype);
 * bits 12..13: wcwidth + 1.
 */
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#define LIMIT 0x110000UL
#define BLOCK 0x8f0000UL
#define BLOCK_END 0x900000UL
static wctype_t T[11];
static wctrans_t TLO, TUP;
static wint_t trlo(wint_t c) { return towctrans(c, TLO); }
static wint_t trup(wint_t c) { return towctrans(c, TUP); }
static const char *NAMES[11] = {"alpha", "cntrl", "digit", "graph", "lower", "punct", "space", "upper", "xdigit", "blank", "print"};

static unsigned mask(unsigned long w) {
  unsigned m = 0;
  for (int i = 0; i < 11; i++) if (iswctype((wint_t)w, T[i])) m |= 1u << i;
  m |= (unsigned)(wcwidth((wchar_t)w) + 1) << 12;
  return m;
}

static unsigned long long fnv(unsigned long long h, unsigned long long v) { return (h ^ v) * 1099511628211ULL; }

/* Case maps as runs: (start, count, delta, step) with constant delta every `step`. */
static void maps(wint_t (*f)(wint_t), const char *name) {
  printf("    &[\n");
  unsigned long w = 0; int n = 0;
  while (w < BLOCK_END) {
    if (w >= LIMIT && w < BLOCK) { w = BLOCK; continue; }
    long d = (long)f((wint_t)w) - (long)w;
    if (!d) { w++; continue; }
    unsigned long start = w, count = 1; unsigned step = 1;
    /* try step 2 first when the next candidate is two ahead */
    long d2 = (long)f((wint_t)(w + 2)) - (long)(w + 2);
    long d1 = (long)f((wint_t)(w + 1)) - (long)(w + 1);
    if (d1 == d) step = 1; else if (d2 == d && d1 == 0) step = 2;
    while (start + count * step < ((start < LIMIT) ? LIMIT : BLOCK_END)) {
      unsigned long nx = start + count * step; long dn = (long)f((wint_t)nx) - (long)nx;
      if (dn != d) break;
      if (step == 2 && (long)f((wint_t)(nx - 1)) != (long)(nx - 1)) break;
      count++;
    }
    printf("        (0x%lx, %lu, %ld, %u),%s", start, count, d, step, (++n % 4) ? " " : "\n");
    w = start + (count - 1) * step + 1;
  }
  printf("\n    ],\n"); (void)name;
}

/* Membership of the chain nextwctype() walks (from -1), per class, which on
 * macOS is not always the same set iswctype() accepts. Domain index: values
 * below LIMIT map to themselves, the EUC-JP block follows at LIMIT. */
#define DOMAIN (LIMIT + (BLOCK_END - BLOCK))
static unsigned short chain_mask[DOMAIN];
static unsigned long dom(unsigned long w) { return w < LIMIT ? w : (w >= BLOCK && w < BLOCK_END ? LIMIT + (w - BLOCK) : DOMAIN); }

static void next_runs(unsigned *same_out) {
  for (int k = 0; k < 11; k++) {
    for (wint_t x = nextwctype((wint_t)-1, T[k]); x != (wint_t)-1; x = nextwctype(x, T[k])) {
      unsigned long d = dom(x);
      if (d < DOMAIN) chain_mask[d] |= (unsigned short)(1u << k);
      else break;
    }
  }
  unsigned same = 1;
  for (unsigned long w = 0; w < BLOCK_END; w = (w + 1 == LIMIT) ? BLOCK : w + 1)
    if (chain_mask[dom(w)] != (mask(w) & 0x7ff)) { same = 0; break; }
  *same_out = same;
}

int main(int argc, char **argv) {
  if (argc < 3 || !setlocale(LC_ALL, argv[1])) return 2;
  for (int i = 0; i < 11; i++) T[i] = wctype(NAMES[i]);
  TLO = wctrans("tolower"); TUP = wctrans("toupper");
  int rust = !strcmp(argv[2], "rust");
  unsigned long long h = 1469598103934665603ULL;
  unsigned prev = 0xffffffffu; unsigned long runs = 0;
  if (rust) printf("    &[\n");
  int col = 0;
  for (unsigned long w = 0; w < BLOCK_END; w = (w + 1 == LIMIT) ? BLOCK : w + 1) {
    unsigned m = mask(w);
    h = fnv(h, m); h = fnv(h, towlower((wint_t)w)); h = fnv(h, towupper((wint_t)w));
    h = fnv(h, trlo((wint_t)w)); h = fnv(h, trup((wint_t)w));
    if (m != prev) { prev = m; runs++; if (rust) { printf("        (0x%lx, 0x%x),%s", w, m, (++col % 6) ? " " : "\n"); } }
    if (w + 1 == LIMIT && prev != 0) { prev = 0; if (rust) printf("        (0x%lx, 0x0),%s", LIMIT, (++col % 6) ? " " : "\n"); }
  }
  if (rust) printf("        (0x%lx, 0x0),", BLOCK_END);
  if (!rust) { printf("%016llx %s\n", h, argv[1]); return 0; }
  printf("\n    ],\n");
  maps(towlower, "lower");
  maps(towupper, "upper");
  /* towctrans("tolower"/"toupper") differs from towlower/towupper in a few
   * locales; emit its own maps only then (an empty block means "same"). */
  {
    unsigned same; next_runs(&same);
    if (same) printf("    &[\n    ],\n");
    else {
      printf("    &[\n"); unsigned pv = 0xffffffffu; int col = 0;
      for (unsigned long w = 0; w < BLOCK_END; w = (w + 1 == LIMIT) ? BLOCK : w + 1) {
        unsigned m = chain_mask[dom(w)];
        if (m != pv) { pv = m; printf("        (0x%lx, 0x%x),%s", w, m, (++col % 6) ? " " : "\n"); }
        if (w + 1 == LIMIT && pv != 0) { pv = 0; printf("        (0x%lx, 0x0),", LIMIT); }
      }
      printf("        (0x%lx, 0x0),\n    ],\n", BLOCK_END);
    }
  }
  for (int k = 0; k < 2; k++) {
    int same = 1;
    for (unsigned long w = 0; same && w < BLOCK_END; w = (w + 1 == LIMIT) ? BLOCK : w + 1)
      if ((k ? trup : trlo)((wint_t)w) != (k ? towupper : towlower)((wint_t)w)) same = 0;
    if (same) printf("    &[\n    ],\n"); else maps(k ? trup : trlo, "");
  }
  return 0;
}
