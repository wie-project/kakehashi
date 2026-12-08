/* Oracle scenario (digest): CCDigest, and the corecrypto calls Apple ld uses
 * (ccsha256_di / ccsha1_di, ccdigest_init, ccdigest_update, di->final). */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The leading fields of `struct ccdigest_info`. */
struct di {
  size_t output_size, state_size, block_size, oid_size;
  const void *oid, *initial_state;
  void (*compress)(void *, size_t, const void *);
  void (*final)(const struct di *, void *, unsigned char *);
};
extern const struct di *ccsha256_di(void);
extern const struct di *ccsha1_di(void);
extern void ccdigest_init(const struct di *, void *);
extern void ccdigest_update(const struct di *, void *, size_t, const void *);
extern int CCDigest(uint32_t, const uint8_t *, size_t, uint8_t *);

static int first = 1;
static unsigned char data[100000];

static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end(void) { printf("\"}"); }
static void hex(const unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static const size_t lengths[] = {0, 1, 3, 55, 56, 57, 63, 64, 65, 111, 112, 119, 120,
                                 127, 128, 129, 1000, 4096, 16384, 100000};
#define COUNT (sizeof lengths / sizeof lengths[0])

/* One-shot: every algorithm number, with a guard to see what is written. */
static void s_one_shot(uint32_t alg, const char *name, size_t size) {
  begin(name);
  for (size_t i = 0; i < COUNT; i++) {
    unsigned char out[80];
    memset(out, 0xAA, sizeof out);
    int rc = CCDigest(alg, data, lengths[i], out);
    size_t written = sizeof out;
    while (written && out[written - 1] == 0xAA) written--;
    printf("%zu: %d ", lengths[i], rc);
    hex(out, size);
    printf(" rest untouched %d\\n", written <= size);
  }
  end();
}

static void digest(const struct di *di, size_t len, size_t piece, unsigned char *out) {
  unsigned char ctx[512];
  memset(ctx, 0x55, sizeof ctx);
  ccdigest_init(di, ctx);
  for (size_t at = 0; at < len;) {
    size_t n = len - at < piece ? len - at : piece;
    ccdigest_update(di, ctx, n, data + at);
    at += n;
  }
  di->final(di, ctx, out);
}

static void s_streaming(const struct di *di, const char *name) {
  begin(name);
  size_t pieces[] = {1, 7, 63, 64, 65, 4096, 100000};
  printf("sizes %zu %zu %zu\\n", di->output_size, di->state_size, di->block_size);
  for (size_t i = 0; i < COUNT; i++) {
    unsigned char want[64], out[64];
    digest(di, lengths[i], 100000, want);
    int same = 1;
    for (size_t k = 0; k < sizeof pieces / sizeof pieces[0]; k++) {
      if (lengths[i] > 20000 && pieces[k] < 63) continue;
      digest(di, lengths[i], pieces[k], out);
      same &= memcmp(want, out, di->output_size) == 0;
    }
    printf("%zu: ", lengths[i]);
    hex(want, di->output_size);
    printf(" any split %d\\n", same);
  }
  end();
}

/* Where the context keeps its state, and how much of it is used. */
static void s_context(const struct di *di, const char *name) {
  begin(name);
  unsigned char ctx[512];
  memset(ctx, 0x55, sizeof ctx);
  ccdigest_init(di, ctx);
  size_t decl = di->state_size + 8 + di->block_size + 4;
  size_t used = sizeof ctx;
  while (used && ctx[used - 1] == 0x55) used--;
  printf("init stays inside the declared size %d\\n", used <= decl);
  ccdigest_update(di, ctx, 70, data);
  used = sizeof ctx;
  while (used && ctx[used - 1] == 0x55) used--;
  printf("update stays inside %d\\n", used <= decl);
  end();
}

int main(void) {
  for (size_t i = 0; i < sizeof data; i++) data[i] = (unsigned char)(i * 7 + (i >> 8) + 1);
  printf("{\n  \"digest\": [");
  s_one_shot(3, "CCDigest-md5", 16);
  s_one_shot(8, "CCDigest-sha1", 20);
  s_one_shot(10, "CCDigest-sha256", 32);
  begin("CCDigest-errors");
  unsigned char out[80];
  printf("none %d ", CCDigest(0, data, 4, out));
  printf("unknown %d ", CCDigest(99, data, 4, out));
  printf("null output %d ", CCDigest(10, data, 4, NULL));
  printf("null data %d", CCDigest(10, NULL, 4, out));
  end();
  s_streaming(ccsha256_di(), "ccdigest-sha256");
  s_streaming(ccsha1_di(), "ccdigest-sha1");
  s_context(ccsha256_di(), "context-sha256");
  s_context(ccsha1_di(), "context-sha1");
  printf("\n  ]\n}\n");
  return 0;
}
