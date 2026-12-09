// Freestanding C++ exception runtime for arm64 macOS guests: the stack
// unwinder (_Unwind_*), the C++ personality routine, and the __cxa_* entry
// points a compiler emits for throw and catch.
//
// Frame layout comes from the guest image's __TEXT,__unwind_info (the compact
// unwind encodings, a public format) which the runtime hands over per image
// through __kh_unwind_image. Functions that need a DWARF description are not
// handled yet and end the walk with an error.
//
// Behaviour is checked by tests/golden/cxxexc.

typedef unsigned long u64;
typedef long i64;
typedef unsigned u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long size_t;

extern "C" {
long __kh_unwind_image(u64 pc, u64 *out);
void *malloc(size_t);
void *calloc(size_t, size_t);
void free(void *);
size_t strlen(const char *);
int strcmp(const char *, const char *);
long write(int, const void *, size_t);
void abort(void);
int vsnprintf(char *, size_t, const char *, __builtin_va_list);
char *__cxa_demangle(const char *, char *, size_t *, int *);
int pthread_key_create(unsigned long *, void (*)(void *));
void *pthread_getspecific(unsigned long);
int pthread_setspecific(unsigned long, const void *);
}

namespace std {
[[noreturn]] void terminate() noexcept;
}

// ── register context ────────────────────────────────────────────────────────

// Offsets are used by the assembly below.
struct Ctx {
  u64 x[31];      // x0..x30
  u64 sp;         // 248
  u64 pc;         // 256
  double d[8];    // 264: d8..d15
  u64 lsda;       // 328
  u64 start;      // 336
  u64 pad;
};
static_assert(sizeof(Ctx) == 352, "assembly stubs assume this size");

enum { URC_NO_REASON = 0, URC_FOREIGN_EXCEPTION_CAUGHT = 1, URC_FATAL_PHASE2_ERROR = 2,
       URC_FATAL_PHASE1_ERROR = 3, URC_NORMAL_STOP = 4, URC_END_OF_STACK = 5,
       URC_HANDLER_FOUND = 6, URC_INSTALL_CONTEXT = 7, URC_CONTINUE_UNWIND = 8 };
enum { UA_SEARCH = 1, UA_CLEANUP = 2, UA_HANDLER_FRAME = 4, UA_FORCE = 8 };

struct alignas(16) UnwindException {
  u64 exception_class;
  void (*exception_cleanup)(int, UnwindException *);
  u64 private_1;
  u64 private_2;
};

// The save area and the jump are the only places that know register names.
__asm__(
    ".text\n"
    ".globl __Unwind_RaiseException\n"
    ".p2align 2\n"
    "__Unwind_RaiseException:\n"
    "  sub sp, sp, #352\n"
    "  stp x19, x20, [sp, #152]\n"
    "  stp x21, x22, [sp, #168]\n"
    "  stp x23, x24, [sp, #184]\n"
    "  stp x25, x26, [sp, #200]\n"
    "  stp x27, x28, [sp, #216]\n"
    "  stp x29, x30, [sp, #232]\n"
    "  add x9, sp, #352\n"
    "  str x9, [sp, #248]\n"
    "  str x30, [sp, #256]\n"
    "  stp d8, d9, [sp, #264]\n"
    "  stp d10, d11, [sp, #280]\n"
    "  stp d12, d13, [sp, #296]\n"
    "  stp d14, d15, [sp, #312]\n"
    "  mov x1, x0\n"
    "  mov x0, sp\n"
    "  bl ___kh_unwind_raise\n"
    "  ldp x29, x30, [sp, #232]\n"
    "  add sp, sp, #352\n"
    "  ret\n"
    ".globl __Unwind_Resume\n"
    ".p2align 2\n"
    "__Unwind_Resume:\n"
    "  sub sp, sp, #352\n"
    "  stp x19, x20, [sp, #152]\n"
    "  stp x21, x22, [sp, #168]\n"
    "  stp x23, x24, [sp, #184]\n"
    "  stp x25, x26, [sp, #200]\n"
    "  stp x27, x28, [sp, #216]\n"
    "  stp x29, x30, [sp, #232]\n"
    "  add x9, sp, #352\n"
    "  str x9, [sp, #248]\n"
    "  str x30, [sp, #256]\n"
    "  stp d8, d9, [sp, #264]\n"
    "  stp d10, d11, [sp, #280]\n"
    "  stp d12, d13, [sp, #296]\n"
    "  stp d14, d15, [sp, #312]\n"
    "  mov x1, x0\n"
    "  mov x0, sp\n"
    "  bl ___kh_unwind_resume\n"
    "  brk #0\n"
    ".globl ___kh_unwind_install\n"
    ".p2align 2\n"
    "___kh_unwind_install:\n"
    "  ldp x19, x20, [x0, #152]\n"
    "  ldp x21, x22, [x0, #168]\n"
    "  ldp x23, x24, [x0, #184]\n"
    "  ldp x25, x26, [x0, #200]\n"
    "  ldp x27, x28, [x0, #216]\n"
    "  ldr x29, [x0, #232]\n"
    "  ldr x30, [x0, #240]\n"
    "  ldp d8, d9, [x0, #264]\n"
    "  ldp d10, d11, [x0, #280]\n"
    "  ldp d12, d13, [x0, #296]\n"
    "  ldp d14, d15, [x0, #312]\n"
    "  ldr x9, [x0, #248]\n"
    "  ldr x10, [x0, #256]\n"
    "  mov sp, x9\n"
    "  ldr x1, [x0, #8]\n"
    "  ldr x0, [x0, #0]\n"
    "  br x10\n");

extern "C" [[noreturn]] void __kh_unwind_install(Ctx *);
extern "C" int _Unwind_RaiseException(UnwindException *);
extern "C" void *__cxa_begin_catch(void *);

// ── unwind info lookup ──────────────────────────────────────────────────────

namespace {

struct Image {
  u64 base, text_lo, text_hi, info, info_len, eh, eh_len;
};

struct Func {
  u64 eh;      // __eh_frame address (DWARF-described functions)
  u64 start;
  u32 encoding;
  u64 lsda;
  u64 personality;
};

template <class T>
T rd(u64 addr) {
  return *reinterpret_cast<const T *>(addr);
}

bool image_for(u64 pc, Image &im) {
  u64 b[7];
  if (__kh_unwind_image(pc, b) != 1) return false;
  im = {b[0], b[1], b[2], b[3], b[4], b[5], b[6]};
  return true;
}

// Locate the compact unwind record of the function holding `pc`.
bool find_func(const Image &im, u64 pc, Func &f) {
  if (!im.info) return false;
  u64 off = pc - im.base;
  u64 h = im.info;
  if (rd<u32>(h) != 1) return false;
  u32 common_off = rd<u32>(h + 4), common_n = rd<u32>(h + 8);
  u32 pers_off = rd<u32>(h + 12), pers_n = rd<u32>(h + 16);
  u32 idx_off = rd<u32>(h + 20), idx_n = rd<u32>(h + 24);
  if (idx_n < 2) return false;
  // The last first-level entry is a sentinel for the end of the code.
  u64 idx = h + idx_off;
  u32 lo = 0, hi = idx_n - 1;
  if (off < rd<u32>(idx) || off >= rd<u32>(idx + (u64)(idx_n - 1) * 12)) return false;
  while (hi - lo > 1) {
    u32 mid = (lo + hi) / 2;
    if (rd<u32>(idx + (u64)mid * 12) <= off) lo = mid; else hi = mid;
  }
  u64 ent = idx + (u64)lo * 12;
  u32 first_fn = rd<u32>(ent);
  u32 page_off = rd<u32>(ent + 4);
  u32 lsda_lo = rd<u32>(ent + 8);
  u32 lsda_hi = rd<u32>(ent + 12 + 8);
  if (page_off == 0) return false;
  u64 page = h + page_off;
  u32 kind = rd<u32>(page);
  u32 fn_off = 0, enc = 0;
  if (kind == 2) {
    u16 eo = rd<u16>(page + 4), en = rd<u16>(page + 6);
    u64 e = page + eo;
    u32 l = 0, r = en;
    if (en == 0) return false;
    while (r - l > 1) {
      u32 m = (l + r) / 2;
      if (rd<u32>(e + (u64)m * 8) <= off) l = m; else r = m;
    }
    fn_off = rd<u32>(e + (u64)l * 8);
    enc = rd<u32>(e + (u64)l * 8 + 4);
  } else if (kind == 3) {
    u16 eo = rd<u16>(page + 4), en = rd<u16>(page + 6);
    u16 co = rd<u16>(page + 8);
    u64 e = page + eo;
    if (en == 0) return false;
    u32 l = 0, r = en;
    while (r - l > 1) {
      u32 m = (l + r) / 2;
      if ((rd<u32>(e + (u64)m * 4) & 0xffffff) + first_fn <= off) l = m; else r = m;
    }
    u32 v = rd<u32>(e + (u64)l * 4);
    fn_off = (v & 0xffffff) + first_fn;
    u32 ei = v >> 24;
    enc = ei < common_n ? rd<u32>(h + common_off + (u64)ei * 4)
                        : rd<u32>(page + co + (u64)(ei - common_n) * 4);
  } else {
    return false;
  }
  f.start = im.base + fn_off;
  f.eh = im.eh;
  f.encoding = enc;
  f.lsda = 0;
  f.personality = 0;
  u32 pi = (enc >> 28) & 3;
  if (pi != 0 && pi <= pers_n) {
    f.personality = rd<u64>(im.base + rd<u32>(h + pers_off + (u64)(pi - 1) * 4));
  }
  if (enc & 0x40000000) {
    u64 l = h + lsda_lo, e = h + lsda_hi;
    for (; l < e; l += 8) {
      if (rd<u32>(l) == fn_off) { f.lsda = im.base + rd<u32>(l + 4); break; }
    }
  }
  return true;
}

// Fill the context's lsda/start for the frame at c.pc and return its info.
bool frame_info(Ctx &c, Func &f) {
  Image im;
  u64 look = c.pc - 1;
  if (!image_for(look, im) || !find_func(im, look, f)) return false;
  c.lsda = f.lsda;
  c.start = f.start;
  return true;
}


// ── DWARF call frame information (functions the compact format cannot encode) ──

struct Rule {
  int kind;  // 0 unchanged, 1 saved at CFA+off, 2 undefined
  i64 off;
};
struct CfiState {
  int cfa_reg;
  i64 cfa_off;
  Rule r[96];
};

u64 read_uleb(const u8 *&p) {
  u64 r = 0;
  int s = 0;
  u8 b;
  do {
    b = *p++;
    r |= u64(b & 0x7f) << s;
    s += 7;
  } while (b & 0x80);
  return r;
}
i64 read_sleb(const u8 *&p) {
  u64 r = 0;
  int s = 0;
  u8 b;
  do {
    b = *p++;
    r |= u64(b & 0x7f) << s;
    s += 7;
  } while (b & 0x80);
  if (s < 64 && (b & 0x40)) r |= ~u64(0) << s;
  return static_cast<i64>(r);
}

// Skip a pointer written with DWARF encoding `enc` (only its size matters here).
void skip_encoded(const u8 *&p, u8 enc) {
  switch (enc & 0x0f) {
    case 0x01: case 0x09: read_uleb(p); break;
    case 0x02: case 0x0a: p += 2; break;
    case 0x03: case 0x0b: p += 4; break;
    default: p += 8; break;
  }
}

// Run CFA instructions until the location passes `target`.
bool run_cfi(const u8 *p, const u8 *end, u64 &loc, u64 target, i64 code_align, i64 data_align,
             CfiState &st, const CfiState *initial, CfiState *stack, int &depth, u8 fde_enc) {
  while (p < end) {
    u8 op = *p++;
    u8 hi = op & 0xc0, lo = op & 0x3f;
    if (hi == 0x40) {
      loc += static_cast<u64>(lo) * code_align;
      if (loc > target) return true;
    } else if (hi == 0x80) {
      i64 o = static_cast<i64>(read_uleb(p)) * data_align;
      if (lo < 96) st.r[lo] = {1, o};
    } else if (hi == 0xc0) {
      if (lo < 96) st.r[lo] = initial ? initial->r[lo] : Rule{0, 0};
    } else {
      switch (op) {
        case 0x00: break;
        case 0x01: { u64 v = *reinterpret_cast<const u64 *>(p); p += 8; loc = v; if (loc > target) return true; break; }
        case 0x02: loc += static_cast<u64>(*p++) * code_align; if (loc > target) return true; break;
        case 0x03: loc += static_cast<u64>(*reinterpret_cast<const u16 *>(p)) * code_align; p += 2; if (loc > target) return true; break;
        case 0x04: loc += static_cast<u64>(*reinterpret_cast<const u32 *>(p)) * code_align; p += 4; if (loc > target) return true; break;
        case 0x05: { u64 r = read_uleb(p); i64 o = static_cast<i64>(read_uleb(p)) * data_align; if (r < 96) st.r[r] = {1, o}; break; }
        case 0x06: { u64 r = read_uleb(p); if (r < 96) st.r[r] = initial ? initial->r[r] : Rule{0, 0}; break; }
        case 0x07: { u64 r = read_uleb(p); if (r < 96) st.r[r] = {2, 0}; break; }
        case 0x08: { u64 r = read_uleb(p); if (r < 96) st.r[r] = {0, 0}; break; }
        case 0x09: read_uleb(p); read_uleb(p); break;
        case 0x0a: if (depth < 8) stack[depth++] = st; break;
        case 0x0b: if (depth > 0) st = stack[--depth]; break;
        case 0x0c: st.cfa_reg = static_cast<int>(read_uleb(p)); st.cfa_off = static_cast<i64>(read_uleb(p)); break;
        case 0x0d: st.cfa_reg = static_cast<int>(read_uleb(p)); break;
        case 0x0e: st.cfa_off = static_cast<i64>(read_uleb(p)); break;
        case 0x0f: case 0x10: case 0x16: return false;  // expressions
        case 0x11: { u64 r = read_uleb(p); i64 o = read_sleb(p) * data_align; if (r < 96) st.r[r] = {1, o}; break; }
        case 0x12: st.cfa_reg = static_cast<int>(read_uleb(p)); st.cfa_off = read_sleb(p) * data_align; break;
        case 0x13: st.cfa_off = read_sleb(p) * data_align; break;
        case 0x2d: break;  // negate_ra_state: pointer authentication is not modelled
        case 0x2e: read_uleb(p); break;
        default: return false;
      }
    }
  }
  (void)fde_enc;
  return true;
}

// Step out of a function described by the FDE at `fde_off` in __eh_frame.
int step_dwarf(Ctx &c, const Func &f, u32 fde_off) {
  if (!f.eh) return 2;
  const u8 *fde = reinterpret_cast<const u8 *>(f.eh + fde_off);
  u32 flen = *reinterpret_cast<const u32 *>(fde);
  if (flen == 0 || flen == 0xffffffff) return 2;
  const u8 *fp = fde + 4;
  const u8 *fend = fp + flen;
  u32 cie_back = *reinterpret_cast<const u32 *>(fp);
  const u8 *cie = fp - cie_back;
  const u8 *cp = cie + 4 + 4;  // length, id
  u8 version = *cp++;
  const char *aug = reinterpret_cast<const char *>(cp);
  while (*cp++) {
  }
  i64 code_align = static_cast<i64>(read_uleb(cp));
  i64 data_align = read_sleb(cp);
  if (version == 1) cp++; else read_uleb(cp);
  u8 fde_enc = 0;
  bool z = aug[0] == 'z';
  const u8 *cie_instr;
  if (z) {
    u64 alen = read_uleb(cp);
    const u8 *ap = cp;
    for (const char *a = aug + 1; *a; a++) {
      if (*a == 'R') fde_enc = *ap++;
      else if (*a == 'P') { u8 e = *ap++; skip_encoded(ap, e); }
      else if (*a == 'L') ap++;
    }
    cie_instr = cp + alen;
  } else {
    cie_instr = cp;
  }
  u32 cie_len = *reinterpret_cast<const u32 *>(cie);
  const u8 *cie_end = cie + 4 + cie_len;

  // FDE header: pc_begin, pc_range, augmentation data.
  const u8 *q = fp + 4;
  skip_encoded(q, fde_enc);
  skip_encoded(q, fde_enc & 0x0f);
  if (z) {
    u64 alen = read_uleb(q);
    q += alen;
  }

  CfiState init{};
  init.cfa_reg = 31;
  init.cfa_off = 0;
  CfiState stack[8];
  int depth = 0;
  u64 loc = 0;
  u64 target = ~u64(0);  // run the CIE to the end
  if (!run_cfi(cie_instr, cie_end, loc, target, code_align, data_align, init, nullptr, stack, depth, fde_enc)) return 2;

  CfiState st = init;
  // Locations are relative: the FDE starts at the function start.
  loc = f.start;
  u64 lookup = c.pc - 1;
  depth = 0;
  if (!run_cfi(q, fend, loc, lookup, code_align, data_align, st, &init, stack, depth, fde_enc)) return 2;

  if (st.cfa_reg > 31) return 2;
  u64 base = st.cfa_reg == 31 ? c.sp : c.x[st.cfa_reg];
  u64 cfa = base + static_cast<u64>(st.cfa_off);
  Ctx next = c;
  for (int r = 0; r < 31; r++) {
    if (st.r[r].kind == 1) next.x[r] = rd<u64>(cfa + static_cast<u64>(st.r[r].off));
  }
  for (int r = 0; r < 8; r++) {
    if (st.r[72 + r].kind == 1) next.d[r] = rd<double>(cfa + static_cast<u64>(st.r[72 + r].off));
  }
  c = next;
  c.sp = cfa;
  c.pc = c.x[30];
  return c.pc == 0 ? 1 : 0;
}

// Move from a frame to its caller. 0 = ok, 1 = end of stack, 2 = unsupported.
int step(Ctx &c, const Func &f) {
  u32 enc = f.encoding;
  u32 mode = enc & 0x0f000000;
  u64 cfa;
  u64 save_base;
  if (mode == 0x04000000) {  // frame pointer based
    u64 fp = c.x[29];
    if (fp == 0) return 1;
    cfa = fp + 16;
    save_base = fp;
  } else if (mode == 0x02000000) {  // frameless
    cfa = c.sp + ((enc >> 12) & 0xfff) * 16;
    save_base = cfa;
  } else if (mode == 0x03000000) {
    return step_dwarf(c, f, enc & 0xffffff);
  } else {
    return mode == 0 ? 1 : 2;
  }
  // Callee-saved pairs sit below the frame record (frame) or the CFA (frameless).
  u64 at = save_base;
  if (mode == 0x04000000) {
    for (int p = 0; p < 5; p++) {
      if (enc & (1u << p)) {
        c.x[19 + 2 * p] = rd<u64>(at - 8);
        c.x[20 + 2 * p] = rd<u64>(at - 16);
        at -= 16;
      }
    }
    for (int p = 0; p < 4; p++) {
      if (enc & (0x100u << p)) {
        c.d[2 * p] = rd<double>(at - 8);
        c.d[2 * p + 1] = rd<double>(at - 16);
        at -= 16;
      }
    }
    c.x[29] = rd<u64>(save_base);
    c.x[30] = rd<u64>(save_base + 8);
  } else {
    for (int p = 0; p < 5; p++) {
      if (enc & (1u << p)) {
        c.x[19 + 2 * p] = rd<u64>(at - 8);
        c.x[20 + 2 * p] = rd<u64>(at - 16);
        at -= 16;
      }
    }
    for (int p = 0; p < 4; p++) {
      if (enc & (0x100u << p)) {
        c.d[2 * p] = rd<double>(at - 8);
        c.d[2 * p + 1] = rd<double>(at - 16);
        at -= 16;
      }
    }
  }
  c.sp = cfa;
  c.pc = c.x[30];
  return c.pc == 0 ? 1 : 0;
}

}  // namespace

// ── the _Unwind_* accessors a personality routine uses ──────────────────────

extern "C" {

u64 _Unwind_GetGR(Ctx *c, int r) { return r >= 0 && r < 31 ? c->x[r] : r == 31 ? c->sp : 0; }
void _Unwind_SetGR(Ctx *c, int r, u64 v) {
  if (r >= 0 && r < 31) c->x[r] = v;
  else if (r == 31) c->sp = v;
}
u64 _Unwind_GetIP(Ctx *c) { return c->pc; }
void _Unwind_SetIP(Ctx *c, u64 v) { c->pc = v; }
u64 _Unwind_GetIPInfo(Ctx *c, int *before) {
  *before = 0;
  return c->pc;
}
u64 _Unwind_GetLanguageSpecificData(Ctx *c) { return c->lsda; }
u64 _Unwind_GetRegionStart(Ctx *c) { return c->start; }
u64 _Unwind_GetCFA(Ctx *c) { return c->sp; }
u64 _Unwind_GetDataRelBase(Ctx *) { return 0; }
u64 _Unwind_GetTextRelBase(Ctx *) { return 0; }

void _Unwind_DeleteException(UnwindException *e) {
  if (e->exception_cleanup) e->exception_cleanup(URC_FOREIGN_EXCEPTION_CAUGHT, e);
}

}  // extern "C"

namespace {

typedef int (*Personality)(int, int, u64, UnwindException *, Ctx *);

// Both phases walk the same frames; `handler_sp`/`handler_pc` name the frame
// the search phase chose.
int walk(Ctx *start, UnwindException *exc, bool search, u64 handler_sp, u64 handler_pc,
         u64 *found_sp, u64 *found_pc) {
  Ctx c = *start;
  for (;;) {
    Func f;
    if (!frame_info(c, f)) return search ? URC_END_OF_STACK : URC_FATAL_PHASE2_ERROR;
    if (f.personality) {
      int actions = search ? UA_SEARCH : UA_CLEANUP;
      bool handler_frame = !search && c.sp == handler_sp && c.pc == handler_pc;
      if (handler_frame) actions |= UA_HANDLER_FRAME;
      int rc = reinterpret_cast<Personality>(f.personality)(1, actions, exc->exception_class, exc, &c);
      if (search && rc == URC_HANDLER_FOUND) {
        *found_sp = c.sp;
        *found_pc = c.pc;
        return URC_HANDLER_FOUND;
      }
      if (!search && rc == URC_INSTALL_CONTEXT) __kh_unwind_install(&c);
      if (rc != URC_CONTINUE_UNWIND) return search ? URC_FATAL_PHASE1_ERROR : URC_FATAL_PHASE2_ERROR;
      if (handler_frame) return URC_FATAL_PHASE2_ERROR;
    }
    int s = step(c, f);
    if (s == 1) return search ? URC_END_OF_STACK : URC_FATAL_PHASE2_ERROR;
    if (s == 2) return search ? URC_FATAL_PHASE1_ERROR : URC_FATAL_PHASE2_ERROR;
  }
}

}  // namespace

extern "C" {

int __kh_unwind_raise(Ctx *start, UnwindException *exc) {
  u64 sp = 0, pc = 0;
  int rc = walk(start, exc, true, 0, 0, &sp, &pc);
  if (rc != URC_HANDLER_FOUND) return rc;
  exc->private_1 = sp;
  exc->private_2 = pc;
  rc = walk(start, exc, false, sp, pc, nullptr, nullptr);
  return rc;  // only reached on failure: a successful walk jumps to a landing pad
}

void __kh_unwind_resume(Ctx *start, UnwindException *exc) {
  int rc = walk(start, exc, false, exc->private_1, exc->private_2, nullptr, nullptr);
  (void)rc;
  abort();
}

int _Unwind_Resume_or_Rethrow(UnwindException *exc);
}

// ── type_info and the conversions a catch clause may need ───────────────────

extern "C" {
extern const void *_ZTVN10__cxxabiv117__class_type_infoE[];
extern const void *_ZTVN10__cxxabiv120__si_class_type_infoE[];
extern const void *_ZTVN10__cxxabiv121__vmi_class_type_infoE[];
extern const void *_ZTVN10__cxxabiv119__pointer_type_infoE[];
extern const char _ZTIv[];
extern const char _ZTISt9exception[];
}

namespace {

struct TI {
  const void *vptr;
  u64 name;
};
struct SiTI : TI {
  const TI *base;
};
struct BaseInfo {
  const TI *type;
  i64 offset_flags;
};
struct VmiTI : TI {
  u32 flags;
  u32 count;
  BaseInfo bases[1];
};
struct PtrTI : TI {
  u32 flags;
  const TI *pointee;
};

enum Kind { K_OTHER, K_CLASS, K_SI, K_VMI, K_POINTER };

bool in_table(const void *vptr, const void *const *table) {
  u64 v = reinterpret_cast<u64>(vptr), t = reinterpret_cast<u64>(table);
  return v >= t && v < t + 64;
}
Kind kind_of(const TI *t) {
  if (in_table(t->vptr, _ZTVN10__cxxabiv117__class_type_infoE)) return K_CLASS;
  if (in_table(t->vptr, _ZTVN10__cxxabiv120__si_class_type_infoE)) return K_SI;
  if (in_table(t->vptr, _ZTVN10__cxxabiv121__vmi_class_type_infoE)) return K_VMI;
  if (in_table(t->vptr, _ZTVN10__cxxabiv119__pointer_type_infoE)) return K_POINTER;
  return K_OTHER;
}

const u64 kNonUnique = u64(1) << 63;

bool same_type(const TI *a, const TI *b) {
  if (a == b) return true;
  if (a->name == b->name) return true;
  if (((a->name | b->name) & kNonUnique) == 0) return false;
  return strcmp(reinterpret_cast<const char *>(a->name & ~kNonUnique),
                reinterpret_cast<const char *>(b->name & ~kNonUnique)) == 0;
}

// Count the public paths from `t` (an object at `obj`) to the type `target`.
int find_bases(const TI *t, char *obj, const TI *target, char **out) {
  if (same_type(t, target)) {
    if (*out != nullptr && *out != obj) return 2;
    *out = obj;
    return 1;
  }
  Kind k = kind_of(t);
  if (k == K_SI) return find_bases(static_cast<const SiTI *>(t)->base, obj, target, out);
  if (k != K_VMI) return 0;
  const VmiTI *v = static_cast<const VmiTI *>(t);
  int n = 0;
  for (u32 i = 0; i < v->count; i++) {
    const BaseInfo &b = v->bases[i];
    if (!(b.offset_flags & 2)) continue;  // not public
    i64 off = b.offset_flags >> 8;
    char *p;
    if (b.offset_flags & 1) {  // virtual base: offset lives in the vtable
      u64 vt = *reinterpret_cast<u64 *>(obj);
      p = obj + *reinterpret_cast<i64 *>(vt + off);
    } else {
      p = obj + off;
    }
    int r = find_bases(b.type, p, target, out);
    if (r > 1) return r;
    if (r == 1) n = 1;  // reaching the same subobject twice is not ambiguous
  }
  return n;
}

bool is_class(Kind k) { return k == K_CLASS || k == K_SI || k == K_VMI; }

// Can a handler for `catch_t` take an object of type `thrown_t` at *adjusted?
// On success *adjusted is what the handler receives.
bool can_catch(const TI *catch_t, const TI *thrown_t, void **adjusted) {
  Kind ck = kind_of(catch_t), tk = kind_of(thrown_t);
  if (same_type(catch_t, thrown_t)) {
    if (ck == K_POINTER) *adjusted = *static_cast<void **>(*adjusted);
    return true;
  }
  if (is_class(ck)) {
    if (!is_class(tk)) return false;
    char *out = nullptr;
    int n = find_bases(thrown_t, static_cast<char *>(*adjusted), catch_t, &out);
    if (n != 1) return false;
    *adjusted = out;
    return true;
  }
  if (ck == K_POINTER && tk == K_POINTER) {
    const PtrTI *cp = static_cast<const PtrTI *>(catch_t);
    const PtrTI *tp = static_cast<const PtrTI *>(thrown_t);
    // The handler may add qualifiers to the pointee, never drop them.
    if ((tp->flags & ~cp->flags & 7) != 0) return false;
    void *value = *static_cast<void **>(*adjusted);
    if (same_type(cp->pointee, reinterpret_cast<const TI *>(_ZTIv))) {
      *adjusted = value;
      return true;
    }
    if (same_type(cp->pointee, tp->pointee)) {
      *adjusted = value;
      return true;
    }
    Kind a = kind_of(cp->pointee), b = kind_of(tp->pointee);
    if (is_class(a) && is_class(b)) {
      if (value == nullptr) {
        *adjusted = nullptr;
        return true;
      }
      char *out = nullptr;
      if (find_bases(tp->pointee, static_cast<char *>(value), cp->pointee, &out) != 1) return false;
      *adjusted = out;
      return true;
    }
  }
  return false;
}

}  // namespace

// ── exception objects and the per-thread handler stack ──────────────────────

namespace {

const u64 kOurClass = 0x434c4e47432b2b00ULL;  // "CLNGC++\0"

struct alignas(16) CxaException {
  size_t refcount;
  void (*destructor)(void *);
  const TI *type;
  CxaException *next;
  int handler_count;
  int switch_value;
  const u8 *action_record;
  const u8 *lsda;
  const void *landing_pad;
  void *adjusted;
  UnwindException unwind;
};

CxaException *from_unwind(UnwindException *u) {
  return reinterpret_cast<CxaException *>(reinterpret_cast<char *>(u) - __builtin_offsetof(CxaException, unwind));
}
void *object_of(CxaException *e) { return e + 1; }
CxaException *from_object(void *o) { return static_cast<CxaException *>(o) - 1; }

struct Globals {
  CxaException *caught;
  unsigned uncaught;
};

unsigned long g_key;
int g_key_state;  // 0 new, 1 creating, 2 ready

void free_globals(void *p) { free(p); }

Globals *globals() {
  if (__atomic_load_n(&g_key_state, __ATOMIC_ACQUIRE) != 2) {
    int expected = 0;
    if (__atomic_compare_exchange_n(&g_key_state, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
      pthread_key_create(&g_key, free_globals);
      __atomic_store_n(&g_key_state, 2, __ATOMIC_RELEASE);
    } else {
      while (__atomic_load_n(&g_key_state, __ATOMIC_ACQUIRE) != 2) {
      }
    }
  }
  Globals *g = static_cast<Globals *>(pthread_getspecific(g_key));
  if (!g) {
    g = static_cast<Globals *>(calloc(1, sizeof(Globals)));
    pthread_setspecific(g_key, g);
  }
  return g;
}

void destroy(CxaException *e) {
  if (e->destructor) e->destructor(object_of(e));
  free(e);
}

void drop_ref(CxaException *e) {
  if (__atomic_sub_fetch(&e->refcount, 1, __ATOMIC_ACQ_REL) == 0) destroy(e);
}

void on_cleanup(int reason, UnwindException *u) {
  CxaException *e = from_unwind(u);
  if (reason == URC_FOREIGN_EXCEPTION_CAUGHT || reason == URC_NO_REASON) drop_ref(e);
}

void say(const char *s) { write(2, s, strlen(s)); }

}  // namespace

extern "C" {

void *__cxa_allocate_exception(size_t size) {
  void *p = calloc(1, sizeof(CxaException) + size);
  if (!p) std::terminate();
  return static_cast<CxaException *>(p) + 1;
}

void __cxa_free_exception(void *obj) { free(from_object(obj)); }

void *__cxa_get_globals() { return globals(); }
void *__cxa_get_globals_fast() { return globals(); }

[[noreturn]] void __cxa_throw(void *obj, const void *type, void (*dest)(void *)) {
  CxaException *e = from_object(obj);
  e->refcount = 1;
  e->type = static_cast<const TI *>(type);
  e->destructor = dest;
  e->unwind.exception_class = kOurClass;
  e->unwind.exception_cleanup = on_cleanup;
  globals()->uncaught++;
  _Unwind_RaiseException(&e->unwind);
  // No handler (or a broken frame): the exception counts as caught for terminate.
  __cxa_begin_catch(&e->unwind);
  std::terminate();
}

void *__cxa_begin_catch(void *unwind_ptr) {
  UnwindException *u = static_cast<UnwindException *>(unwind_ptr);
  Globals *g = globals();
  if (u->exception_class != kOurClass) {
    return u + 1;  // foreign exceptions are not tracked
  }
  CxaException *e = from_unwind(u);
  if (e->handler_count < 0) e->handler_count = -e->handler_count + 1;
  else e->handler_count++;
  if (g->caught != e) {
    e->next = g->caught;
    g->caught = e;
  }
  if (g->uncaught) g->uncaught--;
  return e->adjusted ? e->adjusted : object_of(e);
}

void __cxa_end_catch() {
  Globals *g = globals();
  CxaException *e = g->caught;
  if (!e) return;
  if (e->handler_count < 0) {
    if (++e->handler_count == 0) g->caught = e->next;
  } else if (--e->handler_count == 0) {
    g->caught = e->next;
    drop_ref(e);
  }
}

[[noreturn]] void __cxa_rethrow() {
  Globals *g = globals();
  CxaException *e = g->caught;
  if (!e) std::terminate();
  if (e->handler_count > 0) e->handler_count = -e->handler_count;
  g->uncaught++;
  _Unwind_RaiseException(&e->unwind);
  std::terminate();
}

int _Unwind_Resume_or_Rethrow(UnwindException *exc) {
  return _Unwind_RaiseException(exc);
}

void *__cxa_get_exception_ptr(void *unwind_ptr) {
  CxaException *e = from_unwind(static_cast<UnwindException *>(unwind_ptr));
  return e->adjusted ? e->adjusted : object_of(e);
}

const void *__cxa_current_exception_type() {
  CxaException *e = globals()->caught;
  return e ? e->type : nullptr;
}

unsigned __cxa_uncaught_exceptions() { return globals()->uncaught; }
bool __cxa_uncaught_exception() { return globals()->uncaught != 0; }

void *__cxa_current_primary_exception() {
  CxaException *e = globals()->caught;
  if (!e) return nullptr;
  __atomic_add_fetch(&e->refcount, 1, __ATOMIC_RELAXED);
  return object_of(e);
}
void __cxa_increment_exception_refcount(void *obj) {
  if (obj) __atomic_add_fetch(&from_object(obj)->refcount, 1, __ATOMIC_RELAXED);
}
void __cxa_decrement_exception_refcount(void *obj) {
  if (obj) drop_ref(from_object(obj));
}
[[noreturn]] void __cxa_rethrow_primary_exception(void *obj) {
  CxaException *e = from_object(obj);
  __atomic_add_fetch(&e->refcount, 1, __ATOMIC_RELAXED);
  globals()->uncaught++;
  _Unwind_RaiseException(&e->unwind);
  std::terminate();
}

[[noreturn]] void __cxa_call_unexpected(void *unwind_ptr) {
  __cxa_begin_catch(unwind_ptr);
  std::terminate();
}

// What the default terminate handler says before it aborts.
void __kh_terminate_message() {
  CxaException *e = globals()->caught;
  if (!e) {
    say("libc++abi: terminating\n");
    return;
  }
  say("libc++abi: terminating due to uncaught exception of type ");
  const char *mangled = reinterpret_cast<const char *>(e->type->name & ~kNonUnique);
  int st = 0;
  char *shown = __cxa_demangle(mangled, nullptr, nullptr, &st);
  say(shown ? shown : mangled);
  free(shown);
  void *adj = object_of(e);
  if (can_catch(reinterpret_cast<const TI *>(_ZTISt9exception), e->type, &adj)) {
    u64 vt = *static_cast<u64 *>(adj);
    const char *(*what)(void *) = reinterpret_cast<const char *(*)(void *)>(*reinterpret_cast<u64 *>(vt + 16));
    say(": ");
    say(what(adj));
  }
  say("\n");
}

void __cxa_pure_virtual() {
  say("libc++abi: Pure virtual function called!\n");
  abort();
}

}  // extern "C"

// libc++'s fatal-assertion hook: print the formatted message, then abort.
namespace std {
inline namespace __1 {
[[noreturn]] void __libcpp_verbose_abort(const char *fmt, ...) {
  char buf[1024];
  __builtin_va_list ap;
  __builtin_va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof buf, fmt, ap);
  __builtin_va_end(ap);
  if (n > 0) write(2, buf, static_cast<size_t>(n) < sizeof buf ? static_cast<size_t>(n) : sizeof buf - 1);
  abort();
  __builtin_unreachable();
}
}  // namespace __1
}  // namespace std

// ── the C++ personality routine ─────────────────────────────────────────────

namespace {

struct Reader {
  const u8 *p;
  u64 uleb() {
    u64 r = 0;
    int s = 0;
    u8 b;
    do {
      b = *p++;
      r |= u64(b & 0x7f) << s;
      s += 7;
    } while (b & 0x80);
    return r;
  }
  i64 sleb() {
    u64 r = 0;
    int s = 0;
    u8 b;
    do {
      b = *p++;
      r |= u64(b & 0x7f) << s;
      s += 7;
    } while (b & 0x80);
    if (s < 64 && (b & 0x40)) r |= ~u64(0) << s;
    return static_cast<i64>(r);
  }
  u64 encoded(u8 enc) {
    if (enc == 0xff) return 0;
    const u8 *at = p;
    u64 v;
    switch (enc & 0x0f) {
      case 0x00: v = *reinterpret_cast<const u64 *>(p); p += 8; break;
      case 0x01: v = uleb(); break;
      case 0x02: v = *reinterpret_cast<const u16 *>(p); p += 2; break;
      case 0x03: v = *reinterpret_cast<const u32 *>(p); p += 4; break;
      case 0x04: v = *reinterpret_cast<const u64 *>(p); p += 8; break;
      case 0x09: v = static_cast<u64>(sleb()); break;
      case 0x0a: v = static_cast<u64>(static_cast<i64>(*reinterpret_cast<const short *>(p))); p += 2; break;
      case 0x0b: v = static_cast<u64>(static_cast<i64>(*reinterpret_cast<const int *>(p))); p += 4; break;
      case 0x0c: v = *reinterpret_cast<const u64 *>(p); p += 8; break;
      default: v = 0; break;
    }
    if (v != 0 && (enc & 0x70) == 0x10) v += reinterpret_cast<u64>(at);
    if (v != 0 && (enc & 0x80)) v = *reinterpret_cast<const u64 *>(v);
    return v;
  }
};

unsigned enc_size(u8 enc) {
  switch (enc & 0x0f) {
    case 0x02: case 0x0a: return 2;
    case 0x03: case 0x0b: return 4;
    default: return 8;
  }
}

}  // namespace

extern "C" int __gxx_personality_v0(int version, int actions, u64 cls, UnwindException *unwind, Ctx *ctx) {
  if (version != 1 || unwind == nullptr || ctx == nullptr) return URC_FATAL_PHASE1_ERROR;
  bool native = cls == kOurClass;
  bool search = actions & UA_SEARCH;
  bool handler_frame = actions & UA_HANDLER_FRAME;
  CxaException *exc = native ? from_unwind(unwind) : nullptr;

  if (native && !search && handler_frame && exc->landing_pad) {
    // The search phase already chose the clause: install it.
    ctx->x[0] = reinterpret_cast<u64>(unwind);
    ctx->x[1] = static_cast<u64>(exc->switch_value);
    ctx->pc = reinterpret_cast<u64>(exc->landing_pad);
    return URC_INSTALL_CONTEXT;
  }

  u64 lsda = ctx->lsda;
  if (!lsda) return URC_CONTINUE_UNWIND;
  u64 ip = ctx->pc - 1;
  u64 start = ctx->start;

  Reader r{reinterpret_cast<const u8 *>(lsda)};
  u8 lp_enc = *r.p++;
  u64 lp_start = lp_enc == 0xff ? start : r.encoded(lp_enc);
  u8 tt_enc = *r.p++;
  const u8 *class_info = nullptr;
  if (tt_enc != 0xff) {
    u64 off = r.uleb();
    class_info = r.p + off;
  }
  u8 cs_enc = *r.p++;
  u64 cs_len = r.uleb();
  const u8 *cs = r.p;
  const u8 *cs_end = cs + cs_len;
  const u8 *actions_tbl = cs_end;

  Reader c{cs};
  u64 lp = 0, action = 0;
  bool found = false;
  while (c.p < cs_end) {
    u64 cs_start = c.encoded(cs_enc);
    u64 cs_length = c.encoded(cs_enc);
    u64 cs_lp = c.encoded(cs_enc);
    u64 cs_act = c.uleb();
    if (ip >= start + cs_start && ip < start + cs_start + cs_length) {
      lp = cs_lp;
      action = cs_act;
      found = true;
      break;
    }
    if (start + cs_start > ip) break;
  }
  if (!found) std::terminate();  // a call site the table does not describe
  if (lp == 0) return URC_CONTINUE_UNWIND;
  u64 landing = lp_start + lp;

  bool cleanup_only = true;
  if (action != 0) {
    const u8 *rec = actions_tbl + (action - 1);
    for (;;) {
      Reader a{rec};
      i64 filter = a.sleb();
      const u8 *next_field = a.p;
      i64 disp = a.sleb();
      if (filter > 0) {
        cleanup_only = false;
        // Type table entries are indexed backwards from class_info.
        const TI *ct = nullptr;
        if (class_info) {
          Reader t{class_info - static_cast<u64>(filter) * enc_size(tt_enc)};
          ct = reinterpret_cast<const TI *>(t.encoded(tt_enc));
        }
        void *adj = native ? object_of(exc) : nullptr;
        bool match = ct == nullptr || (native && can_catch(ct, exc->type, &adj));
        if (match) {
          if (search) {
            if (native) {
              exc->switch_value = static_cast<int>(filter);
              exc->landing_pad = reinterpret_cast<const void *>(landing);
              exc->adjusted = ct == nullptr ? object_of(exc) : adj;
            }
            return URC_HANDLER_FOUND;
          }
          // Cleanup phase on a frame the search did not pick: not ours.
        }
      } else if (filter == 0) {
        // A cleanup (destructors) that runs while the exception passes.
        if (!search) {
          ctx->x[0] = reinterpret_cast<u64>(unwind);
          ctx->x[1] = 0;
          ctx->pc = landing;
          return URC_INSTALL_CONTEXT;
        }
      }
      if (disp == 0) break;
      rec = next_field + disp;
    }
    (void)cleanup_only;
    return URC_CONTINUE_UNWIND;
  }
  // No action record: a plain cleanup.
  if (search) return URC_CONTINUE_UNWIND;
  ctx->x[0] = reinterpret_cast<u64>(unwind);
  ctx->x[1] = 0;
  ctx->pc = landing;
  return URC_INSTALL_CONTEXT;
}

// ── std::exception_ptr and the counters in <exception> ──────────────────────

extern "C" {
void *__cxa_current_primary_exception();
void __cxa_increment_exception_refcount(void *);
void __cxa_decrement_exception_refcount(void *);
[[noreturn]] void __cxa_rethrow_primary_exception(void *);
unsigned __cxa_uncaught_exceptions();
bool __cxa_uncaught_exception();
}

namespace std {

class exception_ptr {
  void *__ptr_;

 public:
  exception_ptr() noexcept : __ptr_(nullptr) {}
  exception_ptr(const exception_ptr &) noexcept;
  exception_ptr &operator=(const exception_ptr &) noexcept;
  ~exception_ptr() noexcept;
  static exception_ptr __from_native_exception_pointer(void *) noexcept;
};

exception_ptr::exception_ptr(const exception_ptr &o) noexcept : __ptr_(o.__ptr_) {
  __cxa_increment_exception_refcount(__ptr_);
}
exception_ptr &exception_ptr::operator=(const exception_ptr &o) noexcept {
  if (__ptr_ != o.__ptr_) {
    __cxa_increment_exception_refcount(o.__ptr_);
    __cxa_decrement_exception_refcount(__ptr_);
    __ptr_ = o.__ptr_;
  }
  return *this;
}
exception_ptr::~exception_ptr() noexcept { __cxa_decrement_exception_refcount(__ptr_); }
exception_ptr exception_ptr::__from_native_exception_pointer(void *p) noexcept {
  exception_ptr r;
  __builtin_memcpy(&r, &p, sizeof p);
  __cxa_increment_exception_refcount(p);
  return r;
}

exception_ptr current_exception() noexcept {
  void *p = __cxa_current_primary_exception();  // already counted
  exception_ptr r = exception_ptr::__from_native_exception_pointer(p);
  __cxa_decrement_exception_refcount(p);
  return r;
}

[[noreturn]] void rethrow_exception(exception_ptr p) {
  void *obj;
  __builtin_memcpy(&obj, &p, sizeof obj);
  if (obj == nullptr) std::terminate();
  __cxa_rethrow_primary_exception(obj);
}

int uncaught_exceptions() noexcept { return static_cast<int>(__cxa_uncaught_exceptions()); }
bool uncaught_exception() noexcept { return __cxa_uncaught_exception(); }

}  // namespace std
