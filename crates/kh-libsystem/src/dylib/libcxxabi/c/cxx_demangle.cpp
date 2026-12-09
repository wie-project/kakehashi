// Freestanding __cxa_demangle: an Itanium C++ ABI demangler for the symbols
// ordinary programs produce (nested and local names, templates, operators,
// special names, builtin and compound types, lambdas). Constructs outside that
// set (expressions, parameter packs, construction vtables) are rejected as
// invalid, as the macOS demangler does for several of them.
//
// Output text, status codes and the buffer protocol are recorded in
// tests/golden/cxxdemangle (oracle).

typedef unsigned long size_t;

extern "C" {
void *malloc(size_t);
void *realloc(void *, size_t);
void free(void *);
size_t strlen(const char *);
void *memcpy(void *, const void *, size_t);
}

namespace {

enum Kind {
  K_NAME,      // text
  K_QUAL,      // a::b
  K_TARGS,     // a<list>
  K_PTR,
  K_LREF,
  K_RREF,
  K_CV,        // a with flags (1 const, 2 volatile, 4 restrict)
  K_FUNCTION,  // ret a, params list, flags = cv, extra = ref
  K_ARRAY,     // element a, dimension text
  K_PTRMEM,    // class a, member b
  K_TPARAM,    // index, context list
  K_LIT,       // type text + value text
  K_ENCODING,  // name a, return b, params list
  K_SPECIAL,   // prefix text + a
  K_LAMBDA,    // params list, text = number
  K_CTOR,      // text = class name
  K_DTOR,
  K_LOCAL,     // a (enclosing) :: b (entity)
};

struct Node;
struct List {
  Node **v = nullptr;
  size_t n = 0, cap = 0;
  bool variadic = false;
};

struct Node {
  Kind kind;
  const char *s = nullptr;
  size_t sn = 0;
  Node *a = nullptr;
  Node *b = nullptr;
  List *list = nullptr;
  int flags = 0;
  int ref = 0;
  size_t index = 0;
  const char *s2 = nullptr;
  size_t s2n = 0;
};

struct Out {
  char *p = nullptr;
  size_t n = 0, cap = 0;
  bool oom = false;
  void add(const char *s, size_t k) {
    if (oom) return;
    if (n + k + 1 > cap) {
      size_t nc = (n + k + 1) * 2;
      char *np = static_cast<char *>(realloc(p, nc));
      if (!np) {
        oom = true;
        return;
      }
      p = np;
      cap = nc;
    }
    memcpy(p + n, s, k);
    n += k;
    p[n] = 0;
  }
  void add(const char *s) { add(s, strlen(s)); }
  char last() const { return n ? p[n - 1] : 0; }
};

struct Parser {
  const char *p;
  const char *end;
  bool fail = false;
  int depth = 0;

  // Arena for nodes and lists.
  struct Block {
    Block *next;
    size_t used;
    alignas(16) char data[16384];
  };
  Block *blocks = nullptr;

  Node **subs = nullptr;
  size_t nsubs = 0, capsubs = 0;
  List *tcontext = nullptr;

  ~Parser() {
    for (Block *b = blocks; b;) {
      Block *n = b->next;
      free(b);
      b = n;
    }
    free(subs);
  }

  void *alloc(size_t n) {
    n = (n + 15) & ~size_t(15);
    if (!blocks || blocks->used + n > sizeof(blocks->data)) {
      Block *b = static_cast<Block *>(malloc(sizeof(Block)));
      if (!b) {
        fail = true;
        return nullptr;
      }
      b->next = blocks;
      b->used = 0;
      blocks = b;
    }
    void *r = blocks->data + blocks->used;
    blocks->used += n;
    return r;
  }

  Node *mk(Kind k) {
    Node *n = static_cast<Node *>(alloc(sizeof(Node)));
    if (!n) return nullptr;
    *n = Node();
    n->kind = k;
    return n;
  }
  Node *name(const char *s, size_t n) {
    Node *x = mk(K_NAME);
    if (x) {
      x->s = s;
      x->sn = n;
    }
    return x;
  }
  Node *name(const char *s) { return name(s, strlen(s)); }
  List *mklist() {
    List *l = static_cast<List *>(alloc(sizeof(List)));
    if (l) *l = List();
    return l;
  }
  void push(List *l, Node *x) {
    if (l->n == l->cap) {
      size_t nc = l->cap ? l->cap * 2 : 4;
      Node **nv = static_cast<Node **>(alloc(nc * sizeof(Node *)));
      if (!nv) return;
      for (size_t i = 0; i < l->n; i++) nv[i] = l->v[i];
      l->v = nv;
      l->cap = nc;
    }
    l->v[l->n++] = x;
  }
  void add_sub(Node *x) {
    if (!x) return;
    if (nsubs == capsubs) {
      size_t nc = capsubs ? capsubs * 2 : 32;
      Node **nv = static_cast<Node **>(realloc(subs, nc * sizeof(Node *)));
      if (!nv) {
        fail = true;
        return;
      }
      subs = nv;
      capsubs = nc;
    }
    subs[nsubs++] = x;
  }

  bool more() const { return p < end; }
  char peek(size_t k = 0) const { return p + k < end ? p[k] : 0; }
  bool eat(char c) {
    if (more() && *p == c) {
      p++;
      return true;
    }
    return false;
  }
  bool eat2(char a, char b) {
    if (peek() == a && peek(1) == b) {
      p += 2;
      return true;
    }
    return false;
  }
  Node *bad() {
    fail = true;
    return nullptr;
  }

  bool number(size_t &out) {
    if (!(peek() >= '0' && peek() <= '9')) return false;
    size_t v = 0;
    while (peek() >= '0' && peek() <= '9') {
      v = v * 10 + static_cast<size_t>(*p - '0');
      if (v > 1000000) return false;
      p++;
    }
    out = v;
    return true;
  }

  Node *source_name() {
    size_t n;
    if (!number(n) || n == 0 || p + n > end) return bad();
    const char *s = p;
    p += n;
    if (n >= 10 && s[0] == '_' && s[1] == 'G' && s[2] == 'L' && s[3] == 'O' && s[4] == 'B' && s[5] == 'A' && s[6] == 'L' &&
        s[7] == '_' && s[8] == '_' && s[9] == 'N')
      return name("(anonymous namespace)");
    return name(s, n);
  }

  // ── names ─────────────────────────────────────────────────────────────────

  static const char *builtin(char c) {
    switch (c) {
      case 'v': return "void";
      case 'w': return "wchar_t";
      case 'b': return "bool";
      case 'c': return "char";
      case 'a': return "signed char";
      case 'h': return "unsigned char";
      case 's': return "short";
      case 't': return "unsigned short";
      case 'i': return "int";
      case 'j': return "unsigned int";
      case 'l': return "long";
      case 'm': return "unsigned long";
      case 'x': return "long long";
      case 'y': return "unsigned long long";
      case 'n': return "__int128";
      case 'o': return "unsigned __int128";
      case 'f': return "float";
      case 'd': return "double";
      case 'e': return "long double";
      case 'g': return "__float128";
      case 'z': return "...";
    }
    return nullptr;
  }

  // The operator whose two-letter code starts at p, or null.
  const char *oper(const char *c, bool &conv) {
    conv = false;
    struct Op {
      char a, b;
      const char *text;
    };
    static const Op ops[] = {
        {'n', 'w', "operator new"},   {'n', 'a', "operator new[]"}, {'d', 'l', "operator delete"},
        {'d', 'a', "operator delete[]"}, {'p', 's', "operator+"},   {'n', 'g', "operator-"},
        {'a', 'd', "operator&"},      {'d', 'e', "operator*"},      {'c', 'o', "operator~"},
        {'p', 'l', "operator+"},      {'m', 'i', "operator-"},      {'m', 'l', "operator*"},
        {'d', 'v', "operator/"},      {'r', 'm', "operator%"},      {'a', 'n', "operator&"},
        {'o', 'r', "operator|"},      {'e', 'o', "operator^"},      {'a', 'S', "operator="},
        {'p', 'L', "operator+="},     {'m', 'I', "operator-="},     {'m', 'L', "operator*="},
        {'d', 'V', "operator/="},     {'r', 'M', "operator%="},     {'a', 'N', "operator&="},
        {'o', 'R', "operator|="},     {'e', 'O', "operator^="},     {'l', 's', "operator<<"},
        {'r', 's', "operator>>"},     {'l', 'S', "operator<<="},    {'r', 'S', "operator>>="},
        {'e', 'q', "operator=="},     {'n', 'e', "operator!="},     {'l', 't', "operator<"},
        {'g', 't', "operator>"},      {'l', 'e', "operator<="},     {'g', 'e', "operator>="},
        {'s', 's', "operator<=>"},    {'n', 't', "operator!"},      {'a', 'a', "operator&&"},
        {'o', 'o', "operator||"},     {'p', 'p', "operator++"},     {'m', 'm', "operator--"},
        {'c', 'm', "operator,"},      {'p', 'm', "operator->*"},    {'p', 't', "operator->"},
        {'c', 'l', "operator()"},     {'i', 'x', "operator[]"},     {'q', 'u', "operator?"},
    };
    for (const Op &o : ops)
      if (c[0] == o.a && c[1] == o.b) return o.text;
    if (c[0] == 'c' && c[1] == 'v') conv = true;
    return nullptr;
  }

  Node *template_args() {
    // At 'I'.
    if (!eat('I')) return bad();
    List *l = mklist();
    while (!fail && more() && peek() != 'E') {
      Node *a;
      if (peek() == 'L') {
        a = literal();
      } else if (peek() == 'X' || peek() == 'J') {
        return bad();
      } else {
        a = type();
      }
      if (!a) return bad();
      push(l, a);
    }
    if (!eat('E')) return bad();
    Node *n = mk(K_TARGS);
    if (!n) return nullptr;
    n->list = l;
    return n;
  }

  Node *literal() {
    if (!eat('L')) return bad();
    if (peek() == '_') return bad();  // external names are not supported
    const char *t = nullptr;
    char c = peek();
    t = builtin(c);
    if (!t || c == 'z' || c == 'v') return bad();
    p++;
    bool neg = eat('n');
    const char *vs = p;
    while (more() && peek() != 'E') p++;
    size_t vn = static_cast<size_t>(p - vs);
    if (!eat('E') || vn == 0) return bad();
    Node *n = mk(K_LIT);
    if (!n) return nullptr;
    n->s = t;
    n->sn = strlen(t);
    n->s2 = vs;
    n->s2n = vn;
    n->flags = (neg ? 1 : 0) | (static_cast<int>(c) << 8);
    return n;
  }

  Node *qual(Node *a, Node *b) {
    if (!a) return b;
    Node *q = mk(K_QUAL);
    if (!q) return nullptr;
    q->a = a;
    q->b = b;
    return q;
  }

  // The class name a constructor or destructor takes its text from.
  Node *last_component(Node *n) {
    while (n) {
      if (n->kind == K_QUAL) n = n->b;
      else if (n->kind == K_TARGS) n = n->a;
      else break;
    }
    return n;
  }

  Node *unqualified_name(Node *scope) {
    char c = peek();
    if (c >= '0' && c <= '9') return source_name();
    if (c == 'L') {
      p++;
      return unqualified_name(scope);
    }
    if (c == 'C' && (peek(1) == '1' || peek(1) == '2' || peek(1) == '3')) {
      p += 2;
      Node *cls = last_component(scope);
      Node *n = mk(K_CTOR);
      if (!n) return nullptr;
      if (cls && cls->kind == K_NAME) {
        n->s = cls->s;
        n->sn = cls->sn;
      } else if (cls && cls->kind == K_LAMBDA) {
        n->s = "";
      }
      return n;
    }
    if (c == 'D' && (peek(1) == '0' || peek(1) == '1' || peek(1) == '2')) {
      p += 2;
      Node *cls = last_component(scope);
      Node *n = mk(K_DTOR);
      if (!n) return nullptr;
      if (cls && cls->kind == K_NAME) {
        n->s = cls->s;
        n->sn = cls->sn;
      }
      return n;
    }
    if (c == 'U' && peek(1) == 'l') {
      p += 2;
      List *l = mklist();
      while (!fail && more() && peek() != 'E') {
        Node *t = type();
        if (!t) return bad();
        push(l, t);
      }
      if (!eat('E')) return bad();
      Node *n = mk(K_LAMBDA);
      if (!n) return nullptr;
      n->list = l;
      if (l->n == 1 && l->v[0]->kind == K_NAME && l->v[0]->sn == 4 && l->v[0]->s[0] == 'v') l->n = 0;
      // The sequence number: empty for the first, `<n>_` for the others.
      const char *ns = p;
      while (peek() >= '0' && peek() <= '9') p++;
      n->s = ns;
      n->sn = static_cast<size_t>(p - ns);
      if (!eat('_')) return bad();
      return n;
    }
    if (c >= 'a' && c <= 'z' && peek(1) != 0) {
      bool conv;
      const char *op = oper(p, conv);
      if (op) {
        p += 2;
        return name(op);
      }
      if (conv) {
        p += 2;
        Node *t = type();
        if (!t) return bad();
        Node *n = mk(K_SPECIAL);
        if (!n) return nullptr;
        n->s = "operator ";
        n->sn = 9;
        n->a = t;
        return n;
      }
    }
    return bad();
  }

  Node *substitution() {
    // At 'S'.
    if (!eat('S')) return bad();
    char c = peek();
    switch (c) {
      case 't': p++; return name("std");
      case 'a': p++; return name("std::allocator");
      case 'b': p++; return name("std::basic_string");
      case 's': p++; return name("std::string");
      case 'i': p++; return name("std::istream");
      case 'o': p++; return name("std::ostream");
      case 'd': p++; return name("std::iostream");
    }
    size_t idx = 0;
    if (c == '_') {
      p++;
    } else {
      size_t v = 0;
      bool any = false;
      while ((peek() >= '0' && peek() <= '9') || (peek() >= 'A' && peek() <= 'Z')) {
        char d = *p++;
        v = v * 36 + static_cast<size_t>(d <= '9' ? d - '0' : d - 'A' + 10);
        any = true;
        if (v > 100000) return bad();
      }
      if (!any || !eat('_')) return bad();
      idx = v + 1;
    }
    if (idx >= nsubs) return bad();
    return subs[idx];
  }

  Node *template_param() {
    if (!eat('T')) return bad();
    size_t idx = 0;
    if (peek() != '_') {
      size_t v;
      if (!number(v)) return bad();
      idx = v + 1;
    }
    if (!eat('_')) return bad();
    if (!tcontext) return bad();
    Node *n = mk(K_TPARAM);
    if (!n) return nullptr;
    n->index = idx;
    n->list = tcontext;
    return n;
  }

  // <name>; sets cv and ref qualifiers found on a nested name.
  Node *parse_name(int *cv, int *ref) {
    if (++depth > 200) return bad();
    Node *r = parse_name_inner(cv, ref);
    depth--;
    return r;
  }

  Node *parse_name_inner(int *cv, int *ref) {
    *cv = 0;
    *ref = 0;
    char c = peek();
    if (c == 'N') return nested(cv, ref);
    if (c == 'Z') return local(cv, ref);
    Node *n = nullptr;
    if (c == 'S') {
      if (peek(1) == 't') {
        p += 2;
        Node *u = unqualified_name(nullptr);
        if (!u) return nullptr;
        n = qual(name("std"), u);
      } else {
        n = substitution();
        if (!n) return nullptr;
        if (peek() == 'I') {
          Node *args = template_args();
          if (!args) return nullptr;
          args->a = n;
          n = args;
        }
        return n;
      }
    } else {
      n = unqualified_name(nullptr);
      if (!n) return nullptr;
    }
    if (peek() == 'I') {
      add_sub(n);
      Node *args = template_args();
      if (!args) return nullptr;
      args->a = n;
      n = args;
    }
    return n;
  }

  Node *nested(int *cv, int *ref) {
    if (!eat('N')) return bad();
    int q = 0;
    for (;; p++) {
      if (peek() == 'r') q |= 4;
      else if (peek() == 'V') q |= 2;
      else if (peek() == 'K') q |= 1;
      else break;
    }
    *cv = q;
    if (peek() == 'R') {
      p++;
      *ref = 1;
    } else if (peek() == 'O') {
      p++;
      *ref = 2;
    }
    Node *cur = nullptr;
    while (!fail && more() && peek() != 'E') {
      char c = peek();
      Node *next;
      if (c == 'S') {
        if (peek(1) == 't') {
          p += 2;
          next = name("std");
          cur = next;
          continue;
        }
        next = substitution();
        if (!next) return nullptr;
        cur = next;
        continue;
      } else if (c == 'T' && cur == nullptr) {
        next = template_param();
        if (!next) return nullptr;
        cur = next;
        add_sub(cur);
        continue;
      } else if (c == 'I') {
        if (!cur) return bad();
        Node *args = template_args();
        if (!args) return nullptr;
        args->a = cur;
        cur = args;
      } else if (c == 'Z') {
        return bad();
      } else {
        Node *u = unqualified_name(cur);
        if (!u) return nullptr;
        cur = qual(cur, u);
      }
      if (peek() != 'E') add_sub(cur);
    }
    if (!eat('E') || !cur) return bad();
    return cur;
  }

  Node *local(int *cv, int *ref) {
    if (!eat('Z')) return bad();
    List *saved = tcontext;
    Node *enc = encoding(true);
    tcontext = saved;
    if (!enc || !eat('E')) return bad();
    Node *entity;
    if (peek() == 's') {
      p++;
      entity = name("string literal");
    } else {
      entity = parse_name(cv, ref);
      if (!entity) return nullptr;
    }
    // Discriminator.
    if (peek() == '_') {
      p++;
      if (peek() == '_') {
        p++;
        while (peek() >= '0' && peek() <= '9') p++;
        if (!eat('_')) return bad();
      } else if (peek() >= '0' && peek() <= '9') {
        p++;
      } else {
        return bad();
      }
    }
    Node *n = mk(K_LOCAL);
    if (!n) return nullptr;
    n->a = enc;
    n->b = entity;
    return n;
  }

  // ── types ─────────────────────────────────────────────────────────────────

  Node *type() {
    if (++depth > 200) return bad();
    Node *r = type_inner();
    depth--;
    return r;
  }

  Node *wrap(Kind k, Node *inner) {
    Node *n = mk(k);
    if (!n) return nullptr;
    n->a = inner;
    add_sub(n);
    return n;
  }

  Node *type_inner() {
    char c = peek();
    if (!c) return bad();
    if (const char *b = builtin(c)) {
      if (c == 'z') return bad();
      p++;
      return name(b);
    }
    switch (c) {
      case 'r':
      case 'V':
      case 'K': {
        int q = 0;
        for (;; p++) {
          if (peek() == 'r') q |= 4;
          else if (peek() == 'V') q |= 2;
          else if (peek() == 'K') q |= 1;
          else break;
        }
        Node *in = type();
        if (!in) return nullptr;
        Node *n = wrap(K_CV, in);
        if (n) n->flags = q;
        return n;
      }
      case 'P':
      case 'R':
      case 'O': {
        p++;
        Node *in = type();
        if (!in) return nullptr;
        return wrap(c == 'P' ? K_PTR : c == 'R' ? K_LREF : K_RREF, in);
      }
      case 'F': {
        p++;
        Node *ret = type();
        if (!ret) return nullptr;
        List *l = mklist();
        while (!fail && more() && peek() != 'E') {
          if (peek() == 'z') {
            p++;
            l->variadic = true;
            continue;
          }
          if (peek() == 'R' || peek() == 'O') {
            // A ref-qualified function type: R/O just before E.
            if (peek(1) == 'E') break;
          }
          Node *t = type();
          if (!t) return nullptr;
          push(l, t);
        }
        int ref = 0;
        if (peek() == 'R') {
          p++;
          ref = 1;
        } else if (peek() == 'O') {
          p++;
          ref = 2;
        }
        if (!eat('E')) return bad();
        if (l->n == 1 && l->v[0]->kind == K_NAME && l->v[0]->sn == 4 && l->v[0]->s[0] == 'v') l->n = 0;
        Node *n = mk(K_FUNCTION);
        if (!n) return nullptr;
        n->a = ret;
        n->list = l;
        n->ref = ref;
        add_sub(n);
        return n;
      }
      case 'A': {
        p++;
        const char *ds = p;
        while (peek() >= '0' && peek() <= '9') p++;
        size_t dn = static_cast<size_t>(p - ds);
        if (!eat('_')) return bad();
        Node *el = type();
        if (!el) return nullptr;
        Node *n = mk(K_ARRAY);
        if (!n) return nullptr;
        n->a = el;
        n->s = ds;
        n->sn = dn;
        add_sub(n);
        return n;
      }
      case 'M': {
        p++;
        Node *cls = type();
        if (!cls) return nullptr;
        Node *mem = type();
        if (!mem) return nullptr;
        Node *n = mk(K_PTRMEM);
        if (!n) return nullptr;
        n->a = cls;
        n->b = mem;
        add_sub(n);
        return n;
      }
      case 'T': {
        Node *n = template_param();
        if (!n) return nullptr;
        add_sub(n);
        if (peek() == 'I') {
          Node *args = template_args();
          if (!args) return nullptr;
          args->a = n;
          add_sub(args);
          return args;
        }
        return n;
      }
      case 'S': {
        if (peek(1) == 't') {
          int cv, ref;
          Node *n = parse_name(&cv, &ref);
          if (!n) return nullptr;
          add_sub(n);
          return n;
        }
        Node *n = substitution();
        if (!n) return nullptr;
        if (peek() == 'I') {
          Node *args = template_args();
          if (!args) return nullptr;
          args->a = n;
          add_sub(args);
          return args;
        }
        return n;
      }
      case 'N':
      case 'Z':
      case '0': case '1': case '2': case '3': case '4':
      case '5': case '6': case '7': case '8': case '9': {
        int cv, ref;
        Node *n = parse_name(&cv, &ref);
        if (!n) return nullptr;
        add_sub(n);
        return n;
      }
      case 'D': {
        char d = peek(1);
        const char *t = d == 'n' ? "std::nullptr_t" : d == 's' ? "char16_t" : d == 'i' ? "char32_t" : d == 'u' ? "char8_t" : d == 'a' ? "auto" : d == 'h' ? "half" : nullptr;
        if (!t) return bad();
        p += 2;
        return name(t);
      }
    }
    return bad();
  }

  // ── encodings ─────────────────────────────────────────────────────────────

  static List *last_targs(Node *n) {
    while (n) {
      if (n->kind == K_TARGS) return n->list;
      if (n->kind == K_QUAL) n = n->b;
      else if (n->kind == K_LOCAL) n = n->b;
      else return nullptr;
    }
    return nullptr;
  }

  static bool is_special_function(Node *n) {
    Node *c = n;
    while (c) {
      if (c->kind == K_QUAL) c = c->b;
      else if (c->kind == K_TARGS) {
        // A conversion operator template still has a return type in its name.
        c = c->a;
      } else if (c->kind == K_LOCAL) c = c->b;
      else break;
    }
    if (!c) return false;
    return c->kind == K_CTOR || c->kind == K_DTOR || (c->kind == K_SPECIAL && c->sn == 9);
  }

  Node *special() {
    // At 'T' or 'G'.
    const char *prefix = nullptr;
    if (peek() == 'T') {
      char c = peek(1);
      if (c == 'V') prefix = "vtable for ";
      else if (c == 'T') prefix = "VTT for ";
      else if (c == 'I') prefix = "typeinfo for ";
      else if (c == 'S') prefix = "typeinfo name for ";
      else if (c == 'h' || c == 'v') {
        p += 2;
        const char *tp = c == 'h' ? "non-virtual thunk to " : "virtual thunk to ";
        auto offset = [&]() -> bool {
          eat('n');
          if (!(peek() >= '0' && peek() <= '9')) return false;
          while (peek() >= '0' && peek() <= '9') p++;
          return eat('_');
        };
        if (!offset()) return bad();
        if (c == 'v' && !offset()) return bad();
        Node *e = encoding(false);
        if (!e) return nullptr;
        Node *n = mk(K_SPECIAL);
        if (!n) return nullptr;
        n->s = tp;
        n->sn = strlen(tp);
        n->a = e;
        return n;
      } else return bad();
      p += 2;
      Node *t = type();
      if (!t) return nullptr;
      Node *n = mk(K_SPECIAL);
      if (!n) return nullptr;
      n->s = prefix;
      n->sn = strlen(prefix);
      n->a = t;
      return n;
    }
    if (peek() == 'G' && peek(1) == 'V') {
      p += 2;
      int cv, ref;
      Node *nm = parse_name(&cv, &ref);
      if (!nm) return nullptr;
      Node *n = mk(K_SPECIAL);
      if (!n) return nullptr;
      n->s = "guard variable for ";
      n->sn = 19;
      n->a = nm;
      return n;
    }
    return bad();
  }

  Node *encoding(bool in_local) {
    if (++depth > 200) return bad();
    Node *r = encoding_inner(in_local);
    depth--;
    return r;
  }

  Node *encoding_inner(bool in_local) {
    char c = peek();
    if ((c == 'T' && peek(1) != '_' && !(peek(1) >= '0' && peek(1) <= '9')) || (c == 'G' && peek(1) == 'V')) return special();
    int cv, ref;
    Node *nm = parse_name(&cv, &ref);
    if (!nm) return nullptr;
    if (!more() || (in_local && peek() == 'E')) return nm;
    List *saved = tcontext;
    tcontext = last_targs(nm);
    Node *ret = nullptr;
    if (tcontext && !is_special_function(nm)) {
      ret = type();
      if (!ret) return nullptr;
    }
    List *params = mklist();
    while (!fail && more() && peek() != 'E') {
      if (peek() == 'z') {
        p++;
        params->variadic = true;
        continue;
      }
      Node *t = type();
      if (!t) return nullptr;
      push(params, t);
    }
    tcontext = saved;
    if (params->n == 1 && params->v[0]->kind == K_NAME && params->v[0]->sn == 4 && params->v[0]->s[0] == 'v') params->n = 0;
    Node *n = mk(K_ENCODING);
    if (!n) return nullptr;
    n->a = nm;
    n->b = ret;
    n->list = params;
    n->flags = cv;
    n->ref = ref;
    return n;
  }
};

// ── printing ────────────────────────────────────────────────────────────────

void print(const Node *n, Out &o);
void left(const Node *n, Out &o);
void right(const Node *n, Out &o);

const Node *skip_cv(const Node *n) {
  while (n && n->kind == K_CV) n = n->a;
  return n;
}
const Node *resolve(const Node *n) {
  while (n && n->kind == K_TPARAM && n->list && n->index < n->list->n) n = n->list->v[n->index];
  return n;
}
const Node *strip(const Node *n) {
  for (;;) {
    n = resolve(n);
    if (n && n->kind == K_CV) n = n->a;
    else return n;
  }
}
bool has_array(const Node *n) {
  n = strip(n);
  return n && n->kind == K_ARRAY;
}
bool has_function(const Node *n) {
  n = strip(n);
  return n && n->kind == K_FUNCTION;
}
// A reference to a reference collapses: any lvalue reference wins.
void collapse(const Node *n, bool &lvalue, const Node *&pointee) {
  lvalue = n->kind == K_LREF;
  pointee = n->a;
  for (;;) {
    const Node *r = resolve(pointee);
    if (r && (r->kind == K_LREF || r->kind == K_RREF)) {
      if (r->kind == K_LREF) lvalue = true;
      pointee = r->a;
    } else {
      break;
    }
  }
}

void print_list(const List *l, Out &o) {
  for (size_t i = 0; i < l->n; i++) {
    if (i) o.add(", ");
    print(l->v[i], o);
  }
  if (l->variadic) {
    if (l->n) o.add(", ");
    o.add("...");
  }
}

void print_quals(int q, Out &o) {
  if (q & 4) o.add(" restrict");
  if (q & 2) o.add(" volatile");
  if (q & 1) o.add(" const");
}

void print_params(const List *l, int cv, int ref, Out &o) {
  o.add("(");
  print_list(l, o);
  o.add(")");
  print_quals(cv, o);
  if (ref == 1) o.add(" &");
  if (ref == 2) o.add(" &&");
}

void left(const Node *n, Out &o) {
  switch (n->kind) {
    case K_NAME: o.add(n->s, n->sn); break;
    case K_QUAL:
      print(n->a, o);
      o.add("::");
      print(n->b, o);
      break;
    case K_TARGS:
      print(n->a, o);
      o.add("<");
      print_list(n->list, o);
      o.add(">");
      break;
    case K_PTR: {
      left(n->a, o);
      if (has_array(n->a)) o.add(" ");
      if (has_array(n->a) || has_function(n->a)) o.add("(");
      o.add("*");
      break;
    }
    case K_LREF:
    case K_RREF: {
      bool lv;
      const Node *pt;
      collapse(n, lv, pt);
      left(pt, o);
      if (has_array(pt)) o.add(" ");
      if (has_array(pt) || has_function(pt)) o.add("(");
      o.add(lv ? "&" : "&&");
      break;
    }
    case K_CV:
      left(n->a, o);
      print_quals(n->flags, o);
      break;
    case K_FUNCTION:
      left(n->a, o);
      o.add(" ");
      break;
    case K_ARRAY: left(n->a, o); break;
    case K_PTRMEM:
      left(n->b, o);
      if (has_function(n->b) || has_array(n->b)) o.add("(");
      else o.add(" ");
      print(n->a, o);
      o.add("::*");
      break;
    case K_TPARAM:
      if (n->list && n->index < n->list->n) left(n->list->v[n->index], o);
      break;
    case K_LIT: {
      char t = static_cast<char>(n->flags >> 8);
      bool neg = n->flags & 1;
      if (t == 'b') {
        o.add(n->s2[0] == '0' ? "false" : "true");
        break;
      }
      const char *suffix = "";
      const char *cast = nullptr;
      switch (t) {
        case 'i': break;
        case 'j': suffix = "u"; break;
        case 'l': suffix = "l"; break;
        case 'm': suffix = "ul"; break;
        case 'x': suffix = "ll"; break;
        case 'y': suffix = "ull"; break;
        default: cast = n->s; break;
      }
      if (cast) {
        o.add("(");
        o.add(cast);
        o.add(")");
      }
      if (neg) o.add("-");
      o.add(n->s2, n->s2n);
      o.add(suffix);
      break;
    }
    case K_ENCODING: {
      if (n->b) {
        left(n->b, o);
        o.add(" ");
      }
      print(n->a, o);
      if (n->list) print_params(n->list, n->flags, n->ref, o);
      if (n->b) right(n->b, o);
      break;
    }
    case K_SPECIAL:
      o.add(n->s, n->sn);
      print(n->a, o);
      break;
    case K_LAMBDA:
      o.add("'lambda");
      o.add(n->s, n->sn);
      o.add("'(");
      print_list(n->list, o);
      o.add(")");
      break;
    case K_CTOR: o.add(n->s, n->sn); break;
    case K_DTOR:
      o.add("~");
      o.add(n->s, n->sn);
      break;
    case K_LOCAL:
      print(n->a, o);
      o.add("::");
      print(n->b, o);
      break;
  }
}

void right(const Node *n, Out &o) {
  switch (n->kind) {
    case K_PTR:
      if (has_array(n->a) || has_function(n->a)) o.add(")");
      right(n->a, o);
      break;
    case K_LREF:
    case K_RREF: {
      bool lv;
      const Node *pt;
      collapse(n, lv, pt);
      if (has_array(pt) || has_function(pt)) o.add(")");
      right(pt, o);
      break;
    }
    case K_TPARAM:
      if (n->list && n->index < n->list->n) right(n->list->v[n->index], o);
      break;
    case K_CV: right(n->a, o); break;
    case K_FUNCTION:
      print_params(n->list, n->flags, n->ref, o);
      right(n->a, o);
      break;
    case K_ARRAY:
      if (o.last() != ']') o.add(" ");
      o.add("[");
      o.add(n->s, n->sn);
      o.add("]");
      right(n->a, o);
      break;
    case K_PTRMEM:
      if (has_function(n->b) || has_array(n->b)) o.add(")");
      right(n->b, o);
      break;
    default: break;
  }
}

void print(const Node *n, Out &o) {
  left(n, o);
  right(n, o);
}

}  // namespace

extern "C" char *__cxa_demangle(const char *mangled, char *buf, size_t *len, int *status) {
  auto set = [&](int s) {
    if (status) *status = s;
  };
  if (!mangled || (buf && !len)) {
    set(-3);
    return nullptr;
  }
  Parser ps;
  ps.p = mangled;
  ps.end = mangled + strlen(mangled);
  Node *root = nullptr;
  if (ps.p[0] == '_' && ps.p[1] == 'Z') {
    ps.p += 2;
    root = ps.encoding(false);
  } else {
    root = ps.type();
  }
  if (!root || ps.fail || ps.p != ps.end) {
    set(-2);
    return nullptr;
  }
  Out out;
  print(root, out);
  if (out.oom || !out.p) {
    free(out.p);
    set(-1);
    return nullptr;
  }
  size_t need = out.n + 1;
  char *result = out.p;
  if (buf) {
    if (*len < need) {
      char *grown = static_cast<char *>(malloc(need));
      if (!grown) {
        free(out.p);
        set(-1);
        return nullptr;
      }
      free(buf);
      buf = grown;
    }
    memcpy(buf, out.p, need);
    free(out.p);
    result = buf;
  }
  if (len) *len = need;
  set(0);
  return result;
}
