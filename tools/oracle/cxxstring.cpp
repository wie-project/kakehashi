// Oracle scenario (cxxstring): the std::string members libc++ exports. For each
// change: size, capacity, whether data() stayed where it was, and the content.
#include <cstdio>
#include <string>

static int first = 1;
static const char *before;

static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end() { printf("\"}"); }
static void mark(const std::string &s) { before = s.data(); }
static void show(const char *what, std::string &s) {
  printf("%s: %zu %zu %s '", what, s.size(), s.capacity(), s.data() == before ? "same" : "moved");
  for (size_t i = 0; i < s.size() && i < 90; i++) {
    char c = s[i];
    putchar(c >= 32 && c < 127 && c != '"' && c != '\\' ? c : '?');
  }
  printf("' nul %d\\n", s.data()[s.size()] == 0);
  mark(s);
}

static const char *text = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

int main() {
  printf("{\n  \"cxxstring\": [");

  begin("reserved");
  {
    std::string s;
    mark(s);
    s.reserve(100);
    show("reserve 100", s);
    s.append(text, 10);
    show("append", s);
    s.append(text);
    show("append cstr", s);
    s.append(3, '!');
    show("append n", s);
    s.push_back('?');
    show("push_back", s);
    s.insert(2, text, 4);
    show("insert", s);
    s.insert(0, "<<");
    show("insert cstr", s);
    s.insert(1, 2, '*');
    show("insert n", s);
    s.erase(0, 7);
    show("erase", s);
    s.replace(1, 3, "XY", 2);
    show("replace shorter", s);
    s.replace(0, 1, text, 8);
    show("replace longer", s);
    s.resize(5, '.');
    show("resize down", s);
    s.resize(40, '.');
    show("resize up", s);
    s.assign(text, 30);
    show("assign", s);
    s.assign("tiny");
    show("assign tiny", s);
    s = 'q';
    show("assign char", s);
    std::string other(text, 25);
    s = other;
    show("copy assign", s);
    s.erase(0);
    show("erase all", s);
    s.reserve(10);
    show("reserve smaller", s);
  }
  end();

  begin("growth");
  {
    std::string s;
    mark(s);
    for (int i = 0; i < 400; i++) {
      size_t cap = s.capacity();
      s.push_back(text[i % 62]);
      if (s.capacity() != cap) show("push", s);
    }
    std::string t;
    mark(t);
    for (int i = 0; i < 12; i++) {
      t.append(text, 17);
      show("append", t);
    }
    std::string u;
    mark(u);
    u.assign(text, 22);
    show("assign 22", u);
    u.assign(text, 23);
    show("assign 23", u);
    u.assign(text);
    show("assign all", u);
    std::string v;
    mark(v);
    v.reserve(23);
    show("reserve 23", v);
    v.reserve(500);
    show("reserve 500", v);
    std::string w;
    mark(w);
    w.append(1000, 'w');
    show("append 1000", w);
  }
  end();

  begin("short");
  {
    std::string s;
    mark(s);
    s.append("hello");
    show("append", s);
    s.insert(0, "say ");
    show("insert", s);
    s.replace(0, 3, "SAY", 3);
    show("replace", s);
    s.erase(3, 1);
    show("erase", s);
    s.resize(22, '-');
    show("resize 22", s);
    s.push_back('+');
    show("push 23", s);
  }
  end();

  // Arguments that point into the string being changed.
  begin("self");
  {
    std::string s(text, 30);
    s.reserve(200);
    mark(s);
    s.append(s.data(), 10);
    show("append front", s);
    s.append(s.data() + 5, 5);
    show("append middle", s);
    s.insert(0, s.data() + 2, 6);
    show("insert own tail", s);
    s.insert(10, s.data() + 8, 6);
    show("insert across", s);
    s.replace(0, 4, s.data() + 6, 8);
    show("replace longer", s);
    s.replace(2, 10, s.data() + 1, 3);
    show("replace shorter", s);
    s.assign(s.data() + 3, 12);
    show("assign tail", s);
    s.append(s);
    show("append self", s);
    std::string t(text, 40);
    mark(t);
    t.append(t.data(), 40);
    show("growing append", t);
    t.insert(3, t.data(), t.size());
    show("growing insert", t);
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
