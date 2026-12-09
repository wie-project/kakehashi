// Oracle scenario (cxxio): what a C++ program sees through iostreams:
// formatting flags, width and fill, number output and input, string streams,
// get/getline/peek/ignore, state bits, file streams, seek/tell, cout and cerr.
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <cstdlib>
#include <cstdint>

static int first = 1;
static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end() { printf("\"}"); }

// Print a string with only JSON-safe characters.
static std::string q(const std::string &s) {
  std::string r;
  for (unsigned char c : s) {
    char b[8];
    if (c >= 32 && c < 127 && c != '"' && c != '\\') r += (char)c;
    else { snprintf(b, sizeof b, "\\\\x%02x", c); r += b; }
  }
  return r;
}

static std::string bits(const std::ios &s) {
  std::string r;
  r += s.good() ? 'g' : '-';
  r += s.eof() ? 'e' : '-';
  r += s.fail() ? 'f' : '-';
  r += s.bad() ? 'b' : '-';
  return r;
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  printf("{\n  \"cxxio\": [");

  begin("ints");
  {
    std::ostringstream o;
    o << 0 << ' ' << -17 << ' ' << 4000000000u << ' ' << -5000000000LL << ' ' << 18446744073709551615ULL << ' '
      << (short)-3 << ' ' << (unsigned short)65535 << ' ' << 'c' << ' ' << (signed char)65 << ' ' << true << ' ' << false;
    printf("%s\\n", q(o.str()).c_str());
    std::ostringstream h;
    h << std::hex << 255 << ' ' << std::showbase << 255 << ' ' << std::uppercase << 255 << ' ' << std::oct << 8 << ' '
      << std::dec << std::noshowbase << std::nouppercase << 42 << ' ' << std::showpos << 7 << ' ' << 0 << ' ' << -7;
    printf("%s\\n", q(h.str()).c_str());
    std::ostringstream b;
    b << std::boolalpha << true << ' ' << false << ' ' << std::noboolalpha << true;
    printf("%s\\n", q(b.str()).c_str());
    std::ostringstream w;
    w << '[' << std::setw(6) << 42 << ']' << '[' << std::setw(6) << std::left << 42 << ']' << '[' << std::setw(6)
      << std::internal << -42 << ']' << '[' << std::setfill('*') << std::setw(6) << std::right << 42 << ']' << '['
      << std::setw(2) << 12345 << ']' << '[' << 7 << ']';
    printf("%s\\n", q(w.str()).c_str());
    std::ostringstream hx;
    hx << std::hex << std::showbase << std::internal << std::setfill('0') << std::setw(10) << 255 << ' ' << 0;
    printf("%s\\n", q(hx.str()).c_str());
  }
  end();

  begin("floats");
  {
    std::ostringstream o;
    o << 3.14159265358979 << ' ' << 1.0 << ' ' << 0.1f << ' ' << 1e20 << ' ' << 1e-7 << ' ' << 123456789.0 << ' '
      << -0.0 << ' ' << 100000.0 << ' ' << 1234567.0 << ' ' << 0.5;
    printf("%s\\n", q(o.str()).c_str());
    std::ostringstream f;
    f << std::fixed << 3.14159265358979 << ' ' << std::setprecision(2) << 3.14159 << ' ' << 2.5 << ' ' << std::setprecision(0) << 2.5 << ' ' << 3.5;
    printf("%s\\n", q(f.str()).c_str());
    std::ostringstream s;
    s << std::scientific << 12345.6789 << ' ' << std::setprecision(3) << 0.000123 << ' ' << std::uppercase << 1e10;
    printf("%s\\n", q(s.str()).c_str());
    std::ostringstream g;
    g << std::setprecision(3) << 1234.5678 << ' ' << 0.00012345 << ' ' << std::showpoint << 1.0 << ' ' << std::showpos << 2.5;
    printf("%s\\n", q(g.str()).c_str());
    std::ostringstream hf;
    hf << std::hexfloat << 1.0 << ' ' << 0.5 << ' ' << 255.5;
    printf("%s\\n", q(hf.str()).c_str());
    std::ostringstream sp;
    double zero = 0;
    sp << 1 / zero << ' ' << -1 / zero << ' ' << zero / zero << ' ' << std::setw(8) << 1 / zero;
    printf("%s\\n", q(sp.str()).c_str());
    std::ostringstream ld;
    ld << (long double)1.5 << ' ' << (float)16777216.0f;
    printf("%s\\n", q(ld.str()).c_str());
  }
  end();

  begin("text");
  {
    std::ostringstream o;
    o << "hello" << std::string(" world") << ' ' << (const char *)"cstr" << ' ' << std::setw(8) << "pad" << '|' << std::left
      << std::setw(8) << "left" << '|' << std::setw(2) << "toolong";
    printf("%s\\n", q(o.str()).c_str());
    int x = 5;
    std::ostringstream p;
    p << (void *)nullptr << ' ' << std::hex << (void *)(uintptr_t)0x1234;
    printf("%s\\n", q(p.str()).c_str());
    std::ostringstream e;
    e << std::endl << std::ends << "after" << std::flush;
    printf("%s\\n", q(e.str()).c_str());
    std::ostringstream pt;
    pt.put('a').put('b');
    pt.write("cdef", 3);
    printf("%s tellp %d\\n", q(pt.str()).c_str(), (int)pt.tellp());
    pt.seekp(1);
    pt << 'X';
    printf("%s\\n", q(pt.str()).c_str());
    pt.str("reset");
    pt << "!";
    printf("%s\\n", q(pt.str()).c_str());
    (void)x;
  }
  end();

  begin("input");
  {
    std::istringstream i("42 -17 3.5 word 0x1f 077 true");
    int a, b;
    double d;
    std::string w;
    i >> a >> b >> d >> w;
    printf("%d %d %.1f %s %s\\n", a, b, d, w.c_str(), bits(i).c_str());
    int h;
    i >> std::hex >> h;
    printf("hex %d %s\\n", h, bits(i).c_str());
    int o;
    i >> std::oct >> o;
    printf("oct %d\\n", o);
    bool t;
    i >> std::boolalpha >> t;
    printf("bool %d %s\\n", (int)t, bits(i).c_str());
    int more;
    i >> more;
    printf("eof read: %s\\n", bits(i).c_str());
    std::istringstream bad("abc 12");
    int v = 99;
    bad >> v;
    printf("bad %d %s\\n", v, bits(bad).c_str());
    bad.clear();
    std::string s;
    bad >> s;
    printf("after clear %s %s\\n", s.c_str(), bits(bad).c_str());
    std::istringstream ov("99999999999 300");
    int small;
    ov >> small;
    printf("overflow %d %s\\n", small, bits(ov).c_str());
    std::istringstream sk("  \n  skipped");
    std::string t2;
    sk >> t2;
    printf("skipws %s\\n", t2.c_str());
    std::istringstream nsk("  x");
    char c;
    nsk >> std::noskipws >> c;
    printf("noskipws '%c'\\n", c);
    std::istringstream chars("ab c");
    char c1, c2, c3;
    chars >> c1 >> c2 >> c3;
    printf("chars %c%c%c\\n", c1, c2, c3);
    std::istringstream st("xyz");
    char buf[3];
    st >> std::setw(3) >> buf;
    printf("setw read '%s'\\n", buf);
  }
  end();

  begin("lines");
  {
    std::istringstream i("first line\nsecond\n\nlast without newline");
    std::string line;
    int n = 0;
    while (std::getline(i, line)) printf("%d:'%s' ", ++n, q(line).c_str());
    printf("\\n%s\\n", bits(i).c_str());
    std::istringstream d("a,b,,c");
    std::string f;
    while (std::getline(d, f, ',')) printf("[%s]", f.c_str());
    printf(" %s\\n", bits(d).c_str());
    std::istringstream g("hello world");
    char buf[16] = {0};
    g.get(buf, 6);
    printf("get '%s' peek '%c' gcount %d\\n", buf, (char)g.peek(), (int)g.gcount());
    g.ignore(1);
    int c = g.get();
    printf("get %c unget ", c);
    g.unget();
    printf("%c putback ", (char)g.peek());
    g.get();
    g.putback('w');
    printf("%c\\n", (char)g.get());
    char blk[20] = {0};
    g.read(blk, 20);
    printf("read '%s' gcount %d %s\\n", blk, (int)g.gcount(), bits(g).c_str());
    g.clear();
    g.seekg(0);
    printf("tellg %d\\n", (int)g.tellg());
    g.seekg(-5, std::ios::end);
    std::string tail;
    g >> tail;
    printf("tail %s tellg %d\\n", tail.c_str(), (int)g.tellg());
    std::istringstream ig("one two  three");
    ig.ignore(100, ' ');
    std::string w;
    ig >> w;
    printf("ignore then %s\\n", w.c_str());
    std::istringstream em("");
    printf("empty get %d %s\\n", em.get(), bits(em).c_str());
    std::istringstream sbm("rdbuf content");
    std::ostringstream out;
    out << sbm.rdbuf();
    printf("rdbuf '%s'\\n", out.str().c_str());
    std::istringstream av("abcdef");
    printf("in_avail %d\\n", (int)av.rdbuf()->in_avail());
  }
  end();

  begin("state");
  {
    std::ostringstream o;
    o.setstate(std::ios::failbit);
    o << "dropped";
    printf("%s '%s'\\n", bits(o).c_str(), o.str().c_str());
    o.clear();
    o << "kept";
    printf("%s '%s'\\n", bits(o).c_str(), o.str().c_str());
    printf("bool %d not %d\\n", (int)(bool)o, (int)!o);
    std::istringstream i("x");
    i.setstate(std::ios::eofbit);
    printf("%s rdstate %d\\n", bits(i).c_str(), (int)i.rdstate());
    std::ios_base::fmtflags f = std::cout.flags();
    printf("default flags %d precision %d width %d fill '%c'\\n", (int)f, (int)std::cout.precision(), (int)std::cout.width(), std::cout.fill());
    std::ostringstream ex;
    ex.exceptions(std::ios::failbit);
    try { ex.setstate(std::ios::failbit); } catch (const std::ios_base::failure &e) { printf("failure %s\\n", e.what()); }
    std::istringstream ie("abc");
    ie.exceptions(std::ios::failbit);
    try { int v; ie >> v; } catch (const std::ios_base::failure &e) { printf("input failure %s\\n", e.what()); }
    std::ostringstream cp;
    cp.copyfmt(ex);
    printf("copyfmt ok\\n");
    printf("locale %s\\n", std::locale().name().c_str());
    printf("imbue %s\\n", std::cout.getloc().name().c_str());
  }
  end();

  begin("files");
  {
    const char *path = "/tmp/kh_cxxio_probe.txt";
    {
      std::ofstream f(path);
      printf("open %d %s\\n", (int)f.is_open(), bits(f).c_str());
      f << "line one\n" << 42 << ' ' << 2.5 << "\nlast";
      f.close();
      printf("closed %d\\n", (int)f.is_open());
    }
    {
      std::ifstream f(path);
      std::string l1, l2, l3;
      std::getline(f, l1);
      f >> l2;
      int n;
      f.clear();
      printf("l1 '%s' l2 '%s'\\n", l1.c_str(), l2.c_str());
      f.seekg(0, std::ios::end);
      printf("size %d\\n", (int)f.tellg());
      f.seekg(0);
      std::string all((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
      printf("all %zu '%s'\\n", all.size(), q(all).c_str());
      (void)n;
    }
    {
      std::ofstream f(path, std::ios::app);
      f << "\nappended";
    }
    {
      std::ifstream f(path, std::ios::binary);
      std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
      printf("after append %zu\\n", s.size());
    }
    {
      std::ofstream f(path, std::ios::trunc);
      f << "T";
    }
    {
      std::fstream f(path, std::ios::in | std::ios::out);
      char c;
      f >> c;
      f.clear();
      f.seekp(0, std::ios::end);
      f << "+rw";
      f.seekg(0);
      std::string s;
      f >> s;
      printf("rw '%s' %c\\n", s.c_str(), c);
    }
    std::ifstream missing("/nonexistent/file");
    printf("missing %d %s\\n", (int)missing.is_open(), bits(missing).c_str());
    std::ofstream nowrite("/nonexistent/dir/file");
    printf("nowrite %d %s\\n", (int)nowrite.is_open(), bits(nowrite).c_str());
    std::ifstream reopen;
    reopen.open(path);
    printf("reopen %d\\n", (int)reopen.is_open());
    reopen.close();
    unlink(path);
    std::ifstream gone(path);
    printf("gone %d\\n", (int)gone.is_open());
  }
  end();

  begin("std-streams");
  {
    fflush(stdout);
    char tmpl[] = "/tmp/kh_cxxio_out.XXXXXX";
    int tfd = mkstemp(tmpl);
    int saved = dup(1);
    dup2(tfd, 1);
    std::cout << "cout line " << 5 << std::endl;
    std::cout << "cout no newline" << '\n' << std::flush;
    std::cerr << "";
    std::clog << "";
    std::cout << "tie " << (std::cin.tie() == &std::cout) << " sync " << std::ios::sync_with_stdio() << '\n';
    std::cout << std::setw(5) << 1 << std::setw(5) << 2 << '\n';
    std::cout << std::fixed << std::setprecision(3) << 2.0 / 3 << std::defaultfloat << '\n';
    std::printf("mixed %d\n", 9);
    std::cout << "after printf " << std::hex << 255 << std::dec << '\n';
    std::cout.flush();
    fflush(stdout);
    dup2(saved, 1);
    close(saved);
    lseek(tfd, 0, SEEK_SET);
    char buf[512];
    ssize_t n = read(tfd, buf, sizeof buf - 1);
    buf[n > 0 ? n : 0] = 0;
    close(tfd);
    unlink(tmpl);
    printf("%s\\n", q(buf).c_str());
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
