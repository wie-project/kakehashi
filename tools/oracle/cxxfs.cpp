// Oracle scenario (cxxfs): std::filesystem: path decomposition and editing,
// component iteration, file operations in a scratch directory, directory
// iterators, error codes and filesystem_error messages.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <unistd.h>
#include <sys/stat.h>

namespace fs = std::filesystem;

static int first = 1;
static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end() { printf("\"}"); }

static std::string root1, root2;
static std::string rel(std::string s) {
  for (const std::string &r : {root2, root1}) {
    if (r.empty()) continue;
    size_t at;
    while ((at = s.find(r)) != std::string::npos) s.replace(at, r.size(), "$");
  }
  std::string o;
  for (unsigned char c : s) {
    if (c >= 32 && c < 127 && c != '"' && c != '\\') o += (char)c;
    else {
      char b[8];
      snprintf(b, sizeof b, "\\\\x%02x", c);
      o += b;
    }
  }
  return o;
}
static std::string q(const fs::path &p) { return "<" + rel(p.string()) + ">"; }
static const char *ft(fs::file_type t) {
  switch (t) {
    case fs::file_type::none: return "none";
    case fs::file_type::not_found: return "not_found";
    case fs::file_type::regular: return "regular";
    case fs::file_type::directory: return "directory";
    case fs::file_type::symlink: return "symlink";
    case fs::file_type::block: return "block";
    case fs::file_type::character: return "character";
    case fs::file_type::fifo: return "fifo";
    case fs::file_type::socket: return "socket";
    default: return "unknown";
  }
}
static void write_file(const fs::path &p, const std::string &body) {
  FILE *f = fopen(p.c_str(), "w");
  fwrite(body.data(), 1, body.size(), f);
  fclose(f);
}

static void parts(const char *s) {
  fs::path p(s);
  printf("'%s': rn=%s rd=%s rp=%s rl=%s pp=%s fn=%s st=%s ex=%s ", rel(s).c_str(), q(p.root_name()).c_str(),
         q(p.root_directory()).c_str(), q(p.root_path()).c_str(), q(p.relative_path()).c_str(),
         q(p.parent_path()).c_str(), q(p.filename()).c_str(), q(p.stem()).c_str(),
         q(p.extension()).c_str());
  printf("has=%d%d%d%d%d%d%d%d abs=%d rel=%d empty=%d\\n", p.has_root_name(), p.has_root_directory(),
         p.has_root_path(), p.has_relative_path(), p.has_parent_path(), p.has_filename(), p.has_stem(),
         p.has_extension(), p.is_absolute(), p.is_relative(), p.empty());
}

template <class F> static void tryit(const char *what, F f) {
  try {
    f();
  } catch (const fs::filesystem_error &e) {
    printf("%s: error '%s' code %d p1=%s p2=%s\\n", what, rel(e.what()).c_str(), e.code().value(),
           q(e.path1()).c_str(), q(e.path2()).c_str());
  }
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  char tmpl[] = "/tmp/khfsXXXXXX";
  char *made = mkdtemp(tmpl);
  root1 = made;
  root2 = fs::canonical(made).string();
  if (chdir(made) != 0) return 1;
  printf("{\n  \"cxxfs\": [");

  begin("parts");
  for (const char *s : {"", "/", "//", "/usr/lib/libc.dylib", "usr/lib/", "a", "a/b/c.txt", "/a/b/..", ".", "..",
                        "a//b", "/.hidden", "a/.hidden", "a/.hidden.tar.gz", "a/b.", "a/b.c.d", "///x//y",
                        "file.", "dir/.", "dir/..", "x/", "name.ext/", "/a/b/c/d/e.f.g"})
    parts(s);
  end();

  begin("edit");
  {
    fs::path p = "a/b";
    p /= "c";
    printf("append %s\\n", q(p).c_str());
    p /= "/abs";
    printf("append abs %s\\n", q(p).c_str());
    p = "dir";
    p /= "";
    printf("append empty %s\\n", q(p).c_str());
    p = "x/";
    p /= "y";
    printf("append trailing %s\\n", q(p).c_str());
    p = "base";
    p += ".ext";
    p += '!';
    p += std::string("++");
    printf("concat %s\\n", q(p).c_str());
    p = "dir/file.txt";
    p.replace_filename("other.cpp");
    printf("replace_filename %s\\n", q(p).c_str());
    p.replace_extension(".o");
    printf("replace_extension %s\\n", q(p).c_str());
    p.replace_extension();
    printf("drop extension %s\\n", q(p).c_str());
    p.replace_extension("hpp");
    printf("add extension %s\\n", q(p).c_str());
    p.remove_filename();
    printf("remove_filename %s\\n", q(p).c_str());
    p = "/a/b";
    p.remove_filename();
    printf("remove_filename2 %s\\n", q(p).c_str());
    p = "a/./b/../c//d/";
    printf("normal %s\\n", q(p.lexically_normal()).c_str());
    for (const char *s : {"", ".", "..", "a/..", "a/b/../..", "/../a", "../../a", "a/./b", "./a", "/", "//x/./y", "a/.", "a/b/..", "a/b/../", "./", "a/../b", "/..", "a/b/../../..", "a//", "../a/.."})
      printf("normal '%s' -> %s\\n", s, q(fs::path(s).lexically_normal()).c_str());
    printf("rel1 %s\\n", q(fs::path("/a/b/c").lexically_relative("/a/d")).c_str());
    printf("rel2 %s\\n", q(fs::path("/a/b").lexically_relative("/a/b")).c_str());
    printf("rel3 %s\\n", q(fs::path("a/b").lexically_relative("/a")).c_str());
    printf("rel4 %s\\n", q(fs::path("a").lexically_relative("a/b/c")).c_str());
    printf("prox %s\\n", q(fs::path("/a/b/c").lexically_proximate("/a/d")).c_str());
    printf("prox2 %s\\n", q(fs::path("x").lexically_proximate("/y")).c_str());
    printf("cmp %d %d %d %d\\n", fs::path("a/b").compare("a/b"), fs::path("a/b") < fs::path("a/c"),
           fs::path("a//b") == fs::path("a/b"), fs::path("/a") == fs::path("a"));
    printf("cmp2 %d %d\\n", fs::path("a").compare("b") < 0, fs::path("b/c").compare("b") > 0);
    printf("hash eq %d\\n", (int)(std::hash<fs::path>()("a//b") == std::hash<fs::path>()("a/b")));
    printf("string %s generic %s native %s\\n", rel(fs::path("a/b").string()).c_str(),
           rel(fs::path("a/b").generic_string()).c_str(), rel(fs::path("a/b").native()).c_str());
    printf("swap/clear ");
    fs::path x = "one", y = "two";
    x.swap(y);
    printf("%s %s ", q(x).c_str(), q(y).c_str());
    x.clear();
    printf("%d\\n", (int)x.empty());
    printf("make_preferred %s\\n", q(fs::path("a/b").make_preferred()).c_str());
    printf("sep %c\\n", (char)fs::path::preferred_separator);
    printf("plus %s\\n", q(fs::path("a") / "b" / fs::path("c") / "d.e").c_str());
  }
  end();

  begin("iterate");
  {
    for (const char *s : {"/usr/lib/x.dylib", "a//b/", "..", "/", "", "a/b/c", "//host/share/f", "./a/."}) {
      printf("'%s':", rel(s).c_str());
      fs::path p(s);
      for (auto it = p.begin(); it != p.end(); ++it) printf(" [%s]", rel(it->string()).c_str());
      printf(" |");
      auto b = p.begin(), e = p.end();
      while (b != e) {
        --e;
        printf(" [%s]", rel(e->string()).c_str());
      }
      printf(" n=%ld\\n", (long)std::distance(p.begin(), p.end()));
    }
  }
  end();

  begin("status");
  {
    write_file("file.txt", "hello world");
    fs::create_directory("dir");
    symlink("file.txt", "link");
    symlink("missing", "dangling");
    fs::path s = fs::absolute("file.txt");
    printf("abs %d %s\\n", (int)s.is_absolute(), q(s).c_str());
    for (const char *n : {"file.txt", "dir", "link", "dangling", "nothing", ""}) {
      std::error_code ec;
      fs::file_status st = fs::status(n, ec);
      fs::file_status ls = fs::symlink_status(n, ec);
      std::error_code ec2;
      fs::status(n, ec2);
      printf("'%s': %s/%s perms=%o ec=%d exists=%d reg=%d dir=%d sym=%d other=%d\\n", n, ft(st.type()), ft(ls.type()),
             (unsigned)st.permissions(), ec2.value(), (int)fs::exists(st), (int)fs::is_regular_file(st),
             (int)fs::is_directory(st), (int)fs::is_symlink(ls), (int)fs::is_other(st));
    }
    std::error_code ec;
    printf("size %ju\\n", (uintmax_t)fs::file_size("file.txt", ec));
    printf("size dir ec=%d\\n", (fs::file_size("dir", ec), ec.value()));
    printf("size missing %ju ec=%d\\n", (uintmax_t)fs::file_size("nothing", ec), ec.value());
    printf("empty file %d dir %d\\n", (int)fs::is_empty("file.txt"), (int)fs::is_empty("dir"));
    write_file("zero", "");
    printf("empty zero %d\\n", (int)fs::is_empty("zero"));
    printf("equiv %d %d %d\\n", (int)fs::equivalent("file.txt", "link"), (int)fs::equivalent("file.txt", "zero"),
           (int)fs::equivalent("file.txt", "./file.txt"));
    tryit("equiv missing", [] { fs::equivalent("nothing", "also-nothing"); });
    printf("read_symlink %s\\n", q(fs::read_symlink("link")).c_str());
    tryit("read_symlink file", [] { fs::read_symlink("file.txt"); });
    printf("hardlinks %ju\\n", (uintmax_t)fs::hard_link_count("file.txt"));
    fs::create_hard_link("file.txt", "hard");
    printf("hardlinks after %ju\\n", (uintmax_t)fs::hard_link_count("file.txt"));
    printf("canonical link %s\\n", q(fs::canonical("link")).c_str());
    printf("canonical dots %s\\n", q(fs::canonical("dir/../file.txt")).c_str());
    tryit("canonical missing", [] { fs::canonical("nothing"); });
    printf("weak %s\\n", q(fs::weakly_canonical("dir/nothing/../x/y")).c_str());
    printf("weak2 %s\\n", q(fs::weakly_canonical("link/../zero")).c_str());
    printf("current %s\\n", q(fs::current_path()).c_str());
    fs::current_path("dir");
    printf("changed %s\\n", q(fs::current_path()).c_str());
    fs::current_path("..");
    printf("temp %d\\n", (int)fs::temp_directory_path().is_absolute());
  }
  end();

  begin("modify");
  {
    std::error_code ec;
    printf("mkdir new %d ", (int)fs::create_directory("d1", ec));
    printf("again %d ec=%d\\n", (int)fs::create_directory("d1", ec), ec.value());
    write_file("regular", "x");
    printf("mkdir over file %d ec=%d\\n", (int)fs::create_directory("regular", ec), ec.value());
    printf("mkdir missing parent %d ec=%d\\n", (int)fs::create_directory("no/such/dir", ec), ec.value());
    printf("mkdir with attrs %d\\n", (int)fs::create_directory("d2", "d1", ec));
    printf("mkdirs %d ", (int)fs::create_directories("p/q/r", ec));
    printf("again %d ec=%d ", (int)fs::create_directories("p/q/r", ec), ec.value());
    printf("file %d ec=%d\\n", (int)fs::create_directories("regular/x", ec), ec.value());
    printf("mkdirs trailing %d\\n", (int)fs::create_directories("t1/t2/", ec));
    printf("remove file %d ", (int)fs::remove("regular", ec));
    printf("again %d ec=%d ", (int)fs::remove("regular", ec), ec.value());
    printf("dir %d ", (int)fs::remove("d2", ec));
    fs::create_directory("full");
    write_file("full/f", "1");
    printf("nonempty %d ec=%d\\n", (int)fs::remove("full", ec), ec.value());
    printf("remove_all %ju ", (uintmax_t)fs::remove_all("full", ec));
    printf("again %ju ec=%d ", (uintmax_t)fs::remove_all("full", ec), ec.value());
    printf("missing %ju\\n", (uintmax_t)fs::remove_all("p", ec));
    write_file("src", "contents");
    fs::rename("src", "dst");
    printf("rename %d %d\\n", (int)fs::exists("src"), (int)fs::exists("dst"));
    fs::rename("dst", "d1/moved");
    printf("moved %d\\n", (int)fs::exists("d1/moved"));
    fs::rename("d1", "d3");
    printf("rename dir %d %d\\n", (int)fs::exists("d1"), (int)fs::exists("d3/moved"));
    tryit("rename missing", [] { fs::rename("nope", "nope2"); });
    fs::resize_file("d3/moved", 100);
    printf("grow %ju ", (uintmax_t)fs::file_size("d3/moved"));
    fs::resize_file("d3/moved", 3);
    printf("shrink %ju\\n", (uintmax_t)fs::file_size("d3/moved"));
    tryit("resize missing", [] { fs::resize_file("nope", 1); });
    fs::create_symlink("d3/moved", "sl");
    fs::create_directory_symlink("d3", "dsl");
    printf("symlinks %s %s %d\\n", q(fs::read_symlink("sl")).c_str(), q(fs::read_symlink("dsl")).c_str(),
           (int)fs::is_directory("dsl"));
    tryit("symlink exists", [] { fs::create_symlink("x", "sl"); });
    tryit("hardlink missing", [] { fs::create_hard_link("nope", "h"); });
    tryit("remove dir nonempty", [] { fs::remove("d3"); });
    tryit("mkdir exists file", [] { fs::create_directory("sl/x"); });
  }
  end();

  begin("copy");
  {
    std::error_code ec;
    write_file("a.txt", "AAAA");
    write_file("b.txt", "BB");
    printf("copy_file %d ", (int)fs::copy_file("a.txt", "c.txt", ec));
    printf("again %d ec=%d ", (int)fs::copy_file("a.txt", "c.txt", ec), ec.value());
    printf("skip %d ec=%d ", (int)fs::copy_file("b.txt", "c.txt", fs::copy_options::skip_existing, ec), ec.value());
    printf("overwrite %d ", (int)fs::copy_file("b.txt", "c.txt", fs::copy_options::overwrite_existing, ec));
    printf("size %ju\\n", (uintmax_t)fs::file_size("c.txt"));
    write_file("old", "o");
    printf("update %d ", (int)fs::copy_file("b.txt", "old", fs::copy_options::update_existing, ec));
    printf("missing %d ec=%d ", (int)fs::copy_file("nope", "z", ec), ec.value());
    fs::create_directory("cd");
    printf("to dir %d ec=%d\\n", (int)fs::copy_file("a.txt", "cd", ec), ec.value());
    fs::create_directories("tree/sub/deep");
    write_file("tree/one", "1");
    write_file("tree/sub/two", "22");
    write_file("tree/sub/deep/three", "333");
    fs::copy("tree", "tree-copy", fs::copy_options::recursive);
    std::vector<std::string> v;
    for (auto &e : fs::recursive_directory_iterator("tree-copy")) v.push_back(rel(e.path().string()));
    std::sort(v.begin(), v.end());
    printf("recursive copy:");
    for (auto &s : v) printf(" %s", s.c_str());
    printf("\\n");
    fs::copy("tree", "tree-flat");
    v.clear();
    for (auto &e : fs::directory_iterator("tree-flat")) v.push_back(rel(e.path().string()));
    std::sort(v.begin(), v.end());
    printf("shallow copy:");
    for (auto &s : v) printf(" %s", s.c_str());
    printf("\\n");
    fs::copy("a.txt", "cd");
    printf("copy into dir %d\\n", (int)fs::exists("cd/a.txt"));
    fs::copy("link-none", "x", ec);
    printf("copy missing ec=%d\\n", ec.value());
    fs::copy("a.txt", "sym.txt", fs::copy_options::create_symlinks);
    printf("copy symlink %d %s\\n", (int)fs::is_symlink("sym.txt"), q(fs::read_symlink("sym.txt")).c_str());
    fs::copy("a.txt", "hl.txt", fs::copy_options::create_hard_links);
    printf("copy hardlink %ju\\n", (uintmax_t)fs::hard_link_count("a.txt"));
    fs::copy_symlink("sym.txt", "sym2.txt");
    printf("copy_symlink %d %s\\n", (int)fs::is_symlink("sym2.txt"), q(fs::read_symlink("sym2.txt")).c_str());
    tryit("copy_file exists", [] { fs::copy_file("a.txt", "b.txt"); });
    tryit("copy missing", [] { fs::copy("nope", "x"); });
  }
  end();

  begin("iterators");
  {
    fs::create_directories("it/a/b");
    write_file("it/f1", "1");
    write_file("it/a/f2", "2");
    write_file("it/a/b/f3", "3");
    write_file("it/z", "z");
    symlink("a", "it/ln");
    std::vector<std::string> v;
    for (const auto &e : fs::directory_iterator("it")) {
      std::error_code ec;
      v.push_back(rel(e.path().string()) + ":" + ft(e.symlink_status(ec).type()) + ":" + ft(e.status(ec).type()) + ":" +
                  std::to_string(e.is_directory(ec)) + std::to_string(e.is_regular_file(ec)) +
                  std::to_string(e.is_symlink(ec)));
    }
    std::sort(v.begin(), v.end());
    for (auto &s : v) printf("dir %s\\n", s.c_str());
    v.clear();
    for (auto it = fs::recursive_directory_iterator("it"); it != fs::recursive_directory_iterator(); ++it)
      v.push_back(std::to_string(it.depth()) + " " + rel(it->path().string()));
    std::sort(v.begin(), v.end());
    for (auto &s : v) printf("rec %s\\n", s.c_str());
    v.clear();
    for (auto it = fs::recursive_directory_iterator("it", fs::directory_options::follow_directory_symlink);
         it != fs::recursive_directory_iterator(); ++it)
      v.push_back(std::to_string(it.depth()) + " " + rel(it->path().string()));
    std::sort(v.begin(), v.end());
    printf("follow count %zu\\n", v.size());
    {
      auto it = fs::recursive_directory_iterator("it", fs::directory_options::follow_directory_symlink);
      printf("options %d depth %d pending %d\\n", (int)it.options(), it.depth(), (int)it.recursion_pending());
    }
    size_t n = 0;
    for (auto it = fs::recursive_directory_iterator("it"); it != fs::recursive_directory_iterator(); ++it) {
      if (it->path().filename() == "a") it.disable_recursion_pending();
      n++;
    }
    printf("disabled count %zu\\n", n);
    n = 0;
    for (auto it = fs::recursive_directory_iterator("it"); it != fs::recursive_directory_iterator(); ++it) {
      n++;
      if (it.depth() == 1) {
        it.pop();
        if (it == fs::recursive_directory_iterator()) break;
      }
    }
    printf("pop count %zu\\n", n);
    fs::directory_iterator end_it;
    fs::directory_iterator empty_it("it/a/b");
    int cnt = 0;
    for (; empty_it != end_it; ++empty_it) cnt++;
    printf("one entry %d\\n", cnt);
    std::error_code ec;
    fs::directory_iterator bad("nope", ec);
    printf("missing ec=%d at end=%d\\n", ec.value(), (int)(bad == end_it));
    fs::directory_iterator onfile("it/f1", ec);
    printf("on file ec=%d\\n", ec.value());
    tryit("dir missing", [] { fs::directory_iterator("nope"); });
    tryit("rec missing", [] { fs::recursive_directory_iterator("nope"); });
    fs::directory_entry de("it/f1");
    printf("entry %s size=%ju exists=%d\\n", q(de.path()).c_str(), (uintmax_t)de.file_size(), (int)de.exists());
    fs::directory_entry gone("it/gone");
    printf("gone exists=%d\\n", (int)gone.exists());
    gone.assign("it/z");
    printf("assigned %s %d\\n", q(gone.path()).c_str(), (int)gone.is_regular_file());
    de.replace_filename("z");
    printf("replaced %s\\n", q(de.path()).c_str());
    de.refresh();
    printf("entry cmp %d\\n", (int)(de == gone));
  }
  end();

  begin("times");
  {
    write_file("t", "x");
    auto now = fs::last_write_time("t");
    auto old = now - std::chrono::hours(48);
    fs::last_write_time("t", old);
    auto back = fs::last_write_time("t");
    long diff = (long)std::chrono::duration_cast<std::chrono::seconds>(now - back).count();
    printf("shifted %ld\\n", diff);
    std::error_code ec;
    auto missing = fs::last_write_time("nope", ec);
    printf("missing ec=%d min=%d\\n", ec.value(), (int)(missing == fs::file_time_type::min()));
    fs::last_write_time("nope", now, ec);
    printf("set missing ec=%d\\n", ec.value());
    tryit("time missing", [] { fs::last_write_time("nope"); });
    auto sp = fs::space(".", ec);
    printf("space ec=%d ok=%d\\n", ec.value(), (int)(sp.capacity > 0 && sp.free <= sp.capacity && sp.available <= sp.free));
    fs::space("nope", ec);
    printf("space missing ec=%d\\n", ec.value());
  }
  end();

  begin("permissions");
  {
    write_file("pm", "x");
    chmod("pm", 0644);
    fs::permissions("pm", fs::perms::owner_exec | fs::perms::group_exec);
    printf("replace %o\\n", (unsigned)fs::status("pm").permissions());
    fs::permissions("pm", fs::perms::group_write, fs::perm_options::add);
    printf("add %o\\n", (unsigned)fs::status("pm").permissions());
    fs::permissions("pm", fs::perms::owner_exec | fs::perms::group_exec, fs::perm_options::remove);
    printf("remove %o\\n", (unsigned)fs::status("pm").permissions());
    fs::permissions("pm", fs::perms::all, fs::perm_options::replace);
    printf("all %o\\n", (unsigned)fs::status("pm").permissions());
    fs::permissions("pm", fs::perms::set_uid | fs::perms::owner_all);
    printf("setuid %o\\n", (unsigned)fs::status("pm").permissions());
    symlink("pm", "pml");
    fs::permissions("pml", fs::perms::owner_read, fs::perm_options::replace);
    printf("through link %o\\n", (unsigned)fs::status("pm").permissions());
    std::error_code ec;
    fs::permissions("nope", fs::perms::all, ec);
    printf("missing ec=%d\\n", ec.value());
    tryit("perm missing", [] { fs::permissions("nope", fs::perms::all); });
    printf("perm bits %o %o %o\\n", (unsigned)fs::perms::mask, (unsigned)fs::perms::all, (unsigned)fs::perms::sticky_bit);
    printf("none %d\\n", (int)(fs::status("pm").permissions() != fs::perms::unknown));
  }
  end();

  begin("errors");
  {
    tryit("remove_all dir ok", [] { fs::remove_all("it"); });
    tryit("status", [] { (void)fs::file_size("not-here"); });
    tryit("create_directory", [] { fs::create_directory("no/such/dir"); });
    tryit("create_directories", [] { fs::create_directories("zero/x"); });
    tryit("copy_file", [] { fs::copy_file("not-here", "dest"); });
    tryit("canonical", [] { fs::canonical("not-here/../x"); });
    tryit("relative", [] { (void)fs::relative("a", "b"); });
    tryit("current_path", [] { fs::current_path("not-here"); });
    tryit("create_symlink", [] { fs::create_symlink("a", "zero"); });
    tryit("copy_file two paths", [] { fs::copy_file("zero", "t"); });
    tryit("remove_all missing", [] { fs::remove_all("not-here"); });
    try {
      fs::file_size("not-here");
    } catch (const std::system_error &e) {
      printf("as system_error %d %s\\n", e.code().value(), e.code().category().name());
    }
    fs::filesystem_error fe("custom", "p1", "p2", std::make_error_code(std::errc::io_error));
    printf("ctor3 %s | %s %s %d\\n", rel(fe.what()).c_str(), q(fe.path1()).c_str(), q(fe.path2()).c_str(), fe.code().value());
    fs::filesystem_error f2("only", std::make_error_code(std::errc::io_error));
    printf("ctor1 %s\\n", rel(f2.what()).c_str());
    fs::filesystem_error f3("one", "pp", std::make_error_code(std::errc::io_error));
    printf("ctor2 %s\\n", rel(f3.what()).c_str());
    fs::filesystem_error f4(f3);
    printf("copy %s %s\\n", rel(f4.what()).c_str(), q(f4.path1()).c_str());
  }
  end();

  printf("\n  ]\n}\n");
  chdir("/");
  std::error_code ec;
  fs::remove_all(made, ec);
  return 0;
}
