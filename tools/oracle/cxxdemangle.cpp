// Oracle scenario (cxxdemangle): __cxa_demangle on symbols and type names:
// the text it prints, the status codes and the buffer protocol.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <string>
#include <typeinfo>
#include <vector>

static int first = 1;
static void begin(const char *name) {
  printf("%s\n    {\"scenario\": \"%s\", \"output\": \"", first ? "" : ",", name);
  first = 0;
}
static void end() { printf("\"}"); }

static std::string q(const char *m) {
  std::string r;
  for (const unsigned char *c = (const unsigned char *)m; *c; c++) {
    if (*c >= 32 && *c < 127 && *c != '"' && *c != '\\') r += (char)*c;
    else {
      char b[8];
      snprintf(b, sizeof b, "\\\\x%02x", *c);
      r += b;
    }
  }
  return r;
}

static void one(const char *mangled) {
  int status = 99;
  char *out = abi::__cxa_demangle(mangled, nullptr, nullptr, &status);
  printf("%s -> %d %s\\n", q(mangled).c_str(), status, out ? q(out).c_str() : "(null)");
  free(out);
}

struct A {};
namespace ns {
struct B { struct C {}; };
template <class T> struct Tpl {};
}  // namespace ns

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  printf("{\n  \"cxxdemangle\": [");

  begin("functions");
  for (const char *s : {"_Z3foov", "_Z3fooi", "_Z3fooPKc", "_Z3fooiPc", "_Z3foov", "_ZN3Foo3barEv", "_ZNK3Foo3barEv",
                        "_ZN3FooC1Ev", "_ZN3FooC2ERKS_", "_ZN3FooD0Ev", "_ZN3FooD1Ev", "_ZN3FooD2Ev", "_ZN3FooaSERKS_",
                        "_ZplRK3FooS1_", "_ZN3FooclEi", "_ZN3FooixEm", "_ZNK3FoocvbEv", "_ZN3FooppEv", "_ZN3FoontEv",
                        "_Z1fO1A", "_Z1fRA3_i", "_Z1fPFivE", "_Z1fM3Fooi", "_Z1fM3FooFviE", "_Z1fPKPKc", "_Z1fPVi",
                        "_Z1fz", "_Z1fiz", "_Z1fDn", "_Z1fa", "_Z1fh", "_Z1fs", "_Z1ft", "_Z1fl", "_Z1fm", "_Z1fx", "_Z1fy",
                        "_Z1ff", "_Z1fd", "_Z1fe", "_Z1fb", "_Z1fw", "_Z1fDs", "_Z1fDi", "_Z1fn", "_Z1fo", "_Z1fj", "_Z1fc",
                        "_ZSt9terminatev", "_ZSt4cout", "_ZNSt3__18ios_base4InitC1Ev", "main", "_main"})
    one(s);
  end();

  begin("templates");
  for (const char *s : {"_Z3addIiET_S0_S0_", "_Z3fooIiEvT_", "_Z1fILi3EEvv", "_Z1fILb1EEvv", "_Z1fILj3EEvv", "_Z1fILl3EEvv",
                        "_Z1fILm3EEvv", "_Z1fILx3EEvv", "_Z1fILy3EEvv", "_Z1fILc65EEvv", "_Z1fILs3EEvv", "_Z1fILin3EEvv",
                        "_ZN1AIiE1fEv", "_ZN1AIiEC1Ev", "_ZN1AIiED1Ev", "_ZNK1AIiE1fIcEEvT_", "_ZN2ns3TplIiE1fEv", "_ZN2ns3TplINS_1B1CEEC1Ev", "_Z1fIPKcEvT_", "_Z1fIA3_iEvRT_",
                        "_ZSt4moveIRiEONSt16remove_referenceIT_E4typeEOS2_",
                        "_ZNSt3__16vectorIiNS_9allocatorIiEEE9push_backERKi",
                        "_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc",
                        "_ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4sizeEv",
                        "_ZNSt3__1lsINS_11char_traitsIcEEEERNS_13basic_ostreamIcT_EES6_PKc",
                        "_ZNSt3__16__sortIRNS_6__lessIiiEEPiEEvT0_S5_T_",
                        "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEElsEi",
                        "_ZNSt3__16localeC1ERKS0_", "_ZNSt3__14__fs10filesystem4pathC1IA4_cvEERKT_",
                        "_ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EERKS6_S9_",
                        "_ZNSt3__117__compressed_pairIPcNS_9allocatorIcEEEC2Ev",
                        "_ZNSt3__110shared_ptrIiE18__enable_weak_thisEv"})
    one(s);
  end();

  begin("special");
  for (const char *s : {"_ZTVN10__cxxabiv117__class_type_infoE", "_ZTISt9exception", "_ZTSSt9exception", "_ZTV3Foo", "_ZTI3Foo",
                        "_ZTT3Foo", "_ZGVZ4mainE1x", "_ZZ4mainE1x", "_ZGV3foo",
                        "_ZThn8_N3Foo3barEv", "_ZTv0_n24_N3Foo3barEv", "_ZZN3Foo3barEvE1x",
                        "_ZZ4mainENK3$_0clEv", "_ZZ4mainENKUlvE_clEv", "_ZZ4mainENKUliE0_clEi", "_ZUlvE_", "_ZL3foov", "_ZL1x", "_ZN12_GLOBAL__N_13fooEv", "_ZN3Foo3barEvQ", "_ZTSN2ns1B1CE", "_ZTIN2ns1B1CE",
                        "_ZN3Foo4Bar5E", "_ZNSt3__15ctypeIcE2idE", "_ZNSt3__18ios_base4InitD1Ev"})
    one(s);
  end();

  begin("types");
  for (const char *s : {"i", "Pc", "PKc", "RKi", "St9type_info", "St9exception", "Ss", "Sa", "Si", "So", "Sd",
                        "NSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE", "FvvE", "FviE", "PFivE", "A10_i",
                        "A3_A4_i", "PA3_i", "M3Fooi", "PKPKc", "v", "N3Foo3BarE", "3Foo", "St6vectorIiSaIiEE", "Dn", "Ds",
                        "Z", "_", "", "garbage", "i1", "NS", "3", "PK", "_Z", "_Zi", "_ZN", "_Z3foo", "_Z3fooE",
                        "PFvPFviEE", "Kc", "Vi", "KVc", "T_", "S_", "S0_", })
    one(s);
  end();

  begin("typeids");
  {
    one(typeid(int).name());
    one(typeid(A).name());
    one(typeid(ns::B::C).name());
    one(typeid(ns::Tpl<int>).name());
    one(typeid(std::string).name());
    one(typeid(std::vector<std::string>).name());
    one(typeid(int *).name());
    one(typeid(const char *).name());
    one(typeid(void (*)(int)).name());
    one(typeid(int[3]).name());
    one(typeid(std::runtime_error).name());
    one(typeid(std::type_info).name());
    one(typeid([] {}).name());
  }
  end();

  begin("buffer");
  {
    int status;
    char *buf = (char *)malloc(5);
    size_t len = 5;
    char *r = abi::__cxa_demangle("_Z3foov", buf, &len, &status);
    printf("small: status %d same=%d len=%zu text=%s\\n", status, r == buf, len, r ? r : "(null)");
    free(r ? r : buf);
    buf = (char *)malloc(64);
    len = 64;
    r = abi::__cxa_demangle("_Z3foov", buf, &len, &status);
    printf("big: status %d same=%d len=%zu text=%s\\n", status, r == buf, len, r ? r : "(null)");
    free(r);
    buf = (char *)malloc(64);
    len = 64;
    r = abi::__cxa_demangle("garbage", buf, &len, &status);
    printf("bad: status %d null=%d len=%zu\\n", status, r == nullptr, len);
    free(buf);
    r = abi::__cxa_demangle(nullptr, nullptr, nullptr, &status);
    printf("null name: status %d null=%d\\n", status, r == nullptr);
    buf = (char *)malloc(64);
    r = abi::__cxa_demangle("_Z3foov", buf, nullptr, &status);
    printf("buf without len: status %d null=%d\\n", status, r == nullptr);
    free(buf);
    r = abi::__cxa_demangle("_Z3foov", nullptr, nullptr, nullptr);
    printf("no status: null=%d text=%s\\n", r == nullptr, r ? r : "(null)");
    free(r);
    size_t l2 = 0;
    r = abi::__cxa_demangle("_Z3barv", nullptr, &l2, &status);
    printf("len out: status %d len=%zu text=%s\\n", status, l2, r ? r : "(null)");
    free(r);
  }
  end();

  printf("\n  ]\n}\n");
  return 0;
}
