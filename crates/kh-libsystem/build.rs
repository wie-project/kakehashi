//! Apple-only linker flags + freestanding C varargs for the bottle dylib.
//!
//! * `install_name` stays `@rpath/libkh_libsystem.dylib` so `ld` can still
//!   link `-lSystem`.
//! * Packaging renames the file and sets LC_ID to `/usr/lib/libSystem.B.dylib`.
//! * Freestanding C sources live under `src/dylib/**/c/`.

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("apple-darwin") {
        println!("cargo:warning=kh-libsystem product builds require aarch64-apple-darwin");
        return;
    }

    let c_files = [
        "src/dylib/libsystem_c/c/printf_fmt.c",
        "src/dylib/libsystem_c/c/fcntl_varargs.c",
        "src/dylib/libsystem_c/c/open_varargs.c",
        "src/dylib/libsystem_c/c/ioctl_varargs.c",
        "src/dylib/libcurl/c/curl_varargs.c",
    ];
    for f in c_files {
        println!("cargo:rerun-if-changed={f}");
    }

    let mut build = cc::Build::new();
    for f in c_files {
        build.file(f);
    }
    build
        .flag("-funwind-tables")
        .flag("-ffreestanding")
        .flag("-fno-builtin")
        .flag("-fno-builtin-printf")
        .flag("-fno-builtin-fprintf")
        .flag("-fno-builtin-vfprintf")
        .flag("-fno-builtin-snprintf")
        .flag("-fno-builtin-vsnprintf")
        .flag("-fno-builtin-fcntl")
        .flag("-fno-builtin-ioctl")
        .flag("-fno-stack-protector")
        .warnings(false)
        .compile("kh_printf_fmt");

    // C++ classes the libc++ dylibs export (exceptions, type_info, error
    // categories). No C++ library is linked: freestanding, no exceptions.
    let cxx_files = [
        "src/dylib/libcxxabi/c/cxx_classes.cpp",
        "src/dylib/libcxxabi/c/cxx_sync.cpp",
        "src/dylib/libcxxabi/c/cxx_unwind.cpp",
        "src/dylib/libcxxabi/c/cxx_fs.cpp",
        "src/dylib/libcxxabi/c/cxx_demangle.cpp",
    ];
    for f in cxx_files {
        println!("cargo:rerun-if-changed={f}");
    }
    let mut cxx = cc::Build::new();
    for f in cxx_files {
        cxx.file(f);
    }
    cxx.cpp(true)
        .std("c++20")
        .flag("-ffreestanding")
        .flag("-nostdinc++")
        .flag("-fno-exceptions")
        .flag("-funwind-tables")
        .flag("-fno-stack-protector")
        .flag("-fno-builtin")
        .warnings(false)
        .compile("kh_cxx_classes");

    let Ok(out) = std::env::var("OUT_DIR") else {
        return;
    };
    let archive = format!("{out}/libkh_printf_fmt.a");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-force_load,{archive}");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-force_load,{out}/libkh_cxx_classes.a");
    // Itanium names the C++ classes define: std:: (including the __1 inline
    // namespace), their vtables, typeinfo and typeinfo names.
    for pat in [
        "__Unwind_*",
        "___cxa_*",
        "___gxx_personality_v0",
        "___kh_*",
        // 128-bit arithmetic helpers (std::filesystem times are __int128).
        "___divti3",
        "___modti3",
        "___udivti3",
        "___umodti3",
        "__ZSt*",
        "__ZNSt*",
        "__ZNKSt*",
        "__ZTVSt*",
        "__ZTISt*",
        "__ZTSSt*",
        "__ZTVNSt*",
        "__ZTINSt*",
        "__ZTSNSt*",
        "__ZTI?",
        "__ZTIP?",
        "__ZTIPK?",
        "__ZTIDs",
        "__ZTIDi",
        "__ZTIDu",
        "__ZTIDn",
        "__ZTIPDs",
        "__ZTIPDi",
        "__ZTIPDu",
        "__ZTIPDn",
        "__ZTIPKDs",
        "__ZTIPKDi",
        "__ZTIPKDu",
        "__ZTIPKDn",
    ] {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-exported_symbol,{pat}");
    }
    for sym in [
        "__ZNSt3__15mutex4lockEv",
        "_printf",
        "_vprintf",
        "_snprintf",
        "_vsnprintf",
        "_sprintf",
        "_vsprintf",
        "_asprintf",
        "_vasprintf",
        "_fprintf",
        "_vfprintf",
        "_putchar",
        "_sscanf",
        "_vsscanf",
        "_fscanf",
        "_vfscanf",
        "_scanf",
        "_vscanf",
        "___snprintf_chk",
        "___vsnprintf_chk",
        "___sprintf_chk",
        "___vsprintf_chk",
        "___assert_rtn",
        "_warn",
        "_warnx",
        "_vwarn",
        "_vwarnx",
        "_err",
        "_errx",
        "_verr",
        "_verrx",
        "_warnc",
        "_vwarnc",
        "_errc",
        "_verrc",
        "__simple_vsprintf",
        "_curl_easy_setopt",
        "_curl_easy_getinfo",
        "_fcntl",
        "_ioctl",
        "_open",
        "_openat",
    ] {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-exported_symbol,{sym}");
    }

    println!("cargo:rustc-cdylib-link-arg=-install_name");
    println!("cargo:rustc-cdylib-link-arg=@rpath/libkh_libsystem.dylib");
    println!("cargo:rustc-link-lib=System");
}
