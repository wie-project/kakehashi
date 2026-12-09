# Kakehashi

Userspace **macOS ARM64 → Linux aarch64** translation layer. CLI-first, no JIT, no instruction emulator.

It loads Darwin Mach-O binaries on Linux, maps a freestanding `libSystem`, translates BSD syscalls at the guest–host boundary, and runs real tools natively on aarch64.

| Feature / Target                   | Environment                                                                 |
| ---------------------------------- | --------------------------------------------------------------------------- |
| **Live execution (`kh run`)**      | **Linux aarch64** only (bare metal, UTM, Colima, Docker, OrbStack)          |
| **System-file packer (`kh pack`)** | **macOS** (Apple Silicon, macOS 26+); the macOS build has only this command |
| **Design docs**                    | [`docs/`](docs/README.md)                                                   |

## Installation & Quick Start

```bash
cargo install kakehashi      # Linux aarch64: the full tool. macOS: only `kh pack` (see below)
# Or from a checkout:
cargo install --path crates/kh-cli --force
```

### Guest Environment Setup (The Bottle)

`Kakehashi` requires a guest filesystem root (the "bottle") containing native macOS binaries. **The bottle location is strictly fixed** and cannot be changed.

1. **Fixed Path Structure:** The runtime looks for the guest environment at:

   ```text
   ~/.local/share/kakehashi/bottle/
   ```

   _Storage Constraint:_ Due to filesystem and path mechanics, the bottle **must reside on the host's internal system drive**. External drives, or non-native mount systems (e.g., exFAT) are strictly unsupported.

2. **Moving the macOS system files:** The bottle needs `/bin`, `/sbin`, `/usr/bin` and `/usr/lib/zsh` from a **macOS 26+ Apple Silicon** Mac, plus (when present) `/usr/share/{locale,file,terminfo,misc,zsh}` and the generic `/etc/{services,protocols}`. Kakehashi packs and installs them for you:

   ```bash
   # On the Mac (cargo install kakehashi builds only the packer there):
   kh pack                      # → ~/Downloads/kakehashi-prefix-macos<version>-arm64.tar.gz (~80 MB)

   # Copy the archive to the Linux aarch64 machine, then:
   kh import kakehashi-prefix-macos<version>-arm64.tar.gz
   ```

   `kh import` asks to create the bottle when there is none (`--yes` skips the question), unpacks the trees into it and checks the result (`kh bottle status` shows the same). It also accepts a directory that already holds the trees. Re-running it is safe; existing files are replaced.

   _(Notes: the set—including `rm`, `zsh`, `codesign`—is ~270 MB unpacked. `kh pack` skips files it cannot read (such as the execute-only `sudo`) and says so. `libpcre.0.dylib` / `libiconv.2.dylib` live in the dyld shared cache and cannot be copied; `kh bottle ensure` aliases them to libSystem. The archive contains Apple's own binaries: use it for your own machines and do not share it. Copying the four folders by hand into `~/.local/share/kakehashi/bottle/` works too.)_

3. **Install Xcode Command Line Tools:** Once the base directories are staged, bootstrap the rest of the environment by running:
   ```bash
   kh install xcode-tools
   ```
   This pulls and unpacks the official Apple CLT (including `clang`, `git`, and the SDK) into your bottle.

Optional: `kh env` creates wrappers so the bottle `sh`/`bash`/`zsh`/`git` win on your `PATH` (`--profile` writes the line to your shell files, `--build-tools` also wraps `cc`/`clang`/`make`/`cargo`/`rustc`, which can break Linux builds; `kh env --remove` undoes it). `kh` never changes your `PATH` on its own.

_Note: Guest execution uses host CWD. Guest `/Volumes/linux/…` maps directly to host `/`._

## Verified Ecosystem (What Works)

Verified on **Docker/Colima/OrbStack** and **UTM** (Linux aarch64), from a clean machine: build `kh`, `kh import` the packed macOS files, `kh install xcode-tools` (Command Line Tools 27.2), then the tools below. Guest code runs as native ARM64; the runtime only intervenes at syscalls, threads, and faults.

### Apple git (CLT)

```bash
kh run git -- --version
kh run git -- clone --depth 1 https://github.com/octocat/Hello-World.git hw
```

### Apple clang (CLT)

```bash
kh run clang -- --version
kh run clang -- -c hello.c -o hello.o
```

### Not Claimed Yet

The C++ standard library (libc++), parts of the user/ACL database that `ls -l` uses, full curl feature surface, real Apple Security.framework, git LFS/svn, GUI, codesign, full macOS app stack. Nested `clang`/`ld` processes pay a process-start tax, not a correctness gap.

## Reference Hardware & Configuration

The project is explicitly tested and verified stable using the following environment setup:

- **Build Host (Compiling `kh-libsystem`):** MacBook Pro M1 (2020), 8 GB RAM / 256 GB SSD, running **macOS 26.6.2**.
- **Test Host (Running `kh run`):** **Ubuntu 26.04 live-server (arm64)** inside UTM on the same M1 Mac host.

## How it Works

1. Resolve the static **bottle** path (`~/.local/share/kakehashi/bottle/`).
2. Load Mach-O + dylibs, bind symbols, and wire the BSD hypercall into the runtime.
3. Jump to `LC_MAIN`; guest ARM64 runs natively on the CPU.
4. Syscalls, helpers, and pthread context boundaries cross into `kh-runtime` and back.

_Note: Clean-room development process. Not derived from Darling. No proprietary Apple blobs in-tree._

## Crates

| Crate           | Role                                                                     |
| --------------- | ------------------------------------------------------------------------ |
| **`kakehashi`** | Binary `kh` (install this)                                               |
| `kh-loader`     | Mach-O parse, map, bind, execute                                         |
| `kh-runtime`    | Memory, traps, BSD syscalls, bottle, threads; embeds `libSystem.B.dylib` |
| `kh-libsystem`  | Freestanding dylib source (`aarch64-apple-darwin` only)                  |

### `kh-libsystem` layout

```text
crates/kh-libsystem/src/
  core/           # syscalls, errno, heap, process, host helpers
  dylib/          # libsystem_c, pthread, libcurl, libc++, libz, …
  frameworks/     # CoreFoundation, Security, CoreServices (soft)
```

## Requirements

- **Rust 1.98+**
- **Linux aarch64** for live `kh run`
- **Page sizes:** 4 KiB and 16 KiB (Asahi-class)

## Performance

Guest code runs **natively**. Cost is boundary × crossings (TLS, alt stack, NEON, dispatch), not an emulator.

Nested Apple clang pays a process-start tax per `-cc1`/`ld` hop; the load path is optimized, but wall-clock parity with native macOS is not the primary CI goal.

## It will never happen

- **No x64 Linux support. ARM only.**
- **No support for Windows or other operating systems. Only Linux (WSL might be possible, but there are no plans for it at the moment).+**
- **Support for macOS 25 and lower is not provided. Only 26+ is supported.**
- **Support for 32-bit and 64-bit applications. ARM only.**

## Support for graphical applications is not ruled out, but for now, the primary objective is to build a stable CLI layer.

## License

Apache-2.0 — [`LICENSE.txt`](LICENSE.txt), [`NOTICE`](NOTICE).

Detailed documentation: [`docs/`](docs/README.md).
Contributing guidelines: [`CONTRIBUTING.md`](CONTRIBUTING.md).
