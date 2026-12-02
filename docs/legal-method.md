# Clean-room method

Status: **accepted in principle** (headers + docs primary; disassembly of guests only for call-site facts); open items listed at the end.
Referenced from [`NOTICE`](../NOTICE), [`CONTRIBUTING.md`](../CONTRIBUTING.md) and [`AGENTS.md`](../AGENTS.md).

This is engineering process, not legal advice. Its purpose is to make two things
checkable instead of trusted: **where a behaviour came from**, and **whether the
implementation really does it**.

## Why a process is needed

- A contributor (human or AI) may already know Apple, XNU or GPL implementations.
  Memory cannot be audited, so independence has to come from *recorded inputs*
  and *external verification*, not from claims.
- "Trace-first, implement what the guest calls" finds *which* function is needed,
  not *what it must do*. Without an oracle every function ends as a guess that
  happens to satisfy one binary.

## Source ladder

Every implementation picks the highest applicable rung and records it.

| Rung | Source | Notes |
| --- | --- | --- |
| A | **Permissively licensed upstream**: FreeBSD libc, LLVM libc++ / libc++abi, musl, zlib, curl, ncurses (BSD / MIT / Apache-2.0 / zlib licences) | Not reverse engineering at all. Vendor or build it, keep attribution in `NOTICE`. Optional, per component: the maintainer prefers own code and avoids pulling in many projects, so use it only where hand-writing is clearly worse (candidate: libc++ template instantiations). |
| B | **Public specifications**: POSIX, ISO C/C++, Itanium C++ ABI, IETF RFCs, Mach-O format docs, man pages, Apple Developer documentation, public SDK header *signatures and constants* | No comments or prose copied from headers. |
| C | **Black-box oracle**: behaviour recorded from real macOS (see below) | Facts about behaviour; the project owner's own Mac is the oracle. |
| D | **Guest interface observation**: `nm -u` imports of a guest binary, `kh trace` of which function is called with which arguments | Interface only: names, argument values, observable results. |
| X | **Forbidden**: Darling (any form), XNU/dyld/Libc sources as code, disassembly or decompilation of Apple *system libraries*, pseudo-C from Apple machine code | Hard ban. If you already know such code, do not use that knowledge: derive from rungs A–D only. |

Maintainer decision (primary source): **public headers and documentation are the
main basis for implementing libraries** (all public frameworks ship `.h` files;
only private frameworks lack them). Headers give signatures, constants, struct
layouts and, for C++ templates, the code itself. Do not copy comments, legal
notices or prose from them. Headers define shape, not behaviour: edge cases come
from man pages or the oracle (rung C).

Disassembly boundary (`otool`, `llvm-objdump`):

- **Allowed**: guest applications that `kh` runs (`git`, `clang`, `7zz`, ...), for
  call-site facts only: which imports exist, which arguments a call site passes,
  how the result is checked. Nothing is ported from them.
- **Not allowed**: Apple system libraries and frameworks (libSystem, libc++,
  libobjc, dyld, private frameworks), because they are what the project replaces.
  Reading their bodies "just for edge cases" transfers their logic; use the oracle.
- **Not allowed**: reconstructing a guest application's own logic to reuse it.
- Undocumented private interfaces (for example `libxcselect`) are recorded as
  *caller-side observation only*: symbol, arguments as passed, observable effect.

### Why rung A matters most

`kh-libsystem` hand-writes roughly 38k lines of userland (libc, libc++ iostream /
string / shared_ptr, libcxxabi, libz, ncurses, curl API). The less of that is
written from scratch, the less there is to verify. Candidates in order of payoff:
libc++ / libc++abi (hardest to hand-write, ABI-sensitive, Apache-2.0 with LLVM
exception), generic libc routines (FreeBSD / musl), curl, ncurses. Darwin-specific
glue (dyld APIs, Mach, pthread/TLS boundary, sysctl names, `posix_spawn` quirks)
stays rung B/C. Not yet verified: that upstream libc++ can be built against the
freestanding libSystem with acceptable ABI fidelity. Spike it before committing.
Measured on a Mac with Command Line Tools (undefined C++ symbols per binary that
the staged `libSystem.B.dylib` does not export; template instantiations included):

| Binary | C++ imports | Missing in `kh-libsystem` |
| --- | ---: | ---: |
| `clang` | 207 | 67 |
| `libLTO.dylib` | 189 | 51 |
| `ld` | 81 | 21 |
| `clangd` | 150 | 30 |
| `swift-frontend` | 193 | 63 |
| `lldb` | 148 | 98 |

`clang` works today only because the missing imports are bound to per-name
`hard-stub` trampolines that are never reached on the tested paths. Every new
C++-heavy guest widens this gap, which is the scaling argument for rung A.
Measure with `nm -u <binary>` against `nm -gU crates/kh-runtime/resources/libSystem.B.dylib`.

Licence note: LGPL/GPL code (for example GNU libiconv) cannot be vendored into an
Apache-2.0 tree.

## The oracle (rung C)

You have a Mac; that is the strongest asset the project has.

- `tools/oracle/` (to be created): small C programs, built on macOS, each running
  a **scenario** (`stat` of known files, `printf` formats, `strtod` edge cases,
  errno of failing calls, `sysctlbyname` names, `getcwd` ERANGE, ...).
- A scenario writes a JSON **golden file** to `tests/golden/<area>/<name>.json`.
  Golden files are recorded facts, committed to the repo.
- The same scenario Mach-O runs under `kh` on Linux (the repo already ships
  clang-built probes in `tests/clang-probe/`) and its output is diffed against the
  golden file in CI.
- Regenerating goldens is a deliberate act on a Mac, never automatic.

This answers "which implementation is honest": one that reproduces the recorded
behaviour for its scenarios, not one that merely satisfies a single guest binary.

## Honesty levels

Every exported guest symbol has exactly one status, kept in a machine-checked
registry (`compat/symbols.toml`, to be created):

| Status | Meaning | Allowed |
| --- | --- | --- |
| `real` | Implements the specified behaviour; has golden/spec test | yes |
| `partial` | Specified subset; unsupported inputs fail explicitly with a documented errno | yes, subset listed |
| `hard-stub` | Aborts the guest with the symbol name (today's `kh_missing_symbol_named`) | yes, default for the unknown |
| `soft-stub` | Returns a plausible value (`0`, `NULL`, identity) | **only** with a written reason, logged on first call (planned `KAKEHASHI_TRACE_STUBS`), and failing under `KAKEHASHI_STRICT=1` |

Rules:

1. A new function starts as `hard-stub` until its source rung and test exist.
2. `soft-stub` is the exception, never the way to make a guest "go further".
3. CI fails if an exported symbol has no registry entry, or a `real` entry has no test.

## Adding a function (checklist)

1. **Observe**: `kh trace` / `nm -u` shows the guest calls `foo`. Write one record in
   `compat/observations/` (guest binary, call site count, arguments seen).
2. **Choose the source rung** and write it in the registry entry (man page section,
   RFC number, upstream project, golden file).
3. **Capture** golden vectors on the Mac oracle if behaviour is not fully specified.
4. **Implement** from the spec/upstream only. Do not consult rung X material.
5. **Test**: unit test where possible, golden scenario otherwise.
6. **Commit message** carries `Spec:` and `Oracle:` lines. Contemporaneous records
   are what a clean-room claim rests on.

## Roles for AI-assisted work

Model weights may contain material from rung X; this cannot be removed, only
contained. So:

- The agent writes only from the registry entry's sources and the golden files; it
  does not recall "how Apple does it".
- Where the spec is silent the agent stops and asks for an oracle capture instead
  of guessing.
- Observation (reading traces/imports) and implementation are separate tasks with
  the observation record as the only handoff, so an implementation task never
  needs to open a guest binary.

## Open decisions

1. Rung A (vendor/build permissive upstream) per component, if at all. Default:
   own code. Revisit for libc++ once the registry shows the cost.
2. Clause in `CONTRIBUTING.md` allowing Apple Open Source mirrors "as specification"
   is risky for independence (reading is the contamination). Replace by rung B/C?
3. Create `tools/oracle/` and `compat/symbols.toml` as the next work item?
