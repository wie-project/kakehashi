#!/usr/bin/env bash
# Verify the committed guest libSystem matches what the sources build today.
#
# Byte-for-byte comparison is not reproducible across toolchains/paths, so we
# compare the exported symbol set (what guests can bind to). Run on macOS (or
# any host with the aarch64-apple-darwin target and `nm`).
#
#   ./scripts/check-libsystem-staged.sh          # build + compare
#   SOURCE=path/to/libkh_libsystem.dylib ...     # compare an existing build
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

STAGED="$ROOT/crates/kh-runtime/resources/libSystem.B.dylib"
SOURCE="${SOURCE:-$ROOT/target/aarch64-apple-darwin/release/libkh_libsystem.dylib}"

if [[ -z "${SKIP_BUILD:-}" && "${SOURCE}" == "$ROOT/target/"* ]]; then
  cargo build -p kh-libsystem --release --target aarch64-apple-darwin
fi

DIFF="$(mktemp)"
trap 'rm -f "$DIFF"' EXIT

syms() { nm -gU "$1" | awk '{print $NF}' | sort -u; }

if diff <(syms "$STAGED") <(syms "$SOURCE") > "$DIFF"; then
  echo "ok: staged libSystem exports match the current sources ($(syms "$STAGED" | wc -l | tr -d ' ') symbols)"
else
  echo "error: staged libSystem.B.dylib is out of date (< = staged only, > = source only):" >&2
  head -40 "$DIFF" >&2
  echo "run: cargo build -p kh-libsystem --release --target aarch64-apple-darwin && ./scripts/stage-libsystem.sh" >&2
  exit 1
fi
