#!/usr/bin/env bash
# Record oracle scenarios on macOS into tests/golden/.
#
#   ./tools/oracle/run.sh            # all scenarios
#   ./tools/oracle/run.sh errno      # one scenario
#
# Regenerating goldens is a deliberate act: review `git diff tests/golden/`.
set -euo pipefail

[[ "$(uname -s)" == "Darwin" ]] || { echo "error: the oracle must run on macOS" >&2; exit 1; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="$ROOT/tools/oracle"
OUT="$ROOT/tests/golden"
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT

names=("$@")
if [[ ${#names[@]} -eq 0 ]]; then
  for f in "$SRC"/*.c "$SRC"/*.cpp; do names+=("$(basename "${f%.*}")"); done
fi

for n in "${names[@]}"; do
  mkdir -p "$OUT/$n"
  if [[ -f "$SRC/$n.cpp" ]]; then
    clang++ -std=c++20 -O0 -Wall -o "$BUILD/$n" "$SRC/$n.cpp"
  else
    clang -O0 -Wall -o "$BUILD/$n" "$SRC/$n.c" $(cat "$SRC/$n.ldflags" 2>/dev/null || true)
  fi
  "$BUILD/$n" > "$OUT/$n/darwin.json"
  echo "recorded tests/golden/$n/darwin.json ($(sw_vers -productVersion), $(uname -m))"
done
