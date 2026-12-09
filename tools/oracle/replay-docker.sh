#!/usr/bin/env bash
# Build an oracle scenario on macOS, run the same Mach-O under `kh` in Docker,
# and diff its JSON against tests/golden/<scenario>/darwin.json.
#
#   ./tools/oracle/replay-docker.sh spawn
# Needs: ./tools/oracle/docker-bottle.sh run once. Exit 1 if the outputs differ.
set -euo pipefail
[[ "$(uname -s)" == "Darwin" ]] || { echo "error: run on macOS" >&2; exit 1; }
name="${1:?scenario name, e.g. spawn}"
IMAGE="${KAKEHASHI_SMOKE_IMAGE:-kakehashi:smoke}"
VOL="${KH_DATA_VOLUME:-kh-data}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

if [[ -f "$ROOT/tools/oracle/$name.cpp" ]]; then
  clang++ -std=c++20 -O0 -o "$WORK/probe" "$ROOT/tools/oracle/$name.cpp"
else
  clang -O0 -o "$WORK/probe" "$ROOT/tools/oracle/$name.c" $(cat "$ROOT/tools/oracle/$name.ldflags" 2>/dev/null || true)
fi
# tests/golden/<name>/replay-user names a `uid:gid` for scenarios that need
# permissions to be enforced (the default is root).
USER_FILE="$ROOT/tests/golden/$name/replay-user"
as_user=()
if [[ -f "$USER_FILE" ]]; then
  as_user=(--user "$(cat "$USER_FILE")")
  chmod 755 "$WORK"
fi
docker run --rm ${as_user[@]+"${as_user[@]}"} --entrypoint kh -v "$VOL":/kh -v "$WORK":/probe \
  -e KAKEHASHI_CONFIG_DIR=/kh/cfg -e KAKEHASHI_DATA_DIR=/kh/data -w /app "$IMAGE" \
  run --root /kh/data/bottle /probe/probe > "$WORK/kh.json" 2> "$WORK/kh.err" || true

# Scenarios listed in tests/golden/<name>/known-diffs.txt (one per line, `#` comments)
# are expected to differ today and are excluded from the diff.
KNOWN="$ROOT/tests/golden/$name/known-diffs.txt"
norm() { python3 -c "
import json,sys
known=set()
try:
    known={l.split('#')[0].strip() for l in open(sys.argv[2]) if l.split('#')[0].strip()}
except OSError: pass
d=json.load(open(sys.argv[1]))
for k,v in d.items():
    for row in (v if isinstance(v,list) else [v]):
        if row.get('scenario') in known: continue
        print(k, json.dumps(row, sort_keys=True))" "$1" "$KNOWN"; }
[[ -f "$KNOWN" ]] && echo "note: known differences excluded: $(grep -v '^#' "$KNOWN" | sed 's/#.*//' | tr -s ' \n' ' ')"

if diff <(norm "$ROOT/tests/golden/$name/darwin.json") <(norm "$WORK/kh.json"); then
  echo "ok: $name matches the macOS golden under kh"
else
  echo "differences above (< macOS golden, > kh). stderr: $WORK/kh.err" >&2
  cp "$WORK/kh.err" "$ROOT/.tmp/replay-$name.err" 2>/dev/null || true
  exit 1
fi
