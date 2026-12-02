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

clang -O0 -o "$WORK/probe" "$ROOT/tools/oracle/$name.c"
docker run --rm --entrypoint kh -v "$VOL":/kh -v "$WORK":/probe \
  -e KAKEHASHI_CONFIG_DIR=/kh/cfg -e KAKEHASHI_DATA_DIR=/kh/data -w /app "$IMAGE" \
  run --root /kh/data/bottle /probe/probe > "$WORK/kh.json" 2> "$WORK/kh.err" || true

norm() { python3 -c "
import json,sys
d=json.load(open(sys.argv[1]))
for k,v in d.items():
    for row in (v if isinstance(v,list) else [v]): print(k, json.dumps(row, sort_keys=True))" "$1"; }

if diff <(norm "$ROOT/tests/golden/$name/darwin.json") <(norm "$WORK/kh.json"); then
  echo "ok: $name matches the macOS golden under kh"
else
  echo "differences above (< macOS golden, > kh). stderr: $WORK/kh.err" >&2
  cp "$WORK/kh.err" "$ROOT/.tmp/replay-$name.err" 2>/dev/null || true
  exit 1
fi
