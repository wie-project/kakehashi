#!/usr/bin/env bash
# Prepare a persistent Docker volume (kh-data) holding a bottle with this Mac's
# /bin, /sbin and /usr/bin, for replaying oracle scenarios under `kh`.
# Run on macOS with Docker (OrbStack/Colima) running. Reads system files only;
# nothing is written to the repository.
#
#   ./scripts/docker-smoke.sh            # builds the kakehashi:smoke image first
#   ./tools/oracle/docker-bottle.sh      # once; re-run to refresh
set -euo pipefail
[[ "$(uname -s)" == "Darwin" ]] || { echo "error: run on macOS" >&2; exit 1; }
IMAGE="${KAKEHASHI_SMOKE_IMAGE:-kakehashi:smoke}"
VOL="${KH_DATA_VOLUME:-kh-data}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

docker volume create "$VOL" >/dev/null
docker run --rm --entrypoint bash -v "$VOL":/kh -w /app "$IMAGE" -c '
  export KAKEHASHI_CONFIG_DIR=/kh/cfg KAKEHASHI_DATA_DIR=/kh/data
  rm -rf /kh/data/bottle
  kh bottle create --path /kh/data/bottle \
    --libsystem /app/crates/kh-runtime/resources/libSystem.B.dylib >/dev/null 2>&1 || true
'
# `sudo` is not readable by the user, so tar exits non-zero.
{ COPYFILE_DISABLE=1 tar -C / -cf - bin sbin usr/bin 2>/dev/null || true; } |
  docker run --rm -i --entrypoint tar -v "$VOL":/kh "$IMAGE" -xf - -C /kh/data/bottle 2>/dev/null
echo "bottle ready in docker volume $VOL (macOS prefix copied from this Mac)"
echo "root: $ROOT"
