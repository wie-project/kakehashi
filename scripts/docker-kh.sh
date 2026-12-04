#!/usr/bin/env bash
# Universal guest runner under Docker/Colima (Linux aarch64).
#
#   cargo build → bottle ensure → optional install → kh run <tool> -- …
#
# Usage:
#   ./scripts/docker-kh.sh git  -- --version
#   ./scripts/docker-kh.sh git  -- clone https://github.com/octocat/Hello-World.git
#   ./scripts/docker-kh.sh clang -- --version
#   ./scripts/docker-kh.sh run  -- tests/clang-probe/puts_hello
#
# Path map:
#   Host <repo>/…              → guest /Volumes/linux/src/…
#   Host $KH_OUT (default .tmp/kh-out) → guest /Volumes/linux/out/…
#   container /tmp/…           → guest /Volumes/linux/tmp/…  (ephemeral)
#
# Env (shared):
#   KAKEHASHI_SMOKE_IMAGE   docker image (default: kakehashi:dev)
#   KH_EXTRA_CARGO_ARGS     cargo flags (git/clang default --release)
#   KH_OUT                  durable host output dir
#   KH_DOCKER_MOUNTS        extra -v mounts, space-separated
#   KAKEHASHI_XCODE_TOOLS_VERSION / KAKEHASHI_FORCE_DOWNLOAD
#   KAKEHASHI_BOUNDARY_STATS / KAKEHASHI_FUTEX_STATS / KAKEHASHI_HEAP_STATS
#   KAKEHASHI_LOAD_TIMING
#   KH_CLONE_IN_SRC=1       git: do not rewrite bare clone into /out
#   GIT_SSH_COMMAND         passed into the container
#   KH_NO_SSH_MOUNT=1       do not mount host ~/.ssh
#
# Specialized smokes (not covered here): docker-smoke,
# docker-git-{ssh,http,push,github}.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/docker-common.sh
source "$ROOT/scripts/lib/docker-common.sh"
kh_docker_root

usage() {
  sed -n '2,40p' "$0" | sed 's/^# \?//'
  exit 2
}

TOOL=""
GUEST_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage ;;
    --) shift; GUEST_ARGS+=("$@"); break ;;
    git|clang|run)
      if [[ -n "$TOOL" ]]; then
        # Already have a tool — remaining tokens are guest args.
        GUEST_ARGS+=("$@")
        break
      fi
      TOOL="$1"
      shift
      # Optional second -- before guest args.
      if [[ "${1:-}" == "--" ]]; then
        shift
      fi
      GUEST_ARGS+=("$@")
      break
      ;;
    *)
      if [[ -z "$TOOL" ]]; then
        echo "error: unknown tool '$1' (use git|clang|run)" >&2
        usage
      fi
      GUEST_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ -z "$TOOL" ]]; then
  usage
fi

IMAGE="${KAKEHASHI_SMOKE_IMAGE:-kakehashi:dev}"
KH_OUT="${KH_OUT:-$ROOT/.tmp/kh-out}"


# Tool-specific host defaults.
case "$TOOL" in
  git|clang)
    if [ "${KH_EXTRA_CARGO_ARGS+set}" != "set" ]; then
      KH_EXTRA_CARGO_ARGS=--release
    fi
    ;;
esac

# git: bare `clone <url>` → durable /out/<name>
if [[ "$TOOL" == "git" ]] \
  && [[ "${KH_CLONE_IN_SRC:-}" != "1" ]] \
  && [[ ${#GUEST_ARGS[@]} -eq 2 ]] \
  && [[ "${GUEST_ARGS[0]}" == "clone" ]] \
  && [[ "${GUEST_ARGS[1]}" == https://* || "${GUEST_ARGS[1]}" == http://* \
        || "${GUEST_ARGS[1]}" == git@* || "${GUEST_ARGS[1]}" == ssh://* ]]; then
  url="${GUEST_ARGS[1]}"
  base="${url%/}"
  base="${base%.git}"
  base="${base##*/}"
  if [[ -z "$base" || "$base" == "*" ]]; then
    base="repo"
  fi
  GUEST_ARGS=(clone --progress "$url" "/Volumes/linux/out/${base}")
  echo "==> clone dest: guest /Volumes/linux/out/${base}"
  echo "                host  ${KH_OUT}/${base}"
fi

mkdir -p "$KH_OUT" "$ROOT/.kh"

kh_docker_stage_libsystem
kh_docker_ensure_image "$IMAGE"
kh_docker_default_vols "$ROOT" "$KH_OUT"
kh_docker_warn_ephemeral_paths "$KH_OUT" ${GUEST_ARGS[@]+"${GUEST_ARGS[@]}"}

# Optional mounts / envs per tool.
case "$TOOL" in
  git)
    DOCKER_ENVS=()
    if [[ "${KH_NO_SSH_MOUNT:-}" != "1" ]] && [[ -d "${HOME}/.ssh" ]]; then
      DOCKER_VOLS+=(-v "${HOME}/.ssh:/root/.ssh:ro")
      echo "==> SSH identities: host ${HOME}/.ssh → container /root/.ssh (ro)"
    fi
    ;;
  *)
    DOCKER_ENVS=()
    ;;
esac

# Common forwarded envs.
for e in KAKEHASHI_XCODE_TOOLS_VERSION KAKEHASHI_FORCE_DOWNLOAD \
  KAKEHASHI_BOUNDARY_STATS KAKEHASHI_FUTEX_STATS KAKEHASHI_HEAP_STATS \
  KAKEHASHI_LOAD_TIMING GIT_SSH_COMMAND; do
  if [[ -n "${!e:-}" ]]; then
    DOCKER_ENVS+=(-e "${e}=${!e}")
  fi
done

echo "==> guest ${TOOL} via kh  (bottle+cache: $ROOT/.kh/data)"
echo "==> durable /out:       $KH_OUT  ↔  guest /Volumes/linux/out"
echo "==> args: ${GUEST_ARGS[*]:-<none>}"

set +e
docker run --rm \
  "${DOCKER_VOLS[@]}" \
  "${DOCKER_ENVS[@]+"${DOCKER_ENVS[@]}"}" \
  -w /src \
  -e KAKEHASHI_CONFIG_DIR=/src/.kh/config \
  -e KAKEHASHI_DATA_DIR=/src/.kh/data \
  -e CARGO_TARGET_DIR=/src/target \
  -e "KH_EXTRA_CARGO_ARGS=${KH_EXTRA_CARGO_ARGS:-}" \
  -e "KH_TOOL=${TOOL}" \
  "${IMAGE}" \
  bash -c '
set -euo pipefail

cargo build -p kakehashi ${KH_EXTRA_CARGO_ARGS:-}
if [[ "${KH_EXTRA_CARGO_ARGS:-}" == *"--release"* ]]; then
  KH=./target/release/kh
else
  KH=./target/debug/kh
fi

"$KH" bottle ensure

case "${KH_TOOL}" in
  git)
    if ! command -v ssh >/dev/null 2>&1; then
      echo "error: host OpenSSH client missing (apt install openssh-client;" >&2
      echo "       rebuild image: docker build -t kakehashi:dev -f Dockerfile.dev .)" >&2
      exit 1
    fi
    "$KH" install xcode-tools
    "$KH" run git -- config --global user.email "kh@test.io"
    "$KH" run git -- config --global user.name "Vladislav"
    "$KH" run git -- config --global protocol.version 2
    "$KH" run git -- config --global http.postBuffer 524288000
    exec "$KH" run git -- "$@"
    ;;
  clang)
    "$KH" install xcode-tools
    exec "$KH" run clang -- "$@"
    ;;
  run)
    if [[ $# -lt 1 ]]; then
      echo "error: docker-kh run requires a guest binary path" >&2
      exit 2
    fi
    exec "$KH" run "$@"
    ;;
  *)
    echo "error: internal unknown KH_TOOL=${KH_TOOL}" >&2
    exit 2
    ;;
esac
' -- ${GUEST_ARGS[@]+"${GUEST_ARGS[@]}"}
rc=$?
set -e

kh_docker_list_out "$KH_OUT"

exit "$rc"
