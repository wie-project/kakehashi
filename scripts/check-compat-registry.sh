#!/usr/bin/env bash
# Verify compat/symbols.tsv against the staged guest libSystem.
#
#   - every exported symbol has exactly one row, and no row is orphaned
#   - status is one of the allowed values
#   - `real` rows name a test; `soft-stub` rows give a reason
# Prints a status summary. Needs `nm` (macOS or binutils/llvm).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REG="$ROOT/compat/symbols.tsv"
DYLIB="${DYLIB:-$ROOT/crates/kh-runtime/resources/libSystem.B.dylib}"

NM="${NM:-nm}"
exports="$(mktemp)"; rows="$(mktemp)"
trap 'rm -f "$exports" "$rows"' EXIT

"$NM" -gU "$DYLIB" | awk 'NF{print $NF}' | sort -u > "$exports"
grep -v '^#' "$REG" | awk -F'\t' 'NF{print $1}' | sort > "$rows"

fail=0
dups="$(uniq -d "$rows")"
if [[ -n "$dups" ]]; then echo "error: duplicate registry rows:" >&2; echo "$dups" >&2; fail=1; fi
missing="$(comm -23 "$exports" <(sort -u "$rows"))"
if [[ -n "$missing" ]]; then
  echo "error: exported symbols without a registry row (add as hard-stub or unreviewed):" >&2
  echo "$missing" | head -30 >&2; fail=1
fi
orphan="$(comm -13 "$exports" <(sort -u "$rows"))"
if [[ -n "$orphan" ]]; then
  echo "error: registry rows for symbols the dylib no longer exports:" >&2
  echo "$orphan" | head -30 >&2; fail=1
fi

bad="$(grep -v '^#' "$REG" | awk -F'\t' 'NF && $2 !~ /^(real|partial|hard-stub|soft-stub|unreviewed)$/ {print $1": bad status \""$2"\""}
  NF && $2=="real" && $4=="" {print $1": real without test"}
  NF && $2=="soft-stub" && $3=="" {print $1": soft-stub without reason"}')"
if [[ -n "$bad" ]]; then echo "error: invalid registry rows:" >&2; echo "$bad" | head -30 >&2; fail=1; fi

echo "registry summary:"
grep -v '^#' "$REG" | awk -F'\t' 'NF{c[$2]++} END{for(k in c) printf "  %-11s %d\n", k, c[k]}' | sort
exit "$fail"
