#!/usr/bin/env bash
# One process at a time. Keep separate setup and per-proof timings.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS=4
export SAVE_PROOFS="${SAVE_PROOFS:-local/proofs}"
bench="${BENCH:-target/release/scrypt-lab}"
out="${OUT:-local/rerun/timing}"
mkdir -p "$out" "$SAVE_PROOFS"
case "${1:-}" in
    probe|mixed|bare|external|reuse) args=("$1" prove) ;;
    37-38|1034384|1025|1025-1026|1025-1028|1025-1032|1025-1037|1025-1040|1025-1056|1025-1088|168|8193) args=(block prove "$1") ;;
    join) args=(block join) ;;
    *) echo 'usage: time.sh probe|37-38|1034384|join RUN_ID ARM ...' >&2; exit 2 ;;
esac
label="$1"
run="$2"
shift 2
(( $# > 0 )) || exit 2
timer=()
if [[ "$(uname)" = Darwin ]]; then timer=(/usr/bin/time -l); fi
for arm in "$@"; do
    prefix="$out/$label-$arm-$run"
    if [ -s "$prefix.jsonl" ]; then
        echo "Use a fresh RUN_ID or OUT to preserve $prefix.jsonl" >&2
        exit 1
    fi
    echo "$(date -u +%FT%TZ) starting $arm $label $run"
    if ! "${timer[@]}" nice -n 19 "$bench" "$arm" "${args[@]}" >"$prefix.jsonl" 2>"$prefix.log"; then
        tail -n 25 "$prefix.log" >&2
        exit 1
    fi
    grep -E '^(setup|app_prove|agg_layer|verified)|peak memory' "$prefix.log" || true
done
