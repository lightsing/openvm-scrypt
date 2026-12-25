#!/usr/bin/env bash
# Measure every early prefix of length 3..32 plus longer batches in a single SDK session.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-4}"
bench="${BENCH:-target/release/scrypt-lab}"
out="${OUT:-local/rerun}/sweep"
mkdir -p "$out" local
labels=()
for ((last = 1027; last <= 1056; last++)); do
    labels+=("1025-$last")
done
labels+=(1025-1088 1025-1152 1025-1280)
if [ "$#" = 0 ]; then set -- romix alu8 blockmix alu4 salsa full split; fi
for arm in "$@"; do
    echo "$(date -u +%FT%TZ) measuring $arm"
    if ! nice -n 19 "$bench" "$arm" block meter "${labels[@]}" >"$out/$arm.jsonl" 2>"local/sweep-$arm.log"; then
        tail -n 8 "local/sweep-$arm.log" >&2
        exit 1
    fi
    tail -n 3 "local/sweep-$arm.log"
done
