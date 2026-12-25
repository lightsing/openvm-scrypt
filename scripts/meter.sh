#!/usr/bin/env bash
# Metering remains CPU-only. It excludes STARK proving, padding, and recursive aggregation.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-4}"
out="${OUT:-local/rerun}"
bench="${BENCH:-target/release/scrypt-lab}"
mkdir -p "$out" local
if [ "$#" = 0 ]; then set -- base sha salsa wide perm4 alu8 alu4 blockmix romix full split; fi
labels=(37-38 168 8193)
if [[ "${SAMPLES:-full}" = full ]]; then
  labels=(37-38 1025 1025-1026 168 8193 1034384 1025-1028 1025-1032 1025-1037 1025-1040 1025-1056 1025-1088)
fi
for arm in "$@"; do
    nice -n 19 "$bench" "$arm" probe vectors >"$out/$arm-vectors.json" 2>"local/$arm-vectors.log"
    nice -n 19 "$bench" "$arm" probe meter >"$out/$arm-probe.jsonl" 2>"local/$arm-probe.log"
    nice -n 19 "$bench" "$arm" block meter "${labels[@]}" >"$out/$arm-block.jsonl" 2>"local/$arm-block.log"
    tail -n "${#labels[@]}" "local/$arm-block.log"
done
