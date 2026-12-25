#!/usr/bin/env bash
# A fixed guest program and one VM key. Only the final private byte changes.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS=4
export BENCH="${BENCH:-target/release/scrypt-lab}"
root="${OUT:-local/rerun/paired}"
export SAVE_PROOFS="${SAVE_PROOFS:-$root/proofs}"
mkdir -p "$root/timing" "$SAVE_PROOFS" local
routes=(internal guestsha)
needs_record() {
    if [ ! -s "$1" ]; then return 0; fi
    if [ "${RESUME:-0}" = 1 ]; then return 1; fi
    echo "Choose a fresh OUT to preserve $1" >&2
    exit 2
}
record() {
    local path="$root/$1" log="local/paired-$1.log"
    shift
    if needs_record "$path"; then
        nice -n 19 "$BENCH" "$@" >"$path.tmp" 2>"$log" || { tail -20 "$log" >&2; exit 1; }
        mv "$path.tmp" "$path"
        echo "Measured $path"
    fi
}
prove() {
    local sample="$1" run="$2" arm="$3" dir="$SAVE_PROOFS"
    if [ "$run" != 1 ]; then dir="$dir/run-$run"; fi
    if needs_record "$root/timing/$sample-$arm-$run.jsonl"; then
        OUT="$root/timing" SAVE_PROOFS="$dir" scripts/time.sh "$sample" "$run" "$arm"
    fi
}
case "${1:?meter, kernels, blocks, large, anchor, verify}" in
    meter)
        for arm in "${routes[@]}" both; do
            record "$arm-vectors.json" "$arm" probe vectors
            record "$arm-probe.jsonl" "$arm" probe meter
        done
        labels=(37-38 1025 1025-1026 168 8193 1034384)
        for ((last=1027;last<=1056;last++)); do labels+=("1025-$last"); done
        for arm in "${routes[@]}"; do
            record "$arm-block.jsonl" "$arm" block meter "${labels[@]}" 1025-1088 1025-1152 1025-1280
        done
        python3 -B scripts/paired.py "$root" --meter-only
        ;;
    kernels)
        for arm in both "${routes[@]}"; do prove probe 1 "$arm"; done
        ;;
    blocks)
        for k in 1025 1025-1032; do
            # Alternating order with a different starting arm on the second input.
            n=0
            if [ "$k" = 1025-1032 ]; then n=1; fi
            for r in 1 2 3; do
                prove "$k" "$r" "${routes[$n]}"
                n=$((1-n))
                prove "$k" "$r" "${routes[$n]}"
            done
        done
        ;;
    large)
        for r in 1 2 3; do
            n=$((r%2))
            prove 1025-1088 "$r" "${routes[$n]}"
            prove 1025-1088 "$r" "${routes[$((1-n))]}"
        done
        ;;
    anchor)
        for arm in "${routes[@]}"; do
            prove 1034384 1 "$arm"
            prove join 1 "$arm"
        done
        ;;
    verify)
        export RDOGE_REFERENCE_VK="${RDOGE_REFERENCE_VK:-../rdoge/target/stateless-proof/k256/reclaim/stateless.vk}"
        # Deliberately pin the same local block key for both private routes.
        pin="$(python3 -B -c 'import json,sys;print(json.load(open(sys.argv[1]))["key_sha256"])' \
               "$root/timing/1034384-internal-1.jsonl")"
        for arm in "${routes[@]}"; do
            scripts/verify.sh "$arm" "$pin"
            cmp "${BASE_RECEIPT:-local/proofs/final-base/verified.json}" \
                "$SAVE_PROOFS/final-$arm/verified.json"
        done
        cmp "$SAVE_PROOFS/final-internal/app.vk" "$SAVE_PROOFS/final-guestsha/app.vk"
        python3 -B scripts/paired.py "$root" --complete
        ;;
    *) echo "Unknown stage $1" >&2; exit 2;;
esac
