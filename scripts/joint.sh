#!/usr/bin/env bash
# Run a particular stage of the two-instruction experiment. CPU only.
# Default outputs stay outside the reference data. Set RESUME=1 after an
# interruption to retain existing nonempty records for the very same binary.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS=4
export BENCH="${BENCH:-target/release/scrypt-lab}"
root="${OUT:-local/rerun/joint}"
export SAVE_PROOFS="${SAVE_PROOFS:-$root/proofs}"
mkdir -p "$root" "$root/timing" "$SAVE_PROOFS" local
stage="${1:?stage required: meter, sweep, kernels, blocks, large, anchor, controls, verify}"
shift
if [ "$#" = 0 ]; then set -- fused shared dual unified; fi
for arm in "$@"; do
    case "$arm" in shared|dual|fused|unified) ;; *) echo "Unknown layout $arm" >&2; exit 2 ;; esac
done
needs_record() {
    if [ ! -s "$1" ]; then return 0; fi
    if [ "${RESUME:-0}" = 1 ]; then return 1; fi
    echo "Choose a fresh OUT to preserve $1" >&2
    exit 2
}
record() {
    local path="$1" log
    shift
    log="local/joint-$(basename "$path").log"
    if needs_record "$path"; then
        nice -n 19 "$BENCH" "$@" > "$path.tmp" 2>"$log" || { tail -n 16 "$log" >&2; exit 1; }
        mv "$path.tmp" "$path"
        tail -n 1 "$path" | cut -c1-110
        if [ "$3" = meter ]; then tail -n 1 "$log"; fi
    fi
}
measure() {
    local sample="$1" run="$2" arm="$3"
    if needs_record "$root/timing/$sample-$arm-$run.jsonl"; then
        local saved="$SAVE_PROOFS"
        if [ "$run" != 1 ]; then saved="$saved/run-$run"; fi
        OUT="$root/timing" SAVE_PROOFS="$saved" scripts/time.sh "$sample" "$run" "$arm"
    fi
}
case "$stage" in
    meter)
        for arm in "$@"; do
            for k in probe bare mixed external; do
                record "$root/$arm-$k-vectors.json" "$arm" "$k" vectors
                record "$root/$arm-$k.jsonl" "$arm" "$k" meter
            done
            record "$root/$arm-block.jsonl" "$arm" block meter 37-38 1025 1025-1026 168 8193 \
                1034384 1025-1028 1025-1032 1025-1037 1025-1040 1025-1056 1025-1088
        done
        ;;
    sweep)
        OUT="$root" scripts/sweep.sh "$@"
        ;;
    kernels)
        for k in mixed reuse bare external probe; do
            for arm in "$@"; do measure "$k" 1 "$arm"; done
        done
        ;;
    blocks)
        # Rotate the order. Rebuild the one-op and guest-loop controls
        # using the same host binary as the joint variants.
        arms=("$@" full alu8)
        n=${#arms[@]}
        for k in 1025 1025-1032; do
            for ((r=0; r<3; r++)); do
                for ((i=0; i<n; i++)); do
                    measure "$k" "$((r+1))" "${arms[$(((2*r+i)%n))]}"
                done
            done
        done
        ;;
    large)
        for arm in "$@" full alu8; do measure 1025-1088 1 "$arm"; done
        ;;
    anchor)
        for arm in "$@"; do
            measure 1034384 1 "$arm"
            measure join 1 "$arm"
        done
        ;;
    controls)
        # Identical timing harness and CPU settings for the two reference VMs.
        for arm in full alu8; do
            measure probe 1 "$arm"
            measure 1034384 1 "$arm"
        done
        ;;
    verify)
        export RDOGE_REFERENCE_VK="${RDOGE_REFERENCE_VK:-../rdoge/target/stateless-proof/k256/reclaim/stateless.vk}"
        for arm in "$@"; do
            pin="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["key_sha256"])' \
                "$root/timing/1034384-$arm-1.jsonl")"
            scripts/verify.sh "$arm" "$pin"
            cmp "${BASE_RECEIPT:-local/proofs/final-base/verified.json}" \
                "$SAVE_PROOFS/final-$arm/verified.json"
        done
        ;;
    *) echo "unknown stage $stage" >&2; exit 2 ;;
esac
