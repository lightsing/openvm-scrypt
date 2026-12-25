#!/usr/bin/env bash
# Re-run the stock rdoge verifier against an independently selected endpoint.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS=4
arm="${1:?usage: verify.sh ARM [PIN_FROM_LOCAL_BUILD]}"
dir="${SAVE_PROOFS:-local/proofs}/final-$arm"
cli="${RDOGE_VERIFY:-../rdoge/integrations/openvm/target/release/rdoge-openvm}"
start=1034383@251f53c3e66f122347b7667c45aaadfffb52c2a05b8c80edcce68450b639f7f6
end=1034384@d2fa44d76f32f65a2f4813d41e54f9b9d84a1ff94c0cc575309969a7d16d89e6
# This default pin is from our own SDK setup. Never accept a pin bundled by an untrusted prover.
pin="${2:-$(cat "$dir/app.pin")}"
nice -n 19 "$cli" verify "$dir/app.vk" "$pin" "$start" "$end" "$dir/final.proof" >"$dir/verified.json"
python3 - "$dir/verified.json" "$start" "$end" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["mode"]=="verified"
for d, expected in zip([r["bootstrap"],r["receipt"]["after"]],sys.argv[2:]):
    assert str(d["height"])+"@"+d["block_hash"]==expected
assert r["receipt"]["before"]["height"]==0
PY
zeros=$(printf '%064d' 0)
if nice -n 19 "$cli" verify "$dir/app.vk" "$zeros" "$start" "$end" "$dir/final.proof" >"$dir/bad-key.log" 2>&1; then
    echo "unexpected acceptance of incorrect pin" >&2;exit 1
fi
if nice -n 19 "$cli" verify "$dir/app.vk" "$pin" "$start" "1034384@$zeros" "$dir/final.proof" >"$dir/bad-end.log" 2>&1; then
    echo "unexpected acceptance of incorrect end hash" >&2;exit 1
fi
grep -q 'verification key pin mismatch' "$dir/bad-key.log"
grep -q 'wrong genesis or selected tip' "$dir/bad-end.log"
printf '%s\n' "Verified genesis through $end with checkpoint $start" "Rejected a different endpoint and an incorrect key pin."

if [[ -n "${RDOGE_REFERENCE_VK:-}" && "$arm" != base ]]; then
    reference_pin=$(python3 -c 'import json;print(json.load(open("results/build.json"))["rdoge_reference_verifying_key_sha256"])')
    if nice -n 19 "$cli" verify "$RDOGE_REFERENCE_VK" "$reference_pin" "$start" "$end" "$dir/final.proof" >"$dir/wrong-vm.log" 2>&1; then
        echo "unexpected acceptance of proof for another VM" >&2
        exit 1
    fi
    grep -q 'ProgramCommitMismatch' "$dir/wrong-vm.log"
    echo "Rejected a correct pin for a different VM."
fi
