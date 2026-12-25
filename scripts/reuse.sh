#!/usr/bin/env bash
# Cross-parameter interoperability proof. The header is the public byte pattern 0..79.
set -euo pipefail
cd "$(dirname "$0")/.."
export RAYON_NUM_THREADS=4
export SAVE_PROOFS="${SAVE_PROOFS:-local/rerun/proofs}"
bench="${BENCH:-target/release/scrypt-lab}"
out="${OUT:-local/rerun}"
mkdir -p "$out" "$SAVE_PROOFS"
if [ -s "$out/reuse.json" ]; then
    echo "Use a fresh OUT to preserve $out/reuse.json" >&2
    exit 1
fi
nice -n 19 "$bench" alu8 reuse prove >"$out/reuse.tmp" 2>"$out/reuse.log" || {
    tail -n 25 "$out/reuse.log" >&2
    exit 1
}
nice -n 19 python3 -B - "$out" <<'PY'
from pathlib import Path
import hashlib
import json
import sys

root = Path(sys.argv[1])
row = json.loads((root / "reuse.tmp").read_text())
ref = json.loads((root / "alu8-block.jsonl").read_text().splitlines()[0])
assert row["reuse"]["rdoge_program"] == (ref.get("program_sha256") or ref["vm"])
assert row["arm"] == ref["arm"] == "alu8" and row["kind"] == "reuse"
assert row["verify_s"] > 0
assert row["elf"] == hashlib.sha256(Path("target/elf/reuse-wide.elf").read_bytes()).hexdigest()
header = bytes(range(80))
n, r, p = (row["reuse"][key] for key in ["n", "r", "p"])
assert (n, r, p) == (16, 2, 2)
assert row["pvs"] == hashlib.scrypt(header, salt=header, n=n, r=r, p=p, dklen=32).hex()
for chip in ("SalsaAir", "BaseAluCoreAir<32, 8>"):
    total = sum(h for _, name, h, _ in row["rows"] if chip in name)
    assert total == 4*n*r*p == 256, (chip, total)
print("Verified N=16, r=2, p=2 in the rdoge Salsa VM. The output matches OpenSSL.")
PY
mv "$out/reuse.tmp" "$out/reuse.json"
