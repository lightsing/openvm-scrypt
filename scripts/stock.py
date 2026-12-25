#!/usr/bin/env python3
"""Compare the stock rdoge guest with proof-checked scrypt variants on identical claims."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
REFERENCE = ROOT.parent / "rdoge/target/stateless-proof/k256/reclaim"
BATCH = "1025-1088"
AUX = "1034384"
CASES = ("probe", "1025", "1025-1032", BATCH, AUX)
# The only new timings required are the missing unaccelerated 64-block
# baseline and its accelerated counterpart under the same host binary.
SOURCES = {"base": ("", "proofs"), "unified": ("joint", "joint-proofs"),
           "internal": ("paired", "paired-proofs"), "guestsha": ("paired", "paired-proofs")}


def read(path):
    return json.loads(path.read_text())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(record):
    return record.get("program_sha256") or record["vm"]


def varint(size):
    """Length preceding the proof in the serialized (Claim, proof) pair."""
    out = bytearray()
    while size >= 128:
        out.append(128 | (size & 127))
        size >>= 7
    out.append(size)
    return bytes(out)


def inspect_proof(row, folder):
    prefix = folder / row["output_id"]
    proof = prefix.with_suffix(".proof").read_bytes()
    n = row["proof_bytes"]
    assert len(proof) >= n > 0 and digest(proof[-n:]) == row["proof_sha256"], prefix
    key = prefix.with_suffix(".vk").read_bytes()
    assert digest(key) == row["key_sha256"] == prefix.with_suffix(".pin").read_text().strip()
    assert row["verify_s"] > 0 and row["prove_s"] > 0 and row["mode"] == "prove"
    assert sum(row["segments"]) == row["insns"]
    assert len(row["phases_s"]["segments"]) == len(row["segments"])
    if row["kind"] == "probe":
        assert len(proof) == n and row["statement"] is None
        assert row["pvs"] == read(RESULTS / "oracle.json")["parent_digest"]
        return bytes.fromhex(row["pvs"])
    if row["arm"] == "base":
        assert key == (REFERENCE / "stateless.vk").read_bytes()
    header, size = proof[:-n], varint(n)
    assert header.endswith(size)
    claim = header[:-len(size)]
    assert digest(claim) == row["statement"]
    return claim


def measure(arm, case, timings, proofs, expected):
    subdir, folder = SOURCES[arm]
    kind, label = ("probe", "parent") if case == "probe" else ("block", case)
    ref = RESULTS / subdir
    metered = next(r for r in map(json.loads, (ref / f"{arm}-{kind}.jsonl").read_text().splitlines())
                   if r["case"] == label)
    saved = ROOT / "local" / folder
    raw = ref / "timing"
    if case == BATCH and arm in ("base", "unified"):
        raw, saved = timings, proofs
    repeats = 3 if (arm != "base" and case in ("1025", "1025-1032")) or (
        case == BATCH and subdir == "paired") else 1
    samples, files = [], []
    for run in range(1, repeats + 1):
        path = raw / f"{case}-{arm}-{run}.jsonl"
        row = read(path)
        for key in ("case", "kind", "arm", "elf", "history", "blocks", "statement", "pvs",
                    "segments", "insns", "cells", "rows"):
            assert row[key] == metered[key], (path, key)
        assert identity(row) == identity(metered)
        claim = inspect_proof(row, saved if run == 1 else saved / f"run-{run}")
        assert expected.setdefault(case, claim) == claim, (case, "different consensus claim")
        samples.append(row)
        files.append(str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path))
    assert len({r["key_sha256"] for r in samples}) == 1
    first = samples[0]
    air = {name: n for _, name, n, _ in first["rows"]}
    headers = first["blocks"]
    assert air.get("ControllerAir", 0) == (headers if arm in ("internal", "unified") else 0)
    assert air.get("RomixRequestAir", 0) == (headers if arm == "guestsha" else 0)
    assert air.get("ScryptStepsAir", 0) == (0 if arm == "base" else 2048 * headers)
    assert not any("SalsaAir" in name for name in air)
    sha = air.get("Sha2MainAir<Sha256Config>", 0)
    sha_rows = air.get("Sha2BlockHasherVmAir<Sha256Config>", 0)
    assert sha_rows == 17 * (sha + 17 * air.get("ControllerAir", 0))
    times = [r["prove_s"] for r in samples]
    return dict(total=median(times), lo=min(times), hi=max(times), runs=repeats, files=files,
                app=median(sum(r["phases_s"]["app"]) for r in samples),
                aggregate=median(sum(r["phases_s"]["aggregate"]) for r in samples),
                segments=len(first["segments"]), insns=first["insns"], cells=first["cells"],
                blocks=headers, history=first["history"], key=first["key_sha256"],
                guest_sha256=sha, custom_scrypt=air.get("ControllerAir", 0),
                output=first["output_id"], elf=first["elf"],
                claim_or_digest=first["statement"] or first["pvs"])


def tree(arm, block):
    subdir, folder = SOURCES[arm]
    source = RESULTS / subdir / "timing" / f"join-{arm}-1.jsonl"
    saved = ROOT / "local" / folder / f"final-{arm}"
    r = read(source)
    assert r["mode"] == "join" and r["segment"] == block["output"] and r["case"] == AUX
    assert r["key_sha256"] == block["key"] == digest((saved / "app.vk").read_bytes())
    assert r["proof_sha256"] == digest((saved / "final.proof").read_bytes())
    assert (saved / "verified.json").read_bytes() == (REFERENCE / "timed/verified.json").read_bytes()
    assert r["wrap"]["children"] == 1 and r["join"]["children"] == 2
    assert min(r[k]["verify_s"] for k in ("wrap", "join")) > 0
    assert (saved / "app.pin").read_text().strip() == block["key"]
    total = block["total"] + r["wrap"]["prove_s"] + r["join"]["prove_s"]
    return dict(total=total, lo=total, hi=total, runs=1, block=block["total"],
                wrap=r["wrap"]["prove_s"], join=r["join"]["prove_s"],
                files=block["files"]+[str(source.relative_to(ROOT))],
                claim_or_digest=r["join"]["statement"], key=block["key"])


def compare(results):
    for case, by_arm in results.items():
        ref = by_arm["base"]
        assert len({r["claim_or_digest"] for r in by_arm.values()}) == 1
        assert by_arm["internal"]["key"] == by_arm["guestsha"]["key"]
        for arm, cur in by_arm.items():
            if arm == "base":
                continue
            for phase in (("total",) if case == "tree" else ("total", "app", "aggregate")):
                a, b = ref[phase], cur[phase]
                yield dict(case=case, arm=arm, phase=phase, base_s=a, variant_s=b,
                           speedup=a/b, saved_s=a-b, saved_pct=100*(1-b/a),
                           base_runs=ref["runs"], variant_runs=cur["runs"],
                           base_segments=ref.get("segments"), variant_segments=cur.get("segments"),
                           base_insns=ref.get("insns"), variant_insns=cur.get("insns"))


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=RESULTS / "stock")
    parser.add_argument("--proofs", type=Path, default=ROOT / "local/stock-proofs")
    parser.add_argument("--short", action="store_true", help="Check earlier cases in memory only")
    args = parser.parse_args()
    base = (ROOT / "target/elf/block-base.elf").read_bytes()
    build = read(RESULTS / "build.json")
    assert base == (REFERENCE / "guest.elf").read_bytes()
    assert digest(base) == build["rdoge_reference_elf_sha256"]
    assert digest((REFERENCE / "stateless.vk").read_bytes()) == build["rdoge_reference_verifying_key_sha256"]
    results, expected = {}, {}
    for case in CASES:
        if args.short and case == BATCH:
            continue
        group = {a: measure(a, case, args.out.resolve() / "timing", args.proofs, expected)
                 for a in SOURCES}
        assert len({(r["blocks"], r["history"]) for r in group.values()}) == 1
        assert group["internal"]["elf"] == group["guestsha"]["elf"]
        for arm, record in group.items():
            extra = 17 * record["blocks"] if arm == "guestsha" else 0
            assert record["guest_sha256"] == group["base"]["guest_sha256"] + extra
        if case != "probe":
            assert group["base"]["elf"] == digest(base)
            assert group["guestsha"]["insns"] - group["internal"]["insns"] == 9270 * group["base"]["blocks"]
        results[case] = group
    for arm in SOURCES:
        assert len({v[arm]["key"] for k, v in results.items() if k != "probe"}) == 1
    results["tree"] = {a: tree(a, results[AUX][a]) for a in SOURCES}
    rows = list(compare(results))
    for row in rows:
        if row["phase"] == "total" and row["arm"] == "unified":
            print("{case:12} {base_s:8.2f} -> {variant_s:7.2f}s  {speedup:5.2f}x  {saved_pct:5.1f}% saved".format(**row))
    if args.short:
        return
    with (args.out / "comparison.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    (args.out / "samples.json").write_text(json.dumps(results, indent=2)+"\n")
    template = (ROOT / "scripts/stock.html").read_text()
    payload = json.dumps(results, separators=(",", ":"))
    (args.out / "report.html").write_text(template.replace("/*DATA*/{}", payload))


if __name__ == "__main__":
    main()
