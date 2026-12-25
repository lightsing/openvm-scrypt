#!/usr/bin/env python3
"""Check the local benchmark files against the measurements and pinned build.

This checks integrity of the local records. The host driver performs STARK
verification. check-trees.py rechecks anchored outputs using the stock CLI.
"""
import hashlib
import json
from pathlib import Path
import subprocess


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_text())


def main():
    if not __debug__:
        raise RuntimeError("run with Python assertions enabled")
    root = Path(__file__).resolve().parents[1]
    results = root / "results"
    build = read(results / "build.json")
    rev = subprocess.check_output(["git", "-C", str(root.parent / "rdoge"),
                                   "rev-parse", "HEAD"], text=True).strip()
    assert rev == build["rdoge"]
    for path, expected in build["hashes"].items():
        assert digest((root / path).read_bytes()) == expected, path
    elf_records = (results / "elf.SHA256SUMS").read_text().splitlines()
    for line in elf_records:
        expected, name = line.split()
        assert digest((root / name).read_bytes()) == expected, name
    assert digest((root / "target/elf/block-base.elf").read_bytes()) == build["rdoge_reference_elf_sha256"]
    trees = read(results / "cli-verification.json")
    keys, count, observed_trees = {}, 0, set()
    for source in sorted((results / "timing").glob("*.jsonl")):
        row = read(source)
        arm = row["arm"]
        if row["mode"] == "join":
            folder = root / "local/proofs" / ("final-" + arm)
            assert trees[arm]["rdoge_cli"] == "verified"
            assert digest((folder / "final.proof").read_bytes()) == row["proof_sha256"]
            assert digest((folder / "app.vk").read_bytes()) == row["key_sha256"]
            assert digest((folder / "verified.json").read_bytes()) == trees[arm]["receipt_sha256"]
            observed_trees.add(arm)
            continue
        assert row["mode"] == "prove" and row["verify_s"] > 0
        trial = int(source.stem.rsplit("-", 1)[1])
        folder = root / ("local/proofs" if trial == 1 else f"local/trials/r{trial}")
        prefix = folder / row["output_id"]
        proof = prefix.with_suffix(".proof").read_bytes()
        # The optional rdoge Claim precedes the raw, encoded VM STARK.
        n = row["proof_bytes"]
        assert len(proof) >= n > 0 and digest(proof[-n:]) == row["proof_sha256"], source
        pin = prefix.with_suffix(".pin").read_text().strip()
        assert digest(prefix.with_suffix(".vk").read_bytes()) == pin == row["key_sha256"]
        assert keys.setdefault((row["kind"], arm), pin) == pin
        count += 1
    # Cross-parameter proof is independent of the Dogecoin timing grid.
    other = read(results / "reuse.json")
    parent = bytes(range(80))
    assert other["kind"] == "reuse" and other["arm"] == "alu8" and other["verify_s"] > 0
    assert other["pvs"] == hashlib.scrypt(parent, salt=parent, n=16, r=2, p=2, dklen=32).hex()
    assert other["elf"] == digest((root / "target/elf/reuse-wide.elf").read_bytes())
    reference = json.loads((results / "alu8-block.jsonl").read_text().splitlines()[0])
    assert other["reuse"]["rdoge_program"] == (reference.get("program_sha256") or reference["vm"])
    for name in ("SalsaAir", "BaseAluCoreAir<32, 8>"):
        assert sum(n for _, air, n, _ in other["rows"] if name in air) == 256
    path = root / "local/proofs" / other["output_id"]
    assert digest(path.with_suffix(".proof").read_bytes()) == other["proof_sha256"]
    assert digest(path.with_suffix(".vk").read_bytes()) == other["key_sha256"]
    assert path.with_suffix(".pin").read_text().strip() == other["key_sha256"]
    assert observed_trees == set(trees)
    assert len({v["receipt_sha256"] for v in trees.values()}) == 1
    assert all(v["app_key_sha256"] == keys["block", a] for a, v in trees.items())
    assert keys["block", "base"] == build["rdoge_reference_verifying_key_sha256"]
    summary = read(results / "summary.json")
    assert count == sum(r["runs"] for r in summary["cases"])
    print(f"Verified {len(elf_records)} ELFs, {count} saved VM proofs with keys, "
          f"one alternate-parameter proof and {len(trees)} recursive envelopes against their recorded checksums.")


if __name__ == "__main__":
    main()
