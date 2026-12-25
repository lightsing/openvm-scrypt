#!/usr/bin/env python3
"""Match local ELF, result, proof and key files without trusting their names."""
from pathlib import Path
import argparse
import hashlib
import os

from joint import JOINT, REF, ROOT, digest, read


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=REF / "joint")
    parser.add_argument("--partial", action="store_true")
    args = parser.parse_args()
    folder = args.folder.resolve()
    saved = Path(os.environ.get("SAVE_PROOFS", folder / "proofs")).resolve()
    for manifest in (REF / "elf.SHA256SUMS", REF / "joint" / "elf.SHA256SUMS"):
        for line in manifest.read_text().splitlines():
            expected, name = line.split()
            assert digest(ROOT / name) == expected, name
    build = read(REF / "build.json")
    for name, value in build["hashes"].items():
        assert digest(ROOT / name) == value
    keys, paths, trees = {}, set(), set()
    for path in sorted((folder / "timing").glob("*.jsonl")):
        if args.partial and not path.stat().st_size:
            continue
        item = read(path)
        k, arm = item["kind"], item["arm"]
        if item["mode"] == "join":
            record = saved / ("final-" + arm)
            assert item["proof_sha256"] == digest(record / "final.proof")
            assert item["key_sha256"] == digest(record / "app.vk")
            if not args.partial:
                report = read(folder / "cli-verification.json")[arm]
                assert report["verified"] and report["matches_base"]
                assert report["receipt_sha256"] == digest(record / "verified.json")
                assert set(report["same_elf"]) == set(JOINT) - {arm}
            trees.add(arm)
            continue
        run = int(path.stem.rsplit("-", 1)[-1])
        here = saved if run == 1 else saved / f"run-{run}"
        prefix = here / item["output_id"]
        assert prefix not in paths
        paths.add(prefix)
        assert item["mode"] == "prove" and item["verify_s"] > 0
        proof = prefix.with_suffix(".proof").read_bytes()
        n = item["proof_bytes"]
        assert len(proof) >= n > 0
        assert hashlib.sha256(proof[-n:]).hexdigest() == item["proof_sha256"], path
        pin = digest(prefix.with_suffix(".vk"))
        assert pin == item["key_sha256"] == prefix.with_suffix(".pin").read_text().strip()
        assert keys.setdefault((k, arm), pin) == pin
    if not args.partial:
        assert trees == set(JOINT)
        assert len(paths) == sum(r["runs"] for r in read(folder / "summary.json")["timings"])
    print(f"Matched {len(paths)} encoded proofs and keys, {len(trees)} recursive trees.")


if __name__ == "__main__":
    main()
