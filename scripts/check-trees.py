#!/usr/bin/env python3
"""Verify the matched trees with rdoge, then compare the complete CLI outputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=Path("results"))
    parser.add_argument("--upstream", type=Path,
                        help="Optional verified.json produced by the upstream CLI")
    args = parser.parse_args()
    data = json.loads((args.folder / "summary.json").read_text())
    trees = data["trees"]
    if "base" not in trees:
        parser.error("produce the base tree for the reference first")
    saved = Path(os.environ.get("SAVE_PROOFS", root / "local/proofs")).resolve()
    baseline = saved / "final-base"
    refkey = baseline / "app.vk"
    build = json.loads((root / "results/build.json").read_text())
    assert checksum(refkey) == build["rdoge_reference_verifying_key_sha256"]
    env = dict(os.environ, SAVE_PROOFS=str(saved), RDOGE_REFERENCE_VK=str(refkey))
    reports = {}
    for arm in ["base", *sorted(set(trees) - {"base"})]:
        record = trees[arm]
        folder = saved / ("final-" + arm)
        pin = record["key_sha256"]
        assert pin == checksum(folder / "app.vk") == (folder / "app.pin").read_text().strip()
        assert record["proof_sha256"] == checksum(folder / "final.proof")
        subprocess.run([str(root / "scripts/verify.sh"), arm, pin], check=True, env=env)
        output = folder / "verified.json"
        assert output.read_bytes() == (baseline / "verified.json").read_bytes()
        assert json.loads(output.read_text())["skipped_pre_bip34_bip30"] is False
        report = dict(app_key_sha256=pin, envelope_sha256=record["proof_sha256"],
                      receipt_sha256=checksum(output), rdoge_cli="verified",
                      matches_base=True, skipped_pre_bip34_bip30=False,
                      incorrect_key_pin="rejected", incorrect_tip="rejected")
        if args.upstream:
            assert output.read_bytes() == args.upstream.read_bytes()
            report["matches_upstream_reference"] = True
        if arm != "base":
            assert "ProgramCommitMismatch" in (folder / "wrong-vm.log").read_text()
            report["original_vm_key"] = "ProgramCommitMismatch"
        reports[arm] = report
    # Isolate VM layout from ELF changes. Both guests have identical code.
    if {"full", "split"} <= trees.keys():
        cli = os.environ.get("RDOGE_VERIFY", str(
            root.parent / "rdoge/integrations/openvm/target/release/rdoge-openvm"))
        outputs = json.loads((baseline / "verified.json").read_text())
        start, end = [str(v["height"]) + "@" + v["block_hash"] for v in
                      (outputs["bootstrap"], outputs["receipt"]["after"])]
        for arm, peer in (("full", "split"), ("split", "full")):
            folder = saved / ("final-" + arm)
            key = saved / ("final-" + peer) / "app.vk"
            pin = reports[peer]["app_key_sha256"]
            assert pin != reports[arm]["app_key_sha256"] and checksum(key) == pin
            result = subprocess.run(
                [cli, "verify", str(key), pin, start, end, str(folder / "final.proof")],
                env=dict(env, RAYON_NUM_THREADS="4"), text=True, capture_output=True)
            text = result.stdout + result.stderr
            (folder / "wrong-layout.log").write_text(text)
            assert result.returncode != 0 and "AppVkCachedCommitMismatch" in text
            reports[arm]["same_elf_other_layout"] = "AppVkCachedCommitMismatch"
    (args.folder / "cli-verification.json").write_text(
        json.dumps(reports, indent=2, sort_keys=True) + "\n")
    print("Checked", len(reports), "trees against the same checkpoint and endpoint.")


if __name__ == "__main__":
    main()
