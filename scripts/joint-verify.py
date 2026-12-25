#!/usr/bin/env python3
"""Use the unmodified rdoge CLI for each tree, including same-ELF key mismatches."""
from pathlib import Path
import argparse
import json
import os
import subprocess

from joint import JOINT, ROOT, REF, digest, read


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path, nargs="?", default=REF / "joint")
    p.add_argument("--upstream", type=Path, help="Also compare the upstream verifier receipt")
    args = p.parse_args()
    folder = args.folder.resolve()
    build = read(REF / "build.json")
    proofs = Path(os.environ.get("SAVE_PROOFS", folder / "proofs")).resolve()
    base = Path(os.environ.get("BASE_RECEIPT", ROOT / "local/proofs/final-base/verified.json")).resolve()
    refkey = Path(os.environ.get("RDOGE_REFERENCE_VK", base.parent / "app.vk")).resolve()
    cli = Path(os.environ.get("RDOGE_VERIFY", ROOT.parent /
              "rdoge/integrations/openvm/target/release/rdoge-openvm")).resolve()
    assert digest(refkey) == build["rdoge_reference_verifying_key_sha256"]
    assert digest(base) == read(REF / "cli-verification.json")["base"]["receipt_sha256"]
    if args.upstream:
        assert args.upstream.read_bytes() == base.read_bytes()
    env = dict(os.environ, OUT=str(folder), SAVE_PROOFS=str(proofs),
               RDOGE_VERIFY=str(cli), RDOGE_REFERENCE_VK=str(refkey),
               BASE_RECEIPT=str(base), RAYON_NUM_THREADS="4")
    subprocess.run([str(ROOT / "scripts/joint.sh"), "verify"], check=True, env=env)
    report = {}
    exe, vms = set(), set()
    for arm in JOINT:
        tip = proofs / f"final-{arm}"
        block = read(folder / "timing" / f"1034384-{arm}-1.jsonl")
        tree = read(folder / "timing" / f"join-{arm}-1.jsonl")
        exe.add(block["exe_commit"])
        vms.add(block["vm_commit"])
        pin = block["key_sha256"]
        assert pin == tree["key_sha256"] == (tip / "app.pin").read_text().strip()
        assert pin == digest(tip / "app.vk")
        assert tree["proof_sha256"] == digest(tip / "final.proof")
        out = tip / "verified.json"
        assert out.read_bytes() == base.read_bytes()
        assert read(out)["skipped_pre_bip34_bip30"] is False
        assert "ProgramCommitMismatch" in (tip / "wrong-vm.log").read_text()
        report[arm] = dict(verified=True, app_key_sha256=pin, vm=block["vm_commit"],
                           exe=block["exe_commit"], receipt_sha256=digest(out),
                           upstream_receipt_checked=bool(args.upstream),
                           envelope_sha256=tree["proof_sha256"], matches_base=True,
                           wrong_pin="rejected", wrong_tip="rejected",
                           original_key="ProgramCommitMismatch", same_elf={})
    assert len(exe) == 1 and len(vms) == len(JOINT)
    output = read(base)
    endpoints = [str(d["height"]) + "@" + d["block_hash"]
                 for d in (output["bootstrap"], output["receipt"]["after"])]
    for arm in JOINT:
        tip = proofs / f"final-{arm}"
        for peer in JOINT:
            if peer == arm:
                continue
            key = proofs / f"final-{peer}" / "app.vk"
            pin = report[peer]["app_key_sha256"]
            assert pin != report[arm]["app_key_sha256"]
            result = subprocess.run(["nice", "-n", "19", str(cli), "verify", str(key), pin,
                                     *endpoints, str(tip / "final.proof")], env=env,
                                    capture_output=True, text=True)
            stdout = result.stdout + result.stderr
            (tip / f"wrong-{peer}.log").write_text(stdout)
            assert result.returncode != 0 and "AppVkCachedCommitMismatch" in stdout, stdout
            report[arm]["same_elf"][peer] = "AppVkCachedCommitMismatch"
    (folder / "cli-verification.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Verified all four trees, their identical receipts and twelve cross-layout rejections.")


if __name__ == "__main__":
    main()
