#!/usr/bin/env python3
"""Check same-ELF, same-VM experiments, private routes, public outputs and saved proofs."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re

from joint import REF, ROOT, SIZES, digest, emit, padded_height, read, rows, summarize

ROUTES = ("internal", "guestsha")
PROBES = (*ROUTES, "both")
CASES = ("37-38", "1025", "1025-1026", "168", "8193", "1034384",
         *(f"1025-{1024+n}" for n in SIZES))
REPEATS = {"probe": 1, "1025": 3, "1025-1032": 3, "1025-1088": 3, "1034384": 1}
COMMON = ("elf", "vm_commit", "exe_commit", "program_sha256", "payload_sha256", "pvs",
          "statement", "blocks", "history", "air_names")
SHA_MAIN = "Sha2MainAir<Sha256Config>"
SHA_HASH = "Sha2BlockHasherVmAir<Sha256Config>"


def count(r, text):
    return sum(h for _, name, h, _ in r["rows"] if text in name)


def check_calls(r, reference):
    ordinary = count(reference, SHA_MAIN) if reference else 0
    arm = r["arm"]
    assert r["route"] == PROBES.index(arm)
    assert sum(r["segments"]) == r["insns"] and min(r["segments"]) > 0
    names = r["air_names"]
    for idx, name, h, w in r["rows"]:
        assert names[idx] == name and h > 0 and w > 0
    for kind in ("RomixRequestAir", "ControllerAir", "ScryptStepsAir",
                 "Salsa8RequestAir", SHA_HASH, SHA_MAIN):
        assert sum(kind in name for name in names) == 1, (arm, kind)
    # Check SDK registration and height charging independently of the digest.
    # Reverse the executor order to obtain the CPU trace generation order.
    def index(label):
        return next(idx for idx, name in enumerate(names) if label in name)
    step = index("ScryptStepsAir")
    assert step - index("RomixRequestAir") == 3
    assert step - index("Salsa8RequestAir") == 2
    assert step - index("ControllerAir") == 1
    assert index(SHA_HASH) - index("ControllerAir") == 5
    # The replay may contain unrelated SHA-512 work. Its active rows
    # must equal the baseline in both routes, including zero in a probe.
    for name in ("Sha2MainAir<Sha512Config>", "Sha2BlockHasherVmAir<Sha512Config>"):
        assert count(r, name) == (count(reference, name) if reference else 0), (r["case"], name)
    internal = 0 if arm == "guestsha" else r["blocks"]
    direct = 0 if arm == "internal" else r["blocks"]
    extra = int(arm == "both")
    assert count(r, "RomixRequestAir") == direct
    assert count(r, "ControllerAir") == internal
    assert count(r, "Salsa8RequestAir") == extra
    assert count(r, "ScryptStepsAir") == 2048 * (internal + direct) + extra
    assert [w for _, n, _, w in r["rows"] if n == "ScryptStepsAir"] == [3207]
    assert count(r, SHA_MAIN) == ordinary + 17 * direct
    per_segment, = r["sha256_rows_by_air"]
    assert len(per_segment) == len(r["segments"]) and all(v % 17 == 0 for v in per_segment)
    assert count(r, SHA_HASH) == sum(per_segment) == 17 * (ordinary + 17 * (direct + internal))


def instruction_delta(a, b):
    """Each adapter below has one row per instruction, unlike a periphery."""
    def costs(row):
        return {name: (count, width) for _, name, count, width in row["rows"]
                if name in ("RomixRequestAir", "ControllerAir", SHA_MAIN)
                or name.startswith("VmAirWrapper<Rv32")}
    left, right = costs(a), costs(b)
    values = []
    for name in sorted(left.keys() | right.keys()):
        x, u = left.get(name, (0, None))
        y, v = right.get(name, (0, None))
        if x == y:
            continue
        assert not (u and v) or u == v
        delta, rem = divmod(y - x, a["blocks"])
        assert rem == 0
        values.append(dict(air=name, guestsha_minus_internal=delta, width=u or v,
                           cost_per_header=delta * (u or v)))
    assert sum(v["guestsha_minus_internal"] for v in values) * a["blocks"] == b["insns"]-a["insns"]
    assert sum(v["cost_per_header"] for v in values) * a["blocks"] == b["cells"]-a["cells"]
    return values


def meter(folder):
    ref = {r["case"]: r for file in ("full-block.jsonl", "sweep/full.jsonl")
           for r in rows(REF / file)}
    records = {}
    for arm in PROBES:
        probe = read(folder / f"{arm}-probe.jsonl")
        assert read(folder / f"{arm}-vectors.json") == dict(
            arm=arm, elf=probe["elf"], vectors_checked=41)
        assert probe["pvs"] == read(REF / "oracle.json")["parent_digest"]
        records[arm, "probe"] = probe
        if arm != "both":
            blocks = rows(folder / f"{arm}-block.jsonl")
            assert [r["case"] for r in blocks] == list(CASES)
            for r in blocks:
                records[arm, r["case"]] = r
    elf = {k: digest(ROOT / "target" / "elf" / f"{k}-paired.elf") for k in ("probe", "block")}
    manifest = REF / "paired" / "elf.SHA256SUMS"
    if manifest.exists():
        for line in manifest.read_text().splitlines():
            expected, path = line.split()
            assert digest(ROOT / path) == expected, path
    vm = set()
    output, delta = [], None
    for k in ("probe", *CASES):
        kind = "probe" if k == "probe" else "block"
        a, b = (records[route, k] for route in ROUTES)
        for arm in PROBES if k == "probe" else ROUTES:
            row = records[arm, k]
            assert (row["kind"], row["arm"], row["mode"]) == (kind, arm, "meter")
            assert row["elf"] == elf[kind]
            for key in COMMON:
                assert row[key] == a[key], (arm, k, key)
            vm.add(row["vm_commit"])
            if k != "probe":
                for key in ("case", "blocks", "history", "statement"):
                    assert ref[k][key] == row[key], (arm, k, key)
            check_calls(row, None if k == "probe" else ref[k])
        assert a["insns"] < b["insns"] and count(a, SHA_HASH) == count(b, SHA_HASH)
        if k != "probe":
            current = instruction_delta(a, b)
            if delta is None:
                delta = current
            assert current == delta, k
        output.append(dict(case=k, headers=a["blocks"], guest_insns_internal=a["insns"],
                           guest_insns_guestsha=b["insns"], guest_insns_saved=b["insns"]-a["insns"],
                           cells_internal=a["cells"], cells_guestsha=b["cells"],
                           segments_internal=len(a["segments"]), segments_guestsha=len(b["segments"]),
                           main_internal=count(a, SHA_MAIN), main_guestsha=count(b, SHA_MAIN),
                           total_compressions=count(a, SHA_HASH)//17,
                           padded_internal=padded_height(a["sha256_rows_by_air"][0]),
                           padded_guestsha=padded_height(b["sha256_rows_by_air"][0])))
    assert len(vm) == 1 and len({r["exe_commit"] for r in records.values()}) == 2
    assert len({r["program_sha256"] for r in records.values()}) == 2
    emit(folder / "cost.csv", output)
    emit(folder / "instructions.csv", delta)
    print(f"Matched {len(records)} metering runs under one VM, {len(CASES)} paired block cases.")
    return records


def timings(folder, saved, records, complete):
    seen, sessions = set(), defaultdict(list)
    keys, roots = {}, {}
    for path in sorted((folder / "timing").glob("*.jsonl")):
        if not complete and not path.stat().st_size:
            continue
        row = read(path)
        arm = row["arm"]
        if row["kind"] == "tree":
            assert path.stem == f"join-{arm}-1" and arm in ROUTES
            roots[arm] = row
            continue
        job = "probe" if row["kind"] == "probe" else row["case"]
        ref = records[arm, job]
        assert row["mode"] == "prove" and row["prove_s"] > 0 and row["verify_s"] > 0
        assert len(row["phases_s"]["segments"]) == len(row["segments"])
        assert len(row["phases_s"]["app"]) == 1
        for key in (*COMMON, "route", "segments", "rows", "sha256_rows_by_air", "insns", "cells"):
            assert row[key] == ref[key], (path, key)
        run = int(path.stem.rsplit("-", 1)[-1])
        assert path.stem == f"{job}-{arm}-{run}" and 1 <= run <= REPEATS[job]
        prefix = (saved if run == 1 else saved / f"run-{run}") / row["output_id"]
        assert prefix not in seen
        seen.add(prefix)
        proof = prefix.with_suffix(".proof").read_bytes()
        n = row["proof_bytes"]
        assert 0 < n <= len(proof)
        assert hashlib.sha256(proof[-n:]).hexdigest() == row["proof_sha256"]
        key = digest(prefix.with_suffix(".vk"))
        assert key == row["key_sha256"] == prefix.with_suffix(".pin").read_text().strip()
        assert key == keys.setdefault(row["kind"], key)
        peak = re.search(r"(\d+) +peak memory footprint", path.with_suffix(".log").read_text())
        row["peak_gib"] = int(peak[1]) / 2**30 if peak else None
        sessions[job, arm].append(row)
    if complete:
        for job, n in REPEATS.items():
            for arm in PROBES if job == "probe" else ROUTES:
                assert len(sessions[job, arm]) == n, (job, arm, n)
        assert set(roots) == set(ROUTES) and len(set(keys.values())) == 2
        assert len(seen) == 2 * sum(REPEATS.values()) + 1
        check_roots(folder, saved, roots, keys["block"], sessions)
    result = summarize(sessions)
    if result:
        emit(folder / "summary.csv", result)
        (folder / "summary.json").write_text(json.dumps(
            dict(keys=keys, timings=result, trees=roots), indent=2) + "\n")
    print(f"Checked {len(seen)} saved proofs with keys and {len(roots)} recursive envelopes.")


def check_roots(folder, saved, roots, key, sessions):
    receipt = read(REF / "cli-verification.json")["base"]["receipt_sha256"]
    verified = {}
    for arm, root in roots.items():
        source, = sessions["1034384", arm]
        assert root["segment"] == source["output_id"]
        assert root["program_sha256"] == source["program_sha256"]
        assert root["wrap"]["children"] == 1 and root["join"]["children"] == 2
        assert root["wrap"]["verify_s"] > 0 and root["join"]["verify_s"] > 0
        tip = saved / ("final-" + arm)
        assert root["key_sha256"] == key == digest(tip / "app.vk")
        assert (tip / "app.pin").read_text().strip() == key
        assert digest(tip / "final.proof") == root["proof_sha256"]
        assert digest(tip / "verified.json") == receipt
        assert read(tip / "verified.json")["skipped_pre_bip34_bip30"] is False
        for file, error in (("bad-key", "verification key pin mismatch"),
                            ("bad-end", "wrong genesis or selected tip"),
                            ("wrong-vm", "ProgramCommitMismatch")):
            assert error in (tip / (file + ".log")).read_text()
        verified[arm] = dict(receipt_sha256=receipt, key_sha256=key, verified=True,
                             wrong_key_pin="rejected", wrong_endpoint="rejected",
                             stock_key="ProgramCommitMismatch", proof_sha256=root["proof_sha256"])
    for field in ("statement", "pvs", "key_sha256", "program_sha256"):
        assert len({r[field] for r in roots.values()}) == 1
    (folder / "cli-verification.json").write_text(json.dumps(verified, indent=2) + "\n")


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", nargs="?", type=Path, default=REF / "paired")
    flags = p.add_mutually_exclusive_group()
    flags.add_argument("--meter-only", action="store_true")
    flags.add_argument("--complete", action="store_true")
    args = p.parse_args()
    records = meter(args.folder)
    if not args.meter_only:
        saved = Path(os.environ.get("SAVE_PROOFS", args.folder / "proofs")).resolve()
        timings(args.folder, saved, records, args.complete)


if __name__ == "__main__":
    main()
