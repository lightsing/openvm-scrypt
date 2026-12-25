#!/usr/bin/env python3
"""Check the two-instruction VM experiment and summarize measured proof times."""
from collections import defaultdict
from pathlib import Path
import argparse
import csv
import hashlib
import json
import statistics
import re

ROOT = Path(__file__).resolve().parents[1]
REF = ROOT / "results"
JOINT = ("fused", "shared", "dual", "unified")
KERNELS = ("probe", "bare", "mixed", "external")
SIZES = (*range(3, 33), 64, 128, 256)
ELFS = {"probe": "probe-full", "mixed": "probe-mixed", "external": "probe-salsa",
        "bare": "probe-bare", "block": "block-full", "reuse": "reuse-salsa"}
STEP_WIDTH = {"shared": 518, "fused": 3207, "unified": 3207, "dual": 3206, "full": 3206}


def read(path):
    return json.loads(path.read_text())


def rows(path):
    return [json.loads(s) for s in path.read_text().splitlines() if s.strip()]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_calls(row):
    arm, kind = row["arm"], row["kind"]
    s = row["blocks"] if kind == "block" else int(kind not in ("reuse", "external"))
    g = {"mixed": 2, "external": 4096, "reuse": 256}.get(kind, 0)
    assert row["insns"] == sum(row["segments"]) and row["cells"] > 0
    assert row["segments"] and all(n > 0 for n in row["segments"])
    assert row["elf"] == digest(ROOT / ("target/elf/" + ELFS[kind] + ".elf"))
    # Use the inventory even when individual AIRs have zero active rows.
    names = row["air_names"]
    by_idx = {}
    for idx, name, count, width in row["rows"]:
        assert name == names[idx] and idx not in by_idx
        by_idx[idx] = (count, width)

    def expect(label, present, count, width):
        indices = [i for i, n in enumerate(names) if label in n]
        assert len(indices) == int(present), (arm, kind, label, indices)
        if present:
            i = indices[0]
            assert by_idx.get(i) == ((count, width) if count else None), (
                arm, kind, label, by_idx.get(i), count, width)
            return i
        return None

    controller = expect("ControllerAir", True, s, 952)
    steps = s * 2048 + (g if arm in ("fused", "unified") else 0)
    assert expect("ScryptStepsAir", True, steps, STEP_WIDTH[arm]) == controller + 1
    compressed = "Sha2BlockHasherVmAir<Sha256Config>"
    if arm == "unified":
        guest = sum(h for _, name, h, _ in row["rows"] if name == "Sha2MainAir<Sha256Config>")
        assert expect(compressed, True, s * 289 + guest * 17, 456) == controller + 5
    else:
        assert names.count(compressed) == 2 and names[controller+2] == compressed
        assert by_idx.get(controller+2) == ((s*289, 456) if s else None)
    expect("SalsaAir<16, 16, 128>", arm == "dual", g, 1771)
    expect("Salsa8RequestAir", arm != "dual", g, 427)
    expect("Salsa8PermAir", arm == "shared", 4096*s + g, 1537)
    # Additional guest SHA-256 calls in the independent parameter example
    # and software-composed probe use the stock SDK AIR.
    if kind == "external":
        assert sum(h for _, n, h, _ in row["rows"] if "Sha2MainAir<Sha256" in n) == 17
    return s, g


def verify_ledger(folder, *, sweep=False, layouts=JOINT):
    oracle = read(REF / "oracle.json")
    assert oracle["samples"] == 41
    block_ref = {r["case"]: r for r in rows(REF / "full-block.jsonl")}
    if sweep:
        block_ref.update({r["case"]: r for r in rows(REF / "sweep/full.jsonl")})
    vm, exe, programs, cases = {}, {}, {}, {}
    for arm in layouts:
        for k in (*KERNELS, "block"):
            sample = rows(folder / f"{arm}-{k}.jsonl")
            if k == "block":
                assert len(sample) == 12 and len({r["case"] for r in sample}) == 12
                if sweep:
                    more = rows(folder / "sweep" / f"{arm}.jsonl")
                    assert [r["blocks"] for r in more] == list(SIZES)
                    sample.extend(more)
            else:
                assert len(sample) == 1
                v = read(folder / f"{arm}-{k}-vectors.json")
                assert v == dict(arm=arm, elf=sample[0]["elf"], vectors_checked=41)
            for r in sample:
                assert (r["mode"], r["kind"], r["arm"]) == ("meter", k, arm)
                audit_calls(r)
                case = r["case"]
                if k == "block":
                    if "sha256_rows_by_air" in r:
                        check_sha(r)
                    orig = block_ref[case]
                    for key in ("statement", "elf", "history", "blocks", "insns"):
                        assert r[key] == orig[key], (arm, case, key)
                    delta = {"dual": 0, "fused": 2048, "unified": 2048, "shared": 790528}[arm]
                    assert r["cells"] == orig["cells"] + r["blocks"] * delta, (arm, case)
                else:
                    assert r["pvs"] == oracle["parent_digest"] and r["statement"] is None
                assert vm.setdefault(arm, r["vm_commit"]) == r["vm_commit"]
                assert exe.setdefault(k, r["exe_commit"]) == r["exe_commit"]
                assert programs.setdefault((arm, k), r["program_sha256"]) == r["program_sha256"]
                old = cases.setdefault((arm, k, case), r)
                for key in ("pvs", "segments", "insns", "cells", "rows", "elf"):
                    assert old[key] == r[key], (arm, case, key)
    assert len(set(vm.values())) == len(layouts)
    assert len(set(exe.values())) == len(KERNELS)+1
    assert len(set(programs.values())) == len(programs)
    return cases, vm, programs


def padded_height(series):
    return sum(1 << (n-1).bit_length() for n in series if n)


def check_sha(r):
    """SDK SHA-256: one row in the guest instruction AIR, 17 in the hasher."""
    raw = r["sha256_rows_by_air"]
    active = [h for _, n, h, _ in r["rows"] if n == "Sha2BlockHasherVmAir<Sha256Config>"]
    guest = sum(h for _, n, h, _ in r["rows"] if n == "Sha2MainAir<Sha256Config>")
    assert [sum(series) for series in raw if sum(series)] == active
    assert all(len(series) == len(r["segments"]) for series in raw)
    assert all(n >= 0 and n % 17 == 0 for series in raw for n in series)
    assert len(raw) == (1 if r["arm"] in ("alu8", "unified") else 2)
    internal = 0 if r["arm"] == "alu8" else 17 * r["blocks"]
    assert sum(active) == 17 * (guest + internal)
    if len(raw) == 2:
        assert sum(raw[0]) == 17 * internal and sum(raw[1]) == 17 * guest
    return guest, internal


def compare_sha(folder, cases):
    """Compare actual per-segment heights, without rounding across segment boundaries."""
    rows_out = []
    for fused in rows(folder / "fused-block.jsonl"):
        c = fused["case"]
        merged = cases["unified", "block", c]
        guest, internal = check_sha(merged)
        assert check_sha(fused) == (guest, internal)
        for k in ("insns", "segments", "cells", "blocks", "statement", "elf", "exe_commit"):
            assert fused[k] == merged[k], (c, k)
        separate = fused["sha256_rows_by_air"]
        together, = merged["sha256_rows_by_air"]
        assert [a + b for a, b in zip(*separate)] == together
        left = sum(map(padded_height, separate))
        right = padded_height(together)
        rows_out.append(dict(case=c, blocks=fused["blocks"], segments=len(together),
                             guest_insns=guest, internal_compressions=internal,
                             active_rows=sum(together), separate_padded=left,
                             unified_padded=right, unified_minus_separate=right-left))
    emit(folder / "sha.csv", rows_out)


def verify_timings(folder, cases, vm, programs, *, partial=False):
    samples, trees = defaultdict(list), {}
    control = {(arm, r["case"]): r for arm in ("full", "alu8")
               for kind in ("probe", "block") for r in rows(REF / f"{arm}-{kind}.jsonl")}
    for path in sorted((folder / "timing").glob("*.jsonl")):
        if partial and not path.stat().st_size:
            continue
        r = read(path)
        arm, k = r["arm"], r["kind"]
        if k == "tree":
            assert path.stem == f"join-{arm}-1" and arm not in trees
            assert arm in JOINT and r["program_sha256"] == programs[arm, "block"]
            assert r["wrap"]["children"] == 1 and r["join"]["children"] == 2
            assert r["wrap"]["verify_s"] > 0 and r["join"]["verify_s"] > 0
            trees[arm] = r
            continue
        assert r["mode"] == "prove" and r["prove_s"] > 0 and r["verify_s"] > 0
        assert len(r["phases_s"]["segments"]) == len(r["segments"])
        assert len(r["phases_s"]["app"]) == 1 and len(r["proof_sha256"]) == 64
        if arm in JOINT:
            audit_calls(r)
            assert vm[arm] == r["vm_commit"]
        else:
            assert arm in ("full", "alu8") and k in ("probe", "block")
        case = r["case"]
        run = int(path.stem.rsplit("-", 1)[-1])
        label = case if k == "block" else k
        assert path.stem == f"{label}-{arm}-{run}" and 1 <= run <= (3 if label in ("1025", "1025-1032") else 1)
        if k == "block":
            check_sha(r)
            if arm in JOINT:
                assert r["sha256_rows_by_air"] == cases[arm, k, case]["sha256_rows_by_air"]
        if k == "reuse":
            alt = r["reuse"]
            assert alt["vm_commit"] == vm[arm] and alt["rdoge_program"] == programs[arm, "block"]
            assert (alt["n"], alt["r"], alt["p"]) == (16, 2, 2)
            header = bytes(range(80))
            assert r["pvs"] == hashlib.scrypt(header, salt=header, n=16, r=2, p=2, dklen=32).hex()
        else:
            original = cases[arm, k, case] if arm in JOINT else control[arm, case]
            for key in ("program_sha256", "elf", "pvs", "statement", "segments",
                        "insns", "cells", "rows"):
                assert r[key] == original[key], (path, key)
        logged = path.with_suffix(".log").read_text()
        peak = re.search(r"(\d+) +peak memory footprint", logged)
        r["peak_gib"] = int(peak[1]) / 2**30 if peak else None
        samples[case if k == "block" else k, arm].append(r)
    for arm, r in trees.items():
        segment, = samples["1034384", arm]
        assert r["segment"] == segment["output_id"] and r["key_sha256"] == segment["key_sha256"]
    return samples, trees


def summarize(samples):
    out = []
    for (case, arm), runs in sorted(samples.items()):
        first = runs[0]
        times = [r["prove_s"] for r in runs]
        peak = [r["peak_gib"] for r in runs if r["peak_gib"]]
        median = statistics.median
        def phase(name):
            return median(sum(r["phases_s"][name]) for r in runs)
        raw = first.get("sha256_rows_by_air")
        assert all(r.get("sha256_rows_by_air") == raw for r in runs)
        padded = sum(map(padded_height, raw or []))
        out.append(dict(case=case, arm=arm, runs=len(runs), insns=first["insns"],
                        sha_active_rows=sum(map(sum, raw)) if raw else None,
                        sha_padded_rows=padded if raw else None,
                        cells=first["cells"], segments=len(first["segments"]),
                        prove_s=median(times), min_s=min(times), max_s=max(times),
                        app_s=phase("app"), aggregate_s=phase("aggregate"),
                        first_agg_s=median(r["phases_s"]["aggregate"][0] for r in runs),
                        verify_ms=median(r["verify_s"]*1000 for r in runs),
                        max_peak_gib=max(peak, default=None)))
    return out


def emit(path, rows):
    with path.open("w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path, nargs="?", default=REF / "joint")
    p.add_argument("--meter-only", action="store_true")
    p.add_argument("--sweep", action="store_true")
    record_mode = p.add_mutually_exclusive_group()
    record_mode.add_argument("--complete", action="store_true")
    record_mode.add_argument("--partial", action="store_true", help="ignore a live run with no output yet")
    args = p.parse_args()
    folder = args.folder
    layouts = JOINT if args.complete else tuple(arm for arm in JOINT
                                                if (folder / f"{arm}-block.jsonl").is_file())
    assert layouts, "missing block meter records"
    cases, vm, programs = verify_ledger(folder, sweep=args.sweep or args.complete, layouts=layouts)
    print(f"Checked {len(cases)} execution records and {len(vm)} distinct VM commitments.")
    if {"fused", "unified"}.issubset(layouts):
        compare_sha(folder, cases)
    if args.meter_only:
        return
    samples, trees = verify_timings(folder, cases, vm, programs, partial=args.partial)
    if args.complete:
        for k in (*KERNELS, "reuse", "1025", "1025-1032", "1025-1088", "1034384"):
            for arm in (*JOINT, "full", "alu8") if k in ("probe", "1025", "1025-1032", "1025-1088", "1034384") else JOINT:
                assert len(samples[k, arm]) == (3 if k in ("1025", "1025-1032") else 1), (k, arm)
        assert set(trees) == set(JOINT) and sum(map(len, samples.values())) == 70
    timing = summarize(samples)
    # Compare the same scrypt and non-scrypt SHA-256 workload. Summing
    # rounded-up heights across segments can produce a different total.
    hashes = {}
    for item in timing:
        if item["sha_active_rows"] is not None:
            assert hashes.setdefault(item["case"], item["sha_active_rows"]) == item["sha_active_rows"]
    print(f"Checked {sum(r['runs'] for r in timing)} proving runs and {len(trees)} anchored trees.")
    if timing:
        emit(folder / "summary.csv", timing)
    if args.sweep or args.complete:
        reference = {r["blocks"]: r for r in rows(REF / "sweep/full.jsonl")}
        curves = []
        for n in SIZES:
            line = {"blocks": n, "full": len(reference[n]["segments"])}
            for arm in layouts:
                line[arm] = len(cases[arm, "block", f"1025-{1024+n}"]["segments"])
            curves.append(line)
        emit(folder / "sweep.csv", curves)
    data = {"vm": vm, "timings": timing, "trees": trees}
    (folder / "summary.json").write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
