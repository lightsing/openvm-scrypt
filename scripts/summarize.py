#!/usr/bin/env python3
"""Validate recorded data and produce a compact CSV plus JSON for the chart."""
import argparse
import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

ARMS = ("base", "sha", "perm4", "alu4", "salsa", "wide", "alu8", "blockmix", "romix", "full", "split")
SAME_ELF = {"alu4": "perm4", "alu8": "wide", "split": "full"}
# Width includes the memory adapter except in the two controller-based designs.
KERNEL = {"salsa": (4096, 1771), "wide": (4096, 1771),
          "blockmix": (2048, 3643), "perm4": (8192, 1067),
          "alu8": (4096, 1771), "alu4": (8192, 1067), "romix": (1, 3672), "full": (1, 3206),
          "split": (1, 1799)}
FIXED_ROWS = {"romix": 2048, "full": 2048, "split": 4096}
FIELDS = ("case", "arm", "blocks", "history", "insns", "cells", "segments",
          "calls", "width", "kernel_rows", "runs", "prove_s", "min_s", "max_s", "verify_ms",
          "app_s", "aggregation_s", "leaf_s", "proof_bytes", "max_rss_gib")


def records(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def identity(row):
    # The first benchmark binary named this hash 'vm'. It commits to the full
    # pair (executable, VM), not just the VM extension set.
    return row["program_sha256"] if "program_sha256" in row else row["vm"]


def validate_meter(path):
    values, cases = {}, {}
    manifest = path / "elf.SHA256SUMS"
    builds = {}
    if manifest.is_file():
        for line in manifest.read_text().splitlines():
            digest, name = line.split()
            builds[Path(name).name] = digest
    for arm in ARMS:
        vector = json.loads((path / f"{arm}-vectors.json").read_text())
        assert vector["arm"] == arm and vector["vectors_checked"] == 41
        for kind in ("probe", "block"):
            for row in records(path / f"{arm}-{kind}.jsonl"):
                assert (row["arm"], row["kind"], row["mode"]) == (arm, kind, "meter")
                if builds:
                    assert builds[f"{kind}-{SAME_ELF.get(arm, arm)}.elf"] == row["elf"]
                label = row["case"]
                if kind == "probe":
                    assert row["elf"] == vector["elf"]
                    assert row["statement"] is None
                    # The digest can be compared directly for a single PoW check.
                    expected = row["pvs"]
                else:
                    # Program-specific seals differ. Compare the complete serialized
                    # consensus Claim, which the harness obtained via native replay.
                    expected = row["statement"]
                assert len(expected) == 64
                assert cases.setdefault(label, expected) == expected, (label, arm, "different result")
                assert sum(row["segments"]) == row["insns"]
                assert len(row["segments"]) > 0
                assert row["cells"] > 0
                chip = [(n, width) for _, name, n, width in row["rows"]
                        if "SalsaAir" in name or "BlockMixAir" in name or "RomixAir" in name
                        or "ScryptStepsAir" in name]
                wide_calls = sum(n for _, name, n, _ in row["rows"] if "BaseAluCoreAir<32, 8>" in name)
                assert wide_calls == {"wide": 4096, "perm4": 12288}.get(SAME_ELF.get(arm, arm), 0) * row["blocks"]
                calls, width = KERNEL.get(arm, (0, 0))
                expected_rows = FIXED_ROWS.get(arm, calls) * row["blocks"]
                assert chip == ([(expected_rows, width)] if calls else []), (arm, label, chip)
                key = (label, arm)
                assert key not in values, key
                values[key] = row
    if (path / "oracle.json").is_file():
        oracle = json.loads((path / "oracle.json").read_text())
        assert oracle["samples"] == 41 and cases["parent"] == oracle["parent_digest"]
    for label in cases:
        for partial, full in SAME_ELF.items():
            assert values[label, partial]["elf"] == values[label, full]["elf"]
            assert identity(values[label, partial]) != identity(values[label, full])
            assert values[label, partial]["insns"] == values[label, full]["insns"]
        refs = [values[label, arm] for arm in ARMS]
        assert len({(r["history"], r["blocks"]) for r in refs}) == 1
        # Only scrypt changes SHA-256 dispatch across these matched tasks.
        def sha_calls(row):
            return sum(n for _, name, n, _ in row["rows"]
                       if "Sha2MainAir<Sha256Config>" in name)
        for row in refs:
            expected = sha_calls(refs[0]) + (0 if row["arm"] == "base" else 17 * row["blocks"])
            extra = 17 * row["blocks"] if row["arm"] in ("full", "split") else 0
            assert sha_calls(row) + extra == expected
            hash_rows = sum(n for _, name, n, _ in row["rows"]
                            if name == "Sha2BlockHasherVmAir<Sha256Config>")
            assert hash_rows == expected * 17, (row["case"], row["arm"], hash_rows, expected)
            controls = [(n, w) for _, name, n, w in row["rows"] if name == "ControllerAir"]
            assert controls == ([(row["blocks"], 952)] if extra else [])
    return values, list(cases)


def timings(path, values):
    groups, joins = defaultdict(list), {}
    resource_file = path / "memory.json"
    memory = json.loads(resource_file.read_text()) if resource_file.is_file() else {}
    for f in sorted((path / "timing").glob("*.jsonl")):
        log = f.with_suffix(".log")
        if log.is_file():
            usage = {}
            for line in log.read_text().splitlines():
                if "maximum resident set size" in line:
                    usage["max_rss_bytes"] = int(line.split()[0])
                if "peak memory footprint" in line:
                    usage["peak_footprint_bytes"] = int(line.split()[0])
            if usage:
                memory[f.name] = usage
        data = records(f)
        assert data, f"empty record in {f}"
        for row in data:
            key = row["case"], row["arm"]
            if row["mode"] == "join":
                assert row["case"] == "1034384" and row["kind"] == "tree"
                assert row["wrap"]["verify_s"] > 0 and row["join"]["verify_s"] > 0
                assert row["wrap"]["children"] == 1 and row["join"]["children"] == 2
                assert identity(row) == identity(values[key])
                joins[row["arm"]] = row
                continue
            assert row["mode"] == "prove"
            ref = values[key]
            for name in ("elf", "cells", "insns", "pvs", "statement", "segments"):
                assert row[name] == ref[name], (f, name, row[name], ref[name])
            assert identity(row) == identity(ref), (f, "program")
            assert row["proof_bytes"] > 0 and row["verify_s"] > 0
            assert row["prove_s"] > 0 and row["phases_s"]["app"]
            assert len(row["phases_s"]["segments"]) == len(row["segments"])
            assert row["phases_s"]["aggregate"]
            row.update(memory.get(f.name, {}))
            groups[key].append(row)
    for arm, row in joins.items():
        assert any(i["key_sha256"] == row["key_sha256"] and
                   i["output_id"] == row["segment"]
                   for i in groups["1034384", arm])
    assert len({v["statement"] for v in joins.values()}) <= 1
    if memory:
        resource_file.write_text(json.dumps(memory, indent=2, sort_keys=True) + "\n")
    return groups, joins


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=Path("results"))
    root = parser.parse_args().folder
    values, labels = validate_meter(root)
    groups, joins = timings(root, values)
    summary = []
    for label in labels:
        for arm in ARMS:
            ref = values[label, arm]
            row = {k: ref[k] for k in ("case", "arm", "blocks", "history", "insns", "cells")}
            row["segments"] = len(ref["segments"])
            calls, width = KERNEL.get(arm, (0, 0))
            row.update(calls=calls * ref["blocks"], width=width,
                       kernel_rows=FIXED_ROWS.get(arm, calls) * ref["blocks"])
            runs = groups[label, arm]
            row["runs"] = len(runs)
            if runs:
                seconds = [r["prove_s"] for r in runs]
                median = statistics.median(seconds)
                row.update(prove_s=median, min_s=min(seconds), max_s=max(seconds),
                           verify_ms=statistics.median(1000*r["verify_s"] for r in runs),
                           proof_bytes=statistics.median(r["proof_bytes"] for r in runs),
                           app_s=statistics.median(sum(r["phases_s"]["app"]) for r in runs),
                           leaf_s=statistics.median(r["phases_s"]["aggregate"][0] for r in runs),
                           aggregation_s=statistics.median(
                               sum(r["phases_s"]["aggregate"]) for r in runs))
                rss = [r["max_rss_bytes"] for r in runs if "max_rss_bytes" in r]
                if rss:
                    row["max_rss_gib"] = round(max(rss) / (1 << 30), 3)
            summary.append(row)
    with (root / "summary.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(summary)
    (root / "summary.json").write_text(json.dumps(
        {"cases": summary, "trees": joins}, ensure_ascii=False, indent=2) + "\n")
    print(f"Matched {len(values)} metering records across {len(labels)} inputs, "
          f"{sum(map(len, groups.values()))} verified proofs and {len(joins)} joined trees.")


if __name__ == "__main__":
    main()
