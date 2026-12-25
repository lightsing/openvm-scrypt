#!/usr/bin/env python3
"""Check the prefix sweep, including overlaps with independent fixed-size runs."""
from pathlib import Path
import csv
import sys

from summarize import FIXED_ROWS, KERNEL, identity, records

arms = ("alu4", "salsa", "alu8", "blockmix", "romix", "full", "split")
sizes = list(range(3, 33)) + [64, 128, 256]
root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("results")
table = {n: {} for n in sizes}
statements = {}
histories = {}
hash_counts = {}
full_layout = {}
for arm in arms:
    fixed = {r["case"]: r for r in records(root / f"{arm}-block.jsonl")}
    ref = fixed["37-38"]
    values = records(root / "sweep" / f"{arm}.jsonl")
    assert [r["blocks"] for r in values] == sizes
    for row in values:
        n = row["blocks"]
        case = f"1025-{1024+n}"
        assert row["case"] == case and row["history"] == (66 if n == 256 else 11)
        assert histories.setdefault(n, row["history"]) == row["history"]
        assert row["arm"] == arm and (row["mode"], row["kind"]) == ("meter", "block")
        assert identity(row) == identity(ref) and row["elf"] == ref["elf"]
        assert statements.setdefault(n, row["statement"]) == row["statement"]
        assert sum(row["segments"]) == row["insns"] and row["cells"] > 0
        calls, width = KERNEL[arm]
        trace = [(h, w) for _, name, h, w in row["rows"]
                 if "SalsaAir" in name or "RomixAir" in name or "ScryptStepsAir" in name]
        assert trace == [(FIXED_ROWS.get(arm, calls) * n, width)]
        xor = sum(h for _, name, h, _ in row["rows"] if "BaseAluCoreAir<32, 8>" in name)
        assert xor == {"alu4": 12288, "alu8": 4096}.get(arm, 0) * n
        if arm == "full":
            full_layout[n] = row
        if arm == "split":
            original = full_layout[n]
            assert row["elf"] == original["elf"] and row["insns"] == original["insns"]
            assert identity(row) != identity(original)
            extra = FIXED_ROWS["split"]*KERNEL["split"][1] - FIXED_ROWS["full"]*KERNEL["full"][1]
            assert row["cells"] - original["cells"] == extra * n
        # Both modes have identical SHA-256 work, with different dispatch.
        # N=1024 and r=1 imply exactly 17 compressions per header.
        sha_rows = sum(h for _, name, h, _ in row["rows"]
                       if name == "Sha2BlockHasherVmAir<Sha256Config>")
        assert hash_counts.setdefault(n, sha_rows) == sha_rows
        calls = sum(h for _, name, h, _ in row["rows"] if name == "Sha2MainAir<Sha256Config>")
        assert sha_rows == 17 * (calls + (17*n if arm in ("full", "split") else 0))
        controls = [(h, w) for _, name, h, w in row["rows"] if name == "ControllerAir"]
        assert controls == ([(n, 952)] if arm in ("full", "split") else [])
        if case in fixed:
            for k in ["insns", "cells", "segments", "rows", "statement", "pvs"]:
                assert row[k] == fixed[case][k], (case, arm, k)
        table[n][arm] = len(row["segments"])
with (root / "sweep.csv").open("w", newline="") as out:
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["blocks", "history", *arms])
    writer.writerows([n, histories[n], *(table[n][a] for a in arms)] for n in sizes)
print("Verified", len(sizes)*len(arms), "matching prefix measurements.")
for arm in ("blockmix", "romix", "full", "split", "alu4", "salsa"):
    print(arm, "uses fewer segments than alu8 for",
          [n for n in sizes if table[n][arm] < table[n]["alu8"]])
