#!/usr/bin/env python3
"""Generate the self-contained benchmark viewer from validated measurements."""
import csv
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
folder = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "results"
summary = json.loads((folder / "summary.json").read_text())
rows = {}
for row in summary["cases"]:
    rows.setdefault(row["case"], {})[row["arm"]] = [
        row["segments"], round(row["cells"]/1e6, 3), row["insns"],
        round(row["prove_s"], 3) if row["runs"] else None, row["runs"],
        round(row["min_s"], 3) if row["runs"] else None,
        round(row["max_s"], 3) if row["runs"] else None,
    ]
# Anchored totals include the measured bootstrap wrapper and final join.
for arm, tree in summary["trees"].items():
    block = next(r for r in summary["cases"] if r["arm"] == arm and r["case"] == "1034384")
    assert block["runs"] == 1
    times = [tree["wrap"]["prove_s"], block["prove_s"], tree["join"]["prove_s"]]
    rows.setdefault("tree", {})[arm] = [None, None, None, sum(times), 1, None, None, times]

# Optional measurements across the full range of early prefix sizes.
prefixes = {}
if (folder / "sweep.csv").is_file():
    with (folder / "sweep.csv").open() as source:
        for row in csv.DictReader(source):
            n = int(row.pop("blocks"))
            row.pop("history")
            prefixes[n] = {arm: int(value) for arm, value in row.items()}

template = (root / "scripts" / "chart.html").read_text()
html = template.replace("/*DATA*/{}", json.dumps(rows, separators=(",", ":")))
html = html.replace("/*SWEEP*/{}", json.dumps(prefixes, separators=(",", ":")))
(folder / "report.html").write_text(html)
