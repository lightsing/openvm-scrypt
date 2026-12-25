#!/usr/bin/env python3
"""Embed validated heights and proof times in one local, network-free report."""
from pathlib import Path
import argparse
import csv
import json

from joint import REF, ROOT, padded_height, read, rows

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("folder", type=Path, nargs="?", default=REF / "joint")
p.add_argument("--paired", type=Path, help="also show the controlled same-ELF experiment")
args = p.parse_args()
folder = args.folder
by_case = {}
fields = ("prove_s", "app_s", "aggregate_s", "first_agg_s", "min_s", "max_s", "runs",
          "segments", "insns", "sha_padded_rows")


def include(row):
    k = "probe" if row["case"] == "parent" else row["case"]
    profile = row["arm"]
    values = {key: float(row[key]) for key in fields if row.get(key) is not None}
    by_case.setdefault(k, {})[profile] = values


for row in read(folder / "summary.json")["timings"]:
    include(row)
assert by_case
samples = {}
paircost = {}
if args.paired:
    for row in read(args.paired / "summary.json")["timings"]:
        if row["arm"] != "both":
            include(row)
    paircost = {r["case"]: {k: int(v) for k, v in r.items() if k != "case"}
                for r in csv.DictReader((args.paired / "cost.csv").open())}
split = {arm: {r["case"]: r for r in rows(folder / f"{arm}-block.jsonl")}
         for arm in ("fused", "dual", "shared")}
independent = split["fused"]
for r in csv.DictReader((folder / "sha.csv").open()):
    case = r["case"]
    internal, guest = independent[case]["sha256_rows_by_air"]
    a, b = int(r["guest_insns"]), int(r["internal_compressions"])
    g, i = padded_height(guest), padded_height(internal)
    assert g + i == int(r["separate_padded"])
    assert (sum(guest), sum(internal)) == (17*a, 17*b)
    sample = dict(g=a, i=b, gPad=g, iPad=i, pooled=int(r["unified_padded"]),
                  segments=int(r["segments"]))
    for arm, table in split.items():
        left, right = table[case]["sha256_rows_by_air"]
        assert (sum(left), sum(right)) == (17*b, 17*a)
        sample[arm] = [padded_height(right), padded_height(left)]
    if case in paircost:
        c = paircost[case]
        assert c["main_internal"] == a and c["main_guestsha"] == c["total_compressions"] == a+b
        sample.update(outer=c["padded_guestsha"], inner=c["padded_internal"], saving=c["guest_insns_saved"],
                      outerSegments=c["segments_guestsha"], innerSegments=c["segments_internal"])
    samples[case] = sample
    for arm, current in by_case.get(case, {}).items():
        if "sha_padded_rows" not in current:
            continue
        if arm in split:
            assert current["sha_padded_rows"] == sum(sample[arm])
        if arm == "full":
            assert current["sha_padded_rows"] == sum(sample["dual"])
        if arm == "unified":
            assert current["sha_padded_rows"] == sample["pooled"]
assert len(samples) == 12
template = (ROOT / "scripts/joint-chart.html").read_text()
for name, data in (("DATA", by_case), ("SHA", samples)):
    template = template.replace("/*" + name + "*/{}", json.dumps(data, separators=(",", ":")))
(folder / "report.html").write_text(template)
