#!/usr/bin/env python3
"""Summarizes a `cargo llvm-cov report --json --summary-only` file.

Prints a Markdown table of line, region and function coverage per crate and
in total, optionally writes a shields.io endpoint badge, and fails when line
coverage is below the minimum (the ratchet in `.coverage-min`).

    cargo llvm-cov report --json --summary-only --output-path coverage.json
    scripts/coverage.py coverage.json --min "$(cat .coverage-min)" [--badge coverage-badge.json]
"""

import argparse
import json
import sys
from collections import defaultdict

KINDS = ("lines", "regions", "functions")


def crate_of(path: str) -> str:
    parts = path.replace("\\", "/").split("/")
    if "crates" in parts:
        i = parts.index("crates")
        if i + 1 < len(parts):
            return parts[i + 1]
    return "other"


def pct(covered: int, count: int) -> float:
    return 100.0 * covered / count if count else 100.0


def colour(p: float) -> str:
    if p >= 100:
        return "brightgreen"
    if p >= 90:
        return "green"
    if p >= 80:
        return "yellowgreen"
    if p >= 70:
        return "yellow"
    if p >= 60:
        return "orange"
    return "red"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("--min", type=float, default=0.0, help="minimum line coverage in percent")
    ap.add_argument("--badge", help="write a shields.io endpoint JSON for line coverage here")
    a = ap.parse_args()

    data = json.load(open(a.report))["data"][0]
    per = defaultdict(lambda: {k: [0, 0] for k in KINDS})
    for f in data["files"]:
        c = per[crate_of(f["filename"])]
        for k in KINDS:
            c[k][0] += f["summary"][k]["covered"]
            c[k][1] += f["summary"][k]["count"]
    totals = {k: (data["totals"][k]["covered"], data["totals"][k]["count"]) for k in KINDS}
    total_lines = pct(*totals["lines"])

    print("| Crate | Lines | Regions | Functions |")
    print("|---|---:|---:|---:|")
    for name in sorted(per):
        c = per[name]
        cells = " | ".join(f"{pct(*c[k]):.1f}% ({c[k][0]}/{c[k][1]})" for k in KINDS)
        print(f"| `{name}` | {cells} |")
    cells = " | ".join(f"**{pct(*totals[k]):.1f}%** ({totals[k][0]}/{totals[k][1]})" for k in KINDS)
    print(f"| **Total** | {cells} |")
    print()

    if a.badge:
        with open(a.badge, "w") as out:
            json.dump({"schemaVersion": 1, "label": "coverage", "message": f"{total_lines:.1f}%", "color": colour(total_lines)}, out)

    # Two decimals, as printed by cargo llvm-cov, so the ratchet compares what people see.
    if round(total_lines, 2) < a.min:
        print(f"Line coverage {total_lines:.2f}% is below the minimum {a.min:.2f}% (.coverage-min).")
        return 1
    print(f"Line coverage {total_lines:.2f}% (minimum {a.min:.2f}%, `.coverage-min`).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
