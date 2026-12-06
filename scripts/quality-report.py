#!/usr/bin/env python3
"""Builds the quality report published on the `quality` branch.

Inputs: the coverage summary (`cargo llvm-cov report --json --summary-only`),
the CI jobs' results as JSON (`{"test": "success", ...}`) and the open
code-scanning alerts (`gh api .../code-scanning/alerts?state=open`). Writes
shields.io endpoint badges to `<out>/badges/*.json` and `<out>/QUALITY.md`.

    scripts/quality-report.py --coverage coverage.json --jobs jobs.json \
        --alerts alerts.json --min 83.5 --run-url URL --sha SHA --out quality/
"""

import argparse
import datetime
import json
import os
import subprocess
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))

# CI job -> (badge name, label, what it checks). Order is the report's order.
CHECKS = [
    ("test", "rust-tests", "Rust tests", "unit and HTTP integration tests against Postgres and Redis, run twice (caches off and on); also fmt, clippy `-D warnings` and the OpenAPI check"),
    ("ui", "ui-lint", "UI lint and build", "oxlint (correctness, suspicious, React hooks, jsx-a11y), `tsc`, Vite build and `npm audit`"),
    ("e2e", "e2e", "Browser tests", "Playwright against the built UI and a real server"),
    ("audit", "dependencies", "Dependency checks", "`cargo audit` (RustSec) and `cargo deny` (licences, advisories, sources)"),
    ("kani", "kani", "Kani proofs", "bounded model checking of `oauthz-logic` and `zid`"),
    ("helm", "helm", "Helm chart", "lint, refused combinations, install and upgrade in kind, mTLS with client certificates"),
]


def badge(path: str, label: str, message: str, color: str) -> None:
    with open(path, "w") as f:
        json.dump({"schemaVersion": 1, "label": label, "message": message, "color": color}, f)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--coverage", required=True)
    ap.add_argument("--jobs", required=True)
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--min", type=float, required=True)
    ap.add_argument("--run-url", required=True)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    os.makedirs(os.path.join(a.out, "badges"), exist_ok=True)
    jobs = json.load(open(a.jobs))
    try:
        alerts = json.load(open(a.alerts))
    except (OSError, ValueError):
        alerts = None
    # A failed API call leaves an error object, not a list: report it as unknown.
    known = isinstance(alerts, list)
    alerts = alerts if known else []

    if os.path.exists(a.coverage):
        table = subprocess.run(
            [sys.executable, os.path.join(HERE, "coverage.py"), a.coverage, "--min", "0", "--badge", os.path.join(a.out, "badges", "coverage.json")],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        table = "\n".join(l for l in table.splitlines() if l.startswith("|"))
        t = json.load(open(a.coverage))["data"][0]["totals"]
        coverage = (
            f"Rust line coverage over unit and integration tests: **{t['lines']['percent']:.2f}%** "
            f"(regions {t['regions']['percent']:.2f}%, functions {t['functions']['percent']:.2f}%). "
        )
    else:
        # The tests did not get far enough to produce a report.
        badge(os.path.join(a.out, "badges", "coverage.json"), "coverage", "unknown", "lightgrey")
        table = ""
        coverage = "No coverage report in this run (the tests failed before it). "

    rows = []
    for job, name, label, what in CHECKS:
        result = jobs.get(job, "missing")
        ok = result == "success"
        badge(os.path.join(a.out, "badges", f"{name}.json"), label, "passing" if ok else result, "brightgreen" if ok else "red")
        rows.append(f"| {label} | {'✅ passing' if ok else '❌ ' + result} | {what} |")

    by_tool = Counter(x.get("tool", {}).get("name", "unknown") for x in alerts)
    by_sev = Counter((x.get("rule", {}).get("security_severity_level") or x.get("rule", {}).get("severity") or "none") for x in alerts)
    for tool, label in (("CodeQL", "codeql"), ("Trivy", "trivy")):
        n = by_tool.get(tool, 0)
        if known:
            badge(os.path.join(a.out, "badges", f"{label}.json"), f"{tool} alerts", str(n), "brightgreen" if n == 0 else "orange")
        else:
            badge(os.path.join(a.out, "badges", f"{label}.json"), f"{tool} alerts", "unknown", "lightgrey")

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# oauthz quality report",
        "",
        f"Generated {now} from [`{a.sha[:12]}`](https://github.com/antsecco/oauthz/commit/{a.sha}) on `main` by [this CI run]({a.run_url}).",
        "",
        "## Checks",
        "",
        "| Check | Result | What it covers |",
        "|---|---|---|",
        *rows,
        "",
        "## Code coverage",
        "",
        coverage + f"CI fails below **{a.min:.2f}%** (`.coverage-min`); the target is 100%. "
        f"The HTML report and `lcov.info` are the `coverage` artifact of [the run]({a.run_url}).",
        "",
        table,
        "",
        "## Open code-scanning alerts",
        "",
        (
            "Could not be read in this run."
            if not known
            else f"{len(alerts)} open. By tool: "
            + (", ".join(f"{t} {n}" for t, n in sorted(by_tool.items())) or "none")
            + ". By severity: "
            + (", ".join(f"{s} {n}" for s, n in sorted(by_sev.items())) or "none")
            + "."
        ),
        "",
        "Details: [Security → Code scanning](https://github.com/antsecco/oauthz/security/code-scanning).",
        "",
    ]
    with open(os.path.join(a.out, "QUALITY.md"), "w") as f:
        f.write("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
