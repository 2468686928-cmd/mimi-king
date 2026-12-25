#!/usr/bin/env python3
"""Cross-platform consistency check for the strict gate (static only).

Builds the inert fixtures of tools/fixtures.py in a temporary directory, runs `mimi.py guard`
on each and prints, per case: expected verdict, actual verdict, exit code and the categories
of the reasons. Two fingerprints are printed:

  portable  cases that need no links, named pipes or optional parsers; this value must be the
            same on Windows, Linux and macOS for the same mimi.py AND the same Python minor
            version. Across Python versions one reason category is known to differ (verdicts do
            not): before 3.13 the standard configparser raises AttributeError on a setup.cfg key
            without a value that is continued on an indented line, and the file is then reported
            as build_config_unrecognized instead of setup_cfg_unrecognized.
  full      every case that could be built on this machine

Run it on each platform and compare the `portable` line:

    python tools/consistency_fingerprint.py                 # this checkout's mimi.py
    python tools/consistency_fingerprint.py --mimi other/mimi.py --json out.json

Exit status: 0 when every built case answered with a verdict and a matching exit code,
1 when the tool crashed, produced no JSON, or verdict and exit code disagreed.
"""
import argparse
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402

EXIT = {"CLEAN": 0, "ALERT": 2, "ABSTAIN": 3, "ERROR": 4}


def run(mimi, target, timeout):
    cmd = [sys.executable, "-I", str(mimi), "guard", str(target), "--format", "json", "--ai-triage", "none"]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"verdict": "NO_RESULT", "exit": None, "categories": ["harness_timeout"]}
    try:
        report = json.loads(p.stdout.decode("utf-8", errors="replace"))
        entry = report["results"][0] if report["results"] else {}
        cats = sorted({str(r).split(":")[0] for r in entry.get("reasons", [])})
        return {"verdict": report["overall_verdict"], "exit": p.returncode, "categories": cats}
    except Exception:
        return {"verdict": "NO_RESULT", "exit": p.returncode, "categories": ["no_json_output"]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mimi", default=str(Path(__file__).resolve().parents[1] / "mimi.py"))
    ap.add_argument("--json", default="")
    ap.add_argument("--timeout", type=float, default=300.0)
    args = ap.parse_args()
    mimi = Path(args.mimi).resolve()
    rows = {}
    with tempfile.TemporaryDirectory(prefix="mimi-fixtures-") as tmp:
        status = fixtures.build(tmp)
        for name in fixtures.CASES:
            expect, needs = fixtures.CASES[name][0], fixtures.CASES[name][1]
            if status[name] != "built":
                rows[name] = {"expect": expect, "needs": needs, "verdict": "SKIPPED", "exit": None, "categories": [status[name]]}
                continue
            rows[name] = {"expect": expect, "needs": needs, **run(mimi, Path(tmp) / name, args.timeout)}
    bad = 0
    print(f"{'case':34s} {'expect':8s} {'actual':9s} exit  reason categories")
    for name, r in rows.items():
        consistent = r["verdict"] == "SKIPPED" or (r["verdict"] in EXIT and r["exit"] == EXIT[r["verdict"]])
        bad += not consistent
        mark = " " if r["verdict"] in (r["expect"], "SKIPPED") else "*"
        print(f"{name:34s} {r['expect']:8s} {r['verdict']:9s} {str(r['exit']):4s} {mark} {', '.join(r['categories'])}")

    def digest(keep):
        canon = [[n, r["verdict"], r["exit"], r["categories"]] for n, r in sorted(rows.items()) if keep(r)]
        return hashlib.sha256(json.dumps(canon, separators=(",", ":")).encode()).hexdigest()

    built = [r for r in rows.values() if r["verdict"] != "SKIPPED"]
    differ = sorted(n for n, r in rows.items() if r["verdict"] not in (r["expect"], "SKIPPED"))
    summary = {
        "mimi_sha256": hashlib.sha256(mimi.read_bytes()).hexdigest(),
        "python": platform.python_version(), "platform": platform.platform(),
        "cases": len(rows), "built": len(built), "skipped": len(rows) - len(built),
        "matches_expectation": sum(r["verdict"] == r["expect"] for r in built),
        "differs_from_expectation": differ,
        "verdict_counts": {v: sum(r["verdict"] == v for r in built) for v in ("CLEAN", "ALERT", "ABSTAIN", "ERROR", "NO_RESULT")},
        "portable": digest(lambda r: not r["needs"]),
        "full": digest(lambda r: r["verdict"] != "SKIPPED"),
    }
    print()
    for k, v in summary.items():
        print(f"{k:24s} {v}")
    print("(* = differs from the stated expectation; see the candidate notes for open findings)")
    if args.json:
        Path(args.json).write_text(json.dumps({"summary": summary, "cases": rows}, indent=1), encoding="utf-8")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
