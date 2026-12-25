#!/usr/bin/env python3
"""Replay one or more Mimi builds over a directory of package archives (static only).

The same harness serves the benign side and the malicious side of an evaluation, so both are
measured under identical conditions. It reads archives that are ALREADY on local disk: it never
downloads, installs, imports or executes anything, and it opens no network connection.

    python tools/replay_archives.py ARCHIVE_DIR --label benign \
        --versions stable=old/mimi.py candidate=mimi.py --baseline stable --out results.json

Optional manifest (JSON list of {"filename", "sha256", "size"}): an archive that is absent is
reported MISSING and one whose bytes differ is reported HASH_MISMATCH. Neither is ever counted
as clean. Every package ends in exactly one of: CLEAN, ALERT, ABSTAIN, ERROR (crash, timeout,
unreadable output), NOT_SCANNED (MISSING, HASH_MISMATCH, or an archive the safe extractor
rejected).

Every rate is computed over ALL listed packages. A package that could not be scanned stays in
the denominator and is reported in its own column; it is never dropped and never counted as
detected or as clean. Coverage is three-valued: complete, incomplete, or unknown (a build or
mode that does not report coverage is "unknown", not "complete").

For --label malicious run this only inside an isolated, disposable, offline machine that you
are authorized to use for malware research. See tools/PROTOCOL_blind_test.md.
"""
import argparse
import collections
import concurrent.futures as cf
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

VERDICTS = ("CLEAN", "ALERT", "ABSTAIN", "ERROR")
REVIEW_PREFIXES = (
    "coverage_", "manifest_", "unresolved_", "content_type_mismatch", "doc_referenced_as_code", "ambiguous_",
    "javascript_dynamic_evaluation", "shell_dynamic_evaluation", "mandatory_install_action_review",
    "build_requires_", "build_config_", "setup_cfg_", "dependency_direct_reference", "install_time_command",
    "setup_keyword", "analysis_error", "gate_floor", "build_hook_declared", "history_",
)


def coverage_state(units) -> str:
    """complete only if every unit says True; incomplete if any says False; otherwise unknown."""
    vals = [u.get("coverage_complete") for u in units]
    if any(v is False for v in vals):
        return "incomplete"
    if vals and all(v is True for v in vals):
        return "complete"
    return "unknown"


def safe_extract(src: Path, dst: Path) -> None:
    """Extract regular files only, as data. Any unsafe or non-regular member rejects the archive."""
    total = 0
    count = 0
    seen = set()

    def put(name, size, fh):
        nonlocal total, count
        p = PurePosixPath(name)
        if not p.parts or p.is_absolute() or ".." in p.parts or "\\" in name or ":" in name or name in seen:
            raise ValueError("unsafe or duplicate member")
        if size > 100_000_000 or total + size > 500_000_000 or count >= 20000:
            raise ValueError("extraction budget")
        seen.add(name)
        total += size
        count += 1
        target = dst.joinpath(*p.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "xb") as out:
            data = fh.read(size + 1)
            if len(data) != size:
                raise ValueError("member size mismatch")
            out.write(data)

    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as z:
            for m in z.infolist():
                if m.is_dir():
                    continue
                if ((m.external_attr >> 16) & 0o170000) not in (0, 0o100000):
                    raise ValueError("unsupported member")
                with z.open(m) as fh:
                    put(m.filename, m.file_size, fh)
    else:
        with tarfile.open(src, "r:*") as z:
            for m in z:
                if m.isdir():
                    continue
                if not m.isfile():
                    raise ValueError("unsupported member")
                with z.extractfile(m) as fh:
                    put(m.name, m.size, fh)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archives", type=Path)
    ap.add_argument("--versions", nargs="+", required=True, metavar="NAME=PATH")
    ap.add_argument("--modes", nargs="+", default=["guard"], choices=("guard", "scan"))
    ap.add_argument("--label", choices=("benign", "malicious", "unlabeled"), default="unlabeled")
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--baseline", default="", help="version name to pair the others against")
    ap.add_argument("--timeout", type=float, default=50.0)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--out", type=Path, default=Path("replay_results.json"))
    args = ap.parse_args()
    versions = dict(v.split("=", 1) for v in args.versions)
    expected = None
    if args.manifest:
        expected = {e["filename"]: e for e in json.loads(args.manifest.read_text(encoding="utf-8"))}
    names = sorted(expected) if expected is not None else sorted(
        p.name for p in args.archives.iterdir() if p.is_file() and not p.name.startswith("."))

    def one(name):
        row = {"name": name, "label": args.label}
        src = args.archives / name
        if not src.is_file():
            return {**row, "status": "MISSING"}
        data = src.read_bytes()
        row["sha256"] = hashlib.sha256(data).hexdigest()
        if expected is not None and (row["sha256"] != expected[name].get("sha256") or len(data) != expected[name].get("size", len(data))):
            return {**row, "status": "HASH_MISMATCH"}
        with tempfile.TemporaryDirectory(prefix="mimi-replay-") as tmp:
            sample = Path(tmp) / "sample"
            sample.mkdir()
            try:
                safe_extract(src, sample)
            except Exception as exc:
                shutil.rmtree(sample, ignore_errors=True)
                return {**row, "status": "ERROR", "error": "extract:" + type(exc).__name__}
            row["status"] = "SCANNED"
            for vname, cli in versions.items():
                for mode in args.modes:
                    t0 = time.monotonic()
                    key = f"{vname}/{mode}"
                    try:
                        p = subprocess.run(
                            [sys.executable, "-I", cli, mode, str(sample), "--format", "json", "--ai-triage", "none"],
                            capture_output=True, timeout=args.timeout, stdin=subprocess.DEVNULL, check=False)
                        try:
                            rep = json.loads(p.stdout.decode("utf-8", errors="replace"))
                            reasons = [str(r) for e in rep["results"] for r in e.get("reasons", [])]
                            evidence = sorted(r for r in reasons if not r.startswith(REVIEW_PREFIXES))
                            row[key] = {
                                "verdict": rep["overall_verdict"], "exit": p.returncode,
                                "coverage": coverage_state(rep["results"]),
                                "reason_categories": sorted({r.split(":")[0] for r in reasons}),
                                "evidence_reasons": evidence[:80],
                                "other_reasons": sorted(r for r in reasons if r.startswith(REVIEW_PREFIXES))[:40],
                            }
                        except Exception:
                            row[key] = {"verdict": "ERROR", "exit": p.returncode, "error": "no_json_output"}
                    except subprocess.TimeoutExpired:
                        row[key] = {"verdict": "ERROR", "exit": None, "error": "timeout"}
                    row[key]["seconds"] = round(time.monotonic() - t0, 3)
        return row

    with cf.ThreadPoolExecutor(max_workers=max(1, min(args.workers, 8))) as ex:
        rows = list(ex.map(one, names))

    total = len(rows)  # the denominator of every rate: all listed packages, scanned or not
    scanned = [r for r in rows if r["status"] == "SCANNED"]
    summary = {
        "label": args.label, "packages_listed": total, "packages_scanned": len(scanned),
        "not_scanned": dict(collections.Counter(
            (r["status"] if r["status"] != "ERROR" else "EXTRACT_REJECTED") for r in rows if r["status"] != "SCANNED")),
        "denominator_of_all_rates": total,
    }
    for vname in versions:
        for mode in args.modes:
            key = f"{vname}/{mode}"
            c = collections.Counter(r[key]["verdict"] for r in scanned)
            s = {v: c.get(v, 0) for v in VERDICTS}
            s["NOT_SCANNED"] = total - len(scanned)
            assert sum(s.values()) == total
            s["timeouts"] = sum(r[key].get("error") == "timeout" for r in scanned)
            cov = collections.Counter(r[key].get("coverage", "unknown") for r in scanned if r[key]["verdict"] != "ERROR")
            s["coverage_complete"] = cov.get("complete", 0)
            s["coverage_incomplete"] = cov.get("incomplete", 0)
            s["coverage_unknown"] = total - s["coverage_complete"] - s["coverage_incomplete"]
            n = total or 1
            if args.label == "benign":       # a benign package that alerts is a false positive
                s["false_positive_rate"] = round(s["ALERT"] / n, 4)
                s["cleared_rate"] = round(s["CLEAN"] / n, 4)
                s["refused_failed_or_not_scanned_rate"] = round((s["ABSTAIN"] + s["ERROR"] + s["NOT_SCANNED"]) / n, 4)
            elif args.label == "malicious":  # a malicious package reported CLEAN is a miss
                s["detected_rate"] = round(s["ALERT"] / n, 4)
                s["missed_rate"] = round(s["CLEAN"] / n, 4)
                s["refused_failed_or_not_scanned_rate"] = round((s["ABSTAIN"] + s["ERROR"] + s["NOT_SCANNED"]) / n, 4)
            summary[key] = s
            if args.baseline and vname != args.baseline:
                bkey = f"{args.baseline}/{mode}"
                pairs = collections.Counter(r[bkey]["verdict"] + " -> " + r[key]["verdict"] for r in scanned)
                if total - len(scanned):
                    pairs["NOT_SCANNED -> NOT_SCANNED"] = total - len(scanned)
                summary[f"{bkey} -> {key}"] = dict(sorted(pairs.items()))
    out = {
        "versions": {v: hashlib.sha256(Path(c).read_bytes()).hexdigest() for v, c in versions.items()},
        "timeout_seconds": args.timeout, "summary": summary, "results": rows,
    }
    args.out.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
