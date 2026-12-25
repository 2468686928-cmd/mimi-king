#!/usr/bin/env python3
"""One blind pass over a directory of archives with one frozen scanner build. Static only: each archive is unpacked with the
replay tool's own extractor and read; nothing in it is installed or run.

For each archive the scanner is run twice with its default time budget:
  pass 1  default options            -> the verdict of record ("main")
  pass 2  --second-opinion           -> the second opinion ("second"), and the verdict again as a cross-check ("main_on")

  python3 -I blind_run.py --replay tools/replay_archives.py --mimi mimi.py --archives DIR --out OUT.json [--workers N]
"""
import argparse, hashlib, importlib.util, json, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--replay", type=Path, required=True); ap.add_argument("--mimi", type=Path, required=True)
ap.add_argument("--archives", type=Path, required=True); ap.add_argument("--out", type=Path, required=True)
ap.add_argument("--timeout", type=int, default=400); ap.add_argument("--workers", type=int, default=2)
ap.add_argument("--main-only", action="store_true", help="pass 1 only")
a = ap.parse_args()
spec = importlib.util.spec_from_file_location("replay_archives", str(a.replay.resolve())); ra = importlib.util.module_from_spec(spec); spec.loader.exec_module(ra)
names = sorted(p.name for p in a.archives.iterdir() if p.is_file())
LR = {"CLEAN": 0, "ABSTAIN": 1, "ERROR": 2, "ALERT": 3}


def run(sample, extra):
    t0 = time.monotonic()
    try:
        p = subprocess.run([sys.executable, "-I", str(a.mimi.resolve()), "guard", str(sample), "--format", "json", "--ai-triage", "none"] + extra,
                           capture_output=True, timeout=a.timeout, stdin=subprocess.DEVNULL, check=False)
        rep = json.loads(p.stdout.decode("utf-8", errors="replace"))
    except subprocess.TimeoutExpired:
        return {"status": "TIMEOUT", "seconds": round(time.monotonic() - t0, 1)}
    except Exception as exc:
        return {"status": "NO_JSON:" + type(exc).__name__, "seconds": round(time.monotonic() - t0, 1)}
    units = rep.get("results", [])
    row = {"status": "SCANNED", "verdict": rep.get("overall_verdict"), "exit": p.returncode, "seconds": round(time.monotonic() - t0, 1),
           "units": len(units), "reason_categories": sorted({str(r).split(":")[0] for u in units for r in u.get("reasons", [])})}
    sos = [u.get("second_opinion") for u in units]
    if any(s is not None for s in sos):
        gates = [str(s.get("gate")) if isinstance(s, dict) and s.get("gate") in LR else "ERROR" for s in sos]
        tops = [t for s in sos if isinstance(s, dict) for t in (s.get("top") or [])[:1]]
        tops.sort(key=lambda t: -LR.get(str(t.get("gate")), 0))
        row["second"] = max(gates, key=lambda g: LR[g]) if gates else "ERROR"
        row["second_chain_gate"] = max([str(s.get("chain_gate")) if isinstance(s, dict) and s.get("chain_gate") in LR else "ERROR" for s in sos] or ["ERROR"], key=lambda g: LR[g])
        row["second_top"] = [{"beats": t.get("beats"), "why": t.get("why"), "gate": t.get("gate"), "facts": t.get("facts")} for t in tops[:1]]
        row["second_incomplete"] = sorted({str(x) for s in sos if isinstance(s, dict) for x in (s.get("incomplete") or [])})
        row["second_errors"] = sum(1 for s in sos if not isinstance(s, dict) or "error" in s)
    return row


def one(name):
    with tempfile.TemporaryDirectory(prefix="mimi-blind-") as tmp:
        sample = Path(tmp) / "sample"; sample.mkdir()
        try:
            ra.safe_extract(a.archives / name, sample)
        except Exception as exc:
            return {"name": name, "status": "EXTRACT:" + type(exc).__name__}
        off = run(sample, []); on = {"status": "SKIPPED"} if a.main_only else run(sample, ["--second-opinion"])
    return {"name": name, "status": off["status"], "main": off.get("verdict"), "main_exit": off.get("exit"), "main_seconds": off.get("seconds"),
            "main_reason_categories": off.get("reason_categories"), "on_status": on["status"], "main_on": on.get("verdict"), "on_seconds": on.get("seconds"),
            "second": on.get("second"), "second_chain_gate": on.get("second_chain_gate"), "second_top": on.get("second_top"),
            "second_incomplete": on.get("second_incomplete"), "second_errors": on.get("second_errors")}


with ThreadPoolExecutor(max_workers=a.workers) as ex:
    rows = list(ex.map(one, names))
out = {"mimi": str(a.mimi), "mimi_sha256": hashlib.sha256(a.mimi.read_bytes()).hexdigest(), "archives": len(names), "results": rows}
a.out.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
print("done", len(rows), "scanned", sum(r.get("status") == "SCANNED" for r in rows))
