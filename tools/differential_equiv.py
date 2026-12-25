#!/usr/bin/env python3
"""File-level differential check between two Mimi builds (static only; nothing is executed).

Every scannable file under the given roots is analyzed by the per-file analyzer of both builds in
source-scan (non-strict) context. A difference in alert evidence or sinks is listed, so an edit to
the engine cannot silently change what an existing rule reports. This measures *equivalence on the
files given*; it is not a malware recall measurement.

    python tools/differential_equiv.py --old path/to/old/mimi.py --new mimi.py ROOT [ROOT ...] --out diff.json
"""
import argparse, collections, importlib.util, json, os, sys, warnings
from pathlib import Path

# Review-level reason prefixes of the candidate (kept in step with _REVIEW_PREFIXES in mimi.py).
REVIEW = ("coverage_", "manifest_", "unresolved_", "content_type_mismatch", "doc_referenced_as_code", "ambiguous_",
          "javascript_dynamic_evaluation", "shell_dynamic_evaluation", "mandatory_install_action_review",
          "build_requires_", "build_config_", "setup_cfg_", "dependency_direct_reference", "install_time_command",
          "setup_keyword", "analysis_error", "gate_floor", "build_hook_declared")


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def view(mod, rel, text):
    try:
        fa = mod.UnifiedFileAnalyzer().analyze_file(rel, text)
    except Exception as exc:  # the old build may raise on pathological input
        return {"exc": type(exc).__name__}
    return {
        "strong": bool(fa.has_strong_proof),
        "amb": bool(fa.has_ambiguous_dyn),
        "sinks": sorted(fa.sinks),
        "alerts": sorted({r for r in fa.reasons if not str(r).startswith(REVIEW)}),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", required=True); ap.add_argument("--new", required=True)
    ap.add_argument("roots", nargs="+"); ap.add_argument("--out", default="differential_equiv.json")
    args = ap.parse_args()
    old, new = load(args.old, "mimi_old"), load(args.new, "mimi_new")
    exts, exact, limit = new.SCAN_EXTS, new.SCAN_EXACT_NAMES, new.MAX_FILE_BYTES
    warnings.simplefilter("ignore")  # SyntaxWarning from the scanned sources is not our output
    n = 0; diffs = []; fired = collections.Counter(); exc = collections.Counter(); by_ext = collections.Counter(); sinks = collections.Counter()
    for root in args.roots:
        for dp, dn, fn in os.walk(root, followlinks=False):
            dn.sort()
            for name in sorted(fn):
                fp = Path(dp) / name
                if fp.suffix.lower() not in exts and name not in exact:
                    continue
                try:
                    if fp.is_symlink() or not fp.is_file() or fp.stat().st_size > limit:
                        continue
                    text = fp.read_bytes().decode("utf-8", errors="ignore")
                except OSError:
                    continue
                rel = os.path.relpath(fp, root).replace(os.sep, "/")
                a, b = view(old, rel, text), view(new, rel, text)
                n += 1; by_ext[fp.suffix.lower() or name] += 1
                for r in a.get("alerts", []):
                    fired[r.split(":")[0]] += 1
                sinks.update(a.get("sinks", []))
                if "exc" in a or "exc" in b:
                    exc[(a.get("exc"), b.get("exc"))] += 1
                if a != b:
                    diffs.append({"root": root, "file": rel, "old": a, "new": b})
    kinds = collections.Counter()
    for d in diffs:
        a, b = d["old"], d["new"]
        if "exc" in a or "exc" in b: k = "exception_handling"
        elif a["strong"] and not b["strong"]: k = "alert_removed"
        elif b["strong"] and not a["strong"]: k = "alert_added"
        elif a["alerts"] != b["alerts"]: k = "alert_reasons_changed"
        elif a["sinks"] != b["sinks"]: k = "sinks_changed"
        else: k = "ambiguity_flag_only"
        d["kind"] = k; kinds[k] += 1
    out = {"files_compared": n, "by_type": dict(by_ext.most_common()), "identical": n - len(diffs), "different": len(diffs),
           "difference_kinds": dict(kinds), "exceptions_old_new": {f"{k[0]}->{k[1]}": v for k, v in exc.items()},
           "alert_rules_fired_in_old_build": dict(fired.most_common()), "sinks_seen_in_old_build": dict(sinks.most_common()), "differences": diffs}
    Path(args.out).write_text(json.dumps(out, indent=1))
    print(json.dumps({k: out[k] for k in ("files_compared", "identical", "different", "difference_kinds", "exceptions_old_new")}, indent=1))
    print("alert rules exercised:", dict(fired.most_common()))
    print("sinks exercised:", dict(sinks.most_common()))


if __name__ == "__main__":
    main()
