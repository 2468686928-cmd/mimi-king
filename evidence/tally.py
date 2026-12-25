#!/usr/bin/env python3
"""tally.py BENIGN.json MALICIOUS.json [DEV3_REPLAY.json] : counts from the two blind result files, and the grade by the
thresholds fixed in the pre-registration. Reads only the JSON written by blind_run.py (and, optionally, the replay tool's
results for the old versions on the malicious group). Prints markdown."""
import json, sys
from collections import Counter

V = ("ALERT", "ABSTAIN", "ERROR", "CLEAN")


def load(p):
    d = json.load(open(p, encoding="utf-8"))
    return d, d["results"]


def side(rows):
    ok = [r for r in rows if r.get("status") == "SCANNED"]
    c = {"n": len(rows), "scanned": len(ok), "not_scanned": Counter(r.get("status") for r in rows if r.get("status") != "SCANNED"),
         "main": Counter(r.get("main") for r in ok), "second": Counter(r.get("second") for r in ok if r.get("on_status") == "SCANNED"),
         "on_not_scanned": Counter(r.get("on_status") for r in ok if r.get("on_status") != "SCANNED"),
         "main_mismatch": [r["name"] for r in ok if r.get("on_status") == "SCANNED" and r.get("main_on") != r.get("main")],
         "trans": Counter((r.get("main"), r.get("second")) for r in ok if r.get("on_status") == "SCANNED")}
    c["both"] = [r for r in ok if r.get("on_status") == "SCANNED"]
    return c


def table(c, label):
    out = [f"### {label}", "", f"包数 {c['n']}，主判定扫完 {c['scanned']}" + (f"，没扫完：{dict(c['not_scanned'])}" if c["not_scanned"] else "")
           + (f"；带第二意见那一遍没扫完：{dict(c['on_not_scanned'])}" if c["on_not_scanned"] else ""), "",
           "| | ALERT | ABSTAIN | ERROR | CLEAN |", "|---|---|---|---|---|",
           "| 主判定 | " + " | ".join(str(c["main"].get(v, 0)) for v in V) + " |",
           "| 第二意见 | " + " | ".join(str(c["second"].get(v, 0)) for v in V) + " |", "",
           "主判定 → 第二意见（只数两遍都扫完的）：" + "，".join(f"{a}→{b} {n}" for (a, b), n in sorted(c["trans"].items(), key=lambda t: (V.index(t[0][0]) if t[0][0] in V else 9, V.index(t[0][1]) if t[0][1] in V else 9))), ""]
    if c["main_mismatch"]:
        out += [f"两遍的主判定不一致的包（{len(c['main_mismatch'])} 个，应只出在超时上）：见原始 JSON。", ""]
    return out


bd, brows = load(sys.argv[1]); md, mrows = load(sys.argv[2])
b, m = side(brows), side(mrows)
print("\n".join(table(b, "良性新批") + table(m, "恶意 E 组")))
Mb, Sb = b["main"].get("ALERT", 0), b["second"].get("ALERT", 0)
Nb = sum(1 for r in b["both"] if r.get("second") == "ALERT" and r.get("main") != "ALERT")
Me, Se = m["main"].get("ALERT", 0), m["second"].get("ALERT", 0)
K = sum(1 for r in m["both"] if r.get("second") == "ALERT" and r.get("main") == "CLEAN")
lost = sum(1 for r in m["both"] if r.get("main") == "ALERT" and r.get("second") == "CLEAN")
gain = sum(1 for r in m["both"] if r.get("second") == "ALERT" and r.get("main") != "ALERT")
unscanned = (b["n"] - len(b["both"])) + (m["n"] - len(m["both"])) - sum(n for s, n in list(b["not_scanned"].items()) + list(m["not_scanned"].items()) if str(s).startswith("EXTRACT"))
print(f"M_b={Mb} S_b={Sb} N_b={Nb} | M_e={Me} S_e={Se} K={K} | 主判定告警而第二意见放行 {lost}；第二意见告警而主判定没告警 {gain}")
print(f"没扫完（不含解包失败）：{unscanned} / {b['n'] + m['n']}")
half = Sb * 2 <= Mb
if unscanned * 20 > (b["n"] + m["n"]):
    grade = "不评档（没扫完的超过 5%）"
elif half and Nb <= 1 and Se >= Me - 6 and (K >= 2 or Se >= Me):
    grade = "Surprise"
elif half and Nb <= 3 and Se >= Me - 15:
    grade = "平庸"
else:
    grade = "Not surprise"
print("评档：" + grade)
print(f"mimi sha256：良性 {bd.get('mimi_sha256')}；E 组 {md.get('mimi_sha256')}")
if len(sys.argv) > 3:   # the replay tool's results for the old versions: compare dev3 ("rc6" column there) with this run's main verdict
    rep = json.load(open(sys.argv[3], encoding="utf-8"))
    old = {r.get("name"): (r.get("rc6/guard") or {}).get("verdict") for r in rep.get("results", []) if r.get("status", "SCANNED") in ("SCANNED", "OK", None) or r.get("rc6/guard")}
    diff = [(r["name"], old.get(r["name"]), r.get("main")) for r in mrows if r.get("status") == "SCANNED" and r["name"] in old and old[r["name"]] != r.get("main")]
    print(f"rc6 主判定与 dev3 那一列不一致：{len(diff)} 个（共比对 {sum(1 for r in mrows if r['name'] in old)} 个）")
    cats = {r["name"]: r.get("main_reason_categories") or [] for r in mrows}
    for name, o, n in diff[:40]:   # by position only: sample names of a blind group are not printed
        print(f"  - 第 {[x['name'] for x in mrows].index(name)} 号：dev3 {o} → rc6 {n}；rc6 的原因类别里与隐藏字符有关的：{[c for c in cats.get(name, []) if 'unicode' in c or 'zero_width' in c]}")
