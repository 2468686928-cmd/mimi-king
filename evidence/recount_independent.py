import json, collections, sys
B = "/home/claude/audit/blindE/blind_benign.json"
E = "/home/claude/audit/blindE/E/run_E/blind_E.json"
OLD = "/home/claude/audit/blindE/E/run_E/malicious_E_results.json"
VERD = ["ALERT", "ABSTAIN", "ERROR", "CLEAN"]
VS = "unicode_variation_smuggle"

def load(p):
    return json.load(open(p, encoding="utf-8"))["results"]

def blind(label, rows, is_E):
    print(f"== {label}")
    print("rows", len(rows))
    print("status SCANNED", sum(r["status"] == "SCANNED" for r in rows))
    print("on_status SCANNED", sum(r["on_status"] == "SCANNED" for r in rows))
    mc = collections.Counter(r["main"] for r in rows)
    sc = collections.Counter(r["second"] for r in rows)
    print("main", {v: mc.get(v, 0) for v in VERD}, "other", {k: v for k, v in mc.items() if k not in VERD})
    print("second", {v: sc.get(v, 0) for v in VERD}, "other", {k: v for k, v in sc.items() if k not in VERD})
    tr = collections.Counter((r["main"], r["second"]) for r in rows)
    for (a, b), n in sorted(tr.items()):
        print(f"  {a}->{b} {n}")
    print("main_on != main", sum(r["main_on"] != r["main"] for r in rows))
    M = mc.get("ALERT", 0); S = sc.get("ALERT", 0)
    N = sum(r["second"] == "ALERT" and r["main"] != "ALERT" for r in rows)
    print("M", M, "S", S, "N", N)
    if is_E:
        K = sum(r["second"] == "ALERT" and r["main"] == "CLEAN" for r in rows)
        L = sum(r["main"] == "ALERT" and r["second"] == "CLEAN" for r in rows)
        print("K", K, "L", L)
    vs = sum(VS in (r.get("main_reason_categories") or []) for r in rows)
    print("unicode_variation_smuggle rows", vs)
    return rows

b = blind("BENIGN", load(B), False)
e = blind("E", load(E), True)

print("== OLD E file")
old = load(OLD)
print("rows", len(old))
emain = {r["name"]: r["main"] for r in e}
for ver in ["rc2", "rc5", "rc6", "dev4"]:
    key = f"{ver}/guard"
    c = collections.Counter()
    missing = 0
    for r in old:
        g = r.get(key)
        if not isinstance(g, dict):
            missing += 1
            c["<none>"] += 1
            continue
        c[g.get("verdict", "<none>")] += 1
    print(key, {v: c.get(v, 0) for v in VERD}, "other", {k: v for k, v in c.items() if k not in VERD}, "missing", missing)
diff = 0
oldmap = {r["name"]: r for r in old}
print("old names", len(oldmap), "E names", len(emain), "name overlap", len(set(oldmap) & set(emain)))
for name, m in emain.items():
    g = oldmap.get(name, {}).get("rc6/guard", {})
    if isinstance(g, dict) and g.get("verdict") != m:
        diff += 1
print("rc6/guard vs E main differences", diff)
