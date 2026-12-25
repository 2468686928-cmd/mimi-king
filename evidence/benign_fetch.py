#!/usr/bin/env python3
"""Download the files listed in selection_E.json into ./archives and verify them. Run: python3 -I fetch_E.py
Standard library only. Nothing is opened, unpacked, installed or executed."""
import hashlib, json, os, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ARCH = os.path.join(HERE, "archives")
HOST = "https://files.pythonhosted.org/"

def write_json(name, obj):
    with open(os.path.join(HERE, name), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")

def main():
    with open(os.path.join(HERE, "selection_E.json"), "rb") as f:
        raw = f.read()
    with open(os.path.join(HERE, "selection_E.sha256"), encoding="ascii") as f:
        want = f.read().split()[0]
    if hashlib.sha256(raw).hexdigest() != want:
        sys.exit("selection_E.json does not match selection_E.sha256; stopping")
    sel = json.loads(raw)
    names = [e["filename"] for e in sel]
    if len(set(names)) != len(names) or any(n != os.path.basename(n) or n.startswith(".") or "\\" in n for n in names):
        sys.exit("unsafe or duplicate filename in selection; stopping")
    os.makedirs(ARCH, exist_ok=True)
    if os.listdir(ARCH):
        sys.exit("%s already has files; refusing to run" % ARCH)
    ok, failed = [], []
    for e in sel:
        path = os.path.join(ARCH, e["filename"])
        error = None
        for attempt in range(3):
            digest, size = hashlib.sha256(), 0
            try:
                if not e["url"].startswith(HOST):
                    raise ValueError("unexpected host in url")
                with urllib.request.urlopen(e["url"], timeout=120) as r, open(path, "xb") as out:
                    while True:
                        block = r.read(1 << 16)
                        if not block:
                            break
                        size += len(block)
                        if size > e["size"]:
                            raise ValueError("larger than published size")
                        digest.update(block)
                        out.write(block)
                if digest.hexdigest() != e["sha256"]:
                    raise ValueError("sha256 mismatch: got %s" % digest.hexdigest())
                error = None
                break
            except Exception as exc:
                error = repr(exc)
                if os.path.exists(path):
                    os.remove(path)
                time.sleep(2 ** attempt)
        if error is None:
            ok.append({"filename": e["filename"], "sha256": e["sha256"], "size": size})
        else:
            failed.append({"index": e["index"], "filename": e["filename"], "url": e["url"], "error": error})
        print("%3d %s %s" % (e["index"], "OK  " if error is None else "FAIL", e["filename"]), flush=True)
    write_json("manifest_E.json", ok)
    write_json("fetch_failures_E.json", failed)
    print("verified %d, failed %d" % (len(ok), len(failed)))

if __name__ == "__main__":
    main()
