import csv, json, os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
CANON = ROOT / "data/corpus/manifest_black_all.csv"
STD = ROOT / "data/corpus/manifest_black_standard_20261205.csv"
res = {}
for line in (ROOT / "data/reports/full_scan_new_black.jsonl").open(encoding="utf-8", errors="replace"):
    try:
        d = json.loads(line); res[d["sha256"]] = d
    except Exception:
        pass
rows = list(csv.DictReader(SPLIT.open(encoding="utf-8")))
fixed = 0
for r in rows:
    if r["label"] != "black" or not ("ingest_black" in (r.get("source") or "").lower()
                                     or "cnn_black" in (r.get("source") or "").lower()):
        continue
    v = res.get(r["sha256"].lower(), {}).get("verdict")
    if v == "malicious":
        dest = "test"
    elif v in ("suspicious", "clean"):
        dest = r["split"] if r["split"] in ("train", "val") else "train"
    else:
        continue
    if dest == r["split"]:
        continue
    old = Path(r["path"])
    ddir = DATASET / dest / "black"; ddir.mkdir(parents=True, exist_ok=True)
    dst = ddir / old.name
    try:
        # Path.exists() 对 broken symlink 返回 False；必须用 lexists，否则
        # os.symlink 会因“目标项已存在”失败。
        if os.path.lexists(dst):
            try:
                dst.unlink()
            except Exception:
                pass
        if old.is_symlink():
            target = os.readlink(old)
            os.symlink(target, dst)
            old.unlink()
        elif old.is_file():
            os.link(old, dst)
            old.unlink()
        else:
            continue
        r["split"] = dest; r["path"] = str(dst); fixed += 1
    except Exception:
        pass
with SPLIT.open("w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writeheader(); w.writerows(rows)

new = [r for r in rows if r["label"] == "black" and ("ingest_black" in (r.get("source") or "").lower()
                                                    or "cnn_black" in (r.get("source") or "").lower())]
new_hash = {r["sha256"].lower() for r in new}
test_hash = {r["sha256"].lower() for r in new if r["split"] == "test"}
train_hash = {r["sha256"].lower() for r in new if r["split"] in ("train", "val")}
canon = list(csv.DictReader(CANON.open(encoding="utf-8")))
canon = [x for x in canon if not (x["sha256"].lower() in new_hash and x["sha256"].lower() in test_hash)]
have = {x["sha256"].lower() for x in canon}
added = 0
for r in new:
    s = r["sha256"].lower()
    if s in train_hash and s not in have:
        canon.append({"sha256": r["sha256"], "label": 1, "size": 0, "family": r["family"],
                      "kind": "file", "locator": r["path"], "bucket": "black",
                      "origin": "full_scan_black_20261205"})
        have.add(s); added += 1
with CANON.open("w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"]); w.writeheader(); w.writerows(canon)
std = [{"sha256": r["sha256"], "label": 1, "size": 0, "family": r["family"], "kind": "file",
        "locator": r["path"], "bucket": "black", "origin": "full_scan_black_20261205"}
       for r in new if r["sha256"].lower() in train_hash]
with STD.open("w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"]); w.writeheader(); w.writerows(std)
print({"fixed": fixed, "new": len(new), "test": len(test_hash), "train_val": len(train_hash),
       "canon": len(canon), "added": added})
