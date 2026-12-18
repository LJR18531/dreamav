"""入库 2026.11 衰减测试样本；测试结果先记录，再按标准分流。"""
import csv, json, os, random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
CANON = ROOT / "data/corpus/manifest_black_all.csv"
STD = ROOT / "data/corpus/manifest_black_standard_20261205.csv"
res = {}
for line in (ROOT / "data/reports/full_scan_2026.jsonl").open(encoding="utf-8", errors="replace"):
    try:
        d = json.loads(line); res[d["sha256"]] = d
    except Exception:
        pass
cand = json.loads((ROOT / "data/reports/candidates_2026.json").read_text(encoding="utf-8"))
rng = random.Random(20261206); rows = []; train = []
for r in cand:
    d = res[r["sha256"]]; v = d.get("verdict")
    split = "test" if v == "malicious" else ("train" if rng.random() < .8 else "val")
    ddir = DATASET / split / "black"; ddir.mkdir(parents=True, exist_ok=True)
    dst = ddir / f"{r['sha256']}{Path(r['path']).suffix.lower() or '.bin'}"
    if not dst.exists():
        try: os.symlink(str(Path(r['path']).resolve()), dst)
        except Exception: continue
    rows.append({"split": split, "label": "black", "sha256": r["sha256"], "family": r["family"],
                 "bucket": "black", "path": str(dst), "source": r["path"]})
    if split != "test":
        train.append({"sha256": r["sha256"], "label": 1, "size": 0, "family": r["family"],
                      "kind": "file", "locator": str(dst), "bucket": "black",
                      "origin": "decay_2026_black"})
with SPLIT.open("a", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writerows(rows)
have = {x["sha256"].lower() for x in csv.DictReader(CANON.open(encoding="utf-8"))}
with CANON.open("a", newline="", encoding="utf-8") as fh, STD.open("a", newline="", encoding="utf-8") as sf:
    w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"])
    sw = csv.DictWriter(sf, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"])
    if STD.stat().st_size == 0: sw.writeheader()
    for x in train:
        if x["sha256"].lower() in have: continue
        w.writerow(x); sw.writerow(x); have.add(x["sha256"].lower())
print({"candidates": len(cand), "rows": len(rows), "train_val": len(train),
       "test": sum(1 for r in rows if r["split"] == "test")})
