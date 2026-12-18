"""把完整引擎扫描结果应用到本次新黑样本的 split/canonical。"""
from __future__ import annotations

import csv
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
CANON = ROOT / "data/corpus/manifest_black_all.csv"
STD = ROOT / "data/corpus/manifest_black_standard_20261205.csv"


def main() -> int:
    results = {}
    for line in (ROOT / "data/reports/full_scan_new_black.jsonl").open(encoding="utf-8", errors="replace"):
        try: d = json.loads(line); results[d["sha256"]] = d
        except Exception: pass
    rows = list(csv.DictReader(SPLIT.open(encoding="utf-8")))
    new_rows = [r for r in rows if r["label"] == "black" and
                ("ingest_black" in (r.get("source") or "").lower() or "cnn_black" in (r.get("source") or "").lower())]
    changed = moved = 0
    desired_map = {}
    for r in new_rows:
        res = results.get(r["sha256"].lower(), {})
        v = res.get("verdict")
        if v == "malicious":
            dest = "test"
        elif v in ("suspicious", "clean"):
            dest = r["split"] if r["split"] in ("train", "val") else "train"
        else:
            dest = r["split"]
        desired_map[r["sha256"].lower()] = dest
        if dest != r["split"]:
            old = Path(r["path"]); target = None
            if old.is_symlink():
                target = os.readlink(old)
            if target is None:
                dest_dir = DATASET / dest / "black"; dest_dir.mkdir(parents=True, exist_ok=True)
                new = dest_dir / old.name
                try:
                    if old.is_file(): os.link(old, new)
                    else: continue
                except Exception: continue
            else:
                dest_dir = DATASET / dest / "black"; dest_dir.mkdir(parents=True, exist_ok=True)
                new = dest_dir / old.name
                try:
                    os.symlink(target, new)
                    old.unlink()
                except Exception: continue
            r["split"] = dest; r["path"] = str(new); changed += 1
        moved += 1
    with SPLIT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writeheader(); w.writerows(rows)
    new_hash = {r["sha256"].lower() for r in new_rows}
    test_hash = {s for s, d in desired_map.items() if d == "test"}
    train_hash = {s for s, d in desired_map.items() if d in ("train", "val")}
    canon = list(csv.DictReader(CANON.open(encoding="utf-8")))
    before = len(canon)
    canon = [r for r in canon if not (r["sha256"].lower() in new_hash and r["sha256"].lower() in test_hash)]
    have = {r["sha256"].lower() for r in canon}
    add = []
    for r in new_rows:
        s = r["sha256"].lower()
        if s in train_hash and s not in have:
            add.append({"sha256": r["sha256"], "label": 1, "size": 0, "family": r["family"],
                        "kind": "file", "locator": r["path"], "bucket": "black",
                        "origin": "full_scan_black_20261205"})
            have.add(s)
    canon.extend(add)
    with CANON.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"]); w.writeheader(); w.writerows(canon)
    std_rows = [{"sha256": r["sha256"], "label": 1, "size": 0, "family": r["family"], "kind": "file",
                 "locator": r["path"], "bucket": "black", "origin": "full_scan_black_20261205"}
                for r in new_rows if r["sha256"].lower() in train_hash]
    with STD.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"]); w.writeheader(); w.writerows(std_rows)
    print(json.dumps({"new": len(new_rows), "moved": changed, "canon_before": before,
                      "canon_after": len(canon), "added": len(add), "test": len(test_hash),
                      "train_val": len(train_hash)}, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
