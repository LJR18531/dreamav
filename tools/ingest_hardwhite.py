"""hardwhite 误报样本按新标准入库。白 ground truth：
- 引擎 suspicious/malicious -> train/val/white
- 引擎 clean -> test/white
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dreamav.scan.engine import ScanEngine  # noqa: E402

SRC = ROOT / "exe/white/hardwhite"
DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
WHITE_TRAIN = ROOT / "data/corpus/manifest_white_standard_20261205.csv"
INGEST = ROOT / "data/reports/ingest_hardwhite_20261205.csv"
REPORT = ROOT / "data/reports/ingest_hardwhite_20261205.json"


def main() -> int:
    white = set(); black = set()
    for f in ("manifest_white_all.csv", "manifest_black_all.csv"):
        p = ROOT / "data/corpus" / f
        if p.exists():
            for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
                s = (r.get("sha256") or "").lower()
                if len(s) == 64: (black if str(r.get("label")) == "1" else white).add(s)
    seen = set(white) | set(black); engine = ScanEngine(); rng = random.Random(20261205)
    rows = []; train = []; st = {"files": 0, "pe": 0, "known": 0, "clean_test": 0,
                                "suspicious_train": 0, "malicious_train": 0, "skipped": 0}
    for p in sorted(SRC.iterdir()):
        if not p.is_file(): continue
        st["files"] += 1
        try:
            data = p.read_bytes()
        except Exception: st["skipped"] += 1; continue
        if not data.startswith(b"MZ"): st["skipped"] += 1; continue
        sha = hashlib.sha256(data).hexdigest(); st["pe"] += 1
        if sha in seen: st["known"] += 1; continue
        try: verdict = engine.scan_file(p).verdict.value
        except Exception: st["skipped"] += 1; continue
        split = "test" if verdict == "clean" else ("train" if rng.random() < .8 else "val")
        if split == "test": st["clean_test"] += 1
        elif verdict == "suspicious": st["suspicious_train"] += 1
        else: st["malicious_train"] += 1
        d = DATASET / split / "white"; d.mkdir(parents=True, exist_ok=True)
        dst = d / f"{sha}{p.suffix.lower() or '.bin'}"
        if not dst.exists():
            try: os.link(p, dst)
            except Exception:
                try: os.symlink(str(p.resolve()), dst)
                except Exception: st["skipped"] += 1; continue
        row = {"split": split, "label": "white", "sha256": sha, "family": "benign",
               "bucket": "third_exe" if p.suffix.lower() == ".exe" else "third_dll",
               "path": str(dst), "source": str(p)}
        rows.append(row); seen.add(sha)
        if split != "test":
            train.append({"sha256": sha, "label": 0, "size": len(data), "family": "benign",
                          "kind": "file", "locator": str(dst), "bucket": row["bucket"],
                          "origin": "hardwhite_standard_20261205"})
    if rows:
        with SPLIT.open("a", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writerows(rows)
    if train:
        with WHITE_TRAIN.open("a", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"])
            if WHITE_TRAIN.stat().st_size == 0: w.writeheader()
            w.writerows(train)
    with INGEST.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writeheader(); w.writerows(rows)
    REPORT.write_text(json.dumps(st, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(st, ensure_ascii=False, indent=2)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
