"""按新入库标准处理 raw 文件：引擎判恶意/可疑的入训练/验证，判干净的入测试。"""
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

DATASET = ROOT / "data/dataset"
SPLIT = ROOT / "data/reports/dataset_split.csv"
INGEST = ROOT / "data/reports/ingest_20261205.csv"
WHITE_TRAIN = ROOT / "data/corpus/manifest_white_standard_20261205.csv"
REPORT = ROOT / "data/reports/ingest_20261205.json"


def known() -> set[str]:
    out = set()
    for f in ("manifest_white_all.csv", "manifest_black_all.csv"):
        p = ROOT / "data/corpus" / f
        if p.exists():
            for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
                s = (r.get("sha256") or "").lower()
                if len(s) == 64: out.add(s)
    return out


def main() -> int:
    srcs = list((ROOT / "data/raw/ingest_20261205/white").rglob("*"))
    known_set = known(); engine = ScanEngine(); rng = random.Random(20261205)
    rows = []; wrows = []; stats = {"total": 0, "known": 0, "clean_test": 0, "suspicious_train": 0, "malicious_train": 0, "skipped": 0}
    for p in srcs:
        if not p.is_file(): continue
        try:
            data = p.read_bytes()
        except Exception:
            stats["skipped"] += 1; continue
        if not data.startswith(b"MZ"):
            stats["skipped"] += 1; continue
        sha = hashlib.sha256(data).hexdigest(); stats["total"] += 1
        if sha in known_set:
            stats["known"] += 1; continue
        try:
            res = engine.scan_file(p); verdict = res.verdict.value
        except Exception:
            stats["skipped"] += 1; continue
        split = "test" if verdict == "clean" else ("train" if rng.random() < .8 else "val")
        if split == "test": stats["clean_test"] += 1
        elif verdict == "suspicious": stats["suspicious_train"] += 1
        else: stats["malicious_train"] += 1
        dst_dir = DATASET / split / "white"; dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / f"{sha}{p.suffix.lower() or '.bin'}"
        if not dst.exists():
            try:
                if p.drive.upper() == dst.drive.upper(): os.link(p, dst)
                else: os.symlink(str(p.resolve()), dst)
            except Exception:
                try: os.symlink(str(p.resolve()), dst)
                except Exception:
                    stats["skipped"] += 1; continue
        row = {"split": split, "label": "white", "sha256": sha, "family": "benign",
               "bucket": "third_exe" if p.suffix.lower() == ".exe" else "third_dll",
               "path": str(dst), "source": str(p)}
        rows.append(row)
        if split != "test":
            wrows.append({"sha256": sha, "label": 0, "size": len(data), "family": "benign",
                          "kind": "file", "locator": str(dst), "bucket": row["bucket"],
                          "origin": "standard_white_ingest_20261205"})
    if rows:
        with SPLIT.open("a", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writerows(rows)
    if wrows:
        with WHITE_TRAIN.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["sha256","label","size","family","kind","locator","bucket","origin"]); w.writeheader(); w.writerows(wrows)
    with INGEST.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["split","label","sha256","family","bucket","path","source"]); w.writeheader(); w.writerows(rows)
    REPORT.write_text(json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(stats, ensure_ascii=False, indent=2)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
