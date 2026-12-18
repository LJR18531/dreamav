"""从 v5 严格 4:3:3 清单抽视觉训练子集（12k/类训练 + 10k 测试）。"""
from __future__ import annotations

import csv
import json
import random
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
SRC = CORPUS / "manifest_v5_attention.csv"
OUT = CORPUS / "manifest_vision_v5.csv"
REPORT = ROOT / "data" / "reports" / "vision_v5_manifest.json"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin", "split"]


def read():
    with SRC.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    rng = random.Random(20261128)
    rows = read()
    train = [r for r in rows if r["split"] == "train_pool"]
    test = [r for r in rows if r["split"] == "fixed_test"]
    out = []
    out += [r for r in test if int(r["label"]) == 1]
    out += [r for r in test if int(r["label"]) == 0]
    # 训练黑 12k
    mal = [r for r in train if int(r["label"]) == 1]
    rng.shuffle(mal)
    out += mal[:12000]
    # 训练白 12k，4:3:3（4,800 system / 3,600 third DLL / 3,600 third EXE+installer）
    white = [r for r in train if int(r["label"]) == 0]
    by = {}
    for r in white:
        by.setdefault(r["bucket"], []).append(r)
    for v in by.values():
        rng.shuffle(v)
    for bucket, n in (("system_dll", 4800), ("third_dll", 3600), ("third_exe", 3600)):
        out += by.get(bucket, [])[:n]
    # 去重
    seen = set(); final = []
    for r in out:
        s = r["sha256"].lower()
        if s in seen:
            continue
        seen.add(s); final.append(r)
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader(); w.writerows(final)
    report = {"total": len(final), "labels": dict(Counter(int(r["label"]) for r in final)),
              "splits": dict(Counter(r["split"] for r in final)),
              "white_buckets": dict(Counter(r["bucket"] for r in final if int(r["label"]) == 0)),
              "out": str(OUT)}
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
