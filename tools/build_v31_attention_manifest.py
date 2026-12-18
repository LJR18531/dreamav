"""把 v31 4:3:3 训练池与 v2 测试集合并成可训练/可评估清单。"""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus"
POOL = CORPUS / "manifest_v31_train_pool.csv"
V2 = CORPUS / "manifest_v30_attention.csv"
OUT = CORPUS / "manifest_v31_attention.csv"
REPORT = ROOT / "data/reports/v31_attention_manifest.json"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator", "bucket", "origin", "split"]


def read(path: Path) -> list[dict]:
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    pool = read(POOL)
    v2 = read(V2)
    rows = []
    seen = set()
    for r in pool:
        sha = r["sha256"].lower()
        if sha in seen:
            continue
        seen.add(sha)
        rows.append({**r, "split": "train_pool"})
    for r in v2:
        if r["split"] == "train_pool":
            continue
        sha = r["sha256"].lower()
        if sha in seen:
            continue
        seen.add(sha)
        rows.append(r)
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader(); w.writerows(rows)
    report = {
        "total": len(rows),
        "splits": dict(Counter(r["split"] for r in rows)),
        "train_labels": dict(Counter(int(r["label"]) for r in rows if r["split"] == "train_pool")),
        "train_white_buckets": dict(Counter(r["bucket"] for r in rows if r["split"] == "train_pool" and int(r["label"]) == 0)),
        "out": str(OUT),
    }
    REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
