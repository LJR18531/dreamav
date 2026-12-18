"""从 1:1.2 训练清单里抽出 1:1 子集（黑全要，白按稳定哈希等量抽）。

为什么这样做：白池充足（6,344 条），黑才是瓶颈；抽出 1:1 子集后可以直接复用
v11_full 的特征缓存训练，不需要重新提特征。语料白总数不变（25,571）。
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest

CORPUS = ROOT / "data" / "corpus"
SRC = CORPUS / "manifest_v11_train_1to1.2.csv"
OUT = CORPUS / "manifest_v11_train_1to1.csv"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]


def stable(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:16], 16)


def main() -> int:
    rows = load_manifest(SRC)
    mal = [r for r in rows if r.label == 1]
    ben = [r for r in rows if r.label == 0]
    n = min(len(mal), len(ben))
    chosen = sorted(ben, key=lambda s: stable(s.sha256, "v11-1to1"))[:n]
    out_rows = mal[:n] + chosen
    with OUT.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for r in out_rows:
            w.writerow({"sha256": r.sha256, "label": str(r.label), "size": str(r.size),
                        "family": r.family, "kind": r.kind, "locator": r.locator})
    report = {"source": str(SRC), "out": str(OUT), "mal": len(mal), "ben_pool": len(ben),
              "mal_used": min(len(mal), n), "ben_used": n, "total": len(out_rows),
              "ratio": 1.0}
    (ROOT / "data" / "reports" / "v11_corpus_1to1.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
