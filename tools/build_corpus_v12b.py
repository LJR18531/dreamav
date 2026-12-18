"""复用 v11_12b 的白样本分布做 1:1：黑用 v12 新清单，白从 v11 1:1.2 的 6,344 条里抽。

目的：v12_1to1 的 wave8 从 92.6% 掉到 81.5%，怀疑是换了白样本选择盐后良性边界漂移。
这里保持 b 的白分布（子集），只把黑换成带 Live-Malware 新样本的 5,708 条，验证
「新黑样本 + 旧白分布」能否同时拿到 live 召回和 wave8 精度。

输出：data/corpus/manifest_v12b_train_1to1.csv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dreamav.data.corpus import load_manifest  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]


def stable(key: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{key}".encode()).hexdigest()[:16], 16)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ratio", type=float, default=1.0)
    args = ap.parse_args()
    mal = [s for s in load_manifest(CORPUS / "manifest_v12_train_1to1.csv") if s.label == 1]
    white_pool = [s for s in load_manifest(CORPUS / "manifest_v11_train_1to1.2.csv") if s.label == 0]
    white_pool = sorted(white_pool, key=lambda s: stable(s.sha256, "v12bwhite"))
    want = min(int(round(len(mal) * args.ratio)), len(white_pool))
    white = white_pool[:want]
    rows = mal + white
    out = CORPUS / f"manifest_v12b_train_1to{args.ratio:g}.csv"
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        for s in rows:
            writer.writerow({"sha256": s.sha256, "label": s.label, "size": s.size,
                             "family": s.family, "kind": s.kind, "locator": s.locator})
    print(f"{out.name}: {len(rows)} 条（恶意 {len(mal)} / 白 {len(white)}，"
          f"实际 1:{len(white) / max(1, len(mal)):.3f}）")
    (ROOT / "data/reports/v12b_corpus.json").write_text(
        json.dumps({"mal": len(mal), "white": len(white), "pool": len(white_pool)}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
