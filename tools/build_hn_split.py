"""硬负样本挖掘：把 13,397 条硬良性拆成「挖掘池 / 测试池」，用 v14/prod 高分样本做加权训练。

重要：13k 不能既当训练又当测试。按 sha 稳定 50/50 拆：
  - manifest_benign_hn_pool.csv  -> 只用于挖掘/训练
  - manifest_benign_hn_eval.csv  -> 永远不参与训练，只看 FP
benign_4k 也保持不动，作为第二测试集。
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from dreamav.data.corpus import load_manifest  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
REPORTS = ROOT / "data" / "reports"
MODELS = ROOT / "data" / "models"
CACHE = ROOT / "data" / "cache" / "v10_eval"
FIELDS = ["sha256", "label", "size", "family", "kind", "locator"]


def stable(key: str) -> int:
    return int(hashlib.sha256(f"hn:{key}".encode()).hexdigest()[:16], 16)


def write(name: str, rows: list) -> None:
    path = CORPUS / name
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for s in rows:
            w.writerow({"sha256": s.sha256, "label": s.label, "size": s.size,
                        "family": s.family, "kind": s.kind, "locator": s.locator})
    print(f"{name}: {len(rows)}")


def main() -> int:
    benign = load_manifest(CORPUS / "manifest_unseen_benign.csv")
    pool = [s for s in benign if stable(s.sha256) % 2 == 0]
    eval_set = [s for s in benign if stable(s.sha256) % 2 == 1]
    write("manifest_benign_hn_pool.csv", pool)
    write("manifest_benign_hn_eval.csv", eval_set)

    z = np.load(CACHE / "benign_13397" / "features.npz")
    X = z["X"].astype(np.float32)
    sha_index = {str(h).lower(): i for i, h in enumerate(z["sha"])}
    pool_X = np.stack([X[sha_index[s.sha256.lower()]] for s in pool if s.sha256.lower() in sha_index])
    pool_ok = [s for s in pool if s.sha256.lower() in sha_index]

    scores = {}
    for name, fname in (("prod", "tree_lgbm.txt"), ("v13", "tree_v13_1to1.txt"), ("v14", "tree_v14_1to1.txt")):
        model = lgb.Booster(model_file=str(MODELS / fname))
        scores[name] = model.predict(pool_X)
    hard_mask = (scores["v14"] >= 0.5) | (scores["prod"] >= 0.5)
    hard = [s for s, flag in zip(pool_ok, hard_mask) if flag]
    write("manifest_hn_hard.csv", hard)
    counts = {
        "pool": len(pool_ok),
        "eval": len(eval_set),
        "v14>=0.5": int((scores["v14"] >= 0.5).sum()),
        "prod>=0.5": int((scores["prod"] >= 0.5).sum()),
        "union>=0.5": len(hard),
        "v14>=0.75": int((scores["v14"] >= 0.75).sum()),
        "prod>=0.75": int((scores["prod"] >= 0.75).sum()),
    }
    (REPORTS / "hn_mining.json").write_text(json.dumps(counts, ensure_ascii=False, indent=1), encoding="utf-8")
    print(counts)

    # v15 清单 = v14 训练集 + 硬负样本（保持标签 0）
    base = load_manifest(CORPUS / "manifest_v14_train_1to1.csv")
    seen = {s.sha256.lower() for s in base}
    extra = [s for s in hard if s.sha256.lower() not in seen]
    v15 = base + extra
    write("manifest_v15_hn_train.csv", v15)
    print(f"v15: {len(v15)}（恶意 {sum(1 for s in v15 if s.label == 1)} / 良性 {sum(1 for s in v15 if s.label == 0)}）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
