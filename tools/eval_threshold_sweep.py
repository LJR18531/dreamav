"""阈值/工作点扫描：在已缓存的评测特征上比较多个树模型，不重新提特征。

用途：V11 重训后，用干净良性（13,397 / 4,000）确定「FP ≤ 0.1%」的阈值，
再看 wave6 / wave8 heldout / clean-72 在该阈值下的召回；避免只看一个 0.75。

用法：
  python tools/eval_threshold_sweep.py --models tree_lgbm,tree_v10_11,tree_v11_12
  python tools/eval_threshold_sweep.py --models tree_v11_12 --sets wave6,wave8_heldout,clean_mal,benign_13397,benign_4k,wave10_heldout
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.models.tree import TreeModel  # noqa: E402

CACHE = ROOT / "data" / "cache" / "v10_eval"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
DEFAULT_SETS = ["wave6", "wave8_heldout", "clean_mal", "benign_13397", "benign_4k"]
THRESHOLDS = [0.50, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95, 0.97, 0.98, 0.99]


def auc(y: np.ndarray, s: np.ndarray) -> float:
    y = np.asarray(y)
    pos, neg = y == 1, y == 0
    n_pos, n_neg = int(pos.sum()), int(neg.sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=np.float64)
    ranks[order] = np.arange(1, len(s) + 1, dtype=np.float64)
    v = np.asarray(s)[order]
    i = 0
    while i < len(v):
        j = i + 1
        while j < len(v) and v[j] == v[i]:
            j += 1
        if j - i > 1:
            ranks[order[i:j]] = ranks[order[i:j]].mean()
        i = j
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def load_set(name: str):
    path = CACHE / name / "features.npz"
    if not path.exists():
        return None
    z = np.load(path)
    return np.asarray(z["X"], dtype=np.float32), np.asarray(z["y"], dtype=np.int8)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="tree_lgbm,tree_v10_11,tree_v11_12")
    ap.add_argument("--sets", default="")
    ap.add_argument("--out", default=str(REPORTS / "threshold_sweep.json"))
    args = ap.parse_args()
    wanted = [s.strip() for s in args.sets.split(",") if s.strip()] or DEFAULT_SETS
    models = [m.strip() for m in args.models.split(",") if m.strip()]

    sets = {}
    for name in wanted:
        data = load_set(name)
        if data is None:
            print(f"[跳过] {name} 无缓存特征")
            continue
        sets[name] = data
        print(f"[集] {name}: n={len(data[1])} mal={int(data[1].sum())}")

    report: dict = {"thresholds": THRESHOLDS, "models": {}, "sets": list(sets)}
    for tag in models:
        path = MODELS / f"{tag}.txt"
        if not path.exists():
            print(f"[跳过] 模型 {path.name} 不存在")
            continue
        model = TreeModel.load(path)
        entry = {"model": tag,
                 "n_trees": int(getattr(model.booster, "num_trees", lambda: 0)()),
                 "per_set": {}}
        for name, (X, y) in sets.items():
            scores = np.asarray(model.predict_proba(X), dtype=np.float64).reshape(-1)
            row = {"n": int(len(y)), "mal": int(y.sum()), "auc": auc(y, scores)}
            if int(y.sum()) > 0:
                row["recall"] = {str(t): float((scores[y == 1] >= t).mean()) for t in THRESHOLDS}
            if int((y == 0).sum()) > 0:
                neg = scores[y == 0]
                row["fp_count"] = {str(t): int((neg >= t).sum()) for t in THRESHOLDS}
                row["fp_rate"] = {str(t): float((neg >= t).mean()) for t in THRESHOLDS}
            entry["per_set"][name] = row
        report["models"][tag] = entry

    # 工作点：取「干净良性 FP ≤ 0.1%」的最低阈值（召回最高），再看恶意召回
    if "benign_13397" in report["models"].get(models[0], {}).get("per_set", {}):
        for tag, entry in report["models"].items():
            ben = entry["per_set"]["benign_13397"]
            if not ben.get("fp_count"):
                continue
            thr = None
            for t in THRESHOLDS:  # THRESHOLDS 升序：第一个满足预算的就是最低阈值
                if ben["fp_count"][str(t)] / ben["n"] <= 0.001:
                    thr = t
                    break
            entry["operating_point_fp_0.1pct"] = thr
            if thr is not None:
                for name in ("wave6", "wave8_heldout", "clean_mal", "wave10_heldout"):
                    row = entry["per_set"].get(name) or {}
                    if "recall" in row:
                        row["recall_at_op"] = row["recall"].get(str(thr))

    out = Path(args.out)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[输出] {out}")
    # 简表
    print(f"{'模型':<16} {'集':<16} {'n':>6} {'AUC':>9}  recall@0.75  recall@0.90")
    for tag, entry in report["models"].items():
        for name, row in entry["per_set"].items():
            r75 = row.get("recall", {}).get("0.75")
            r90 = row.get("recall", {}).get("0.9")
            print(f"{tag:<16} {name:<16} {row['n']:>6} {row['auc']:>9.5f}  "
                  f"{'' if r75 is None else f'{r75:.4f}':>10}  {'' if r90 is None else f'{r90:.4f}':>10}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
