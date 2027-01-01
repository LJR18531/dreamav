# -*- coding: utf-8 -*-
"""全量 leakfree test 的 bootstrap 置信区间（TPR@FPR0.1% / 硬误报率）。

用法：
    python tools/leakfree_v1_bootstrap_full.py --csv data/reports/ablation_full2_fix_nh_full.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "data" / "reports"


def _f(x):
    x = (x or "").strip()
    try:
        return float(x)
    except ValueError:
        return float("nan")


def tpr_at_fpr(neg_scores: np.ndarray, pos_scores: np.ndarray, target: float = 0.001) -> float:
    """与 tools/leakfree_v1_engine_ablation.py::_tpr_at_fpr 同口径（sklearn roc_curve，FPR<=target 的最大 TPR）。"""
    from sklearn.metrics import roc_curve

    y = np.concatenate([np.zeros(len(neg_scores), dtype=int), np.ones(len(pos_scores), dtype=int)])
    s = np.concatenate([neg_scores, pos_scores])
    fpr, tpr, _ = roc_curve(y, s)
    valid = np.where(fpr <= target)[0]
    return float(tpr[valid[-1]]) if len(valid) else 0.0


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, center - half), min(1.0, center + half)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=str(REPORTS / "ablation_full2_fix_nh_full.csv"))
    ap.add_argument("--boot", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=20261219)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    csv_path = Path(args.csv)
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    y = np.array([int(r["label"]) for r in rows])
    s = np.array([_f(r["score"]) for r in rows])
    neg = s[y == 0]
    pos = s[y == 1]

    point = tpr_at_fpr(neg, pos)
    rng = np.random.default_rng(args.seed)
    boots = []
    for _ in range(args.boot):
        bn = neg[rng.integers(0, len(neg), len(neg))]
        bp = pos[rng.integers(0, len(pos), len(pos))]
        boots.append(tpr_at_fpr(bn, bp))
    boots = np.array(boots)
    lo, hi = np.quantile(boots, [0.025, 0.975])
    hard_fp = int(((s >= 0.75) & (y == 0)).sum())
    n_neg = int((y == 0).sum())
    wlo, whi = wilson(hard_fp, n_neg)
    tpr75 = int(((s >= 0.75) & (y == 1)).sum()) / max(1, int((y == 1).sum()))
    out = {
        "csv": str(csv_path),
        "n": len(rows), "mal": int((y == 1).sum()), "ben": n_neg,
        "tpr_at_fpr_0.1pct": {"point": round(point, 5),
                              "ci95": [round(float(lo), 5), round(float(hi), 5)],
                              "boot": args.boot, "seed": args.seed},
        "hard_fp": {"count": hard_fp, "rate": round(hard_fp / max(1, n_neg), 5),
                    "wilson95": [round(wlo, 5), round(whi, 5)]},
        "tpr_at_0.75": round(tpr75, 5),
    }
    print(json.dumps(out, ensure_ascii=False, indent=1))
    dest = Path(args.out) if args.out else REPORTS / f"leakfree_v1_bootstrap_{csv_path.stem}.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[输出] {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())