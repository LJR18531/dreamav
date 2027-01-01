# -*- coding: utf-8 -*-
"""全量 leakfree test 上的融合离线消融（不重新扫样本，直接用逐样本 tree/cnn）。

背景：固定 0.8×tree + 0.2×cnn 在全量 test 上是净负贡献（树高 CNN 低的恶意样本被
拉低，TPR@FPR0.1% 比单树低 4.73pp）。引擎重跑一次全量很贵，这里用逐样本 CSV 里的
tree/cnn 原始分数，在「按当前融合规则算出的分数 == 最终分」的样本上直接替换为候选
融合函数，证据层改判过的样本（reasons 含 YARA/modern/enzyme 等）保留其实际最终分，
从而对候选融合规则做近似 what-if 对比。

候选：
- tree_only          只用树（CNN 不参与融合）
- w_95_05 / w_90_10 / w_80_20   概率加权
- htp_*_T0.95_m*     高树分保护（tree≥0.95 → max(blended, tree-margin)）
- band_cnn_mid       条件融合：tree≥0.95 用树；中间区间 0.8/0.2
- logit_*            logit 空间加权（温度 T）
- bucket_w           安装器/third_exe 桶用极低 CNN 权重，其余 0.8/0.2

用法：
    python tools/leakfree_v1_fusion_offline.py [--csv data/reports/ablation_full2_fix_nh_full.csv]
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "data" / "reports"


def _f(x) -> float:
    try:
        if x is None or str(x).strip() == "":
            return float("nan")
        return float(x)
    except (TypeError, ValueError):
        return float("nan")


def _load(csv_path: Path):
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    n = len(rows)
    y = np.array([int(r["label"]) for r in rows], dtype=int)
    tree = np.array([_f(r.get("tree")) for r in rows])
    cnn = np.array([_f(r.get("cnn")) for r in rows])
    score = np.array([_f(r.get("score")) for r in rows])
    buckets = np.array([r.get("bucket", "") for r in rows])
    reasons = [r.get("reasons", "") for r in rows]
    return rows, y, tree, cnn, score, buckets, reasons


def _current_fuse(t: float, c: float) -> float:
    if math.isnan(t) and math.isnan(c):
        return 0.0
    if math.isnan(c):
        return t
    if math.isnan(t):
        return c
    return 0.8 * t + 0.2 * c


def _safe_logit(p):
    p = np.clip(p, 1e-7, 1 - 1e-7)
    return np.log(p / (1 - p))


def _sigmoid(z):
    return 1.0 / (1.0 + np.exp(-z))


def _blend(t, c, wt, wc, mode="prob", temp=1.0):
    out = np.where(np.isnan(t), c, np.where(np.isnan(c), t, wt * t + wc * c))
    if mode == "logit":
        both = (~np.isnan(t)) & (~np.isnan(c))
        z = temp * (wt * _safe_logit(t) + wc * _safe_logit(c))
        lp = _sigmoid(z)
        out = np.where(both, lp, out)
    return np.where(np.isnan(out), 0.0, out)


def _metrics(y, s, buckets):
    order = np.argsort(-s, kind="mergesort")
    ys = y[order]
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    cum_pos = np.cumsum(ys == 1)
    cum_neg = np.cumsum(ys == 0)
    tp_at = cum_pos[cum_neg <= max(1, int(n_neg * 0.001)) - 1] if n_neg else np.array([0])
    tpr01 = float(tp_at.max() / n_pos) if n_pos else 0.0
    hard_fp = int(((s >= 0.75) & (y == 0)).sum())
    tpr75 = float(((s >= 0.75) & (y == 1)).sum() / n_pos) if n_pos else 0.0
    fp_ben = (s >= 0.75) & (y == 0)
    by_bucket = {}
    for b in sorted(set(buckets)):
        mask = (buckets == b)
        nb = int((mask & (y == 0)).sum())
        nm = int((mask & (y == 1)).sum())
        if nb:
            by_bucket[b] = {"hard_fp": int((fp_ben & mask).sum()),
                            "fpr": round(float((fp_ben & mask).sum() / nb), 5)}
        elif nm:
            by_bucket[b] = {"malicious": nm, "tpr@0.75": round(float(((s >= 0.75) & mask & (y == 1)).sum() / nm), 5)}
    return {
        "tpr_at_fpr_0.1pct": round(tpr01, 5),
        "hard_fp": hard_fp,
        "tpr_at_0.75": round(tpr75, 5),
        "buckets": by_bucket,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=str(REPORTS / "ablation_full2_fix_nh_full.csv"))
    ap.add_argument("--out", default=str(REPORTS / "leakfree_v1_fusion_offline_full2.json"))
    args = ap.parse_args()
    csv_path = Path(args.csv)
    rows, y, tree, cnn, score, buckets, reasons = _load(csv_path)
    n = len(y)
    has_t, has_c = ~np.isnan(tree), ~np.isnan(cnn)
    t0 = np.where(has_t, tree, 0.0)
    c0 = np.where(has_c, cnn, 0.0)

    # 证据层改判过的样本：最终分 != 当前融合输出
    cur = np.array([_current_fuse(tree[i], cnn[i]) for i in range(n)])
    overridden = np.abs(score - cur) > 5e-4
    print(f"n={n} mal={int((y==1).sum())} ben={int((y==0).sum())} "
          f"evidence_overridden={int(overridden.sum())}")

    # 证据层行为近似：去壳后判定直接替换外层结果（与融合无关，固定保留）；
    # 其余抬分（knn/modern/enzyme 内层抬升）视为下限 → max(candidate, score)；
    # 其余降分（安装器上下文封顶、非 PE 钳制等）视为上限 → min(candidate, score)。
    enzyme_override = np.array(["去壳后判定" in r for r in reasons])
    raise_mask = overridden & (~enzyme_override) & (score >= cur)
    lower_mask = overridden & (~enzyme_override) & (score < cur)

    def whatif(cand: np.ndarray) -> np.ndarray:
        out = np.where(overridden, score, cand)
        out = np.where(raise_mask, np.maximum(cand, score), out)
        out = np.where(lower_mask, np.minimum(cand, score), out)
        return out

    candidates: dict[str, np.ndarray] = {}
    candidates["current_0.80_0.20"] = cur
    candidates["tree_only"] = np.where(has_t, tree, np.where(has_c, cnn, 0.0))
    for wt, wc in ((0.95, 0.05), (0.90, 0.10), (0.80, 0.20), (0.70, 0.30)):
        candidates[f"w_{int(wt*100):02d}_{int(wc*100):02d}"] = _blend(tree, cnn, wt, wc)
    for wt, wc in ((0.8, 0.2), (0.9, 0.1)):
        b = _blend(tree, cnn, wt, wc)
        for m in (0.0, 0.02, 0.05):
            s = np.where(t0 >= 0.95, np.maximum(b, t0 - m), b)
            candidates[f"htp_{int(wt*100)}_{int(wc*100)}_m{int(m*100):02d}"] = s
    band = np.where(t0 >= 0.95, t0, _blend(tree, cnn, 0.8, 0.2))
    candidates["band_tree_hi0.95"] = band
    for wt, wc, temp in ((0.9, 0.1, 0.5), (0.9, 0.1, 1.0), (0.8, 0.2, 0.5), (0.95, 0.05, 0.5)):
        candidates[f"logit_T{temp}_{int(wt*100)}_{int(wc*100)}"] = _blend(tree, cnn, wt, wc, "logit", temp)
    wb = _blend(tree, cnn, 0.8, 0.2).copy()
    for bkt in ("third_exe", "installer"):
        mask = buckets == bkt
        wb = np.where(mask, _blend(tree, cnn, 0.95, 0.05), wb)
    candidates["bucket_third_exe_95_05"] = wb

    report = {"csv": str(csv_path), "n": n, "evidence_overridden": int(overridden.sum()), "candidates": {}}
    base_metrics = None
    for name, cand in candidates.items():
        s = whatif(cand)
        m = _metrics(y, s, buckets)
        report["candidates"][name] = m
        if base_metrics is None:
            base_metrics = m
        delta_tpr = (m["tpr_at_fpr_0.1pct"] - base_metrics["tpr_at_fpr_0.1pct"]) * 100
        print(f"{name:26s} TPR@0.1%={m['tpr_at_fpr_0.1pct']*100:6.2f}% "
              f"({delta_tpr:+5.2f}pp) hardFP={m['hard_fp']:3d} TPR@0.75={m['tpr_at_0.75']*100:6.2f}%")
    Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\n[输出] {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())