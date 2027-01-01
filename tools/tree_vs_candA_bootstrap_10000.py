# -*- coding: utf-8 -*-
"""单树 vs 候选 A 非 fast：PE 池 TPR@FPR0.1% 的 10000 次 paired bootstrap CI。

输入：
  - data/reports/leakfree_v1_tree_scores_val_test_types.npz（单树分数、label、fold=test、type）
  - data/reports/ablation_test_p0_candA_nonfast3_nh_tree_ev.csv（候选 A 非 fast 分数）
输出：
  - data/reports/tree_vs_candA_nonfast_bootstrap_ci_10000.json
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
SEED = 20261219
N_BOOT = 10000
TARGET = 0.001


def tpr_at_fpr(neg: np.ndarray, pos: np.ndarray, target: float = TARGET) -> float:
    """与 sklearn roc_curve(FPR<=target 最大 TPR) 等价，但 O(n) 不排序整表。"""
    n_neg = len(neg)
    n_pos = len(pos)
    if n_neg == 0 or n_pos == 0:
        return 0.0
    allowed = int(np.floor(target * n_neg + 1e-12))
    if allowed >= n_neg:
        return 1.0
    # 第 (allowed+1) 大的负样本分数：阈值必须严格高于它，否则负样本放行数 > allowed
    boundary = np.partition(neg, n_neg - 1 - allowed)[n_neg - 1 - allowed]
    return float(np.count_nonzero(pos > boundary) / n_pos)


def main() -> int:
    z = np.load(ROOT / "data/reports/leakfree_v1_tree_scores_val_test_types.npz", allow_pickle=True)
    fold = z["fold"]
    types = z["type"]
    shas = z["sha"]
    tree_score = z["score"]
    labels = z["label"]
    m_test = fold == "test"
    tree_df = pd.DataFrame({
        "sha256": shas[m_test], "label_npz": labels[m_test],
        "tree_score": tree_score[m_test], "type": types[m_test],
    })
    cand = pd.read_csv(ROOT / "data/reports/ablation_test_p0_candA_nonfast3_nh_tree_ev.csv")
    m = cand.merge(tree_df, on="sha256", how="inner")
    assert len(m) == 26320, len(m)
    assert m["label_npz"].eq(m["label"]).all()
    y = m["label"].to_numpy(dtype=int)
    st = m["tree_score"].to_numpy(dtype=float)
    sc = m["score"].to_numpy(dtype=float)
    neg_mask = y == 0
    pos_mask = y == 1
    n_neg, n_pos = int(neg_mask.sum()), int(pos_mask.sum())
    point_tree = tpr_at_fpr(st[neg_mask], st[pos_mask])
    point_cand = tpr_at_fpr(sc[neg_mask], sc[pos_mask])

    rng = np.random.default_rng(SEED)
    bt = np.empty(N_BOOT, dtype=float)
    bc = np.empty(N_BOOT, dtype=float)
    for b in range(N_BOOT):
        ni = rng.integers(0, n_neg, n_neg)
        pi = rng.integers(0, n_pos, n_pos)
        nt, pt = st[neg_mask][ni], st[pos_mask][pi]
        nc, pc = sc[neg_mask][ni], sc[pos_mask][pi]
        bt[b] = tpr_at_fpr(nt, pt)
        bc[b] = tpr_at_fpr(nc, pc)
    diff = bc - bt
    q = lambda a: [round(float(x), 5) for x in np.quantile(a, [0.025, 0.975])]
    out = {
        "pool_n": int(len(m)), "mal": int(n_pos), "ben": int(n_neg),
        "single_tree_point": round(point_tree, 5),
        "single_tree": {"mean": round(float(bt.mean()), 5), "ci95": q(bt), "n_boot": N_BOOT, "seed": SEED},
        "candA_nonfast_point": round(point_cand, 5),
        "candA_nonfast": {"mean": round(float(bc.mean()), 5), "ci95": q(bc), "n_boot": N_BOOT, "seed": SEED},
        "paired_diff_candA_minus_tree": {
            "mean": round(float(diff.mean()), 5), "ci95": q(diff), "n_boot": N_BOOT, "seed": SEED,
            "point_diff": round(point_cand - point_tree, 5),
        },
        "diff_ci_contains_zero": bool(q(diff)[0] <= 0 <= q(diff)[1]),
    }
    dest = ROOT / "data/reports/tree_vs_candA_nonfast_bootstrap_ci_10000.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())