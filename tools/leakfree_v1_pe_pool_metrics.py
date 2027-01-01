# -*- coding: utf-8 -*-
"""pe_pool 口径指标（与 leakfree_v1_tree_scores_val_test_types.npz 对齐的 PE 池子集）。

用法：
  python tools/leakfree_v1_pe_pool_metrics.py --csv data/reports/ablation_<tag>_nh_full.csv \
      --fold test --out data/reports/<tag>_pe_pool.json [--n-boot 1000]
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, target: float) -> tuple[float, float, float]:
    from sklearn.metrics import roc_curve

    fpr, tpr, thr = roc_curve(y, s)
    v = np.where(fpr <= target)[0]
    if not len(v):
        return 0.0, 0.0, 0.0
    i = v[-1]
    return float(tpr[i]), float(fpr[i]), float(thr[i])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--fold", default="test", choices=["val", "test"])
    ap.add_argument("--npz", default=str(ROOT / "data/reports/leakfree_v1_tree_scores_val_test_types.npz"))
    ap.add_argument("--out", default="")
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=20261219)
    args = ap.parse_args()

    z = np.load(args.npz, allow_pickle=True)
    keep = {str(s) for s, f in zip(z["sha"], z["fold"]) if str(f) == args.fold}
    rec_types = {str(s): str(t) for s, t in zip(z["sha"], z["type"])}
    from sklearn.metrics import average_precision_score, roc_auc_score

    d = pd.read_csv(args.csv, dtype={"company": str, "product": str})
    d = d[d["verdict"] != "error"].copy()
    d["sha256"] = d["sha256"].astype(str)
    pool = d[d["sha256"].isin(keep)].copy()
    y = pool["label"].to_numpy(int)
    s = pool["score"].astype(float).to_numpy()
    v = pool["verdict"].astype(str).to_numpy()
    mal, ben = y == 1, y == 0
    rep: dict = {
        "csv": args.csv, "fold": args.fold, "pe_pool_n": int(len(pool)),
        "malicious": int(mal.sum()), "benign": int(ben.sum()),
        "score": {
            "roc_auc": round(float(roc_auc_score(y, s)), 6),
            "pr_auc": round(float(average_precision_score(y, s)), 6),
            "tpr_at_fpr_1pct": round(tpr_at_fpr(y, s, 0.01)[0], 5),
            "tpr_at_fpr_0.1pct": round(tpr_at_fpr(y, s, 0.001)[0], 5),
            "tpr_at_fpr_0.01pct": round(tpr_at_fpr(y, s, 0.0001)[0], 5),
        },
        "verdict": {
            "detected_pct": round(float((v[mal] != "clean").mean() * 100), 3),
            "pure_malicious_pct": round(float((v[mal] == "malicious").mean() * 100), 3),
            "hard_fp_count": int((v[ben] == "malicious").sum()),
            "hard_fp_pct": round(float((v[ben] == "malicious").mean() * 100), 4),
            "soft_fp_count": int((v[ben] != "clean").sum()),
            "soft_fp_pct": round(float((v[ben] != "clean").mean() * 100), 4),
        },
    }
    by_bucket = {}
    for (lab, bkt), g in pool.groupby(["label", "bucket"]):
        row = {"n": int(len(g))}
        if int(lab) == 1:
            row["detected"] = int((g["verdict"] != "clean").sum())
            row["pure_malicious"] = int((g["verdict"] == "malicious").sum())
            row["clean"] = int((g["verdict"] == "clean").sum())
            row["tpr_pct"] = round(float((g["verdict"] != "clean").mean() * 100), 3)
        else:
            row["hard_fp"] = int((g["verdict"] == "malicious").sum())
            row["hard_fp_pct"] = round(float((g["verdict"] == "malicious").mean() * 100), 4)
            row["soft_fp"] = int((g["verdict"] != "clean").sum())
            row["soft_fp_pct"] = round(float((g["verdict"] != "clean").mean() * 100), 4)
        by_bucket[f"{'mal' if int(lab) == 1 else 'ben'}|{bkt}"] = row
    rep["by_bucket"] = by_bucket

    # bootstrap TPR@FPR0.1%（对恶意/良性分别重采样）
    rng = np.random.default_rng(args.seed)
    pos, neg = np.where(mal)[0], np.where(ben)[0]
    B = args.n_boot
    tpr0 = np.empty(B)
    for i in range(B):
        pi = rng.integers(0, len(pos), len(pos))
        ni = rng.integers(0, len(neg), len(neg))
        yy = np.r_[np.ones(len(pi)), np.zeros(len(ni))]
        ss = np.r_[s[pos[pi]], s[neg[ni]]]
        tpr0[i] = tpr_at_fpr(yy, ss, 0.001)[0]
    rep["bootstrap_tpr_at_fpr_0.1pct"] = {
        "mean": round(float(tpr0.mean()), 5),
        "ci95": [round(float(np.percentile(tpr0, 2.5)), 5), round(float(np.percentile(tpr0, 97.5)), 5)],
        "n_boot": B, "seed": args.seed,
    }
    # counter_evidence 摘要（如果有列）
    if "counter_evidence" in pool.columns:
        stages: Counter = Counter()
        nonempty = 0
        for raw in pool["counter_evidence"].fillna("").astype(str):
            if not raw or raw in ("[]", "nan"):
                continue
            nonempty += 1
            try:
                for item in json.loads(raw):
                    stages[str(item.get("stage") or "?")] += 1
            except Exception:
                pass
        rep["counter_evidence"] = {"rows_with_any": nonempty, "stages": dict(stages.most_common())}
    if "inner_action" in pool.columns:
        rep["inner_action_counts"] = dict(Counter(pool["inner_action"].fillna("none").astype(str)).most_common())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())