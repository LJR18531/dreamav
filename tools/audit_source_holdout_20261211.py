"""来源/时间 holdout 审计：留出一个黑来源日期 + third_exe 白来源。

不是用 val 随机切分，而是把某些来源整体从训练中移除，再在留出来源上评估。
"""
from __future__ import annotations

import csv
import json
import math
import os
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import log_loss, roc_auc_score

from retrain_20261211_common import ROOT, load_pool, strict_balance

OUT = ROOT / "data/reports/tree_source_holdout_20261211.json"
SEED = 20261211
THREADS = 10


def th_at_fpr(neg: np.ndarray, fpr: float) -> float:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(fpr * len(b)))
    return float(np.nextafter(b[a - 1], np.inf)) if a else float(np.nextafter(b[0], np.inf))


def main() -> int:
    t0 = time.time()
    pool = load_pool()
    X = pool["X"]
    y = pool["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in pool["split"]])
    sha = np.asarray([str(s).lower() for s in pool["sha"]])
    bucket = np.asarray([str(s) for s in pool["bucket"]])
    meta = {}
    with (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            meta[r["sha256"].lower()] = r
    src = np.asarray([
        os.path.basename(os.path.dirname(meta.get(s, {}).get("source", "")))
        for s in sha
    ])
    tr = strict_balance(pool, "train", seed=SEED)
    idx_tr = tr["idx"]
    # 留出来源：2024-12-26 黑 + third_exe 白。
    hold = ((sp == "train") & (y == 1) & (src == "2024-12-26")) | \
           ((sp == "train") & (y == 0) & (bucket == "third_exe"))
    fit_mask = np.zeros(len(y), dtype=bool)
    fit_mask[idx_tr] = True
    fit_mask &= ~hold
    hold_idx = np.where(hold)[0]
    # 训练集 1:1
    rng = np.random.default_rng(SEED)
    ib = np.where(fit_mask & (y == 1))[0]
    iw = np.where(fit_mask & (y == 0))[0]
    n = min(len(ib), len(iw))
    ib = rng.choice(ib, n, replace=False)
    iw = rng.choice(iw, n, replace=False)
    fit_idx = np.r_[ib, iw]
    rng.shuffle(fit_idx)
    Xt = np.ascontiguousarray(X[fit_idx])
    yt = y[fit_idx]
    Xh = np.ascontiguousarray(X[hold_idx])
    yh = y[hold_idx]
    print(f"fit={len(yt)} ({int((yt==1).sum())}/{int((yt==0).sum())}) "
          f"hold={len(yh)} ({int((yh==1).sum())}/{int((yh==0).sum())})", flush=True)
    params = {
        "objective": "binary", "metric": ["auc", "binary_logloss"],
        "boosting_type": "gbdt", "num_leaves": 127, "max_depth": -1,
        "learning_rate": 0.035, "min_data_in_leaf": 60,
        "feature_fraction": 0.75, "bagging_fraction": 0.85, "bagging_freq": 1,
        "lambda_l2": 1.0, "max_bin": 255, "num_threads": THREADS,
        "verbose": -1, "seed": SEED, "force_col_wise": True,
    }
    booster = lgb.train(params, lgb.Dataset(Xt, label=yt, free_raw_data=False),
                        num_boost_round=600)
    ph = np.asarray(booster.predict(Xh), dtype=np.float64)
    vw = yh == 0
    vb = yh == 1
    thresholds = {}
    for target in (0.001, 0.004, 0.01):
        th = th_at_fpr(ph[vw], target)
        tp = int(((ph[vb] >= th)).sum())
        fp = int(((ph[vw] >= th)).sum())
        thresholds[f"{target:.4g}"] = {
            "threshold": round(th, 8),
            "white_fpr": round(fp / max(1, int(vw.sum())), 6),
            "black_recall": round(tp / max(1, int(vb.sum())), 5),
            "precision": round(tp / max(1, tp + fp), 5),
        }
    auc = round(float(roc_auc_score(yh, ph)), 6) if len(set(yh.tolist())) > 1 else None
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "holdout": {"black_source_date": "2024-12-26", "white_bucket": "third_exe"},
        "fit": {"n": int(len(yt)), "black": int((yt == 1).sum()),
                "white": int((yt == 0).sum())},
        "holdout_data": {"n": int(len(yh)), "black": int(vb.sum()),
                         "white": int(vw.sum())},
        "auc": auc,
        "logloss": round(float(log_loss(yh, np.clip(ph, 1e-12, 1 - 1e-12))), 6),
        "thresholds": thresholds,
        "seconds": round(time.time() - t0, 1),
    }
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
