"""Phase 1 代理：LightGBM-DART / XGBoost-hist 对比现有树。

只使用 train_pool 的 10% 做早停/阈值选择；fixed_test 只做最终报告，
不参与调参。结果只作为互补性证据，不直接替换生产模型。
"""
from __future__ import annotations

import csv
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import xgboost as xgb
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CACHE = ROOT / "data/cache/v10/v5/features.npz"
EVAL = ROOT / "data/cache/v10_eval"
OUT = ROOT / "data/reports/phase1_gbdt.json"
MODELS = ROOT / "data/models"
SEED = 20261205
TARGET_FPR = 0.005


def load(path: Path) -> dict:
    z = np.load(path, allow_pickle=False)
    return {k: z[k] for k in z.files}


def best_threshold(y: np.ndarray, s: np.ndarray, target_fpr: float) -> float:
    neg = np.sort(s[y == 0]); hi = np.quantile(neg, 1 - target_fpr)
    # 阈值取略高于该负样本分位，避免边界误差
    return float(np.nextafter(hi, 1.0))


def metrics(y: np.ndarray, s: np.ndarray, th: float) -> dict:
    out = {"n": int(len(y)), "auc": round(float(roc_auc_score(y, s)), 6) if len(set(y.tolist())) > 1 else None}
    if (y == 1).any():
        out["recall@th"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any():
        out["fpr@th"] = round(float((s[y == 0] >= th).mean()), 5)
    return out


def main() -> int:
    z = load(CACHE); X = z["X"].astype(np.float32); y = z["y"].astype(np.int8)
    split = np.asarray([str(s) for s in z["split"]])
    tr = np.where(split == "train_pool")[0]
    rng = np.random.default_rng(SEED)
    # 分层 10% validation，不碰 fixed_test
    val_idx = []
    for label in (0, 1):
        idx = tr[y[tr] == label]; val_idx.extend(rng.choice(idx, max(1, int(len(idx) * 0.1)), replace=False))
    val_idx = np.asarray(sorted(set(val_idx))); fit_idx = np.setdiff1d(tr, val_idx)
    Xtr, ytr = X[fit_idx], y[fit_idx]
    Xv, yv = X[val_idx], y[val_idx]
    test = np.where(split == "fixed_test")[0]
    Xt, yt = X[test], y[test]
    out: dict = {"fit_rows": int(len(fit_idx)), "val_rows": int(len(val_idx)),
                 "test_rows": int(len(test)), "target_fpr": TARGET_FPR, "models": {}}
    # LightGBM DART
    t0 = time.time()
    lg = lgb.train({"objective": "binary", "boosting_type": "dart", "num_leaves": 63,
                    "learning_rate": 0.05, "feature_fraction": 0.7, "bagging_fraction": 0.8,
                    "bagging_freq": 1, "num_threads": 8, "verbose": -1, "seed": SEED,
                    "drop_rate": 0.1},
                   lgb.Dataset(Xtr, label=ytr), num_boost_round=180,
                   valid_sets=[lgb.Dataset(Xv, label=yv)], valid_names=["val"])
    pv = lg.predict(Xv, num_iteration=lg.current_iteration())
    pt = lg.predict(Xt, num_iteration=lg.current_iteration())
    th = best_threshold(yv, pv, TARGET_FPR)
    lg.save_model(str(MODELS / "phase1_lgbm_dart.txt"))
    out["models"]["lgbm_dart"] = {"train_s": round(time.time() - t0, 1), "trees": lg.current_iteration(),
                                   "val": metrics(yv, pv, th), "test": metrics(yt, pt, th),
                                   "threshold": round(th, 6), "model_mb": round((MODELS / "phase1_lgbm_dart.txt").stat().st_size / 1024 / 1024, 3)}
    # XGBoost hist
    t0 = time.time()
    xm = xgb.XGBClassifier(n_estimators=300, max_depth=7, learning_rate=0.05,
                           subsample=0.8, colsample_bytree=0.7, tree_method="hist",
                           n_jobs=8, random_state=SEED, eval_metric="auc",
                           early_stopping_rounds=40, verbosity=0)
    xm.fit(Xtr, ytr, eval_set=[(Xv, yv)], verbose=False)
    pvx = xm.predict_proba(Xv)[:, 1]; ptx = xm.predict_proba(Xt)[:, 1]
    thx = best_threshold(yv, pvx, TARGET_FPR)
    xm.save_model(str(MODELS / "phase1_xgb.json"))
    out["models"]["xgboost_hist"] = {"train_s": round(time.time() - t0, 1),
                                      "best_iteration": int(getattr(xm, "best_iteration", 0)),
                                      "val": metrics(yv, pvx, thx), "test": metrics(yt, ptx, thx),
                                      "threshold": round(thx, 6), "model_mb": round((MODELS / "phase1_xgb.json").stat().st_size / 1024 / 1024, 3)}
    # 现有树基线
    base = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    pv0 = base.predict(Xv); pt0 = base.predict(Xt); th0 = best_threshold(yv, pv0, TARGET_FPR)
    out["models"]["tree_v20_hdr"] = {"val": metrics(yv, pv0, th0), "test": metrics(yt, pt0, th0),
                                     "threshold": round(th0, 6)}
    # 外部评测集
    for name, rel in (("live", "live_heldout/features.npz"), ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"].astype(np.float32); ye = e["y"].astype(np.int8)
        out.setdefault("external", {})[name] = {
            "lgbm_dart": metrics(ye, lg.predict(Xe, num_iteration=lg.current_iteration()), th),
            "xgboost_hist": metrics(ye, xm.predict_proba(Xe)[:, 1], thx),
            "tree_v20_hdr": metrics(ye, base.predict(Xe), th0),
        }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
