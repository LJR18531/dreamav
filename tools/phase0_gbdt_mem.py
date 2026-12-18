"""Phase 0：三套 GBDT 同时驻留/预测的近似峰值内存（不是效果评测）。"""
from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

import catboost as cb
import lightgbm as lgb
import numpy as np
import psutil
import xgboost as xgb

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10/v5/features.npz"
REPORT = ROOT / "data/reports/phase0_gbdt_memory.json"


def rss() -> float:
    return psutil.Process().memory_info().rss / 1024 / 1024


def main() -> int:
    z = np.load(CACHE, allow_pickle=False)
    X = z["X"].astype(np.float32); y = z["y"].astype(np.int8); split = z["split"]
    idx = np.where(split == "fixed_test")[0]
    rng = np.random.default_rng(20261205)
    pos = idx[y[idx] == 1]; neg = idx[y[idx] == 0]
    take = np.concatenate([rng.choice(pos, min(len(pos), 2500), replace=False),
                           rng.choice(neg, min(len(neg), 2500), replace=False)])
    rng.shuffle(take)
    X5 = X[take]; y5 = y[take]
    tr = take[:4000]; te = take[4000:]
    Xtr, ytr = X[tr], y[tr]
    out = {"rss_start_mb": round(rss(), 1), "train_rows": int(len(tr)), "test_rows": int(len(te)),
           "models": {}, "train_seconds": {}, "predict_5k_ms": {}}
    t0 = time.perf_counter()
    lmodel = lgb.train({"objective": "binary", "verbosity": -1, "num_threads": 4,
                        "num_leaves": 31, "learning_rate": 0.1},
                       lgb.Dataset(Xtr, label=ytr), num_boost_round=80)
    out["train_seconds"]["lightgbm"] = round(time.perf_counter() - t0, 2)
    out["rss_lightgbm_mb"] = round(rss(), 1)
    t0 = time.perf_counter()
    xmodel = xgb.XGBClassifier(n_estimators=80, max_depth=6, learning_rate=0.1,
                               tree_method="hist", n_jobs=4, verbosity=0)
    xmodel.fit(Xtr, ytr)
    out["train_seconds"]["xgboost"] = round(time.perf_counter() - t0, 2)
    out["rss_xgb_mb"] = round(rss(), 1)
    t0 = time.perf_counter()
    cmodel = cb.CatBoostClassifier(iterations=80, depth=6, learning_rate=0.1,
                                   verbose=False, thread_count=4, allow_writing_files=False)
    cmodel.fit(Xtr, ytr)
    out["train_seconds"]["catboost"] = round(time.perf_counter() - t0, 2)
    out["rss_all_models_mb"] = round(rss(), 1)
    # 同时预测 5k
    t0 = time.perf_counter()
    lmodel.predict(X5); xmodel.predict_proba(X5); cmodel.predict_proba(X5)
    out["predict_5k_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    out["rss_after_predict_mb"] = round(rss(), 1)
    with tempfile.NamedTemporaryFile(suffix=".cbm", delete=False) as fh:
        cb_path = Path(fh.name)
    cmodel.save_model(str(cb_path))
    try:
        cb_size = cb_path.stat().st_size / 1024 / 1024
    finally:
        cb_path.unlink(missing_ok=True)
    out["model_size_mb"] = {
        "lightgbm": round(len(lmodel.model_to_string()) / 1024 / 1024, 2),
        "xgboost": round(len(xmodel.get_booster().save_raw()) / 1024 / 1024, 2),
        "catboost": round(cb_size, 2),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
