"""Phase 1：按恶意家族分组切分，独立校准集选阈值，再评 fixed_test/external。

目的：验证上一轮 fixed_test 高 recall 是否来自同家族/阈值泄漏。
"""
from __future__ import annotations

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
OUT = ROOT / "data/reports/phase1_grouped.json"
SEED = 20261205


def load(path: Path) -> dict:
    z = np.load(path, allow_pickle=False)
    return {k: z[k] for k in z.files}


def threshold_at_fpr(y: np.ndarray, s: np.ndarray, fpr: float) -> float:
    neg = np.sort(s[y == 0])
    if len(neg) == 0: return 0.5
    q = float(np.quantile(neg, 1 - fpr))
    return float(np.nextafter(q, 1.0))


def m(y: np.ndarray, s: np.ndarray, th: float) -> dict:
    out = {"n": int(len(y))}
    if len(set(y.tolist())) > 1: out["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): out["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): out["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return out


def split_indices(tr: np.ndarray, y: np.ndarray, fam: np.ndarray, rng) -> tuple[np.ndarray, ...]:
    benign = tr[y[tr] == 0]
    rng.shuffle(benign)
    nb = len(benign)
    btr, bcal, bval = benign[: int(nb * .7)], benign[int(nb * .7): int(nb * .85)], benign[int(nb * .85):]
    mal = tr[y[tr] == 1]
    groups: dict[str, list[int]] = {}
    for i in mal:
        g = str(fam[i]) or f"hash:{i}"
        if g == "unknown": g = f"hash:{i}"
        groups.setdefault(g, []).append(int(i))
    keys = list(groups); rng.shuffle(keys)
    n = len(keys); k1, k2 = int(n * .7), int(n * .85)
    mtr = [i for g in keys[:k1] for i in groups[g]]
    mcal = [i for g in keys[k1:k2] for i in groups[g]]
    mval = [i for g in keys[k2:] for i in groups[g]]
    return (np.asarray(btr.tolist() + mtr), np.asarray(bcal.tolist() + mcal),
            np.asarray(bval.tolist() + mval))


def main() -> int:
    z = load(CACHE); X = z["X"].astype(np.float32); y = z["y"].astype(np.int8)
    split = np.asarray([str(s) for s in z["split"]]); fam = np.asarray([str(s) for s in z["families"]])
    tr = np.where(split == "train_pool")[0]
    rng = np.random.default_rng(SEED)
    fit, cal, val = split_indices(tr, y, fam, rng)
    test = np.where(split == "fixed_test")[0]
    seen_fams = set(fam[fit].tolist()) - {"benign", "unknown"}
    test_seen = np.array([f in seen_fams or f in ("benign", "unknown") for f in fam[test]])
    out = {"fit_rows": len(fit), "cal_rows": len(cal), "val_rows": len(val),
           "test_rows": len(test), "test_seen_family_rows": int(test_seen.sum()),
           "test_unseen_family_rows": int((~test_seen).sum()), "models": {}}
    # DART：只用 fit 训练；val 不参与调参，保持校准/测试独立
    t0 = time.time()
    lg = lgb.train({"objective": "binary", "boosting_type": "dart", "num_leaves": 63,
                    "learning_rate": .05, "feature_fraction": .7, "bagging_fraction": .8,
                    "bagging_freq": 1, "num_threads": 8, "verbose": -1, "seed": SEED,
                    "drop_rate": .1}, lgb.Dataset(X[fit], label=y[fit]), num_boost_round=180)
    pcal = lg.predict(X[cal]); ptest = lg.predict(X[test])
    th = threshold_at_fpr(y[cal], pcal, .001)
    out["models"]["lgbm_dart"] = {"train_s": round(time.time() - t0, 1), "threshold": round(th, 6),
                                   "cal": m(y[cal], pcal, th), "test": m(y[test], ptest, th),
                                   "test_seen": m(y[test][test_seen], ptest[test_seen], th),
                                   "test_unseen": m(y[test][~test_seen], ptest[~test_seen], th)}
    # XGB
    t0 = time.time()
    xm = xgb.XGBClassifier(n_estimators=300, max_depth=7, learning_rate=.05, subsample=.8,
                           colsample_bytree=.7, tree_method="hist", n_jobs=8,
                           random_state=SEED, eval_metric="auc", verbosity=0)
    xm.fit(X[fit], y[fit], verbose=False)
    pcalx = xm.predict_proba(X[cal])[:, 1]; ptestx = xm.predict_proba(X[test])[:, 1]
    thx = threshold_at_fpr(y[cal], pcalx, .001)
    out["models"]["xgboost_hist"] = {"train_s": round(time.time() - t0, 1), "threshold": round(thx, 6),
                                      "cal": m(y[cal], pcalx, thx), "test": m(y[test], ptestx, thx),
                                      "test_seen": m(y[test][test_seen], ptestx[test_seen], thx),
                                      "test_unseen": m(y[test][~test_seen], ptestx[~test_seen], thx)}
    # baseline 同一校准集
    base = lgb.Booster(model_file=str(ROOT / "data/models/tree_v20_hdr.txt"))
    pcal0 = base.predict(X[cal]); ptest0 = base.predict(X[test]); th0 = threshold_at_fpr(y[cal], pcal0, .001)
    out["models"]["tree_v20_hdr"] = {"threshold": round(th0, 6), "cal": m(y[cal], pcal0, th0),
                                      "test": m(y[test], ptest0, th0),
                                      "test_seen": m(y[test][test_seen], ptest0[test_seen], th0),
                                      "test_unseen": m(y[test][~test_seen], ptest0[~test_seen], th0)}
    out["external"] = {}
    for name, rel in (("live", "live_heldout/features.npz"), ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"].astype(np.float32); ye = e["y"].astype(np.int8)
        out["external"][name] = {
            "lgbm_dart": m(ye, lg.predict(Xe), th), "xgboost_hist": m(ye, xm.predict_proba(Xe)[:, 1], thx),
            "tree_v20_hdr": m(ye, base.predict(Xe), th0)}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
