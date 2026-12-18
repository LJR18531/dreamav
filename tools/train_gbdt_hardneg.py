"""Phase 1：把 5k 本机 hard negative 只加入训练，重训并评估。"""
from __future__ import annotations

import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import xgboost as xgb
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
OUT = ROOT / "data/reports/phase1_hardneg_eval.json"
SEED = 20261205


def load(path: Path) -> dict:
    z = np.load(path, allow_pickle=False); return {k: z[k] for k in z.files}


def th_at(y, s, fpr):
    neg = np.sort(s[y == 0]); return float(np.nextafter(np.quantile(neg, 1 - fpr), 1))


def met(y, s, th):
    d = {"n": int(len(y))}
    if len(set(y.tolist())) > 1: d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def split_idx(tr, y, fam, rng):
    ben = tr[y[tr] == 0]; rng.shuffle(ben); n = len(ben)
    btr, bcal = ben[: int(n * .7)], ben[int(n * .7): int(n * .85)]
    mal = tr[y[tr] == 1]; groups = {}
    for i in mal:
        g = str(fam[i]) or f"h:{i}"; g = f"h:{i}" if g == "unknown" else g
        groups.setdefault(g, []).append(int(i))
    keys = list(groups); rng.shuffle(keys); k = int(len(keys) * .7)
    mtr = [i for g in keys[:k] for i in groups[g]]
    mcal = [i for g in keys[k:] for i in groups[g]]
    return np.asarray(btr.tolist() + mtr), np.asarray(bcal.tolist() + mcal)


def main() -> int:
    z = load(CACHE / "v5/features.npz"); X = z["X"].astype(np.float32); y = z["y"].astype(np.int8)
    split = np.asarray([str(s) for s in z["split"]]); fam = np.asarray([str(s) for s in z["families"]])
    hn = load(CACHE / "hardneg_phase1/features.npz"); Xh = hn["X"].astype(np.float32); yh = hn["y"].astype(np.int8)
    if Xh.shape[1] != X.shape[1]: raise SystemExit(f"dim mismatch {Xh.shape} vs {X.shape}")
    tr = np.where(split == "train_pool")[0]; test = np.where(split == "fixed_test")[0]
    fit, cal = split_idx(tr, y, fam, np.random.default_rng(SEED))
    Xfit = np.vstack([X[fit], Xh]); yfit = np.concatenate([y[fit], yh])
    out = {"fit_rows": int(len(fit)), "hardneg_rows": int(len(Xh)), "test_rows": int(len(test)), "models": {}}
    t0 = time.time()
    lg = lgb.train({"objective": "binary", "boosting_type": "dart", "num_leaves": 63,
                    "learning_rate": .05, "feature_fraction": .7, "bagging_fraction": .8,
                    "bagging_freq": 1, "num_threads": 8, "verbose": -1, "seed": SEED,
                    "drop_rate": .1}, lgb.Dataset(Xfit, label=yfit), num_boost_round=180)
    pcal = lg.predict(X[cal]); pt = lg.predict(X[test]); th = th_at(y[cal], pcal, .001)
    out["models"]["lgbm_dart_hn"] = {"train_s": round(time.time() - t0, 1), "threshold": round(th, 6),
                                      "cal": met(y[cal], pcal, th), "test": met(y[test], pt, th)}
    t0 = time.time()
    xm = xgb.XGBClassifier(n_estimators=300, max_depth=7, learning_rate=.05, subsample=.8,
                           colsample_bytree=.7, tree_method="hist", n_jobs=8,
                           random_state=SEED, eval_metric="auc", verbosity=0)
    xm.fit(Xfit, yfit, verbose=False)
    pcalx = xm.predict_proba(X[cal])[:, 1]; ptx = xm.predict_proba(X[test])[:, 1]; thx = th_at(y[cal], pcalx, .001)
    out["models"]["xgboost_hist_hn"] = {"train_s": round(time.time() - t0, 1), "threshold": round(thx, 6),
                                         "cal": met(y[cal], pcalx, thx), "test": met(y[test], ptx, thx)}
    out["external"] = {}
    for name, rel in (("live", "live_heldout/features.npz"),
                      ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"].astype(np.float32); ye = e["y"].astype(np.int8)
        out["external"][name] = {"lgbm_dart_hn": met(ye, lg.predict(Xe), th),
                                  "xgboost_hist_hn": met(ye, xm.predict_proba(Xe)[:, 1], thx)}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
