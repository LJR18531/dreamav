"""训练 TriplePrism mnemonic 模型并评估域外样本。"""
from __future__ import annotations

import csv
import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
MODELS = ROOT / "data/models"
OUT = ROOT / "data/reports/mnemonic_model_20261206.json"
SEED = 20261206


def met(y, s, th):
    d = {"n": int(len(y))}
    if len(set(y.tolist())) > 1: d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def thfpr(neg, fpr=.001): return float(np.nextafter(np.quantile(np.sort(neg), 1-fpr), 1.0))


def main() -> int:
    z = np.load(CACHE / "mnemonic_trainval.npz", allow_pickle=True)
    X = z["X"]; y = z["y"]; split = np.asarray([str(s) for s in z["split"]])
    tr = split == "train"; va = split == "val"
    xb, yb = X[tr & (y == 1)], y[tr & (y == 1)]
    xw, yw = X[tr & (y == 0)], y[tr & (y == 0)]
    n = min(len(xb), len(xw)); rng = np.random.default_rng(SEED)
    xb = xb[rng.choice(len(xb), n, replace=False)] if len(xb) > n else xb
    xw = xw[rng.choice(len(xw), n, replace=False)] if len(xw) > n else xw
    Xt = np.vstack([xb, xw]); yt = np.r_[np.ones(len(xb)), np.zeros(len(xw))].astype(np.int8)
    Xv = X[va & (y == 1)]; Xvw = X[va & (y == 0)]
    t0 = time.time()
    lg = lgb.train({"objective":"binary","boosting_type":"gbdt","num_leaves":63,"learning_rate":.04,
                    "feature_fraction":.8,"bagging_fraction":.85,"bagging_freq":1,"min_data_in_leaf":40,
                    "num_threads":8,"verbose":-1,"seed":SEED}, lgb.Dataset(Xt, label=yt), num_boost_round=500)
    pv = lg.predict(Xvw); th = thfpr(pv, .001)
    lg.save_model(str(MODELS / "mnemonic_20261206.txt"))
    out = {"train": {"n": int(len(yt)), "black": int(len(xb)), "white": int(len(xw))},
           "val": {"black": int(len(Xv)), "white": int(len(Xvw))},
           "threshold_fpr0.001": round(th, 6), "train_s": round(time.time()-t0,1), "external": {}}
    e = np.load(CACHE / "mnemonic_eval.npz", allow_pickle=True)
    Xe = e["X"]; ye = e["y"]; fam = np.asarray([str(s) for s in e["families"]])
    for name in sorted(set(fam.tolist())):
        m = fam == name; out["external"][name] = met(ye[m], lg.predict(Xe[m]), th)
    OUT.write_text(json.dumps(out,indent=2,ensure_ascii=False),encoding="utf-8")
    print(json.dumps(out,indent=2,ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
