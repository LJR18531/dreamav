"""Phase 1：按文件来源日期做时间切分，检验 live 退化是否来自时间漂移。"""
from __future__ import annotations

import csv
import json
import re
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import xgboost as xgb
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
CORPUS = ROOT / "data/corpus"
OUT = ROOT / "data/reports/phase1_temporal.json"
SEED = 20261205
DATE_RE = re.compile(r"(?:Samples-|malware_)(20\d{2})[-_](\d{2})", re.I)


def load(p: Path) -> dict:
    z = np.load(p, allow_pickle=False); return {k: z[k] for k in z.files}


def date_map() -> dict[str, tuple[int, int]]:
    out = {}
    for name in ("manifest_black_all.csv", "manifest_white_all.csv"):
        p = CORPUS / name
        if not p.exists(): continue
        for r in csv.DictReader(p.open(encoding="utf-8", errors="replace")):
            sha = (r.get("sha256") or "").lower(); loc = r.get("locator") or ""
            m = DATE_RE.search(loc)
            if len(sha) == 64 and m:
                out[sha] = (int(m.group(1)), int(m.group(2)))
    return out


def th_at(y, s, fpr):
    neg = np.sort(s[y == 0]); return float(np.nextafter(np.quantile(neg, 1 - fpr), 1))


def met(y, s, th):
    d = {"n": int(len(y))}
    if len(set(y.tolist())) > 1: d["auc"] = round(float(roc_auc_score(y, s)), 6)
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def main() -> int:
    z = load(CACHE / "v5/features.npz"); X = z["X"].astype(np.float32); y = z["y"].astype(np.int8)
    split = np.asarray([str(s) for s in z["split"]]); sha = np.asarray([str(s).lower() for s in z["sha"]])
    dates = date_map(); rng = np.random.default_rng(SEED)
    tr = np.where(split == "train_pool")[0]; test = np.where(split == "fixed_test")[0]
    fit, cal, hold = [], [], []
    for i in tr:
        d = dates.get(sha[i])
        if y[i] == 0:
            (fit if rng.random() < .7 else cal if rng.random() < .5 else hold if False else cal).append(int(i))
        elif d is None:
            (fit if rng.random() < .7 else cal).append(int(i))
        elif d <= (2026, 6):
            fit.append(int(i))
        elif d <= (2026, 8):
            cal.append(int(i))
        else:
            hold.append(int(i))
    # 白样本重新分配，保证 cal 同时有白
    fit = np.asarray(fit); cal = np.asarray(cal); hold = np.asarray(hold)
    out = {"fit": len(fit), "cal": len(cal), "hold_2026_09_plus": len(hold),
           "fixed_test": len(test), "fit_pos": int(y[fit].sum()) if len(fit) else 0,
           "cal_pos": int(y[cal].sum()) if len(cal) else 0, "hold_pos": int(y[hold].sum()) if len(hold) else 0,
           "models": {}}
    if len(fit) == 0 or len(cal) == 0: raise SystemExit("empty temporal split")
    lg = lgb.train({"objective": "binary", "boosting_type": "dart", "num_leaves": 63,
                    "learning_rate": .05, "feature_fraction": .7, "bagging_fraction": .8,
                    "bagging_freq": 1, "num_threads": 8, "verbose": -1, "seed": SEED},
                   lgb.Dataset(X[fit], label=y[fit]), num_boost_round=160)
    pc = lg.predict(X[cal]); th = th_at(y[cal], pc, .001)
    out["models"]["lgbm_dart"] = {"threshold": round(th, 6), "cal": met(y[cal], pc, th)}
    if len(hold) and (y[hold] == 1).any(): out["models"]["lgbm_dart"]["hold"] = met(y[hold], lg.predict(X[hold]), th)
    out["models"]["lgbm_dart"]["test"] = met(y[test], lg.predict(X[test]), th)
    xm = xgb.XGBClassifier(n_estimators=280, max_depth=7, learning_rate=.05, subsample=.8,
                           colsample_bytree=.7, tree_method="hist", n_jobs=8,
                           random_state=SEED, eval_metric="auc", verbosity=0)
    xm.fit(X[fit], y[fit], verbose=False)
    px = xm.predict_proba(X[cal])[:, 1]; thx = th_at(y[cal], px, .001)
    out["models"]["xgboost"] = {"threshold": round(thx, 6), "cal": met(y[cal], px, thx)}
    if len(hold) and (y[hold] == 1).any(): out["models"]["xgboost"]["hold"] = met(y[hold], xm.predict_proba(X[hold])[:, 1], thx)
    out["models"]["xgboost"]["test"] = met(y[test], xm.predict_proba(X[test])[:, 1], thx)
    base = lgb.Booster(model_file=str(ROOT / "data/models/tree_v20_hdr.txt"))
    p0 = base.predict(X[cal]); th0 = th_at(y[cal], p0, .001)
    out["models"]["tree_v20"] = {"threshold": round(th0, 6), "cal": met(y[cal], p0, th0), "test": met(y[test], base.predict(X[test]), th0)}
    if len(hold) and (y[hold] == 1).any(): out["models"]["tree_v20"]["hold"] = met(y[hold], base.predict(X[hold]), th0)
    out["external"] = {}
    for name, rel in (("live", "live_heldout/features.npz"),
                      ("benign_4k", "benign_4k/features.npz"),
                      ("benign_13397", "benign_13397/features.npz")):
        e = load(EVAL / rel); Xe = e["X"].astype(np.float32); ye = e["y"].astype(np.int8)
        out["external"][name] = {"lgbm_dart": met(ye, lg.predict(Xe), th),
                                  "xgboost": met(ye, xm.predict_proba(Xe)[:, 1], thx),
                                  "tree_v20": met(ye, base.predict(Xe), th0)}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
