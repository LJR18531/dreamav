"""评估 tree + full202k 新模型的混合方案，寻找可替换方案。"""
from __future__ import annotations

import json
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "data/cache/v10"
EVAL = ROOT / "data/cache/v10_eval"
MODELS = ROOT / "data/models"
OUT = ROOT / "data/reports/hybrid_20261206.json"


def load(p):
    z = np.load(p, allow_pickle=False); return z


def met(y, s, th):
    y = np.asarray(y); s = np.asarray(s); d = {"n": int(len(y))}
    if (y == 1).any(): d["recall"] = round(float((s[y == 1] >= th).mean()), 4)
    if (y == 0).any(): d["fpr"] = round(float((s[y == 0] >= th).mean()), 5)
    return d


def th_fpr(neg, fpr=.001):
    return float(np.nextafter(np.quantile(np.sort(neg), 1 - fpr), 1.0))


def main() -> int:
    t20 = lgb.Booster(model_file=str(MODELS / "tree_v20_hdr.txt"))
    t28 = lgb.Booster(model_file=str(MODELS / "tree_v28.txt"))
    ng = lgb.Booster(model_file=str(MODELS / "full202k_lgbm.txt"))
    nd = lgb.Booster(model_file=str(MODELS / "full202k_lgbm_dart.txt"))
    sets = {}
    v5 = load(CACHE / "v5/features.npz"); i = np.where(np.asarray([str(s) for s in v5["split"]]) == "fixed_test")[0]
    sets["fixed_test"] = (v5["X"].astype(np.float32)[i], v5["y"].astype(np.int8)[i])
    for name in ("live_heldout", "wave6", "wave7b", "wave8_heldout", "wave10_heldout", "benign_4k", "benign_13397"):
        z = np.load(EVAL / name / "features.npz", allow_pickle=True)
        sets[name] = (z["X"].astype(np.float32), z["y"].astype(np.int8))
    scores = {}
    for name, (X, y) in sets.items():
        p20 = t20.predict(X); p28 = t28.predict(X); ngp = ng.predict(X); ndp = nd.predict(X)
        scores[name] = {"tree": 0.9 * p20 + 0.1 * p28, "new": ngp, "dart": ndp, "y": y}
    # 以 benign_4k 校准阈值，benign_13397 作为独立 FPR 观测
    cal = scores["benign_4k"]["y"]
    base_tree_th = th_fpr(scores["benign_4k"]["tree"], .001)
    new_th = th_fpr(scores["benign_4k"]["new"], .001)
    out = {"tree_threshold_fpr0.001": base_tree_th, "new_threshold_fpr0.001": new_th,
           "weights": {}, "stage": {}}
    names = ["fixed_test", "live_heldout", "wave6", "wave7b", "wave8_heldout", "wave10_heldout",
             "benign_4k", "benign_13397"]
    for w in (0.2, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9):
        hs = {n: w * scores[n]["tree"] + (1 - w) * scores[n]["new"] for n in scores}
        th = th_fpr(hs["benign_4k"], .001)
        ev = {n: met(scores[n]["y"], hs[n], th) for n in names}
        out["weights"][str(w)] = {"threshold": round(th, 6), "metrics": ev}
    # 两阶段 OR：tree 命中；或 tree 低但 new 高
    for w in (0.5, 0.7, 0.8):
        # 在 benign_4k 上选 new 阈值，使 union FPR=0.001
        tree = scores["benign_4k"]["tree"]; new = scores["benign_4k"]["new"]
        best = None
        for thn in np.quantile(new, np.linspace(.5, .999, 120)):
            pred = (tree >= base_tree_th) | (new >= thn)
            fpr = float(pred[cal == 0].mean())
            if fpr <= .001:
                best = float(thn)
        if best is None: best = new_th
        ev = {}
        for n in names:
            pred = (scores[n]["tree"] >= base_tree_th) | (scores[n]["new"] >= best)
            d = {"n": int(len(scores[n]["y"]))}
            if (scores[n]["y"] == 1).any(): d["recall"] = round(float(pred[scores[n]["y"] == 1].mean()), 4)
            if (scores[n]["y"] == 0).any(): d["fpr"] = round(float(pred[scores[n]["y"] == 0].mean()), 5)
            ev[n] = d
        out["stage"][str(w)] = {"new_threshold": round(best, 6), "metrics": ev}
    # 纯 tree 在相同校准阈值下的参考
    evt = {n: met(scores[n]["y"], scores[n]["tree"], base_tree_th) for n in names}
    out["tree_calibrated"] = {"threshold": round(base_tree_th, 6), "metrics": evt}
    # 生产阈值 .75
    evp = {n: met(scores[n]["y"], scores[n]["tree"], .75) for n in names}
    out["tree_prod"] = {"threshold": .75, "metrics": evp}
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)); return 0


if __name__ == "__main__":
    raise SystemExit(main())
