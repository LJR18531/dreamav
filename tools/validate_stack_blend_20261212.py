"""在 val 上验证 stack+production 的权重，避免用 clean 外部集选权重。"""
from __future__ import annotations

import json
import math
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
Z = np.load(ROOT / "data/reports/stack_tuning_20261212_scores.npz", allow_pickle=True)
POOL = np.load(ROOT / "data/cache/v10/retrain_20261211/pool.npz", allow_pickle=False)
SEL = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
OUT = ROOT / "data/reports/stack_blend_val_20261212.json"


def logit(p):
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def sig(z):
    z = np.asarray(z, dtype=np.float64)
    return np.where(z >= 0, 1 / (1 + np.exp(-z)), np.exp(z) / (1 + np.exp(z)))


def th(neg, fpr):
    b = np.sort(np.asarray(neg))[::-1]
    a = int(math.floor(fpr * len(b)))
    return float(np.nextafter(b[a - 1], np.inf)) if a else float(np.nextafter(b[0], np.inf))


def main():
    sp = np.asarray([str(s) for s in POOL["split"]])
    y = POOL["y"].astype(np.int8)
    sha = np.asarray([str(s).lower() for s in POOL["sha"]])
    idx = np.where(sp == "val")[0]
    X = POOL["X"][idx]
    yv = y[idx]
    ss = sha[idx]
    b20 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v20_hdr.txt"))
    b28 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v28.txt"))
    prod = 0.9 * np.asarray(b20.predict(X)) + 0.1 * np.asarray(b28.predict(X))
    pmap = {s: float(v) for s, v in zip(ss, prod)}
    zmap = {str(s).lower(): float(v) for s, v in zip(Z["val_sha"], Z["val_oof"])}
    keys = [s for s in ss if s in zmap]
    pv = np.asarray([pmap[s] for s in keys])
    zv = np.asarray([zmap[s] for s in keys])
    ymap = {s: int(v) for s, v in zip(ss, yv)}
    yy = np.asarray([ymap[s] for s in keys])
    out = {}
    for w in (0.0, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 1.0):
        p = sig(w * logit(zv) + (1 - w) * logit(pv))
        t = th(p[yy == 0], 0.004)
        out[str(w)] = {
            "threshold": round(t, 6),
            "val_auc": round(float(roc_auc_score(yy, p)), 6),
            "val_pauc1": round(float(roc_auc_score(yy, p, max_fpr=0.01)), 6),
            "val_fpr": round(float((p[yy == 0] >= t).mean()), 6),
            "val_recall": round(float((p[yy == 1] >= t).mean()), 5),
        }
        print(w, out[str(w)])
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(OUT)


if __name__ == "__main__":
    raise SystemExit(main())
