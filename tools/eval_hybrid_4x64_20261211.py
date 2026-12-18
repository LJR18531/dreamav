"""4x64 ECSA + 最佳树候选的 hybrid clean 评测。"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
TREE_MODEL = "retrain_gbdt_prod_0.7"
ECSA_TAG = "ecsa_v2_4x64_20261211"


def sig(z):
    z = np.asarray(z, dtype=np.float64)
    return np.where(z >= 0, 1 / (1 + np.exp(-z)), np.exp(z) / (1 + np.exp(z)))


def logit(p):
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def met(y, p, th):
    y = np.asarray(y)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 6)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, p)), 5)
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 4)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 4)
    return d


def th_at(neg, fpr):
    b = np.sort(np.asarray(neg))[::-1]
    a = int(math.floor(fpr * len(b)))
    return float(np.nextafter(b[a - 1], np.inf)) if a else float(np.nextafter(b[0], np.inf))


def main():
    tz = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
    ez = np.load(ROOT / f"data/reports/{ECSA_TAG}_scores.npz", allow_pickle=True)
    er = json.loads((ROOT / f"data/reports/{ECSA_TAG}.json").read_text(encoding="utf-8"))
    sel = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
    vsha = [str(s).lower() for s in sel["val_white_sha"]]
    vtree = np.asarray(tz[f"{TREE_MODEL}__val_white"], dtype=np.float64)
    esha = [str(s).lower() for s in ez["val_white_sha"]]
    ev = np.asarray(ez["val_white_prob"], dtype=np.float64)
    tm = {s: v for s, v in zip(vsha, vtree)}
    em = {s: i for i, s in enumerate(esha)}
    keys = [s for s in esha if s in tm]
    pv = sig(0.9 * logit([tm[s] for s in keys]) + 0.1 * logit([ev[em[s]] for s in keys]))
    th = th_at(pv, 0.004)
    meta = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
        (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8"))}
    out = {"tree_model": TREE_MODEL, "ecsa_tag": ECSA_TAG,
           "weight_tree": 0.9, "weight_ecsa": 0.1,
           "val_n": len(keys), "threshold": th, "external": {}}
    for key in ez.files:
        if not key.startswith("prob__"):
            continue
        ds = key[len("prob__"):]
        tsha = [str(s).lower() for s in tz[f"sha__{ds}"]]
        tscore = np.asarray(tz[f"{TREE_MODEL}__{ds}"], dtype=np.float64)
        ty = np.asarray(tz[f"y__{ds}"], dtype=np.int8)
        tm = {s: (v, int(y)) for s, v, y in zip(tsha, tscore, ty)}
        esha_ds = [str(s).lower() for s in ez[f"sha__{ds}"]]
        ey = np.asarray(ez[f"y__{ds}"], dtype=np.int8)
        em = {s: i for i, s in enumerate(esha_ds)}
        pairs = [(s, tm[s][0], float(ez[key][em[s]]), int(ey[em[s]]))
                 for s in esha_ds if s in tm]
        y = np.asarray([p[3] for p in pairs])
        p = sig(0.9 * logit([p[1] for p in pairs]) + 0.1 * logit([p[2] for p in pairs]))
        clean = np.asarray([meta.get(p[0]) not in ("train", "val") for p in pairs])
        out["external"][ds] = met(y, p, th)
        if clean.any():
            out["clean_" + ds] = met(y[clean], p[clean], th)
    path = ROOT / "data/reports/hybrid_4x64_20261211.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False)[:12000])
    print(f"[done] {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
