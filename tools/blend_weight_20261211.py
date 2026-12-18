"""快速检查新树/生产树权重；阈值仍在 val 白上选。"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
Z = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
META = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
    (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8"))}
DATASETS = ("fixed_test", "live_heldout", "wave6", "wave7b", "wave10_heldout",
            "benign_4k", "benign_13397")


def logit(p):
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def sig(z):
    z = np.asarray(z, dtype=np.float64)
    return np.where(z >= 0, 1 / (1 + np.exp(-z)), np.exp(z) / (1 + np.exp(z)))


def th(neg, fpr):
    b = np.sort(np.asarray(neg))[::-1]
    a = int(math.floor(fpr * len(b)))
    return float(np.nextafter(b[a - 1], np.inf)) if a else float(np.nextafter(b[0], np.inf))


def met(y, p, t):
    y = np.asarray(y)
    return {"recall": round(float((p[y == 1] >= t).mean()), 4) if (y == 1).any() else None,
            "fpr": round(float((p[y == 0] >= t).mean()), 4) if (y == 0).any() else None,
            "n": int(len(y))}


def main():
    out = {}
    for w in (0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8):
        pv = sig(w * logit(Z["production_blend__val_white"]) +
                 (1 - w) * logit(Z["retrain_20261211_gbdt__val_white"]))
        t = th(pv, 0.004)
        row = {"threshold": t, "clean": {}}
        for ds in DATASETS:
            y = Z[f"y__{ds}"]
            sha = [str(x).lower() for x in Z[f"sha__{ds}"]]
            clean = np.asarray([META.get(s) not in ("train", "val") for s in sha])
            p = sig(w * logit(Z[f"production_blend__{ds}"]) +
                    (1 - w) * logit(Z[f"retrain_20261211_gbdt__{ds}"]))
            row["clean"][ds] = met(y[clean], p[clean], t)
        out[str(w)] = row
        print(w, t, {d: row["clean"][d] for d in DATASETS if row["clean"][d]["n"]})
    (ROOT / "data/reports/blend_weight_20261211.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
