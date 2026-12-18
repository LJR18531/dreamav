"""stack 与生产的 logit 加权融合 clean 评估。"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
S = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
Z = np.load(ROOT / "data/reports/stack_tuning_20261212_scores.npz", allow_pickle=True)
SEL = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
META = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
    (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8"))}
DS = ("fixed_test", "live_heldout", "wave6", "wave7b", "benign_4k", "benign_13397")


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


def met(y, p, t):
    y = np.asarray(y)
    return {"n": int(len(y)),
            "recall": round(float((p[y == 1] >= t).mean()), 4) if (y == 1).any() else None,
            "fpr": round(float((p[y == 0] >= t).mean()), 5) if (y == 0).any() else None}


def main():
    vsha = [str(s).lower() for s in SEL["val_white_sha"]]
    pv = {s: float(v) for s, v in zip(vsha, S["production_blend__val_white"])}
    zsha = [str(s).lower() for s in Z["val_sha"]]
    zv = {s: float(v) for s, v in zip(zsha, Z["val_oof"])}
    out = {}
    for w in (0.3, 0.4, 0.5, 0.6, 0.7):
        common = [s for s in vsha if s in zv]
        v = sig(w * logit(np.asarray([zv[s] for s in common])) +
                (1 - w) * logit(np.asarray([pv[s] for s in common])))
        t = th(v, 0.004)
        row = {"threshold": t, "clean": {}}
        for ds in DS:
            tsha = [str(s).lower() for s in S[f"sha__{ds}"]]
            prod = np.asarray(S[f"production_blend__{ds}"])
            zmap = {str(s).lower(): float(x) for s, x in
                    zip(Z[f"{ds}__sha"], Z[f"{ds}__prob"])}
            st = np.asarray([zmap.get(s, np.nan) for s in tsha])
            p = sig(w * logit(np.nan_to_num(st, nan=0.5)) +
                    (1 - w) * logit(prod))
            y = np.asarray(S[f"y__{ds}"])
            m = np.asarray([META.get(s) not in ("train", "val") for s in tsha])
            row["clean"][ds] = met(y[m], p[m], t)
        out[str(w)] = row
        print(w, "th", round(t, 4), row["clean"])
    path = ROOT / "data/reports/blend_stack_prod_20261212.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(path)


if __name__ == "__main__":
    main()
