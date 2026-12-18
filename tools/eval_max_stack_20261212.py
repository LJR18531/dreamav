"""max(production, stack) 的 clean 评估。"""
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
    common = [s for s in vsha if s in zv]
    vmax = np.maximum(np.asarray([pv[s] for s in common]),
                      np.asarray([zv[s] for s in common]))
    out = {"targets": {}}
    for target in (0.004, 0.006, 0.008, 0.01):
        t = th(vmax, target)
        row = {"threshold": t, "clean": {}}
        for ds in DS:
            prod = np.asarray(S[f"production_blend__{ds}"])
            st = np.asarray(Z[f"{ds}__prob"])
            # stack/树 sha 顺序不同；用 sha 对齐到树顺序
            tsha = [str(s).lower() for s in S[f"sha__{ds}"]]
            ssha = [str(s).lower() for s in Z[f"{ds}__sha"]]
            sm = {s: float(v) for s, v in zip(ssha, st)}
            st2 = np.asarray([sm.get(s, np.nan) for s in tsha])
            p = np.maximum(prod, st2)
            y = np.asarray(S[f"y__{ds}"])
            m = np.asarray([META.get(s) not in ("train", "val") for s in tsha])
            ok = ~np.isnan(p)
            row["clean"][ds] = met(y[m & ok], p[m & ok], t)
        out["targets"][f"{target:.4g}"] = row
    path = ROOT / "data/reports/max_stack_20261212.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    for k, v in out["targets"].items():
        print(k, "th", round(v["threshold"], 4), v["clean"])
    print(path)


if __name__ == "__main__":
    main()
