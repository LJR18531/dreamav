"""测试 max/加权融合是否能在 clean 上压过生产。"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
S = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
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
    vp = np.asarray(S["production_blend__val_white"])
    vg = np.asarray(S["retrain_20261211_gbdt__val_white"])
    vh = np.asarray(S["retrain_gbdt_prod_0.7__val_white"])
    out = {"targets": [0.004, 0.008, 0.015], "fusions": {}}
    fusions = {
        "prod": vp,
        "gbdt169": vg,
        "hybrid0.7": vh,
        "max(prod,gbdt169)": np.maximum(vp, vg),
        "max(prod,hybrid0.7)": np.maximum(vp, vh),
        "mean(prod,gbdt169)": (vp + vg) / 2,
    }
    # 191k only for rows available; skip val threshold here
    for name, v in fusions.items():
        rows = {}
        for target in out["targets"]:
            t = th(v, target)
            rows[f"{target:.4g}"] = {"threshold": t, "clean": {}}
            for ds in DS:
                y = np.asarray(S[f"y__{ds}"])
                p = np.maximum(S["production_blend__" + ds], S["retrain_20261211_gbdt__" + ds]) \
                    if name.startswith("max(prod,gbdt") else \
                    np.maximum(S["production_blend__" + ds], S["retrain_gbdt_prod_0.7__" + ds]) \
                    if name.startswith("max(prod,hybrid") else \
                    (S["production_blend__" + ds] + S["retrain_20261211_gbdt__" + ds]) / 2 \
                    if name.startswith("mean") else \
                    S[("production_blend" if name == "prod" else
                       "retrain_20261211_gbdt" if name == "gbdt169" else
                       "retrain_gbdt_prod_0.7") + "__" + ds]
                sha = [str(s).lower() for s in S[f"sha__{ds}"]]
                m = np.asarray([META.get(s) not in ("train", "val") for s in sha])
                rows[f"{target:.4g}"]["clean"][ds] = met(y[m], np.asarray(p)[m], t)
        out["fusions"][name] = rows
    path = ROOT / "data/reports/max_fusion_20261212.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    for name, rows in out["fusions"].items():
        print("\n", name)
        for t, row in rows.items():
            c = row["clean"]
            print(t, "th", round(row["threshold"], 4),
                  "fixed", c["fixed_test"], "live", c["live_heldout"],
                  "w6", c["wave6"], "w7", c["wave7b"],
                  "b4", c["benign_4k"], "b13", c["benign_13397"])
    print("[done]", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
