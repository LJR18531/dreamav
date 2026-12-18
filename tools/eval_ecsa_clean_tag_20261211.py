"""按 tag 计算 ECSA 外部 clean 子集指标。"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]


def met(y, p, th):
    y = np.asarray(y, dtype=np.int8)
    p = np.asarray(p, dtype=np.float64)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 8)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, p)), 6)
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 5)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 6)
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="ecsa_v2_20261211")
    args = ap.parse_args()
    rep = json.loads((ROOT / f"data/reports/{args.tag}.json").read_text(encoding="utf-8"))
    z = np.load(ROOT / f"data/reports/{args.tag}_scores.npz", allow_pickle=True)
    meta = {}
    with (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            meta[r["sha256"].lower()] = r["split"]
    out = {"tag": args.tag, "thresholds": rep["thresholds"], "clean": {}}
    for target in ("0.001", "0.004", "0.01"):
        th = rep["thresholds"][target]["threshold"]
        out["clean"][target] = {}
        for key in z.files:
            if not key.startswith("prob__"):
                continue
            ds = key[len("prob__"):]
            p = z[key]
            y = z[f"y__{ds}"]
            sha = [str(s).lower() for s in z[f"sha__{ds}"]]
            mask = np.asarray([meta.get(s) not in ("train", "val") for s in sha])
            if mask.any():
                out["clean"][target][ds] = met(y[mask], p[mask], th)
    path = ROOT / f"data/reports/{args.tag}_clean.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out["clean"], indent=2, ensure_ascii=False))
    print(f"[done] {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
