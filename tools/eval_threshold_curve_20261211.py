"""多阈值 clean 曲线：生产树 / 169k / 191k / 0.7 混合。

阈值仍在 val 白上选；clean 外部集只评测。另给“post-hoc 匹配外部门槛”
诊断（不作为部署选择依据）。
"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
S = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
B = np.load(ROOT / "data/reports/retrain_tree_full191k_20261211_scores.npz", allow_pickle=True)
POOL = np.load(ROOT / "data/cache/v10/retrain_20261211/pool.npz", allow_pickle=False)
META = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
    (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8"))}
TARGETS = (0.001, 0.002, 0.004, 0.006, 0.008, 0.01, 0.015, 0.02, 0.03, 0.05)
DATASETS = ("fixed_test", "live_heldout", "wave6", "wave7b", "wave10_heldout",
            "benign_4k", "benign_13397")
MODELS = ("production_blend", "retrain_20261211_gbdt", "retrain_gbdt_prod_0.7",
          "full191k")


def th_at(neg, fpr):
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(float(fpr) * len(b)))
    return (float(np.nextafter(b[0], np.inf)) if a <= 0 else
            float(np.nextafter(b[a - 1], np.inf)))


def metrics(y, p, th):
    y = np.asarray(y)
    d = {"n": int(len(y)), "negatives": int((y == 0).sum()),
         "positives": int((y == 1).sum()), "threshold": round(float(th), 6)}
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 4)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 5)
    return d


def main():
    # val white per model
    val = {
        "production_blend": np.asarray(S["production_blend__val_white"], dtype=np.float64),
        "retrain_20261211_gbdt": np.asarray(S["retrain_20261211_gbdt__val_white"], dtype=np.float64),
        "retrain_gbdt_prod_0.7": np.asarray(S["retrain_gbdt_prod_0.7__val_white"], dtype=np.float64),
    }
    # 191k OOF: 取 val 白
    pool_sha = np.asarray([str(s).lower() for s in POOL["sha"]])
    pool_sp = np.asarray([str(s) for s in POOL["split"]])
    pool_y = POOL["y"].astype(np.int8)
    bsha = np.asarray([str(s).lower() for s in B["sha"]])
    bmap = {s: i for i, s in enumerate(bsha)}
    vw_sha = [s for s, sp, y in zip(pool_sha, pool_sp, pool_y) if sp == "val" and y == 0]
    # 191k 候选是平衡抽样后的 95,744 白，只有被抽中的 val 白才有 OOF。
    vw_sha_b = [s for s in vw_sha if s in bmap]
    val["full191k"] = np.asarray([B["oof"][bmap[s]] for s in vw_sha_b], dtype=np.float64)
    # 外部分数
    ext = {}
    for m in ("production_blend", "retrain_20261211_gbdt", "retrain_gbdt_prod_0.7"):
        ext[m] = {ds: np.asarray(S[f"{m}__{ds}"], dtype=np.float64) for ds in DATASETS}
    ext["full191k"] = {ds: np.asarray(B[f"prob__{ds}"], dtype=np.float64) for ds in DATASETS}
    clean = {
        ds: np.asarray([META.get(str(s).lower()) not in ("train", "val")
                        for s in (S[f"sha__{ds}"] if m != "full191k" else B[f"sha__{ds}"])])
        for m in ("production_blend",) for ds in DATASETS
    }
    # clean 掩码按各模型 sha 单独算（顺序一致）
    clean = {}
    for m in MODELS:
        clean[m] = {}
        for ds in DATASETS:
            shas = (B[f"sha__{ds}"] if m == "full191k" else S[f"sha__{ds}"])
            clean[m][ds] = np.asarray([META.get(str(s).lower()) not in ("train", "val")
                                       for s in shas])
    out = {"targets": list(TARGETS), "models": {}}
    for m in MODELS:
        rows = {}
        for target in TARGETS:
            th = th_at(val[m], target)
            rows[f"{target:.4g}"] = {
                "threshold": round(th, 6),
                "val_white_fpr": round(float((val[m] >= th).mean()), 6),
                "clean": {ds: metrics(np.asarray(
                    S[f"y__{ds}"] if m != "full191k" else B[f"y__{ds}"])[clean[m][ds]],
                    ext[m][ds][clean[m][ds]], th) for ds in DATASETS},
            }
        out["models"][m] = rows
    # post-hoc: 匹配 production 在 clean benign_13397 上的 FPR（只作诊断）
    prod_rows = out["models"]["production_blend"]
    prod_th = 0.75
    yb = np.asarray(S["y__benign_13397"])
    cb = clean["production_blend"]["benign_13397"]
    prod_fpr = float((S["production_blend__benign_13397"][cb][yb[cb] == 0] >= prod_th).mean())
    diag = {"production_clean_benign13397_fpr_at_0.75": round(prod_fpr, 5),
            "models": {}}
    for m in MODELS:
        candidates = []
        for target in TARGETS:
            row = out["models"][m][f"{target:.4g}"]
            fpr = row["clean"]["benign_13397"].get("fpr")
            if fpr is None:
                continue
            candidates.append((abs(fpr - prod_fpr), target, row))
        if not candidates:
            continue
        _, target, row = min(candidates, key=lambda x: x[0])
        diag["models"][m] = {"matched_target": target,
                             "threshold": row["threshold"],
                             "clean": row["clean"]}
    out["posthoc_match_prod_benign"] = diag
    path = ROOT / "data/reports/threshold_curve_20261211.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    # 简表
    for m in MODELS:
        print(f"\n### {m}")
        for target in (0.002, 0.004, 0.006, 0.008, 0.01):
            row = out["models"][m][f"{target:.4g}"]
            c = row["clean"]
            print(f"valFPR {target:.3g} th={row['threshold']:.4f} "
                  f"fixed {c['fixed_test'].get('recall')}/{c['fixed_test'].get('fpr')} "
                  f"live {c['live_heldout'].get('recall')} "
                  f"w6 {c['wave6'].get('recall')} w7 {c['wave7b'].get('recall')} "
                  f"b4 {c['benign_4k'].get('fpr')} b13 {c['benign_13397'].get('fpr')}")
    print(json.dumps(diag, indent=2, ensure_ascii=False)[:8000])
    print(f"[done] {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
