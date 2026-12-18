"""Train the production 9-score stack (adds the three ECSA ONNX models).

Features: production tree, 169k gbdt/extra/deep/dart, ECSA v2/v2-4x64/v3,
191k tree.  The ECSA base scores come from the original PyTorch models during
validation; at scan time the numerically aligned ONNX exports are used.
"""
from __future__ import annotations

import csv
import json
import time
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from tune_stack_20261212 import (  # noqa: E402
    B191, ECSA_TAGS, TREE, build_val, ecsa_ext_map, ecsa_val_map,
    logit, met, sig, th_at,
)

OUT_MODEL = ROOT / "data/models/stack_v2.json"
OUT_REPORT = ROOT / "data/reports/stack_v2_20261212.json"
SPLIT = ROOT / "data/reports/dataset_split.csv"
EXTERNAL = ("fixed_test", "live_heldout", "wave6", "wave7b", "wave10_heldout",
            "benign_4k", "benign_13397")
NAMES = ["prod", "gbdt", "extra", "deep", "dart", *ECSA_TAGS, "full191"]


def main() -> int:
    t0 = time.time()
    yy, ss, groups, feats = build_val()
    bmap = {str(s).lower(): float(v) for s, v in zip(B191["sha"], B191["oof"])}
    feats["full191"] = np.asarray([bmap.get(s, np.nan) for s in ss])
    for tag in ECSA_TAGS:
        m = ecsa_val_map(tag)
        feats[tag] = np.asarray([m.get(s, np.nan) for s in ss])
    print(f"[val] n={len(yy)} pos={int((yy==1).sum())} neg={int((yy==0).sum())}", flush=True)
    for n in NAMES:
        print(f"[val] {n} missing={int(np.isnan(feats[n]).sum())}", flush=True)

    F = np.column_stack([logit(feats[n]) for n in NAMES])
    med = np.nanmedian(F, axis=0)
    miss = np.isnan(F)
    F = np.where(miss, med, F)
    F = np.column_stack([F, miss.sum(1), miss[:, -1].astype(np.float64)])
    print(f"[val] F={F.shape}", flush=True)

    best = None
    for C in (0.01, 0.05, 0.1, 0.3, 1.0):
        oof = np.full(len(yy), np.nan)
        for tr, va in GroupKFold(n_splits=5).split(F, yy, groups):
            clf = make_pipeline(StandardScaler(),
                                LogisticRegression(C=C, max_iter=2000,
                                                   class_weight="balanced"))
            clf.fit(F[tr], yy[tr])
            oof[va] = clf.predict_proba(F[va])[:, 1]
        pauc = float(roc_auc_score(yy, oof, max_fpr=0.01))
        print(f"[C={C}] oof_auc={roc_auc_score(yy,oof):.6f} pAUC1={pauc:.6f}", flush=True)
        if best is None or pauc > best["pauc"]:
            best = {"C": C, "pauc": pauc, "oof": oof}

    clf = make_pipeline(StandardScaler(),
                        LogisticRegression(C=best["C"], max_iter=2000,
                                           class_weight="balanced"))
    clf.fit(F, yy)
    mean = [float(x) for x in clf[0].mean_]
    scale = [float(x) for x in clf[0].scale_]
    coef = [float(x) for x in clf[-1].coef_[0]]
    intercept = float(clf[-1].intercept_[0])

    blend_oof = sig(0.5 * logit(best["oof"]) + 0.5 * logit(feats["prod"]))
    th_blend = th_at(blend_oof[yy == 0], 0.004)
    model = {
        "version": 2,
        "kind": "logit_stack_blend",
        "features": NAMES,
        "tree_files": {
            "prod_v20": "tree_v20_hdr.txt",
            "prod_v28": "tree_v28.txt",
            "gbdt": "retrain_20261211_gbdt.txt",
            "extra": "retrain_20261211_extra.txt",
            "deep": "retrain_20261211_gbdt_deep.txt",
            "dart": "retrain_20261211_dart.txt",
            "full191": "retrain_20261211_gbdt_full191k.txt",
        },
        "ecsa_models": {tag: f"{tag}.onnx" for tag in ECSA_TAGS},
        "prod_blend": [0.9, 0.1],
        "mean": mean,
        "scale": scale,
        "coef": coef,
        "intercept": intercept,
        "feature_median": [float(x) for x in med],
        "missing_count": True,
        "full191_missing": True,
        "blend_weight": 0.5,
        "val_oof": {
            "auc": round(float(roc_auc_score(yy, best["oof"])), 6),
            "pauc_fpr1": round(best["pauc"], 6),
            "threshold_blend": round(th_blend, 6),
        },
        "C": best["C"],
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }

    meta_split = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
        SPLIT.open(encoding="utf-8"))}
    report = {"trained_at": model["trained_at"], "features": NAMES,
              "val": model["val_oof"], "external": {}}
    for ds in EXTERNAL:
        ty = np.asarray(TREE[f"y__{ds}"]).astype(np.int8)
        tsha = np.asarray([str(s).lower() for s in TREE[f"sha__{ds}"]])
        ext = {
            "prod": np.asarray(TREE[f"production_blend__{ds}"], dtype=np.float64),
            "gbdt": np.asarray(TREE[f"retrain_20261211_gbdt__{ds}"], dtype=np.float64),
            "extra": np.asarray(TREE[f"retrain_20261211_extra__{ds}"], dtype=np.float64),
            "deep": np.asarray(TREE[f"retrain_20261211_gbdt_deep__{ds}"], dtype=np.float64),
            "dart": np.asarray(TREE[f"retrain_20261211_dart__{ds}"], dtype=np.float64),
        }
        bmap_ds = {str(s).lower(): float(v) for s, v in zip(
            B191[f"sha__{ds}"], B191[f"prob__{ds}"])}
        ext["full191"] = np.asarray([bmap_ds.get(s, np.nan) for s in tsha])
        for tag in ECSA_TAGS:
            m = ecsa_ext_map(tag, ds)
            ext[tag] = np.asarray([m.get(s, np.nan) for s in tsha])
        A = np.column_stack([logit(ext[n]) for n in NAMES])
        miss = np.isnan(A)
        A = np.where(miss, np.asarray(med), A)
        A = np.column_stack([A, miss.sum(1), miss[:, -1].astype(np.float64)])
        A = (A - np.asarray(mean)) / np.asarray(scale)
        p_stack = sig(A @ np.asarray(coef) + intercept)
        p_blend = sig(0.5 * logit(p_stack) + 0.5 * logit(ext["prod"]))
        clean = np.asarray([meta_split.get(s) not in ("train", "val") for s in tsha])
        report["external"][ds] = {
            "clean_n": int(clean.sum()),
            "production_0.75": met(ty[clean], ext["prod"][clean], 0.75),
            "blend_0.75": met(ty[clean], p_blend[clean], 0.75),
            "blend_val_th": met(ty[clean], p_blend[clean], th_blend),
        }
        e = report["external"][ds]
        print(f"[ext] {ds} clean={e['clean_n']} "
              f"prod r={e['production_0.75'].get('recall')} fpr={e['production_0.75'].get('fpr')} | "
              f"blend r={e['blend_0.75'].get('recall')} fpr={e['blend_0.75'].get('fpr')}", flush=True)

    OUT_MODEL.write_text(json.dumps(model, ensure_ascii=False, indent=2), encoding="utf-8")
    OUT_REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"C": best["C"], "val": model["val_oof"],
                      "coef": dict(zip(NAMES + ["missing_count", "full191_missing"],
                                       [round(c, 4) for c in coef]))},
                     ensure_ascii=False, indent=2), flush=True)
    print(f"[done] {OUT_MODEL} {OUT_REPORT} {round(time.time()-t0,1)}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
