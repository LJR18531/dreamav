"""Train a production-feasible stack meta-model (5 LightGBM trees only).

The full tuning stack used 9 base scores including 3 PyTorch ECSA models and a
191k tree.  The BrewTotal scan-only package excludes torch and does not ship the
191k tree, so this script refits the same logit-stack design on the five scores
that can ship: production tree blend + 169k gbdt/extra/deep/dart.

Selection stays on val OOF (grouped 5-fold, threshold at white FPR=0.4%); the
external clean sets are only used for adjudication, never for fitting.
"""
from __future__ import annotations

import csv
import json
import math
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
POOL = np.load(ROOT / "data/cache/v10/retrain_20261211/pool.npz", allow_pickle=True)
TREE = np.load(ROOT / "data/reports/retrain_tree_20261211_scores.npz", allow_pickle=True)
B191 = np.load(ROOT / "data/reports/retrain_tree_full191k_20261211_scores.npz",
               allow_pickle=True)
STACK9 = ROOT / "data/reports/stack_tuning_20261212_scores.npz"
SPLIT = ROOT / "data/reports/dataset_split.csv"
OUT_MODEL = ROOT / "data/models/stack_v1.json"
OUT_REPORT = ROOT / "data/reports/stack_prod_20261212.json"
SEED = 20261212

TREE_FILES = {
    "prod_v20": "tree_v20_hdr.txt",
    "prod_v28": "tree_v28.txt",
    "gbdt": "retrain_20261211_gbdt.txt",
    "extra": "retrain_20261211_extra.txt",
    "deep": "retrain_20261211_gbdt_deep.txt",
    "dart": "retrain_20261211_dart.txt",
}
EXTERNAL = ("fixed_test", "live_heldout", "wave6", "wave7b", "wave10_heldout",
            "benign_4k", "benign_13397")
NAMES = ("prod", "gbdt", "extra", "deep", "dart", "full191")


def logit(p):
    p = np.clip(np.asarray(p, dtype=np.float64), 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def sig(z):
    z = np.asarray(z, dtype=np.float64)
    return np.where(z >= 0, 1 / (1 + np.exp(-z)), np.exp(z) / (1 + np.exp(z)))


def th_at(neg, fpr):
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(float(fpr) * len(b)))
    return (float(np.nextafter(b[0], np.inf)) if a <= 0 else
            float(np.nextafter(b[a - 1], np.inf)))


def met(y, p, th):
    y = np.asarray(y)
    d = {"n": int(len(y)), "positives": int((y == 1).sum()),
         "negatives": int((y == 0).sum()), "threshold": round(float(th), 6)}
    if len(set(y.tolist())) > 1:
        d["auc"] = round(float(roc_auc_score(y, p)), 6)
    if (y == 1).any():
        d["recall"] = round(float((p[y == 1] >= th).mean()), 4)
    if (y == 0).any():
        d["fpr"] = round(float((p[y == 0] >= th).mean()), 5)
    return d


def group_key(label, fam, bucket, i):
    return (f"b:{fam}") if int(label) == 1 else (f"w:{bucket}:{i % 5}")


def load_val():
    sp = np.asarray([str(s) for s in POOL["split"]])
    idx = np.where(sp == "val")[0]
    X = POOL["X"][idx]
    y = POOL["y"][idx].astype(np.int8)
    sha = np.asarray([str(s).lower() for s in POOL["sha"][idx]])
    fam = np.asarray([str(s) for s in POOL["family"][idx]])
    bucket = np.asarray([str(s) for s in POOL["bucket"][idx]])
    groups = np.asarray([group_key(y[i], fam[i], bucket[i], i) for i in range(len(y))],
                        dtype=object)
    trees = {}
    for name, fn in TREE_FILES.items():
        print(f"[val] predict {name} {fn}", flush=True)
        b = lgb.Booster(model_file=str(ROOT / "data/models" / fn))
        trees[name] = np.asarray(b.predict(X), dtype=np.float64)
    prod = 0.9 * trees["prod_v20"] + 0.1 * trees["prod_v28"]
    feats = {"prod": prod, "gbdt": trees["gbdt"], "extra": trees["extra"],
             "deep": trees["deep"], "dart": trees["dart"]}
    bmap = {str(s).lower(): float(v) for s, v in zip(B191["sha"], B191["oof"])}
    feats["full191"] = np.asarray([bmap.get(s, np.nan) for s in sha], dtype=np.float64)
    print(f"[val] 191k covered {int(np.isfinite(feats['full191']).sum())}/{len(sha)}",
          flush=True)
    return y, sha, groups, feats


def fit_meta(feats, y, groups):
    F = np.column_stack([logit(feats[n]) for n in NAMES])
    med = np.nanmedian(F, axis=0)
    miss = np.isnan(F)
    F = np.where(miss, med, F)
    F = np.column_stack([F, miss.sum(1)])
    best = None
    for C in (0.01, 0.05, 0.1, 0.3, 1.0):
        oof = np.full(len(y), np.nan)
        for tr, va in GroupKFold(n_splits=5).split(F, y, groups):
            clf = make_pipeline(StandardScaler(),
                                LogisticRegression(C=C, max_iter=2000,
                                                   class_weight="balanced"))
            clf.fit(F[tr], y[tr])
            oof[va] = clf.predict_proba(F[va])[:, 1]
        pauc = float(roc_auc_score(y, oof, max_fpr=0.01))
        th = th_at(oof[y == 0], 0.004)
        rec = float((oof[y == 1] >= th).mean())
        print(f"[C={C}] oof_auc={roc_auc_score(y, oof):.6f} pAUC1={pauc:.6f} "
              f"rec@0.4={rec:.4f}", flush=True)
        if best is None or pauc > best["pauc"]:
            best = {"C": C, "pauc": pauc, "oof": oof, "th": th, "rec": rec}
    clf = make_pipeline(StandardScaler(),
                        LogisticRegression(C=best["C"], max_iter=2000,
                                           class_weight="balanced"))
    clf.fit(F, y)
    return clf, best, F, med


def main() -> int:
    t0 = time.time()
    y, sha, groups, feats = load_val()
    print(f"[val] n={len(y)} pos={int((y==1).sum())} neg={int((y==0).sum())}", flush=True)
    clf, best, F, feature_median = fit_meta(feats, y, groups)

    prod_val = feats["prod"]
    stack_oof = best["oof"]
    blend_oof = sig(0.5 * logit(stack_oof) + 0.5 * logit(prod_val))
    th_stack = th_at(stack_oof[y == 0], 0.004)
    th_blend = th_at(blend_oof[y == 0], 0.004)
    print(f"[val] th_stack={th_stack:.6f} th_blend={th_blend:.6f}", flush=True)

    mean = [float(x) for x in clf[0].mean_]
    scale = [float(x) for x in clf[0].scale_]
    coef = [float(x) for x in clf[-1].coef_[0]]
    intercept = float(clf[-1].intercept_[0])

    model = {
        "version": 1,
        "kind": "logit_stack_blend",
        "features": list(NAMES),
        "tree_files": {
            "prod_v20": TREE_FILES["prod_v20"],
            "prod_v28": TREE_FILES["prod_v28"],
            "gbdt": TREE_FILES["gbdt"],
            "extra": TREE_FILES["extra"],
            "deep": TREE_FILES["deep"],
            "dart": TREE_FILES["dart"],
            "full191": "retrain_20261211_gbdt_full191k.txt",
        },
        "prod_blend": [0.9, 0.1],
        "mean": mean,
        "scale": scale,
        "coef": coef,
        "intercept": intercept,
        "feature_median": [float(x) for x in feature_median],
        "missing_count": True,
        "blend_weight": 0.5,
        "val_oof": {"auc": round(float(roc_auc_score(y, stack_oof)), 6),
                    "pauc_fpr1": round(best["pauc"], 6),
                    "recall_at_fpr_0.4": round(best["rec"], 5),
                    "threshold_stack": round(th_stack, 6),
                    "threshold_blend": round(th_blend, 6)},
        "C": best["C"],
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }

    # --- external adjudication (no fitting here) ---
    meta_split = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
        SPLIT.open(encoding="utf-8"))}
    z9 = np.load(STACK9, allow_pickle=True)
    report = {"trained_at": model["trained_at"], "val": model["val_oof"],
              "external": {}}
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
        ext["full191"] = np.asarray([bmap_ds.get(s, np.nan) for s in tsha],
                                    dtype=np.float64)
        A = np.column_stack([logit(ext[n]) for n in NAMES])
        miss = np.isnan(A)
        A = np.where(miss, np.asarray(feature_median), A)
        A = np.column_stack([A, miss.sum(1)])
        A = (A - np.asarray(mean)) / np.asarray(scale)
        p_stack = sig(A @ np.asarray(coef) + intercept)
        p_blend = sig(0.5 * logit(p_stack) + 0.5 * logit(ext["prod"]))
        p9 = np.asarray(z9[f"{ds}__prob"], dtype=np.float64) if f"{ds}__prob" in z9.files else None
        clean = np.asarray([meta_split.get(s) not in ("train", "val") for s in tsha])
        entry = {
            "n": int(len(ty)), "clean_n": int(clean.sum()),
            "clean_pos": int((ty[clean] == 1).sum()),
            "clean_neg": int((ty[clean] == 0).sum()),
            "production_0.75": {"legacy": met(ty, ext["prod"], 0.75),
                                "clean": met(ty[clean], ext["prod"][clean], 0.75)},
            "stack": {"clean": met(ty[clean], p_stack[clean], th_stack)},
            "blend_val_th": {"clean": met(ty[clean], p_blend[clean], th_blend)},
            "blend_0.75": {"clean": met(ty[clean], p_blend[clean], 0.75)},
        }
        if p9 is not None:
            entry["stack9_blend_val_th"] = {
                "clean": met(ty[clean],
                             sig(0.5 * logit(p9[clean]) + 0.5 * logit(ext["prod"][clean])),
                             0.7312764521085219)}
        report["external"][ds] = entry
        print(f"[ext] {ds} clean={int(clean.sum())} "
              f"prod@.75 r={entry['production_0.75']['clean'].get('recall')} "
              f"fpr={entry['production_0.75']['clean'].get('fpr')} | "
              f"blend r={entry['blend_0.75']['clean'].get('recall')} "
              f"fpr={entry['blend_0.75']['clean'].get('fpr')}", flush=True)
    z9.close()

    OUT_MODEL.write_text(json.dumps(model, ensure_ascii=False, indent=2), encoding="utf-8")
    OUT_REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"coef": dict(zip(NAMES, [round(c, 4) for c in coef])),
                      "intercept": round(intercept, 4),
                      "mean": [round(m, 4) for m in mean],
                      "scale": [round(s, 4) for s in scale],
                      "val": model["val_oof"]}, ensure_ascii=False, indent=2), flush=True)
    print(f"[done] {OUT_MODEL} {OUT_REPORT} {round(time.time()-t0,1)}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
