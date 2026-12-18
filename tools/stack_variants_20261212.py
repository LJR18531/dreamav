"""Compare deployable stack feature sets (LightGBM-only) on val + clean external.

Variants: 5 trees, 4 trees (drop dart), 5 trees + 191k, 4 trees + 191k.
The 191k tree is a LightGBM model (7 MB) and can ship in the scan-only package;
ECSA cannot (torch is excluded).
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from train_stack_prod_20261212 import (  # noqa: E402
    TREE, SPLIT, EXTERNAL, load_val, logit, sig, th_at, met,
)

B191_PATH = ROOT / "data/reports/retrain_tree_full191k_20261211_scores.npz"
B191 = np.load(B191_PATH, allow_pickle=True)
OUT = ROOT / "data/reports/stack_variants_20261212.json"


def fit(F, y, groups):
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
        if best is None or pauc > best["pauc"]:
            best = {"C": C, "pauc": pauc, "oof": oof}
    clf = make_pipeline(StandardScaler(),
                        LogisticRegression(C=best["C"], max_iter=2000,
                                           class_weight="balanced"))
    clf.fit(F, y)
    return clf, best


def main() -> int:
    y, sha, groups, feats = load_val()
    bsha = np.asarray([str(s).lower() for s in B191["sha"]])
    bmap = {s: float(v) for s, v in zip(bsha, B191["oof"])}
    feats["full191"] = np.asarray([bmap.get(s, np.nan) for s in sha])
    ok191 = int(np.isfinite(feats["full191"]).sum())
    print(f"[val] 191k covered {ok191}/{len(sha)}", flush=True)

    meta_split = {r["sha256"].lower(): r["split"] for r in csv.DictReader(
        SPLIT.open(encoding="utf-8"))}
    ext_rows = {}
    for ds in EXTERNAL:
        tsha = np.asarray([str(s).lower() for s in TREE[f"sha__{ds}"]])
        ext_rows[ds] = {
            "y": np.asarray(TREE[f"y__{ds}"]).astype(np.int8),
            "sha": tsha,
            "clean": np.asarray([meta_split.get(s) not in ("train", "val") for s in tsha]),
            "prod": np.asarray(TREE[f"production_blend__{ds}"], dtype=np.float64),
            "gbdt": np.asarray(TREE[f"retrain_20261211_gbdt__{ds}"], dtype=np.float64),
            "extra": np.asarray(TREE[f"retrain_20261211_extra__{ds}"], dtype=np.float64),
            "deep": np.asarray(TREE[f"retrain_20261211_gbdt_deep__{ds}"], dtype=np.float64),
            "dart": np.asarray(TREE[f"retrain_20261211_dart__{ds}"], dtype=np.float64),
            "full191": np.asarray(B191[f"prob__{ds}"], dtype=np.float64),
        }

    variants = {
        "trees5": ["prod", "gbdt", "extra", "deep", "dart"],
        "trees4": ["prod", "gbdt", "extra", "deep"],
        "trees5_191": ["prod", "gbdt", "extra", "deep", "dart", "full191"],
        "trees4_191": ["prod", "gbdt", "extra", "deep", "full191"],
    }
    report = {}
    for name, cols in variants.items():
        F = np.column_stack([logit(feats[c]) for c in cols])
        miss = np.isnan(F)
        med = np.nanmedian(F, axis=0)
        F = np.where(miss, med, F)
        F = np.column_stack([F, miss.sum(1)])
        clf, best = fit(F, y, groups)
        stack_oof = best["oof"]
        blend_oof = sig(0.5 * logit(stack_oof) + 0.5 * logit(feats["prod"]))
        th_blend = th_at(blend_oof[y == 0], 0.004)
        row = {"features": cols, "C": best["C"],
               "val": {"auc": round(float(roc_auc_score(y, stack_oof)), 6),
                       "pauc": round(best["pauc"], 6),
                       "th_blend": round(th_blend, 6)},
               "external": {}}
        for ds, d in ext_rows.items():
            A = np.column_stack([logit(d[c]) for c in cols])
            m = np.isnan(A)
            A = np.where(m, med, A)
            A = np.column_stack([A, m.sum(1)])
            p = clf.predict_proba(A)[:, 1]
            pb = sig(0.5 * logit(p) + 0.5 * logit(d["prod"]))
            c = d["clean"]
            row["external"][ds] = {
                "clean_n": int(c.sum()),
                "prod_0.75": met(d["y"][c], d["prod"][c], 0.75),
                "blend_0.75": met(d["y"][c], pb[c], 0.75),
            }
        report[name] = row
        e = row["external"]
        print(f"[{name}] val pAUC={row['val']['pauc']:.5f} th={th_blend:.4f} | "
              f"fixed {e['fixed_test']['blend_0.75'].get('recall')}/"
              f"{e['fixed_test']['blend_0.75'].get('fpr')} | "
              f"live {e['live_heldout']['blend_0.75'].get('recall')} | "
              f"wave7b {e['wave7b']['blend_0.75'].get('recall')} | "
              f"b4k {e['benign_4k']['blend_0.75'].get('fpr')} | "
              f"b13k {e['benign_13397']['blend_0.75'].get('fpr')}", flush=True)

    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[done] {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
