"""Clean canonical-test adjudication for 0.5*stack + 0.5*production.

Canonical test is not in train/val and not used by the stack meta-model. Base
models are the production tree, 169k retrain trees, 191k tree, and ECSA 2/4/v3.
Thresholds are frozen from val (blend 0.731276) and production (0.75); no test
threshold tuning.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import torch
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(TOOLS))

from tune_stack_20261212 import ECSA_TAGS, build_val, logit, sig
from holdout_stack_blind_20261212 import (
    load_ecsa, predict_ecsa, metrics, boot_recall_diff, th_at_fpr,
)

OUT = ROOT / "data/reports/stack_clean_test_20261212.json"
SCORES = ROOT / "data/reports/stack_clean_test_20261212_scores.npz"
TEST_FEATURES = ROOT / "data/cache/v10/clean_test/features.npz"
TEST_TOKENS = ROOT / "data/cache/v10/clean_test/ecsa_tokens.npz"
SEED = 20261211
TH_BLEND = 0.7312764521085219
TH_PROD = 0.75


def main() -> int:
    t0 = time.time()
    torch.set_num_threads(14)

    # --- val stack meta-model (exact coefficients/order from tune_stack) ---
    yy, ss_val, _g, feats_val = build_val()
    b191v = np.load(ROOT / "data/reports/retrain_tree_full191k_20261211_scores.npz", allow_pickle=True)
    b191_map = {str(s).lower(): float(v) for s, v in zip(b191v["sha"], b191v["oof"])}
    feats_val["full191"] = np.asarray(
        [b191_map.get(str(s).lower(), np.nan) for s in ss_val], dtype=np.float64
    )
    for tag in ECSA_TAGS:
        z = np.load(ROOT / f"data/reports/{tag}_scores.npz", allow_pickle=True)
        m = {}
        for k in ("val_prob", "val_white_prob"):
            if k not in z.files:
                continue
            keys = z["val_sha"] if k == "val_prob" else z["val_white_sha"]
            for s, v in zip(keys, z[k]):
                m[str(s).lower()] = float(v)
        z.close()
        feats_val[tag] = np.asarray([m.get(str(s).lower(), np.nan) for s in ss_val], dtype=np.float64)
    names = ["prod", "gbdt", "extra", "deep", "dart",
             "ecsa_v2_20261211", "ecsa_v2_4x64_20261211",
             "ecsa_v3_4x64_20261212", "full191"]
    F = np.column_stack([logit(feats_val[n]) for n in names])
    med = np.nanmedian(F, axis=0)
    miss = np.isnan(F)
    F = np.where(miss, med, F)
    F = np.column_stack([F, miss.sum(1), miss[:, -1].astype(np.float64)])
    clf = make_pipeline(
        StandardScaler(),
        LogisticRegression(C=1.0, max_iter=2000, class_weight="balanced"),
    )
    clf.fit(F, yy)
    print(f"[stack] val={len(yy)} pos={int((yy==1).sum())} neg={int((yy==0).sum())}", flush=True)

    # --- canonical test features ---
    zf = np.load(TEST_FEATURES, allow_pickle=True)
    Xt = zf["X"].astype(np.float32)
    yt = zf["y"].astype(np.int8)
    st = np.asarray([str(s).lower() for s in zf["sha"]])
    print(f"[test] features={Xt.shape} black={int((yt==1).sum())} white={int((yt==0).sum())}", flush=True)

    feats = {}
    b20 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v20_hdr.txt"))
    b28 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v28.txt"))
    p20 = np.asarray(b20.predict(Xt), dtype=np.float64)
    p28 = np.asarray(b28.predict(Xt), dtype=np.float64)
    feats["prod"] = 0.9 * p20 + 0.1 * p28
    feats["v20"] = p20
    for name, fn in {
        "gbdt": "retrain_20261211_gbdt.txt",
        "extra": "retrain_20261211_extra.txt",
        "deep": "retrain_20261211_gbdt_deep.txt",
        "dart": "retrain_20261211_dart.txt",
        "full191": "retrain_20261211_gbdt_full191k.txt",
    }.items():
        b = lgb.Booster(model_file=str(ROOT / "data/models" / fn))
        feats[name] = np.asarray(b.predict(Xt), dtype=np.float64)

    # --- ECSA test tokens ---
    zt = np.load(TEST_TOKENS, allow_pickle=True)
    tmap = {str(s).lower(): i for i, s in enumerate(zt["sha"])}
    idx = np.asarray([tmap.get(s, -1) for s in st], dtype=np.int64)
    cov = idx >= 0
    T = np.zeros((len(st), 256), dtype=np.int16)
    T[cov] = zt["T"][idx[cov]]
    print(f"[test] ECSA tokens covered={cov.sum()}/{len(st)}", flush=True)
    for tag in ECSA_TAGS:
        model, temp = load_ecsa(tag)
        p = predict_ecsa(model, T, temp, batch=512)
        p[~cov] = np.nan
        feats[tag] = p
        print(f"[test] {tag} covered={np.isfinite(p).sum()}", flush=True)

    A = np.column_stack([logit(feats[n]) for n in names])
    mh = np.isnan(A)
    A = np.where(mh, med, A)
    A = np.column_stack([A, mh.sum(1), mh[:, -1].astype(np.float64)])
    p_stack = clf.predict_proba(A)[:, 1]
    p_prod = feats["prod"]
    p_blend = sig(0.5 * logit(p_stack) + 0.5 * logit(p_prod))
    p_v20 = feats["v20"]

    # --- leakage: test must be disjoint from every base/training partition ---
    sel = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
    fit = set(str(s).lower() for s in sel["fit_sha"])
    vbal = set(str(s).lower() for s in sel["val_bal_sha"])
    vwhite = set(str(s).lower() for s in sel["val_white_sha"])
    test_set = set(str(s).lower() for s in st)
    e = np.load(ROOT / "data/cache/v10/ecsa_tokens_trainval.npz", allow_pickle=True)
    ety = e["y"].astype(np.int8); esp = np.asarray([str(s) for s in e["split"]])
    esha = np.asarray([str(s).lower() for s in e["sha"]]); Tcache = e["T"]
    nonempty = (Tcache != 0).any(axis=1)
    ib = np.where((esp[nonempty] == "train") & (ety[nonempty] == 1))[0]
    iw = np.where((esp[nonempty] == "train") & (ety[nonempty] == 0))[0]
    rng = np.random.default_rng(SEED)
    n = min(len(ib), len(iw))
    ib = rng.choice(ib, n, replace=False) if len(ib) > n else ib
    iw = rng.choice(iw, n, replace=False) if len(iw) > n else iw
    etrain = set(str(s) for s in esha[nonempty][np.r_[ib, iw]])
    overlap = {
        "test": len(test_set),
        "in_selection_fit": len(test_set & fit),
        "in_val_bal": len(test_set & vbal),
        "in_val_white": len(test_set & vwhite),
        "in_ecsa_train_subset": len(test_set & etrain),
        "in_stack_meta_val": len(test_set & set(str(s).lower() for s in ss_val)),
    }
    print(f"[leak] {overlap}", flush=True)

    # --- metrics ---
    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "split": {"name": "canonical_test", "n": int(len(yt)),
                  "black": int((yt == 1).sum()), "white": int((yt == 0).sum())},
        "coverage": {"features": int(len(st)), "ecsa_tokens": int(cov.sum())},
        "thresholds": {"blend_val_fpr_0.4": TH_BLEND, "production": TH_PROD},
        "leakage": overlap,
        "blind_valid": all(overlap[k] == 0 for k in (
            "in_selection_fit", "in_val_bal", "in_val_white",
            "in_ecsa_train_subset", "in_stack_meta_val")),
        "metrics": {
            "stack_at_blend_th": metrics(yt, p_stack, TH_BLEND),
            "blend_at_blend_th": metrics(yt, p_blend, TH_BLEND),
            "blend_at_prod_0.75": metrics(yt, p_blend, TH_PROD),
            "production_at_0.75": metrics(yt, p_prod, TH_PROD),
            "v20_at_0.75": metrics(yt, p_v20, TH_PROD),
            "blend_at_test_fpr_0.4": metrics(yt, p_blend, th_at_fpr(p_blend[yt == 0], 0.004)),
            "production_at_test_fpr_0.4": metrics(yt, p_prod, th_at_fpr(p_prod[yt == 0], 0.004)),
        },
        "bootstrap": {
            "blend_vs_prod_at_0.75": boot_recall_diff(yt, p_blend, p_prod, TH_PROD, TH_PROD),
            "blend_vs_v20_at_0.75": boot_recall_diff(yt, p_blend, p_v20, TH_PROD, TH_PROD),
        },
    }
    m = out["metrics"]
    out["strict_dominance"] = {
        "blend_vs_prod_at_0.75": (
            m["blend_at_prod_0.75"]["recall"] > m["production_at_0.75"]["recall"]
            and m["blend_at_prod_0.75"]["fpr"] <= m["production_at_0.75"]["fpr"]
            and m["blend_at_prod_0.75"]["auc"] >= m["production_at_0.75"]["auc"]
            and m["blend_at_prod_0.75"]["pauc_fpr1"] >= m["production_at_0.75"]["pauc_fpr1"]
        ),
        "blend_vs_v20_at_0.75": (
            m["blend_at_prod_0.75"]["recall"] > m["v20_at_0.75"]["recall"]
            and m["blend_at_prod_0.75"]["fpr"] <= m["v20_at_0.75"]["fpr"]
        ),
    }
    out["deploy"] = bool(out["blind_valid"] and all(out["strict_dominance"].values()))
    out["seconds"] = round(time.time() - t0, 1)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    np.savez_compressed(
        SCORES, sha=np.asarray(st), y=yt, stack=p_stack, blend=p_blend,
        production=p_prod, v20=p_v20,
        **{n: feats[n] for n in names if n not in ("prod", "v20")},
    )
    print(json.dumps(out, ensure_ascii=False, indent=2)[:14000], flush=True)
    print(f"[done] {OUT} {out['seconds']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
