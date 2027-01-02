"""Blind source/time holdout check for 0.5*stack + 0.5*production.

The split is the existing fit=150246 / hold=21450 split:
- hold black: train split, PE source date 2024-12-26 (6,511)
- hold white: train split, bucket third_exe (14,939)
- fit: train strict 1:1 after removing hold (150,246 = 75,123/75,123)

The stack meta-model is trained on val only (no holdout). Base-model overlap
with the holdout is measured and reported; if it is non-zero this is NOT a
clean blind test even when the meta-model itself is clean.
"""
from __future__ import annotations

import json
import math
import os
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import torch
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from tune_stack_20261212 import (
    B191,
    ECSA_TAGS,
    build_val,
    logit,
    sig,
)

from dreamav.features.mnemonic_vocab import normalize_tokens
from dreamav.models.ecsa_v2 import ECSAv2, ECSAv2Config
from dreamav.models.ecsa_v3 import ECSAv3

OUT = ROOT / "data/reports/holdout_stack_20261212.json"
SCORES = ROOT / "data/reports/holdout_stack_20261212_scores.npz"
POOL_PATH = ROOT / "data/cache/v10/retrain_20261211/pool.npz"
ECSA_CACHE = ROOT / "data/cache/v10/ecsa_tokens_trainval.npz"
SEED = 20261211
TH_BLEND = 0.7312764521085219
TH_PROD = 0.75


def th_at_fpr(neg: np.ndarray, fpr: float) -> float:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(float(fpr) * len(b)))
    return float(np.nextafter(b[a - 1], np.inf)) if a else float(np.nextafter(b[0], np.inf))


def metrics(y: np.ndarray, p: np.ndarray, th: float) -> dict:
    y = np.asarray(y, dtype=np.int8)
    p = np.asarray(p, dtype=np.float64)
    out = {"n": len(y), "positives": int((y == 1).sum()),
           "negatives": int((y == 0).sum()), "threshold": round(float(th), 8)}
    if len(set(y.tolist())) > 1:
        out["auc"] = round(float(roc_auc_score(y, p)), 6)
        out["pauc_fpr1"] = round(float(roc_auc_score(y, p, max_fpr=0.01)), 6)
        out["average_precision"] = round(float(average_precision_score(y, p)), 6)
    if (y == 1).any():
        out["recall"] = round(float((p[y == 1] >= th).mean()), 6)
    if (y == 0).any():
        out["fpr"] = round(float((p[y == 0] >= th).mean()), 6)
    tp = int(((p >= th) & (y == 1)).sum())
    fp = int(((p >= th) & (y == 0)).sum())
    out["tp"] = tp
    out["fp"] = fp
    out["precision"] = round(tp / max(1, tp + fp), 6)
    return out


def boot_recall_diff(y: np.ndarray, new: np.ndarray, old: np.ndarray,
                     th_new: float, th_old: float, n_boot: int = 2000,
                     seed: int = SEED) -> dict:
    y = np.asarray(y, dtype=np.int8)
    pos = np.where(y == 1)[0]
    rng = np.random.default_rng(seed)
    hn = (new >= th_new).astype(np.float64)
    ho = (old >= th_old).astype(np.float64)
    diffs = np.empty(n_boot, dtype=np.float64)
    for i in range(n_boot):
        take = rng.choice(pos, size=len(pos), replace=True)
        diffs[i] = hn[take].mean() - ho[take].mean()
    return {
        "n_pos": len(pos),
        "delta": round(float(hn[pos].mean() - ho[pos].mean()), 6),
        "ci95": [round(float(np.percentile(diffs, 2.5)), 6),
                 round(float(np.percentile(diffs, 97.5)), 6)],
        "p_delta_gt0": round(float((diffs > 0).mean()), 4),
        "bootstrap": n_boot,
    }


def load_ecsa(tag: str) -> tuple[torch.nn.Module, float]:
    model_path = ROOT / "data/models" / f"{tag}.pt"
    meta_path = ROOT / "data/models" / f"{tag}.meta.json"
    ck = torch.load(model_path, map_location="cpu", weights_only=False)
    cfg = ECSAv2Config.from_dict(ck["config"])
    model = ECSAv3(cfg) if tag.startswith("ecsa_v3") else ECSAv2(cfg)
    model.load_state_dict(ck["state"])
    model.eval()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    return model, float(meta["temperature"])


@torch.no_grad()
def predict_ecsa(model: torch.nn.Module, T: np.ndarray, temp: float,
                 batch: int = 512) -> np.ndarray:
    out = np.empty(len(T), dtype=np.float64)
    model.eval()
    for i in range(0, len(T), batch):
        x = torch.from_numpy(np.asarray(T[i:i + batch], dtype=np.int64))
        z = model(x).detach().cpu().numpy().astype(np.float64)
        out[i:i + batch] = 1.0 / (1.0 + np.exp(-z / temp))
    return out


def main() -> int:
    t0 = time.time()
    torch.set_num_threads(14)

    pool = np.load(POOL_PATH, allow_pickle=True)
    X = pool["X"]
    y = pool["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in pool["split"]])
    sha = np.asarray([str(s).lower() for s in pool["sha"]])
    bucket = np.asarray([str(s) for s in pool["bucket"]])
    meta = {}
    import csv
    with (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            meta[r["sha256"].lower()] = r
    src = np.asarray([
        os.path.basename(os.path.dirname(meta.get(s, {}).get("source", "")))
        for s in sha
    ])
    hold = ((sp == "train") & (y == 1) & (src == "2024-12-26")) | \
           ((sp == "train") & (y == 0) & (bucket == "third_exe"))
    hold_idx = np.where(hold)[0]
    yh = y[hold_idx]
    sh = sha[hold_idx]
    print(f"[hold] n={len(hold_idx)} black={(yh == 1).sum()} white={(yh == 0).sum()}", flush=True)

    # --- val stack meta-model (same as tune_stack: C=1.0, features/order) ---
    yy, ss_val, _groups, feats_val = build_val()
    # build_val in the current tree was reduced to tree features; restore the
    # 191k OOF and ECSA val maps used by the saved stack tuning run.
    bsha_val = [str(s).lower() for s in B191["sha"]]
    bmap_val = {s: float(v) for s, v in zip(bsha_val, B191["oof"])}
    feats_val["full191"] = np.asarray(
        [bmap_val.get(s, np.nan) for s in [str(x).lower() for x in ss_val]],
        dtype=np.float64,
    )
    for tag in ECSA_TAGS:
        zz = np.load(ROOT / f"data/reports/{tag}_scores.npz", allow_pickle=True)
        m = {}
        for k in ("val_prob", "val_white_prob"):
            if k not in zz.files:
                continue
            keys = zz["val_sha"] if k == "val_prob" else zz["val_white_sha"]
            for s, v in zip(keys, zz[k]):
                m[str(s).lower()] = float(v)
        zz.close()
        feats_val[tag] = np.asarray(
            [m.get(str(s).lower(), np.nan) for s in ss_val], dtype=np.float64
        )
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
    print(f"[stack] val n={len(yy)} pos={int((yy == 1).sum())} "
          f"neg={int((yy == 0).sum())} coef="
          f"{[round(float(x), 4) for x in clf[-1].coef_[0][:9]]}", flush=True)

    # --- holdout tree/base features ---
    Xh = np.ascontiguousarray(X[hold_idx])
    tree_models = {
        "gbdt": "retrain_20261211_gbdt.txt",
        "extra": "retrain_20261211_extra.txt",
        "deep": "retrain_20261211_gbdt_deep.txt",
        "dart": "retrain_20261211_dart.txt",
    }
    feats_h = {}
    b20 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v20_hdr.txt"))
    b28 = lgb.Booster(model_file=str(ROOT / "data/models/tree_v28.txt"))
    p20 = np.asarray(b20.predict(Xh), dtype=np.float64)
    p28 = np.asarray(b28.predict(Xh), dtype=np.float64)
    feats_h["prod"] = 0.9 * p20 + 0.1 * p28
    feats_h["v20"] = p20
    for name, fn in tree_models.items():
        b = lgb.Booster(model_file=str(ROOT / "data/models" / fn))
        feats_h[name] = np.asarray(b.predict(Xh), dtype=np.float64)

    # 191k OOF
    b_sha = [str(s).lower() for s in B191["sha"]]
    b_map = {s: float(v) for s, v in zip(b_sha, B191["oof"])}
    feats_h["full191"] = np.asarray([b_map.get(s, np.nan) for s in sh], dtype=np.float64)
    print(f"[191] covered={np.isfinite(feats_h['full191']).sum()}/{len(sh)}", flush=True)

    # ECSA holdout from cached tokens
    z = np.load(ECSA_CACHE, allow_pickle=True)
    tok = normalize_tokens(z["T"])
    tok_sha = [str(s).lower() for s in z["sha"]]
    tok_map = {s: i for i, s in enumerate(tok_sha)}
    t_idx = np.asarray([tok_map.get(s, -1) for s in sh], dtype=np.int64)
    covered = t_idx >= 0
    print(f"[ecsa] token covered={covered.sum()}/{len(sh)}", flush=True)
    th = np.zeros((len(sh), 256), dtype=np.int16)
    th[covered] = tok[t_idx[covered]]
    for tag in ECSA_TAGS:
        model, temp = load_ecsa(tag)
        p = predict_ecsa(model, th, temp, batch=512)
        p[~covered] = np.nan
        feats_h[tag] = p
        print(f"[ecsa] {tag} covered={np.isfinite(p).sum()} mean={np.nanmean(p):.4f}", flush=True)

    # --- build holdout matrix exactly like val ---
    A = np.column_stack([logit(feats_h[n]) for n in names])
    miss_h = np.isnan(A)
    A = np.where(miss_h, med, A)
    A = np.column_stack([A, miss_h.sum(1), miss_h[:, -1].astype(np.float64)])
    p_stack = clf.predict_proba(A)[:, 1]
    p_prod = feats_h["prod"]
    p_blend = sig(0.5 * logit(p_stack) + 0.5 * logit(p_prod))
    p_v20 = p20

    # --- leakage audit ---
    sel = np.load(ROOT / "data/cache/v10/retrain_20261211/selection.npz", allow_pickle=True)
    fit_sel = set(str(s).lower() for s in sel["fit_sha"])
    val_bal = set(str(s).lower() for s in sel["val_bal_sha"])
    val_white = set(str(s).lower() for s in sel["val_white_sha"])
    e_train = set(str(s).lower() for s, s2 in zip(z["sha"], z["split"]) if str(s2) == "train")
    hold_set = set(sh)
    overlap = {
        "hold": len(hold_set),
        "in_selection_fit": len(hold_set & fit_sel),
        "in_val_bal": len(hold_set & val_bal),
        "in_val_white": len(hold_set & val_white),
        "in_ecsa_train_pool": len(hold_set & e_train),
        "in_stack_meta_val": len(hold_set & set(str(s).lower() for s in ss_val)),
    }
    print(f"[leak] {overlap}", flush=True)

    # --- metrics ---
    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "split": {
            "fit": 150246, "hold": len(hold_idx),
            "hold_black": int((yh == 1).sum()), "hold_white": int((yh == 0).sum()),
            "black_source_date": "2024-12-26", "white_bucket": "third_exe",
        },
        "thresholds": {
            "blend_val_fpr_0.4": TH_BLEND,
            "stack_val_oof": 0.654972,
            "production": TH_PROD,
        },
        "leakage": overlap,
        "metrics": {
            "stack_at_blend_th": metrics(yh, p_stack, TH_BLEND),
            "blend_at_blend_th": metrics(yh, p_blend, TH_BLEND),
            "blend_at_prod_0.75": metrics(yh, p_blend, TH_PROD),
            "production_at_0.75": metrics(yh, p_prod, TH_PROD),
            "v20_at_0.75": metrics(yh, p_v20, TH_PROD),
            "blend_at_hold_fpr_0.4": metrics(yh, p_blend, th_at_fpr(p_blend[yh == 0], 0.004)),
            "production_at_hold_fpr_0.4": metrics(yh, p_prod, th_at_fpr(p_prod[yh == 0], 0.004)),
        },
        "bootstrap": {
            "blend_vs_prod_at_0.75": boot_recall_diff(yh, p_blend, p_prod, TH_PROD, TH_PROD),
            "blend_vs_v20_at_0.75": boot_recall_diff(yh, p_blend, p_v20, TH_PROD, TH_PROD),
            "blend_vs_prod_at_blend_th": boot_recall_diff(yh, p_blend, p_prod, TH_BLEND, TH_PROD),
        },
    }
    # Strict dominance needs both discrimination and same-threshold operating points.
    m = out["metrics"]
    out["strict_dominance"] = {
        "blend_vs_prod_at_0.75": (
            m["blend_at_prod_0.75"]["recall"] > m["production_at_0.75"]["recall"]
            and m["blend_at_prod_0.75"]["fpr"] <= m["production_at_0.75"]["fpr"]
            and m["blend_at_prod_0.75"]["auc"] >= m["production_at_0.75"]["auc"]
            and m["blend_at_prod_0.75"]["pauc_fpr1"] >= m["production_at_0.75"]["pauc_fpr1"]
        ),
        "blend_vs_prod_at_blend_th": (
            m["blend_at_blend_th"]["recall"] > m["production_at_0.75"]["recall"]
            and m["blend_at_blend_th"]["fpr"] <= m["production_at_0.75"]["fpr"]
        ),
        "blend_vs_v20_at_0.75": (
            m["blend_at_prod_0.75"]["recall"] > m["v20_at_0.75"]["recall"]
            and m["blend_at_prod_0.75"]["fpr"] <= m["v20_at_0.75"]["fpr"]
        ),
    }
    out["blind_valid"] = bool(overlap["in_selection_fit"] == 0 and overlap["in_ecsa_train_pool"] == 0)
    out["seconds"] = round(time.time() - t0, 1)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    np.savez_compressed(
        SCORES, sha=np.asarray(sh), y=yh, stack=p_stack, blend=p_blend,
        production=p_prod, v20=p_v20, p20=p20, p28=p28,
        gbdt=feats_h["gbdt"], extra=feats_h["extra"], deep=feats_h["deep"],
        dart=feats_h["dart"], full191=feats_h["full191"],
        **{tag: feats_h[tag] for tag in ECSA_TAGS},
    )
    print(json.dumps(out, ensure_ascii=False, indent=2)[:12000], flush=True)
    print(f"[done] {OUT} {out['seconds']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
