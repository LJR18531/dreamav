"""用 train+val 全部 95,744 黑/白（191,488）重训 GBDT。

* 黑样本按 family 分组做 3 折 OOF，白样本按 bucket 分层随机分折；
* 阈值只用 OOF 白样本选，不用最终模型在训练集上的分数；
* 最终模型在全部 191,488 上重训，外部 clean 集只评测。
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import log_loss, roc_auc_score

from retrain_20261211_common import EVAL, ROOT, load_pool

OUT = ROOT / "data/reports/retrain_tree_full191k_20261211.json"
SCORES = ROOT / "data/reports/retrain_tree_full191k_20261211_scores.npz"
MODEL = ROOT / "data/models/retrain_20261211_gbdt_full191k.txt"
META = ROOT / "data/models/retrain_20261211_gbdt_full191k.meta.json"
SEED = 20261211
THREADS = 10
TARGET_FPRS = (0.001, 0.004, 0.01)


def th_at_fpr(neg: np.ndarray, fpr: float) -> tuple[float, int]:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(float(fpr) * len(b)))
    if a <= 0:
        return (float(np.nextafter(b[0], np.inf)) if len(b) else 0.5), 0
    return float(np.nextafter(b[a - 1], np.inf)), a


def met(y, p, th):
    y = np.asarray(y, dtype=np.int8)
    p = np.asarray(p, dtype=np.float64)
    tp = int(((p >= th) & (y == 1)).sum())
    fp = int(((p >= th) & (y == 0)).sum())
    pos, neg = int((y == 1).sum()), int((y == 0).sum())
    d = {"n": int(len(y)), "positives": pos, "negatives": neg,
         "threshold": round(float(th), 8)}
    if pos and neg:
        d["auc"] = round(float(roc_auc_score(y, p)), 6)
        d["logloss"] = round(float(log_loss(y, np.clip(p, 1e-12, 1 - 1e-12))), 6)
    if pos:
        d["recall"] = round(tp / pos, 5)
    if neg:
        d["fpr"] = round(fp / neg, 6)
    d["precision"] = round(tp / max(1, tp + fp), 5)
    return d


def load_external():
    out = {}
    v5 = np.load(ROOT / "data/cache/v10/v5/features.npz", allow_pickle=True)
    sp = np.asarray([str(s) for s in v5["split"]])
    idx = np.where(sp == "fixed_test")[0]
    out["fixed_test"] = (v5["X"][idx].astype(np.float32), v5["y"][idx].astype(np.int8),
                         np.asarray([str(s) for s in v5["sha"]])[idx])
    v5.close()
    for name in ("live_heldout", "live_oct_heldout", "wave6", "wave7b",
                 "wave8_heldout", "wave10_heldout", "benign_4k", "benign_13397",
                 "clean_mal"):
        z = np.load(EVAL / name / "features.npz", allow_pickle=True)
        out[name] = (z["X"].astype(np.float32), z["y"].astype(np.int8),
                     np.asarray([str(s) for s in z["sha"]]))
        z.close()
    return out


def main() -> int:
    t0 = time.time()
    pool = load_pool()
    X = pool["X"]
    y = pool["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in pool["split"]])
    sha = np.asarray([str(s).lower() for s in pool["sha"]])
    fam = np.asarray([str(s) for s in pool["family"]])
    bucket = np.asarray([str(s) for s in pool["bucket"]])
    m = (sp == "train") | (sp == "val")
    idx = np.where(m)[0]
    ib = idx[y[idx] == 1]
    iw = idx[y[idx] == 0]
    rng = np.random.default_rng(SEED)
    n = min(len(ib), len(iw))
    ib = rng.choice(ib, n, replace=False)
    iw = rng.choice(iw, n, replace=False)
    idx = np.r_[ib, iw]
    rng.shuffle(idx)
    Xa = np.ascontiguousarray(X[idx])
    ya = y[idx]
    sha_a = sha[idx]
    fam_a = fam[idx]
    bucket_a = bucket[idx]
    print(f"[data] all={len(ya)} black={int((ya==1).sum())} white={int((ya==0).sum())}", flush=True)

    # 黑按 family 分 3 折；白按 bucket 分层随机分折。
    fold = np.empty(len(ya), dtype=np.int8)
    black = np.where(ya == 1)[0]
    white = np.where(ya == 0)[0]
    fam_fold = {}
    for i in black:
        f = fam_a[i]
        if f not in fam_fold:
            fam_fold[f] = int(hashlib.blake2b(f.encode(), digest_size=8).hexdigest(), 16) % 3
        fold[i] = fam_fold[f]
    # 白：按 bucket 内随机 0/1/2，保证每折数量接近
    for b in sorted(set(bucket_a[white].tolist())):
        wi = white[bucket_a[white] == b]
        rng.shuffle(wi)
        fold[wi] = np.arange(len(wi)) % 3
    print("[folds]", {k: (int(((fold == k) & (ya == 1)).sum()),
                          int(((fold == k) & (ya == 0)).sum())) for k in range(3)}, flush=True)
    params = {
        "objective": "binary", "metric": ["auc", "binary_logloss"],
        "boosting_type": "gbdt", "num_leaves": 127, "max_depth": -1,
        "learning_rate": 0.035, "min_data_in_leaf": 60,
        "feature_fraction": 0.75, "bagging_fraction": 0.85, "bagging_freq": 1,
        "lambda_l2": 1.0, "max_bin": 255, "num_threads": THREADS,
        "verbose": -1, "seed": SEED, "force_col_wise": True,
    }
    oof = np.full(len(ya), np.nan, dtype=np.float64)
    fold_info = []
    for k in range(3):
        tr = fold != k
        va = fold == k
        t = time.time()
        b = lgb.train(params, lgb.Dataset(Xa[tr], label=ya[tr], free_raw_data=False),
                      num_boost_round=500)
        oof[va] = b.predict(Xa[va])
        fold_info.append({"fold": k, "train": int(tr.sum()), "valid": int(va.sum()),
                          "black": int(((ya == 1) & va).sum()),
                          "white": int(((ya == 0) & va).sum()),
                          "seconds": round(time.time() - t, 1)})
        print("[oof]", fold_info[-1], flush=True)
    # 阈值：OOF 白 0.4%
    thresholds = {}
    for target in TARGET_FPRS:
        th, allowed = th_at_fpr(oof[ya == 0], target)
        thresholds[f"{target:.4g}"] = {
            "threshold": round(th, 8), "allowed_fp": allowed,
            "oof_white_fpr": round(float((oof[ya == 0] >= th).mean()), 6),
            "oof_black_recall": round(float((oof[ya == 1] >= th).mean()), 5),
        }
    th4 = thresholds["0.004"]["threshold"]
    oof_auc = round(float(roc_auc_score(ya, oof)), 6)
    oof_ll = round(float(log_loss(ya, np.clip(oof, 1e-12, 1 - 1e-12))), 6)
    # 最终模型
    t = time.time()
    final = lgb.train(params, lgb.Dataset(Xa, label=ya, free_raw_data=False),
                      num_boost_round=500)
    final.save_model(str(MODEL))
    final_sec = round(time.time() - t, 1)
    print(f"[final] trees={final.num_trees()} sec={final_sec}", flush=True)

    ext = load_external()
    scores = {}
    for name, (Xe, ye, se) in ext.items():
        scores[name] = np.asarray(final.predict(Xe), dtype=np.float64)
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": SEED,
        "data": {"n": int(len(ya)), "black": int((ya == 1).sum()),
                 "white": int((ya == 0).sum())},
        "folds": fold_info,
        "thresholds": thresholds,
        "oof": {"auc": oof_auc, "logloss": oof_ll,
                "white_fpr_at_0.4": thresholds["0.004"]["oof_white_fpr"],
                "black_recall_at_0.4": thresholds["0.004"]["oof_black_recall"]},
        "final": {"trees": int(final.num_trees()), "train_seconds": final_sec},
        "external": {t: {name: met(ye, scores[name], thresholds[f"{t:.4g}"]["threshold"])
                         for name, (_, ye, _) in ext.items()}
                     for t in TARGET_FPRS},
    }
    # clean 子集
    meta = {}
    with (ROOT / "data/reports/dataset_split.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            meta[r["sha256"].lower()] = r["split"]
    clean = {}
    for t in TARGET_FPRS:
        th = thresholds[f"{t:.4g}"]["threshold"]
        clean[f"{t:.4g}"] = {}
        for name, (Xe, ye, se) in ext.items():
            mask = np.asarray([meta.get(str(s).lower()) not in ("train", "val") for s in se])
            if mask.any():
                clean[f"{t:.4g}"][name] = met(ye[mask], scores[name][mask], th)
    report["clean"] = clean
    np.savez_compressed(
        SCORES,
        **{f"prob__{name}": p for name, p in scores.items()},
        **{f"y__{name}": ye for name, (_, ye, _) in ext.items()},
        **{f"sha__{name}": se for name, (_, _, se) in ext.items()},
        oof=oof, y=ya, sha=sha_a,
    )
    META.write_text(json.dumps({
        "feature_set": "dreamav-pe-v5-nostamp", "dim": 1653,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "n_train": int(len(ya)), "n_valid": 0, "num_trees": int(final.num_trees()),
        "params": params, "threshold": th4,
        "metrics": {"oof": report["oof"]},
        "version": "full191k-20261211",
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("data", "oof", "thresholds",
                                             "external", "clean")},
                     indent=2, ensure_ascii=False)[:18000], flush=True)
    print(f"[done] {OUT} {round(time.time()-t0,1)}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
