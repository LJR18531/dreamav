"""树模型审计：早停、val_white、泄漏、分组/时间切片。

不修改已保存模型；重新训练一个同参数 probe 以拿到训练时的
best_iteration/current_iteration，并评估现有 GBDT 在 val 全量上的
FPR/precision/recall。
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import log_loss, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from retrain_20261211_common import load_pool, strict_balance  # noqa: E402
from dreamav.features.pe_features import feature_names  # noqa: E402
from dreamav.models.tree import lgb_feature_names  # noqa: E402

OUT = ROOT / "data/reports/tree_audit_20261211.json"
SEED = 20261211
THREADS = 10
TARGET_FPRS = (0.001, 0.004, 0.01)


def th_at_fpr(neg: np.ndarray, fpr: float) -> tuple[float, int]:
    b = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    a = int(math.floor(float(fpr) * len(b)))
    if a <= 0:
        return (float(np.nextafter(b[0], np.inf)) if len(b) else 0.5), 0
    return float(np.nextafter(b[a - 1], np.inf)), a


def metrics_at(y: np.ndarray, p: np.ndarray, th: float) -> dict:
    y = np.asarray(y, dtype=np.int8)
    p = np.asarray(p, dtype=np.float64)
    tp = int(((p >= th) & (y == 1)).sum())
    fp = int(((p >= th) & (y == 0)).sum())
    pos = int((y == 1).sum())
    neg = int((y == 0).sum())
    return {
        "n": int(len(y)), "positives": pos, "negatives": neg,
        "threshold": round(float(th), 8),
        "recall": round(tp / pos, 5) if pos else None,
        "fpr": round(fp / neg, 6) if neg else None,
        "precision": round(tp / max(1, tp + fp), 5),
        "tp": tp, "fp": fp,
    }


def auc_safe(y: np.ndarray, p: np.ndarray) -> float | None:
    y = np.asarray(y)
    if len(set(y.tolist())) < 2:
        return None
    return round(float(roc_auc_score(y, p)), 6)


class IterRecorder:
    def __init__(self) -> None:
        self.last_iteration = -1

    def __call__(self, env) -> None:
        self.last_iteration = int(env.iteration)


def main() -> int:
    t0 = time.time()
    pool = load_pool()
    X = pool["X"]
    y = pool["y"].astype(np.int8)
    sp = np.asarray([str(s) for s in pool["split"]])
    fam = np.asarray([str(s) for s in pool["family"]])
    bucket = np.asarray([str(s) for s in pool["bucket"]])
    sha = np.asarray([str(s).lower() for s in pool["sha"]])
    tr = strict_balance(pool, "train", seed=SEED)
    va = strict_balance(pool, "val", seed=SEED + 1)
    Xt = np.ascontiguousarray(X[tr["idx"]])
    yt = y[tr["idx"]]
    Xv = np.ascontiguousarray(X[va["idx"]])
    yv = y[va["idx"]]
    val_mask = sp == "val"
    Xva = np.ascontiguousarray(X[val_mask])
    yva = y[val_mask]
    fam_va = fam[val_mask]
    bucket_va = bucket[val_mask]
    sha_va = sha[val_mask]
    vw = yva == 0
    vb = yva == 1
    print(f"[data] fit={len(yt)} val_bal={len(yv)} val_all={len(yva)} "
          f"white={int(vw.sum())} black={int(vb.sum())}", flush=True)

    # 同参数 probe：只为了拿训练时停止点，不替换模型。
    params = {
        "objective": "binary", "metric": ["auc", "binary_logloss"],
        "boosting_type": "gbdt", "num_leaves": 127, "max_depth": -1,
        "learning_rate": 0.035, "min_data_in_leaf": 60,
        "feature_fraction": 0.75, "bagging_fraction": 0.85, "bagging_freq": 1,
        "lambda_l2": 1.0, "max_bin": 255, "num_threads": THREADS,
        "verbose": -1, "seed": SEED, "force_col_wise": True,
    }
    rec = IterRecorder()
    evals: dict = {}
    train_set = lgb.Dataset(Xt, label=yt, free_raw_data=False)
    valid_set = lgb.Dataset(Xv, label=yv, reference=train_set, free_raw_data=False)
    probe = lgb.train(
        params, train_set, num_boost_round=1200,
        valid_sets=[valid_set], valid_names=["val"],
        callbacks=[
            rec,
            lgb.record_evaluation(evals),
            lgb.log_evaluation(period=100),
            lgb.early_stopping(100, verbose=False),
        ],
    )
    best = int(probe.best_iteration or 0)
    cur = int(probe.current_iteration())
    ntr = int(probe.num_trees())
    stop_iter = rec.last_iteration + 1
    print(f"[early-stop] best={best} current={cur} num_trees={ntr} "
          f"recorder_last={rec.last_iteration} stop_iter={stop_iter}", flush=True)
    # 早停判定：回调在 env.iteration 上记录，停止点比最后记录大 1。
    early_stopped = bool(best > 0 and max(cur, stop_iter) > best)

    # val 全量指标
    pva = np.asarray(probe.predict(Xva), dtype=np.float64)
    pv_bal = np.asarray(probe.predict(Xv), dtype=np.float64)
    thresholds = {}
    for target in TARGET_FPRS:
        th, allowed = th_at_fpr(pva[vw], target)
        thresholds[f"{target:.4g}"] = {
            "threshold": round(th, 8), "allowed_fp": allowed,
            "val_white_fpr": round(float((pva[vw] >= th).mean()), 6),
            "val_black_recall": round(float((pva[vb] >= th).mean()), 5),
            "val_all_precision": metrics_at(yva, pva, th)["precision"],
            "val_all_recall": metrics_at(yva, pva, th)["recall"],
            "val_bal_precision": metrics_at(yv, pv_bal, th)["precision"],
            "val_bal_recall": metrics_at(yv, pv_bal, th)["recall"],
        }
    val_auc_all = auc_safe(yva, pva)
    val_auc_bal = auc_safe(yv, pv_bal)
    val_ll_all = round(float(log_loss(yva, np.clip(pva, 1e-12, 1 - 1e-12))), 6)
    val_ll_bal = round(float(log_loss(yv, np.clip(pv_bal, 1e-12, 1 - 1e-12))), 6)
    q = np.quantile(pva[vw], [0.5, 0.9, 0.99, 0.999, 1.0]).round(6).tolist()
    qb = np.quantile(pva[vb], [0.01, 0.05, 0.1, 0.5, 0.9]).round(6).tolist()

    # 精确 sha / family / bucket 重叠
    train_sha = set(sha[tr["idx"]].tolist())
    val_sha = set(sha[val_mask].tolist())
    train_fam = set(fam[tr["idx"]].tolist())
    train_bucket = set(bucket[tr["idx"]].tolist())
    seen_fam = np.asarray([f in train_fam for f in fam_va])
    seen_bucket = np.asarray([b in train_bucket for b in bucket_va])
    overlap = {
        "exact_sha_train_val": len(train_sha & val_sha),
        "val_family_seen": int(seen_fam.sum()),
        "val_family_unseen": int((~seen_fam).sum()),
        "val_bucket_seen": int(seen_bucket.sum()),
        "val_bucket_unseen": int((~seen_bucket).sum()),
    }

    # 未见 family / bucket 切片（阈值用 val 白 0.4%）
    th4 = thresholds["0.004"]["threshold"]
    slices = {}
    for name, mask in (("unseen_family", ~seen_fam), ("unseen_bucket", ~seen_bucket),
                       ("seen_family", seen_fam), ("seen_bucket", seen_bucket)):
        if mask.sum() == 0:
            continue
        slices[name] = {
            **metrics_at(yva[mask], pva[mask], th4),
            "auc": auc_safe(yva[mask], pva[mask]),
            "white": int((yva[mask] == 0).sum()),
            "black": int((yva[mask] == 1).sum()),
        }

    # 按 bucket 切片，取样本量最大的前 12 个
    by_bucket = {}
    for b in sorted(set(bucket_va.tolist())):
        m = bucket_va == b
        if m.sum() < 30:
            continue
        by_bucket[b] = {
            **metrics_at(yva[m], pva[m], th4),
            "auc": auc_safe(yva[m], pva[m]),
            "white": int((yva[m] == 0).sum()),
            "black": int((yva[m] == 1).sum()),
        }
    by_bucket = dict(sorted(by_bucket.items(), key=lambda kv: -kv[1]["n"])[:12])

    # 单特征 AUC（最大者）
    univariate = []
    for j in range(Xva.shape[1]):
        col = Xva[:, j]
        if float(np.nanmax(col) - np.nanmin(col)) <= 1e-12:
            continue
        a = auc_safe(yva, col)
        if a is None:
            continue
        univariate.append((abs(a - 0.5), a, j))
    univariate.sort(reverse=True)
    names = feature_names()
    top_uni = [
        {"feature": names[j] if j < len(names) else f"f{j}",
         "auc": a, "abs_dev": round(d, 5)}
        for d, a, j in univariate[:15]
    ]

    # 现有 GBDT 的 top gain（不依赖 probe）
    gbdt = lgb.Booster(model_file=str(ROOT / "data/models/retrain_20261211_gbdt.txt"))
    gains = np.asarray(gbdt.feature_importance(importance_type="gain"), dtype=np.float64)
    order = np.argsort(-gains)[:25]
    top_gain = [
        {"feature": names[j] if j < len(names) else f"f{j}",
         "gain": round(float(gains[j]), 3),
         "gain_ratio": round(float(gains[j] / max(1.0, gains.sum())), 6)}
        for j in order
    ]

    # 特征向量精确重复（train vs val）。只用于审计，不参与训练。
    def digest_rows(M: np.ndarray) -> set[str]:
        out = set()
        for row in M:
            out.add(hashlib.blake2b(row.tobytes(), digest_size=16).hexdigest())
        return out

    print("[dup] hashing train/val feature rows", flush=True)
    dtr = digest_rows(Xt)
    dva = digest_rows(Xva)
    feat_dup = len(dtr & dva)
    del dtr, dva

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "seed": SEED,
        "data": {
            "fit": {"n": int(len(yt)), "black": int((yt == 1).sum()),
                    "white": int((yt == 0).sum())},
            "val_balanced": {"n": int(len(yv)), "black": int((yv == 1).sum()),
                             "white": int((yv == 0).sum())},
            "val_all": {"n": int(len(yva)), "black": int(vb.sum()),
                        "white": int(vw.sum())},
        },
        "early_stopping": {
            "params": {"num_boost_round": 1200, "early_stopping_rounds": 100},
            "best_iteration": best,
            "current_iteration": cur,
            "num_trees_returned_by_booster": ntr,
            "recorder_last_iteration": rec.last_iteration,
            "stop_iteration": stop_iter,
            "early_stopped": early_stopped,
            "note": "LightGBM 早停后 num_trees() 返回截断后的树数，"
                    "可能等于 best_iteration；current_iteration/stop_iteration 才是停止点。",
        },
        "val_metrics": {
            "auc_all": val_auc_all, "auc_balanced": val_auc_bal,
            "logloss_all": val_ll_all, "logloss_balanced": val_ll_bal,
            "white_score_quantiles": q, "black_score_quantiles": qb,
            "thresholds": thresholds,
        },
        "overlap": overlap,
        "slices": slices,
        "by_bucket": by_bucket,
        "feature_duplicates_train_vs_val": int(feat_dup),
        "top_univariate_auc": top_uni,
        "top_gain_existing_gbdt": top_gain,
        "seconds": round(time.time() - t0, 1),
    }
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: report[k] for k in (
        "early_stopping", "val_metrics", "overlap", "slices",
        "feature_duplicates_train_vs_val", "top_univariate_auc",
        "top_gain_existing_gbdt", "by_bucket")},
        indent=2, ensure_ascii=False)[:18000], flush=True)
    print(f"[done] {OUT} {report['seconds']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
