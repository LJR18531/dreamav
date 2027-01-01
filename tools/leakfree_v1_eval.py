"""在冻结的无泄漏切分上训练/评估，输出可用于决策的指标。

与 ``tools/eval_manifest.py`` 的区别：

* 切分来自 ``data/reports/leakfree_v1.csv``（家族/产品/近重复组级隔离），本脚本
  **不重新切分**，也不在测试集上选阈值；
* 指标口径固定：PR-AUC、ROC-AUC、TPR@FPR=1%/0.1%/0.01%、分桶 TPR/FPR、
  校准（Brier/ECE/可靠性曲线）；
* 阈值只在 val 上按 FPR 预算选，测试集只评估一次。

用法：
    python tools/leakfree_v1_eval.py --tag tree_v1
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT))

SPLIT_CSV = ROOT / "data/reports/leakfree_v1.csv"
POOL = ROOT / "data/cache/v10/retrain_20261211/pool.npz"
OUT_DIR = ROOT / "data/reports"


def load_split() -> dict[str, dict]:
    out: dict[str, dict] = {}
    with SPLIT_CSV.open("r", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out[str(row["sha256"]).lower()] = row
    return out


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, target: float) -> tuple[float, float]:
    from sklearn.metrics import roc_curve

    fpr, tpr, thr = roc_curve(y, s)
    valid = np.where(fpr <= target)[0]
    if not len(valid):
        return 0.0, 1.0
    idx = valid[-1]
    t = thr[idx] if idx < len(thr) else 1.0
    return float(tpr[idx]), float(t if np.isfinite(t) else 1.0)


def th_at_neg_fpr(neg: np.ndarray, target: float) -> float:
    """在负样本分数上取阈值，使 FPR <= target（保守）。"""
    if not len(neg):
        return 0.5
    ordered = np.sort(np.asarray(neg, dtype=np.float64))[::-1]
    allowed = int(math.floor(float(target) * len(ordered)))
    if allowed <= 0:
        return float(np.nextafter(ordered[0], np.inf))
    return float(np.nextafter(ordered[allowed - 1], np.inf))


def metrics(y: np.ndarray, s: np.ndarray, threshold: float) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = np.asarray(y).astype(int)
    s = np.asarray(s, dtype=np.float64)
    out: dict = {
        "n": int(len(y)),
        "positives": int((y == 1).sum()),
        "negatives": int((y == 0).sum()),
        "threshold": round(float(threshold), 8),
    }
    if 0 < y.sum() < len(y):
        out["roc_auc"] = round(float(roc_auc_score(y, s)), 6)
        out["pr_auc"] = round(float(average_precision_score(y, s)), 6)
        t1, _ = tpr_at_fpr(y, s, 0.01)
        t01, _ = tpr_at_fpr(y, s, 0.001)
        t001, _ = tpr_at_fpr(y, s, 0.0001)
        out["tpr_at_fpr_1pct"] = round(t1, 5)
        out["tpr_at_fpr_0.1pct"] = round(t01, 5)
        out["tpr_at_fpr_0.01pct"] = round(t001, 5)
    pred = s >= threshold
    if (y == 1).any():
        out["tpr_at_threshold"] = round(float(pred[y == 1].mean()), 5)
    if (y == 0).any():
        out["fpr_at_threshold"] = round(float(pred[y == 0].mean()), 6)
        out["fp_count"] = int(pred[y == 0].sum())
    # 校准
    bins = np.linspace(0, 1, 11)
    idx = np.clip(np.digitize(s, bins) - 1, 0, 9)
    curve, ece, weight = [], 0.0, 0
    for b in range(10):
        m = idx == b
        if not m.any():
            continue
        mean_pred = float(s[m].mean())
        frac_pos = float(y[m].mean())
        curve.append({"bin": b, "n": int(m.sum()), "mean_pred": round(mean_pred, 5),
                      "frac_pos": round(frac_pos, 5)})
        ece += abs(mean_pred - frac_pos) * int(m.sum())
        weight += int(m.sum())
    out["ece_10bin"] = round(ece / max(1, weight), 5)
    out["brier"] = round(float(((s - y) ** 2).mean()), 6)
    out["calibration"] = curve
    return out


def group_metrics(y: np.ndarray, s: np.ndarray, keys: np.ndarray, threshold: float) -> dict:
    out: dict[str, dict] = {}
    for key in sorted(set(keys.tolist())):
        m = keys == key
        if m.sum() < 50:
            continue
        yk, sk = y[m], s[m]
        row = {"n": int(m.sum()), "positives": int((yk == 1).sum()),
               "negatives": int((yk == 0).sum())}
        if (yk == 1).any():
            row["tpr"] = round(float((sk[yk == 1] >= threshold).mean()), 5)
        if (yk == 0).any():
            row["fpr"] = round(float((sk[yk == 0] >= threshold).mean()), 6)
            # 桶内 TPR@FPR=0.1%（仅当桶内负样本足够）
            if (yk == 0).sum() >= 500 and (yk == 1).any():
                t, _ = tpr_at_fpr(yk, sk, 0.001)
                row["tpr_at_fpr_0.1pct"] = round(t, 5)
        out[str(key)] = row
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="tree_v1")
    ap.add_argument("--rounds", type=int, default=1500)
    ap.add_argument("--early-stop", type=int, default=100)
    ap.add_argument("--leaves", type=int, default=63)
    ap.add_argument("--lr", type=float, default=0.05)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--save", default="", help="把模型另存为 data/models/<name>.txt（含 meta）")
    args = ap.parse_args()

    t0 = time.time()
    split = load_split()
    z = np.load(POOL, allow_pickle=True)
    X = z["X"]
    y = z["y"].astype(np.int8)
    sha = np.asarray([str(x).lower() for x in z["sha"]])
    fold = np.asarray([split.get(s, {}).get("fold", "") for s in sha])
    bucket = np.asarray([split.get(s, {}).get("bucket", "") for s in sha])
    family = np.asarray([split.get(s, {}).get("family", "") for s in sha])
    group = np.asarray([split.get(s, {}).get("group_id", "") for s in sha])

    keep = np.isin(fold, ("train", "val", "test"))
    X, y, fold, bucket, family, group, sha = (
        X[keep], y[keep], fold[keep], bucket[keep], family[keep], group[keep], sha[keep]
    )
    print(f"[数据] {len(y)} 条  train={int((fold=='train').sum())} "
          f"val={int((fold=='val').sum())} test={int((fold=='test').sum())} "
          f"pos={int(y.sum())}", flush=True)

    import lightgbm as lgb
    from dreamav.models.tree import DEFAULT_PARAMS

    params = dict(DEFAULT_PARAMS)
    params.update({
        "num_leaves": args.leaves,
        "learning_rate": args.lr,
        "num_threads": args.threads,
        "seed": args.seed,
        "feature_fraction_seed": args.seed + 1,
        "bagging_seed": args.seed + 2,
    })
    tr = fold == "train"
    va = fold == "val"
    te = fold == "test"
    dtrain = lgb.Dataset(X[tr], label=y[tr], free_raw_data=False)
    dvalid = lgb.Dataset(X[va], label=y[va], reference=dtrain, free_raw_data=False)
    print(f"[训练] {int(tr.sum())} 条，params leaves={args.leaves} lr={args.lr}", flush=True)
    booster = lgb.train(
        params,
        dtrain,
        num_boost_round=args.rounds,
        valid_sets=[dvalid],
        valid_names=["val"],
        callbacks=[lgb.early_stopping(args.early_stop, verbose=False), lgb.log_evaluation(100)],
    )
    best_iter = int(booster.best_iteration or booster.current_iteration())
    print(f"[训练] 完成 best_iter={best_iter} {time.time()-t0:.0f}s", flush=True)

    if args.save:
        import json as _json

        models_dir = ROOT / "data" / "models"
        models_dir.mkdir(parents=True, exist_ok=True)
        model_path = models_dir / f"{args.save}.txt"
        booster.save_model(str(model_path))
        meta = {
            "feature_set": "dreamav-pe-v5-nostamp",
            "dim": int(X.shape[1]),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "n_train": int(tr.sum()),
            "n_valid": int(va.sum()),
            "num_trees": int(booster.num_trees()),
            "best_iteration": best_iter,
            "params": {k: v for k, v in params.items() if isinstance(v, (int, float, str, bool, list))},
            "metrics": {"leakfree_v1_test": {"note": "见 data/reports/leakfree_v1_eval_%s.json" % args.tag}},
            "version": "leakfree-v1",
        }
        (models_dir / f"{args.save}.meta.json").write_text(
            _json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"[模型] {model_path}", flush=True)

    s_val = booster.predict(X[va], num_iteration=best_iter)
    s_test = booster.predict(X[te], num_iteration=best_iter)
    neg_val = s_val[y[va] == 0]

    # 阈值只在 val 上选：两条 FPR 预算
    th04 = th_at_neg_fpr(neg_val, 0.004)
    th01 = th_at_neg_fpr(neg_val, 0.001)
    print(f"[阈值] val FPR=0.4% -> {th04:.6f}；FPR=0.1% -> {th01:.6f}", flush=True)

    report = {
        "tag": args.tag,
        "protocol": "leakfree_v1 (group split: family / company+product+desc / near-dup)",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "params": {k: v for k, v in params.items() if k in
                   ("num_leaves", "learning_rate", "min_data_in_leaf", "feature_fraction",
                    "bagging_fraction", "lambda_l2", "max_bin")},
        "best_iteration": best_iter,
        "train_seconds": round(time.time() - t0, 1),
        "val": {
            "at_fpr_0.4pct": metrics(y[va], s_val, th04),
            "at_fpr_0.1pct": metrics(y[va], s_val, th01),
        },
        "test": {
            "at_fpr_0.4pct": metrics(y[te], s_test, th04),
            "at_fpr_0.1pct": metrics(y[te], s_test, th01),
        },
        "test_by_bucket_at_fpr_0.4pct": group_metrics(y[te], s_test, bucket[te], th04),
        "val_by_bucket_at_fpr_0.4pct": group_metrics(y[va], s_val, bucket[va], th04),
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    json_path = OUT_DIR / f"leakfree_v1_eval_{args.tag}.json"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    score_path = OUT_DIR / f"leakfree_v1_scores_{args.tag}.csv"
    test_idx = np.where(te)[0]
    with score_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sha256", "label", "fold", "bucket", "family", "group_id", "score"])
        for j, i in enumerate(test_idx):
            w.writerow([sha[i], int(y[i]), "test", bucket[i], family[i], group[i],
                        round(float(s_test[j]), 6)])

    print(json.dumps({k: report["test"][k] for k in report["test"]}, indent=2, ensure_ascii=False)[:4000])
    print("[分桶 test]")
    for k, v in report["test_by_bucket_at_fpr_0.4pct"].items():
        print(f"  {k:16s} n={v['n']:6d} pos={v['positives']:5d} neg={v['negatives']:6d} "
              f"tpr={v.get('tpr','-')} fpr={v.get('fpr','-')} {v.get('tpr_at_fpr_0.1pct','')}")
    print(f"[输出] {json_path}\n[输出] {score_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
