"""V11 最终模型：复用 v11_12b 的 8,947 条特征缓存，只对新加入的 ~2,700 条提特征，
合并后按 train_v10 同样的家族隔离切分训练。

为什么单独写：完整 11,631 条重跑特征时，有极少数安装器/大样本会让单个 worker
卡住十几分钟；复用缓存把增量降到 ~2,700 条（都是 1.6MB 以下的 wave10 样本），
几分钟内能出模型，且训练/验证口径与 tools/train_v10.py 完全一致。

用法：python tools/train_v11_final.py --tag v11_12d
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.data.featureset import extract_feature_matrix  # noqa: E402
from dreamav.features.pe_features import FEATURE_DIM, FEATURE_SET_NAME  # noqa: E402
from dreamav.models.tree import DEFAULT_PARAMS, lgb_feature_names  # noqa: E402

MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
CACHE = ROOT / "data" / "cache" / "v10"
RATIO_MANIFEST = ROOT / "data" / "corpus" / "manifest_v11_train_1to1.2.csv"
BASE_TAG = "v11_12b"


def stable_rank(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:8], 16)


def tpr_at_fpr(y: np.ndarray, score: np.ndarray, fpr_target: float) -> tuple[float, float]:
    neg, pos = score[y == 0], score[y == 1]
    if len(neg) == 0 or len(pos) == 0:
        return float("nan"), float("nan")
    thr = float(np.quantile(neg, 1.0 - fpr_target))
    return float((pos >= thr).mean()), thr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="v11_12d")
    ap.add_argument("--base-tag", default=BASE_TAG)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--rounds", type=int, default=400)
    ap.add_argument("--seed", type=int, default=20261120)
    args = ap.parse_args()

    samples = load_manifest(RATIO_MANIFEST)
    by_sha = {s.sha256.lower(): s for s in samples}
    print(f"[清单] {len(samples)} 条（恶意 {sum(1 for s in samples if s.label == 1)}）")

    base_path = CACHE / args.base_tag / "features.npz"
    base = np.load(base_path)
    base_sha = [str(x).lower() for x in base["sha"]]
    base_map = {h: i for i, h in enumerate(base_sha)}
    print(f"[缓存] {args.base_tag}: {len(base_sha)} 条")

    missing = [s for s in samples if s.sha256.lower() not in base_map]
    print(f"[增量] 需要新提特征 {len(missing)} 条")
    started = time.time()
    if missing:
        Xn, yn, shan, _ = extract_feature_matrix(
            missing, cache_dir=CACHE / args.tag / "incremental", workers=args.threads
        )
    else:
        Xn = np.zeros((0, FEATURE_DIM), dtype=np.float32)
        yn = np.zeros((0,), dtype=np.int8)
        shan = []
    print(f"[增量] 完成 {len(yn)} 条，{time.time() - started:.1f}s")

    inc_map = {str(h).lower(): i for i, h in enumerate(shan)}
    order = [s.sha256.lower() for s in samples if s.sha256.lower() in base_map or s.sha256.lower() in inc_map]
    X = np.zeros((len(order), FEATURE_DIM), dtype=np.float32)
    y = np.zeros((len(order),), dtype=np.int8)
    for i, h in enumerate(order):
        if h in base_map:
            j = base_map[h]
            X[i] = base["X"][j]
            y[i] = base["y"][j]
        else:
            j = inc_map[h]
            X[i] = Xn[j]
            y[i] = yn[j]
    shas = np.array(order)
    print(f"[合并] X={X.shape} 恶意={int(y.sum())} 良性={int((1 - y).sum())}")

    fams = sorted({by_sha[h].family for h in order if by_sha[h].label == 1})
    fam_order = sorted(fams, key=lambda f: stable_rank(f, "v10fam"))
    hold_fams = set(fam_order[: max(1, int(round(len(fam_order) * 0.15)))]) if len(fam_order) > 1 else set()
    val_mask = np.zeros(len(order), dtype=bool)
    for i, h in enumerate(order):
        s = by_sha[h]
        if s.label == 1:
            val_mask[i] = s.family in hold_fams
        else:
            val_mask[i] = stable_rank(h, "v10ben") % 1000 < 150
    tr_mask = ~val_mask
    print(f"[切分] 训练 {int(tr_mask.sum())}（恶意 {int(y[tr_mask].sum())}）/ 验证 {int(val_mask.sum())}"
          f"（恶意 {int(y[val_mask].sum())}，留出家族 {len(hold_fams)} 个）")

    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=args.threads, seed=args.seed, verbose=-1)
    w = np.ones(len(y), dtype=np.float64)
    dtrain = lgb.Dataset(X[tr_mask], label=y[tr_mask], weight=w[tr_mask],
                         feature_name=lgb_feature_names(), free_raw_data=False)
    dvalid = lgb.Dataset(X[val_mask], label=y[val_mask], weight=w[val_mask],
                         reference=dtrain, feature_name=lgb_feature_names(), free_raw_data=False)
    t0 = time.time()
    booster = lgb.train(params, dtrain, num_boost_round=args.rounds,
                        valid_sets=[dvalid], valid_names=["valid"],
                        callbacks=[lgb.early_stopping(40, verbose=False), lgb.log_evaluation(100)])
    best_iter = int(booster.best_iteration or booster.current_iteration())
    elapsed = time.time() - t0
    pv = booster.predict(X[val_mask], num_iteration=best_iter)
    yv = y[val_mask]
    pos, neg = pv[yv == 1], pv[yv == 0]
    metrics = {
        "valid_n": int(len(yv)), "valid_mal": int(yv.sum()), "valid_ben": int((1 - yv).sum()),
        "auc": None, "recall_at_0.75": float((pos >= 0.75).mean()) if len(pos) else None,
        "fpr_at_0.75": float((neg >= 0.75).mean()) if len(neg) else None,
    }
    try:
        from sklearn.metrics import roc_auc_score
        metrics["auc"] = float(roc_auc_score(yv, pv))
    except Exception:  # noqa: BLE001
        pass
    for target in (0.001, 0.005, 0.01):
        tpr, thr = tpr_at_fpr(yv, pv, target)
        metrics[f"tpr_at_fpr_{target}"] = tpr
        metrics[f"threshold_at_fpr_{target}"] = thr
    print(f"[验证] AUC={metrics['auc']} recall@0.75={metrics['recall_at_0.75']} "
          f"fpr@0.75={metrics['fpr_at_0.75']} TPR@FPR0.1%={metrics.get('tpr_at_fpr_0.001')}")

    MODELS.mkdir(parents=True, exist_ok=True)
    model_path = MODELS / f"tree_{args.tag}.txt"
    meta_path = MODELS / f"tree_{args.tag}.meta.json"
    booster.save_model(str(model_path), num_iteration=best_iter)
    meta = {
        "feature_set": FEATURE_SET_NAME, "dim": int(FEATURE_DIM),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "n_train": int(tr_mask.sum()), "n_valid": int(val_mask.sum()),
        "num_trees": best_iter, "params": {k: v for k, v in params.items() if k != "num_threads"},
        "metrics": {"valid": metrics},
        "threshold": metrics.get("threshold_at_fpr_0.001", 0.75),
        "version": "v11", "manifest": RATIO_MANIFEST.name,
        "train_seconds": round(elapsed, 1),
        "reuse_base": args.base_tag,
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    report = {"tag": args.tag, "n_total": len(samples), "n_incremental": len(missing),
              "n_combined": int(len(order)), "metrics": metrics, "model": str(model_path),
              "best_iter": best_iter, "elapsed_seconds": round(elapsed, 1)}
    (REPORTS / f"train_{args.tag}.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[模型] {model_path}（{best_iter} 棵，{elapsed:.1f}s）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
