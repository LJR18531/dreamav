"""V10 训练：在指定训练清单上训练 LightGBM 树模型（与生产参数一致），家族隔离验证 + 阈值校准。

用法：
  python tools/train_v10.py --manifest data/corpus/manifest_v10_train_1to1.1.csv --tag v10_11
  python tools/train_v10.py --manifest data/corpus/manifest_v10_train_full.csv --tag v10_full --weighted 0.2646

产物：data/models/tree_<tag>.txt / .meta.json，data/reports/train_<tag>.json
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
CACHE = ROOT / "data" / "cache"


def stable_rank(sha: str, salt: str) -> int:
    return int(hashlib.sha256(f"{salt}:{sha}".encode()).hexdigest()[:8], 16)


def tpr_at_fpr(y: np.ndarray, score: np.ndarray, fpr_target: float) -> tuple[float, float]:
    """返回 (TPR, 阈值)：阈值取合法样本分位点，保证 FPR ≤ fpr_target。"""
    neg = score[y == 0]
    pos = score[y == 1]
    if len(neg) == 0 or len(pos) == 0:
        return float("nan"), float("nan")
    thr = float(np.quantile(neg, 1.0 - fpr_target))
    return float((pos >= thr).mean()), thr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--weighted", type=float, default=0.0, help="良性样本权重（0=不加权）")
    ap.add_argument("--cache-tag", default="", help="复用已有特征缓存（默认用 tag）；难负样本重训时省一轮提特征")
    ap.add_argument("--hn-model", default="", help="难负样本挖掘用的第一轮模型 tag（如 tree_v11_12）")
    ap.add_argument("--hn-thr", type=float, default=0.9, help="良性样本被判为该分数以上时按难负样本加权")
    ap.add_argument("--hn-weight", type=float, default=3.0, help="难负样本权重")
    ap.add_argument("--features-npz", default="", help="直接读预提取特征（tools/extract_safe_features.py 的产物），跳过提特征")
    ap.add_argument("--no-early-stop", action="store_true", help="固定轮数训练（家族留出验证上 logloss 常在 2 棵树就停止，AUC 仍在涨）")
    ap.add_argument("--valid-frac", type=float, default=0.15)
    ap.add_argument("--seed", type=int, default=20261120)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--rounds", type=int, default=400)
    args = ap.parse_args()

    manifest = Path(args.manifest)
    if not manifest.is_absolute():
        manifest = ROOT / manifest
    samples = load_manifest(manifest)
    n_mal = sum(1 for s in samples if s.label == 1)
    n_ben = len(samples) - n_mal
    print(f"[清单] {manifest.name}: {len(samples)} 条（恶意 {n_mal} / 良性 {n_ben}，1:{n_ben / max(1, n_mal):.2f}）")

    if args.features_npz:
        zp = Path(args.features_npz)
        if not zp.is_absolute():
            zp = ROOT / zp
        z = np.load(zp)
        X = np.asarray(z["X"], dtype=np.float32)
        y = np.asarray(z["y"], dtype=np.int8)
        shas = [str(h).lower() for h in z["sha"]]
        meta = {"source": str(zp), "rows": int(len(y)),
                "parse_ok": float(np.asarray(z["ok"]).mean()) if "ok" in z else None}
        print(f"[特征] 读预提取 {zp.name}: X={X.shape} 恶意={int(y.sum())} "
              f"良性={int((1 - y).sum())} 解析成功={meta['parse_ok']}")
    else:
        cache_dir = CACHE / "v10" / (args.cache_tag or args.tag)
        X, y, shas, meta = extract_feature_matrix(samples, cache_dir=cache_dir, workers=args.threads)
        shas = [str(h).lower() for h in shas]
        print(f"[特征] X={X.shape} 恶意={int(y.sum())} 良性={int((1 - y).sum())} 缓存={cache_dir}")

    by_sha = {s.sha256.lower(): s for s in samples}
    if args.features_npz:
        keep = [i for i, h in enumerate(shas) if h in by_sha]
        if len(keep) != len(shas):
            print(f"[特征] 按 manifest 过滤 {len(shas)} -> {len(keep)} 行")
            X = X[keep]; y = y[keep]; shas = [shas[i] for i in keep]
    unknown = [h for h in shas if h not in by_sha]
    if unknown:
        raise RuntimeError(f"特征里有 {len(unknown)} 条 sha 不在 manifest 中（示例 {unknown[:2]}）")
    # 家族隔离验证：恶意按 family 留出，良性按哈希分层留出
    fams = sorted({by_sha[h].family for h, lab in zip(shas, y) if lab == 1})
    order = sorted(fams, key=lambda f: stable_rank(f, "v10fam"))
    n_hold = max(1, int(round(len(order) * args.valid_frac))) if len(order) > 1 else 0
    hold_fams = set(order[:n_hold])
    val_mask = np.zeros(len(shas), dtype=bool)
    for i, h in enumerate(shas):
        s = by_sha[h]
        if s.label == 1:
            val_mask[i] = s.family in hold_fams
        else:
            val_mask[i] = stable_rank(h, "v10ben") % 1000 < int(args.valid_frac * 1000)
    tr_mask = ~val_mask
    print(f"[切分] 训练 {int(tr_mask.sum())}（恶意 {int(y[tr_mask].sum())}）/ 验证 {int(val_mask.sum())}"
          f"（恶意 {int(y[val_mask].sum())}，留出家族 {len(hold_fams)} 个）")

    params = dict(DEFAULT_PARAMS)
    params.update(num_threads=args.threads, seed=args.seed, verbose=-1)
    w = None
    if args.weighted or args.hn_model:
        w = np.ones(len(y), dtype=np.float64)
        if args.weighted:
            w[y == 0] = float(args.weighted)
        if args.hn_model:
            from dreamav.models.tree import TreeModel

            hn_path = MODELS / f"{args.hn_model}.txt"
            if hn_path.exists():
                hn = TreeModel.load(hn_path)
                scores = np.asarray(hn.predict_proba(X), dtype=np.float64).ravel()
                flags = (y == 0) & (scores >= float(args.hn_thr))
                w[flags] = float(args.hn_weight)
                print(f"[难负样本] 良性 {int((y == 0).sum())} 条里 {int(flags.sum())} 条得分 ≥ "
                      f"{args.hn_thr}，权重 {args.hn_weight}")
            else:
                print(f"[难负样本] 模型 {hn_path.name} 不存在，跳过")

    dtrain = lgb.Dataset(
        X[tr_mask], label=y[tr_mask],
        weight=None if w is None else w[tr_mask],
        feature_name=lgb_feature_names(), free_raw_data=False,
    )
    dvalid = lgb.Dataset(
        X[val_mask], label=y[val_mask],
        weight=None if w is None else w[val_mask],
        reference=dtrain, feature_name=lgb_feature_names(), free_raw_data=False,
    )
    started = time.time()
    callbacks = [lgb.log_evaluation(50)]
    if not args.no_early_stop:
        callbacks.insert(0, lgb.early_stopping(40, verbose=False))
    booster = lgb.train(
        params, dtrain, num_boost_round=args.rounds,
        valid_sets=[dvalid], valid_names=["valid"],
        callbacks=callbacks,
    )
    best_iter = int((None if args.no_early_stop else booster.best_iteration) or booster.current_iteration())
    elapsed = time.time() - started

    # 验证集上的真实指标
    pv = booster.predict(X[val_mask], num_iteration=best_iter)
    yv = y[val_mask]
    pos, neg = pv[yv == 1], pv[yv == 0]
    auc = None
    try:
        from sklearn.metrics import roc_auc_score

        auc = float(roc_auc_score(yv, pv))
    except Exception:
        pass
    metrics = {
        "valid_n": int(len(yv)),
        "valid_mal": int(yv.sum()),
        "valid_ben": int((1 - yv).sum()),
        "auc": auc,
        "recall_at_0.75": float((pos >= 0.75).mean()) if len(pos) else None,
        "fpr_at_0.75": float((neg >= 0.75).mean()) if len(neg) else None,
    }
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
    out_meta = {
        "feature_set": FEATURE_SET_NAME,
        "dim": int(FEATURE_DIM),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "n_train": int(tr_mask.sum()),
        "n_valid": int(val_mask.sum()),
        "num_trees": int(best_iter),
        "best_iteration": int(best_iter),
        "params": {k: v for k, v in params.items() if k not in ("num_threads",)},
        "metrics": {"valid": metrics},
        "threshold": metrics.get("threshold_at_fpr_0.001", 0.75),
        "version": "v10",
        "manifest": manifest.name,
        "weighted": float(args.weighted) if args.weighted else 0.0,
        "train_seconds": round(elapsed, 1),
    }
    meta_path.write_text(json.dumps(out_meta, ensure_ascii=False, indent=1), encoding="utf-8")

    # 训练集（全数据）上的分数分布，便于判断过拟合
    pt = booster.predict(X[tr_mask], num_iteration=best_iter)
    yt = y[tr_mask]
    fit = {
        "train_recall_at_0.75": float((pt[yt == 1] >= 0.75).mean()) if int(yt.sum()) else None,
        "train_fpr_at_0.75": float((pt[yt == 0] >= 0.75).mean()) if int((1 - yt).sum()) else None,
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    report = {
        "tag": args.tag, "manifest": str(manifest), "n_mal": n_mal, "n_ben": n_ben,
        "features": meta, "split": {"train": int(tr_mask.sum()), "valid": int(val_mask.sum()),
                                    "heldout_families": sorted(hold_fams)},
        "valid_metrics": metrics, "train_metrics": fit,
        "model": str(model_path), "meta": str(meta_path),
        "elapsed_seconds": round(elapsed, 1),
    }
    (REPORTS / f"train_{args.tag}.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[模型] {model_path}（{best_iter} 棵），{elapsed:.1f}s")
    print(json.dumps(report["valid_metrics"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
