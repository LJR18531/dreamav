"""V9 语料扩容 + 黑白平衡后的树模型训练与对比评估。

流程：
1. 读多个 manifest（主清单的子集/新采集的 wave7），拼成一个语料；
2. 抽特征（独立缓存目录，避免和现有 features.npz 互相覆盖）；
3. 家族隔离切分，训练 LightGBM（参数与生产树一致），报 AUC / TPR@低 FPR / 召回；
4. 按给定「良性:恶意」比例重新采样训练集，做**比例扫描**回答"黑白怎么平衡最好"；
5. 用最优比例在全量上重训一份生产模型（写到 --out，供引擎接线）。

用法::

    .venv\\Scripts\\python.exe tools\\train_v9.py --ratio-sweep 1,2,3.5 --out data\\models\\tree_v9
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.config import CORPUS_DIR, MODELS_DIR  # noqa: E402
from dreamav.data.corpus import Sample, load_manifest  # noqa: E402
from dreamav.data.featureset import extract_feature_matrix  # noqa: E402
from dreamav.features.pe_features import FEATURE_SET_NAME, feature_names  # noqa: E402

DEFAULT_MAL = ["manifest.csv"]
DEFAULT_BENIGN = ["manifest.csv"]
PROD_PARAMS_PATH = MODELS_DIR / "tree_lgbm.meta.json"


def load_rows(paths: list[str], label: int) -> list[Sample]:
    out: list[Sample] = []
    for name in paths:
        path = Path(name)
        if not path.is_absolute():
            path = CORPUS_DIR / name
        if not path.exists():
            print(f"[跳过] 清单不存在: {path}")
            continue
        rows = [s for s in load_manifest(path) if s.label == label]
        print(f"  读取 {path.name}: {len(rows)} 条 label={label}")
        out.extend(rows)
    return out


def dedupe(samples: list[Sample]) -> list[Sample]:
    seen: set[str] = set()
    out: list[Sample] = []
    for s in samples:
        if s.sha256 in seen:
            continue
        seen.add(s.sha256)
        out.append(s)
    return out


def auc(y: np.ndarray, score: np.ndarray) -> float:
    y = np.asarray(y)
    pos, neg = y == 1, y == 0
    n_pos, n_neg = int(pos.sum()), int(neg.sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    order = np.argsort(score, kind="mergesort")
    ranks = np.empty(len(score), dtype=np.float64)
    ranks[order] = np.arange(1, len(score) + 1, dtype=np.float64)
    s = np.asarray(score)[order]
    i = 0
    while i < len(s):
        j = i + 1
        while j < len(s) and s[j] == s[i]:
            j += 1
        if j - i > 1:
            ranks[order[i:j]] = (i + j + 1) / 2.0
        i = j
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def tpr_at_fpr(y: np.ndarray, score: np.ndarray, target: float) -> tuple[float, float]:
    y = np.asarray(y)
    score = np.asarray(score)
    benign = np.sort(score[y == 0])
    mal = score[y == 1]
    if len(benign) == 0 or len(mal) == 0:
        return float("nan"), float("nan")
    for thr in np.unique(score):
        fpr = float((benign > thr).mean())
        if fpr <= target:
            return thr, float((mal > thr).mean())
    return float(score.max()), 0.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mal-manifest", action="append", default=None)
    ap.add_argument("--benign-manifest", action="append", default=None)
    ap.add_argument("--exclude-manifest", action="append", default=None,
                    help="从训练/评估语料里剔除的 sha（例如留出验证集）")
    ap.add_argument("--ratio-sweep", default="1,2,3.5", help="良性:恶意 比例，逗号分隔")
    ap.add_argument("--final-ratio", type=float, default=0.0, help="最终生产模型的比例；0=自动选最优")
    ap.add_argument("--test-ratio", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=20261114)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--cache-dir", default=None)
    ap.add_argument("--out", default=str(MODELS_DIR / "tree_v9"))
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()

    started = time.time()
    mal_paths = args.mal_manifest or DEFAULT_MAL
    ben_paths = args.benign_manifest or DEFAULT_BENIGN
    print("=" * 78)
    print("V9 语料 + 黑白平衡训练")
    print("=" * 78)
    print("[1/5] 读取清单")
    mal = dedupe(load_rows(mal_paths, 1))
    ben = dedupe(load_rows(ben_paths, 0))
    excluded: set[str] = set()
    for name in args.exclude_manifest or []:
        path = Path(name) if Path(name).is_absolute() else CORPUS_DIR / name
        if path.exists():
            excluded |= {s.sha256 for s in load_manifest(path)}
    if excluded:
        before = (len(mal), len(ben))
        mal = [s for s in mal if s.sha256 not in excluded]
        ben = [s for s in ben if s.sha256 not in excluded]
        print(f"  剔除留出集 {len(excluded)} 条: 恶意 {before[0]}->{len(mal)}, 良性 {before[1]}->{len(ben)}")
    # 交集去重（同一 sha 不可能同时是恶意和良性，防御性检查）
    mal_sha = {s.sha256 for s in mal}
    ben = [s for s in ben if s.sha256 not in mal_sha]
    print(f"  恶意 {len(mal)}（{len({s.family for s in mal})} 家族） / 良性 {len(ben)}")

    samples = sorted(mal + ben, key=lambda s: s.sha256)
    cache_dir = Path(args.cache_dir) if args.cache_dir else ROOT / "data" / "cache" / "v9"
    print(f"[2/5] 抽特征（缓存 {cache_dir}）")
    X, y, sha, meta = extract_feature_matrix(samples, cache_dir=cache_dir, verbose=True)
    families = np.asarray([s.family for s in samples])
    print(f"  矩阵 {X.shape}，恶意 {int(y.sum())}，失败样本 {int(len(samples)) - int(meta.get('parse_ok', 0))}")

    from lightgbm import LGBMClassifier

    prod_meta = json.loads(PROD_PARAMS_PATH.read_text(encoding="utf-8"))
    params = dict(prod_meta.get("params") or {})
    params["n_jobs"] = args.threads
    params["verbose"] = -1
    params.pop("num_threads", None)
    params["metric"] = "auc"
    # 生产树是 222 棵树；LGBMClassifier 默认只有 100 棵，会明显欠拟合
    params.setdefault("n_estimators", 300)

    from dreamav.pipeline import split_indices_grouped

    train_idx, test_idx, held = split_indices_grouped(y, families, args.test_ratio, args.seed)
    print(f"[3/5] 家族隔离切分：训练 {len(train_idx)}（恶意 {int(y[train_idx].sum())}） / "
          f"测试 {len(test_idx)}（恶意 {int(y[test_idx].sum())}），留出家族 {held}")

    results: list[dict] = []
    best = None
    for ratio in [float(r) for r in str(args.ratio_sweep).split(",") if r.strip()]:
        rng = np.random.default_rng(args.seed + int(ratio * 10))
        tr_mal = train_idx[y[train_idx] == 1]
        tr_ben = train_idx[y[train_idx] == 0]
        want_ben = int(round(len(tr_mal) * ratio))
        if len(tr_ben) > want_ben:
            tr_ben = rng.choice(tr_ben, size=want_ben, replace=False)
        sub = np.concatenate([tr_mal, tr_ben])
        rng.shuffle(sub)
        clf = LGBMClassifier(**params)
        clf.fit(X[sub], y[sub])
        p = clf.predict_proba(X[test_idx])[:, 1]
        n_rounds = int(getattr(clf, "n_estimators_", 0) or clf.best_iteration_ or 0) if hasattr(clf, "n_estimators_") else 0
        a = auc(y[test_idx], p)
        t01_thr, t01 = tpr_at_fpr(y[test_idx], p, 0.001)
        t05_thr, t05 = tpr_at_fpr(y[test_idx], p, 0.005)
        t1_thr, t1 = tpr_at_fpr(y[test_idx], p, 0.01)
        mal_test = y[test_idx] == 1
        ben_test = y[test_idx] == 0
        rec75 = float((p[mal_test] >= 0.75).mean()) if mal_test.any() else float("nan")
        fp75 = float((p[ben_test] >= 0.75).mean()) if ben_test.any() else float("nan")
        rec35 = float((p[mal_test] >= 0.35).mean()) if mal_test.any() else float("nan")
        row = {
            "ratio_benign_per_malicious": ratio,
            "n_train": int(len(sub)),
            "n_train_mal": int(y[sub].sum()),
            "n_train_ben": int(len(sub) - y[sub].sum()),
            "auc": round(a, 6),
            "tpr_at_fpr_0.1pct": round(t01, 4),
            "tpr_at_fpr_0.5pct": round(t05, 4),
            "tpr_at_fpr_1pct": round(t1, 4),
            "recall_at_0.75": round(rec75, 4),
            "soft_recall_at_0.35": round(rec35, 4),
            "fpr_at_0.75": round(fp75, 6),
            "n_test": int(len(test_idx)),
            "n_test_mal": int(y[test_idx].sum()),
        }
        results.append(row)
        print(f"  比例 1:{ratio:<4} 训练 {row['n_train']:>5}  AUC {a:.4f}  "
              f"TPR@0.1% {t01*100:5.1f}%  @1% {t1*100:5.1f}%  召回@0.75 {rec75*100:5.1f}%  "
              f"FP@0.75 {fp75*100:.3f}%")
        score_key = row["tpr_at_fpr_0.1pct"] + row["recall_at_0.75"]
        if best is None or score_key > best[0]:
            best = (score_key, ratio, clf)

    print(f"[4/5] 最优比例 1:{best[1]}（按 TPR@0.1% + 召回@0.75）")
    final_ratio = args.final_ratio or best[1]
    rng = np.random.default_rng(args.seed + 7)
    n_mal_all = int(y.sum())
    mal_all_idx = np.where(y == 1)[0]
    ben_all_idx = np.where(y == 0)[0]
    want_ben = int(round(n_mal_all * final_ratio))
    if len(ben_all_idx) > want_ben:
        ben_all_idx = rng.choice(ben_all_idx, size=want_ben, replace=False)
    full_idx = np.concatenate([mal_all_idx, ben_all_idx])
    rng.shuffle(full_idx)
    print(f"[5/5] 用 1:{final_ratio} 在全量上重训生产模型："
          f"{len(full_idx)} 条（恶意 {int(y[full_idx].sum())} / 良性 {int(len(full_idx)-y[full_idx].sum())}）")
    prod = LGBMClassifier(**params)
    prod.fit(X[full_idx], y[full_idx])

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    model_path = out / "tree_lgbm.txt"
    prod.booster_.save_model(str(model_path))
    names = feature_names()
    importance = prod.booster_.feature_importance(importance_type="gain")
    top = [
        {"feature": names[i], "gain": round(float(importance[i]), 1)}
        for i in np.argsort(-importance)[:20]
    ]
    meta_out = {
        "feature_set": FEATURE_SET_NAME,
        "dim": int(X.shape[1]),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "n_train": int(len(full_idx)),
        "n_train_malicious": int(y[full_idx].sum()),
        "n_train_benign": int(len(full_idx) - y[full_idx].sum()),
        "ratio_benign_per_malicious": float(final_ratio),
        "params": {k: v for k, v in prod.get_params().items() if k != "n_jobs"},
        "corpus": {
            "mal_manifests": mal_paths,
            "benign_manifests": ben_paths,
            "n_malicious_pool": len(mal),
            "n_benign_pool": len(ben),
            "excluded_sha": len(excluded),
            "held_out_families": held,
        },
        "family_disjoint_eval": results,
        "top_features": top,
        "num_trees": int(prod.booster_.num_trees()),
    }
    (out / "tree_lgbm.meta.json").write_text(
        json.dumps(meta_out, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"  模型 -> {model_path}")
    print(f"  元数据 -> {out / 'tree_lgbm.meta.json'}")
    print(f"总耗时 {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
