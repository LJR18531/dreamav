"""V10 评测：在留出样本上对比生产树与 V10 变体（纯树模型打分，同特征口径）。

评测集（全部排除在训练之外）：
  wave6           144 条外部验证恶意（2024-2025 GitHub 采集）
  wave8_heldout   wave8 中按家族留出的最近恶意
  wave7b          534 条容器批次恶意（未进生产模型）
  clean_mal       72 条语料内干净留出恶意
  benign_13397    13,397 条干净良性（硬误报主口径）
  benign_4k       4,000 条干净良性（与 V9 对比同口径）

用法：python tools/eval_v10.py --models v10_11,v10_full
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import lightgbm as lgb
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dreamav.data.corpus import load_manifest  # noqa: E402
from dreamav.data.featureset import extract_feature_matrix  # noqa: E402

CORPUS = ROOT / "data" / "corpus"
MODELS = ROOT / "data" / "models"
REPORTS = ROOT / "data" / "reports"
CACHE = ROOT / "data" / "cache" / "v10_eval"

SETS = {
    "wave6": ("manifest_wave6.csv", 1),
    "wave8_heldout": ("manifest_wave8_heldout.csv", 1),
    "wave7b": ("manifest_wave7b_mal.csv", 1),
    "clean_mal": ("manifest_unseen_mal.csv", 1),
    "wave10_heldout": ("manifest_wave10_heldout.csv", 1),
    "live_heldout": ("manifest_live_heldout.csv", 1),
    "benign_13397": ("manifest_unseen_benign.csv", 0),
    "benign_4k": ("manifest_unseen_benign_4k.csv", 0),
}


def load_set(name: str, workers: int) -> tuple[np.ndarray, np.ndarray] | None:
    fname, label = SETS[name]
    path = CORPUS / fname
    if not path.exists():
        print(f"[跳过] {fname} 不存在")
        return None
    samples = [s for s in load_manifest(path) if s.label == label]
    if not samples:
        print(f"[跳过] {fname} 没有 label={label} 的样本")
        return None
    X, y, _shas, _meta = extract_feature_matrix(samples, cache_dir=CACHE / name, workers=workers)
    print(f"[集] {name}: n={len(y)} mal={int(y.sum())}")
    return X, y


def auc(y: np.ndarray, s: np.ndarray) -> float:
    y = np.asarray(y)
    pos, neg = y == 1, y == 0
    n_pos, n_neg = int(pos.sum()), int(neg.sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=np.float64)
    ranks[order] = np.arange(1, len(s) + 1, dtype=np.float64)
    v = np.asarray(s)[order]
    i = 0
    while i < len(v):
        j = i + 1
        while j < len(v) and v[j] == v[i]:
            j += 1
        if j - i > 1:
            ranks[order[i:j]] = ranks[order[i:j]].mean()
        i = j
    tpr = np.linspace(0, 1, 4096)
    # 简化：用 Mann-Whitney U
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def tpr_at_fpr(y: np.ndarray, s: np.ndarray, target: float) -> tuple[float, float]:
    neg, pos = s[y == 0], s[y == 1]
    if len(neg) == 0 or len(pos) == 0:
        return float("nan"), float("nan")
    thr = float(np.quantile(neg, 1.0 - target))
    return float((pos >= thr).mean()), thr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="v10_11,v10_full")
    ap.add_argument("--prod", default="tree_lgbm")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument(
        "--sets",
        default="wave6,wave8_heldout,wave7b,clean_mal,benign_4k",
        help="逗号分隔；可加 benign_13397（慢）",
    )
    args = ap.parse_args()
    wanted = [s.strip() for s in args.sets.split(",") if s.strip()]

    model_paths = {"prod": MODELS / f"{args.prod}.txt"}
    for tag in args.models.split(","):
        tag = tag.strip()
        if tag:
            model_paths[tag] = MODELS / f"tree_{tag}.txt"
    boosters = {}
    for name, path in model_paths.items():
        if not path.exists():
            print(f"[跳过模型] {path} 不存在")
            continue
        boosters[name] = lgb.Booster(model_file=str(path))
        print(f"[模型] {name}: {path.name}, {boosters[name].num_trees()} 棵")

    data: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    for name in wanted:
        if name not in SETS:
            print(f"[跳过] 未知集 {name}")
            continue
        loaded = load_set(name, args.workers)
        if loaded is not None:
            data[name] = loaded

    results: dict[str, dict] = {}
    for mname, booster in boosters.items():
        scores = {k: booster.predict(X) for k, (X, _y) in data.items()}
        res: dict = {"trees": int(booster.num_trees())}
        for k, (X, y) in data.items():
            s = scores[k]
            if k.startswith("benign"):
                res[k] = {
                    "n": int(len(y)),
                    "fp_rate_at_0.75": float((s >= 0.75).mean()),
                    "fp_rate_at_0.9": float((s >= 0.9).mean()),
                    "fp_count_at_0.75": int((s >= 0.75).sum()),
                }
            else:
                res[k] = {
                    "n": int(len(y)),
                    "recall_at_0.75": float((s >= 0.75).mean()),
                    "recall_at_0.5": float((s >= 0.5).mean()),
                    "score_median": float(np.median(s)),
                }
        # 与 4k 良性组合的 AUC / TPR@FPR
        combos = {}
        ben = data.get("benign_4k")
        if ben is not None:
            for mal_name in ("wave6", "wave8_heldout", "wave7b", "clean_mal"):
                if mal_name not in data:
                    continue
                ms = scores[mal_name]
                bs = scores["benign_4k"]
                yy = np.concatenate([np.ones(len(ms)), np.zeros(len(bs))])
                ss = np.concatenate([ms, bs])
                entry = {"auc": auc(yy, ss)}
                for target in (0.001, 0.005, 0.01):
                    tpr, thr = tpr_at_fpr(yy, ss, target)
                    entry[f"tpr_at_fpr_{target}"] = tpr
                    entry[f"thr_at_fpr_{target}"] = thr
                combos[f"{mal_name}+benign_4k"] = entry
        res["combos"] = combos
        results[mname] = res

    # 打印简表
    print("\n" + "=" * 100)
    header = f"{'模型':10s} {'wave6@.75':>10s} {'w8held@.75':>11s} {'w7b@.75':>8s} {'cleanmal':>9s} " \
             f"{'ben13k FP':>10s} {'ben4k FP':>9s} {'AUC(wave6+4k)':>14s} {'AUC(w7b+4k)':>12s}"
    print(header)
    for mname, res in results.items():
        def g(d, k, dk=0.0):
            return d.get(k, dk) if isinstance(d, dict) else dk
        print(f"{mname:10s} {g(res.get('wave6'), 'recall_at_0.75'):10.4f} "
              f"{g(res.get('wave8_heldout'), 'recall_at_0.75'):11.4f} "
              f"{g(res.get('wave7b'), 'recall_at_0.75'):8.4f} "
              f"{g(res.get('clean_mal'), 'recall_at_0.75'):9.4f} "
              f"{g(res.get('benign_13397'), 'fp_rate_at_0.75'):10.5f} "
              f"{g(res.get('benign_4k'), 'fp_rate_at_0.75'):9.5f} "
              f"{g(res.get('combos', {}).get('wave6+benign_4k'), 'auc'):14.6f} "
              f"{g(res.get('combos', {}).get('wave7b+benign_4k'), 'auc'):12.6f}")

    REPORTS.mkdir(parents=True, exist_ok=True)
    out = REPORTS / "v10_eval.json"
    out.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"\n[输出] {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
