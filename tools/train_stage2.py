"""训练 Stage-2 级联纠错层。

流程（严格按「阈值只在验证集选、测试集只跑一次」）
----------------------------------------------------
1. 清单 ∩ 基座逐样本分数 = 本次可评估样本（默认 8337 条，与 v5 评估同口径）；
2. 基座分数派生特征（33 维）+ 基座 1653 维的可解释子集（325 维）+ 新增内容特征
   （138 维）= 496 维；内容特征多进程提取并缓存到 ``data/models/stage2``；
3. 家族隔离切分：
   * test：整族留出（复用 ``split_indices_grouped``，seed=20261114，复现 v5 的
     1668 条测试集 / 367 恶意 / 40 个留出家族）；
   * val：从剩余家族里再整族留出一批（seed=20261115）——阈值与早停都只用它；
   * fit：剩余家族；
   * seen-holdout：fit 的每个家族里再抽 15% 样本（族内留出），用于回答
     「是改善了泛化，还是只在训练分布上拟合」；
4. 3 个随机种子训练 LightGBM，概率取均值；阈值在 val 上按 F1 选，另给一个
   「与基座 val 误报数相同」的保守阈值；
5. 同时训练两个消融：只用基座分数（33 维）、不用基座分数（463 维），为
   「收益来自内容特征还是重标定」提供证据；
6. 本脚本**不计算测试集指标**，测试只由 ``tools/eval_stage2.py`` 跑一次。

用法::

    .venv\\Scripts\\python.exe tools\\train_stage2.py
    .venv\\Scripts\\python.exe tools\\train_stage2.py --manifest data\\corpus\\manifest.csv --force-features
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np  # noqa: E402

from dreamav.config import CACHE_DIR, REPORTS_DIR, load_config  # noqa: E402
from dreamav.data.corpus import Sample, load_manifest  # noqa: E402
from dreamav.models.metrics import evaluate  # noqa: E402
from dreamav.pipeline import split_indices_grouped  # noqa: E402

TEST_SEED = 20261114
VAL_SEED = 20261115
SEEN_SEED = 20261116
DEFAULT_SEEDS = (20261114, 20261115, 20261116)
BASE_THRESHOLD = 0.75  # 主引擎 v5 的「恶意」阈值
SUSPICIOUS_THRESHOLD = 0.35


# ------------------------------------------------------------------ 日志
class Tee:
    """同时写 stdout 与日志文件，避免后台训练看不到进度。"""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, text: str) -> int:
        for stream in self.streams:
            try:
                stream.write(text)
                stream.flush()
            except Exception:  # noqa: BLE001
                pass
        return len(text)

    def flush(self) -> None:
        for stream in self.streams:
            try:
                stream.flush()
            except Exception:  # noqa: BLE001
                pass


def setup_logger(log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handle = log_path.open("w", encoding="utf-8")
    sys.stdout = Tee(sys.stdout, handle)  # type: ignore[assignment]
    sys.stderr = Tee(sys.stderr, handle)  # type: ignore[assignment]


# ------------------------------------------------------------------ 数据
def load_base_scores(path: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    with path.open("r", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            base: dict[str, float | None] = {"fused": None, "tree": None, "cnn": None, "vision": None}
            for key in ("score", "tree", "cnn", "vision"):
                raw = row.get(key, "")
                base[key if key != "score" else "fused"] = float(raw) if raw not in ("", None) else None
            out[row["sha256"]] = base
    return out


def load_cached_pe(cache_dir: Path) -> tuple[np.ndarray, dict[str, int], dict[str, Any]]:
    """读取 1653 维特征缓存，返回 (X, sha->row, meta)。"""
    npz_path = cache_dir / "features.npz"
    meta_path = cache_dir / "features.meta.json"
    if not npz_path.exists():
        raise FileNotFoundError(f"基座特征缓存不存在: {npz_path}（先训练基座模型）")
    arr = np.load(npz_path, allow_pickle=False)
    X = arr["X"]
    shas = [str(s) for s in arr["sha"]]
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    return X, {sha: i for i, sha in enumerate(shas)}, meta


def sha256_file(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ 切分
def make_splits(
    y: np.ndarray,
    families: np.ndarray,
    test_ratio: float,
    val_ratio: float,
    seen_ratio: float,
) -> dict[str, Any]:
    """测试族隔离 + 验证族隔离 + 训练族内留出。"""
    pool_idx, test_idx, held_out = split_indices_grouped(y, families, test_ratio, TEST_SEED)
    y_pool, fam_pool = y[pool_idx], families[pool_idx]
    fit_idx_local, val_idx_local, val_families = split_indices_grouped(y_pool, fam_pool, val_ratio, VAL_SEED)
    fit_pool = pool_idx[fit_idx_local]
    val_idx = pool_idx[val_idx_local]

    # 训练族内留出：每个家族按 15% 抽样（家族小到 1~4 条的整族留在 fit，避免
    # 训练样本被抽干；良性同理）。
    rng = np.random.default_rng(SEEN_SEED)
    seen_parts: list[np.ndarray] = []
    fit_parts: list[np.ndarray] = []
    for family in sorted(set(families[fit_pool])):
        idx = fit_pool[families[fit_pool] == family]
        if len(idx) <= 4:
            fit_parts.append(idx)
            continue
        take = max(1, int(round(len(idx) * seen_ratio)))
        take = min(take, len(idx) - 1)
        chosen = rng.choice(idx, size=take, replace=False)
        seen_parts.append(np.sort(chosen))
        fit_parts.append(np.sort(np.setdiff1d(idx, chosen)))
    seen_idx = np.concatenate(seen_parts) if seen_parts else np.zeros(0, dtype=int)
    fit_idx = np.concatenate(fit_parts) if fit_parts else np.zeros(0, dtype=int)
    rng.shuffle(fit_idx)
    rng.shuffle(seen_idx)
    return {
        "fit": fit_idx.astype(int),
        "val": val_idx.astype(int),
        "test": test_idx.astype(int),
        "seen": seen_idx.astype(int),
        "held_out_families": list(held_out),
        "val_families": list(val_families),
        "counts": {
            "total": int(len(y)),
            "fit": int(len(fit_idx)),
            "val": int(len(val_idx)),
            "test": int(len(test_idx)),
            "seen": int(len(seen_idx)),
            "fit_malicious": int(y[fit_idx].sum()),
            "val_malicious": int(y[val_idx].sum()),
            "test_malicious": int(y[test_idx].sum()),
            "seen_malicious": int(y[seen_idx].sum()),
        },
    }


# ------------------------------------------------------------------ 模型
def safe_feature_names(names: Sequence[str]) -> list[str]:
    """LightGBM 禁止特征名含 JSON 特殊字符；这里只替换反斜杠/引号/冒号/逗号/括号。"""
    import re

    unsafe = re.compile(r'["\\:,\[\]{}]')
    return [unsafe.sub("_", name) for name in names]


def train_ensemble(
    X: np.ndarray,
    y: np.ndarray,
    fit_idx: np.ndarray,
    val_idx: np.ndarray,
    names: Sequence[str],
    seeds: Sequence[int],
    max_round: int,
    early_stopping: int,
    params: dict[str, Any],
    verbose: bool = True,
) -> tuple[list[Any], dict[str, Any]]:
    import lightgbm as lgb

    X_fit, y_fit = X[fit_idx], y[fit_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    names_safe = safe_feature_names(names)
    train_set = lgb.Dataset(X_fit, label=y_fit, feature_name=names_safe, free_raw_data=False)
    valid_set = lgb.Dataset(X_val, label=y_val, reference=train_set, free_raw_data=False)

    boosters: list[Any] = []
    best_iters: list[int] = []
    seed_metrics: list[dict[str, Any]] = []
    for seed in seeds:
        p = dict(params)
        p.update(
            seed=int(seed),
            bagging_seed=int(seed) + 1,
            feature_fraction_seed=int(seed) + 2,
        )
        started = time.perf_counter()
        booster = lgb.train(
            p,
            train_set,
            num_boost_round=max_round,
            valid_sets=[valid_set],
            valid_names=["val"],
            callbacks=[
                lgb.early_stopping(early_stopping, verbose=False),
                lgb.log_evaluation(0),
            ],
        )
        best_iter = int(booster.best_iteration or booster.current_iteration())
        best_iters.append(best_iter)
        probs = np.asarray(
            booster.predict(X_val, num_iteration=best_iter), dtype=np.float64
        ).ravel()
        thr = choose_threshold(y_val, probs)
        summary = evaluate(y_val, probs, thr)
        seconds = time.perf_counter() - started
        seed_metrics.append(
            {
                "seed": int(seed),
                "best_iteration": best_iter,
                "threshold": thr,
                "auc": summary.auc,
                "f1": summary.f1,
                "recall": summary.recall,
                "fp": summary.fp,
                "seconds": round(seconds, 1),
            }
        )
        boosters.append(booster)
        if verbose:
            print(
                f"  seed {seed}: trees={booster.num_trees()} best_iter={best_iter} "
                f"val AUC={summary.auc:.5f} F1@thr={summary.f1:.4f} ({seconds:.1f}s)"
            )
    ensemble_val = ensemble_predict(boosters, best_iters, X_val)
    return boosters, {
        "best_iterations": best_iters,
        "seeds": seed_metrics,
        "val_probs": ensemble_val,
    }


def ensemble_predict(boosters: Sequence[Any], best_iters: Sequence[int], X: np.ndarray) -> np.ndarray:
    probs = np.zeros(X.shape[0], dtype=np.float64)
    for booster, best_iter in zip(boosters, best_iters):
        probs += np.asarray(
            booster.predict(X, num_iteration=int(best_iter)), dtype=np.float64
        ).ravel()
    return probs / max(1, len(boosters))


def choose_threshold(y_val: np.ndarray, probs: np.ndarray) -> float:
    """F1 最大阈值（只在 val 上用）。

    注意：不能复用 ``dreamav.models.metrics.best_threshold``——它最大化的是
    Youden J（TPR-FPR），在分数极度双峰时会选出一个极低阈值（实测 0.007），
    对「误报代价高」的杀毒场景不适用。这里显式扫 F1。
    """
    y_val = np.asarray(y_val).astype(int)
    probs = np.asarray(probs, dtype=np.float64)
    total_pos = int(y_val.sum())
    if total_pos == 0 or total_pos == len(y_val):
        return 0.5
    order = np.argsort(probs, kind="mergesort")
    sorted_probs = probs[order]
    sorted_y = y_val[order]
    cum_pos = np.cumsum(sorted_y)
    n = len(sorted_probs)
    best_f1 = -1.0
    best_thr = 0.5
    for thr in np.unique(sorted_probs):
        idx = int(np.searchsorted(sorted_probs, thr, side="left"))
        tp = total_pos - int(cum_pos[idx - 1]) if idx > 0 else total_pos
        fp = (n - idx) - tp
        fn = total_pos - tp
        f1 = 2.0 * tp / max(1, 2 * tp + fp + fn)
        if f1 > best_f1:
            best_f1 = f1
            best_thr = float(thr)
    return best_thr


def choose_matched_fp_threshold(
    y_val: np.ndarray,
    probs_stage2: np.ndarray,
    probs_base: np.ndarray,
    base_threshold: float = BASE_THRESHOLD,
) -> tuple[float, dict[str, float]]:
    """在 val 上选一个「误报数不超过基座」的 Stage-2 阈值，尽量保召回。"""
    base_pred = probs_base >= base_threshold
    base_fp = int(((base_pred == 1) & (y_val == 0)).sum())
    candidates = np.unique(probs_stage2)[::-1]
    best_thr = 1.0
    best_recall = -1.0
    best_fp = 0
    for thr in candidates:
        fp = int(((probs_stage2 >= thr) & (y_val == 0)).sum())
        if fp > base_fp:
            continue
        recall = float(((probs_stage2 >= thr) & (y_val == 1)).sum()) / max(1, int(y_val.sum()))
        if recall > best_recall:
            best_recall, best_thr, best_fp = recall, float(thr), fp
    return best_thr, {"base_val_fp": base_fp, "stage2_val_fp": best_fp}


def save_boosters(boosters: Sequence[Any], best_iters: Sequence[int], out_dir: Path, prefix: str, seeds: Sequence[int]) -> list[str]:
    paths: list[str] = []
    for booster, best_iter, seed in zip(boosters, best_iters, seeds):
        path = out_dir / f"{prefix}_seed{seed}.txt"
        booster.save_model(str(path), num_iteration=int(best_iter))
        paths.append(str(path))
    return paths


# ------------------------------------------------------------------ 主流程
def main() -> int:
    parser = argparse.ArgumentParser(description="训练 Stage-2 级联纠错层")
    parser.add_argument("--manifest", default=str(PROJECT_ROOT / "data" / "corpus" / "manifest.csv"))
    parser.add_argument("--scores", default=str(REPORTS_DIR / "manifest_scores_v5.csv"))
    parser.add_argument("--pe-cache", default=str(CACHE_DIR))
    parser.add_argument("--out-dir", default=str(PROJECT_ROOT / "data" / "models" / "stage2"))
    parser.add_argument("--workers", type=int, default=0, help="0 = 自动（CPU-4，最多 12）")
    parser.add_argument("--seeds", default=",".join(str(s) for s in DEFAULT_SEEDS))
    parser.add_argument("--test-ratio", type=float, default=0.2)
    parser.add_argument("--val-ratio", type=float, default=0.15)
    parser.add_argument("--seen-ratio", type=float, default=0.15)
    parser.add_argument("--max-round", type=int, default=1500)
    parser.add_argument("--early-stopping", type=int, default=80)
    parser.add_argument("--force-features", action="store_true", help="忽略缓存，重抽内容特征")
    parser.add_argument("--skip-ablations", action="store_true")
    parser.add_argument("--limit", type=int, default=0, help="冒烟测试：只取前 N 条（不用于正式结果）")
    parser.add_argument("--log", default="")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    setup_logger(Path(args.log) if args.log else out_dir / "train.log")
    started_all = time.perf_counter()
    print("=" * 78)
    print(f"[stage2] 训练开始 {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[stage2] 清单 {args.manifest}")
    print(f"[stage2] 基座分数 {args.scores}")

    # ---- 1. 清单 ∩ 基座分数 ----
    scores = load_base_scores(Path(args.scores))
    manifest_samples = load_manifest(Path(args.manifest))
    scored = [s for s in manifest_samples if s.sha256 in scores]
    excluded = [s for s in manifest_samples if s.sha256 not in scores]
    scored.sort(key=lambda s: s.sha256)
    if args.limit:
        scored = scored[: args.limit]
    n = len(scored)
    y = np.asarray([s.label for s in scored], dtype=np.int8)
    families = np.asarray([s.family for s in scored])
    shas = [s.sha256 for s in scored]
    locators = [s.locator for s in scored]
    print(
        f"[stage2] 可评估样本 {n} 条（恶意 {int(y.sum())} / 良性 {int(n - y.sum())}），"
        f"跳过无基座分数 {len(excluded)} 条"
    )
    if excluded:
        excluded_mal = sum(1 for s in excluded if s.label == 1)
        print(
            f"[stage2] 跳过明细：恶意 {excluded_mal} / 良性 {len(excluded) - excluded_mal}；"
            f"这些样本不在 {Path(args.scores).name} 里，无法做同口径对照"
        )

    from dreamav.models.stage2 import (
        BASE_FEATURE_NAMES,
        CONTENT_DIM,
        CONTENT_FEATURE_NAMES,
        PE_SUBSET_NAMES,
        STAGE2_DIM,
        assemble_features,
        base_features,
        content_features,
        data_fingerprint,
        extract_content_matrix,
        feature_groups,
        pe_subset,
    )

    if STAGE2_DIM != len(BASE_FEATURE_NAMES) + len(PE_SUBSET_NAMES) + len(CONTENT_FEATURE_NAMES):
        raise RuntimeError("Stage-2 维度自检失败")
    print(f"[stage2] 特征维度：基座 {len(BASE_FEATURE_NAMES)} + PE 子集 {len(PE_SUBSET_NAMES)} "
          f"+ 内容 {CONTENT_DIM} = {STAGE2_DIM}")

    # ---- 2. 基座特征矩阵（含缓存缺失的 PE 全量重抽）----
    pe_cache_X, pe_index, pe_meta = load_cached_pe(Path(args.pe_cache))
    missing = [sha for sha in shas if sha not in pe_index]
    print(f"[stage2] 基座特征缓存 {pe_cache_X.shape[0]} 条 / {pe_cache_X.shape[1]} 维；"
          f"本次缺失 {len(missing)} 条（会随内容特征一并重抽）")
    base_matrix = np.stack(
        [base_features(scores[sha]) for sha in shas]
    ).astype(np.float32)

    # ---- 3. 内容特征（有缓存则复用）----
    fingerprint = data_fingerprint(shas)
    features_path = out_dir / "features_stage2.npz"
    extraction_stats: dict[str, Any] = {}
    reuse = False
    if features_path.exists() and not args.force_features:
        try:
            cached = np.load(features_path, allow_pickle=False)
            cached_fp = str(cached["fingerprint"])
            if cached_fp == fingerprint and cached["content"].shape == (n, CONTENT_DIM):
                content_matrix = cached["content"]
                pe_cache_X = cached["pe_full"] if "pe_full" in cached else pe_cache_X
                reuse = True
                extraction_stats = json.loads(str(cached["extraction_stats"])) if "extraction_stats" in cached else {}
                print(f"[stage2] 命中内容特征缓存 {features_path.name}（{content_matrix.shape}）")
        except Exception as exc:  # noqa: BLE001
            print(f"[stage2] 内容特征缓存不可用，重新提取：{exc}")
    if not reuse:
        workers = args.workers or max(1, min(12, (os.cpu_count() or 8) - 4))
        content_matrix, pe_missing, extraction_stats = extract_content_matrix(
            scored,
            workers=workers,
            need_full=missing,
            verbose=True,
        )
        pe_full = np.zeros((n, pe_cache_X.shape[1]), dtype=np.float32)
        for i, sha in enumerate(shas):
            if sha in pe_index:
                pe_full[i] = pe_cache_X[pe_index[sha]]
            elif pe_missing is not None:
                pe_full[i] = pe_missing[i]
        pe_cache_X = pe_full
    print(
        f"[stage2] 内容特征：{extraction_stats.get('n', n)} 条 / {CONTENT_DIM} 维 / "
        f"耗时 {extraction_stats.get('elapsed_seconds', 0)}s / "
        f"{extraction_stats.get('samples_per_second', 0)} 条每秒 / PE 解析成功 "
        f"{100.0 * float(extraction_stats.get('parse_ok_ratio', 0)):.1f}%"
    )

    # ---- 4. 组装 496 维矩阵 ----
    X = np.concatenate([base_matrix, np.stack([pe_subset(row) for row in pe_cache_X]), content_matrix], axis=1)
    if X.shape != (n, STAGE2_DIM):
        raise RuntimeError(f"特征矩阵形状 {X.shape} 与期望 {(n, STAGE2_DIM)} 不一致")
    print(f"[stage2] 特征矩阵 {X.shape}，内存 {X.nbytes / 1e6:.1f} MB")

    # ---- 5. 切分 ----
    splits = make_splits(y, families, args.test_ratio, args.val_ratio, args.seen_ratio)
    print(
        "[stage2] 切分："
        + " / ".join(
            f"{name} {splits['counts'][name]}（恶意 {splits['counts'][name + '_malicious']}）"
            for name in ("fit", "val", "test", "seen")
        )
    )
    print(f"[stage2] 测试留出家族 {len(splits['held_out_families'])} 个；验证留出家族 {len(splits['val_families'])} 个")

    # 保存特征与切分
    np.savez_compressed(
        features_path,
        content=content_matrix,
        base=base_matrix,
        pe_subset=np.stack([pe_subset(row) for row in pe_cache_X]),
        pe_full=pe_cache_X,
        y=y,
        sha=np.asarray(shas),
        family=families,
        locator=np.asarray(locators),
        split_fit=splits["fit"],
        split_val=splits["val"],
        split_test=splits["test"],
        split_seen=splits["seen"],
        fingerprint=np.asarray(fingerprint),
        extraction_stats=np.asarray(json.dumps(extraction_stats, ensure_ascii=False)),
    )
    print(f"[stage2] 特征与切分已保存 {features_path}")

    # ---- 6. 训练主模型 + 消融 ----
    seeds = [int(s) for s in str(args.seeds).split(",") if s.strip()]
    params = {
        "objective": "binary",
        "metric": ["auc", "binary_logloss"],
        "boosting_type": "gbdt",
        "learning_rate": 0.04,
        "num_leaves": 31,
        "max_depth": -1,
        "min_data_in_leaf": 30,
        "feature_fraction": 0.8,
        "bagging_fraction": 0.8,
        "bagging_freq": 5,
        "lambda_l2": 5.0,
        "max_bin": 255,
        "verbose": -1,
        "num_threads": 6,
    }
    fit_idx, val_idx = splits["fit"], splits["val"]
    base_val_probs = base_matrix[val_idx, BASE_FEATURE_NAMES.index("base/fused_p")]
    y_val = y[val_idx]

    print("\n[stage2] 训练主模型（全特征 496 维）...")
    feature_names = (
        list(BASE_FEATURE_NAMES) + list(PE_SUBSET_NAMES) + list(CONTENT_FEATURE_NAMES)
    )
    boosters, train_info = train_ensemble(
        X, y, fit_idx, val_idx, feature_names, seeds, args.max_round, args.early_stopping, params,
    )
    val_probs = train_info["val_probs"]
    threshold = choose_threshold(y_val, val_probs)
    matched_thr, matched_info = choose_matched_fp_threshold(y_val, val_probs, base_val_probs)
    base_thr_f1 = choose_threshold(y_val, base_val_probs)
    val_stage2 = evaluate(y_val, val_probs, threshold)
    val_base = evaluate(y_val, base_val_probs, BASE_THRESHOLD)
    val_base_f1 = evaluate(y_val, base_val_probs, base_thr_f1)
    val_stage2_base_thr = evaluate(y_val, val_probs, BASE_THRESHOLD)
    val_stage2_matched = evaluate(y_val, val_probs, matched_thr)
    print(f"[stage2] 主模型阈值：F1 最优 {threshold:.6f} / 与基座同误报 {matched_thr:.6f}")
    print("[stage2] 验证集（留出家族）：")
    print("  基座 @0.75          " + _brief(val_base))
    print(f"  基座 @F1-thr({base_thr_f1:.4f}) " + _brief(val_base_f1))
    print("  stage2 @F1-thr      " + _brief(val_stage2))
    print("  stage2 @0.75        " + _brief(val_stage2_base_thr))
    print("  stage2 @同误报      " + _brief(val_stage2_matched))

    model_paths = save_boosters(boosters, train_info["best_iterations"], out_dir, "stage2", seeds)

    # ---- 7. 消融 ----
    ablations: dict[str, Any] = {}
    if not args.skip_ablations:
        base_dim = len(BASE_FEATURE_NAMES)
        pe_dim = len(PE_SUBSET_NAMES)
        plans = {
            "base_only": (X[:, :base_dim], BASE_FEATURE_NAMES),
            "content_only": (
                np.concatenate([X[:, base_dim : base_dim + pe_dim], X[:, base_dim + pe_dim :]], axis=1),
                list(PE_SUBSET_NAMES) + list(CONTENT_FEATURE_NAMES),
            ),
        }
        for name, (Xa, names) in plans.items():
            print(f"\n[stage2] 训练消融 {name}（{Xa.shape[1]} 维）...")
            boosters_a, info_a = train_ensemble(
                Xa, y, fit_idx, val_idx, names, seeds, args.max_round, args.early_stopping, params,
            )
            probs_a = info_a["val_probs"]
            thr_a = choose_threshold(y_val, probs_a)
            summary_a = evaluate(y_val, probs_a, thr_a)
            paths_a = save_boosters(
                boosters_a, info_a["best_iterations"], out_dir, f"stage2_ablation_{name}", seeds
            )
            ablations[name] = {
                "feature_dim": int(Xa.shape[1]),
                "threshold": thr_a,
                "val": summary_a.to_dict(),
                "best_iterations": info_a["best_iterations"],
                "seeds": info_a["seeds"],
                "model_paths": paths_a,
            }
            print(f"  {name} @F1-thr " + _brief(summary_a))

    # ---- 8. 保存 meta ----
    from dreamav.models.stage2 import Stage2Corrector, STAGE2_VERSION, CONTENT_FEATURE_VERSION

    feature_importance: list[dict[str, Any]] = []
    gains = boosters[0].feature_importance(importance_type="gain")
    total_gain = float(gains.sum()) or 1.0
    order = np.argsort(-gains)[:40]
    for idx in order:
        feature_importance.append(
            {
                "feature": feature_names[int(idx)],
                "gain": round(float(gains[int(idx)]), 3),
                "gain_ratio": round(float(gains[int(idx)]) / total_gain, 5),
            }
        )

    meta = {
        "version": STAGE2_VERSION,
        "content_feature_version": CONTENT_FEATURE_VERSION,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "feature_dim": STAGE2_DIM,
        "feature_names": feature_names,
        "base_features": list(BASE_FEATURE_NAMES),
        "pe_features": list(PE_SUBSET_NAMES),
        "content_features": list(CONTENT_FEATURE_NAMES),
        "seeds": seeds,
        "threshold": float(threshold),
        "threshold_matched_fp": float(matched_thr),
        "threshold_at_base": BASE_THRESHOLD,
        "base_threshold_f1_on_val": float(base_thr_f1),
        "suspicious_threshold": SUSPICIOUS_THRESHOLD,
        "val_metrics": {
            "base_at_075": val_base.to_dict(),
            "base_at_val_f1_threshold": val_base_f1.to_dict(),
            "stage2_at_f1_threshold": val_stage2.to_dict(),
            "stage2_at_075": val_stage2_base_thr.to_dict(),
            "stage2_at_matched_fp": val_stage2_matched.to_dict(),
            "matched_fp_info": matched_info,
        },
        "ablation": ablations,
        "best_iterations": train_info["best_iterations"],
        "seed_metrics": train_info["seeds"],
        "params": params,
        "train_config": {
            "manifest": str(Path(args.manifest).resolve()),
            "manifest_sha256": sha256_file(Path(args.manifest)),
            "scores": str(Path(args.scores).resolve()),
            "scores_sha256": sha256_file(Path(args.scores)),
            "test_ratio": args.test_ratio,
            "val_ratio": args.val_ratio,
            "seen_ratio": args.seen_ratio,
            "test_seed": TEST_SEED,
            "val_seed": VAL_SEED,
            "seen_seed": SEEN_SEED,
            "base_threshold": BASE_THRESHOLD,
            "max_round": args.max_round,
            "early_stopping": args.early_stopping,
            "n_samples": n,
            "n_excluded_no_base_score": len(excluded),
        },
        "split": {
            "counts": splits["counts"],
            "held_out_families": splits["held_out_families"],
            "val_families": splits["val_families"],
        },
        "data_fingerprint": fingerprint,
        "extraction": extraction_stats,
        "feature_importance": feature_importance,
        "model_paths": model_paths,
        "stage2_dim": STAGE2_DIM,
    }
    meta_path = out_dir / "meta.json"
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "feature_list.json").write_text(
        json.dumps(feature_groups(), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    # 加载自检：确认保存后的模型能被推理封装读回
    corrector = Stage2Corrector.load(out_dir)
    assert corrector.meta.feature_dim == STAGE2_DIM
    print(f"\n[stage2] 模型已保存：{len(model_paths)} 个（{out_dir}）")
    print(f"[stage2] meta: {meta_path}")
    print(f"[stage2] 总耗时 {time.perf_counter() - started_all:.1f}s")
    print("=" * 78)
    return 0


def _all_names() -> list[str]:
    from dreamav.models.stage2 import (
        BASE_FEATURE_NAMES,
        CONTENT_FEATURE_NAMES,
        PE_SUBSET_NAMES,
    )

    return list(BASE_FEATURE_NAMES) + list(PE_SUBSET_NAMES) + list(CONTENT_FEATURE_NAMES)


def _brief(summary) -> str:
    return (
        f"AUC={summary.auc:.5f} F1={summary.f1:.4f} recall={summary.recall:.4f} "
        f"FP={summary.fp} FN={summary.fn} thr={summary.threshold:.4f}"
    )


if __name__ == "__main__":
    raise SystemExit(main())
