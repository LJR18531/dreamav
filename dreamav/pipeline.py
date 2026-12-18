"""训练流水线：数据集构建 -> 特征 -> 划分 -> 训练 -> 评估。

关于「切分方式」——这是杀毒 ML 最容易自欺欺人的地方
----------------------------------------------------
恶意样本同一家族的不同变种（``Semisoft.a`` / ``.ab`` / ``.ac``）在字节层面
高度相似。若随机切分，测试集里的变种几乎必然有「近亲」出现在训练集，模型
只需记住这些近亲就能在测试集上拿到接近 100% 的分数——**这个数字毫无意义**。

因此本模块默认使用 **家族隔离切分（family-disjoint）**：整族样本要么全在
训练集、要么全在测试集，测试分数代表「遇到从没见过的新家族」时的表现。
同时会额外跑一次随机切分作为对照，并如实标注它存在泄漏。

所有数字都来自真实运行，不预设、不编造。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from .config import CORPUS_DIR, MODELS_DIR, REPORTS_DIR, load_config
from .data.corpus import Sample, load_manifest, read_sample, summarize
from .data.featureset import extract_feature_matrix
from .models.metrics import best_threshold, evaluate
from .models.tree import cross_validate, train_tree


@dataclass
class DatasetBundle:
    samples: list[Sample]
    X: np.ndarray
    y: np.ndarray
    meta: dict[str, Any] = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.samples)

    @property
    def sha(self) -> list[str]:
        return [s.sha256 for s in self.samples]

    @property
    def families(self) -> np.ndarray:
        return np.asarray([s.family for s in self.samples])

    def summary(self) -> dict[str, Any]:
        return summarize(self.samples)


def load_bundle(samples: Sequence[Sample] | None = None, force_features: bool = False, verbose: bool = True) -> DatasetBundle:
    """加载样本清单并抽取/复用特征矩阵。"""
    if samples is None:
        samples = load_manifest()
    ordered = sorted(samples, key=lambda s: s.sha256)
    X, y, sha, meta = extract_feature_matrix(ordered, force=force_features, verbose=verbose)
    # 校验行序一致：标签与特征错配是极难发现的灾难性 bug
    assert [s.sha256 for s in ordered] == sha, "样本顺序与特征矩阵不一致"
    return DatasetBundle(ordered, X, y, meta)


# 与「编译器/年代」强相关、而非「行为」相关的特征。
# 这些特征在真实产品里也有价值，但会让评估结果虚高：现代良性软件几乎都带
# ASLR/CFG 等标志位，而老样本没有，模型会学成「是否由现代工具链编译」。
# 因此额外做一次把它们归零的消融实验，用于诚实估计「纯行为特征」的判别力。
ERA_CORRELATED_FEATURES = (
    "header/dll_characteristics_popcount",
    "header/characteristics_popcount",
    "header/has_debug",
    "header/subsystem",
    "header/checksum_valid",
    "header/linker_version_major",
    "header/linker_version_minor",
    "header/os_version_major",
    "header/os_version_minor",
    "header/subsystem_version_major",
    "header/subsystem_version_minor",
    "header/is_pe64",
    "header/rich_header",
    "general/timestamp_raw",
    "general/timestamp_is_zero",
    "general/timestamp_is_future",
    "general/headers_ratio",
)


def _ablate(X: np.ndarray, feature_names: Sequence[str], drop: Sequence[str]) -> np.ndarray:
    """把指定特征整列归零，用于消融实验（维度保持不变，便于复用同一套代码）。"""
    drop_set = set(drop)
    idx = [i for i, name in enumerate(feature_names) if name in drop_set]
    out = X.copy()
    out[:, idx] = 0.0
    return out


# ------------------------------------------------------------------ 切分
def split_indices(y: np.ndarray, test_ratio: float = 0.2, seed: int = 20261114) -> tuple[np.ndarray, np.ndarray]:
    """分层随机划分（存在近重复泄漏，仅作为对照基准）。"""
    rng = np.random.default_rng(seed)
    pos = np.where(y == 1)[0]
    neg = np.where(y == 0)[0]
    rng.shuffle(pos)
    rng.shuffle(neg)
    test_idx = np.concatenate([pos[: int(round(len(pos) * test_ratio))], neg[: int(round(len(neg) * test_ratio))]])
    train_idx = np.concatenate([pos[int(round(len(pos) * test_ratio)) :], neg[int(round(len(neg) * test_ratio)) :]])
    rng.shuffle(train_idx)
    rng.shuffle(test_idx)
    return train_idx, test_idx


def split_indices_grouped(
    y: np.ndarray,
    families: np.ndarray,
    test_ratio: float = 0.2,
    seed: int = 20261114,
) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """家族隔离切分：整个家族进测试集，模型训练时完全没见过该家族。

    良性样本只有一个 ``benign`` 家族，按比例随机抽取一部分进测试集。
    返回 (train_idx, test_idx, 被留出的家族列表)。
    """
    rng = np.random.default_rng(seed)
    families = np.asarray(families)
    mal_mask = y == 1
    mal_families = sorted(set(families[mal_mask]))

    # 良性按比例抽
    neg_idx = np.where(~mal_mask)[0]
    rng.shuffle(neg_idx)
    n_neg_test = int(round(len(neg_idx) * test_ratio))
    neg_test, neg_train = neg_idx[:n_neg_test], neg_idx[n_neg_test:]

    if len(mal_families) <= 1:
        # 只有一个恶意家族时无法做家族隔离，退化为按比例随机切分恶意样本
        mal_idx = np.where(mal_mask)[0]
        rng.shuffle(mal_idx)
        n_mal_test = int(round(len(mal_idx) * test_ratio))
        return (
            np.concatenate([mal_idx[n_mal_test:], neg_train]),
            np.concatenate([mal_idx[:n_mal_test], neg_test]),
            ["(单家族，退化为随机切分)"],
        )

    # 按家族打乱，逐族塞入测试集直到达到目标比例（至少留出一个家族给训练）
    order = list(mal_families)
    rng.shuffle(order)
    n_mal_total = int(mal_mask.sum())
    target = int(round(n_mal_total * test_ratio))
    held_out: list[str] = []
    test_mal_idx: list[int] = []
    for fam in order:
        if len(held_out) >= len(order) - 1:
            break
        fam_idx = np.where((families == fam) & mal_mask)[0]
        if len(test_mal_idx) + len(fam_idx) <= max(target, 1):
            held_out.append(str(fam))
            test_mal_idx.extend(fam_idx.tolist())

    if not held_out:  # 单族都超过目标比例时，至少留出最小的那一族
        smallest = min(order, key=lambda f: int(((families == f) & mal_mask).sum()))
        held_out = [str(smallest)]
        test_mal_idx = np.where((families == smallest) & mal_mask)[0].tolist()

    train_mal = np.setdiff1d(np.where(mal_mask)[0], np.asarray(test_mal_idx, dtype=int))
    train_idx = np.concatenate([train_mal, neg_train])
    test_idx = np.concatenate([np.asarray(test_mal_idx, dtype=int), neg_test])
    rng.shuffle(train_idx)
    rng.shuffle(test_idx)
    return train_idx, test_idx, held_out


def _fit_predict(
    X_fit: np.ndarray,
    y_fit: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    params: dict[str, Any] | None,
    num_boost_round: int,
    early_stopping_rounds: int,
    verbose: bool,
):
    """用 val 做早停，再按最优轮数在 fit+val 上重训，避免浪费验证数据。"""
    probe, history = train_tree(
        X_fit, y_fit, X_val, y_val,
        params=params, num_boost_round=num_boost_round,
        early_stopping_rounds=early_stopping_rounds,
        verbose_eval=100 if verbose else 0,
    )
    best_iter = max(1, int(history.get("best_iteration") or 1))
    X_all = np.vstack([X_fit, X_val])
    y_all = np.concatenate([y_fit, y_val])
    final, final_history = train_tree(
        X_all, y_all, params=params,
        num_boost_round=best_iter, early_stopping_rounds=0, verbose_eval=0,
    )
    # 阈值在验证集上选（用重训后的模型打分）
    thr = best_threshold(y_val, final.predict_proba(X_val))
    return final, thr, best_iter, history


def train_tree_pipeline(
    bundle: DatasetBundle,
    test_ratio: float = 0.2,
    seed: int = 20261114,
    params: dict[str, Any] | None = None,
    num_boost_round: int = 2000,
    early_stopping_rounds: int = 100,
    run_cv: bool = False,
    cv_folds: int = 5,
    compare_random_split: bool = True,
    run_ablation: bool = True,
    verbose: bool = True,
) -> dict[str, Any]:
    """训练树模型并输出真实评估结果（默认家族隔离切分）。"""
    started_all = time.time()
    X, y, families = bundle.X, bundle.y, bundle.families

    train_idx, test_idx, held_out = split_indices_grouped(y, families, test_ratio, seed)
    if verbose:
        print(f"[切分] 家族隔离：留出 {held_out}")
        print(f"[切分] 训练 {len(train_idx)}（恶意 {int(y[train_idx].sum())}） / "
              f"测试 {len(test_idx)}（恶意 {int(y[test_idx].sum())}）")

    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    # 从训练集里再切一块验证集用于早停与选阈值
    n_train = len(X_train)
    rng = np.random.default_rng(seed + 1)
    perm = rng.permutation(n_train)
    n_val = max(50, int(n_train * 0.15))
    val_pos, fit_pos = perm[:n_val], perm[n_val:]

    started = time.time()
    model, thr, best_iter, _ = _fit_predict(
        X_train[fit_pos], y_train[fit_pos],
        X_train[val_pos], y_train[val_pos],
        params, num_boost_round, early_stopping_rounds, verbose,
    )
    train_seconds = time.time() - started

    scores_test = model.predict_proba(X_test)
    summary = evaluate(y_test, scores_test, thr)
    summary_train = evaluate(y_train, model.predict_proba(X_train), thr)

    result: dict[str, Any] = {
        "split_mode": "family_disjoint",
        "held_out_families": held_out,
        "train_seconds": round(train_seconds, 1),
        "best_iteration": best_iter,
        "num_trees": int(model.booster.num_trees()),
        "threshold": thr,
        "test": summary.to_dict(),
        "train": summary_train.to_dict(),
        "samples": {
            "train": int(len(train_idx)),
            "test": int(len(test_idx)),
            "train_malicious": int(y_train.sum()),
            "test_malicious": int(y_test.sum()),
            "families_in_train": sorted(set(families[train_idx])),
            "families_in_test": sorted(set(families[test_idx])),
        },
        "feature_importance": model.importance(40),
        "params": model.meta.params,
    }

    # 对照：随机切分（存在近重复泄漏，只作参考）
    if compare_random_split:
        r_idx, t_idx = split_indices(y, test_ratio, seed)
        rng2 = np.random.default_rng(seed + 2)
        perm2 = rng2.permutation(len(r_idx))
        n_val2 = max(50, int(len(r_idx) * 0.15))
        v2, f2 = perm2[:n_val2], perm2[n_val2:]
        model_rand, thr_rand, best_iter2, _ = _fit_predict(
            X[r_idx][f2], y[r_idx][f2],
            X[r_idx][v2], y[r_idx][v2],
            params, num_boost_round, early_stopping_rounds, False,
        )
        summary_rand = evaluate(y[t_idx], model_rand.predict_proba(X[t_idx]), thr_rand)
        result["test_random"] = summary_rand.to_dict()
        result["random_num_trees"] = int(model_rand.booster.num_trees())
        result["random_best_iteration"] = best_iter2
        if verbose:
            print()
            print("[对照 · 随机切分（有近重复泄漏，指标偏乐观）] " + summary_rand.pretty().replace("\n", "\n  "))

    if run_cv:
        if verbose:
            print(f"\n[训练] 交叉验证 {cv_folds} 折...")
        result["cross_validation"] = cross_validate(X, y, folds=cv_folds, params=params, seed=seed)

    # 消融：去掉「编译器/年代」相关特征，看纯行为特征的判别力
    if run_ablation:
        from .features.pe_features import feature_names as _all_names

        Xa = _ablate(X, _all_names(), ERA_CORRELATED_FEATURES)
        Xa_train, Xa_test = Xa[train_idx], Xa[test_idx]
        model_ab, thr_ab, best_iter_ab, _ = _fit_predict(
            Xa_train[fit_pos], y_train[fit_pos],
            Xa_train[val_pos], y_train[val_pos],
            params, num_boost_round, early_stopping_rounds, False,
        )
        summary_ab = evaluate(y_test, model_ab.predict_proba(Xa_test), thr_ab)
        result["test_ablation_no_era_features"] = summary_ab.to_dict()
        result["ablation_num_trees"] = int(model_ab.booster.num_trees())
        result["ablation_dropped_features"] = list(ERA_CORRELATED_FEATURES)
        if verbose:
            print()
            print("[消融 · 去掉年代相关特征] " + summary_ab.pretty().replace("\n", "\n  "))

    # 保存
    model.meta.threshold = thr
    model.meta.metrics = {"test": summary.to_dict(), "train": summary_train.to_dict()}
    model.meta.n_train = int(len(train_idx))
    model.meta.n_valid = int(len(test_idx))
    cfg = load_config()
    model_path, meta_path = model.save(cfg.tree_model_path, cfg.tree_meta_path)
    result["model_path"] = str(model_path)
    result["meta_path"] = str(meta_path)

    npz = MODELS_DIR / "tree_test_scores.npz"
    np.savez_compressed(
        npz,
        y_test=y_test, scores=scores_test,
        y_train=y_train, scores_train=model.predict_proba(X_train),
        threshold=np.asarray([thr]),
        feature_names=np.asarray(list(model.names)),
        held_out=np.asarray(held_out),
    )
    result["scores_path"] = str(npz)
    result["total_seconds"] = round(time.time() - started_all, 1)

    if verbose:
        print()
        print("[评估 · 主指标：家族隔离测试集] " + summary.pretty())
        print(f"[模型] 已保存 {model_path}（{result['num_trees']} 棵树）")
    return result


# ------------------------------------------------------------------ CNN
def train_cnn_pipeline(
    bundle: DatasetBundle,
    test_ratio: float = 0.2,
    seed: int = 20261114,
    epochs: int = 4,
    batch_size: int = 32,
    lr: float = 1e-3,
    max_input_bytes: int = 131072,
    stride: int = 32,
    verbose: bool = True,
) -> dict[str, Any]:
    """训练字节级 CNN。同样使用家族隔离切分，保证与树模型可比。"""
    from .models.cnn import build_byte_matrix, train_cnn

    cfg = {"max_input_bytes": max_input_bytes, "stride": stride}
    if verbose:
        print(f"[CNN] 构建字节矩阵（{max_input_bytes} 字节 / 步长 {stride}）...")
    X_bytes = build_byte_matrix(
        bundle.samples,
        reader=lambda s: read_sample(s, max_bytes=max_input_bytes * 4),
        max_input_bytes=max_input_bytes,
        stride=stride,
        verbose=verbose,
    )

    train_idx, test_idx, held_out = split_indices_grouped(bundle.y, bundle.families, test_ratio, seed)
    X_train, y_train = X_bytes[train_idx], bundle.y[train_idx]
    X_test, y_test = X_bytes[test_idx], bundle.y[test_idx]

    rng = np.random.default_rng(seed + 3)
    perm = rng.permutation(len(X_train))
    n_val = max(50, int(len(X_train) * 0.15))
    v, f = perm[:n_val], perm[n_val:]

    started = time.time()
    model, history = train_cnn(
        X_train[f], y_train[f], X_train[v], y_train[v],
        cfg=cfg, epochs=epochs, batch_size=batch_size, lr=lr, verbose=verbose,
    )
    train_seconds = time.time() - started

    thr = best_threshold(y_train[v], model.predict_encoded(X_train[v]))
    summary = evaluate(y_test, model.predict_encoded(X_test), thr)

    cfg_obj = load_config()
    model.save(cfg_obj.cnn_model_path, cfg_obj.cnn_meta_path)
    npz = MODELS_DIR / "cnn_test_scores.npz"
    np.savez_compressed(npz, y_test=y_test, scores=model.predict_encoded(X_test), threshold=np.asarray([thr]))

    if verbose:
        print()
        print("[评估 · CNN（家族隔离测试集）] " + summary.pretty())
    return {
        "engine": "cnn",
        "split_mode": "family_disjoint",
        "held_out_families": held_out,
        "train_seconds": round(train_seconds, 1),
        "threshold": thr,
        "test": summary.to_dict(),
        "history": history,
        "samples": {
            "train": int(len(f)),
            "valid": int(len(v)),
            "test": int(len(X_test)),
            "test_malicious": int(y_test.sum()),
        },
        "config": cfg,
        "model_path": str(cfg_obj.cnn_model_path),
        "scores_path": str(npz),
    }


# ------------------------------------------------------------------ 报告
def save_training_report(result: dict[str, Any], path: Path | None = None) -> Path:
    path = Path(path) if path else (REPORTS_DIR / "train_report.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {**result, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
