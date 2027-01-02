"""LightGBM 树模型：训练、保存、加载、推理、SHAP 解释。

为什么用梯度提升树而不是神经网络做引擎 A：
1. 表格型人工特征上树模型精度通常最好，且训练几分钟就能完成；
2. 推理快（单文件微秒级），适合全盘扫描；
3. 可解释——能直接给出「哪几个特征把它推成恶意」，这对手工复核与
   误杀申诉是刚需，深度学习在这方面很弱。
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np

if TYPE_CHECKING:
    import lightgbm as lgb

from ..config import MODELS_DIR
from ..features.pe_features import (
    FEATURE_DIM,
    FEATURE_SET_NAME,
    PEFeatureExtractor,
    feature_names,
)
from .booster_io import load_booster

# LightGBM 禁止特征名里出现 JSON 特殊字符。我们的特征名含
# "keyword/SOFTWARE\Microsoft\..." 这类反斜杠，必须转义后再交给它，
# 否则会直接 Fatal 退出（实测踩过）。
_LGB_UNSAFE = re.compile(r'["\\:,\[\]{}]')
_LGB_NAMES_CACHE: list[str] | None = None


def lgb_feature_names() -> list[str]:
    """给 LightGBM 用的安全特征名（顺序与 :func:`feature_names` 一致）。"""
    global _LGB_NAMES_CACHE
    if _LGB_NAMES_CACHE is None:
        _LGB_NAMES_CACHE = [_LGB_UNSAFE.sub("_", name) for name in feature_names()]
    return _LGB_NAMES_CACHE

DEFAULT_PARAMS: dict[str, Any] = {
    "objective": "binary",
    "metric": ["auc", "binary_logloss"],
    "boosting_type": "gbdt",
    "learning_rate": 0.05,
    "num_leaves": 63,
    "max_depth": -1,
    "min_data_in_leaf": 20,
    "feature_fraction": 0.85,
    "bagging_fraction": 0.85,
    "bagging_freq": 5,
    "lambda_l2": 1.0,
    "max_bin": 255,
    "verbose": -1,
    "num_threads": 8,
    "seed": 20261114,
}


@dataclass
class TreeMeta:
    feature_set: str = FEATURE_SET_NAME
    dim: int = FEATURE_DIM
    created_at: str = ""
    n_train: int = 0
    n_valid: int = 0
    num_trees: int = 0
    best_iteration: int = 0
    params: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    threshold: float = 0.5
    version: str = "1"

    def to_json(self) -> str:
        return json.dumps(self.__dict__, indent=2, ensure_ascii=False)


class TreeModel:
    """封装 LightGBM Booster，补齐元数据、解释与安全复用。"""

    def __init__(self, booster: lgb.Booster, meta: TreeMeta, names: Sequence[str] | None = None) -> None:
        if booster.num_feature() != meta.dim:
            raise ValueError(f"模型维度 {booster.num_feature()} 与元数据 {meta.dim} 不一致")
        self.booster = booster
        self.meta = meta
        self.names = list(names) if names else feature_names()
        self._extractor_local = threading.local()

    # ------------------------------------------------------------ 生命周期
    @classmethod
    def load(cls, model_path: Path | None = None, meta_path: Path | None = None) -> TreeModel:
        model_path = Path(model_path) if model_path else MODELS_DIR / "tree_lgbm.txt"
        meta_path = Path(meta_path) if meta_path else MODELS_DIR / "tree_lgbm.meta.json"
        if not model_path.exists():
            raise FileNotFoundError(f"树模型不存在: {model_path}（先训练）")
        booster = load_booster(model_path)
        meta = TreeMeta()
        if meta_path.exists():
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
            meta = TreeMeta(**{k: v for k, v in raw.items() if k in TreeMeta.__dataclass_fields__})
        if meta.dim != booster.num_feature():
            raise ValueError(
                f"模型文件与元数据维度不匹配：booster={booster.num_feature()} meta={meta.dim}。"
                "请重新训练，否则推理结果不可信。"
            )
        return cls(booster, meta)

    def save(self, model_path: Path | None = None, meta_path: Path | None = None) -> tuple[Path, Path]:
        model_path = Path(model_path) if model_path else MODELS_DIR / "tree_lgbm.txt"
        meta_path = Path(meta_path) if meta_path else MODELS_DIR / "tree_lgbm.meta.json"
        model_path.parent.mkdir(parents=True, exist_ok=True)
        self.meta.num_trees = int(self.booster.num_trees())
        self.booster.save_model(str(model_path))
        meta_path.write_text(self.meta.to_json(), encoding="utf-8")
        return model_path, meta_path

    # ------------------------------------------------------------ 推理
    def _extractor(self) -> PEFeatureExtractor:
        """每线程复用一个特征提取器，避免每次 score_bytes 重建解析器配置。"""
        extractor = getattr(self._extractor_local, "extractor", None)
        if extractor is None:
            extractor = PEFeatureExtractor()
            self._extractor_local.extractor = extractor
        return extractor

    def predict_proba(self, X: np.ndarray, num_threads: int | None = None) -> np.ndarray:
        # 推理热路径：输入已是连续 float32 二维矩阵时不复制（引擎单样本传 1653 维）。
        if (isinstance(X, np.ndarray) and X.dtype == np.float32
                and X.ndim == 2 and X.flags.c_contiguous):
            arr = X
        else:
            X = np.asarray(X)
            if X.ndim == 1:
                X = X[None, :]
            if X.ndim != 2:
                raise ValueError(f"特征矩阵必须是 1D/2D，收到 shape={X.shape}")
            arr = X if (X.dtype == np.float32 and X.flags.c_contiguous) else np.ascontiguousarray(
                X, dtype=np.float32
            )
        if arr.shape[1] != self.meta.dim:
            raise ValueError(f"特征维度 {arr.shape[1]} 与模型 {self.meta.dim} 不一致")
        # 单行推理不要开 8 个 OpenMP 线程：线程唤醒/同步成本远大于
        # 300~400 棵树的实际计算。批量推理仍交给 LightGBM 默认线程池。
        if num_threads is None:
            num_threads = 1 if arr.shape[0] <= 2 else 0
        if num_threads:
            return np.asarray(self.booster.predict(arr, num_threads=num_threads), dtype=np.float64).ravel()
        return np.asarray(self.booster.predict(arr), dtype=np.float64).ravel()

    def score_bytes(self, data: bytes) -> tuple[float, dict]:
        """从原始字节直接打分，返回 (恶意概率, 证据因子)。"""
        result = self._extractor().extract(data)
        prob = float(self.predict_proba(result.vector)[0])
        return prob, result.factors

    def score_file(self, path: str | Path) -> tuple[float, dict]:
        result = self._extractor().extract_file(path)
        prob = float(self.predict_proba(result.vector)[0])
        return prob, result.factors

    # ------------------------------------------------------------ 解释
    def explain(self, X: np.ndarray, top_k: int = 8) -> list[dict[str, Any]]:
        """用 LightGBM 内置 SHAP（pred_contrib）给出每个样本的 Top-K 推动特征。

        返回值为每个样本一个列表，元素形如
        ``{"feature": "sections/3/entropy", "contribution": 1.23, "direction": "malicious"}``。
        """
        X = np.atleast_2d(np.asarray(X, dtype=np.float32))
        contrib = self.booster.predict(X, pred_contrib=True)
        contrib = np.asarray(contrib, dtype=np.float64)
        # 最后一列是基准值（bias），去掉
        values = contrib[:, :-1]
        out: list[dict[str, Any]] = []
        for row in values:
            order = np.argsort(-np.abs(row))[:top_k]
            items = []
            for idx in order:
                contribution = float(row[idx])
                if abs(contribution) < 1e-6:
                    continue
                items.append(
                    {
                        "feature": self.names[idx] if idx < len(self.names) else f"f{idx}",
                        "contribution": round(contribution, 4),
                        "direction": "malicious" if contribution > 0 else "benign",
                    }
                )
            out.append(items)
        return out

    def importance(self, top_k: int = 30) -> list[dict[str, Any]]:
        """按增益排序的特征重要性（名字用原始特征名，便于阅读）。"""
        gains = self.booster.feature_importance(importance_type="gain")
        # booster 内部存的是转义名，这里按索引映射回原始名
        names = [self.names[i] if i < len(self.names) else f"f{i}" for i in range(len(gains))]
        pairs = sorted(
            ((n, float(g)) for n, g in zip(names, gains)),
            key=lambda kv: -kv[1],
        )
        total = sum(g for _, g in pairs) or 1.0
        return [
            {"feature": n, "gain": round(g, 3), "gain_ratio": round(g / total, 5)}
            for n, g in pairs[:top_k]
        ]


def train_tree(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_valid: np.ndarray | None = None,
    y_valid: np.ndarray | None = None,
    params: dict[str, Any] | None = None,
    num_boost_round: int = 2000,
    early_stopping_rounds: int = 100,
    verbose_eval: int = 100,
) -> tuple[TreeModel, dict[str, Any]]:
    """训练树模型，返回 (模型, 训练信息)。"""
    import lightgbm as lgb

    X_train = np.asarray(X_train, dtype=np.float32)
    y_train = np.asarray(y_train).astype(int)
    merged = dict(DEFAULT_PARAMS)
    if params:
        merged.update(params)

    train_set = lgb.Dataset(
        X_train, label=y_train, feature_name=list(lgb_feature_names()), free_raw_data=False
    )
    valid_sets: list[lgb.Dataset] = []
    valid_names: list[str] = []
    callbacks: list[Any] = []
    if X_valid is not None and y_valid is not None and len(y_valid):
        valid_set = lgb.Dataset(np.asarray(X_valid, dtype=np.float32), label=np.asarray(y_valid).astype(int), reference=train_set)
        valid_sets.append(valid_set)
        valid_names.append("valid")
        callbacks.append(lgb.early_stopping(early_stopping_rounds, verbose=False))
    callbacks.append(lgb.log_evaluation(period=verbose_eval))

    history: dict[str, Any] = {}
    booster = lgb.train(
        merged,
        train_set,
        num_boost_round=num_boost_round,
        valid_sets=valid_sets,
        valid_names=valid_names,
        callbacks=callbacks,
    )
    history["best_iteration"] = int(booster.best_iteration or booster.current_iteration())
    history["num_trees"] = int(booster.num_trees())

    meta = TreeMeta(
        created_at=time.strftime("%Y-%m-%dT%H:%M:%S"),
        n_train=len(y_train),
        n_valid=len(y_valid) if y_valid is not None else 0,
        best_iteration=history["best_iteration"],
        num_trees=history["num_trees"],
        params={k: (v if isinstance(v, (int, float, str, bool, list)) else str(v)) for k, v in merged.items()},
    )
    return TreeModel(booster, meta), history


def cross_validate(
    X: np.ndarray,
    y: np.ndarray,
    folds: int = 5,
    params: dict[str, Any] | None = None,
    num_boost_round: int = 1200,
    seed: int = 20261114,
) -> dict[str, Any]:
    """分层 K 折交叉验证，返回每折 AUC 与均值方差（比单次切分更可信）。"""
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import StratifiedKFold

    X = np.asarray(X, dtype=np.float32)
    y = np.asarray(y).astype(int)
    skf = StratifiedKFold(n_splits=folds, shuffle=True, random_state=seed)
    aucs: list[float] = []
    for fold, (train_idx, valid_idx) in enumerate(skf.split(X, y), start=1):
        model, _ = train_tree(
            X[train_idx], y[train_idx], X[valid_idx], y[valid_idx],
            params=params, num_boost_round=num_boost_round, verbose_eval=0,
        )
        scores = model.predict_proba(X[valid_idx])
        auc = float(roc_auc_score(y[valid_idx], scores))
        aucs.append(auc)
        print(f"  折 {fold}/{folds}: AUC={auc:.4f} trees={model.meta.num_trees}")
    arr = np.asarray(aucs)
    return {
        "folds": folds,
        "auc_mean": float(arr.mean()),
        "auc_std": float(arr.std()),
        "auc_values": aucs,
    }
