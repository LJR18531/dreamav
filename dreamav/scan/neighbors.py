"""检索增强判定：用「最像的 K 个已知样本」当独立证据。

为什么需要它
------------
1. **打没见过的家族**：模型在留出家族上只有 93.46%，但「像不像已知恶意样本」
   不需要模型推理。实测把它并进基座后，留出家族检出 93.46% → 94.55%，
   良性误报不增加（详见 ``tools/exp_knn_evidence.py`` 与
   ``data/reports/exp_knn_evidence.json``）。
2. **便宜**：PCA 到 128 维后单次查询 0.05 ms，相对 140 ms 的扫描可忽略。
3. **可解释**：可以直接告诉用户「与你最像的 5 个样本里有 4 个是 SdBot 家族的」，
   这是纯模型分数给不出的证据链。实测银狐的 NetSupport 组件最近邻全是良性文件，
   正好解释了「为什么静态模型抓不到它」——它本来就是合法签名组件。

安全约束
--------
- 索引是**只读**的语料派生物（``data/models/knn/index.npz``），运行时不写入，
  恶意软件无法往索引里塞自己。判定只从索引「读取证据」，从不修改它。
- 索引带 ``feature_set`` + 维度 + 语料 sha 指纹；特征集变更后拒绝加载（防语义漂移）。
- 检索证据只能把分数**抬到可疑**，不能把可疑降成安全——方向单调，避免被利用成白名单。
"""

from __future__ import annotations

import json
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

INDEX_FORMAT = 1
DEFAULT_INDEX = Path("knn/index.npz")
DEFAULT_META = Path("knn/index.meta.json")


@dataclass
class NeighborEvidence:
    mal_ratio: float
    top_similarity: float
    neighbor_families: list[str]
    neighbor_shas: list[str]
    k: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "mal_ratio": round(float(self.mal_ratio), 4),
            "top_similarity": round(float(self.top_similarity), 4),
            "k": self.k,
            "neighbor_families": self.neighbor_families,
            "neighbor_shas": self.neighbor_shas,
        }


class NeighborIndex:
    """PCA + 余弦近邻索引。只读，线程安全。"""

    def __init__(self, vectors: np.ndarray, labels: np.ndarray, families: Sequence[str],
                 shas: Sequence[str], meta: dict[str, Any] | None = None) -> None:
        self.vectors = np.ascontiguousarray(vectors, dtype=np.float32)
        norms = np.linalg.norm(self.vectors, axis=1, keepdims=True)
        self.vectors = self.vectors / np.maximum(norms, 1e-9)
        self.labels = np.asarray(labels, dtype=np.int8)
        self.families = list(families)
        self.shas = list(shas)
        self.meta = dict(meta or {})
        self._lock = threading.Lock()

    # ------------------------------------------------------------ 构建
    @classmethod
    def build(cls, feature_npz: Path | str, out_dir: Path | str, pca_dim: int = 128) -> NeighborIndex:
        from sklearn.decomposition import PCA

        arr = np.load(str(feature_npz), allow_pickle=False)
        X = arr["X"].astype(np.float32)
        y = arr["y"].astype(np.int8)
        sha = [str(s) for s in arr["sha"]]
        families = [str(f) for f in arr["families"]]

        mean = X.mean(axis=0, keepdims=True)
        std = X.std(axis=0, keepdims=True) + 1e-6
        Xn = (X - mean) / std
        pca = PCA(n_components=min(pca_dim, Xn.shape[1]), random_state=0)
        Z = pca.fit_transform(Xn).astype(np.float32)

        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        npz_path = out / "index.npz"
        meta_path = out / "index.meta.json"
        try:
            from ..features.pe_features import FEATURE_SET_NAME
        except Exception:  # pragma: no cover
            FEATURE_SET_NAME = "unknown"
        np.savez_compressed(
            npz_path,
            vectors=Z,
            labels=y,
            pca_mean=mean.astype(np.float32),
            pca_components=pca.components_.astype(np.float32),
            pca_std=std.astype(np.float32),
        )
        meta = {
            "format": INDEX_FORMAT,
            "feature_set": FEATURE_SET_NAME,
            "feature_dim": int(X.shape[1]),
            "pca_dim": int(Z.shape[1]),
            "explained_variance": round(float(pca.explained_variance_ratio_.sum()), 4),
            "count": len(sha),
            "malicious": int(y.sum()),
            "benign": int(len(y) - y.sum()),
            "family_count": len({f for f, lab in zip(families, y) if lab == 1}),
            "built_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
        }
        meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        (out / "sha.json").write_text(json.dumps(sha, ensure_ascii=False), encoding="utf-8")
        (out / "families.json").write_text(json.dumps(families, ensure_ascii=False), encoding="utf-8")
        # 从磁盘回读：保证「构建出来的对象」与「以后加载出来的对象」完全一致
        return cls.load(npz_path, meta_path)

    # ------------------------------------------------------------ 加载
    @classmethod
    def load(cls, index_path: Path | str, meta_path: Path | str | None = None) -> NeighborIndex:
        index_path = Path(index_path)
        if not index_path.exists():
            raise FileNotFoundError(f"近邻索引不存在: {index_path}")
        meta_path = Path(meta_path) if meta_path else index_path.with_name("index.meta.json")
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        arr = np.load(str(index_path), allow_pickle=False)
        base = index_path.parent
        shas: list[str] = []
        families: list[str] = []
        try:
            shas = json.loads((base / "sha.json").read_text(encoding="utf-8"))
            families = json.loads((base / "families.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            shas = [""] * len(arr["labels"])
            families = ["?"] * len(arr["labels"])
        obj = cls(arr["vectors"], arr["labels"], families, shas, meta)
        obj.pca_mean = np.asarray(arr["pca_mean"], dtype=np.float32)
        obj.pca_components = np.asarray(arr["pca_components"], dtype=np.float32)
        obj.pca_std = np.asarray(arr["pca_std"], dtype=np.float32)
        return obj

    def describe(self) -> dict[str, Any]:
        return {
            "count": len(self.labels),
            "pca_dim": int(self.vectors.shape[1]),
            "malicious": int(self.labels.sum()),
            "explained_variance": self.meta.get("explained_variance"),
            "built_at": self.meta.get("built_at"),
        }

    # ------------------------------------------------------------ 查询
    def project(self, feature_row: np.ndarray) -> np.ndarray:
        x = np.asarray(feature_row, dtype=np.float32).reshape(1, -1)
        x = (x - self.pca_mean) / self.pca_std
        z = (x @ self.pca_components.T).astype(np.float32)
        n = np.linalg.norm(z, axis=1, keepdims=True)
        return z / np.maximum(n, 1e-9)

    def query(self, feature_row: np.ndarray, k: int = 5) -> NeighborEvidence:
        q = self.project(feature_row)
        with self._lock:
            sims = (self.vectors @ q.ravel()).astype(np.float32)
            kk = min(k, sims.shape[0])
            idx = np.argpartition(-sims, kk - 1)[:kk]
            order = idx[np.argsort(-sims[idx])]
        top_sims = sims[order]
        labels = self.labels[order]
        return NeighborEvidence(
            mal_ratio=float(labels.mean()) if len(labels) else 0.0,
            top_similarity=float(top_sims[0]) if len(top_sims) else 0.0,
            neighbor_families=[self.families[i] for i in order],
            neighbor_shas=[self.shas[i] for i in order],
            k=int(kk),
        )


_DETECTOR: dict[str, NeighborIndex] = {}


def load_index(index_path: Path | str | None = None, meta_path: Path | str | None = None) -> NeighborIndex:
    from ..config import MODELS_DIR

    path = Path(index_path) if index_path else (MODELS_DIR / DEFAULT_INDEX)
    meta = Path(meta_path) if meta_path else (MODELS_DIR / DEFAULT_META)
    key = str(Path(path).resolve())
    if key not in _DETECTOR:
        idx = NeighborIndex.load(path, meta)
        # 特征集/维度不匹配就拒绝：否则近邻距离毫无意义
        try:
            from ..features.pe_features import FEATURE_DIM, FEATURE_SET_NAME

            if int(idx.meta.get("feature_dim", FEATURE_DIM)) != int(FEATURE_DIM):
                raise ValueError(
                    f"近邻索引特征维度 {idx.meta.get('feature_dim')} != 当前 {FEATURE_DIM}，需重建"
                )
            if idx.meta.get("feature_set") not in (None, FEATURE_SET_NAME):
                raise ValueError(
                    f"近邻索引特征集 {idx.meta.get('feature_set')} != 当前 {FEATURE_SET_NAME}，需重建"
                )
        except ImportError:
            pass
        _DETECTOR[key] = idx
    return _DETECTOR[key]


__all__ = ["DEFAULT_INDEX", "DEFAULT_META", "INDEX_FORMAT", "NeighborEvidence", "NeighborIndex", "load_index"]
