"""神经指纹：把「家族分类」改成「度量空间检索」。

为什么换思路
------------
V5 的分类边界对**没见过的家族**天然吃亏（家族隔离召回 93.46% vs 训练家族 99.80%），
而「这玩意和哪个已知样本像」这种能力不需要分类头——只要一个能把**同族拉近、
异族推远**的嵌入空间：

- **零样本**：新家族一个样本都不给，直接看它落在已有家族样本（gallery）的哪个邻域；
- **少样本**：新家族给 5 个样本，用嵌入空间的原型（support 均值）做 5-way 分类；
- **开放集**：用「到最近已知原型的类条件距离」当新颖度分数，拒绝没见过的家族。

本模块实现
----------
1. ``FingerprintEncoder``：MLP ``1653 → hidden → dim``（LayerNorm + GELU，可选残差），
   输入标准化 buffer 随模型保存，输出 L2 归一化嵌入。
2. ``MultiProxyAnchorLoss``：每类 K 个可学习代理；anchor 拉**最近同类代理**、
   推**最难异类代理**（多代理各自 specialize 到家族内不同模态，避免单代理把多峰家族
   压成一个均值）。α / δ 可调，默认 α=32、δ=0.1（Proxy-Anchor 论文同量级；
   任务书写的 α=0.1 作为极端小缩放进了敏感性实验）。
3. 代理初始化：先用每类 1 个均值代理热身几个 epoch，再在当前**嵌入空间**里用
   KMeans（或 DBSCAN）把每个类拆成至多 K 个原型——处理家族内多模态。
4. 推理接口：``embed`` / ``retrieve`` / ``open_set_score``。
5. 家族隔离切分 ``build_family_split`` 与同口径指标函数（检索、AUROC、少样本 episode、
   PCA-kNN 基线），供训练/评估脚本共用，保证两个脚本口径完全一致。

评估口径（预注册，见 ``tools/eval_fingerprint.py``）
----------------------------------------------------
- 未知家族（test）：所有 6≤样本数≤55 的家族（6 个）+ 全部单样本家族（61 个），
  共 67 个家族、159 条恶意样本；**训练完全不含这些家族**。
- 训练家族（known）：其余 29 个「≥2 样本」家族（7 大 + 22 小），1,522 条恶意；
  按家族分层抽 80% 训练、10% 早停、10% 开放集 known 打分。
- 验证选型家族（novel-select）：已知家族里除 test 外「最小的两个 ≥6 样本家族」
  （dataset9 / Tab，193 条），只用于**选超参**，不进训练、不进最终测试。
- 良性只有一个 ``benign`` 家族，按样本随机 80/10/10 切分。

这样设计的原因：5-way 5-shot 需要测试家族至少 6 条样本，而数据里 6≤样本数的家族
只有 15 个；把 6 个中型家族整族留出，才既能做零样本/少样本评估、又保证训练集里
一个测试家族都没有。这是被数据逼出来的口径，不是按分数挑的。

所有数字都必须来自本机真实运行；本模块只提供实现，不写死任何指标。
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

# 训练脚本可能从 tools/ 里直接 import 本模块；torch 仅在需要时导入（推理也要用）
try:  # pragma: no cover - torch 是硬依赖，这里只是让静态检查友好
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
except Exception as exc:  # pragma: no cover
    raise RuntimeError("神经指纹需要 PyTorch（CPU 版即可）") from exc

from ..config import CACHE_DIR, MODELS_DIR

DEFAULT_CACHE = CACHE_DIR / "features.npz"
DEFAULT_MODEL_DIR = MODELS_DIR / "fingerprint"
FEATURE_SET_NAME = "dreamav-pe-v4-sha256"
FEATURE_DIM = 1653
FORMAT = 1

# 五样本少样本要求测试家族至少 5 shot + 1 query；这里取 6。
MIN_FEWSHOT_SAMPLES = 6
# 零样本检索要求家族至少 2 个样本（1 query + 1 gallery）。
MIN_RETRIEVAL_SAMPLES = 2


# --------------------------------------------------------------------- 数据切分
@dataclass
class FamilySplit:
    """家族隔离切分（索引是 features.npz 的行号）。"""

    fit: np.ndarray
    fit_val: np.ndarray
    known_eval: np.ndarray
    select_novel: np.ndarray
    test: np.ndarray
    known_families: list[str]
    select_families: list[str]
    test_families: list[str]
    seed: int = 20261114
    meta: dict[str, Any] = field(default_factory=dict)

    # ---------------------------------------------------------------- 概览
    def summary(self) -> dict[str, Any]:
        def _n(idx: np.ndarray) -> dict[str, int]:
            return {"n": int(len(idx))}

        return {
            "seed": self.seed,
            "known_families": len(self.known_families),
            "select_families": list(self.select_families),
            "test_families": {
                "count": len(self.test_families),
                "with_ge6": sum(1 for f in self.test_families if self._family_test_count(f) >= MIN_FEWSHOT_SAMPLES),
            },
            "fit": _n(self.fit),
            "fit_val": _n(self.fit_val),
            "known_eval": _n(self.known_eval),
            "select_novel": _n(self.select_novel),
            "test": _n(self.test),
        }

    def _family_test_count(self, family: str) -> int:
        return int(np.sum(self.meta.get("test_family_counts", {}).get(family, 0)))

    # ---------------------------------------------------------------- 存取
    def save(self, path: Path | str) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(
            path,
            fit=self.fit,
            fit_val=self.fit_val,
            known_eval=self.known_eval,
            select_novel=self.select_novel,
            test=self.test,
            known_families=np.asarray(self.known_families, dtype=object),
            select_families=np.asarray(self.select_families, dtype=object),
            test_families=np.asarray(self.test_families, dtype=object),
            seed=np.asarray([self.seed]),
            meta=np.asarray([json.dumps(self.meta, ensure_ascii=False)]),
        )
        return path

    @classmethod
    def load(cls, path: Path | str) -> "FamilySplit":
        arr = np.load(str(path), allow_pickle=True)
        return cls(
            fit=arr["fit"].astype(np.int64),
            fit_val=arr["fit_val"].astype(np.int64),
            known_eval=arr["known_eval"].astype(np.int64),
            select_novel=arr["select_novel"].astype(np.int64),
            test=arr["test"].astype(np.int64),
            known_families=[str(x) for x in arr["known_families"]],
            select_families=[str(x) for x in arr["select_families"]],
            test_families=[str(x) for x in arr["test_families"]],
            seed=int(arr["seed"][0]),
            meta=json.loads(str(arr["meta"][0])),
        )


def load_feature_cache(path: Path | str | None = None) -> tuple[np.ndarray, np.ndarray, list[str], list[str]]:
    """读取特征缓存（只读）。返回 X, y, sha, families。"""
    arr = np.load(str(path or DEFAULT_CACHE), allow_pickle=False)
    X = arr["X"].astype(np.float32)
    y = arr["y"].astype(np.int8)
    sha = [str(s) for s in arr["sha"]]
    families = [str(f) for f in arr["families"]]
    if X.shape[1] != FEATURE_DIM:
        raise ValueError(f"特征维度 {X.shape[1]} != {FEATURE_DIM}，特征集已变，需重建缓存")
    return X, y, np.asarray(sha), np.asarray(families)


def _per_family_split(
    indices: np.ndarray,
    families: np.ndarray,
    min_for_split: int,
    seed: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """按家族分层 80/10/10；样本数 < min_for_split 的家族整族进 fit。

    返回 (fit, fit_val, known_eval) 三组行号（升序，便于复现）。
    """
    rng = np.random.default_rng(seed)
    fit: list[int] = []
    fit_val: list[int] = []
    known_eval: list[int] = []
    for fam in sorted(set(families[indices])):
        idx = indices[families[indices] == fam]
        idx = idx.copy()
        rng.shuffle(idx)
        n = len(idx)
        if n >= min_for_split:
            n_val = max(1, int(round(n * 0.10)))
            n_eval = max(1, int(round(n * 0.10)))
        else:
            n_val = n_eval = 0
        fit.extend(idx[n_val + n_eval :].tolist())
        fit_val.extend(idx[:n_val].tolist())
        known_eval.extend(idx[n_val : n_val + n_eval].tolist())
    return np.sort(np.asarray(fit, dtype=np.int64)), np.sort(
        np.asarray(fit_val, dtype=np.int64)
    ), np.sort(np.asarray(known_eval, dtype=np.int64))


def build_family_split(
    y: np.ndarray,
    families: np.ndarray,
    seed: int = 20261114,
) -> FamilySplit:
    """预注册的家族隔离切分（不依赖任何模型分数）。

    规则（写进文档、按数据约束事先定死）：
    1. 测试家族 = 所有 ``6 <= 样本数 <= 55`` 的恶意家族（数据里恰好 6 个）
       + 所有单样本恶意家族。前者满足 5-way 5-shot，后者提供开放集的新颖家族。
    2. 选型家族 = 剩下家族里样本数最少、且 >=6 的 2 个（dataset9 / Tab）。
    3. 训练家族 = 其余所有 ``>=2`` 样本家族；单样本家族不进训练（无法做 K>1 原型）。
    4. 训练家族按家族分层 80/10/10（fit / fit_val / known_eval）；2-5 样本的小家族
       整族进 fit。良性只有 ``benign`` 一族，按样本随机 80/10/10 切分。
    """
    y = np.asarray(y).astype(np.int8)
    families = np.asarray([str(f) for f in families])
    mal = y == 1
    mal_families = sorted(set(families[mal]))
    counts = {f: int(np.sum((families == f) & mal)) for f in mal_families}
    total = int(mal.sum())

    # ---- 1) 测试家族（按数据约束定死）
    test_families = sorted(
        f for f in mal_families if MIN_FEWSHOT_SAMPLES <= counts[f] <= 55
    )
    if len(test_families) < 5:
        raise ValueError(
            f"可用于 5-way 5-shot 的中型家族只有 {len(test_families)} 个，数据不足"
        )
    # 单样本家族也留作开放集未知家族
    test_families += sorted(f for f in mal_families if counts[f] == 1)

    # ---- 2) 选型家族：剩下 >=6 样本家族里最小的两个
    remaining = [f for f in mal_families if f not in set(test_families)]
    big_remaining = sorted((f for f in remaining if counts[f] >= MIN_FEWSHOT_SAMPLES),
                           key=lambda f: (counts[f], f))
    if len(big_remaining) < 2:
        raise ValueError("选型家族不够：需要一个与测试家族不相交的留出家族池")
    select_families = sorted(big_remaining[:2])

    # ---- 3) 训练家族：剩下所有 >=2 样本家族
    known_families = sorted(
        f for f in remaining if f not in set(select_families) and counts[f] >= 2
    )
    if not known_families:
        raise ValueError("训练家族为空")
    known_mask = mal & np.isin(families, known_families)
    known_idx = np.where(known_mask)[0]
    test_idx = np.where(mal & np.isin(families, test_families))[0]
    select_idx = np.where(mal & np.isin(families, select_families))[0]

    # ---- 4) 训练家族按家族分层；良性按样本分层
    fit_m, fit_val_m, known_eval_m = _per_family_split(
        known_idx, families, min_for_split=10, seed=seed + 1
    )
    benign_idx = np.where(y == 0)[0].copy()
    rng = np.random.default_rng(seed + 2)
    rng.shuffle(benign_idx)
    n_ben = len(benign_idx)
    n_val_b = int(round(n_ben * 0.10))
    n_eval_b = int(round(n_ben * 0.10))
    benign_fit = np.sort(benign_idx[: n_ben - n_val_b - n_eval_b])
    bern = benign_idx[n_ben - n_val_b - n_eval_b :]
    benign_val = np.sort(bern[:n_val_b])
    benign_eval = np.sort(bern[n_val_b:])

    fit = np.sort(np.concatenate([fit_m, benign_fit]))
    fit_val = np.sort(np.concatenate([fit_val_m, benign_val]))
    known_eval = np.sort(np.concatenate([known_eval_m, benign_eval]))

    meta = {
        "split_protocol": "v6-fingerprint-family-disjoint-v1",
        "test_family_counts": {f: counts[f] for f in test_families},
        "select_family_counts": {f: counts[f] for f in select_families},
        "known_family_counts": {f: counts[f] for f in known_families},
        "malicious_total": total,
        "malicious_known_train": int(len(fit_m)),
        "malicious_known_val": int(len(fit_val_m)),
        "malicious_known_eval": int(len(known_eval_m)),
        "malicious_select": int(len(select_idx)),
        "malicious_test": int(len(test_idx)),
    }
    return FamilySplit(
        fit=fit,
        fit_val=fit_val,
        known_eval=known_eval,
        select_novel=select_idx,
        test=test_idx,
        known_families=known_families,
        select_families=select_families,
        test_families=test_families,
        seed=seed,
        meta=meta,
    )


# --------------------------------------------------------------------- 模型
class FingerprintEncoder(nn.Module):
    """特征 → 家族度量空间的 MLP 编码器（推理接口与训练共用一个类）。

    ``1653 → hidden → dim``，LayerNorm + GELU，可选残差（hidden==dim 时直连，
    否则用线性投影）。输入标准化参数是 buffer，随 ``encoder.pt`` 一起保存，
    因此 ``embed(原始 1653 维特征行)`` 不需要外部再标准化。
    """

    def __init__(
        self,
        in_dim: int = FEATURE_DIM,
        hidden: int = 256,
        dim: int = 128,
        residual: bool = False,
        input_mean: np.ndarray | torch.Tensor | None = None,
        input_std: np.ndarray | torch.Tensor | None = None,
    ) -> None:
        super().__init__()
        self.in_dim = int(in_dim)
        self.hidden = int(hidden)
        self.dim = int(dim)
        self.residual = bool(residual)
        self.fc1 = nn.Linear(in_dim, hidden)
        self.ln1 = nn.LayerNorm(hidden)
        self.act = nn.GELU()
        self.fc2 = nn.Linear(hidden, dim)
        self.ln_out = nn.LayerNorm(dim)
        if self.residual:
            self.res_proj = nn.Identity() if hidden == dim else nn.Linear(hidden, dim, bias=False)
        mean = np.zeros(in_dim, dtype=np.float32) if input_mean is None else np.asarray(input_mean, dtype=np.float32)
        std = np.ones(in_dim, dtype=np.float32) if input_std is None else np.asarray(input_std, dtype=np.float32)
        self.register_buffer("input_mean", torch.from_numpy(np.ascontiguousarray(mean)))
        self.register_buffer("input_std", torch.from_numpy(np.ascontiguousarray(std)))

        # 推理期附加状态（由 load 填充；不参与 state_dict）
        self.proxies: np.ndarray | None = None
        self.proxy_classes: np.ndarray | None = None
        self.class_names: list[str] = []
        self.gallery_emb: np.ndarray | None = None
        self.gallery_meta: dict[str, Any] = {}

    # ------------------------------------------------------------ 前向
    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = (x - self.input_mean) / self.input_std
        h = self.act(self.ln1(self.fc1(x)))
        z = self.fc2(h)
        if self.residual:
            z = z + self.res_proj(h)
        return F.normalize(self.ln_out(z), dim=-1)

    @property
    def param_count(self) -> int:
        return int(sum(p.numel() for p in self.parameters()))

    # ------------------------------------------------------------ 推理：嵌入
    def embed_batch(self, X: np.ndarray, batch_size: int = 2048) -> np.ndarray:
        """原始特征矩阵（n, 1653）→ L2 归一化嵌入（n, dim）。"""
        X = np.asarray(X, dtype=np.float32)
        single = X.ndim == 1
        if single:
            X = X.reshape(1, -1)
        was_training = self.training
        self.eval()
        outs: list[np.ndarray] = []
        with torch.no_grad():
            for start in range(0, len(X), batch_size):
                xb = torch.from_numpy(np.ascontiguousarray(X[start : start + batch_size]))
                outs.append(self.forward(xb).numpy())
        self.train(was_training)
        z = np.concatenate(outs, axis=0).astype(np.float32) if outs else np.zeros((0, self.dim), np.float32)
        return z[0] if single else z

    def embed(self, feature_row: np.ndarray) -> np.ndarray:
        """单条原始特征行 → 嵌入向量（L2 归一化）。"""
        return self.embed_batch(feature_row).reshape(self.dim)

    # ------------------------------------------------------------ 推理：检索
    def retrieve(self, emb: np.ndarray, k: int = 5) -> list[dict[str, Any]]:
        """在训练 gallery 里找最像的 k 个已知样本。"""
        if self.gallery_emb is None:
            raise RuntimeError("gallery 未加载：请用 FingerprintEncoder.load(model_dir) 或先训练保存")
        q = l2(np.asarray(emb, dtype=np.float32).reshape(1, -1))
        sims = (self.gallery_emb @ q.ravel()).astype(np.float32)
        kk = min(int(k), len(sims))
        if kk <= 0:
            return []
        idx = np.argpartition(-sims, kk - 1)[:kk]
        order = idx[np.argsort(-sims[idx])]
        meta = self.gallery_meta
        out = []
        for rank, i in enumerate(order, start=1):
            out.append(
                {
                    "rank": rank,
                    "sha256": str(meta["sha"][i]) if "sha" in meta else "",
                    "family": str(meta["families"][i]) if "families" in meta else "?",
                    "label": int(meta["y"][i]) if "y" in meta else -1,
                    "similarity": round(float(sims[i]), 4),
                }
            )
        return out

    # ------------------------------------------------------------ 推理：开放集
    def set_proxies(
        self,
        proxies: np.ndarray,
        proxy_classes: np.ndarray,
        class_names: Sequence[str],
    ) -> None:
        """挂上代理（训练脚本收尾/推理加载用）。"""
        self.proxies = l2(np.asarray(proxies, dtype=np.float32))
        self.proxy_classes = np.asarray(proxy_classes, dtype=np.int32)
        self.class_names = [str(c) for c in class_names]

    def class_distances(self, X: np.ndarray) -> np.ndarray:
        """类条件距离矩阵：(n, 类别数)，元素 = 到该类最近代理的 1−cos。"""
        if self.proxies is None:
            raise RuntimeError("proxies 未加载")
        z = self.embed_batch(X)
        sims = z @ self.proxies.T  # (n, M)
        dists = 1.0 - sims
        out = np.full((len(z), len(self.class_names)), np.inf, dtype=np.float32)
        for ci in range(len(self.class_names)):
            mask = self.proxy_classes == ci
            if np.any(mask):
                out[:, ci] = dists[:, mask].min(axis=1)
        return out

    def open_set_score(self, emb: np.ndarray) -> dict[str, Any]:
        """单条嵌入的类条件开放集分数（越大越"没见过"）。

        - ``class_conditional_distance``：到最近已知类的原型距离（主分数）
        - ``nearest_class`` / ``nearest_class_distance``：最近类及其距离
        - ``class_margin``：第二近类距离 − 最近类距离（越大越有把握）
        - ``gallery_top1_similarity`` / ``gallery_distance``：到训练 gallery 的 kNN 距离
        """
        if self.proxies is None:
            raise RuntimeError("proxies 未加载")
        z = l2(np.asarray(emb, dtype=np.float32).reshape(1, -1))
        sims = (z @ self.proxies.T).ravel()
        dists = 1.0 - sims
        per_class = np.full(len(self.class_names), np.inf, dtype=np.float32)
        for ci in range(len(self.class_names)):
            mask = self.proxy_classes == ci
            if np.any(mask):
                per_class[ci] = float(dists[mask].min())
        order = np.argsort(per_class)
        nearest = int(order[0]) if len(order) else -1
        margin = float(per_class[order[1]] - per_class[order[0]]) if len(order) > 1 else 0.0
        gallery_sim = float("nan")
        if self.gallery_emb is not None and len(self.gallery_emb):
            gallery_sim = float((self.gallery_emb @ z.ravel()).max())
        return {
            "class_conditional_distance": float(per_class[nearest]) if nearest >= 0 else float("nan"),
            "nearest_class": self.class_names[nearest] if nearest >= 0 else "?",
            "nearest_class_distance": float(per_class[nearest]) if nearest >= 0 else float("nan"),
            "class_margin": margin,
            "gallery_top1_similarity": gallery_sim,
            "gallery_distance": float(1.0 - gallery_sim) if not math.isnan(gallery_sim) else float("nan"),
        }

    # ------------------------------------------------------------ 存取
    def save(
        self,
        out_dir: Path | str,
        *,
        proxies: np.ndarray,
        proxy_classes: np.ndarray,
        class_names: Sequence[str],
        gallery_emb: np.ndarray,
        gallery_y: np.ndarray,
        gallery_families: Sequence[str],
        gallery_sha: Sequence[str],
        meta: dict[str, Any],
        splits: FamilySplit | None = None,
    ) -> Path:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        torch.save(
            {
                "format": FORMAT,
                "config": {
                    "in_dim": self.in_dim,
                    "hidden": self.hidden,
                    "dim": self.dim,
                    "residual": self.residual,
                },
                "state_dict": self.state_dict(),
            },
            out / "encoder.pt",
        )
        np.savez_compressed(
            out / "proxies.npz",
            proxies=np.asarray(proxies, dtype=np.float32),
            proxy_classes=np.asarray(proxy_classes, dtype=np.int32),
            class_names=np.asarray([str(c) for c in class_names], dtype=object),
        )
        np.savez_compressed(
            out / "gallery.npz",
            embeddings=np.asarray(gallery_emb, dtype=np.float32),
            y=np.asarray(gallery_y, dtype=np.int8),
            families=np.asarray([str(f) for f in gallery_families], dtype=object),
            sha=np.asarray([str(s) for s in gallery_sha], dtype=object),
        )
        if splits is not None:
            splits.save(out / "splits.npz")
        (out / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        return out

    @classmethod
    def load(cls, model_dir: Path | str) -> "FingerprintEncoder":
        """从 ``encoder.pt / proxies.npz / gallery.npz / meta.json`` 恢复完整推理对象。"""
        out = Path(model_dir)
        ckpt = torch.load(out / "encoder.pt", map_location="cpu", weights_only=True)
        cfg = dict(ckpt.get("config", {}))
        model = cls(
            in_dim=int(cfg.get("in_dim", FEATURE_DIM)),
            hidden=int(cfg.get("hidden", 256)),
            dim=int(cfg.get("dim", 128)),
            residual=bool(cfg.get("residual", False)),
        )
        model.load_state_dict(ckpt["state_dict"])
        model.eval()

        proxies = np.load(out / "proxies.npz", allow_pickle=True)
        model.set_proxies(proxies["proxies"], proxies["proxy_classes"], proxies["class_names"])

        gallery_path = out / "gallery.npz"
        if gallery_path.exists():
            gal = np.load(gallery_path, allow_pickle=True)
            model.gallery_emb = l2(np.asarray(gal["embeddings"], dtype=np.float32))
            model.gallery_meta = {
                "y": np.asarray(gal["y"], dtype=np.int8),
                "families": np.asarray([str(f) for f in gal["families"]], dtype=object),
                "sha": np.asarray([str(s) for s in gal["sha"]], dtype=object),
            }
        return model


# --------------------------------------------------------------------- 损失
class MultiProxyAnchorLoss(nn.Module):
    """Multi-Proxy Anchor Loss（多代理锚损失）。

    每个类别有 K 个可学习代理（L2 归一化）。对每个 anchor：

    .. math::

        L = \\mathrm{softplus}(\\alpha(\\delta - \\max_{p \\in P_{c}} s(x,p)))
          + \\mathrm{softplus}(\\alpha(\\max_{q \\notin P_{c}} s(x,q) - \\delta))

    即「拉最近同类代理、推最难异类代理」。只拉**最近**同类代理是刻意的：
    家族内多模态时，不同代理会被不同模态的样本各自"认领"，不会把多峰压成均值。
    默认 α=32、δ=0.1（Proxy-Anchor 论文同量级）。

    Args:
        alpha: 相似度缩放（越大越接近 hard margin，任务书的 0.1 是极端小值，见敏感性）
        delta: 余弦相似度 margin，默认 0.1
    """

    def __init__(self, alpha: float = 32.0, delta: float = 0.1) -> None:
        super().__init__()
        self.alpha = float(alpha)
        self.delta = float(delta)

    def forward(
        self,
        emb: torch.Tensor,
        proxies: torch.Tensor,
        proxy_classes: torch.Tensor,
        labels: torch.Tensor,
    ) -> torch.Tensor:
        # emb (B,d) 已 L2 归一化；proxies (M,d) 也归一化
        sim = emb @ proxies.t()  # (B,M)
        pos_mask = proxy_classes.unsqueeze(0) == labels.unsqueeze(1)  # (B,M)
        neg_mask = ~pos_mask
        # 每个 anchor 至少要有一个同类代理；构造上保证
        s_pos = sim.masked_fill(~pos_mask, -2.0).max(dim=1).values
        s_neg = sim.masked_fill(~neg_mask, -2.0).max(dim=1).values
        loss = F.softplus(self.alpha * (self.delta - s_pos)).mean() + F.softplus(
            self.alpha * (s_neg - self.delta)
        ).mean()
        return loss


# --------------------------------------------------------------------- 代理初始化
def _kmeans_centers(Z: np.ndarray, k: int, seed: int) -> np.ndarray:
    from sklearn.cluster import KMeans

    k = max(1, min(int(k), len(Z)))
    if k == 1:
        return Z.mean(axis=0, keepdims=True)
    km = KMeans(n_clusters=k, n_init=10, random_state=seed)
    km.fit(Z)
    return km.cluster_centers_


def _dbscan_centers(Z: np.ndarray, k: int, seed: int) -> np.ndarray:
    """DBSCAN 找家族内密集模态；簇数不够时用剩余点的 KMeans 中心补齐。

    在至多 1500 个样本的子集上跑（余弦距离），避免 O(n²) 爆掉。
    """
    from sklearn.cluster import DBSCAN
    from sklearn.neighbors import NearestNeighbors

    k = max(1, min(int(k), len(Z)))
    rng = np.random.default_rng(seed)
    if len(Z) > 1500:
        sub = Z[rng.choice(len(Z), size=1500, replace=False)]
    else:
        sub = Z
    min_samples = max(3, len(sub) // 200)
    nn = NearestNeighbors(n_neighbors=min(min_samples + 1, len(sub)), metric="cosine").fit(sub)
    dists, _ = nn.kneighbors(sub)
    eps = float(np.quantile(dists[:, -1], 0.90) * 1.05) + 1e-6
    labels = DBSCAN(eps=eps, min_samples=min_samples, metric="cosine").fit_predict(sub)
    centers: list[np.ndarray] = []
    sizes: list[int] = []
    for lab in sorted(set(labels)):
        if lab < 0:
            continue
        centers.append(sub[labels == lab].mean(axis=0))
        sizes.append(int(np.sum(labels == lab)))
    order = np.argsort(-np.asarray(sizes))
    centers = [centers[i] for i in order][:k]
    if len(centers) < k:
        fill = _kmeans_centers(Z, k - len(centers), seed + 7)
        centers.extend(list(fill))
    return np.asarray(centers, dtype=np.float32)


def init_proxies(
    net: FingerprintEncoder,
    X: np.ndarray,
    labels: np.ndarray,
    class_names: Sequence[str],
    proxies_per_class: int,
    *,
    method: str = "kmeans",
    seed: int = 0,
) -> tuple[np.ndarray, np.ndarray]:
    """在**当前嵌入空间**里按类初始化代理。

    - method="kmeans"：每类 KMeans（默认，稳定）
    - method="dbscan"：每类 DBSCAN 找密集模态，不足 K 个簇用 KMeans 补齐
    - K 自动截断到 ``min(K, 该类样本数)``（单样本类只有 1 个代理）。

    返回 (proxies (M,dim) float32 已归一化, proxy_classes (M,) int32)。
    """
    if method not in ("kmeans", "dbscan"):
        raise ValueError(f"未知代理初始化方法: {method}")
    Z = net.embed_batch(X)
    labels = np.asarray(labels)
    proxies: list[np.ndarray] = []
    proxy_classes: list[int] = []
    for ci, cls in enumerate(class_names):
        Zc = Z[labels == ci]
        if len(Zc) == 0:
            continue
        kk = max(1, min(int(proxies_per_class), len(Zc)))
        centers = (
            _dbscan_centers(Zc, kk, seed + ci)
            if method == "dbscan"
            else _kmeans_centers(Zc, kk, seed + ci)
        )
        for c in np.asarray(centers, dtype=np.float32)[:kk]:
            proxies.append(c)
            proxy_classes.append(ci)
    P = l2(np.stack(proxies, axis=0).astype(np.float32))
    return P, np.asarray(proxy_classes, dtype=np.int32)


# --------------------------------------------------------------------- 通用数学 / 指标
def l2(a: np.ndarray) -> np.ndarray:
    a = np.asarray(a, dtype=np.float32)
    return a / np.maximum(np.linalg.norm(a, axis=-1, keepdims=True), 1e-9)


def retrieval_metrics(
    vectors: np.ndarray,
    families: np.ndarray,
    malicious_mask: np.ndarray,
    *,
    query_draws: int = 20,
    ks: Sequence[int] = (1, 5),
    eligible_families: Sequence[str] | None = None,
    seed: int = 0,
    return_per_draw: bool = False,
) -> dict[str, Any]:
    """零样本检索：每个「有 ≥2 样本」的未知家族抽 1 个 query，其余作 gallery。

    返回 retrieval@1 / recall@5 在 ``query_draws`` 次抽 query 上的 mean±std。
    gallery 里保留其它家族（含单样本家族）作为干扰项；query 本身从 gallery 剔除。
    """
    vectors = l2(np.asarray(vectors, dtype=np.float32))
    families = np.asarray([str(f) for f in families])
    mal = np.asarray(malicious_mask, dtype=bool)
    cand = np.where(mal)[0]
    cand_fams = families[cand]
    pool = [f for f in sorted(set(cand_fams)) if int(np.sum(cand_fams == f)) >= MIN_RETRIEVAL_SAMPLES]
    if eligible_families is not None:
        allow = set(str(f) for f in eligible_families)
        pool = [f for f in pool if f in allow]
    if not pool:
        return {"retrieval@1": float("nan"), "recall@5": float("nan"), "draws": 0, "classes": 0}
    top1: list[float] = []
    rec5: list[float] = []
    for draw in range(int(query_draws)):
        rng = np.random.default_rng(seed + 1009 * draw)
        q_idx = []
        for fam in pool:
            members = cand[cand_fams == fam]
            q_idx.append(int(rng.choice(members)))
        q_idx_arr = np.asarray(sorted(q_idx), dtype=np.int64)
        g_mask = np.ones(len(cand), dtype=bool)
        g_pos = {int(v): i for i, v in enumerate(cand)}
        g_mask[[g_pos[int(v)] for v in q_idx_arr]] = False
        g_idx = cand[g_mask]
        if len(g_idx) == 0:
            continue
        sims = vectors[q_idx_arr] @ vectors[g_idx].T  # (nq, ng)
        kmax = min(max(ks), sims.shape[1])
        idx = np.argpartition(-sims, kmax - 1, axis=1)[:, :kmax]
        rows = np.arange(len(q_idx_arr))[:, None]
        order = np.argsort(-sims[rows, idx], axis=1)
        top = idx[rows, order]
        top_fams = families[g_idx][top]
        same = top_fams == families[q_idx_arr][:, None]
        top1.append(float(same[:, 0].mean()))
        k5 = min(5, same.shape[1])
        rec5.append(float(same[:, :k5].any(axis=1).mean()))
    def _agg(x: list[float]) -> dict[str, float]:
        return {"mean": float(np.mean(x)), "std": float(np.std(x)), "n": len(x)}
    out = {
        "retrieval@1": _agg(top1),
        "recall@5": _agg(rec5),
        "draws": int(query_draws),
        "classes": len(pool),
        "gallery_size": int(len(cand) - len(pool)),
    }
    if return_per_draw:
        out["per_draw"] = {"retrieval@1": list(top1), "recall@5": list(rec5), "query_indices": []}
    return out


def auroc_with_ci(
    known_scores: np.ndarray,
    unknown_scores: np.ndarray,
    *,
    bootstrap: int = 1000,
    seed: int = 0,
) -> dict[str, float]:
    """开放集 AUROC（unknown=正类，分数越大越"未知"）+ bootstrap 95% CI。"""
    from sklearn.metrics import roc_auc_score

    known = np.asarray(known_scores, dtype=np.float64)
    unknown = np.asarray(unknown_scores, dtype=np.float64)
    if len(known) == 0 or len(unknown) == 0:
        return {"auroc": float("nan"), "ci_low": float("nan"), "ci_high": float("nan"),
                "n_known": int(len(known)), "n_unknown": int(len(unknown))}
    y = np.r_[np.ones(len(unknown)), np.zeros(len(known))]
    s = np.r_[unknown, known]
    auc = float(roc_auc_score(y, s))
    rng = np.random.default_rng(seed)
    boots = []
    for _ in range(int(bootstrap)):
        uk = rng.choice(unknown, size=len(unknown), replace=True)
        kk = rng.choice(known, size=len(known), replace=True)
        boots.append(roc_auc_score(np.r_[np.ones(len(uk)), np.zeros(len(kk))], np.r_[uk, kk]))
    return {
        "auroc": auc,
        "ci_low": float(np.quantile(boots, 0.025)),
        "ci_high": float(np.quantile(boots, 0.975)),
        "n_known": int(len(known)),
        "n_unknown": int(len(unknown)),
    }


def few_shot_episodes(
    vectors: np.ndarray,
    families: np.ndarray,
    *,
    eligible_families: Sequence[str] | None,
    n_way: int = 5,
    n_shot: int = 5,
    episodes: int = 1000,
    query_cap: int = 20,
    seed: int = 0,
    return_accs: bool = False,
) -> dict[str, Any]:
    """N-way K-shot：support 均值当原型，余弦最近原型分类；多次随机 episode。

    返回每 episode 准确率的 mean±std（std 是 episode 间标准差）和均值的 95% CI。
    家族至少需要 ``n_shot + 1`` 个样本（1 个 query）。
    """
    vectors = l2(np.asarray(vectors, dtype=np.float32))
    families = np.asarray([str(f) for f in families])
    counts: dict[str, np.ndarray] = {}
    for fam in sorted(set(families)):
        idx = np.where(families == fam)[0]
        if len(idx) >= n_shot + 1:
            counts[fam] = idx
    pool = sorted(counts)
    if eligible_families is not None:
        allow = set(str(f) for f in eligible_families)
        pool = [f for f in pool if f in allow]
    if len(pool) < n_way:
        return {"mean": float("nan"), "std": float("nan"), "ci95": float("nan"),
                "episodes": 0, "n_way": n_way, "n_shot": n_shot, "pool": len(pool)}
    rng = np.random.default_rng(seed)
    accs: list[float] = []
    q_counts: list[int] = []
    for _ in range(int(episodes)):
        classes = rng.choice(pool, size=n_way, replace=False)
        support_idx: list[np.ndarray] = []
        query_idx: list[np.ndarray] = []
        for fam in classes:
            idx = counts[str(fam)]
            pick = rng.choice(idx, size=n_shot, replace=False)
            rest = np.setdiff1d(idx, pick)
            if len(rest) > query_cap:
                rest = rng.choice(rest, size=query_cap, replace=False)
            support_idx.append(pick)
            query_idx.append(rest)
        protos = l2(np.stack([vectors[s].mean(axis=0) for s in support_idx]))
        qz = np.concatenate(query_idx)
        qy = np.concatenate([np.full(len(q), ci) for ci, q in enumerate(query_idx)])
        if len(qz) == 0:
            continue
        sims = vectors[qz] @ protos.T
        pred = sims.argmax(axis=1)
        accs.append(float((pred == qy).mean()))
        q_counts.append(int(len(qz)))
    out = {
        "mean": float(np.mean(accs)),
        "std": float(np.std(accs)),
        "ci95": float(1.96 * np.std(accs) / max(1.0, math.sqrt(len(accs)))),
        "episodes": len(accs),
        "n_way": n_way,
        "n_shot": n_shot,
        "pool": len(pool),
        "query_per_episode_mean": float(np.mean(q_counts)) if q_counts else 0.0,
    }
    if return_accs:
        out["accs"] = list(accs)
    return out


# --------------------------------------------------------------------- PCA-kNN 基线
def fit_pca_baselines(
    X_fit: np.ndarray,
    X_all: np.ndarray,
    dims: Sequence[int] = (32, 64, 128, 256),
    seed: int = 0,
) -> dict[str, Any]:
    """PCA-kNN 基线（与 V5 ``neighbors.py`` 同约定：标准化 → PCA → 余弦）。

    一次性拟合 max(dims) 个主成分，再切片得到各 dim（与单独 fit PCA-d 等价）。
    只用 fit 数据拟合 mean/std/PCA，评估数据只做 transform——不泄漏测试集。
    """
    from sklearn.decomposition import PCA

    max_dim = int(min(max(dims), X_fit.shape[1], X_fit.shape[0] - 1))
    mean = X_fit.mean(axis=0, keepdims=True).astype(np.float32)
    std = (X_fit.std(axis=0, keepdims=True) + 1e-6).astype(np.float32)
    Xn_fit = (X_fit - mean) / std
    Xn_all = (X_all - mean) / std
    pca = PCA(n_components=max_dim, svd_solver="randomized", iterated_power=4, random_state=seed)
    Z_fit = pca.fit_transform(Xn_fit).astype(np.float32)
    Z_all = pca.transform(Xn_all).astype(np.float32)
    out: dict[str, Any] = {
        "mean": mean,
        "std": std,
        "pca": pca,
        "explained_variance": {
            int(d): float(pca.explained_variance_ratio_[: int(d)].sum()) for d in dims
        },
    }
    for d in dims:
        d = int(min(d, max_dim))
        out[int(d)] = {"fit": l2(Z_fit[:, :d]), "all": l2(Z_all[:, :d])}
    return out


# --------------------------------------------------------------------- 各种打分（批量 numpy）
def class_distances_from_vectors(
    vectors: np.ndarray,
    proxies: np.ndarray,
    proxy_classes: np.ndarray,
    n_classes: int,
) -> np.ndarray:
    """(n, 类别数) 类条件距离：到该类最近代理的 1−cos。"""
    sims = l2(vectors) @ l2(proxies).T
    dists = 1.0 - sims
    out = np.full((len(dists), int(n_classes)), np.inf, dtype=np.float32)
    for ci in range(int(n_classes)):
        mask = np.asarray(proxy_classes) == ci
        if np.any(mask):
            out[:, ci] = dists[:, mask].min(axis=1)
    return out


def class_mean_distances_from_vectors(
    vectors: np.ndarray,
    proxies: np.ndarray,
    proxy_classes: np.ndarray,
    n_classes: int,
) -> np.ndarray:
    """(n, 类别数)：到该类所有代理的平均 1−cos（用于按类校准的开放集分数）。"""
    sims = l2(vectors) @ l2(proxies).T
    dists = 1.0 - sims
    out = np.full((len(dists), int(n_classes)), np.inf, dtype=np.float32)
    for ci in range(int(n_classes)):
        mask = np.asarray(proxy_classes) == ci
        if np.any(mask):
            out[:, ci] = dists[:, mask].mean(axis=1)
    return out


def calibrated_proxy_scores_from_vectors(
    vectors: np.ndarray,
    proxies: np.ndarray,
    proxy_classes: np.ndarray,
    n_classes: int,
    mu: np.ndarray,
    sigma: np.ndarray,
) -> np.ndarray:
    """按类校准的开放集分数：min_c (mean_dist_c − mu_c)/sigma_c。

    mu/sigma 用训练 gallery 的类平均距离统计得到（只用训练集，不看测试）。
    多代理的最近原型距离对"多峰"已知类偏乐观，按类标准化能缓解（见 V6 文档）。
    """
    d = class_mean_distances_from_vectors(vectors, proxies, proxy_classes, n_classes)
    z = (d - np.asarray(mu, dtype=np.float32)) / np.maximum(np.asarray(sigma, dtype=np.float32), 1e-6)
    return np.asarray(z.min(axis=1), dtype=np.float32)


def proxy_open_scores_from_vectors(
    vectors: np.ndarray,
    proxies: np.ndarray,
    proxy_classes: np.ndarray,
    n_classes: int,
) -> np.ndarray:
    """主开放集分数：类条件最近原型距离（越大越未知）。"""
    return np.asarray(
        class_distances_from_vectors(vectors, proxies, proxy_classes, n_classes).min(axis=1),
        dtype=np.float32,
    )


def proxy_open_scores(net: "FingerprintEncoder", X: np.ndarray) -> np.ndarray:
    """主开放集分数：到最近已知类原型的类条件距离（越大越未知）。"""
    cd = net.class_distances(X)
    return np.asarray(cd.min(axis=1), dtype=np.float32)


def novel_selection_metrics(
    net: "FingerprintEncoder",
    X: np.ndarray,
    y: np.ndarray,
    families: np.ndarray,
    split: "FamilySplit",
    seed: int = 0,
    proxies: np.ndarray | None = None,
    proxy_classes: np.ndarray | None = None,
) -> dict[str, float]:
    """在「选型家族」上的 novel-family 选型指标（不碰测试集）。

    selection_score = mean(零样本 retrieval@1, 2-way 5-shot, 开放集 AUROC)。
    测试集指标由 ``tools/eval_fingerprint.py`` 单独计算，训练脚本从不读取。
    ``proxies`` 省略时用 ``net.proxies``（推理对象已加载）；训练中途需要显式传入
    当前可学习代理（``net.proxies`` 只在训练结束后才挂上）。
    """
    if proxies is None:
        proxies = net.proxies
        proxy_classes = net.proxy_classes
    if proxies is None or proxy_classes is None:
        raise RuntimeError("novel_selection_metrics 需要 proxies/proxy_classes（或用 net.set_proxies 挂载）")
    sel_idx = split.select_novel
    sel_fams = families[sel_idx]
    sel_vec = net.embed_batch(X[sel_idx])
    ret = retrieval_metrics(
        sel_vec, sel_fams, np.ones(len(sel_idx), dtype=bool),
        query_draws=50, eligible_families=split.select_families, seed=seed,
    )
    fs5 = few_shot_episodes(
        sel_vec, sel_fams, eligible_families=split.select_families,
        n_way=2, n_shot=5, episodes=300, seed=seed,
    )
    known_mal = split.known_eval[y[split.known_eval] == 1]
    known_vec = net.embed_batch(X[known_mal])
    n_classes = len(net.class_names) if net.class_names else int(np.max(proxy_classes)) + 1
    known_scores = proxy_open_scores_from_vectors(known_vec, proxies, proxy_classes, n_classes)
    unknown_scores = proxy_open_scores_from_vectors(sel_vec, proxies, proxy_classes, n_classes)
    auc = auroc_with_ci(known_scores, unknown_scores, bootstrap=300, seed=seed)
    r1 = float(ret["retrieval@1"]["mean"])
    f5 = float(fs5["mean"])
    a = float(auc["auroc"])
    return {
        "select_retrieval@1": r1,
        "select_recall@5": float(ret["recall@5"]["mean"]),
        "select_2way5shot": f5,
        "select_auroc": a,
        "select_auroc_ci_low": float(auc["ci_low"]),
        "select_auroc_ci_high": float(auc["ci_high"]),
        "selection_score": float(np.mean([r1, f5, a])),
        "select_classes": len(split.select_families),
    }


def gallery_top1_similarity(net: "FingerprintEncoder", X: np.ndarray) -> np.ndarray:
    """到训练 gallery 的最近邻余弦相似度（PCA-kNN 基线的同构分数）。"""
    if net.gallery_emb is None:
        raise RuntimeError("gallery 未加载")
    Z = net.embed_batch(X)
    return np.asarray((Z @ net.gallery_emb.T).max(axis=1), dtype=np.float32)


def gallery_top1_similarity_from_vectors(vectors: np.ndarray, gallery: np.ndarray) -> np.ndarray:
    return np.asarray((l2(vectors) @ l2(gallery).T).max(axis=1), dtype=np.float32)


# --------------------------------------------------------------------- 动态多原型（V8）
# 设计要点（与 V6 固定 K=4 可学习代理互补，而不是替换）：
#   * 原型库按**家族**组织：{family, centroid, radius, count}，个数由聚类自适应决定；
#   * 半径 = 成员到质心的余弦距离 95 分位，用于开集门控的"类内一致度"；
#   * 单样本/噪声点各成 1 个原型（count=1），保证覆盖不丢样本；
#   * 同一套函数既用于「已知家族原型库」（构造 openset 门控），也用于
#     「未知样本池的传导式聚类」（V8 的 A-II 检索对照）。
PROTOTYPE_FORMAT = 1


def _cluster_hierarchical(Z: np.ndarray, distance_threshold: float, linkage: str = "average") -> np.ndarray:
    """余弦距离层次聚类（簇数自适应，不指定 K）。"""
    from sklearn.cluster import AgglomerativeClustering

    n = len(Z)
    if n <= 1:
        return np.zeros(n, dtype=np.int64)
    model = AgglomerativeClustering(
        n_clusters=None,
        metric="cosine",
        linkage=linkage,
        distance_threshold=float(distance_threshold),
    )
    return np.asarray(model.fit_predict(Z), dtype=np.int64)


def _cluster_dbscan(
    Z: np.ndarray,
    *,
    min_samples: int = 3,
    eps_quantile: float = 0.9,
) -> tuple[np.ndarray, float]:
    """余弦 DBSCAN，eps 由近邻余弦距离分位数自适应确定；-1 为噪声。"""
    from sklearn.cluster import DBSCAN
    from sklearn.neighbors import NearestNeighbors

    n = len(Z)
    if n <= 2:
        return np.full(n, -1, dtype=np.int64), 0.0
    ms = int(max(2, min(int(min_samples), n - 1)))
    nn = NearestNeighbors(n_neighbors=ms + 1, metric="cosine").fit(Z)
    dists, _ = nn.kneighbors(Z)
    eps = float(np.quantile(dists[:, -1], float(eps_quantile)) * 1.05) + 1e-6
    labels = DBSCAN(eps=eps, min_samples=ms, metric="cosine").fit_predict(Z)
    return np.asarray(labels, dtype=np.int64), eps


def _prototypes_from_members(
    Z: np.ndarray,
    labels: np.ndarray,
    class_names: Sequence[str],
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """(成员集 → 质心/类索引/半径/计数)。labels 是 per-sample 的类索引。"""
    Z = l2(np.asarray(Z, dtype=np.float32))
    labels = np.asarray(labels, dtype=np.int64)
    cents: list[np.ndarray] = []
    cls: list[int] = []
    radii: list[float] = []
    counts: list[int] = []
    for ci in range(len(class_names)):
        idx = np.where(labels == ci)[0]
        for group in _split_groups(Z[idx]):
            members = Z[idx[group]]
            c = l2(members.mean(axis=0, keepdims=True))[0]
            d = 1.0 - np.clip(members @ c, -1.0, 1.0)
            cents.append(c)
            cls.append(int(ci))
            radii.append(float(np.quantile(d, 0.95)) if len(members) > 1 else 0.0)
            counts.append(int(len(members)))
    return (
        np.asarray(cents, dtype=np.float32),
        np.asarray(cls, dtype=np.int32),
        np.asarray(radii, dtype=np.float32),
        np.asarray(counts, dtype=np.int32),
    )


def _split_groups(Z: np.ndarray) -> list[np.ndarray]:
    """占位：单簇成员。真正的自适应拆分在 adaptive_family_prototypes 里。"""
    return [np.arange(len(Z), dtype=np.int64)] if len(Z) else []


def adaptive_family_prototypes(
    vectors: np.ndarray,
    labels: np.ndarray,
    class_names: Sequence[str],
    *,
    method: str = "hierarchical",
    distance_threshold: float = 0.35,
    dbscan_min_samples: int = 3,
    dbscan_quantile: float = 0.9,
    max_dbscan_samples: int = 4000,
    seed: int = 0,
) -> dict[str, Any]:
    """按家族自适应决定原型个数（DBSCAN / 层次聚类），返回原型库。

    Args:
        vectors: (n, dim) 嵌入（内部会 L2 归一化）
        labels: (n,) 每个样本的类索引（对应 class_names）
        class_names: 类名（恶意=家族名，良性="benign"）
        method: ``hierarchical`` | ``dbscan``
        distance_threshold: 层次聚类的余弦距离阈值（越大簇越少）
        dbscan_min_samples / dbscan_quantile: DBSCAN 的 min_samples 与 eps 分位数
        max_dbscan_samples: DBSCAN 每类最多用多少样本估 eps/聚类（大良性类做子采样，
            子采样外的样本按「最近原型」归并，避免 O(n²) 爆内存）。层次聚类不子采样。

    返回 dict：centroids (M,dim) 已归一化、classes (M,)、radii (M,)、counts (M,)、
    class_names、params、per_class（每类原型数/半径均值）。
    """
    if method not in ("hierarchical", "dbscan"):
        raise ValueError(f"未知自适应原型方法: {method}")
    Z = l2(np.asarray(vectors, dtype=np.float32))
    labels = np.asarray(labels, dtype=np.int64)
    names = [str(c) for c in class_names]
    rng = np.random.default_rng(seed)
    cents: list[np.ndarray] = []
    cls: list[int] = []
    radii: list[float] = []
    counts: list[int] = []
    per_class: dict[str, dict[str, Any]] = {}
    for ci, name in enumerate(names):
        idx = np.where(labels == ci)[0]
        if len(idx) == 0:
            continue
        Zc = Z[idx]
        n = len(Zc)
        if n == 1:
            groups = [np.arange(1, dtype=np.int64)]
            notes = {"n": 1, "n_prototypes": 1, "method": "singleton"}
        elif n <= 3:
            # 极小家族：每样本一个原型（没有统计依据做合并）
            groups = [np.asarray([i], dtype=np.int64) for i in range(n)]
            notes = {"n": n, "n_prototypes": n, "method": "per-sample"}
        elif method == "hierarchical":
            sub = np.arange(n) if n <= 2000 else np.sort(rng.choice(n, size=2000, replace=False))
            lab = _cluster_hierarchical(Zc[sub], distance_threshold)
            # 子采样时把未参与聚类的样本按最近原型归并
            groups = [sub[lab == c] for c in sorted(set(lab.tolist()))]
            if n > 2000:
                rest = np.setdiff1d(np.arange(n), sub)
                if len(rest):
                    centers = np.stack([Zc[g].mean(axis=0) for g in groups])
                    centers = l2(centers)
                    assign = np.argmax(l2(Zc[rest]) @ centers.T, axis=1)
                    groups = [np.concatenate([g, rest[assign == k]]) for k, g in enumerate(groups)]
            notes = {"n": n, "n_prototypes": len(groups), "method": "hierarchical",
                     "distance_threshold": float(distance_threshold), "n_clustered": int(len(sub))}
        else:
            sub = np.arange(n) if n <= max_dbscan_samples else np.sort(
                rng.choice(n, size=max_dbscan_samples, replace=False))
            lab, eps = _cluster_dbscan(Zc[sub], min_samples=dbscan_min_samples, eps_quantile=dbscan_quantile)
            groups = [sub[lab == c] for c in sorted(set(lab.tolist())) if c >= 0]
            for k in np.where(lab < 0)[0]:
                groups.append(np.asarray([sub[k]], dtype=np.int64))
            if n > max_dbscan_samples:
                rest = np.setdiff1d(np.arange(n), sub)
                if len(rest):
                    centers = l2(np.stack([Zc[g].mean(axis=0) for g in groups]))
                    assign = np.argmax(l2(Zc[rest]) @ centers.T, axis=1)
                    groups = [np.concatenate([g, rest[assign == k]]) for k, g in enumerate(groups)]
            notes = {"n": n, "n_prototypes": len(groups), "method": "dbscan",
                     "eps": float(eps), "min_samples": int(dbscan_min_samples),
                     "n_clustered": int(len(sub))}
        for g in groups:
            if len(g) == 0:
                continue
            members = Zc[g]
            c = l2(members.mean(axis=0, keepdims=True))[0]
            d = 1.0 - np.clip(members @ c, -1.0, 1.0)
            cents.append(c)
            cls.append(int(ci))
            radii.append(float(np.quantile(d, 0.95)) if len(members) > 1 else 0.0)
            counts.append(int(len(members)))
        notes["radius_mean"] = float(
            np.mean([radii[-k] for k in range(1, len(groups) + 1)])
        ) if groups else 0.0
        per_class[name] = notes
    return {
        "centroids": np.asarray(cents, dtype=np.float32),
        "classes": np.asarray(cls, dtype=np.int32),
        "radii": np.asarray(radii, dtype=np.float32),
        "counts": np.asarray(counts, dtype=np.int32),
        "class_names": names,
        "params": {
            "method": method,
            "distance_threshold": float(distance_threshold),
            "dbscan_min_samples": int(dbscan_min_samples),
            "dbscan_quantile": float(dbscan_quantile),
            "max_dbscan_samples": int(max_dbscan_samples),
            "seed": int(seed),
        },
        "per_class": per_class,
        "n_prototypes": int(len(cents)),
    }


def fixed_family_prototypes(
    vectors: np.ndarray,
    labels: np.ndarray,
    class_names: Sequence[str],
    *,
    k: int = 4,
    seed: int = 0,
) -> dict[str, Any]:
    """固定 K 原型（每类 KMeans，K 截断到样本数）——V6 同构对照。"""
    Z = l2(np.asarray(vectors, dtype=np.float32))
    labels = np.asarray(labels, dtype=np.int64)
    names = [str(c) for c in class_names]
    cents: list[np.ndarray] = []
    cls: list[int] = []
    radii: list[float] = []
    counts: list[int] = []
    per_class: dict[str, dict[str, Any]] = {}
    for ci, name in enumerate(names):
        idx = np.where(labels == ci)[0]
        if len(idx) == 0:
            continue
        Zc = Z[idx]
        kk = max(1, min(int(k), len(Zc)))
        centers = _kmeans_centers(Zc, kk, seed + ci)
        assign = np.argmax(l2(Zc) @ l2(centers).T, axis=1)
        for cj in range(kk):
            members = Zc[assign == cj]
            if len(members) == 0:
                continue
            c = l2(centers[cj : cj + 1])[0]
            d = 1.0 - np.clip(members @ c, -1.0, 1.0)
            cents.append(c)
            cls.append(int(ci))
            radii.append(float(np.quantile(d, 0.95)) if len(members) > 1 else 0.0)
            counts.append(int(len(members)))
        per_class[name] = {"n": int(len(idx)), "n_prototypes": int(kk), "method": f"kmeans_k{k}"}
    return {
        "centroids": np.asarray(cents, dtype=np.float32),
        "classes": np.asarray(cls, dtype=np.int32),
        "radii": np.asarray(radii, dtype=np.float32),
        "counts": np.asarray(counts, dtype=np.int32),
        "class_names": names,
        "params": {"method": "fixed-k", "k": int(k), "seed": int(seed)},
        "per_class": per_class,
        "n_prototypes": int(len(cents)),
    }


def transductive_prototypes(
    vectors: np.ndarray,
    *,
    method: str = "hierarchical",
    distance_threshold: float = 0.35,
    dbscan_min_samples: int = 2,
    dbscan_quantile: float = 0.9,
    kmeans_k: int = 4,
    seed: int = 0,
) -> dict[str, Any]:
    """对**无标签样本池**做自适应聚类（V8 A-II 检索对照用）。

    - hierarchical：余弦层次聚类，簇数自适应；
    - dbscan：余弦 DBSCAN，噪声点各成 1 个原型；
    - fixed-k：KMeans 固定 K（固定 K=4 对照）。
    返回 centroids、members（每原型成员行号列表）、params。
    """
    Z = l2(np.asarray(vectors, dtype=np.float32))
    n = len(Z)
    if n == 0:
        return {"centroids": np.zeros((0, Z.shape[1]), np.float32), "members": [], "params": {"method": method}}
    if method == "hierarchical":
        lab = _cluster_hierarchical(Z, distance_threshold)
        members = [np.where(lab == c)[0] for c in sorted(set(lab.tolist()))]
        params = {"method": method, "distance_threshold": float(distance_threshold)}
    elif method == "dbscan":
        lab, eps = _cluster_dbscan(Z, min_samples=dbscan_min_samples, eps_quantile=dbscan_quantile)
        members = [np.where(lab == c)[0] for c in sorted(set(lab.tolist())) if c >= 0]
        members += [np.asarray([i], dtype=np.int64) for i in np.where(lab < 0)[0]]
        params = {"method": method, "eps": float(eps), "min_samples": int(dbscan_min_samples)}
    elif method == "fixed-k":
        from sklearn.cluster import KMeans

        kk = max(1, min(int(kmeans_k), n))
        km = KMeans(n_clusters=kk, n_init=10, random_state=seed).fit(Z)
        members = [np.where(km.labels_ == c)[0] for c in range(kk)]
        params = {"method": method, "k": int(kk)}
    else:
        raise ValueError(f"未知传导式聚类方法: {method}")
    cents = np.stack([l2(Z[m].mean(axis=0, keepdims=True))[0] for m in members]) if members else np.zeros((0, Z.shape[1]), np.float32)
    return {"centroids": np.asarray(cents, dtype=np.float32),
            "members": [np.asarray(m, dtype=np.int64) for m in members],
            "params": params, "n_prototypes": len(members)}


def topk_vote(
    query: np.ndarray,
    centroids: np.ndarray,
    *,
    k: int = 5,
    eta: float = 0.1,
    class_index: np.ndarray | None = None,
    class_names: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Top-K 最近原型加权投票（余弦相似度，softmax 温度 eta）。

    返回 topk 明细、每类票数（若给了 class_index/class_names）、预测类。
    """
    q = l2(np.asarray(query, dtype=np.float32).reshape(1, -1))[0]
    P = l2(np.asarray(centroids, dtype=np.float32))
    sims = (P @ q).astype(np.float32)
    kk = max(1, min(int(k), len(sims)))
    idx = np.argpartition(-sims, kk - 1)[:kk]
    idx = idx[np.argsort(-sims[idx])]
    w = np.exp((sims[idx] - float(sims[idx].max())) / max(float(eta), 1e-6))
    topk = [
        {"rank": r + 1, "index": int(i), "similarity": float(sims[i]), "weight": float(w[r])}
        for r, i in enumerate(idx)
    ]
    out: dict[str, Any] = {
        "topk": topk,
        "nearest_similarity": float(sims[idx[0]]),
        "distance_to_known": float(1.0 - sims[idx[0]]),
    }
    if class_index is not None and class_names is not None:
        ci = np.asarray(class_index, dtype=np.int64)
        votes = np.zeros(len(class_names), dtype=np.float64)
        for r, i in enumerate(idx):
            votes[int(ci[i])] += float(w[r])
        ranked = np.argsort(-votes)
        out["class_names"] = [str(c) for c in class_names]
        out["class_votes"] = votes.tolist()
        out["predicted_class"] = str(class_names[int(ranked[0])])
        out["ranked_classes"] = [str(class_names[int(i)]) for i in ranked]
        out["family_scores"] = {str(class_names[int(i)]): float(votes[i]) for i in ranked}
    return out


def majority_family(members: np.ndarray, labels: np.ndarray, class_names: Sequence[str]) -> str:
    """一个原型簇的多数家族（仅评估用；部署时簇没有真标签）。"""
    if len(members) == 0:
        return "?"
    counts = np.bincount(np.asarray(labels)[np.asarray(members)], minlength=len(class_names))
    return str(class_names[int(np.argmax(counts))])


def prototype_library_save(path: Path | str, lib: dict[str, Any], meta: dict[str, Any] | None = None) -> Path:
    """把自适应原型库写成 npz（centroids/classes/radii/counts/class_names + meta）。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        path,
        format=np.asarray([PROTOTYPE_FORMAT]),
        centroids=np.asarray(lib["centroids"], dtype=np.float32),
        classes=np.asarray(lib["classes"], dtype=np.int32),
        radii=np.asarray(lib["radii"], dtype=np.float32),
        counts=np.asarray(lib["counts"], dtype=np.int32),
        class_names=np.asarray([str(c) for c in lib["class_names"]], dtype=object),
        params=np.asarray([json.dumps(lib.get("params", {}), ensure_ascii=False)]),
        meta=np.asarray([json.dumps(meta or {}, ensure_ascii=False)]),
    )
    return path


def prototype_library_load(path: Path | str) -> dict[str, Any]:
    arr = np.load(str(path), allow_pickle=True)
    lib = {
        "centroids": np.asarray(arr["centroids"], dtype=np.float32),
        "classes": np.asarray(arr["classes"], dtype=np.int32),
        "radii": np.asarray(arr["radii"], dtype=np.float32),
        "counts": np.asarray(arr["counts"], dtype=np.int32),
        "class_names": [str(c) for c in arr["class_names"]],
        "params": json.loads(str(arr["params"][0])),
        "meta": json.loads(str(arr["meta"][0])),
    }
    return lib


def attribution_metrics(
    vectors: np.ndarray,
    labels: np.ndarray,
    centroid_matrix: np.ndarray,
    centroid_labels: np.ndarray,
    class_names: Sequence[str],
    *,
    topk: int = 5,
    eta: float = 0.1,
    query_idx: np.ndarray | None = None,
) -> dict[str, Any]:
    """已知家族归属/检索指标：Top-K 原型投票预测家族，报 @1/@5。

    与 gallery 1-NN 同口径：query 是给定样本，预测 = 原型投票家族；
    recall@5 = query 的真实家族出现在 top-5 家族排序里。
    """
    Z = l2(np.asarray(vectors, dtype=np.float32))
    labels = np.asarray(labels, dtype=np.int64)
    names = [str(c) for c in class_names]
    ci = np.asarray(centroid_labels, dtype=np.int64)
    P = l2(np.asarray(centroid_matrix, dtype=np.float32))
    idx = np.arange(len(Z)) if query_idx is None else np.asarray(query_idx, dtype=np.int64)
    hits1: list[float] = []
    hits5: list[float] = []
    preds: list[str] = []
    for i in idx:
        q = Z[i]
        sims = P @ q
        kk = max(1, min(int(topk), len(sims)))
        top = np.argpartition(-sims, kk - 1)[:kk]
        top = top[np.argsort(-sims[top])]
        w = np.exp((sims[top] - float(sims[top].max())) / max(float(eta), 1e-6))
        votes = np.zeros(len(names), dtype=np.float64)
        for r, pi in enumerate(top):
            votes[int(ci[pi])] += float(w[r])
        order = np.argsort(-votes)
        # 只保留有票的类做 @5（无票类不算命中）
        nonzero = [int(c) for c in order if votes[c] > 0]
        pred = names[int(order[0])]
        preds.append(pred)
        hits1.append(1.0 if pred == names[int(labels[i])] else 0.0)
        hits5.append(1.0 if names[int(labels[i])] in [names[c] for c in nonzero[:5]] else 0.0)
    return {
        "attribution@1": float(np.mean(hits1)) if hits1 else float("nan"),
        "attribution@5": float(np.mean(hits5)) if hits5 else float("nan"),
        "n": int(len(idx)),
        "predictions_sample": preds[:10],
    }


def class_majorities(
    members: list[np.ndarray],
    labels: np.ndarray,
    class_names: Sequence[str],
) -> tuple[list[str], np.ndarray]:
    """把传导式聚类原型映射为「多数家族」标签（评估用）。"""
    names = [str(c) for c in class_names]
    fams = [majority_family(m, labels, names) for m in members]
    return fams, np.asarray([names.index(f) if f in names else -1 for f in fams], dtype=np.int64)


__all__ = [
    "DEFAULT_CACHE",
    "DEFAULT_MODEL_DIR",
    "FEATURE_DIM",
    "FEATURE_SET_NAME",
    "FORMAT",
    "FamilySplit",
    "FingerprintEncoder",
    "MultiProxyAnchorLoss",
    "auroc_with_ci",
    "build_family_split",
    "calibrated_proxy_scores_from_vectors",
    "class_distances_from_vectors",
    "class_mean_distances_from_vectors",
    "few_shot_episodes",
    "fit_pca_baselines",
    "gallery_top1_similarity",
    "gallery_top1_similarity_from_vectors",
    "init_proxies",
    "l2",
    "load_feature_cache",
    "novel_selection_metrics",
    "proxy_open_scores",
    "proxy_open_scores_from_vectors",
    "retrieval_metrics",
]
