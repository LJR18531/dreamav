"""Bitremal 多模态融合头 + 端到端视觉检测模型（V5）。

结构（对应参考实现 ``Bitremal/Bitremal.py`` + ``EndToEnd.py``）::

    rawbyte   96 ┐                 （8×64×64 → CNN → ViT 1 层 96 维）
    assembly  96 ├─ concat 384 ─ Conv1d 分词(8 tokens) ─ Linear(128)
    entropy   96 │                                   └─ Transformer 1 层/4 头 ─ cls → 2 类
    imports   96 ┘

V5 相对 V4（2,751,042 参数）的压缩（docs/V5_VISION_OPT.md，全部本机实测）：
- raw：8×128×128→8×64×64，通道 16/24/32/48→12/16/24/32，ViT 2 层 128 维→1 层 96 维；
- asm：Embedding 128→96、GRU 96→64、TF 96→64，MLP×4→×2；
- entropy/import：1→64→128 → 1→32→64；
- fusion：token 256→128、embed 256→128、2 层→1 层、MLP×4→×2、输入 512→384。

推理接口
--------
:class:`VisionDetector` 负责「四路数组 → 概率」。它默认优先用 ONNX Runtime
（本机实测 batch=1 前向 3.7ms → V5 约 1.5ms，且比 torch 稳定），
ONNX 不可用时自动退回 torch。:func:`score_vision` 是给主引擎用的便捷函数
（模型缺失或读取失败返回 ``None``，绝不伪造分数）。

V4 兼容
-------
``bitremal_v4.pt`` 的 cfg 是完整的 V4 分支配置，加载时按 cfg 原样构网；
其 meta 里 ``feature_spec.entropy_dim == 1024``，因此 :meth:`VisionDetector.predict_bytes`
会自动走 V4 熵图提取（``legacy=True``），回退 V4 模型不需要改代码。
"""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import numpy as np
import torch
from torch import nn

from .assembly import DEFAULT_ASM_CFG, AssemblyListModel
from .entropy import EntropyMapEncoder
from .features import (
    ASM_SEQ,
    ASM_VOCAB,
    ENTROPY_DIM,
    IMPORT_DIM,
    LEGACY_ENTROPY_DIM,
    RAW_BYTES,
    extract_features,
    feature_spec,
)
from .importseq import ImportTableEncoder
from .rawbyte import DEFAULT_RAW_CFG, RawByteModel

DEFAULT_FUSION_CFG: dict[str, Any] = {
    "input_dim": 512,
    "token_dim": 128,
    "num_tokens": 8,
    "embed_dim": 128,
    "depth": 1,
    "heads": 4,
    "dropout": 0.0,
}

# V5 默认模型配置：显式写全每个分支的结构键，保存进 checkpoint 后可以原样重建。
# ``mlp_ratio`` 只在这个完整配置里出现；分支类的 DEFAULT_* 里保持 V4 的 4.0 兜底，
# 这样加载 V4 旧 checkpoint（cfg 里没有 mlp_ratio）时结构与权重形状完全一致。
DEFAULT_VISION_CFG: dict[str, Any] = {
    "raw": {**dict(DEFAULT_RAW_CFG), "mlp_ratio": 2.0},
    "asm": {**dict(DEFAULT_ASM_CFG), "mlp_ratio": 2.0},
    "fusion": {**dict(DEFAULT_FUSION_CFG), "mlp_ratio": 2.0},
    "entropy": {"channels": [32, 64]},
    "imports": {"channels": [32, 64]},
    "aux_weight": 0.3,
}

# 旧 checkpoint 缺失整块分支配置时的 V4 兼容默认值
LEGACY_BRANCH_CFG: dict[str, dict[str, Any]] = {
    "entropy": {"channels": [64, 128]},
    "imports": {"channels": [64, 128]},
}

DEFAULT_MODEL_PATH = Path("data/models/vision/bitremal.pt")
DEFAULT_META_PATH = Path("data/models/vision/bitremal.meta.json")
DEFAULT_ONNX_PATH = Path("data/models/vision/bitremal.onnx")


def _complete_cfg(cfg: dict[str, Any] | None) -> bool:
    """保存过的 checkpoint cfg 是否包含完整结构键（而不是只有 dropout 覆盖）。"""
    if not cfg:
        return False
    return bool(
        (cfg.get("raw") or {}).get("image_size")
        and (cfg.get("asm") or {}).get("seq_len")
        and (cfg.get("fusion") or {}).get("embed_dim")
    )


class BitremalFusion(nn.Module):
    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        super().__init__()
        cfg = {**DEFAULT_FUSION_CFG, **(cfg or {})}
        self.cfg = cfg
        input_dim = int(cfg["input_dim"])
        num_tokens = int(cfg["num_tokens"])
        token_dim = int(cfg["token_dim"])
        embed_dim = int(cfg["embed_dim"])
        if input_dim % num_tokens:
            raise ValueError("input_dim 必须能被 num_tokens 整除")
        self.tokenizer = nn.Conv1d(1, token_dim, kernel_size=input_dim // num_tokens, stride=input_dim // num_tokens)
        self.feature_proj = nn.Linear(token_dim, embed_dim)
        self.cls_token = nn.Parameter(torch.zeros(1, 1, embed_dim))
        self.pos_embed = nn.Parameter(torch.zeros(1, num_tokens + 1, embed_dim))
        nn.init.trunc_normal_(self.cls_token, std=0.02)
        nn.init.trunc_normal_(self.pos_embed, std=0.02)
        layer = nn.TransformerEncoderLayer(
            d_model=embed_dim,
            nhead=cfg["heads"],
            dim_feedforward=int(embed_dim * float(cfg.get("mlp_ratio", 4.0))),
            dropout=float(cfg.get("dropout", 0.0)),
            activation="gelu",
            batch_first=True,
            norm_first=True,
        )
        self.transformer = nn.TransformerEncoder(layer, num_layers=cfg["depth"], enable_nested_tensor=False)
        self.norm = nn.LayerNorm(embed_dim)
        self.head = nn.Linear(embed_dim, 2)

    def forward(self, features: torch.Tensor) -> torch.Tensor:
        x = self.tokenizer(features.unsqueeze(1))
        x = self.feature_proj(x.permute(0, 2, 1))
        cls = self.cls_token.expand(x.shape[0], -1, -1)
        x = torch.cat([cls, x], dim=1) + self.pos_embed
        x = self.transformer(x)
        return self.head(self.norm(x)[:, 0])


class VisionModel(nn.Module):
    """四路输入 → 融合 logits + 两个辅助头 logits。"""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        super().__init__()
        if _complete_cfg(cfg):
            merged = json.loads(json.dumps(cfg))
            for key, legacy in LEGACY_BRANCH_CFG.items():
                if not merged.get(key):
                    merged[key] = json.loads(json.dumps(legacy))
            merged.setdefault("aux_weight", 0.3)
        else:
            merged = json.loads(json.dumps(DEFAULT_VISION_CFG))
            for key in ("raw", "asm", "fusion"):
                merged[key].update((cfg or {}).get(key) or {})
            for key in ("entropy", "imports"):
                if (cfg or {}).get(key):
                    merged[key] = {**merged.get(key, {}), **cfg[key]}
            merged["aux_weight"] = float((cfg or {}).get("aux_weight", DEFAULT_VISION_CFG["aux_weight"]))
        self.cfg = merged
        self.raw_branch = RawByteModel(merged["raw"], num_classes=2)
        self.asm_branch = AssemblyListModel(merged["asm"], num_classes=2)
        self.entropy_branch = EntropyMapEncoder(output_dim=128, channels=merged["entropy"]["channels"])
        self.import_branch = ImportTableEncoder(output_dim=128, channels=merged["imports"]["channels"])
        self.fusion = BitremalFusion(merged["fusion"])

    def forward(
        self,
        raw: torch.Tensor,
        asm: torch.Tensor,
        entropy: torch.Tensor,
        imports: torch.Tensor,
    ) -> dict[str, torch.Tensor]:
        rb_feat = self.raw_branch.backbone(self.raw_branch.embed_image(raw))
        al_feat = self.asm_branch.backbone(self.asm_branch.embedding(asm))
        em_feat = self.entropy_branch(entropy)
        it_feat = self.import_branch(imports)
        merged = torch.cat([rb_feat, al_feat, em_feat, it_feat], dim=-1)
        return {
            "bitremal": self.fusion(merged),
            "raw": self.raw_branch.head(rb_feat),
            "asm": self.asm_branch.head(al_feat),
        }


def parameter_count(model: nn.Module) -> int:
    return sum(p.numel() for p in model.parameters())


# ------------------------------------------------------------------ 推理封装
def _to_batch(cache: dict[str, Any], rows: Sequence[int]) -> dict[str, torch.Tensor]:
    idx = np.asarray(rows, dtype=np.int64)
    return {
        "raw": torch.from_numpy(np.ascontiguousarray(cache["raw"][idx]).astype(np.int64)),
        "asm": torch.from_numpy(np.ascontiguousarray(cache["asm"][idx]).astype(np.int64)),
        "entropy": torch.from_numpy(np.ascontiguousarray(cache["entropy"][idx]).astype(np.float32)),
        "imports": torch.from_numpy(np.ascontiguousarray(cache["imports"][idx]).astype(np.float32)),
    }


def default_ort_threads() -> int:
    """ONNX Runtime 单文件推理的 intra_op 线程数（本机实测 1/2/4 差异 <5%）。"""
    try:
        return max(1, int(os.environ.get("DREAMAV_VISION_ORT_THREADS", "1")))
    except Exception:
        return 1


class VisionDetector:
    """训练产物的推理封装：四路数组 → 恶意概率。优先 ONNX Runtime，失败回退 torch。"""

    def __init__(
        self,
        net: VisionModel,
        meta: dict[str, Any] | None = None,
        onnx_path: Path | str | None = None,
        ort_intra_threads: int | None = None,
    ) -> None:
        self.net = net.eval()
        self.meta = dict(meta or {})
        spec = self.meta.get("feature_spec") or {}
        self.feature_spec = dict(spec) if spec else feature_spec()
        # 旧模型（V4）用 1024 维、前 1MB 熵图；新模型（V5）512 维、256KB 头+尾
        self.legacy_features = int(self.feature_spec.get("entropy_dim", ENTROPY_DIM)) == LEGACY_ENTROPY_DIM
        self._ort: Any = None
        self.providers: list[str] = []
        self._ort_path: Path | None = None
        self._ort_error: str | None = None
        self.ort_intra_threads = int(ort_intra_threads if ort_intra_threads is not None else default_ort_threads())
        if onnx_path:
            self.attach_onnx(onnx_path)

    # ---- 序列化 ----
    @classmethod
    def load(
        cls,
        path: Path | str,
        meta_path: Path | str | None = None,
        *,
        onnx_path: Path | str | None = None,
        use_onnx: bool = True,
    ) -> VisionDetector:
        blob = torch.load(str(path), map_location="cpu", weights_only=False)
        net = VisionModel(blob.get("cfg"))
        net.load_state_dict(blob["state_dict"])
        meta = dict(blob.get("meta") or {})
        mp = Path(meta_path) if meta_path else None
        if mp and mp.exists():
            meta.update(json.loads(mp.read_text(encoding="utf-8")))
        detector = cls(net, meta)
        if use_onnx:
            candidate = Path(onnx_path) if onnx_path else Path(path).with_suffix(".onnx")
            if candidate.exists():
                detector.attach_onnx(candidate)
        return detector

    def save(self, path: Path | str, meta_path: Path | str | None = None) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save({"state_dict": self.net.state_dict(), "cfg": self.net.cfg, "meta": self.meta}, str(path))
        if meta_path:
            Path(meta_path).parent.mkdir(parents=True, exist_ok=True)
            Path(meta_path).write_text(json.dumps(self.meta, indent=2, ensure_ascii=False), encoding="utf-8")

    # ---- ONNX Runtime ----
    def attach_onnx(self, path: Path | str, intra_threads: int | None = None) -> bool:
        """尝试挂载 ONNX Runtime 会话；失败只是回退 torch，不抛异常。"""
        try:
            import onnxruntime as ort

            so = ort.SessionOptions()
            so.intra_op_num_threads = int(intra_threads if intra_threads is not None else self.ort_intra_threads)
            so.inter_op_num_threads = 1
            so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            from ..models.acceleration import create_session

            session, providers = create_session(ort, str(path), so)
            self._ort = session
            self.providers = list(providers)
            self._ort_path = Path(path)
            self._ort_error = None
            return True
        except Exception as exc:  # pragma: no cover - 取决于部署环境
            self._ort = None
            self._ort_error = f"{type(exc).__name__}: {exc}"
            return False

    @property
    def backend(self) -> str:
        return "onnx" if self._ort is not None else "torch"

    def _ort_score(self, feats: Any) -> float:
        session = self._ort
        out = session.run(
            ["score"],
            {
                "raw": np.ascontiguousarray(feats.raw[None, :]).astype(np.int64),
                "asm": np.ascontiguousarray(feats.asm[None, :]).astype(np.int64),
                "entropy": np.ascontiguousarray(feats.entropy[None, :]).astype(np.float32),
                "imports": np.ascontiguousarray(feats.imports[None, :]).astype(np.float32),
            },
        )
        return float(out[0][0])

    # ---- 打分 ----
    @torch.no_grad()
    def predict_cache(self, cache: dict[str, Any], rows: Sequence[int] | None = None, batch_size: int = 64) -> np.ndarray:
        """批量打分（评估用；走 torch 批量，避免 ORT 单样本循环）。"""
        rows = list(range(len(cache["label"]))) if rows is None else list(rows)
        out = np.zeros(len(rows), dtype=np.float64)
        for start in range(0, len(rows), batch_size):
            chunk = rows[start : start + batch_size]
            batch = _to_batch(cache, chunk)
            logits = self.net(**batch)["bitremal"]
            out[start : start + len(chunk)] = torch.softmax(logits, dim=1)[:, 1].numpy()
        return out

    def predict_features(self, feats: Any) -> float:
        if self._ort is not None:
            try:
                return self._ort_score(feats)
            except Exception:
                self._ort = None  # 单次失败后自动降级，避免每个样本都付异常开销
        with torch.no_grad():
            batch = {
                "raw": torch.from_numpy(feats.raw[None, :].astype(np.int64)),
                "asm": torch.from_numpy(feats.asm[None, :].astype(np.int64)),
                "entropy": torch.from_numpy(feats.entropy[None, :].astype(np.float32)),
                "imports": torch.from_numpy(feats.imports[None, :].astype(np.float32)),
            }
            logits = self.net(**batch)["bitremal"]
            return float(torch.softmax(logits, dim=1)[0, 1])

    def predict_bytes(
        self,
        data: bytes,
        *,
        pe: Any = None,
        factors: dict[str, Any] | None = None,
        imports: Any = None,
    ) -> float:
        """字节 → 概率。可选复用主引擎已解析的 ``pe`` / ``imports``。"""
        return self.predict_features(
            extract_features(data, pe=pe, factors=factors, imports=imports, legacy=self.legacy_features)
        )

    def predict_file(self, path: Path | str) -> float:
        return self.predict_bytes(Path(path).read_bytes())

    @property
    def threshold(self) -> float:
        return float(self.meta.get("threshold", 0.5))


# ------------------------------------------------------------------ 全局便捷接口
_DETECTOR_CACHE: dict[str, VisionDetector] = {}


def _default_paths() -> tuple[Path, Path]:
    """默认路径基于项目根目录推导，避免依赖当前工作目录。"""
    try:
        from ..config import PROJECT_ROOT

        return PROJECT_ROOT / DEFAULT_MODEL_PATH, PROJECT_ROOT / DEFAULT_META_PATH
    except Exception:
        return DEFAULT_MODEL_PATH, DEFAULT_META_PATH


def load_detector(
    model_path: Path | str | None = None,
    meta_path: Path | str | None = None,
    *,
    onnx_path: Path | str | None = None,
    use_onnx: bool = True,
) -> VisionDetector:
    default_model, default_meta = _default_paths()
    model = Path(model_path) if model_path else default_model
    meta = Path(meta_path) if meta_path else (default_meta if model == default_model else model.with_suffix(".meta.json"))
    key = str(model.resolve())
    if key not in _DETECTOR_CACHE:
        _DETECTOR_CACHE[key] = VisionDetector.load(model, meta, onnx_path=onnx_path, use_onnx=use_onnx)
    return _DETECTOR_CACHE[key]


def score_vision(
    path: Path | str,
    model_path: Path | str | None = None,
    meta_path: Path | str | None = None,
    *,
    pe: Any = None,
    factors: dict[str, Any] | None = None,
    imports: Any = None,
) -> float | None:
    """主引擎接口：文件路径 → Bitremal 恶意概率；模型缺失/读取失败返回 ``None``。

    约定的调用方式::

        from dreamav.vision import score_vision
        s = score_vision(exe_path)
        if s is not None and s >= 0.5:
            ...

    设计成 ``None`` 而不是 0.0：主引擎的融合层必须能区分「模型说安全」和
    「这条引擎没参与」，否则模型缺失时会被当成一张否定票。

    更高效的接线方式见 :meth:`VisionDetector.predict_bytes`：主引擎已经解析过
    PE 时把 ``pe`` / ``factors`` 传进来，可省掉一次重复解析。
    """
    try:
        detector = load_detector(model_path, meta_path)
        return detector.predict_bytes(Path(path).read_bytes(), pe=pe, factors=factors, imports=imports)
    except FileNotFoundError:
        return None
    except Exception:
        return None


__all__ = [
    "ASM_SEQ",
    "ASM_VOCAB",
    "ENTROPY_DIM",
    "IMPORT_DIM",
    "RAW_BYTES",
    "BitremalFusion",
    "VisionDetector",
    "VisionModel",
    "load_detector",
    "parameter_count",
    "score_vision",
]
