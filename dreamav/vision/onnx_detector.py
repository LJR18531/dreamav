"""Bitremal 视觉分支的纯 ONNX 推理（发布包不带 torch 时的后端）。

`bitremal.py` 在模块级 import torch 并定义 nn.Module，PyInstaller 发布包为了
体积（torch 513MB）刻意不打包 torch；旧实现因此整条视觉分支加载失败
（`ModuleNotFoundError: No module named 'torch'`）。

本模块只依赖 numpy + onnxruntime + features.extract_features，提供与
`VisionDetector` 相同的 `predict_bytes / predict_features / threshold` 接口。
分数与 torch 路径逐样本一致（ONNX 就是同一个模型导出的）。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np

from .features import ENTROPY_DIM, LEGACY_ENTROPY_DIM, extract_features, feature_spec

DEFAULT_ONNX = Path("data/models/vision/bitremal.onnx")
DEFAULT_META = Path("data/models/vision/bitremal.meta.json")


def _project_root() -> Path:
    try:
        from ..config import PROJECT_ROOT

        return Path(PROJECT_ROOT)
    except Exception:  # noqa: BLE001
        return Path.cwd()


class OnnxVisionDetector:
    """四路数组 → 恶意概率；只用 onnxruntime。"""

    backend = "onnx"

    def __init__(self, session: Any, meta: dict[str, Any] | None = None) -> None:
        self._session = session
        self.providers: list[str] = []
        self.meta = dict(meta or {})
        spec = self.meta.get("feature_spec") or {}
        self.feature_spec = dict(spec) if spec else feature_spec()
        self.legacy_features = int(self.feature_spec.get("entropy_dim", ENTROPY_DIM)) == LEGACY_ENTROPY_DIM

    @property
    def threshold(self) -> float:
        return float(self.meta.get("threshold", 0.5))

    @property
    def ort_error(self) -> str:
        return ""

    def predict_features(self, feats: Any) -> float:
        out = self._session.run(
            ["score"],
            {
                "raw": np.ascontiguousarray(feats.raw[None, :]).astype(np.int64),
                "asm": np.ascontiguousarray(feats.asm[None, :]).astype(np.int64),
                "entropy": np.ascontiguousarray(feats.entropy[None, :]).astype(np.float32),
                "imports": np.ascontiguousarray(feats.imports[None, :]).astype(np.float32),
            },
        )
        return float(out[0][0])

    def predict_bytes(
        self,
        data: bytes,
        *,
        pe: Any = None,
        factors: dict[str, Any] | None = None,
        imports: Any = None,
    ) -> float:
        return self.predict_features(
            extract_features(data, pe=pe, factors=factors, imports=imports, legacy=self.legacy_features)
        )

    def predict_file(self, path: Path | str) -> float:
        return self.predict_bytes(Path(path).read_bytes())


def _session_options() -> Any:
    import onnxruntime as ort

    so = ort.SessionOptions()
    so.intra_op_num_threads = 1
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    # 视觉分支是常驻进程里的辅助证据，不追求吞吐；关闭 arena/mem pattern 降 RSS。
    so.enable_cpu_mem_arena = False
    so.enable_mem_pattern = False
    return so


def load_detector(
    model_path: Path | str | None = None,
    meta_path: Path | str | None = None,
    *,
    onnx_path: Path | str | None = None,
    use_onnx: bool = True,
) -> OnnxVisionDetector:
    """加载 ONNX 视觉分支；找不到模型/元数据就抛 FileNotFoundError（由引擎记 note）。"""
    root = _project_root()
    model = Path(model_path) if model_path else root / DEFAULT_ONNX
    if model.suffix.lower() != ".onnx":
        candidate = Path(onnx_path) if onnx_path else model.with_suffix(".onnx")
    else:
        candidate = Path(onnx_path) if onnx_path else model
    if not candidate.exists():
        candidate = root / DEFAULT_ONNX
    if not candidate.exists():
        raise FileNotFoundError(f"视觉 ONNX 模型不存在: {candidate}")

    meta = Path(meta_path) if meta_path else candidate.with_suffix(".meta.json")
    if not meta.exists():
        fallback = root / DEFAULT_META
        meta = fallback if fallback.exists() else meta
    meta_data: dict[str, Any] = {}
    if meta.exists():
        try:
            meta_data = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta_data = {}

    import onnxruntime as ort

    from ..models.acceleration import create_session

    session, providers = create_session(ort, str(candidate), _session_options())
    detector = OnnxVisionDetector(session, meta_data)
    detector.providers = list(providers)
    return detector


def score_vision(
    path: Path | str,
    model_path: Path | str | None = None,
    meta_path: Path | str | None = None,
    *,
    pe: Any = None,
    factors: dict[str, Any] | None = None,
    imports: Any = None,
) -> float | None:
    try:
        detector = load_detector(model_path, meta_path)
        return detector.predict_bytes(Path(path).read_bytes(), pe=pe, factors=factors, imports=imports)
    except FileNotFoundError:
        return None
    except Exception:  # noqa: BLE001 - 视觉是增强项，失败不能拖垮扫描
        return None


__all__ = ["OnnxVisionDetector", "load_detector", "score_vision"]
