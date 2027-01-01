"""ECSA v2/v3 ONNX inference for the scan-only engine (no torch).

The three checkpoints are exported by ``tools/export_ecsa_onnx_20261212.py``;
their outputs are calibrated probabilities (temperature baked in) and match the
PyTorch models to < 5e-7 absolute error on 1,024 real validation sequences.

Tokenization uses the bundled TriplePrism decoder DLL.  If the DLL/model is
missing, :meth:`predict` raises and the stack layer imputes the ECSA features
from its validation medians (never crashes the scan).
"""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import numpy as np

try:
    import onnxruntime as ort
except Exception:  # pragma: no cover - package always ships onnxruntime
    ort = None  # type: ignore


class ECSAOnnx:
    """Three ECSA sessions + one shared mnemonic tokenizer."""

    def __init__(self, sessions: dict[str, Any], models: dict[str, str],
                 models_dir: Path) -> None:
        self.sessions = sessions
        self.models = models
        self.models_dir = models_dir
        self._tp: Any = None
        self._tp_lock = threading.Lock()
        self._tok_lock = threading.Lock()
        self.providers: list[str] = ["CPUExecutionProvider"]

    @classmethod
    def load(cls, models_dir: Path, mapping: dict[str, str]) -> "ECSAOnnx":
        if ort is None:
            raise RuntimeError("onnxruntime 不可用")
        if not mapping:
            raise ValueError("ecsa_models 为空")
        sessions: dict[str, Any] = {}
        models: dict[str, str] = {}
        used_providers: list[str] = []
        for feature, rel in mapping.items():
            path = models_dir / str(rel)
            if not path.is_file():
                raise FileNotFoundError(f"ECSA ONNX 不存在: {path}")
            so = ort.SessionOptions()
            so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            so.intra_op_num_threads = 1
            so.inter_op_num_threads = 1
            # 三个小模型不需要 ORT 的 CPU 内存池/内存模式；关掉可少占约 10MB，
            # 对本机 256-token 单样本推理没有可测的变慢。
            so.enable_cpu_mem_arena = False
            so.enable_mem_pattern = False
            # ORT 的默认自旋线程会饿死同一进程里的 ctypes tokenizer：
            # 实测开启自旋时 tokenizer 38ms，关闭后 2-5ms。
            so.add_session_config_entry("session.intra_op.allow_spinning", "0")
            so.add_session_config_entry("session.inter_op.allow_spinning", "0")
            from .acceleration import create_session

            sessions[feature], _providers = create_session(ort, str(path), so)
            models[feature] = str(rel)
            if _providers and not used_providers:
                used_providers = list(_providers)
        obj = cls(sessions, models, models_dir)
        if used_providers:
            obj.providers = used_providers
        return obj

    # ------------------------------------------------------------------ tokens
    def _tokenize(self, data: bytes) -> np.ndarray:
        from ..features.tripleprism_features import (
            TriplePrism, available, extract_tokens_bytes,
        )

        if not available():
            raise RuntimeError("tripleprism.dll 缺失")
        if self._tp is None:
            with self._tp_lock:
                if self._tp is None:
                    self._tp = TriplePrism()
        with self._tok_lock:
            tokens = extract_tokens_bytes(data, tp=self._tp)
        return np.asarray(tokens, dtype=np.int64).reshape(1, -1)

    # ---------------------------------------------------------------- predict
    def predict(self, data: bytes) -> dict[str, float]:
        tokens = self._tokenize(data)
        out: dict[str, float] = {}
        for feature, sess in self.sessions.items():
            name = sess.get_inputs()[0].name
            value = sess.run(None, {name: tokens})[0]
            out[feature] = float(np.asarray(value, dtype=np.float64).reshape(-1)[0])
        return out

    def describe(self) -> dict[str, Any]:
        return {"models": dict(self.models),
                "sessions": len(self.sessions),
                "provider": "onnxruntime",
                "providers": list(self.providers)}
