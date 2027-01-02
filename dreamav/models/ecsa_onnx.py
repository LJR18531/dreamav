"""ECSA v2/v3 ONNX inference for the scan-only engine (no torch).

The three checkpoints are exported by ``tools/export_ecsa_onnx_20261212.py``;
their outputs are calibrated probabilities (temperature baked in) and match the
PyTorch models to < 5e-7 absolute error on 1,024 real validation sequences.

Tokenization uses the bundled TriplePrism decoder DLL.  If the DLL/model is
missing, :meth:`predict` raises and the stack layer imputes the ECSA features
from its validation medians (never crashes the scan).
"""
from __future__ import annotations

import os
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
        # ORT 的 get_inputs() 每次会构造 Python 包装对象；ECSA 每样本跑 3 个会话，
        # 缓存输入名避免重复查询。
        self._input_names: dict[str, str] = {
            str(name): str(sess.get_inputs()[0].name)
            for name, sess in self.sessions.items()
            if hasattr(sess, "get_inputs")
        }

    @classmethod
    def load(cls, models_dir: Path, mapping: dict[str, str]) -> ECSAOnnx:
        if ort is None:
            raise RuntimeError("onnxruntime 不可用")
        if not mapping:
            raise ValueError("ecsa_models 为空")
        sessions: dict[str, Any] = {}
        models: dict[str, str] = {}
        used_providers: list[str] = []
        raw_pref = os.environ.get("DREAMAV_ECSA_PROVIDER", "cpu").strip().lower()
        preference = raw_pref if raw_pref in ("cpu", "npu", "auto") else "cpu"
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

            # 实测本机（NPU/OpenVINO vs CPU，256-token，预热后）：
            # v2 2.06 vs 4.14ms、4x64 3.65 vs 5.70ms、v3 4.60 vs 6.81ms；
            # 三个小模型在 CPU 上合计快约 38%，因此 ECSA 默认 cpu，可用
            # DREAMAV_ECSA_PROVIDER=npu/auto 显式覆盖。
            sessions[feature], _providers = create_session(
                ort, str(path), so, preference=preference,
            )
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
            TriplePrism,
            available,
            extract_tokens_bytes,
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
    def _input_name(self, feature: str, sess: Any) -> str:
        name = self._input_names.get(feature)
        if name is None:
            name = str(sess.get_inputs()[0].name)
            self._input_names[feature] = name
        return name

    def _prefer_batched_onnx(self) -> bool:
        """CPU 上原生 batch 反而更慢（实测 16 条 0.61×），只有加速 provider 才合并。"""
        return any("CPUExecutionProvider" not in str(p) for p in self.providers)

    def predict_tokens_batch(self, tokens: np.ndarray) -> list[dict[str, float]]:
        """批量 token 推理：三个会话各只 run 一次（ONNX batch 维为动态）。"""
        arr = np.asarray(tokens, dtype=np.int64)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        if arr.ndim != 2:
            raise ValueError(f"tokens 需要二维 [batch, seq]，收到 shape={arr.shape}")
        n = int(arr.shape[0])
        if n == 0:
            return []
        if n > 1 and not self._prefer_batched_onnx():
            # CPU 小模型逐条推理更快且数值完全一致（实测 16 条 113ms vs 185ms）；
            # 仍保持批量接口语义，供 GPU/NPU 等加速 provider 启用真正合并。
            out: list[dict[str, float]] = []
            for row in arr:
                out.append(self.predict_tokens(row))
            return out
        out = [{} for _ in range(n)]
        for feature, sess in self.sessions.items():
            name = self._input_name(feature, sess)
            value = sess.run(None, {name: arr})[0]
            vals = np.asarray(value, dtype=np.float64).reshape(-1)
            if vals.size != n:
                raise RuntimeError(
                    f"ECSA 会话 {feature} 返回 {vals.size} 个结果，期望 batch={n}"
                )
            for i, v in enumerate(vals):
                out[i][feature] = float(v)
        return out

    def predict_tokens(self, tokens: np.ndarray) -> dict[str, float]:
        arr = np.asarray(tokens, dtype=np.int64)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        out: dict[str, float] = {}
        for feature, sess in self.sessions.items():
            name = self._input_name(feature, sess)
            value = sess.run(None, {name: arr})[0]
            out[feature] = float(np.asarray(value, dtype=np.float64).reshape(-1)[0])
        return out

    def predict(self, data: bytes) -> dict[str, float]:
        return self.predict_tokens(self._tokenize(data))

    def predict_batch(self, data_list: list[bytes]) -> list[dict[str, float] | None]:
        """批量原始字节：逐文件分词后按 batch 跑 ONNX 会话。

        分词失败/空数据的条目返回 None；CPU 上由 ``predict_tokens_batch`` 自动
        逐条执行（实测比原生 batch 快），GPU/NPU 才真正合并 batch，结果与逐条
        调用 ``predict`` 完全一致。
        """
        result: list[dict[str, float] | None] = [None] * len(data_list)
        tokens: list[np.ndarray] = []
        positions: list[int] = []
        for idx, data in enumerate(data_list):
            if not data:
                continue
            try:
                toks = self._tokenize(data)
            except Exception:  # noqa: BLE001 - 单条失败按缺失处理
                continue
            if toks.size == 0:
                continue
            tokens.append(toks[0])
            positions.append(idx)
        if not tokens:
            return result
        arr = np.stack(tokens, axis=0)
        try:
            preds = self.predict_tokens_batch(arr)
        except Exception:  # noqa: BLE001 - 批量失败逐条回退
            preds = []
            for row in arr:
                try:
                    preds.append(self.predict_tokens(row[None, :]))
                except Exception:  # noqa: BLE001
                    preds.append(None)
        for idx, pred in zip(positions, preds):
            if pred:
                result[idx] = pred
        return result

    def describe(self) -> dict[str, Any]:
        return {"models": dict(self.models),
                "sessions": len(self.sessions),
                "provider": "onnxruntime",
                "providers": list(self.providers)}
