"""Second-stage stack fusion over LightGBM + ECSA base scores.

The model file (``data/models/stack_v2.json``) stores the logistic meta-model,
the LightGBM tree files and the ECSA ONNX models.  The deployable scan-only
variant uses nine scores: the production tree blend, four 169k trees, the 191k
tree and three ECSA ONNX models (no torch at inference time).

The stacked score is blended with the production tree score in logit space::

    final = sigmoid(w * logit(stack) + (1 - w) * logit(prod))

Everything fails open: missing features are median-imputed; if the whole stack
fails to load, the engine keeps the production tree.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

_EPS = 1e-6


def _logit(p: float | np.ndarray) -> float | np.ndarray:
    p = np.clip(np.asarray(p, dtype=np.float64), _EPS, 1.0 - _EPS)
    return np.log(p / (1.0 - p))


def _sigmoid(z: float | np.ndarray) -> float | np.ndarray:
    z = np.asarray(z, dtype=np.float64)
    return np.where(z >= 0, 1.0 / (1.0 + np.exp(-z)), np.exp(z) / (1.0 + np.exp(z)))


@dataclass
class StackOutcome:
    """One PE file's second-stage result."""

    stack: float
    blended: float
    base: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"stack": round(self.stack, 6), "blended": round(self.blended, 6),
                "base": {k: round(v, 6) for k, v in self.base.items()}}


class StackFusion:
    """Loaded stack meta-model plus its LightGBM base trees."""

    def __init__(
        self,
        *,
        model: dict[str, Any],
        model_path: Path,
        prod_files: tuple[str, str],
        boosters: dict[str, Any],
        ecsa: Any = None,
    ) -> None:
        self.model = model
        self.model_path = model_path
        self.prod_files = prod_files
        self.boosters = boosters
        self.ecsa = ecsa
        self.features: list[str] = [str(x) for x in model["features"]]
        self.mean = np.asarray(model["mean"], dtype=np.float64)
        self.scale = np.asarray(model["scale"], dtype=np.float64)
        self.coef = np.asarray(model["coef"], dtype=np.float64)
        self.intercept = float(model["intercept"])
        self.feature_median = np.asarray(
            model.get("feature_median", [0.0] * len(self.features)), dtype=np.float64
        )
        self.missing_count = bool(model.get("missing_count", False))
        self.full191_missing = bool(model.get("full191_missing", False))
        self.blend_weight = float(model.get("blend_weight", 0.5))
        self.threshold_stack = float(
            (model.get("val_oof") or {}).get("threshold_stack", 0.0) or 0.0
        )

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, config: Any) -> "StackFusion":
        """Load the stack model referenced by ``stack.model``.

        Raises on any inconsistency; the engine converts that into a load note
        and falls back to the production tree (never blocks scanning).
        """
        from .booster_io import load_booster

        models_dir: Path = config.models_dir
        rel = str(config.get("stack.model", "") or "").strip()
        if not rel:
            raise ValueError("stack.model 未配置")
        path = models_dir / rel
        if not path.is_file():
            raise FileNotFoundError(f"stack 模型不存在: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("kind") != "logit_stack_blend":
            raise ValueError("stack 模型格式不匹配（kind != logit_stack_blend）")

        files = data.get("tree_files") or {}
        needed = {n: str(files.get(n) or "") for n in
                  ("prod_v20", "prod_v28", "gbdt", "extra", "deep", "dart", "full191")}
        missing = [f"{n}:{fn}" for n, fn in needed.items()
                   if not fn or not (models_dir / fn).is_file()]
        if missing:
            raise FileNotFoundError("stack 基模型缺失: " + ", ".join(missing))

        # The meta-model was fitted with this exact production blend; refuse to
        # apply it on a different tree pair instead of silently drifting.
        cfg_tree = str(config.get("models.tree", "") or "")
        cfg_aux = str(config.get("models.tree_aux", "") or "")
        if (cfg_tree, cfg_aux) != (needed["prod_v20"], needed["prod_v28"]):
            raise ValueError(
                "stack 需要 models.tree/tree_aux = "
                f"{needed['prod_v20']}/{needed['prod_v28']}，当前为 {cfg_tree}/{cfg_aux}"
            )
        aux_weight = float(config.get("models.tree_aux_weight", 0.0) or 0.0)
        want = data.get("prod_blend") or [0.9, 0.1]
        if abs(aux_weight - float(want[1])) > 1e-6:
            raise ValueError(
                f"stack 需要 tree_aux_weight={want[1]}，当前为 {aux_weight}"
            )

        boosters: dict[str, Any] = {}
        for name in ("gbdt", "extra", "deep", "dart", "full191"):
            boosters[name] = load_booster(models_dir / needed[name])
        ecsa = None
        ecsa_models = data.get("ecsa_models") or {}
        if ecsa_models:
            from .ecsa_onnx import ECSAOnnx

            ecsa = ECSAOnnx.load(models_dir, {str(k): str(v) for k, v in ecsa_models.items()})
        return cls(
            model=data,
            model_path=path,
            prod_files=(needed["prod_v20"], needed["prod_v28"]),
            boosters=boosters,
            ecsa=ecsa,
        )

    # --------------------------------------------------------------- predict
    def _postprocess(self, base: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Vectorized meta-model scoring. ``base`` is (n, len(features)) in [0, 1]."""
        base = np.asarray(base, dtype=np.float64)
        if base.ndim == 1:
            base = base[None, :]
        with np.errstate(divide="ignore", invalid="ignore"):
            z = _logit(base)
        miss = np.isnan(z)
        if self.missing_count:
            med = self.feature_median.reshape(1, -1)
            if med.shape[1] != z.shape[1]:
                med = np.zeros((1, z.shape[1]), dtype=np.float64)
            z = np.where(miss, med, z)
            z = np.concatenate([z, miss.sum(axis=1, keepdims=True)], axis=1)
        else:
            med = self.feature_median.reshape(1, -1)
            if med.shape[1] != z.shape[1]:
                med = np.zeros((1, z.shape[1]), dtype=np.float64)
            z = np.where(np.isnan(z), med, z)
        if self.full191_missing:
            idx = self.features.index("full191") if "full191" in self.features else -1
            flag = miss[:, idx] if 0 <= idx < miss.shape[1] else np.zeros(z.shape[0], dtype=bool)
            z = np.concatenate([z, flag.astype(np.float64)[:, None]], axis=1)
        with np.errstate(divide="ignore", invalid="ignore"):
            denom = np.where(np.abs(self.scale) < 1e-12, 1.0, self.scale)
            z = (z - self.mean.reshape(1, -1)) / denom.reshape(1, -1)
        stack = _sigmoid(z @ self.coef + self.intercept)
        w = min(max(self.blend_weight, 0.0), 1.0)
        prod = base[:, self.features.index("prod")] if "prod" in self.features else base[:, 0]
        blended = _sigmoid(w * _logit(stack) + (1.0 - w) * _logit(prod))
        return np.asarray(stack, dtype=np.float64), np.asarray(blended, dtype=np.float64)

    def predict(self, feature_vec: np.ndarray, prod_score: float,
                data: bytes | None = None) -> StackOutcome:
        """Compute stack + blended score for one PE feature vector."""
        if feature_vec.ndim == 1:
            vec = feature_vec[None, :]
        else:
            vec = feature_vec
        base = {name: float("nan") for name in self.features}
        base["prod"] = float(prod_score)
        for name, booster in self.boosters.items():
            # 每行都是一次单样本推理；单线程比 8 线程 OpenMP 更快，也更省 CPU。
            # 测试/替代实现可能没有 num_threads 参数，按旧接口回退。
            try:
                pred = booster.predict(vec, num_threads=1)
            except TypeError:
                pred = booster.predict(vec)
            base[name] = float(np.asarray(pred, dtype=np.float64)[0])
        if self.ecsa is not None and data:
            try:
                base.update(self.ecsa.predict(data))
            except Exception:
                # ECSA 缺失按 NaN 走中位数+missing 指示，不影响树分数与主判定
                pass

        row = np.asarray([base[n] for n in self.features], dtype=np.float64)[None, :]
        stack_arr, blended_arr = self._postprocess(row)
        return StackOutcome(stack=float(stack_arr[0]), blended=float(blended_arr[0]), base=base)

    def predict_batch(self, feature_vecs: np.ndarray, prod_scores: np.ndarray | list[float],
                      data_list: list[bytes] | None = None) -> list[StackOutcome]:
        """Batch version of :meth:`predict`.

        LightGBM is called once per booster for the whole batch instead of once per
        row, which removes most Python/C++ call overhead in offline scoring.  When
        raw bytes are supplied the ECSA ONNX models likewise run once for the whole
        batch (dynamic batch axis); results are identical to looped :meth:`predict`.
        """
        X = np.asarray(feature_vecs, dtype=np.float32)
        if X.ndim == 1:
            X = X[None, :]
        n = int(X.shape[0])
        prods = np.asarray(prod_scores, dtype=np.float64).reshape(-1)
        if prods.size == 1 and n > 1:
            prods = np.repeat(prods, n)
        if prods.size != n:
            raise ValueError(f"prod_scores 长度 {prods.size} 与特征行数 {n} 不一致")
        if data_list is not None and len(data_list) != n:
            raise ValueError(f"data_list 长度 {len(data_list)} 与特征行数 {n} 不一致")

        base_matrix = np.full((n, len(self.features)), np.nan, dtype=np.float64)
        pos = {name: i for i, name in enumerate(self.features)}
        if "prod" in pos:
            base_matrix[:, pos["prod"]] = prods
        for name, booster in self.boosters.items():
            if name not in pos:
                continue
            try:
                pred = booster.predict(X, num_threads=1)
            except TypeError:
                pred = booster.predict(X)
            base_matrix[:, pos[name]] = np.asarray(pred, dtype=np.float64).reshape(-1)

        if self.ecsa is not None and data_list is not None:
            preds: list[dict[str, float] | None] | None = None
            batch_fn = getattr(self.ecsa, "predict_batch", None)
            if callable(batch_fn):
                try:
                    preds = batch_fn(list(data_list))
                    if preds is None or len(preds) != n:
                        preds = None
                except Exception:  # noqa: BLE001 - 批量路径失败回退逐条
                    preds = None
            if preds is None:
                preds = []
                for data in data_list:
                    if not data:
                        preds.append(None)
                        continue
                    try:
                        preds.append(self.ecsa.predict(data))
                    except Exception:
                        preds.append(None)
            for i, pred in enumerate(preds):
                if not pred:
                    continue
                for key, value in pred.items():
                    j = pos.get(str(key))
                    if j is not None:
                        base_matrix[i, j] = float(value)

        stack_arr, blended_arr = self._postprocess(base_matrix)
        out: list[StackOutcome] = []
        for i in range(n):
            base = {name: float(base_matrix[i, j]) for j, name in enumerate(self.features)}
            if "prod" not in pos:
                base["prod"] = float(prods[i])
            out.append(StackOutcome(stack=float(stack_arr[i]),
                                    blended=float(blended_arr[i]), base=base))
        return out

    # ---------------------------------------------------------------- status
    def describe(self) -> dict[str, Any]:
        return {
            "model": str(self.model_path.name),
            "features": list(self.features),
            "blend_weight": self.blend_weight,
            "boosters": sorted(self.boosters),
            "ecsa": self.ecsa.describe() if self.ecsa is not None else None,
            "val_threshold": self.threshold_stack,
            "trained_at": self.model.get("trained_at"),
        }
