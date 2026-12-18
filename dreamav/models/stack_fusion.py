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
        import lightgbm as lgb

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
            boosters[name] = lgb.Booster(model_file=str(models_dir / needed[name]))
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

        z = np.asarray([_logit(base[n]) for n in self.features], dtype=np.float64)
        miss = np.isnan(z)
        if self.missing_count:
            med = self.feature_median
            if med.shape[0] != z.shape[0]:
                med = np.zeros_like(z)
            z = np.where(miss, med, z)
            z = np.concatenate([z, [float(miss.sum())]])
        else:
            z = np.where(np.isnan(z), self.feature_median, z)
        if self.full191_missing:
            idx = self.features.index("full191") if "full191" in self.features else -1
            flag = float(miss[idx]) if 0 <= idx < len(miss) else 0.0
            z = np.concatenate([z, [flag]])
        with np.errstate(divide="ignore", invalid="ignore"):
            z = (z - self.mean) / np.where(np.abs(self.scale) < 1e-12, 1.0, self.scale)
        stack = float(_sigmoid(float(z @ self.coef + self.intercept)))
        w = min(max(self.blend_weight, 0.0), 1.0)
        blended = float(_sigmoid(w * float(_logit(stack)) + (1.0 - w) * float(_logit(base["prod"]))))
        return StackOutcome(stack=stack, blended=blended, base=base)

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
