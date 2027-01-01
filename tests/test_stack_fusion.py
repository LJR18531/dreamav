"""二级 stack 融合层的数学与降级回归测试。"""
from __future__ import annotations

import json
import math

import numpy as np
import pytest

from dreamav.config import load_config
from dreamav.models.stack_fusion import StackFusion, _logit, _sigmoid
from dreamav.scan.engine import ScanEngine


class _FixedBooster:
    def __init__(self, p: float) -> None:
        self.p = p

    def predict(self, X):  # noqa: N803 - lightgbm 兼容签名
        return np.full(len(X), self.p, dtype=np.float64)


def _model(**overrides):
    data = {
        "kind": "logit_stack_blend",
        "features": ["prod", "gbdt", "extra", "deep", "dart"],
        "mean": [0.0] * 5,
        "scale": [1.0] * 5,
        "coef": [1.0, 1.0, 0.0, 0.0, 0.0],
        "intercept": 0.0,
        "blend_weight": 0.5,
        "val_oof": {"threshold_stack": 0.5},
    }
    data.update(overrides)
    return data


def _fusion(model):
    return StackFusion(
        model=model,
        model_path=__import__("pathlib").Path("stack.json"),
        prod_files=("a.txt", "b.txt"),
        boosters={"gbdt": _FixedBooster(0.8), "extra": _FixedBooster(0.1),
                  "deep": _FixedBooster(0.1), "dart": _FixedBooster(0.1),
                  "full191": _FixedBooster(0.2)},
    )


def test_stack_math_matches_manual_formula():
    fusion = _fusion(_model())
    out = fusion.predict(np.zeros(1653, dtype=np.float32), 0.9)
    stack = _sigmoid(_logit(0.9) + _logit(0.8))
    blend = _sigmoid(0.5 * _logit(stack) + 0.5 * _logit(0.9))
    assert out.stack == pytest.approx(stack, abs=1e-9)
    assert out.blended == pytest.approx(blend, abs=1e-9)
    assert out.base["prod"] == pytest.approx(0.9)
    assert out.base["gbdt"] == pytest.approx(0.8)
    assert 0.0 <= out.stack <= 1.0 and 0.0 <= out.blended <= 1.0


def test_stack_identity_when_coef_ignores_other_models():
    fusion = _fusion(_model(coef=[1.0, 0.0, 0.0, 0.0, 0.0]))
    out = fusion.predict(np.zeros(1653, dtype=np.float32), 0.9)
    assert out.stack == pytest.approx(0.9, abs=1e-9)
    assert out.blended == pytest.approx(0.9, abs=1e-9)


def test_stack_handles_zero_scale_without_nan():
    fusion = _fusion(_model(scale=[0.0, 1.0, 1.0, 1.0, 1.0]))
    out = fusion.predict(np.zeros(1653, dtype=np.float32), 0.9)
    assert math.isfinite(out.stack) and math.isfinite(out.blended)


def test_missing_count_path_keeps_scores_finite():
    model = _model(
        features=["prod", "gbdt", "extra", "deep", "dart", "full191"],
        mean=[0.0] * 7, scale=[1.0] * 7,
        coef=[1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        feature_median=[0.0] * 6, missing_count=True,
    )
    fusion = _fusion(model)
    fusion.boosters["full191"] = _FixedBooster(float("nan"))
    out = fusion.predict(np.zeros(1653, dtype=np.float32), 0.9)
    assert math.isfinite(out.stack) and math.isfinite(out.blended)
    assert out.base["full191"] != out.base["full191"]  # NaN input kept in base dict


def test_load_rejects_mismatched_production_trees(tmp_path):
    models = tmp_path
    for name in ("a.txt", "b.txt", "g.txt", "e.txt", "d.txt", "t.txt"):
        (models / name).write_text("", encoding="utf-8")
    (models / "stack.json").write_text(json.dumps({
        "kind": "logit_stack_blend",
        "features": ["prod", "gbdt", "extra", "deep", "dart"],
        "mean": [0.0] * 5, "scale": [1.0] * 5,
        "coef": [1.0] * 5, "intercept": 0.0, "blend_weight": 0.5,
        "prod_blend": [0.9, 0.1],
        "tree_files": {"prod_v20": "a.txt", "prod_v28": "b.txt",
                       "gbdt": "g.txt", "extra": "e.txt", "deep": "d.txt",
                       "dart": "t.txt", "full191": "t.txt"},
    }), encoding="utf-8")

    class _Cfg:
        models_dir = models

        def get(self, key, default=None):
            return {"stack.model": "stack.json", "models.tree": "other.txt",
                    "models.tree_aux": "b.txt", "models.tree_aux_weight": 0.1}.get(key, default)

    with pytest.raises(ValueError, match="models.tree/tree_aux"):
        StackFusion.load(_Cfg())


def test_engine_falls_back_when_stack_model_missing():
    cfg = load_config()
    cfg.set("cache.enabled", False)
    # 与外部 data/config.json 隔离：显式提供存在的辅助树，确保进入 stack 加载分支。
    cfg.set("models.tree_aux", "tree_lgbm.txt")
    cfg.set("models.tree_aux_meta", "tree_lgbm.meta.json")
    cfg.set("stack.enabled", True)
    cfg.set("stack.model", "does-not-exist-stack.json")
    engine = ScanEngine(cfg, engines=["tree"])
    assert engine.tree is not None
    assert engine.stack is None
    assert any("二级融合未加载" in note for note in engine.load_notes)
