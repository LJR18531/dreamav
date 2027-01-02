"""Load LightGBM text models without passing Unicode paths to narrow Win32 I/O.

The production tree boosters are numeric LightGBM v4 text models.  Prefer the
Rust evaluator in ``dreamav_core`` so scan workers never import the Python
``lightgbm`` package (which pulls in scikit-learn / SciPy / pandas: ~6s startup
and ~150MB RSS per worker just to add a few hundred trees).  Explanations (SHAP
contributions) and feature importance still lazily construct the native
``lightgbm.Booster`` when actually requested; ordinary scan decisions never pay
that cost.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any


def _load_lightgbm_booster(path: Path) -> Any:
    import lightgbm as lgb

    # Windows builds of LightGBM can fail to open an existing UTF-8 filename.
    # Python opens it with the wide filesystem API. Retain native streaming for
    # ordinary paths so large models do not need an extra in-memory copy.
    name = str(path)
    if os.name == "nt" and (not name.isascii() or len(name) >= 260):
        return lgb.Booster(model_str=path.read_text(encoding="utf-8-sig"))
    return lgb.Booster(model_file=name)


class RustBooster:
    """Duck-typed subset of ``lightgbm.Booster`` backed by the Rust core."""

    backend = "rust"

    def __init__(self, model_path: Path, handle: int, num_features: int, num_trees: int) -> None:
        self.model_path = Path(model_path)
        self._handle = int(handle)
        self._num_features = int(num_features)
        self._num_trees = int(num_trees)
        self._fallback_lock = threading.Lock()
        self._fallback_booster: Any = None

    @classmethod
    def load(cls, path: Path) -> "RustBooster | None":
        if os.environ.get("DREAMAV_DISABLE_RUST_LGBM", "").strip() in {"1", "true", "yes"}:
            return None
        from .. import rust_core

        handle = rust_core.lgbm_load_file(path)
        if not handle:
            return None
        info = rust_core.lgbm_model_info(handle)
        if info is None:
            rust_core.lgbm_free(handle)
            return None
        num_features, num_trees = info
        return cls(path, handle, num_features, num_trees)

    def _fallback(self) -> Any:
        if self._fallback_booster is not None:
            return self._fallback_booster
        with self._fallback_lock:
            if self._fallback_booster is None:
                self._fallback_booster = _load_lightgbm_booster(self.model_path)
        return self._fallback_booster

    # ----------------------------------------------------------- Booster API
    def num_feature(self) -> int:
        return self._num_features

    def num_trees(self) -> int:
        return self._num_trees

    def predict(
        self,
        data: Any,
        num_threads: int | None = None,
        pred_contrib: bool = False,
        **kwargs: Any,
    ) -> Any:
        if pred_contrib:
            if num_threads is not None:
                return self._fallback().predict(data, num_threads=num_threads, pred_contrib=True)
            return self._fallback().predict(data, pred_contrib=True)
        from .. import rust_core

        result = rust_core.lgbm_predict(self._handle, data)
        if result is not None:
            return result
        if num_threads:
            return self._fallback().predict(data, num_threads=num_threads)
        return self._fallback().predict(data, **kwargs)

    def feature_importance(self, importance_type: str = "split") -> Any:
        return self._fallback().feature_importance(importance_type=importance_type)

    def save_model(self, filename: str | Path) -> None:
        self._fallback().save_model(str(filename))

    def __getstate__(self) -> dict[str, Any]:
        return {"model_path": str(self.model_path)}

    def __setstate__(self, state: dict[str, Any]) -> None:
        path = Path(state["model_path"])
        from .. import rust_core

        handle = rust_core.lgbm_load_file(path)
        if not handle:
            raise RuntimeError(f"无法在子进程重新加载树模型: {path}")
        info = rust_core.lgbm_model_info(handle)
        if info is None:
            rust_core.lgbm_free(handle)
            raise RuntimeError(f"无法读取树模型信息: {path}")
        self.model_path = path
        self._handle = int(handle)
        self._num_features, self._num_trees = info
        self._fallback_lock = threading.Lock()
        self._fallback_booster = None

    def __del__(self) -> None:  # pragma: no cover - interpreter shutdown best effort
        handle = getattr(self, "_handle", 0)
        if handle:
            try:
                from .. import rust_core

                rust_core.lgbm_free(handle)
            except Exception:  # noqa: BLE001
                pass
            self._handle = 0


def load_booster(path: Path) -> Any:
    try:
        rust_booster = RustBooster.load(path)
        if rust_booster is not None:
            return rust_booster
    except Exception:  # noqa: BLE001 - any Rust issue falls back to upstream
        pass
    return _load_lightgbm_booster(path)
