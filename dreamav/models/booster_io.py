"""Load LightGBM text models without passing Unicode paths to narrow Win32 I/O."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any


def load_booster(path: Path) -> Any:
    import lightgbm as lgb

    # Windows builds of LightGBM can fail to open an existing UTF-8 filename.
    # Python opens it with the wide filesystem API. Retain native streaming for
    # ordinary paths so large models do not need an extra in-memory copy.
    name = str(path)
    if os.name == "nt" and (not name.isascii() or len(name) >= 260):
        return lgb.Booster(model_str=path.read_text(encoding="utf-8-sig"))
    return lgb.Booster(model_file=name)
