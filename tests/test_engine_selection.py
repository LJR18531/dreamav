"""引擎开关（--engines / config engines.enabled / GUI 复选框）的回归测试。"""
from __future__ import annotations

import pytest

from dreamav.config import load_config
from dreamav.engines import (
    AVAILABLE_ENGINES,
    available_engine_keys,
    default_engine_keys,
    normalize_engine_selection,
)
from dreamav.scan.engine import ScanEngine


def test_available_engines_unique_and_complete():
    keys = available_engine_keys()
    assert len(keys) == len(set(keys))
    for key in ("tree", "cnn", "yara", "hashes", "packers", "enzyme", "knn",
                "openset", "modern", "scripts", "fpguard", "receptor", "vision", "sandbox"):
        assert key in keys
    assert "vision" not in default_engine_keys()
    assert "sandbox" not in default_engine_keys()
    for item in AVAILABLE_ENGINES:
        assert item["key"] and item["display"] and item["note"]


def test_normalize_selection_forms():
    assert normalize_engine_selection("ml") == ["tree", "cnn"]
    assert normalize_engine_selection(["tree", "yara"]) == ["tree", "yara"]
    # 排除项：默认集合减去排除
    picked = set(normalize_engine_selection("-vision,-sandbox"))
    assert picked == set(default_engine_keys())
    # all 包含全部
    assert set(normalize_engine_selection("all")) == set(available_engine_keys())
    # 空/None = 默认
    assert normalize_engine_selection(None) == default_engine_keys()
    assert normalize_engine_selection("") == default_engine_keys()
    # 分隔符兼容
    assert normalize_engine_selection("tree, cnn;yara") == ["tree", "cnn", "yara"]


def test_normalize_selection_rejects_unknown():
    with pytest.raises(ValueError) as excinfo:
        normalize_engine_selection("tree,not-an-engine")
    assert "not-an-engine" in str(excinfo.value)
    assert "tree" in str(excinfo.value)


def test_explicit_selection_overrides_legacy_flags():
    cfg = load_config()
    cfg.set("cache.enabled", False)
    engine = ScanEngine(cfg, engines=["tree", "hashes"], use_cnn=True, use_enzyme=True, use_yara=True)
    try:
        assert engine.enabled_engines == {"tree", "hashes"}
        assert engine.tree is not None
        assert engine.cnn is None
        assert engine.yara is None
        assert engine.enzyme is None
        assert engine.peid is None
        assert "engine_selection" in engine.describe()
        assert engine.describe()["engine_selection"]["enabled"] == ["hashes", "tree"]
    finally:
        pass


def test_legacy_flags_still_work_when_no_selection():
    cfg = load_config()
    # 2026-12-19 生产默认已显式切候选 A；本用例专门验证「无显式选择」时旧开关仍生效
    cfg.set("engines.enabled", None)
    cfg.set("cache.enabled", False)
    engine = ScanEngine(cfg, use_cnn=False, use_yara=False, use_enzyme=False, use_tree=True)
    try:
        assert "tree" in engine.enabled_engines
        assert "cnn" not in engine.enabled_engines
        assert "yara" not in engine.enabled_engines
        assert "enzyme" not in engine.enabled_engines
        assert engine.describe()["engine_selection"]["explicit"] is False
    finally:
        pass
