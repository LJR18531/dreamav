"""BrewTotal 极深档配置测试（不加载模型，不执行样本）。"""

from __future__ import annotations

from dreamav.config import load_config
from dreamav.protocol.brewtotal import (
    DEEP_ARCHIVE_DEPTH,
    DEEP_ENGINES,
    DEEP_MAX_FILE_MB,
    BrewTotalEngine,
)


def test_deep_request_honors_platform_limits() -> None:
    """deep 只能设上限，平台传 3 层 / 50MB / 关闭启发式时必须遵守。"""
    task = {"timeout_ms": 12_000}
    options = {"max_archive_depth": 3, "max_file_size_mb": 50,
               "enable_heuristics": False}
    timeout_ms, max_mb, depth, heuristics = BrewTotalEngine._effective_limits(
        task, options, deep=True
    )
    assert timeout_ms == 12_000
    assert max_mb == 50
    assert depth == 3
    assert heuristics is False


def test_deep_request_caps_oversized_platform_limits() -> None:
    options = {"max_archive_depth": 10, "max_file_size_mb": 4096,
               "enable_heuristics": True}
    _, max_mb, depth, heuristics = BrewTotalEngine._effective_limits(
        {}, options, deep=True
    )
    assert max_mb == DEEP_MAX_FILE_MB
    assert depth == DEEP_ARCHIVE_DEPTH
    assert heuristics is True


def test_deep_config_forces_local_deep_profile() -> None:
    cfg = load_config()
    BrewTotalEngine._apply_deep_config(cfg)

    assert cfg.get("scan.use_index") is False
    assert cfg.get("scan.skip_over_bytes") == 0
    assert cfg.get("scan.max_file_bytes") == DEEP_MAX_FILE_MB * 1024 * 1024
    assert cfg.get("scan.timeout_seconds") == 300.0
    assert cfg.get("cache.enabled") is False
    assert cfg.get("unpack.max_depth") == DEEP_ARCHIVE_DEPTH
    assert cfg.get("fusion.vision_weight") == 0.25
    assert cfg.get("vision.enabled") is True
    # 极深档只走本地引擎；云镜/沙箱必须关闭且不在引擎列表里。
    assert "sandbox" not in cfg.get("engines.enabled")
    assert "vision" in cfg.get("engines.enabled")
    assert set(cfg.get("engines.enabled")) == set(DEEP_ENGINES)
    assert cfg.get("sandbox.enabled") is False
    assert cfg.get("cloudmirror.enabled") is False
    assert cfg.get("cloudmirror.auto_submit") is False
    assert cfg.get("url_feeds.auto_update") is False
