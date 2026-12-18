"""Scan-only BrewTotal package config contract (no models loaded)."""

from __future__ import annotations

from dreamav.config import PROJECT_ROOT, load_config


def test_scanonly_config_disables_non_scan_subsystems() -> None:
    cfg = load_config(PROJECT_ROOT / "packaging" / "config.brewtotal-scanonly.json")

    assert cfg.get("security.backend") == "none"
    assert cfg.get("wesp.enabled") is False
    assert cfg.get("url_feeds.auto_update") is False
    assert cfg.get("sandbox.enabled") is False
    assert cfg.get("cloudmirror.enabled") is False
    assert cfg.get("cloudmirror.auto_submit") is False
    assert cfg.get("removable.auto_scan") is False
    assert cfg.get("logging.security_log_enabled") is False
    assert cfg.get("scan.use_index") is False
    assert cfg.get("cache.enabled") is False
    assert cfg.get("scan.max_file_bytes") == 512 * 1024 * 1024
    assert cfg.get("unpack.max_depth") == 4
    assert cfg.get("vision.enabled") is True
    assert cfg.get("fusion.vision_weight") == 0.25
    assert cfg.get("models.cnn").endswith(".onnx")
    assert cfg.get("vision.model").endswith(".onnx")
    engines = set(cfg.get("engines.enabled"))
    assert "sandbox" not in engines
    assert {"tree", "cnn", "yara", "hashes", "enzyme", "receptor", "vision"} <= engines
