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
    # 平台版只保留本地扫描：云镜（Receptor）/云镜 Pro（CloudMirror）不启用，烛龙/烛鉴/视觉全开。
    assert "receptor" not in engines
    assert cfg.get("receptor.enabled") is False
    assert "cobra" in engines
    assert cfg.get("cobra.enabled") is True
    assert {"tree", "cnn", "yara", "hashes", "enzyme", "packers", "cobra", "vision"} <= engines


def test_scanonly_spec_ships_cobra_and_intel() -> None:
    """全引擎包必须打包烛龙、烛鉴情报库运行期数据，且仍排除 Receptor/CloudMirror。"""
    spec = (PROJECT_ROOT / "packaging" / "dreamav_brewtotal_scanonly.spec").read_text(
        encoding="utf-8"
    )
    hidden = spec.split("hiddenimports = [", 1)[1].split("]", 1)[0]
    for module in (
        "dreamav.cobra", "dreamav.cobra.dispatcher", "dreamav.cobra.dna",
        "dreamav.cobra.hvm", "dreamav.cobra.pe_infection", "dreamav.intel.store",
    ):
        assert f'"{module}"' in hidden
    assert '"dreamav_intel.sqlite3"' in spec and '"data/intel"' in spec
    assert "dreamav.cloudmirror" in spec  # 仍在 excludes
    assert "dreamav.scan.receptor" in spec  # 仍在 excludes


def test_scanonly_spec_ships_sams_and_drops_receptor() -> None:
    """scan-only 包要带 Anvil-SAMS（DLL + MINT 许可），且不打包 Receptor 模块。"""
    spec = (PROJECT_ROOT / "packaging" / "dreamav_brewtotal_scanonly.spec").read_text(
        encoding="utf-8"
    )
    assert 'datas.append((str(sams_dir), "tools/anvil-sams"))' in spec
    assert '"third_party/anvil-sams"' in spec
    assert '"dreamav.scan.receptor"' in spec  # 出现在 excludes 里
    assert '"dreamav.scan.cache"' in spec  # 扫描缓存模块同样不打包
    # hiddenimports 段里不能再有 receptor / receptor_worker
    hidden = spec.split("hiddenimports = [", 1)[1].split("]", 1)[0]
    assert "receptor" not in hidden
