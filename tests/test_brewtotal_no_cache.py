# -*- coding: utf-8 -*-
"""BrewTotal 平台版不用扫描缓存。

BrewTotal 版要求：包内不带 ``data/cache``，运行时也不读、不写任何扫描缓存：
- 内存结果 LRU（``ScanEngine._cache``）——同文件重复扫描必须真的重算；
- verdict 磁盘缓存（``data/cache/verdicts.jsonl``）——``cache.enabled=false`` 时不初始化；
- 签名校验磁盘缓存（``data/cache/signature_cache.json``）——BrewTotalEngine.initialize()
  用进程级开关关闭（不读不写、不落盘）；
- Enzyme 解包临时目录——不用缓存时落系统临时目录，不在包内造 ``data/cache``。
"""
from __future__ import annotations

from dreamav.config import PROJECT_ROOT, Config, load_config
from dreamav.protocol.brewtotal import BrewTotalEngine


def test_deep_config_turns_cache_off() -> None:
    cfg = load_config()
    BrewTotalEngine._apply_deep_config(cfg)
    assert cfg.get("cache.enabled") is False


def test_engine_with_cache_disabled_skips_memory_and_verdict_cache(tmp_path, monkeypatch) -> None:
    import dreamav.config as config_mod
    import dreamav.scan.engine as engine_mod

    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(config_mod, "CACHE_DIR", cache_dir)
    monkeypatch.setattr(engine_mod, "CACHE_DIR", cache_dir)

    cfg = Config()
    cfg.set("cache.enabled", False)
    engine = engine_mod.ScanEngine(cfg, engines=["hashes", "yara"])
    assert engine._cache_enabled is False
    assert engine.verdict_cache is None

    # 同内容扫两次：不得命中内存缓存，也不得留下 data/cache。
    sample = tmp_path / "sample.bin"
    payload = b"MZ" + b"\x00" * 128
    sample.write_bytes(payload)
    r1 = engine.scan_bytes(payload, label=str(sample))
    r2 = engine.scan_bytes(payload, label=str(sample))
    assert r1.cached is False
    assert r2.cached is False
    assert len(engine._cache) == 0
    assert engine.stats["cached"] == 0
    assert not cache_dir.exists()


def test_engine_with_cache_enabled_still_uses_memory_cache(tmp_path, monkeypatch) -> None:
    """反向对照：完整产品默认 cache.enabled=true 时内存缓存照常生效。"""
    import dreamav.config as config_mod
    import dreamav.scan.engine as engine_mod
    import dreamav.scan.trusted_signers as ts

    monkeypatch.setattr(config_mod, "CACHE_DIR", tmp_path / "cache_on")
    monkeypatch.setattr(engine_mod, "CACHE_DIR", tmp_path / "cache_on")

    cfg = Config()
    cfg.set("cache.enabled", True)
    cfg.set("cache.path", str(tmp_path / "verdicts.jsonl"))
    try:
        engine = engine_mod.ScanEngine(cfg, engines=["hashes", "yara"])
        assert engine._cache_enabled is True
        payload = b"MZ" + b"\x00" * 128
        r1 = engine.scan_bytes(payload, label="memory://a.bin", detached=True)
        r2 = engine.scan_bytes(payload, label="memory://a.bin", detached=True)
        assert r1.cached is False
        assert r2.cached is True
    finally:
        ts._reset_disk_cache()


def test_signature_disk_cache_switch_blocks_reads_and_writes(tmp_path, monkeypatch) -> None:
    import dreamav.config as config_mod
    import dreamav.scan.trusted_signers as ts

    cache_dir = tmp_path / "cache_sig"
    monkeypatch.setattr(config_mod, "CACHE_DIR", cache_dir)
    sample = tmp_path / "signed.bin"
    sample.write_bytes(b"MZ")

    ts.set_disk_cache_enabled(True)
    ts._reset_disk_cache(path=cache_dir / "signature_cache.json")
    try:
        ts.set_disk_cache_enabled(False)
        assert ts._DISK_ENABLED is False
        assert ts.cache_stats()["disk_cache_enabled"] is False

        ts._disk_put(str(sample), "chain", True)   # 不记录
        assert ts._DISK_CACHE == {}
        ts._flush_disk_cache()                     # 不落盘
        assert not cache_dir.exists()
        assert ts._disk_get(str(sample), "chain") is None
        assert not cache_dir.exists()
    finally:
        ts.set_disk_cache_enabled(True)
        ts._reset_disk_cache()


def test_brewtotal_initialize_disables_all_scan_caches(tmp_path, monkeypatch) -> None:
    """BrewTotalEngine.initialize() 必须把 cache.enabled 置 false 并关掉签名磁盘缓存。"""
    import dreamav.protocol.brewtotal as bt
    import dreamav.scan.trusted_signers as ts

    class _FakeIO:
        def __init__(self) -> None:
            self.notes: list[str] = []
            self.sent: list[dict] = []

        def note(self, msg: str) -> None:
            self.notes.append(msg)

        def send(self, payload: dict) -> None:
            self.sent.append(payload)

    class _FakeEngine:
        load_notes: list[str] = []
        enzyme = None

        def warm_vision(self) -> None:  # pragma: no cover - 线程里空跑
            return None

    created: dict = {}

    def _fake_scan_engine(config, *args, **kwargs):
        created["config"] = config
        return _FakeEngine()

    monkeypatch.setattr(bt, "ScanEngine", _fake_scan_engine)
    ts.set_disk_cache_enabled(True)
    try:
        srv = bt.BrewTotalEngine(
            config_path=str(PROJECT_ROOT / "packaging" / "config.brewtotal-scanonly.json"),
            log_path=tmp_path / "brew.log",
            stdio=_FakeIO(),
        )
        assert srv.initialize() is True
        assert created["config"].get("cache.enabled") is False
        assert ts._DISK_ENABLED is False
        assert srv.io.sent and srv.io.sent[0]["engine_status"]["code"] == "SUCCESS"
    finally:
        ts.set_disk_cache_enabled(True)
        ts._reset_disk_cache()