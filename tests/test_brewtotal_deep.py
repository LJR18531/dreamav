"""BrewTotal 极深档配置测试（不加载模型，不执行样本）。"""

from __future__ import annotations

from dreamav.config import PROJECT_ROOT, load_config
from dreamav.protocol.brewtotal import (
    DEEP_ARCHIVE_DEPTH,
    DEEP_ENGINES,
    DEEP_MAX_FILE_MB,
    BrewTotalEngine,
)


def test_platform_enable_heuristics_false_still_forced_true() -> None:
    """用户明确要求：不管平台下发什么，BrewTotal 永远走最深最强扫描档。

    平台传 3 层 / 50MB 仍遵守（安全预算），但 ``enable_heuristics=false`` 不得降档。
    """
    task = {"timeout_ms": 12_000}
    options = {"max_archive_depth": 3, "max_file_size_mb": 50,
               "enable_heuristics": False}
    timeout_ms, max_mb, depth, heuristics = BrewTotalEngine._effective_limits(
        task, options, deep=True
    )
    assert timeout_ms == 12_000
    assert max_mb == 50
    assert depth == 3
    assert heuristics is True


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
    # 除云镜（Receptor）、云镜 Pro（CloudMirror）与外部 sandbox 外，本地引擎全开。
    assert "sandbox" not in cfg.get("engines.enabled")
    assert "receptor" not in cfg.get("engines.enabled")
    assert cfg.get("receptor.enabled") is False
    assert "vision" in cfg.get("engines.enabled")
    assert "cobra" in cfg.get("engines.enabled")
    assert cfg.get("cobra.enabled") is True
    assert set(cfg.get("engines.enabled")) == set(DEEP_ENGINES)
    assert cfg.get("sandbox.enabled") is False
    assert cfg.get("cloudmirror.enabled") is False
    assert cfg.get("cloudmirror.auto_submit") is False
    assert cfg.get("url_feeds.auto_update") is False
    # 平台误报治理：辅助静态启发式 / kNN / 低精度 YARA 只记录证据，不单独抬判定。
    assert cfg.get("heuristics.lift_verdict") is False
    assert cfg.get("knn.lift_verdict") is False
    assert cfg.get("yara.low_precision_lift") is False
    # BrewTotal 固定走 ONNX 资产，避免依赖 torch。
    assert cfg.get("models.cnn") == "malconv.onnx"
    assert cfg.get("vision.model") == "vision/bitremal.onnx"


class _FakeIO:
    def __init__(self) -> None:
        self.notes: list[str] = []
        self.sent: list[dict] = []

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    def send(self, payload: dict) -> None:
        self.sent.append(payload)


class _FakeDeepEngine:
    load_notes: list[str] = []
    enzyme = None

    def __init__(self) -> None:
        self.scanned: list[dict] = []

    def warm_vision(self) -> None:  # pragma: no cover - 线程里空跑
        return None

    def scan_bytes(self, data, *, label, size_hint=None, sha256=None, truncated=False, **_kwargs):
        self.scanned.append({"label": label, "size": len(data)})
        return {"fake": "deep-result", "label": label}


def _patched_engine(monkeypatch, tmp_path):
    import dreamav.protocol.brewtotal as bt
    import dreamav.scan.trusted_signers as ts

    created: dict = {}

    def _fake_scan_engine(config, *args, **kwargs):
        created["config"] = config
        created["args"] = args
        created["kwargs"] = kwargs
        eng = _FakeDeepEngine()
        created["engine"] = eng
        return eng

    monkeypatch.setattr(bt, "ScanEngine", _fake_scan_engine)
    ts.set_disk_cache_enabled(True)
    return bt, ts, created


def test_always_deep_even_if_constructed_with_deep_false_and_platform_false(monkeypatch, tmp_path) -> None:
    """deep=False 构造 + 平台 enable_heuristics=false：仍必须套极深档、加载树/CNN/视觉。"""
    bt, ts, created = _patched_engine(monkeypatch, tmp_path)
    try:
        srv = bt.BrewTotalEngine(
            config_path=str(PROJECT_ROOT / "packaging" / "config.brewtotal-scanonly.json"),
            log_path=tmp_path / "brew.log",
            deep=False,
            stdio=_FakeIO(),
        )
        assert srv.deep is True
        assert srv.initialize() is True
        cfg = created["config"]
        assert list(cfg.get("engines.enabled")) == list(DEEP_ENGINES)
        for name in ("tree", "cnn", "vision"):
            assert name in cfg.get("engines.enabled")
        assert cfg.get("vision.enabled") is True
        assert cfg.get("cache.enabled") is False
        assert ts._DISK_ENABLED is False
        assert not hasattr(srv, "engine_basic")
        assert not hasattr(srv, "_basic_engine")
    finally:
        ts.set_disk_cache_enabled(True)
        ts._reset_disk_cache()


def test_scan_blob_with_heuristics_false_still_uses_deep_engine(monkeypatch, tmp_path) -> None:
    """enable_heuristics=false 的扫描请求不得换到规则/哈希降级引擎。"""
    bt, ts, created = _patched_engine(monkeypatch, tmp_path)
    try:
        srv = bt.BrewTotalEngine(
            config_path=str(PROJECT_ROOT / "packaging" / "config.brewtotal-scanonly.json"),
            log_path=tmp_path / "brew.log",
            stdio=_FakeIO(),
        )
        assert srv.initialize() is True
        out = srv._scan_blob(b"MZ", "x.exe", heuristics=False)
        assert out["result"]["fake"] == "deep-result"
        assert created["engine"].scanned == [{"label": "x.exe", "size": 2}]
        # 平台请求 enable_heuristics=false 时，日志/耗时用的有效标志也被强制为 True。
        _, _, _, heur = srv._effective_limits({}, {"enable_heuristics": False}, deep=srv.deep)
        assert heur is True
    finally:
        ts.set_disk_cache_enabled(True)
        ts._reset_disk_cache()


def test_deep_config_uses_candidate_a_tree_not_stale_stack(tmp_path) -> None:
    """旧版 config.json 不能再把 BrewTotal 带回过时的 stack_v2/ECSA 叠层。"""
    cfg = load_config(PROJECT_ROOT / "packaging" / "config.brewtotal-scanonly.json")
    cfg.set("models.tree", "tree_v20_hdr.txt")
    cfg.set("models.tree_aux", "tree_v28.txt")
    cfg.set("stack.enabled", True)
    BrewTotalEngine._apply_deep_config(cfg)
    assert cfg.get("models.tree") == "leakfree_v1_tree.txt"
    assert cfg.get("models.tree_meta") == "leakfree_v1_tree.meta.json"
    assert cfg.get("models.tree_aux") == ""
    assert cfg.get("models.tree_aux_weight") == 0.0
    assert cfg.get("stack.enabled") is False
    # 冻结包里 unicorn VM 模拟会原生崩溃并退化为每文件 1.5~2s 的一次性 spawn。
    assert cfg.get("unpack.vm_enabled") is False
    # 树模型高度确信安全时跳过视觉/无效拆解，降低普通 PE 的扫描耗时。
    assert cfg.get("fusion.vision_skip_below_tree") == 0.005
    assert cfg.get("unpack.skip_signed_clean_below") == 0.005
