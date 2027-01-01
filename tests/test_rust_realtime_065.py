"""0.65.0 实时热路径回归：直通 C ABI、统计有界与 R0 复扫记录清理。"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from dreamav import rust_core
from dreamav.guard.realtime_engine import RealtimeScanEngine

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Rust 实时防护路径")


def _fake_rust_result(path: Path, *, size: int | None = None) -> dict:
    actual = path.stat().st_size if size is None else int(size)
    return {
        "version": "1.0", "backend": "rust", "path": str(path), "size": actual,
        "sha256": "e" * 64, "is_pe": False, "recommended": "fast_clean",
        "needs_deep_scan": False, "risk_flags": [], "analyzed_prefix_bytes": 4096,
        "fast_path_limit_hit": False, "elapsed_us": 10,
        "pe_infection": {"detected": False}, "strings": {},
    }


def test_direct_realtime_c_abi_avoids_json_call_roundtrip(tmp_path: Path, monkeypatch):
    if not rust_core.available():
        pytest.skip("Rust 核心 DLL 未构建")
    if not rust_core._functions.get("realtime_scan_path"):
        pytest.skip("当前 DLL 未导出直通实时快扫 C ABI")
    target = tmp_path / "sample.exe"
    payload = b"MZ" + b"direct-realtime-c-abi" * 512
    target.write_bytes(payload)

    def forbid_json_call(*_args, **_kwargs):
        raise AssertionError("直通 C ABI 可用时不应再走 JSON call() 往返")

    monkeypatch.setattr(rust_core, "call", forbid_json_call)
    result = rust_core.realtime_scan(target)
    assert result["size"] == len(payload)
    assert result["sha256"] == hashlib.sha256(payload).hexdigest()
    assert result["recommended"] in ("fast_clean", "deep_scan", "malicious")

    import msvcrt

    with open(target, "rb") as handle:
        os_handle = msvcrt.get_osfhandle(handle.fileno())
        by_handle = rust_core.realtime_scan_handle(
            os_handle, target, expected_size=len(payload), max_prefix=8192)
        assert by_handle["size"] == len(payload)
        assert by_handle["sha256"] == result["sha256"]
        assert by_handle["analyzed_prefix_bytes"] == min(8192, len(payload))
        # Rust 只借用句柄，扫描结束后调用方文件游标仍在起点。
        assert handle.read(2) == b"MZ"
        with pytest.raises(rust_core.RustCoreError):
            rust_core.realtime_scan_handle(
                os_handle, target, expected_size=len(payload) + 1)


def test_realtime_scan_falls_back_to_json_when_direct_abi_missing(tmp_path: Path, monkeypatch):
    if not rust_core.available():
        pytest.skip("Rust 核心 DLL 未构建")
    calls: list[tuple[str, dict]] = []
    fake = _fake_rust_result(tmp_path / "sample.exe", size=123)

    def fake_call(op, **fields):
        calls.append((op, fields))
        return dict(fake)

    monkeypatch.setattr(rust_core, "_functions", {
        **rust_core._functions, "realtime_scan_path": None, "realtime_scan_handle": None,
    })
    monkeypatch.setattr(rust_core, "call", fake_call)
    assert rust_core.realtime_scan(tmp_path / "sample.exe", max_prefix=4096)["size"] == 123
    assert rust_core.realtime_scan_handle(
        77, tmp_path / "sample.exe", expected_size=123, max_prefix=4096)["size"] == 123
    assert calls[0] == ("realtime.scan", {"path": str(tmp_path / "sample.exe"), "max_scan_prefix": 4096})
    assert calls[1] == (
        "realtime.scan_handle",
        {"handle": 77, "path": str(tmp_path / "sample.exe"),
         "expected_size": 123, "max_scan_prefix": 4096},
    )


def test_realtime_engine_stats_are_bounded_and_accurate(tmp_path: Path, monkeypatch):
    target = tmp_path / "sample.exe"
    target.write_bytes(b"MZ" + b"x" * 1022)

    def fake_scan(path, **_kwargs):
        return _fake_rust_result(Path(path))

    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan", fake_scan)
    monkeypatch.setattr(rust_core, "realtime_scan_handle", lambda *_a, **_k: fake_scan(target))
    engine = RealtimeScanEngine(lambda: (_ for _ in ()).throw(AssertionError("不应构造完整引擎")),
                                hvm_enabled=False, fast_scan_threshold=16 * 1024 * 1024)
    for _ in range(300):
        result = engine._fast_scan_large(target, target.stat().st_size)
        assert result is not None
    status = engine.status()
    assert status["rust_fast_scans"] == 300
    assert status["rust_fast_clean"] == 300
    assert status["rust_fast_avg_ms"] > 0
    assert status["rust_fast_max_ms"] >= status["rust_fast_avg_ms"]
    # 不再保存每次扫描的历史耗时列表（旧实现长期运行会无限增长）。
    assert not hasattr(engine, "_rust_fast_ms")
    assert not hasattr(engine, "_fast_ms")


def test_broker_prunes_stale_trusted_rescan_records(tmp_path: Path):
    from dreamav.r0.file_broker import FileScanBroker
    from dreamav.trust.store import TrustStore
    from tests.test_r0_file_broker import FakeEngine, FakeFilterClient

    broker = FileScanBroker(
        lambda: FakeEngine(), client=FakeFilterClient(), gate=True,
        trust_store=TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt"),
        audit_path=tmp_path / "r0.jsonl", include_system=True, cache_capacity=4,
    )
    try:
        broker._trusted_rescan_last = {
            (1, i, 10, 100): 0.0 for i in range(1, 4200)
        }
        broker._trusted_rescan_pool = None  # 不实际提交后台复扫
        broker._schedule_trusted_rescan((1, 99999, 10, 100), str(tmp_path / "a.exe"), {})
        assert len(broker._trusted_rescan_last) == 1, broker._trusted_rescan_last
        assert (1, 99999, 10, 100) in broker._trusted_rescan_last
        assert not broker._trusted_rescan_pending
    finally:
        broker.stop()
