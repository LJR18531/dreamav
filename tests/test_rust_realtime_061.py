"""0.61.0 Rust 实时防护回归：已验证句柄、Guard/R0 句柄快扫与 sidecar 事件批处理。"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav import rust_core
from dreamav.guard import winapi
from dreamav.guard.realtime_engine import RealtimeScanEngine
from dreamav.guard.rust_watcher import RustRealtimeSidecar
from dreamav.r0.file_broker import FileScanBroker
from dreamav.scan.verdict import ScanResult, Verdict
from dreamav.trust.store import TrustStore

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Rust 实时防护路径")


def _payload(size: int, sha: str = "e" * 64) -> dict:
    return {
        "version": "1.0", "backend": "rust", "size": size, "sha256": sha,
        "recommended": "fast_clean", "needs_deep_scan": False, "risk_flags": [],
        "analyzed_prefix_bytes": min(4096, size), "fast_path_limit_hit": size > 4096,
        "pe_infection": {}, "elapsed_us": 100,
    }


def test_verified_file_rejects_hardlink_and_blocks_writes_while_held(tmp_path: Path):
    target = tmp_path / "target.bin"
    target.write_bytes(b"hello world")
    with winapi.verified_file(target) as (handle, info):
        assert handle > 0
        assert info.size == 11
        with pytest.raises(PermissionError):
            with open(target, "ab"):
                pass
    # After the context closes the file is writable again.
    with open(target, "ab") as stream:
        stream.write(b"!")

    link = tmp_path / "hardlink.bin"
    os.link(target, link)
    with pytest.raises(OSError):
        with winapi.verified_file(link):
            pass


def test_guard_scan_file_uses_verified_handle_for_large_file(tmp_path: Path, monkeypatch):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "large.bin"
    data = b"12345678" * 256  # 2 KiB > threshold below
    target.write_bytes(data)
    calls: list[tuple] = []

    def handle_scan(handle, path, *, expected_size=None, max_prefix=None):
        calls.append((int(handle), str(path), expected_size, max_prefix))
        return _payload(len(data), "a" * 64)

    def forbidden_path_scan(*_args, **_kwargs):
        raise AssertionError("已验证句柄路径不应回退到按路径快扫")

    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan_handle", handle_scan)
    monkeypatch.setattr(rust_core, "realtime_scan", forbidden_path_scan)
    engine = RealtimeScanEngine(
        lambda: (_ for _ in ()).throw(AssertionError("不应构造完整引擎")),
        hvm_enabled=False, fast_scan_threshold=1024)
    result = engine.scan_file(target)
    assert result.verdict is Verdict.CLEAN
    assert result.sha256 == "a" * 64
    assert len(calls) == 1 and calls[0][0] > 0 and calls[0][1] == str(target)
    assert calls[0][2] == len(data)


def test_r0_large_scan_prefers_verified_handle_and_falls_back_for_hardlink(
        tmp_path: Path, monkeypatch):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "r0_large.bin"
    target.write_bytes(b"ABCDEFGH" * 256)
    broker = FileScanBroker(
        lambda: (_ for _ in ()).throw(AssertionError("不应构造完整引擎")),
        trust_store=TrustStore(path=tmp_path / "trust.json", legacy_path=tmp_path / "legacy.txt"),
        audit_path=tmp_path / "audit.jsonl", gate=True, fast_scan_threshold=1024)
    identity = broker._file_identity(str(target))
    calls: list[str] = []

    def handle_scan(handle, path, *, expected_size=None, max_prefix=None):
        calls.append("handle")
        assert int(handle) > 0 and expected_size == len(b"ABCDEFGH" * 256)
        return _payload(len(b"ABCDEFGH" * 256), "b" * 64)

    def path_scan(_path, *, max_prefix=None):
        calls.append("path")
        return _payload(len(b"ABCDEFGH" * 256), "c" * 64)

    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan_handle", handle_scan)
    monkeypatch.setattr(rust_core, "realtime_scan", path_scan)
    raw = broker._run_rust_large_scan(str(target), identity)
    assert raw is not None and raw["sha256"] == "b" * 64 and calls == ["handle"]

    link = tmp_path / "r0_link.bin"
    os.link(target, link)
    calls.clear()
    raw2 = broker._run_rust_large_scan(str(link), broker._file_identity(str(link)))
    assert raw2 is not None and raw2["sha256"] == "c" * 64 and calls == ["path"]


def test_sidecar_events_batch_dispatches_all_items(tmp_path: Path):
    changes = []
    sidecar = RustRealtimeSidecar(tmp_path / "missing.exe", changes.append)
    sidecar._dispatch({"type": "hello", "backend": "rust-rdcw", "version": "1.0",
                       "event_batching": True})
    assert sidecar.event_batching is True
    sidecar._dispatch({
        "type": "events",
        "items": [
            {"type": "event", "root": r"C:\watched", "source": 3, "action": "added",
             "path": r"C:\watched\a.exe", "sensitive": True},
            {"type": "event", "root": r"C:\watched", "source": 3, "action": "modified",
             "path": r"C:\watched\b.txt", "sensitive": False},
            {"type": "burst", "root": r"C:\watched", "source": 3, "action": "burst",
             "path": r"C:\watched\a.exe", "count": 4},
            {"type": "overflow", "root": r"C:\watched", "source": 3},
            "ignored-non-dict",
        ],
    })
    assert [c.action for c in changes] == ["added", "modified", "burst", "overflow"]
    assert changes[0].burst_counted is False
    assert changes[1].burst_counted is True
    assert changes[2].count == 4 and changes[2].burst_counted is True
    assert changes[2].path == r"C:\watched\a.exe"


def test_guard_fast_scan_file_without_handle_uses_verified_file(tmp_path: Path, monkeypatch):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "fast.bin"
    target.write_bytes(b"Z" * 2048)
    calls: list[int] = []

    def handle_scan(handle, path, *, expected_size=None, max_prefix=None):
        calls.append(int(handle))
        return _payload(2048, "d" * 64)

    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan_handle", handle_scan)
    monkeypatch.setattr(rust_core, "realtime_scan",
                        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("不应按路径扫描")))
    engine = RealtimeScanEngine(lambda: None, hvm_enabled=False, fast_scan_threshold=1024)
    result = engine.fast_scan_file(target)
    assert result.verdict is Verdict.CLEAN and result.sha256 == "d" * 64
    assert len(calls) == 1 and calls[0] > 0
    # Direct ScanResult sanity: ScanResult from fake path must keep expected fields.
    assert isinstance(result, ScanResult)
