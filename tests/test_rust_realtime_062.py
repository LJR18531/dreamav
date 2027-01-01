"""0.62.0 Rust 实时防护回归：Rust 句柄精确读取、Guard 句柄优先与回退。"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav import rust_core
from dreamav.guard import winapi
from dreamav.guard.realtime_engine import RealtimeScanEngine
from dreamav.guard.rust_watcher import RustRealtimeSidecar
from dreamav.guard.scanner import ScanService, ScanTask
from dreamav.scan.verdict import ScanResult, Verdict

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Rust 实时防护路径")


class _BaseEngine:
    def __init__(self) -> None:
        self.bytes_calls: list[tuple] = []
        self.file_calls: list[str] = []

    def scan_bytes(self, data: bytes, label: str = "", detached: bool = False, **_kwargs):
        self.bytes_calls.append((data, label, detached))
        return ScanResult(label, "e" * 64, len(data), Verdict.CLEAN, 0.0, reasons=["fake base"])

    def scan_file(self, path, **_kwargs):
        self.file_calls.append(str(path))
        return ScanResult(str(path), "f" * 64, Path(path).stat().st_size,
                          Verdict.CLEAN, 0.0, reasons=["fake base file"])


def test_rust_read_handle_bytes_exact_roundtrip_and_size_mismatch(tmp_path: Path):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "handle.bin"
    data = b"exact handle bytes" * 64
    target.write_bytes(data)
    with winapi.verified_file(target) as (handle, info):
        assert int(info.size) == len(data)
        assert rust_core.read_handle_bytes(handle, len(data)) == data
        # Expected size mismatch must be rejected without closing caller handle.
        assert rust_core.read_handle_bytes(handle, len(data) - 1) is None
        assert rust_core.read_handle_bytes(handle, len(data) + 1) is None
        assert rust_core.read_handle_bytes(handle, len(data), max_bytes=len(data)) == data
        with pytest.raises(PermissionError):
            with open(target, "ab"):
                pass


def test_read_verified_handle_prefers_rust_and_falls_back(monkeypatch, tmp_path: Path):
    target = tmp_path / "choose.bin"
    data = b"0123456789"
    target.write_bytes(data)
    calls: list[tuple[int, int]] = []

    def rust_read(handle: int, expected_size: int, *, max_bytes=None):
        calls.append((int(handle), int(expected_size)))
        assert max_bytes is None
        return data

    monkeypatch.setattr(rust_core, "read_handle_bytes", rust_read)
    monkeypatch.setattr(winapi, "read_open_file",
                        lambda *_a: (_ for _ in ()).throw(AssertionError("Rust 成功时不应回退 Python")))
    with winapi.verified_file(target) as (handle, info):
        got = winapi.read_verified_handle(handle, info.size)
    assert got == data
    assert len(calls) == 1 and calls[0][1] == len(data) and calls[0][0] > 0

    # Old DLL / Rust failure falls back to the Python stream reader.
    fallback_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(rust_core, "read_handle_bytes", lambda *_a, **_k: None)
    monkeypatch.setattr(winapi, "read_open_file",
                        lambda handle, limit: (fallback_calls.append((int(handle), int(limit))) or data))
    with winapi.verified_file(target) as (handle, info):
        got2 = winapi.read_verified_handle(handle, info.size)
    assert got2 == data
    assert len(fallback_calls) == 1 and fallback_calls[0][1] == len(data)


def test_read_verified_handle_large_uses_single_python_stream(tmp_path: Path, monkeypatch):
    target = tmp_path / "large-read.bin"
    data = b"B" * (winapi._RUST_HANDLE_READ_MAX + 1)
    target.write_bytes(data)
    monkeypatch.setattr(rust_core, "read_handle_bytes",
                        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("大文件不应走 Rust 双拷贝")))
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(winapi, "read_open_file",
                        lambda handle, limit: (calls.append((int(handle), int(limit))) or data))
    with winapi.verified_file(target) as (handle, info):
        got = winapi.read_verified_handle(handle, info.size)
    assert got == data
    assert len(calls) == 1 and calls[0][1] == len(data)


def test_guard_scan_file_small_uses_rust_verified_handle_not_path_read(tmp_path: Path, monkeypatch):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "small.bin"
    data = b"hello verified rust handle"
    target.write_bytes(data)
    seen: dict[str, int] = {}

    def rust_read(handle: int, expected_size: int, *, max_bytes=None):
        seen["handle"] = int(handle)
        seen["size"] = int(expected_size)
        # The verified_file context keeps a share-read handle open, so a write
        # attempt from another open must be rejected while reading.
        with pytest.raises(PermissionError):
            with open(target, "ab"):
                pass
        return data

    def forbidden_path_read(self):
        raise AssertionError("小文件应通过已验证句柄读取，不应走 Path.read_bytes")

    monkeypatch.setattr(rust_core, "read_handle_bytes", rust_read)
    monkeypatch.setattr(Path, "read_bytes", forbidden_path_read)
    base = _BaseEngine()
    engine = RealtimeScanEngine(lambda: base, hvm_enabled=False,
                                fast_scan_threshold=1024 * 1024)
    result = engine.scan_file(target)
    assert result.verdict is Verdict.CLEAN
    assert result.reasons == ["fake base"]
    assert seen.get("size") == len(data)
    assert seen.get("handle", 0) > 0
    assert base.bytes_calls == [(data, str(target), False)]
    assert base.file_calls == []


def test_guard_scan_file_small_falls_back_when_verified_open_rejected(tmp_path: Path, monkeypatch):
    target = tmp_path / "fallback.bin"
    data = b"fallback path"
    target.write_bytes(data)

    def reject_open(_path):
        raise OSError("模拟 hardlink/reparse 拒绝")

    monkeypatch.setattr(winapi, "verified_file", reject_open)
    base = _BaseEngine()
    engine = RealtimeScanEngine(lambda: base, hvm_enabled=False,
                                fast_scan_threshold=1024 * 1024)
    result = engine.scan_file(target)
    assert result.verdict is Verdict.CLEAN
    assert base.bytes_calls == [(data, str(target), False)]
    assert base.file_calls == []


def test_scan_service_snapshot_small_file_uses_rust_handle_read(tmp_path: Path, monkeypatch):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "snapshot-small.bin"
    data = b"snapshot small content"
    target.write_bytes(data)
    seen: list[tuple[int, int]] = []

    def rust_read(handle: int, expected_size: int, *, max_bytes=None):
        seen.append((int(handle), int(expected_size)))
        return data

    class SmallEngine:
        fast_scan_threshold = 1024 * 1024

        def __init__(self) -> None:
            self.bytes_calls: list[tuple] = []

        def scan_bytes(self, payload: bytes, label: str = "", detached: bool = False, **_kwargs):
            self.bytes_calls.append((payload, label, detached))
            return ScanResult(label, "a" * 64, len(payload), Verdict.CLEAN, 0.0, reasons=["snapshot"])

        def scan_file(self, *_a, **_k):
            raise AssertionError("小文件不应按路径重新打开")

    engine = SmallEngine()
    delivered: list[tuple[ScanTask, ScanResult]] = []
    service = ScanService(lambda: engine, lambda task, result: delivered.append((task, result)))
    service._engine = engine
    service._engine_ready = True
    monkeypatch.setattr(rust_core, "read_handle_bytes", rust_read)
    monkeypatch.setattr("dreamav.guard.scanner.read_open_file",
                        lambda *_a: (_ for _ in ()).throw(AssertionError("不应回退 Python read_open_file")))
    task = ScanTask(priority=3, seq=1, path=str(target), kind="file", generation=1,
                    extra={"watch_root": str(target.parent)})
    service._process(task)
    assert seen and seen[0][1] == len(data) and seen[0][0] > 0
    assert engine.bytes_calls == [(data, str(target), True)]
    assert len(delivered) == 1 and delivered[0][1].verdict is Verdict.CLEAN


def test_sidecar_status_reports_event_batching(tmp_path: Path):
    sidecar = RustRealtimeSidecar(tmp_path / "missing.exe", lambda _change: None)
    sidecar._dispatch({"type": "hello", "backend": "rust-rdcw", "version": "1.0",
                       "event_batching": True})
    status = sidecar.status()
    assert status["alive"] is False
    assert status["event_batching"] is True
