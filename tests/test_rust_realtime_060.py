"""0.60.0 Rust 热路径回归：单次打开与已验证句柄扫描。"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import pytest

from dreamav import rust_core
from dreamav.guard.realtime_engine import RealtimeScanEngine
from dreamav.guard.scanner import ScanService, ScanTask
from dreamav.scan.verdict import ScanResult, Verdict


def _os_handle(file_obj) -> int:
    import msvcrt

    return int(msvcrt.get_osfhandle(file_obj.fileno()))


@pytest.mark.skipif(os.name != "nt", reason="Windows 句柄扫描")
def test_realtime_scan_handle_matches_path_and_restores_cursor(tmp_path: Path):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "句柄样本.bin"
    data = b"HEADER" + bytes(range(256)) * 2048 + b"TAIL"
    target.write_bytes(data)
    expected = rust_core.realtime_scan(target, max_prefix=8192)
    assert expected["sha256"] == hashlib.sha256(data).hexdigest()

    with open(target, "rb", buffering=0) as f:
        f.read(3)
        assert f.tell() == 3
        handle = _os_handle(f)
        result = rust_core.realtime_scan_handle(
            handle, target, expected_size=len(data), max_prefix=8192)
        assert result["sha256"] == expected["sha256"]
        assert result["size"] == len(data)
        assert result["recommended"] == "fast_clean"
        assert result["analyzed_prefix_bytes"] == 8192
        # Borrowed handle must keep its position and remain readable.
        assert f.tell() == 3
        assert f.read(5) == data[3:8]

        with pytest.raises(rust_core.RustCoreError):
            rust_core.realtime_scan_handle(
                handle, target, expected_size=len(data) + 1)
        assert f.tell() == 8


def test_realtime_engine_prefers_handle_scan_and_falls_back_to_path(monkeypatch, tmp_path: Path):
    calls: list[tuple] = []

    def handle_scan(handle, path, *, expected_size=None, max_prefix=None):
        calls.append(("handle", int(handle), str(path), expected_size, max_prefix))
        return {
            "version": "1.0", "backend": "rust", "size": expected_size,
            "sha256": "e" * 64, "recommended": "fast_clean", "needs_deep_scan": False,
            "risk_flags": [], "analyzed_prefix_bytes": 4096,
            "fast_path_limit_hit": True, "pe_infection": {}, "elapsed_us": 10,
        }

    def path_scan(path, *, max_prefix=None):
        calls.append(("path", str(path), max_prefix))
        return {
            "version": "1.0", "backend": "rust", "size": 20 * 1024 * 1024,
            "sha256": "f" * 64, "recommended": "fast_clean", "needs_deep_scan": False,
            "risk_flags": [], "analyzed_prefix_bytes": 4096,
            "fast_path_limit_hit": True, "pe_infection": {}, "elapsed_us": 12,
        }

    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan_handle", handle_scan)
    monkeypatch.setattr(rust_core, "realtime_scan", path_scan)
    engine = RealtimeScanEngine(lambda: None)
    size = 20 * 1024 * 1024
    result = engine._fast_scan_large(tmp_path / "h.bin", size, handle=1234)
    assert result is not None and result.verdict is Verdict.CLEAN
    assert result.sha256 == "e" * 64
    assert calls == [("handle", 1234, str(tmp_path / "h.bin"), size, None)]

    # Old DLL / handle failure transparently falls back to path-based Rust scan.
    monkeypatch.setattr(rust_core, "realtime_scan_handle",
                        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("old dll")))
    calls.clear()
    result2 = engine._fast_scan_large(tmp_path / "h.bin", size, handle=1234)
    assert result2 is not None and result2.verdict is Verdict.CLEAN
    assert result2.sha256 == "f" * 64
    assert calls == [("path", str(tmp_path / "h.bin"), None)]


@pytest.mark.skipif(os.name != "nt", reason="Windows 句柄扫描")
def test_scan_service_snapshot_scans_pinned_handle_via_rust(tmp_path: Path, monkeypatch):
    assert rust_core.available(), rust_core.load_error()
    target = tmp_path / "large.bin"
    target.write_bytes(b"12345678" * (256 * 1024))
    expected_sha = hashlib.sha256(target.read_bytes()).hexdigest()

    class HandleEngine:
        fast_scan_threshold = 1024

        def __init__(self) -> None:
            self.seen: list[tuple[str, int, int]] = []

        def fast_scan_file(self, path, *, handle=None, size=None):
            assert handle and size == target.stat().st_size
            scanned = rust_core.realtime_scan_handle(handle, path, expected_size=size)
            assert scanned["sha256"] == expected_sha
            self.seen.append((str(path), int(handle), int(size)))
            return ScanResult(str(path), scanned["sha256"], int(size),
                              Verdict.CLEAN, 0.0, reasons=["Rust 句柄快扫"])

        def scan_bytes(self, *_args, **_kwargs):
            raise AssertionError("大文件不应读入 Python bytes")

        def scan_file(self, *_args, **_kwargs):
            raise AssertionError("大文件不应按路径重新打开")

    engine = HandleEngine()
    delivered = []
    service = ScanService(lambda: engine, lambda task, result: delivered.append((task, result)))
    service._engine = engine
    service._engine_ready = True
    monkeypatch.setattr("dreamav.guard.scanner.read_open_file",
                        lambda *_a: (_ for _ in ()).throw(AssertionError("不应调用 read_open_file")))
    task = ScanTask(priority=3, seq=1, path=str(target), kind="file", generation=1,
                    extra={"watch_root": str(target.parent)})
    service._process(task)
    assert len(engine.seen) == 1 and engine.seen[0][0] == str(target)
    assert len(delivered) == 1 and delivered[0][1].verdict is Verdict.CLEAN
    # Service closes its pinned handle after scanning; temporary handle must not leak.
