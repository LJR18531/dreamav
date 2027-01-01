"""0.59.0 Rust 热路径回归：哈希委托、前缀参数、严格快扫判定与 sidecar 生命周期。"""
from __future__ import annotations

import hashlib
import threading
from pathlib import Path

from dreamav import rust_core
from dreamav.guard.realtime_engine import RealtimeScanEngine
from dreamav.guard.rust_watcher import RustRealtimeSidecar
from dreamav.guard.watchers import FileWatcherManager
from dreamav.r0.file_broker import FileScanBroker
from dreamav.scan.verdict import Verdict


def test_rust_sha256_file_matches_hashlib_and_trust_store(tmp_path: Path):
    target = tmp_path / "中文样本.bin"
    target.write_bytes(bytes(range(256)) * 2000 + b"tail")
    expected = hashlib.sha256(target.read_bytes()).hexdigest()

    assert rust_core.available(), rust_core.load_error()
    assert rust_core.sha256_file_hex(target) == expected

    from dreamav.trust import store as trust_store

    assert trust_store.sha256_file(target) == expected

    # Explicit non-default chunk size and Rust failure keep the Python path.
    assert trust_store.sha256_file(target, chunk=4096) == expected
    original = rust_core.sha256_file_hex
    try:
        rust_core.sha256_file_hex = lambda _path: None
        assert trust_store.sha256_file(target) == expected
    finally:
        rust_core.sha256_file_hex = original


def test_realtime_scan_honors_max_prefix_field(tmp_path: Path):
    target = tmp_path / "prefix.bin"
    data = (b"ABC" * 100_000) + b"\x00" * 4096
    target.write_bytes(data)
    result = rust_core.realtime_scan(target, max_prefix=8192)
    assert result["analyzed_prefix_bytes"] == 8192, result
    assert result["sha256"] == hashlib.sha256(data).hexdigest()


def test_realtime_engine_never_fast_cleans_malicious_without_infection(monkeypatch, tmp_path: Path):
    payload = {
        "version": "1.0",
        "backend": "rust",
        "size": 17 * 1024 * 1024,
        "sha256": "a" * 64,
        "recommended": "malicious",
        "needs_deep_scan": False,
        "risk_flags": ["high_entropy_overlay"],
        "analyzed_prefix_bytes": 4 * 1024 * 1024,
        "fast_path_limit_hit": True,
        "pe_infection": {},
    }
    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan", lambda _path: dict(payload))
    engine = RealtimeScanEngine(lambda: None)
    assert engine._fast_scan_large(tmp_path / "x.exe", payload["size"]) is None
    assert engine._rust_fast_deep == 1
    assert engine._rust_fast_clean == 0
    assert engine._rust_fast_malicious == 0

    payload["recommended"] = "unexpected_state"
    assert engine._fast_scan_large(tmp_path / "x.exe", payload["size"]) is None
    assert engine._rust_fast_deep == 2

    payload["recommended"] = "fast_clean"
    clean = engine._fast_scan_large(tmp_path / "x.exe", payload["size"])
    assert clean is not None and clean.verdict is Verdict.CLEAN
    assert engine._rust_fast_clean == 1


def test_r0_rust_fast_scan_treats_unconfirmed_malicious_as_deep():
    class DummyBroker:
        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._counts = {"rust_fast_scans": 0, "rust_deep_scans": 0,
                            "rust_fast_malicious": 0, "rust_fast_clean": 0,
                            "rust_fast_errors": 0}

    broker = DummyBroker()
    raw = {
        "sha256": "b" * 64, "size": 17 * 1024 * 1024, "recommended": "malicious",
        "needs_deep": False, "flags": ["high_entropy_overlay"], "prefix": 4096,
        "version": "1.0", "infection": {}, "elapsed_ms": 1.0, "fast_path_limit_hit": False,
    }
    entry, deep = FileScanBroker._rust_large_scan(
        broker, "x.exe", "b" * 64, (1, 2, raw["size"], 3), raw=dict(raw))
    assert entry is None and deep is True
    assert broker._counts["rust_fast_clean"] == 0
    assert broker._counts["rust_deep_scans"] == 1

    raw["recommended"] = "fast_clean"
    entry, deep = FileScanBroker._rust_large_scan(
        broker, "x.exe", "b" * 64, (1, 2, raw["size"], 3), raw=dict(raw))
    assert entry is not None and entry["verdict"] == "clean" and deep is False
    assert broker._counts["rust_fast_clean"] == 1


def test_sidecar_stale_reader_and_exit_callback_do_not_kill_new_process(tmp_path: Path):
    class DummyProc:
        def poll(self):
            return 1

    sidecar = RustRealtimeSidecar(tmp_path / "missing.exe", lambda _change: None)
    old_proc, new_proc = DummyProc(), DummyProc()
    sidecar._proc = new_proc
    sidecar._alive = True
    sidecar._stopping = False
    sidecar._error = ""
    # Simulate an old reader thread finishing after a restart took over `_proc`.
    sidecar._mark_dead(old_proc)
    assert sidecar._alive is True
    assert sidecar._proc is new_proc

    mgr = FileWatcherManager(lambda _change: None, threading.Event(), lambda _root, _msg: None)
    old_sidecar, new_sidecar = object(), object()
    mgr._rust_sidecar = new_sidecar
    mgr._on_rust_exit("old sidecar exited", source=old_sidecar)
    assert mgr._rust_fallback == ""
