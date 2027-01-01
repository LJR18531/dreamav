"""0.58.0 Rust 实时文件防护：接入、回退、单次读取与原生 sidecar 回归测试。"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from pathlib import Path

import pytest

from dreamav.guard.realtime_engine import RealtimeScanEngine
from dreamav.guard.scanner import ScanService, ScanTask
from dreamav.r0 import file_broker as file_broker_mod
from dreamav.r0.file_broker import FileScanBroker
from dreamav.r0.filter_client import DECISION_ALLOW, DECISION_BLOCK
from dreamav.scan.verdict import ScanResult, Verdict
from dreamav.trust.store import TrustStore

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Rust 实时防护路径")


class _FakeClient:
    connected = True

    def __init__(self) -> None:
        self.replies: list[tuple[int, int, int]] = []

    def reply_scan(self, message_id: int, request_id: int, decision: int) -> None:
        self.replies.append((message_id, request_id, decision))


@pytest.fixture()
def large_file(tmp_path: Path) -> Path:
    path = tmp_path / "large_payload.exe"
    size = 17 * 1024 * 1024
    with open(path, "wb") as handle:
        handle.write(b"MZ" + b"\x00" * 4094)
        handle.write(b"\x00" * (size - 4096))
    return path


def _event(path: Path) -> dict:
    return {"path": str(path), "native_path": str(path), "process_id": 4321,
            "process_path": r"C:\Windows\explorer.exe", "operation": "create"}


def _new_broker(tmp_path: Path, factory, *, threshold: int = 16 * 1024 * 1024):
    trust = TrustStore(path=tmp_path / "trust.json", legacy_path=tmp_path / "legacy.txt")
    client = _FakeClient()
    broker = FileScanBroker(
        factory, client=client, trust_store=trust, audit_path=tmp_path / "audit.jsonl",
        gate=True, fast_scan_threshold=threshold,
    )
    return broker, client


def _rust_result(path: Path, *, sha: str, recommended: str = "fast_clean",
                 needs_deep: bool = False, infection: dict | None = None,
                 flags: list[str] | None = None) -> dict:
    return {
        "version": "1.0", "analysis_version": 1, "backend": "rust", "path": str(path),
        "size": path.stat().st_size, "sha256": sha, "is_pe": True,
        "recommended": recommended, "needs_deep_scan": needs_deep,
        "risk_flags": flags or [], "analyzed_prefix_bytes": 4 * 1024 * 1024,
        "fast_path_limit_hit": True, "elapsed_us": 1234,
        "pe_infection": infection or {"detected": False},
    }


def test_r0_rust_fast_gate_single_read_and_cache(tmp_path: Path, large_file: Path, monkeypatch):
    from dreamav import rust_core

    if not rust_core.available():
        pytest.skip("Rust 核心 DLL 未构建")

    def forbid_python_hash(_path):
        raise AssertionError("Rust 大文件快扫完成后不应再调用 Python sha256_file")

    def forbid_engine():
        raise AssertionError("Rust 快路径不应构造完整 Python ScanEngine")

    monkeypatch.setattr(file_broker_mod, "sha256_file", forbid_python_hash)
    broker, client = _new_broker(tmp_path, forbid_engine)
    started = time.perf_counter()
    entry = broker.handle_scan_request(1, _event(large_file))
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    expected_sha = hashlib.sha256(large_file.read_bytes()).hexdigest()
    assert entry["decision"] == "allow" and entry["verdict"] == "clean"
    assert entry["fast_path"] == "rust-realtime"
    assert entry["verdict_source"] == "rust-realtime-fast-clean"
    assert entry["sha256"] == expected_sha
    assert entry["size"] == large_file.stat().st_size
    assert entry["analyzed_prefix_bytes"] == 4 * 1024 * 1024
    assert elapsed_ms < 5000.0
    counts = broker.status()["counts"]
    assert counts["rust_fast_scans"] == 1 and counts["rust_fast_clean"] == 1
    assert counts["errors"] == 0
    cached = broker.handle_scan_request(2, _event(large_file))
    assert cached["cache_hit"] is True and cached["decision"] == "allow"
    assert broker.status()["counts"]["rust_fast_scans"] == 1
    assert [reply[2] for reply in client.replies] == [DECISION_ALLOW, DECISION_ALLOW]


def test_r0_rust_fast_scan_malicious_blocks_without_full_engine(
        tmp_path: Path, large_file: Path, monkeypatch):
    from dreamav import rust_core

    sha = "a" * 64

    def fake_scan(_path):
        return _rust_result(
            large_file, sha=sha, recommended="malicious", needs_deep=True,
            infection={"detected": True, "variant": "D", "reason": "资源节尾部高熵载荷"},
            flags=["pe_infection_resource_payload"],
        )

    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan", fake_scan)
    monkeypatch.setattr(
        rust_core, "realtime_scan_handle",
        lambda *_args, **_kwargs: fake_scan(large_file))

    def forbid_engine():
        raise AssertionError("感染命中应直接阻断，不应构造完整引擎")

    broker, client = _new_broker(tmp_path, forbid_engine)
    entry = broker.handle_scan_request(7, _event(large_file))
    assert entry["decision"] == "block" and entry["verdict"] == "malicious"
    assert entry["fast_path"] == "rust-realtime"
    assert entry["verdict_source"] == "rust-realtime-quick"
    assert any("变种 D" in reason for reason in entry["reasons"])
    counts = broker.status()["counts"]
    assert counts["rust_fast_malicious"] == 1 and counts["blocked"] == 1
    assert client.replies == [(7, 0, DECISION_BLOCK)]


def test_r0_rust_deep_scan_and_error_fall_back_to_full_engine(
        tmp_path: Path, large_file: Path, monkeypatch):
    from dreamav import rust_core

    size = large_file.stat().st_size
    sha = "b" * 64
    calls = {"engine": 0}

    class FakeEngine:
        def scan_file(self, path):
            calls["engine"] += 1
            return ScanResult(str(path), sha, size, Verdict.CLEAN, 0.0, reasons=["全量引擎"])

    monkeypatch.setattr(rust_core, "available", lambda: True)
    monkeypatch.setattr(rust_core, "realtime_scan", lambda _path: _rust_result(
        large_file, sha=sha, recommended="deep_scan", needs_deep=True,
        flags=["writable_exec_high_entropy_section"]))
    monkeypatch.setattr(
        rust_core, "realtime_scan_handle", lambda *_args, **_kwargs: _rust_result(
            large_file, sha=sha, recommended="deep_scan", needs_deep=True,
            flags=["writable_exec_high_entropy_section"]))
    broker, _ = _new_broker(tmp_path, lambda: FakeEngine())
    entry = broker.handle_scan_request(1, _event(large_file))
    assert entry["decision"] == "allow" and entry["verdict"] == "clean"
    assert "fast_path" not in entry
    assert entry["reasons"] == ["全量引擎"]
    assert calls["engine"] == 1
    assert broker.status()["counts"]["rust_deep_scans"] == 1

    calls["engine"] = 0

    def broken_scan(_path):
        raise RuntimeError("模拟 Rust 快扫异常")

    monkeypatch.setattr(rust_core, "realtime_scan", broken_scan)
    monkeypatch.setattr(rust_core, "realtime_scan_handle", broken_scan)
    fallback_dir = tmp_path / "fallback"
    fallback_dir.mkdir()
    real_sha = hashlib.sha256(large_file.read_bytes()).hexdigest()

    class ShaEngine(FakeEngine):
        def scan_file(self, path):
            calls["engine"] += 1
            return ScanResult(str(path), real_sha, size, Verdict.CLEAN, 0.0, reasons=["回退引擎"])

    broker2, _ = _new_broker(fallback_dir, lambda: ShaEngine())
    entry2 = broker2.handle_scan_request(2, _event(large_file))
    assert entry2["decision"] == "allow" and entry2["verdict"] == "clean"
    assert entry2["reasons"] == ["回退引擎"]
    assert calls["engine"] == 1
    assert broker2.status()["counts"]["rust_fast_errors"] == 1


def test_realtime_engine_fast_clean_and_malicious_without_full_engine(
        tmp_path: Path, large_file: Path, monkeypatch):
    from dreamav import rust_core

    if not rust_core.available():
        pytest.skip("Rust 核心 DLL 未构建")

    def forbid_factory():
        raise AssertionError("大文件快扫不应构造完整引擎")

    engine = RealtimeScanEngine(forbid_factory, hvm_enabled=False,
                                fast_scan_threshold=16 * 1024 * 1024)
    result = engine.scan_file(large_file)
    assert result.verdict is Verdict.CLEAN
    runtime = (result.factors or {}).get("realtime") or {}
    assert runtime.get("fast_path") == "rust_fast_clean"
    assert result.sha256 == hashlib.sha256(large_file.read_bytes()).hexdigest()
    assert result.analyzed_bytes == 4 * 1024 * 1024
    status = engine.status()
    assert status["rust_fast_scans"] == 1 and status["rust_fast_clean"] == 1

    sha = "c" * 64
    fake_malicious = lambda *_args, **_kwargs: _rust_result(
        large_file, sha=sha, recommended="malicious", needs_deep=True,
        infection={"detected": True, "variant": "D", "reason": "资源节载荷"},
        flags=["pe_infection_resource_payload"])
    monkeypatch.setattr(rust_core, "realtime_scan", fake_malicious)
    monkeypatch.setattr(rust_core, "realtime_scan_handle", fake_malicious)
    engine2 = RealtimeScanEngine(forbid_factory, hvm_enabled=False,
                                 fast_scan_threshold=16 * 1024 * 1024)
    bad = engine2.scan_file(large_file)
    assert bad.verdict is Verdict.MALICIOUS
    info = (bad.factors or {}).get("realtime") or {}
    assert info.get("fast_path") == "rust_fast_scan"
    assert info.get("repair_available") is False
    assert any("变种 D" in reason for reason in bad.reasons)


def test_scan_service_snapshot_avoids_python_full_file_read(tmp_path: Path, large_file: Path, monkeypatch):
    from dreamav.guard import scanner as scanner_mod

    class FakeEngine:
        fast_scan_threshold = 1024

        def __init__(self) -> None:
            self.fast_calls: list[str] = []
            self.bytes_calls = 0

        def fast_scan_file(self, path):
            self.fast_calls.append(str(path))
            return ScanResult(str(path), "d" * 64, Path(path).stat().st_size,
                              Verdict.CLEAN, 0.0, reasons=["Rust 快扫"])

        def scan_bytes(self, *_args, **_kwargs):
            self.bytes_calls += 1
            raise AssertionError("大文件不应走 Python bytes 扫描")

        def scan_file(self, *_args, **_kwargs):
            raise AssertionError("快照路径应直接调用 fast_scan_file")

    engine = FakeEngine()
    delivered = []
    service = ScanService(lambda: engine, lambda task, result: delivered.append((task, result)))
    service._engine = engine
    service._engine_ready = True

    def forbid_read(_handle, _size):
        raise AssertionError("快照路径不应调用 read_open_file 读取大文件")

    monkeypatch.setattr(scanner_mod, "read_open_file", forbid_read)
    task = ScanTask(priority=3, seq=1, path=str(large_file), kind="file", generation=1,
                    extra={"watch_root": str(large_file.parent)})
    service._process(task)
    assert engine.fast_calls == [str(large_file)]
    assert engine.bytes_calls == 0
    assert len(delivered) == 1 and delivered[0][1].verdict is Verdict.CLEAN


def _wait_until(predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.03)
    return False


def _watcher_manager(tmp_path: Path, policy: dict):
    from dreamav.guard.watchers import FileWatcherManager

    changes = []
    errors = []
    lock = threading.Lock()

    def on_change(change):
        with lock:
            changes.append(change)

    stop = threading.Event()
    mgr = FileWatcherManager(on_change, stop, lambda root, message: errors.append((root, message)))
    mgr.configure([(str(tmp_path), True)], policy=policy)
    mgr.start()
    return mgr, stop, changes, errors, lock


def test_rust_sidecar_event_pipeline_filters_noise(tmp_path: Path):
    from dreamav import rust_core

    if rust_core.realtime_watcher_path() is None:
        pytest.skip("未找到 dreamav-realtime sidecar")
    policy = {"debounce_ms": 25, "stable_age_ms": 25, "ransomware_threshold": 1000,
              "max_file_bytes": 64 * 1024 * 1024}
    mgr, stop, changes, errors, lock = _watcher_manager(tmp_path, policy)
    try:
        status = mgr.status()
        assert status["backend"] == "rust-rdcw", status
        assert all(root["backend"] == "rust" for root in status["roots"]), status
        for index in range(20):
            (tmp_path / f"noise_{index}.log").write_text("x", encoding="utf-8")
            (tmp_path / f"temp_{index}.tmp").write_text("x", encoding="utf-8")
        target = tmp_path / "report.txt"
        target.write_text("hello", encoding="utf-8")
        assert _wait_until(lambda: any(c.path.lower().endswith("report.txt") for c in changes)), changes
        with lock:
            snapshot = list(changes)
        assert snapshot and all(c.path.lower().endswith(".txt") for c in snapshot), snapshot
        assert not any("noise_" in c.path or "temp_" in c.path for c in snapshot)
        final = mgr.status()
        rust = final["rust"]
        counts = rust["counts"]
        assert rust["backend"] == "rust-rdcw"
        assert counts["raw_events"] >= 42, counts
        assert counts["ignored_ext"] >= 40, counts
        assert counts["emitted_events"] <= 2, counts
        assert rust["rust_handled_share"] >= 0.9, rust
        assert rust["python_event_share"] <= 0.1, rust
        assert not errors, errors
    finally:
        stop.set()
        assert mgr.stop() is True


def test_rust_sidecar_burst_event_reaches_python(tmp_path: Path):
    from dreamav import rust_core

    if rust_core.realtime_watcher_path() is None:
        pytest.skip("未找到 dreamav-realtime sidecar")
    policy = {"debounce_ms": 25, "stable_age_ms": 25, "ransomware_threshold": 3,
              "ransomware_window_ms": 5000, "ransomware_cooldown_ms": 60000,
              "max_file_bytes": 64 * 1024 * 1024}
    mgr, stop, changes, errors, lock = _watcher_manager(tmp_path, policy)
    try:
        for name in ("a.txt", "b.txt", "c.txt"):
            (tmp_path / name).write_text("x", encoding="utf-8")
        assert _wait_until(lambda: any(c.action == "burst" for c in changes)), changes
        with lock:
            bursts = [c for c in changes if c.action == "burst"]
        assert bursts and bursts[0].count >= 3 and bursts[0].burst_counted is True
        assert bursts[0].path.lower().endswith(".txt")
        assert not errors, errors
    finally:
        stop.set()
        assert mgr.stop() is True