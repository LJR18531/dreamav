"""审计日志：异步批量、持久化过滤、轮转、关停 flush。"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from dreamav.guard import Guard
from dreamav.guard.audit import AuditLog
from dreamav.scan.verdict import ScanResult, Verdict


def _wait(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    return None


def _lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_async_batch_flush(tmp_path: Path) -> None:
    path = tmp_path / "guard.jsonl"
    log = AuditLog(path, persist_mode="all", queue_size=1024)
    for index in range(120):
        log.emit({"kind": "system", "action": "started", "verdict": "info", "detail": str(index)})
    assert len(log.events(500)) == 120
    assert _wait(lambda: log.status()["log_lines"] >= 120), log.status()
    assert log.status()["log_pending"] == 0
    log.close()
    items = _lines(path)
    assert len(items) == 120
    assert items[0]["detail"] == "0"
    assert items[-1]["detail"] == "119"


def test_important_filter_and_process_noise(tmp_path: Path) -> None:
    path = tmp_path / "guard.jsonl"
    log = AuditLog(path, persist_mode="important")
    log.emit({"kind": "process", "action": "observed", "verdict": "clean", "detail": "chrome"})
    log.emit({"kind": "process", "action": "suspended", "verdict": "malicious", "detail": "bad"})
    log.emit({"kind": "file", "action": "observed", "verdict": "info", "detail": "protected"})
    assert log.events(10)  # 环形缓冲不丢
    assert _wait(lambda: log.status()["log_lines"] >= 2), log.status()
    log.close()
    items = _lines(path)
    assert len(items) == 2
    assert all(item.get("detail") != "chrome" for item in items)
    assert log.status()["log_filtered"] == 1


def test_off_mode(tmp_path: Path) -> None:
    path = tmp_path / "guard.jsonl"
    log = AuditLog(path, persist_mode="off")
    log.emit({"kind": "file", "action": "quarantined", "verdict": "malicious"})
    log.close()
    assert not path.exists()
    assert log.status()["log_mode"] == "off"


def test_threat_observations_persist_in_important_mode(tmp_path: Path) -> None:
    path = tmp_path / "guard.jsonl"
    log = AuditLog(path, persist_mode="important")
    log.emit({"kind": "threat", "action": "observed", "verdict": "high",
              "operation": "remote_write", "detail": "跨进程内存写入"})
    assert _wait(lambda: log.status()["log_lines"] == 1), log.status()
    log.close()
    assert _lines(path)[0]["operation"] == "remote_write"


def test_reopen_refuses_while_old_writer_is_alive(tmp_path: Path, monkeypatch) -> None:
    import threading

    import pytest

    path = tmp_path / "guard.jsonl"
    log = AuditLog(path, persist_mode="all")
    entered = threading.Event()
    release = threading.Event()
    original = log._write_batch

    def blocked(batch):
        entered.set()
        release.wait(5)
        original(batch)

    monkeypatch.setattr(log, "_write_batch", blocked)
    log.emit({"kind": "system", "action": "started", "verdict": "info"})
    assert entered.wait(2)
    assert log.close() is False
    with pytest.raises(RuntimeError, match="仍在退出"):
        log.reopen()
    release.set()
    assert _wait(lambda: log._thread is None)
    log.reopen()
    log.emit({"kind": "system", "action": "started", "verdict": "info", "detail": "again"})
    assert _wait(lambda: log.status()["log_lines"] == 2), log.status()
    assert log.close()


def test_rotation(tmp_path: Path) -> None:
    path = tmp_path / "guard.jsonl"
    log = AuditLog(path, max_bytes=2048, persist_mode="all")
    for index in range(200):
        log.emit({"kind": "system", "action": "started", "verdict": "info",
                  "detail": "x" * 80, "index": index})
    assert _wait(lambda: log.status()["log_lines"] >= 200), log.status()
    log.close()
    assert path.exists()
    assert path.with_suffix(path.suffix + ".1").exists()


def test_guard_stop_flushes(tmp_path: Path) -> None:
    class Fake:
        def scan_bytes(self, data, *, label, detached):
            assert detached
            return ScanResult(label, hashlib.sha256(data).hexdigest(),
                              len(data), Verdict.MALICIOUS, 0.9, reasons=["fake"])

    drop = tmp_path / "drop"
    drop.mkdir()
    guard = Guard({
        "file": True, "autostart": False, "process": False, "registry": False,
        "services": False, "tasks": False, "browser": False, "hardening": "off",
        "self_protection": False, "dirs": [str(drop)], "mode": "protect",
        "baseline_scan": False,
    }, engine_factory=lambda: Fake(), data_dir=tmp_path / "data")
    assert guard.start()["ok"]
    sample = drop / "x.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    assert _wait(lambda: not sample.exists(), timeout=8)
    guard.stop()
    log = guard.status()["audit"]
    path = Path(log["log_path"])
    assert path.exists()
    items = _lines(path)
    assert any(item.get("action") == "quarantined" for item in items)
    assert log["log_lines"] >= 1
