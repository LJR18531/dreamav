"""0.86.0 回归：扫描提权、文件调度精确唤醒与外部事件竞态修复。"""
from __future__ import annotations

import os
import queue
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.guard.api_defense import detector_catalog
from dreamav.guard.core import URGENT_SCAN_PRIORITY, Guard, _urgent_scan_priority
from dreamav.guard.scanner import ScanService, ScanTask
from dreamav.guard.winapi import norm_path


def test_urgent_scan_priority_for_high_risk_executables():
    assert _urgent_scan_priority(r"C:\Users\me\Downloads\dropper.exe", {}) == URGENT_SCAN_PRIORITY
    assert _urgent_scan_priority(r"C:\Windows\Temp\evil.scr", {}) == URGENT_SCAN_PRIORITY
    assert _urgent_scan_priority(r"C:\Users\me\AppData\Local\Temp\x.dll", {}) == URGENT_SCAN_PRIORITY
    assert _urgent_scan_priority(r"C:\ProgramData\X\Startup\run.vbs", {}) == URGENT_SCAN_PRIORITY
    assert _urgent_scan_priority(r"C:\Users\Public\Desktop\pay.js", {}) == URGENT_SCAN_PRIORITY
    # 下载/U 盘/Web 来源由 heuristic_source 直接判定，即使不在高风险目录。
    assert _urgent_scan_priority(r"D:\work\a.exe", {"heuristic_source": "download"}) == URGENT_SCAN_PRIORITY
    assert _urgent_scan_priority(r"D:\work\a.exe", {"heuristic_source": "usb"}) == URGENT_SCAN_PRIORITY
    # 普通目录的 PE 或高风险目录的文档不抢占优先级。
    assert _urgent_scan_priority(r"E:\project\bin\app.exe", {}) is None
    assert _urgent_scan_priority(r"C:\Users\me\Downloads\readme.txt", {}) is None
    assert _urgent_scan_priority(r"C:\Users\me\Downloads\notes.pdf", {}) is None
    # 已显式指定优先级时不覆盖。
    assert _urgent_scan_priority(
        r"C:\Users\me\Downloads\dropper.exe", {"scan_priority": 4}) is None


def test_scan_service_honors_priority_override(tmp_path: Path):
    service = ScanService(lambda: None, lambda task, result: None)
    normal = tmp_path / "normal.exe"
    urgent = tmp_path / "urgent.exe"
    bad = tmp_path / "bad.exe"
    assert service.submit(normal, "file", {"generation": 1}, generation=1) is True
    assert service.submit(urgent, "file", {"scan_priority": URGENT_SCAN_PRIORITY}, generation=1) is True
    assert service.submit(bad, "file", {"scan_priority": "not-a-number"}, generation=1) is True
    first = service._queue.get_nowait()
    second = service._queue.get_nowait()
    third = service._queue.get_nowait()
    assert isinstance(first, ScanTask) and first.path == str(urgent)
    assert first.priority == URGENT_SCAN_PRIORITY
    assert second.path == str(normal) and second.priority == 3
    assert third.path == str(bad) and third.priority == 3
    assert service.queue_depth == 0


def _loop_host(drained: list[float], drained_event: threading.Event):
    host = object.__new__(Guard)
    host._stop = threading.Event()
    host._reconfig_lock = threading.RLock()
    host._pending_files = {}
    host._pending_external = {}
    host._file_queue = queue.Queue(16)
    host._handle_file_change = lambda *args, **kwargs: None
    host._note_error = lambda *args, **kwargs: None

    def drain_files() -> None:
        drained.append(time.monotonic())
        host._pending_files.clear()
        now = time.monotonic()
        for key in [key for key, item in host._pending_external.items() if item.ready <= now]:
            host._pending_external.pop(key, None)
        if not host._pending_external:
            drained_event.set()

    host._drain_pending_files = drain_files
    host._drain_pending_external = lambda: None
    return host


def test_file_loop_external_wake_is_immediate():
    drained: list[float] = []
    event = threading.Event()
    host = _loop_host(drained, event)
    thread = threading.Thread(target=host._file_loop, daemon=True)
    thread.start()
    try:
        time.sleep(0.03)  # 让调度线程进入 queue.get 等待
        event.clear()
        t0 = time.monotonic()
        with host._reconfig_lock:
            host._pending_external["external"] = SimpleNamespace(ready=t0)
            host._wake_file_loop()
        assert event.wait(0.15), "外部排入待扫描文件后必须立即唤醒调度线程"
        assert drained and drained[-1] - t0 < 0.1
    finally:
        host._stop.set()
        host._wake_file_loop()
        thread.join(timeout=1.0)
    assert not thread.is_alive()


def test_file_loop_wakes_at_pending_deadline_not_poll_timeout():
    drained: list[float] = []
    event = threading.Event()
    host = _loop_host(drained, event)
    thread = threading.Thread(target=host._file_loop, daemon=True)
    thread.start()
    try:
        time.sleep(0.03)
        event.clear()
        t0 = time.monotonic()
        with host._reconfig_lock:
            host._pending_external["delayed"] = SimpleNamespace(ready=t0 + 0.07)
            host._wake_file_loop()
        assert event.wait(0.25)
        elapsed = drained[-1] - t0
        assert 0.06 <= elapsed < 0.16, f"应按待扫描截止时间唤醒，实际 {elapsed:.3f}s"
    finally:
        host._stop.set()
        host._wake_file_loop()
        thread.join(timeout=1.0)


def test_scan_external_file_wakes_and_locks_pending(tmp_path: Path):
    target = tmp_path / "dropped.exe"
    target.write_bytes(b"MZ" + b"0" * 64)
    old = time.time() - 5
    os.utime(target, (old, old))
    host = object.__new__(Guard)
    host._reconfig_lock = threading.RLock()
    host._pending_external = {}
    host._file_queue = queue.Queue(16)
    host.file_stable_age = 0.2
    host.file_debounce = 0.2
    host.max_file_bytes = 64 * 1024 * 1024
    host._file_scan_root = lambda path: None
    host._wesp_scan_root = lambda path: str(tmp_path)
    host._external_scan_root = lambda *args, **kwargs: str(tmp_path)

    assert host.scan_external_file(target, source="wesp") is True
    assert norm_path(str(target)) in host._pending_external
    assert host._file_queue.get_nowait() == (0, None), "排入外部文件后必须唤醒文件调度线程"
    # 同签名重复通知不重复排队，也不重复唤醒。
    assert host.scan_external_file(target, source="wesp") is True
    with pytest.raises(queue.Empty):
        host._file_queue.get_nowait()

    target.write_bytes(b"MZ" + b"1" * 128)
    os.utime(target, (old, old))
    assert host.scan_external_file(target, source="wesp") is True
    assert host._file_queue.get_nowait() == (0, None)


def test_detector_catalog_returns_independent_copies():
    first = detector_catalog()
    assert len(first) >= 49
    assert all("name" in row and "label" in row for row in first)
    first[0]["label"] = "__mutated__"
    first[0]["name"] = "__mutated__"
    fresh = detector_catalog()
    assert fresh[0]["label"] != "__mutated__"
    assert fresh[0]["name"] != "__mutated__"
