"""AMSI Provider 用户态 broker 的管道协议与超时测试。"""

from __future__ import annotations

import ctypes
import threading
import time
import uuid
from ctypes import wintypes as win

from dreamav.amsi import (
    GENERIC_READ,
    GENERIC_WRITE,
    INVALID_HANDLE_VALUE,
    OPEN_EXISTING,
    STATUS_DETECTED,
    STATUS_ERROR,
    STATUS_NOT_DETECTED,
    AmsiBroker,
    _kernel32,
    engine_scanner,
    scan_via_pipe,
)


def _pipe() -> str:
    return rf"\\.\pipe\DreamAVAMSI-test-{uuid.uuid4().hex}"


def test_amsi_pipe_detects_and_passes_clean_content() -> None:
    broker = AmsiBroker(
        _pipe(),
        scanner=lambda data, _name: (
            (STATUS_DETECTED, 0.99, "test detection")
            if b"evil" in data else (STATUS_NOT_DETECTED, 0.01, "clean")
        ),
    )
    try:
        broker.start()
        detected = scan_via_pipe(b"Write-Host evil", "payload.ps1",
                                 pipe_name=broker.pipe_name)
        clean = scan_via_pipe(b"Get-Process", "clean.ps1",
                              pipe_name=broker.pipe_name)
        assert detected["detected"] is True
        assert detected["status"] == STATUS_DETECTED
        assert "test detection" in detected["reason"]
        assert clean["detected"] is False
        assert clean["status"] == STATUS_NOT_DETECTED
        status = broker.status()
        assert status["counts"]["scans"] == 2
        assert status["counts"]["detected"] == 1
    finally:
        broker.stop()
    assert broker.running is False


def test_amsi_scanner_timeout_does_not_block_as_detected() -> None:
    def slow(_data, _name):
        time.sleep(0.5)
        return STATUS_DETECTED, 1.0, "late"

    broker = AmsiBroker(_pipe(), scanner=slow, timeout_s=0.05)
    try:
        broker.start()
        response = scan_via_pipe(b"anything", "slow.ps1", pipe_name=broker.pipe_name,
                                 timeout_ms=2000)
        assert response["status"] == STATUS_ERROR
        assert response["detected"] is False
        assert "超时" in response["reason"]
    finally:
        broker.stop()


def test_engine_scanner_only_blocks_malicious() -> None:
    class FakeResult:
        def __init__(self, verdict, score=0.0, yara_hits=None):
            self.verdict = type("V", (), {"value": verdict})()
            self.score = score
            self.reasons = ["test"]
            self.yara_hits = list(yara_hits or [])

    class FakeEngine:
        def __init__(self, verdict, yara_hits=None):
            self.verdict = verdict
            self.yara_hits = yara_hits

        def scan_bytes(self, data, label, detached):
            assert detached is True
            assert label.startswith("amsi://")
            return FakeResult(self.verdict, 0.9, self.yara_hits)

    assert engine_scanner(lambda: FakeEngine("malicious"))(b"x", "a.ps1")[0] == STATUS_DETECTED
    assert engine_scanner(lambda: FakeEngine("suspicious"))(b"x", "a.ps1")[0] == STATUS_NOT_DETECTED
    assert engine_scanner(lambda: FakeEngine("error"))(b"x", "a.ps1")[0] == STATUS_ERROR
    assert engine_scanner(lambda: None)(b"x", "a.ps1")[0] == STATUS_ERROR
    high = [{"rule": "DreamAV_Test", "severity": "high"}]
    assert engine_scanner(lambda: FakeEngine("clean", high))(b"x", "a.ps1")[0] == STATUS_DETECTED
    assert engine_scanner(lambda: FakeEngine("clean", high),
                          block_yara_severity=None)(b"x", "a.ps1")[0] == STATUS_NOT_DETECTED


def test_amsi_concurrent_connections_do_not_serialize() -> None:
    arrived = threading.Event()
    lock = threading.Lock()
    active = 0

    def scanner(data, _name):
        nonlocal active
        with lock:
            active += 1
            if active >= 2:
                arrived.set()
        if not arrived.wait(1.0):
            return STATUS_NOT_DETECTED, 0.0, "serialized"
        return STATUS_DETECTED, 0.9, "parallel"

    broker = AmsiBroker(_pipe(), scanner=scanner, timeout_s=2.0)
    results: list[dict] = []

    def client(index: int) -> None:
        results.append(scan_via_pipe(f"payload-{index}".encode(), f"{index}.ps1",
                                     pipe_name=broker.pipe_name, timeout_ms=3000))

    try:
        broker.start()
        threads = [threading.Thread(target=client, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5.0)
        assert len(results) == 2
        assert all(item["detected"] for item in results)
        assert all(item["reason"] == "parallel" for item in results)
    finally:
        broker.stop()


def test_amsi_half_packet_client_does_not_block_other_requests() -> None:
    broker = AmsiBroker(
        _pipe(),
        scanner=lambda data, _name: (STATUS_NOT_DETECTED, 0.0, "clean"),
        client_timeout_s=0.3,
    )
    handle = None
    try:
        broker.start()
        # 直接连接管道并只发 4 字节半包，模拟恶意/卡死客户端。
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if _kernel32.WaitNamedPipeW(broker.pipe_name, 100):
                handle = _kernel32.CreateFileW(
                    broker.pipe_name, GENERIC_READ | GENERIC_WRITE, 0, None,
                    OPEN_EXISTING, 0, None)
                if handle not in (INVALID_HANDLE_VALUE, 0, None):
                    break
        assert handle not in (INVALID_HANDLE_VALUE, 0, None)
        written = win.DWORD()
        chunk = ctypes.create_string_buffer(b"DAM1")
        assert _kernel32.WriteFile(handle, chunk, 4, ctypes.byref(written), None)
        started = time.monotonic()
        response = scan_via_pipe(b"Get-Process", "clean.ps1",
                                 pipe_name=broker.pipe_name, timeout_ms=2000)
        assert response["status"] == STATUS_NOT_DETECTED
        assert time.monotonic() - started < 1.0
    finally:
        if handle not in (INVALID_HANDLE_VALUE, 0, None):
            _kernel32.CloseHandle(handle)
        broker.stop()


def test_amsi_broker_can_restart_after_stop() -> None:
    broker = AmsiBroker(
        _pipe(),
        scanner=lambda data, _name: (
            (STATUS_DETECTED, 0.99, "evil") if b"evil" in data
            else (STATUS_NOT_DETECTED, 0.0, "clean")),
    )
    try:
        broker.start()
        assert scan_via_pipe(b"evil", "a.ps1", pipe_name=broker.pipe_name)["detected"]
        broker.stop()
        assert broker.running is False
        broker.start()
        assert scan_via_pipe(b"clean", "b.ps1", pipe_name=broker.pipe_name)["status"] == STATUS_NOT_DETECTED
        assert scan_via_pipe(b"evil", "a.ps1", pipe_name=broker.pipe_name)["detected"]
    finally:
        broker.stop()


def test_amsi_result_cache_and_error_not_cached() -> None:
    calls = {"n": 0}

    def scanner(data, _name):
        calls["n"] += 1
        if data.startswith(b"boom"):
            raise RuntimeError("scanner failed")
        if b"evil" in data:
            return STATUS_DETECTED, 0.9, "cached hit"
        return STATUS_NOT_DETECTED, 0.0, "cached clean"

    broker = AmsiBroker(_pipe(), scanner=scanner)
    try:
        broker.start()
        first = scan_via_pipe(b"Write-Host evil", "a.ps1", pipe_name=broker.pipe_name)
        second = scan_via_pipe(b"Write-Host evil", "a.ps1", pipe_name=broker.pipe_name)
        assert first["detected"] and second["detected"]
        assert calls["n"] == 1
        status = broker.status()
        assert status["counts"]["scans"] == 2
        assert status["counts"]["cache_hits"] == 1
        assert status["counts"]["detected"] == 2
        assert status["last_hit"]["reason"] == "cached hit"
        # ERROR 不缓存：两次都调用扫描器。
        assert scan_via_pipe(b"boom", "a.ps1", pipe_name=broker.pipe_name)["status"] == STATUS_ERROR
        assert scan_via_pipe(b"boom", "a.ps1", pipe_name=broker.pipe_name)["status"] == STATUS_ERROR
        assert calls["n"] == 3
    finally:
        broker.stop()


def test_engine_scanner_blocks_high_confidence_script_signals() -> None:
    class ScriptResult:
        def __init__(self, signals, score, verdict="suspicious"):
            self.verdict = type("V", (), {"value": verdict})()
            self.score = score
            self.reasons = ["script"]
            self.yara_hits = []
            self.script = {"score": score, "signals": list(signals), "kind": "ps1"}

    class ScriptEngine:
        def __init__(self, signals, score, verdict="suspicious"):
            self.result = ScriptResult(signals, score, verdict)

        def scan_bytes(self, data, label, detached):
            return self.result

    bypass = engine_scanner(lambda: ScriptEngine(["ps_amsi_bypass"], 0.24))
    assert bypass(b"x", "a.ps1")[0] == STATUS_DETECTED
    marshaled = engine_scanner(lambda: ScriptEngine(["ps_marshal_shellcode"], 0.36))
    assert marshaled(b"x", "a.ps1")[0] == STATUS_DETECTED
    combo = engine_scanner(lambda: ScriptEngine(["ps_download", "ps_iex", "ps_hidden"], 0.41))
    assert combo(b"x", "a.ps1")[0] == STATUS_DETECTED
    score = engine_scanner(lambda: ScriptEngine(["custom_a", "custom_b"], 0.55))
    assert score(b"x", "a.ps1")[0] == STATUS_DETECTED
    benign = engine_scanner(lambda: ScriptEngine(["ps_hidden"], 0.10))
    result = benign(b"x", "a.ps1")
    assert result[0] == STATUS_NOT_DETECTED
