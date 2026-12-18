"""AMSI Provider 用户态 broker 的管道协议与超时测试。"""

from __future__ import annotations

import time
import uuid

from dreamav.amsi import (
    STATUS_DETECTED,
    STATUS_ERROR,
    STATUS_NOT_DETECTED,
    AmsiBroker,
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
