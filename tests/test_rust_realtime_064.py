"""0.64.0 真机驱动运行后的回归：瞬时消失文件不再刷错误、驱动脚本 PS5.1 编码。"""
from __future__ import annotations

from pathlib import Path

from dreamav.r0.file_broker import FileScanBroker
from dreamav.r0.filter_client import DECISION_ALLOW, DECISION_ERROR
from dreamav.trust.store import TrustStore

from tests.test_r0_file_broker import FakeEngine, FakeFilterClient


def _broker(tmp_path: Path, *, fail_closed: bool = False):
    client = FakeFilterClient()
    engine = FakeEngine()
    broker = FileScanBroker(
        lambda: engine, client=client, gate=True, fail_closed=fail_closed,
        trust_store=TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt"),
        audit_path=tmp_path / "r0.jsonl", include_system=True,
    )
    return broker, client, engine


def _gate_event(path: Path) -> dict:
    return {"message_type": "scan", "request_id": 7, "path": str(path),
            "process_id": 9, "native_path": str(path)}


def test_gate_missing_file_skips_without_error_or_engine(tmp_path: Path) -> None:
    missing = tmp_path / "vanished.exe"
    broker, client, engine = _broker(tmp_path)
    try:
        item = broker.handle_scan_request(11, _gate_event(missing))
        assert client.replies[-1] == (11, 7, DECISION_ALLOW)
        assert item["decision"] == "allow" and item["verdict"] == "missing"
        assert "已消失" in item["detail"]
        assert engine.calls == []
        status = broker.status()
        assert status["counts"]["errors"] == 0
        assert status["counts"]["skipped"] >= 1
        assert status["last_error"] == ""
        assert status["recent_events"][-1]["verdict"] == "missing"
    finally:
        broker.stop()


def test_gate_missing_file_respects_fail_closed(tmp_path: Path) -> None:
    missing = tmp_path / "vanished.exe"
    broker, client, engine = _broker(tmp_path, fail_closed=True)
    try:
        item = broker.handle_scan_request(12, _gate_event(missing))
        assert client.replies[-1] == (12, 7, DECISION_ERROR)
        assert item["decision"] == "block" and item["verdict"] == "error"
        assert engine.calls == []
        assert broker.status()["counts"]["errors"] == 1
    finally:
        broker.stop()


def test_event_missing_file_is_silently_skipped(tmp_path: Path) -> None:
    missing = tmp_path / "vanished.exe"
    broker, client, engine = _broker(tmp_path)
    try:
        assert broker._reserve_event({"path": str(missing)}) is True
        assert broker.scan_event({"path": str(missing)}) is None
        status = broker.status()
        assert status["counts"]["errors"] == 0
        assert status["counts"]["skipped"] >= 1
        assert status["last_error"] == ""
        assert engine.calls == []
    finally:
        broker.stop()


def test_driver_powershell_scripts_have_utf8_bom() -> None:
    driver_dir = Path(__file__).resolve().parents[1] / "driver"
    scripts = sorted(driver_dir.glob("*.ps1"))
    assert scripts, "未找到 driver/*.ps1"
    missing_bom = [p.name for p in scripts
                   if p.read_bytes()[:3] != b"\xef\xbb\xbf"]
    assert missing_bom == [], f"Windows PowerShell 5.1 会误读无 BOM 脚本：{missing_bom}"
