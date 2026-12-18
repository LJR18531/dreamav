from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

from dreamav import etw_sidecar


def test_parse_event_accepts_contract() -> None:
    event = etw_sidecar.parse_event(json.dumps({
        "provider": "Microsoft-Windows-Kernel-Process",
        "event_id": "1",
        "time": "2026-12-12T12:00:00.000000000Z",
        "process_id": "42",
        "fields": {"ImageName": "cmd.exe"},
    }))
    assert event["fields"]["ImageName"] == "cmd.exe"


def test_parse_event_rejects_missing_or_bad_fields() -> None:
    with pytest.raises(etw_sidecar.EtwSidecarError):
        etw_sidecar.parse_event("{}")
    with pytest.raises(etw_sidecar.EtwSidecarError):
        etw_sidecar.parse_event(json.dumps({
            "provider": "p", "event_id": "1", "time": "t", "process_id": "1",
            "fields": {"x": 1},
        }))


def test_iter_events_runs_a_fake_sidecar() -> None:
    command = [
        sys.executable,
        "-c",
        "import json; print(json.dumps({'provider':'p','event_id':'1','time':'t','process_id':'2','fields':{'k':'v'}}))",
    ]
    events = etw_sidecar.collect_events(command=command, timeout=10)
    assert events == [{
        "provider": "p", "event_id": "1", "time": "t", "process_id": "2",
        "fields": {"k": "v"},
    }]


def test_iter_events_does_not_swallow_nonzero_exit() -> None:
    command = [sys.executable, "-c", "raise SystemExit(2)"]
    with pytest.raises(etw_sidecar.EtwSidecarError):
        etw_sidecar.collect_events(command=command, timeout=10)


def test_sidecar_path_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "dreamav-etw.exe"
    path.write_bytes(b"")
    monkeypatch.setenv("DREAMAV_ETW_SIDECAR", str(path))
    assert etw_sidecar.sidecar_path() == path
    assert etw_sidecar.available() is True


def test_sidecar_path_packaged_layout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("DREAMAV_ETW_SIDECAR", raising=False)
    monkeypatch.setattr(etw_sidecar, "PROJECT_ROOT", tmp_path)
    packaged = tmp_path / "rust" / "dreamav-etw" / "dreamav-etw.exe"
    packaged.parent.mkdir(parents=True)
    packaged.write_bytes(b"")
    assert etw_sidecar.sidecar_path() == packaged
    assert etw_sidecar.available() is True


def test_sidecar_path_pyinstaller_internal_layout(monkeypatch: pytest.MonkeyPatch,
                                                  tmp_path: Path) -> None:
    monkeypatch.delenv("DREAMAV_ETW_SIDECAR", raising=False)
    monkeypatch.setattr(etw_sidecar, "PROJECT_ROOT", tmp_path)
    internal = tmp_path / "_internal" / "rust" / "dreamav-etw" / "dreamav-etw.exe"
    internal.parent.mkdir(parents=True)
    internal.write_bytes(b"")
    assert etw_sidecar.sidecar_path() == internal
    assert etw_sidecar.available() is True


def _wait_until(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_live_sidecar_reads_events_and_stops_on_stdin(tmp_path: Path) -> None:
    fake = tmp_path / "fake_sidecar.py"
    fake.write_text(
        "import json, sys\n"
        "sys.stderr.write('dreamav-etw: ready\\n')\n"
        "sys.stderr.flush()\n"
        "for i in range(3):\n"
        "    print(json.dumps({'provider':'p','event_id':'1','time':'t',"
        "'process_id':str(i),'fields':{'k':'v'}}), flush=True)\n"
        "sys.stdin.read()\n",
        encoding="utf-8",
    )
    seen: list[dict[str, object]] = []
    sidecar = etw_sidecar.LiveSidecar(
        seen.append, command=[sys.executable, "-u", str(fake)], startup_timeout=3.0)
    assert sidecar.start() is True
    assert _wait_until(lambda: len(seen) == 3)
    result = sidecar.stop(timeout=3.0)
    assert result["running"] is False
    assert result["exit_code"] == 0
    assert result["events"] == 3
    assert len(seen) == 3


def test_live_sidecar_reports_startup_failure() -> None:
    sidecar = etw_sidecar.LiveSidecar(
        lambda _event: None,
        command=[sys.executable, "-c", "import sys; sys.stderr.write('boom\\n'); sys.exit(2)"],
        startup_timeout=2.0,
    )
    assert sidecar.start() is False
    status = sidecar.status()
    assert status["events"] == 0
    assert "ready" in status["error"] or "boom" in status["error"]
    assert status["running"] is False


def _event() -> dict[str, object]:
    return {
        "provider": "p", "event_id": "1", "time": "t", "process_id": "2",
        "fields": {"k": "v"},
    }


def test_collect_prefers_sidecar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(etw_sidecar, "available", lambda: True)
    monkeypatch.setattr(etw_sidecar, "collect_events", lambda **_kwargs: [_event()])
    result = etw_sidecar.collect_with_fallback(duration=0)
    assert (result.ok, result.backend, len(result.events)) == (True, "rust-sidecar", 1)
    assert result.error == ""


def test_collect_falls_back_to_logman_with_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from dreamav import etw

    class FakeSession:
        def start(self, **_kwargs: object) -> dict[str, object]:
            return {"ok": True}

        def stop(self) -> dict[str, object]:
            return {"ok": True}

        def events(self, _limit: int) -> list[dict[str, object]]:
            return [_event()]

    def fail(**_kwargs: object) -> list[dict[str, object]]:
        raise etw_sidecar.EtwSidecarError("sidecar boom")

    monkeypatch.setattr(etw_sidecar, "available", lambda: True)
    monkeypatch.setattr(etw_sidecar, "collect_events", fail)
    monkeypatch.setattr(etw, "TraceSession", FakeSession)
    result = etw_sidecar.collect_with_fallback(duration=0)
    assert (result.ok, result.backend, len(result.events)) == (True, "logman", 1)
    assert "sidecar boom" in result.error


def test_collect_without_fallback_reports_sidecar_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**_kwargs: object) -> list[dict[str, object]]:
        raise etw_sidecar.EtwSidecarError("sidecar boom")

    monkeypatch.setattr(etw_sidecar, "available", lambda: True)
    monkeypatch.setattr(etw_sidecar, "collect_events", fail)
    result = etw_sidecar.collect_with_fallback(duration=0, fallback=False)
    assert (result.ok, result.backend, result.events) == (False, "rust-sidecar", [])
    assert "sidecar boom" in result.error


def test_provider_aliases_and_unknown() -> None:
    assert etw_sidecar.normalize_provider("threat-intelligence") == "etw-ti"
    assert etw_sidecar.normalize_provider("ti") == "etw-ti"
    assert etw_sidecar.normalize_provider(None) == "kernel-process"
    assert etw_sidecar.requires_self_ppl("etw-ti") is True
    assert etw_sidecar.requires_self_ppl("kernel-process") is False
    with pytest.raises(etw_sidecar.EtwSidecarError):
        etw_sidecar.normalize_provider("sysmon")


def test_etw_ti_command_line_forces_self_ppl(tmp_path: Path) -> None:
    sidecar = etw_sidecar.LiveSidecar(
        lambda _event: None, executable=tmp_path / "dreamav-etw.exe",
        keywords=None, provider="etw-ti")
    command = sidecar._command_line(tmp_path / "dreamav-etw.exe")
    assert command[1:3] == ["--provider", "etw-ti"]
    assert "--self-ppl" in command
    assert "--keywords" not in command


def test_etw_ti_vm_logging_flag(tmp_path: Path) -> None:
    sidecar = etw_sidecar.LiveSidecar(
        lambda _event: None, executable=tmp_path / "dreamav-etw.exe",
        keywords=etw_sidecar.ETW_TI_REMOTE_KEYWORDS, provider="etw-ti",
        enable_vm_logging=True)
    command = sidecar._command_line(tmp_path / "dreamav-etw.exe")
    assert "--enable-vm-logging" in command
    assert command[command.index("--keywords") + 1] == "0xAFCCC"


def test_kernel_process_command_line_keeps_keywords(tmp_path: Path) -> None:
    sidecar = etw_sidecar.LiveSidecar(
        lambda _event: None, executable=tmp_path / "dreamav-etw.exe",
        keywords="0x10")
    command = sidecar._command_line(tmp_path / "dreamav-etw.exe")
    assert command[1:3] == ["--provider", "kernel-process"]
    assert "--self-ppl" not in command
    assert command[command.index("--keywords") + 1] == "0x10"


def test_collect_etw_ti_never_falls_back_to_logman(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**_kwargs: object) -> list[dict[str, object]]:
        raise etw_sidecar.EtwSidecarError("no driver")

    monkeypatch.setattr(etw_sidecar, "available", lambda: True)
    monkeypatch.setattr(etw_sidecar, "collect_events", fail)
    result = etw_sidecar.collect_with_fallback(duration=0, provider="etw-ti")
    assert (result.ok, result.backend, result.events) == (False, "rust-sidecar", [])
    assert "no driver" in result.error


def test_collect_without_sidecar_uses_logman(monkeypatch: pytest.MonkeyPatch) -> None:
    from dreamav import etw

    class FakeSession:
        def start(self, **_kwargs: object) -> dict[str, object]:
            return {"ok": True}

        def stop(self) -> dict[str, object]:
            return {"ok": True}

        def events(self, _limit: int) -> list[dict[str, object]]:
            return [_event()]

    monkeypatch.setattr(etw_sidecar, "available", lambda: False)
    monkeypatch.setattr(etw, "TraceSession", FakeSession)
    result = etw_sidecar.collect_with_fallback(duration=0)
    assert (result.ok, result.backend, len(result.events)) == (True, "logman", 1)
    assert "not available" in result.error

