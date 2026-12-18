from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from dreamav.guard import winapi
from dreamav.guard.watchers import ProcessWatcher


def _event(pid: int, image: str) -> dict[str, Any]:
    return {
        "provider": "Microsoft-Windows-Kernel-Process",
        "event_id": "1",
        "time": "2026-12-12T12:00:00.000000000Z",
        "process_id": "1",  # event publisher, not the new process
        "fields": {
            "ImageName": image,
            "ProcessID": str(pid),
            "ParentProcessID": "4",
        },
    }


def test_etw_event_uses_fields_process_id_and_image() -> None:
    seen: list[tuple[str, int, str, str]] = []
    watcher = ProcessWatcher(lambda *args: seen.append(args), threading.Event(),
                             include_system=True, etw_mode="off")
    watcher._on_etw_event(_event(999999, r"C:\Temp\evil.exe"))
    assert seen == [(r"C:\Temp\evil.exe", 999999, "evil.exe", "")]
    assert watcher.etw_events == 1


def test_etw_event_system_filter_keeps_behavior_hook() -> None:
    seen: list[tuple[str, int, str, str]] = []
    behavior: list[tuple[str, int, str, str, int, str]] = []
    watcher = ProcessWatcher(
        lambda *args: seen.append(args),
        threading.Event(),
        include_system=False,
        etw_mode="off",
        on_behavior=lambda *args: behavior.append(args),
    )
    watcher._on_etw_event(_event(999999, r"C:\Windows\System32\cmd.exe"))
    assert seen == []
    assert behavior and behavior[0][0].lower().endswith(r"\windows\system32\cmd.exe")


def test_etw_event_ignores_stop_event() -> None:
    seen: list[tuple[str, int, str, str]] = []
    watcher = ProcessWatcher(lambda *args: seen.append(args), threading.Event(),
                             include_system=True, etw_mode="off")
    event = _event(999999, r"C:\Temp\evil.exe")
    event["event_id"] = "2"
    watcher._on_etw_event(event)
    assert seen == []


def test_etw_event_skips_unresolved_device_path(monkeypatch: Any) -> None:
    seen: list[tuple[str, int, str, str]] = []
    watcher = ProcessWatcher(lambda *args: seen.append(args), threading.Event(),
                             include_system=True, etw_mode="off")
    monkeypatch.setattr(winapi, "nt_to_dos_path", lambda path: path)
    watcher._on_etw_event(_event(999999, r"\Device\HarddiskVolume99\Temp\evil.exe"))
    assert seen == []


def test_nt_device_path_conversion(monkeypatch: Any) -> None:
    monkeypatch.setattr(winapi, "_DOS_DEVICE_MAP",
                        {r"\device\harddiskvolume3": "C:"})
    assert winapi.nt_to_dos_path(
        r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"
    ) == r"C:\Windows\System32\cmd.exe"


class _FakeSidecar:
    instances: list["_FakeSidecar"] = []

    def __init__(self, on_event, **_kwargs: Any) -> None:
        self.on_event = on_event
        self.started = False
        self.stopped = False
        self.error = ""
        _FakeSidecar.instances.append(self)

    def start(self) -> bool:
        self.started = True
        self.on_event(_event(999999, r"C:\Temp\evil.exe"))
        return True

    def alive(self) -> bool:
        return self.started and not self.stopped

    def stop(self, timeout: float = 2.0) -> dict[str, Any]:
        self.stopped = True
        return self.status()

    def status(self) -> dict[str, Any]:
        return {"running": self.alive(), "events": 1, "error": self.error,
                "exit_code": 0, "pid": 1234}


def test_process_watcher_uses_live_etw_when_available() -> None:
    _FakeSidecar.instances.clear()
    seen: list[tuple[str, int, str, str]] = []
    stop = threading.Event()
    watcher = ProcessWatcher(
        lambda *args: seen.append(args), stop, include_system=True,
        etw_mode="on", sidecar_factory=_FakeSidecar)
    watcher.start()
    try:
        assert watcher.backend == "etw"
        assert seen == [(r"C:\Temp\evil.exe", 999999, "evil.exe", "")]
        assert watcher.status()["etw_events"] == 1
        assert watcher.status()["backend"] == "etw"
    finally:
        watcher.stop()
        watcher.join(2.0)
    assert _FakeSidecar.instances[0].stopped is True


def test_process_watcher_reports_etw_failure_and_falls_back() -> None:
    class BrokenSidecar(_FakeSidecar):
        def start(self) -> bool:
            self.error = "sidecar boom"
            return False

    errors: list[str] = []
    stop = threading.Event()
    watcher = ProcessWatcher(
        lambda *_args: None, stop, etw_mode="on",
        on_error=errors.append, sidecar_factory=BrokenSidecar)
    watcher.start()
    try:
        assert watcher.backend == "poll"
        assert watcher.etw_error == "sidecar boom"
        assert errors and "sidecar boom" in errors[0]
    finally:
        watcher.stop()
        watcher.join(2.0)
