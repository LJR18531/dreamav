from __future__ import annotations

from pathlib import Path

from dreamav.guard.advanced_defense import AdvancedDefenseCenter
from dreamav.guard.kernel_bridge import KernelTelemetryBridge


def test_blocked_installer_is_not_tracked_and_always_audited(tmp_path: Path) -> None:
    center = AdvancedDefenseCenter(tmp_path / "guard")
    emitted: list[dict] = []
    bridge = KernelTelemetryBridge(center, clock=lambda: 1000.0)
    bridge.set_event_callback(emitted.append)

    bridge._handle_process_event({
        "process_id": 5100,
        "parent_process_id": 100,
        "exited": False,
        "action": "blocked",
        "process_path": r"C:\Temp\setup_probe_setup.exe",
        "command_line": "setup_probe_setup.exe /S",
    }, 1000.0)

    status = bridge.status()
    assert status["stats"]["process_blocked"] == 1
    assert status["stats"]["installer_events"] == 0
    assert status["active_installers"] == []
    assert len(emitted) == 1
    assert emitted[0]["kind"] == "execution"
    assert emitted[0]["action"] == "kernel_blocked"
    assert emitted[0]["path"].lower().endswith("setup_probe_setup.exe")

    # 后续同 PID 的退出事件保持幂等，不会留下安装器或重复审计。
    bridge._handle_process_event({
        "process_id": 5100,
        "parent_process_id": 100,
        "exited": True,
        "action": "observed",
        "process_path": r"C:\Temp\setup_probe_setup.exe",
        "command_line": "",
    }, 1001.0)
    assert len(emitted) == 1
    assert bridge.status()["active_installers"] == []
