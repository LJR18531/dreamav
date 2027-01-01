from __future__ import annotations

from typing import Any

import pytest

from dreamav.api_guard import ApiBehaviorGuard, DETECTORS
from dreamav.guard.api_defense import ApiDefenseManager


def _available_backends() -> list[str]:
    backends = ["python"]
    try:
        guard = ApiBehaviorGuard(backend="rust")
    except Exception:  # noqa: BLE001
        return backends
    assert guard.backend == "rust"
    guard.close()
    backends.append("rust")
    return backends


BACKENDS = _available_backends()


def _ev(api: str, **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "api": api,
        "pid": 1000,
        "create_time": 10,
        "image": r"C:\Users\Public\dropper.exe",
        "target_pid": 0,
        "synchronous": True,
    }
    event.update(extra)
    return event


def _hits(result: dict[str, Any], detector: str) -> list[dict[str, Any]]:
    return [row for row in result.get("findings") or []
            if row.get("detector") == detector]


def _manager(**policy: Any) -> ApiDefenseManager:
    base = {"kernel_guard_enabled": False, "builtin_api_rules": False}
    base.update(policy)
    return ApiDefenseManager(base)


def test_amsi_detector_registered_in_both_backends() -> None:
    assert "amsi_evasion_abuse" in DETECTORS
    assert len(DETECTORS) >= 36
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        policy = guard.policy()
        assert "amsi_evasion_abuse" in policy["detectors"]
        counts = guard.status()["stats"]["detector_counts"]
        assert "amsi_evasion_abuse" in counts
        assert len(counts) == len(DETECTORS)
        guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("image", "command_line", "severity"),
    [
        (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         r"powershell.exe -nop -w hidden -c $a=[Ref].Assembly.GetType("
         r"'System.Management.Automation.AmsiUtils');"
         r"$a.GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)",
         "critical"),
        (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         r"powershell.exe -c $a=[Ref].Assembly.GetType("
         r"'System.Management.Automation.AmsiUtils');"
         r"$a.GetField('amsiContext','NonPublic,Static').SetValue($null,[IntPtr]::Zero)",
         "critical"),
        (r"C:\Users\Public\dropper.exe",
         r"powershell.exe -c $p=[Runtime.InteropServices.Marshal]::GetProcAddress("
         r"$m,'AmsiScanBuffer'); VirtualProtect($p,0x1000,0x40,[ref]$old)",
         "critical"),
        (r"C:\Windows\System32\cmd.exe",
         r"cmd.exe /c set COMPlus_ETWEnabled=0 && powershell.exe -nop -c whoami",
         "high"),
        (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         r"powershell.exe -ExecutionPolicy Bypass -File amsi-bypass.ps1",
         "high"),
        (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         r"powershell.exe -NoProfile -Command Get-Process",
         None),
        (r"C:\Windows\System32\cmd.exe",
         r"cmd.exe /c echo AmsiScanBuffer documentation only",
         None),
        (r"C:\Windows\System32\wevtutil.exe",
         r"wevtutil qe System /c:5 /rd:true",
         None),
        (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         r"powershell.exe -ExecutionPolicy Bypass -File C:\Tools\amsi_audit.ps1",
         None),
        (r"C:\Windows\System32\cmd.exe",
         r"cmd.exe /c set COMPlus_ETWEnabled=1 && echo 0",
         None),
    ],
)
def test_amsi_evasion_abuse_detection(backend: str, image: str,
                                       command_line: str, severity: str | None) -> None:
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(
        _ev("CreateProcessW", image=image, command_line=command_line), now=10.0)
    hits = _hits(result, "amsi_evasion_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["score"] == (93.0 if severity == "critical" else 85.0)
        assert hits[0]["title"] == "AMSI/ETW 安全接口绕过"
        assert command_line in hits[0]["reason"]
    guard.close()


@pytest.mark.skipif("rust" not in BACKENDS, reason="需要已构建的 Rust 核心")
def test_amsi_evasion_rust_python_parity() -> None:
    command_line = (
        r"powershell.exe -nop -c $a=[Ref].Assembly.GetType("
        r"'System.Management.Automation.AmsiUtils');"
        r"$a.GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)"
    )
    event = _ev(
        "CreateProcessW",
        image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line=command_line,
    )
    outputs: list[list[dict[str, Any]]] = []
    for backend in ("python", "rust"):
        guard = ApiBehaviorGuard(backend=backend)
        result = guard.ingest(event, now=10.0)
        outputs.append(_hits(result, "amsi_evasion_abuse"))
        guard.close()
    assert len(outputs[0]) == len(outputs[1]) == 1
    left, right = outputs[0][0], outputs[1][0]
    for key in ("detector", "severity", "score", "title", "reason"):
        assert left[key] == right[key], key


def test_kill_chain_critical_hit_trips_actor_fuse() -> None:
    manager = _manager(
        mode="protect",
        auto_block_after_critical=True,
        kill_chain_threshold=2,
    )
    first = manager.ingest_event(_ev(
        "CreateProcessW",
        image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        command_line=r"cmd.exe /c calc.exe",
    ), now=10.0)
    assert any(row["detector"] == "office_spawn_abuse"
               for row in first["assessment"]["findings"])
    assert manager.status()["stats"]["fuse_tripped"] == 0
    second = manager.ingest_event(_ev(
        "CreateProcessW",
        image=r"C:\Windows\System32\cmd.exe",
        command_line=r"wmic process call create calc.exe",
    ), now=11.0)
    chain_hits = [row for row in second["assessment"]["findings"]
                  if row.get("detector") == "kill_chain_correlation"]
    assert len(chain_hits) == 1
    assert chain_hits[0]["severity"] == "critical"
    status = manager.status()
    assert status["stats"]["kill_chain_hits"] == 1
    assert status["stats"]["kill_chain_blocks"] == 1
    # 攻击链升级出的 critical 命中必须登记熔断，使该主体后续同步调用被阻断。
    assert status["stats"]["fuse_tripped"] == 1
    assert status["fuse"]["active"] == 1

    follow_up = manager.handle_api_call(_ev(
        "DeleteFileW", file_path=r"C:\Users\Public\tmp.txt"), now=12.0)
    assert follow_up["decision"]["action"] == "block"
    assert follow_up["decision"]["detector"] == "actor_fuse"
    assert follow_up["decision"]["block"] is True
    assert manager.status()["stats"]["fuse_blocks"] == 1
