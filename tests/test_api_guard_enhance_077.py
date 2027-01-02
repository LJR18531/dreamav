from __future__ import annotations

from typing import Any

import pytest

from dreamav.api_guard import DETECTORS, ApiBehaviorGuard
from dreamav.guard.api_defense import ApiDefenseManager

NEW_DETECTORS = (
    "lateral_execution_abuse",
    "process_masquerade_abuse",
    "registry_secret_abuse",
    "mass_file_abuse",
    "browser_secret_abuse",
    "account_manipulation_abuse",
    "firewall_tamper_abuse",
)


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


def _hits(result: dict[str, Any], detector: str | None = None) -> list[dict[str, Any]]:
    rows = list(result.get("findings") or [])
    if detector is not None:
        rows = [row for row in rows if row.get("detector") == detector]
    return rows


def test_new_detectors_and_policy_defaults():
    for name in NEW_DETECTORS:
        assert name in DETECTORS
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        policy = guard.policy()
        assert "chrome.exe" in policy["browser_targets"]
        assert policy["mass_file_threshold"] == 10
        assert all(name in policy["detectors"] for name in NEW_DETECTORS)
        counts = guard.status()["stats"]["detector_counts"]
        assert all(name in counts for name in NEW_DETECTORS)
        with pytest.raises(ValueError):
            guard.configure({"browser_targets": []})
        for bad in (2, 65, "10", True, 10.5):
            with pytest.raises(ValueError):
                guard.configure({"mass_file_threshold": bad})
        with pytest.raises(ValueError):
            guard.configure({"detectors": ["lateral_execution_abuse", "no_such_detector"]})
        updated = guard.configure({"mass_file_threshold": 4, "browser_targets": ["*fox.exe"]})
        assert updated["mass_file_threshold"] == 4
        assert updated["browser_targets"] == ["*fox.exe"]
        status = guard.status()
        assert status["mass_file_threshold"] == 4
        assert status["browser_targets"] == ["*fox.exe"]
        guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("command_line", "severity"),
    [
        (r"psexec \\10.0.0.5 -s cmd.exe", "high"),
        (r"C:\Tools\PsExec64.exe \\srv01 cmd", "high"),
        (r"winrs -r:web01 cmd /c whoami", "high"),
        (r"schtasks /s srv01 /create /tn upd /tr calc.exe", "high"),
        (r"sc \\srv01 create evilsvc binPath= C:\x.exe", "high"),
        (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoP "
         r"Invoke-Command -ComputerName srv01 -ScriptBlock {whoami}", "high"),
        (r"cmd /c copy C:\Users\Public\p.exe \\srv01\admin$\p.exe", "critical"),
        (r'wmic /node:srv01 process call create "C:\Users\Public\p.exe"', "critical"),
        (r"powershell -enc SQBFAFgA -Command Enter-PSSession srv01", "critical"),
    ],
)
def test_lateral_execution_abuse(backend: str, command_line: str, severity: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    hits = _hits(result, "lateral_execution_abuse")
    assert len(hits) == 1
    assert hits[0]["severity"] == severity
    assert hits[0]["title"] == "横向移动远程执行命令"
    assert "横向移动" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "command_line",
    [
        r"schtasks /create /tn upd /tr C:\Program Files\App\updater.exe /sc daily",
        r"robocopy C:\data D:\backup /MIR",
        r"sc query wuauserv",
        r"cmd /c echo scheduled maintenance window",
    ],
)
def test_lateral_execution_negative_cases(backend: str, command_line: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    assert _hits(result, "lateral_execution_abuse") == []
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("command_line", "severity"),
    [
        (r'"C:\Users\Public\svchost.exe" -k netsvcs', "critical"),
        (r'"C:\Windows\Temp\lsass.exe"', "critical"),
        (r"C:\Tools\lsass.exe", "high"),
        (r"svchost.exe -k netsvcs", "high"),
    ],
)
def test_process_masquerade_abuse(backend: str, command_line: str, severity: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    hits = _hits(result, "process_masquerade_abuse")
    assert len(hits) == 1
    assert hits[0]["severity"] == severity
    assert hits[0]["title"] == "系统进程名伪装"
    assert "疑似系统进程名伪装" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "command_line",
    [
        r'"C:\Windows\System32\svchost.exe" -k netsvcs',
        r"C:\Windows\SysWOW64\rundll32.exe foo.dll,bar",
        r'"C:\Program Files\App\helper.exe" -run',
        r"C:\Users\Public\notepad.exe",
    ],
)
def test_process_masquerade_negative_cases(backend: str, command_line: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    assert _hits(result, "process_masquerade_abuse") == []
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_registry_secret_abuse(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    suspicious = guard.ingest(_ev(
        "RegOpenKeyExW", registry_path=r"\Registry\Machine\SAM\SAM\Domains\Account",
        value_name="F"), now=10.0)
    hits = _hits(suspicious, "registry_secret_abuse")
    assert len(hits) == 1
    assert hits[0]["severity"] == "critical"
    assert hits[0]["title"] == "敏感凭据注册表查询/枚举"
    assert "SAM/SECURITY/LSA" in hits[0]["reason"]

    trusted_tool = guard.ingest(_ev(
        "RegQueryValueExW", pid=1100, create_time=1100,
        image=r"C:\Windows\System32\reg.exe",
        registry_path=r"HKLM\SECURITY\Policy\Secrets\DPAPI_SYSTEM",
        value_name="CurVal"), now=11.0)
    assert _hits(trusted_tool, "registry_secret_abuse")[0]["severity"] == "high"

    lsa = guard.ingest(_ev(
        "RegOpenKeyExW", pid=1200, create_time=1200,
        registry_path=r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet"
                      r"\Control\Lsa\DPAPI"), now=12.0)
    assert _hits(lsa, "registry_secret_abuse")

    normal = guard.ingest(_ev(
        "RegOpenKeyExW", pid=1300, create_time=1300,
        registry_path=r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        now=13.0)
    assert _hits(normal, "registry_secret_abuse") == []
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_mass_file_abuse_threshold_window_and_trusted_caller(backend: str):
    guard = ApiBehaviorGuard({"mass_file_threshold": 4, "window_s": 5.0}, backend=backend)
    result: dict[str, Any] = {}
    for index in range(4):
        api = "MoveFileExW" if index == 3 else "DeleteFileW"
        result = guard.ingest(_ev(api, file_path=rf"C:\Users\Public\f{index}.txt",
                                  file_target=rf"C:\Users\Public\f{index}.locked"),
                              now=10.0 + index)
        if index < 3:
            assert _hits(result, "mass_file_abuse") == []
    hits = _hits(result, "mass_file_abuse")
    assert len(hits) == 1
    assert hits[0]["severity"] == "critical"
    assert hits[0]["title"] == "批量文件删除/移动"
    assert "file_delete=3、file_move=1" in hits[0]["reason"]
    assert "阈值 4" in hits[0]["reason"]

    trusted = ApiBehaviorGuard({"mass_file_threshold": 4, "window_s": 5.0}, backend=backend)
    for index in range(6):
        last = trusted.ingest(_ev(
            "DeleteFileW", image=r"C:\Program Files\App\cleanup.exe",
            file_path=rf"C:\Users\Public\f{index}.txt"), now=20.0 + index)
    assert _hits(last, "mass_file_abuse") == []

    windowed = ApiBehaviorGuard({"mass_file_threshold": 3, "window_s": 5.0}, backend=backend)
    for index, stamp in enumerate((10.0, 20.0, 30.0, 40.0)):
        res = windowed.ingest(_ev("DeleteFileW", file_path=rf"C:\Users\Public\w{index}.txt"),
                              now=stamp)
        assert _hits(res, "mass_file_abuse") == []
    guard.close()
    trusted.close()
    windowed.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_browser_secret_abuse(backend: str):
    chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    guard = ApiBehaviorGuard(backend=backend)
    critical = guard.ingest(_ev("ReadProcessMemory", target_pid=2000,
                                target_image=chrome), now=10.0)
    hits = _hits(critical, "browser_secret_abuse")
    assert len(hits) == 1
    assert hits[0]["severity"] == "critical"
    assert hits[0]["title"] == "浏览器进程凭据/内存访问"

    system_tool = guard.ingest(_ev(
        "ReadProcessMemory", pid=1500, image=r"C:\Windows\System32\taskmgr.exe",
        target_pid=2000, target_image=chrome), now=11.0)
    assert _hits(system_tool, "browser_secret_abuse") == []

    third_party = guard.ingest(_ev(
        "ReadProcessMemory", pid=1600, create_time=1600,
        image=r"C:\Tools\vendor.exe",
        target_pid=2000, target_image=chrome), now=12.0)
    assert _hits(third_party, "browser_secret_abuse")[0]["severity"] == "high"

    program_files = guard.ingest(_ev(
        "ReadProcessMemory", pid=1650, create_time=1650,
        image=r"C:\Program Files\Vendor\app.exe",
        target_pid=2000, target_image=chrome), now=12.5)
    assert _hits(program_files, "browser_secret_abuse") == []

    open_mem = guard.ingest(_ev(
        "OpenProcess", pid=1700, create_time=1700, target_pid=2000,
        target_image=chrome, desired_access=0x0010), now=13.0)
    assert _hits(open_mem, "browser_secret_abuse")
    open_query = guard.ingest(_ev(
        "OpenProcess", pid=1800, create_time=1800, target_pid=2000,
        target_image=chrome, desired_access=0x1000), now=14.0)
    assert _hits(open_query, "browser_secret_abuse") == []

    custom = ApiBehaviorGuard({"browser_targets": ["*fox.exe"]}, backend=backend)
    firefox = r"C:\Program Files\Mozilla Firefox\firefox.exe"
    assert _hits(custom.ingest(_ev("ReadProcessMemory", target_pid=2200,
                                   target_image=firefox), now=20.0), "browser_secret_abuse")
    assert _hits(custom.ingest(_ev("ReadProcessMemory", target_pid=2000,
                                   target_image=chrome), now=21.0), "browser_secret_abuse") == []
    guard.close()
    custom.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("command_line", "severity"),
    [
        (r"net user hacker Pass123 /add", "high"),
        (r"C:\Windows\System32\net.exe user hacker Pass123 /add", "high"),
        (r'net localgroup administrators hacker /add', "critical"),
        (r"net user administrator /active:yes", "critical"),
        (r"powershell -Command New-LocalUser -Name hacker -Password (Read-Host)", "high"),
        (r"powershell -Command Add-LocalGroupMember -Group administrators -Member hacker",
         "critical"),
    ],
)
def test_account_manipulation_abuse(backend: str, command_line: str, severity: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    hits = _hits(result, "account_manipulation_abuse")
    assert len(hits) == 1
    assert hits[0]["severity"] == severity
    assert hits[0]["title"] == "账户创建/提权命令"
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "command_line",
    [
        r"net user",
        r"net user hacker",
        r"net share data=C:\data",
        r"net stop wuauserv",
        r"powershell -Command Get-LocalUser",
        r"cmd /c echo local group members",
    ],
)
def test_account_manipulation_negative_cases(backend: str, command_line: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    assert _hits(result, "account_manipulation_abuse") == []
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "command_line",
    [
        r"netsh advfirewall set allprofiles state off",
        r"netsh advfirewall set currentprofile state off",
        r"netsh firewall set opmode disable",
        r"netsh firewall set opmode mode=disable",
        r"powershell -Command Set-NetFirewallProfile -Profile Domain,Public,Private "
        r"-Enabled False",
        r"powershell -Command Set-NetFirewallProfile -Enabled $false",
        r"powershell -Command Set-NetFirewallProfile -Enabled 0",
    ],
)
def test_firewall_tamper_abuse(backend: str, command_line: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    hits = _hits(result, "firewall_tamper_abuse")
    assert len(hits) == 1
    assert hits[0]["severity"] == "critical"
    assert hits[0]["title"] == "防火墙配置关闭/禁用"
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "command_line",
    [
        r"netsh advfirewall firewall add rule name=web dir=in action=allow protocol=TCP "
        r"localport=8080",
        r"netsh advfirewall set allprofiles state on",
        r"powershell -Command Set-NetFirewallProfile -Profile Domain -Enabled True",
        r"netsh interface ip show config",
    ],
)
def test_firewall_tamper_negative_cases(backend: str, command_line: str):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", command_line=command_line), now=10.0)
    assert _hits(result, "firewall_tamper_abuse") == []
    guard.close()


def test_python_and_rust_backends_produce_identical_new_findings():
    if "rust" not in BACKENDS:
        pytest.skip("Rust core unavailable")
    cases = [
        (_ev("CreateProcessW", command_line=r"psexec \\10.0.0.5 -s cmd.exe"), 10.0),
        (_ev("CreateProcessW", command_line=r'"C:\Users\Public\svchost.exe"'), 10.0),
        (_ev("RegOpenKeyExW", registry_path=r"\Registry\Machine\SAM\SAM\Domains"), 10.0),
        (_ev("CreateProcessW", command_line=r'net localgroup administrators x /add'), 10.0),
        (_ev("CreateProcessW", command_line=r"netsh advfirewall set allprofiles state off"),
         10.0),
        (_ev("ReadProcessMemory", target_pid=2000,
             target_image=r"C:\Program Files\Google\Chrome\Application\chrome.exe"), 10.0),
    ]
    for raw, stamp in cases:
        outputs = []
        for backend in ("python", "rust"):
            guard = ApiBehaviorGuard({"window_s": 30.0}, backend=backend)
            result = guard.ingest(dict(raw), now=stamp)
            outputs.append([
                (row["detector"], row["severity"], row["score"], row["title"], row["reason"])
                for row in result["findings"]
            ])
            guard.close()
        assert outputs[0] == outputs[1]
    py_guard = ApiBehaviorGuard(backend="python")
    rust_guard = ApiBehaviorGuard(backend="rust")
    py_policy = py_guard.policy()
    rust_policy = rust_guard.policy()
    for key in ("browser_targets", "mass_file_threshold", "detectors"):
        assert py_policy[key] == rust_policy[key]
    py_guard.close()
    rust_guard.close()


def _manager_policy(**extra: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "mode": "protect",
        "auto_block_after_critical": True,
        "builtin_api_rules": False,
        "kernel_guard_enabled": False,
    }
    policy.update(extra)
    return policy


def _critical_async(pid: int = 1000, create_time: int = 10) -> dict[str, Any]:
    return {
        "api": "ReadProcessMemory", "pid": pid, "create_time": create_time,
        "image": r"C:\Users\Public\dropper.exe", "target_pid": 2000,
        "target_image": r"C:\Windows\System32\lsass.exe", "synchronous": False,
    }


def _benign_sync(pid: int = 1000, create_time: int = 10) -> dict[str, Any]:
    return {
        "api": "DeleteFileW", "pid": pid, "create_time": create_time,
        "image": r"C:\Users\Public\dropper.exe", "target_pid": 0,
        "file_path": r"C:\Users\Public\tmp.txt", "synchronous": True,
    }


def test_manager_fuse_defaults_and_validation():
    manager = ApiDefenseManager({"kernel_guard_enabled": False})
    status = manager.status()
    assert status["auto_block_after_critical"] is False
    assert status["fuse"] == {"enabled": False, "ttl_s": 300.0, "active": 0}
    with pytest.raises(ValueError):
        manager.configure({"auto_block_after_critical": "yes"})
    manager.reset()


def test_manager_fuse_blocks_follow_up_synchronous_calls_after_critical_hit():
    manager = ApiDefenseManager(_manager_policy())
    first = manager.ingest_event(_critical_async(), now=10.0)
    assert first["decision"]["action"] == "alert"
    stats = manager.status()["stats"]
    assert stats["fuse_tripped"] == 1
    assert manager.status()["fuse"]["active"] == 1

    blocked = manager.handle_api_call(_benign_sync(), now=11.0)
    assert blocked["decision"]["action"] == "block"
    assert blocked["decision"]["block"] is True
    assert blocked["decision"]["detector"] == "actor_fuse"
    assert [row["detector"] for row in blocked["assessment"]["findings"]] == ["actor_fuse"]
    assert blocked["event"]["severity"] == "critical"
    assert "detector:actor_fuse" in blocked["event"]["labels"]
    assert "熔断" in blocked["event"]["object"]["reason"]
    assert manager.status()["stats"]["fuse_blocks"] == 1

    # 其他进程不受该主体熔断影响。
    other = manager.handle_api_call(_benign_sync(pid=3000, create_time=30), now=12.0)
    assert other["decision"]["action"] == "allow"
    assert other["decision"]["block"] is False

    # 熔断 TTL 到期后自动恢复放行。
    expired = manager.handle_api_call(_benign_sync(), now=311.0)
    assert expired["decision"]["action"] == "allow"
    assert manager.status()["fuse"]["active"] == 0


def test_manager_fuse_scopes_to_protect_mode_and_can_be_disabled_or_reset():
    monitor = ApiDefenseManager(_manager_policy(mode="monitor"))
    monitor.ingest_event(_critical_async(), now=10.0)
    assert monitor.status()["stats"]["fuse_tripped"] == 0
    assert monitor.handle_api_call(_benign_sync(), now=11.0)["decision"]["action"] == "allow"

    disabled = ApiDefenseManager(_manager_policy(auto_block_after_critical=False))
    disabled.ingest_event(_critical_async(), now=10.0)
    assert disabled.handle_api_call(_benign_sync(), now=11.0)["decision"]["action"] == "allow"

    manager = ApiDefenseManager(_manager_policy())
    manager.ingest_event(_critical_async(), now=10.0)
    assert manager.handle_api_call(_benign_sync(), now=11.0)["decision"]["block"] is True
    manager.configure({"auto_block_after_critical": False})
    assert manager.status()["fuse"]["active"] == 0
    assert manager.handle_api_call(_benign_sync(), now=12.0)["decision"]["action"] == "allow"

    manager.configure({"auto_block_after_critical": True})
    manager.ingest_event(_critical_async(), now=20.0)
    manager.reset()
    assert manager.status()["fuse"]["active"] == 0
    assert manager.status()["stats"]["fuse_tripped"] == 0
    assert manager.handle_api_call(_benign_sync(), now=21.0)["decision"]["action"] == "allow"


def test_manager_fuse_sync_critical_hit_keeps_detector_and_trips_for_next_call():
    manager = ApiDefenseManager(_manager_policy(auto_terminate=False))
    raw = {
        "api": "ReadProcessMemory", "pid": 1000, "create_time": 10,
        "image": r"C:\Users\Public\dropper.exe", "target_pid": 2000,
        "target_image": r"C:\Windows\System32\lsass.exe", "synchronous": True,
    }
    first = manager.handle_api_call(raw, now=10.0)
    assert first["decision"]["detector"] == "credential_access"
    assert first["decision"]["action"] == "block"
    assert manager.status()["stats"]["fuse_blocks"] == 0
    second = manager.handle_api_call(_benign_sync(), now=11.0)
    assert second["decision"]["detector"] == "actor_fuse"
    assert second["decision"]["block"] is True
