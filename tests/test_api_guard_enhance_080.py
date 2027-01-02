from __future__ import annotations

from typing import Any

import pytest

from dreamav.api_guard import DETECTORS, ApiBehaviorGuard, normalize_api_call
from dreamav.guard.api_defense import ApiDefenseManager

NEW_DETECTORS = (
    "office_spawn_abuse",
    "wmi_abuse",
    "browser_policy_abuse",
    "network_config_abuse",
    "lsa_query_abuse",
    "log_tamper_abuse",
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


def _manager(**policy: Any) -> ApiDefenseManager:
    base = {"kernel_guard_enabled": False, "builtin_api_rules": False}
    base.update(policy)
    return ApiDefenseManager(base)


def _manager_hits(result: dict[str, Any], detector: str | None = None) -> list[dict[str, Any]]:
    rows = list((result.get("assessment") or {}).get("findings") or [])
    if detector is not None:
        rows = [row for row in rows if row.get("detector") == detector]
    return rows


def test_new_detectors_and_manager_defaults():
    for name in NEW_DETECTORS:
        assert name in DETECTORS
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        policy = guard.policy()
        assert all(name in policy["detectors"] for name in NEW_DETECTORS)
        counts = guard.status()["stats"]["detector_counts"]
        assert all(name in counts for name in NEW_DETECTORS)
        guard.close()
    manager = _manager()
    status = manager.status()
    assert status["kill_chain"] == {
        "enabled": False, "threshold": 0, "window_s": 300.0, "active_actors": 0,
    }
    assert status["stats"]["kill_chain_hits"] == 0
    assert status["stats"]["kill_chain_blocks"] == 0
    for bad in (-1, 11, 1.5, True, "3"):
        with pytest.raises(ValueError):
            manager.configure({"kill_chain_threshold": bad})
    for bad in (9.9, 3601, True, "60", float("nan"), float("inf")):
        with pytest.raises(ValueError):
            manager.configure({"kill_chain_window_s": bad})
    updated = manager.configure({"kill_chain_threshold": 3, "kill_chain_window_s": 120})
    assert updated["kill_chain"]["enabled"] is True
    assert updated["kill_chain"]["threshold"] == 3
    assert updated["kill_chain"]["window_s"] == 120.0
    assert updated["stats"]["kill_chain_hits"] == 0


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("image", "command_line", "severity"),
    [
        (r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
         r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -nop -w hidden", "critical"),
        (r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
         r"cmd.exe /c calc.exe", "high"),
        (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
         r"mshta.exe javascript:alert(1)", "high"),
        (r"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
         r"C:\Users\Public\stage2.exe", None),
    ],
)
def test_office_spawn_abuse(backend: str, image: str, command_line: str,
                            severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", image=image, command_line=command_line),
                          now=10.0)
    hits = _hits(result, "office_spawn_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["title"] == "文档/浏览器衍生脚本宿主执行"
        assert "文档/浏览器类进程" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("command_line", "severity"),
    [
        (r"wmic process call create calc.exe", "high"),
        ("powershell.exe -Command Invoke-CimMethod -ClassName Win32_Process "
         "-MethodName Create -Arguments @{CommandLine='calc.exe'}", "high"),
        ("powershell.exe -Command Register-CimIndicationEvent -Query "
         "'SELECT * FROM __InstanceCreationEvent'", "high"),
        (r"wmic process call create C:\Users\Public\p.exe", "critical"),
        (r"wmic /node:srv01 process call create calc.exe", None),
        (r"wmic os get caption", None),
        (r"powershell.exe -Command Get-CimInstance Win32_Process", None),
    ],
)
def test_wmi_abuse(backend: str, command_line: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
                              command_line=command_line), now=10.0)
    hits = _hits(result, "wmi_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["title"] == "WMI 进程创建/事件订阅滥用"
        assert "WMI" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "registry_path", "value_name", "value_data", "severity"),
    [
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Policies\Google\Chrome\ExtensionInstallForcelist",
         "1", "abcdef;https://evil.example.com/update.xml", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Policies\Google\Chrome\ExtensionInstallForcelist",
         "1", "abcdef;https://clients2.google.com/service/update2/crx", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\Software\Policies\Microsoft\Edge\HomepageLocation",
         "(Default)", "https://intranet.example.com/", "critical"),
        (r"C:\Users\Public\dropper.exe",
         r"HKLM\SOFTWARE\Policies\Chromium\ProxyServer",
         "(Default)", "127.0.0.1:8080", "critical"),
        (r"C:\Program Files\Vendor\cfg.exe",
         r"HKLM\SOFTWARE\Policies\Microsoft\Edge\DnsOverHttpsMode",
         "(Default)", "off", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Policies\Google\Chrome\HomepageLocation",
         "(Default)", "https://intranet.example.com/", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Vendor\App\ProxyServer", "ProxyServer", "1.2.3.4:80", None),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Policies\Google\Chrome\BookmarkBarEnabled",
         "(Default)", "1", None),
    ],
)
def test_browser_policy_abuse(backend: str, caller: str, registry_path: str,
                              value_name: str, value_data: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev(
        "RegSetValueExW", image=caller, registry_path=registry_path,
        value_name=value_name, value_data=value_data), now=10.0)
    hits = _hits(result, "browser_policy_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["title"] == "浏览器策略/扩展强制配置篡改"
        assert "浏览器策略" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("api", "extra", "severity"),
    [
        ("CreateProcessW", {"image": r"C:\Windows\System32\cmd.exe",
                            "command_line": r"netsh interface ip set dns name=Ethernet static 10.0.0.1"},
         "high"),
        ("CreateProcessW", {"image": r"C:\Windows\System32\cmd.exe",
                            "command_line": r"netsh winhttp set proxy 10.0.0.1:8080"}, "high"),
        ("CreateProcessW", {"image": r"C:\Windows\System32\cmd.exe",
                            "command_line": r"netsh interface portproxy add v4tov4 listenport=3389 "
                                            r"connectport=445 connectaddress=10.0.0.5"}, "high"),
        ("CreateProcessW", {"image": r"C:\Windows\System32\cmd.exe",
                            "command_line": r"cmd /c echo 10.0.0.1 example.com >> "
                                            r"C:\Windows\System32\drivers\etc\hosts"}, "high"),
        ("CreateProcessW", {"image": r"C:\Users\Public\dropper.exe",
                            "command_line": r"netsh interface ip set dns name=Ethernet static 10.0.0.1"},
         "critical"),
        ("CreateProcessW", {"image": r"C:\Windows\System32\cmd.exe",
                            "command_line": r"powershell -Command Add-DnsClientNrptRule "
                                            r"-Namespace .corp -NameServers 10.0.0.1"}, "high"),
        ("RegSetValueExW", {"image": r"C:\Program Files\Vendor\cfg.exe",
                            "registry_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion"
                                             r"\Internet Settings",
                            "value_name": "ProxyServer", "value_data": "10.0.0.1:8080"}, "high"),
        ("RegSetValueExW", {"image": r"C:\Users\Public\dropper.exe",
                            "registry_path": r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip"
                                             r"\Parameters\Interfaces\{abc}",
                            "value_name": "NameServer", "value_data": "10.0.0.53"}, "critical"),
        ("CreateProcessW", {"image": r"C:\Windows\System32\cmd.exe",
                            "command_line": r"netsh interface ip show dns"}, None),
        ("CreateProcessW", {"image": r"C:\Windows\System32\cmd.exe",
                            "command_line": r"reg add HKCU\Software\Vendor\App /v ProxyServer /d x /f"},
         None),
    ],
)
def test_network_config_abuse(backend: str, api: str, extra: dict[str, Any],
                              severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev(api, **extra), now=10.0)
    hits = _hits(result, "network_config_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["title"] == "DNS/代理/主机解析配置篡改"
        assert "解析" in hits[0]["reason"] and "代理" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize(
    ("api", "operation", "name"),
    [
        ("LsaEnumerateLogonSessions", "lsa_query", "LsaEnumerateLogonSessions"),
        ("LsaGetLogonSessionData", "lsa_query", "LsaGetLogonSessionData"),
        ("LsaCallAuthenticationPackage", "lsa_query", "LsaCallAuthenticationPackage"),
        ("LsaEnumerateAccountsWithUserRight", "lsa_query", "LsaEnumerateAccountsWithUserRight"),
        ("LsaQueryInformationPolicy", "lsa_query", "LsaQueryInformationPolicy"),
        ("LsaEnumerateAccountRights", "lsa_query", "LsaEnumerateAccountRights"),
    ],
)
def test_lsa_query_normalization(api: str, operation: str, name: str):
    context = normalize_api_call(_ev(api))
    assert context["api"]["name"] == name
    assert context["api"]["operation"] == operation
    assert context["api"]["family"] == "credential"


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("image", "severity"),
    [
        (r"C:\Users\Public\stealer.exe", "critical"),
        (r"C:\Tools\sessions.exe", "high"),
        (r"C:\Windows\System32\lsass.exe", None),
        (r"C:\Program Files\Vendor\query.exe", None),
    ],
)
def test_lsa_query_abuse(backend: str, image: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("LsaGetLogonSessionData", image=image), now=10.0)
    hits = _hits(result, "lsa_query_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["title"] == "LSA 会话/认证信息枚举访问"
        assert "LSA 登录会话" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "command_line", "severity"),
    [
        (r"C:\Windows\System32\cmd.exe", r"wevtutil cl Security", "high"),
        (r"C:\Windows\System32\cmd.exe", r"wevtutil clear-log System", "high"),
        (r"C:\Windows\System32\cmd.exe", r"auditpol /clear", "critical"),
        (r"C:\Windows\System32\cmd.exe",
         r"auditpol /set /category:* /success:disable /failure:disable", "critical"),
        (r"C:\Users\Public\dropper.exe", r"wevtutil cl Security", "critical"),
        (r"C:\Windows\System32\cmd.exe", r"wevtutil qe System /c:5", None),
        (r"C:\Windows\System32\cmd.exe", r"auditpol /get /category:*", None),
    ],
)
def test_log_tamper_abuse(backend: str, caller: str, command_line: str,
                          severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_ev("CreateProcessW", image=caller,
                              command_line=command_line), now=10.0)
    hits = _hits(result, "log_tamper_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["title"] == "事件日志/审计策略被清除或禁用"
        assert "清除事件日志" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_parity_fields_for_new_detectors(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    cases = [
        _ev("CreateProcessW", image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            command_line=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc SQBFAFgA"),
        _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
            command_line=r"wmic process call create calc.exe"),
        _ev("RegSetValueExW", image=r"C:\Tools\cfg.exe",
            registry_path=r"HKCU\Software\Policies\Google\Chrome\ExtensionInstallForcelist",
            value_name="1", value_data="abcdef;https://evil.example.com/update.xml"),
        _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
            command_line=r"netsh winhttp set proxy 10.0.0.1:8080"),
        _ev("LsaEnumerateLogonSessions", image=r"C:\Users\Public\stealer.exe"),
        _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
            command_line=r"wevtutil cl Security"),
    ]
    expected = {
        "office_spawn_abuse": (94.0, "critical", "文档/浏览器衍生脚本宿主执行"),
        "wmi_abuse": (85.0, "high", "WMI 进程创建/事件订阅滥用"),
        "browser_policy_abuse": (94.0, "critical", "浏览器策略/扩展强制配置篡改"),
        "network_config_abuse": (86.0, "high", "DNS/代理/主机解析配置篡改"),
        "lsa_query_abuse": (94.0, "critical", "LSA 会话/认证信息枚举访问"),
        "log_tamper_abuse": (85.0, "high", "事件日志/审计策略被清除或禁用"),
    }
    for raw in cases:
        result = guard.ingest(raw, now=10.0)
        for hit in result["findings"]:
            name = hit["detector"]
            assert name in expected, name
            score, severity, title = expected[name]
            assert hit["score"] == score
            assert hit["severity"] == severity
            assert hit["title"] == title
            assert hit["reason"]
    guard.close()


def test_manager_kill_chain_default_disabled():
    manager = _manager(kill_chain_threshold=0)
    first = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        command_line=r"cmd.exe /c calc.exe"), now=10.0)
    second = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"wmic process call create calc.exe"), now=11.0)
    assert _manager_hits(first, "office_spawn_abuse")
    assert _manager_hits(second, "wmi_abuse")
    assert _manager_hits(second, "kill_chain_correlation") == []
    assert manager.status()["stats"]["kill_chain_hits"] == 0


def test_manager_kill_chain_protect_blocks_when_threshold_reached():
    manager = _manager(mode="protect", kill_chain_threshold=2)
    first = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        command_line=r"cmd.exe /c calc.exe"), now=10.0)
    assert _manager_hits(first, "office_spawn_abuse")
    assert _manager_hits(first, "kill_chain_correlation") == []
    second = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"wmic process call create calc.exe"), now=11.0)
    hits = _manager_hits(second, "kill_chain_correlation")
    assert len(hits) == 1
    assert hits[0]["severity"] == "critical"
    assert hits[0]["score"] == 98.0
    assert hits[0]["title"] == "多阶段攻击行为链关联"
    assert "2 类高风险检测" in hits[0]["reason"]
    assert "office_spawn_abuse" in hits[0]["reason"]
    assert "wmi_abuse" in hits[0]["reason"]
    decision = second["decision"]
    assert decision["action"] == "block"
    assert decision["detector"] == "kill_chain_correlation"
    assert decision["severity"] == "critical"
    assert decision["block"] is True
    assert decision["enforce"] is True
    assert any(ev.get("object", {}).get("detector") == "kill_chain_correlation"
               or "kill_chain" in str(ev) for ev in second["events"])
    status = manager.status()
    assert status["kill_chain"]["active_actors"] == 1
    assert status["stats"]["kill_chain_hits"] == 1
    assert status["stats"]["kill_chain_blocks"] == 1
    # 同一主体冷却期内重复命中不重复产生攻击链事件。
    third = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"netsh interface ip set dns name=Ethernet static 10.0.0.1"), now=12.0)
    assert _manager_hits(third, "network_config_abuse")
    assert _manager_hits(third, "kill_chain_correlation") == []
    assert manager.status()["stats"]["kill_chain_hits"] == 1


def test_manager_kill_chain_monitor_alerts_and_window_expiry():
    manager = _manager(mode="monitor", kill_chain_threshold=2,
                       kill_chain_window_s=10.0, cooldown_s=0.0)
    first = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        command_line=r"cmd.exe /c calc.exe"), now=10.0)
    assert _manager_hits(first, "office_spawn_abuse")
    # 超过窗口后第一类检测过期，不应触发。
    stale = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"wmic process call create calc.exe"), now=30.0)
    assert _manager_hits(stale, "wmi_abuse")
    assert _manager_hits(stale, "kill_chain_correlation") == []
    third = manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"netsh interface ip set dns name=Ethernet static 10.0.0.1"), now=31.0)
    hits = _manager_hits(third, "kill_chain_correlation")
    assert len(hits) == 1
    assert third["decision"]["action"] == "alert"
    assert third["decision"]["detector"] == "kill_chain_correlation"
    assert manager.status()["stats"]["kill_chain_blocks"] == 0
    # 其他主体不受影响，重置后状态清空。
    other = manager.ingest_event(_ev(
        "CreateProcessW", pid=2000, create_time=20,
        image=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        command_line=r"cmd.exe /c calc.exe"), now=32.0)
    assert _manager_hits(other, "office_spawn_abuse")
    assert _manager_hits(other, "kill_chain_correlation") == []
    manager.reset()
    status = manager.status()
    assert status["kill_chain"]["active_actors"] == 0
    assert status["stats"]["kill_chain_hits"] == 0
    assert status["stats"]["kill_chain_blocks"] == 0
    # 关闭阈值同时清空活动主体。
    manager.configure({"kill_chain_threshold": 2})
    manager.ingest_event(_ev(
        "CreateProcessW", image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        command_line=r"cmd.exe /c calc.exe"), now=40.0)
    assert manager.status()["kill_chain"]["active_actors"] == 1
    manager.configure({"kill_chain_threshold": 0})
    assert manager.status()["kill_chain"]["active_actors"] == 0
    assert manager.status()["kill_chain"]["enabled"] is False
