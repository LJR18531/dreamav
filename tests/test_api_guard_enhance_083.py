from __future__ import annotations

from typing import Any

import pytest

from dreamav.api_guard import DETECTORS, ApiBehaviorGuard
from dreamav.guard.api_defense import ApiDefenseManager

NEW_DETECTORS = (
    "shell_folder_abuse",
    "native_messaging_abuse",
    "print_provider_abuse",
    "lsa_package_abuse",
    "office_addin_abuse",
    "winlogon_extension_abuse",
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


def _reg(path: str, value_name: str, data: str, **extra: Any) -> dict[str, Any]:
    return _ev("RegSetValueExW", registry_path=path, value_name=value_name,
               value_data=data, **extra)


def _hits(result: dict[str, Any], detector: str | None = None) -> list[dict[str, Any]]:
    rows = list(result.get("findings") or [])
    if detector is not None:
        rows = [row for row in rows if row.get("detector") == detector]
    return rows


def _manager(**policy: Any) -> ApiDefenseManager:
    base = {"kernel_guard_enabled": False, "builtin_api_rules": False}
    base.update(policy)
    return ApiDefenseManager(base)


def test_new_detectors_registered():
    for name in NEW_DETECTORS:
        assert name in DETECTORS
    assert len(DETECTORS) >= 48
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        policy = guard.policy()
        assert all(name in policy["detectors"] for name in NEW_DETECTORS)
        counts = guard.status()["stats"]["detector_counts"]
        assert len(counts) == len(DETECTORS)
        assert all(name in counts for name in NEW_DETECTORS)
        guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "path", "value_name", "data", "severity"),
    [
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Startup", r"C:\Users\Public\Startup", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Desktop", r"\\server\share\Desktop", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Startup", r"C:\Temp\evil", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
         "Startup", r"D:\evil\Startup", "high"),
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "AppData", r"%USERPROFILE%\AppData\Roaming", None),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Personal", r"%USERPROFILE%\Documents", None),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Startup", r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup", None),
        (r"C:\Tools\cfg.exe", r"HKCU\Software\Vendor\App", "Startup", r"D:\evil", None),
    ],
)
def test_shell_folder_abuse(backend: str, caller: str, path: str, value_name: str,
                            data: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_reg(path, value_name, data, image=caller), now=10.0)
    hits = _hits(result, "shell_folder_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["score"] == (94.0 if severity == "critical" else 86.0)
        assert hits[0]["title"] == "用户 Shell 文件夹重定向劫持"
        assert "Shell 文件夹" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "path", "value_name", "data", "severity"),
    [
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.evil.host", "",
         r"C:\Users\Public\host\manifest.json", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.app", "(Default)",
         r"C:\Temp\host\manifest.json", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Mozilla\NativeMessagingHosts\com.app", "",
         r"C:\Program Files\Vendor\host\host.exe", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.ok", "",
         r"C:\Program Files\Vendor\host\manifest.json", None),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.ok", "",
         r"C:\Users\alice\AppData\Local\Vendor\manifest.json", None),
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.evil", "Other",
         r"C:\Users\Public\host\manifest.json", None),
    ],
)
def test_native_messaging_abuse(backend: str, caller: str, path: str, value_name: str,
                                data: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_reg(path, value_name, data, image=caller), now=10.0)
    hits = _hits(result, "native_messaging_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["score"] == (94.0 if severity == "critical" else 86.0)
        assert hits[0]["title"] == "浏览器本机消息宿主注册篡改"
        assert "本机消息宿主" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "path", "value_name", "data", "severity"),
    [
        (r"C:\Users\Public\dropper.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\EvilMon", "Driver",
         r"C:\Users\Public\evil.dll", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64"
         r"\Print Processors\evil", "Driver", "evil.dll", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers\Evil", "Driver",
         r"\\server\share\evil.dll", "high"),
        (r"C:\Program Files\Vendor\installer.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\EvilMon", "Driver",
         r"C:\Users\Public\evil.dll", None),
        (r"C:\Tools\cfg.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers\Legit", "Name",
         "Vendor Print Provider", None),
        (r"C:\Tools\cfg.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Good", "Driver",
         r"C:\Windows\System32\spool\drivers\x64\3\good.dll", None),
    ],
)
def test_print_provider_abuse(backend: str, caller: str, path: str, value_name: str,
                              data: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_reg(path, value_name, data, image=caller), now=10.0)
    hits = _hits(result, "print_provider_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["score"] == (94.0 if severity == "critical" else 86.0)
        assert hits[0]["title"] == "打印提供程序/监视器注册劫持"
        assert "打印提供程序" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "path", "value_name", "data", "severity"),
    [
        (r"C:\Users\Public\dropper.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages",
         r"C:\Users\Public\evil.dll", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Authentication Packages",
         "evil.dll", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OsConfig", "Notification Packages",
         r"C:\Users\Public\evil.dll", "high"),
        (r"C:\Program Files\Vendor\installer.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages",
         r"C:\Users\Public\evil.dll", None),
        (r"C:\Tools\cfg.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages",
         "kerberos msv1_0 schannel wdigest", None),
        (r"C:\Users\Public\dropper.exe",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages",
         "kerberos msv1_0", None),
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Vendor\App", "Security Packages", r"C:\Users\Public\evil.dll", None),
    ],
)
def test_lsa_package_abuse(backend: str, caller: str, path: str, value_name: str,
                           data: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_reg(path, value_name, data, image=caller), now=10.0)
    hits = _hits(result, "lsa_package_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["score"] == (94.0 if severity == "critical" else 86.0)
        assert hits[0]["title"] == "LSA 认证/安全包配置篡改"
        assert "LSA 包列表" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "path", "value_name", "data", "severity"),
    [
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Microsoft\Office\Word\Addins\Evil.Addin", "Manifest",
         "http://evil.example.com/addin.vsto", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Office\Excel\Addins\Vendor.Addin", "ManifestPath",
         r"C:\Users\Public\addin.vsto", "high"),
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Microsoft\Office\Word\Addins\Evil.Addin", "LoadBehavior",
         "3", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Office\Word\Addins\Vendor.Addin", "LoadBehavior",
         "3", None),
        (r"C:\Users\Public\dropper.exe",
         r"HKCU\Software\Microsoft\Office\Word\Addins\Vendor.Addin", "LoadBehavior",
         "0", None),
        (r"C:\Program Files\Vendor\installer.exe",
         r"HKCU\Software\Microsoft\Office\Word\Addins\Vendor.Addin", "Manifest",
         r"C:\Program Files\Vendor\Addin\addin.vsto", None),
        (r"C:\Tools\cfg.exe",
         r"HKCU\Software\Microsoft\Office\Word\Addins\Vendor.Addin", "Manifest",
         r"C:\Users\alice\AppData\Local\Vendor\addin.vsto", None),
    ],
)
def test_office_addin_abuse(backend: str, caller: str, path: str, value_name: str,
                            data: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_reg(path, value_name, data, image=caller), now=10.0)
    hits = _hits(result, "office_addin_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["score"] == (94.0 if severity == "critical" else 86.0)
        assert hits[0]["title"] == "Office 加载项注册劫持"
        assert "Office 加载项" in hits[0]["reason"]
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("caller", "path", "value_name", "data", "severity"),
    [
        (r"C:\Users\Public\dropper.exe",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "GinaDLL",
         r"C:\Users\Public\evil.dll", "critical"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Notify",
         r"C:\Users\Public\evil.dll", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\Evil",
         "DllName", "evil.dll", "high"),
        (r"C:\Tools\cfg.exe",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Notify",
         "https://evil.example.com/x.dll", "high"),
        (r"C:\Users\Public\dropper.exe",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "AppSetup",
         r"C:\Windows\System32\userinit.exe", None),
        (r"C:\Users\Public\dropper.exe",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Notify",
         r"C:\Windows\System32\legit.dll", None),
        (r"C:\Tools\cfg.exe",
         r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell",
         "explorer.exe", None),
    ],
)
def test_winlogon_extension_abuse(backend: str, caller: str, path: str, value_name: str,
                                  data: str, severity: str | None):
    guard = ApiBehaviorGuard(backend=backend)
    result = guard.ingest(_reg(path, value_name, data, image=caller), now=10.0)
    hits = _hits(result, "winlogon_extension_abuse")
    if severity is None:
        assert hits == []
    else:
        assert len(hits) == 1
        assert hits[0]["severity"] == severity
        assert hits[0]["score"] == (94.0 if severity == "critical" else 86.0)
        assert hits[0]["title"] == "Winlogon 扩展配置篡改"
        assert "Winlogon 扩展项" in hits[0]["reason"]
    guard.close()


BENIGN_EVENTS = [
    _ev("CreateProcessW", image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        command_line=r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" '
                     r'"C:\Users\alice\Documents\report.docx"'),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"netsh interface ip show dns"),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"auditpol /get /category:*"),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"wevtutil qe System /c:5"),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"certutil -hashfile C:\Windows\System32\drivers\etc\hosts SHA256"),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"bitsadmin /list /allusers"),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"mshta about:blank"),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"schtasks /query /fo list"),
    _ev("CreateProcessW", image=r"C:\Windows\System32\cmd.exe",
        command_line=r"powershell.exe -Command Get-Process"),
    _ev("CredReadW", image=r"C:\Program Files\Vendor\app.exe"),
    _ev("RegSetValueExW", image=r"C:\Tools\app.exe",
        registry_path=r"HKCU\Software\Vendor\App", value_name="Theme", value_data="dark"),
    _reg(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Startup", r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
         image=r"C:\Tools\app.exe"),
    _reg(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Desktop", r"%USERPROFILE%\Desktop", image=r"C:\Tools\app.exe"),
    _reg(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "Personal", r"%USERPROFILE%\Documents", image=r"C:\Tools\app.exe"),
    _reg(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
         "AppData", r"%USERPROFILE%\AppData\Roaming", image=r"C:\Tools\app.exe"),
    _reg(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.ok", "",
         r"C:\Program Files\Vendor\host\manifest.json", image=r"C:\Tools\app.exe"),
    _reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers\Legit", "Name",
         "Vendor Print Provider", image=r"C:\Tools\app.exe"),
    _reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages",
         "kerberos msv1_0 schannel wdigest", image=r"C:\Program Files\Vendor\app.exe"),
    _reg(r"HKCU\Software\Microsoft\Office\16.0\Word\Addins\Vendor.Addin", "LoadBehavior",
         "3", image=r"C:\Program Files\Vendor\installer.exe"),
    _reg(r"HKCU\Software\Microsoft\Office\16.0\Word\Security", "VBAWarnings", "4",
         image=r"C:\Tools\app.exe"),
    _reg(r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell",
         "explorer.exe", image=r"C:\Tools\app.exe"),
    _reg(r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "AppSetup",
         r"C:\Windows\System32\userinit.exe", image=r"C:\Tools\app.exe"),
]


@pytest.mark.parametrize("backend", BACKENDS)
def test_benign_system_activity_no_false_positives(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    for index, raw in enumerate(BENIGN_EVENTS):
        result = guard.ingest(raw, now=10.0 + index)
        assert result["findings"] == [], (index, raw.get("api"), result["findings"])
        assert result["decision"]["action"] == "allow"
    guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_parity_fields_for_new_detectors(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    cases = [
        _reg(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
             "Startup", r"C:\Users\Public\Startup"),
        _reg(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.evil", "",
             r"C:\Users\Public\host\manifest.json"),
        _reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Evil", "Driver",
             r"C:\Users\Public\evil.dll"),
        _reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages",
             r"C:\Users\Public\evil.dll"),
        _reg(r"HKCU\Software\Microsoft\Office\Word\Addins\Evil", "Manifest",
             "http://evil.example.com/addin.vsto"),
        _reg(r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "GinaDLL",
             r"C:\Users\Public\evil.dll"),
    ]
    expected = {
        "shell_folder_abuse": (94.0, "critical", "用户 Shell 文件夹重定向劫持"),
        "native_messaging_abuse": (94.0, "critical", "浏览器本机消息宿主注册篡改"),
        "print_provider_abuse": (94.0, "critical", "打印提供程序/监视器注册劫持"),
        "lsa_package_abuse": (94.0, "critical", "LSA 认证/安全包配置篡改"),
        "office_addin_abuse": (94.0, "critical", "Office 加载项注册劫持"),
        "winlogon_extension_abuse": (94.0, "critical", "Winlogon 扩展配置篡改"),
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


def test_manager_block_detectors_with_new_detector():
    manager = _manager(mode="monitor", cooldown_s=0.0,
                       block_detectors=["shell_folder_abuse"])
    event = _reg(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        "Startup", r"C:\Users\Public\Startup")
    result = manager.ingest_event(event, now=10.0)
    assert _hits(result.get("assessment") or {}, "shell_folder_abuse")
    assert result["decision"]["action"] == "block"
    assert result["decision"]["detector"] == "shell_folder_abuse"
    assert manager.status()["stats"]["block_detector_blocks"] == 1
    async_event = _reg(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        "Startup", r"C:\Users\Public\Startup", synchronous=False)
    async_result = manager.ingest_event(async_event, now=11.0)
    assert _hits(async_result.get("assessment") or {}, "shell_folder_abuse")
    assert async_result["decision"]["action"] == "alert"
    assert manager.status()["stats"]["block_detector_blocks"] == 1
