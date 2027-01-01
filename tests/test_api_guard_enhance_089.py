"""0.89.0：5 个高置信/低误报 API 行为链检测器（Netsh 助手 DLL 持久化、SafeBoot 篡改、
WDigest 明文凭据缓存、安全工具限制策略、AppCertDlls 注入）双后端正负例与对等性回归。"""
from __future__ import annotations

from typing import Any

import pytest

from dreamav.api_guard import DETECTORS, ApiBehaviorGuard
from dreamav.guard.api_defense import ApiDefenseManager

NEW_DETECTORS = (
    "netsh_helper_abuse",
    "safeboot_tamper_abuse",
    "wdigest_credential_abuse",
    "security_restriction_abuse",
    "appcert_dll_abuse",
)

CMD = r"C:/Windows/System32/cmd.exe"
REG = r"C:/Windows/System32/reg.exe"
PUBLIC_EXE = r"C:/Users/Public/tool.exe"
PF_SETUP = r"C:/Program Files/Vendor/setup.exe"
CFG = r"C:/Program Files/Vendor/cfg.exe"
WOW64_NETSH = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\NetSh"
NETSH = r"HKLM\SOFTWARE\Microsoft\NetSh"
SAFEBOOT_MIN = r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal"
SAFEBOOT_ROOT = r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot"
SAFEBOOT_OPTION = r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Option"
SAFEBOOT_NET = r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\X"
WDigest_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
HKCU_POLICY_SYS = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System"
HKLM_GP_SYS = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System"
HKCU_POLICY_EXPLORER = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
APPCERT_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"
SESSION_MANAGER = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager"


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


def _proc(image: str, command: str) -> dict[str, Any]:
    return {
        "api": "CreateProcessW",
        "image": image,
        "target_pid": 0,
        "synchronous": True,
        "command_line": command,
    }


def _regset(image: str, path: str, name: str, data: str) -> dict[str, Any]:
    return {
        "api": "RegSetValueExW",
        "image": image,
        "target_pid": 0,
        "synchronous": True,
        "registry_path": path,
        "value_name": name,
        "value_data": data,
    }


def _regdel(image: str, path: str) -> dict[str, Any]:
    return {
        "api": "RegDeleteKeyW",
        "image": image,
        "target_pid": 0,
        "synchronous": True,
        "registry_path": path,
    }


# (用例名, 事件, 期望命中的新检测器, 期望严重度)；严重度为 None 表示不应命中该检测器。
_MATRIX: list[tuple[str, dict[str, Any], str, str | None]] = [
    # 1. netsh_helper_abuse
    ("netsh_reg_public_critical",
     _regset(PUBLIC_EXE, NETSH, "helper", r"C:/Users/Public/evil.dll"),
     "netsh_helper_abuse", "critical"),
    ("netsh_reg_pf_high",
     _regset(PF_SETUP, NETSH, "helper", r"D:/Vendor/Helper/helper.dll"),
     "netsh_helper_abuse", "high"),
    ("netsh_reg_wow64_critical",
     _regset(PUBLIC_EXE, WOW64_NETSH, "helper", r"C:/Users/Public/evil.dll"),
     "netsh_helper_abuse", "critical"),
    ("netsh_reg_system_neg",
     _regset(r"C:/Windows/System32/netsh.exe", NETSH, "netsh_http.dll",
             r"C:/Windows/System32/netsh_http.dll"),
     "netsh_helper_abuse", None),
    ("netsh_reg_non_dll_neg",
     _regset(PUBLIC_EXE, NETSH, "helper", r"C:/Users/Public/evil.txt"),
     "netsh_helper_abuse", None),
    ("netsh_cmd_public_critical",
     _proc(CMD, r"netsh.exe add helper C:/Users/Public/h.dll"),
     "netsh_helper_abuse", "critical"),
    ("netsh_cmd_unc_critical",
     _proc(PF_SETUP, r"netsh add helper \\files\share\h.dll"),
     "netsh_helper_abuse", "critical"),
    ("netsh_cmd_system_neg",
     _proc(CMD, r"netsh.exe add helper C:/Windows/System32/h.dll"),
     "netsh_helper_abuse", None),
    ("netsh_cmd_query_neg",
     _proc(CMD, "netsh interface ip show config"),
     "netsh_helper_abuse", None),
    # 2. safeboot_tamper_abuse
    ("safeboot_delete_minimal_critical",
     _regdel(PUBLIC_EXE, SAFEBOOT_MIN), "safeboot_tamper_abuse", "critical"),
    ("safeboot_delete_root_critical",
     _regdel(REG, SAFEBOOT_ROOT), "safeboot_tamper_abuse", "critical"),
    ("safeboot_set_option_critical",
     _regset(CMD, SAFEBOOT_OPTION, "AlternateShell", "cmd.exe"),
     "safeboot_tamper_abuse", "critical"),
    ("safeboot_set_other_high",
     _regset(CFG, SAFEBOOT_NET, "Foo", "1"),
     "safeboot_tamper_abuse", "high"),
    ("safeboot_set_suspicious_critical",
     _regset(PUBLIC_EXE, SAFEBOOT_NET, "Foo", "1"),
     "safeboot_tamper_abuse", "critical"),
    ("safeboot_other_key_neg",
     _regset(CFG, SESSION_MANAGER, "Foo", "1"),
     "safeboot_tamper_abuse", None),
    # 3. wdigest_credential_abuse
    ("wdigest_on_critical",
     _regset(CMD, WDigest_KEY, "UseLogonCredential", "1"),
     "wdigest_credential_abuse", "critical"),
    ("wdigest_true_critical",
     _regset(PUBLIC_EXE, WDigest_KEY, "UseLogonCredential", "true"),
     "wdigest_credential_abuse", "critical"),
    ("wdigest_off_neg",
     _regset(CMD, WDigest_KEY, "UseLogonCredential", "0"),
     "wdigest_credential_abuse", None),
    ("wdigest_other_value_neg",
     _regset(CMD, WDigest_KEY, "Negotiate", "1"),
     "wdigest_credential_abuse", None),
    # 4. security_restriction_abuse
    ("restrict_taskmgr_critical",
     _regset(PUBLIC_EXE, HKCU_POLICY_SYS, "DisableTaskMgr", "1"),
     "security_restriction_abuse", "critical"),
    ("restrict_regtools_high",
     _regset(REG, HKLM_GP_SYS, "DisableRegistryTools", "1"),
     "security_restriction_abuse", "high"),
    ("restrict_norun_high",
     _regset(CMD, HKCU_POLICY_EXPLORER, "NoRun", "1"),
     "security_restriction_abuse", "high"),
    ("restrict_gp_svchost_neg",
     _regset(r"C:/Windows/System32/svchost.exe", HKLM_GP_SYS, "DisableCMD", "1"),
     "security_restriction_abuse", None),
    ("restrict_zero_neg",
     _regset(PUBLIC_EXE, HKCU_POLICY_SYS, "DisableTaskMgr", "0"),
     "security_restriction_abuse", None),
    ("restrict_nonpolicy_neg",
     _regset(PUBLIC_EXE,
             r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
             "NoRun", "1"),
     "security_restriction_abuse", None),
    # 5. appcert_dll_abuse
    ("appcert_public_critical",
     _regset(CMD, APPCERT_KEY, "evil", r"C:/Users/Public/a.dll"),
     "appcert_dll_abuse", "critical"),
    ("appcert_unc_critical",
     _regset(PF_SETUP, APPCERT_KEY, "evil", r"\\srv\share\a.dll"),
     "appcert_dll_abuse", "critical"),
    ("appcert_pf_high",
     _regset(r"C:/Program Files/Vendor/agent.exe", APPCERT_KEY, "agent",
             r"C:/Program Files/Vendor/agent_hook.dll"),
     "appcert_dll_abuse", "high"),
    ("appcert_plain_high",
     _regset(r"C:/Program Files/Vendor/agent.exe", APPCERT_KEY, "agent", "agent_hook"),
     "appcert_dll_abuse", "high"),
    ("appcert_other_key_neg",
     _regset(PUBLIC_EXE, SESSION_MANAGER + r"\KnownDLLs", "foo", r"C:/Users/Public/a.dll"),
     "appcert_dll_abuse", None),
]


def _prepared_events() -> list[tuple[str, dict[str, Any], str, str | None]]:
    prepared = []
    for index, (name, event, detector, severity) in enumerate(_MATRIX):
        row = dict(event)
        row["pid"] = 9000 + index * 10
        row["create_time"] = 100 + index
        prepared.append((name, row, detector, severity))
    return prepared


CASES = _prepared_events()


def test_new_detectors_registered_and_counted():
    assert len(DETECTORS) >= 59
    for name in NEW_DETECTORS:
        assert name in DETECTORS
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        policy = guard.policy()
        assert all(name in policy["detectors"] for name in NEW_DETECTORS)
        counts = guard.status()["stats"]["detector_counts"]
        assert len(counts) == len(DETECTORS)
        assert all(name in counts for name in NEW_DETECTORS)
        guard.close()


def test_new_detectors_can_be_disabled_individually():
    for name in NEW_DETECTORS:
        guard = ApiBehaviorGuard(backend="python")
        try:
            guard.configure({"detectors": [d for d in DETECTORS if d != name]})
            for case_name, row, detector, severity in CASES:
                if detector != name:
                    continue
                result = guard.ingest(dict(row), now=float(row["create_time"]))
                assert not any(f["detector"] == name for f in result["findings"]), case_name
        finally:
            guard.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_detector_matrix_hits_and_negatives(backend: str):
    guard = ApiBehaviorGuard(backend=backend)
    try:
        for case_name, row, detector, severity in CASES:
            result = guard.ingest(dict(row), now=float(row["create_time"]))
            hits = [f for f in result["findings"] if f["detector"] == detector]
            if severity is None:
                assert hits == [], f"{backend}/{case_name} 误报: {hits}"
            else:
                assert hits, f"{backend}/{case_name} 未命中 {detector}"
                assert hits[0]["severity"] == severity, f"{backend}/{case_name}: {hits[0]}"
    finally:
        guard.close()


def test_new_detector_titles_and_scores():
    expected = {
        "netsh_helper_abuse": ("Netsh 助手 DLL 持久化", 94.0, 86.0),
        "safeboot_tamper_abuse": ("安全模式配置篡改（SafeBoot）", 94.0, 86.0),
        "wdigest_credential_abuse": ("WDigest 明文凭据缓存被启用", 94.0, 86.0),
        "security_restriction_abuse": ("安全工具/管理限制策略被启用", 93.0, 85.0),
        "appcert_dll_abuse": ("AppCertDlls 注入持久化", 94.0, 86.0),
    }
    guard = ApiBehaviorGuard(backend="python")
    try:
        for case_name, row, detector, severity in CASES:
            if severity is None:
                continue
            result = guard.ingest(dict(row), now=float(row["create_time"]))
            hit = next(f for f in result["findings"] if f["detector"] == detector)
            title, critical_score, high_score = expected[detector]
            assert hit["title"] == title, case_name
            assert hit["score"] == (critical_score if severity == "critical" else high_score)
    finally:
        guard.close()


def test_python_and_rust_findings_are_equivalent_on_matrix():
    if "rust" not in BACKENDS:
        pytest.skip("Rust 核心不可用")
    for case_name, row, _detector, _severity in CASES:
        py_guard = ApiBehaviorGuard(backend="python")
        rs_guard = ApiBehaviorGuard(backend="rust")
        try:
            py_result = py_guard.ingest(dict(row), now=float(row["create_time"]))
            rs_result = rs_guard.ingest(dict(row), now=float(row["create_time"]))
        finally:
            py_guard.close()
            rs_guard.close()

        def _fields(result: dict[str, Any]) -> list[tuple[Any, ...]]:
            return [
                (f["detector"], f["severity"], f["score"], f["title"], f["reason"])
                for f in result["findings"]
            ]

        assert _fields(py_result) == _fields(rs_result), case_name
        assert py_result["decision"] == rs_result["decision"], case_name


def test_benign_daily_activity_has_no_new_detector_findings():
    benign = [
        _proc(CMD, "netsh interface ip show config"),
        _proc(CMD, "netsh advfirewall show allprofiles"),
        _regset(CFG, r"HKLM\SOFTWARE\Vendor\App", "Setting", "1"),
        _regset(r"C:/Windows/System32/svchost.exe", HKLM_GP_SYS, "DisableCMD", "1"),
        _regset(CMD, WDigest_KEY, "UseLogonCredential", "0"),
        _regset(CFG, r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
                "PendingFileRenameOperations", r"\??\C:/Temp/a.tmp"),
    ]
    for backend in BACKENDS:
        guard = ApiBehaviorGuard(backend=backend)
        try:
            for index, event in enumerate(benign):
                row = dict(event)
                row["pid"] = 12000 + index
                row["create_time"] = 200 + index
                result = guard.ingest(row, now=float(row["create_time"]))
                hits = [f for f in result["findings"] if f["detector"] in NEW_DETECTORS]
                assert hits == [], f"{backend} 良性事件误报: {event} -> {hits}"
        finally:
            guard.close()


def test_manager_block_detectors_accepts_new_detector_names():
    manager = ApiDefenseManager({
        "kernel_guard_enabled": False,
        "builtin_api_rules": False,
        "mode": "protect",
        "block_detectors": ["netsh_helper_abuse", "wdigest_credential_abuse"],
    })
    try:
        event = _proc(CMD, r"netsh.exe add helper C:/Users/Public/h.dll")
        event.update({"pid": 14001, "create_time": 300})
        result = manager.ingest_event(event, now=300.0)
        assert result["decision"]["action"] == "block"
        assert result["decision"]["detector"] == "netsh_helper_abuse"
        benign = _proc(CMD, "netsh interface ip show config")
        benign.update({"pid": 14002, "create_time": 301})
        benign_result = manager.ingest_event(benign, now=301.0)
        assert benign_result["decision"]["action"] != "block"
    finally:
        manager.close()
