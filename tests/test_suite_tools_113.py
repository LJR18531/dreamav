"""Rust 化与安全工具回归：1.13 批次（凭据保护 + 应用控制/漏洞驱动阻止列表）+ Defender 采集修复。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import (
    app_control_audit,
    credential_security_audit,
    defender_audit,
)

_NEW_TOOLS = {"credential_security_audit", "app_control_audit"}


def _credential_risk_snapshot():
    return {
        "ok": True,
        "wdigest": {"UseLogonCredential": 1},
        "lsa": {
            "RunAsPPL": 0, "RunAsPPLBoot": 0, "LmCompatibilityLevel": 2,
            "NoLmHash": 0, "RestrictAnonymousSAM": 0, "LimitBlankPasswordUse": 0,
        },
        "winlogon": {"AutoAdminLogon": 1, "DefaultPasswordPresent": True},
        "credssp_policy": {"AllowEncryptionOracle": 2},
        "credssp_system": {"AllowEncryptionOracle": 0},
        "warnings": ["credential warning"],
        "generated_at": 1700000000.0,
    }


def _credential_clean_snapshot():
    return {
        "ok": True,
        "wdigest": {"UseLogonCredential": 0},
        "lsa": {
            "RunAsPPL": 1, "RunAsPPLBoot": 2, "LmCompatibilityLevel": 5,
            "NoLmHash": 1, "RestrictAnonymousSAM": 1, "LimitBlankPasswordUse": 1,
        },
        "winlogon": {"AutoAdminLogon": 0, "DefaultPasswordPresent": False},
        "credssp_policy": {"AllowEncryptionOracle": 0},
        "credssp_system": {"AllowEncryptionOracle": 2},
        "warnings": [],
        "generated_at": 1700000000.0,
    }


def _app_risk_snapshot():
    return {
        "ok": True,
        "applocker": [
            {"type": "Script", "enforcement_mode": 0},
            {"type": "exe", "enforcement_mode": 0},
            {"type": "EXE", "enforcement_mode": 1},
            {"type": "", "enforcement_mode": 1},
            "bad",
        ],
        "app_idsvc_start": 4,
        "vulnerable_driver_blocklist": 0,
        "wdac_active_policy_count": 0,
        "wdac_dir_present": True,
        "warnings": ["app warning"],
        "generated_at": 1700000000.0,
    }


def test_batch_113_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])

    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = credential_security_audit.analyze_credential_security(_credential_risk_snapshot())
    r2 = app_control_audit.analyze_app_control(_app_risk_snapshot())
    assert r1["__rust_sentinel__"] == "credential_security_audit"
    assert r2["__rust_sentinel__"] == "app_control_audit"
    assert [c[0] for c in calls] == ["credential_security_audit", "app_control_audit"]
    assert all(c[1] for c in calls)


def test_credential_security_cases_and_rust_python_parity(monkeypatch):
    risk = _credential_risk_snapshot()
    live = credential_security_audit.analyze_credential_security(risk)
    assert live["ok"] is True and live["status"] == "warn"
    assert live["wdigest_use_logon_credential"] == 1
    assert live["lsa_ppl"] == 0 and live["lsa_ppl_boot"] == 0
    assert live["default_password_present"] is True
    assert live["credssp_oracle"] == 2 and live["credssp_oracle_source"] == "policy"
    assert live["high_count"] == 4 and live["medium_count"] == 4 and live["low_count"] == 0
    assert [f["code"] for f in live["findings"]] == [
        "credential_autologon_enabled",
        "credential_blank_password_allowed",
        "credential_credssp_vulnerable",
        "credential_wdigest_cleartext",
        "credential_anonymous_sam_allowed",
        "credential_legacy_ntlm",
        "credential_lm_hash_stored",
        "credential_lsa_ppl_disabled",
    ]
    assert "DefaultPassword 存在值" in live["findings"][0]["detail"]
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = credential_security_audit.analyze_credential_security(risk)
    assert live == py
    monkeypatch.undo()

    clean = credential_security_audit.analyze_credential_security(_credential_clean_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok" and clean["findings"] == []
    assert clean["credssp_oracle"] == 0 and clean["credssp_oracle_source"] == "policy"
    # 未配置任何值时不误报
    empty = credential_security_audit.analyze_credential_security({"ok": True, "generated_at": 1.0})
    assert empty["ok"] is True and empty["findings"] == [] and empty["credssp_oracle_source"] == "default"
    # 系统级 CredSSP=2 且无策略覆盖时也要检出；凭据值绝不进入结果
    secret = "TopSecret-Credential-123!"
    stored = credential_security_audit.scan_credential_security(collector=lambda: {
        "ok": True,
        "winlogon": {"AutoAdminLogon": 0, "DefaultPassword": secret},
        "credssp_system": {"AllowEncryptionOracle": 2},
        "generated_at": 1.0,
    })
    codes = {f["code"] for f in stored["findings"]}
    assert codes == {"credential_stored_default_password", "credential_credssp_vulnerable"}
    assert stored["default_password_present"] is True
    assert stored["credssp_oracle_source"] == "system"
    assert secret not in json.dumps(stored, ensure_ascii=False)


def test_credential_security_errors_and_collector(monkeypatch):
    err = credential_security_audit.analyze_credential_security(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied" and err["warnings"] == ["w"]
    assert err["default_password_present"] is False and err["findings"] == []
    bad_type = credential_security_audit.analyze_credential_security("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = credential_security_audit.scan_credential_security(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = credential_security_audit.scan_credential_security(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    # 用假 winreg 验证采集器只保留 DefaultPassword 是否存在，不携带口令值。
    secret = "CollectorSecret-456!"
    fake = _FakeWinreg({
        credential_security_audit._WINLOGON_KEY: {
            "AutoAdminLogon": 1, "DefaultPassword": secret,
        },
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = credential_security_audit._collect_credential_security()
    assert snap["ok"] is True and snap["winlogon"]["DefaultPasswordPresent"] is True
    assert secret not in json.dumps(snap, ensure_ascii=False)
    analyzed = credential_security_audit.analyze_credential_security(snap)
    assert {f["code"] for f in analyzed["findings"]} == {"credential_autologon_enabled"}
    assert analyzed["lsa_ppl"] is None and analyzed["wdigest_use_logon_credential"] is None


def test_app_control_cases_and_rust_python_parity(monkeypatch):
    risk = _app_risk_snapshot()
    live = app_control_audit.analyze_app_control(risk)
    assert live["ok"] is True and live["status"] == "warn"
    assert live["applocker_configured"] is True
    assert live["applocker_types"] == [
        {"type": "exe", "enforcement_mode": 0, "mode_label": "仅审核"},
        {"type": "Script", "enforcement_mode": 0, "mode_label": "仅审核"},
    ]
    assert live["applocker_audit_only"] is True
    assert live["app_idsvc_start"] == 4 and live["app_idsvc_label"] == "已禁用"
    assert live["app_control_configured"] is True
    assert [(f["severity"], f["code"]) for f in live["findings"]] == [
        ("medium", "applocker_service_disabled"),
        ("medium", "driver_blocklist_disabled"),
        ("low", "applocker_audit_only"),
    ]
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = app_control_audit.analyze_app_control(risk)
    assert live == py
    monkeypatch.undo()

    clean = app_control_audit.analyze_app_control({
        "ok": True,
        "applocker": [{"type": "Exe", "enforcement_mode": 1}],
        "app_idsvc_start": 3, "vulnerable_driver_blocklist": 1,
        "wdac_active_policy_count": 0, "wdac_dir_present": False,
        "warnings": [], "generated_at": 1.0,
    })
    assert clean["ok"] is True and clean["status"] == "ok" and clean["findings"] == []
    assert clean["applocker_types"][0]["mode_label"] == "强制"
    assert clean["app_idsvc_label"] == "手动"

    # 仅 WDAC 活动策略也算已配置；AppLocker 为空时服务禁用不应误报 AppLocker 问题
    wdac_only = app_control_audit.analyze_app_control({
        "ok": True, "applocker": [], "app_idsvc_start": 4,
        "vulnerable_driver_blocklist": 1, "wdac_active_policy_count": 2,
        "wdac_dir_present": True, "warnings": [], "generated_at": 1.0,
    })
    assert wdac_only["app_control_configured"] is True and wdac_only["findings"] == []

    empty = app_control_audit.analyze_app_control({"ok": True, "generated_at": 1.0})
    assert empty["ok"] is True and empty["app_control_configured"] is False
    assert [f["code"] for f in empty["findings"]] == ["app_control_not_configured"]
    assert empty["status"] == "ok" and empty["low_count"] == 1
    # 缺失 enforcement_mode 的行不算“全部仅审核”（即使其他行是仅审核）
    missing_mode = app_control_audit.analyze_app_control({
        "ok": True, "applocker": [{"type": "Exe"}], "app_idsvc_start": 3,
        "vulnerable_driver_blocklist": 1, "wdac_active_policy_count": 0,
        "wdac_dir_present": False, "warnings": [], "generated_at": 1.0,
    })
    assert missing_mode["applocker_audit_only"] is False and missing_mode["findings"] == []
    partial_unknown = app_control_audit.analyze_app_control({
        "ok": True,
        "applocker": [{"type": "Exe", "enforcement_mode": 0}, {"type": "Script"}],
        "app_idsvc_start": 3, "vulnerable_driver_blocklist": 1,
        "wdac_active_policy_count": 0, "wdac_dir_present": False,
        "warnings": [], "generated_at": 1.0,
    })
    assert partial_unknown["applocker_audit_only"] is False
    assert partial_unknown["findings"] == []


def test_app_control_errors_and_collector(monkeypatch):
    err = app_control_audit.analyze_app_control(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied" and err["warnings"] == ["w"]
    assert err["applocker_configured"] is False and err["findings"] == []
    bad_type = app_control_audit.analyze_app_control("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = app_control_audit.scan_app_control(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = app_control_audit.scan_app_control(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    with monkeypatch.context() as m:
        m.setattr(app_control_audit.os, "name", "posix")
        non_win = app_control_audit._collect_app_control()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


class _FakeKey:
    def __init__(self, subkey, values, enum_names):
        self.subkey = subkey
        self.values = values
        self.enum_names = enum_names

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeWinreg:
    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x100
    HKEY_LOCAL_MACHINE = "HKLM"

    def __init__(self, keys, enum_names=None):
        self.keys = keys
        self.enum_names = enum_names or {}

    def OpenKey(self, root, subkey, reserved, access):
        if subkey in self.keys:
            return _FakeKey(subkey, self.keys[subkey], self.enum_names.get(subkey, []))
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)

    def EnumValue(self, handle, index):
        if index < len(handle.enum_names):
            name = handle.enum_names[index]
            return name, 1, 1
        raise OSError("no more values")


def test_defender_collector_marks_policy_sources_as_present(monkeypatch):
    wd = defender_audit._WD_POLICY
    # 主键缺失但策略键存在：必须 defender_present=True 并检出禁用项
    fake = _FakeWinreg({wd: {"DisableAntiVirus": 1}})
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        res = defender_audit.scan_defender_audit()
    assert res["ok"] is True and res["defender_present"] is True
    assert "defender_antivirus_disabled" in {f["code"] for f in res["findings"]}

    # 只有策略排除项存在（主键与其他策略键均缺失）
    ex_key = wd + r"\Exclusions\Paths"
    fake2 = _FakeWinreg({ex_key: {"C:\\Temp\\trusted.exe": 1}}, {ex_key: ["C:\\Temp\\trusted.exe"]})
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake2)
        snap = defender_audit._collect_defender_config()
    assert snap["defender_present"] is True
    assert snap["policy_exclusions"]["paths"] == [r"C:\Temp\trusted.exe"]

    # 主键/策略/排除项全部缺失时不误报存在
    fake3 = _FakeWinreg({})
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake3)
        snap_empty = defender_audit._collect_defender_config()
    assert snap_empty["defender_present"] is False
    res_empty = defender_audit.analyze_defender_config(snap_empty)
    assert res_empty["findings"] == []


def test_new_tools_static_wiring_and_suite(tmp_path, monkeypatch):
    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for action in ("credential_security_scan", "app_control_scan"):
        assert f'"{action}"' in server
        assert f"def {action}(" in api and f"def {action}(" in suite_src
    assert '"id": "credential_security"' in suite_src and '"id": "app_control"' in suite_src
    for card in ("suite-credential-card", "suite-appcontrol-card"):
        assert card in html and card in clarity
    for func in ("renderCredentialSecurity", "scanCredentialSecurity", "bindCredentialSecurity",
                 "renderAppControl", "scanAppControl", "bindAppControl"):
        assert f"function {func}(" in js
    assert "suite-credential-scan" in html and "suite-credential-scan" in js
    assert "suite-appcontrol-scan" in html and "suite-appcontrol-scan" in js
    assert "bindCredentialSecurity();" in js and "bindAppControl();" in js
    assert "api('credential_security_scan')" in js and "api('app_control_scan')" in js

    monkeypatch.setattr(credential_security_audit, "scan_credential_security",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(app_control_audit, "scan_app_control",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert {"credential_security", "app_control"} <= ids
    assert suite.credential_security_scan()["ok"] is True
    assert suite.app_control_scan()["ok"] is True
