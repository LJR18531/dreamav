"""Rust 化与安全工具回归：1.14 批次（UAC 令牌策略 + SMB 协议/签名）+ Office 采集视图修复。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import (
    office_macro_audit,
    smb_protocol_audit,
    uac_security_audit,
)

_NEW_TOOLS = {"uac_security_audit", "smb_protocol_audit"}


def _uac_risk_snapshot():
    return {
        "ok": True,
        "settings": {
            "EnableLUA": 1,
            "ConsentPromptBehaviorAdmin": 0,
            "PromptOnSecureDesktop": 0,
            "LocalAccountTokenFilterPolicy": 1,
            "FilterAdministratorToken": 0,
            "EnableVirtualization": 1,
        },
        "warnings": ["uac warning"],
        "generated_at": 1700000000.0,
    }


def _smb_risk_snapshot():
    return {
        "ok": True,
        "server": {
            "RequireSecuritySignature": 0,
            "EnableSecuritySignature": 0,
            "RestrictNullSessAccess": 0,
            "NullSessionPipes": ["", "browser", "browser", "spoolss"],
            "NullSessionShares": ["public"],
            "SMB1": 1,
        },
        "workstation": {
            "RequireSecuritySignature": 0,
            "EnableSecuritySignature": 0,
            "AllowInsecureGuestAuth": 1,
            "EnablePlainTextPassword": 1,
        },
        "policy": {"AllowInsecureGuestAuth": 1},
        "smb1_client_start": 3,
        "warnings": ["smb warning"],
        "generated_at": 1700000000.0,
    }


def _tool_result(snapshot, analyzer):
    live = analyzer(snapshot)
    original = rust_core.tool_analyze
    rust_core.tool_analyze = lambda *a, **k: None
    try:
        py = analyzer(snapshot)
    finally:
        rust_core.tool_analyze = original
    return live, py


def test_batch_114_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])

    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = uac_security_audit.analyze_uac_security(_uac_risk_snapshot())
    r2 = smb_protocol_audit.analyze_smb_protocol(_smb_risk_snapshot())
    assert r1["__rust_sentinel__"] == "uac_security_audit"
    assert r2["__rust_sentinel__"] == "smb_protocol_audit"
    assert [c[0] for c in calls] == ["uac_security_audit", "smb_protocol_audit"]
    assert all(c[1] for c in calls)


def test_uac_security_cases_and_rust_python_parity(monkeypatch):
    risk = _uac_risk_snapshot()
    live, py = _tool_result(risk, uac_security_audit.analyze_uac_security)
    assert live == py
    assert live["ok"] is True and live["status"] == "warn"
    assert live["enable_lua"] == 1
    assert live["consent_prompt_behavior_admin"] == 0
    assert live["consent_prompt_behavior_admin_label"] == "不提示直接提升（最弱）"
    assert live["prompt_on_secure_desktop"] == 0
    assert live["local_account_token_filter_policy"] == 1
    assert live["filter_administrator_token"] == 0
    assert live["enable_virtualization"] == 1
    assert live["high_count"] == 1 and live["medium_count"] == 2 and live["low_count"] == 0
    assert [f["code"] for f in live["findings"]] == [
        "uac_admin_no_prompt",
        "uac_local_account_token_filter_policy_enabled",
        "uac_secure_desktop_disabled",
    ]

    # UAC 关闭只报根因，不叠加提示行为/安全桌面/令牌过滤告警
    disabled, py2 = _tool_result({
        "ok": True,
        "settings": {
            "EnableLUA": 0, "ConsentPromptBehaviorAdmin": 0,
            "PromptOnSecureDesktop": 0, "LocalAccountTokenFilterPolicy": 1,
        },
        "generated_at": 1.0,
    }, uac_security_audit.analyze_uac_security)
    assert disabled == py2
    assert [(f["severity"], f["code"]) for f in disabled["findings"]] == [
        ("high", "uac_disabled"),
    ]

    # 显式安全值 / UAC 未配置（默认开启）时不误报
    for snapshot in (
        {"ok": True, "settings": {
            "EnableLUA": 1, "ConsentPromptBehaviorAdmin": 2,
            "PromptOnSecureDesktop": 1, "LocalAccountTokenFilterPolicy": 0,
            "FilterAdministratorToken": 0, "EnableVirtualization": 1,
        }, "generated_at": 1.0},
        {"ok": True, "generated_at": 1.0},
        {"ok": True, "settings": {}, "generated_at": 1.0},
    ):
        clean, clean_py = _tool_result(snapshot, uac_security_audit.analyze_uac_security)
        assert clean == clean_py
        assert clean["ok"] is True and clean["status"] == "ok" and clean["findings"] == []

    # 异常 ConsentPromptBehaviorAdmin 取值只给低关注提示；未配置安全桌面不告警
    invalid, invalid_py = _tool_result({
        "ok": True, "settings": {"EnableLUA": 1, "ConsentPromptBehaviorAdmin": 9},
        "generated_at": 1.0,
    }, uac_security_audit.analyze_uac_security)
    assert invalid == invalid_py
    assert [(f["severity"], f["code"]) for f in invalid["findings"]] == [
        ("low", "uac_invalid_consent_setting"),
    ]
    assert invalid["status"] == "ok" and invalid["low_count"] == 1
    assert invalid["consent_prompt_behavior_admin_label"] == "未配置/默认"

    # 只配置远程令牌过滤策略也要按默认 UAC 开启处理并检出
    token_only, token_py = _tool_result({
        "ok": True, "settings": {"LocalAccountTokenFilterPolicy": 1},
        "generated_at": 1.0,
    }, uac_security_audit.analyze_uac_security)
    assert token_only == token_py
    assert [f["code"] for f in token_only["findings"]] == [
        "uac_local_account_token_filter_policy_enabled",
    ]


def test_uac_security_errors_and_collector(monkeypatch):
    err = uac_security_audit.analyze_uac_security(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied" and err["warnings"] == ["w"]
    assert err["enable_lua"] is None and err["findings"] == []
    bad_type = uac_security_audit.analyze_uac_security("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = uac_security_audit.scan_uac_security(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = uac_security_audit.scan_uac_security(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", uac_security_audit._UAC_KEY): {
            "EnableLUA": 1, "ConsentPromptBehaviorAdmin": 0,
            "PromptOnSecureDesktop": 0, "PromptOnSecureDesktopExtra": 9,
        },
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = uac_security_audit._collect_uac_security()
    assert snap["ok"] is True
    assert snap["settings"]["EnableLUA"] == 1
    assert snap["settings"]["LocalAccountTokenFilterPolicy"] is None
    assert "PromptOnSecureDesktopExtra" not in snap["settings"]
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = uac_security_audit.analyze_uac_security(snap)
    assert {f["code"] for f in res["findings"]} == {
        "uac_admin_no_prompt", "uac_secure_desktop_disabled",
    }


def test_smb_protocol_cases_and_rust_python_parity(monkeypatch):
    risk = _smb_risk_snapshot()
    live, py = _tool_result(risk, smb_protocol_audit.analyze_smb_protocol)
    assert live == py
    assert live["ok"] is True and live["status"] == "warn"
    assert live["null_session_pipes"] == ["browser", "spoolss"]
    assert live["null_session_shares"] == ["public"]
    assert live["allow_insecure_guest_auth"] == 1
    assert live["allow_insecure_guest_auth_source"] == "policy"
    assert live["smb1_client_start"] == 3 and live["smb1_client_label"] == "手动"
    assert live["high_count"] == 3 and live["medium_count"] == 6 and live["low_count"] == 0
    assert [f["code"] for f in live["findings"]] == [
        "smb_null_session_access_allowed",
        "smb_null_session_shares_exposed",
        "smb_plaintext_password_enabled",
        "smb1_client_enabled",
        "smb1_server_enabled",
        "smb_client_signing_not_required",
        "smb_insecure_guest_auth_enabled",
        "smb_null_session_pipes_exposed",
        "smb_server_signing_not_required",
    ]

    # 组策略显式禁用不安全的来宾登录时覆盖工作站侧旧值；空字符串不是管道暴露
    clean, clean_py = _tool_result({
        "ok": True,
        "server": {"NullSessionPipes": [""], "NullSessionShares": [],
                   "RequireSecuritySignature": 1, "EnableSecuritySignature": 1,
                   "RestrictNullSessAccess": 1, "SMB1": 0},
        "workstation": {"AllowInsecureGuestAuth": 1, "RequireSecuritySignature": 1,
                        "EnableSecuritySignature": 1, "EnablePlainTextPassword": 0},
        "policy": {"AllowInsecureGuestAuth": 0},
        "smb1_client_start": 4,
        "generated_at": 1.0,
    }, smb_protocol_audit.analyze_smb_protocol)
    assert clean == clean_py
    assert clean["ok"] is True and clean["status"] == "ok" and clean["findings"] == []
    assert clean["allow_insecure_guest_auth"] == 0
    assert clean["allow_insecure_guest_auth_source"] == "policy"
    assert clean["null_session_pipes"] == []

    # 未配置项全部不误报；空快照也正常
    empty, empty_py = _tool_result({"ok": True, "generated_at": 1.0},
                                   smb_protocol_audit.analyze_smb_protocol)
    assert empty == empty_py
    assert empty["ok"] is True and empty["findings"] == []
    assert empty["allow_insecure_guest_auth_source"] == "default"

    # 仅关闭 EnableSecuritySignature（未显式 Require=0）给低关注提示
    low, low_py = _tool_result({
        "ok": True, "server": {"EnableSecuritySignature": 0},
        "workstation": {"EnableSecuritySignature": 0},
        "generated_at": 1.0,
    }, smb_protocol_audit.analyze_smb_protocol)
    assert low == low_py
    assert [(f["severity"], f["code"]) for f in low["findings"]] == [
        ("low", "smb_client_signing_disabled"),
        ("low", "smb_server_signing_disabled"),
    ]
    assert low["status"] == "ok" and low["low_count"] == 2

    # 字符串多值列表清洗、去重；工作站来源的来宾登录
    stringy, stringy_py = _tool_result({
        "ok": True,
        "server": {"NullSessionPipes": "pipe1,,pipe2;pipe1"},
        "workstation": {"AllowInsecureGuestAuth": 1},
        "generated_at": 1.0,
    }, smb_protocol_audit.analyze_smb_protocol)
    assert stringy == stringy_py
    assert stringy["null_session_pipes"] == ["pipe1", "pipe2"]
    assert stringy["allow_insecure_guest_auth_source"] == "workstation"
    assert {f["code"] for f in stringy["findings"]} == {
        "smb_insecure_guest_auth_enabled", "smb_null_session_pipes_exposed",
    }


def test_smb_protocol_errors_and_collector(monkeypatch):
    err = smb_protocol_audit.analyze_smb_protocol(
        {"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied" and err["warnings"] == ["w"]
    assert err["null_session_pipes"] == [] and err["findings"] == []
    bad_type = smb_protocol_audit.analyze_smb_protocol("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = smb_protocol_audit.scan_smb_protocol(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = smb_protocol_audit.scan_smb_protocol(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", smb_protocol_audit._SERVER_KEY): {
            "RequireSecuritySignature": 0, "RestrictNullSessAccess": 1,
            "NullSessionPipes": [""], "NullSessionShares": [],
        },
        ("HKLM", smb_protocol_audit._WORKSTATION_KEY): {
            "AllowInsecureGuestAuth": 1,
        },
        ("HKLM", smb_protocol_audit._SMB1_CLIENT_KEY): {"Start": 4},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = smb_protocol_audit._collect_smb_protocol()
    assert snap["ok"] is True
    assert snap["policy"]["AllowInsecureGuestAuth"] is None
    assert snap["smb1_client_start"] == 4
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = smb_protocol_audit.analyze_smb_protocol(snap)
    assert {f["code"] for f in res["findings"]} == {
        "smb_server_signing_not_required", "smb_insecure_guest_auth_enabled",
    }
    assert res["null_session_pipes"] == []

    with monkeypatch.context() as m:
        m.setattr(smb_protocol_audit.os, "name", "posix")
        non_win = smb_protocol_audit._collect_smb_protocol()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


class _FakeKey:
    def __init__(self, values, subkeys):
        self.values = values
        self.subkeys = subkeys

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeWinreg:
    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x100
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_CURRENT_USER = "HKCU"

    def __init__(self, keys, subkeys=None):
        self.keys = keys
        self.subkeys = subkeys or {}
        self.opens = []

    def OpenKey(self, root, subkey, reserved, access):
        self.opens.append((root, subkey, access))
        if (root, subkey) in self.keys:
            return _FakeKey(self.keys[(root, subkey)], self.subkeys.get((root, subkey), []))
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)

    def EnumKey(self, handle, index):
        if index < len(handle.subkeys):
            return handle.subkeys[index]
        raise OSError("no more keys")


def test_office_collector_uses_64bit_view_for_enumeration_and_trusted_locations(monkeypatch):
    fake = _FakeWinreg(
        {
            ("HKCU", r"Software\Microsoft\Office"): {},
            ("HKCU", r"Software\Microsoft\Office\16.0\Word\Security"): {"VBAWarnings": 2},
            ("HKCU", r"Software\Microsoft\Office\16.0\Word\Security\Trusted Locations"): {},
            ("HKCU", r"Software\Microsoft\Office\16.0\Word\Security\Trusted Locations\Location1"): {
                "Path": "C:\\Temp\\", "AllowSubfolders": 0, "Description": "test",
            },
        },
        {
            ("HKCU", r"Software\Microsoft\Office"): ["16.0"],
            ("HKCU", r"Software\Microsoft\Office\16.0\Word\Security\Trusted Locations"): ["Location1"],
        },
    )
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = office_macro_audit._collect_office_macro()
    assert snap["ok"] is True and "16.0" in snap["versions"]
    assert any(loc["path"] == "C:\\Temp\\" and loc["scope"] == "user"
               for loc in snap["trusted_locations"])
    assert any(row["version"] == "16.0" and row["app"] == "word"
               and row["user"].get("VBAWarnings") == 2 for row in snap["settings"])
    # 所有注册表打开都必须带 WOW64_64KEY，避免 32 位 Python 枚举/读取到不同视图
    assert fake.opens and all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = office_macro_audit.analyze_office_macro(snap)
    assert res["ok"] is True
    assert {f["code"] for f in res["findings"]} == {"office_trusted_location_writable"}


def test_new_tools_static_wiring_and_suite(tmp_path, monkeypatch):
    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for action in ("uac_security_scan", "smb_protocol_scan"):
        assert f'"{action}"' in server
        assert f"def {action}(" in api and f"def {action}(" in suite_src
    assert '"id": "uac_security"' in suite_src and '"id": "smb_protocol"' in suite_src
    for card in ("suite-uac-card", "suite-smb-card"):
        assert card in html and card in clarity
    for func in ("renderUacSecurity", "scanUacSecurity", "bindUacSecurity",
                 "renderSmbProtocol", "scanSmbProtocol", "bindSmbProtocol"):
        assert f"function {func}(" in js
    assert "suite-uac-scan" in html and "suite-uac-scan" in js
    assert "suite-smb-scan" in html and "suite-smb-scan" in js
    assert "bindUacSecurity();" in js and "bindSmbProtocol();" in js
    assert "api('uac_security_scan')" in js and "api('smb_protocol_scan')" in js

    monkeypatch.setattr(uac_security_audit, "scan_uac_security",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(smb_protocol_audit, "scan_smb_protocol",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert {"uac_security", "smb_protocol"} <= ids
    assert suite.uac_security_scan()["ok"] is True
    assert suite.smb_protocol_scan()["ok"] is True
