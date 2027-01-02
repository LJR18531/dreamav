"""Rust 化与安全工具回归：1.12 批次（RDP 安全 / Office 宏安全）+ Defender 优先级修复。"""
from __future__ import annotations

from pathlib import Path

from dreamav import rust_core
from dreamav.scan import defender_audit, office_macro_audit, rdp_security_audit

_NEW_TOOLS = {"rdp_security_audit", "office_macro_audit"}


def _rdp_risk_snapshot():
    return {
        "ok": True,
        "top": {"fDenyTSConnections": 1},
        "rdp_tcp": {
            "PortNumber": "70000", "UserAuthentication": 1, "SecurityLayer": 2,
            "MinEncryptionLevel": 3, "fDisableClip": 0, "fDisableCdm": 0,
        },
        "policy": {
            "fDenyTSConnections": 0, "UserAuthentication": 0, "SecurityLayer": 0,
            "MinEncryptionLevel": 1, "fDisableClip": 1, "fDisableCdm": 0,
        },
        "warnings": ["read warning"],
        "generated_at": 1700000000.0,
    }


def _office_risk_snapshot():
    return {
        "ok": True,
        "versions": ["16.0", "15.0", "16.0", "", None],
        "settings": [
            {"version": "16.0", "app": "Word",
             "user": {"VBAWarnings": 1, "AccessVBOM": 1, "BlockContentExecutionFromInternet": 0},
             "policy": {}},
            {"version": "16.0", "app": "word",
             "user": {"VBAWarnings": 3}, "policy": {}},
            {"version": "15.0", "app": "Excel",
             "user": {"VBAWarnings": 9, "AccessVBOM": 0},
             "policy": {"VBAWarnings": 8, "BlockContentExecutionFromInternet": 1}},
            {"version": "16.0", "app": "PowerPoint",
             "user": {}, "policy": {"VBAWarnings": "2"}},
            "not-a-dict",
        ],
        "trusted_locations": [
            {"scope": "user", "version": "16.0", "app": "word", "id": "0",
             "path": r"C:\Temp\macros", "allow_subfolders": 1, "description": "temp"},
            {"scope": "policy", "version": "16.0", "app": "excel", "id": "1",
             "path": "D:\\", "allow_subfolders": False, "description": ""},
            {"scope": "weird", "path": r"C:\Program Files\Corp", "allow_subfolders": "true"},
            {"path": ""},
        ],
        "warnings": ["office warning"],
        "generated_at": 1700000000.0,
    }


def _defender_conflict_snapshot():
    return {
        "ok": True, "defender_present": True, "service_start": 2,
        "values": {
            "DisableAntiSpyware": 0, "DisableAntiVirus": 0,
            "DisableRealtimeMonitoring": 0, "DisableBehaviorMonitoring": 0,
            "PUAProtection": 2,
        },
        "policy": {"PUAProtection": 0, "DisableAntiVirus": 1},
        "real_time": {},
        "policy_real_time": {
            "DisableRealtimeMonitoring": 1, "DisableBehaviorMonitoring": 1,
        },
        "exclusions": {"paths": [], "extensions": [], "processes": []},
        "policy_exclusions": {"paths": [], "extensions": [], "processes": []},
        "warnings": [], "generated_at": 1700000000.0,
    }


def test_batch_112_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])

    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = rdp_security_audit.analyze_rdp_security(_rdp_risk_snapshot())
    r2 = office_macro_audit.analyze_office_macro(_office_risk_snapshot())
    assert r1["__rust_sentinel__"] == "rdp_security_audit"
    assert r2["__rust_sentinel__"] == "office_macro_audit"
    assert [c[0] for c in calls] == ["rdp_security_audit", "office_macro_audit"]
    assert all(c[1] for c in calls)


def test_rdp_security_cases_and_rust_python_parity(monkeypatch):
    risk = _rdp_risk_snapshot()
    live = rdp_security_audit.analyze_rdp_security(risk)
    assert live["ok"] is True and live["status"] == "warn"
    assert live["rdp_enabled"] is True and live["enabled_source"] == "policy"
    assert live["deny_connections"] == 0
    assert live["port"] == 3389 and live["port_source"] == "invalid_default"
    assert live["nla_required"] is False
    assert live["security_layer"] == 0 and live["security_layer_label"] == "旧版 RDP 安全层"
    assert live["min_encryption_level"] == 1 and live["min_encryption_label"] == "低"
    assert live["clipboard_redirect_disabled"] is True
    assert live["drive_redirect_disabled"] is False
    codes = [f["code"] for f in live["findings"]]
    assert codes == ["rdp_legacy_security_layer", "rdp_low_encryption", "rdp_nla_disabled"]
    assert (live["high_count"], live["medium_count"], live["low_count"]) == (0, 3, 0)
    assert live["warnings"] == ["read warning"]
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    assert live == rdp_security_audit.analyze_rdp_security(risk)
    monkeypatch.undo()

    disabled = {
        "ok": True, "top": {"fDenyTSConnections": 0},
        "rdp_tcp": {"PortNumber": 3389, "UserAuthentication": 0, "SecurityLayer": 0,
                    "MinEncryptionLevel": 1},
        "policy": {"fDenyTSConnections": 1}, "warnings": [], "generated_at": 1.0,
    }
    res = rdp_security_audit.analyze_rdp_security(disabled)
    assert res["ok"] is True and res["rdp_enabled"] is False
    assert res["enabled_source"] == "policy"
    assert res["findings"] == [] and res["status"] == "ok"

    clean = {
        "ok": True, "top": {"fDenyTSConnections": 0},
        "rdp_tcp": {"PortNumber": 3389, "UserAuthentication": 1, "SecurityLayer": 2,
                    "MinEncryptionLevel": 3},
        "policy": {}, "warnings": [], "generated_at": 1.0,
    }
    ok = rdp_security_audit.analyze_rdp_security(clean)
    assert ok["rdp_enabled"] is True and ok["status"] == "ok" and ok["finding_count"] == 0
    assert ok["nla_required"] is True and ok["security_layer_label"] == "SSL/TLS"
    assert ok["min_encryption_label"] == "高"

    invalid = {
        "ok": True, "top": {}, "policy": {},
        "rdp_tcp": {"PortNumber": "abc", "UserAuthentication": 5, "SecurityLayer": 9,
                    "MinEncryptionLevel": 0, "fDisableClip": 0},
        "warnings": [], "generated_at": 1.0,
    }
    bad = rdp_security_audit.analyze_rdp_security(invalid)
    assert bad["ok"] is True and bad["rdp_enabled"] is None
    assert bad["enabled_source"] == "unknown"
    assert bad["port"] == 3389 and bad["port_source"] == "default"
    assert bad["nla_required"] is False and bad["status"] == "ok"
    assert [f["code"] for f in bad["findings"]] == [
        "rdp_invalid_encryption_setting", "rdp_invalid_nla_setting", "rdp_invalid_security_layer",
    ]
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    assert bad == rdp_security_audit.analyze_rdp_security(invalid)


def test_rdp_security_errors_and_collector():
    err = rdp_security_audit.analyze_rdp_security({"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied" and err["warnings"] == ["w"]
    assert err["status"] == "ok" and err["findings"] == []
    bad_type = rdp_security_audit.analyze_rdp_security("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise OSError("registry denied")

    failed = rdp_security_audit.scan_rdp_security(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = rdp_security_audit.scan_rdp_security(collector=lambda: "bad")  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]
    ok = rdp_security_audit.scan_rdp_security(collector=lambda: {
        "ok": True, "top": {"fDenyTSConnections": 1}, "rdp_tcp": {}, "policy": {},
        "warnings": [], "generated_at": 1.0,
    })
    assert ok["ok"] is True and ok["rdp_enabled"] is False


def test_office_macro_cases_and_rust_python_parity(monkeypatch):
    snap = _office_risk_snapshot()
    live = office_macro_audit.analyze_office_macro(snap)
    assert live["ok"] is True and live["status"] == "warn"
    assert live["office_detected"] is True
    assert live["versions"] == ["15.0", "16.0"]
    assert live["trusted_location_count"] == 3 and len(live["trusted_locations"]) == 3
    assert live["truncated"] is False
    assert [s["app"] for s in live["settings"]] == ["excel", "powerpoint", "word"]
    word = next(s for s in live["settings"] if s["app"] == "word" and s["version"] == "16.0")
    assert word["vba_warnings"] == 1 and word["vba_warnings_label"] == "启用所有宏"
    assert word["vba_warnings_source"] == "user"
    assert word["access_vbom"] == 1 and word["block_internet"] == 0
    excel = next(s for s in live["settings"] if s["app"] == "excel" and s["version"] == "15.0")
    assert excel["vba_warnings"] == 8 and excel["vba_warnings_source"] == "policy"
    assert excel["vba_warnings_label"] == "未知" and excel["block_internet"] == 1
    ppt = next(s for s in live["settings"] if s["app"] == "powerpoint")
    assert ppt["vba_warnings"] == 2 and ppt["vba_warnings_label"] == "禁用并通知"
    codes = [f["code"] for f in live["findings"]]
    assert codes == [
        "office_trusted_location_broad", "office_vba_enabled_all",
        "office_internet_macros_allowed", "office_trusted_location_writable",
        "office_vbom_access_enabled", "office_vba_invalid_setting",
    ]
    assert (live["high_count"], live["medium_count"], live["low_count"]) == (2, 3, 1)
    writable = next(f for f in live["findings"] if f["code"] == "office_trusted_location_writable")
    assert "含子目录" in writable["detail"] and r"C:\Temp\macros" in writable["detail"]
    broad = next(f for f in live["findings"] if f["code"] == "office_trusted_location_broad")
    assert "D:\\" in broad["detail"]
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    assert live == office_macro_audit.analyze_office_macro(snap)
    monkeypatch.undo()

    empty = office_macro_audit.analyze_office_macro({
        "ok": True, "versions": [], "settings": [], "trusted_locations": [],
        "warnings": [], "generated_at": 1.0,
    })
    assert empty["ok"] is True and empty["office_detected"] is False
    assert empty["status"] == "ok" and empty["finding_count"] == 0

    # 205 个普通受信任位置：计数完整、仅展示前 200、truncated=True、不误报
    many = [{"scope": "user", "version": "16.0", "app": "word", "id": str(i),
             "path": rf"C:\Program Files\Corp\loc{i}", "allow_subfolders": False,
             "description": ""} for i in range(205)]
    truncated = office_macro_audit.analyze_office_macro({
        "ok": True, "versions": ["16.0"], "settings": [],
        "trusted_locations": many, "warnings": [], "generated_at": 1.0,
    })
    assert truncated["trusted_location_count"] == 205
    assert len(truncated["trusted_locations"]) == 200
    assert truncated["truncated"] is True and truncated["findings"] == []


def test_office_macro_errors_and_collector():
    err = office_macro_audit.analyze_office_macro({"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied" and err["warnings"] == ["w"]
    assert err["office_detected"] is False and err["status"] == "ok"
    bad_type = office_macro_audit.analyze_office_macro("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = office_macro_audit.scan_office_macro_audit(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = office_macro_audit.scan_office_macro_audit(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]


def test_defender_policy_precedence_fix_and_parity(monkeypatch):
    snap = _defender_conflict_snapshot()
    live = defender_audit.analyze_defender_config(snap)
    codes = {f["code"] for f in live["findings"]}
    assert "defender_realtime_disabled" in codes
    assert "defender_components_disabled" in codes
    assert "defender_antivirus_disabled" in codes
    assert "defender_pua_disabled" in codes
    assert "defender_pua_audit_only" not in codes
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = defender_audit.analyze_defender_config(snap)
    assert live == py
    monkeypatch.undo()

    # policy 启用 PUA 时覆盖用户本地关闭/仅审核设置，不误报
    for user_val in (0, 2):
        clean = {
            "ok": True, "defender_present": True, "service_start": 2,
            "values": {"PUAProtection": user_val, "MAPSReporting": 2},
            "policy": {"PUAProtection": 1},
            "real_time": {}, "policy_real_time": {},
            "exclusions": {"paths": [], "extensions": [], "processes": []},
            "policy_exclusions": {"paths": [], "extensions": [], "processes": []},
            "warnings": [], "generated_at": 1.0,
        }
        res = defender_audit.analyze_defender_config(clean)
        assert not any(f["code"].startswith("defender_pua") for f in res["findings"])
        monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
        assert res == defender_audit.analyze_defender_config(clean)
        monkeypatch.undo()


def test_new_tools_static_wiring_and_suite(tmp_path, monkeypatch):
    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for action in ("rdp_security_scan", "office_macro_scan"):
        assert f'"{action}"' in server
        assert f"def {action}(" in api and f"def {action}(" in suite_src
    assert '"id": "rdp_security"' in suite_src and '"id": "office_macro"' in suite_src
    for card in ("suite-rdp-card", "suite-officemacro-card"):
        assert card in html and card in clarity
    for func in ("renderRdpSecurity", "scanRdpSecurity", "bindRdpSecurity",
                 "renderOfficeMacro", "scanOfficeMacro", "bindOfficeMacro"):
        assert f"function {func}(" in js
    assert "suite-rdp-scan" in html and "suite-rdp-scan" in js
    assert "suite-officemacro-scan" in html and "suite-officemacro-scan" in js
    assert "bindRdpSecurity();" in js and "bindOfficeMacro();" in js
    assert "api('rdp_security_scan')" in js and "api('office_macro_scan')" in js

    monkeypatch.setattr(rdp_security_audit, "scan_rdp_security",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    monkeypatch.setattr(office_macro_audit, "scan_office_macro_audit",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert {"rdp_security", "office_macro"} <= ids
    assert suite.rdp_security_scan()["ok"] is True
    assert suite.office_macro_scan()["ok"] is True
