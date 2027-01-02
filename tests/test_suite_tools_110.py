"""Rust 化回归：1.10 批次（PATH / 服务驱动 / 端口暴露 / Defender 配置体检）。"""
from __future__ import annotations

from dreamav import rust_core
from dreamav.scan import defender_audit, path_env_audit, port_exposure, service_audit

_NEW_TOOLS = {"path_env_audit", "service_audit", "port_exposure", "defender_audit"}


def _defender_snapshot():
    return {
        "ok": True, "defender_present": True, "service_start": 4,
        "values": {"DisableAntiSpyware": 1, "DisableAntiVirus": 0,
                   "PUAProtection": 0, "MAPSReporting": 0, "SubmitSamplesConsent": 2},
        "real_time": {"DisableRealtimeMonitoring": 1, "DisableBehaviorMonitoring": 1,
                      "DisableIOAVProtection": 0},
        "policy": {"DisableAntiSpyware": 0, "DisableAntiVirus": 1},
        "policy_real_time": {"DisableScriptScanning": 1},
        "exclusions": {
            "paths": ["*", r"C:\Users\Alice\AppData\Local\Temp", r"C:\Program Files\Corp",
                      r"D:\\"],
            "extensions": ["exe", ".ps1", ".custom"],
            "processes": ["powershell.exe", "corp.exe"],
        },
        "policy_exclusions": {"paths": [r"C:\Program Files\Corp"], "extensions": [], "processes": []},
        "warnings": ["w1"],
        "generated_at": 1700000000.0,
    }


def _service_records():
    return [
        {"name": "GoodSvc", "image_path": r"C:\Windows\System32\svchost.exe -k netsvcs",
         "exists": True, "user_writable": False, "start_type": 2, "service_type": 16},
        {"name": "UnquotedSvc", "image_path": r"C:\Program Files\Vendor App\svc.exe --run",
         "exists": True, "user_writable": False, "start_type": 2, "service_type": 16},
        {"name": "TempSvc", "image_path": r"C:\Users\Alice\AppData\Local\Temp\evil.exe -k",
         "exists": True, "user_writable": True, "start_type": 2, "service_type": 16,
         "account": "LocalSystem"},
        {"name": "MissingSvc", "image_path": r"C:\Ghost\missing.exe",
         "exists": False, "user_writable": False, "start_type": 2, "service_type": 16},
        {"name": "DisabledSvc", "image_path": r"C:\Users\Alice\AppData\Local\Temp\svc.exe -k",
         "exists": True, "user_writable": True, "start_type": 4, "service_type": 16},
        {"name": "RemoteSvc", "image_path": r"\\server\share\svc.exe", "exists": False,
         "user_writable": False, "start_type": 2, "service_type": 16},
        {"name": "MalformedSvc", "image_path": '"C:\\Program Files\\App\\svc.exe',
         "exists": True, "user_writable": False, "start_type": 2, "service_type": 16},
        {"name": "EmptySvc", "image_path": "", "exists": False, "start_type": 2, "service_type": 16},
        {"name": "RelativeSvc", "image_path": "bin\\agent.exe", "exists": True,
         "user_writable": False, "start_type": 3, "service_type": 16},
        "not-a-dict",
    ]


def _port_layout():
    return {
        "listeners": [
            {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 445, "pid": 4,
             "process_name": "System", "executable_path": ""},
            {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 23, "pid": 100,
             "process_name": "telnetd.exe", "executable_path": r"C:\Program Files\Telnet\telnetd.exe"},
            {"proto": "udp", "local_address": "127.0.0.1", "local_port": 53, "pid": 200},
            {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 4444, "pid": 300},
            {"proto": "tcp", "local_address": "127.0.0.1", "local_port": 4444, "pid": 300},
            {"proto": "bad", "local_address": "0.0.0.0", "local_port": 80, "pid": 1},
            {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 70000, "pid": 1},
            {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 445, "pid": 4,
             "process_name": "System"},
        ],
        "paths": {300: r"C:\Users\Alice\AppData\Local\Temp\dropper.exe"},
    }


def test_new_tools_registered_in_rust_info():
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])


def test_new_analyze_entries_delegate_to_rust(monkeypatch):
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    r1 = path_env_audit.audit_path_environment(
        machine_path=r"C:\Windows\System32", user_path="", env={"SystemRoot": r"C:\Windows"},
        path_exists=lambda p: True, now=1.0)
    r2 = service_audit.audit_services(_service_records())
    layout = _port_layout()
    r3 = port_exposure.analyze_listeners(
        layout["listeners"], path_resolver=lambda pid: layout["paths"].get(pid, ""))
    r4 = defender_audit.analyze_defender_config(_defender_snapshot())
    assert r1 == {"__rust_sentinel__": "path_env_audit"}
    assert r2 == {"__rust_sentinel__": "service_audit"}
    assert r3 == {"__rust_sentinel__": "port_exposure"}
    assert r4 == {"__rust_sentinel__": "defender_audit"}
    assert [c[0] for c in calls] == ["path_env_audit", "service_audit", "port_exposure", "defender_audit"]
    assert all(c[1] for c in calls)


def test_path_env_rust_and_python_identical(monkeypatch):
    kwargs = dict(
        machine_path=(
            r"C:\Windows\System32;;C:\Windows;"
            r'"C:\Program Files\Quoted";'
            r"C:\Users\Alice\AppData\Local\Temp;"
            r"%MISSING_DIR%\bin;.\relative;"
            r"C:\Windows\System32;C:\GhostDir"
        ),
        user_path=r"C:\Tools;C:\Tools;%TEMP%",
        env={"SystemRoot": r"C:\Windows", "USERPROFILE": r"C:\Users\Alice",
             "LOCALAPPDATA": r"C:\Users\Alice\AppData\Local",
             "APPDATA": r"C:\Users\Alice\AppData\Roaming",
             "TEMP": r"C:\Users\Alice\AppData\Local\Temp",
             "PUBLIC": r"C:\Users\Public"},
        path_exists=lambda p: "GhostDir" not in p,
        now=1700000000.0,
    )
    live = path_env_audit.audit_path_environment(**kwargs)
    assert live["ok"] is True
    assert any(f["code"] == "empty_path_entry" for f in live["findings"])
    assert any(f["code"] == "unquoted" or f["code"] == "quoted_path_entry" for f in live["findings"])
    assert any(f["code"] == "writable_machine_path" for f in live["findings"])
    assert any(f["code"] == "missing_directory" for f in live["findings"])
    assert any(f["code"] == "duplicate_path_entry" for f in live["findings"])
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = path_env_audit.audit_path_environment(**kwargs)
    assert live == py


def test_service_audit_rust_and_python_identical(monkeypatch):
    records = _service_records()
    live = service_audit.audit_services(records, limit=3, include_clean=True)
    assert live["ok"] is True
    assert live["total"] == 9
    assert live["truncated"] is True and len(live["items"]) == 3
    assert live["by_severity"].get("critical", 0) >= 1
    assert live["invalid_count"] == 1
    assert any(row["name"] == "TempSvc" and row["severity"] == "critical" for row in service_audit.audit_services(records)["items"])
    disabled = [row for row in service_audit.audit_services(records, include_clean=True)["items"] if row["name"] == "DisabledSvc"]
    assert disabled and disabled[0]["severity"] == "medium" and disabled[0]["disabled_downgraded"] is True
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = service_audit.audit_services(records, limit=3, include_clean=True)
    assert live == py


def test_port_exposure_rust_and_python_identical(monkeypatch):
    layout = _port_layout()
    import os
    layout["paths"][300] = os.path.join(
        os.environ.get("TEMP") or os.environ.get("TMP") or r"C:\Windows\Temp", "dropper.exe")
    live = port_exposure.analyze_listeners(
        layout["listeners"], path_resolver=lambda pid: layout["paths"].get(pid, ""))
    assert live["ok"] is True
    assert live["listener_count"] == 5
    by_port = {(f["proto"], f["port"], f["code"]): f for f in live["findings"]}
    assert by_port[("tcp", 445, "exposed_port")]["severity"] == "low"
    assert by_port[("tcp", 23, "exposed_port")]["severity"] == "high"
    assert by_port[("tcp", 4444, "user_writable_listener")]["severity"] == "high"
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = port_exposure.analyze_listeners(
        layout["listeners"], path_resolver=lambda pid: layout["paths"].get(pid, ""))
    assert live == py


def test_defender_audit_rust_and_python_identical(monkeypatch):
    snapshot = _defender_snapshot()
    live = defender_audit.analyze_defender_config(snapshot)
    assert live["ok"] is True
    assert live["status"] == "warn"
    codes = {f["code"]: f["severity"] for f in live["findings"]}
    assert codes["defender_antivirus_disabled"] == "high"
    assert codes["defender_realtime_disabled"] == "high"
    assert codes["defender_service_disabled"] == "high"
    assert codes["defender_components_disabled"] == "medium"
    assert codes["defender_broad_exclusion"] == "high"
    assert codes["defender_user_writable_exclusion"] == "medium"
    assert codes["defender_path_exclusion"] == "medium"
    assert codes["defender_extension_exclusion"] == "medium"
    assert codes["defender_process_exclusion"] == "medium"
    assert codes["defender_pua_disabled"] == "low"
    assert codes["defender_cloud_off"] == "low"
    assert codes["defender_sample_submit_off"] == "low"
    assert live["exclusion_count"] == 9
    assert live["service_start_label"] == "已禁用"
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = defender_audit.analyze_defender_config(snapshot)
    assert live == py


def test_defender_audit_clean_and_error_and_collector():
    clean = {
        "ok": True, "defender_present": True, "service_start": 2,
        "values": {"DisableAntiSpyware": 0, "PUAProtection": 1, "MAPSReporting": 2,
                   "SubmitSamplesConsent": 1},
        "real_time": {"DisableRealtimeMonitoring": 0},
        "policy": {}, "policy_real_time": {},
        "exclusions": {"paths": [], "extensions": [], "processes": []},
        "policy_exclusions": {"paths": [], "extensions": [], "processes": []},
        "warnings": [], "generated_at": 1700000000.0,
    }
    res = defender_audit.analyze_defender_config(clean)
    assert res["ok"] is True and res["status"] == "ok" and res["finding_count"] == 0
    err = defender_audit.analyze_defender_config({"ok": False, "error": "仅 Windows 支持", "warnings": []})
    assert err["ok"] is False and err["error"] == "仅 Windows 支持"
    bad_type = defender_audit.analyze_defender_config("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "快照格式无效" in bad_type["error"]

    def boom():
        raise OSError("registry denied")

    failed = defender_audit.scan_defender_audit(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    ext = defender_audit.scan_defender_audit(collector=lambda: {
        "ok": True, "defender_present": True, "service_start": 2,
        "values": {"PUAProtection": 2}, "real_time": {}, "policy": {}, "policy_real_time": {},
        "exclusions": {"paths": [], "extensions": [], "processes": []},
        "policy_exclusions": {"paths": [], "extensions": [], "processes": []}, "warnings": [],
    })
    assert ext["ok"] is True and any(f["code"] == "defender_pua_audit_only" for f in ext["findings"])


def test_defender_tool_static_wiring_and_suite(tmp_path, monkeypatch):
    from pathlib import Path

    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    assert '"defender_audit_scan"' in server
    assert "def defender_audit_scan(" in api and "def defender_audit_scan(" in suite_src
    assert '"id": "defender_audit"' in suite_src
    assert "suite-defender-card" in html and "suite-defender-card" in clarity
    for func in ("renderDefenderAudit", "scanDefenderAudit", "bindDefenderAudit"):
        assert f"function {func}(" in js
    assert "suite-defender-scan" in html and "suite-defender-scan" in js
    assert "bindDefenderAudit();" in js and "api('defender_audit_scan')" in js

    monkeypatch.setattr(defender_audit, "scan_defender_audit",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    status = suite.status()
    assert any(item["id"] == "defender_audit" for item in status["checklist"])
    assert suite.defender_audit_scan()["ok"] is True
