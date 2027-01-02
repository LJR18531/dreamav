"""Rust 化回归：1.18 批次（蓝屏诊断 Rust 核心 + SmartScreen 信誉防护体检）。"""
from __future__ import annotations

import sys
from pathlib import Path

from dreamav import rust_core
from dreamav.scan import crash_doctor, smartscreen_audit

_NEW_TOOLS = {"crash_doctor_audit", "smartscreen_audit"}


def _ss_snapshot(policy=None, explorer=None, apphost=None, **overrides):
    snapshot = {
        "ok": True,
        "policy": policy if policy is not None else {},
        "explorer": explorer if explorer is not None else {},
        "apphost": apphost if apphost is not None else {},
        "warnings": [],
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _crash_snapshot(raw_events=None, **overrides):
    snapshot = {
        "ok": True,
        "dumps": [{
            "name": "010227-02.dmp", "directory": r"C:\Windows\Minidump",
            "directory_label": "系统 Minidump", "path": r"C:\Windows\Minidump\010227-02.dmp",
            "size": 64, "size_text": "64 B", "mtime": 1750000000.0,
            "modified_at": "2027-01-01T12:00:00+08:00",
        }],
        "dump_count": 1,
        "dump_errors": [],
        "raw_events": raw_events if raw_events is not None else [
            {"id": 1001, "time": "2027-01-01T10:00:00+08:00",
             "provider": "Microsoft-Windows-WER-SystemErrorReporting",
             "message": "计算机在重新启动后从检查错误中恢复。BugCheck 0x000000D1 (0x2, 0x0)"},
            {"id": 41, "time": "2027-01-01T09:59:00+08:00",
             "provider": "Microsoft-Windows-Kernel-Power",
             "message": "系统已重新启动，但未先正常关机。"},
        ],
        "event_log_error": "",
        "days": 30,
        "generated_at": 1700000000.0,
    }
    snapshot.update(overrides)
    return snapshot


def _rust_and_python(snapshot, module, analyzer_name):
    live = getattr(module, analyzer_name)(snapshot)
    original = rust_core.tool_analyze
    rust_core.tool_analyze = lambda *a, **k: None
    try:
        py = getattr(module, analyzer_name)(snapshot)
    finally:
        rust_core.tool_analyze = original
    return live, py


def _both_helpers(func, value):
    live = func(value)
    original = rust_core.tool_analyze
    rust_core.tool_analyze = lambda *a, **k: None
    try:
        py = func(value)
    finally:
        rust_core.tool_analyze = original
    return live, py


def test_batch_118_tools_registered_and_delegate(monkeypatch):
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, snapshot.get("mode") if isinstance(snapshot, dict) else None))
        if isinstance(snapshot, dict) and snapshot.get("mode") == "extract":
            return {"code": "0x000000D1"}
        if isinstance(snapshot, dict) and snapshot.get("mode") == "describe":
            return {"code": "0x000000D1", "name": "N", "meaning": "M", "advice": "A"}
        return {"ok": True, "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    assert crash_doctor.extract_bugcheck_code("BugCheck 0xD1") == "0x000000D1"
    desc = crash_doctor.describe_bugcheck("0xd1")
    assert desc == {"code": "0x000000D1", "name": "N", "meaning": "M", "advice": "A"}
    r1 = crash_doctor.analyze_crash_diagnostics(_crash_snapshot())
    r2 = smartscreen_audit.analyze_smartscreen(_ss_snapshot())
    assert r1["__rust_sentinel__"] == "crash_doctor_audit"
    assert r2["__rust_sentinel__"] == "smartscreen_audit"
    assert calls == [
        ("crash_doctor_audit", "extract"),
        ("crash_doctor_audit", "describe"),
        ("crash_doctor_audit", None),
        ("smartscreen_audit", None),
    ]


def test_crash_doctor_helpers_and_scan_parity():
    for text in (
        "BugCheck 0x000000D1 (0x0000000000000002)",
        "停止代码: 0x133", "错误检查 0x0000007E", "发生错误 0x00000050 之后",
        "普通地址 0x12345678", "", "stop code 0x7e", "blue screen 0x0000000a",
        "bugcheck 0x0",
    ):
        live, py = _both_helpers(crash_doctor.extract_bugcheck_code, text)
        assert live == py, text
    assert crash_doctor.extract_bugcheck_code("BugCheck 0x000000D1") == "0x000000D1"
    assert crash_doctor.extract_bugcheck_code("停止代码: 0x133") == "0x00000133"
    assert crash_doctor.extract_bugcheck_code("发生错误 0x00000050 之后") == "0x00000050"
    assert crash_doctor.extract_bugcheck_code("普通地址 0x12345678") == ""
    for code in ("0xd1", "0x0000ABCD", "", "zz", "133", "0x139", "0x1e"):
        live, py = _both_helpers(crash_doctor.describe_bugcheck, code)
        assert live == py, code
    assert crash_doctor.describe_bugcheck("0xd1")["name"] == "DRIVER_IRQL_NOT_LESS_OR_EQUAL"
    assert crash_doctor.describe_bugcheck("0x0000ABCD")["name"] == "未收录的停止代码"

    snap = _crash_snapshot(raw_events=[
        {"id": 1001, "time": "2027-01-01T10:00:00+08:00", "provider": "WER",
         "message": "BugCheck 0x000000D1 (0x2)"},
        {"id": 41, "time": "2027-01-01T09:59:00+08:00", "provider": "Power", "message": "reboot"},
        {"id": 1001, "time": "2027-01-01T08:00:00+08:00", "provider": "WER",
         "message": "no report"},
        {"id": 7, "time": "2027-01-01T07:00:00+08:00", "provider": "Disk", "message": "x"},
        {"id": "bad", "message": "invalid"},
    ])
    live, py = _rust_and_python(snap, crash_doctor, "analyze_crash_diagnostics")
    assert live == py and live["ok"] is True and live["status"] == "warn"
    assert live["event_count"] == 2 and live["days"] == 30
    assert [c["code"] for c in live["bugcheck_codes"]] == ["0x000000D1"]
    assert live["bugcheck_codes"][0]["occurrences"] == 1
    assert live["latest_event_time"] == "2027-01-01T10:00:00+08:00"
    assert live["latest_crash_time"] == "2027-01-01T10:00:00+08:00"

    # Dict payload variants, partial dump errors and event-log errors.
    variants = [
        _crash_snapshot(raw_events={"ok": True, "events": [{"id": 41, "time": "t", "message": "reboot"}]}),
        _crash_snapshot(raw_events={"ok": True, "events": {"id": 41, "time": "t2", "message": "x"}}),
        _crash_snapshot(raw_events={"ok": False, "error": "WMI disabled", "events": []}),
        _crash_snapshot(raw_events={"ok": False, "error": "denied"}),
        _crash_snapshot(raw_events={"id": 41, "time": "single", "message": "reboot"}),
        _crash_snapshot(raw_events="invalid"),
        _crash_snapshot(raw_events=[], dump_errors=["bad dir"], event_log_error="boom"),
        _crash_snapshot(dumps=[], dump_count=0, raw_events=[]),
        {"ok": False, "error": "denied", "warnings": []},
    ]
    for variant in variants:
        live, py = _rust_and_python(variant, crash_doctor, "analyze_crash_diagnostics")
        assert live == py, variant
    err = crash_doctor.analyze_crash_diagnostics({"ok": False, "error": "", "warnings": []})
    assert err["ok"] is False and "崩溃诊断快照读取失败" in err["error"]
    assert crash_doctor.analyze_crash_diagnostics("bad")["ok"] is False  # type: ignore[arg-type]


def test_crash_doctor_collector_and_partial_failure(tmp_path, monkeypatch):
    dumps_dir = tmp_path / "Minidump"
    dumps_dir.mkdir()
    (dumps_dir / "010127-01.dmp").write_bytes(b"MDMP")
    def boom():
        raise RuntimeError("event log access denied")
    partial = crash_doctor.scan_crash_diagnostics(dump_dirs=[str(dumps_dir)], event_runner=boom)
    assert partial["ok"] is True and partial["dump_count"] == 1
    assert "event log access denied" in partial["event_log_error"]
    assert partial["warnings"] and partial["status"] == "warn"
    bad = crash_doctor.scan_crash_diagnostics(dump_dirs="not-a-list")
    assert bad["ok"] is False and bad["dumps"] == []
    clean = crash_doctor.scan_crash_diagnostics(dump_dirs=[str(tmp_path / "missing")],
                                                 event_runner=lambda: [])
    assert clean["ok"] is True and clean["status"] == "ok" and clean["dump_count"] == 0


def test_smartscreen_rules_and_parity():
    cases = [
        (_ss_snapshot(), "ok", "unknown", "", []),
        (_ss_snapshot(policy={"EnableSmartScreen": 0, "ShellSmartScreenLevel": "Warn"},
                      explorer={"SmartScreenEnabled": "Off"},
                      apphost={"EnableWebContentEvaluation": 0}),
         "warn", "disabled", "policy", ["smartscreen_disabled"]),
        (_ss_snapshot(policy={"EnableSmartScreen": 1, "ShellSmartScreenLevel": "Warn"},
                      apphost={"EnableWebContentEvaluation": 0}),
         "warn", "warn", "policy",
         ["smartscreen_web_content_disabled", "smartscreen_policy_warn_only"]),
        (_ss_snapshot(policy={"EnableSmartScreen": 1, "ShellSmartScreenLevel": "Block"},
                      explorer={"SmartScreenEnabled": "Off"},
                      apphost={"EnableWebContentEvaluation": 1}),
         "ok", "block", "policy", []),
        (_ss_snapshot(policy={"EnableSmartScreen": 1},
                      apphost={"EnableWebContentEvaluation": 1}),
         "ok", "enabled", "policy", []),
        (_ss_snapshot(policy={"EnableSmartScreen": 1, "ShellSmartScreenLevel": "Bogus"}),
         "ok", "unknown", "policy", ["smartscreen_policy_level_invalid_value"]),
        (_ss_snapshot(explorer={"SmartScreenEnabled": "Off"},
                      apphost={"EnableWebContentEvaluation": 1}),
         "warn", "disabled", "explorer", ["smartscreen_explorer_disabled"]),
        (_ss_snapshot(explorer={"SmartScreenEnabled": "Warn"}),
         "ok", "warn", "explorer", ["smartscreen_explorer_warn_only"]),
        (_ss_snapshot(explorer={"SmartScreenEnabled": "RequireAdmin"}),
         "ok", "block", "explorer", []),
        (_ss_snapshot(explorer={"SmartScreenEnabled": "??"},
                      apphost={"EnableWebContentEvaluation": 0}),
         "warn", "unknown", "explorer",
         ["smartscreen_web_content_disabled", "smartscreen_explorer_invalid_value"]),
        (_ss_snapshot(policy={"EnableSmartScreen": "bad"},
                      explorer={"SmartScreenEnabled": "Warn"},
                      apphost={"EnableWebContentEvaluation": "bad"},
                      warnings=["ctx warning"]),
         "ok", "warn", "explorer",
         ["smartscreen_policy_invalid_value", "smartscreen_explorer_warn_only",
          "smartscreen_web_content_invalid_value"]),
        (_ss_snapshot(apphost={"EnableWebContentEvaluation": 1}),
         "ok", "block", "apphost", []),
        (_ss_snapshot(policy={"EnableSmartScreen": 2}),
         "ok", "unknown", "", ["smartscreen_policy_unexpected_value"]),
        (_ss_snapshot(apphost={"EnableWebContentEvaluation": 9}),
         "ok", "unknown", "", ["smartscreen_web_content_unexpected_value"]),
    ]
    for snapshot, status, state, source, codes in cases:
        live, py = _rust_and_python(snapshot, smartscreen_audit, "analyze_smartscreen")
        assert live == py, snapshot
        assert live["status"] == status and live["effective_state"] == state
        assert live["effective_source"] == source
        assert {f["code"] for f in live["findings"]} == set(codes), snapshot
        assert len(live["findings"]) == len(codes), snapshot


def test_smartscreen_errors_collector_and_non_windows(monkeypatch):
    err = smartscreen_audit.analyze_smartscreen({"ok": False, "error": "denied", "warnings": ["w"]})
    assert err["ok"] is False and err["error"] == "denied"
    assert err["findings"] == [] and err["warnings"] == ["w"]
    empty_err = smartscreen_audit._analyze_python({"ok": False, "error": "", "warnings": []})
    assert empty_err["error"] == "SmartScreen 快照读取失败"
    bad_type = smartscreen_audit.analyze_smartscreen("bad")  # type: ignore[arg-type]
    assert bad_type["ok"] is False and "格式无效" in bad_type["error"]

    def boom():
        raise PermissionError("registry denied")

    failed = smartscreen_audit.scan_smartscreen(collector=boom)
    assert failed["ok"] is False and "registry denied" in failed["error"]
    non_dict = smartscreen_audit.scan_smartscreen(collector=lambda: [])  # type: ignore[return-value]
    assert non_dict["ok"] is False and "格式无效" in non_dict["error"]

    fake = _FakeWinreg({
        ("HKLM", smartscreen_audit._POLICY_KEY): {"EnableSmartScreen": 1,
                                                   "ShellSmartScreenLevel": "Block"},
        ("HKLM", smartscreen_audit._APPHOST_KEY): {"EnableWebContentEvaluation": 1},
    })
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "winreg", fake)
        snap = smartscreen_audit._collect_smartscreen()
    assert snap["ok"] is True
    assert snap["policy"] == {"EnableSmartScreen": 1, "ShellSmartScreenLevel": "Block"}
    assert snap["explorer"]["SmartScreenEnabled"] is None
    assert snap["apphost"]["EnableWebContentEvaluation"] == 1
    assert all(access & fake.KEY_WOW64_64KEY for _, _, access in fake.opens)
    res = smartscreen_audit.analyze_smartscreen(snap)
    assert res["ok"] is True and res["findings"] == [] and res["effective_state"] == "block"

    with monkeypatch.context() as m:
        m.setattr(smartscreen_audit.os, "name", "posix")
        non_win = smartscreen_audit._collect_smartscreen()
    assert non_win["ok"] is False and "Windows" in non_win["error"]


def test_new_tools_static_wiring_and_suite(tmp_path, monkeypatch):
    from dreamav.guard import security_suite

    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite_src = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    crash_src = (root / "dreamav/scan/crash_doctor.py").read_text(encoding="utf-8")
    assert "crash_doctor_audit" in crash_src
    assert "def analyze_crash_diagnostics(" in crash_src
    assert '"smartscreen_scan"' in server
    assert "def smartscreen_scan(" in api and "def smartscreen_scan(" in suite_src
    assert '"id": "smartscreen"' in suite_src
    assert "suite-smartscreen-card" in html and "suite-smartscreen-card" in clarity
    for func in ("renderSmartscreen", "scanSmartscreen", "bindSmartscreen"):
        assert f"function {func}(" in js
    assert "suite-smartscreen-scan" in html and "suite-smartscreen-scan" in js
    assert "bindSmartscreen();" in js and "api('smartscreen_scan')" in js

    monkeypatch.setattr(smartscreen_audit, "scan_smartscreen",
                        lambda: {"ok": True, "status": "ok", "findings": []})
    suite = security_suite.SecuritySuite(tmp_path / "suite")
    ids = {item["id"] for item in suite.status()["checklist"]}
    assert "smartscreen" in ids and "crash_doctor" in ids
    assert len(suite.status()["checklist"]) == 50
    assert suite.smartscreen_scan()["ok"] is True


class _FakeKey:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeWinreg:
    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x100
    HKEY_LOCAL_MACHINE = "HKLM"

    def __init__(self, keys):
        self.keys = keys
        self.opens = []

    def OpenKey(self, root, subkey, reserved, access):
        self.opens.append((root, subkey, access))
        if (root, subkey) in self.keys:
            return _FakeKey(self.keys[(root, subkey)])
        raise FileNotFoundError(subkey)

    def QueryValueEx(self, handle, name):
        if name in handle.values:
            return handle.values[name], 1
        raise FileNotFoundError(name)
