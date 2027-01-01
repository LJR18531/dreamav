"""0.75.0 新防护项目：WMI 事件订阅持久化只读巡检、PATH/环境变量/App Paths 劫持巡检、
安全基线扩展（Defender 排除项只读巡检）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.scan import baseline_guard, path_guard, wmi_guard


def _uw_path(*parts: str) -> str:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or r"C:\Users\Public"
    return os.path.join(base, *parts)


def _system_path(*parts: str) -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, *parts)


def _temp_path(name: str = "evil.exe") -> str:
    base = os.environ.get("TEMP") or _uw_path()
    return os.path.join(base, "DreamAVTestVendor", name)


def test_wmi_builtin_scm_is_clean() -> None:
    filt = wmi_guard.analyze_filter({
        "kind": "wmi_filter", "name": "SCM Event Log Filter",
        "query": "select * from MSFT_SCMEventLogEvent", "event_namespace": "root\\cimv2"})
    cons = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "NTEventLogEventConsumer",
        "name": "SCM Event Log Consumer"})
    bind = wmi_guard.analyze_binding({
        "kind": "wmi_binding",
        "filter_ref": '__EventFilter (Name = "SCM Event Log Filter")',
        "consumer_ref": 'NTEventLogEventConsumer (Name = "SCM Event Log Consumer")'},
        {"scm event log filter": filt}, {"scm event log consumer": cons})
    assert filt["severity"] == "none" and filt["risky"] is False
    assert cons["severity"] == "none" and cons["risky"] is False
    assert bind["severity"] == "none" and bind["risk_reason"].startswith("Windows 内置")


def test_wmi_filter_consumer_and_binding_risks() -> None:
    bad_query = wmi_guard.analyze_filter({"kind": "wmi_filter", "name": "X", "query": "not a query"})
    assert bad_query["severity"] == "medium" and "malformed_wmi_query" in bad_query["issues"]
    trigger = wmi_guard.analyze_filter({
        "kind": "wmi_filter", "name": "F", "query": "SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Process'"})
    assert trigger["severity"] == "medium" and "wmi_event_trigger_filter" in trigger["issues"]
    other_filter = wmi_guard.analyze_filter({
        "kind": "wmi_filter", "name": "F2", "query": "SELECT * FROM Win32_OperatingSystem"})
    assert other_filter["severity"] == "low" and other_filter["risky"] is False
    assert wmi_guard.analyze_filter({"kind": "wmi_filter", "name": "", "query": ""})["severity"] == "invalid"

    crit_cmd = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "CommandLineEventConsumer", "name": "C1",
        "command_line_template": f'"{_temp_path("run.exe")}" -hidden'})
    assert crit_cmd["severity"] == "critical" and "user_writable_wmi_command" in crit_cmd["issues"]
    remote_cmd = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "CommandLineEventConsumer", "name": "C2",
        "command_line_template": r"\\server\share\evil.exe"})
    assert remote_cmd["severity"] == "critical" and "remote_wmi_command" in remote_cmd["issues"]
    high_cmd = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "CommandLineEventConsumer", "name": "C3",
        "command_line_template": '"C:\\Program Files\\Vendor\\agent.exe" --run'})
    assert high_cmd["severity"] == "high" and "wmi_command_consumer" in high_cmd["issues"]
    assert wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "CommandLineEventConsumer", "name": "C4",
        "command_line_template": ""})["severity"] == "invalid"

    crit_script = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "ActiveScriptEventConsumer", "name": "S1",
        "script_text": "Set x = CreateObject(\"WScript.Shell\"): x.Run \"powershell -enc AAA\""})
    assert crit_script["severity"] == "critical" and "suspicious_wmi_script" in crit_script["issues"]
    script_file = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "ActiveScriptEventConsumer", "name": "S2",
        "script_file_name": _temp_path("payload.vbs")})
    assert script_file["severity"] == "critical" and "user_writable_wmi_script" in script_file["issues"]
    high_script = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "ActiveScriptEventConsumer", "name": "S3",
        "script_text": "WScript.Echo 1", "scripting_engine": "VBScript"})
    assert high_script["severity"] == "high" and "wmi_active_script_consumer" in high_script["issues"]
    assert wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "ActiveScriptEventConsumer", "name": "S4"})["severity"] == "invalid"

    assert wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "LogFileEventConsumer", "name": "L1",
        "log_file_name": _temp_path("log.txt")})["severity"] == "high"
    assert wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "LogFileEventConsumer", "name": "L2",
        "log_file_name": r"C:\ProgramData\Vendor\events.log"})["severity"] == "medium"
    assert wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "SMTPEventConsumer", "name": "M1"})["severity"] == "medium"
    assert wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "NTEventLogEventConsumer", "name": "N1"})["severity"] == "medium"
    assert wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "MysteryConsumer", "name": "U1"})["severity"] == "medium"
    assert wmi_guard.analyze_consumer({"kind": "wmi_consumer", "name": "x"})["severity"] == "invalid"

    consumer_crit = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "CommandLineEventConsumer", "name": "C1",
        "command_line_template": f'"{_temp_path("run.exe")}"'})
    consumer_high = wmi_guard.analyze_consumer({
        "kind": "wmi_consumer", "consumer_class": "CommandLineEventConsumer", "name": "C3",
        "command_line_template": '"C:\\Program Files\\Vendor\\agent.exe" --run'})
    filters = {"f1": trigger}
    consumers = {"c1": consumer_crit, "c3": consumer_high}
    bound = wmi_guard.analyze_binding({"filter_name": "F1", "consumer_name": "C1",
                                       "filter_class": "__EventFilter",
                                       "consumer_class": "CommandLineEventConsumer"}, filters, consumers)
    assert bound["severity"] == "critical" and "wmi_suspicious_binding" in bound["issues"]
    orphan = wmi_guard.analyze_binding({"filter_name": "F1", "consumer_name": "Gone"}, filters, consumers)
    assert orphan["severity"] == "low" and "orphan_wmi_binding" in orphan["issues"]
    unresolved = wmi_guard.analyze_binding({"filter_name": "F1", "consumer_name": "C3"})
    assert unresolved["severity"] == "medium" and "unresolved_wmi_binding" in unresolved["issues"]
    assert wmi_guard.analyze_binding({"filter_ref": "garbage", "consumer_ref": ""})["severity"] == "invalid"
    assert wmi_guard.analyze_wmi_record({"kind": "other"})["severity"] == "invalid"


def test_wmi_enumerator_json_parse_and_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = json.dumps({
        "ok": True,
        "filters": [
            {"Name": "SCM Event Log Filter", "Query": "select * from MSFT_SCMEventLogEvent",
             "EventNamespace": "root\\cimv2"},
            {"Name": "EvilFilter", "Query": "SELECT * FROM __InstanceCreationEvent WITHIN 5",
             "EventNamespace": "root\\cimv2"},
        ],
        "consumers": [
            {"Class": "NTEventLogEventConsumer", "Name": "SCM Event Log Consumer"},
            {"Class": "CommandLineEventConsumer", "Name": "EvilCmd",
             "CommandLineTemplate": f'"{_temp_path("evil.exe")}" -enc AAA'},
        ],
        "bindings": [
            {"Filter": '__EventFilter (Name = "SCM Event Log Filter")',
             "Consumer": 'NTEventLogEventConsumer (Name = "SCM Event Log Consumer")'},
            {"Filter": '__EventFilter (Name = "EvilFilter")',
             "Consumer": 'CommandLineEventConsumer (Name = "EvilCmd")'},
            {"Filter": '__EventFilter (Name = "GhostFilter")',
             "Consumer": 'CommandLineEventConsumer (Name = "GhostCmd")'},
        ],
    })
    parsed = wmi_guard.parse_wmi_enumerator_output(raw)
    assert len(parsed["filters"]) == 2 and len(parsed["consumers"]) == 2
    records = wmi_guard.normalize_wmi_records(parsed)
    result = wmi_guard.audit_wmi_subscriptions(records, limit=20, include_clean=True)
    assert result["ok"] is True
    assert result["total"] == 7  # 2 filters + 2 consumers + 3 bindings
    assert result["filters_count"] == 2 and result["consumers_count"] == 2 and result["bindings_count"] == 3
    assert result["risky_count"] == 3 and result["clean_count"] == 3
    first = result["items"][0]
    assert first["severity"] == "critical"
    assert any(item["severity"] == "low" and "orphan_wmi_binding" in item["issues"] for item in result["items"])
    limited = wmi_guard.audit_wmi_subscriptions(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True

    monkeypatch.setattr(wmi_guard, "_run_wmi_powershell", lambda timeout=15.0: raw)
    if os.name == "nt":
        enumerated = wmi_guard.enumerate_wmi_subscriptions()
        assert len(enumerated) == 7
    monkeypatch.setattr(wmi_guard, "_run_wmi_powershell",
                        lambda timeout=15.0: (_ for _ in ()).throw(RuntimeError("boom")))
    failed = wmi_guard.audit_wmi_subscriptions()
    assert failed["ok"] is False and "boom" in failed["error"]
    with pytest.raises(RuntimeError):
        wmi_guard.parse_wmi_enumerator_output("not-json")


def test_path_guard_path_entries_and_env_vars() -> None:
    sys_loc = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\\Path"
    uw = path_guard.analyze_path_entry({"kind": "path_entry", "scope": "system", "entry": _uw_path("bin"), "exists": True})
    assert uw["severity"] == "high" and "system_path_user_writable" in uw["issues"]
    remote = path_guard.analyze_path_entry({"kind": "path_entry", "scope": "system", "entry": r"\\server\share\bin"})
    assert remote["severity"] == "high" and "remote_path_entry" in remote["issues"]
    rel = path_guard.analyze_path_entry({"kind": "path_entry", "scope": "system", "entry": "tools\\bin"})
    assert rel["severity"] == "high" and "relative_path_entry" in rel["issues"]
    empty = path_guard.analyze_path_entry({"kind": "path_entry", "scope": "system", "entry": "", "location": sys_loc})
    assert empty["severity"] == "high" and "empty_path_entry" in empty["issues"]
    assert path_guard.analyze_path_entry({
        "kind": "path_entry", "scope": "user", "entry": "", "location": "HKCU\\Environment\\Path"})["severity"] == "medium"
    missing = path_guard.analyze_path_entry({
        "kind": "path_entry", "scope": "system",
        "entry": _system_path("System32", "no-such-dir-dreamav"), "exists": False})
    assert missing["severity"] == "low" and "missing_path_directory" in missing["issues"]
    assert path_guard.analyze_path_entry({
        "kind": "path_entry", "scope": "system",
        "entry": _system_path("System32"), "exists": True})["severity"] == "none"
    normal_user = path_guard.analyze_path_entry({
        "kind": "path_entry", "scope": "user", "entry": _uw_path("Programs", "Python"), "exists": True})
    assert normal_user["severity"] == "none" and normal_user["risky"] is False
    temp_entry = path_guard.analyze_path_entry({
        "kind": "path_entry", "scope": "user", "entry": _temp_path("bin"), "exists": True})
    assert temp_entry["severity"] == "medium" and "user_path_dangerous_dir" in temp_entry["issues"]
    remote_user = path_guard.analyze_path_entry({
        "kind": "path_entry", "scope": "user", "entry": "https://evil.example/x"})
    assert remote_user["severity"] == "medium" and "remote_path_entry" in remote_user["issues"]

    good_comspec = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "system", "name": "ComSpec",
        "value": r"%SystemRoot%\system32\cmd.exe"})
    assert good_comspec["severity"] == "none"
    bad_comspec = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "system", "name": "ComSpec", "value": _temp_path("cmd.exe")})
    assert bad_comspec["severity"] == "high" and "comspec_tampered" in bad_comspec["issues"]
    bad_root = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "system", "name": "SystemRoot", "value": r"D:\FakeWindows"})
    assert bad_root["severity"] == "high" and "systemroot_tampered" in bad_root["issues"]
    good_root = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "system", "name": "windir",
        "value": os.environ.get("SystemRoot") or r"C:\Windows"})
    assert good_root["severity"] == "none"
    bad_pathext = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "system", "name": "PATHEXT", "value": ".COM;.BAT"})
    assert bad_pathext["severity"] == "high" and "pathext_missing_exe" in bad_pathext["issues"]
    ps1 = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "system", "name": "PATHEXT", "value": ".COM;.EXE;.PS1"})
    assert ps1["severity"] == "low" and "pathext_includes_ps1" in ps1["issues"]
    bad_psm = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "system", "name": "PSModulePath",
        "value": f"{_uw_path('Modules')};{_system_path('System32')}"})
    assert bad_psm["severity"] == "high" and "system_psmodulepath_user_writable" in bad_psm["issues"]
    remote_psm = path_guard.analyze_env_var({
        "kind": "env_var", "scope": "user", "name": "PSModulePath", "value": r"\\server\share\Modules"})
    assert remote_psm["severity"] == "medium" and "remote_psmodulepath" in remote_psm["issues"]
    assert path_guard.analyze_env_var({"kind": "env_var", "name": "Other", "value": "x"})["severity"] == "invalid"
    assert path_guard.analyze_path_record({"kind": "unknown"})["severity"] == "invalid"


def test_path_guard_app_paths_false_positive_regressions() -> None:
    # 合法系统程序名/可执行路径本身包含 powershell/cmd.exe 字样不应被当作可疑参数
    legit_ps = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKLM", "name": "PowerShell.exe",
        "value": r"%SystemRoot%\system32\WindowsPowerShell\v1.0\PowerShell.exe", "exists": True})
    assert legit_ps["severity"] == "none" and legit_ps["risky"] is False
    legit_ie = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKLM", "name": "IEDIAGCMD.EXE",
        "value": r"C:\Program Files\Internet Explorer\IEDIAGCMD.EXE", "exists": True})
    assert legit_ie["severity"] == "none"

    bad_args = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKLM", "name": "Evil.exe",
        "value": f'"{_system_path("System32", "cmd.exe")}" /c powershell -enc AAA', "exists": True})
    assert bad_args["severity"] == "critical" and "suspicious_app_path" in bad_args["issues"]

    # HKLM 非受保护程序指向用户目录：仅低风险记录（用户级安装的软件常见），不当作劫持
    hklm_user = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKLM", "name": "360se6.exe",
        "value": _uw_path("360se6", "Application", "360se.exe"), "exists": True})
    assert hklm_user["severity"] == "low" and hklm_user["risky"] is False
    # HKCU 与 HKLM 指向同一目标：正常重复注册
    hkcu_same = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKCU", "name": "360se6.exe",
        "value": _uw_path("360se6", "Application", "360se.exe"),
        "in_hklm": True, "hklm_value": _uw_path("360se6", "Application", "360se.exe"), "exists": True})
    assert hkcu_same["severity"] == "none" and hkcu_same["risky"] is False
    # HKCU 覆盖 HKLM 同名项且指向不同目标：高风险
    hkcu_override = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKCU", "name": "vscode.exe",
        "value": _uw_path("evil.exe"), "in_hklm": True,
        "hklm_value": r"C:\Program Files\Microsoft VS Code\Code.exe", "exists": True})
    assert hkcu_override["severity"] == "high" and "user_app_path_shadowing" in hkcu_override["issues"]
    # HKCU 伪造受保护程序名：高风险
    hkcu_protected = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKCU", "name": "chrome.exe",
        "value": _uw_path("fake-chrome.exe"), "exists": True})
    assert hkcu_protected["severity"] == "high" and "user_app_path_shadowing" in hkcu_protected["issues"]
    # HKCU 普通用户级应用：正常
    hkcu_normal = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKCU", "name": "MyNote.exe",
        "value": _uw_path("Programs", "MyNote", "MyNote.exe"), "exists": True})
    assert hkcu_normal["severity"] == "none"
    remote = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKLM", "name": "R.exe",
        "value": r"\\server\share\evil.exe"})
    assert remote["severity"] == "high" and "remote_app_path" in remote["issues"]
    missing = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKLM", "name": "Gone.exe",
        "value": r"C:\Program Files\Vendor\Gone.exe", "exists": False})
    assert missing["severity"] == "low" and "app_path_target_missing" in missing["issues"]
    # 没有默认值的 App Paths 子键（仅含 Path/DropTarget 等标志）是系统/安装器常见布局：正常
    no_default = path_guard.analyze_app_path({
        "kind": "app_path", "hive": "HKLM", "name": "setup.exe", "value": ""})
    assert no_default["severity"] == "none" and no_default["risky"] is False
    assert path_guard.analyze_app_path({"kind": "app_path", "hive": "HKLM", "name": "", "value": "x"})["severity"] == "invalid"


def test_path_audit_summary_duplicates_and_enumeration() -> None:
    records = [
        {"kind": "path_entry", "scope": "system", "entry": _uw_path("bin"), "exists": True},
        {"kind": "path_entry", "scope": "system", "entry": _system_path("System32"), "exists": True},
        {"kind": "path_entry", "scope": "user", "entry": _uw_path("tools"), "exists": True},
        {"kind": "path_entry", "scope": "user", "entry": _uw_path("tools"), "exists": True},
        {"kind": "env_var", "scope": "system", "name": "ComSpec", "value": r"%SystemRoot%\system32\cmd.exe"},
        {"kind": "env_var", "scope": "system", "name": "ComSpec", "value": _temp_path("cmd.exe")},
    ]
    result = path_guard.audit_path_environment(records, limit=20)
    assert result["ok"] is True and result["total"] == 6
    assert result["risky_count"] == 2  # 系统 PATH 用户可写 + ComSpec 被改
    assert result["invalid_count"] == 0
    assert result["by_severity"].get("low", 0) >= 1  # 重复 PATH 项
    assert result["clean_count"] >= 2
    assert len(path_guard.audit_path_environment(records, limit=20, include_clean=True)["items"]) == 6
    limited = path_guard.audit_path_environment(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert path_guard.split_path_entries("a;;b") == ["a", "", "b"]
    if os.name == "nt":
        enumerated = path_guard.enumerate_path_environment()
        assert isinstance(enumerated, list) and enumerated
        assert any(row["kind"] == "path_entry" for row in enumerated)
        assert any(row["kind"] == "env_var" for row in enumerated)
        assert any(row["kind"] == "app_path" for row in enumerated)


def test_baseline_defender_exclusions() -> None:
    def rec(category: str, value: str) -> dict:
        return {"kind": "defender_exclusion", "category": category, "value": value, "name": value}

    blanket_path = baseline_guard.analyze_baseline_record(rec("Paths", "*"))
    assert blanket_path["severity"] == "high" and "defender_exclusion_blanket_path" in blanket_path["issues"]
    assert blanket_path["advice"]
    uw = baseline_guard.analyze_baseline_record(rec("Paths", _temp_path("folder")))
    assert uw["severity"] == "high" and "defender_exclusion_user_writable_path" in uw["issues"]
    remote = baseline_guard.analyze_baseline_record(rec("Paths", r"\\server\share\drop"))
    assert remote["severity"] == "high" and "defender_exclusion_remote_path" in remote["issues"]
    broad = baseline_guard.analyze_baseline_record(rec("Paths", r"D:\*"))
    assert broad["severity"] == "high" and "defender_exclusion_broad_wildcard" in broad["issues"]
    system = baseline_guard.analyze_baseline_record(rec("Paths", _system_path("System32")))
    assert system["severity"] == "medium" and "defender_exclusion_system_path" in system["issues"]
    prog = baseline_guard.analyze_baseline_record(rec("Paths", r"C:\Program Files\Vendor\agent"))
    assert prog["severity"] == "low" and prog["risky"] is False

    assert baseline_guard.analyze_baseline_record(rec("Extensions", "*"))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("Extensions", ".exe"))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("Extensions", "*.ps1"))["severity"] == "high"
    macro = baseline_guard.analyze_baseline_record(rec("Extensions", ".docm"))
    assert macro["severity"] == "medium" and "defender_exclusion_script_extension" in macro["issues"]
    assert baseline_guard.analyze_baseline_record(rec("Extensions", ".tmp"))["severity"] == "low"

    assert baseline_guard.analyze_baseline_record(rec("Processes", "*"))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("Processes", r"C:\Windows\System32\powershell.exe"))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("Processes", _uw_path("evil.exe")))["severity"] == "high"
    assert baseline_guard.analyze_baseline_record(rec("Processes", r"C:\Program Files\Vendor\agent.exe"))["severity"] == "low"
    assert baseline_guard.analyze_baseline_record(rec("Paths", ""))["severity"] == "invalid"
    assert baseline_guard.analyze_baseline_record({"kind": "defender_exclusion", "category": "Weird", "value": "x"})["severity"] == "invalid"

    records = [rec("Extensions", ".exe"), rec("Paths", r"C:\Program Files\Vendor\agent"), rec("Paths", "")]
    result = baseline_guard.audit_baseline(records, limit=10)
    assert result["ok"] is True and result["total"] == 3
    assert result["risky_count"] == 1 and result["invalid_count"] == 1 and result["clean_count"] == 0
    assert result["items"][0]["kind"] == "defender_exclusion" and result["items"][0]["advice"]


def test_wmi_path_api_cli_whitelist_and_ui(monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    from dreamav.cli import __main__ as cli
    from dreamav.gui_web import server
    from dreamav.gui_web.api import WebApi

    wmi_records = [
        {"kind": "wmi_filter", "name": "F", "query": "SELECT * FROM __InstanceCreationEvent"},
        {"kind": "wmi_consumer", "consumer_class": "CommandLineEventConsumer", "name": "C",
         "command_line_template": f'"{_temp_path("evil.exe")}"'},
        {"kind": "wmi_binding", "filter_name": "F", "consumer_name": "C",
         "consumer_class": "CommandLineEventConsumer"},
    ]
    path_records = [
        {"kind": "path_entry", "scope": "system", "entry": _uw_path("bin"), "exists": True},
        {"kind": "env_var", "scope": "system", "name": "ComSpec", "value": r"%SystemRoot%\system32\cmd.exe"},
    ]
    baseline_records = [
        {"kind": "defender_exclusion", "category": "Extensions", "value": ".exe"},
        {"kind": "uac", "name": "EnableLUA", "value": 1},
    ]
    monkeypatch.setattr(wmi_guard, "enumerate_wmi_subscriptions", lambda: wmi_records)
    monkeypatch.setattr(path_guard, "enumerate_path_environment", lambda: path_records)
    monkeypatch.setattr(baseline_guard, "enumerate_baseline", lambda: baseline_records)
    assert "wmi_audit" in server._ALLOWED and "path_audit" in server._ALLOWED

    api = WebApi()
    wmi = api.wmi_audit(limit=10)
    assert wmi["ok"] is True and wmi["risky_count"] == 3 and wmi["items"][0]["severity"] == "critical"
    path_res = api.path_audit(limit=10)
    assert path_res["ok"] is True and path_res["risky_count"] == 1 and path_res["items"][0]["severity"] == "high"
    base = api.baseline_audit(limit=10)
    assert base["ok"] is True and base["risky_count"] == 1
    assert base["items"][0]["kind"] == "defender_exclusion" and base["items"][0]["advice"]

    assert cli.cmd_wmi_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and payload["risky_count"] == 3 and payload["total"] == 3
    assert cli.cmd_path_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and payload["risky_count"] == 1 and payload["total"] == 2

    parser = cli.build_parser()
    args = parser.parse_args(["wmi-audit", "--all", "--json", "--limit", "5"])
    assert args.func is cli.cmd_wmi_audit and args.limit == 5 and args.all and args.json
    args = parser.parse_args(["path-audit", "--all", "--json", "--limit", "7"])
    assert args.func is cli.cmd_path_audit and args.limit == 7 and args.all and args.json

    root = Path(__file__).resolve().parents[1] / "dreamav" / "gui_web" / "webui"
    html = (root / "index.html").read_text(encoding="utf-8")
    app = (root / "app.js").read_text(encoding="utf-8")
    for token in ('id="wmi-audit-refresh"', 'id="wmi-audit-list"', 'id="wmi-audit-badge"',
                  'id="path-audit-refresh"', 'id="path-audit-list"', 'id="path-audit-badge"',
                  "Defender 策略与排除项"):
        assert token in html, token
    for token in ("function renderWmiAudit", "function loadWmiAudit",
                  "function renderPathAudit", "function loadPathAudit",
                  "callApi('wmi_audit'", "callApi('path_audit'",
                  "wmi-audit-refresh", "path-audit-refresh"):
        assert token in app, token
