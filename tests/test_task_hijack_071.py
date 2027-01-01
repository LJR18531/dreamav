"""0.71.0 新防护项目：计划任务只读巡检、注册表启动劫持只读巡检；hosts 路径劫持缺失文件修复。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.scan import hosts_guard, startup_hijack, task_audit

NS = 'xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"'


def _system_path(*parts: str) -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, *parts)


def _uw_path(name: str = "updater.exe") -> str:
    base = os.environ.get("LOCALAPPDATA") or r"C:\Users\Public"
    return os.path.join(base, "DreamAVTestVendor", name)


def _task_xml(command: str, arguments: str = "", *, user_id: str = r"NT AUTHORITY\SYSTEM",
              run_level: str = "HighestAvailable", hidden: bool = False,
              enabled: bool = True, working_dir: str = "") -> str:
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" {NS}>
  <RegistrationInfo><Description>test</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <TimeTrigger><Enabled>false</Enabled></TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user_id}</UserId>
      <LogonType>ServiceAccount</LogonType>
      <RunLevel>{run_level}</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Hidden>{'true' if hidden else 'false'}</Hidden>
    <Enabled>{'true' if enabled else 'false'}</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{working_dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"""


def test_parse_task_xml_and_command_paths() -> None:
    raw = _task_xml(r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "-NoP -W Hidden -EncodedCommand AAAA", hidden=True, enabled=False).encode("utf-16")
    parsed = task_audit.parse_task_xml(raw, name="\\Vendor\\Test")
    assert parsed["parse_error"] == ""
    assert parsed["user_id"] == r"NT AUTHORITY\SYSTEM"
    assert parsed["run_level"] == "HighestAvailable"
    assert parsed["hidden"] is True and parsed["enabled"] is False
    assert parsed["triggers"] == ["LogonTrigger"]
    assert parsed["actions"][0]["command"].endswith("powershell.exe")
    assert "-EncodedCommand" in parsed["actions"][0]["arguments"]

    # UTF-8 / 无 BOM 的普通任务 XML 也能解析，ComHandler 动作与空触发列表保留。
    com_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" {NS}>
  <Principals><Principal id="Author"><UserId>CORP\\alice</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Triggers/>
  <Actions><ComHandler><ClassId>{{11111111-2222-3333-4444-555555555555}}</ClassId></ComHandler></Actions>
</Task>""".encode("utf-8")
    com = task_audit.parse_task_xml(com_xml)
    assert com["parse_error"] == "" and com["triggers"] == []
    assert com["actions"] == [{"type": "com", "class_id": "{11111111-2222-3333-4444-555555555555}"}]
    assert task_audit.analyze_task(com)["severity"] == "none"

    dtd = task_audit.parse_task_xml(
        f'<?xml version="1.0"?><!DOCTYPE Task [<!ENTITY x "y">]><Task {NS}>&x;</Task>')
    assert "DTD" in dtd["parse_error"]
    assert task_audit.parse_task_xml(b"not xml at all")["parse_error"]
    assert task_audit.parse_task_xml(b"")["parse_error"] == "任务定义文件为空"

    target, args = task_audit.parse_task_command(r'"C:\Program Files\Vendor App\updater.exe" --wake')
    assert target == r"C:\Program Files\Vendor App\updater.exe" and args == "--wake"
    target, args = task_audit.parse_task_command(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -File a.ps1")
    assert target.endswith("powershell.exe") and args == "-NoProfile -File a.ps1"
    target, args = task_audit.parse_task_command(r"%windir%\system32\cmd.exe /c whoami")
    assert target.lower().endswith("cmd.exe") and args == "/c whoami"

    remote = task_audit.normalize_target(r"\\server\share\app.exe")
    assert remote["remote_path"] is True and remote["relative_path"] is False
    long_path = task_audit.normalize_target(r"\\?\C:\Program Files\Vendor\app.exe")
    assert long_path["remote_path"] is False and long_path["target"].startswith("C:\\")
    relative = task_audit.normalize_target(r"vendor\app.exe")
    assert relative["relative_path"] is True
    unqualified = task_audit.normalize_target("powershell.exe")
    assert unqualified["unqualified"] is True and unqualified["relative_path"] is False
    sys_rel = task_audit.normalize_target(r"System32\cmd.exe")
    assert sys_rel["relative_path"] is False and sys_rel["target"].lower().startswith(
        _system_path("System32").lower())


def test_analyze_task_risks_invalid_unreadable() -> None:
    writable = _uw_path()
    system_critical = task_audit.analyze_task({
        "name": "SystemWritable", "user_id": r"NT AUTHORITY\SYSTEM",
        "run_level": "HighestAvailable", "enabled": True, "hidden": False,
        "actions": [{"type": "exec", "command": writable, "arguments": "", "exists": True}],
    })
    assert system_critical["severity"] == "critical" and system_critical["score"] == 92
    assert "user_writable_path" in system_critical["issues"] and system_critical["risky"] is True

    normal_user = task_audit.analyze_task({
        "name": "UserUpdater", "user_id": r"CORP\alice",
        "run_level": "LeastPrivilege", "enabled": True,
        "actions": [{"type": "exec", "command": writable, "arguments": "", "exists": True}],
    })
    assert normal_user["severity"] == "low" and normal_user["risky"] is False
    assert "user_writable_path" in normal_user["issues"]

    elevated_user = task_audit.analyze_task({
        "name": "ElevatedUpdater", "user_id": r"CORP\alice",
        "run_level": "HighestAvailable", "enabled": True,
        "actions": [{"type": "exec", "command": writable, "arguments": "", "exists": True}],
    })
    assert elevated_user["severity"] == "medium" and elevated_user["risky"] is True

    suspicious = task_audit.analyze_task({
        "name": "HiddenPowerShell", "user_id": r"NT AUTHORITY\SYSTEM",
        "run_level": "HighestAvailable", "hidden": True,
        "actions": [{
            "type": "exec", "command": "powershell.exe",
            "arguments": "-NoP -W Hidden -EncodedCommand AAAA",
        }],
    })
    assert suspicious["severity"] == "critical" and suspicious["score"] == 97
    assert "suspicious_command" in suspicious["issues"] and suspicious["risky"] is True

    script_only = task_audit.analyze_task({
        "name": "ScriptHost", "user_id": r"NT AUTHORITY\SYSTEM",
        "hidden": False,
        "actions": [{
            "type": "exec", "command": _system_path("System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            "arguments": "-NoProfile -File C:\\ProgramData\\maintain.ps1", "exists": True,
        }],
    })
    assert script_only["severity"] == "medium" and "script_host" in script_only["issues"]
    hidden_script = task_audit.analyze_task({
        "name": "HiddenScriptHost", "user_id": r"NT AUTHORITY\SYSTEM",
        "hidden": True,
        "actions": [{
            "type": "exec", "command": _system_path("System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            "arguments": "-NoProfile -File C:\\ProgramData\\maintain.ps1", "exists": True,
        }],
    })
    assert hidden_script["severity"] == "high" and hidden_script["score"] == 83

    remote = task_audit.analyze_task({
        "name": "RemoteTask", "user_id": r"CORP\alice",
        "actions": [{"type": "exec", "command": r"\\server\share\p.exe", "arguments": ""}],
    })
    assert remote["severity"] == "high" and "remote_path" in remote["issues"]

    relative = task_audit.analyze_task({
        "name": "RelativeTask", "user_id": r"CORP\alice",
        "actions": [{"type": "exec", "command": r"vendor\app.exe", "arguments": ""}],
    })
    assert relative["severity"] == "medium" and "relative_path" in relative["issues"]

    missing = task_audit.analyze_task({
        "name": "MissingTask", "user_id": r"NT AUTHORITY\SYSTEM",
        "actions": [{"type": "exec", "command": r"C:\Program Files\Vendor\missing.exe", "exists": False}],
    })
    assert missing["severity"] == "invalid" and missing["invalid"] is True
    assert missing["risky"] is False and missing["score"] == 0
    assert "target_missing" in missing["issues"]

    missing_user_writable = task_audit.analyze_task({
        "name": "MissingUserWritable", "user_id": r"CORP\alice",
        "actions": [{"type": "exec", "command": writable, "exists": False}],
    })
    assert missing_user_writable["severity"] == "invalid" and missing_user_writable["risky"] is False

    missing_system_writable = task_audit.analyze_task({
        "name": "MissingSystemWritable", "user_id": r"NT AUTHORITY\SYSTEM",
        "actions": [{"type": "exec", "command": writable, "exists": False}],
    })
    assert missing_system_writable["severity"] == "critical"
    assert missing_system_writable["target_missing"] is True

    read_error = task_audit.analyze_task({
        "name": "NoAccess", "read_error": "PermissionError: [Errno 13]",
    })
    assert read_error["severity"] == "unreadable" and read_error["risky"] is False
    assert read_error["invalid"] is False and read_error["unreadable"] is True
    assert "未检查" in read_error["risk_reason"]

    corrupt = task_audit.analyze_task({"name": "Corrupt", "parse_error": "XML 解析失败"})
    assert corrupt["severity"] == "invalid" and corrupt["risky"] is False

    no_action = task_audit.analyze_task({"name": "NoAction", "user_id": r"CORP\alice", "actions": []})
    assert no_action["severity"] == "invalid" and "invalid_action" in no_action["issues"]


def test_task_audit_summary_enumerate_and_root(tmp_path: Path) -> None:
    records = [
        {"name": "Clean", "user_id": r"CORP\alice", "enabled": True,
         "actions": [{"type": "com", "class_id": "{A}"}]},
        {"name": "Writable", "user_id": r"NT AUTHORITY\SYSTEM", "enabled": True,
         "actions": [{"type": "exec", "command": _uw_path(), "exists": True}]},
        {"name": "Broken", "parse_error": "XML 解析失败"},
        {"name": "Denied", "read_error": "PermissionError"},
        {"name": "Disabled", "user_id": r"CORP\alice", "enabled": False, "hidden": True,
         "actions": [{"type": "com", "class_id": "{A}"}]},
    ]
    result = task_audit.audit_tasks(records, limit=10)
    assert result["ok"] is True and result["total"] == 5
    assert result["risky_count"] == 1 and result["invalid_count"] == 1
    assert result["unreadable_count"] == 1 and result["clean_count"] == 1
    assert result["by_severity"].get("low") == 1
    assert result["items"][0]["name"] == "Writable"
    assert all(item["severity"] != "unreadable" for item in result["items"])
    with_clean = task_audit.audit_tasks(records, limit=10, include_clean=True)
    assert len(with_clean["items"]) == 5
    limited = task_audit.audit_tasks(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True

    root = tmp_path / "Tasks"
    nested = root / "Vendor" / "Updater"
    nested.mkdir(parents=True)
    (nested / "Update").write_bytes(_task_xml(_uw_path()).encode("utf-16"))
    (root / "Broken").write_bytes(b"<Task><broken")
    records2 = task_audit.enumerate_tasks(root)
    assert [rec["name"] for rec in records2] == ["\\Broken", "\\Vendor\\Updater\\Update"]
    root_result = task_audit.audit_tasks(root=root)
    assert root_result["total"] == 2 and root_result["risky_count"] == 1
    assert root_result["invalid_count"] == 1 and root_result["clean_count"] == 0
    assert root_result["items"][0]["name"] == "\\Vendor\\Updater\\Update"


def test_analyze_hijack_clean_risky_and_invalid() -> None:
    clean_shell = startup_hijack.analyze_hijack({
        "kind": "winlogon_shell", "value": "explorer.exe", "location": "Winlogon\\Shell"})
    assert clean_shell["severity"] == "none" and clean_shell["risky"] is False
    assert startup_hijack.analyze_hijack({
        "kind": "winlogon_shell", "value": _system_path("explorer.exe")})["severity"] == "none"

    mod_shell = startup_hijack.analyze_hijack({
        "kind": "winlogon_shell", "value": _system_path("System32", "notepad.exe")})
    assert mod_shell["severity"] == "high" and "winlogon_shell_modified" in mod_shell["issues"]
    bad_shell = startup_hijack.analyze_hijack({
        "kind": "winlogon_shell", "value": _uw_path("shell.exe")})
    assert bad_shell["severity"] == "critical" and bad_shell["user_writable"] is True

    clean_userinit = startup_hijack.analyze_hijack({
        "kind": "winlogon_userinit", "value": _system_path("System32", "userinit.exe") + ","})
    assert clean_userinit["severity"] == "none"
    extra_userinit = startup_hijack.analyze_hijack({
        "kind": "winlogon_userinit",
        "value": _system_path("System32", "userinit.exe") + r", C:\Program Files\Vendor\login.exe"})
    assert extra_userinit["severity"] == "high"
    assert "winlogon_userinit_modified" in extra_userinit["issues"]
    bad_userinit = startup_hijack.analyze_hijack({
        "kind": "winlogon_userinit", "value": "powershell.exe -w hidden"})
    assert bad_userinit["severity"] == "critical" and "suspicious_command" in bad_userinit["issues"]

    ifeo_system = startup_hijack.analyze_hijack({
        "kind": "ifeo_debugger", "name": "notepad.exe",
        "value": r"C:\Program Files\DebugTools\dbg.exe"})
    assert ifeo_system["severity"] == "high" and "ifeo_debugger_set" in ifeo_system["issues"]
    ifeo_bad = startup_hijack.analyze_hijack({
        "kind": "ifeo_debugger", "name": "notepad.exe", "value": _uw_path("dbg.exe")})
    assert ifeo_bad["severity"] == "critical" and ifeo_bad["user_writable"] is True

    appinit_system = startup_hijack.analyze_hijack({
        "kind": "appinit_dlls", "value": r"C:\Program Files\Vendor\hook.dll"})
    assert appinit_system["severity"] == "high" and "appinit_dlls_set" in appinit_system["issues"]
    appinit_bad = startup_hijack.analyze_hijack({
        "kind": "appinit_dlls", "value": _uw_path("hook.dll")})
    assert appinit_bad["severity"] == "critical"

    autorun = startup_hijack.analyze_hijack({"kind": "cmd_autorun", "value": "echo hello"})
    assert autorun["severity"] == "medium" and autorun["risky"] is True
    autorun_bad = startup_hijack.analyze_hijack({
        "kind": "cmd_autorun", "value": "powershell.exe -w hidden -enc AAAA"})
    assert autorun_bad["severity"] == "high" and "suspicious_command" in autorun_bad["issues"]

    logon_script = startup_hijack.analyze_hijack({
        "kind": "logon_script", "value": r"\\server\share\logon.bat"})
    assert logon_script["severity"] == "critical" and logon_script["remote_path"] is True

    notify = startup_hijack.analyze_hijack({
        "kind": "winlogon_notify", "name": "Vendor", "value": _uw_path("notify.dll")})
    assert notify["severity"] == "critical" and "winlogon_notify_dll" in notify["issues"]

    assert startup_hijack.analyze_hijack({"kind": "winlogon_shell", "value": ""})["severity"] == "invalid"
    unknown = startup_hijack.analyze_hijack({"kind": "unknown_kind", "value": "x"})
    assert unknown["severity"] == "invalid" and "unknown_kind" in unknown["issues"]


def test_hijack_audit_summary_enumerate_and_rendering(tmp_path: Path) -> None:
    records = [
        {"kind": "winlogon_shell", "location": "Winlogon\\Shell", "value": "explorer.exe"},
        {"kind": "ifeo_debugger", "location": "IFEO\\app.exe\\Debugger", "name": "app.exe",
         "value": _uw_path("dbg.exe")},
        {"kind": "cmd_autorun", "location": "HKCU\\Command Processor\\AutoRun", "value": "echo hi"},
    ]
    result = startup_hijack.audit_hijacks(records, limit=10)
    assert result["ok"] is True and result["total"] == 3
    assert result["risky_count"] == 2 and result["clean_count"] == 1
    assert result["items"][0]["kind"] == "ifeo_debugger"
    with_clean = startup_hijack.audit_hijacks(records, limit=10, include_clean=True)
    assert len(with_clean["items"]) == 3
    limited = startup_hijack.audit_hijacks(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    if os.name == "nt":
        assert isinstance(startup_hijack.enumerate_hijacks(), list)


def test_hosts_missing_file_with_custom_database_path_is_still_reported(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from dreamav.cli import __main__ as cli

    missing = hosts_guard.audit_hosts(tmp_path / "missing.hosts", data_base_path=r"D:\evil\hosts")
    assert missing["ok"] is True and missing["present"] is False
    assert missing["custom_database_path"] is True
    assert missing["severity"] == "high" and missing["risk"] == "high"
    assert "custom_hosts_database_path" in missing["issues"]
    assert any("DataBasePath" in reason for reason in missing["reasons"])

    plain_missing = hosts_guard.audit_hosts(
        tmp_path / "plain-missing.hosts", data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert plain_missing["severity"] == "none" and plain_missing["reasons"] == ["未发现 hosts 文件"]

    rc = cli.cmd_hosts_audit(SimpleNamespace(
        file=str(tmp_path / "missing.hosts"), data_base_path=r"D:\evil\hosts", json=False))
    assert rc == 0
    out = capsys.readouterr().out
    assert "高危" in out and "DataBasePath" in out


def test_task_hijack_api_cli_whitelist_and_ui(monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    from dreamav.cli import __main__ as cli
    from dreamav.gui_web import server
    from dreamav.gui_web.api import WebApi

    task_record = {
        "name": "SystemWritable", "user_id": r"NT AUTHORITY\SYSTEM", "run_level": "HighestAvailable",
        "hidden": False, "enabled": True, "triggers": ["LogonTrigger"],
        "actions": [{"type": "exec", "command": _uw_path(), "exists": True}],
    }
    hijack_record = {
        "kind": "ifeo_debugger", "location": "HKLM\\IFEO\\notepad.exe\\Debugger",
        "name": "notepad.exe", "value": _uw_path("dbg.exe"),
    }
    monkeypatch.setattr(task_audit, "enumerate_tasks", lambda root=None, max_files=task_audit.MAX_TASK_FILES: [task_record])
    monkeypatch.setattr(startup_hijack, "enumerate_hijacks", lambda: [hijack_record])
    assert "task_audit" in server._ALLOWED and "startup_hijack_audit" in server._ALLOWED

    api = WebApi()
    task_result = api.task_audit(limit=10)
    assert task_result["ok"] is True and task_result["risky_count"] == 1
    assert task_result["items"][0]["name"] == "SystemWritable"
    hijack_result = api.startup_hijack_audit(limit=10)
    assert hijack_result["ok"] is True and hijack_result["risky_count"] == 1
    assert hijack_result["items"][0]["kind"] == "ifeo_debugger"

    assert cli.cmd_task_audit(SimpleNamespace(root="", limit=10, all=True, json=True)) == 0
    task_payload = json.loads(capsys.readouterr().out)
    assert task_payload["risky_count"] == 1 and task_payload["items"][0]["name"] == "SystemWritable"
    assert cli.cmd_hijack_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    hijack_payload = json.loads(capsys.readouterr().out)
    assert hijack_payload["risky_count"] == 1 and hijack_payload["items"][0]["kind"] == "ifeo_debugger"

    parser = cli.build_parser()
    task_args = parser.parse_args(["task-audit", "--root", "C:\\Tasks", "--all", "--json", "--limit", "5"])
    assert task_args.func is cli.cmd_task_audit and task_args.root == "C:\\Tasks"
    assert task_args.all is True and task_args.limit == 5
    hijack_args = parser.parse_args(["hijack-audit", "--all", "--json", "--limit", "9"])
    assert hijack_args.func is cli.cmd_hijack_audit and hijack_args.all is True and hijack_args.limit == 9

    html = (Path(__file__).resolve().parents[1] / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    app = (Path(__file__).resolve().parents[1] / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    for token in ("id=\"hardening-more-audit\"", "id=\"task-audit-refresh\"", "id=\"task-audit-list\"",
                  "id=\"hijack-audit-refresh\"", "id=\"hijack-audit-list\""):
        assert token in html
    for token in ("callApi('task_audit'", "callApi('startup_hijack_audit'",
                  "function loadTaskAudit", "function loadHijackAudit",
                  "task-audit-refresh", "hijack-audit-refresh"):
        assert token in app
