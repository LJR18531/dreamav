"""0.70.0 加固：服务/驱动配置巡检、hosts 劫持巡检、排除项关键目录防护。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.scan import exclusions, hosts_guard, service_audit


def _system_path(*parts: str) -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, *parts)


def _uw_path() -> str:
    base = os.environ.get("LOCALAPPDATA") or r"C:\Users\Public"
    return os.path.join(base, "DreamAVTestVendor", "svc.exe")


def test_parse_image_path_quoted_unquoted_and_special_prefixes() -> None:
    unquoted = service_audit.parse_image_path(r"C:\Program Files\Vendor App\svc.exe -k run")
    assert unquoted["unquoted"] is True and unquoted["quoted"] is False
    assert unquoted["target"] == r"C:\Program Files\Vendor App\svc.exe"
    assert unquoted["arguments"] == "-k run"
    assert unquoted["spaced"] is True and unquoted["unquoted_space_risk"] is True

    quoted = service_audit.parse_image_path(r'"C:\Program Files\Vendor App\svc.exe" -k run')
    assert quoted["quoted"] is True and quoted["unquoted"] is False
    assert quoted["target"] == r"C:\Program Files\Vendor App\svc.exe"
    assert quoted["arguments"] == "-k run"
    assert quoted["unquoted_space_risk"] is False and quoted["malformed"] == ""

    root_path = service_audit.parse_image_path(r"\SystemRoot\System32\drivers\foo.sys")
    assert root_path["expanded"].lower() == _system_path("System32", "drivers", "foo.sys").lower()
    assert root_path["relative"] is False

    nt_path = service_audit.parse_image_path(r"\??\C:\x\a.sys")
    assert nt_path["expanded"] == r"C:\x\a.sys" and not nt_path["relative"]

    sys_rel = service_audit.parse_image_path(r"System32\Drivers\foo.sys")
    assert sys_rel["system_relative"] is True and sys_rel["relative"] is False
    assert sys_rel["expanded"].lower() == _system_path("System32", "Drivers", "foo.sys").lower()

    long_path = service_audit.parse_image_path(r"\\?\C:\Program Files\Vendor\svc.exe --run")
    assert long_path["remote_path"] is False and long_path["expanded"].startswith("C:\\")
    assert "remote_path" not in service_audit.analyze_service({
        "name": "LongPath", "image_path": r"\\?\C:\Program Files\Vendor\svc.exe --run",
        "account": "LocalSystem", "exists": True,
    })["issues"]

    malformed = service_audit.parse_image_path(r'"C:\Program Files\a.exe')
    assert malformed["malformed"]
    relative = service_audit.parse_image_path(r"vendor\svc.exe -run")
    assert relative["relative"] is True
    remote = service_audit.parse_image_path(r"\\server\share\svc.exe")
    assert remote["remote_path"] is True


def test_analyze_service_risks_invalid_and_clean() -> None:
    writable = service_audit.analyze_service({
        "name": "WritableSvc", "image_path": _uw_path(), "account": "LocalSystem",
        "start_type": 2, "service_type": 16, "exists": True,
    })
    assert "user_writable_path" in writable["issues"]
    assert writable["severity"] == "critical" and writable["risky"] is True
    assert writable["score"] == 97

    writable_user = service_audit.analyze_service({
        "name": "WritableUserSvc", "image_path": _uw_path(), "account": "CORP\\alice",
        "start_type": 3, "service_type": 16, "exists": True,
    })
    assert writable_user["system_account"] is False
    assert writable_user["severity"] == "high" and writable_user["score"] == 78

    unquoted = service_audit.analyze_service({
        "name": "UnquotedSvc", "image_path": r"C:\Program Files\Vendor App\svc.exe -k",
        "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": True,
    })
    assert "unquoted_service_path" in unquoted["issues"]
    assert unquoted["severity"] == "high" and unquoted["risky"] is True

    quoted = service_audit.analyze_service({
        "name": "QuotedSvc", "image_path": r'"C:\Program Files\Vendor App\svc.exe" -k',
        "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": True,
    })
    assert quoted["severity"] == "none" and quoted["issues"] == [] and quoted["risky"] is False

    suspicious = service_audit.analyze_service({
        "name": "SuspiciousSvc",
        "image_path": r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoP -W Hidden -EncodedCommand AAAA',
        "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": True,
    })
    assert "suspicious_command" in suspicious["issues"]
    assert suspicious["severity"] == "critical" and suspicious["score"] == 97
    assert any("隐藏窗口" in reason or "编码" in reason for reason in suspicious["reasons"])

    missing = service_audit.analyze_service({
        "name": "BrokenSvc", "image_path": r'"C:\Windows\System32\missing_svc.exe"',
        "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": False,
    })
    assert missing["severity"] == "invalid" and missing["invalid"] is True
    assert missing["risky"] is False and missing["score"] == 0
    assert any("失效" in reason for reason in missing["reasons"])

    remote = service_audit.analyze_service({
        "name": "RemoteSvc", "image_path": r"\\server\share\svc.exe",
        "account": "LocalSystem", "start_type": 2, "service_type": 16,
    })
    assert "remote_path" in remote["issues"] and remote["severity"] == "high"


def test_audit_services_summary_sorting_limit_and_clean_toggle() -> None:
    records = [
        {"name": "CleanSvc", "image_path": r'"C:\Program Files\Vendor\clean.exe" -k',
         "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": True},
        {"name": "BrokenSvc", "image_path": r'"C:\Windows\System32\missing_svc.exe"',
         "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": False},
        {"name": "WritableSvc", "image_path": _uw_path(), "account": "LocalSystem",
         "start_type": 2, "service_type": 16, "exists": True},
        {"name": "UnquotedSvc", "image_path": r"C:\Program Files\Vendor App\svc.exe -k",
         "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": True},
        {"name": "SuspiciousSvc", "image_path": r'"C:\Windows\System32\powershell.exe" -enc AAAA',
         "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": True},
        "not-a-record",
    ]
    data = service_audit.audit_services(records, limit=50)
    assert data["ok"] is True and data["total"] == 5
    assert data["risky_count"] == 3 and data["invalid_count"] == 1 and data["clean_count"] == 1
    assert data["by_severity"] == {"critical": 2, "high": 1, "invalid": 1, "none": 1}
    assert len(data["items"]) == 4 and data["findings_count"] == 4
    assert data["items"][0]["severity"] == "critical"
    assert all(item["severity"] != "none" for item in data["items"])

    with_clean = service_audit.audit_services(records, include_clean=True)
    assert len(with_clean["items"]) == 5
    assert any(item["name"] == "CleanSvc" for item in with_clean["items"])
    limited = service_audit.audit_services(records, limit=2)
    assert len(limited["items"]) == 2 and limited["truncated"] is True


def test_service_and_hosts_api_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                       capsys: pytest.CaptureFixture[str]) -> None:
    from dreamav.cli import __main__ as cli
    from dreamav.gui_web.api import WebApi

    record = {"name": "UnquotedSvc", "image_path": r"C:\Program Files\Vendor App\svc.exe -k",
              "account": "LocalSystem", "start_type": 2, "service_type": 16, "exists": True}
    monkeypatch.setattr(service_audit, "enumerate_services", lambda: [record])
    api = WebApi()
    result = api.service_audit(limit=10)
    assert result["ok"] is True and result["risky_count"] == 1
    assert result["items"][0]["name"] == "UnquotedSvc"

    sysroot = tmp_path / "sysroot"
    hosts_file = sysroot / "System32" / "drivers" / "etc" / "hosts"
    hosts_file.parent.mkdir(parents=True)
    hosts_file.write_text("127.0.0.1 localhost\n203.0.113.9 windowsupdate.com\n", encoding="utf-8")
    monkeypatch.setenv("SystemRoot", str(sysroot))
    monkeypatch.setattr(hosts_guard, "_read_database_path",
                        lambda: r"%SystemRoot%\System32\drivers\etc")
    hosts = api.hosts_audit()
    assert hosts["ok"] is True and hosts["present"] is True
    assert hosts["severity"] == "critical"
    assert any(row["host"] == "windowsupdate.com" for row in hosts["sensitive_redirects"])

    assert cli.cmd_service_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["risky_count"] == 1 and payload["items"][0]["name"] == "UnquotedSvc"

    assert cli.cmd_hosts_audit(SimpleNamespace(
        file=str(hosts_file),
        data_base_path=r"%SystemRoot%\System32\drivers\etc", json=True)) == 0
    hosts_payload = json.loads(capsys.readouterr().out)
    assert hosts_payload["severity"] == "critical"
    assert hosts_payload["present"] is True and hosts_payload["entries_count"] == 2

    parser = cli.build_parser()
    service_args = parser.parse_args(["service-audit", "--all", "--json", "--limit", "7"])
    assert service_args.func is cli.cmd_service_audit and service_args.limit == 7 and service_args.all
    hosts_args = parser.parse_args(["hosts-audit", "--file", str(hosts_file), "--json"])
    assert hosts_args.func is cli.cmd_hosts_audit and hosts_args.file == str(hosts_file)


def test_hosts_detects_redirect_block_conflict_and_invalid(tmp_path: Path) -> None:
    redirect = tmp_path / "redirect.hosts"
    redirect.write_text("203.0.113.9 windowsupdate.com\n", encoding="utf-8")
    data = hosts_guard.audit_hosts(redirect, data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert data["present"] is True and data["severity"] == "critical"
    assert "sensitive_domain_redirect" in data["issues"]
    assert data["sensitive_redirects"][0]["host"] == "windowsupdate.com"
    assert "DNS/供应链劫持" in "；".join(data["reasons"])

    blocked = tmp_path / "blocked.hosts"
    blocked.write_text("0.0.0.0 windowsupdate.com\n127.0.0.1 localhost\n", encoding="utf-8")
    blocked_data = hosts_guard.audit_hosts(blocked, data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert blocked_data["severity"] == "medium"
    assert "sensitive_domain_blocked" in blocked_data["issues"]

    conflict = tmp_path / "conflict.hosts"
    conflict.write_text("127.0.0.1 local.test\n10.0.0.5 local.test\n", encoding="utf-8")
    conflict_data = hosts_guard.audit_hosts(conflict, data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert conflict_data["severity"] == "medium"
    assert "duplicate_host_conflict" in conflict_data["issues"]
    assert conflict_data["conflicts"][0]["host"] == "local.test"

    invalid = tmp_path / "invalid.hosts"
    invalid.write_text("not-an-ip localhost\n127.0.0.1 ok.test\n", encoding="utf-8")
    invalid_data = hosts_guard.audit_hosts(invalid, data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert invalid_data["severity"] == "low"
    assert "invalid_lines" in invalid_data["issues"]
    assert invalid_data["invalid_count"] == 1


def test_hosts_detects_custom_database_path_missing_and_oversized(tmp_path: Path) -> None:
    clean = tmp_path / "clean.hosts"
    clean.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    default = hosts_guard.audit_hosts(clean, data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert default["severity"] == "none" and default["entries_count"] == 1
    assert default["custom_database_path"] is False

    custom = hosts_guard.audit_hosts(clean, data_base_path=r"D:\evil\hosts")
    assert custom["severity"] == "high"
    assert "custom_hosts_database_path" in custom["issues"]
    assert custom["custom_database_path"] is True

    missing = hosts_guard.audit_hosts(tmp_path / "missing.hosts",
                                      data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert missing["ok"] is True and missing["present"] is False
    assert missing["severity"] == "none"

    oversized = tmp_path / "oversized.hosts"
    oversized.write_bytes(b"# " + b"x" * (hosts_guard.MAX_HOSTS_BYTES + 100))
    big = hosts_guard.audit_hosts(oversized, data_base_path=r"%SystemRoot%\System32\drivers\etc")
    assert big["present"] is True and big["truncated"] is True
    assert "oversized_hosts" in big["issues"]
    assert big["severity"] == "medium"


def test_exclusions_reject_critical_dirs_junction_escape_and_tampered_json(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "exclusions.json"
    system32 = _system_path("System32")
    target = tmp_path / "plain"
    target.mkdir()
    if os.path.isdir(system32):
        with pytest.raises(ValueError, match="关键目录"):
            exclusions.add(system32, file_path=file)
    with pytest.raises(ValueError, match="关键目录"):
        exclusions.add(_system_path("System32", "drivers"), file_path=file)

    original_realpath = os.path.realpath

    def fake_realpath(path, *args, **kwargs):  # type: ignore[no-untyped-def]
        if os.path.normcase(str(path)) == os.path.normcase(str(target)):
            return system32
        return original_realpath(path, *args, **kwargs)

    monkeypatch.setattr(exclusions.os.path, "realpath", fake_realpath)
    with pytest.raises(ValueError, match="关键目录"):
        exclusions.add(str(target), file_path=file)
    monkeypatch.setattr(exclusions.os.path, "realpath", original_realpath)

    tampered = [
        {"id": "root", "path": "C:\\"},
        {"id": "windows", "path": _system_path()},
        {"id": "system32", "path": system32},
    ]
    file.write_text(json.dumps({"version": 1, "items": tampered}), encoding="utf-8")
    items = exclusions.list_items(file)
    assert len(items) == 3
    assert exclusions.is_excluded(r"C:\Windows\notepad.exe", items) is False
    assert exclusions.is_excluded(os.path.join(system32, "cmd.exe"), items) is False
