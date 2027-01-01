"""0.72.0 新防护项目：文件关联只读巡检、网络代理/PAC 与 Winsock LSP 巡检；任务风险等级合并修复。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from dreamav.scan import assoc_guard, net_config_guard, task_audit


def _system_path(*parts: str) -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, *parts)


def _uw_path(name: str = "evil.exe") -> str:
    base = os.environ.get("LOCALAPPDATA") or r"C:\Users\Public"
    return os.path.join(base, "DreamAVTestVendor", name)


def test_assoc_guard_defaults_and_hijacks() -> None:
    def cmd(name: str, value: str, hive: str = "HKLM") -> dict:
        return {"kind": "assoc_command", "name": name, "hive": hive,
                "location": f"{hive}\\Software\\Classes\\{name}\\shell\\open\\command", "value": value}

    def ext(name: str, value: str, hive: str = "HKLM") -> dict:
        return {"kind": "extension_class", "name": name, "hive": hive,
                "location": f"{hive}\\Software\\Classes\\{name}", "value": value}

    for clean in (
        cmd("exefile", '"%1" %*'),
        cmd("batfile", '"%1" %*'),
        cmd("cmdfile", '"%1" %*'),
        cmd("comfile", '"%1" %*'),
        cmd("piffile", '"%1" %*'),
        cmd("scrfile", '"%1" /S'),
        cmd("regfile", 'regedit.exe "%1"'),
        cmd("regfile", r'"%SystemRoot%\System32\regedit.exe" "%1"'),
        cmd("htafile", _system_path("SysWOW64", "mshta.exe")
            + ' "%1" {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}%U{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5} %*'),
    ):
        row = assoc_guard.analyze_assoc(clean)
        assert row["severity"] == "none", (clean, row["issues"])
        assert row["risky"] is False and row["invalid"] is False

    for ext_name, class_name in assoc_guard.EXPECTED_EXT_CLASSES.items():
        row = assoc_guard.analyze_assoc(ext(ext_name, class_name))
        assert row["severity"] == "none", (ext_name, row["issues"])

    modified_system = assoc_guard.analyze_assoc(
        cmd("exefile", _system_path("System32", "notepad.exe") + ' "%1"'))
    assert modified_system["severity"] == "high"
    assert "association_command_modified" in modified_system["issues"]
    assert modified_system["user_writable"] is False

    writable = assoc_guard.analyze_assoc(cmd("exefile", _uw_path("evil.exe") + ' "%1" %*'))
    assert writable["severity"] == "critical" and writable["user_writable"] is True
    assert "association_command_modified" in writable["issues"]

    script = assoc_guard.analyze_assoc(
        cmd("batfile", 'powershell.exe -NoP -W Hidden -Enc AAAA "%1"'))
    assert script["severity"] == "critical" and "suspicious_command" in script["issues"]
    assert any("powershell" in hit.lower() for hit in script["suspicious_hits"])

    hta_bad = assoc_guard.analyze_assoc(
        cmd("htafile", _system_path("SysWOW64", "mshta.exe") + ' "https://evil.example/x.hta"'))
    assert hta_bad["severity"] == "critical"
    assert "association_command_modified" in hta_bad["issues"]
    assert hta_bad["remote_path"] is True

    bad_ext = assoc_guard.analyze_assoc(ext(".exe", "evilfile"))
    assert bad_ext["severity"] == "high" and "extension_class_hijack" in bad_ext["issues"]
    bad_ext_path = assoc_guard.analyze_assoc(ext(".exe", r"C:\Users\Public\evil.exe"))
    assert bad_ext_path["severity"] == "critical"

    assert assoc_guard.analyze_assoc(ext(".exe", ""))["severity"] == "invalid"
    assert assoc_guard.analyze_assoc(cmd("exefile", ""))["severity"] == "invalid"
    assert assoc_guard.analyze_assoc(ext(".unknown", "x"))["severity"] == "invalid"
    assert assoc_guard.analyze_assoc({"kind": "bad", "value": "x"})["severity"] == "invalid"


def test_assoc_audit_summary_and_real_enumeration() -> None:
    records = [
        {"kind": "assoc_command", "name": "exefile", "hive": "HKLM",
         "location": "HKLM\\exefile", "value": '"%1" %*'},
        {"kind": "assoc_command", "name": "batfile", "hive": "HKLM",
         "location": "HKLM\\batfile", "value": _uw_path("evil.exe") + ' "%1"'},
        {"kind": "extension_class", "name": ".exe", "hive": "HKCU",
         "location": "HKCU\\.exe", "value": "evilfile"},
        {"kind": "assoc_command", "name": "exefile", "hive": "HKCU",
         "location": "HKCU\\exefile", "value": ""},
    ]
    result = assoc_guard.audit_associations(records, limit=10)
    assert result["ok"] is True and result["total"] == 4
    assert result["risky_count"] == 2 and result["invalid_count"] == 1 and result["clean_count"] == 1
    assert result["items"][0]["severity"] == "critical"
    with_clean = assoc_guard.audit_associations(records, limit=10, include_clean=True)
    assert len(with_clean["items"]) == 4
    limited = assoc_guard.audit_associations(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    if os.name == "nt":
        enumerated = assoc_guard.enumerate_associations()
        assert isinstance(enumerated, list) and enumerated
        assert all(row["severity"] == "none" for row in assoc_guard.audit_associations(
            enumerated, limit=100, include_clean=True)["items"])


def test_net_config_proxy_pac_and_lsp_analysis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    entries = net_config_guard.parse_proxy_server("127.0.0.1:8080")
    assert entries == [{"raw": "127.0.0.1:8080", "scheme": "", "host": "127.0.0.1", "port": 8080}]
    entries = net_config_guard.parse_proxy_server("http=proxy.example.com:3128;https=proxy.example.com:3129;socks=[::1]:1080")
    assert [row["scheme"] for row in entries] == ["http", "https", "socks"]
    assert entries[0]["port"] == 3128 and entries[2]["host"] == "::1" and entries[2]["port"] == 1080

    disabled = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 0, "proxy_server": "127.0.0.1:26561"})
    assert disabled["severity"] == "none" and disabled["risky"] is False

    local_proxy = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 1, "proxy_server": "127.0.0.1:8080"})
    assert local_proxy["severity"] == "low" and local_proxy["risky"] is False
    assert "local_proxy_enabled" in local_proxy["issues"]

    external_proxy = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 1, "proxy_server": "proxy.example.com:8080"})
    assert external_proxy["severity"] == "medium" and external_proxy["risky"] is True
    assert "external_proxy_enabled" in external_proxy["issues"]

    socks_proxy = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 1, "proxy_server": "socks=127.0.0.1:1080"})
    assert socks_proxy["severity"] == "medium" and "socks_proxy_enabled" in socks_proxy["issues"]

    malformed = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 1, "proxy_server": ";"})
    assert malformed["severity"] == "medium" and "malformed_proxy_server" in malformed["issues"]

    pac_remote = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 0, "auto_config_url": "http://pac.example.com/proxy.pac"})
    assert pac_remote["severity"] == "high" and "pac_remote_url" in pac_remote["issues"]
    pac_local = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 0, "auto_config_url": "http://127.0.0.1:8080/proxy.pac"})
    assert pac_local["severity"] == "medium" and "pac_local_url" in pac_local["issues"]

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    pac_file = tmp_path / "evil.pac"
    pac_file.write_text("function FindProxyForURL(){return 'PROXY 127.0.0.1:8080';}", encoding="utf-8")
    pac_writable = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 0, "auto_config_url": pac_file.as_uri()})
    assert pac_writable["severity"] == "high" and "pac_user_writable_file" in pac_writable["issues"]
    pac_missing = net_config_guard.analyze_proxy({
        "kind": "proxy", "proxy_enable": 0,
        "auto_config_url": (_system_path("System32", "missing-proxy.pac")).replace("\\", "/")})
    assert pac_missing["severity"] in ("low", "medium")

    extracted = net_config_guard.extract_lsp_dll("@%SystemRoot%\\System32\\mswsock.dll,-60200")
    assert extracted.lower().endswith(os.path.join("System32", "mswsock.dll").lower())
    spaced = net_config_guard.extract_lsp_dll("@C:\\Program Files\\Vendor Net\\lsp.dll,-100")
    assert spaced == r"C:\Program Files\Vendor Net\lsp.dll"
    packed = ("C:\\Vendor\\lsp.dll".encode("utf-16-le") + b"\x00\x00")
    assert net_config_guard.extract_lsp_dll("NoPath", packed).lower().endswith("lsp.dll")
    assert net_config_guard.extract_lsp_dll("Hyper-V RAW", b"") == ""
    normalized = net_config_guard.normalize_dll_path(r"System32\mswsock.dll")
    assert normalized.lower().startswith(_system_path("System32").lower())

    system_lsp = net_config_guard.analyze_lsp({
        "kind": "lsp", "dll": _system_path("System32", "mswsock.dll"), "exists": True})
    assert system_lsp["severity"] == "none" and system_lsp["system_dll"] is True
    writable_lsp = net_config_guard.analyze_lsp({
        "kind": "lsp", "dll": _uw_path("lsp.dll"), "exists": True})
    assert writable_lsp["severity"] == "critical" and "user_writable_lsp" in writable_lsp["issues"]
    non_system_lsp = net_config_guard.analyze_lsp({
        "kind": "lsp", "dll": r"C:\Program Files\Vendor\lsp.dll", "exists": True})
    assert non_system_lsp["severity"] == "high" and "non_system_lsp" in non_system_lsp["issues"]
    remote_lsp = net_config_guard.analyze_lsp({
        "kind": "lsp", "dll": r"\\server\share\lsp.dll"})
    assert remote_lsp["severity"] == "high" and "remote_lsp" in remote_lsp["issues"]
    missing_system_lsp = net_config_guard.analyze_lsp({
        "kind": "lsp", "dll": _system_path("System32", "missing-lsp.dll"), "exists": False})
    assert missing_system_lsp["severity"] == "low" and missing_system_lsp["risky"] is False
    assert net_config_guard.analyze_lsp({"kind": "lsp", "dll": ""})["severity"] == "invalid"
    assert net_config_guard.analyze_network_record({"kind": "other"})["severity"] == "invalid"


def test_net_config_summary_and_real_enumeration(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [
        {"kind": "proxy", "proxy_enable": 0, "auto_config_url": ""},
        {"kind": "proxy", "proxy_enable": 0, "auto_config_url": "http://pac.example.com/p.pac"},
        {"kind": "lsp", "dll": _system_path("System32", "mswsock.dll"), "exists": True},
        {"kind": "lsp", "dll": _uw_path("lsp.dll"), "exists": True},
    ]
    result = net_config_guard.audit_network_settings(records, limit=10)
    assert result["ok"] is True and result["total"] == 4
    assert result["risky_count"] == 2 and result["clean_count"] == 2
    assert result["items"][0]["severity"] == "critical"
    with_clean = net_config_guard.audit_network_settings(records, limit=10, include_clean=True)
    assert len(with_clean["items"]) == 4
    limited = net_config_guard.audit_network_settings(records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    if os.name == "nt":
        enumerated = net_config_guard.enumerate_network_settings()
        assert isinstance(enumerated, list) and any(row["kind"] == "proxy" for row in enumerated)


def test_task_audit_combined_risk_uses_highest_severity_not_low_branch() -> None:
    row = task_audit.analyze_task({
        "name": "UserWritablePowerShell", "user_id": r"CORP\alice",
        "run_level": "LeastPrivilege", "enabled": True, "hidden": False,
        "actions": [{"type": "exec", "command": _uw_path("powershell.exe"),
                     "arguments": "-NoProfile -File C:\\ProgramData\\maintain.ps1", "exists": True}],
    })
    assert "user_writable_path" in row["issues"] and "script_host" in row["issues"]
    assert row["severity"] == "medium" and row["score"] == 55 and row["risky"] is True


def test_assoc_netcfg_api_cli_whitelist_and_ui(monkeypatch: pytest.MonkeyPatch,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    from dreamav.cli import __main__ as cli
    from dreamav.gui_web import server
    from dreamav.gui_web.api import WebApi

    assoc_record = {
        "kind": "assoc_command", "name": "exefile", "hive": "HKCU",
        "location": "HKCU\\Software\\Classes\\exefile\\shell\\open\\command",
        "value": _uw_path("evil.exe") + ' "%1" %*',
    }
    net_record = {
        "kind": "proxy", "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "proxy_enable": 0, "auto_config_url": "http://pac.example.com/proxy.pac",
    }
    monkeypatch.setattr(assoc_guard, "enumerate_associations", lambda: [assoc_record])
    monkeypatch.setattr(net_config_guard, "enumerate_network_settings", lambda: [net_record])
    assert "assoc_audit" in server._ALLOWED and "network_config_audit" in server._ALLOWED

    api = WebApi()
    assoc = api.assoc_audit(limit=10)
    assert assoc["ok"] is True and assoc["risky_count"] == 1 and assoc["items"][0]["severity"] == "critical"
    net = api.network_config_audit(limit=10)
    assert net["ok"] is True and net["risky_count"] == 1 and net["items"][0]["severity"] == "high"

    assert cli.cmd_assoc_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    assoc_payload = json.loads(capsys.readouterr().out)
    assert assoc_payload["risky_count"] == 1 and assoc_payload["items"][0]["name"] == "exefile"
    assert cli.cmd_net_config_audit(SimpleNamespace(limit=10, all=True, json=True)) == 0
    net_payload = json.loads(capsys.readouterr().out)
    assert net_payload["risky_count"] == 1 and net_payload["items"][0]["kind"] == "proxy"

    parser = cli.build_parser()
    assoc_args = parser.parse_args(["assoc-audit", "--all", "--json", "--limit", "6"])
    assert assoc_args.func is cli.cmd_assoc_audit and assoc_args.limit == 6 and assoc_args.all
    net_args = parser.parse_args(["net-config-audit", "--all", "--json", "--limit", "8"])
    assert net_args.func is cli.cmd_net_config_audit and net_args.limit == 8 and net_args.all

    html = (Path(__file__).resolve().parents[1] / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    app = (Path(__file__).resolve().parents[1] / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    for token in ("id=\"assoc-audit-refresh\"", "id=\"assoc-audit-list\"",
                  "id=\"netcfg-audit-refresh\"", "id=\"netcfg-audit-list\""):
        assert token in html
    for token in ("callApi('assoc_audit'", "callApi('network_config_audit'",
                  "function loadAssocAudit", "function loadNetcfgAudit",
                  "assoc-audit-refresh", "netcfg-audit-refresh"):
        assert token in app
