"""0.81.0 新增：浏览器本机消息宿主（Native Messaging Host）只读巡检；
以及 DNS 巡检对本地 IPv6 DoH 模板与畸形 URL 的解析修复回归。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.scan import dns_guard, native_messaging_guard

ROOT = Path(__file__).resolve().parents[1]
SYSTEM_ROOT = os.environ.get("SystemRoot") or r"C:\Windows"
HOST_EXE = r"C:\Program Files\App\native_host.exe"
HOST_MANIFEST = r"C:\ProgramData\App\manifest.json"
ORIGINS = ["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]


def _profile() -> str:
    return os.environ.get("APPDATA") or os.environ.get("USERPROFILE") or r"C:\Users\Test\AppData\Roaming"


def _temp_path(name: str = "host.exe") -> str:
    temp = os.environ.get("TEMP") or os.path.join(SYSTEM_ROOT, "Temp")
    return os.path.join(temp, name)


def _manifest(path: str = HOST_EXE, name: str = "com.example.host", **extra):
    data = {"name": name, "description": "test host", "path": path, "type": "stdio",
            "allowed_origins": list(ORIGINS)}
    data.update(extra)
    return data


def _record(manifest=None, **extra):
    record = {
        "kind": "native_messaging_host", "host": "com.example.host", "hive": "HKCU",
        "browsers": ["Chrome"], "manifest": manifest if manifest is not None else _manifest(),
        "manifest_path": HOST_MANIFEST, "exists": True,
    }
    record.update(extra)
    return record


def test_resolve_host_executable_variants() -> None:
    quoted = native_messaging_guard.resolve_host_executable(
        '"C:\\Program Files\\App\\host.exe" --flag')
    assert quoted["target"] == r"C:\Program Files\App\host.exe"
    assert quoted["arguments"] == "--flag"
    assert quoted["remote"] is False and quoted["unresolved_relative"] is False

    spaced = native_messaging_guard.resolve_host_executable(r"C:\Program Files\App\host.exe")
    assert spaced["target"] == r"C:\Program Files\App\host.exe"

    relative = native_messaging_guard.resolve_host_executable("runhost.bat", r"C:\Program Files\App")
    assert relative["relative"] is True and relative["unresolved_relative"] is False
    assert relative["target"].lower().endswith(r"\program files\app\runhost.bat")

    unresolved = native_messaging_guard.resolve_host_executable("runhost.bat")
    assert unresolved["relative"] is True and unresolved["unresolved_relative"] is True

    unc = native_messaging_guard.resolve_host_executable(r"\\fileserver\share\host.exe")
    assert unc["remote"] is True
    unc_long = native_messaging_guard.resolve_host_executable(r"\\?\UNC\fileserver\share\host.exe")
    assert unc_long["remote"] is True and unc_long["target"].startswith(r"\\fileserver\share")
    url = native_messaging_guard.resolve_host_executable("https://evil.example/host.exe")
    assert url["remote"] is True

    assert native_messaging_guard.resolve_host_executable("")["malformed"]
    assert native_messaging_guard.resolve_host_executable('"C:\\Program Files\\unclosed.exe')["malformed"]


def test_native_host_trusted_and_path_rules() -> None:
    trusted = native_messaging_guard.analyze_native_messaging_host(
        _record(hive="HKLM", browsers=["Chrome", "Edge"]))
    assert trusted["severity"] == "none" and trusted["risky"] is False
    assert trusted["browsers"] == ["Chrome", "Edge"]
    assert "允许来源" in trusted["reasons"][0]

    staged = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(_temp_path())))
    assert staged["severity"] == "critical" and "staging_native_host_exe" in staged["issues"]

    remote = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(r"\\fileserver\share\host.exe")))
    assert remote["severity"] == "high" and "remote_native_host_exe" in remote["issues"]

    script = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(os.path.join(_profile(), "App", "runhost.bat"))))
    assert script["severity"] == "high" and "script_native_host" in script["issues"]
    assert "user_writable_native_host" in script["issues"]

    encoded = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest("powershell.exe -NoP -EncodedCommand SQBFAFgA")))
    assert encoded["severity"] == "critical" and "suspicious_native_host_command" in encoded["issues"]

    args = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(r"C:\Program Files\App\host.exe --windowstyle hidden")))
    assert args["severity"] == "high" and "suspicious_native_host_args" in args["issues"]

    hklm_user = native_messaging_guard.analyze_native_messaging_host(_record(
        hive="HKLM", manifest=_manifest(os.path.join(_profile(), "App", "host.exe"))))
    assert hklm_user["severity"] == "high" and "hklm_user_writable_native_host" in hklm_user["issues"]

    user = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(os.path.join(_profile(), "App", "host.exe"))))
    assert user["severity"] == "medium" and "user_writable_native_host" in user["issues"]

    missing_user = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(os.path.join(_profile(), "App", "host.exe")), exists=False))
    assert missing_user["severity"] == "invalid" and "missing_native_host_exe" in missing_user["issues"]

    missing_trusted = native_messaging_guard.analyze_native_messaging_host(_record(exists=False))
    assert missing_trusted["severity"] == "invalid" and "missing_native_host_exe" in missing_trusted["issues"]


def test_native_host_manifest_and_origin_rules() -> None:
    wildcard = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(allowed_origins=["chrome-extension://*/"])))
    assert wildcard["severity"] == "high" and "wildcard_native_origin" in wildcard["issues"]

    mismatch = native_messaging_guard.analyze_native_messaging_host(_record(
        host="com.other.host"))
    assert mismatch["severity"] == "medium" and "native_host_name_mismatch" in mismatch["issues"]

    staged_manifest = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest_path=_temp_path("manifest.json")))
    assert staged_manifest["severity"] == "critical" and "staging_native_host_manifest" in staged_manifest["issues"]

    writable_manifest = native_messaging_guard.analyze_native_messaging_host(_record(
        hive="HKLM", manifest_path=os.path.join(_profile(), "manifest.json")))
    assert writable_manifest["severity"] == "high" and "hklm_user_writable_manifest" in writable_manifest["issues"]

    # 清单缺失 / JSON 损坏 / 根节点非对象 → invalid
    missing = native_messaging_guard.analyze_native_messaging_host({
        "host": "com.example.host", "hive": "HKCU", "manifest_path": r"C:\missing\manifest.json",
    })
    assert missing["severity"] == "invalid" and "invalid_native_host_manifest" in missing["issues"]
    # 内联清单字段校验
    cases = [
        (_manifest(name=""), "missing_manifest_name"),
        (_manifest(path=""), "malformed_native_host_path"),
        ({k: v for k, v in _manifest().items() if k != "type"}, "missing_native_host_type"),
        (_manifest(type="http"), "unsupported_native_host_type"),
        ({k: v for k, v in _manifest().items() if k != "allowed_origins"}, "missing_allowed_origins"),
        (_manifest(allowed_origins=[]), "missing_allowed_origins"),
    ]
    for manifest, issue in cases:
        row = native_messaging_guard.analyze_native_messaging_host(_record(manifest=manifest))
        assert row["severity"] == "invalid" and issue in row["issues"], (issue, row["issues"])

    unresolved = native_messaging_guard.analyze_native_messaging_host({
        "host": "com.example.host", "hive": "HKCU", "manifest": _manifest("runhost.bat"),
    })
    assert unresolved["severity"] == "invalid" and "unresolved_native_host_path" in unresolved["issues"]

    bad_hive = native_messaging_guard.analyze_native_messaging_host(_record(hive="HKCR"))
    assert bad_hive["severity"] == "invalid" and "unknown_native_host_hive" in bad_hive["issues"]
    no_host = native_messaging_guard.analyze_native_messaging_host({"kind": "native_messaging_host"})
    assert no_host["severity"] == "invalid" and "empty_native_messaging_host" in no_host["issues"]
    unknown = native_messaging_guard.analyze_native_messaging_record({"kind": "mystery"})
    assert unknown["severity"] == "invalid"
    with pytest.raises(TypeError):
        native_messaging_guard.analyze_native_messaging_host("not-a-dict")  # type: ignore[arg-type]


def test_native_host_manifest_file_errors(tmp_path) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    row = native_messaging_guard.analyze_native_messaging_host({
        "host": "com.example.host", "hive": "HKCU", "manifest_path": str(bad_json),
    })
    assert row["severity"] == "invalid" and "invalid_native_host_manifest" in row["issues"]

    list_json = tmp_path / "list.json"
    list_json.write_text("[]", encoding="utf-8")
    row = native_messaging_guard.analyze_native_messaging_host({
        "host": "com.example.host", "hive": "HKCU", "manifest_path": str(list_json),
    })
    assert row["severity"] == "invalid" and "invalid_native_host_manifest" in row["issues"]


def test_native_host_hkcu_override_rules(monkeypatch) -> None:
    hklm_manifest = r"C:\Program Files\App\manifest.json"
    # HKCU 用户可写程序覆盖 HKLM 受信任宿主 → high
    monkeypatch.setattr(native_messaging_guard, "_probe_manifest_executable", lambda path: {
        "target": HOST_EXE, "remote": False, "exists": True,
        "user_writable": False, "staging": False, "script": False,
    })
    hijack = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(os.path.join(_profile(), "App", "host.exe")),
        hklm_manifest_path=hklm_manifest))
    assert hijack["severity"] == "high" and "native_host_hkcu_override" in hijack["issues"]

    # 两处均为受信任目录但程序版本不同 → low
    low = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(r"C:\Program Files\App2\host.exe"), hklm_manifest_path=hklm_manifest))
    assert low["severity"] == "low" and "native_host_hkcu_override" in low["issues"]

    # 清单文件不同但宿主程序相同（浏览器专用清单）→ 正常
    monkeypatch.setattr(native_messaging_guard, "_probe_manifest_executable", lambda path: {
        "target": HOST_EXE, "remote": False, "exists": True,
        "user_writable": False, "staging": False, "script": False,
    })
    same_exe = native_messaging_guard.analyze_native_messaging_host(_record(
        manifest=_manifest(HOST_EXE), hklm_manifest_path=hklm_manifest))
    assert same_exe["severity"] == "none" and same_exe["same_host_executable"] is True
    assert "浏览器专用清单" in same_exe["reasons"][0]


def test_native_host_audit_counts_limit_and_skipped() -> None:
    records = [
        _record(hive="HKLM", host="com.good.host",
                manifest=_manifest(HOST_EXE, name="com.good.host")),
        _record(host="com.script.host", manifest=_manifest(os.path.join(_profile(), "App", "run.bat"),
                                                           name="com.script.host")),
        {"kind": "native_messaging_host", "host": "com.missing.manifest.host", "hive": "HKCU",
         "browsers": ["Chrome"], "manifest_path": r"C:\missing\manifest.json"},
        42,
        {"kind": "mystery"},
    ]
    data = native_messaging_guard.audit_native_messaging_hosts(records=records)
    assert data["ok"] is True
    assert data["total"] == 4 and data["skipped_count"] == 1
    assert data["risky_count"] == 1 and data["invalid_count"] == 2 and data["clean_count"] == 1
    assert data["host_count"] == 3
    assert [item["severity"] for item in data["items"]] == ["high", "invalid", "invalid"]
    assert data["items"][0]["name"] == "com.script.host"

    limited = native_messaging_guard.audit_native_messaging_hosts(records=records, limit=1, include_clean=True)
    assert len(limited["items"]) == 1 and limited["truncated"] is True
    assert native_messaging_guard.audit_native_messaging_hosts(records=records, limit="bad")["ok"] is True  # type: ignore[arg-type]


def test_native_messaging_enumeration_real_machine() -> None:
    if os.name != "nt":
        pytest.skip("Windows only")
    records = native_messaging_guard.enumerate_native_messaging_hosts()
    assert isinstance(records, list)
    for row in records[:10]:
        assert row["kind"] == "native_messaging_host"
        assert row["host"] and row["hive"] in ("HKLM", "HKCU")
        assert row["manifest_path"].lower().endswith(".json")
        assert isinstance(row["browsers"], list) and row["browsers"]
    data = native_messaging_guard.audit_native_messaging_hosts(limit=15)
    assert data["ok"] is True
    assert data["total"] + data["skipped_count"] == len(records)
    assert data["total"] == data["risky_count"] + data["invalid_count"] + data["clean_count"] + \
        data["by_severity"].get("low", 0)
    assert len(data["items"]) <= 15


# ------------------------------------------------------------------ DNS DoH regression
def test_browser_doh_ipv6_and_malformed_templates() -> None:
    local6 = dns_guard.analyze_browser_doh({
        "browser": "Edge", "mode": "secure", "templates": "https://[::1]/dns-query",
    })
    assert local6["severity"] == "low" and "browser_doh_secure" in local6["issues"]
    assert "browser_doh_secure_external" not in local6["issues"]

    local4 = dns_guard.analyze_browser_doh({
        "browser": "Chrome", "mode": "automatic", "templates": ["https://127.0.0.1/dns-query"],
    })
    assert local4["severity"] == "low" and "browser_doh_automatic" in local4["issues"]

    ext6 = dns_guard.analyze_browser_doh({
        "browser": "Edge", "mode": "secure", "templates": "https://[2001:db8::1]/dns-query",
    })
    assert ext6["severity"] == "medium" and "browser_doh_secure_external" in ext6["issues"]
    assert "2001:db8::1" in ext6["risk_reason"]

    malformed = dns_guard.analyze_browser_doh({
        "browser": "Edge", "mode": "secure", "templates": "http://[::1",
    })
    assert malformed["severity"] == "medium" and "browser_doh_secure_external" in malformed["issues"]


def test_081_native_messaging_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def native_messaging_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"native_messaging_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    for needle in ('"native-messaging-audit"', "def cmd_native_messaging_audit("):
        assert needle in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("nm-audit-badge", "nm-audit-refresh", "nm-audit-summary", "nm-audit-list",
                   "浏览器本机消息宿主"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderNativeMessagingAudit", "loadNativeMessagingAudit",
                   "callApi('native_messaging_audit'", "#nm-audit-refresh"):
        assert needle in js_text
