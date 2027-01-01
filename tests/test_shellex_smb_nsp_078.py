"""0.78.0 Shell 扩展/BHO 劫持巡检、SMB 共享暴露巡检与 Winsock NSP 留痕。"""

from __future__ import annotations

import json
import ntpath
import os
from pathlib import Path

import pytest

from dreamav.scan import net_config_guard, network_change_log, shellex_guard, smb_guard

ROOT = Path(__file__).resolve().parents[1]


def _clsid(n: int) -> str:
    return "{11111111-1111-1111-1111-" + f"{n:012d}" + "}"


def _system_root() -> str:
    return os.environ.get("SystemRoot") or r"C:\Windows"


def _profile() -> str:
    return os.environ.get("USERPROFILE") or r"C:\Users\Test"


def _users_root() -> str:
    return ntpath.dirname(ntpath.normpath(os.path.expandvars(_profile())))


def test_shellex_analyze_rules() -> None:
    temp = os.environ.get("TEMP") or ntpath.join(_profile(), "AppData", "Local", "Temp")
    staged = shellex_guard.analyze_shellex_record({
        "kind": "shellex_handler", "clsid": _clsid(1),
        "dll": ntpath.join(temp, "evil.dll"), "exists": True,
        "location": r"HKCU\Software\Classes\*\shellex\ContextMenuHandlers\Evil",
    })
    assert staged["severity"] == "critical" and "staging_shellex_dll" in staged["issues"]
    assert staged["risky"] is True

    remote = shellex_guard.analyze_shellex_record({
        "kind": "shellex_handler", "clsid": _clsid(2),
        "dll": r"\\evil.example\share\evil.dll",
    })
    assert remote["severity"] == "high" and "remote_shellex_dll" in remote["issues"]

    local = os.environ.get("LOCALAPPDATA") or ntpath.join(_profile(), "AppData", "Local")
    user = shellex_guard.analyze_shellex_record({
        "kind": "browser_helper", "clsid": _clsid(3),
        "dll": ntpath.join(local, "SomeApp", "bho.dll"), "exists": True,
    })
    assert user["severity"] == "medium" and "user_writable_shellex_dll" in user["issues"]

    hook = shellex_guard.analyze_shellex_record({
        "kind": "shell_execute_hook", "clsid": _clsid(4),
        "dll": ntpath.join(local, "SomeApp", "hook.dll"), "exists": True,
    })
    assert hook["severity"] == "critical" and "user_writable_shell_execute_hook" in hook["issues"]

    hook_file = shellex_guard.analyze_shellex_record({
        "kind": "shell_execute_hook", "clsid": _clsid(5),
        "dll": r"C:\Program Files\App\hook.dll", "exists": True,
    })
    assert hook_file["severity"] == "high" and "non_system_shell_execute_hook" in hook_file["issues"]

    system = shellex_guard.analyze_shellex_record({
        "kind": "shellex_handler", "clsid": _clsid(6),
        "dll": ntpath.join(_system_root(), "System32", "shell32.dll"), "exists": True,
    })
    assert system["severity"] == "none" and system["risky"] is False

    unqualified = shellex_guard.analyze_shellex_record({
        "kind": "shellex_handler", "clsid": _clsid(7), "dll": "evil.dll",
    })
    assert unqualified["severity"] == "low" and "unqualified_shellex_path" in unqualified["issues"]
    assert unqualified["risky"] is False

    missing = shellex_guard.analyze_shellex_record({
        "kind": "shellex_handler", "clsid": _clsid(8),
        "dll": ntpath.join(local, "Gone", "gone.dll"), "exists": False,
    })
    assert missing["severity"] == "invalid" and missing["risky"] is False

    no_dll = shellex_guard.analyze_shellex_record({"kind": "shellex_handler", "clsid": _clsid(9)})
    assert no_dll["severity"] == "invalid" and "missing_shellex_dll" in no_dll["issues"]

    bad_clsid = shellex_guard.analyze_shellex_record({"kind": "browser_helper", "clsid": "not-a-guid", "dll": "x.dll"})
    assert bad_clsid["severity"] == "invalid" and "invalid_clsid" in bad_clsid["issues"]

    override = shellex_guard.analyze_shellex_record({
        "kind": "shellex_handler", "clsid": _clsid(10),
        "dll": ntpath.join(local, "Evil", "b.dll"),
        "hklm_dll": r"C:\Program Files\App\a.dll",
        "hkcu_dll": ntpath.join(local, "Evil", "b.dll"), "exists": True,
    })
    assert override["severity"] == "high" and "hkcu_clsid_override" in override["issues"]


def test_shellex_audit_aggregates_same_dll_and_counts() -> None:
    local = os.environ.get("LOCALAPPDATA") or ntpath.join(_profile(), "AppData", "Local")
    dll = ntpath.join(local, "Cloud", "overlay.dll")
    records = [
        {"kind": "shellex_handler", "clsid": _clsid(21), "name": "Overlay1", "dll": dll, "exists": True},
        {"kind": "browser_helper", "clsid": _clsid(22), "name": "OverlayBHO", "dll": dll, "exists": True},
        {"kind": "shellex_handler", "clsid": _clsid(23), "name": "SystemExt",
         "dll": ntpath.join(_system_root(), "System32", "shell32.dll"), "exists": True},
    ]
    data = shellex_guard.audit_shellex(records=records)
    assert data["ok"] is True
    assert data["total"] == 2 and data["risky_count"] == 1 and data["clean_count"] == 1
    assert data["handler_count"] == 1 and data["hook_count"] == 1
    assert len(data["items"]) == 1
    item = data["items"][0]
    assert item["clsid_count"] == 2 and len(item["related"]) == 2
    assert item["kind_label"] == "Shell 扩展/BHO 组件"
    assert "Cloud" in item["target"] and item["severity"] == "medium"
    assert "同一文件被 2 个 Shell 扩展/BHO 注册引用" in item["risk_reason"]

    full = shellex_guard.audit_shellex(records=records, include_clean=True)
    assert len(full["items"]) == 2
    assert full["items"][0]["severity"] == "medium" and full["items"][1]["severity"] == "none"


def test_smb_share_analysis_rules() -> None:
    users_root = _users_root()
    system_root = ntpath.normpath(os.path.expandvars(_system_root()))

    special = smb_guard.analyze_smb_share({"name": "ADMIN$", "path": system_root, "special": True, "acl": []})
    assert special["severity"] == "none" and special["special"] is True

    users = smb_guard.analyze_smb_share({
        "name": "Users", "path": users_root,
        "acl": [{"account": "Everyone", "access_type": "Allow", "access_right": "Full"}],
    })
    assert users["severity"] == "high"
    assert {"share_exposes_user_profiles", "share_everyone_write"} <= set(users["issues"])

    drive = smb_guard.analyze_smb_share({"name": "C$", "path": "C:\\", "special": False, "acl": []})
    assert drive["severity"] == "high" and "share_exposes_drive" in drive["issues"]

    system_link = smb_guard.analyze_smb_share({
        "name": "Win", "path": ntpath.join(system_root, "System32"),
        "acl": [],
    })
    assert system_link["severity"] == "high" and "share_exposes_system" in system_link["issues"]

    private = smb_guard.analyze_smb_share({
        "name": "Docs", "path": ntpath.join(users_root, "Someone", "Docs"),
        "acl": [],
    })
    assert private["severity"] == "medium" and "share_exposes_user_profile" in private["issues"]

    public = smb_guard.analyze_smb_share({
        "name": "Public", "path": ntpath.join(users_root, "Public"), "acl": [],
    })
    assert public["severity"] == "none"

    guest_full = smb_guard.analyze_smb_share({
        "name": "Share", "path": r"D:\Data",
        "acl": {"Account": "Guest", "Type": "Allow", "Right": "Full"},
    })
    assert guest_full["severity"] == "high" and "share_anonymous_write" in guest_full["issues"]

    guest_read = smb_guard.analyze_smb_share({
        "name": "Share", "path": r"D:\Data",
        "acl": [{"account": "NT AUTHORITY\\ANONYMOUS LOGON", "access_type": "Allow", "access_right": "Read"}],
    })
    assert guest_read["severity"] == "medium" and "share_anonymous_read" in guest_read["issues"]

    everyone_read = smb_guard.analyze_smb_share({
        "name": "Share", "path": r"D:\Data",
        "acl": [{"account": "Everyone", "access_type": "Allow", "access_right": "Read"}],
    })
    assert everyone_read["severity"] == "low" and everyone_read["risky"] is False

    remote = smb_guard.analyze_smb_share({"name": "Remote", "path": r"\\host\share", "acl": []})
    assert remote["severity"] == "high" and "share_remote_path" in remote["issues"]

    empty_path = smb_guard.analyze_smb_share({"name": "Broken", "path": "", "special": False})
    assert empty_path["severity"] == "invalid" and "empty_share_path" in empty_path["issues"]

    acl_error = smb_guard.analyze_smb_share({
        "name": "NoPerm", "path": r"D:\Data", "acl": [], "acl_error": "Access denied",
    })
    assert acl_error["severity"] == "low" and "share_acl_unavailable" in acl_error["issues"]

    no_name = smb_guard.analyze_smb_share({"name": "", "path": r"D:\Data"})
    assert no_name["severity"] == "invalid"


def test_smb_setting_analysis_rules() -> None:
    def setting(scope: str, name: str, value, present: bool = True):
        record = {"kind": "smb_setting", "scope": scope, "setting": name, "location": f"HKLM\\test\\{name}"}
        if present:
            record["value"] = value
        return smb_guard.analyze_smb_setting(record)

    assert setting("server", "RequireSecuritySignature", 0)["severity"] == "medium"
    assert setting("server", "RequireSecuritySignature", 1)["severity"] == "none"
    assert setting("server", "RequireSecuritySignature", None, present=False)["severity"] == "medium"
    low = setting("server", "EnableSecuritySignature", 0)
    assert low["severity"] == "low" and low["risky"] is False
    assert setting("server", "RestrictNullSessAccess", 0)["severity"] == "high"
    assert "smb_null_session_pipes" in setting("server", "NullSessionPipes", ["samr"])["issues"]
    assert "smb_null_session_shares" in setting("server", "NullSessionShares", ["Data"])["issues"]
    assert setting("workstation", "AllowInsecureGuestAuth", 1)["severity"] == "medium"
    assert setting("workstation", "AllowInsecureGuestAuth", 0)["severity"] == "none"
    assert setting("workstation", "RequireSecuritySignature", 0)["severity"] == "medium"
    assert setting("workstation", "RequireSecuritySignature", 1)["severity"] == "none"
    assert setting("workstation", "EnablePlainTextPassword", 1)["severity"] == "high"
    assert setting("workstation", "EnableSecuritySignature", 0)["severity"] == "low"
    assert setting("policy", "AllowInsecureGuestAuth", 1)["severity"] == "medium"
    assert setting("lsa", "LimitBlankPasswordUse", 0)["severity"] == "high"
    assert setting("lsa", "LmCompatibilityLevel", 2)["severity"] == "medium"
    assert setting("lsa", "LmCompatibilityLevel", 3)["severity"] == "none"
    assert setting("lsa", "NoLmHash", 0)["severity"] == "medium"
    assert setting("lsa", "RestrictAnonymousSAM", 0)["severity"] == "medium"
    unknown = setting("server", "UnknownSetting", 0)
    assert unknown["severity"] == "invalid" and "unknown_smb_setting" in unknown["issues"]


def test_smb_parse_and_audit_counts() -> None:
    payload = {
        "ok": True,
        "shares": [
            {"Name": "Users", "Path": _users_root(), "Special": False, "AclError": "",
             "Acl": {"Account": "Everyone", "Type": "Allow", "Right": "Full"}},
            {"Name": "IPC$", "Path": "", "Special": True, "Acl": [], "AclError": ""},
        ],
    }
    parsed = smb_guard.parse_smb_enumerator_output(json.dumps(payload, ensure_ascii=False))
    assert len(parsed) == 2 and parsed[0]["kind"] == "smb_share"
    assert parsed[0]["acl"] == [{"account": "Everyone", "access_type": "Allow", "access_right": "Full"}]
    with pytest.raises(RuntimeError):
        smb_guard.parse_smb_enumerator_output("not-json")
    with pytest.raises(RuntimeError):
        smb_guard.parse_smb_enumerator_output(json.dumps({"ok": False, "error": "boom"}))

    records = [
        *parsed,
        {"kind": "smb_setting", "scope": "server", "setting": "RestrictNullSessAccess",
         "value": 0, "value_present": True, "location": "HKLM\\test\\RestrictNullSessAccess"},
        {"kind": "smb_setting", "scope": "workstation", "setting": "AllowInsecureGuestAuth",
         "value": 1, "value_present": True, "location": "HKLM\\test\\AllowInsecureGuestAuth"},
        {"kind": "smb_setting", "scope": "lsa", "setting": "NoLmHash",
         "value": 1, "value_present": True, "location": "HKLM\\test\\NoLmHash"},
    ]
    data = smb_guard.audit_smb_settings(records=records)
    assert data["ok"] is True
    assert data["total"] == 5 and data["share_count"] == 2
    assert data["custom_share_count"] == 1 and data["special_share_count"] == 1
    assert data["setting_count"] == 3
    assert data["risky_count"] == 3 and data["clean_count"] == 2 and data["invalid_count"] == 0
    assert data["by_severity"] == {"high": 2, "medium": 1, "none": 2}
    assert [item["severity"] for item in data["items"]] == ["high", "high", "medium"]
    full = smb_guard.audit_smb_settings(records=records, include_clean=True)
    assert len(full["items"]) == 5
    assert "只读" in data["note"]

    bad = smb_guard.analyze_smb_record({"kind": "unknown"})
    assert bad["severity"] == "invalid" and "unknown_kind" in bad["issues"]


def test_nsp_analysis_and_network_audit() -> None:
    def nsp(dll: str, **extra):
        record = {"kind": "nsp", "dll": dll, "catalogs": ["Catalog_Entries64"],
                  "entries": ["Catalog_Entries64\\000000000001"], "enabled": True}
        record.update(extra)
        return net_config_guard.analyze_nsp(record)

    system_ok = nsp(ntpath.join(_system_root(), "System32", "mswsock.dll"), exists=True)
    assert system_ok["severity"] == "none" and system_ok["kind_label"] == "Winsock 命名空间提供程序"

    local = os.environ.get("LOCALAPPDATA") or ntpath.join(_profile(), "AppData", "Local")
    user = nsp(ntpath.join(local, "Evil", "nsp.dll"), exists=True)
    assert user["severity"] == "critical" and "user_writable_nsp" in user["issues"]
    assert user["risky"] is True

    disabled = nsp(ntpath.join(local, "Evil", "nsp.dll"), exists=True, enabled=False)
    assert disabled["severity"] == "none" and disabled["risky"] is False

    remote = nsp(r"\\host\share\nsp.dll")
    assert remote["severity"] == "high" and "remote_nsp" in remote["issues"]

    non_system = nsp(r"C:\Program Files\App\nsp.dll", exists=True)
    assert non_system["severity"] == "high" and "non_system_nsp" in non_system["issues"]

    missing = nsp(ntpath.join(_system_root(), "System32", "missing-nsp-xyz.dll"), exists=False)
    assert missing["severity"] == "low" and "nsp_dll_missing" in missing["issues"]

    empty = nsp("")
    assert empty["severity"] == "invalid" and "missing_nsp_dll" in empty["issues"]

    records = [
        {"kind": "nsp", "dll": ntpath.join(_system_root(), "System32", "mswsock.dll"),
         "catalogs": ["Catalog_Entries64"], "entries": ["Catalog_Entries64\\1"], "enabled": True},
        {"kind": "lsp", "dll": ntpath.join(local, "Evil", "lsp.dll"),
         "catalog": "Catalog_Entries64", "entries": ["Catalog_Entries64\\1"]},
    ]
    data = net_config_guard.audit_network_settings(records=records, include_clean=True)
    assert data["ok"] is True and data["total"] == 2
    assert data["by_severity"] == {"none": 1, "critical": 1}
    kinds = {item["kind"] for item in data["items"]}
    assert kinds == {"nsp", "lsp"}
    assert "命名空间提供程序" in data["note"]


def test_nsp_snapshot_diff_legacy_and_event_matching() -> None:
    def nsp_record(dll: str, **extra):
        record = {
            "kind": "nsp", "dll": dll, "catalog": "Catalog_Entries64",
            "catalogs": ["Catalog_Entries64"], "entries": ["Catalog_Entries64\\000000000001"],
            "display_strings": ["Test Provider"], "enabled": True,
        }
        record.update(extra)
        return record

    base = network_change_log.build_network_snapshot([], include_system_extras=False)
    assert "nsp" in base and base["nsp"] == {}
    local = os.environ.get("LOCALAPPDATA") or ntpath.join(_profile(), "AppData", "Local")
    evil = nsp_record(ntpath.join(local, "Evil", "nsp.dll"))
    added = network_change_log.build_network_snapshot([evil], include_system_extras=False)
    changes = network_change_log.diff_snapshots(base, added)
    assert len(changes) == 1
    assert changes[0]["category"] == "nsp" and changes[0]["field"] == "nsp.added"
    assert changes[0]["severity"] == "critical"

    # 旧基线没有 nsp 键：升级后不把全部系统 NSP 误报为新增。
    legacy = {"proxy": base["proxy"], "lsp": {}, "dns": {}, "winhttp_hash": "",
              "hosts": {"path": "", "exists": False, "sha256": "", "size": 0},
              "nrpt": {}, "routes": [], "gateway_arp": []}
    assert network_change_log.diff_snapshots(legacy, added) == []

    system = nsp_record(ntpath.join(_system_root(), "System32", "mswsock.dll"))
    system_snap = network_change_log.build_network_snapshot([system], include_system_extras=False)
    added_with_system = network_change_log.build_network_snapshot([system, evil], include_system_extras=False)
    modified_changes = network_change_log.diff_snapshots(system_snap, added_with_system)
    assert any(c["field"] == "nsp.added" and c["severity"] == "critical" for c in modified_changes)
    assert any(c["field"] == "nsp.removed" for c in network_change_log.diff_snapshots(added, base))

    changed_display = network_change_log.build_network_snapshot(
        [nsp_record(ntpath.join(_system_root(), "System32", "mswsock.dll"),
                    display_strings=["Changed"])], include_system_extras=False)
    mod = network_change_log.diff_snapshots(system_snap, changed_display)
    assert len(mod) == 1 and mod[0]["field"] == "nsp.modified" and mod[0]["severity"] == "low"

    nsp_event = {
        "source": "security_4657", "time": "2027-01-01T00:00:00Z", "account": "A",
        "process": "C:\\Windows\\reg.exe", "pid": "1",
        "target": r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries64\000000000001\LibraryPath",
        "value_name": "LibraryPath",
    }
    nsp_changes = [{"category": "nsp", "field": "nsp.added"}]
    assert len(network_change_log.match_events_to_changes([nsp_event], nsp_changes)) == 1
    assert network_change_log.match_events_to_changes([nsp_event], [{"category": "lsp", "field": "lsp.added"}]) == []
    lsp_event = dict(nsp_event, target=r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64\000000000001\PackedCatalogItem",
                     value_name="PackedCatalogItem")
    assert len(network_change_log.match_events_to_changes([lsp_event], [{"category": "lsp", "field": "lsp.added"}])) == 1


def test_078_api_cli_ui_wiring() -> None:
    api_text = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8", errors="replace")
    assert "def shellex_audit(" in api_text and "def smb_audit(" in api_text
    server_text = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8", errors="replace")
    assert '"shellex_audit"' in server_text and '"smb_audit"' in server_text
    cli_text = (ROOT / "dreamav/cli/__main__.py").read_text(encoding="utf-8", errors="replace")
    for needle in ('"shellex-audit"', '"smb-audit"', "def cmd_shellex_audit(", "def cmd_smb_audit("):
        assert needle in cli_text
    html_text = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for needle in ("shellex-audit-badge", "shellex-audit-refresh", "shellex-audit-list",
                   "smb-audit-badge", "smb-audit-refresh", "smb-audit-list",
                   "Winsock 命名空间提供程序", "SMB 共享与安全设置"):
        assert needle in html_text
    js_text = (ROOT / "dreamav/gui_web/webui/app.js").read_text(encoding="utf-8")
    for needle in ("renderShellexAudit", "loadShellexAudit", "renderSmbAudit", "loadSmbAudit",
                   "callApi('shellex_audit'", "callApi('smb_audit'",
                   "#shellex-audit-refresh", "#smb-audit-refresh"):
        assert needle in js_text
