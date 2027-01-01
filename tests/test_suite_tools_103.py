"""1.03 安全体验中心新增只读小工具（Wi-Fi/安装与更新源/漏洞利用缓解）与既有缺陷修复回归。"""
from __future__ import annotations

import json
from pathlib import Path

from dreamav.scan import (
    connection_audit,
    eventlog_audit,
    exploit_mitigation_audit,
    installer_update_audit,
    local_account_audit,
    wifi_security_audit,
)

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ Wi-Fi 与 WLAN 配置安全体检
def _wifi_snapshot(**overrides):
    base = {
        "ok": True,
        "profiles_dir_present": True,
        "profiles": [
            {"name": "Home", "ssid": "Home", "authentication": "WPA3SAE", "encryption": "AES",
             "use_one_x": False, "connection_mode": "auto"},
            {"name": "Office", "ssid": "Office", "authentication": "WPA2PSK", "encryption": "AES",
             "use_one_x": False, "connection_mode": "manual"},
        ],
        "file_count": 2,
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_wifi_clean_and_category_counts():
    res = wifi_security_audit.scan_wifi_security(snapshot=_wifi_snapshot())
    assert res["ok"] is True and res["status"] == "ok"
    assert res["profile_count"] == 2 and res["auto_connect_count"] == 1
    assert res["open_count"] == 0 and res["wep_count"] == 0
    assert res["findings"] == [] and res["wpa3_count"] == 1
    assert "不读取或输出 Wi-Fi 密码/密钥" in res["note"]


def test_wifi_risky_networks_aggregated_and_deduped():
    profiles = [
        {"name": "Cafe", "ssid": "Cafe", "authentication": "open", "encryption": "none",
         "connection_mode": "auto"},
        {"name": "Cafe", "ssid": "Cafe", "authentication": "open", "encryption": "none",
         "connection_mode": "auto"},  # 多网卡重复配置应去重
        {"name": "Hotel", "ssid": "Hotel", "authentication": "open", "encryption": "none",
         "connection_mode": "manual"},
        {"name": "OldWep", "ssid": "OldWep", "authentication": "open", "encryption": "WEP",
         "connection_mode": "manual"},
        {"name": "Tkip", "ssid": "Tkip", "authentication": "WPA2PSK", "encryption": "TKIP",
         "connection_mode": "auto"},
        {"name": "Wpa1", "ssid": "Wpa1", "authentication": "WPAPSK", "encryption": "AES",
         "connection_mode": "manual"},
        {"name": "Unknown", "ssid": "Unknown", "authentication": "", "encryption": "",
         "connection_mode": "manual"},
    ]
    res = wifi_security_audit.scan_wifi_security(snapshot=_wifi_snapshot(profiles=profiles))
    assert res["ok"] is True and res["status"] == "warn"
    assert res["profile_count"] == 6 and res["raw_profile_count"] == 7
    codes = [f["code"] for f in res["findings"]]
    assert codes == [
        "wifi_open_auto_connect",
        "wifi_wep_saved",
        "wifi_open_saved",
        "wifi_tkip_saved",
        "wifi_wpa1_saved",
    ]
    assert res["medium_count"] == 2 and res["low_count"] == 3
    assert res["open_count"] == 2 and res["open_auto_count"] == 1 and res["wep_count"] == 1
    assert res["legacy_cipher_count"] == 2 and res["unknown_auth_count"] == 1
    assert any("无法识别" in w for w in res["warnings"])
    # 风险配置应排在前面，SSID 名称汇总在发现项中
    assert res["profiles"][0]["category"] == "open" and res["profiles"][0]["auto_connect"] is True
    auto_finding = next(f for f in res["findings"] if f["code"] == "wifi_open_auto_connect")
    assert "Cafe" in auto_finding["detail"] and "Hotel" not in auto_finding["detail"]


def test_wifi_collector_reads_only_safe_fields(tmp_path, monkeypatch):
    if wifi_security_audit.os.name != "nt":
        return
    root = tmp_path / "Interfaces"
    iface = root / "{IFACE-1}"
    iface.mkdir(parents=True)
    (iface / "open.xml").write_text(
        """<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>OpenCafe</name>
  <SSIDConfig><SSID><name>OpenCafe</name></SSID></SSIDConfig>
  <connectionMode>auto</connectionMode>
  <MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>
  <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>SUPER_SECRET_SENTINEL</keyMaterial></sharedKey></security></MSM>
</WLANProfile>""",
        encoding="utf-8",
    )
    (iface / "hex.xml").write_text(
        """<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <SSIDConfig><SSID><hex>48696464656E</hex></SSID></SSIDConfig>
  <connectionMode>manual</connectionMode>
  <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
</WLANProfile>""",
        encoding="utf-8",
    )
    (iface / "ap.xml").write_text(
        """<WLANAPProfile xmlns="http://www.microsoft.com/networking/WLANAP/profile/v1">
  <name>WFD_GROUP_OWNER_PROFILE</name><SSIDConfig><SSID><name>SoftAP</name></SSID></SSIDConfig>
</WLANAPProfile>""",
        encoding="utf-8",
    )
    (iface / "broken.xml").write_text("<WLANProfile>", encoding="utf-8")
    snap = wifi_security_audit._collect_profiles(str(root))
    assert snap["ok"] is True and snap["profiles_dir_present"] is True
    assert snap["file_count"] == 4 and snap["skipped_non_wlan"] == 1
    assert snap["parse_error_count"] == 1 and snap["truncated"] is False
    first = next(p for p in snap["profiles"] if p["ssid"] == "OpenCafe")
    assert first["authentication"] == "open" and first["connection_mode"] == "auto"
    hex_row = next(p for p in snap["profiles"] if p["ssid"] == "Hidden")
    assert hex_row["name"] == "Hidden" and hex_row["connection_mode"] == "manual"
    serialized = json.dumps(snap, ensure_ascii=False)
    assert "SUPER_SECRET_SENTINEL" not in serialized
    assert "keyMaterial" not in serialized and "sharedKey" not in serialized
    # 返回的分析结果同样不能包含密钥
    res = wifi_security_audit.scan_wifi_security(profiles_dir=str(root))
    assert res["ok"] is True and "SUPER_SECRET_SENTINEL" not in json.dumps(res, ensure_ascii=False)
    assert {f["code"] for f in res["findings"]} == {"wifi_open_auto_connect"}


def test_wifi_missing_dir_errors_and_truncation():
    import tempfile

    missing = Path(tempfile.mkdtemp(prefix="dreamav_wifi_missing_")) / "nope"
    res = wifi_security_audit.scan_wifi_security(profiles_dir=str(missing))
    assert res["ok"] is True and res["profiles_dir_present"] is False
    assert res["profile_count"] == 0 and res["findings"] == []

    failed = wifi_security_audit.scan_wifi_security(collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert failed["ok"] is False and "拒绝访问" in failed["error"]
    boom = wifi_security_audit.scan_wifi_security(
        collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = wifi_security_audit.scan_wifi_security(collector=lambda: "bad")
    assert bad["ok"] is False and "格式无效" in bad["error"]

    many = [{"ssid": f"Net{i}", "authentication": "WPA2PSK", "encryption": "AES",
             "connection_mode": "manual"} for i in range(105)]
    truncated = wifi_security_audit.scan_wifi_security(snapshot=_wifi_snapshot(profiles=many))
    assert truncated["profile_count"] == 100 and truncated["truncated"] is True
    assert any("100" in w for w in truncated["warnings"])


# ------------------------------------------------------------------ Windows Installer 提权与更新源策略
def _installer_snapshot(**overrides):
    base = {
        "ok": True,
        "always_install_elevated_hklm": None,
        "always_install_elevated_hkcu": None,
        "enable_user_control": None,
        "wu_server": None,
        "wu_status_server": None,
        "do_not_connect_internet_locations": None,
        "disable_wu_access": None,
        "no_auto_update": None,
        "use_wu_server": None,
        "au_options": None,
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_installer_update_clean_and_valid_wsus():
    clean = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok"
    assert clean["always_install_elevated_effective"] is False
    assert clean["findings"] == [] and clean["wu_source_label"] == "使用 Windows Update 默认"

    wsus = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot(
        wu_server="http://wsus.corp.local/", wu_status_server="http://wsus.corp.local/",
        use_wu_server=1, do_not_connect_internet_locations=1,
    ))
    assert wsus["ok"] is True and wsus["findings"] == []
    assert wsus["wu_server_valid"] is True
    assert wsus["wu_source_label"] == "已配置更新源：http://wsus.corp.local"

    redacted = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot(
        wu_server="https://svc:secret@wsus.corp.local:8531/SimpleAuthWebService",
        wu_status_server="https://wsus.corp.local:8531", use_wu_server=1,
    ))
    assert redacted["wu_server_valid"] is True and redacted["findings"] == []
    assert redacted["wu_server"] == "https://wsus.corp.local:8531"
    assert "secret" not in redacted["wu_server"] and "secret" not in redacted["wu_source_label"]


def test_installer_update_risky_policies():
    res = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot(
        always_install_elevated_hklm=1, always_install_elevated_hkcu="1",
        enable_user_control=1, disable_wu_access=1, no_auto_update=1,
        do_not_connect_internet_locations=1, use_wu_server=1,
    ))
    assert res["ok"] is True and res["status"] == "warn"
    codes = [f["code"] for f in res["findings"]]
    assert codes == [
        "always_install_elevated_enabled",
        "wu_access_disabled",
        "wu_internet_blocked_without_server",
        "wu_use_server_without_url",
        "installer_user_control_enabled",
        "wu_auto_update_disabled",
    ]
    assert res["high_count"] == 1 and res["medium_count"] == 3 and res["low_count"] == 2
    assert res["always_install_elevated_effective"] is True
    assert res["always_install_elevated_label"] == "已同时启用"

    partial = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot(
        always_install_elevated_hklm=1, enable_user_control=0))
    assert partial["always_install_elevated_effective"] is False
    assert partial["always_install_elevated_label"] == "仅单侧启用"
    assert {f["code"] for f in partial["findings"]} == {"always_install_elevated_partial"}

    bad_url = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot(
        wu_server="wsus.local", wu_status_server="file:///bad", au_options=9,
        use_wu_server=0))
    assert {f["code"] for f in bad_url["findings"]} == {"update_au_options_invalid", "wu_server_url_invalid"}

    invalid = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot(
        always_install_elevated_hklm=2, always_install_elevated_hkcu="yes",
        enable_user_control="x", disable_wu_access=3, no_auto_update="bad",
        use_wu_server=9, do_not_connect_internet_locations="no"))
    codes = {f["code"] for f in invalid["findings"]}
    assert "installer_policy_value_invalid" in codes
    assert "update_policy_value_invalid" in codes
    assert invalid["always_install_elevated_effective"] is False


def test_installer_update_errors_and_warnings():
    res = installer_update_audit.scan_installer_update(snapshot=_installer_snapshot(warnings=["w"]))
    assert res["warnings"] == ["w"]
    failed = installer_update_audit.scan_installer_update(collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert failed["ok"] is False and "拒绝访问" in failed["error"]
    boom = installer_update_audit.scan_installer_update(
        collector=lambda: (_ for _ in ()).throw(OSError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = installer_update_audit.scan_installer_update(collector=lambda: [])
    assert bad["ok"] is False and "格式无效" in bad["error"]
    assert "不运行 msiexec" in installer_update_audit.scan_installer_update(
        snapshot=_installer_snapshot())["note"]


# ------------------------------------------------------------------ 系统漏洞利用缓解配置体检
def _mitigation_snapshot(**overrides):
    base = {
        "ok": True,
        "available": True,
        "dep": "NOTSET",
        "aslr_bottom_up": "NOTSET",
        "aslr_high_entropy": "NOTSET",
        "aslr_force_relocate": "NOTSET",
        "sehop": "NOTSET",
        "cfg": "NOTSET",
        "strict_cfg": "NOTSET",
        "strict_handle": "NOTSET",
        "block_remote_images": "NOTSET",
        "dynamic_code": "NOTSET",
        "child_process": "NOTSET",
        "disable_extension_points": "NOTSET",
        "user_shadow_stack": "NOTSET",
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_exploit_mitigation_clean_defaults():
    res = exploit_mitigation_audit.scan_exploit_mitigations(snapshot=_mitigation_snapshot())
    assert res["ok"] is True and res["status"] == "ok" and res["available"] is True
    assert res["protection_count"] == 13 and res["findings"] == []
    assert res["unconfigured_count"] == 13 and res["core_disabled_count"] == 0
    dep = next(p for p in res["protections"] if p["key"] == "dep")
    assert dep["state"] == "notset" and dep["state_label"] == "未覆盖（Windows 默认启用）"


def test_exploit_mitigation_explicit_disable_and_optional_states():
    res = exploit_mitigation_audit.scan_exploit_mitigations(snapshot=_mitigation_snapshot(
        dep="OFF", aslr_bottom_up="Off", aslr_high_entropy=2, sehop="disabled",
        cfg="ON", block_remote_images="OFF", user_shadow_stack=1,
    ))
    assert res["ok"] is True and res["status"] == "warn"
    codes = [f["code"] for f in res["findings"]]
    assert codes == ["dep_disabled", "aslr_bottom_up_disabled",
                     "aslr_high_entropy_disabled", "sehop_disabled"]
    assert res["high_count"] == 1 and res["medium_count"] == 3 and res["low_count"] == 0
    assert res["core_disabled_count"] == 4 and res["explicitly_disabled_count"] == 5
    assert res["explicitly_enabled_count"] == 2
    cfg = next(p for p in res["protections"] if p["key"] == "cfg")
    assert cfg["state"] == "on" and cfg["state_label"] == "已显式启用"
    # 可选加固项 OFF 只展示事实，不告警
    remote = next(p for p in res["protections"] if p["key"] == "block_remote_images")
    assert remote["state"] == "off" and remote["explicitly_disabled"] is True
    assert exploit_mitigation_audit._parse_state("false") == "off"
    assert exploit_mitigation_audit._parse_state("notset") == "notset"


def test_exploit_mitigation_invalid_unavailable_and_errors():
    invalid = exploit_mitigation_audit.scan_exploit_mitigations(snapshot=_mitigation_snapshot(
        dep="weird", cfg=99))
    assert invalid["ok"] is True and invalid["status"] == "ok"
    assert [f["code"] for f in invalid["findings"]] == ["mitigation_value_invalid"]
    assert invalid["invalid_count"] == 2

    unavailable = exploit_mitigation_audit.scan_exploit_mitigations(snapshot={
        "ok": True, "available": False, "error": "当前系统未提供 Get-ProcessMitigation"})
    assert unavailable["ok"] is True and unavailable["available"] is False
    assert unavailable["findings"] == [] and unavailable["warnings"]

    failed = exploit_mitigation_audit.scan_exploit_mitigations(
        collector=lambda: {"ok": False, "error": "查询失败"})
    assert failed["ok"] is False and "查询失败" in failed["error"]
    boom = exploit_mitigation_audit.scan_exploit_mitigations(
        collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = exploit_mitigation_audit.scan_exploit_mitigations(collector=lambda: [])
    assert bad["ok"] is False and "格式无效" in bad["error"]
    assert "不修改任何进程缓解策略" in exploit_mitigation_audit.scan_exploit_mitigations(
        snapshot=_mitigation_snapshot())["note"]


# ------------------------------------------------------------------ 既有缺陷修复
def test_local_accounts_builtin_detection_requires_matching_sid():
    res = local_account_audit.scan_local_accounts(snapshot={
        "ok": True,
        "users": [
            {"name": "Guest", "sid": "S-1-5-21-1-1005", "enabled": True, "password_required": True},
            {"name": "Administrator", "sid": "S-1-5-21-1-1006", "enabled": True, "password_required": True},
            {"name": "Administrateur", "sid": "S-1-5-21-1-500", "enabled": True, "password_required": True},
            {"name": "Invite", "sid": "", "enabled": True, "password_required": True},
        ],
        "admin_members": [], "warnings": [],
    })
    codes = {f["code"] for f in res["findings"]}
    assert codes == {"builtin_administrator_enabled"}
    assert res["findings"][0]["account"] == "Administrateur"

    fallback = local_account_audit.scan_local_accounts(snapshot={
        "ok": True,
        "users": [{"name": "Guest", "sid": "", "enabled": True, "password_required": True}],
        "admin_members": [], "warnings": [],
    })
    assert {f["code"] for f in fallback["findings"]} == {"guest_account_enabled"}


def test_connection_invalid_rows_not_counted_as_established():
    rows = [
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5001,
         "remote_address": "93.184.216.34", "remote_port": 443, "pid": 200},
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5001,
         "remote_address": "93.184.216.34", "remote_port": 443, "pid": 200},  # 重复
        {"proto": "udp", "local_address": "10.0.0.5", "local_port": 5002,
         "remote_address": "8.8.8.8", "remote_port": 53, "pid": 300},
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5003,
         "remote_address": "93.184.216.34", "remote_port": 0, "pid": 400},
    ]
    res = connection_audit.scan_connections(connections=rows, path_resolver=lambda pid: "")
    assert res["ok"] is True
    assert res["total_established_count"] == 1
    assert res["connection_count"] == 1
    assert res["invalid_row_count"] == 2


def test_eventlog_last_log_and_cleared_event_boundary_analyzed():
    logs = [{"name": f"Log{i}", "enabled": True, "max_size": 20 * 1024 * 1024,
             "file_size": 1024, "record_count": 1, "mode": "Circular"} for i in range(19)]
    logs.append({"name": "Log19", "enabled": False, "max_size": 20 * 1024 * 1024,
                 "file_size": 1024, "record_count": 1, "mode": "Circular"})
    cleared = [{"log": "System", "id": 104, "time": f"2026-12-31T00:00:{i % 60:02d}Z"} for i in range(51)]
    res = eventlog_audit.scan_eventlog_audit(snapshot={
        "ok": True, "service_present": True, "service_start": 2,
        "logs": logs, "cleared_events": cleared, "warnings": [],
    })
    assert res["ok"] is True and res["log_count"] == 20
    assert any(f["code"] == "event_log_disabled" and "Log19" in f["title"] for f in res["findings"])
    assert res["cleared_count"] == 50 and len(res["cleared_events"]) == 50
    cleared_finding = next(f for f in res["findings"] if f["code"] == "audit_log_cleared")
    assert "50 条" in cleared_finding["detail"]


# ------------------------------------------------------------------ 静态接线
def test_new_tools_static_wiring_103():
    server = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite = (ROOT / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (ROOT / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for name in ("wifi_security_scan", "installer_update_scan", "exploit_mitigation_scan"):
        assert f'"{name}"' in server
        assert f"def {name}(" in api
        assert f"def {name}(" in suite
    for checklist in ("wifi_security", "installer_update", "exploit_mitigation"):
        assert f'"id": "{checklist}"' in suite
    for card in ("suite-wifi-card", "suite-installer-card", "suite-mitigation-card"):
        assert card in html and card in clarity
    for func in ("renderWifiSecurity", "scanWifiSecurity", "bindWifiSecurity",
                 "renderInstallerUpdate", "scanInstallerUpdate", "bindInstallerUpdate",
                 "renderExploitMitigation", "scanExploitMitigation", "bindExploitMitigation"):
        assert f"function {func}(" in js
    for elem in ("suite-wifi-scan", "suite-installer-scan", "suite-mitigation-scan"):
        assert elem in html and elem in js
    for bind in ("bindWifiSecurity();", "bindInstallerUpdate();", "bindExploitMitigation();"):
        assert bind in js
    for api_call in ("api('wifi_security_scan')", "api('installer_update_scan')", "api('exploit_mitigation_scan')"):
        assert api_call in js
    assert "SUPER_SECRET_SENTINEL" not in js
