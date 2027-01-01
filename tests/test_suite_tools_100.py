"""1.00 安全体验中心新增小工具（时钟同步/固件安全/USB 存储）与既有服务巡检降噪回归测试。"""
from __future__ import annotations

from pathlib import Path

from dreamav.scan import (
    clock_sync_audit,
    platform_security_audit,
    service_audit,
    usb_storage_audit,
)

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ 系统时钟与时间同步体检
def _clock_snapshot(**overrides):
    base = {
        "ok": True,
        "w32time_present": True,
        "parameters_present": True,
        "start": 2,
        "type": "NTP",
        "ntp_server": "time.windows.com,0x9",
        "timezone_key_name": "China Standard Time",
        "standard_name": "China Standard Time",
        "daylight_disabled": 0,
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_clock_sync_clean_and_risk_configs():
    clean = clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok"
    assert clean["service_start_label"] == "自动"
    assert clean["sync_type"] == "ntp" and clean["ntp_servers"] == ["time.windows.com"]
    assert clean["findings"] == [] and clean["finding_count"] == 0

    disabled = clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot(
        start=4, type="NoSync", ntp_server=""))
    assert disabled["ok"] is True and disabled["status"] == "warn"
    codes = {f["code"] for f in disabled["findings"]}
    assert {"time_service_disabled", "time_sync_disabled"} <= codes
    assert disabled["medium_count"] == 2 and disabled["low_count"] == 0
    assert disabled["findings"][0]["severity"] == "medium"

    manual_empty = clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot(
        start=3, type="NTP", ntp_server="   "))
    codes = {f["code"] for f in manual_empty["findings"]}
    assert codes == {"time_service_manual", "ntp_server_missing"}
    assert manual_empty["medium_count"] == 1 and manual_empty["low_count"] == 1
    assert manual_empty["status"] == "warn"

    missing_service = clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot(
        w32time_present=False, start=None))
    codes = {f["code"] for f in missing_service["findings"]}
    assert "time_service_missing" in codes
    assert missing_service["status"] == "warn"

    missing_type = clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot(
        parameters_present=False, type="", ntp_server=""))
    codes = {f["code"] for f in missing_type["findings"]}
    assert codes == {"time_sync_type_missing"}
    assert missing_type["status"] == "ok" and missing_type["low_count"] == 1


def test_clock_sync_ntp_parsing_and_collector_errors():
    res = clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot(
        type="AllSync", ntp_server="bad$host time.windows.com,0x9 time.windows.com,0x1"))
    assert res["ntp_servers"] == ["time.windows.com"]
    malformed = [f for f in res["findings"] if f["code"] == "ntp_server_malformed"]
    assert len(malformed) == 1 and malformed[0]["severity"] == "low"
    assert res["status"] == "ok"

    no_sync = clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot(ntp_server=""))
    assert "ntp_server_missing" in {f["code"] for f in no_sync["findings"]}

    failed = clock_sync_audit.scan_clock_sync(collector=lambda: {"ok": False, "error": "访问被拒绝"})
    assert failed["ok"] is False and "访问被拒绝" in failed["error"]
    assert failed["findings"] == []

    boom = clock_sync_audit.scan_clock_sync(collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = clock_sync_audit.scan_clock_sync(collector=lambda: "bad")
    assert bad["ok"] is False and "格式无效" in bad["error"]
    assert "不调用 w32tm" in clock_sync_audit.scan_clock_sync(snapshot=_clock_snapshot())["note"]


# ------------------------------------------------------------------ 固件与启动安全体检
def _platform_snapshot(**overrides):
    base = {
        "ok": True,
        "secure_boot_present": True,
        "secure_boot_enabled": 1,
        "vbs_enabled": 1,
        "hvci_enabled": 1,
        "credential_guard_enabled": 1,
        "lsa_ppl": 2,
        "manufacturer": "ACME",
        "product": "Model-X",
        "bios_version": "1.2.3",
        "bios_date": "01/01/2026",
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_platform_security_enabled_disabled_and_unknown():
    clean = platform_security_audit.scan_platform_security(snapshot=_platform_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok"
    assert clean["secure_boot"] == "enabled" and clean["secure_boot_label"] == "已启用"
    assert clean["vbs_enabled"] is True and clean["hvci_enabled"] is True
    assert clean["lsa_ppl_label"] == "已启用（UEFI 锁定）"
    assert clean["findings"] == [] and clean["platform"]["manufacturer"] == "ACME"

    weak = platform_security_audit.scan_platform_security(snapshot=_platform_snapshot(
        secure_boot_enabled=0, vbs_enabled=0, hvci_enabled=0, lsa_ppl=0))
    assert weak["ok"] is True and weak["status"] == "warn"
    assert weak["secure_boot"] == "disabled" and weak["secure_boot_label"] == "未启用"
    codes = {f["code"] for f in weak["findings"]}
    assert codes == {"secure_boot_disabled", "virtualization_hardening_disabled", "lsa_ppl_disabled"}
    assert weak["medium_count"] == 1 and weak["low_count"] == 2
    assert weak["findings"][0]["severity"] == "medium"
    assert "VBS" in next(f for f in weak["findings"] if f["code"] == "virtualization_hardening_disabled")["detail"]

    unknown = platform_security_audit.scan_platform_security(snapshot=_platform_snapshot(
        secure_boot_present=False, secure_boot_enabled=None))
    assert unknown["secure_boot"] == "unknown" and unknown["secure_boot_label"] == "未知"
    assert "secure_boot_disabled" not in {f["code"] for f in unknown["findings"]}
    assert unknown["status"] == "ok"

    low_only = platform_security_audit.scan_platform_security(snapshot=_platform_snapshot(
        vbs_enabled=None, hvci_enabled=0))
    assert low_only["status"] == "ok" and low_only["medium_count"] == 0
    assert low_only["low_count"] == 1


def test_platform_security_collector_errors_and_injected_collector():
    res = platform_security_audit.scan_platform_security(
        collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert res["ok"] is False and "拒绝访问" in res["error"]
    res = platform_security_audit.scan_platform_security(
        collector=lambda: (_ for _ in ()).throw(OSError("denied")))
    assert res["ok"] is False and "denied" in res["error"]
    res = platform_security_audit.scan_platform_security(collector=lambda: "bad")
    assert res["ok"] is False and "格式无效" in res["error"]

    res = platform_security_audit.scan_platform_security(
        collector=lambda: _platform_snapshot(secure_boot_enabled=1, vbs_enabled=1, hvci_enabled=1, lsa_ppl=1))
    assert res["ok"] is True and res["findings"] == []
    assert "不调用 bcdedit" in res["note"]


# ------------------------------------------------------------------ USB 存储设备与写保护策略体检
def _usb_snapshot(**overrides):
    base = {
        "ok": True,
        "devices": [{
            "class_key": "Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00",
            "serial": "ABC123",
            "friendly_name": "Kingston DataTraveler USB Device",
            "service": "disk",
        }],
        "write_protect_present": False,
        "write_protect": None,
        "removable_policies": {},
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_usb_storage_inventory_policy_and_dedupe():
    res = usb_storage_audit.scan_usb_storage(snapshot=_usb_snapshot())
    assert res["ok"] is True and res["status"] == "ok"
    assert res["device_count"] == 1 and res["class_count"] == 1
    assert res["devices"][0]["vendor"] == "Kingston"
    assert res["devices"][0]["product"] == "DataTraveler"
    assert res["devices"][0]["revision"] == "1.00"
    assert res["write_protect_label"].startswith("未配置")
    assert {f["code"] for f in res["findings"]} == {
        "usb_storage_history", "usb_write_protect_not_configured"}
    assert res["info_count"] == 2 and res["marked_count"] == 0
    assert res["low_count"] == 0 and res["medium_count"] == 0

    dup = dict(_usb_snapshot()["devices"][0])
    res = usb_storage_audit.scan_usb_storage(snapshot=_usb_snapshot(
        devices=[dup, dict(dup)],
        write_protect_present=True, write_protect=1,
        removable_policies={"Deny_All": 1}))
    assert res["device_count"] == 1
    assert res["write_protect_label"].startswith("已启用")
    assert "拒绝所有可移动存储" in res["removable_policy_label"]
    codes = {f["code"] for f in res["findings"]}
    assert "usb_write_protect_not_configured" not in codes
    assert "removable_policy_with_history" in codes
    assert res["info_count"] == 2

    no_devices = usb_storage_audit.scan_usb_storage(snapshot=_usb_snapshot(devices=[]))
    assert no_devices["device_count"] == 0 and no_devices["findings"] == []
    assert no_devices["status"] == "ok"


def test_usb_storage_invalid_values_unexpected_service_and_errors():
    bad_service = {
        "class_key": "Disk&Ven_Acme&Prod_Stick",
        "serial": "S1",
        "service": "evilbus",
    }
    res = usb_storage_audit.scan_usb_storage(snapshot=_usb_snapshot(
        devices=[bad_service], write_protect_present=True, write_protect=7,
        removable_policies={"Deny_Read": "bad", "Deny_Write": 0}))
    codes = {f["code"] for f in res["findings"]}
    assert {"usb_write_protect_invalid", "removable_policy_invalid",
            "usb_device_unexpected_service"} <= codes
    assert res["low_count"] == 3
    assert res["status"] == "ok"  # 仅低关注提示，不升级为风险
    assert res["write_protect_label"] == "值异常"
    assert res["removable_policy_label"] == "已配置但未启用限制"

    failed = usb_storage_audit.scan_usb_storage(collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert failed["ok"] is False and "拒绝访问" in failed["error"]
    boom = usb_storage_audit.scan_usb_storage(collector=lambda: (_ for _ in ()).throw(OSError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = usb_storage_audit.scan_usb_storage(collector=lambda: "bad")
    assert bad["ok"] is False and "格式无效" in bad["error"]
    assert "不读取 U 盘内容" in usb_storage_audit.scan_usb_storage(snapshot=_usb_snapshot())["note"]


# ------------------------------------------------------------------ 既有服务巡检缺陷修复
def test_service_audit_disabled_services_downgrade_noise():
    base = {
        "name": "LegacySvc", "account": "LocalSystem", "service_type": 16,
        "exists": True, "user_writable": True,
        "image_path": r"C:\Users\alice\AppData\Local\Temp\evil.exe",
    }
    active = service_audit.analyze_service({**base, "start_type": 2})
    assert active["severity"] == "critical" and active["disabled_downgraded"] is False

    disabled = service_audit.analyze_service({**base, "start_type": 4})
    assert disabled["severity"] == "medium"
    assert disabled["disabled_downgraded"] is True and disabled["start_disabled"] is True
    assert "已禁用" in disabled["risk_reason"]
    assert disabled["risky"] is True

    unquoted_active = service_audit.analyze_service({
        "name": "UnquotedSvc", "account": "LocalSystem", "service_type": 16,
        "exists": True, "start_type": 2,
        "image_path": r"C:\Program Files\App\svc.exe",
    })
    assert unquoted_active["severity"] == "high"
    unquoted_disabled = service_audit.analyze_service({
        "name": "UnquotedSvc", "account": "LocalSystem", "service_type": 16,
        "exists": True, "start_type": 4,
        "image_path": r"C:\Program Files\App\svc.exe",
    })
    assert unquoted_disabled["severity"] == "low"
    assert unquoted_disabled["disabled_downgraded"] is True
    assert unquoted_disabled["score"] == 25

    clean_disabled = service_audit.analyze_service({
        "name": "CleanSvc", "account": "LocalSystem", "service_type": 16,
        "exists": True, "start_type": 4,
        "image_path": r"C:\Windows\System32\svchost.exe -k netsvcs",
    })
    assert clean_disabled["severity"] == "none"


# ------------------------------------------------------------------ 静态接线
def test_new_tools_static_wiring_100():
    server = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite = (ROOT / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (ROOT / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for name in ("clock_sync_scan", "platform_security_scan", "usb_storage_scan"):
        assert f'"{name}"' in server
        assert f"def {name}(" in api
        assert f"def {name}(" in suite
    for checklist in ("clock_sync", "platform_security", "usb_storage"):
        assert f'"id": "{checklist}"' in suite
    for card in ("suite-clock-card", "suite-platform-card", "suite-usb-card"):
        assert card in html and card in clarity
    for func in ("renderClockSync", "scanClockSync", "bindClockSync",
                 "renderPlatformSecurity", "scanPlatformSecurity", "bindPlatformSecurity",
                 "renderUsbStorage", "scanUsbStorage", "bindUsbStorage"):
        assert f"function {func}(" in js
    for elem in ("suite-clock-scan", "suite-platform-scan", "suite-usb-scan"):
        assert elem in html and elem in js
    assert "bindClockSync();" in js and "bindPlatformSecurity();" in js
    assert "bindUsbStorage();" in js
