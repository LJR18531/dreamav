"""1.02 安全体验中心新增只读小工具（TLS/打印/恢复能力）与既有缺陷修复回归。"""
from __future__ import annotations

import sys
from pathlib import Path

from dreamav.scan import (
    local_account_audit,
    print_security_audit,
    recovery_readiness_audit,
    tls_security_audit,
    usb_storage_audit,
)

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ TLS 与 .NET 强加密配置体检
def _tls_snapshot(**overrides):
    base = {
        "ok": True,
        "protocols_present": True,
        "protocols": [
            {"protocol": "TLS 1.2", "side": "client", "enabled": 1, "disabled_by_default": 0},
            {"protocol": "TLS 1.0", "side": "client", "enabled": 1, "disabled_by_default": 1},
            {"protocol": "TLS 1.3", "side": "server", "enabled": 1, "disabled_by_default": 1},
            {"protocol": "TLS 1.1", "side": "client", "enabled": None, "disabled_by_default": None},
        ],
        "dotnet": [
            {"view": "64", "view_label": "64 位", "runtime": "v4.0.30319",
             "sch_use_strong_crypto": 1, "system_default_tls_versions": 1},
            {"view": "32", "view_label": "32 位(WOW64)", "runtime": "v4.0.30319",
             "sch_use_strong_crypto": None, "system_default_tls_versions": None},
        ],
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_tls_security_clean_and_legacy_optin():
    res = tls_security_audit.scan_tls_security(snapshot=_tls_snapshot())
    assert res["ok"] is True and res["status"] == "ok"
    assert res["protocol_count"] == 4 and res["legacy_enabled_count"] == 0
    assert res["findings"] == [] and res["finding_count"] == 0
    states = {(p["protocol"], p["side"]): p["state"] for p in res["protocols"]}
    assert states[("TLS 1.2", "client")] == "enabled"
    assert states[("TLS 1.0", "client")] == "optin"  # 仅按需启用，不当作风险
    assert states[("TLS 1.3", "server")] == "optin"
    assert states[("TLS 1.1", "client")] == "unconfigured"
    dn = {(d["view"], d["runtime"]): d["state"] for d in res["dotnet"]}
    assert dn[("64", "v4.0.30319")] == "hardened"
    assert dn[("32", "v4.0.30319")] == "unconfigured"


def test_tls_security_risky_protocols_and_dotnet():
    res = tls_security_audit.scan_tls_security(snapshot=_tls_snapshot(
        protocols=[
            {"protocol": "SSL 3.0", "side": "server", "enabled": 1, "disabled_by_default": 0},
            {"protocol": "TLS 1.0", "side": "client", "enabled": 1, "disabled_by_default": 0},
            {"protocol": "TLS 1.2", "side": "server", "enabled": 0, "disabled_by_default": 1},
            {"protocol": "TLS 1.3", "side": "client", "enabled": 0, "disabled_by_default": 1},
            {"protocol": "TLS 1.1", "side": "server", "enabled": "bad", "disabled_by_default": 0},
        ],
        dotnet=[
            {"view": "64", "view_label": "64 位", "runtime": "v4.0.30319",
             "sch_use_strong_crypto": 0, "system_default_tls_versions": 1},
            {"view": "32", "view_label": "32 位(WOW64)", "runtime": "v2.0.50727",
             "sch_use_strong_crypto": "x", "system_default_tls_versions": 1},
        ],
    ))
    assert res["ok"] is True and res["status"] == "warn"
    codes = [f["code"] for f in res["findings"]]
    assert "legacy_ssl_enabled" in codes
    assert "legacy_tls_enabled" in codes
    assert "tls12_disabled" in codes
    assert "tls13_disabled" in codes
    assert "schannel_value_invalid" in codes
    assert "dotnet_legacy_tls_default" in codes
    assert "dotnet_value_invalid" in codes
    assert res["medium_count"] == 2 and res["low_count"] == 5
    assert res["legacy_enabled_count"] == 2
    assert res["findings"][0]["severity"] == "medium"
    # 协议排序：旧 SSL 在前，且同一协议 Client 在 Server 前
    names = [(p["protocol"], p["side"]) for p in res["protocols"] if p["protocol"] == "SSL 3.0"]
    assert names == [("SSL 3.0", "server")]


def test_tls_security_dedupe_warnings_and_errors():
    res = tls_security_audit.scan_tls_security(snapshot=_tls_snapshot(
        protocols=[
            {"protocol": "TLS 1.2", "side": "Client", "enabled": 1, "disabled_by_default": 0},
            {"protocol": "tls 1.2", "side": "client", "enabled": 0, "disabled_by_default": 1},
            {"protocol": "TLS 1.0", "side": "server", "enabled": "0", "disabled_by_default": "1"},
        ],
        warnings=["w"]))
    assert res["protocol_count"] == 2
    assert res["finding_count"] == 0
    assert res["warnings"] == ["w"]
    # 仅 DisabledByDefault=1 且未设 Enabled：默认禁用，不当作风险
    only_dbd = tls_security_audit.scan_tls_security(snapshot=_tls_snapshot(
        protocols=[{"protocol": "SSL 2.0", "side": "client", "enabled": None, "disabled_by_default": 1}]))
    assert only_dbd["protocols"][0]["state"] == "default_disabled"
    assert only_dbd["findings"] == []

    failed = tls_security_audit.scan_tls_security(collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert failed["ok"] is False and "拒绝访问" in failed["error"]
    boom = tls_security_audit.scan_tls_security(
        collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = tls_security_audit.scan_tls_security(collector=lambda: 123)
    assert bad["ok"] is False and "格式无效" in bad["error"]
    json_injected = tls_security_audit.scan_tls_security(
        collector=lambda: '{"ok": true, "protocols": [], "dotnet": [], "warnings": []}')
    assert json_injected["ok"] is True
    assert "不修改注册表" in json_injected["note"]


# ------------------------------------------------------------------ 打印服务与 Point-and-Print 策略
def _print_snapshot(**overrides):
    base = {
        "ok": True,
        "spooler_present": True,
        "spooler_start": 2,
        "rpc_privacy_enabled": None,
        "restrict_driver_installation_to_admins": None,
        "no_warning_no_elevation_on_install": None,
        "update_prompt_settings": None,
        "disable_web_pnp_download": None,
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_print_security_clean_and_spooler_states():
    clean = print_security_audit.scan_print_security(snapshot=_print_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok"
    assert clean["spooler_state"] == "automatic" and clean["spooler_start_label"] == "自动"
    assert clean["findings"] == [] and clean["finding_count"] == 0
    assert clean["rpc_privacy_label"] == "未配置"

    disabled = print_security_audit.scan_print_security(snapshot=_print_snapshot(spooler_start=4))
    assert disabled["ok"] is True and disabled["status"] == "ok"
    assert disabled["spooler_state"] == "disabled" and disabled["findings"] == []
    missing = print_security_audit.scan_print_security(snapshot=_print_snapshot(
        spooler_present=False, spooler_start=None))
    assert missing["ok"] is True and missing["spooler_state"] == "missing"
    assert missing["findings"] == []
    manual = print_security_audit.scan_print_security(snapshot=_print_snapshot(spooler_start=3))
    assert manual["spooler_state"] == "manual" and manual["findings"] == []
    hardened = print_security_audit.scan_print_security(snapshot=_print_snapshot(
        rpc_privacy_enabled=1, restrict_driver_installation_to_admins=1,
        no_warning_no_elevation_on_install=0, update_prompt_settings=0, disable_web_pnp_download=1))
    assert hardened["findings"] == [] and hardened["restrict_driver_installation_label"] == "仅管理员可安装驱动"


def test_print_security_risky_policies_and_invalid_values():
    risky = print_security_audit.scan_print_security(snapshot=_print_snapshot(
        rpc_privacy_enabled=0, restrict_driver_installation_to_admins=0,
        no_warning_no_elevation_on_install=1, update_prompt_settings=1,
        disable_web_pnp_download=0,
    ))
    assert risky["ok"] is True and risky["status"] == "warn"
    codes = [f["code"] for f in risky["findings"]]
    assert codes == [
        "pointandprint_no_warning_elevation",
        "pointandprint_driver_install_unrestricted",
        "pointandprint_update_no_prompt",
        "print_rpc_privacy_disabled",
        "print_web_pnp_allowed",
    ]
    assert risky["high_count"] == 1 and risky["medium_count"] == 3 and risky["low_count"] == 1
    assert risky["findings"][0]["severity"] == "high"
    assert risky["policies"]["no_warning_no_elevation_on_install"]["label"] == "已关闭警告与提权提示"

    invalid = print_security_audit.scan_print_security(snapshot=_print_snapshot(
        spooler_start=9, rpc_privacy_enabled="yes", restrict_driver_installation_to_admins=2))
    codes = {f["code"] for f in invalid["findings"]}
    assert codes == {"spooler_start_invalid", "print_policy_invalid"}
    assert invalid["low_count"] == 2 and invalid["status"] == "ok"
    assert invalid["rpc_privacy_label"] == "值异常"

    str_values = print_security_audit.scan_print_security(snapshot=_print_snapshot(
        rpc_privacy_enabled="1", restrict_driver_installation_to_admins="0"))
    assert str_values["rpc_privacy_enabled"] == 1
    assert "pointandprint_driver_install_unrestricted" in {f["code"] for f in str_values["findings"]}


def test_print_security_errors():
    failed = print_security_audit.scan_print_security(collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert failed["ok"] is False and "拒绝访问" in failed["error"]
    boom = print_security_audit.scan_print_security(
        collector=lambda: (_ for _ in ()).throw(OSError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = print_security_audit.scan_print_security(collector=lambda: "bad")
    assert bad["ok"] is False and "格式无效" in bad["error"]
    assert "不打印测试页" in print_security_audit.scan_print_security(snapshot=_print_snapshot())["note"]


# ------------------------------------------------------------------ 系统还原与恢复能力体检
def _recovery_snapshot(**overrides):
    base = {
        "ok": True,
        "vss_present": True,
        "vss_start": 3,
        "swprv_present": True,
        "swprv_start": 3,
        "system_restore_disable_sr": None,
        "policy_disable_sr": None,
        "policy_disable_config": None,
        "winre_reagent_present": True,
        "winre_wim_present": False,
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_recovery_readiness_clean_and_risky_states():
    clean = recovery_readiness_audit.scan_recovery_readiness(snapshot=_recovery_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok"
    assert clean["vss_start_label"] == "手动" and clean["swprv_start_label"] == "手动"
    assert clean["winre_present"] is True and clean["system_restore_label"] == "未配置禁用"
    assert clean["findings"] == [] and clean["finding_count"] == 0

    risky = recovery_readiness_audit.scan_recovery_readiness(snapshot=_recovery_snapshot(
        vss_start=4, swprv_present=False, swprv_start=None,
        system_restore_disable_sr=1, policy_disable_sr=1,
        policy_disable_config=1, winre_reagent_present=False, winre_wim_present=False,
    ))
    assert risky["ok"] is True and risky["status"] == "ok"  # 都是低关注加固提示
    codes = [f["code"] for f in risky["findings"]]
    assert codes.count("vss_service_disabled") == 1
    assert codes.count("swprv_service_missing") == 1
    assert codes.count("system_restore_disabled") == 1  # 多来源合并为一条
    assert codes.count("system_restore_config_disabled") == 1
    assert codes.count("winre_not_detected") == 1
    assert risky["low_count"] == 5 and risky["system_restore_label"] == "已禁用"
    disabled = next(f for f in risky["findings"] if f["code"] == "system_restore_disabled")
    assert "策略 DisableSR" in disabled["detail"]

    invalid = recovery_readiness_audit.scan_recovery_readiness(snapshot=_recovery_snapshot(
        vss_start=8, swprv_start=7, system_restore_disable_sr="bad", policy_disable_config=2))
    codes = {f["code"] for f in invalid["findings"]}
    assert {"vss_start_invalid", "swprv_start_invalid", "system_restore_value_invalid"} <= codes
    assert invalid["status"] == "ok"


def test_recovery_readiness_errors_and_warnings():
    res = recovery_readiness_audit.scan_recovery_readiness(snapshot=_recovery_snapshot(warnings=["w"]))
    assert res["warnings"] == ["w"]
    failed = recovery_readiness_audit.scan_recovery_readiness(collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert failed["ok"] is False and "拒绝访问" in failed["error"]
    boom = recovery_readiness_audit.scan_recovery_readiness(
        collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = recovery_readiness_audit.scan_recovery_readiness(collector=lambda: [])
    assert bad["ok"] is False and "格式无效" in bad["error"]
    assert "不调用 vssadmin" in recovery_readiness_audit.scan_recovery_readiness(
        snapshot=_recovery_snapshot())["note"]


# ------------------------------------------------------------------ 既有缺陷修复
def test_local_accounts_risky_user_beyond_display_cap_is_still_detected():
    many = [{"name": f"u{i}", "sid": f"S-1-5-21-1-{1000 + i}", "enabled": True,
             "password_required": True} for i in range(204)]
    many.append({"name": "HiddenRisk", "sid": "S-1-5-21-1-9999", "enabled": True,
                 "password_required": False})
    res = local_account_audit.scan_local_accounts(snapshot={
        "ok": True, "users": many, "admin_members": [], "warnings": []})
    assert res["ok"] is True and res["user_count"] == 205
    assert len(res["users"]) == 200 and res["truncated"] is True
    assert res["enabled_count"] == 205
    assert {f["code"] for f in res["findings"]} == {"password_not_required"}
    assert res["findings"][0]["account"] == "HiddenRisk"


class _FakeKey:
    def __init__(self, kind, path):
        self.kind = kind
        self.path = path

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeWinreg:
    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ = 1
    KEY_WOW64_64KEY = 2

    def __init__(self, count):
        self.count = count

    def OpenKey(self, root, subkey, reserved=0, access=0):
        if isinstance(root, _FakeKey):
            if root.kind == "usbstor" and subkey == "Disk&Ven_Acme&Prod_Stick&Rev_1.0":
                return _FakeKey("class", subkey)
            if root.kind == "class" and str(subkey).startswith("S"):
                return _FakeKey("instance", root.path + "\\" + str(subkey))
            raise FileNotFoundError(subkey)
        if subkey == r"SYSTEM\CurrentControlSet\Enum\USBSTOR":
            return _FakeKey("usbstor", subkey)
        raise FileNotFoundError(subkey)

    def EnumKey(self, key, index):
        if key.kind == "usbstor":
            if index == 0:
                return "Disk&Ven_Acme&Prod_Stick&Rev_1.0"
            raise OSError("no more")
        if key.kind == "class":
            if 0 <= index < self.count:
                return f"S{index}"
            raise OSError("no more")
        raise OSError("no more")

    def QueryValueEx(self, key, name):
        if key.kind == "instance" and name == "Service":
            return "disk", 1
        if key.kind == "instance" and name == "FriendlyName":
            return "Acme Stick USB Device", 1
        raise OSError(name)


def test_usb_collection_truncated_flag_boundary(monkeypatch):
    # 50 条实例（恰好上限）不应虚报截断
    monkeypatch.setitem(sys.modules, "winreg", _FakeWinreg(50))
    exactly = usb_storage_audit._collect_registry()
    assert exactly["ok"] is True and len(exactly["devices"]) == 50
    assert exactly["truncated"] is False

    # 51 条实例：第 51 条存在，应标记截断，且保留前 50 条
    monkeypatch.setitem(sys.modules, "winreg", _FakeWinreg(51))
    over = usb_storage_audit._collect_registry()
    assert over["ok"] is True and len(over["devices"]) == 50
    assert over["truncated"] is True


# ------------------------------------------------------------------ 静态接线
def test_new_tools_static_wiring_102():
    server = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite = (ROOT / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (ROOT / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for name in ("tls_security_scan", "print_security_scan", "recovery_readiness_scan"):
        assert f'"{name}"' in server
        assert f"def {name}(" in api
        assert f"def {name}(" in suite
    for checklist in ("tls_security", "print_security", "recovery_readiness"):
        assert f'"id": "{checklist}"' in suite
    for card in ("suite-tls-card", "suite-print-card", "suite-recovery-card"):
        assert card in html and card in clarity
    for func in ("renderTlsSecurity", "scanTlsSecurity", "bindTlsSecurity",
                 "renderPrintSecurity", "scanPrintSecurity", "bindPrintSecurity",
                 "renderRecoveryReadiness", "scanRecoveryReadiness", "bindRecoveryReadiness"):
        assert f"function {func}(" in js
    for elem in ("suite-tls-scan", "suite-print-scan", "suite-recovery-scan"):
        assert elem in html and elem in js
    assert "bindTlsSecurity();" in js
    assert "bindPrintSecurity();" in js
    assert "bindRecoveryReadiness();" in js
    assert "api('tls_security_scan')" in js
    assert "api('print_security_scan')" in js
    assert "api('recovery_readiness_scan')" in js
