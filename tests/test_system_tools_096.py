"""系统修复/补丁巡检与弹窗窗口管控测试（不加载驱动、不执行真实修复命令）。"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from dreamav.guard.popup_guard import PopupGuard, _hide_window
from dreamav.scan import system_repair


# ------------------------------------------------------------------ 系统修复

def test_system_report_healthy_and_fields() -> None:
    now = 1_800_000_000.0
    report = system_repair.system_health_report(
        now=now,
        os_info={"product_name": "Windows 11 Pro", "display_version": "26H2",
                 "build": "27000", "ubr": "1234", "build_full": "27000.1234"},
        pending_reboot=[],
        services={"wuauserv": 3, "TrustedInstaller": 3},
        hotfixes=[{"HotFixID": "KB5099999", "InstalledOn": "2027-01-01"}],
        integrity={"ok": True, "checked": 12, "failed": 0, "missing": 0},
    )
    assert report["ok"] is True and report["status"] == "ok"
    assert report["warnings"] == 0 and report["errors"] == 0
    ids = [c["id"] for c in report["checks"]]
    assert ids == ["os_build", "pending_reboot", "windows_update_service",
                   "trusted_installer_service", "patch_level", "system_files"]
    assert "Build 27000.1234" in report["checks"][0]["summary"]
    assert report["hotfix_count"] == 1
    assert report["latest_hotfix"]["installed_on"] == "2027-01-01"
    actions = {a["id"]: a for a in report["actions"]}
    assert set(actions) == {"sfc_scan", "dism_restorehealth"}
    assert all(a["confirmation_required"] and a["requires_admin"] for a in actions.values())
    assert report["note"].startswith("本工具只读体检")


def test_system_report_warnings_and_error() -> None:
    now = 1_800_000_000.0  # 2027-01-15
    report = system_repair.system_health_report(
        now=now,
        os_info={"product_name": "Windows 10 Pro", "build": "19045", "ubr": ""},
        pending_reboot=[{"source": "cbs_reboot_pending", "label": "组件服务挂起重启"}],
        services={"wuauserv": 4, "TrustedInstaller": 4},
        hotfixes=[{"HotFixID": "KB5000001", "InstalledOn": "2020-01-01"}],
        integrity={"ok": False, "checked": 5, "failed": 1, "missing": 1,
                   "tampered": ["C:\\Windows\\System32\\a.dll"],
                   "missing_paths": ["C:\\Windows\\System32\\b.dll"]},
    )
    by_id = {c["id"]: c for c in report["checks"]}
    assert report["status"] == "error" and report["errors"] == 1
    assert by_id["os_build"]["status"] == "info" and "19045" in by_id["os_build"]["summary"]
    assert by_id["pending_reboot"]["status"] == "warn"
    assert by_id["windows_update_service"]["status"] == "warn" and "已禁用" in by_id["windows_update_service"]["summary"]
    assert by_id["trusted_installer_service"]["status"] == "warn"
    assert by_id["patch_level"]["status"] == "warn" and "超过 120 天" in by_id["patch_level"]["summary"]
    assert by_id["system_files"]["status"] == "error"
    assert "1 个文件缺失" in by_id["system_files"]["summary"]
    assert "a.dll" in by_id["system_files"]["detail"] and "b.dll" in by_id["system_files"]["detail"]
    assert report["warnings"] == 4 and report["errors"] == 1


def test_system_report_hotfix_parsing_and_empty_or_old() -> None:
    now = time.time()
    recent = time.strftime("%Y-%m-%d", time.gmtime(now - 10 * 86400))
    rows = system_repair.parse_hotfix_output(json.dumps([
        {"HotFixID": "KB5000002", "InstalledOn": recent},
        {"HotFixID": "KB5000001", "InstalledOn": "/Date(1577836800000)/"},
        {"HotFixID": "KB5000002", "InstalledOn": recent},  # 重复
    ]))
    assert [r["hotfix_id"] for r in rows] == ["KB5000001", "KB5000002"]
    assert rows[0]["installed_on"] == "2020-01-01"
    assert all(r["installed_ts"] is not None for r in rows)

    # 最新补丁在 120 天内 → ok
    base = dict(now=now, os_info={"build": "27000"}, pending_reboot=[],
                services={"wuauserv": 2, "TrustedInstaller": 3}, integrity={"ok": True, "checked": 1})
    fresh = system_repair.system_health_report(hotfixes=rows, **base)
    assert {c["id"]: c["status"] for c in fresh["checks"]}["patch_level"] == "ok"

    # 无补丁记录 → 警告但不声称缺少具体补丁
    empty = system_repair.system_health_report(hotfixes=[], **base)
    patch = {c["id"]: c for c in empty["checks"]}["patch_level"]
    assert patch["status"] == "warn" and "不表示系统一定未安装补丁" in patch["detail"]

    # 传入错误文本 → 警告
    err = system_repair.system_health_report(hotfixes=None, hotfix_error="读取失败", **base)
    assert {c["id"]: c for c in err["checks"]}["patch_level"]["status"] == "warn"

    # 完整性校验器抛错 → 警告，不让报告接口崩掉
    bad = system_repair.system_health_report(
        now=now, os_info={"build": "27000"}, pending_reboot=[],
        services={"wuauserv": 2, "TrustedInstaller": 3}, hotfixes=rows,
        integrity_checker=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    sf = {c["id"]: c for c in bad["checks"]}["system_files"]
    assert sf["status"] == "warn" and "boom" in sf["summary"]


def test_system_repair_requires_explicit_confirm_and_validates_action() -> None:
    calls: list = []
    runner = lambda *a, **k: calls.append((a, k)) or {"code": 0, "stdout": "", "stderr": ""}
    res = system_repair.repair_system("sfc_scan", runner=runner)
    assert res["ok"] is False and res["executed"] is False and res["confirmation_required"] is True
    assert calls == []
    # 字符串 "true" / 1 不算确认
    assert system_repair.repair_system("sfc_scan", confirm="true", runner=runner)["executed"] is False
    assert system_repair.repair_system("sfc_scan", confirm=1, runner=runner)["executed"] is False
    assert calls == []
    bad = system_repair.repair_system("powershell -enc AAA", confirm=True, runner=runner)
    assert bad["ok"] is False and "不支持" in bad["error"] and calls == []
    assert system_repair.repair_system("renew_dhcp", confirm=True, runner=runner)["ok"] is False


def test_system_repair_runs_fixed_commands_and_handles_results() -> None:
    calls: list = []

    def runner(command, timeout):
        calls.append((command, timeout))
        return {"code": 0, "stdout": "Windows Resource Protection did not find any integrity violations.", "stderr": ""}

    res = system_repair.repair_system("sfc_scan", confirm=True, runner=runner,
                                      system_root=r"D:\WinNT", timeout=99999)
    assert res["ok"] is True and res["executed"] is True and res["returncode"] == 0
    cmd, timeout = calls[0]
    assert cmd == [r"D:\WinNT\System32\sfc.exe", "/scannow"]
    assert timeout == 7200.0  # 上限
    assert "integrity violations" in res["stdout_tail"]
    assert "不会自动重启" in res["note"]

    calls.clear()
    res = system_repair.repair_system("dism_restorehealth", confirm=True, runner=runner, timeout=10)
    cmd, timeout = calls[0]
    assert cmd[1:] == ["/Online", "/Cleanup-Image", "/RestoreHealth"]
    assert cmd[0].lower().endswith(r"windows\system32\dism.exe")
    assert timeout == 30.0  # 下限

    def fail_runner(command, timeout):
        return (1, "out", "Error: 0x800f081f")

    bad = system_repair.repair_system("dism_restorehealth", confirm=True, runner=fail_runner)
    assert bad["ok"] is False and bad["executed"] is True and bad["returncode"] == 1
    assert "0x800f081f" in bad["error"]

    def timeout_runner(command, timeout):
        return {"code": -1, "stdout": "partial", "stderr": "", "timed_out": True, "error": "超时"}

    timed = system_repair.repair_system("sfc_scan", confirm=True, runner=timeout_runner)
    assert timed["ok"] is False and timed["timed_out"] is True and "超时" in timed["error"]
    assert "partial" in timed["stdout_tail"]

    def boom_runner(command, timeout):
        raise RuntimeError("runner boom")

    boom = system_repair.repair_system("sfc_scan", confirm=True, runner=boom_runner)
    assert boom["ok"] is False and boom["executed"] is True and "runner boom" in boom["error"]


def test_system_repair_readonly_registry_helpers_do_not_raise() -> None:
    # 只读 helper 在任意平台都不应抛异常
    info = system_repair.read_os_info()
    assert isinstance(info, dict)
    pending = system_repair.pending_reboot_flags()
    assert isinstance(pending, list)
    assert system_repair.read_service_start("") is None
    assert system_repair.read_service_start("bad\\name") is None
    assert system_repair.repair_command_for("unknown") is None
    assert system_repair.parse_hotfix_output("not json") == []
    assert system_repair.normalize_hotfixes({"HotFixID": "KB1", "InstalledOn": "2026/01/02"})[0]["installed_on"] == "2026-01-02"


# ------------------------------------------------------------------ 弹窗管控

def test_popup_rule_validation_crud_and_persist(tmp_path: Path) -> None:
    state = tmp_path / "popup.json"
    guard = PopupGuard(state)
    assert guard.status()["rule_count"] == 0
    assert guard.add_rule({})["ok"] is False
    assert guard.add_rule({"title": "bad\x00title"})["ok"] is False
    assert guard.add_rule({"title": "x" * 121})["ok"] is False

    r1 = guard.add_rule({"process": r"C:\Apps\Notify.exe", "title": "广告", "enabled": True})
    assert r1["ok"] is True
    assert r1["rule"]["process"] == "Notify.exe" and r1["rule"]["enabled"] is True
    rid = r1["rule"]["id"]

    r2 = guard.add_rule({"class_name": "PopupClass"})
    assert r2["ok"] is True and r2["status"]["rule_count"] == 2

    # 禁用一个规则不影响另一个
    tog = guard.toggle_rule(rid, False)
    assert tog["ok"] is True and tog["rule"]["enabled"] is False
    assert guard.status()["enabled_rule_count"] == 1
    assert guard.toggle_rule("missing", True)["ok"] is False

    # 重新加载后规则仍在（含启用状态）
    guard2 = PopupGuard(state)
    st = guard2.status()
    assert st["rule_count"] == 2 and st["enabled_rule_count"] == 1
    assert {r["id"]: r["enabled"] for r in st["rules"]}[rid] is False

    assert guard2.remove_rule(rid)["ok"] is True
    assert guard2.remove_rule(rid)["ok"] is False
    cleared = guard2.clear_rules()
    assert cleared["ok"] is True and cleared["status"]["rule_count"] == 0
    assert PopupGuard(state).status()["rule_count"] == 0


def test_popup_matching_scan_and_no_side_effect(tmp_path: Path) -> None:
    guard = PopupGuard(tmp_path / "popup.json")
    a = guard.add_rule({"process": "AdApp.exe", "title": "优惠"})["rule"]
    b = guard.add_rule({"title": "每日推荐"})["rule"]
    c = guard.add_rule({"process": "Disabled.exe"})["rule"]
    guard.toggle_rule(c["id"], False)

    windows = [
        {"hwnd": "0x10", "pid": 10, "process_name": "AdApp.exe", "title": "限时优惠活动", "class_name": "C1"},
        {"hwnd": "0x20", "pid": 20, "process_name": "AdApp.exe", "title": "更新说明", "class_name": "C2"},
        {"hwnd": "0x30", "pid": 30, "process_name": "Browser.exe", "title": "每日推荐 - 阅读", "class_name": "C3"},
        {"hwnd": "0x40", "pid": 40, "process_name": "Disabled.exe", "title": "任意", "class_name": "C4"},
        {"hwnd": "0x50", "pid": 50, "process_name": "Other.exe", "title": "普通窗口", "class_name": "C5"},
    ]
    res = guard.scan(windows=windows)
    assert res["ok"] is True and res["window_count"] == 5
    assert res["matched_count"] == 2 and res["matched_rule_count"] == 2
    got = {m["hwnd"]: m["matched_rules"] for m in res["matched"]}
    assert got == {"0x10": [a["id"]], "0x30": [b["id"]]}
    # 规则组合：进程匹配但标题不匹配 → 不命中；同一窗口命中两条则全部列出
    both = guard.add_rule({"title": "优惠"})["rule"]
    res2 = guard.scan(windows=windows)
    got2 = {m["hwnd"]: m["matched_rules"] for m in res2["matched"]}
    assert set(got2["0x10"]) == {a["id"], both["id"]}
    # 扫描绝不隐藏任何窗口
    assert all(isinstance(w.get("hwnd"), str) for w in res["windows"])


def test_popup_apply_confirm_gate_hide_only_matched_and_failure(tmp_path: Path) -> None:
    guard = PopupGuard(tmp_path / "popup.json")
    windows = [
        {"hwnd": "0x10", "pid": 10, "process_name": "AdApp.exe", "title": "优惠弹窗", "class_name": "C1"},
        {"hwnd": "0x20", "pid": 20, "process_name": "Other.exe", "title": "正常窗口", "class_name": "C2"},
    ]
    hides: list = []

    # 无规则：即使 confirm=True 也不执行
    res = guard.apply_once(confirm=True, windows=windows, hider=lambda h: hides.append(h) or True)
    assert res["executed"] is False and res["hidden_count"] == 0 and hides == []

    guard.add_rule({"process": "AdApp.exe"})
    # 未确认：不执行
    res = guard.apply_once(windows=windows, hider=lambda h: hides.append(h) or True)
    assert res["ok"] is False and res["executed"] is False and res["confirmation_required"] is True
    assert hides == []
    assert guard.apply_once(confirm="yes", windows=windows, hider=lambda h: hides.append(h) or True)["executed"] is False

    res = guard.apply_once(confirm=True, windows=windows, hider=lambda h: hides.append(h) or True)
    assert res["ok"] is True and res["executed"] is True and res["hidden_count"] == 1
    assert hides == ["0x10"]  # 只隐藏命中窗口，未处理 Other.exe
    assert res["results"][0]["title"] == "优惠弹窗"
    assert "未结束任何进程" in res["message"]

    def fail_hide(hwnd):
        return False

    res = guard.apply_once(confirm=True, windows=windows, hider=fail_hide)
    assert res["ok"] is False and res["hidden_count"] == 0 and res["failed_count"] == 1

    def boom_hide(hwnd):
        raise RuntimeError("hide boom")

    res = guard.apply_once(confirm=True, windows=windows, hider=boom_hide)
    assert res["ok"] is False and res["failed_count"] == 1


def test_popup_enumerate_and_hide_helpers_are_safe_readonly() -> None:
    # Windows 上 EnumWindows 只读枚举；任何环境下都不应抛异常
    wins = __import__("dreamav.guard.popup_guard", fromlist=["enumerate_windows"]).enumerate_windows(limit=8)
    assert isinstance(wins, list)
    for w in wins:
        assert {"hwnd", "pid", "process_name", "title", "class_name"} <= set(w)
    # _hide_window 对无效句柄只返回 False，不会影响真实窗口
    assert _hide_window("0x0") is False
    assert _hide_window(0) is False


def test_ui_and_server_wiring_static() -> None:
    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    for name in ("popup_guard_add_rule", "popup_guard_apply", "popup_guard_clear_rules",
                 "system_repair_execute"):
        assert f'"{name}"' in server
    for name in ("popup_guard_status", "popup_guard_scan", "system_repair_report"):
        assert f'"{name}"' in server
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for elem_id in ("suite-sysrepair-card", "suite-sysrepair-run", "suite-sysrepair-sfc",
                    "suite-sysrepair-dism", "suite-popup-card", "suite-popup-add",
                    "suite-popup-scan", "suite-popup-apply", "suite-popup-rules",
                    "suite-popup-windows"):
        assert f'id="{elem_id}"' in html
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    for token in ("system_repair_report", "system_repair_execute", "popup_guard_apply",
                  "popup_guard_add_rule", "bindSystemRepair", "bindPopup"):
        assert token in js
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    assert "suite-sysrepair-card" in clarity and "suite-popup-card" in clarity
