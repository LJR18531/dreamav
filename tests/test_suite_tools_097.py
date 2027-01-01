"""0.97 小工具融合与新增：弹窗-通知中心融合、官方更新安装、卸载残留清理。"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from dreamav.guard.popup_guard import PopupGuard
from dreamav.scan import uninstall_leftover, windows_update


# ------------------------------------------------------------------ 弹窗 × 通知中心

def test_popup_notify_emits_event_and_respects_rule_flag(tmp_path: Path) -> None:
    events: list[dict] = []

    def sink(event):
        events.append(event)
        return {"ok": True, "notify": True, "reason": "allowed"}

    guard = PopupGuard(tmp_path / "popup.json", notification_sink=sink)
    rule = guard.add_rule({"process": "AdApp.exe", "notify": True})["rule"]
    windows = [{"hwnd": "0x10", "pid": 10, "process_name": "AdApp.exe", "title": "优惠弹窗", "class_name": "C1"}]
    res = guard.apply_once(confirm=True, windows=windows, hider=lambda h: True)
    assert res["ok"] is True and res["hidden_count"] == 1
    assert res["notification_count"] == 1 and len(events) == 1
    ev = events[0]
    assert ev["type"] == "popup_guard.hidden" and ev["category"] == "popup_guard"
    assert ev["app"] == "AdApp.exe" and ev["severity"] == "info"
    assert ev["title"] == "已隐藏弹窗：AdApp.exe" and "优惠弹窗" in ev["body"]
    assert ev["group_key"] == f"popup_guard:{rule['id']}:adapp.exe"
    assert res["results"][0]["notified"] is True
    assert res["notifications"][0]["notify"] is True

    # 规则关闭通知记录：仍隐藏，但不发事件
    guard.add_rule({"process": "Quiet.exe", "notify": False})
    events.clear()
    res2 = guard.apply_once(confirm=True, windows=[
        {"hwnd": "0x20", "pid": 20, "process_name": "Quiet.exe", "title": "安静弹窗", "class_name": "C2"},
    ], hider=lambda h: True)
    assert res2["ok"] is True and res2["hidden_count"] == 1
    assert events == [] and res2["notification_count"] == 0

    # 通知 sink 抛错不能影响隐藏结果
    def bad_sink(event):
        raise RuntimeError("notification boom")

    guard.set_notification_sink(bad_sink)
    res3 = guard.apply_once(confirm=True, windows=windows, hider=lambda h: True)
    assert res3["ok"] is True and res3["hidden_count"] == 1
    assert res3["notifications"][0]["ok"] is False and "boom" in res3["notifications"][0]["error"]
    assert res3["results"][0]["notified"] is False


def test_popup_rule_notify_persists_and_string_false_is_safe(tmp_path: Path) -> None:
    state = tmp_path / "popup.json"
    guard = PopupGuard(state)
    r = guard.add_rule({"title": "广告", "notify": False})["rule"]
    assert r["notify"] is False
    assert PopupGuard(state).status()["rules"][0]["notify"] is False
    # 非布尔值不按 "false" 字符串误判为关闭，回退默认 True
    r2 = guard.add_rule({"title": "提醒", "notify": "false"})["rule"]
    assert r2["notify"] is True


def test_security_suite_popup_fusion_follows_notification_center_policy(tmp_path: Path) -> None:
    from dreamav.guard.security_suite import SecuritySuite

    suite = SecuritySuite(tmp_path / "suite")
    rule = suite.popup_add_rule({"process": "AdApp.exe", "notify": True})["rule"]
    windows = [{"hwnd": "0x10", "pid": 10, "process_name": "AdApp.exe", "title": "优惠弹窗", "class_name": "C1"}]

    res = suite.popup_guard.apply_once(confirm=True, windows=windows, hider=lambda h: True)
    assert res["ok"] is True and res["notification_count"] == 1
    assert res["notifications"][0]["ok"] is True and res["notifications"][0]["notify"] is True
    items = suite.experience.notifications(include_suppressed=True)["items"]
    assert len(items) == 1 and items[0]["category"] == "popup_guard"
    assert items[0]["app"] == "AdApp.exe" and items[0]["suppressed"] is False
    assert items[0]["title"] == "已隐藏弹窗：AdApp.exe"

    # 在通知中心静音该应用后：事件仍记录/折叠，但不再弹出（supressed=True, reason=muted_app）
    suite.experience.configure_notifications({"muted_apps": ["AdApp.exe"]})
    res2 = suite.popup_guard.apply_once(confirm=True, windows=windows, hider=lambda h: True)
    assert res2["ok"] is True and res2["hidden_count"] == 1
    note = res2["notifications"][0]
    assert note["ok"] is True and note["notify"] is False and note["reason"] == "muted_app"
    item = suite.experience.notifications(include_suppressed=True)["items"][0]
    assert item["suppressed"] is True and item["reason"] == "muted_app"

    # 静默分类 popup_guard 同样生效（用另一条规则避开折叠）
    suite.experience.configure_notifications({"muted_apps": [], "suppressed_categories": ["popup_guard"]})
    suite.popup_add_rule({"process": "Other.exe", "notify": True})
    res3 = suite.popup_guard.apply_once(confirm=True, windows=[
        {"hwnd": "0x30", "pid": 30, "process_name": "Other.exe", "title": "推荐弹窗", "class_name": "C3"},
    ], hider=lambda h: True)
    assert res3["notifications"][0]["notify"] is False
    assert res3["notifications"][0]["reason"] == "suppressed_category"
    # R0/rule id 未因测试改变
    assert rule["id"].startswith("pop_")


# ------------------------------------------------------------------ 官方更新

class _Runner:
    def __init__(self, response):
        self.response = response
        self.calls: list[tuple[list[str], float]] = []

    def __call__(self, command, timeout):
        self.calls.append((list(command), float(timeout)))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def test_windows_update_version_match_info() -> None:
    info = windows_update.version_match_info({
        "product_name": "Windows 11 Pro", "display_version": "26H2",
        "build": "27000", "ubr": "1234", "build_full": "27000.1234",
    })
    assert info["match_key"].endswith("|" + info["architecture"])
    assert info["match_key"].startswith("27000.1234|")
    assert "Windows 11 Pro" in info["match_text"] and "26H2" in info["match_text"]
    assert "Build 27000.1234" in info["match_text"]
    assert info["architecture"] in ("x64", "x86", "ARM64", "IA64", "unknown")


def test_scan_official_updates_command_normalization_and_errors() -> None:
    uid1 = "11111111-2222-3333-4444-555555555555"
    uid2 = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    payload = {
        "ok": True, "search_result_code": 2,
        "updates": [
            {"update_id": "{" + uid1.upper() + "}", "title": "2027-01 安全更新", "kb": ["kb5031234", "bad"],
             "categories": ["Security Updates", "Security Updates"], "severity": "Critical",
             "size_bytes": 104857600, "reboot_required": True, "is_downloaded": False,
             "eula_accepted": False, "description": "x" * 900},
            {"update_id": uid2, "title": "累积更新", "kb": "KB5099999", "size_bytes": "bad"},
            {"update_id": uid2, "title": "重复项"},
            {"update_id": "not-a-guid", "title": "忽略"},
        ],
    }
    runner = _Runner({"code": 0, "stdout": json.dumps(payload, ensure_ascii=False), "stderr": ""})
    res = windows_update.scan_official_updates(runner=runner, timeout=5)
    assert res["ok"] is True and res["downloaded"] is False
    assert res["official_service_only"] is True and "Windows Update" in res["source"]
    assert res["official_catalog_url"] == "https://www.catalog.update.microsoft.com/"
    assert res["total"] == 2 and len(res["updates"]) == 2
    first, second = res["updates"]
    assert first["update_id"] == uid1 and first["kb"] == ["KB5031234"]
    assert first["categories"] == ["Security Updates"] and first["severity"] == "Critical"
    assert first["size_text"] == "100 MB" and first["reboot_required"] is True
    assert len(first["description"]) == 500
    assert second["kb"] == ["KB5099999"] and second["size_bytes"] == 0
    cmd, timeout = runner.calls[0]
    assert cmd[0].lower().endswith(r"windowspowershell\v1.0\powershell.exe")
    assert "-NoProfile" in cmd and "-NonInteractive" in cmd and "-Command" in cmd
    script = cmd[-1]
    assert "Microsoft.Update.Session" in script and "ServerSelection = 2" in script
    assert "IsInstalled=0 and IsHidden=0 and Type='Software'" in script
    assert timeout == 15.0  # 下限

    # 空输出 / 非法 JSON / 进程非零
    bad = windows_update.scan_official_updates(runner=_Runner({"code": 1, "stdout": "boom", "stderr": "err"}))
    assert bad["ok"] is False and bad["updates"] == [] and bad["stage"] == "parse"
    # 官方返回 ok=false
    err = windows_update.scan_official_updates(runner=_Runner({
        "code": 0, "stdout": json.dumps({"ok": False, "stage": "search", "error": "WU service disabled"}),
    }))
    assert err["ok"] is False and "WU service disabled" in err["error"] and err["stage"] == "search"
    # 超时 / 异常 / 非 Windows 均由函数吸收
    timed = windows_update.scan_official_updates(runner=_Runner({"code": -1, "stdout": "", "timed_out": True}))
    assert timed["ok"] is False and timed["stage"] == "timeout"
    exc = windows_update.scan_official_updates(runner=_Runner(RuntimeError("runner boom")))
    assert exc["ok"] is False and "runner boom" in exc["error"] and exc["stage"] == "runner"
    # 带前置噪声行的 JSON 仍能解析
    noisy = _Runner({"code": 0, "stdout": "WARNING: something\n" + json.dumps(payload), "stderr": ""})
    assert windows_update.scan_official_updates(runner=noisy)["ok"] is True


def test_install_official_updates_validation_confirm_and_success() -> None:
    uid = "11111111-2222-3333-4444-555555555555"
    for bad in (None, [], "", "not-a-guid", [123], ["11111111-2222-3333-4444-555555555555", "bad"]):
        res = windows_update.install_official_updates(bad, confirm=True)
        assert res["ok"] is False and res["executed"] is False and res["stage"] == "validate"
    too_many = [f"{i:08x}-2222-3333-4444-555555555555" for i in range(51)]
    assert "最多" in windows_update.install_official_updates(too_many, confirm=True)["error"]

    runner = _Runner({"code": 0, "stdout": "{}", "stderr": ""})
    for not_confirmed in (False, "true", 1, None):
        res = windows_update.install_official_updates([uid], confirm=not_confirmed, runner=runner)
        assert res["ok"] is False and res["executed"] is False
        assert res["confirmation_required"] is True and res["update_ids"] == [uid]
        assert runner.calls == []

    out = {
        "ok": True, "stage": "install", "install_result_code": 2, "download_result_code": 2,
        "partial": False, "reboot_required": True,
        "results": [
            {"update_id": "{" + uid.upper() + "}", "title": "安全更新", "result_code": 2, "reboot_required": True},
            {"update_id": "invalid", "title": "忽略", "result_code": 2},
        ],
    }
    good = _Runner({"code": 0, "stdout": json.dumps(out, ensure_ascii=False), "stderr": ""})
    res = windows_update.install_official_updates([uid, "{" + uid + "}"], confirm=True, runner=good, timeout=99999)
    assert res["ok"] is True and res["executed"] is True
    assert res["update_ids"] == [uid]  # 去重
    assert res["results"] == [{"update_id": uid, "title": "安全更新", "result_code": 2,
                               "succeeded": True, "succeeded_with_errors": False,
                               "failed": False, "reboot_required": True}]
    assert res["reboot_required"] is True and "不会自动重启" in res["note"]
    assert "需要重启" in res["message"]
    cmd, timeout = good.calls[0]
    script = cmd[-1]
    assert "Microsoft.Update.Session" in script and "ServerSelection = 2" in script
    assert f"$ids = @('{uid}')" in script and "Download()" in script and "Install()" in script
    assert "AcceptEula()" in script and "http://" not in script and "https://" not in script
    assert timeout == 7200.0


def test_install_official_updates_failure_partial_timeout_and_parse() -> None:
    uid = "11111111-2222-3333-4444-555555555555"
    # 部分成功
    partial = _Runner({"code": 0, "stdout": json.dumps({
        "ok": False, "partial": True, "stage": "install", "install_result_code": 3,
        "reboot_required": True, "results": [
            {"update_id": uid, "title": "更新A", "result_code": 2},
            {"update_id": "22222222-2222-3333-4444-555555555555", "title": "更新B", "result_code": 4},
        ]})})
    res = windows_update.install_official_updates([uid], confirm=True, runner=partial)
    assert res["ok"] is False and res["executed"] is True and res["partial"] is True
    assert res["install_result_code"] == 3 and len(res["results"]) == 2
    assert res["results"][1]["failed"] is True and "部分" in res["error"]

    # 官方匹配不到 / 下载失败
    stage_err = _Runner({"code": 0, "stdout": json.dumps({
        "ok": False, "stage": "match", "error": "未找到所选更新"})})
    res = windows_update.install_official_updates([uid], confirm=True, runner=stage_err)
    assert res["ok"] is False and res["stage"] == "match" and "未找到" in res["error"]

    # 超时 / 异常 / 非零退出非 JSON
    timed = windows_update.install_official_updates([uid], confirm=True, runner=_Runner({"code": -1, "timed_out": True}))
    assert timed["ok"] is False and timed["timed_out"] is True and timed["stage"] == "timeout"
    exc = windows_update.install_official_updates([uid], confirm=True, runner=_Runner(RuntimeError("boom")))
    assert exc["ok"] is False and exc["executed"] is True and "boom" in exc["error"]
    parse = windows_update.install_official_updates([uid], confirm=True, runner=_Runner({"code": 1, "stdout": "x", "stderr": "e"}))
    assert parse["ok"] is False and parse["stage"] == "parse" and "无法解析" in parse["error"]


def test_system_update_static_wiring() -> None:
    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    for name in ("system_update_scan",):
        assert f'"{name}"' in server
    for name in ("system_update_install", "uninstall_leftover_scan", "uninstall_leftover_clean"):
        assert f'"{name}"' in server
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for eid in ("suite-sysrepair-update-scan", "suite-sysrepair-update-install",
                "suite-sysrepair-updates", "suite-popup-notify", "suite-leftover-card",
                "suite-leftover-scan", "suite-leftover-clean", "suite-leftover-list"):
        assert f'id="{eid}"' in html
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    for token in ("system_update_scan", "system_update_install", "uninstall_leftover_scan",
                  "uninstall_leftover_clean", "suite-popup-notify", "refreshNotifications()"):
        assert token in js
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    assert "suite-leftover-card" in clarity


# ------------------------------------------------------------------ 卸载残留清理

def _stale_entry(subkey: str = "OldApp", **values):
    base = {"DisplayName": "旧软件", "DisplayVersion": "1.0", "InstallLocation": r"C:\Missing\OldApp",
            "UninstallString": r"C:\Missing\OldApp\unins000.exe"}
    base.update(values)
    return {"hive": "HKLM64", "subkey": subkey, "values": base}


def test_uninstall_analyze_entry_rules() -> None:
    exists = lambda p: p == r"C:\Exists" or p.startswith("C:\\Exists\\")
    # 安装目录和卸载程序都不存在 → 残留可清理
    a = uninstall_leftover.analyze_entry(_stale_entry(), path_exists=exists)
    assert a["stale"] is True and a["removable"] is True and a["incomplete"] is False
    assert a["key_id"] == "HKLM64:OldApp" and len(a["reasons"]) == 2
    # 未加引号带空格的卸载路径必须完整解析，不误判
    b = uninstall_leftover.analyze_entry(_stale_entry(
        InstallLocation=r"C:\Program Files\Good App",
        UninstallString=r"C:\Program Files\Good App\unins000.exe /S"), path_exists=exists)
    assert b["stale"] is True  # InstallLocation 不存在
    c = uninstall_leftover.analyze_entry(_stale_entry(
        InstallLocation=r"C:\Exists",
        UninstallString=r"C:\Exists\unins000.exe /S"), path_exists=exists)
    assert c["stale"] is False and c["incomplete"] is False  # 不误报
    # msiexec 不校验路径
    d = uninstall_leftover.analyze_entry(_stale_entry(
        InstallLocation=r"C:\Exists", UninstallString="MsiExec.exe /I{ABC}"), path_exists=exists)
    assert d["stale"] is False
    # 没有目录也没有卸载命令 → 无法判定，不提供清理
    e = uninstall_leftover.analyze_entry({"hive": "HKLM64", "subkey": "NoInfo", "values": {
        "DisplayName": "无路径项"}}, path_exists=exists)
    assert e["stale"] is False and e["incomplete"] is True and e["removable"] is False
    # 系统组件 / 更新 / 带 ParentKeyName 跳过
    for vals in ({"DisplayName": "组件", "SystemComponent": 1},
                 {"DisplayName": "KB1", "ReleaseType": "Hotfix"},
                 {"DisplayName": "子项", "ParentKeyName": "Parent", "InstallLocation": r"C:\Missing"}):
        s = uninstall_leftover.analyze_entry({"hive": "HKLM64", "subkey": "Sys", "values": vals},
                                             path_exists=exists)
        assert s.get("skipped") is True
    # 非法 key 跳过
    bad = uninstall_leftover.analyze_entry({"hive": "HKLM64", "subkey": r"Bad\Key", "values": {
        "DisplayName": "x", "InstallLocation": r"C:\Missing"}}, path_exists=exists)
    assert bad.get("skipped") is True


def test_uninstall_scan_and_clean_confirm_backup_and_delete(tmp_path: Path) -> None:
    exists = lambda p: p == r"C:\Exists" or p.startswith("C:\\Exists\\")
    entries = [
        _stale_entry(),
        _stale_entry(subkey="NewApp", DisplayName="新软件", InstallLocation=r"C:\Exists",
                     UninstallString=r"C:\Exists\unins.exe"),
        _stale_entry(subkey="Unknown", DisplayName="无法判定", InstallLocation="", UninstallString=""),
        _stale_entry(subkey="SysComp", DisplayName="系统组件", SystemComponent=1),
    ]
    scan = uninstall_leftover.scan_uninstall_leftovers(entries=entries, path_exists=exists)
    assert scan["ok"] is True and scan["stale_count"] == 1 and scan["checked_count"] == 3
    assert scan["incomplete_count"] == 1
    assert scan["stale"][0]["key_id"] == "HKLM64:OldApp"

    # 确认门控与参数校验
    calls: list = []
    deleter = lambda *a: calls.append(a)
    for not_confirmed in (False, "true", 1, None):
        res = uninstall_leftover.clean_uninstall_leftovers(
            ["HKLM64:OldApp"], confirm=not_confirmed, entries=entries,
            backup_dir=tmp_path, deleter=deleter, path_exists=exists)
        assert res["confirmation_required"] is True and res["executed"] is False and calls == []
    assert uninstall_leftover.clean_uninstall_leftovers([], confirm=True)["ok"] is False
    for bad_key in ("HKLM64:..", r"HKLM64:Bad\Key", "BAD:Key", "HKLM64:", 123):
        res = uninstall_leftover.clean_uninstall_leftovers([bad_key], confirm=True, entries=entries,
                                                           backup_dir=tmp_path, deleter=deleter)
        assert res["ok"] is False and calls == []
    assert "备份目录" in uninstall_leftover.clean_uninstall_leftovers(
        ["HKLM64:OldApp"], confirm=True, entries=entries, deleter=deleter, path_exists=exists)["error"]

    # 混合选择：残留项清理，正常/无法判定被拒绝；只备份已通过复核项
    backup_file = tmp_path / "backup.json"
    res = uninstall_leftover.clean_uninstall_leftovers(
        ["HKLM64:OldApp", "HKLM64:OldApp", "HKCU32:Missing"], confirm=True, entries=entries,
        backup_dir=backup_file, deleter=deleter, path_exists=exists)
    assert res["ok"] is True and res["executed"] is True and res["removed_count"] == 1
    assert res["removed"][0]["key_id"] == "HKLM64:OldApp"
    assert len(res["rejected"]) == 1 and "不存在" in res["rejected"][0]["error"]
    assert calls == [("HKLM64", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "OldApp")]
    assert res["backup_path"] == str(backup_file)
    saved = json.loads(backup_file.read_text(encoding="utf-8"))
    assert saved["version"] == 1 and len(saved["items"]) == 1
    assert saved["items"][0]["key_id"] == "HKLM64:OldApp"
    assert saved["items"][0]["values"]["DisplayName"] == "旧软件"

    # 无法判定/正常项即使被传入也拒绝清理
    calls.clear()
    for key in ("HKLM64:NotStale", "HKLM64:Unknown"):
        entries2 = [
            {"hive": "HKLM64", "subkey": "NotStale", "values": {
                "DisplayName": "正常", "InstallLocation": r"C:\Exists"}},
            {"hive": "HKLM64", "subkey": "Unknown", "values": {"DisplayName": "未知"}},
        ]
        res2 = uninstall_leftover.clean_uninstall_leftovers(
            [key], confirm=True, entries=entries2, backup_dir=tmp_path / f"{key}.json",
            deleter=deleter, path_exists=exists)
        assert res2["ok"] is False and res2["executed"] is False and calls == []
        assert "拒绝" in res2["rejected"][0]["error"]


def test_uninstall_clean_backup_failure_and_delete_failure(tmp_path: Path) -> None:
    exists = lambda p: p == r"C:\Exists" or p.startswith("C:\\Exists\\")
    entries = [_stale_entry()]
    # 备份目录被普通文件占用 → 写备份失败，必须中止且不删键
    blocked = tmp_path / "blocked"
    blocked.write_text("not a dir", encoding="utf-8")
    calls: list = []
    res = uninstall_leftover.clean_uninstall_leftovers(
        ["HKLM64:OldApp"], confirm=True, entries=entries, backup_dir=blocked / "sub",
        deleter=lambda *a: calls.append(a), path_exists=exists)
    assert res["ok"] is False and res["executed"] is False and "写入备份失败" in res["error"]
    assert calls == []

    # 删除失败如实记录
    def boom(*a):
        raise PermissionError("denied")

    res = uninstall_leftover.clean_uninstall_leftovers(
        ["HKLM64:OldApp"], confirm=True, entries=entries, backup_dir=tmp_path / "b2",
        deleter=boom, path_exists=exists)
    assert res["ok"] is False and res["executed"] is True
    assert res["removed_count"] == 0 and res["failed_count"] == 1
    assert "PermissionError" in res["failed"][0]["error"]
    assert Path(res["backup_path"]).is_file()

    # 清理时重新读取注册表（reader 注入）也能识别残留
    seen: list = []
    res = uninstall_leftover.clean_uninstall_leftovers(
        ["HKCU64:OldHKCU"], confirm=True, entries=None, backup_dir=tmp_path / "b3",
        reader=lambda hive, sub: {"hive": hive, "subkey": sub, "values": {
            "DisplayName": "HKCU软件", "InstallLocation": r"C:\Missing"}},
        deleter=lambda *a: seen.append(a), path_exists=exists)
    assert res["ok"] is True and res["removed_count"] == 1
    assert seen == [("HKCU64", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "OldHKCU")]
