"""0.98 新增小工具与既有小工具回归：端口暴露面体检、蓝屏与崩溃诊断、垃圾与临时文件清理。"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from dreamav.scan import crash_doctor, junk_cleaner, port_exposure


# ------------------------------------------------------------------ 监听端口与暴露面

def test_parse_netstat_output_and_scope() -> None:
    sample = """
活动连接

  协议  本地地址          外部地址        状态           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234
  TCP    127.0.0.1:8080         0.0.0.0:0              LISTENING       2222
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::1]:9000            [::]:0                 LISTENING       3333
  TCP    192.168.1.10:5000       192.168.1.20:443       ESTABLISHED     4444
  UDP    0.0.0.0:5353           *:*                                    5555
  UDP    [::]:11211             *:*                                    6666
  UDP    127.0.0.1:5353         *:*                                    5555
"""
    rows = port_exposure.parse_netstat_output(sample)
    keys = {(r["proto"], r["local_address"], r["local_port"], r["pid"]) for r in rows}
    assert ("tcp", "0.0.0.0", 135, 1234) in keys
    assert ("tcp", "127.0.0.1", 8080, 2222) in keys
    assert ("tcp", "::", 445, 4) in keys
    assert ("tcp", "::1", 9000, 3333) in keys
    assert ("udp", "0.0.0.0", 5353, 5555) in keys
    assert ("udp", "::", 11211, 6666) in keys
    assert ("udp", "127.0.0.1", 5353, 5555) in keys
    # ESTABLISHED 不是监听项
    assert not any(r["local_port"] == 5000 for r in rows)
    assert len(rows) == 7


def test_analyze_listeners_findings_and_false_positive_guards(tmp_path: Path) -> None:
    temp_dir = tmp_path / "Temp"
    temp_dir.mkdir()
    temp_file = temp_dir / "helper.exe"
    temp_file.write_bytes(b"MZ")
    # 仅用于路径判定（不要求实际存在）：模拟 Program Files 下的正常程序
    normal_exe = r"C:\Program Files\Agent\agent.exe"

    def resolver(pid: int) -> str:
        if pid == 999:
            return str(temp_file)
        if pid == 888:
            return normal_exe
        return ""

    raw = [
        {"proto": "tcp", "local_address": "127.0.0.1", "local_port": 445, "pid": 888},
        {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 135, "pid": 888},
        {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 135, "pid": 888},  # duplicate
        {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 23, "pid": 999},
        {"proto": "udp", "local_address": "::", "local_port": 11211, "pid": 888},
        {"proto": "tcp", "local_address": "192.168.1.10", "local_port": 3389, "pid": 777},
        {"proto": "tcp", "local_address": "bad", "local_port": 0, "pid": 1},
        {"proto": "icmp", "local_address": "0.0.0.0", "local_port": 1, "pid": 1},
    ]
    res = port_exposure.analyze_listeners(raw, path_resolver=resolver)
    assert res["ok"] is True
    assert res["listener_count"] == 5 and res["exposed_count"] == 4 and res["loopback_count"] == 1
    assert res["status"] == "warn"
    assert res["high_count"] == 3 and res["medium_count"] == 2
    findings = res["findings"]
    codes = [(f["code"], f["port"], f["severity"]) for f in findings]
    # 仅回环的 445 不产生端口建议/用户可写告警
    assert not any(f["port"] == 445 and f["pid"] == 888 for f in findings)
    assert ("exposed_port", 135, "medium") in codes
    assert ("exposed_port", 23, "high") in codes
    assert ("exposed_port", 11211, "high") in codes
    assert ("exposed_port", 3389, "medium") in codes
    assert ("user_writable_listener", 23, "high") in codes
    # 普通 ProgramData 路径不作为用户可写告警；路径不可读不猜测为恶意
    assert not any(f["code"] == "user_writable_listener" and f["port"] in (135, 11211) for f in findings)
    assert not any(f["pid"] == 777 and f["code"] == "user_writable_listener" for f in findings)
    # 第一条应为对外监听
    assert res["listeners"][0]["exposed"] is True
    assert res["listeners"][-1]["exposed"] is False
    # 同名端口多地址/多协议不误合并
    assert len({(f["code"], f["proto"], f["port"], f["pid"]) for f in findings}) == len(findings)


def test_scan_port_exposure_collector_errors() -> None:
    res = port_exposure.scan_port_exposure(listeners=[
        {"proto": "udp", "local_address": "0.0.0.0", "local_port": 5353, "pid": 4,
         "process_name": "System", "executable_path": ""},
    ])
    assert res["ok"] is True and res["listener_count"] == 1 and res["findings"] == []

    def bad_collector():
        raise RuntimeError("netstat failed")

    err = port_exposure.scan_port_exposure(collector=bad_collector)
    assert err["ok"] is False and "netstat failed" in err["error"]
    assert err["listeners"] == [] and err["findings"] == []
    err2 = port_exposure.scan_port_exposure(collector=lambda: {"ok": False, "error": "拒绝访问"})
    assert err2["ok"] is False and "拒绝访问" in err2["error"]
    ok_collector = port_exposure.scan_port_exposure(collector=lambda: {
        "ok": True, "listeners": [{"proto": "tcp", "local_address": "127.0.0.1",
                                   "local_port": 9999, "pid": 1}],
    })
    assert ok_collector["ok"] is True and ok_collector["listener_count"] == 1
    # Windows 默认系统服务（System/svchost 的 135/139/445）降级为提示级，不制造告警噪声
    sys_res = port_exposure.analyze_listeners([
        {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 445, "pid": 4,
         "process_name": "System"},
        {"proto": "tcp", "local_address": "0.0.0.0", "local_port": 5985, "pid": 4,
         "process_name": "System"},
    ], path_resolver=lambda pid: "")
    sev = {(f["port"], f["severity"]) for f in sys_res["findings"]}
    assert ("445", "low") in {(str(p), s) for p, s in sev}
    assert ("5985", "medium") in {(str(p), s) for p, s in sev}
    assert sys_res["low_count"] == 1 and sys_res["medium_count"] == 1
    assert sys_res["status"] == "warn"


# ------------------------------------------------------------------ 蓝屏与崩溃诊断

def test_bugcheck_code_extraction_and_description() -> None:
    assert crash_doctor.extract_bugcheck_code("BugCheck 0x000000D1 (0x0000000000000002)") == "0x000000D1"
    assert crash_doctor.extract_bugcheck_code("停止代码: 0x133") == "0x00000133"
    assert crash_doctor.extract_bugcheck_code("错误检查 0x0000007E") == "0x0000007E"
    assert crash_doctor.extract_bugcheck_code("发生错误 0x00000050 之后") == "0x00000050"
    assert crash_doctor.extract_bugcheck_code("普通地址 0x12345678") == ""
    assert crash_doctor.extract_bugcheck_code("") == ""
    known = crash_doctor.describe_bugcheck("0xd1")
    assert known["code"] == "0x000000D1" and known["name"] == "DRIVER_IRQL_NOT_LESS_OR_EQUAL"
    assert "驱动" in known["meaning"] and known["advice"]
    unknown = crash_doctor.describe_bugcheck("0x0000ABCD")
    assert unknown["code"] == "0x0000ABCD" and unknown["name"] == "未收录的停止代码"


def test_scan_crash_diagnostics_dumps_events_and_partial_errors(tmp_path: Path) -> None:
    dumps_dir = tmp_path / "Minidump"
    dumps_dir.mkdir()
    old_dump = dumps_dir / "010127-01.dmp"
    old_dump.write_bytes(b"MDMP" + b"\x00" * 120)
    os.utime(old_dump, (1_700_000_000, 1_700_000_000))
    new_dump = dumps_dir / "010227-02.dmp"
    new_dump.write_bytes(b"MDMP" + b"\x01" * 60)
    os.utime(new_dump, (1_750_000_000, 1_750_000_000))
    (dumps_dir / "notes.txt").write_text("ignore", encoding="utf-8")
    sub = dumps_dir / "nested"
    sub.mkdir()
    (sub / "ignored.dmp").write_bytes(b"MDMP")

    events = [
        {"id": 1001, "time": "2027-01-01T10:00:00+08:00",
         "provider": "Microsoft-Windows-WER-SystemErrorReporting",
         "message": "计算机在重新启动后从检查错误中恢复。BugCheck 0x000000D1 (0x2, 0x0)"},
        {"id": 41, "time": "2027-01-01T09:59:00+08:00",
         "provider": "Microsoft-Windows-Kernel-Power", "message": "系统已重新启动，但未先正常关机。"},
        {"id": 1001, "time": "2027-01-01T08:00:00+08:00",
         "provider": "Windows Error Reporting", "message": "故障存储段不可用，未生成报告。"},
        {"id": 7, "time": "2027-01-01T07:00:00+08:00", "provider": "Disk", "message": "坏块"},
        {"id": "bad", "message": "invalid"},
    ]
    res = crash_doctor.scan_crash_diagnostics(dump_dirs=[("系统 Minidump", str(dumps_dir))],
                                               event_runner=lambda: events, days=30, limit=1)
    assert res["ok"] is True and res["status"] == "warn"
    assert res["dump_count"] == 2 and res["dumps_returned"] == 1
    assert res["dumps"][0]["name"] == "010227-02.dmp" and res["dumps"][0]["size"] == 64
    assert res["event_count"] == 2
    codes = res["bugcheck_codes"]
    assert len(codes) == 1 and codes[0]["code"] == "0x000000D1" and codes[0]["occurrences"] == 1
    assert res["latest_event_time"] == "2027-01-01T10:00:00+08:00"
    assert any("正常关机" in e["title"] for e in res["events"])
    assert res["event_log_error"] == ""

    # 事件日志失败不应隐藏转储结果
    def boom():
        raise RuntimeError("event log access denied")

    partial = crash_doctor.scan_crash_diagnostics(dump_dirs=[str(dumps_dir)], event_runner=boom)
    assert partial["ok"] is True and partial["dump_count"] == 2
    assert "event log access denied" in partial["event_log_error"]
    assert partial["warnings"] and partial["status"] == "warn"
    err_dict = crash_doctor.scan_crash_diagnostics(dump_dirs=[str(dumps_dir)],
                                                    event_runner=lambda: {"ok": False, "error": "WMI disabled"})
    assert "WMI disabled" in err_dict["event_log_error"]
    bad = crash_doctor.scan_crash_diagnostics(dump_dirs="not-a-list")
    assert bad["ok"] is False and bad["dumps"] == []
    # 空目录正常返回 ok，不把不存在目录当作错误
    clean = crash_doctor.scan_crash_diagnostics(dump_dirs=[str(tmp_path / "missing")],
                                                 event_runner=lambda: [])
    assert clean["ok"] is True and clean["status"] == "ok" and clean["dump_count"] == 0


# ------------------------------------------------------------------ 垃圾与临时文件清理

def _make_file(path: Path, size: int, mtime: float) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    os.utime(path, (mtime, mtime))
    return path


def test_scan_junk_allowlist_age_dedupe_and_truncation(tmp_path: Path, monkeypatch) -> None:
    now = 2_000_000_000.0
    root = tmp_path / "user_temp"
    old_file = _make_file(root / "old.log", 100, now - 48 * 3600)
    old_nested = _make_file(root / "sub" / "nested.tmp", 300, now - 30 * 3600)
    fresh = _make_file(root / "fresh.tmp", 50, now - 3600)
    crash_root = tmp_path / "crash"
    old_dmp = _make_file(crash_root / "old.dmp", 200, now - 30 * 3600)
    old_txt = _make_file(crash_root / "old.txt", 10, now - 30 * 3600)
    fresh_dmp = _make_file(crash_root / "fresh.dmp", 40, now - 60)
    roots = [
        {"id": "user_temp", "label": "用户临时", "path": str(root), "min_age_hours": 24, "exts": []},
        {"id": "crash", "label": "崩溃转储", "path": str(crash_root), "min_age_hours": 24, "exts": [".dmp"]},
        {"id": "dup", "label": "重复根", "path": str(root), "min_age_hours": 24},
        {"id": "bad", "label": "相对路径", "path": "relative/path", "min_age_hours": 24},
    ]
    res = junk_cleaner.scan_junk(roots=roots, now=now)
    assert res["ok"] is True
    names = {i["name"] for i in res["items"]}
    assert names == {"old.log", "nested.tmp", "old.dmp"}
    assert fresh.name not in names and old_txt.name not in names and fresh_dmp.name not in names
    assert res["total_count"] == 3 and res["total_size"] == 600
    assert res["items"][0]["name"] == "nested.tmp"  # 按大小降序
    assert len(res["roots"]) == 2  # 重复/相对根被忽略
    assert res["truncated"] is False

    # 展示上限截断标记与 all-or-nothing 上限
    monkeypatch.setattr(junk_cleaner, "_MAX_LIST_ITEMS", 1)
    capped = junk_cleaner.scan_junk(roots=roots, now=now)
    assert capped["total_count"] == 3 and capped["item_count"] == 1 and capped["truncated"] is True
    assert junk_cleaner.scan_junk(roots=[])["ok"] is False


def test_clean_junk_confirmation_validation_and_success(tmp_path: Path) -> None:
    now = 2_000_000_000.0
    root = tmp_path / "user_temp"
    old1 = _make_file(root / "old1.tmp", 100, now - 48 * 3600)
    old2 = _make_file(root / "sub" / "old2.tmp", 250, now - 48 * 3600)
    fresh = _make_file(root / "fresh.tmp", 10, now - 60)
    outside = _make_file(tmp_path / "outside.tmp", 10, now - 48 * 3600)
    roots = [{"id": "user_temp", "label": "用户临时", "path": str(root), "min_age_hours": 24, "exts": []}]
    backup_dir = tmp_path / "backup"

    # 参数校验
    assert junk_cleaner.clean_junk("not-a-list", confirm=True)["ok"] is False
    assert junk_cleaner.clean_junk([], confirm=True)["ok"] is False
    assert junk_cleaner.clean_junk(["relative.tmp"], confirm=True)["ok"] is False
    assert junk_cleaner.clean_junk(["C:\\bad\x00.tmp"], confirm=True)["ok"] is False
    too_many = [str(root / f"x{i}.tmp") for i in range(201)]
    assert "最多" in junk_cleaner.clean_junk(too_many, confirm=True)["error"]
    # 确认门控：非严格 True 均拒绝，且不得创建备份目录/删除文件
    for value in (False, "true", 1, None):
        res = junk_cleaner.clean_junk([str(old1)], confirm=value, roots=roots, backup_dir=backup_dir, now=now)
        assert res["ok"] is False and res["executed"] is False
        assert res["confirmation_required"] is True
        assert old1.exists() and not backup_dir.exists()
    # 白名单外 / 较新 / 根目录自身 / 缺失备份目录均拒绝
    mix = junk_cleaner.clean_junk([str(outside), str(fresh), str(root)], confirm=True,
                                 roots=roots, backup_dir=backup_dir, now=now)
    assert mix["ok"] is False and mix["executed"] is False
    assert {r["path"] for r in mix["rejected"]} == {str(outside), str(fresh), str(root)}
    assert old1.exists() and old2.exists() and outside.exists()
    no_backup = junk_cleaner.clean_junk([str(old1)], confirm=True, roots=roots, backup_dir=None, now=now)
    assert no_backup["ok"] is False and "缺少" in no_backup["error"] and old1.exists()

    # 成功清理：只删除所选旧文件、保留目录、写入清单且不存内容
    res = junk_cleaner.clean_junk([str(old1), str(old2), str(old2)], confirm=True,
                                  roots=roots, backup_dir=backup_dir, now=now)
    assert res["ok"] is True and res["executed"] is True
    assert res["removed_count"] == 2 and res["failed_count"] == 0 and res["skipped_count"] == 0
    assert res["freed_bytes"] == 350 and res["freed_size_text"] == "350 B"
    assert not old1.exists() and not old2.exists()
    assert old2.parent.exists()  # 不删除目录
    assert fresh.exists() and outside.exists()
    manifest = Path(res["backup_path"])
    assert manifest.exists() and manifest.parent == backup_dir
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    assert len(payload["items"]) == 2
    assert {i["name"] for i in payload["items"]} == {"old1.tmp", "old2.tmp"}
    assert "content" not in payload and "data" not in payload
    assert "不保留文件内容" in payload["note"]


def test_clean_junk_backup_failure_deletion_failure_and_stem_checks(tmp_path: Path) -> None:
    now = 2_000_000_000.0
    root = tmp_path / "user_temp"
    old = _make_file(root / "old.tmp", 64, now - 48 * 3600)
    roots = [{"id": "user_temp", "label": "用户临时", "path": str(root), "min_age_hours": 24, "exts": []}]

    # 备份目录父路径是文件 → 写清单失败 → 中止且不删除
    blocker = tmp_path / "blocker.txt"
    blocker.write_text("x", encoding="utf-8")
    res = junk_cleaner.clean_junk([str(old)], confirm=True, roots=roots,
                                  backup_dir=blocker / "sub", now=now)
    assert res["ok"] is False and res["executed"] is False and "写入清理清单失败" in res["error"]
    assert old.exists()

    # 删除失败逐项记录，列表不中断
    backup = tmp_path / "backup"
    def deny(path: str) -> None:
        raise PermissionError("locked by test")

    res2 = junk_cleaner.clean_junk([str(old)], confirm=True, roots=roots, backup_dir=backup,
                                   now=now, unlink_fn=deny)
    assert res2["ok"] is False and res2["executed"] is True
    assert res2["removed_count"] == 0 and res2["failed_count"] == 1
    assert res2["failed"][0]["path"] == str(old) and "locked" in res2["failed"][0]["error"]
    assert old.exists()

    # 扫描时属于允许扩展名，但清理时二次复核扩展名不匹配会被拒绝
    crash_root = tmp_path / "crash"
    txt = _make_file(crash_root / "old.txt", 20, now - 48 * 3600)
    crash_roots = [{"id": "crash", "path": str(crash_root), "min_age_hours": 24, "exts": [".dmp"]}]
    res3 = junk_cleaner.clean_junk([str(txt)], confirm=True, roots=crash_roots,
                                   backup_dir=backup, now=now)
    assert res3["ok"] is False and res3["rejected"][0]["path"] == str(txt)
    assert "扩展名" in res3["rejected"][0]["error"] and txt.exists()


# ------------------------------------------------------------------ 既有小工具回归修复

def test_uninstall_leftover_false_positive_guards() -> None:
    from dreamav.scan import uninstall_leftover

    exists = lambda p: p == r"C:\Exists" or p.startswith("C:\\Exists\\")

    def entry(**values):
        base = {"DisplayName": "某软件", "InstallLocation": r"C:\Missing\App",
                "UninstallString": r"C:\Missing\App\unins000.exe"}
        base.update(values)
        return {"hive": "HKLM64", "subkey": "App", "values": base}

    # 安装目录缺失但卸载程序仍存在：用户可通过系统卸载，不应作为残留删除
    a = uninstall_leftover.analyze_entry(entry(
        InstallLocation=r"C:\Missing\App", UninstallString=r"C:\Exists\App\unins000.exe"),
        path_exists=exists)
    assert a["stale"] is False and a["removable"] is False and a["incomplete"] is True
    assert "卸载程序文件仍存在" in a["reasons"][0]
    # 安装目录仍在但卸载程序登记路径失效：文件尚未清理，不作为残留删除
    b = uninstall_leftover.analyze_entry(entry(
        InstallLocation=r"C:\Exists\App", UninstallString=r"C:\Missing\App\unins000.exe"),
        path_exists=exists)
    assert b["stale"] is False and b["removable"] is False and b["incomplete"] is True
    # MSI 卸载由 Windows Installer 管理，即使 InstallLocation 不存在也不应清理登记
    c = uninstall_leftover.analyze_entry(entry(
        InstallLocation=r"C:\Missing\App", UninstallString="MsiExec.exe /X{ABCDEF01-2345-6789-ABCD-EF0123456789}"),
        path_exists=exists)
    assert c["stale"] is False and c["removable"] is False and c["incomplete"] is True
    assert "Windows Installer" in c["reasons"][0]
    # 安装目录与卸载程序均缺失，或仅登记缺失目录且无卸载命令：仍识别为可清理残留
    d = uninstall_leftover.analyze_entry(entry(), path_exists=exists)
    assert d["stale"] is True and d["removable"] is True and len(d["reasons"]) == 2
    e = uninstall_leftover.analyze_entry(entry(UninstallString=""), path_exists=exists)
    assert e["stale"] is True and e["removable"] is True


def test_popup_guard_storage_failure_rolls_back_and_failed_sink_not_counted(tmp_path: Path, monkeypatch) -> None:
    from dreamav.guard.popup_guard import PopupGuard

    state = tmp_path / "popup.json"
    guard = PopupGuard(state)
    assert guard.add_rule({"process": "Ad.exe"})["ok"] is True
    rule_id = guard.rules()[0]["id"]
    original_save = guard._save

    def broken_save() -> None:
        raise OSError("disk full")

    monkeypatch.setattr(guard, "_save", broken_save)
    failed_add = guard.add_rule({"process": "Other.exe"})
    assert failed_add["ok"] is False and "保存弹窗规则失败" in failed_add["error"]
    assert failed_add["status"]["rule_count"] == 1
    failed_toggle = guard.toggle_rule(rule_id, False)
    assert failed_toggle["ok"] is False and guard.status()["enabled_rule_count"] == 1
    failed_remove = guard.remove_rule(rule_id)
    assert failed_remove["ok"] is False and guard.status()["rule_count"] == 1
    failed_clear = guard.clear_rules()
    assert failed_clear["ok"] is False and guard.status()["rule_count"] == 1
    # 磁盘恢复后继续正常工作且持久化内容一致
    monkeypatch.setattr(guard, "_save", original_save)
    assert guard.add_rule({"process": "Third.exe"})["ok"] is True
    assert PopupGuard(state).status()["rule_count"] == 2

    # notification sink 抛错不能算作已送达通知
    guard.set_notification_sink(lambda event: (_ for _ in ()).throw(RuntimeError("sink boom")))
    res = guard.apply_once(confirm=True, windows=[
        {"hwnd": "0x1", "pid": 1, "process_name": "Ad.exe", "title": "弹窗", "class_name": "C"},
    ], hider=lambda h: True)
    assert res["ok"] is True and res["hidden_count"] == 1
    assert res["notification_count"] == 0 and res["notification_attempts"] == 1
    assert res["notifications"][0]["ok"] is False and res["results"][0]["notified"] is False


# ------------------------------------------------------------------ 静态接线

def test_new_tools_static_wiring() -> None:
    root = Path(__file__).resolve().parents[1]
    server = (root / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    for name in ('"port_exposure_scan"', '"crash_doctor_scan"', '"junk_cleaner_scan"',
                 '"junk_cleaner_clean"'):
        assert name in server
    html = (root / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    for eid in ("suite-ports-card", "suite-ports-scan", "suite-ports-pill",
                "suite-ports-summary", "suite-ports-list",
                "suite-crash-card", "suite-crash-scan", "suite-crash-pill",
                "suite-crash-summary", "suite-crash-list",
                "suite-junk-card", "suite-junk-scan", "suite-junk-clean",
                "suite-junk-pill", "suite-junk-summary", "suite-junk-list"):
        assert f'id="{eid}"' in html
    js = (root / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    for fn in ("scanPortExposure", "renderPortExposure", "scanCrashDoctor",
               "renderCrashDoctor", "scanJunk", "renderJunk", "bindJunk",
               "bindPortExposure", "bindCrashDoctor"):
        assert fn in js
    clarity = (root / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for eid in ("'suite-ports-card'", "'suite-crash-card'", "'suite-junk-card'"):
        assert eid in clarity
    suite = (root / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    for cid in ('"port_exposure"', '"crash_doctor"', '"junk_cleaner"'):
        assert cid in suite
    api = (root / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    for fn in ("def port_exposure_scan", "def crash_doctor_scan",
               "def junk_cleaner_scan", "def junk_cleaner_clean"):
        assert fn in api
