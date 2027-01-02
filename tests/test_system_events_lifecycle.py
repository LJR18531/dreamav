"""系统事件生命周期日志与规则编辑后端回归。"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.guard.audit import AuditLog
from dreamav.guard.lifecycle_monitor import (
    LifecycleMonitor,
    append_guard_event,
    normalize_event,
    record_app_exit,
    record_app_start,
    record_system_event,
)
from dreamav.guard.protection_policies import ExecutionControl, SoftwareInstallGuard
from dreamav.report.log_center import LogCenter, _parse_guard


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_system_event_roundtrip_and_log_center_parse(tmp_path: Path):
    log_path = tmp_path / "logs" / "guard.jsonl"
    event = record_system_event(
        log_path, "process_create", "进程创建：demo.exe（PID 123，父进程 4）",
        pid=123, parent_pid=4, process=r"C:\Tools\demo.exe", path=r"C:\Tools\demo.exe",
        command_line="demo.exe /quiet",
    )
    assert event["_persisted"] is True
    assert event["kind"] == "process"
    assert event["action"] == "process_create"
    assert event["persist"] is True

    records, errors = _parse_guard(log_path.read_text(encoding="utf-8"))
    assert errors == 0 and len(records) == 1
    rec = records[0]
    assert rec["category"] == "进程"
    assert rec["title"].startswith("进程创建：demo.exe")
    assert rec["fields"]["父进程ID"] == "4"
    assert rec["fields"]["命令行"] == "demo.exe /quiet"
    assert "persist" not in rec["fields"]

    center = LogCenter(tmp_path)
    result = center.query(source="guard", lines=100, query="demo.exe")
    assert result["ok"] is True
    assert result["stats"]["matched"] == 1
    assert result["records"][0]["action"] == "process_create"


def test_firewall_event_uses_firewall_category_and_warning_level(tmp_path: Path):
    log_path = tmp_path / "guard.jsonl"
    event = normalize_event(
        "firewall_change", "Windows 防火墙配置变更：专用配置防火墙：已启用 → 已停用",
        profiles="域=启用, 专用=停用", rules_added=2, rules_removed=1,
        added_rules="规则A、规则B", removed_rules="规则C",
    )
    event["verdict"] = "warning"
    append_guard_event(log_path, event)
    records, errors = _parse_guard(log_path.read_text(encoding="utf-8"))
    assert errors == 0
    rec = records[0]
    assert rec["category"] == "防火墙"
    assert rec["level"] == "warn"
    assert rec["fields"]["配置文件"] == "域=启用, 专用=停用"
    assert rec["fields"]["新增规则"] == "2"
    assert rec["fields"]["新增规则名称"] == "规则A、规则B"


def test_app_start_exit_and_abnormal_logs(tmp_path: Path):
    import logging

    logger = logging.getLogger("dreamav.lifecycle")
    old_level = logger.level
    captured: list[logging.LogRecord] = []

    class _Handler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured.append(record)

    handler = _Handler()
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        start = record_app_start("图形界面启动", version="0.37.8", pid=4321)
        exit_ev = record_app_exit("用户通过界面确认退出", version="0.37.8", pid=4321)
        abnormal = record_app_exit("未捕获异常：RuntimeError: boom", abnormal=True, version="0.37.8")
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
    assert start["_persisted"] and exit_ev["_persisted"] and abnormal["_persisted"]
    assert [e["action"] for e in (start, exit_ev, abnormal)] == ["app_start", "app_exit", "app_exit_abnormal"]
    assert [r.levelno for r in captured] == [logging.INFO, logging.INFO, logging.ERROR]
    assert captured[0].getMessage().startswith("程序启动：图形界面启动")
    assert "版本 0.37.8" in captured[0].getMessage()
    assert captured[1].getMessage().startswith("程序退出：用户通过界面确认退出")
    assert captured[2].getMessage().startswith("程序异常退出：未捕获异常")
    # 程序本体启停属于运行日志，不再写入主动防御日志 guard.jsonl
    assert not (tmp_path / "guard.jsonl").exists()


def test_parse_guard_ignores_legacy_app_lifecycle_rows(tmp_path: Path):
    log_path = tmp_path / "guard.jsonl"
    record_system_event(log_path, "app_start", "图形界面启动", pid=4321)
    record_system_event(log_path, "app_exit", "用户通过界面确认退出", pid=4321)
    record_system_event(log_path, "process_create", "进程创建：demo.exe（PID 123）")
    records, errors = _parse_guard(log_path.read_text(encoding="utf-8"))
    assert errors == 0
    assert [rec["action"] for rec in records] == ["process_create"]


def test_audit_log_important_mode_persists_lifecycle(tmp_path: Path):
    log_path = tmp_path / "guard.jsonl"
    audit = AuditLog(log_path, persist_mode="important")
    try:
        audit.emit({"kind": "process", "action": "process_create", "verdict": "info",
                    "detail": "进程创建：a.exe", "persist": True}, persist=True)
        audit.emit({"kind": "process", "action": "observed", "verdict": "clean",
                    "detail": "普通观察"}, persist=True)
    finally:
        audit.close()
    rows = _lines(log_path)
    assert len(rows) == 1
    assert rows[0]["action"] == "process_create"


def test_monitor_process_diff_and_pid_reuse(tmp_path: Path):
    log_path = tmp_path / "guard.jsonl"
    monitor = LifecycleMonitor(tmp_path, log_path)
    snapshots = [
        {100: {"pid": 100, "ppid": 4, "name": "base.exe", "exe": r"C:\base.exe",
               "cmdline": ["base.exe"], "create_time": 1000.0}},
        {100: {"pid": 100, "ppid": 4, "name": "base.exe", "exe": r"C:\base.exe",
               "cmdline": ["base.exe"], "create_time": 1000.0},
         200: {"pid": 200, "ppid": 100, "name": "new.exe", "exe": r"C:\Tools\new.exe",
               "cmdline": ["new.exe", "/x"], "create_time": 2000.0}},
        {100: {"pid": 100, "ppid": 4, "name": "base.exe", "exe": r"C:\base.exe",
               "cmdline": ["base.exe"], "create_time": 1000.0},
         200: {"pid": 200, "ppid": 100, "name": "new.exe", "exe": r"C:\Tools\new.exe",
               "cmdline": ["new.exe", "/x"], "create_time": 2000.0}},
        {200: {"pid": 200, "ppid": 100, "name": "reused.exe", "exe": r"C:\Tools\reused.exe",
               "cmdline": ["reused.exe"], "create_time": 3000.0}},
    ]
    seq = iter(snapshots)
    monitor._snapshot_processes = lambda: next(seq)  # type: ignore[method-assign]
    assert monitor._poll_processes() == 0  # 基线
    assert monitor._poll_processes() == 1
    assert monitor._poll_processes() == 0  # 不重复记录
    assert monitor._poll_processes() == 1  # 同一 PID 新创建时间 / 新进程
    rows = _lines(log_path)
    assert [row["pid"] for row in rows] == [200, 200]
    assert rows[0]["kind"] == "process"
    assert rows[0]["parent_pid"] == 100
    assert rows[0]["command_line"] == "new.exe /x"
    assert "new.exe" in rows[0]["detail"]


def test_monitor_driver_and_firewall_diff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    log_path = tmp_path / "guard.jsonl"
    monitor = LifecycleMonitor(tmp_path, log_path)

    drivers = iter([
        {"disk": {"display_name": "Disk Driver", "state": 4}},
        {"disk": {"display_name": "Disk Driver", "state": 4},
         "evilflt": {"display_name": "Unknown Filter", "state": 4}},
        {"disk": {"display_name": "Disk Driver", "state": 4},
         "evilflt": {"display_name": "Unknown Filter", "state": 4}},
    ])
    monkeypatch.setattr("dreamav.guard.lifecycle_monitor.enumerate_running_drivers",
                        lambda: next(drivers))
    monkeypatch.setattr("dreamav.guard.lifecycle_monitor.driver_image_path",
                        lambda name: rf"\SystemRoot\System32\drivers\{name}.sys")
    assert monitor._poll_drivers() == 0
    assert monitor._poll_drivers() == 1
    assert monitor._poll_drivers() == 0

    fw_base = {
        "profiles": {"域": {"enabled": 1, "inbound": 1, "outbound": 0},
                     "专用": {"enabled": 1, "inbound": 1, "outbound": 0},
                     "公用": {"enabled": 1, "inbound": 1, "outbound": 0}},
        "rules": {"规则A": "aaa", "规则B": "bbb"},
    }
    fw_changed = {
        "profiles": {"域": {"enabled": 1, "inbound": 1, "outbound": 0},
                     "专用": {"enabled": 0, "inbound": 1, "outbound": 0},
                     "公用": {"enabled": 1, "inbound": 1, "outbound": 0}},
        "rules": {"规则A": "aaa2", "规则C": "ccc"},
    }
    snapshots = iter([fw_base, fw_base, fw_changed, fw_changed])
    monkeypatch.setattr("dreamav.guard.lifecycle_monitor.read_firewall_snapshot",
                        lambda: next(snapshots))
    assert monitor._poll_firewall() == 0
    assert monitor._poll_firewall() == 0
    assert monitor._poll_firewall() == 1
    assert monitor._poll_firewall() == 0

    rows = _lines(log_path)
    assert len(rows) == 2
    assert rows[0]["action"] == "driver_load"
    assert rows[0]["service_name"] == "evilflt"
    assert rows[0]["driver_path"].endswith("evilflt.sys")
    assert rows[1]["action"] == "firewall_change"
    assert rows[1]["kind"] == "firewall"
    assert rows[1]["verdict"] == "warning"
    assert rows[1]["rules_added"] == 1 and rows[1]["rules_removed"] == 1
    assert rows[1]["rules_modified"] == 1
    assert "专用配置防火墙：已启用 → 已停用" in rows[1]["detail"]


def test_monitor_start_stop_records_lifecycle(tmp_path: Path):
    monitor = LifecycleMonitor(tmp_path, tmp_path / "guard.jsonl", settings={
        "process_create": False, "driver_load": False, "firewall_change": False,
    })
    res = monitor.start("测试启动")
    assert res["ok"] and res["running"]
    stop = monitor.stop("测试停止")
    assert stop["ok"] and not stop["running"]
    rows = _lines(tmp_path / "guard.jsonl")
    assert [r["action"] for r in rows] == ["monitor_started", "monitor_stopped"]
    assert all(r["kind"] == "system" for r in rows)


def test_install_whitelist_update_and_execution_rule_update(tmp_path: Path):
    guard = SoftwareInstallGuard(tmp_path / "install.json")
    added = guard.add_whitelist(r"*万能安装器*", kind="name", note="旧备注")
    assert added["ok"]
    item_id = added["item"]["id"]
    bad_hash = guard.update_whitelist(item_id, {"kind": "hash", "value": "abc"})
    assert bad_hash["ok"] is False and "SHA-256" in bad_hash["error"]
    digest = "a" * 64
    updated = guard.update_whitelist(item_id, {"kind": "hash", "value": digest.upper(), "note": "新备注"})
    assert updated["ok"] and updated["item"]["kind"] == "hash"
    assert updated["item"]["value"] == digest and updated["item"]["note"] == "新备注"
    assert guard.update_whitelist("missing", {"note": "x"})["ok"] is False
    guard.add_whitelist("other.exe", kind="name")
    dup = guard.update_whitelist(item_id, {"kind": "name", "value": "OTHER.EXE"})
    assert dup["ok"] is False and "重复" in dup["error"]

    exec_ctl = ExecutionControl(tmp_path / "exec.json")
    rule = exec_ctl.add_rule("测试规则", "path", r"C:\Old\a.exe", "block", note="旧")
    assert rule["ok"]
    rid = rule["item"]["id"]
    bad = exec_ctl.update_rule(rid, {"match_type": "sha256", "pattern": "not-a-hash"})
    assert bad["ok"] is False and "64" in bad["error"]
    ok = exec_ctl.update_rule(rid, {"name": "新规则", "match_type": "sha256",
                                    "pattern": "B" * 64, "action": "audit", "note": "新备注"})
    assert ok["ok"]
    item = ok["item"]
    assert item["name"] == "新规则" and item["match_type"] == "sha256"
    assert item["pattern"] == "b" * 64 and item["action"] == "audit" and item["note"] == "新备注"
    assert exec_ctl.update_rule(rid, {"name": "  "})["ok"] is False


def test_webapi_app_lifecycle_records_to_root(tmp_path: Path):
    import logging

    from dreamav.gui_web.api import WebApi

    api = object.__new__(WebApi)
    api.root = str(tmp_path)
    api._exit_reason = ""
    logger = logging.getLogger("dreamav.lifecycle")
    old_level = logger.level
    captured: list[str] = []

    class _Handler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured.append(record.getMessage())

    handler = _Handler()
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        start = api.record_app_start("图形界面启动")
        api._exit_requested = __import__("threading").Event()
        api.request_exit()
        assert api.last_exit_reason() == "用户通过界面确认退出"
        assert api.consume_exit_request() is True
        exit_ev = api.record_app_exit(api.last_exit_reason(), abnormal=False)
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)
    assert start.get("_persisted") is True and exit_ev.get("_persisted") is True
    assert captured[0].startswith("程序启动：图形界面启动")
    assert captured[1].startswith("程序退出：用户通过界面确认退出")
    # 不再写主动防御日志
    assert not (tmp_path / "data" / "logs" / "guard.jsonl").exists()

def test_guard_system_events_configure_toggles_monitor_runtime(tmp_path: Path):
    from dreamav.guard.core import Guard

    opts = {"mode": "monitor", "file": False, "autostart": False, "process": False,
            "registry": False, "services": False, "tasks": False, "browser": False,
            "behavior_rules": False, "adaptive_defense": False}
    guard = Guard(opts, data_dir=str(tmp_path))
    initial = guard.advanced_action("logs", "configure_system_events", {
        "enabled": True, "process_create": False, "driver_load": False, "firewall_change": False,
    })
    assert initial["ok"] is True and initial["settings"]["enabled"] is True
    assert initial["status"]["running"] is False
    try:
        guard._start_lifecycle_monitor("测试启动")
        assert guard.system_events_status()["running"] is True
        stopped = guard.configure_system_events({"enabled": False})
        assert stopped["ok"] is True and stopped["settings"]["enabled"] is False
        assert stopped["status"]["running"] is False
        restarted = guard.advanced_action("logs", "configure_system_events", {"enabled": True})
        assert restarted["ok"] is True and restarted["settings"]["enabled"] is True
        assert restarted["status"]["running"] is False  # 未运行主动防御时只保存配置
        guard._start_lifecycle_monitor("再次启动")
        assert guard.system_events_status()["running"] is True
    finally:
        monitor = getattr(guard, "_lifecycle_monitor", None)
        if monitor is not None:
            monitor.stop("测试清理")


def test_notification_center_desktop_toggle_and_critical_only(tmp_path: Path):
    from dreamav.guard.experience import ExperienceCenter

    exp = ExperienceCenter(tmp_path / "experience.json")
    delivered: list[tuple[str, str, str]] = []
    exp.set_desktop_notifier(lambda title, body, sev: delivered.append((title, body, sev)))
    disabled = exp.configure_notifications({"desktop_notifications": False, "muted_apps": []})
    assert disabled["ok"] and disabled["config"]["desktop_notifications"] is False
    exp.push_notification("严重事件", "内容", severity="critical", critical=True)
    assert delivered == []  # 用户关闭系统消息提示后仅保留通知中心记录
    enabled = exp.configure_notifications({"desktop_notifications": True, "desktop_critical_only": True})
    assert enabled["ok"] and enabled["config"]["desktop_critical_only"] is True
    exp.push_notification("普通提示", "内容", severity="info")
    exp.push_notification("高危拦截", "内容", severity="high")
    assert [row[0] for row in delivered] == ["高危拦截"]
    exp.configure_notifications({"desktop_critical_only": False})
    exp.push_notification("普通提示2", "内容", severity="info")
    assert [row[0] for row in delivered] == ["高危拦截", "普通提示2"]
