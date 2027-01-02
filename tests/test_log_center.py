"""日志中心：多源解析、筛选、导出、清空与日志生命周期回归。"""
from __future__ import annotations

import json
import logging
import logging.handlers
import time
from datetime import datetime
from pathlib import Path

from dreamav.guard.audit import AuditLog
from dreamav.gui_web.api import WebApi
from dreamav.report.log_center import LogCenter
from dreamav.report.security_log import SecurityEvent, SecurityLog


def _ts(text: str) -> float:
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").timestamp()


def _wait(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    return None


def _security_block(index: int, stamp: str, category: str, function: str, subject: str,
                    result: str, details: dict[str, str], width: int = 80) -> str:
    lines = [f"【{index}】{stamp},{category},{function},{subject}，{result}", ""]
    lines.extend(f"{key}：{value}" for key, value in details.items())
    lines.append("")
    lines.append(">" * width)
    return "\n".join(lines)


def _seed_logs(root: Path) -> None:
    logs = root / "data" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "dreamav.log").write_text(
        "2026-12-26 09:00:00 INFO [dreamav.webui] 界面已就绪\n"
        "2026-12-26 09:01:00 WARNING [dreamav.scan] 扫描目标不存在\n"
        "2026-12-26 09:02:00 ERROR [dreamav.webui] 读取配置失败\n"
        "Traceback (most recent call last):\n"
        "  File \"app.py\", line 1, in <module>\n"
        "RuntimeError: boom\n",
        encoding="utf-8",
    )
    blocks = [
        _security_block(1, "2026-12-26 09:00:00", "病毒防护", "文件监控",
                        "evil.exe 触犯恶意文件防护规则", "已隔离",
                        {"检测名": "Trojan.Win32", "进程ID": "4321",
                         "操作进程": r"C:\Temp\evil.exe", "文件路径": r"C:\Temp\evil.exe"}),
        _security_block(2, "2026-12-26 09:05:00", "系统防护", "服务防护",
                        "更新服务 修改系统配置", "已允许", {"服务名": "wuauserv"}),
    ]
    (logs / "security.log").write_text("\n".join(blocks), encoding="utf-8")
    guard_rows = [
        {"kind": "file", "action": "blocked", "path": r"C:\Temp\evil.exe",
         "verdict": "malicious", "detail": "阻止可疑文件写入", "mode": "active",
         "rule": "ransomware.burst", "pid": 4321, "process": "evil.exe",
         "ts": _ts("2026-12-26 09:00:00"), "time": "2026-12-26 09:00:00"},
        {"kind": "system", "action": "started", "path": "", "verdict": "info",
         "detail": "主动防御已启动", "mode": "monitor",
         "ts": _ts("2026-12-26 09:01:40"), "time": "2026-12-26 09:01:40"},
    ]
    (logs / "guard.jsonl").write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in guard_rows) + "\nnot-json\n",
        encoding="utf-8",
    )
    old_scan = logs / "gui_scan_20261225_100000_000.jsonl"
    new_scan = logs / "gui_scan_20261226_091500_123.jsonl"
    old_scan.write_text(json.dumps({
        "ts": _ts("2026-12-25 10:00:00"), "path": r"C:\old\old.bin", "verdict": "clean",
        "score": 0.01, "sha256": "a" * 64, "size": 10, "cached": False, "reasons": [],
    }, ensure_ascii=False) + "\n", encoding="utf-8")
    new_rows = [
        {"ts": _ts("2026-12-26 09:15:00"), "path": r"C:\Temp\evil.exe", "verdict": "malicious",
         "score": 0.97, "sha256": "b" * 64, "size": 1234, "cached": False,
         "reasons": ["高启发", "签名可疑"]},
        {"ts": _ts("2026-12-26 09:15:01"), "path": r"C:\Temp\good.dll", "verdict": "clean",
         "score": 0.02, "sha256": "c" * 64, "size": 88, "cached": True, "reasons": []},
    ]
    new_scan.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in new_rows) + "\n",
                        encoding="utf-8")
    import os
    os.utime(old_scan, (_ts("2026-12-25 10:00:00"), _ts("2026-12-25 10:00:00")))
    os.utime(new_scan, (_ts("2026-12-26 09:15:00"), _ts("2026-12-26 09:15:00")))
    ops_dir = root / "data" / "ops"
    ops_dir.mkdir(parents=True, exist_ok=True)
    ops_rows = [
        {"ts": _ts("2026-12-26 09:20:00"), "time": "2026-12-26 09:20:00", "category": "quarantine",
         "action": "clean", "ok": True, "detail": "清理隔离区文件", "extra": {"count": 2}},
        {"ts": _ts("2026-12-26 09:21:00"), "time": "2026-12-26 09:21:00", "category": "config_restore",
         "action": "restore", "ok": False, "detail": "@恢复配置失败", "extra": {}},
    ]
    (ops_dir / "audit.jsonl").write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in ops_rows) + "\n", encoding="utf-8")
    net_rows = [
        {"ts": _ts("2026-12-26 09:30:00"), "action": "apply", "reason": "阻止外联",
         "ok": True, "wfp_removed": False, "mode": "blocked", "wfp_rules": 3},
        {"ts": _ts("2026-12-26 09:31:00"), "action": "disable", "reason": "恢复网络",
         "ok": True, "wfp_removed": True, "mode": "normal", "wfp_rules": 0},
    ]
    (logs / "network_control_audit.jsonl").write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in net_rows) + "\n", encoding="utf-8")


def test_log_center_parses_all_sources_and_scan_batches(tmp_path: Path) -> None:
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    assert center.validate_source("security") == "security"
    assert center.validate_source("../etc") == ""

    security = center.query("security", 50)
    assert security["ok"] and security["stats"]["matched"] == 2
    assert security["records"][0]["level"] == "error"
    assert security["records"][1]["level"] == "info"
    assert security["records"][0]["process"] == r"C:\Temp\evil.exe"
    assert security["records"][0]["pid"] == 4321
    assert security["records"][0]["fields"]["检测名"] == "Trojan.Win32"

    guard = center.query("guard", 50)
    assert guard["ok"] and guard["stats"]["matched"] == 2
    assert guard["stats"]["parse_errors"] == 1
    assert guard["records"][0]["level"] == "error"
    assert guard["records"][0]["category"] == "文件"
    assert guard["records"][0]["rule"] == "ransomware.burst"
    assert guard["records"][0]["fields"]["判定"] == "malicious"

    app = center.query("app", 50)
    assert app["ok"] and app["stats"]["matched"] == 3
    assert [row["level"] for row in app["records"]] == ["info", "warn", "error"]
    assert "RuntimeError: boom" in app["records"][2]["detail"]
    assert set(app["records"][2]["fields"].keys()) >= {"模块"}

    scan = center.query("scan", 50)
    assert scan["ok"] and scan["scan_file"] == "gui_scan_20261226_091500_123.jsonl"
    assert [row["name"] for row in scan["scan_files"]] == [
        "gui_scan_20261226_091500_123.jsonl", "gui_scan_20261225_100000_000.jsonl"]
    assert all(row["label"] for row in scan["scan_files"])
    assert scan["stats"]["matched"] == 2
    assert scan["records"][0]["level"] == "error"
    assert scan["records"][0]["fields"]["判定"] == "恶意"
    old_scan = center.query("scan", 50, scan_file="../../gui_scan_20261225_100000_000.jsonl")
    assert old_scan["scan_file"] == "gui_scan_20261225_100000_000.jsonl"
    bad_scan = center.query("scan", 50, scan_file="..\\..\\secret.jsonl")
    assert bad_scan["ok"] and bad_scan["scan_file"] == "gui_scan_20261226_091500_123.jsonl"

    ops = center.query("ops", 50)
    assert ops["ok"] and ops["stats"]["matched"] == 2
    assert ops["records"][1]["level"] == "error"
    assert ops["records"][0]["category"] == "隔离区"

    network = center.query("network", 50)
    assert network["ok"] and network["stats"]["matched"] == 2
    assert network["records"][0]["action"] == "apply"
    assert network["records"][0]["fields"]["WFP规则数"] == "3"

    keys = [row["key"] for row in security["sources"]]
    assert keys == ["security", "guard", "app", "scan", "ops", "network"]
    assert all(row["available"] for row in security["sources"])
    assert center.query("unknown", 50)["ok"] is False


def test_log_center_filters_tokens_level_time_and_rev(tmp_path: Path) -> None:
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")

    hit = center.query("security", 50, query="EVIL trojan")
    assert hit["stats"]["matched"] == 1
    assert hit["records"][0]["title"].startswith("evil.exe")
    assert set(hit["tokens"]) == {"evil", "trojan"}
    assert center.query("security", 50, query="evil nope")["stats"]["matched"] == 0

    errors = center.query("security", 50, level="error")
    assert errors["stats"]["matched"] == 1
    assert errors["stats"]["by_level"]["error"] == 1
    assert errors["stats"]["by_level"]["info"] == 1
    category = center.query("security", 50, category="病毒防护 / 文件监控")
    assert category["stats"]["matched"] == 1
    assert len(category["categories"]) == 2

    since = _ts("2026-12-26 09:03:00")
    before = _ts("2026-12-26 09:06:00")
    windowed = center.query("security", 50, since=since, before=before)
    assert windowed["stats"]["matched"] == 1
    assert windowed["records"][0]["category"] == "系统防护 / 服务防护"

    app = center.query("app", 50)
    rev = app["rev"]
    assert rev.startswith("dreamav.log:")
    unchanged = center.query("app", 50, rev=rev)
    assert unchanged["ok"] and unchanged["changed"] is False
    assert unchanged["records"] == [] and unchanged["stats"] == {"unchanged": True}
    with (tmp_path / "data" / "logs" / "dreamav.log").open("a", encoding="utf-8") as handle:
        handle.write("2026-12-26 09:10:00 INFO [dreamav.guard] 新事件\n")
    changed = center.query("app", 50, rev=rev)
    assert changed["changed"] is True and changed["stats"]["matched"] == 4

    clamped = center.query("app", 1)
    assert clamped["stats"]["max_lines"] == 20
    assert center.query("app", 999999)["stats"]["max_lines"] == 5000


def test_log_center_export_formats_and_csv_guard(tmp_path: Path) -> None:
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    txt = center.export("security", 50, query="evil", fmt="txt")
    assert txt["ok"] and txt["count"] == 1 and Path(txt["path"]).is_file()
    raw_txt = Path(txt["path"]).read_bytes()
    assert raw_txt.startswith(b"\xef\xbb\xbf")
    text = raw_txt.decode("utf-8-sig")
    assert "DreamAV 日志导出" in text and "evil.exe" in text

    js = center.export("guard", 50, fmt="json")
    assert js["ok"] and js["count"] == 2
    doc = json.loads(Path(js["path"]).read_text(encoding="utf-8"))
    assert doc["source"] == "guard" and doc["filter"]["lines"] == 50
    assert len(doc["records"]) == 2

    csv_res = center.export("ops", 50, fmt="csv")
    assert csv_res["ok"] and csv_res["count"] == 2
    csv_path = Path(csv_res["path"])
    csv_bytes = csv_path.read_bytes()
    assert csv_bytes.startswith(b"\xef\xbb\xbf")
    csv_text = csv_bytes.decode("utf-8-sig")
    assert "time,level,category,title,detail" in csv_text
    assert "'@恢复配置失败" in csv_text

    again = center.export("ops", 50, fmt="csv")
    assert again["ok"] and again["path"] != csv_res["path"]
    assert center.export("app", 50, fmt="docx")["ok"] is False
    assert center.export("nope", 50, fmt="txt")["ok"] is False


def test_log_center_clear_paths_and_scan_batch(tmp_path: Path) -> None:
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    logs = tmp_path / "data" / "logs"
    backup = logs / "dreamav.log.1"
    backup.write_text("old-backup" * 20, encoding="utf-8")
    keep = logs / "dreamav.log.keep"
    keep.write_text("do-not-delete", encoding="utf-8")

    app_clear = center.clear("app")
    assert app_clear["ok"] and app_clear["freed"] > 0
    assert (logs / "dreamav.log").stat().st_size == 0
    assert not backup.exists()
    assert keep.exists() and keep.read_text(encoding="utf-8") == "do-not-delete"
    assert center.query("app", 50)["stats"]["matched"] == 0

    guard_clear = center.clear("guard")
    assert guard_clear["ok"]
    assert (logs / "guard.jsonl").stat().st_size == 0

    ops_clear = center.clear("ops")
    assert ops_clear["ok"]
    assert (tmp_path / "data" / "ops" / "audit.jsonl").stat().st_size == 0

    net_clear = center.clear("network")
    assert net_clear["ok"]
    assert (logs / "network_control_audit.jsonl").stat().st_size == 0

    scan_files = [f["name"] for f in center.query("scan", 50)["scan_files"]]
    assert len(scan_files) == 2
    first_clear = center.clear("scan", scan_file=scan_files[0])
    assert first_clear["ok"] and first_clear["removed"] == scan_files[0]
    remaining = [f["name"] for f in center.query("scan", 50)["scan_files"]]
    assert remaining == [scan_files[1]]
    second_clear = center.clear("scan")
    assert second_clear["ok"] and second_clear["removed"] == scan_files[1]
    assert center.query("scan", 50)["scan_files"] == []
    assert center.clear("unknown")["ok"] is False


def test_security_log_clear_does_not_resurrect_old_text(tmp_path: Path) -> None:
    path = tmp_path / "security.log"
    log = SecurityLog(path, max_bytes=400)
    log.append(SecurityEvent(subject="old-event", action="触犯规则", result="已记录",
                             details={"检测名": "OldThreat"}))
    log.flush()
    assert path.read_text(encoding="utf-8")
    backup = path.with_suffix(path.suffix + ".1")
    backup.write_bytes(b"x" * 128)
    freed = log.clear()
    assert freed > 0
    assert path.stat().st_size == 0 and backup.stat().st_size == 0
    assert log._buffer == [] and log._existing_text == "" and log._index == 0
    log.append(SecurityEvent(subject="new-event", action="触犯规则", result="已隔离",
                             details={"检测名": "NewThreat"}))
    log.flush()
    text = path.read_text(encoding="utf-8")
    assert "new-event" in text and "NewThreat" in text
    assert "old-event" not in text and "OldThreat" not in text
    assert "old-event" not in log.export(limit=10)


def test_guard_audit_clear_persisted_keeps_writer_alive(tmp_path: Path) -> None:
    path = tmp_path / "guard.jsonl"
    audit = AuditLog(path, persist_mode="all", queue_size=128)
    audit.emit({"kind": "file", "action": "blocked", "verdict": "malicious", "detail": "old-event"})
    assert _wait(lambda: audit.status()["log_lines"] == 1 and audit.status()["log_pending"] == 0)
    backup = path.with_suffix(path.suffix + ".1")
    backup.write_text("{}\n" * 40, encoding="utf-8")
    freed = audit.clear_persisted()
    assert freed > 0 and path.stat().st_size == 0 and backup.stat().st_size == 0
    audit.emit({"kind": "file", "action": "blocked", "verdict": "malicious", "detail": "new-event"})
    assert _wait(lambda: audit.status()["log_lines"] == 1 and audit.status()["log_pending"] == 0)
    lines = [json.loads(row) for row in path.read_text(encoding="utf-8").splitlines() if row.strip()]
    assert [row["detail"] for row in lines] == ["new-event"]
    audit.close()
    assert path.read_text(encoding="utf-8").count("new-event") == 1


def test_logging_setup_clear_rotating_handler_and_tail(tmp_path: Path) -> None:
    from dreamav import logging_setup

    path = tmp_path / "dreamav.log"
    logger = logging.getLogger(logging_setup.LOGGER_NAME)
    handler = logging.handlers.RotatingFileHandler(path, maxBytes=4096, backupCount=2, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    old_level = logger.level
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        handler.stream.write("old-line-1\nold-line-2\n")
        handler.flush()
        backup = tmp_path / "dreamav.log.1"
        backup.write_text("backup-content" * 30, encoding="utf-8")
        keep = tmp_path / "dreamav.log.keep"
        keep.write_text("keep", encoding="utf-8")
        freed = logging_setup.clear_log_file(path)
        assert freed > 0
        assert path.stat().st_size == 0
        assert not backup.exists() and keep.exists()
        handler.stream.write("after-clear\n")
        handler.flush()
        assert path.read_text(encoding="utf-8") == "after-clear\n"
    finally:
        logger.removeHandler(handler)
        handler.close()
        logger.setLevel(old_level)

    plain = tmp_path / "plain.log"
    plain.write_text("a" * 50, encoding="utf-8")
    (tmp_path / "plain.log.2").write_text("b" * 25, encoding="utf-8")
    (tmp_path / "plain.log.other").write_text("keep", encoding="utf-8")
    freed = logging_setup.clear_log_file(plain)
    assert freed >= 75
    assert plain.stat().st_size == 0
    assert not (tmp_path / "plain.log.2").exists()
    assert (tmp_path / "plain.log.other").exists()

    tail_path = tmp_path / "tail.log"
    lines = [f"{index:05d} " + ("x" * 80) for index in range(1200)]
    tail_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    assert logging_setup.tail(tail_path, 5) == [line + "\n" for line in lines[-5:]]
    assert logging_setup.tail(tail_path, 700) == [line + "\n" for line in lines[-700:]]
    assert logging_setup.tail(tmp_path / "missing.log", 5) == []


def test_webapi_log_endpoints_search_and_whitelist(tmp_path: Path) -> None:
    from dreamav.gui_web import server as web_server

    _seed_logs(tmp_path)
    api = WebApi(project_root=tmp_path)
    queried = api.log_query("security", 50, "evil", "", "", 0, 0, "", "")
    assert queried["ok"] and queried["stats"]["matched"] == 1
    exported = api.log_export("ops", 50, "", "", "", 0, 0, "", "json")
    assert exported["ok"] and exported["count"] == 2
    export_path = Path(exported["path"])
    assert export_path.is_file()
    assert (tmp_path / "data" / "reports" / "log_exports") in export_path.parents

    settings = api.log_settings()
    assert settings["ok"] is True and settings["max_total_mb"] == 128
    assert api.set_log_settings(0)["ok"] is False
    updated = api.set_log_settings(4)
    assert updated["ok"] is True and updated["max_total_mb"] == 4
    assert api.log_settings()["max_total_mb"] == 4

    search = api.global_search("evil.exe", 32)
    assert search["ok"] is True
    log_hits = [item for item in search["results"] if item.get("action") == "log"]
    assert log_hits, search
    assert log_hits[0]["group"] == "日志" and log_hits[0]["type"] == "log"
    assert log_hits[0]["payload"]["source"] in {"security", "guard", "scan"}
    assert log_hits[0]["payload"]["query"] == "evil.exe"

    cleared_all = api.clear_log("all")
    assert cleared_all["ok"] is True and cleared_all["cleared"]
    assert api.log_query("security", 50)["stats"]["matched"] == 0

    cleared = api.clear_log("app")
    assert cleared["ok"] is True
    assert api.log_query("app", 50)["stats"]["matched"] == 0
    assert api.clear_log("unknown")["ok"] is False

    assert "log_query" in web_server._ALLOWED and "log_export" in web_server._ALLOWED
    assert "log_tail" in web_server._ALLOWED
    assert "log_settings" in web_server._ALLOWED
    assert "set_log_settings" in web_server._ALLOWED
    assert "clear_log" in web_server._ACCESS_PROTECTED
    assert "set_log_settings" in web_server._ACCESS_PROTECTED


def test_rust_jsonl_query_matches_python_reference(tmp_path: Path, monkeypatch) -> None:
    """Rust 快路径与 Python 参考解析在四类 JSONL 日志上保持同语义。"""
    import pytest

    from dreamav import rust_core
    import dreamav.report.log_center as log_center

    if not rust_core.available():
        pytest.skip("Rust 核心未构建")
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    cases = [
        ("guard", {"lines": 50}),
        ("scan", {"lines": 50}),
        ("ops", {"lines": 50}),
        ("network", {"lines": 50}),
        ("guard", {"lines": 50, "query": "EVIL"}),
        ("guard", {"lines": 50, "level": "error"}),
        ("guard", {"lines": 50, "category": "文件"}),
        ("guard", {"lines": 50, "level": "info", "query": "主动防御 已启动"}),
        ("scan", {"lines": 50, "level": "error"}),
        ("scan", {"lines": 20, "query": "签名可疑"}),
        ("ops", {"lines": 50, "category": "隔离区"}),
        ("ops", {"lines": 50, "level": "error"}),
        ("network", {"lines": 50, "query": "阻止"}),
        ("network", {"lines": 50, "category": "应用策略"}),
        ("guard", {"lines": 50, "since": _ts("2026-12-26 09:00:30"),
                   "before": _ts("2026-12-26 09:02:00")}),
    ]
    for source, kwargs in cases:
        native = center.query(source, **kwargs)
        assert native["engine"] == "rust", (source, kwargs)
        with monkeypatch.context() as patch:
            patch.setattr(log_center, "_rust_query_jsonl", lambda *a, **k: None)
            reference = center.query(source, **kwargs)
        assert reference["engine"] == "python"
        assert native["tokens"] == reference["tokens"]
        assert native["categories"] == reference["categories"], (source, kwargs)
        assert native["records"] == reference["records"], (source, kwargs)
        native_stats = dict(native["stats"])
        reference_stats = dict(reference["stats"])
        assert abs(native_stats.pop("mtime") - reference_stats.pop("mtime")) < 1e-3
        assert native_stats == reference_stats, (source, kwargs)


def _big_lines(path: Path, target_bytes: int, make_line, newest_marker: str,
               newest_line: str | None = None) -> None:
    chunks: list[str] = []
    size = 0
    index = 0
    while size < target_bytes:
        line = make_line(index)
        chunks.append(line + "\n")
        size += len(line.encode("utf-8")) + 1
        index += 1
    chunks.append(newest_line if newest_line is not None
                  else f"2026-12-26 09:59:59 INFO [dreamav.test] {newest_marker} 最新记录\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(chunks), encoding="utf-8")


def test_log_size_settings_enforce_and_persist(tmp_path: Path) -> None:
    center = LogCenter(tmp_path / "data")
    logs = tmp_path / "data" / "logs"
    app = logs / "dreamav.log"
    _big_lines(app, 2_200_000,
               lambda i: f"2026-12-26 09:00:00 INFO [dreamav.core] 旧记录 {i} {'x' * 80}",
               "APP_NEWEST")
    (logs / "dreamav.log.1").write_bytes(b"z" * (1024 * 1024))
    (logs / "dreamav.log.2").write_bytes(b"z" * 200_000)
    blocks = [_security_block(i, "2026-12-26 09:00:00", "病毒防护", "文件监控",
                              f"evil{i}.exe 触犯规则", "已隔离", {"检测名": "Trojan", "填充": "y" * 260})
              for i in range(1, 1800)]
    (logs / "security.log").write_text("\n".join(blocks), encoding="utf-8")
    guard = logs / "guard.jsonl"
    guard_rows = [json.dumps({"ts": _ts("2026-12-26 09:00:00"), "kind": "file", "action": "blocked",
                              "verdict": "malicious", "detail": f"拦截 {i} {'g' * 120}"}, ensure_ascii=False)
                  for i in range(1, 5000)]
    guard.write_text("\n".join(guard_rows) + "\n", encoding="utf-8")
    (tmp_path / "data" / "ops").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "ops" / "audit.jsonl").write_text(
        "\n".join(json.dumps({"ts": _ts("2026-12-26 09:00:00"), "category": "ops",
                              "action": "quarantine", "detail": f"审计 {i} {'o' * 100}"}) for i in range(3000)) + "\n",
        encoding="utf-8")
    (logs / "network_control_audit.jsonl").write_text(
        "\n".join(json.dumps({"ts": _ts("2026-12-26 09:00:00"), "action": "block",
                              "detail": f"网络 {i} {'n' * 100}"}) for i in range(3000)) + "\n",
        encoding="utf-8")
    for index, mtime in enumerate((100, 200, 300)):
        scan = logs / f"gui_scan_2026122{index + 1}_100000_000.jsonl"
        _big_lines(scan, 600_000,
                   lambda i, j=index: json.dumps({"ts": _ts("2026-12-26 09:00:00"), "path": f"C:\\old{j}_{i}.bin",
                                                   "verdict": "clean", "reasons": ["r" * 40]}),
                   f"SCAN_NEWEST_{index}",
                   newest_line=json.dumps({"ts": _ts("2026-12-26 09:59:59"), "path": f"C:\\new{index}.bin",
                                           "verdict": "clean", "reasons": []}) + "\n")
        import os
        os.utime(scan, (mtime, mtime))

    before = center.get_settings()
    assert before["ok"] and before["max_total_mb"] == 128
    assert before["usage"]["total_bytes"] > 4 * 1024 * 1024

    result = center.set_settings(4)
    assert result["ok"] is True, result
    assert result["max_total_mb"] == 4
    assert result["usage"]["total_bytes"] <= 4 * 1024 * 1024, result["usage"]
    assert result["freed"] > 0
    assert (tmp_path / "data" / "log_settings.json").is_file()
    assert json.loads((tmp_path / "data" / "log_settings.json").read_text(encoding="utf-8"))["max_total_mb"] == 4
    assert center.get_settings()["max_total_mb"] == 4

    app_text = app.read_text(encoding="utf-8")
    assert "APP_NEWEST" in app_text and "旧记录 0 " not in app_text
    assert app_text.startswith("2026-12-26 09:00:00 ")
    assert (logs / "dreamav.log.1").exists() and not (logs / "dreamav.log.2").exists()
    assert (logs / "dreamav.log.1").stat().st_size <= 512 * 1024

    sec = center.query("security", lines=5000)
    assert sec["ok"] and sec["stats"]["parse_errors"] == 0, sec.get("stats")
    assert sec["records"] and "evil1799.exe" in " ".join(r["title"] for r in sec["records"])
    guard_payload = center.query("guard", lines=5000)
    assert guard_payload["ok"] and guard_payload["stats"]["parse_errors"] == 0
    assert any("拦截 4999" in r["title"] for r in guard_payload["records"])
    scan_names = [item["name"] for item in center._scan_files()]
    assert "gui_scan_20261221_100000_000.jsonl" not in scan_names
    assert "gui_scan_20261223_100000_000.jsonl" in scan_names
    newest_scan = center.query("scan", lines=5000)
    assert newest_scan["ok"] and newest_scan["stats"]["parse_errors"] == 0
    assert newest_scan["records"]

    for bad in (0, 3, 5000, "abc", True, None):
        rejected = center.set_settings(bad)
        assert rejected["ok"] is False, bad
    assert center.get_settings()["max_total_mb"] == 4

    # 再次应用已保存设置不应破坏新写入的记录
    with app.open("a", encoding="utf-8") as handle:
        handle.write("2026-12-26 10:00:00 INFO [dreamav.test] APP_AFTER_SET\n")
    applied = center.apply_saved_settings()
    assert applied["ok"] and applied["max_total_mb"] == 4
    assert "APP_AFTER_SET" in app.read_text(encoding="utf-8")


def test_log_size_settings_updates_live_handler(tmp_path: Path) -> None:
    center = LogCenter(tmp_path / "data")
    logs = tmp_path / "data" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    path = logs / "dreamav.log"
    logger = logging.getLogger("dreamav.unit.loglimit")
    logger.propagate = False
    logger.setLevel(logging.INFO)
    handler = logging.handlers.RotatingFileHandler(path, maxBytes=64 * 1024 * 1024,
                                                    backupCount=3, encoding="utf-8")
    logger.addHandler(handler)
    try:
        for i in range(15000):
            logger.info("旧运行日志 %s %s", i, "a" * 80)
        handler.flush()
        assert path.stat().st_size > 1024 * 1024
        result = center.set_settings(4, logger=logger)
        assert result["ok"] is True
        assert handler.maxBytes == 512 * 1024
        assert handler.backupCount == 1
        assert path.stat().st_size <= 512 * 1024
        assert not (logs / "dreamav.log.2").exists()
        logger.info("HANDLER_ALIVE_AFTER_LIMIT")
        handler.flush()
        assert "HANDLER_ALIVE_AFTER_LIMIT" in path.read_text(encoding="utf-8")
        assert path.stat().st_size <= 512 * 1024 + 1024
    finally:
        logger.removeHandler(handler)
        handler.close()


def test_log_security_trim_keeps_clean_blocks(tmp_path: Path) -> None:
    center = LogCenter(tmp_path / "data")
    logs = tmp_path / "data" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    path = logs / "security.log"
    blocks = [_security_block(i, "2026-12-26 09:00:00", "病毒防护", "文件监控",
                              f"evil{i}.exe 触犯规则", "已隔离", {"检测名": "Trojan", "备注": "q" * 80})
              for i in range(1, 400)]
    path.write_text("\n".join(blocks), encoding="utf-8")
    original = path.stat().st_size
    freed = center._trim_file_tail(path, 12_000, "security")
    assert freed > 0
    text = path.read_text(encoding="utf-8")
    assert len(text.encode("utf-8")) <= 12_000
    assert "evil399.exe" in text and "evil1.exe" not in text
    payload = center.query("security", lines=500)
    assert payload["ok"] and payload["stats"]["parse_errors"] == 0
    assert payload["records"] and payload["records"][-1]["title"].startswith("evil3")


def test_clear_all_logs(tmp_path: Path) -> None:
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    logs = tmp_path / "data" / "logs"
    (logs / "security.log.1").write_text("backup", encoding="utf-8")
    (logs / "guard.jsonl.1").write_text("backup", encoding="utf-8")
    before = center.get_settings()["usage"]["total_bytes"]
    assert before > 0
    result = center.clear("all")
    assert result["ok"] is True, result
    assert result["source"] == "all" and result["freed"] > 0
    assert set(result["cleared"]) == {"security", "guard", "app", "scan", "ops", "network"}
    after = center.get_settings()["usage"]["total_bytes"]
    assert after == 0, after
    assert not list(logs.glob("gui_scan_*.jsonl"))
    for key in ("security", "guard", "app", "scan", "ops", "network"):
        payload = center.query(key)
        assert payload["ok"] and payload["records"] == [], key
    assert result.get("error") is None


def test_clear_log_ignores_live_handles_from_other_root(tmp_path: Path) -> None:
    """WebApi 使用自定义项目根时，不能误清真实数据目录里的活动日志句柄。"""
    from types import SimpleNamespace

    from dreamav.gui_web.api import WebApi
    from dreamav.report.security_log import SecurityLog

    _seed_logs(tmp_path)
    other = tmp_path / "other_root"
    other_logs = other / "data" / "logs"
    other_logs.mkdir(parents=True)
    other_security = other_logs / "security.log"
    other_guard = other_logs / "guard.jsonl"
    other_security.write_text("【1】2026-12-26 10:00:00,病毒防护,文件监控,保留安全日志\n", encoding="utf-8")
    other_guard.write_text('{"kind":"file","action":"blocked","path":"C:\\\\keep.exe"}\n', encoding="utf-8")
    security_before = other_security.read_text(encoding="utf-8")
    guard_before = other_guard.read_text(encoding="utf-8")

    api = WebApi(project_root=tmp_path)
    api._guard = SimpleNamespace(audit=SimpleNamespace(path=other_guard))
    api.engine = SimpleNamespace(security_log=SecurityLog(other_security))

    result = api.clear_log("all")
    assert result["ok"] is True, result
    assert set(result["cleared"]) == {"security", "guard", "app", "scan", "ops", "network"}

    center = LogCenter(tmp_path / "data")
    assert center.get_settings()["usage"]["total_bytes"] == 0
    assert center.query("security")["records"] == []
    assert center.query("guard")["records"] == []
    assert other_security.read_text(encoding="utf-8") == security_before
    assert other_guard.read_text(encoding="utf-8") == guard_before


def test_log_center_batch_export_zip_manifest_and_merged(tmp_path: Path) -> None:
    """批量导出：ZIP 内每源独立文件 + manifest，支持合并单文件与筛选条件。"""
    import csv as csv_mod
    import hashlib
    import zipfile

    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    export_dir = tmp_path / "data" / "reports" / "log_exports"

    for fmt in ("txt", "json", "csv"):
        res = center.export_batch(["security", "guard", "ops"], 50, fmt=fmt)
        assert res["ok"] is True, res
        assert res["mode"] == "zip" and res["merged"] is False and res["format"] == fmt
        assert res["count"] == 6 and res["source"] == "batch"
        target = Path(res["path"])
        assert target.suffix == ".zip" and target.is_file()
        assert res["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
        assert res["bytes"] == target.stat().st_size
        with zipfile.ZipFile(target) as archive:
            assert archive.namelist() == [
                f"01_security.{fmt}", f"02_guard.{fmt}", f"03_ops.{fmt}", "manifest.json"]
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            assert manifest["format"] == fmt and manifest["merged"] is False
            assert manifest["totals"]["sources"] == 3 and manifest["totals"]["records"] == 6
            assert len(manifest["entries"]) == 3
            for entry in manifest["entries"]:
                raw = archive.read(entry["file"])
                assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
                assert len(raw) == entry["bytes"] and entry["count"] > 0
            sec_raw = archive.read(f"01_security.{fmt}")
            if fmt in ("txt", "csv"):
                assert sec_raw.startswith(b"\xef\xbb\xbf")
            if fmt == "json":
                doc = json.loads(sec_raw.decode("utf-8"))
                assert doc["source"] == "security" and len(doc["records"]) == 2
            elif fmt == "csv":
                sec_text = sec_raw.decode("utf-8-sig")
                assert sec_text.startswith("time,level,category,title,detail") and "evil.exe" in sec_text
            else:
                assert "evil.exe" in sec_raw.decode("utf-8-sig")

    # 字符串来源列表、关键词筛选和扫描批次
    by_query = center.export_batch("security, scan", 50, query="evil", fmt="json")
    assert by_query["ok"] is True, by_query
    assert [item["key"] for item in by_query["sources"]] == ["security", "scan"]
    assert [item["count"] for item in by_query["sources"]] == [1, 1]
    assert by_query["count"] == 2

    merged_csv = center.export_batch(["security", "scan"], 50, query="evil", fmt="csv", merged=True)
    assert merged_csv["ok"] and merged_csv["mode"] == "merged" and merged_csv["count"] == 2
    csv_text = Path(merged_csv["path"]).read_text(encoding="utf-8-sig")
    assert csv_text.startswith("source,source_label,time,level,category,title,detail")
    rows = list(csv_mod.DictReader(csv_text.splitlines()))
    assert [row["source"] for row in rows] == ["security", "scan"]
    assert all(row["source_label"] for row in rows)

    merged_json = center.export_batch(["security", "scan"], 50, query="evil", fmt="json", merged="true")
    assert merged_json["ok"] and merged_json["merged"] is True and merged_json["mode"] == "merged"
    doc = json.loads(Path(merged_json["path"]).read_text(encoding="utf-8"))
    assert doc["batch"] is True and doc["merged"] is True and doc["totals"]["records"] == 2
    assert [item["source"] for item in doc["sources"]] == ["security", "scan"]
    assert all("source_label" in rec for item in doc["sources"] for rec in item["records"])

    merged_txt = center.export_batch(["security", "guard"], 50, fmt="txt", merged=True)
    assert merged_txt["ok"] and merged_txt["mode"] == "merged"
    txt = Path(merged_txt["path"]).read_text(encoding="utf-8-sig")
    assert "DreamAV 日志批量导出" in txt
    assert "######## 安全日志（security）" in txt and "######## 主动防御（guard）" in txt

    files_before = sorted(export_dir.glob("*"))
    assert center.export_batch([], 50)["ok"] is False
    assert center.export_batch(["security", "unknown"], 50)["ok"] is False
    assert center.export_batch(["security"], 50, fmt="pdf")["ok"] is False
    assert center.export_batch(["security"], 50, query="no-such-term-xyz")["ok"] is False
    assert sorted(export_dir.glob("*")) == files_before
    assert not list(export_dir.glob("*.tmp"))


def test_log_export_history_checksum_and_webapi_routes(tmp_path: Path) -> None:
    """单条/批量导出记录、SHA-256 校验与 WebApi 白名单。"""
    import hashlib

    from dreamav.gui_web import server as web_server

    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    single = center.export("ops", 50, fmt="json")
    assert single["ok"] and len(single["sha256"]) == 64
    assert single["sha256"] == hashlib.sha256(Path(single["path"]).read_bytes()).hexdigest()
    batch = center.export_batch(["security", "guard"], 50, fmt="txt")
    assert batch["ok"] and batch["count"] == 4

    history = center.export_history(10)
    assert history["ok"] is True and len(history["items"]) == 2
    newest, older = history["items"]
    assert newest["kind"] == "batch" and newest["count"] == 4 and newest["exists"] is True
    assert newest["path"] == batch["path"] and newest["sha256"] == batch["sha256"]
    assert [item["key"] for item in newest["sources"]] == ["security", "guard"]
    assert older["kind"] == "single" and older["source"] == "ops"
    assert older["sha256"] == single["sha256"] and older["format"] == "json"
    assert len(center.export_history(1)["items"]) == 1

    history_path = tmp_path / "data" / "reports" / "log_exports" / "export_history.json"
    history_path.write_text("{broken", encoding="utf-8")
    assert center.export_history() == {"ok": True, "items": [],
                                       "folder": str(tmp_path / "data" / "reports" / "log_exports")}
    outside = tmp_path / "outside_log_export.txt"
    outside.write_text("do not expose", encoding="utf-8")
    history_path.write_text(json.dumps({"version": 1, "items": [
        {"kind": "single", "path": str(outside), "label": "outside"}]}), encoding="utf-8")
    assert center.export_history()["items"] == []

    api = WebApi(project_root=tmp_path)
    api_batch = api.log_export_batch(["security", "network"], 50, "", "", "", 0, 0, "", "json", False)
    assert api_batch["ok"] is True and api_batch["count"] == 4, api_batch
    api_history = api.log_export_history(5)
    assert api_history["ok"] is True and api_history["items"]
    assert api_history["items"][0]["kind"] == "batch" and api_history["items"][0]["count"] == 4
    assert "log_export_batch" in web_server._ALLOWED
    assert "log_export_history" in web_server._ALLOWED


def test_log_center_batch_export_webui_wiring() -> None:
    """日志批量导出与扩展控件在静态页面、脚本和样式中均已接线。"""
    root = Path(__file__).resolve().parents[1]
    web = root / "dreamav" / "gui_web" / "webui"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "log_center.js").read_text(encoding="utf-8")
    css = (web / "log_center.css").read_text(encoding="utf-8")
    for token in ("btn-log-export-batch", "log-batch-modal", "log-batch-sources",
                  "log-batch-history", "log-order", "log-export-format",
                  "log-batch-format", "log-batch-merged", "btn-log-batch-confirm"):
        assert f'id="{token}"' in html, token
    for token in ("log_export_batch", "log_export_history", "data-log-copy-hash",
                  "orderedRecords", "submitBatchExport", "loadExportHistory"):
        assert token in js, token
    assert ".log-batch-sources" in css and ".log-export-hash" in css


def test_rust_text_log_query_matches_python_reference(tmp_path: Path, monkeypatch) -> None:
    """app/security 文本日志的 Rust 原生解析与 Python 参考实现逐字段一致。"""
    import pytest

    from dreamav import rust_core
    import dreamav.report.log_center as log_center

    if not rust_core.available():
        pytest.skip("Rust 核心未构建")
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    cases = [
        ("app", {"lines": 50}),
        ("app", {"lines": 50, "query": "BOOM"}),
        ("app", {"lines": 50, "query": "界面 扫描"}),
        ("app", {"lines": 50, "level": "warn"}),
        ("app", {"lines": 50, "category": "scan"}),
        ("app", {"lines": 50, "query": "RuntimeError"}),
        ("app", {"lines": 50, "since": _ts("2026-12-26 09:00:30"),
                 "before": _ts("2026-12-26 09:02:00")}),
        ("security", {"lines": 50}),
        ("security", {"lines": 50, "query": "EVIL trojan"}),
        ("security", {"lines": 50, "query": "进程ID 4321"}),
        ("security", {"lines": 50, "level": "error"}),
        ("security", {"lines": 50, "category": "系统防护 / 服务防护"}),
        ("security", {"lines": 50, "since": _ts("2026-12-26 09:03:00"),
                      "before": _ts("2026-12-26 09:06:00")}),
    ]
    for source, kwargs in cases:
        native = center.query(source, **kwargs)
        assert native["engine"] == "rust", (source, kwargs)
        with monkeypatch.context() as patch:
            patch.setattr(log_center, "_rust_query_jsonl", lambda *a, **k: None)
            reference = center.query(source, **kwargs)
        assert reference["engine"] == "python"
        assert native["tokens"] == reference["tokens"], (source, kwargs)
        assert native["categories"] == reference["categories"], (source, kwargs)
        assert native["records"] == reference["records"], (source, kwargs)
        native_stats = dict(native["stats"])
        reference_stats = dict(reference["stats"])
        assert abs(native_stats.pop("mtime") - reference_stats.pop("mtime")) < 1e-3
        assert native_stats == reference_stats, (source, kwargs)

    # 畸形首块未截断时计入 parse_errors；截断后的半块不误报。
    security_path = tmp_path / "data" / "logs" / "security.log"
    security_path.write_text(
        "broken-header\n" + ">" * 80 + "\n" + _security_block(
            1, "2026-12-26 09:00:00", "病毒防护", "文件监控",
            "a.exe 触犯规则", "已记录", {"检测名": "T"}),
        encoding="utf-8")
    native = center.query("security", 50)
    with monkeypatch.context() as patch:
        patch.setattr(log_center, "_rust_query_jsonl", lambda *a, **k: None)
        reference = center.query("security", 50)
    assert native["engine"] == "rust" and native["stats"]["parse_errors"] == 1
    assert native["stats"]["parse_errors"] == reference["stats"]["parse_errors"]
    assert native["stats"]["matched"] == 1
    assert native["records"] == reference["records"]

    blocks = [
        _security_block(i, "2026-12-26 09:00:00", "病毒防护", "文件监控",
                        f"file{i}.exe 触犯规则", "已记录",
                        {"检测名": f"T{i}", "填充": "z" * 240})
        for i in range(1, 900)
    ]
    security_path.write_text("\n".join(blocks), encoding="utf-8")
    assert security_path.stat().st_size > 256 * 1024
    native = center.query("security", 20)
    with monkeypatch.context() as patch:
        patch.setattr(log_center, "_rust_query_jsonl", lambda *a, **k: None)
        reference = center.query("security", 20)
    assert native["engine"] == "rust" and native["stats"]["truncated"] is True
    assert reference["stats"]["truncated"] is True
    native_stats = dict(native["stats"])
    reference_stats = dict(reference["stats"])
    assert abs(native_stats.pop("mtime") - reference_stats.pop("mtime")) < 1e-3
    assert native_stats == reference_stats
    assert native["records"] == reference["records"]


def test_rust_guard_fields_match_python_labels(tmp_path: Path, monkeypatch) -> None:
    """Rust 守卫日志解析覆盖全部字段标签、类别映射，并忽略 persist 元字段。"""
    import pytest

    from dreamav import rust_core
    import dreamav.report.log_center as log_center
    from dreamav.report.log_center import _GUARD_FIELD_LABELS

    if not rust_core.available():
        pytest.skip("Rust 核心未构建")
    _seed_logs(tmp_path)
    rows: list[dict[str, object]] = []
    chunks = [_GUARD_FIELD_LABELS[i:i + 15] for i in range(0, len(_GUARD_FIELD_LABELS), 15)]
    base_ts = _ts("2026-12-26 10:00:00")
    for idx, chunk in enumerate(chunks):
        row: dict[str, object] = {key: f"{key}_{idx}" for key, _ in chunk}
        row.update({
            "kind": "install" if idx == 0 else "firewall",
            "action": "blocked" if idx == 1 else "allow",
            "verdict": "malicious" if idx == 1 else "info",
            "detail": f"完整字段事件{idx}",
            "ts": base_ts + idx,
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(base_ts + idx)),
        })
        if idx == 0:
            row["persist"] = True
            row["extra_custom"] = "custom_v"
        rows.append(row)
    guard_path = tmp_path / "data" / "logs" / "guard.jsonl"
    guard_path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8")
    center = LogCenter(tmp_path / "data")
    native = center.query("guard", 50)
    assert native["engine"] == "rust" and native["stats"]["matched"] == len(rows)
    with monkeypatch.context() as patch:
        patch.setattr(log_center, "_rust_query_jsonl", lambda *a, **k: None)
        reference = center.query("guard", 50)
    assert native["records"] == reference["records"]
    seen_labels: set[str] = set()
    for idx, (record, chunk) in enumerate(zip(native["records"], chunks)):
        fields = record["fields"]
        for key, label in chunk:
            seen_labels.add(label)
            assert label in fields, (key, label)
            if key not in ("kind", "action", "verdict", "detail"):
                assert fields[label] == f"{key}_{idx}", (key, label)
    assert seen_labels == {label for _, label in _GUARD_FIELD_LABELS}
    assert "persist" not in native["records"][0]["fields"]
    assert native["records"][0]["fields"]["extra_custom"] == "custom_v"
    assert native["records"][0]["category"] == "软件安装"
    assert native["records"][1]["category"] == "防火墙"
    assert native["records"][1]["level"] == "error"


def test_security_log_export_limit_edge_cases(tmp_path: Path) -> None:
    """安全日志导出对 0/负数/非数字条数保持安全，并容忍损坏字节。"""
    path = tmp_path / "security.log"
    log = SecurityLog(path, max_bytes=64 * 1024)
    for index in range(3):
        log.append(SecurityEvent(subject=f"file{index}.exe", action="触犯规则", result="已记录"))
    log.flush()
    assert log.export(0) == ""
    assert log.export(-5) == ""
    assert log.export(1).count("【") == 1
    assert "file2.exe" in log.export(1)
    assert log.export("bad").count("【") == 3
    with path.open("ab") as handle:
        handle.write(b"\xff\xfe")
    text = log.export(10)
    assert "file0.exe" in text and "file2.exe" in text


def test_log_center_global_search_covers_all_sources(tmp_path: Path) -> None:
    """全局日志搜索覆盖全部六类来源，并按时间倒序返回。"""
    _seed_logs(tmp_path)
    center = LogCenter(tmp_path / "data")
    evil = center.search("evil", limit=5)
    assert evil and evil[0]["payload"]["source"] == "scan"
    assert {"security", "guard", "scan"} <= {item["payload"]["source"] for item in evil}
    ops_hits = center.search("恢复配置", limit=5)
    assert any(item["payload"]["source"] == "ops" for item in ops_hits)
    network_hits = center.search("恢复网络", limit=5)
    assert network_hits and network_hits[0]["payload"]["source"] == "network"
    assert center.search("   ", limit=5) == []
    assert len(center.search("evil", limit=1)) == 1