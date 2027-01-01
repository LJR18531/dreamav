from __future__ import annotations

import inspect
from pathlib import Path

import dreamav
from dreamav.features import diagnostics

ROOT = Path(__file__).resolve().parents[1]


def _by_id(report: dict, check_id: str) -> dict:
    return next(item for item in report["checks"] if item["id"] == check_id)


def test_collect_diagnostics_ok_report_has_all_sections() -> None:
    report = diagnostics.collect_diagnostics(
        ROOT,
        ROOT / "data",
        admin={"elevated": True, "note": "测试管理员"},
        frozen=False,
        version="9.9.9",
        now=1766800000.0,
        disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
    )
    assert report["ok"] is True
    assert report["app"]["version"] == "9.9.9"
    assert report["app"]["frozen"] is False
    assert report["app"]["admin"] is True
    assert report["paths"]["root"] == str(ROOT)
    assert report["paths"]["data"] == str(ROOT / "data")
    assert set(report) >= {"generated_at", "generated_ts", "app", "paths", "storage",
                           "components", "counts", "checks", "summary", "text"}
    assert report["generated_ts"] == 1766800000.0
    assert report["storage"]["disk_free_bytes"] == 200 * 1024 ** 3
    assert report["storage"]["disk_used_percent"] == 60.0
    assert report["components"]["driver_payload"]["ok"] is True
    assert len(report["components"]["engine_assets"]["present"]) == 5
    ids = [item["id"] for item in report["checks"]]
    assert ids == ["data_dir", "disk_space", "logs_size", "quarantine", "driver_payload", "engine_assets"]
    assert report["summary"] == {"status": "ok", "label": "运行正常", "ok": 6, "warn": 0, "error": 0, "total": 6}
    text = report["text"]
    assert text.startswith("DreamAV 运行诊断\n")
    assert "生成时间: " in text
    assert "版本: 9.9.9（源码运行 / 管理员: 是）" in text
    assert "检查结果: 运行正常（正常 6 / 提醒 0 / 异常 0）" in text
    assert "[OK] 数据目录可访问" in text
    assert "驱动安装组件 完整：" in text
    assert "引擎资产 5/5" in text
    # 文本摘要不得泄露管理员备注等不必要信息
    assert "测试管理员" not in text


def test_disk_thresholds_warn_and_error(tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    base = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, frozen=True, version="1.0.0",
        disk_usage_override=(100 * 1024 ** 3, 97 * 1024 ** 3, 3 * 1024 ** 3),
    )
    assert _by_id(base, "disk_space")["level"] == "ok"
    warn = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, disk_usage_override=(100 * 1024 ** 3, 99 * 1024 ** 3, 1 * 1024 ** 3),
    )
    assert _by_id(warn, "disk_space")["level"] == "warn"
    assert "磁盘空间偏紧" in _by_id(warn, "disk_space")["title"]
    assert "2 GB" in _by_id(warn, "disk_space")["advice"]
    err = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, disk_usage_override=(100 * 1024 ** 3, 99.9 * 1024 ** 3, 100 * 1024 ** 2),
    )
    assert _by_id(err, "disk_space")["level"] == "error"
    assert err["summary"]["status"] == "error"
    assert err["summary"]["error"] >= 1
    assert "磁盘空间不足" in err["text"]


def test_missing_data_dir_driver_and_assets_are_warnings(tmp_path: Path) -> None:
    report = diagnostics.collect_diagnostics(
        tmp_path, tmp_path / "missing-data", admin=False, frozen=False, version="0.0.1",
        disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
    )
    assert _by_id(report, "data_dir")["level"] == "warn"
    assert _by_id(report, "driver_payload")["level"] == "warn"
    assert "缺少组件" in _by_id(report, "driver_payload")["detail"]
    assets = _by_id(report, "engine_assets")
    assert assets["level"] == "warn"
    assert "5 项" in assets["detail"]
    assert report["summary"]["warn"] >= 3
    assert report["summary"]["status"] in ("warn", "error")
    assert "数据目录尚未创建" in report["text"]
    assert "驱动安装组件不完整" in report["text"]
    assert "部分引擎资产缺失" in report["text"]


def test_log_size_and_quarantine_warnings(tmp_path: Path, monkeypatch) -> None:
    data = tmp_path / "data"
    data.mkdir()
    real_stats = diagnostics._dir_stats

    def fake_stats(path):
        if Path(path).name == "logs":
            return {"exists": True, "file_count": 12, "size_bytes": 300 * 1024 * 1024, "errors": 0}
        return real_stats(path)

    monkeypatch.setattr(diagnostics, "_dir_stats", fake_stats)
    from dreamav.gui_web import ops

    monkeypatch.setattr(ops, "quarantine_list_enhanced", lambda _data: {
        "ok": True,
        "stats": {"total": 3, "total_size": 2048, "expired": 2},
        "auto_clean": {"enabled": False, "days": 30},
    })
    report = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
    )
    assert _by_id(report, "logs_size")["level"] == "warn"
    assert "300.0 MB" in _by_id(report, "logs_size")["detail"]
    q = _by_id(report, "quarantine")
    assert q["level"] == "warn"
    assert "过期 2 项" in q["detail"]
    assert "自动清理" in q["advice"]
    assert report["storage"]["quarantine"]["count"] == 3

    def huge_logs(path):
        if Path(path).name == "logs":
            return {"exists": True, "file_count": 99, "size_bytes": 2 * 1024 ** 3, "errors": 0}
        return real_stats(path)

    monkeypatch.setattr(diagnostics, "_dir_stats", huge_logs)
    report2 = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
    )
    assert _by_id(report2, "logs_size")["level"] == "error"
    assert report2["summary"]["status"] == "error"


def test_quarantine_auto_clean_enabled_is_ok(tmp_path: Path, monkeypatch) -> None:
    data = tmp_path / "data"
    data.mkdir()
    from dreamav.gui_web import ops

    monkeypatch.setattr(ops, "quarantine_list_enhanced", lambda _data: {
        "ok": True,
        "stats": {"total": 1, "total_size": 1024, "expired": 1},
        "auto_clean": {"enabled": True, "days": 14},
    })
    report = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
    )
    q = _by_id(report, "quarantine")
    assert q["level"] == "ok"
    assert "自动清理已开启（保留 14 天）" in q["detail"]


def test_api_and_server_whitelist_register_diagnostics() -> None:
    from dreamav.gui_web import api, server

    assert "diagnostics_report" in server._ALLOWED
    assert callable(getattr(api.WebApi, "diagnostics_report", None))
    src = inspect.getsource(api.WebApi.diagnostics_report)
    assert "diagnostics.collect_diagnostics" in src
    assert "self._enh_data_dir()" in src
    assert isinstance(dreamav.__version__, str) and dreamav.__version__


def test_engine_assets_follow_custom_data_dir(tmp_path: Path) -> None:
    data = tmp_path / "custom-data"
    for rel in (
        "models/leakfree_v1_tree.txt",
        "models/malconv.onnx",
        "rules/dreamav_modern.yar",
        "rules/url_blacklist.json.sqlite3",
        "intel/dreamav_intel.sqlite3",
    ):
        path = data / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("stub", encoding="utf-8")
    report = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, frozen=False, version="1.0.0",
        disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
    )
    assets = _by_id(report, "engine_assets")
    assert assets["level"] == "ok"
    assert len(report["components"]["engine_assets"]["present"]) == 5
    assert report["components"]["engine_assets"]["missing"] == []
    assert "已就绪 5 / 5 项资产" in assets["detail"]


def test_report_counts_exclude_backup_directory(tmp_path: Path) -> None:
    data = tmp_path / "data"
    (data / "reports" / "2026").mkdir(parents=True, exist_ok=True)
    (data / "reports" / "backups").mkdir(parents=True, exist_ok=True)
    (data / "reports" / "2026" / "scan-report.zip").write_bytes(b"12345")
    (data / "reports" / "backups" / "config-backup.zip").write_bytes(b"1234567")
    report = diagnostics.collect_diagnostics(
        tmp_path, data, admin=False, disk_usage_override=(500 * 1024 ** 3, 300 * 1024 ** 3, 200 * 1024 ** 3),
    )
    counts = report["counts"]
    assert counts["report_files"] == 1
    assert counts["report_bytes"] == 5
    assert counts["backup_items"] == 1
    assert report["storage"]["reports"]["file_count"] == 1
    assert report["storage"]["reports"]["size_bytes"] == 5
    assert report["storage"]["backups"]["file_count"] == 1
    assert "报告 1 个文件 / 配置备份 1 个文件" in report["text"]


def test_format_diagnostics_text_handles_minimal_report() -> None:
    text = diagnostics.format_diagnostics_text({
        "generated_at": "2026-12-27 00:00:00",
        "app": {"version": "", "frozen": False, "admin": False, "os": "", "python": ""},
        "paths": {}, "storage": {}, "counts": {}, "components": {}, "summary": {}, "checks": [],
    })
    assert text.startswith("DreamAV 运行诊断")
    assert "磁盘: 无法读取" in text
    assert "检查结果: —" in text