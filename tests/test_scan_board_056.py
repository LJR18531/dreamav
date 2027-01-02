"""扫描界面（scan-board）后端数据回归：真实项目状态、当前文件与兼容性。"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from dreamav.gui_web import api as api_mod
from dreamav.scan.verdict import ScanResult, Verdict


class FakeEngine:
    def __init__(self, *args, **kwargs):
        self.enzyme = None

    def describe(self) -> dict:
        return {"engines": [], "engine_selection": {}, "engine_summary": ""}

    def walk(self, root, recursive: bool | None = None):
        base = Path(root)
        if base.is_file():
            yield base
            return
        for path in sorted(base.iterdir()):
            if path.is_file():
                yield path
            elif recursive and path.is_dir():
                yield from self.walk(path, recursive=True)

    def scan_file(self, path, source=None) -> ScanResult:
        p = Path(path)
        malicious = "bad" in p.name.lower()
        return ScanResult(
            path=str(p), sha256="b" * 64, size=p.stat().st_size,
            verdict=Verdict.MALICIOUS if malicious else Verdict.CLEAN,
            score=0.93 if malicious else 0.01, reasons=["fake engine"],
        )


def _wait_done(api: api_mod.WebApi, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not api._progress.get("running") and api._thread is not None:
            api._thread.join(timeout=2)
            return
        time.sleep(0.02)
    raise AssertionError(f"扫描未在 {timeout}s 内结束: {api._progress}")


@pytest.fixture()
def api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> api_mod.WebApi:
    instance = api_mod.WebApi()
    monkeypatch.setattr(api_mod, "_new_scan_engine", lambda *a, **k: FakeEngine())
    monkeypatch.setattr(instance, "_open_scan_log", lambda: (None, None))
    monkeypatch.setattr(instance, "_record_scan_history", lambda *a, **k: None)
    monkeypatch.setattr(instance, "_auto_submit_path", lambda *a, **k: None)
    return instance


def _quick_dirs(tmp_path: Path) -> list[Path]:
    base = tmp_path / "fs"
    paths = {
        "startup_user": base / "Users" / "me" / "AppData" / "Roaming" / "Microsoft" / "Windows"
        / "Start Menu" / "Programs" / "Startup",
        "startup_common": base / "ProgramData" / "Microsoft" / "Windows"
        / "Start Menu" / "Programs" / "Startup",
        "tasks": base / "Windows" / "System32" / "Tasks",
        "drivers": base / "Windows" / "System32" / "drivers",
        "win_temp": base / "Windows" / "Temp",
        "user_temp": base / "Users" / "me" / "AppData" / "Local" / "Temp",
        "downloads": base / "Users" / "me" / "Downloads",
        "desktop": base / "Users" / "me" / "Desktop",
    }
    for key, path in paths.items():
        path.mkdir(parents=True, exist_ok=True)
        name = "bad.exe" if key == "downloads" else "good.exe"
        (path / name).write_bytes(b"MZ" + b"\x00" * 16)
    return [
        paths["startup_user"], paths["startup_common"], paths["tasks"], paths["drivers"],
        paths["win_temp"], paths["user_temp"], paths["downloads"], paths["desktop"],
    ]


def test_quick_scan_board_groups_real_targets(api: api_mod.WebApi, tmp_path: Path) -> None:
    targets = _quick_dirs(tmp_path)
    started = api.start_scan({
        "mode": "quick",
        "targets": [str(path) for path in targets],
        "options": {"profile": "ultra", "engines": ["tree"]},
    })
    assert started["ok"] is True, started
    running = api.scan_running()
    assert running["running"] is True
    assert [item["label"] for item in running["progress"]["items"]] == [
        "启动项", "计划任务", "服务与驱动", "系统临时目录", "临时文件", "下载与桌面",
    ]
    _wait_done(api)

    progress = api.poll_events()["progress"]
    items = progress["items"]
    by_label = {item["label"]: item for item in items}
    assert len(items) == 6
    assert by_label["下载与桌面"]["status"] == "threat"
    assert by_label["下载与桌面"]["threats"] == 1
    assert by_label["下载与桌面"]["scanned"] == 2
    for label in ("启动项", "计划任务", "服务与驱动", "系统临时目录", "临时文件"):
        assert by_label[label]["status"] == "safe", by_label[label]
    assert by_label["启动项"]["scanned"] == 2
    for label in ("计划任务", "服务与驱动", "系统临时目录", "临时文件"):
        assert by_label[label]["scanned"] == 1
    assert progress["current"].lower().endswith(".exe")
    assert all("_dispatched" not in item for item in items)
    # scan_running 的 spec 保持原契约
    assert set(api.scan_running()["spec"]) == {"mode", "intensity", "targets", "categories"}


def test_custom_scan_board_tracks_categories_and_boot(
    api: api_mod.WebApi, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import dreamav.scan.categories as cats
    import dreamav.scan.boot_guard as boot_guard

    sample = tmp_path / "persist.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 16)

    monkeypatch.setattr(cats, "category_meta", lambda: [
        {"id": "fake", "label": "测试项目", "desc": "测试项目说明", "available": True},
        {"id": "boot", "label": "引导区", "desc": "引导链只读巡检", "available": True, "audit_only": True},
        {"id": "off", "label": "不可用项", "desc": "", "available": False},
    ])

    def fake_resolve(category_id: str, *, force: bool = False) -> dict:
        if category_id == "fake":
            return {"ok": True, "id": "fake", "label": "测试项目", "available": True,
                    "paths": [str(sample)], "count": 1, "note": "fake"}
        if category_id == "boot":
            return {"ok": True, "id": "boot", "label": "引导区", "available": True,
                    "audit_only": True, "note": "只读巡检"}
        return {"ok": False, "id": category_id, "label": "不可用项", "available": False,
                "reason": "需要管理员权限"}

    monkeypatch.setattr(cats, "resolve", fake_resolve)
    monkeypatch.setattr(boot_guard, "audit_boot", lambda **kwargs: {
        "ok": True, "total": 7, "risky_count": 1, "engine": "fake-boot",
        "items": [{"uri": "boot://mbr", "severity": "high", "issues": ["mbr_changed"]}],
    })

    started = api.start_scan({
        "mode": "custom",
        "targets": [],
        "categories": ["fake", "boot", "off"],
        "options": {"profile": "ultra", "engines": ["tree"]},
    })
    assert started["ok"] is True, started
    _wait_done(api)

    progress = api.poll_events()["progress"]
    items = {item["id"]: item for item in progress["items"]}
    assert items["fake"]["label"] == "测试项目"
    assert items["fake"]["status"] == "safe"
    assert items["fake"]["scanned"] == 1
    assert items["boot"]["status"] == "threat"
    assert items["boot"]["scanned"] == 7
    assert items["boot"]["threats"] == 1
    assert items["off"]["status"] == "skipped"
    assert items["off"]["note"] == "需要管理员权限"
    assert progress["current"] == "引导区 · BIOS / MBR / UEFI 启动链"


def test_custom_target_becomes_single_item(api: api_mod.WebApi, tmp_path: Path) -> None:
    sample = tmp_path / "folder"
    sample.mkdir()
    (sample / "note.txt").write_text("hello", encoding="utf-8")
    started = api.start_scan({
        "mode": "custom",
        "targets": [str(sample)],
        "options": {"profile": "ultra", "engines": ["tree"]},
    })
    assert started["ok"] is True
    _wait_done(api)
    progress = api.poll_events()["progress"]
    items = progress["items"]
    assert len(items) == 1
    assert items[0]["label"] == "folder"
    assert items[0]["status"] == "safe"
    assert items[0]["scanned"] == 1
    assert progress["current"].endswith("note.txt")


def test_scan_board_markup_and_app_contract() -> None:
    root = Path(__file__).resolve().parent.parent
    web = root / "dreamav" / "gui_web" / "webui"
    html = (web / "index.html").read_text(encoding="utf-8")
    app = (web / "app.js").read_text(encoding="utf-8")
    css = (web / "beauty.css").read_text(encoding="utf-8")
    for token in (
        'id="scan-board"', 'id="scan-board-title"', 'id="scan-board-elapsed"',
        'id="scan-board-stop"', 'id="scan-board-current"', 'id="scan-board-bar"',
        'id="scan-board-phase"', 'id="scan-board-stats"', 'id="scan-board-grid"',
    ):
        assert token in html, token
    for token in (
        "function renderScanBoard", "function resetScanBoard", "SCAN_BOARD_ICONS",
        "scanBoardStatusText", "formatBoardClock", "shortenScanPath",
        "renderScanBoard(progress);", "scan-board-stop",
        "board.hidden = !scanning", "resetScanBoard();",
        "data-scan-count", "scan-item-count",
    ):
        assert token in app, token
    for token in (
        "#scan-board", "scan-board-current-row", "scan-board-grid", "scan-item",
        "is-scanning", "is-safe", "is-threat", 'data-scan-state="scanning"',
        "scan-item-count", "scan-board-indeterminate",
        "#view-scan #results .table-card .empty", "scan-item.is-error",
        "scan-item-status::before",
    ):
        assert token in css, token
    assert html.index('id="scan-board"') < html.index('id="modes"')

