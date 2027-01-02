from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.scan import history as scan_history
from dreamav.scan import plans as scan_plans


def _custom_payload(**overrides):
    payload = {
        "name": "下载目录深度扫描",
        "mode": "custom",
        "targets": [r"D:\Downloads", r"E:/Samples/"],
        "categories": ["services"],
        "engines": ["tree", "yara", "packers", "enzyme", "fpguard"],
        "depth": 3,
        "intensity": "custom",
        "show_all": True,
    }
    payload.update(overrides)
    return payload


def test_plans_save_update_list_remove(tmp_path: Path) -> None:
    file = tmp_path / "scan_plans.json"
    item = scan_plans.save(_custom_payload(), file)
    assert item["id"]
    assert item["name"] == "下载目录深度扫描"
    assert item["mode"] == "custom"
    assert item["targets"] == [r"D:\Downloads", r"E:\Samples"]
    assert item["categories"] == ["services"]
    # 引擎按界面顺序归一化，且不接受未提供/重复项
    assert item["engines"] == ["tree", "yara", "packers", "enzyme", "fpguard"]
    assert item["depth"] == 3 and item["intensity"] == "custom" and item["show_all"] is True
    # 未显式给 profile 时，由强度与模式推导实际执行预设
    assert item["profile"] == "ultra"
    assert item["created_at"] and item["updated_at"]

    # 同名（忽略大小写）拒绝，带 id 时原地更新
    with pytest.raises(ValueError, match="同名方案"):
        scan_plans.save(_custom_payload(name="下载目录深度扫描"), file)
    updated = scan_plans.save(_custom_payload(id=item["id"], name="下载与样本", depth=4, show_all=False), file)
    assert updated["id"] == item["id"] and updated["name"] == "下载与样本"
    assert updated["depth"] == 4 and updated["show_all"] is False
    assert updated["created_at"] == item["created_at"]
    assert len(scan_plans.list_items(file)) == 1
    assert scan_plans.get(item["id"], file)["name"] == "下载与样本"
    assert scan_plans.remove(item["id"], file) is True
    assert scan_plans.remove(item["id"], file) is False
    assert scan_plans.list_items(file) == []


def test_plans_quick_full_strip_targets_and_defaults(tmp_path: Path) -> None:
    file = tmp_path / "scan_plans.json"
    quick = scan_plans.save({
        "name": "每天快速", "mode": "quick", "targets": [r"D:\Downloads"],
        "categories": ["services"], "engines": ["tree"], "depth": 0,
        "intensity": "fast", "show_all": False,
    }, file)
    assert quick["targets"] == [] and quick["categories"] == []
    assert quick["mode"] == "quick" and quick["intensity"] == "fast"
    full = scan_plans.save({"name": "周末全盘", "mode": "full", "profile": "deep", "depth": 2}, file)
    assert full["mode"] == "full" and full["intensity"] == "deep" and full["profile"] == "deep"
    names = [row["name"] for row in scan_plans.list_items(file)]
    assert names == ["周末全盘", "每天快速"]  # 新方案在前
    # 空强度等价于自定义引擎；显式 profile 可覆盖推导值（如快速预设 + 自定义引擎）
    custom = scan_plans.save({
        "name": "空强度", "mode": "custom", "intensity": "", "profile": "fast",
        "engines": ["tree"], "targets": [r"C:\Data"],
    }, file)
    assert custom["intensity"] == "custom" and custom["profile"] == "fast"


def test_plans_validation_rejects_bad_specs(tmp_path: Path) -> None:
    file = tmp_path / "scan_plans.json"
    cases = [
        ({"name": "  ", "mode": "quick"}, "名称不能为空"),
        ({"name": "x" * 41, "mode": "quick"}, "40"),
        ({"name": "n", "mode": "turbo"}, "扫描模式"),
        ({"name": "n", "mode": "quick", "intensity": "warp"}, "扫描强度"),
        ({"name": "n", "mode": "quick", "intensity": "fast", "profile": "custom"}, "执行预设"),
        ({"name": "n", "mode": "quick", "depth": 5}, "0 到 4"),
        ({"name": "n", "mode": "quick", "depth": "abc"}, "0 到 4"),
        ({"name": "n", "mode": "quick", "engines": ["tree", "unknown"]}, "未知引擎"),
        ({"name": "n", "mode": "custom", "targets": ["relative\\file.exe"]}, "绝对路径"),
        ({"name": "n", "mode": "custom", "categories": ["nope"]}, "未知的系统项目"),
        ({"name": "n", "mode": "custom"}, "至少需要一个"),
        ({"name": "n", "mode": "custom", "targets": [], "categories": []}, "至少需要一个"),
        ({"name": "n", "mode": "custom", "targets": "C:\\Windows"}, "列表格式"),
    ]
    for payload, message in cases:
        with pytest.raises(ValueError, match=message):
            scan_plans.save(payload, file)
    assert scan_plans.list_items(file) == []
    boot = scan_plans.save(_custom_payload(categories=["boot"]), file)
    assert boot["categories"] == ["boot"]  # 引导区只读巡检已可用
    scan_plans.remove(boot["id"], file)
    with pytest.raises(ValueError, match="不存在"):
        scan_plans.save(_custom_payload(id="missing-id"), file)


def test_plans_dedupe_and_cap(tmp_path: Path) -> None:
    file = tmp_path / "scan_plans.json"
    item = scan_plans.save(_custom_payload(
        targets=[r"C:\Data\A", r"C:/Data/A", r"C:\Data\B"],
    ), file)
    assert item["targets"] == [r"C:\Data\A", r"C:\Data\B"]
    for index in range(scan_plans.MAX_PLANS - 1):
        scan_plans.save({"name": f"方案 {index}", "mode": "quick"}, file)
    with pytest.raises(ValueError, match="最多保存"):
        scan_plans.save({"name": "多出来的", "mode": "quick"}, file)


def test_api_scan_plans_and_backup_integration(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(scan_plans, "PLANS_FILE", tmp_path / "scan_plans.json")
    api = WebApi()
    response = api.scan_plans_save(_custom_payload())
    assert response["ok"] is True and response["item"]["name"] == "下载目录深度扫描"
    listed = api.scan_plans_list()
    assert listed["ok"] is True and len(listed["items"]) == 1
    bad = api.scan_plans_save({"name": "坏", "mode": "custom"})
    assert bad["ok"] is False and "至少" in bad["error"]
    duplicate = api.scan_plans_save(_custom_payload())
    assert duplicate["ok"] is False and "同名" in duplicate["error"]
    assert api.scan_plans_delete("missing")["ok"] is False
    assert api.scan_plans_delete(response["item"]["id"])["ok"] is True
    assert api.scan_plans_list()["items"] == []

    from dreamav.gui_web import ops, server

    assert "data/scan_plans.json" in ops.BACKUP_ALLOWLIST
    assert ops._BACKUP_LABELS["data/scan_plans.json"] == "扫描方案"
    for name in ("scan_plans_list", "scan_plans_save", "scan_plans_delete"):
        assert name in server._ALLOWED
    assert "scan_plans_save" in server._ACCESS_PROTECTED
    assert "scan_plans_delete" in server._ACCESS_PROTECTED


class _FakeResult:
    def __init__(self, path: str, verdict: str, reasons=None) -> None:
        self.path = path
        self.verdict = type("Verdict", (), {"value": verdict})()
        self.score = 0.93
        self.reasons = reasons or []


def test_scan_history_records_replay_spec(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(scan_history, "HISTORY_FILE", tmp_path / "history.json")
    api = WebApi()
    api._scan_mode = "custom"
    api._scan_profile = "ultra"
    api._scan_engines = ["tree", "yara", "packers"]
    api._scan_depth = 4
    api._scan_show_all = True
    api._scan_source = "manual"
    api._scan_started_at = 100.0
    api._scan_target_count = 2
    api._scan_requested_targets = [r"D:\Downloads", r"E:\Samples"]
    api._scan_requested_categories = ["services"]
    api._scan_categories = [{"id": "services", "label": "服务与驱动", "count": 42}]
    api._scan_log_path = tmp_path / "scan.jsonl"
    api._results = [
        _FakeResult(r"D:\Downloads\evil.exe", "malicious", ["资源节尾部高熵", "重复 .rsrc"]),
        _FakeResult(r"D:\Downloads\maybe.exe", "suspicious", ["脚本启发式"]),
    ]
    entry = api._record_scan_history(
        {"scanned": 12, "clean": 10, "malicious": 1, "suspicious": 1, "errors": 0},
        [Path(r"D:\Downloads"), Path(r"E:\Samples"), Path(r"C:\Windows\System32\svchost.exe")],
    )
    assert entry is not None
    saved = scan_history.load(5)[0]
    # 顶层保持兼容：目标数是实际扫描目标数量，分类保留解析结果
    assert saved["targets"] == 2
    assert saved["categories"] == [{"id": "services", "label": "服务与驱动", "count": 42}]
    assert [row["path"] for row in saved["threats"]] == [
        r"D:\Downloads\evil.exe", r"D:\Downloads\maybe.exe",
    ]
    assert saved["threats"][0]["verdict"] == "malicious"
    spec = saved["spec"]
    assert spec == {
        "mode": "custom",
        "targets": [r"D:\Downloads", r"E:\Samples"],
        "categories": ["services"],
        "engines": ["tree", "yara", "packers"],
        "depth": 4,
        "profile": "ultra",
        "show_all": True,
    }
    # 历史返回接口原样带出 spec，供前端一键再次扫描/存为方案
    data = api.scan_history(10)
    assert data["ok"] is True and data["items"][0]["spec"]["targets"] == spec["targets"]