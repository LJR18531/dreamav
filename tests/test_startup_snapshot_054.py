from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.gui_web import ops
from dreamav.gui_web.api import WebApi
from dreamav.scan import startup
from dreamav.scan import startup_snapshot as snapshot


def _item(item_id: str, name: str, enabled: bool, *, exists: bool = True,
          can_disable: bool = True, path: str = "", source: str = "Run") -> dict:
    return {
        "id": item_id,
        "name": name,
        "enabled": enabled,
        "exists": exists,
        "broken": not exists,
        "can_disable": can_disable,
        "path": path or f"C:/Apps/{name}.exe",
        "source": source,
        "command": f'"{name}.exe"',
    }


@pytest.fixture
def iso(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(snapshot, "SNAPSHOT_FILE", tmp_path / "startup" / "snapshot.json")
    state = {
        "items": [
            _item("a", "Alpha", False),
            _item("b", "Beta", True),
            _item("c", "Gamma", True),
        ],
        "calls": [],
        "fail": {},
    }

    def fake_items():
        return {"ok": True, "items": [dict(item, enabled=item.get("enabled")) for item in state["items"]]}

    def fake_disable(item_id: str):
        state["calls"].append(("disable", item_id))
        err = state["fail"].get(item_id)
        if err:
            return {"ok": False, "error": err}
        for item in state["items"]:
            if item["id"] == item_id:
                item["enabled"] = False
        return {"ok": True, "item_id": item_id}

    def fake_enable(item_id: str):
        state["calls"].append(("enable", item_id))
        err = state["fail"].get(item_id)
        if err:
            return {"ok": False, "error": err}
        for item in state["items"]:
            if item["id"] == item_id:
                item["enabled"] = True
        return {"ok": True, "item_id": item_id}

    monkeypatch.setattr(startup, "startup_items", fake_items)
    monkeypatch.setattr(startup, "disable_startup", fake_disable)
    monkeypatch.setattr(startup, "enable_startup", fake_enable)
    return tmp_path, state


def test_snapshot_save_status_delete(iso) -> None:
    tmp, state = iso
    status = snapshot.status()
    assert status["ok"] is True and status["exists"] is False
    assert status["current"] == {"total": 3, "enabled": 2, "disabled": 1}

    saved = snapshot.save()
    assert saved["ok"] is True and saved["saved"] is True
    meta = saved["snapshot"]
    assert meta["counts"] == {"total": 3, "enabled": 2, "disabled": 1}
    assert meta["saved_at_text"]
    path = tmp / "startup" / "snapshot.json"
    assert path.exists()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["version"] == 1 and len(raw["items"]) == 3
    assert raw["items"][0] == {
        "id": "a", "name": "Alpha", "enabled": False,
        "path": "C:/Apps/Alpha.exe", "source": "Run",
    }

    status2 = snapshot.status()
    assert status2["exists"] is True
    assert status2["snapshot"]["counts"]["enabled"] == 2
    assert status2["current"]["enabled"] == 2

    # 修改当前状态后，状态仍显示快照时的计数
    state["items"][0]["enabled"] = True
    status3 = snapshot.status()
    assert status3["snapshot"]["counts"]["disabled"] == 1
    assert status3["current"]["enabled"] == 3

    deleted = snapshot.delete()
    assert deleted == {"ok": True, "deleted": True}
    assert not path.exists()
    assert snapshot.delete() == {"ok": True, "deleted": False}


def test_snapshot_restore_preview_skips_and_new_items(iso) -> None:
    _tmp, state = iso
    # 快照：a 禁用、b 启用、c 启用、d 禁用、e 启用
    snap_items = [
        _item("a", "Alpha", False),
        _item("b", "Beta", True),
        _item("c", "Gamma", True),
        _item("d", "Broken", False, exists=False),
        _item("e", "GoneLater", True),
    ]
    saved = snapshot.save(items=snap_items)
    assert saved["ok"] is True
    # 当前：a 启用（需禁用）、b 禁用（需启用）、c 启用（一致）、d 存在但目标文件缺失（跳过）、e 消失（跳过）、f 新增（不触碰）、g 不可启停（跳过）
    state["items"] = [
        _item("a", "Alpha", True),
        _item("b", "Beta", False),
        _item("c", "Gamma", True),
        _item("d", "Broken", True, exists=False),
        _item("f", "NewAfter", False),
        _item("g", "Locked", True, can_disable=False),
    ]
    snapshot_raw = json.loads((snapshot.SNAPSHOT_FILE).read_text(encoding="utf-8"))
    snapshot_raw["items"].append(_item("g", "Locked", False))
    snapshot.SNAPSHOT_FILE.write_text(json.dumps(snapshot_raw, ensure_ascii=False), encoding="utf-8")

    preview = snapshot.restore(dry_run=True)
    assert preview["ok"] is True and preview["dry_run"] is True
    assert preview["apply_count"] == 2
    assert preview["to_enable"] == 1 and preview["to_disable"] == 1
    assert preview["unchanged"] == 1
    assert [row["id"] for row in preview["plan"]] == ["a", "b"]
    assert preview["plan"][0]["action"] == "disable" and preview["plan"][0]["to"] is False
    assert preview["plan"][1]["action"] == "enable" and preview["plan"][1]["to"] is True
    skipped_ids = {row["id"]: row["reason"] for row in preview["skipped"]}
    assert "e" in skipped_ids and "未找到" in skipped_ids["e"]
    assert "d" in skipped_ids and "目标文件不存在" in skipped_ids["d"]
    assert "g" in skipped_ids and "不支持启停" in skipped_ids["g"]
    assert preview["new_count"] == 1 and preview["new_items"][0]["id"] == "f"
    assert state["calls"] == []


def test_snapshot_restore_confirm_execution_and_failures(iso) -> None:
    _tmp, state = iso
    snapshot.save(items=[
        _item("a", "Alpha", False),
        _item("b", "Beta", True),
        _item("c", "Gamma", True),
    ])
    state["items"] = [
        _item("a", "Alpha", True),
        _item("b", "Beta", False),
        _item("c", "Gamma", True),
    ]

    refused = snapshot.restore(dry_run=False, confirm=False)
    assert refused["ok"] is False and "二次确认" in refused["error"]
    assert state["calls"] == []

    state["fail"]["b"] = "需要管理员权限"
    result = snapshot.restore(dry_run=False, confirm=True)
    assert result["ok"] is True and result["dry_run"] is False
    assert result["succeeded"] == 1
    assert len(result["failed"]) == 1
    assert result["failed"][0]["id"] == "b" and "管理员" in result["failed"][0]["error"]
    assert result["complete"] is False
    assert state["calls"] == [("disable", "a"), ("enable", "b")]
    assert next(item for item in state["items"] if item["id"] == "a")["enabled"] is False

    # 失败项恢复后，第二次预览只剩 b
    state["fail"].clear()
    preview = snapshot.restore(dry_run=True)
    assert [row["id"] for row in preview["plan"]] == ["b"]
    done = snapshot.restore(dry_run=False, confirm=True)
    assert done["succeeded"] == 1 and done["failed"] == [] and done["complete"] is True
    assert all(item["enabled"] == (item["id"] in ("b", "c")) for item in state["items"])


def test_snapshot_invalid_and_missing_file_handling(iso) -> None:
    _tmp, _state = iso
    missing = snapshot.restore(dry_run=True)
    assert missing["ok"] is False and "还没有保存" in missing["error"]

    snapshot.SNAPSHOT_FILE.parent.mkdir(parents=True, exist_ok=True)
    snapshot.SNAPSHOT_FILE.write_text("{broken json", encoding="utf-8")
    status = snapshot.status()
    assert status["ok"] is True and status["exists"] is False and "无法读取" in status["error"]
    bad = snapshot.restore(dry_run=True)
    assert bad["ok"] is False and "无法读取" in bad["error"]
    # save 覆盖损坏文件
    saved = snapshot.save()
    assert saved["ok"] is True and snapshot.status()["exists"] is True


def test_webapi_startup_snapshot_and_backup_allowlist(iso, monkeypatch) -> None:
    tmp, state = iso
    api = WebApi()
    monkeypatch.setattr(api, "_enh_data_dir", lambda: tmp / "data")

    before = api.startup_snapshot_status()
    assert before["ok"] is True and before["exists"] is False
    saved = api.startup_snapshot_save()
    assert saved["ok"] is True
    assert saved["snapshot"]["counts"]["total"] == 3

    state["items"][0]["enabled"] = True
    preview = api.startup_snapshot_restore(True, False)
    assert preview["apply_count"] == 1 and preview["plan"][0]["action"] == "disable"
    applied = api.startup_snapshot_restore(False, True)
    assert applied["ok"] is True and applied["succeeded"] == 1
    assert state["items"][0]["enabled"] is False

    deleted = api.startup_snapshot_delete()
    assert deleted["ok"] is True and deleted["deleted"] is True
    # 审计日志写入临时 data 目录
    audit = tmp / "data" / "ops" / "audit.jsonl"
    assert audit.exists()
    text = audit.read_text(encoding="utf-8")
    assert "snapshot_save" in text and "snapshot_restore" in text and "snapshot_delete" in text

    assert "data/startup/snapshot.json" in ops.BACKUP_ALLOWLIST
    assert ops._BACKUP_LABELS["data/startup/snapshot.json"] == "启动项状态快照"
    assert snapshot.SNAPSHOT_FILE.exists() is False