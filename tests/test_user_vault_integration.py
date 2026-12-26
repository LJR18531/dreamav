"""保险库 Web API/UI 接线与勒索告警自动锁定联动。"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.guard import Guard
from dreamav.gui_web.api import WebApi
from dreamav.user_vault import UserVault, _default_backend

pytestmark = pytest.mark.skipif(not _default_backend().is_file(),
                                reason="Rust vaultctl release backend is not built")
PASS = "correct horse battery staple"
NEW_PASS = "new vault passphrase 987"


def test_vault_web_api_full_manual_workflow(tmp_path: Path) -> None:
    api = WebApi(project_root=tmp_path)
    api._user_vault = UserVault(tmp_path / "vault")
    before = api.user_vault_status()
    assert before["ok"] and before["initialized"] is False and before["unlocked"] is False
    assert api.user_vault_list()["ok"] is False
    # MB -> byte 配额接口和口令长度限制
    assert api.user_vault_initialize("short", 2, 1, 10)["ok"] is False
    init = api.user_vault_initialize(PASS, 2, 1, 10)
    assert init["ok"] and init["capacity_bytes"] == 2 * 1024 * 1024
    assert init["max_file_bytes"] == 1024 * 1024 and init["max_items"] == 10
    assert init["unlocked"] is False
    wrong = api.user_vault_unlock("wrong passphrase 123")
    assert wrong["ok"] is False and api.user_vault_status()["unlocked"] is False
    unlocked = api.user_vault_unlock(PASS)
    assert unlocked["ok"] and unlocked["unlocked"] is True

    src = tmp_path / "report.txt"
    src.write_bytes(b"vault web api data" * 100)
    added = api.user_vault_add(str(src))
    assert added["ok"] and added["item"]["size"] == src.stat().st_size
    listed = api.user_vault_list()
    assert listed["ok"] and len(listed["items"]) == 1
    item = listed["items"][0]
    assert item["name"] == "report.txt" and item["source_path"] == str(src.resolve())
    dest = tmp_path / "restored.txt"
    extracted = api.user_vault_extract(item["id"], str(dest))
    assert extracted["ok"] and dest.read_bytes() == src.read_bytes()
    assert api.user_vault_extract(item["id"], str(dest))["ok"] is False  # 不覆盖已有文件

    # 容量设置按 MB 整数输入；缩容不能低于已用密文。
    assert api.user_vault_set_quota(0.5, 1, 10)["ok"] is False
    assert api.user_vault_set_quota(3, 2, 20)["ok"] is True
    quota = api.user_vault_status()
    assert quota["capacity_bytes"] == 3 * 1024 * 1024 and quota["max_file_bytes"] == 2 * 1024 * 1024
    assert quota["max_items"] == 20
    assert api.user_vault_set_quota(0.001, 1, 20)["ok"] is False

    assert api.user_vault_change_passphrase(PASS, NEW_PASS)["ok"] is True
    locked = api.user_vault_lock()
    assert locked["ok"] and locked["unlocked"] is False
    assert api.user_vault_list()["ok"] is False
    assert api.user_vault_unlock(PASS)["ok"] is False
    assert api.user_vault_unlock(NEW_PASS)["ok"] is True
    dest2 = tmp_path / "restored2.txt"
    assert api.user_vault_extract(item["id"], str(dest2))["ok"] is True
    assert dest2.read_bytes() == src.read_bytes()
    removed = api.user_vault_remove(item["id"])
    assert removed["ok"] and api.user_vault_list()["items"] == []


def test_ransomware_burst_callback_locks_once_and_failure_does_not_break_monitor(tmp_path: Path) -> None:
    calls: list[str] = []
    guard = Guard({"mode": "monitor", "file": True, "autostart": False,
                   "process": False, "registry": False, "services": False,
                   "tasks": False, "browser": False, "self_protection": False,
                   "ransomware_threshold": 5, "ransomware_window": 10,
                   "ransomware_cooldown": 60},
                  data_dir=tmp_path / "guard-data", ransomware_lock_callback=calls.append)
    try:
        for index in range(5):
            guard._observe_file_burst(str(tmp_path / f"doc{index}.docx"), str(tmp_path))
        assert calls == ["burst:5"]
        for index in range(5, 9):
            guard._observe_file_burst(str(tmp_path / f"doc{index}.docx"), str(tmp_path))
        assert calls == ["burst:5"]  # 冷却窗口不重复刷联动
        event = [row for row in guard.events() if row.get("rule") == "ransomware.burst"][0]
        assert "自动锁定" in event["detail"]
    finally:
        guard.stop()

    # 回调失败只记录错误，不拖垮文件监控；非临界诱饵状态不锁库。
    guard2 = Guard({"mode": "monitor", "file": False, "autostart": False,
                    "process": False, "registry": False, "services": False,
                    "tasks": False, "browser": False, "self_protection": False},
                   data_dir=tmp_path / "guard-data2",
                   ransomware_lock_callback=lambda _reason: (_ for _ in ()).throw(RuntimeError("boom")))
    try:
        guard2._lock_user_vault_on_ransomware("test")
        assert "boom" in str(guard2.status().get("last_error"))
    finally:
        guard2.stop()


def test_api_callback_auto_locks_only_an_unlocked_existing_vault(tmp_path: Path) -> None:
    api = WebApi(project_root=tmp_path)
    assert api._lock_user_vault_for_ransomware("burst:30") == {"locked": False}
    vault = UserVault(tmp_path / "vault")
    api._user_vault = vault
    assert api._lock_user_vault_for_ransomware("burst:30") == {"locked": False}  # 未初始化
    vault.initialize(PASS)
    vault.unlock(PASS)
    assert vault.status()["unlocked"] is True
    events: list[dict] = []
    api._emit = lambda event: events.append(event)  # type: ignore[method-assign]
    assert api._lock_user_vault_for_ransomware("decoy") == {"locked": True}
    assert vault.status()["unlocked"] is False
    assert events and events[-1]["type"] == "user_vault"
    assert events[-1]["payload"]["action"] == "auto_locked"
    assert api._lock_user_vault_for_ransomware("decoy") == {"locked": False}


def test_vault_ui_routes_and_no_passphrase_persistence_are_wired(tmp_path: Path) -> None:
    from dreamav.gui_web import server

    for name in ("user_vault_status", "user_vault_initialize", "user_vault_unlock",
                 "user_vault_lock", "user_vault_list", "user_vault_pick_file",
                 "user_vault_add", "user_vault_extract", "user_vault_remove",
                 "user_vault_set_quota", "user_vault_change_passphrase"):
        assert name in server._ALLOWED and name in server._GUARD_WRITES
        assert name in server._ACCESS_PROTECTED
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "vault.js").read_text(encoding="utf-8")
    app = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    for token in ('data-panel="vault"', 'data-view="vault"', 'vault-init-pass',
                  'vault-unlock-pass', 'vault-source', 'vault-pick-file', 'vault-add',
                  'vault-lock-btn', 'vault-change-pass', 'src="vault.js"'):
        assert token in html
    assert "vault: { title: '加密保险库'" in app
    for token in ("user_vault_initialize", "user_vault_unlock", "user_vault_add",
                  "user_vault_extract", "user_vault_remove", "user_vault_set_quota",
                  "user_vault_change_passphrase", "autocomplete=\"new-password\""):
        if token.startswith("autocomplete"):
            assert token in html
        else:
            assert token in js
    # 不把口令存入 localStorage/sessionStorage；也不在状态文本里持久化。
    assert "localStorage" not in js and "sessionStorage" not in js
    assert "passphrase_plain" not in js


def test_vault_backup_web_api_and_ui_route(tmp_path: Path) -> None:
    from dreamav.gui_web import server

    api = WebApi(project_root=tmp_path)
    api._user_vault = UserVault(tmp_path / "vault")
    assert api.user_vault_initialize(PASS, 4, 2, 20)["ok"]
    assert api.user_vault_unlock(PASS)["ok"]
    docs = tmp_path / "docs-to-backup"
    docs.mkdir()
    (docs / "one.txt").write_bytes(b"first scheduled doc")
    added = api.user_vault_backup_add("文档", str(docs), 60)
    assert added["ok"] is True and added["job"]["interval_minutes"] == 60
    job = added["job"]
    try:
        st = api.user_vault_backups_status()
        assert st["ok"] and st["job_count"] == 1 and st["vault_unlocked"] is True
        assert st["scheduler_running"] is True
        assert api.user_vault_backup_add("bad", str(docs), 60)["ok"] is False
        assert api.user_vault_backup_add("bad interval", str(tmp_path / "other"), 0.5)["ok"] is False
        (tmp_path / "other").mkdir()
        assert api.user_vault_backup_update(job["id"], "改名", 30, None, 1)["ok"]
        assert api.user_vault_backup_update(job["id"], "旧 revision", None, False, 1)["ok"] is False
        first = api.user_vault_backup_run(job["id"])
        assert first["ok"] and first["added"] == 1 and first["skipped"] == 0
        (docs / "one.txt").write_bytes(b"first scheduled doc - changed")
        second = api.user_vault_backup_run(job["id"])
        assert second["ok"] and second["added"] == 1 and second["skipped"] == 0
        assert len(api.user_vault_list()["items"]) == 2
        api.user_vault_lock()
        locked = api.user_vault_backup_run(job["id"])
        assert locked["ok"] is False and locked["status"] == "waiting_unlocked"
        assert api.user_vault_unlock(PASS)["ok"]
        assert api.user_vault_backup_remove(job["id"])["ok"]
        assert api.user_vault_backup_remove(job["id"])["ok"] is False
    finally:
        if api._vault_backup_manager is not None:
            api._vault_backup_manager.stop_scheduler()
    for name in ("user_vault_backups_status", "user_vault_backup_pick_folder",
                 "user_vault_backup_add", "user_vault_backup_update",
                 "user_vault_backup_remove", "user_vault_backup_run"):
        assert name in server._ALLOWED and name in server._GUARD_WRITES
        assert name in server._ACCESS_PROTECTED
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "vault_backups.js").read_text(encoding="utf-8")
    for token in ("vault-backup-root", "vault-backup-pick", "vault-backup-add",
                  "vault-backup-interval", "vault-backup-list", 'src="vault_backups.js"'):
        assert token in html
    for token in ("user_vault_backups_status", "user_vault_backup_add",
                  "user_vault_backup_update", "user_vault_backup_remove",
                  "user_vault_backup_run", "dreamav:vault-state"):
        assert token in js
