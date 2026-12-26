"""保险库定时/自动文件夹备份：仅解锁运行、增量、配额与边界。"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from dreamav.user_vault import UserVault, _default_backend
from dreamav.vault_backup import VaultBackupError, VaultBackupManager

pytestmark = pytest.mark.skipif(not _default_backend().is_file(),
                                reason="Rust vaultctl release backend is not built")
PASS = "correct horse battery staple"


def _vault(tmp_path: Path, **kwargs: object) -> UserVault:
    vault = UserVault(tmp_path / "vault")
    vault.initialize(PASS, **kwargs)  # type: ignore[arg-type]
    vault.unlock(PASS)
    return vault


def _docs(tmp_path: Path) -> Path:
    root = tmp_path / "docs"
    root.mkdir(exist_ok=True)
    return root


def _manager(vault: UserVault, tmp_path: Path, now: list[float], **kwargs: object) -> VaultBackupManager:
    return VaultBackupManager(vault, schedule_path=tmp_path / "schedules.json",
                              clock=lambda: now[0], **kwargs)  # type: ignore[arg-type]


def test_job_crud_validation_and_stale_revision(tmp_path: Path) -> None:
    now = [10_000.0]
    vault = _vault(tmp_path)
    manager = _manager(vault, tmp_path, now)
    docs = _docs(tmp_path)
    for bad in ("", str(tmp_path / "missing"), str(tmp_path), str(vault.root)):
        with pytest.raises(VaultBackupError):
            manager.add_job("bad", bad, 60)
    with pytest.raises(VaultBackupError, match="间隔"):
        manager.add_job("bad", str(docs), 4)
    job = manager.add_job("工作文档", str(docs), 5)
    assert job["name"] == "工作文档" and job["enabled"] is True and job["revision"] == 1
    assert job["next_run"] == 10_000.0 and job["root"] == str(docs.resolve())
    with pytest.raises(VaultBackupError, match="已有"):
        manager.add_job("重复", str(docs), 60)
    updated = manager.update_job(job["id"], name="新名字", interval_minutes=15, expected_revision=1)
    assert updated["name"] == "新名字" and updated["interval_minutes"] == 15 and updated["revision"] == 2
    with pytest.raises(VaultBackupError, match="已被"):
        manager.update_job(job["id"], enabled=False, expected_revision=1)
    disabled = manager.update_job(job["id"], enabled=False, expected_revision=2)
    assert disabled["enabled"] is False and disabled["revision"] == 3
    status = manager.status()
    assert status["ok"] and status["job_count"] == 1 and status["vault_unlocked"] is True
    assert "scheduler_running" in status
    assert manager.remove_job(job["id"]) is True
    assert manager.remove_job(job["id"]) is False
    assert manager.status()["jobs"] == []
    # 计划文件只保存源文件夹路径/摘要，不含口令、密钥或内容哈希。
    text = (tmp_path / "schedules.json").read_text(encoding="utf-8")
    assert PASS not in text and "dek_hex" not in text and "sha256" not in text


def test_locked_due_job_waits_without_advancing_then_runs_after_unlock(tmp_path: Path) -> None:
    now = [1000.0]
    docs = _docs(tmp_path)
    (docs / "a.txt").write_bytes(b"alpha document")
    vault = _vault(tmp_path)
    manager = _manager(vault, tmp_path, now)
    job = manager.add_job("文档", str(docs), 5)
    vault.lock()
    waiting = manager.run_due(now=2000.0)
    assert waiting["waiting_unlocked"] is True and waiting["ran"] == [] and waiting["due"] == 1
    assert manager.status()["jobs"][0]["next_run"] == 1000.0
    manual_locked = manager.run_job(job["id"], manual=True)
    assert manual_locked["ok"] is False and manual_locked["status"] == "waiting_unlocked"
    assert vault.list_items.__self__ is vault and vault.status()["unlocked"] is False
    now[0] = 2000.0
    vault.unlock(PASS)
    ran = manager.run_due(now=2000.0)
    assert ran["ok"] is True and ran["due"] == 1 and len(ran["ran"]) == 1
    result = ran["ran"][0]
    assert result["status"] == "ok" and result["added"] == 1 and result["skipped"] == 0
    assert [item["name"] for item in vault.list_items()] == ["a.txt"]
    after = manager.status()["jobs"][0]
    assert after["next_run"] == 2000.0 + 5 * 60 and after["last_added"] == 1
    assert manager.run_due(now=2299.0)["due"] == 0
    later = manager.run_due(now=2300.0)
    assert later["ran"][0]["added"] == 0 and later["ran"][0]["skipped"] == 1


def test_incremental_adds_new_and_changed_files_without_deleting_originals(tmp_path: Path) -> None:
    now = [5000.0]
    docs = _docs(tmp_path)
    (docs / "sub").mkdir()
    a = docs / "a.txt"
    b = docs / "sub" / "b.bin"
    a.write_bytes(b"version-one")
    b.write_bytes(bytes(range(256)))
    (docs / "~$lockfile.docx").write_bytes(b"ignored temporary")
    (docs / ".dreamav-hidden.tmp").write_bytes(b"ignored internal")
    vault = _vault(tmp_path, capacity_bytes=4 * 1024 * 1024, max_file_bytes=2 * 1024 * 1024,
                   max_items=20)
    manager = _manager(vault, tmp_path, now)
    job = manager.add_job("docs", str(docs), 60)
    first = manager.run_job(job["id"], manual=True)
    assert first["status"] == "ok" and first["added"] == 2 and first["skipped"] == 0
    metas = vault.list_items()
    assert {item["name"] for item in metas} == {"a.txt", "b.bin"}
    assert all(item["mtime_ns"] > 0 for item in metas)
    assert a.read_bytes() == b"version-one" and len(b.read_bytes()) == 256  # 原件保留

    second = manager.run_job(job["id"], manual=True)
    assert second["status"] == "ok" and second["added"] == 0 and second["skipped"] == 2

    # 同长度修改内容：通过新的 mtime 识别为新版本，不覆盖旧安全副本。
    old_stat = a.stat()
    a.write_bytes(b"version-two")
    os.utime(a, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns + 2_000_000_000))
    third = manager.run_job(job["id"], manual=True)
    assert third["status"] == "ok" and third["added"] == 1 and third["skipped"] == 1
    versions = [item for item in vault.list_items() if item["name"] == "a.txt"]
    assert len(versions) == 2
    assert {item["sha256"] for item in versions} == {
        __import__("hashlib").sha256(b"version-one").hexdigest(),
        __import__("hashlib").sha256(b"version-two").hexdigest(),
    }
    assert a.read_bytes() == b"version-two"


def test_capacity_stops_without_eviction_and_resumes_after_quota_increase(tmp_path: Path) -> None:
    now = [7000.0]
    docs = _docs(tmp_path)
    (docs / "c1.txt").write_bytes(b"first")
    (docs / "c2.txt").write_bytes(b"second")
    vault = _vault(tmp_path, capacity_bytes=4 * 1024 * 1024, max_file_bytes=1024 * 1024, max_items=1)
    manager = _manager(vault, tmp_path, now)
    job = manager.add_job("capacity", str(docs), 30)
    first = manager.run_job(job["id"], manual=True)
    assert first["status"] == "partial" and first["added"] == 1 and first["stop_reason"] == "capacity"
    assert first["failed"] == 0 and "条目数" in first["error"] or "上限" in first["error"]
    assert len(vault.list_items()) == 1  # 已保存的安全副本不被驱逐
    vault.set_quota(max_items=2)
    resumed = manager.run_job(job["id"], manual=True)
    assert resumed["status"] == "ok" and resumed["added"] == 1 and resumed["skipped"] == 1
    assert len(vault.list_items()) == 2


def test_file_count_budget_does_not_starve_later_files_and_reports_truncation(tmp_path: Path) -> None:
    now = [9000.0]
    docs = _docs(tmp_path)
    (docs / "f1.txt").write_bytes(b"one")
    (docs / "f2.txt").write_bytes(b"two")
    vault = _vault(tmp_path)
    manager = _manager(vault, tmp_path, now, max_files_per_run=1)
    job = manager.add_job("limited", str(docs), 60)
    first = manager.run_job(job["id"], manual=True)
    assert first["added"] == 1 and first["truncated"] is True and first["status"] == "partial"
    assert "最多处理 1 个文件" in first["error"]
    second = manager.run_job(job["id"], manual=True)
    assert second["added"] == 1 and second["skipped"] == 1 and second["truncated"] is False
    assert second["status"] == "ok"
    assert {item["name"] for item in vault.list_items()} == {"f1.txt", "f2.txt"}


def test_oversize_source_is_reported_not_truncated_or_loaded(tmp_path: Path) -> None:
    now = [11_000.0]
    docs = _docs(tmp_path)
    (docs / "large.bin").write_bytes(b"x" * (1024 * 1024 + 1))
    vault = _vault(tmp_path, capacity_bytes=4 * 1024 * 1024, max_file_bytes=1024 * 1024, max_items=10)
    manager = _manager(vault, tmp_path, now)
    job = manager.add_job("large", str(docs), 60)
    result = manager.run_job(job["id"], manual=True)
    assert result["ok"] is False and result["status"] == "partial"
    assert result["added"] == 0 and result["failed"] == 1
    assert "单文件上限" in result["error"] and vault.list_items() == []
    # 计划仍可读取，上次状态已持久化。
    saved = json.loads((tmp_path / "schedules.json").read_text(encoding="utf-8"))
    assert saved["jobs"][0]["last_failed"] == 1 and saved["jobs"][0]["last_status"] == "partial"
