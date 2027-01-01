"""0.68.0 跨模块可靠性加固：隔离区 / 信任库 / 安全日志 / 报告导出。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.report import builder
from dreamav.report.security_log import SecurityEvent, SecurityLog
from dreamav.scan import history as scan_history
from dreamav.scan.quarantine import Quarantine
from dreamav.trust.store import TrustStore


def _make_entry(root: Path, *, pq: bool = False, sha: str = "a" * 64,
                original: str | None = None) -> tuple[Quarantine, Path, bytes]:
    src = root.parent / "sample.bin"
    data = b"MZ" + bytes(range(32)) * 3
    src.write_bytes(data)
    vault = Quarantine(root, pq=pq)
    vault.add(src, sha, "malicious", 0.9, ["测试"])
    return vault, src, data


def test_quarantine_rejects_bad_sha_and_traversal(tmp_path: Path) -> None:
    vault = Quarantine(tmp_path / "q", pq=False)
    evil = "../evil"
    assert vault.contains(evil) is False
    assert vault.remove(evil) is False
    for bad in (evil, "a" * 63, "g" * 64, "", None):
        with pytest.raises(ValueError):
            vault.read_bytes(bad)  # type: ignore[arg-type]
    assert not (tmp_path / "evil.quar").exists()
    assert not (tmp_path / "evil.json").exists()


def test_quarantine_restore_refuses_overwrite_and_is_atomic(tmp_path: Path) -> None:
    vault, src, data = _make_entry(tmp_path / "q")
    target = tmp_path / "restore.bin"
    target.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        vault.restore("a" * 64, target)
    assert target.read_bytes() == b"existing"

    restored = vault.restore("a" * 64, target, overwrite=True)
    assert restored == target and target.read_bytes() == data
    assert not list(tmp_path.glob("*.tmp"))

    # 未显式指定目标时使用原始绝对路径；原路径已有文件默认拒绝覆盖。
    with pytest.raises(FileExistsError):
        vault.restore("a" * 64)
    assert src.read_bytes() == data


def test_quarantine_restore_requires_original_path(tmp_path: Path) -> None:
    vault = Quarantine(tmp_path / "q", pq=False)
    vault.add_bytes("", b"abc", "b" * 64, "malicious", 0.8, [])
    with pytest.raises(ValueError):
        vault.restore("b" * 64)


def test_quarantine_verify_detects_valid_tampered_and_orphan(tmp_path: Path) -> None:
    vault, _src, data = _make_entry(tmp_path / "q")
    ok = vault.verify_entry("a" * 64)
    assert ok["ok"] is True and ok["size"] == len(data)
    assert vault.verify_all()["ok"] is True

    blob = tmp_path / "q" / ("a" * 64 + ".quar")
    original_blob = blob.read_bytes()
    blob.write_bytes(original_blob[:-1] + bytes([original_blob[-1] ^ 0xFF]))
    broken = vault.verify_entry("a" * 64)
    assert broken["ok"] is False and broken["errors"]
    assert vault.verify_all()["ok"] is False

    blob.write_bytes(original_blob)
    (tmp_path / "q" / ("c" * 64 + ".quar")).write_bytes(b"orphan")
    report = vault.verify_all()
    assert report["ok"] is False
    assert "c" * 64 in report["orphan_blobs"]
    assert any(item["sha256"] == "c" * 64 for item in report["failed"])

    # 元数据 SHA 与文件名不一致时必须拒绝读取，而不是读到别的条目。
    meta = tmp_path / "q" / ("a" * 64 + ".json")
    payload = json.loads(meta.read_text(encoding="utf-8"))
    payload["sha256"] = "d" * 64
    meta.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(Exception):
        vault.read_bytes("a" * 64)
    assert vault.verify_entry("a" * 64)["ok"] is False


def test_quarantine_migrate_handles_corrupt_metadata(tmp_path: Path) -> None:
    root = tmp_path / "q"
    root.mkdir()
    (root / ("e" * 64 + ".json")).write_text("[1, 2, 3]", encoding="utf-8")
    (root / ("f" * 64 + ".json")).write_text(
        json.dumps({"sha256": "1" * 64, "version": 1}), encoding="utf-8")
    report = Quarantine(root, pq=True).migrate_pq()
    assert report["migrated"] == 0
    assert report["ok"] is False


def test_trust_store_rolls_back_when_legacy_save_fails(tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    store = TrustStore(tmp_path / "trust.json", legacy_path=tmp_path / "legacy.txt")
    first, error = store.add_hash("a" * 64, "C:/a.bin")
    assert first is not None and not error
    before_hashes = store.hashes
    before_json = (tmp_path / "trust.json").read_text(encoding="utf-8")

    def deny() -> tuple[bool, str]:
        return False, "模拟旧白名单写入失败"

    monkeypatch.setattr(store, "_save_legacy", deny)
    added, err = store.add_hash("b" * 64, "C:/b.bin")
    assert added is None
    assert "旧白名单" in err
    assert store.hashes == before_hashes
    assert not store.is_trusted_path(tmp_path / "x", "b" * 64)
    assert "b" * 64 not in (tmp_path / "trust.json").read_text(encoding="utf-8")

    removed, err = store.remove_hash("a" * 64)
    assert removed is False and "旧白名单" in err
    assert store.is_trusted_hash("a" * 64)
    assert (tmp_path / "trust.json").read_text(encoding="utf-8") == before_json

    monkeypatch.setattr(store, "_save_legacy", lambda: (True, ""))
    count, missing, err = store.remove_many(["a" * 64])
    assert count == 1 and not missing and not err
    assert not store.is_trusted_hash("a" * 64)


def test_trust_store_rolls_back_when_json_save_fails(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    store = TrustStore(tmp_path / "trust.json", legacy_path=tmp_path / "legacy.txt")
    store.add_hash("c" * 64, "C:/c.bin")
    snapshot = store.hashes

    def deny() -> tuple[bool, str]:
        return False, "模拟 JSON 写入失败"

    monkeypatch.setattr(store, "_save", deny)
    added, err = store.add_hash("d" * 64, "C:/d.bin")
    assert added is None and "JSON" in err
    assert store.hashes == snapshot
    assert store.get("d" * 64) is None


def test_security_log_keeps_buffer_on_write_failure(tmp_path: Path) -> None:
    blocker = tmp_path / "blocked"
    blocker.write_text("not a directory", encoding="utf-8")
    log = SecurityLog(blocker / "security.log")
    log.append(SecurityEvent(subject="evil.exe", action="触犯规则", result="已隔离"))
    log.flush()
    assert log.last_error
    assert log._buffer, "写入失败时不能丢弃尚未落盘的安全事件"

    blocker.unlink()
    log.flush()
    assert not log.last_error
    assert not log._buffer
    text = log.export()
    assert "evil.exe" in text and "【1】" in text


def test_scan_report_same_second_does_not_overwrite(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    original = builder.time.strftime

    def fixed(fmt: str, *args):  # type: ignore[no-untyped-def]
        if fmt == "%Y%m%d_%H%M%S":
            return "20260101_120000"
        return original(fmt, *args)

    monkeypatch.setattr(builder.time, "strftime", fixed)
    first_html, first_json = builder.build_scan_report([], out_dir=tmp_path, title="第一次")
    second_html, second_json = builder.build_scan_report([], out_dir=tmp_path, title="第二次")
    assert first_html != second_html and first_json != second_json
    assert first_html.exists() and first_json.exists()
    assert second_html.exists() and second_json.exists()
    assert "第一次" in first_html.read_text(encoding="utf-8")
    assert "第二次" in second_html.read_text(encoding="utf-8")
    assert json.loads(second_json.read_text(encoding="utf-8"))["count"] == 0
    assert not list(tmp_path.glob("*.tmp"))


def test_scan_history_remove_single_entry(tmp_path: Path,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "history.json"
    monkeypatch.setattr(scan_history, "HISTORY_FILE", path)
    first = scan_history.append({"finished_ts": 1.0, "stats": {"scanned": 1}})
    second = scan_history.append({"finished_ts": 2.0, "stats": {"scanned": 2}})
    assert scan_history.remove("does-not-exist") is False
    assert len(scan_history.load(10)) == 2

    assert scan_history.remove(first["id"]) is True
    remaining = scan_history.load(10)
    assert [row["id"] for row in remaining] == [second["id"]]
    assert not list(tmp_path.glob("*.tmp"))

    from dreamav.gui_web.api import WebApi

    result = WebApi().scan_history_remove(second["id"])
    assert result["ok"] is True and result["removed"] == 1
    assert scan_history.load(10) == []
    assert WebApi().scan_history_remove(second["id"])["removed"] == 0
