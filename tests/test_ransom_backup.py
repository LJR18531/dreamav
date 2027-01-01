from __future__ import annotations

import json
import os

from dreamav.guard import ransom_backup as rb
from dreamav.r0 import filter_client as fc


def _event(path: str, **extra):
    event = {
        "message_type": "backup", "operation": "write", "request_id": 7,
        "process_id": 1234, "path": path, "path_error": "",
    }
    event.update(extra)
    return event


def test_protocol_constants_expose_backup_port():
    assert fc.BACKUP_PORT == r"\DreamAVFilterBackupPort"
    assert fc.MESSAGE_BACKUP_REQUEST == 3
    assert fc.OP_WRITE == 3
    assert fc.OP_DELETE == 4
    assert fc.OP_RENAME == 5
    assert fc.OP_TRUNCATE == 6


def test_backup_message_decodes_all_destructive_operations():
    expected = {
        fc.OP_WRITE: "write",
        fc.OP_DELETE: "delete",
        fc.OP_RENAME: "rename",
        fc.OP_TRUNCATE: "truncate",
    }
    for raw_operation, name in expected.items():
        raw = fc._FileMessage()
        raw.message_type = fc.MESSAGE_BACKUP_REQUEST
        raw.operation = raw_operation
        raw.request_id = 9
        raw.path = r"\Device\HarddiskVolume1\tmp\x.txt"
        item = fc._message_dict(raw)
        assert item["message_type"] == "backup"
        assert item["operation"] == name
        assert item["request_id"] == 9


def test_backup_runs_before_rename_delete_and_truncate(tmp_path):
    broker = rb.PreWriteBackupBroker(
        tmp_path / "backup", backup_operations={"rename", "delete", "truncate"})
    for index, operation in enumerate(("rename", "delete", "truncate")):
        source = tmp_path / f"{operation}.txt"
        source.write_text(f"original {operation}", encoding="utf-8")
        assert broker.handle_message(
            _event(str(source), operation=operation, request_id=100 + index)
        ) == fc.DECISION_ALLOW
    records = [
        json.loads(line) for line in
        (tmp_path / "backup" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [record["operation"] for record in records] == ["rename", "delete", "truncate"]
    for record in records:
        with open(record["backup"], "rb") as handle:
            assert handle.read() == f"original {record['operation']}".encode("utf-8")
    # Unknown operations must still be ignored without copying.
    bad = tmp_path / "unknown.txt"
    bad.write_text("should not back up", encoding="utf-8")
    assert broker.handle_message(
        _event(str(bad), operation="lock")
    ) == fc.DECISION_ALLOW
    assert broker.stats["backed_up"] == 3


def test_backup_original_before_write_and_reply_allow(tmp_path):
    source = tmp_path / "document.txt"
    source.write_text("original content", encoding="utf-8")
    broker = rb.PreWriteBackupBroker(tmp_path / "backup")

    class Client:
        def __init__(self):
            self.replies = []
        def reply_scan(self, message_id, request_id, decision):
            self.replies.append((message_id, request_id, decision))

    client = Client()
    decision = broker.process_message(42, _event(str(source)), client)
    assert decision == fc.DECISION_ALLOW
    assert client.replies == [(42, 7, fc.DECISION_ALLOW)]
    backups = [p for p in (tmp_path / "backup").iterdir() if p.suffix == ".bak"]
    assert len(backups) == 1
    assert backups[0].read_bytes() == b"original content"
    lines = (tmp_path / "backup" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["path"] == str(source)
    assert record["size"] == len("original content")
    assert len(record["sha256"]) == 64

    # A second write in the dedupe window must keep the first original version.
    source.write_text("encrypted by simulation", encoding="utf-8")
    decision2 = broker.process_message(43, _event(str(source)), client)
    assert decision2 == fc.DECISION_ALLOW
    assert broker.stats["deduped"] == 1
    assert backups[0].read_text(encoding="utf-8") == "original content"


def test_backup_skips_missing_empty_oversized_and_backup_dir(tmp_path):
    backup_dir = tmp_path / "backup"
    broker = rb.PreWriteBackupBroker(backup_dir, max_file_bytes=8)
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 64)
    missing = tmp_path / "missing.txt"
    for path in (str(empty), str(big), str(missing), str(backup_dir / "x.bak")):
        assert broker.handle_message(_event(path)) == fc.DECISION_ALLOW
    assert broker.stats["skipped"] >= 4
    assert broker.stats["backed_up"] == 0
    assert not list(backup_dir.glob("*.bak"))


def test_backup_block_on_failure_when_configured(tmp_path, monkeypatch):
    source = tmp_path / "important.docx"
    source.write_bytes(b"secret")
    broker = rb.PreWriteBackupBroker(tmp_path / "backup", block_on_failure=True)

    def fail_copy(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(rb.shutil, "copyfile", fail_copy)
    assert broker.handle_message(_event(str(source))) == fc.DECISION_BLOCK
    assert broker.stats["failed"] == 1 and broker.stats["blocked"] == 1


def test_backup_fail_open_by_default(tmp_path, monkeypatch):
    source = tmp_path / "important.docx"
    source.write_bytes(b"secret")
    broker = rb.PreWriteBackupBroker(tmp_path / "backup")

    monkeypatch.setattr(rb.shutil, "copyfile",
                        lambda src, dst: (_ for _ in ()).throw(OSError("disk full")))
    assert broker.handle_message(_event(str(source))) == fc.DECISION_ALLOW
    assert broker.stats["failed"] == 1 and broker.stats["blocked"] == 0


def test_backup_ignores_non_backup_messages(tmp_path):
    broker = rb.PreWriteBackupBroker(tmp_path / "backup")
    assert broker.handle_message({"message_type": "scan", "operation": "scan"}) == fc.DECISION_ALLOW
    assert broker.handle_message({"message_type": "event", "operation": "open"}) == fc.DECISION_ALLOW
    assert broker.stats["skipped"] == 2


def test_run_forever_consumes_messages_and_stops(tmp_path):
    source = tmp_path / "note.txt"
    source.write_text("hello", encoding="utf-8")
    broker = rb.PreWriteBackupBroker(tmp_path / "backup")

    class StopAfterReply:
        def __init__(self):
            self.replies = []
        def read_message(self, timeout=0.5):
            if not self.replies:
                return 1, _event(str(source))
            raise rb.FilterError("driver disconnected")
        def reply_scan(self, message_id, request_id, decision):
            self.replies.append((message_id, request_id, decision))

    client = StopAfterReply()
    processed = broker.run_forever(client, stop_event=None, poll_timeout=0.05)
    assert processed == 1
    assert client.replies == [(1, 7, fc.DECISION_ALLOW)]
    assert broker.stats["backed_up"] == 1


def test_default_skips_normal_delete_and_rename(tmp_path):
    # 用户正常删除/重命名自己的文件时，不应默认复制一份占用空间。
    broker = rb.PreWriteBackupBroker(tmp_path / "backup")
    delete_me = tmp_path / "delete.txt"
    rename_me = tmp_path / "rename.txt"
    truncate_me = tmp_path / "truncate.txt"
    for path in (delete_me, rename_me, truncate_me):
        path.write_text("original", encoding="utf-8")
    assert broker.handle_message(_event(str(delete_me), operation="delete")) == fc.DECISION_ALLOW
    assert broker.handle_message(_event(str(rename_me), operation="rename")) == fc.DECISION_ALLOW
    assert broker.handle_message(_event(str(truncate_me), operation="truncate")) == fc.DECISION_ALLOW
    assert broker.stats["backed_up"] == 1
    assert broker.stats["skipped"] == 2
    lines = (tmp_path / "backup" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["operation"] for line in lines] == ["truncate"]


def test_backup_total_quota_prunes_oldest_and_compacts_manifest(tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(rb.time, "time", lambda: clock[0])
    broker = rb.PreWriteBackupBroker(
        tmp_path / "backup", max_total_bytes=12, retention_seconds=0)
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_bytes(b"12345678")   # 8 bytes
    second.write_bytes(b"abcdefgh")  # 8 bytes
    assert broker.handle_message(_event(str(first), operation="write")) == fc.DECISION_ALLOW
    first_backup = next((tmp_path / "backup").glob("*.bak"))
    assert first_backup.stat().st_size == 8
    clock[0] += 10
    os.utime(first_backup, (500, 500))
    assert broker.handle_message(_event(str(second), operation="write")) == fc.DECISION_ALLOW
    backups = list((tmp_path / "backup").glob("*.bak"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == b"abcdefgh"
    assert broker.stats["pruned"] == 1
    records = [json.loads(line) for line in
               (tmp_path / "backup" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1 and records[0]["path"] == str(second)


def test_backup_retention_and_quota_skip_oversize(tmp_path, monkeypatch):
    clock = [2000.0]
    monkeypatch.setattr(rb.time, "time", lambda: clock[0])
    broker = rb.PreWriteBackupBroker(
        tmp_path / "backup", max_total_bytes=16, retention_seconds=60)
    old = tmp_path / "old.txt"
    new = tmp_path / "new.txt"
    old.write_bytes(b"old-data")
    new.write_bytes(b"new-data")
    assert broker.handle_message(_event(str(old), operation="write")) == fc.DECISION_ALLOW
    old_backup = next((tmp_path / "backup").glob("*.bak"))
    os.utime(old_backup, (1900, 1900))
    clock[0] = 2100.0
    assert broker.handle_message(_event(str(new), operation="write")) == fc.DECISION_ALLOW
    assert not old_backup.exists()
    assert broker.stats["pruned"] == 1

    # 单文件大于总配额时直接跳过，不复制也不阻断。
    broker2 = rb.PreWriteBackupBroker(
        tmp_path / "backup2", max_total_bytes=4, retention_seconds=0)
    big = tmp_path / "big.txt"
    big.write_bytes(b"12345678")
    assert broker2.handle_message(_event(str(big), operation="write")) == fc.DECISION_ALLOW
    assert broker2.stats["backed_up"] == 0 and broker2.stats["skipped"] == 1


def test_start_backup_broker_client_factory_failure_is_contained(tmp_path):
    def factory():
        raise RuntimeError("driver not loaded")
    broker, thread = rb.start_backup_broker(tmp_path / "backup", client_factory=factory)
    thread.join(timeout=2.0)
    assert not thread.is_alive()
    assert broker.stats["received"] == 0
