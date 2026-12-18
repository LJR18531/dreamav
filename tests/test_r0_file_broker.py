"""R0 file broker: engine-backed scanning, trust metadata, dedupe, 门控回包。"""
from __future__ import annotations

import hashlib
import os
import queue
from pathlib import Path

from dreamav.r0.client import dos_to_native_path
from dreamav.r0.file_broker import FileScanBroker
from dreamav.scan.verdict import ScanResult, Verdict
from dreamav.trust.store import TrustStore


class FakeEngine:
    def __init__(self, verdict: Verdict = Verdict.CLEAN, fail: bool = False) -> None:
        self.calls: list[str] = []
        self.verdict = verdict
        self.fail = fail

    def scan_file(self, path):
        self.calls.append(str(path))
        if self.fail:
            raise RuntimeError("engine failure")
        p = Path(path)
        data = p.read_bytes()
        return ScanResult(
            str(p), hashlib.sha256(data).hexdigest(), len(data), self.verdict, 0.0,
            reasons=["fake engine"],
        )


class FakeFilterClient:
    def __init__(self) -> None:
        self.replies: list[tuple[int, int, int]] = []
        self.policy: tuple[bool, bool] | None = None
        self.connected = True
        self.stopped = False
        self.cancelled = False

    def set_policy(self, gate_enabled: bool, fail_closed: bool = False,
                   timeout_ms: int = 0, native_test_path: str = "") -> None:
        self.policy = (gate_enabled, fail_closed)

    def reset_policy(self) -> None:
        self.policy = (False, False)

    def reply_scan(self, message_id: int, request_id: int, decision: int) -> None:
        self.replies.append((message_id, request_id, decision))

    def request_stop(self) -> None:
        self.stopped = True

    def cancel_read(self) -> None:
        self.cancelled = True

    def close(self) -> None:
        self.connected = False


def _write_sample(path: Path) -> None:
    path.write_bytes(b"MZ" + b"\x00" * 64)


def test_broker_scans_with_engine_and_records_trust(tmp_path: Path) -> None:
    file = tmp_path / "sample.exe"
    _write_sample(file)
    engine = FakeEngine()
    store = TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt")
    entry, error = store.add_file(file)
    assert entry is not None, error
    results: list[dict] = []
    broker = FileScanBroker(lambda: engine, trust_store=store,
                            audit_path=tmp_path / "r0_files.jsonl",
                            include_system=True, on_result=results.append)
    try:
        item = broker.scan_event({"path": str(file), "operation": "close",
                                  "native_path": str(file), "process_id": 1})
        assert item is not None
        assert engine.calls == [str(file)]  # 信任库只做元数据，不跳过引擎
        assert item["trusted"] is True
        assert item["verdict"] == "clean"
        assert len(item["sha256"]) == 64
        assert results and broker.status()["counts"]["scanned"] == 1
        assert (tmp_path / "r0_files.jsonl").exists()
        # 同路径/大小/mtime 去重
        assert broker.scan_event({"path": str(file), "operation": "close"}) is None
    finally:
        broker.stop()


def test_broker_skips_non_executable(tmp_path: Path) -> None:
    file = tmp_path / "note.txt"
    file.write_text("x", encoding="utf-8")
    engine = FakeEngine()
    broker = FileScanBroker(lambda: engine, trust_store=TrustStore(
        tmp_path / "trust.json", tmp_path / "legacy.txt"),
        audit_path=tmp_path / "r0_files.jsonl", include_system=True)
    try:
        assert broker.scan_event({"path": str(file)}) is None
        assert engine.calls == []
    finally:
        broker.stop()


def test_gate_replies_allow_or_block(tmp_path: Path) -> None:
    file = tmp_path / "gate.exe"
    _write_sample(file)
    fake_client = FakeFilterClient()
    clean = FakeEngine()
    broker = FileScanBroker(lambda: clean, client=fake_client, gate=True,
                            trust_store=TrustStore(tmp_path / "trust.json",
                                                    tmp_path / "legacy.txt"),
                            audit_path=tmp_path / "r0_files.jsonl",
                            include_system=True)
    try:
        event = {"message_type": "scan", "request_id": 7, "path": str(file),
                 "process_id": 9, "native_path": str(file)}
        item = broker.handle_scan_request(123, event)
        assert item["decision"] == "allow"
        assert fake_client.replies[-1] == (123, 7, 0)
        assert clean.calls == [str(file)]

        # 同文件的 clean 判定会进决策缓存；换恶意引擎前先清掉，避免命中缓存。
        broker._decision_cache.clear()
        bad = FakeEngine(Verdict.MALICIOUS)
        broker._engine = bad
        item = broker.handle_scan_request(124, event)
        assert item["decision"] == "block"
        assert fake_client.replies[-1] == (124, 7, 1)

        broker._decision_cache.clear()
        failing = FakeEngine(fail=True)
        broker._engine = failing
        broker.fail_closed = True
        item = broker.handle_scan_request(125, event)
        # 引擎失败时回 DECISION_ERROR(2)，由驱动按 fail-open/fail-closed 决定；
        # broker 的审计条目按 fail_closed 记成 block。
        assert fake_client.replies[-1] == (125, 7, 2)
        assert item["decision"] == "block"
        assert item["verdict"] == "error"
    finally:
        broker.stop()
    assert fake_client.policy == (False, False)
    assert fake_client.stopped is True
    assert fake_client.connected is False


def _gate_event(file: Path, request_id: int = 7) -> dict:
    return {"message_type": "scan", "request_id": request_id, "path": str(file),
            "process_id": 9, "native_path": str(file)}


def test_gate_suspicious_policy(tmp_path: Path) -> None:
    file = tmp_path / "suspicious.exe"
    _write_sample(file)
    for policy, expected in (("block", "block"), ("allow", "allow")):
        client = FakeFilterClient()
        broker = FileScanBroker(
            lambda: FakeEngine(Verdict.SUSPICIOUS), client=client, gate=True,
            suspicious_policy=policy,
            trust_store=TrustStore(tmp_path / f"trust-{policy}.json",
                                    tmp_path / f"legacy-{policy}.txt"),
            audit_path=tmp_path / f"r0-{policy}.jsonl", include_system=True,
        )
        try:
            item = broker.handle_scan_request(1, _gate_event(file))
            assert item["decision"] == expected
            assert client.replies[-1][2] == (1 if policy == "block" else 0)
        finally:
            broker.stop()


def test_gate_decision_cache_skips_engine(tmp_path: Path) -> None:
    file = tmp_path / "cached.exe"
    _write_sample(file)
    client = FakeFilterClient()
    engine = FakeEngine()
    broker = FileScanBroker(
        lambda: engine, client=client, gate=True,
        trust_store=TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt"),
        audit_path=tmp_path / "r0.jsonl", include_system=True,
    )
    try:
        first = broker.handle_scan_request(1, _gate_event(file))
        second = broker.handle_scan_request(2, _gate_event(file))
        assert first["decision"] == "allow"
        assert second["decision"] == "allow" and second["cache_hit"] is True
        assert len(engine.calls) == 1
        assert broker.status()["counts"]["cache_hits"] == 1
    finally:
        broker.stop()


def test_trusted_hash_reply_without_engine(tmp_path: Path) -> None:
    file = tmp_path / "trusted.exe"
    _write_sample(file)
    store = TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt")
    entry, error = store.add_file(file)
    assert entry is not None, error
    client = FakeFilterClient()
    engine = FakeEngine()
    broker = FileScanBroker(
        lambda: engine, client=client, gate=True, trust_store=store,
        audit_path=tmp_path / "r0.jsonl", include_system=True,
    )
    try:
        item = broker.handle_scan_request(1, _gate_event(file))
        assert item["verdict"] == "trusted-hash"
        assert item["decision"] == "allow"
        assert client.replies[-1][2] == 0
        assert engine.calls == []
    finally:
        broker.stop()


def test_deny_all_only_blocks_configured_target(tmp_path: Path) -> None:
    target = tmp_path / "target.exe"
    other = tmp_path / "other.exe"
    _write_sample(target)
    _write_sample(other)
    client = FakeFilterClient()
    broker = FileScanBroker(
        lambda: FakeEngine(), client=client, gate=True, deny_all=True,
        deny_all_path=str(target), include_system=True,
        trust_store=TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt"),
        audit_path=tmp_path / "r0.jsonl",
    )
    try:
        native = dos_to_native_path(str(target))
        item = broker.handle_scan_request(1, {
            "message_type": "scan", "request_id": 1, "path": str(target),
            "native_path": native,
        })
        assert item["decision"] == "block"
        assert client.replies[-1][2] == 1

        other_native = dos_to_native_path(str(other))
        item = broker.handle_scan_request(2, {
            "message_type": "scan", "request_id": 2, "path": str(other),
            "native_path": other_native,
        })
        # 自检模式只拒绝指定文件；其它文件回 ERROR，由驱动 fail-open 放行。
        assert client.replies[-1][2] == 2
        assert item["decision"] == "allow"
    finally:
        broker.stop()


def test_reader_reserve_skips_system_and_duplicates(tmp_path: Path) -> None:
    file = tmp_path / "sample.exe"
    _write_sample(file)
    broker = FileScanBroker(
        lambda: FakeEngine(),
        trust_store=TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt"),
        audit_path=tmp_path / "r0.jsonl", include_system=False,
    )
    try:
        system_path = str(Path(os.environ["SystemRoot"]) / "System32" / "kernel32.dll")
        assert broker._reserve_event({"path": system_path}) is False
        assert broker._reserve_event({"path": str(file)}) is True
        assert broker._reserve_event({"path": str(file)}) is False
        # A reserved event skips the worker-side skip/dedupe path.
        assert broker.scan_event({"path": str(file)}, reserved=True) is not None
    finally:
        broker.stop()


def test_full_event_queue_counts_drops(tmp_path: Path) -> None:
    first = tmp_path / "a.exe"
    second = tmp_path / "b.exe"
    _write_sample(first)
    _write_sample(second)
    broker = FileScanBroker(
        lambda: FakeEngine(),
        trust_store=TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt"),
        audit_path=tmp_path / "r0.jsonl", include_system=True,
    )
    broker._event_queue = queue.Queue(maxsize=1)
    try:
        broker._enqueue_event({"path": str(first)})
        broker._enqueue_event({"path": str(second)})
        assert broker.status()["counts"]["queue_dropped"] == 1
    finally:
        broker._event_queue = None
        broker.stop()
