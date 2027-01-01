"""数据完整性、审计日志与网络边界加固回归。"""
from __future__ import annotations

import hashlib
import json
import socket
import threading
import zipfile
from pathlib import Path

import pytest

from dreamav.crypto.pq import PQCryptoError
from dreamav.gui_web import trace as trace_module
from dreamav.network import wfp_policy
from dreamav.network import wfp_url_guard as url_guard
from dreamav.report.security_log import SecurityEvent, SecurityLog
from dreamav.scan.quarantine import Quarantine
from dreamav.trust import store as trust_store_module
from dreamav.trust.store import TrustStore


# ------------------------------------------------------------------ quarantine
def test_quarantine_restore_cleans_partial_target_on_failure(tmp_path: Path, monkeypatch) -> None:
    vault = Quarantine(tmp_path / "q", pq=False)
    digest = "a" * 64
    vault.add_bytes(r"C:\bad.exe", b"malicious-bytes", digest, "malicious", 0.9, ["test"])
    target = tmp_path / "restored.exe"

    def fail_fsync(_fd: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("dreamav.scan.quarantine.os.fsync", fail_fsync)
    with pytest.raises(OSError):
        vault.restore(digest, target)
    assert not target.exists()
    assert not list(tmp_path.glob("*.tmp"))
    assert vault.read_bytes(digest) == b"malicious-bytes"


def test_quarantine_v2_metadata_without_envelope_is_rejected(tmp_path: Path) -> None:
    vault = Quarantine(tmp_path / "q", pq=False)
    digest = "b" * 64
    vault.add_bytes(r"C:\bad.exe", b"payload", digest, "malicious", 0.8, [])
    meta_path = tmp_path / "q" / f"{digest}.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["version"] = 2
    meta.pop("envelope", None)
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    with pytest.raises(PQCryptoError, match="envelope"):
        vault.read_bytes(digest)
    report = vault.verify_entry(digest)
    assert report["ok"] is False
    assert any("envelope" in item for item in report["errors"])


# ------------------------------------------------------------------ security log
def test_security_event_sanitizes_injected_newlines() -> None:
    event = SecurityEvent(
        subject="bad\n【9】forged",
        action="触犯规则\r\n进程ID：1",
        result="已记录",
        details={"检测名": "x\r\n>>>>", "note": "ok\x00value"},
    )
    text = event.to_text(1)
    lines = text.splitlines()
    assert sum(1 for line in lines if line.startswith("【")) == 1
    assert "【9】forged" in lines[0]
    assert "进程ID：1" not in lines[1]
    assert "\x00" not in text


def test_security_log_restart_continues_index_from_rotated_backup(tmp_path: Path) -> None:
    path = tmp_path / "security.log"
    log = SecurityLog(path, max_bytes=600)
    for index in range(2):
        log.append(SecurityEvent(subject=f"old-{index}" + "x" * 200,
                                 details={"k": "v" * 200}))
    log.flush()
    for index in range(2):
        log.append(SecurityEvent(subject=f"new-{index}" + "y" * 200,
                                 details={"k": "w" * 200}))
    log.flush()
    assert path.with_suffix(".log.1").exists()
    # 模拟只保留轮转备份（当前日志被清理/尚未创建）后重启。
    path.unlink()
    restarted = SecurityLog(path, max_bytes=600)
    restarted.load()
    restarted.append(SecurityEvent(subject="after-restart"))
    restarted.flush()
    text = path.read_text(encoding="utf-8")
    assert "【3】" in text, "序号应接着轮转备份中的最大序号（2）继续，而不是从 1 重排"


# ------------------------------------------------------------------ trust store
def test_trust_store_corrupt_json_is_not_silently_overwritten_by_legacy(tmp_path: Path) -> None:
    store_path = tmp_path / "trust.json"
    legacy = tmp_path / "legacy.txt"
    legacy.write_text("c" * 64 + "\n", encoding="utf-8")
    store_path.write_text("{broken json", encoding="utf-8")

    store = TrustStore(store_path, legacy)
    assert store.load_error
    assert not store.is_trusted_hash("c" * 64)
    assert store_path.read_text(encoding="utf-8") == "{broken json"


def test_trust_store_add_file_detects_change_during_hash(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "trusted.bin"
    target.write_bytes(b"one")
    real_hash = trust_store_module.sha256_file
    calls = {"count": 0}

    def mutating_hash(path: str | Path, chunk: int = 1024 * 1024) -> str:
        digest = real_hash(path, chunk)
        calls["count"] += 1
        with open(path, "ab") as handle:
            handle.write(b"x")
        return digest

    monkeypatch.setattr(trust_store_module, "sha256_file", mutating_hash)
    store = TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt")
    entry, error = store.add_file(target)
    assert entry is None
    assert "变化" in error
    assert calls["count"] == 2


def test_trust_store_rejects_nul_path_and_truncates_note(tmp_path: Path) -> None:
    store = TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt")
    bad, error = store.add_hash("d" * 64, path="C:\\bad\x00path")
    assert bad is None and "路径" in error
    entry, error = store.add_hash("e" * 64, note="n" * 1000)
    assert entry is not None, error
    assert len(entry.note) == 512
    assert store.is_trusted_path("C:\\bad\x00path") is False


# ------------------------------------------------------------------ evidence bundle
def test_evidence_bundle_has_manifest_sha256_and_atomic_failure_cleanup(tmp_path: Path, monkeypatch) -> None:
    trace = {
        "id": "case-atomic", "seq": 1, "title": "test", "category": "test",
        "severity": "high", "nodes": [], "ioc_items": [], "iocs": {},
        "summary": "test", "first_time": "", "last_time": "",
    }
    result = trace_module.export_bundle([trace], out_dir=tmp_path / "out")
    assert result["ok"] is True
    archive_path = Path(result["path"])
    with zipfile.ZipFile(archive_path) as archive:
        manifest = archive.read("manifest.json")
        assert archive.read("manifest.sha256").decode("ascii").strip().split()[0] == \
            hashlib.sha256(manifest).hexdigest()
        assert result["manifest_sha256"] == hashlib.sha256(manifest).hexdigest()

    def boom(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(trace_module.zipfile, "ZipFile", boom)
    failure_dir = tmp_path / "fail"
    failed = trace_module.export_bundle([trace], out_dir=failure_dir)
    assert failed["ok"] is False and "disk full" in failed["error"]
    assert list(failure_dir.iterdir()) == []


# ------------------------------------------------------------------ WFP URL guard
class _FakeUrlClient:
    def __init__(self) -> None:
        self.domains: list[str] = []
        self.generation = 0

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def version(self):
        return {"version": "2.0.0", "capabilities": {"url_filter": True}}

    def _status(self):
        return {"count": len(self.domains), "capacity": 524288,
                "generation": self.generation, "inspected": 0, "dns_blocked": 0,
                "tls_blocked": 0, "http_blocked": 0, "blocked_total": 0,
                "last_set_status": 0}

    def url_filter_status(self):
        return self._status()

    def set_url_filter(self, domains, generation=None):
        self.domains = list(domains)
        self.generation += 1
        return self._status()

    def clear_url_filter(self):
        self.domains = []
        self.generation += 1
        return self._status()


def test_url_guard_custom_domains_do_not_suppress_library_resync(monkeypatch) -> None:
    data = {"entries": [{"domain": "library.example", "categories": ["malware"]}],
            "domains": ["library.example"], "count": 1}
    monkeypatch.setattr(url_guard.url_library, "load", lambda: data)
    monkeypatch.setattr(url_guard, "_library_stamp", lambda: ("same", 1))
    fake = _FakeUrlClient()
    guard = url_guard.UrlDriverGuard()
    factory = lambda write=True: fake  # noqa: E731

    first = guard.sync_once(client_factory=factory)
    assert first["ok"] and first["changed"] and fake.domains == ["library.example"]
    custom = guard.sync_once(domains=["custom.example"], client_factory=factory)
    assert custom["ok"] and custom["changed"] and fake.domains == ["custom.example"]
    restored = guard.sync_once(client_factory=factory)
    assert restored["ok"] and restored["changed"]
    assert fake.domains == ["library.example"]


# ------------------------------------------------------------------ WFP local subnet
def test_subnets_from_interfaces_supports_ipv6_local_subnets() -> None:
    rows = [("eth", [
        (socket.AF_INET, "192.168.1.10", "255.255.255.0"),
        (socket.AF_INET, "127.0.0.1", "255.0.0.0"),
        (socket.AF_INET6, "fe80::1%12", "64"),
        (socket.AF_INET6, "2409:8a28:1::1", "64"),
        (socket.AF_INET6, "::1", "128"),
        (socket.AF_INET6, "ff02::1", "64"),
        (socket.AF_INET6, "::", "64"),
    ])]
    assert wfp_policy._subnets_from_interfaces(rows) == [
        "192.168.1.0/24", "2409:8a28:1::/64", "fe80::/64"]


def test_ipv6_prefix_lookup_is_cached(monkeypatch) -> None:
    calls: list[int] = []

    def fake_rows():
        calls.append(1)
        return [("fe80::5", 64), ("192.168.1.5", 24), ("::1", 128)]

    with wfp_policy._IPV6_PREFIX_LOCK:
        wfp_policy._IPV6_PREFIX_CACHE.clear()
    monkeypatch.setattr(wfp_policy, "_enumerate_windows_netip", fake_rows)
    try:
        assert wfp_policy._ipv6_subnets_for(["fe80::5"]) == ["fe80::/64"]
        assert wfp_policy._ipv6_subnets_for(["fe80::5"]) == ["fe80::/64"]
        assert len(calls) == 1
    finally:
        with wfp_policy._IPV6_PREFIX_LOCK:
            wfp_policy._IPV6_PREFIX_CACHE.clear()
