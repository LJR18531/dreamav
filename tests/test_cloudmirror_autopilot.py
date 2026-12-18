"""云镜自动送检队列、闭环响应与任务历史的离线测试。"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

from dreamav.cloudmirror.autopilot import CloudMirrorAutopilot
from dreamav.cloudmirror.client import CloudMirrorResult
from dreamav.cloudmirror.jobs import JobStore


class FakeConfig:
    def __init__(self, values: dict | None = None) -> None:
        self.values = dict(values or {})
        self.saved = False

    def get(self, key, default=None):
        return self.values.get(key, default)

    def set(self, key, value):
        self.values[key] = value

    def save(self):
        self.saved = True


def _config(**overrides) -> FakeConfig:
    values = {
        "cloudmirror.auto_submit": False,
        "cloudmirror.auto_submit_verdicts": ["suspicious"],
        "cloudmirror.auto_submit_min_score": 0.35,
        "cloudmirror.auto_submit_sources": ["scan", "r0"],
        "cloudmirror.auto_submit_max_per_minute": 6,
        "cloudmirror.auto_submit_cooldown_s": 0,
        "cloudmirror.auto_submit_max_queue": 8,
        "cloudmirror.auto_quarantine": False,
        "cloudmirror.auto_quarantine_verdicts": ["malicious"],
        "cloudmirror.auto_block_hash": False,
        "cloudmirror.auto_block_verdicts": ["malicious"],
        "cloudmirror.auto_block_network": False,
        "cloudmirror.auto_block_network_verdicts": ["malicious"],
        "cloudmirror.block_derivative_hashes": True,
        "cloudmirror.notify": False,
        "cloudmirror.keepalive": False,
        "cloudmirror.max_quarantine_bytes": 1024 * 1024,
    }
    values.update(overrides)
    return FakeConfig(values)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class FakeClient:
    def __init__(self, result: CloudMirrorResult) -> None:
        self.result = result
        self.calls = 0
        self.cancelled: list[str] = []

    def scan_file(self, path, on_job=None):
        self.calls += 1
        if on_job is not None:
            on_job(str(self.result.job_id or "cloudjob"))
        return self.result

    def cancel(self, job_id: str):
        self.cancelled.append(job_id)
        return {"ok": True}

    def info(self):
        return {"ok": True, "agent": "Fake Agent", "version": "1.32.0"}


class FakeNetworkBlocker:
    def __init__(self) -> None:
        self.blocked: list[str] = []
        self.cleared = 0

    def block(self, addresses, **kwargs):
        values = list(addresses)
        self.blocked.extend(values)
        return {"ok": True, "added": values, "skipped": [], "invalid": []}

    def status(self):
        return {"ok": True, "count": len(self.blocked),
                "entries": [{"address": item} for item in self.blocked]}

    def unblock(self, address):
        self.blocked = [item for item in self.blocked if item != address]
        return {"ok": True}

    def clear(self):
        count = len(self.blocked)
        self.blocked = []
        self.cleared += 1
        return {"ok": True, "removed": [str(count)], "count": count}


class FakeHashes:
    def __init__(self) -> None:
        self.black: set[str] = set()
        self.white: set[str] = set()
        self.saved = False

    def is_blacklisted(self, digest: str) -> bool:
        return digest in self.black

    def is_whitelisted(self, digest: str) -> bool:
        return digest in self.white

    def add_black(self, digest: str) -> None:
        self.black.add(digest)

    def save(self) -> None:
        self.saved = True


def _wait_job(store: JobStore, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        jobs = store.list(5)
        if jobs and jobs[0]["status"] in ("completed", "error", "incomplete",
                                          "cancelled"):
            return jobs[0]
        time.sleep(0.02)
    raise AssertionError("云镜任务未在超时内完成")


def test_job_store_append_update_list_clear(tmp_path: Path) -> None:
    store = JobStore(tmp_path / "jobs.jsonl")
    first = store.append({"status": "queued", "path": "C:/a.exe"})
    second = store.append({"status": "queued", "path": "C:/b.exe"})
    assert [item["id"] for item in store.list(10)] == [second["id"], first["id"]]
    updated = store.update(first["id"], status="completed", verdict="clean")
    assert updated["status"] == "completed"
    assert store.get(first["id"])["verdict"] == "clean"
    assert store.clear() == 2
    assert store.list(10) == []


def test_auto_submit_queue_runs_and_records(tmp_path: Path) -> None:
    sample = tmp_path / "suspect.exe"
    sample.write_bytes(b"MZ" + b"x" * 64)
    result = CloudMirrorResult(status="completed", verdict="suspicious",
                               risk_score=0.5, total_risk=50, risk_level="HIGH",
                               job_id="cloudjob", sample={"sha256": "b" * 64})
    client = FakeClient(result)
    store = JobStore(tmp_path / "jobs.jsonl")
    auto = CloudMirrorAutopilot(
        config=_config(**{"cloudmirror.auto_submit": True}),
        client_factory=lambda: client, store=store)
    try:
        accepted = auto.submit(sample, source="scan", scan_verdict="suspicious",
                               scan_score=0.6, sha256=_sha(sample))
        assert accepted["ok"] is True
        job = _wait_job(store)
        assert job["status"] == "completed"
        assert job["verdict"] == "suspicious"
        assert job["job_id"] == "cloudjob"
        assert client.calls == 1
    finally:
        auto.shutdown()


def test_auto_submit_rejects_disabled_and_low_score(tmp_path: Path) -> None:
    sample = tmp_path / "a.exe"
    sample.write_bytes(b"MZ")
    auto = CloudMirrorAutopilot(
        config=_config(), client_factory=lambda: FakeClient(
            CloudMirrorResult(status="completed")),
        store=JobStore(tmp_path / "jobs.jsonl"))
    try:
        disabled = auto.submit(sample, source="scan", scan_verdict="suspicious",
                               scan_score=0.9)
        assert disabled["accepted"] is False
        auto2 = CloudMirrorAutopilot(
            config=_config(**{"cloudmirror.auto_submit": True,
                              "cloudmirror.auto_submit_min_score": 0.8}),
            client_factory=lambda: FakeClient(CloudMirrorResult(status="completed")),
            store=JobStore(tmp_path / "jobs2.jsonl"))
        try:
            low = auto2.submit(sample, source="scan", scan_verdict="suspicious",
                               scan_score=0.2)
            assert low["accepted"] is False
        finally:
            auto2.shutdown()
    finally:
        auto.shutdown()


def test_closed_loop_quarantines_and_blocks_hashes(tmp_path: Path) -> None:
    sample = tmp_path / "malware.exe"
    sample.write_bytes(b"MZ" + b"z" * 128)
    sample_sha = _sha(sample)
    derivative_sha = "d" * 64
    result = CloudMirrorResult(
        status="completed", verdict="malicious", risk_score=0.95,
        total_risk=95, risk_level="CRITICAL", job_id="cloudjob",
        sample={"sha256": sample_sha},
        artifacts=[{"name": "drop.exe", "sha256": derivative_sha,
                    "intel": {"status": "blacklisted"},
                    "analysis": {"verdict": "malicious"}}],
    )
    hashes = FakeHashes()
    store = JobStore(tmp_path / "jobs.jsonl")
    auto = CloudMirrorAutopilot(
        config=_config(**{
            "cloudmirror.auto_quarantine": True,
            "cloudmirror.auto_quarantine_verdicts": ["malicious"],
            "cloudmirror.auto_block_hash": True,
            "cloudmirror.auto_block_verdicts": ["malicious"],
        }),
        client_factory=lambda: FakeClient(result), store=store,
        hash_filter_factory=lambda: hashes,
        quarantine_root=tmp_path / "quarantine")
    try:
        outcome = auto.scan_now(sample, source="manual", reason="test")
        assert outcome["ok"] is True
        record = outcome["record"]
        assert not sample.exists()
        assert "quarantine" in {item["action"] for item in record["actions"]}
        assert "block-hash" in {item["action"] for item in record["actions"]}
        assert sample_sha in hashes.black
        assert derivative_sha in hashes.black
        assert hashes.saved is True
        assert (tmp_path / "quarantine" / f"{sample_sha}.quar").is_file()
    finally:
        auto.shutdown()


def test_dynamic_malicious_result_blocks_c2_ip(tmp_path: Path) -> None:
    sample = tmp_path / "c2.exe"
    sample.write_bytes(b"MZ" + b"c" * 64)
    result = CloudMirrorResult(
        status="completed", verdict="malicious", risk_score=0.95,
        total_risk=95, risk_level="CRITICAL", mode="dynamic", job_id="cloudjob",
        sample={"sha256": _sha(sample)},
        capture={"sampleExecuted": True, "outcome": "complete"},
        iocs=[{"type": "ip", "value": "1.2.3.4:443"},
              {"type": "ip", "value": "10.0.0.1"},
              {"type": "domains", "value": "evil.example"}],
    )
    blocker = FakeNetworkBlocker()
    log_path = tmp_path / "security.log"
    auto = CloudMirrorAutopilot(
        config=_config(**{
            "cloudmirror.auto_block_network": True,
            "cloudmirror.auto_block_network_verdicts": ["malicious"],
            "cloudmirror.notify": True,
            "logging.security_log": str(log_path),
        }),
        client_factory=lambda: FakeClient(result),
        store=JobStore(tmp_path / "jobs.jsonl"),
        network_blocker=blocker)
    try:
        outcome = auto.scan_now(sample, source="manual", reason="test")
        actions = outcome["record"]["actions"]
        network = [item for item in actions if item["action"] == "block-network"]
        assert network and network[0]["added"] == ["1.2.3.4"]
        assert blocker.blocked == ["1.2.3.4"]
        assert auto.status()["counters"]["blocked_network"] == 1
        assert auto.network_blocks()["count"] == 1
        assert log_path.is_file()
        assert "封禁 IP" in log_path.read_text(encoding="utf-8")
    finally:
        auto.shutdown()


def test_network_block_requires_dynamic_execution(tmp_path: Path) -> None:
    sample = tmp_path / "static.exe"
    sample.write_bytes(b"MZ" + b"s" * 64)
    result = CloudMirrorResult(
        status="completed", verdict="malicious", risk_score=0.95,
        total_risk=95, risk_level="CRITICAL", mode="static", job_id="cloudjob",
        sample={"sha256": _sha(sample)},
        capture={"sampleExecuted": False, "outcome": "complete"},
        iocs=[{"type": "ip", "value": "1.2.3.4"}],
    )
    blocker = FakeNetworkBlocker()
    auto = CloudMirrorAutopilot(
        config=_config(**{"cloudmirror.auto_block_network": True}),
        client_factory=lambda: FakeClient(result),
        store=JobStore(tmp_path / "jobs.jsonl"),
        network_blocker=blocker)
    try:
        outcome = auto.scan_now(sample, source="manual", reason="test")
        assert not [item for item in outcome["record"]["actions"]
                    if item["action"] == "block-network"]
        assert blocker.blocked == []
    finally:
        auto.shutdown()


def test_update_settings_persists(tmp_path: Path) -> None:
    config = _config()
    auto = CloudMirrorAutopilot(config=config,
                                client_factory=lambda: FakeClient(
                                    CloudMirrorResult(status="completed")),
                                store=JobStore(tmp_path / "jobs.jsonl"))
    try:
        result = auto.update_settings(auto_submit=True, auto_quarantine=True,
                                      auto_block_network=True, notify=False)
        assert result["ok"] is True
        assert config.values["cloudmirror.auto_submit"] is True
        assert config.values["cloudmirror.auto_quarantine"] is True
        assert config.values["cloudmirror.auto_block_network"] is True
        assert config.saved is True
        assert auto.settings()["auto_submit"] is True
        assert auto.settings()["auto_block_network"] is True
    finally:
        auto.shutdown()


def test_closed_loop_writes_security_log(tmp_path: Path) -> None:
    sample = tmp_path / "logged.exe"
    sample.write_bytes(b"MZ" + b"l" * 32)
    log_path = tmp_path / "logs" / "security.log"
    result = CloudMirrorResult(status="completed", verdict="suspicious",
                               risk_score=0.5, total_risk=50, risk_level="HIGH",
                               job_id="cloudjob",
                               sample={"sha256": _sha(sample)})
    auto = CloudMirrorAutopilot(
        config=_config(**{
            "cloudmirror.notify": True,
            "cloudmirror.auto_submit": False,
            "logging.security_log": str(log_path),
        }),
        client_factory=lambda: FakeClient(result),
        store=JobStore(tmp_path / "jobs.jsonl"))
    try:
        auto.scan_now(sample, source="r0", reason="test")
        assert log_path.is_file()
        text = log_path.read_text(encoding="utf-8")
        assert "云镜沙箱判定" in text
        assert "logged.exe" in text
    finally:
        auto.shutdown()


def test_health_monitor_marks_agent_online(tmp_path: Path) -> None:
    auto = CloudMirrorAutopilot(
        config=_config(**{"cloudmirror.keepalive": True,
                          "cloudmirror.keepalive_interval_s": 15}),
        client_factory=lambda: FakeClient(CloudMirrorResult(status="completed")),
        store=JobStore(tmp_path / "jobs.jsonl"))
    try:
        auto.start()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            health = auto.status()["health"]
            if health.get("checked_at"):
                break
            time.sleep(0.02)
        health = auto.status()["health"]
        assert health["ok"] is True
        assert health["agent"] == "Fake Agent"
    finally:
        auto.shutdown()
