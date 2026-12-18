"""云镜 Pro：SandboxCatch agent 调用与报告映射的离线测试。"""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from dreamav.cloudmirror import CloudMirrorClient


def _token_file(tmp_path: Path) -> Path:
    path = tmp_path / "token.txt"
    path.write_text("a" * 64, encoding="utf-8")
    return path


def _agent(tmp_path: Path) -> Path:
    path = tmp_path / "sandboxcatch_agent.exe"
    path.write_bytes(b"fake agent")
    return path


def _report(*, total: float = 10, level: str = "LOW", outcome: str = "complete",
            executed: bool = False, snapshots: list[dict] | None = None,
            events: list[dict] | None = None, ioc_files: list[str] | None = None,
            file_drops: list[dict] | None = None) -> dict:
    report = {
        "risk": {
            "totalRisk": total,
            "riskLevel": level,
            "factors": [{"dimension": "字符串/IoC", "score": 15, "reason": "URL x5"}],
        },
        "capture": {
            "mode": "dynamic" if executed else "static",
            "outcome": outcome,
            "complete": outcome == "complete",
            "sampleExecuted": executed,
            "retainedEventCount": 1,
            "droppedEvents": 0,
        },
        "sample": {"fileName": "x.exe", "sha256": "b" * 64, "signatureStatus": "unsigned",
                   "arch": "x64", "compileTime": "2026-01-01"},
        "events": events if events is not None else [
            {"kind": "load", "title": "样本载入", "risk": 0,
             "evidenceClass": "static", "operationOutcome": "not-applicable"}],
        "ioc": {"interpretation": "raw retained values", "ip": ["1.2.3.4"],
                "domains": ["evil.test"], "files": list(ioc_files or [])},
        "mitre": ["T1055"],
        "yaraLabels": [],
        "sigmaLabels": [],
        "fileSnapshots": list(snapshots or []),
    }
    if file_drops is not None:
        report["fileDrops"] = list(file_drops)
    return report


class FakeRunner:
    def __init__(self, tmp_path: Path, report: dict, *, job_id: str = "abc123",
                 device: str = "static", returncode: int = 0) -> None:
        self.tmp_path = tmp_path
        self.report = report
        self.job_id = job_id
        self.device = device
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, command: list[str], timeout: float) -> subprocess.CompletedProcess:
        self.calls.append(list(command))
        out_dir = Path(command[command.index("--out") + 1])
        out_dir.mkdir(parents=True, exist_ok=True)
        report_path = out_dir / f"{self.job_id}.json"
        report_path.write_text(json.dumps(self.report), encoding="utf-8")
        stdout = (
            f"uploaded deadbeef ({'b' * 64})\n"
            f"job {self.job_id} queued ({self.device})\n"
            "status: running\n"
            "status: completed\n"
            f"report json: {report_path}\n"
        )
        return subprocess.CompletedProcess(command, self.returncode, stdout, "")


def _client(tmp_path: Path, runner: FakeRunner, **overrides) -> CloudMirrorClient:
    options = dict(
        agent_exe=str(_agent(tmp_path)),
        host="127.0.0.1",
        port=47200,
        token_file=str(_token_file(tmp_path)),
        out_dir=str(tmp_path / "out"),
        mode="static",
        runner=runner,
        timeout_s=10.0,
        native_scl=False,
    )
    options.update(overrides)
    return CloudMirrorClient(**options)


def _scan(client: CloudMirrorClient, tmp_path: Path, **kwargs) -> dict:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 32)
    return client.scan_file(sample, **kwargs).to_dict()


def test_static_scan_command_and_mapping(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(total=10, level="LOW"))
    client = _client(tmp_path, runner)
    result = _scan(client, tmp_path)
    command = runner.calls[0]
    assert command[1] == "scan"
    assert "--dynamic" not in command
    assert "--file" in command and "--out" in command
    assert result["status"] == "completed"
    assert result["verdict"] == "clean"
    assert result["risk_score"] == pytest.approx(0.1)
    assert result["risk_level"] == "LOW"
    assert result["sample"]["sha256"] == "b" * 64
    assert result["behaviors"] and result["behaviors"][0]["category"] == "字符串/IoC"
    assert result["iocs"] == [{"type": "ip", "value": "1.2.3.4"},
                              {"type": "domains", "value": "evil.test"}]
    assert result["mitre"] == ["T1055"]
    assert result["report_json"].endswith("abc123.json")


def test_high_static_risk_is_suspicious_not_malicious(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(total=85, level="CRITICAL"))
    client = _client(tmp_path, runner)
    result = _scan(client, tmp_path)
    assert result["status"] == "completed"
    assert result["verdict"] == "suspicious"


def test_dynamic_denied_without_allow_dynamic(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report())
    client = _client(tmp_path, runner, allow_dynamic=False)
    result = _scan(client, tmp_path, dynamic=True)
    assert result["status"] == "denied"
    assert "allow_dynamic" in result["error"]
    assert runner.calls == []


def test_dynamic_with_malicious_policy(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(total=90, level="CRITICAL", executed=True),
                        device="dynamic")
    client = _client(tmp_path, runner, allow_dynamic=True, allow_malicious=True)
    result = _scan(client, tmp_path, dynamic=True)
    assert result["status"] == "completed"
    assert result["verdict"] == "malicious"
    assert "--dynamic" in runner.calls[0]
    assert result["capture"]["sampleExecuted"] is True


def test_incomplete_capture_never_clean(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(total=0, level="LOW", outcome="timeout"))
    client = _client(tmp_path, runner)
    result = _scan(client, tmp_path)
    assert result["status"] == "incomplete"
    assert result["verdict"] == "unknown"
    assert "outcome" in result["error"] or "未完成" in result["error"]


def test_missing_token_file_is_unavailable(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report())
    client = _client(tmp_path, runner, token_file=str(tmp_path / "missing.txt"))
    result = _scan(client, tmp_path)
    assert result["status"] == "unavailable"
    assert "token" in result["error"].lower()
    assert runner.calls == []


def test_agent_info_parsed(tmp_path: Path) -> None:
    class InfoRunner:
        def __call__(self, command, timeout):
            return subprocess.CompletedProcess(
                command, 0,
                "agent: SandboxCatch VM Agent (HOST)\n"
                "host: HOST\nversion: 1.30.0 (protocol 1)\n"
                "samples: 1\njobs: 2\ndynamic: disabled\n",
                "")

    client = _client(tmp_path, InfoRunner())
    info = client.info()
    assert info["ok"] is True
    assert info["version"].startswith("1.30.0")
    assert info["dynamic"] == "disabled"


def test_agent_failure_reports_error(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(), returncode=1)
    client = _client(tmp_path, runner)
    result = _scan(client, tmp_path)
    # FakeRunner 写了一个报告，但退出码非 0 → error，不把报告当完成
    assert result["status"] == "error"


def test_fetch_report_uses_file_path(tmp_path: Path) -> None:
    class ReportRunner:
        def __init__(self) -> None:
            self.calls: list[list[str]] = []

        def __call__(self, command, timeout):
            self.calls.append(list(command))
            out = Path(command[command.index("--out") + 1])
            out.write_text('{"risk": {}}', encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, f"saved {out}", "")

    runner = ReportRunner()
    client = _client(tmp_path, runner)
    result = client.fetch_report("job123", fmt="json", out_dir=str(tmp_path / "reports"))
    assert result["ok"] is True
    assert result["path"].endswith("job123.json")
    assert Path(result["path"]).is_file()
    assert "report" in runner.calls[0]


class DiscoverRunner:
    def __init__(self, verified: bool = True) -> None:
        self.verified = verified
        self.calls: list[list[str]] = []

    def __call__(self, command, timeout):
        self.calls.append(list(command))
        agent = {
            "name": "SandboxCatch VM Agent (VM1)",
            "host": "192.168.56.10",
            "port": 47100,
            "verified": self.verified,
            "role": "agent",
            "version": "1.30.0",
        }
        return subprocess.CompletedProcess(
            command, 0, json.dumps({"agents": [agent], "count": 1}), "")


class ConnectRunner(DiscoverRunner):
    def __call__(self, command, timeout):
        self.calls.append(list(command))
        if "discover" in command:
            return super().__call__(command, timeout)
        return subprocess.CompletedProcess(
            command, 0,
            "agent: SandboxCatch VM Agent (VM1)\nhost: VM1\n"
            "version: 1.30.0 (protocol 1)\ndynamic: disabled\n",
            "")


class FakeConfig:
    def __init__(self) -> None:
        self.data = {"cloudmirror": {}}
        self.saved = False

    def save(self) -> None:
        self.saved = True


def test_discover_parses_verified_agents(tmp_path: Path) -> None:
    client = _client(tmp_path, DiscoverRunner())
    result = client.discover()
    assert result["ok"] is True
    assert result["count"] == 1
    assert result["agents"][0]["host"] == "192.168.56.10"
    assert result["agents"][0]["verified"] is True


def test_connect_discovers_and_verifies_without_saving(tmp_path: Path) -> None:
    runner = ConnectRunner()
    client = _client(tmp_path, runner)
    result = client.connect(save=False)
    assert result["ok"] is True
    assert result["host"] == "192.168.56.10"
    assert result["port"] == 47100
    assert result["saved"] is False
    assert any("discover" in call for call in runner.calls)
    assert any("info" in call for call in runner.calls)


def test_connect_saves_endpoint_to_config(tmp_path: Path, monkeypatch) -> None:
    import dreamav.cloudmirror.client as module

    fake = FakeConfig()
    monkeypatch.setattr(module, "load_config", lambda: fake)
    client = _client(tmp_path, ConnectRunner())
    result = client.connect(save=True)
    assert result["ok"] is True
    assert result["saved"] is True
    assert fake.data["cloudmirror"]["host"] == "192.168.56.10"
    assert fake.data["cloudmirror"]["port"] == 47100
    assert fake.data["cloudmirror"]["discovery"] is False
    assert fake.saved is True


def test_connect_rejects_unverified_agents(tmp_path: Path) -> None:
    client = _client(tmp_path, DiscoverRunner(verified=False))
    result = client.connect(save=False)
    assert result["ok"] is False
    assert "未发现" in result["error"]


# ---------------------------------------------------------------- 衍生物分析
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class FakeScan:
    def __init__(self, verdict: str = "clean", score: float = 0.05,
                 reasons: list[str] | None = None, sha256: str = "") -> None:
        self.verdict = verdict
        self.score = score
        self.reasons = list(reasons or [])
        self.sha256 = sha256


def test_derivatives_and_processes_are_parsed(tmp_path: Path) -> None:
    events = [
        {"kind": "process", "title": "child.exe", "detail": "C:\\VM\\child.exe",
         "pid": 123, "ppid": 100, "risk": 5, "observedAtLocal": "2026-01-01 00:00:01"},
        {"kind": "load", "title": "样本载入", "pid": 100},
    ]
    snapshots = [
        {"path": "C:\\VM\\drop.exe", "name": "drop.exe", "size": "12.00 KB",
         "typeHint": "exe", "executableExtensionHint": True, "sha256": "c" * 64,
         "md5": "d" * 32, "pathMatchedProcess": True, "executionConfirmed": False,
         "owner": "x.exe"},
        {"path": "C:\\VM\\drop.ps1", "name": "drop.ps1", "typeHint": "script",
         "sha256": "e" * 64},
    ]
    runner = FakeRunner(tmp_path, _report(snapshots=snapshots, events=events))
    client = _client(tmp_path, runner, hash_lookup=lambda sha: "unknown")
    result = _scan(client, tmp_path)
    assert result["status"] == "completed"
    assert result["verdict"] == "clean"
    assert len(result["artifacts"]) == 2
    first = result["artifacts"][0]
    assert first["name"] == "drop.exe"
    assert first["size"] == 12 * 1024
    assert first["executable"] is True
    assert first["path_matched_process"] is True
    assert first["source"] == "fileSnapshots"
    assert first["local"]["available"] is False
    assert "VM" in first["local"]["reason"]
    assert result["artifact_summary"]["count"] == 2
    assert result["artifact_summary"]["executable"] == 2
    assert result["artifact_summary"]["path_matched_process"] == 1
    assert result["artifact_summary"]["local_files"] == 0
    assert result["processes"] == [{
        "pid": 123, "ppid": 100, "title": "child.exe", "detail": "C:\\VM\\child.exe",
        "risk": 5, "observed_at": "2026-01-01 00:00:01", "evidence_class": "",
        "operation_outcome": "",
    }]


def test_derivative_local_scan_can_lift_verdict(tmp_path: Path) -> None:
    drop = tmp_path / "drop.exe"
    drop.write_bytes(b"MZ" + b"A" * 128)
    digest = _sha256(drop)
    calls: list[str] = []

    def scanner(path: str) -> FakeScan:
        calls.append(path)
        return FakeScan("malicious", 0.97, ["dropper"], digest)

    runner = FakeRunner(tmp_path, _report(snapshots=[{
        "path": str(drop), "name": "drop.exe", "size": f"{drop.stat().st_size} B",
        "typeHint": "exe", "sha256": digest,
    }]))
    client = _client(tmp_path, runner, allow_malicious=True, scanner=scanner,
                     hash_lookup=lambda sha: "unknown")
    result = _scan(client, tmp_path)
    assert calls == [str(drop)]
    assert result["verdict"] == "malicious"
    assert result["derivative_risk_score"] == pytest.approx(0.95)
    assert result["derivative_risk_level"] == "CRITICAL"
    assert result["artifact_summary"]["analyzed"] == 1
    assert result["artifact_summary"]["verdicts"] == {"malicious": 1}
    artifact = result["artifacts"][0]
    assert artifact["analysis"]["verdict"] == "malicious"
    assert artifact["analysis"]["score"] == pytest.approx(0.97)
    assert artifact["recommended_action"] == "block"
    assert any(item["source"] == "derivative" and item["category"] == "local-scan"
               for item in result["behaviors"])


def test_blacklisted_derivative_lifts_without_allow_malicious(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(snapshots=[{
        "path": "C:\\VM\\drop.dll", "name": "drop.dll", "typeHint": "dll",
        "sha256": "d" * 64,
    }]))
    client = _client(tmp_path, runner, allow_malicious=False,
                     hash_lookup=lambda sha: "blacklisted")
    result = _scan(client, tmp_path)
    assert result["verdict"] == "suspicious"
    assert result["derivative_risk_score"] == pytest.approx(0.99)
    assert result["artifacts"][0]["intel"]["status"] == "blacklisted"
    assert result["artifacts"][0]["recommended_action"] == "block"
    assert result["artifact_summary"]["intel"] == {"blacklisted": 1}


def test_derivative_hash_mismatch_is_not_scanned(tmp_path: Path) -> None:
    drop = tmp_path / "drop.exe"
    drop.write_bytes(b"MZ" + b"B" * 64)
    calls: list[str] = []

    def scanner(path: str) -> FakeScan:
        calls.append(path)
        return FakeScan("malicious", 0.9)

    runner = FakeRunner(tmp_path, _report(snapshots=[{
        "path": str(drop), "name": "drop.exe", "size": f"{drop.stat().st_size} B",
        "sha256": "f" * 64,
    }]))
    client = _client(tmp_path, runner, scanner=scanner,
                     hash_lookup=lambda sha: "unknown")
    result = _scan(client, tmp_path)
    assert calls == []
    artifact = result["artifacts"][0]
    assert artifact["analysis"] == {}
    assert "SHA-256" in artifact["local"]["reason"]
    assert result["artifact_summary"]["analyzed"] == 0


def test_derivative_size_mismatch_is_not_scanned(tmp_path: Path) -> None:
    drop = tmp_path / "drop.exe"
    drop.write_bytes(b"MZ" + b"C" * 64)
    calls: list[str] = []

    def scanner(path: str) -> FakeScan:
        calls.append(path)
        return FakeScan("clean", 0.0)

    runner = FakeRunner(tmp_path, _report(snapshots=[{
        "path": str(drop), "name": "drop.exe", "size": "999.00 KB",
        "sha256": _sha256(drop),
    }]))
    client = _client(tmp_path, runner, scanner=scanner,
                     hash_lookup=lambda sha: "unknown")
    result = _scan(client, tmp_path)
    assert calls == []
    assert "大小与报告不符" in result["artifacts"][0]["local"]["reason"]


def test_legacy_file_drops_and_ioc_files_are_merged(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(
        file_drops=[{"path": "C:\\VM\\old.dll", "name": "old.dll", "sha256": "a" * 64}],
        ioc_files=["C:\\VM\\ioc.exe"],
    ))
    client = _client(tmp_path, runner, hash_lookup=lambda sha: "unknown")
    result = _scan(client, tmp_path)
    assert len(result["artifacts"]) == 2
    assert {item["source"] for item in result["artifacts"]} == {"fileDrops", "ioc-file"}
    assert result["artifact_summary"]["types"].get("exe") == 1


def test_suspicious_derivative_lifts_clean_parent(tmp_path: Path) -> None:
    drop = tmp_path / "drop.exe"
    drop.write_bytes(b"MZ" + b"E" * 48)
    digest = _sha256(drop)
    runner = FakeRunner(tmp_path, _report(snapshots=[{
        "path": str(drop), "name": "drop.exe", "size": f"{drop.stat().st_size} B",
        "sha256": digest,
    }]))
    client = _client(tmp_path, runner, allow_malicious=False,
                     scanner=lambda path: FakeScan("suspicious", 0.55),
                     hash_lookup=lambda sha: "unknown")
    result = _scan(client, tmp_path)
    assert result["verdict"] == "suspicious"
    assert result["derivative_risk_score"] == pytest.approx(0.5)
    assert result["artifacts"][0]["recommended_action"] == "review"


def test_whitelisted_derivative_does_not_lift(tmp_path: Path) -> None:
    runner = FakeRunner(tmp_path, _report(snapshots=[{
        "path": "C:\\VM\\trusted.exe", "name": "trusted.exe", "sha256": "9" * 64,
    }]))
    client = _client(tmp_path, runner, hash_lookup=lambda sha: "whitelisted")
    result = _scan(client, tmp_path)
    assert result["verdict"] == "clean"
    assert result["derivative_risk_score"] == 0
    assert result["artifacts"][0]["recommended_action"] == "none"


def test_incomplete_capture_skips_derivative_local_scan(tmp_path: Path) -> None:
    drop = tmp_path / "drop.exe"
    drop.write_bytes(b"MZ" + b"D" * 32)
    calls: list[str] = []

    def scanner(path: str) -> FakeScan:
        calls.append(path)
        return FakeScan("malicious", 0.9)

    runner = FakeRunner(tmp_path, _report(outcome="timeout", snapshots=[{
        "path": str(drop), "name": "drop.exe", "size": f"{drop.stat().st_size} B",
        "sha256": _sha256(drop),
    }]))
    client = _client(tmp_path, runner, scanner=scanner,
                     hash_lookup=lambda sha: "unknown")
    result = _scan(client, tmp_path)
    assert result["status"] == "incomplete"
    assert result["verdict"] == "unknown"
    assert calls == []
    assert result["artifacts"][0]["analysis"] == {}
    assert result["artifact_summary"]["analyzed"] == 0
