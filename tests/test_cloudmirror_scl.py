"""SCL/1 原生客户端、SCL-D/2 发现与云镜衍生物下载的离线测试。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import socket
import struct
import threading
from pathlib import Path

import pytest

from dreamav.cloudmirror import discovery
from dreamav.cloudmirror.client import CloudMirrorClient
from dreamav.cloudmirror.scl import SclClient, SclError, normalize_token

TOKEN = "a" * 64


def _read_exact(conn: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data.extend(chunk)
    return bytes(data)


def _read_plain(conn: socket.socket) -> dict:
    length = struct.unpack(">I", _read_exact(conn, 4))[0]
    return json.loads(_read_exact(conn, length).decode())


def _send_plain(conn: socket.socket, message: dict) -> None:
    payload = json.dumps(message, separators=(",", ":")).encode()
    conn.sendall(struct.pack(">I", len(payload)) + payload)


def _read_frame(conn: socket.socket, key: bytes, counter: int) -> dict:
    header = _read_exact(conn, 20)
    magic, frame_type, direction, reserved, frame_counter, length = struct.unpack(">IBBHQI", header)
    assert magic == 0x53434C31 and frame_type == 1 and direction == 1
    assert reserved == 0 and frame_counter == counter
    cipher = _read_exact(conn, length + 16)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = b"\x00\x00\x00" + bytes([direction]) + counter.to_bytes(8, "big")
    payload = AESGCM(key).decrypt(nonce, cipher, header)
    return json.loads(payload.decode())


def _send_frame(conn: socket.socket, key: bytes, counter: int, message: dict) -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    payload = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode()
    header = struct.pack(">IBBHQI", 0x53434C31, 1, 2, 0, counter, len(payload))
    nonce = b"\x00\x00\x00" + bytes([2]) + counter.to_bytes(8, "big")
    conn.sendall(header + AESGCM(key).encrypt(nonce, payload, header))


class FakeSclServer:
    """最小 SCL/1 服务端：握手 + 上传/任务/报告/衍生物命令。"""

    def __init__(self, report: dict, artifact: bytes) -> None:
        self.report = report
        self.report_bytes = json.dumps(report, ensure_ascii=False).encode()
        self.artifact = artifact
        self.artifact_sha = hashlib.sha256(artifact).hexdigest()
        self.upload = bytearray()
        self.port = 0
        self.error: BaseException | None = None
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self._listener.settimeout(10)
        self.port = self._listener.getsockname()[1]
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def close(self) -> None:
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(timeout=5)

    def _run(self) -> None:
        try:
            conn, _ = self._listener.accept()
        except OSError as exc:  # pragma: no cover - 测试超时
            self.error = exc
            return
        with conn:
            conn.settimeout(5)
            try:
                hello = _read_plain(conn)
                client_nonce = str(hello.get("nonce") or "")
                client_name = str(hello.get("client") or "unknown")
                server_nonce = secrets.token_hex(16)
                _send_plain(conn, {"t": "challenge", "v": 1, "nonce": server_nonce,
                                   "server": "Fake Agent", "host": "FAKE"})
                auth = _read_plain(conn)
                expected = hmac.new(
                    TOKEN.encode(),
                    b"SCL1/client\x00" + client_nonce.encode() + server_nonce.encode()
                    + client_name.encode(),
                    hashlib.sha256).digest()
                assert hmac.compare_digest(expected, bytes.fromhex(str(auth.get("proof") or "")))
                key = hmac.new(
                    TOKEN.encode(),
                    b"SCL1/session\x00" + client_nonce.encode() + server_nonce.encode(),
                    hashlib.sha256).digest()
                server_proof = hmac.new(
                    TOKEN.encode(),
                    b"SCL1/server\x00" + client_nonce.encode() + server_nonce.encode()
                    + b"Fake Agent",
                    hashlib.sha256).hexdigest()
                _send_plain(conn, {"t": "ready", "v": 1, "server": "Fake Agent",
                                   "version": "1.31.0", "protocol": 1,
                                   "allowDynamic": False, "proof": server_proof,
                                   "chunkSize": 4, "cliPresent": True,
                                   "samples": 1, "jobs": 1})
                receive_counter = 1
                send_counter = 1
                while True:
                    request = _read_frame(conn, key, receive_counter)
                    receive_counter += 1
                    response = self._dispatch(request)
                    _send_frame(conn, key, send_counter, response)
                    send_counter += 1
            except (ConnectionError, OSError):
                return
            except BaseException as exc:  # noqa: BLE001 - 测试需要看到断言失败
                self.error = exc

    def _dispatch(self, request: dict) -> dict:
        request_id = int(request.get("id") or 0)
        command = str(request.get("cmd") or "")
        result: dict
        if command == "info":
            result = {"agent": "Fake Agent", "host": "FAKE", "version": "1.31.0",
                      "protocol": 1, "allowDynamic": False, "samples": 1, "jobs": 1,
                      "chunkSize": 4, "cliPresent": True,
                      "capabilities": ["job.artifact", "job.report"]}
        elif command == "ping":
            result = {"version": "1.31.0", "protocol": 1}
        elif command == "sample.put.begin":
            result = {"sampleId": "sample123", "chunkSize": 4,
                      "name": str(request.get("name") or "sample")}
        elif command == "sample.put.chunk":
            offset = int(request.get("offset") or 0)
            data = base64.b64decode(str(request.get("data") or ""))
            if offset != len(self.upload):
                raise AssertionError(f"upload offset {offset} != {len(self.upload)}")
            self.upload.extend(data)
            result = {"offset": offset, "length": len(data)}
        elif command == "sample.put.end":
            result = {"sample": {"id": "sample123", "name": "sample.exe",
                                 "size": len(self.upload),
                                 "sha256": hashlib.sha256(self.upload).hexdigest()}}
        elif command == "job.start":
            result = {"job": {"id": "job123", "status": "queued",
                              "mode": str(request.get("mode") or "static")}}
        elif command == "job.status":
            result = {"id": "job123", "status": "completed", "error": "",
                      "report": {"json": {"available": True, "size": len(self.report_bytes)}}}
        elif command == "job.report.begin":
            if request.get("format") != "json":
                return self._failure(request_id, "not-found", "format not available")
            result = {"jobId": "job123", "format": "json", "name": "report.json",
                      "size": len(self.report_bytes), "chunkSize": 4,
                      "sha256": hashlib.sha256(self.report_bytes).hexdigest()}
        elif command == "job.report.chunk":
            result = self._chunk(self.report_bytes, request)
        elif command == "job.artifact.list":
            result = {"jobId": "job123", "artifacts": [
                {"id": "artifact:0", "kind": "report", "name": "report.json",
                 "size": len(self.report_bytes),
                 "sha256": hashlib.sha256(self.report_bytes).hexdigest()},
                {"id": "artifact:2", "kind": "derivative", "name": "drop.exe",
                 "size": len(self.artifact), "sha256": self.artifact_sha},
            ]}
        elif command == "job.artifact.begin":
            if request.get("artifactId") != "artifact:2":
                return self._failure(request_id, "not-found", "artifact unknown")
            result = {"jobId": "job123", "artifactId": "artifact:2", "kind": "derivative",
                      "name": "drop.exe", "size": len(self.artifact), "chunkSize": 4,
                      "sha256": self.artifact_sha}
        elif command == "job.artifact.chunk":
            result = self._chunk(self.artifact, request)
        else:
            return self._failure(request_id, "unknown-command", command)
        return {"id": request_id, "ok": True, "result": result}

    @staticmethod
    def _failure(request_id: int, code: str, message: str) -> dict:
        return {"id": request_id, "ok": False,
                "error": {"code": code, "message": message}}

    @staticmethod
    def _chunk(data: bytes, request: dict) -> dict:
        offset = int(request.get("offset") or 0)
        length = int(request.get("length") or 0)
        part = data[offset:offset + length]
        return {"offset": offset, "length": len(part),
                "eof": offset + len(part) >= len(data),
                "data": base64.b64encode(part).decode()}


def _report(artifact_sha: str, artifact_size: int) -> dict:
    return {
        "risk": {"totalRisk": 10, "riskLevel": "LOW", "factors": []},
        "capture": {"mode": "dynamic", "outcome": "complete", "complete": True,
                    "sampleExecuted": True, "retainedEventCount": 2, "droppedEvents": 0},
        "sample": {"fileName": "sample.exe", "sha256": "b" * 64},
        "events": [{"kind": "process", "title": "drop.exe", "pid": 222, "ppid": 111,
                    "risk": 0}],
        "fileSnapshots": [{
            "path": "C:\\VM\\drop.exe", "name": "drop.exe",
            "size": f"{artifact_size} B", "typeHint": "exe",
            "executableExtensionHint": True, "sha256": artifact_sha,
        }],
        "ioc": {"files": ["C:\\VM\\drop.exe"]},
        "mitre": [], "yaraLabels": [], "sigmaLabels": [],
    }


class FakeScan:
    verdict = "clean"
    score = 0.0
    reasons = ["fake"]

    def __init__(self, sha256: str) -> None:
        self.sha256 = sha256


def _client(tmp_path: Path, port: int) -> CloudMirrorClient:
    token_file = tmp_path / "token.txt"
    token_file.write_text(TOKEN, encoding="utf-8")
    return CloudMirrorClient(
        host="127.0.0.1", port=port, token_file=str(token_file),
        out_dir=str(tmp_path / "out"), native_scl=True, transport="scl",
        timeout_s=20, derivative_engines=("hashes",),
    )


def test_scl_client_handshake_and_info(tmp_path: Path) -> None:
    server = FakeSclServer(_report("c" * 64, 4), b"data")
    try:
        with SclClient("127.0.0.1", server.port, TOKEN, timeout_s=10) as client:
            info = client.info()
            assert info["agent"] == "Fake Agent"
            assert info["version"] == "1.31.0"
            assert client.ping()["protocol"] == 1
        assert server.error is None
    finally:
        server.close()


def test_scl_client_upload_report_and_artifact(tmp_path: Path) -> None:
    artifact = b"derivative-bytes"
    server = FakeSclServer(_report(hashlib.sha256(artifact).hexdigest(), len(artifact)),
                           artifact)
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"x" * 20)
    try:
        with SclClient("127.0.0.1", server.port, TOKEN, timeout_s=10) as client:
            uploaded = client.upload_sample(sample)
            assert uploaded["size"] == sample.stat().st_size
            job = client.start_job(uploaded["id"], mode="static")
            assert client.wait_job(job["id"], timeout_s=5)["status"] == "completed"
            report_path = client.fetch_report(job["id"], "json",
                                              tmp_path / "report.json")
            assert json.loads(report_path.read_text(encoding="utf-8"))["sample"]["sha256"] == "b" * 64
            artifacts = client.list_artifacts(job["id"])
            assert [item["kind"] for item in artifacts] == ["report", "derivative"]
            saved = client.fetch_artifact(job["id"], "artifact:2",
                                          tmp_path / "drop.exe")
            assert saved.read_bytes() == artifact
        assert server.error is None
    finally:
        server.close()


def test_native_scan_downloads_and_scans_derivative(tmp_path: Path) -> None:
    artifact = b"dropped-file-bytes"
    sha = hashlib.sha256(artifact).hexdigest()
    server = FakeSclServer(_report(sha, len(artifact)), artifact)
    client = _client(tmp_path, server.port)
    client._scanner = lambda path: FakeScan(sha)  # type: ignore[assignment]
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"x" * 20)
    try:
        result = client.scan_file(sample)
        assert result.status == "completed"
        assert result.transport == "scl"
        assert result.job_id == "job123"
        assert result.verdict == "clean"
        assert len(result.artifacts) == 1
        artifact_entry = result.artifacts[0]
        assert artifact_entry["local"]["downloaded"] is True
        assert artifact_entry["analysis"]["verdict"] == "clean"
        assert result.artifact_summary["downloaded"] == 1
        assert result.artifact_summary["analyzed"] == 1
        assert "拉回 1 个衍生物" in result.note
        downloaded = Path(artifact_entry["local"]["path"])
        assert downloaded.read_bytes() == artifact
        assert result.processes[0]["pid"] == 222
        assert server.error is None
    finally:
        server.close()


def test_cloudmirror_info_prefers_native_scl(tmp_path: Path) -> None:
    server = FakeSclServer(_report("c" * 64, 4), b"data")
    client = _client(tmp_path, server.port)
    try:
        info = client.info()
        assert info["ok"] is True
        assert info["transport"] == "scl"
        assert info["agent"] == "Fake Agent"
        assert info["version"] == "1.31.0"
        assert info["protocol"] == 1
        assert server.error is None
    finally:
        server.close()


def test_cloudmirror_fetch_report_native(tmp_path: Path) -> None:
    server = FakeSclServer(_report("c" * 64, 4), b"data")
    client = _client(tmp_path, server.port)
    try:
        result = client.fetch_report("job123", fmt="json", out_dir=str(tmp_path / "reports"))
        assert result["ok"] is True
        assert result["transport"] == "scl"
        saved = Path(result["path"])
        assert saved.is_file()
        assert json.loads(saved.read_text(encoding="utf-8"))["sample"]["sha256"] == "b" * 64
        assert server.error is None
    finally:
        server.close()


def test_discovery_announcement_verification() -> None:
    token = TOKEN
    message = {
        "scl": 2, "kind": "announce",
        "agentId": hashlib.sha256(b"agent").hexdigest()[:32],
        "boot": secrets.token_hex(16), "seq": 3, "state": "alive",
        "name": "SandboxCatch VM Agent (VM1)", "version": "1.31.0", "role": "agent",
        "port": 47100, "nonce": secrets.token_hex(16),
        "sentAt": int(__import__("time").time() * 1000),
        "capabilities": {"dynamic": False, "protocol": 1},
    }
    message["proof"] = discovery._proof(token, message)
    agent = discovery.verify_announcement(message, token)
    assert agent["name"] == "SandboxCatch VM Agent (VM1)"
    assert agent["sequence"] == 3
    tampered = dict(message)
    tampered["seq"] = 4
    with pytest.raises(discovery.DiscoveryError):
        discovery.verify_announcement(tampered, token)
    with pytest.raises(discovery.DiscoveryError):
        discovery.verify_announcement(message, "b" * 64)


def test_normalize_token_rejects_short_values() -> None:
    assert normalize_token(TOKEN.upper()) == TOKEN
    with pytest.raises(SclError):
        normalize_token("abc")
