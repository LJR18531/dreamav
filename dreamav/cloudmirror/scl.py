"""SandboxCatch Link (SCL/1) 原生客户端。

DreamAV 直接说 SCL/1，而不是每次启动 ``sandboxcatch_agent.exe`` 子进程：

- 握手：客户端 nonce + 服务端 nonce，双向 HMAC-SHA256 证明；令牌不上线。
- 信道：AES-256-GCM，20 字节帧头作为 AAD；方向 + 严格递增计数器防重放。
- 命令：info / ping / sample.put|get / job.start|status|cancel /
  job.report / job.artifact（含衍生物下载）。

协议实现参考 SandboxCatch 1.31.0 的 ``src/link``，只实现 DreamAV 需要的
子集；一次只允许一个请求在途，避免响应重排。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_PROTOCOL_VERSION = 1
_HEADER = struct.Struct(">IBBHQI")  # magic, type, direction, reserved, counter, length
_MAGIC = 0x53434C31
_FRAME_TYPE_JSON = 1
_DIR_CLIENT_TO_SERVER = 1
_DIR_SERVER_TO_CLIENT = 2
_MAX_PLAIN = 16 * 1024
_MAX_FRAME = 2 * 1024 * 1024
_MAX_CHUNK = 512 * 1024
_TERMINAL_STATUSES = {"completed", "failed", "cancelled", "interrupted"}


class SclError(RuntimeError):
    """SCL 连接、认证、协议或远端命令错误。"""

    def __init__(self, message: str, *, code: str = "", retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


def normalize_token(token: str) -> str:
    value = str(token or "").strip().lower()
    if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
        raise SclError("token 必须是 64 位十六进制", code="bad-token")
    return value


def _nonce_hex() -> str:
    return secrets.token_hex(16)


def _handshake_proof(token: str, client_nonce: str, server_nonce: str,
                     server_proof: bool, name: str) -> bytes:
    prefix = b"SCL1/server\x00" if server_proof else b"SCL1/client\x00"
    data = prefix + client_nonce.encode() + server_nonce.encode() + name.encode("utf-8")
    return hmac.new(token.encode(), data, hashlib.sha256).digest()


def _session_key(token: str, client_nonce: str, server_nonce: str) -> bytes:
    data = b"SCL1/session\x00" + client_nonce.encode() + server_nonce.encode()
    return hmac.new(token.encode(), data, hashlib.sha256).digest()


def _gcm_nonce(direction: int, counter: int) -> bytes:
    return b"\x00\x00\x00" + bytes([direction]) + counter.to_bytes(8, "big")


def _frame(direction: int, counter: int, key: bytes, payload: bytes) -> bytes:
    header = _HEADER.pack(_MAGIC, _FRAME_TYPE_JSON, direction, 0, counter, len(payload))
    cipher = AESGCM(key).encrypt(_gcm_nonce(direction, counter), payload, header)
    return header + cipher


class SclClient:
    """同步 SCL/1 客户端；每次请求一个子进程替代为一条加密 TCP 连接。"""

    def __init__(self, host: str, port: int = 47100, token: str = "",
                 *, client_name: str = "DreamAV CloudMirror", timeout_s: float = 30.0,
                 connect_timeout_s: float = 10.0) -> None:
        self.host = str(host or "").strip()
        self.port = int(port or 47100)
        if not self.host or not 1 <= self.port <= 65535:
            raise SclError("agent 地址/端口无效", code="bad-endpoint")
        self.token = normalize_token(token)
        self.client_name = str(client_name or "DreamAV CloudMirror")[:96].strip() or "DreamAV"
        self.timeout_s = max(1.0, float(timeout_s))
        self.connect_timeout_s = max(1.0, float(connect_timeout_s))
        self.peer: dict[str, Any] = {}
        self._sock: socket.socket | None = None
        self._key: bytes | None = None
        self._send_counter = 1
        self._recv_counter = 1
        self._request_id = 0
        self._client_nonce = ""
        self._server_nonce = ""

    # ---------------------------------------------------------------- connection
    @classmethod
    def from_token_file(cls, host: str, port: int, token_file: str | Path,
                        **kwargs: Any) -> SclClient:
        token = Path(token_file).read_text(encoding="utf-8", errors="replace").strip()
        return cls(host, port, token, **kwargs)

    def __enter__(self) -> SclClient:
        self.connect()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def connect(self) -> dict[str, Any]:
        if self._sock is not None:
            return self.peer
        try:
            sock = socket.create_connection((self.host, self.port),
                                            timeout=self.connect_timeout_s)
        except OSError as exc:
            raise SclError(f"连接 agent 失败：{exc}", code="connect", retryable=True) from exc
        sock.settimeout(self.timeout_s)
        self._sock = sock
        try:
            self._client_nonce = _nonce_hex()
            self._send_plain({"t": "hello", "v": _PROTOCOL_VERSION,
                              "nonce": self._client_nonce, "client": self.client_name})
            challenge = self._read_plain()
            if challenge.get("t") == "error":
                raise SclError(str(challenge.get("message") or "agent 拒绝连接"),
                               code=str(challenge.get("code") or "error"))
            if challenge.get("t") != "challenge":
                raise SclError("agent 握手消息不是 challenge", code="protocol")
            if int(challenge.get("v") or 0) != _PROTOCOL_VERSION:
                raise SclError(f"不支持的 SCL 版本：{challenge.get('v')}", code="version")
            server_nonce = str(challenge.get("nonce") or "")
            if len(server_nonce) != 32:
                raise SclError("agent 的 server nonce 无效", code="protocol")
            server_name = str(challenge.get("server") or "")
            if not server_name:
                raise SclError("agent 未提供身份名称", code="protocol")
            self._server_nonce = server_nonce
            proof = _handshake_proof(self.token, self._client_nonce, server_nonce,
                                     False, self.client_name)
            self._send_plain({"t": "auth", "proof": proof.hex()})
            ready = self._read_plain()
            if ready.get("t") == "error":
                raise SclError(str(ready.get("message") or "agent 认证失败"),
                               code=str(ready.get("code") or "auth"))
            if ready.get("t") != "ready":
                raise SclError("agent 握手消息不是 ready", code="protocol")
            expected = _handshake_proof(self.token, self._client_nonce, server_nonce,
                                        True, server_name)
            actual = bytes.fromhex(str(ready.get("proof") or ""))
            if not hmac.compare_digest(expected, actual):
                raise SclError("agent 身份校验失败：令牌不匹配或对端不是该 agent",
                               code="auth")
            self._key = _session_key(self.token, self._client_nonce, server_nonce)
            self.peer = dict(ready)
            self.peer["challenge"] = dict(challenge)
            return self.peer
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        sock, self._sock = self._sock, None
        self._key = None
        self._send_counter = 1
        self._recv_counter = 1
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    # ---------------------------------------------------------------- transport
    def _send_plain(self, message: dict[str, Any]) -> None:
        payload = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode()
        if not payload or len(payload) > _MAX_PLAIN:
            raise SclError("握手消息过大", code="protocol")
        self._send_all(struct.pack(">I", len(payload)) + payload)

    def _read_plain(self) -> dict[str, Any]:
        header = self._recv_exact(4)
        length = struct.unpack(">I", header)[0]
        if length == 0 or length > _MAX_PLAIN:
            raise SclError("握手消息长度无效", code="protocol")
        payload = self._recv_exact(length)
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SclError("握手消息不是有效 JSON", code="protocol") from exc
        if not isinstance(message, dict):
            raise SclError("握手消息不是 JSON 对象", code="protocol")
        return message

    def _send_all(self, data: bytes) -> None:
        if self._sock is None:
            raise SclError("尚未连接", code="not-connected")
        try:
            self._sock.sendall(data)
        except OSError as exc:
            raise SclError(f"发送失败：{exc}", code="io", retryable=True) from exc

    def _recv_exact(self, length: int) -> bytes:
        if self._sock is None:
            raise SclError("尚未连接", code="not-connected")
        chunks = bytearray()
        try:
            while len(chunks) < length:
                part = self._sock.recv(length - len(chunks))
                if not part:
                    raise SclError("agent 关闭了连接", code="closed", retryable=True)
                chunks.extend(part)
        except TimeoutError as exc:
            raise SclError(f"等待 agent 超时（{self.timeout_s:.0f}s）",
                           code="timeout", retryable=True) from exc
        except OSError as exc:
            raise SclError(f"接收失败：{exc}", code="io", retryable=True) from exc
        return bytes(chunks)

    def _read_frame(self) -> dict[str, Any]:
        if self._key is None:
            raise SclError("加密信道尚未建立", code="protocol")
        header = self._recv_exact(_HEADER.size)
        magic, frame_type, direction, reserved, counter, length = _HEADER.unpack(header)
        if magic != _MAGIC or reserved != 0 or frame_type != _FRAME_TYPE_JSON:
            raise SclError("agent 帧头无效", code="protocol")
        if direction != _DIR_SERVER_TO_CLIENT:
            raise SclError("agent 帧方向无效", code="protocol")
        if counter != self._recv_counter:
            raise SclError("agent 帧计数器不连续", code="replay")
        if length > _MAX_FRAME:
            raise SclError("agent 帧超过长度上限", code="protocol")
        cipher = self._recv_exact(length + 16)
        try:
            payload = AESGCM(self._key).decrypt(
                _gcm_nonce(direction, counter), cipher, header)
        except Exception as exc:  # cryptography raises InvalidTag
            raise SclError("agent 帧认证失败", code="auth") from exc
        self._recv_counter += 1
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SclError("agent 响应不是有效 JSON", code="protocol") from exc
        if not isinstance(message, dict):
            raise SclError("agent 响应不是 JSON 对象", code="protocol")
        return message

    def request(self, command: str, **arguments: Any) -> dict[str, Any]:
        if self._sock is None or self._key is None:
            self.connect()
        if not command:
            raise SclError("命令不能为空", code="bad-request")
        self._request_id += 1
        request_id = self._request_id
        payload = dict(arguments)
        payload["id"] = request_id
        payload["cmd"] = str(command)
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        if len(raw) > _MAX_FRAME:
            raise SclError("请求超过帧长度上限", code="bad-request")
        frame = _frame(_DIR_CLIENT_TO_SERVER, self._send_counter, self._key, raw)
        self._send_all(frame)
        self._send_counter += 1
        response = self._read_frame()
        if "id" in response and int(response.get("id") or 0) != request_id:
            raise SclError("agent 响应 id 与请求不匹配", code="protocol")
        if not bool(response.get("ok")):
            error = response.get("error")
            if isinstance(error, dict):
                code = str(error.get("code") or "error")
                message = str(error.get("message") or "agent 拒绝了请求")
            else:
                code, message = "error", str(error or "agent 拒绝了请求")
            retryable = code in {"busy", "io-error", "cancel-timeout"}
            raise SclError(message, code=code, retryable=retryable)
        result = response.get("result")
        return result if isinstance(result, dict) else {}

    # ---------------------------------------------------------------- commands
    def info(self) -> dict[str, Any]:
        return self.request("info")

    def ping(self) -> dict[str, Any]:
        return self.request("ping")

    def list_samples(self) -> list[dict[str, Any]]:
        value = self.request("sample.list").get("samples")
        return value if isinstance(value, list) else []

    def upload_sample(self, path: str | Path, name: str = "") -> dict[str, Any]:
        sample_path = Path(path)
        if not sample_path.is_file():
            raise SclError(f"样本不存在：{sample_path}", code="bad-file")
        size = sample_path.stat().st_size
        if size <= 0:
            raise SclError("样本为空文件", code="bad-file")
        remote_name = str(name or sample_path.name)
        begin = self.request("sample.put.begin", name=remote_name, size=size)
        sample_id = str(begin.get("sampleId") or "")
        if not sample_id:
            raise SclError("agent 未返回 sampleId", code="protocol")
        chunk_size = int(begin.get("chunkSize") or _MAX_CHUNK)
        offset = 0
        digest = hashlib.sha256()
        with sample_path.open("rb") as handle:
            while offset < size:
                chunk = handle.read(min(chunk_size, size - offset))
                if not chunk:
                    raise SclError("读取样本失败", code="io")
                digest.update(chunk)
                self.request("sample.put.chunk", sampleId=sample_id, offset=offset,
                             data=base64.b64encode(chunk).decode("ascii"))
                offset += len(chunk)
        end = self.request("sample.put.end", sampleId=sample_id)
        sample = end.get("sample") if isinstance(end.get("sample"), dict) else {}
        if int(sample.get("size") or -1) != size:
            raise SclError("agent 保存的样本大小不一致", code="protocol")
        if str(sample.get("sha256") or "").lower() != digest.hexdigest():
            raise SclError("agent 保存的样本 SHA-256 不一致", code="protocol")
        return sample

    def start_job(self, sample_id: str, *, mode: str = "static",
                  duration: int = 0) -> dict[str, Any]:
        result = self.request("job.start", sampleId=str(sample_id), mode=str(mode),
                              duration=int(duration))
        job = result.get("job")
        return job if isinstance(job, dict) else {}

    def job_status(self, job_id: str, *, include_log: bool = False) -> dict[str, Any]:
        return self.request("job.status", jobId=str(job_id), log=bool(include_log))

    def wait_job(self, job_id: str, *, timeout_s: float = 900.0,
                 poll_s: float = 1.2,
                 on_status: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
        deadline = time.monotonic() + max(1.0, float(timeout_s))
        last: dict[str, Any] = {}
        while time.monotonic() < deadline:
            last = self.job_status(job_id)
            if on_status is not None:
                on_status(last)
            if str(last.get("status") or "") in _TERMINAL_STATUSES:
                return last
            time.sleep(max(0.2, float(poll_s)))
        raise SclError(f"等待 job {job_id} 超时（{timeout_s:.0f}s）",
                       code="timeout", retryable=True)

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        return self.request("job.cancel", jobId=str(job_id))

    def fetch_report(self, job_id: str, fmt: str, out_path: str | Path) -> Path:
        fmt = "html" if str(fmt).lower() == "html" else "json"
        target = Path(out_path)
        meta = self.request("job.report.begin", jobId=str(job_id), format=fmt)
        self._download_chunks(
            target,
            meta,
            lambda offset, length: self.request(
                "job.report.chunk", jobId=str(job_id), format=fmt,
                offset=offset, length=length),
        )
        return target

    def list_artifacts(self, job_id: str) -> list[dict[str, Any]]:
        value = self.request("job.artifact.list", jobId=str(job_id)).get("artifacts")
        return value if isinstance(value, list) else []

    def fetch_artifact(self, job_id: str, artifact_id: str,
                       out_path: str | Path) -> Path:
        target = Path(out_path)
        meta = self.request("job.artifact.begin", jobId=str(job_id),
                            artifactId=str(artifact_id))
        self._download_chunks(
            target,
            meta,
            lambda offset, length: self.request(
                "job.artifact.chunk", jobId=str(job_id), artifactId=str(artifact_id),
                offset=offset, length=length),
        )
        return target

    # ---------------------------------------------------------------- downloads
    def _download_chunks(self, target: Path, meta: dict[str, Any],
                         chunk_request: Callable[[int, int], dict[str, Any]]) -> None:
        size = int(meta.get("size") or -1)
        expected = str(meta.get("sha256") or "").lower()
        if size <= 0 or len(expected) != 64:
            raise SclError("agent 返回的下载元数据无效", code="protocol")
        chunk_size = int(meta.get("chunkSize") or _MAX_CHUNK)
        target.parent.mkdir(parents=True, exist_ok=True)
        temp = target.with_name(target.name + ".part")
        digest = hashlib.sha256()
        offset = 0
        try:
            with temp.open("wb") as handle:
                while offset < size:
                    length = min(chunk_size, size - offset)
                    chunk = chunk_request(offset, length)
                    try:
                        actual_offset = int(chunk.get("offset"))
                    except (TypeError, ValueError):
                        actual_offset = -1
                    if actual_offset != offset:
                        raise SclError("下载分块偏移不连续", code="protocol")
                    data = base64.b64decode(str(chunk.get("data") or ""), validate=True)
                    if not data or len(data) != length:
                        raise SclError("下载分块长度不一致", code="protocol")
                    handle.write(data)
                    digest.update(data)
                    offset += len(data)
            if digest.hexdigest() != expected:
                raise SclError("下载内容 SHA-256 与 agent 清单不一致", code="integrity")
            os.replace(temp, target)
        except Exception:
            try:
                temp.unlink()
            except OSError:
                pass
            raise
