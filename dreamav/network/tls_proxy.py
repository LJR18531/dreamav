"""Real local TLS-terminating inspection proxy (explicit HTTP/HTTPS proxy).

DreamAV previously could only inspect handshake metadata supplied by callers.
This module provides an actual, opt-in local explicit proxy that:

* generates and stores a DreamAV local root CA (``ca.crt`` / ``ca.key.pem``);
* signs per-host leaf certificates with SAN / serverAuth EKU;
* accepts ``CONNECT host:port`` and terminates TLS using the generated leaf;
* captures the real raw ClientHello with ``MSG_PEEK`` before the handshake and
  feeds it into :class:`EncryptedTrafficGuard` (no fabricated packets);
* validates the upstream TLS connection (configurable CA bundle / verification)
  and feeds the upstream certificate into ``inspect_certificate``;
* forwards decrypted HTTP request/response bytes verbatim to
  :class:`TrafficContentInspector` so credential/URL/body risk rules run on
  real decrypted plaintext;
* blocks high-risk requests or responses (HTTP 403) without forwarding them
  upstream when ``block_mode`` is enabled;
* respects the encrypted-traffic whitelist and Web exclusions by transparently
  tunnelling those CONNECT targets instead of intercepting them.

The proxy listens on loopback by default and is never started automatically:
the user or API must explicitly call ``proxy_start``.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import os
import select
import socket
import socketserver
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_MAX_HEAD = 64 * 1024
_MAX_BODY = 8 * 1024 * 1024
_MAX_RESPONSE = 16 * 1024 * 1024


def _now_utc() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _b64_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TlsInspectionProxy:
    """Opt-in local HTTP/HTTPS inspection proxy with real TLS termination."""

    def __init__(self, state_dir: str | os.PathLike[str], *,
                 traffic: Any = None, encrypted: Any = None, web: Any = None,
                 clock: Callable[[], float] | None = None,
                 event_callback: Callable[[dict[str, Any]], Any] | None = None) -> None:
        self.root = Path(state_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.leaf_dir = self.root / "leaf"
        self.leaf_dir.mkdir(parents=True, exist_ok=True)
        self.ca_cert_path = self.root / "ca.crt"
        self.ca_key_path = self.root / "ca.key.pem"
        self.traffic = traffic
        self.encrypted = encrypted
        self.web = web
        self._clock = clock or time.time
        self._event_callback = event_callback
        self._lock = threading.RLock()
        self._config: dict[str, Any] = {
            "host": "127.0.0.1",
            "port": 0,  # 0 = ephemeral loopback port
            "block_mode": True,
            "verify_upstream": True,
            "upstream_ca_file": "",
            "connect_timeout_s": 10.0,
            "response_timeout_s": 15.0,
            "max_body_bytes": _MAX_BODY,
        }
        self._server: _ProxyServer | None = None
        self._thread: threading.Thread | None = None
        self._started_at = 0.0
        self._stats: dict[str, int] = {
            "connections": 0,
            "tls_intercepted": 0,
            "tunnelled": 0,
            "http_plain": 0,
            "inspected_requests": 0,
            "inspected_responses": 0,
            "blocked": 0,
            "errors": 0,
            "bytes_to_upstream": 0,
            "bytes_to_client": 0,
        }
        self._recent: list[dict[str, Any]] = []
        self._last_error = ""
        self._contexts: dict[str, ssl.SSLContext] = {}
        self._ca_context: ssl.SSLContext | None = None
        self._ca_info: dict[str, Any] = {}

    # ------------------------------------------------------------ CA / 证书
    def _ensure_ca(self) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
        if self.ca_cert_path.is_file() and self.ca_key_path.is_file():
            try:
                cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
                key = serialization.load_pem_private_key(
                    self.ca_key_path.read_bytes(), password=None)
                if cert.not_valid_after_utc > _now_utc() and hasattr(key, "sign"):
                    return cert, key  # type: ignore[return-value]
            except Exception:  # noqa: BLE001 - 损坏的 CA 重新生成
                pass
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DreamAV"),
            x509.NameAttribute(NameOID.COMMON_NAME, "DreamAV Local Inspection Root CA"),
        ])
        now = _now_utc()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(days=1))
            .not_valid_after(now + _dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.ca_key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        try:
            os.chmod(self.ca_key_path, 0o600)
        except OSError:
            pass
        return cert, key

    def _leaf_for(self, host: str) -> tuple[Path, Path]:
        host_key = str(host or "").strip().lower().rstrip(".")
        digest = hashlib.sha256(host_key.encode("utf-8")).hexdigest()[:32]
        cert_path = self.leaf_dir / f"{digest}.crt"
        key_path = self.leaf_dir / f"{digest}.key.pem"
        if cert_path.is_file() and key_path.is_file():
            try:
                existing = x509.load_pem_x509_certificate(cert_path.read_bytes())
                if existing.not_valid_after_utc > _now_utc() + _dt.timedelta(days=1):
                    return cert_path, key_path
            except Exception:  # noqa: BLE001 - 缓存损坏则重签
                pass
        ca_cert, ca_key = self._ensure_ca()
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DreamAV"),
            x509.NameAttribute(NameOID.COMMON_NAME, host_key[:64] or "localhost"),
        ])
        now = _now_utc()
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(hours=1))
            .not_valid_after(now + _dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()), critical=False)
        )
        san: list[x509.GeneralName]
        try:
            san = [x509.IPAddress(ipaddress.ip_address(host_key))]
        except ValueError:
            san = [x509.DNSName(host_key)]
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
        leaf = builder.sign(ca_key, hashes.SHA256())
        cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return cert_path, key_path

    def _server_context_for(self, host: str) -> ssl.SSLContext:
        key = str(host or "").strip().lower()
        with self._lock:
            cached = self._contexts.get(key)
            if cached is not None:
                return cached
            cert_path, key_path = self._leaf_for(key)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(cert_path), str(key_path))
            context.set_alpn_protocols(["http/1.1"])
            self._contexts[key] = context
            return context

    def _upstream_context(self) -> ssl.SSLContext:
        if bool(self._config.get("verify_upstream", True)):
            ca_file = str(self._config.get("upstream_ca_file") or "").strip()
            if ca_file and Path(ca_file).is_file():
                ctx = ssl.create_default_context(cafile=ca_file)
            else:
                ctx = ssl.create_default_context()
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx

    def ca_info(self) -> dict[str, Any]:
        cert, _ = self._ensure_ca()
        pem = cert.public_bytes(serialization.Encoding.PEM)
        der = cert.public_bytes(serialization.Encoding.DER)
        return {
            "ok": True,
            "path": str(self.ca_cert_path),
            "sha256": _b64_sha256(der),
            "subject": cert.subject.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "pem": pem.decode("ascii"),
        }

    # ------------------------------------------------------------ 配置与生命周期
    def set_event_callback(self, callback: Callable[[dict[str, Any]], Any] | None) -> None:
        self._event_callback = callback

    def _notify_blocked(self, url: str, host: str, detail: str,
                        risk: int, flags: list[Any], direction: str) -> None:
        callback = self._event_callback
        if not callable(callback):
            return
        try:
            callback({
                "kind": "network", "action": "tls_blocked", "path": url or host,
                "verdict": "high", "score": float(risk), "detail": detail,
                "source": "tls_inspection_proxy", "host": host, "risk": int(risk),
                "flags": list(flags or []), "direction": direction,
            })
        except Exception:  # noqa: BLE001 - 通知失败不能影响代理转发
            pass

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        with self._lock:
            if "host" in patch:
                host = str(patch["host"] or "127.0.0.1").strip()
                if host not in ("127.0.0.1", "localhost", "::1"):
                    return {"ok": False, "error": "为避免暴露明文解密代理，监听地址仅允许回环地址"}
                self._config["host"] = "127.0.0.1" if host == "localhost" else host
            if "port" in patch:
                try:
                    port = int(patch["port"])
                except (TypeError, ValueError):
                    return {"ok": False, "error": "port 必须是整数"}
                if not 0 <= port <= 65535:
                    return {"ok": False, "error": "port 必须在 0..65535"}
                self._config["port"] = port
            for key in ("block_mode", "verify_upstream"):
                if key in patch:
                    self._config[key] = bool(patch[key])
            if "upstream_ca_file" in patch:
                self._config["upstream_ca_file"] = str(patch["upstream_ca_file"] or "")
            for key, low, high in (
                ("connect_timeout_s", 1.0, 60.0),
                ("response_timeout_s", 1.0, 120.0),
                ("max_body_bytes", 4096, _MAX_BODY),
            ):
                if key in patch:
                    try:
                        value = float(patch[key])
                    except (TypeError, ValueError):
                        return {"ok": False, "error": f"{key} 必须是数字"}
                    if not low <= value <= high:
                        return {"ok": False, "error": f"{key} 必须在 {low}..{high}"}
                    self._config[key] = int(value) if key == "max_body_bytes" else value
            return {"ok": True, "config": dict(self._config), "running": self.running}

    @property
    def running(self) -> bool:
        return self._server is not None and bool(self._thread and self._thread.is_alive())

    def start(self) -> dict[str, Any]:
        with self._lock:
            if self.running:
                return {"ok": True, "running": True, "already_running": True, **self._endpoint_locked()}
            host = str(self._config.get("host") or "127.0.0.1")
            port = int(self._config.get("port") or 0)
            self._ensure_ca()
            try:
                server = _ProxyServer((host, port), _ProxyHandler, self)
            except OSError as exc:
                self._last_error = f"绑定代理端口失败：{exc}"
                return {"ok": False, "error": self._last_error}
            actual_host, actual_port = server.server_address[:2]
            self._server = server
            self._started_at = float(self._clock())
            self._config["port"] = int(actual_port)
            self._stats = {key: 0 for key in self._stats}
            self._recent.clear()
            self._last_error = ""
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                      name="DreamAV-TlsInspectionProxy", daemon=True)
            self._thread = thread
            thread.start()
            return {"ok": True, "running": True, "host": str(actual_host), "port": int(actual_port),
                    "ca": {"path": str(self.ca_cert_path), "sha256": self.ca_info()["sha256"]},
                    "config": dict(self._config)}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except Exception as exc:  # noqa: BLE001
                self._last_error = f"停止代理失败：{exc}"
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        return {"ok": True, "running": False, "stats": dict(self._stats)}

    def _endpoint_locked(self) -> dict[str, Any]:
        server = self._server
        if server is None:
            return {"host": str(self._config.get("host") or "127.0.0.1"),
                    "port": int(self._config.get("port") or 0)}
        return {"host": str(server.server_address[0]), "port": int(server.server_address[1])}

    def status(self) -> dict[str, Any]:
        with self._lock:
            endpoint = self._endpoint_locked()
            return {
                "ok": True,
                "running": self.running,
                "mode": "explicit_http_proxy_tls_termination",
                "host": endpoint["host"],
                "port": endpoint["port"],
                "proxy_url": f"http://{endpoint['host']}:{endpoint['port']}" if self.running else "",
                "started_at": self._started_at,
                "config": dict(self._config),
                "stats": dict(self._stats),
                "recent": list(self._recent[-40:]),
                "last_error": self._last_error,
                "ca": {
                    "path": str(self.ca_cert_path),
                    "exists": self.ca_cert_path.is_file(),
                    "installed_in_system_store": False,
                    "note": "需由用户显式信任 DreamAV 本地根证书后，客户端才会接受解密证书",
                },
                "security_note": "仅监听回环地址；明文只在本机内存中交给流量内容检测，不写入磁盘。",
            }

    # ------------------------------------------------------------ 统计
    def _bump(self, key: str, delta: int = 1) -> None:
        with self._lock:
            self._stats[key] = int(self._stats.get(key) or 0) + int(delta)

    def _record(self, row: dict[str, Any]) -> None:
        with self._lock:
            row = {"time": float(self._clock()), **row}
            self._recent.append(row)
            if len(self._recent) > 80:
                del self._recent[:-80]

    def _note_error(self, message: str) -> None:
        with self._lock:
            self._last_error = str(message)[:400]
            self._stats["errors"] = int(self._stats.get("errors") or 0) + 1

    def _blocked_by_scope(self, host: str) -> bool:
        try:
            if self.encrypted is not None and self.encrypted.is_whitelisted(host) is not None:
                return True
            if self.web is not None and self.web.is_excluded(f"https://{host}/") is not None:
                return True
        except Exception:  # noqa: BLE001
            return False
        return False

    def _inspect_http(self, raw: bytes, *, direction: str, host: str, port: int,
                      scheme: str, url: str = "") -> dict[str, Any]:
        if self.traffic is None:
            return {"ok": True, "risk_score": 0, "recommended_action": "allow", "flags": []}
        try:
            result = self.traffic.ingest({
                "raw_http": raw, "direction": direction, "protocol": scheme,
                "host": host, "port": port, "process": "DreamAV-TLS-Inspection-Proxy",
                "url": url, "sni": host if scheme == "https" else "",
            })
            return result if isinstance(result, dict) else {"ok": False, "risk_score": 0}
        except Exception as exc:  # noqa: BLE001
            self._note_error(f"流量内容检测失败：{type(exc).__name__}: {exc}")
            return {"ok": False, "error": str(exc), "risk_score": 0, "recommended_action": "allow"}

    def _should_block(self, result: dict[str, Any], *, url: str = "", content: str = "") -> tuple[bool, str]:
        if not bool(self._config.get("block_mode", True)):
            return False, ""
        risk = int(result.get("risk_score") or 0)
        if result.get("recommended_action") == "block" or risk >= 50:
            flags = ",".join(str(x) for x in (result.get("flags") or []))
            return True, f"流量内容检测高风险（risk={risk} flags={flags or 'none'}）"
        if self.web is not None and url:
            try:
                decision = self.web.evaluate_url(url, process_path="DreamAV-TLS-Inspection-Proxy",
                                                 content=content)
                if isinstance(decision, dict) and decision.get("block"):
                    return True, f"Web 内容策略拦截（{decision.get('reason') or 'category'}）"
            except Exception:  # noqa: BLE001
                pass
        return False, ""


class _ProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], handler: type, proxy: TlsInspectionProxy) -> None:
        self.proxy = proxy
        super().__init__(address, handler)


class _ProxyHandler(socketserver.BaseRequestHandler):
    @property
    def proxy(self) -> TlsInspectionProxy:
        return self.server.proxy  # type: ignore[attr-defined]

    # ------------------------------------------------------------ socket helpers
    def _recv_head(self, sock: socket.socket) -> tuple[bytes, bytes] | None:
        data = bytearray()
        while b"\r\n\r\n" not in data and b"\n\n" not in data:
            if len(data) > _MAX_HEAD:
                return None
            try:
                chunk = sock.recv(4096)
            except (socket.timeout, TimeoutError, OSError):
                return None
            if not chunk:
                return None
            data.extend(chunk)
        marker = b"\r\n\r\n" if b"\r\n\r\n" in data else b"\n\n"
        pos = data.find(marker)
        return bytes(data[:pos]), bytes(data[pos + len(marker):])

    @staticmethod
    def _parse_head(head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
        text = head.decode("iso-8859-1", "replace").replace("\r\n", "\n")
        lines = [line for line in text.split("\n") if line.strip()]
        if not lines:
            raise ValueError("空的 HTTP 请求头")
        first = lines[0].split()
        if len(first) < 3:
            raise ValueError("HTTP 请求行无效")
        method, target, version = first[0].upper(), first[1], first[2]
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
        return method, target, version, headers

    def _read_body(self, sock: socket.socket, headers: list[tuple[str, str]],
                   pending: bytes, max_bytes: int) -> bytes:
        lower = {name.lower(): value for name, value in headers}
        if "chunked" in lower.get("transfer-encoding", "").lower():
            data = bytearray(pending)
            while b"\r\n0\r\n\r\n" not in data and not data.endswith(b"0\r\n\r\n"):
                if len(data) > max_bytes:
                    raise ValueError("请求体超过上限")
                chunk = sock.recv(8192)
                if not chunk:
                    break
                data.extend(chunk)
            return bytes(data[:max_bytes])
        try:
            length = int(lower.get("content-length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        if length > max_bytes:
            raise ValueError("请求体超过上限")
        data = bytearray(pending[:length])
        while len(data) < length:
            chunk = sock.recv(min(65536, length - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data[:length])

    @staticmethod
    def _build_forward_head(method: str, target: str, version: str,
                            headers: list[tuple[str, str]], body: bytes) -> bytes:
        lines = [f"{method} {target} {version}"]
        has_host = False
        has_length = False
        for name, value in headers:
            low = name.lower()
            if low in ("proxy-connection", "connection", "keep-alive", "proxy-authorization"):
                continue
            if low == "host":
                has_host = True
            if low == "content-length":
                has_length = True
            lines.append(f"{name}: {value}")
        if not has_host:
            lines.append("Host: localhost")
        if body and not has_length and "chunked" not in "".join(
                f"{n}:{v}" for n, v in headers).lower():
            lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", "replace")

    @staticmethod
    def _send_all(sock: socket.socket, data: bytes) -> None:
        sock.sendall(data)

    @staticmethod
    def _recv_response(sock: socket.socket, limit: int) -> bytes:
        data = bytearray()
        while len(data) < limit:
            try:
                chunk = sock.recv(65536)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data[:limit])

    def _error_response(self, status: int, reason: str, body: str) -> bytes:
        payload = body.encode("utf-8", "replace")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n"
            "X-DreamAV-Inspection: tls-proxy\r\n\r\n"
        ).encode("iso-8859-1")
        return head + payload

    @staticmethod
    def _blocked_page(detail: str) -> bytes:
        body = (
            "<!doctype html><html><head><meta charset='utf-8'><title>DreamAV 已拦截</title></head>"
            "<body style='font-family:system-ui;background:#111;color:#eee;padding:40px'>"
            f"<h1>DreamAV 加密流量检测已拦截</h1><p>{detail}</p></body></html>"
        )
        return body.encode("utf-8", "replace")

    @staticmethod
    def _peek_client_hello(sock: socket.socket, timeout: float = 1.5) -> bytes:
        """Peek the real first TLS record without consuming it from the socket."""
        deadline = time.monotonic() + timeout
        buffer = b""
        while time.monotonic() < deadline:
            try:
                ready, _, _ = select.select([sock], [], [], max(0.02, deadline - time.monotonic()))
            except (OSError, ValueError):
                break
            if not ready:
                continue
            try:
                buffer = sock.recv(8192, socket.MSG_PEEK)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                break
            if len(buffer) >= 5:
                if buffer[0] != 0x16:
                    break
                length = int.from_bytes(buffer[3:5], "big")
                if len(buffer) >= 5 + min(length, 8192):
                    break
        return buffer[:8192]

    # ------------------------------------------------------------ 入口
    def handle(self) -> None:
        proxy = self.proxy
        sock = self.request
        sock.settimeout(float(proxy._config.get("connect_timeout_s") or 10.0))
        proxy._bump("connections")
        try:
            head_pair = self._recv_head(sock)
            if head_pair is None:
                return
            head, pending = head_pair
            method, target, version, headers = self._parse_head(head)
            if method == "CONNECT":
                self._handle_connect(sock, target)
            elif method in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
                self._handle_plain_http(sock, method, target, version, headers, pending)
            else:
                self._send_all(sock, self._error_response(405, "Method Not Allowed",
                                                          "不支持的代理方法"))
        except Exception as exc:  # noqa: BLE001 - 单连接失败不能终止代理
            proxy._note_error(f"代理连接失败：{type(exc).__name__}: {exc}")
            try:
                self._send_all(sock, self._error_response(502, "Bad Gateway", "DreamAV 代理错误"))
            except OSError:
                pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _parse_authority(self, target: str, default_port: int = 443) -> tuple[str, int]:
        target = str(target or "").strip()
        if target.startswith("["):
            host, _, rest = target[1:].partition("]")
            port = int(rest.lstrip(":") or default_port) if rest.startswith(":") else default_port
            return host.lower(), port
        if ":" in target:
            host, port_text = target.rsplit(":", 1)
            return host.lower(), int(port_text or default_port)
        return target.lower(), default_port

    # ------------------------------------------------------------ CONNECT / MITM
    def _handle_connect(self, sock: socket.socket, target: str) -> None:
        proxy = self.proxy
        host, port = self._parse_authority(target, 443)
        if not host or not (0 < port <= 65535):
            self._send_all(sock, self._error_response(400, "Bad Request", "CONNECT 目标无效"))
            return
        try:
            self._send_all(sock, b"HTTP/1.1 200 Connection Established\r\n"
                                 b"Proxy-Agent: DreamAV-TLS-Inspection\r\n\r\n")
        except OSError:
            return
        # 白名单 / Web 排除项：真实透传，不终止 TLS。
        if proxy._blocked_by_scope(host):
            proxy._bump("tunnelled")
            self._tunnel(sock, host, port)
            return
        sock.settimeout(1.0)
        hello = self._peek_client_hello(sock)
        handshake_info: dict[str, Any] | None = None
        if proxy.encrypted is not None and hello:
            try:
                handshake_info = proxy.encrypted.inspect_handshake(host, hello)
            except Exception as exc:  # noqa: BLE001
                proxy._note_error(f"握手检测失败：{exc}")
        if isinstance(handshake_info, dict) and handshake_info.get("skipped"):
            proxy._bump("tunnelled")
            self._tunnel(sock, host, port)
            return
        try:
            server_ctx = proxy._server_context_for(host)
        except Exception as exc:  # noqa: BLE001
            proxy._note_error(f"签发解密证书失败：{type(exc).__name__}: {exc}")
            self._tunnel(sock, host, port)
            return
        sock.settimeout(float(proxy._config.get("connect_timeout_s") or 10.0))
        try:
            tls_client = server_ctx.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            proxy._note_error(f"客户端 TLS 握手失败（{host}）：{exc}")
            return
        proxy._bump("tls_intercepted")
        proxy._record({"event": "tls_intercepted", "host": host, "port": port,
                       "sni": (handshake_info or {}).get("sni", "") if isinstance(handshake_info, dict) else "",
                       "client_hello": bool(hello)})
        try:
            # 上游真实 TLS + 证书透明度检查
            upstream_ctx = proxy._upstream_context()
            raw_upstream = socket.create_connection(
                (host, port), timeout=float(proxy._config.get("connect_timeout_s") or 10.0))
            raw_upstream.settimeout(float(proxy._config.get("response_timeout_s") or 15.0))
            upstream = upstream_ctx.wrap_socket(raw_upstream, server_hostname=host)
            try:
                der = upstream.getpeercert(binary_form=True)
                if der and proxy.encrypted is not None:
                    cert_result = proxy.encrypted.inspect_certificate(host, der)
                    if isinstance(cert_result, dict):
                        cert_obj = cert_result.get("certificate") or {}
                        proxy._record({"event": "upstream_certificate", "host": host,
                                       "risk": cert_obj.get("risk", 0),
                                       "pq_ready": bool(cert_obj.get("pq_ready")),
                                       "state": cert_obj.get("state")})
            except Exception as exc:  # noqa: BLE001 - 证书检查失败不影响可用性
                proxy._note_error(f"上游证书检查失败：{exc}")
            try:
                self._serve_http(tls_client, upstream, host=host, port=port, scheme="https")
            finally:
                try:
                    upstream.close()
                except OSError:
                    pass
        except (ssl.SSLError, OSError, TimeoutError) as exc:
            proxy._note_error(f"上游 TLS 连接失败（{host}:{port}）：{type(exc).__name__}: {exc}")
            try:
                tls_client.sendall(self._error_response(502, "Bad Gateway",
                                                        f"DreamAV 无法连接上游 {host}:{port}"))
            except OSError:
                pass
        finally:
            try:
                tls_client.close()
            except OSError:
                pass

    def _tunnel(self, sock: socket.socket, host: str, port: int) -> None:
        proxy = self.proxy
        try:
            upstream = socket.create_connection(
                (host, port), timeout=float(proxy._config.get("connect_timeout_s") or 10.0))
        except OSError as exc:
            proxy._note_error(f"透传连接失败（{host}:{port}）：{exc}")
            return
        sock.settimeout(None)
        upstream.settimeout(None)

        def _pipe(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=_pipe, args=(sock, upstream), daemon=True)
        t2 = threading.Thread(target=_pipe, args=(upstream, sock), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=120.0)
        t2.join(timeout=5.0)
        try:
            upstream.close()
        except OSError:
            pass

    # ------------------------------------------------------------ HTTP 转发
    def _handle_plain_http(self, sock: socket.socket, method: str, target: str,
                           version: str, headers: list[tuple[str, str]], pending: bytes) -> None:
        proxy = self.proxy
        parsed = urlsplit(target if "://" in target else f"http://{target}")
        host = (parsed.hostname or "").lower()
        port = parsed.port or 80
        if not host:
            self._send_all(sock, self._error_response(400, "Bad Request", "HTTP 目标无效"))
            return
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        if proxy._blocked_by_scope(host):
            proxy._bump("tunnelled")
        else:
            proxy._bump("http_plain")
        try:
            body = self._read_body(sock, headers, pending,
                                   int(proxy._config.get("max_body_bytes") or _MAX_BODY))
        except ValueError as exc:
            self._send_all(sock, self._error_response(413, "Payload Too Large", str(exc)))
            return
        try:
            upstream = socket.create_connection(
                (host, port), timeout=float(proxy._config.get("connect_timeout_s") or 10.0))
        except OSError as exc:
            proxy._note_error(f"HTTP 上游连接失败（{host}:{port}）：{exc}")
            self._send_all(sock, self._error_response(502, "Bad Gateway", "DreamAV 无法连接上游"))
            return
        try:
            upstream.settimeout(float(proxy._config.get("response_timeout_s") or 15.0))
            self._exchange_http(sock, upstream, method, path, version, headers, body,
                                host=host, port=port, scheme="http",
                                url=f"http://{host}:{port}{path}" if port != 80 else f"http://{host}{path}")
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _serve_http(self, client: socket.socket, upstream: socket.socket, *,
                    host: str, port: int, scheme: str) -> None:
        client.settimeout(float(self.proxy._config.get("response_timeout_s") or 15.0))
        head_pair = self._recv_head(client)
        if head_pair is None:
            return
        head, pending = head_pair
        try:
            method, target, version, headers = self._parse_head(head)
        except ValueError:
            client.sendall(self._error_response(400, "Bad Request", "HTTP 请求无效"))
            return
        try:
            body = self._read_body(client, headers, pending,
                                   int(self.proxy._config.get("max_body_bytes") or _MAX_BODY))
        except ValueError as exc:
            client.sendall(self._error_response(413, "Payload Too Large", str(exc)))
            return
        url_path = target
        if "://" in target:
            parsed = urlsplit(target)
            url_path = parsed.path or "/"
            if parsed.query:
                url_path += "?" + parsed.query
        url = f"{scheme}://{host}{url_path}" if port in (80, 443) else f"{scheme}://{host}:{port}{url_path}"
        upstream.settimeout(float(self.proxy._config.get("response_timeout_s") or 15.0))
        self._exchange_http(client, upstream, method, url_path, version, headers, body,
                            host=host, port=port, scheme=scheme, url=url)

    def _exchange_http(self, client: socket.socket, upstream: socket.socket,
                       method: str, target: str, version: str,
                       headers: list[tuple[str, str]], body: bytes, *,
                       host: str, port: int, scheme: str, url: str) -> None:
        proxy = self.proxy
        forward_head = self._build_forward_head(method, target, version, headers, body)
        raw_request = forward_head + body
        proxy._bump("inspected_requests")
        request_result = proxy._inspect_http(raw_request, direction="outbound", host=host,
                                             port=port, scheme=scheme, url=url)
        block_request, reason_request = proxy._should_block(
            request_result, url=url, content=body[:8192].decode("utf-8", "replace"))
        proxy._record({
            "event": "http_request", "host": host, "method": method, "url": url[:512],
            "risk": int(request_result.get("risk_score") or 0),
            "flags": list(request_result.get("flags") or []),
            "blocked": bool(block_request), "decision": "block" if block_request else "allow",
            "scheme": scheme,
        })
        if block_request:
            proxy._bump("blocked")
            proxy._notify_blocked(url, host, reason_request, int(request_result.get("risk_score") or 0),
                                  list(request_result.get("flags") or []), "request")
            client.sendall(self._error_response(403, "Forbidden", reason_request))
            return
        try:
            upstream.sendall(raw_request)
            proxy._bump("bytes_to_upstream", len(raw_request))
            response = self._recv_response(upstream, _MAX_RESPONSE)
        except OSError as exc:
            proxy._note_error(f"转发请求失败（{host}）：{exc}")
            client.sendall(self._error_response(502, "Bad Gateway", "DreamAV 上游读取失败"))
            return
        if not response:
            client.sendall(self._error_response(502, "Bad Gateway", "DreamAV 未收到上游响应"))
            return
        proxy._bump("inspected_responses")
        response_result = proxy._inspect_http(response, direction="inbound", host=host,
                                              port=port, scheme=scheme, url=url)
        body_text = response.partition(b"\r\n\r\n")[2][:8192].decode("utf-8", "replace")
        block_response, reason_response = proxy._should_block(response_result, url="", content=body_text)
        if block_response:
            proxy._bump("blocked")
            proxy._notify_blocked(url, host, reason_response, int(response_result.get("risk_score") or 0),
                                  list(response_result.get("flags") or []), "response")
            client.sendall(self._error_response(403, "Forbidden", reason_response))
            proxy._record({"event": "http_response", "host": host, "url": url[:512],
                           "risk": int(response_result.get("risk_score") or 0),
                           "flags": list(response_result.get("flags") or []),
                           "blocked": True, "decision": "block", "scheme": scheme})
            return
        proxy._record({
            "event": "http_response", "host": host, "url": url[:512],
            "risk": int(response_result.get("risk_score") or 0),
            "flags": list(response_result.get("flags") or []),
            "blocked": False, "decision": "allow", "scheme": scheme,
        })
        try:
            client.sendall(response)
            proxy._bump("bytes_to_client", len(response))
        except OSError as exc:
            proxy._note_error(f"回写客户端失败（{host}）：{exc}")


def create_proxy(state_dir: str | os.PathLike[str], **kwargs: Any) -> TlsInspectionProxy:
    return TlsInspectionProxy(state_dir, **kwargs)