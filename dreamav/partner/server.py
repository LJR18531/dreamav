"""Authenticated session server for the DreamAV Partner Loader.

The transport is a byte stream (Windows named pipe in production, a socket
file or BytesIO-like test stream in unit tests).  Handshake follows
``docs/DREAMAV_INTERNAL_PROTOCOL.md`` v1.1/v1.0 exactly, including mutual
proof, nonce-bound keys and pre-auth sequence numbers.
"""
from __future__ import annotations

import struct
import uuid
from datetime import datetime, timezone
from typing import Any

from ..ipc import protocol as p
from .config import AuthLimiter, Peer, PeerRegistry
from .service import LOADER_VERSION, LoaderService

SIDE_EFFECT_METHODS = {"rules.create", "rules.update", "rules.delete",
                       "rules.set_enabled", "response.request", "system.shutdown"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_exact(stream: Any, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        data = stream.read(size - len(chunks))
        if not data:
            raise EOFError("peer closed connection mid-frame")
        chunks.extend(data)
    return bytes(chunks)


def _read_hello_frame(stream: Any) -> bytes:
    header = _read_exact(stream, p.HEADER_BYTES)
    length, _seq = struct.unpack(">II", header[:8])
    if length > p.MAX_HANDSHAKE_BYTES:
        raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                              f"handshake frame exceeds {p.MAX_HANDSHAKE_BYTES} byte limit")
    payload = _read_exact(stream, length) if length else b""
    return p.parse_hello_frame(header + payload)


def _write_raw_frame(stream: Any, payload: bytes, seq: int, key: bytes) -> None:
    frame = p.pack_frame(payload, seq, key, max_frame_bytes=p.MAX_HANDSHAKE_BYTES)
    stream.write(frame)
    flush = getattr(stream, "flush", None)
    if callable(flush):
        flush()


def _send_handshake_message(stream: Any, seq: int, key: bytes,
                            message: dict[str, Any]) -> None:
    _write_raw_frame(stream, p.canonical_json(p.validate_envelope(message)), seq, key)


def _send_hello_error(stream: Any, key: bytes, request_id: str | None,
                      version: str, error: p.ProtocolError, *, seq: int = 0) -> None:
    # Best effort only; an unauthenticated/unknown peer may not be able to
    # decode with its own key, which is fine because the connection closes.
    try:
        if not request_id:
            return
        message = p.make_error(request_id, error, version=version)
        _send_handshake_message(stream, seq, key, message)
    except Exception:  # noqa: BLE001
        pass


def authenticate_stream(stream: Any, registry: PeerRegistry,
                        auth_limiter: AuthLimiter | None = None,
                        *, client_pid: int | None = None,
                        process_sha256: str | None = None,
                        ) -> tuple[p.Session, Peer] | None:
    """Perform the server-side handshake.  Returns ``(session, peer)`` or None."""
    limiter = auth_limiter or AuthLimiter()
    try:
        hello_payload = _read_hello_frame(stream)
    except (EOFError, OSError, p.ProtocolError):
        return None
    try:
        hello = p.decode_message(hello_payload)
    except p.ProtocolError:
        return None
    if hello.get("type") != "request" or hello.get("method") != "session.hello":
        return None
    hello_id = str(hello.get("id") or "")
    params = hello.get("params") or {}
    client = params.get("client") if isinstance(params, dict) else None
    if not isinstance(client, dict):
        return None
    peer_id = client.get("peer_id")
    if not isinstance(peer_id, str) or not peer_id:
        return None
    peer = registry.get(peer_id)
    if peer is None or not peer.enabled:
        # Do not disclose whether a peer id exists.
        return None
    preauth = p.preauth_key(peer.secret)
    if limiter.locked(peer.peer_id):
        _send_hello_error(stream, preauth, hello_id, str(hello.get("v") or "1.1"),
                          p.ProtocolError(p.ERR_RATE_LIMITED, "authentication temporarily locked",
                                          retryable=True, retry_after_ms=60000))
        return None
    if peer.binary_sha256:
        supplied = str(process_sha256 or "").lower()
        if not supplied or supplied not in peer.binary_sha256:
            limiter.failure(peer.peer_id)
            _send_hello_error(stream, preauth, hello_id, str(hello.get("v") or "1.1"),
                              p.ProtocolError(p.ERR_UNAUTHENTICATED, "authentication failed"))
            return None
    try:
        version = p.negotiate_version(params.get("protocol") or {})
    except p.ProtocolError as exc:
        _send_hello_error(stream, preauth, hello_id, str(hello.get("v") or "1.1"), exc)
        return None
    nonce_c = client.get("nonce_c")
    if version == "1.1":
        if not isinstance(nonce_c, str) or len(nonce_c) != 32 or any(
                ch not in "0123456789abcdefABCDEF" for ch in nonce_c):
            _send_hello_error(stream, preauth, hello_id, version,
                              p.ProtocolError(p.ERR_INVALID_PARAMS,
                                              "v1.1 requires a 32-hex nonce_c"))
            return None
    elif not isinstance(nonce_c, str):
        nonce_c = ""
    session_id = str(uuid.uuid4())
    nonce_s = p.new_nonce()
    challenge_result = {
        "session_id": session_id,
        "nonce_s": nonce_s,
        "protocol": version,
        "server": "DreamAV Partner Loader",
        "server_time": _utc_now(),
        "loader_version": LOADER_VERSION,
    }
    try:
        challenge = p.make_response(hello_id, challenge_result, version=version)
        _send_handshake_message(stream, 0, preauth, challenge)
    except (OSError, p.ProtocolError):
        return None
    try:
        seq, auth_payload = p.read_frame(stream, preauth, max_frame_bytes=p.MAX_HANDSHAKE_BYTES)
        auth_message = p.decode_message(auth_payload, expected_version=version)
    except (EOFError, OSError, p.ProtocolError) as exc:
        if isinstance(exc, p.ProtocolError):
            limiter.failure(peer.peer_id)
        return None
    if seq != 1 or auth_message.get("type") != "request" \
            or auth_message.get("method") != "session.authenticate":
        limiter.failure(peer.peer_id)
        return None
    auth_id = str(auth_message.get("id") or "")
    proof = (auth_message.get("params") or {}).get("proof")
    expected = p.auth_proof(peer.secret, peer.peer_id, str(nonce_c), nonce_s, session_id)
    if not p.verify_proof(expected, proof):
        limiter.failure(peer.peer_id)
        _send_hello_error(stream, preauth, auth_id, version,
                          p.ProtocolError(p.ERR_UNAUTHENTICATED, "authentication failed"),
                          seq=1)
        return None
    limiter.success(peer.peer_id)
    ready_result: dict[str, Any] = {
        "session_id": session_id,
        "protocol": version,
        "peer_id": peer.peer_id,
        "permissions": sorted(peer.permissions),
        "limits": {"max_rules": peer.max_rules,
                   "max_frame_bytes": p.MAX_FRAME_BYTES,
                   "idle_timeout_seconds": p.DEFAULT_IDLE_TIMEOUT},
        "server": "DreamAV Partner Loader",
        "loader_version": LOADER_VERSION,
    }
    if version == "1.1":
        ready_result["server_proof"] = p.server_auth_proof(
            peer.secret, peer.peer_id, str(nonce_c), nonce_s, session_id)
    try:
        ready = p.make_response(auth_id, ready_result, version=version)
        _send_handshake_message(stream, 1, preauth, ready)
        session = p.Session(session_id=session_id, peer_id=peer.peer_id,
                            secret=peer.secret, role="server", version=version,
                            nonce_c=str(nonce_c), nonce_s=nonce_s)
    except (OSError, p.ProtocolError):
        return None
    return session, peer


def serve_stream(stream: Any, service: LoaderService, registry: PeerRegistry,
                 auth_limiter: AuthLimiter | None = None, *,
                 client_pid: int | None = None,
                 process_sha256: str | None = None) -> dict[str, Any]:
    """Handshake and serve requests on one connected stream until EOF/bye."""
    session_peer = authenticate_stream(stream, registry, auth_limiter,
                                       client_pid=client_pid,
                                       process_sha256=process_sha256)
    if session_peer is None:
        return {"authenticated": False, "requests": 0}
    session, peer = session_peer
    requests = 0
    try:
        while not session.closed:
            try:
                message = session.receive(stream)
            except EOFError:
                break
            except p.ProtocolError:
                # Session.receive() is fail-closed on MAC/parse/replay errors;
                # the connection must be closed and re-handshaken.
                break
            if session.is_expired():
                try:
                    request_id = str(message.get("id") or "0")
                    session.send(stream, p.make_error(
                        request_id, p.ProtocolError(p.ERR_SESSION_EXPIRED, "session idle timeout"),
                        version=session.version))
                except Exception:  # noqa: BLE001
                    pass
                break
            if message.get("type") != "request":
                break
            requests += 1
            request_id = str(message.get("id"))
            method = str(message.get("method"))
            params = message.get("params") or {}
            trace_id = message.get("trace_id")
            cache_key = str(message.get("idempotency_key") or request_id)
            cached = None
            if method in SIDE_EFFECT_METHODS:
                hit, cached = session.idempotency.get(cache_key)
                if hit and isinstance(cached, dict):
                    if cached.get("kind") == "result":
                        session.send(stream, p.make_response(
                            request_id, cached.get("value") or {},
                            version=session.version, trace_id=trace_id))
                        if method == "system.shutdown":
                            service.note_shutdown_response_sent()
                            break
                        if method == "session.bye":
                            break
                        continue
                    if cached.get("kind") == "error":
                        err_body = cached.get("value") or {}
                        error = p.ProtocolError(int(err_body.get("code", p.ERR_INTERNAL)),
                                                str(err_body.get("message", "cached error")),
                                                retryable=bool(err_body.get("retryable", False)),
                                                details=err_body.get("details") or {},
                                                retry_after_ms=err_body.get("retry_after_ms"))
                        session.send(stream, p.make_error(request_id, error,
                                                          version=session.version))
                        continue
            try:
                result = service.handle_request(peer, method, params)
                response = p.make_response(request_id, result, version=session.version,
                                           trace_id=trace_id if isinstance(trace_id, str) else None)
                session.send(stream, response)
                if method in SIDE_EFFECT_METHODS:
                    session.idempotency.put(cache_key, {"kind": "result", "value": result})
                if method == "system.shutdown":
                    # Response is already on the wire; now let the listener tear
                    # down gracefully without cutting off this acknowledgement.
                    service.note_shutdown_response_sent()
                    break
                if method == "session.bye":
                    break
            except p.ProtocolError as exc:
                if method in SIDE_EFFECT_METHODS:
                    session.idempotency.put(cache_key, {"kind": "error",
                                                        "value": exc.to_dict()})
                error_message = p.make_error(request_id, exc, version=session.version)
                session.send(stream, error_message)
    finally:
        session.close()
    return {"authenticated": True, "requests": requests, "peer_id": peer.peer_id}