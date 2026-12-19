"""Reference client for the DreamAV Partner Loader protocol.

A partner process only needs ``dreamav/ipc/protocol.py`` plus this file (or
equivalent logic generated from ``docs/DREAMAV_PARTNER_LOADER.md``).  It never
opens the kernel control device directly.
"""
from __future__ import annotations

import os
import time
import uuid
from typing import Any

from ..ipc import protocol as p


class PartnerClient:
    def __init__(self, stream: Any, peer_id: str, secret: bytes | str, *,
                 version: str = p.PROTOCOL_VERSION,
                 name: str = "partner", client_version: str = "1.0") -> None:
        self.stream = stream
        self.peer_id = peer_id
        self.secret = secret
        self.requested_version = version
        self.name = name
        self.client_version = client_version
        self.session: p.Session | None = None
        self.permissions: list[str] = []
        self.server_info: dict[str, Any] = {}
        self.nonce_c = p.new_nonce()

    @classmethod
    def connect_pipe(cls, pipe_name: str, peer_id: str, secret: bytes | str,
                     *, timeout: float = 5.0, **kwargs: Any) -> "PartnerClient":
        deadline = time.monotonic() + float(timeout)
        last_error: OSError | None = None
        while time.monotonic() < deadline:
            try:
                stream = open(pipe_name, "r+b", buffering=0)
                return cls(stream, peer_id, secret, **kwargs)
            except OSError as exc:
                last_error = exc
                time.sleep(0.1)
        raise OSError(f"cannot connect to partner loader pipe {pipe_name}: {last_error}")

    def _write_raw(self, data: bytes) -> None:
        self.stream.write(data)
        flush = getattr(self.stream, "flush", None)
        if callable(flush):
            flush()

    def handshake(self) -> dict[str, Any]:
        if self.session is not None:
            return self.server_info
        off_min = "1.0"
        off_max = self.requested_version
        hello = p.make_hello(self.peer_id, name=self.name, version=self.client_version,
                             pid=os.getpid(), nonce_c=self.nonce_c,
                             offered_min=off_min, offered_max=off_max,
                             capabilities=["rules.write", "events.read"])
        self._write_raw(p.pack_hello_frame(p.canonical_json(hello)))
        preauth = p.preauth_key(self.secret)
        seq, payload = p.read_frame(self.stream, preauth, max_frame_bytes=p.MAX_HANDSHAKE_BYTES)
        if seq != 0:
            raise p.ProtocolError(p.ERR_UNAUTHENTICATED, "invalid challenge sequence")
        challenge = p.decode_message(payload)
        if challenge.get("type") == "error":
            body = challenge.get("error") or {}
            raise p.ProtocolError(int(body.get("code", p.ERR_UNAUTHENTICATED)),
                                  str(body.get("message", "handshake failed")),
                                  retryable=bool(body.get("retryable", False)),
                                  details=body.get("details") or {},
                                  retry_after_ms=body.get("retry_after_ms"))
        if challenge.get("type") != "response" or challenge.get("reply_to") != hello["id"]:
            raise p.ProtocolError(p.ERR_INVALID_REQUEST, "unexpected handshake challenge")
        result = challenge.get("result") or {}
        session_id = result.get("session_id")
        nonce_s = result.get("nonce_s")
        version = result.get("protocol")
        if not isinstance(session_id, str) or not session_id \
                or not isinstance(nonce_s, str) or version not in p.SUPPORTED_VERSIONS:
            raise p.ProtocolError(p.ERR_INVALID_REQUEST, "invalid challenge fields")
        self.server_info = dict(result)
        auth = p.make_request(
            "session.authenticate",
            {"proof": p.auth_proof(self.secret, self.peer_id, self.nonce_c, nonce_s, session_id)},
            version=version)
        self._write_raw(p.pack_frame(p.canonical_json(auth), 1, preauth,
                                     max_frame_bytes=p.MAX_HANDSHAKE_BYTES))
        seq, payload = p.read_frame(self.stream, preauth, max_frame_bytes=p.MAX_HANDSHAKE_BYTES)
        if seq != 1:
            raise p.ProtocolError(p.ERR_UNAUTHENTICATED, "invalid ready sequence")
        ready = p.decode_message(payload, expected_version=version)
        if ready.get("type") == "error":
            body = ready.get("error") or {}
            raise p.ProtocolError(int(body.get("code", p.ERR_UNAUTHENTICATED)),
                                  str(body.get("message", "authentication failed")),
                                  retryable=bool(body.get("retryable", False)),
                                  details=body.get("details") or {},
                                  retry_after_ms=body.get("retry_after_ms"))
        if ready.get("type") != "response" or ready.get("reply_to") != auth["id"]:
            raise p.ProtocolError(p.ERR_INVALID_REQUEST, "unexpected handshake ready")
        ready_result = ready.get("result") or {}
        if version == "1.1":
            expected = p.server_auth_proof(self.secret, self.peer_id, self.nonce_c,
                                           nonce_s, session_id)
            if not p.verify_proof(expected, ready_result.get("server_proof")):
                raise p.ProtocolError(p.ERR_UNAUTHENTICATED, "server proof verification failed")
        if ready_result.get("session_id") != session_id:
            raise p.ProtocolError(p.ERR_INVALID_REQUEST, "session_id changed during handshake")
        session = p.Session(session_id=session_id, peer_id=self.peer_id, secret=self.secret,
                            role="client", version=version, nonce_c=self.nonce_c,
                            nonce_s=nonce_s)
        self.session = session
        self.permissions = list(ready_result.get("permissions") or [])
        self.server_info = ready_result
        return self.server_info

    def request(self, method: str, params: dict[str, Any] | None = None, *,
                request_id: str | None = None, deadline_ms: int | None = None,
                idempotency_key: str | None = None,
                trace_id: str | None = None) -> dict[str, Any]:
        if self.session is None:
            self.handshake()
        assert self.session is not None
        rid = request_id or str(uuid.uuid4())
        message = p.make_request(method, params or {}, request_id=rid,
                                 version=self.session.version, deadline_ms=deadline_ms,
                                 idempotency_key=idempotency_key, trace_id=trace_id)
        self.session.send(self.stream, message)
        while True:
            reply = self.session.receive(self.stream)
            if reply.get("type") == "event":
                continue
            if reply.get("reply_to") != rid:
                continue
            if reply.get("type") == "error":
                body = reply.get("error") or {}
                raise p.ProtocolError(int(body.get("code", p.ERR_INTERNAL)),
                                      str(body.get("message", "loader error")),
                                      retryable=bool(body.get("retryable", False)),
                                      details=body.get("details") or {},
                                      retry_after_ms=body.get("retry_after_ms"))
            if reply.get("type") == "response" and reply.get("ok") is True:
                return dict(reply.get("result") or {})
            raise p.ProtocolError(p.ERR_INVALID_REQUEST, "unexpected response message")

    def bye(self) -> None:
        try:
            self.request("session.bye", {})
        except Exception:  # noqa: BLE001
            pass
        finally:
            self.close()

    def close(self) -> None:
        if self.session is not None:
            self.session.close()
        try:
            self.stream.close()
        except Exception:  # noqa: BLE001
            pass