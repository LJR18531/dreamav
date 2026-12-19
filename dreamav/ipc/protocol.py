"""DreamAV internal collaboration protocol (v1.0) reference codec.

This module implements the wire format and validation helpers described in
``docs/DREAMAV_INTERNAL_PROTOCOL.md``.  It is intentionally dependency-free so
partner products (and AI-assisted integrations) can vendor the exact framing
and handshake logic without importing the rest of DreamAV.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import time
import uuid
from typing import Any, BinaryIO

PROTOCOL_VERSION = "1.0"
PROTOCOL_MIN_VERSION = "1.0"
PIPE_NAME = r"\\.\pipe\DreamAV.Internal.v1"
MAX_FRAME_BYTES = 1024 * 1024
HEADER_BYTES = 4 + 4 + 32  # length, seq, hmac-sha256
AUTH_CONTEXT = "dreamav-auth-v1"
PREAUTH_KEY_CONTEXT = "dreamav-pre-v1"
SESSION_KEY_CONTEXTS = {"c2s": "dreamav-c2s-v1", "s2c": "dreamav-s2c-v1"}

# JSON-RPC style + DreamAV domain error codes.
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603
ERR_VERSION_UNSUPPORTED = 4201
ERR_RATE_LIMITED = 4290
ERR_UNAUTHENTICATED = 4001
ERR_FORBIDDEN = 4003
ERR_NOT_FOUND = 4104
ERR_CONFLICT = 4090
ERR_PAYLOAD_TOO_LARGE = 4130
ERR_RULE_INVALID = 5101
ERR_UNSUPPORTED_EVENT = 5102
ERR_APPROVAL_REQUIRED = 5103
ERR_BACKEND_UNAVAILABLE = 5104
ERR_REPLAY_DETECTED = 5105

PERMISSIONS = (
    "system.read",
    "events.read",
    "events.publish",
    "intel.write",
    "scan.request",
    "rules.read",
    "rules.simulate",
    "response.request",
)

EVENT_CATEGORIES = (
    "process", "thread", "image", "file", "filesystem", "registry", "handle",
    "driver", "pipe", "mailslot", "volume", "ktm", "network", "memory", "scan",
    "partner_alert", "system",
)

SEVERITIES = ("info", "low", "medium", "high", "critical")
VERDICTS = ("benign", "info", "suspicious", "malicious", "unknown")


class ProtocolError(ValueError):
    def __init__(self, code: int, message: str, *, retryable: bool = False,
                 details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = int(code)
        self.message = str(message)
        self.retryable = bool(retryable)
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message,
                "retryable": self.retryable, "details": self.details}


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _secret_bytes(secret: bytes | str) -> bytes:
    if isinstance(secret, bytes):
        return secret
    text = str(secret).strip()
    try:
        raw = bytes.fromhex(text)
        return raw if raw else text.encode("utf-8")
    except ValueError:
        return text.encode("utf-8")


def _mac(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def preauth_key(secret: bytes | str) -> bytes:
    return _mac(_secret_bytes(secret), PREAUTH_KEY_CONTEXT.encode("ascii"))


def auth_proof(secret: bytes | str, peer_id: str, nonce_c: str, nonce_s: str,
               session_id: str) -> str:
    """Return the hex proof sent in ``session.authenticate``."""
    message = "\n".join((AUTH_CONTEXT, str(peer_id), str(nonce_c), str(nonce_s),
                         str(session_id))).encode("utf-8")
    return _mac(_secret_bytes(secret), message).hex()


def derive_keys(secret: bytes | str, session_id: str) -> dict[str, bytes]:
    """Derive directional keys; client/server must use identical derivation."""
    secret_raw = _secret_bytes(secret)
    return {direction: _mac(secret_raw, f"{context}\n{session_id}".encode("utf-8"))
            for direction, context in SESSION_KEY_CONTEXTS.items()}


def pack_frame(payload: bytes, seq: int, key: bytes) -> bytes:
    """Frame ``payload`` with uint32 length (BE), uint32 seq (BE), HMAC-SHA256."""
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE, "frame exceeds 1 MiB limit")
    seq_u32 = int(seq) & 0xFFFFFFFF
    length = struct.pack(">I", len(payload))
    seq_bytes = struct.pack(">I", seq_u32)
    mac = _mac(key, seq_bytes + length + payload)
    return length + seq_bytes + mac + payload


def encode_message(message: dict[str, Any], seq: int, key: bytes) -> bytes:
    return pack_frame(canonical_json(message), seq, key)


def parse_frame(header_and_payload: bytes, key: bytes) -> tuple[int, bytes]:
    """Validate one complete frame and return ``(seq, payload)``.

    Raises :class:`ProtocolError` on size mismatch or MAC failure.  Callers
    should reject truncated frames and track per-direction sequence numbers.
    """
    if len(header_and_payload) < HEADER_BYTES:
        raise ProtocolError(ERR_PARSE, "frame shorter than header")
    length = struct.unpack(">I", header_and_payload[:4])[0]
    if length > MAX_FRAME_BYTES:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE, "frame length exceeds 1 MiB limit")
    if len(header_and_payload) != HEADER_BYTES + length:
        raise ProtocolError(ERR_PARSE, "frame length mismatch")
    seq = struct.unpack(">I", header_and_payload[4:8])[0]
    mac = header_and_payload[8:40]
    payload = header_and_payload[40:]
    expected = _mac(key, header_and_payload[4:8] + header_and_payload[:4] + payload)
    if not hmac.compare_digest(mac, expected):
        raise ProtocolError(ERR_UNAUTHENTICATED, "frame authentication failed")
    return seq, payload


def read_frame(stream: BinaryIO, key: bytes) -> tuple[int, bytes]:
    """Read exactly one frame from a blocking binary stream."""
    header = b""
    while len(header) < HEADER_BYTES:
        chunk = stream.read(HEADER_BYTES - len(header))
        if not chunk:
            raise EOFError("peer closed connection")
        header += chunk
    length = struct.unpack(">I", header[:4])[0]
    if length > MAX_FRAME_BYTES:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE, "frame length exceeds 1 MiB limit")
    payload = b""
    while len(payload) < length:
        chunk = stream.read(length - len(payload))
        if not chunk:
            raise EOFError("peer closed connection mid-frame")
        payload += chunk
    return parse_frame(header + payload, key)


def write_frame(stream: BinaryIO, payload: bytes, seq: int, key: bytes) -> None:
    stream.write(pack_frame(payload, seq, key))
    flush = getattr(stream, "flush", None)
    if callable(flush):
        flush()


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def make_request(method: str, params: dict[str, Any] | None = None, *,
                 request_id: str | None = None) -> dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "type": "request", "id": request_id or str(uuid.uuid4()),
            "method": str(method), "params": params or {}, "ts": _utc_now()}


def make_response(request_id: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"v": PROTOCOL_VERSION, "type": "response", "id": str(uuid.uuid4()),
            "reply_to": str(request_id), "ok": True, "result": result or {}, "ts": _utc_now()}


def make_error(request_id: str, error: ProtocolError | dict[str, Any]) -> dict[str, Any]:
    body = error.to_dict() if isinstance(error, ProtocolError) else dict(error)
    return {"v": PROTOCOL_VERSION, "type": "error", "id": str(uuid.uuid4()),
            "reply_to": str(request_id), "ok": False, "error": body, "ts": _utc_now()}


def make_event(event: dict[str, Any], *, subscription_id: str | None = None,
               event_seq: int | None = None) -> dict[str, Any]:
    params: dict[str, Any] = {"event": event}
    if subscription_id is not None:
        params["subscription_id"] = subscription_id
    if event_seq is not None:
        params["event_seq"] = int(event_seq)
    return {"v": PROTOCOL_VERSION, "type": "event", "id": str(uuid.uuid4()),
            "method": "event.notify", "params": params, "ts": _utc_now()}


def validate_envelope(message: Any) -> dict[str, Any]:
    if not isinstance(message, dict):
        raise ProtocolError(ERR_INVALID_REQUEST, "message must be a JSON object")
    version = str(message.get("v") or "")
    if version != PROTOCOL_VERSION:
        raise ProtocolError(ERR_VERSION_UNSUPPORTED, f"unsupported protocol version {version!r}",
                            details={"supported": [PROTOCOL_VERSION]})
    msg_type = message.get("type")
    if msg_type not in ("request", "response", "event", "error"):
        raise ProtocolError(ERR_INVALID_REQUEST, "invalid message type")
    if not message.get("id"):
        raise ProtocolError(ERR_INVALID_REQUEST, "missing message id")
    if msg_type == "request" and not message.get("method"):
        raise ProtocolError(ERR_INVALID_REQUEST, "request missing method")
    return message


def validate_event(event: Any) -> dict[str, Any]:
    """Validate the stable core of a ``dreamav.event.v1`` object."""
    if not isinstance(event, dict):
        raise ProtocolError(ERR_INVALID_PARAMS, "event must be an object")
    schema = event.get("schema", "dreamav.event.v1")
    if schema != "dreamav.event.v1":
        raise ProtocolError(ERR_UNSUPPORTED_EVENT, f"unsupported event schema {schema!r}")
    for field in ("event_id", "ts", "source", "category", "action", "severity", "verdict"):
        if field not in event or event[field] in (None, ""):
            raise ProtocolError(ERR_INVALID_PARAMS, f"event missing required field {field}")
    if event["category"] not in EVENT_CATEGORIES:
        raise ProtocolError(ERR_UNSUPPORTED_EVENT, f"unknown event category {event['category']!r}")
    if event["severity"] not in SEVERITIES:
        raise ProtocolError(ERR_INVALID_PARAMS, f"invalid severity {event['severity']!r}")
    if event["verdict"] not in VERDICTS:
        raise ProtocolError(ERR_INVALID_PARAMS, f"invalid verdict {event['verdict']!r}")
    subject = event.get("subject") or {}
    obj = event.get("object") or {}
    if not isinstance(subject, dict) or not isinstance(obj, dict):
        raise ProtocolError(ERR_INVALID_PARAMS, "subject/object must be objects")
    return event


RULE_FIELD_PATHS = {
    "event", "source", "category", "action",
    "subject.pid", "subject.parent_pid", "subject.image", "subject.command_line",
    "subject.user", "subject.sha256", "subject.signer", "subject.integrity_level",
    "object.type", "object.path", "object.value_name", "object.registry_path",
    "object.target_pid", "object.target_image", "object.desired_access",
    "object.remote", "object.flags", "object.device_type", "object.pipe_name",
    "object.service_name", "partner.confidence", "labels",
}
RULE_OPS = {"equals", "not_equals", "iequals", "contains", "icontains", "startswith",
            "endswith", "glob", "regex", "iregex", "in", "not_in", "exists", "gt", "gte",
            "lt", "lte", "bitmask_any", "bitmask_all"}
RULE_ACTION_HINTS = {"record", "alert", "block_candidate"}
RULE_ID_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:")


def validate_rule(rule: Any) -> dict[str, Any]:
    """Validate a ``dreamav.rule.v1`` definition (non-executable predicate tree)."""
    if not isinstance(rule, dict):
        raise ProtocolError(ERR_RULE_INVALID, "rule must be an object")
    if rule.get("schema") != "dreamav.rule.v1":
        raise ProtocolError(ERR_RULE_INVALID, "rule schema must be dreamav.rule.v1")
    rule_id = str(rule.get("id") or "")
    if not rule_id or len(rule_id) > 128 or any(ch not in RULE_ID_CHARS for ch in rule_id):
        raise ProtocolError(ERR_RULE_INVALID, "rule id must match [A-Za-z0-9._:-]{1,128}")
    if not str(rule.get("title") or "").strip():
        raise ProtocolError(ERR_RULE_INVALID, "rule title is required")
    if rule.get("severity") not in SEVERITIES:
        raise ProtocolError(ERR_RULE_INVALID, "invalid rule severity")
    if rule.get("action_hint", "alert") not in RULE_ACTION_HINTS:
        raise ProtocolError(ERR_RULE_INVALID, "action_hint must be record/alert/block_candidate")
    events = rule.get("events")
    if not isinstance(events, list) or not events or len(events) > 128 or not all(
            isinstance(item, str) and item for item in events):
        raise ProtocolError(ERR_RULE_INVALID, "events must be a non-empty string list")

    def _walk(node: Any, depth: int) -> None:
        if depth > 16:
            raise ProtocolError(ERR_RULE_INVALID, "condition nesting exceeds 16")
        if not isinstance(node, dict):
            raise ProtocolError(ERR_RULE_INVALID, "condition node must be an object")
        for key in ("all", "any"):
            if key in node:
                children = node[key]
                if not isinstance(children, list) or not children:
                    raise ProtocolError(ERR_RULE_INVALID, f"{key} must be a non-empty list")
                for child in children:
                    _walk(child, depth + 1)
                return
        if "not" in node:
            _walk(node["not"], depth + 1)
            return
        field = node.get("field")
        op = node.get("op")
        if field not in RULE_FIELD_PATHS:
            raise ProtocolError(ERR_RULE_INVALID, f"unsupported field {field!r}")
        if op not in RULE_OPS:
            raise ProtocolError(ERR_RULE_INVALID, f"unsupported op {op!r}")
        if op != "exists" and "value" not in node:
            raise ProtocolError(ERR_RULE_INVALID, "condition operator requires value")

    _walk(rule.get("condition"), 0)
    return rule


__all__ = [name for name in globals() if not name.startswith("_")]