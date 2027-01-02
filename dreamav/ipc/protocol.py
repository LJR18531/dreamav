"""DreamAV internal collaboration protocol (v1.1) reference codec.

This module implements the wire format, session helpers and validation rules
described in ``docs/DREAMAV_INTERNAL_PROTOCOL.md``.  It is intentionally
dependency-free so partner products (and AI-assisted integrations) can vendor
the exact framing and handshake logic without importing the rest of DreamAV.

v1.1 is wire-compatible with v1.0 at the frame layer.  New peers negotiate
``1.1`` during ``session.hello`` and gain:

* nonce-bound session key derivation (``derive_session_keys``) and mutual
  authentication (``server_auth_proof``);
* ``Session`` with strict/windowed sequence replay protection, idempotency
  cache, pending-request tracking and idle expiry;
* strict JSON decoding (no duplicate keys, NaN/Infinity, BOM or deep nesting);
* stricter envelope/rule validation and new retry/timeout error codes.

Existing v1.0 peers keep working with the unchanged ``preauth_key``,
``auth_proof``, ``derive_keys`` and frame layout.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import struct
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Iterable
from typing import Any, BinaryIO

_PEER_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")

PROTOCOL_VERSION = "1.1"
PROTOCOL_MIN_VERSION = "1.0"
SUPPORTED_VERSIONS = ("1.1", "1.0")
PIPE_NAME = r"\\.\pipe\DreamAV.Internal.v1"
MAX_FRAME_BYTES = 1024 * 1024
MAX_HANDSHAKE_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_RULE_NODES = 256
MAX_RULE_BYTES = 64 * 1024
MAX_RULE_REGEX_LENGTH = 512
HEADER_BYTES = 4 + 4 + 32  # length, seq, hmac-sha256
DEFAULT_REQUEST_TIMEOUT = 10.0
DEFAULT_IDLE_TIMEOUT = 45.0
IDEMPOTENCY_TTL = 600.0
IDEMPOTENCY_MAX_ENTRIES = 4096
MAX_INFLIGHT_REQUESTS = 64
AUTH_CONTEXT = "dreamav-auth-v1"
SERVER_AUTH_CONTEXT = "dreamav-auth-s2c-v1"
PREAUTH_KEY_CONTEXT = "dreamav-pre-v1"
SESSION_KEY_CONTEXTS = {"c2s": "dreamav-c2s-v1", "s2c": "dreamav-s2c-v1"}
V11_KDF_CONTEXT = "dreamav-v11-kdf"

# JSON-RPC style + DreamAV domain error codes.
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603
ERR_UNAUTHENTICATED = 4001
ERR_SESSION_EXPIRED = 4002
ERR_FORBIDDEN = 4003
ERR_HANDSHAKE_REQUIRED = 4004
ERR_CONFLICT = 4090
ERR_CANCELLED = 4091
ERR_TIMEOUT = 4080
ERR_NOT_FOUND = 4104
ERR_PAYLOAD_TOO_LARGE = 4130
ERR_VERSION_UNSUPPORTED = 4201
ERR_RATE_LIMITED = 4290
ERR_BUSY = 4291
ERR_RULE_INVALID = 5101
ERR_UNSUPPORTED_EVENT = 5102
ERR_APPROVAL_REQUIRED = 5103
ERR_BACKEND_UNAVAILABLE = 5104
ERR_REPLAY_DETECTED = 5105

PERMISSIONS = (
    "system.read",
    "system.shutdown",
    "events.read",
    "events.publish",
    "intel.write",
    "scan.request",
    "rules.read",
    "rules.simulate",
    "rules.write",
    "response.request",
    "protection.read",
    "protection.write",
    "ppl.read",
    "ppl.write",
    "driver.read",
    "driver.write",
    "file_protect.read",
    "file_protect.write",
    "network.read",
    "network.write",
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
                 details: dict[str, Any] | None = None,
                 retry_after_ms: int | None = None) -> None:
        super().__init__(message)
        self.code = int(code)
        self.message = str(message)
        self.retryable = bool(retryable)
        self.details = details or {}
        self.retry_after_ms = None if retry_after_ms is None else max(0, int(retry_after_ms))

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"code": self.code, "message": self.message,
                                "retryable": self.retryable, "details": self.details}
        if self.retry_after_ms is not None:
            body["retry_after_ms"] = self.retry_after_ms
        return body


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _secret_bytes(secret: bytes | str) -> bytes:
    if isinstance(secret, bytes):
        raw = secret
    elif isinstance(secret, bytearray):
        raw = bytes(secret)
    elif isinstance(secret, str):
        text = secret.strip()
        try:
            raw = bytes.fromhex(text) or text.encode("utf-8")
        except ValueError:
            raw = text.encode("utf-8")
    else:
        raise ProtocolError(ERR_INVALID_PARAMS, "secret must be bytes or str")
    if not raw:
        raise ProtocolError(ERR_INVALID_PARAMS, "secret must not be empty")
    return raw


def _mac(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def preauth_key(secret: bytes | str) -> bytes:
    return _mac(_secret_bytes(secret), PREAUTH_KEY_CONTEXT.encode("ascii"))


def auth_proof(secret: bytes | str, peer_id: str, nonce_c: str, nonce_s: str,
               session_id: str) -> str:
    """Return the hex client proof sent in ``session.authenticate``."""
    message = "\n".join((AUTH_CONTEXT, str(peer_id), str(nonce_c), str(nonce_s),
                         str(session_id))).encode("utf-8")
    return _mac(_secret_bytes(secret), message).hex()


def server_auth_proof(secret: bytes | str, peer_id: str, nonce_c: str, nonce_s: str,
                      session_id: str) -> str:
    """Return the hex server proof sent in ``session.ready`` (v1.1 mutual auth)."""
    message = "\n".join((SERVER_AUTH_CONTEXT, str(peer_id), str(nonce_c), str(nonce_s),
                         str(session_id))).encode("utf-8")
    return _mac(_secret_bytes(secret), message).hex()


def verify_proof(expected: str, provided: str) -> bool:
    """Constant-time comparison for hex proofs/tokens."""
    if not isinstance(expected, str) or not isinstance(provided, str):
        return False
    return hmac.compare_digest(expected.strip().lower(), provided.strip().lower())


def derive_keys(secret: bytes | str, session_id: str) -> dict[str, bytes]:
    """Derive v1.0 directional keys; keep byte-identical for compatibility."""
    secret_raw = _secret_bytes(secret)
    return {direction: _mac(secret_raw, f"{context}\n{session_id}".encode("utf-8"))
            for direction, context in SESSION_KEY_CONTEXTS.items()}


def derive_session_keys(secret: bytes | str, session_id: str, nonce_c: str = "",
                        nonce_s: str = "", *, version: str = PROTOCOL_VERSION
                        ) -> dict[str, bytes]:
    """Derive directional keys for ``version``.

    v1.0 (or when nonces are omitted) falls back to :func:`derive_keys` so old
    peers stay compatible.  v1.1 binds both handshake nonces into the root key
    before expanding ``c2s``/``s2c`` keys, preventing cross-session key reuse
    even if a ``session_id`` is repeated.
    """
    if version not in SUPPORTED_VERSIONS:
        raise ProtocolError(ERR_VERSION_UNSUPPORTED, f"unsupported protocol version {version!r}",
                            details={"supported": list(SUPPORTED_VERSIONS)})
    if version == "1.0" or not nonce_c or not nonce_s:
        return derive_keys(secret, session_id)
    root = _mac(_secret_bytes(secret),
                "\n".join((V11_KDF_CONTEXT, str(session_id), str(nonce_c),
                           str(nonce_s))).encode("utf-8"))
    return {direction: _mac(root, f"{context}-v11\n{session_id}".encode("utf-8"))
            for direction, context in SESSION_KEY_CONTEXTS.items()}


def _version_tuple(version: str) -> tuple[int, ...] | None:
    parts = str(version).strip().split(".")
    if not parts or any(not part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def negotiate_version(offered: Iterable[str] | dict[str, Any]) -> str:
    """Pick the highest mutually supported version.

    ``offered`` may be an explicit list/set of versions or the ``protocol``
    handshake object ``{"min": "1.0", "max": "1.1"}``.
    """
    candidates: list[str] = []
    if isinstance(offered, str):
        offered = [offered]
    if isinstance(offered, dict):
        low = _version_tuple(offered.get("min", PROTOCOL_MIN_VERSION))
        high = _version_tuple(offered.get("max", PROTOCOL_VERSION))
        if low is None or high is None or low > high:
            raise ProtocolError(ERR_VERSION_UNSUPPORTED, "invalid protocol version range",
                                details={"supported": list(SUPPORTED_VERSIONS)})
        for version in SUPPORTED_VERSIONS:
            parsed = _version_tuple(version)
            if parsed is not None and low <= parsed <= high:
                candidates.append(version)
    else:
        try:
            offered_set = {str(item) for item in offered}
        except TypeError:
            offered_set = set()
        candidates = [version for version in SUPPORTED_VERSIONS if version in offered_set]
    if not candidates:
        raise ProtocolError(ERR_VERSION_UNSUPPORTED, "no mutually supported protocol version",
                            details={"supported": list(SUPPORTED_VERSIONS)})
    candidates.sort(key=lambda item: _version_tuple(item) or (0,), reverse=True)
    return candidates[0]


def new_nonce() -> str:
    return secrets.token_hex(16)


def make_hello(peer_id: str, *, name: str = "", version: str = "", pid: int | None = None,
               nonce_c: str | None = None, offered_min: str = PROTOCOL_MIN_VERSION,
               offered_max: str = PROTOCOL_VERSION, capabilities: Iterable[str] = (),
               request_id: str | None = None) -> dict[str, Any]:
    """Build a v1.1-compatible ``session.hello`` request."""
    if not isinstance(peer_id, str) or not _PEER_ID_RE.fullmatch(peer_id):
        raise ProtocolError(ERR_INVALID_PARAMS,
                            "peer_id must match [A-Za-z0-9._:-]{1,80}")
    nonce = new_nonce() if nonce_c is None else (nonce_c if isinstance(nonce_c, str) else "")
    if not _HEX32_RE.fullmatch(nonce):
        raise ProtocolError(ERR_INVALID_PARAMS, "nonce_c must be 32 hex characters")
    low = _version_tuple(offered_min) if isinstance(offered_min, str) else None
    high = _version_tuple(offered_max) if isinstance(offered_max, str) else None
    if low is None or high is None or low > high:
        raise ProtocolError(ERR_INVALID_PARAMS, "invalid offered protocol version range")
    if not isinstance(name, str) or not isinstance(version, str):
        raise ProtocolError(ERR_INVALID_PARAMS, "name and version must be strings")
    if isinstance(capabilities, (str, bytes, bytearray)):
        raise ProtocolError(ERR_INVALID_PARAMS, "capabilities must be an iterable of strings")
    capability_list = []
    for item in capabilities:
        if not isinstance(item, str):
            raise ProtocolError(ERR_INVALID_PARAMS, "capabilities must contain strings")
        capability_list.append(item)
    client: dict[str, Any] = {"peer_id": peer_id, "name": name, "version": version,
                              "nonce_c": nonce}
    if pid is not None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
            raise ProtocolError(ERR_INVALID_PARAMS, "pid must be a non-negative integer")
        client["pid"] = pid
    params = {"client": client,
              "protocol": {"min": str(offered_min), "max": str(offered_max)},
              "capabilities": capability_list}
    envelope_version = "1.1" if high >= (1, 1) else "1.0"
    return make_request("session.hello", params, request_id=request_id,
                        version=envelope_version)


def pack_hello_frame(payload: bytes | bytearray | str) -> bytes:
    """Build the unauthenticated first handshake frame (seq=0, zero MAC)."""
    if isinstance(payload, str):
        raw = payload.encode("utf-8")
    elif isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
    else:
        raise ProtocolError(ERR_INVALID_PARAMS, "hello payload must be bytes or str")
    if len(raw) > MAX_HANDSHAKE_BYTES:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE,
                            f"handshake frame exceeds {MAX_HANDSHAKE_BYTES} byte limit")
    return struct.pack(">II", len(raw), 0) + b"\x00" * 32 + raw


def parse_hello_frame(frame: bytes | bytearray) -> bytes:
    """Validate the unauthenticated ``session.hello`` frame and return payload."""
    if not isinstance(frame, (bytes, bytearray)):
        raise ProtocolError(ERR_PARSE, "handshake frame must be bytes")
    raw = bytes(frame)
    if len(raw) < HEADER_BYTES:
        raise ProtocolError(ERR_PARSE, "handshake frame shorter than header")
    length, seq = struct.unpack(">II", raw[:8])
    if length > MAX_HANDSHAKE_BYTES:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE,
                            f"handshake frame exceeds {MAX_HANDSHAKE_BYTES} byte limit")
    if len(raw) != HEADER_BYTES + length:
        raise ProtocolError(ERR_PARSE, "handshake frame length mismatch")
    if seq != 0:
        raise ProtocolError(ERR_INVALID_REQUEST, "hello frame seq must be 0")
    if raw[8:40] != b"\x00" * 32:
        raise ProtocolError(ERR_UNAUTHENTICATED, "hello frame mac must be 32 zero bytes")
    return raw[40:]


def pack_frame(payload: bytes, seq: int, key: bytes, *,
               max_frame_bytes: int = MAX_FRAME_BYTES) -> bytes:
    """Frame ``payload`` with uint32 length (BE), uint32 seq (BE), HMAC-SHA256."""
    limit = max(0, min(int(max_frame_bytes), MAX_FRAME_BYTES))
    if len(payload) > limit:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE,
                            f"frame exceeds {limit} byte limit")
    seq_u32 = int(seq) & 0xFFFFFFFF
    length = struct.pack(">I", len(payload))
    seq_bytes = struct.pack(">I", seq_u32)
    mac = _mac(key, seq_bytes + length + payload)
    return length + seq_bytes + mac + payload


def encode_message(message: dict[str, Any], seq: int, key: bytes) -> bytes:
    return pack_frame(canonical_json(message), seq, key)


def parse_frame(header_and_payload: bytes, key: bytes, *,
                max_frame_bytes: int = MAX_FRAME_BYTES) -> tuple[int, bytes]:
    """Validate one complete frame and return ``(seq, payload)``.

    Raises :class:`ProtocolError` on size mismatch or MAC failure.  Callers
    should reject truncated frames and track per-direction sequence numbers
    (see :class:`ReplayWindow`/:class:`Session`).
    """
    limit = max(0, min(int(max_frame_bytes), MAX_FRAME_BYTES))
    if len(header_and_payload) < HEADER_BYTES:
        raise ProtocolError(ERR_PARSE, "frame shorter than header")
    length = struct.unpack(">I", header_and_payload[:4])[0]
    if length > limit:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE,
                            f"frame length exceeds {limit} byte limit")
    if len(header_and_payload) != HEADER_BYTES + length:
        raise ProtocolError(ERR_PARSE, "frame length mismatch")
    seq = struct.unpack(">I", header_and_payload[4:8])[0]
    mac = header_and_payload[8:40]
    payload = header_and_payload[40:]
    expected = _mac(key, header_and_payload[4:8] + header_and_payload[:4] + payload)
    if not hmac.compare_digest(mac, expected):
        raise ProtocolError(ERR_UNAUTHENTICATED, "frame authentication failed")
    return seq, payload


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    buffer = bytearray()
    while len(buffer) < size:
        chunk = stream.read(size - len(buffer))
        if not chunk:
            raise EOFError("peer closed connection mid-frame")
        buffer.extend(chunk)
    return bytes(buffer)


def read_frame(stream: BinaryIO, key: bytes, *,
               max_frame_bytes: int = MAX_FRAME_BYTES) -> tuple[int, bytes]:
    """Read exactly one frame from a blocking binary stream."""
    header = _read_exact(stream, HEADER_BYTES)
    length = struct.unpack(">I", header[:4])[0]
    limit = max(0, min(int(max_frame_bytes), MAX_FRAME_BYTES))
    if length > limit:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE,
                            f"frame length exceeds {limit} byte limit")
    payload = _read_exact(stream, length) if length else b""
    return parse_frame(header + payload, key, max_frame_bytes=limit)


def write_frame(stream: BinaryIO, payload: bytes, seq: int, key: bytes, *,
                max_frame_bytes: int = MAX_FRAME_BYTES) -> None:
    stream.write(pack_frame(payload, seq, key, max_frame_bytes=max_frame_bytes))
    flush = getattr(stream, "flush", None)
    if callable(flush):
        flush()


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _require_supported_version(version: str) -> str:
    version = str(version)
    if version not in SUPPORTED_VERSIONS:
        raise ProtocolError(ERR_VERSION_UNSUPPORTED, f"unsupported protocol version {version!r}",
                            details={"supported": list(SUPPORTED_VERSIONS)})
    return version


def make_request(method: str, params: dict[str, Any] | None = None, *,
                 request_id: str | None = None, version: str = PROTOCOL_VERSION,
                 deadline_ms: int | None = None,
                 idempotency_key: str | None = None,
                 trace_id: str | None = None) -> dict[str, Any]:
    version = _require_supported_version(version)
    if not _valid_identifier(method, max_len=128):
        raise ProtocolError(ERR_INVALID_PARAMS,
                            "method must be a non-empty string <=128 without control chars")
    if params is not None and not isinstance(params, dict):
        raise ProtocolError(ERR_INVALID_PARAMS, "params must be an object")
    if request_id is not None and not _valid_identifier(request_id, max_len=64):
        raise ProtocolError(ERR_INVALID_PARAMS,
                            "request_id must be 1..64 chars without control chars")
    if version == "1.0" and any(value is not None for value in
                                (deadline_ms, idempotency_key, trace_id)):
        raise ProtocolError(ERR_VERSION_UNSUPPORTED,
                            "deadline_ms/idempotency_key/trace_id require protocol 1.1",
                            details={"supported": ["1.1"]})
    message: dict[str, Any] = {
        "v": version, "type": "request", "id": request_id or str(uuid.uuid4()),
        "method": method, "params": params or {}, "ts": _utc_now(),
    }
    if deadline_ms is not None:
        if isinstance(deadline_ms, bool) or not isinstance(deadline_ms, int) \
                or not 1 <= deadline_ms <= 600_000:
            raise ProtocolError(ERR_INVALID_PARAMS, "deadline_ms must be 1..600000")
        message["deadline_ms"] = deadline_ms
    if idempotency_key is not None:
        if not _valid_identifier(idempotency_key, max_len=128):
            raise ProtocolError(ERR_INVALID_PARAMS,
                                "idempotency_key must be 1..128 chars without control chars")
        message["idempotency_key"] = idempotency_key
    if trace_id is not None:
        if not _valid_identifier(trace_id, max_len=64):
            raise ProtocolError(ERR_INVALID_PARAMS,
                                "trace_id must be 1..64 chars without control chars")
        message["trace_id"] = trace_id
    return validate_envelope(message)


def make_response(request_id: str, result: dict[str, Any] | None = None, *,
                  version: str = PROTOCOL_VERSION, trace_id: str | None = None
                  ) -> dict[str, Any]:
    version = _require_supported_version(version)
    if not _valid_identifier(request_id, max_len=64):
        raise ProtocolError(ERR_INVALID_PARAMS,
                            "request_id must be 1..64 chars without control chars")
    if result is not None and not isinstance(result, dict):
        raise ProtocolError(ERR_INVALID_PARAMS, "response result must be an object")
    if trace_id is not None:
        if version == "1.0":
            raise ProtocolError(ERR_VERSION_UNSUPPORTED,
                                "trace_id requires protocol 1.1",
                                details={"supported": ["1.1"]})
        if not _valid_identifier(trace_id, max_len=64):
            raise ProtocolError(ERR_INVALID_PARAMS,
                                "trace_id must be 1..64 chars without control chars")
    message: dict[str, Any] = {
        "v": version, "type": "response", "id": str(uuid.uuid4()),
        "reply_to": request_id, "ok": True, "result": result or {}, "ts": _utc_now(),
    }
    if trace_id is not None:
        message["trace_id"] = trace_id
    return validate_envelope(message)


def make_error(request_id: str, error: ProtocolError | dict[str, Any], *,
               version: str = PROTOCOL_VERSION) -> dict[str, Any]:
    version = _require_supported_version(version)
    if not _valid_identifier(request_id, max_len=64):
        raise ProtocolError(ERR_INVALID_PARAMS,
                            "request_id must be 1..64 chars without control chars")
    if isinstance(error, ProtocolError):
        body = error.to_dict()
    elif isinstance(error, dict):
        body = dict(error)
    else:
        raise ProtocolError(ERR_INVALID_PARAMS, "error must be ProtocolError or object")
    return validate_envelope({"v": version, "type": "error", "id": str(uuid.uuid4()),
                              "reply_to": request_id, "ok": False, "error": body,
                              "ts": _utc_now()})


def make_event(event: dict[str, Any], *, subscription_id: str | None = None,
               event_seq: int | None = None, version: str = PROTOCOL_VERSION,
               method: str = "event.notify") -> dict[str, Any]:
    version = _require_supported_version(version)
    if method not in ("event.notify", "events.gap"):
        raise ProtocolError(ERR_INVALID_PARAMS, "unsupported event push method")
    validated_event = validate_event(event)
    if subscription_id is not None and not _valid_identifier(subscription_id, max_len=128):
        raise ProtocolError(ERR_INVALID_PARAMS,
                            "subscription_id must be 1..128 chars without control chars")
    if event_seq is not None:
        if isinstance(event_seq, bool) or not isinstance(event_seq, int) \
                or not 0 <= event_seq <= 0xFFFFFFFF:
            raise ProtocolError(ERR_INVALID_PARAMS, "event_seq must be uint32")
    params: dict[str, Any] = {"event": validated_event}
    if subscription_id is not None:
        params["subscription_id"] = subscription_id
    if event_seq is not None:
        params["event_seq"] = event_seq
    return validate_envelope({"v": version, "type": "event", "id": str(uuid.uuid4()),
                              "method": method, "params": params, "ts": _utc_now()})


def _valid_identifier(value: Any, *, max_len: int = 64) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= max_len
            and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value))


def validate_envelope(message: Any) -> dict[str, Any]:
    if not isinstance(message, dict):
        raise ProtocolError(ERR_INVALID_REQUEST, "message must be a JSON object")
    version = message.get("v")
    if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
        raise ProtocolError(ERR_VERSION_UNSUPPORTED,
                            f"unsupported protocol version {version!r}",
                            details={"supported": list(SUPPORTED_VERSIONS)})
    msg_type = message.get("type")
    if msg_type not in ("request", "response", "event", "error"):
        raise ProtocolError(ERR_INVALID_REQUEST, "invalid message type")
    msg_id = message.get("id")
    if not _valid_identifier(msg_id, max_len=64):
        raise ProtocolError(ERR_INVALID_REQUEST, "missing or invalid message id")
    if "ts" in message and (not isinstance(message["ts"], str) or len(message["ts"]) > 64):
        raise ProtocolError(ERR_INVALID_REQUEST, "ts must be a string <=64")
    for field in ("deadline_ms", "idempotency_key", "trace_id", "meta"):
        if version == "1.0" and field in message:
            raise ProtocolError(ERR_INVALID_REQUEST,
                                f"{field} requires protocol 1.1")
    if version == "1.1":
        if "trace_id" in message and not _valid_identifier(message["trace_id"], max_len=64):
            raise ProtocolError(ERR_INVALID_REQUEST, "invalid trace_id")
        if "meta" in message and not isinstance(message["meta"], dict):
            raise ProtocolError(ERR_INVALID_REQUEST, "meta must be an object")
        if msg_type != "request":
            for field in ("deadline_ms", "idempotency_key"):
                if field in message:
                    raise ProtocolError(ERR_INVALID_REQUEST,
                                        f"{field} is only allowed on requests")
    params = message.get("params")
    if params is not None and not isinstance(params, dict):
        raise ProtocolError(ERR_INVALID_REQUEST, "params must be an object")
    if msg_type == "request":
        if not isinstance(params, dict):
            raise ProtocolError(ERR_INVALID_REQUEST, "request missing params object")
        method = message.get("method")
        if not _valid_identifier(method, max_len=128):
            raise ProtocolError(ERR_INVALID_REQUEST, "request missing method")
        if "deadline_ms" in message and (
                isinstance(message["deadline_ms"], bool)
                or not isinstance(message["deadline_ms"], int)
                or not 1 <= message["deadline_ms"] <= 600_000):
            raise ProtocolError(ERR_INVALID_REQUEST, "invalid deadline_ms")
        if "idempotency_key" in message and not _valid_identifier(
                message["idempotency_key"], max_len=128):
            raise ProtocolError(ERR_INVALID_REQUEST, "invalid idempotency_key")
    elif msg_type == "response":
        if not _valid_identifier(message.get("reply_to"), max_len=64):
            raise ProtocolError(ERR_INVALID_REQUEST, "response missing reply_to")
        if message.get("ok") is not True:
            raise ProtocolError(ERR_INVALID_REQUEST, "response ok must be true")
        if not isinstance(message.get("result"), dict):
            raise ProtocolError(ERR_INVALID_REQUEST, "response result must be an object")
    elif msg_type == "error":
        if not _valid_identifier(message.get("reply_to"), max_len=64):
            raise ProtocolError(ERR_INVALID_REQUEST, "error missing reply_to")
        if message.get("ok") is not False:
            raise ProtocolError(ERR_INVALID_REQUEST, "error ok must be false")
        body = message.get("error")
        if not isinstance(body, dict):
            raise ProtocolError(ERR_INVALID_REQUEST, "error body must be an object")
        if isinstance(body.get("code"), bool) or not isinstance(body.get("code"), int):
            raise ProtocolError(ERR_INVALID_REQUEST, "error code must be an integer")
        if not isinstance(body.get("message"), str):
            raise ProtocolError(ERR_INVALID_REQUEST, "error message must be a string")
        if "retryable" in body and not isinstance(body["retryable"], bool):
            raise ProtocolError(ERR_INVALID_REQUEST, "error retryable must be a boolean")
        if "details" in body and not isinstance(body["details"], dict):
            raise ProtocolError(ERR_INVALID_REQUEST, "error details must be an object")
        if "retry_after_ms" in body and (
                isinstance(body["retry_after_ms"], bool)
                or not isinstance(body["retry_after_ms"], int)
                or body["retry_after_ms"] < 0):
            raise ProtocolError(ERR_INVALID_REQUEST, "error retry_after_ms must be int >= 0")
    else:  # event push
        if message.get("method") not in ("event.notify", "events.gap"):
            raise ProtocolError(ERR_INVALID_REQUEST, "event missing push method")
        if not isinstance(message.get("params"), dict):
            raise ProtocolError(ERR_INVALID_REQUEST, "event missing params object")
    return message


def _reject_json_constants(value: str) -> Any:
    raise ValueError(f"invalid JSON constant {value}")


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _check_json_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ProtocolError(ERR_PARSE, f"JSON nesting exceeds {MAX_JSON_DEPTH}")
    if isinstance(value, dict):
        for child in value.values():
            _check_json_depth(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _check_json_depth(child, depth + 1)


def decode_message(payload: bytes | bytearray | str, *,
                   expected_version: str | None = None) -> dict[str, Any]:
    """Strictly decode and validate one JSON payload.

    Rejects oversize input, UTF-8 BOM/invalid UTF-8, duplicate object keys,
    NaN/Infinity, excessive nesting and invalid envelopes.
    """
    if isinstance(payload, str):
        try:
            raw = payload.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ProtocolError(ERR_PARSE, "payload contains invalid Unicode") from exc
    elif isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
    else:
        raise ProtocolError(ERR_PARSE, "payload must be bytes or str")
    if len(raw) > MAX_FRAME_BYTES:
        raise ProtocolError(ERR_PAYLOAD_TOO_LARGE, "payload exceeds 1 MiB limit")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ProtocolError(ERR_PARSE, "UTF-8 BOM is not allowed")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError(ERR_PARSE, f"payload is not valid UTF-8: {exc}") from exc
    try:
        value = json.loads(text, object_pairs_hook=_unique_object_pairs,
                           parse_constant=_reject_json_constants)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError(ERR_PARSE, f"invalid JSON: {exc}") from exc
    _check_json_depth(value)
    if not isinstance(value, dict):
        raise ProtocolError(ERR_PARSE, "payload must be a JSON object")
    message = validate_envelope(value)
    if expected_version is not None and message.get("v") != expected_version:
        raise ProtocolError(ERR_VERSION_UNSUPPORTED,
                            f"expected protocol version {expected_version!r}, got {message.get('v')!r}",
                            details={"supported": [expected_version]})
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
    if not isinstance(event["event_id"], str) or len(event["event_id"]) > 256 \
            or any(ord(ch) < 0x20 for ch in event["event_id"]):
        raise ProtocolError(ERR_INVALID_PARAMS, "event_id must be a string <=256")
    for field, max_len in (("ts", 64), ("source", 128), ("action", 128)):
        value = event[field]
        if not isinstance(value, str) or len(value) > max_len:
            raise ProtocolError(ERR_INVALID_PARAMS,
                                f"{field} must be a string <= {max_len}")
    if event["category"] not in EVENT_CATEGORIES:
        raise ProtocolError(ERR_UNSUPPORTED_EVENT, f"unknown event category {event['category']!r}")
    if event["severity"] not in SEVERITIES:
        raise ProtocolError(ERR_INVALID_PARAMS, f"invalid severity {event['severity']!r}")
    if event["verdict"] not in VERDICTS:
        raise ProtocolError(ERR_INVALID_PARAMS, f"invalid verdict {event['verdict']!r}")
    subject = event.get("subject")
    obj = event.get("object")
    subject = {} if subject is None else subject
    obj = {} if obj is None else obj
    if not isinstance(subject, dict) or not isinstance(obj, dict):
        raise ProtocolError(ERR_INVALID_PARAMS, "subject/object must be objects")
    labels = event.get("labels")
    if labels is not None:
        if not isinstance(labels, list) or len(labels) > 32 or not all(
                isinstance(item, str) and len(item) <= 64 for item in labels):
            raise ProtocolError(ERR_INVALID_PARAMS, "labels must be <=32 strings of <=64 chars")
    try:
        if len(canonical_json(event)) > 64 * 1024:
            raise ProtocolError(ERR_PAYLOAD_TOO_LARGE, "event exceeds 64 KiB limit")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, ProtocolError):
            raise
        raise ProtocolError(ERR_INVALID_PARAMS, "event is not JSON-serializable") from exc
    return event


RULE_FIELD_PATHS = {
    "event", "source", "category", "action",
    "subject.pid", "subject.parent_pid", "subject.image", "subject.parent_image",
    "subject.command_line", "subject.user", "subject.sha256", "subject.signer",
    "subject.integrity_level", "object.type", "object.path", "object.value_name", "object.registry_path",
    "object.target_pid", "object.target_image", "object.desired_access",
    "object.remote", "object.flags", "object.device_type", "object.pipe_name",
    "object.service_name", "object.thread_id", "partner.confidence", "labels",
    # DreamAVKernel BootGuard normalized event fields.
    "object.disk_index", "object.operation", "object.operation_name",
    "object.offset", "object.length", "object.data_length", "object.blocked",
    # DreamAVArp normalized event fields.
    "subject.ip", "subject.mac", "subject.interface_index",
    "object.interface_index", "object.direction", "object.reasons",
    "object.reason_names", "object.sender_mac", "object.sender_ip",
    "object.target_mac", "object.target_ip", "object.gateway_mismatch",
    "object.static_mismatch", "object.duplicate_claim", "object.invalid_sender",
    # DreamAVApiGuard kernel interception event fields.
    "object.operation_name", "object.operation_names", "object.rule_index",
    "object.rule_action", "object.original_access", "object.applied_access",
    "object.result_status", "object.result_status_hex", "object.would_block",
    "object.thread_target", "object.duplicate", "object.flag_names",
    "object.target_path", "object.caller_native", "object.target_native",
    # DreamAV API-level active defense normalized ``api_call`` event fields.
    "subject.create_time", "subject.kernel_caller", "object.target_create_time",
    "object.protection", "object.size", "object.address", "object.synchronous",
    "object.command_line", "object.hook_id", "object.thread_id", "object.module",
    "object.registry_path", "object.value_data", "object.service_binary",
    "object.creation_flags", "object.section_handle", "object.parent_pid",
    "object.privilege_mask", "object.privilege_count", "object.disable_all",
    "object.token_information_class", "object.driver_path", "object.driver_service",
    "object.file_path", "object.file_target", "object.registry_target", "object.ioctl_code",
    "object.information_class", "object.information_value", "object.url",
    "object.network_host", "object.network_port", "object.service_action",
    "object.service_control", "object.user_name",
    "api.name", "api.operation", "api.family", "api.remote", "api.protection",
    "api.protection_executable", "api.protection_writable", "api.size", "api.address",
}
RULE_OPS = {"equals", "not_equals", "iequals", "contains", "icontains", "startswith",
            "endswith", "glob", "path_match", "regex", "iregex", "in", "not_in", "exists", "gt", "gte",
            "lt", "lte", "bitmask_any", "bitmask_all"}
RULE_ACTION_HINTS = {"record", "alert", "block_candidate"}
RULE_ENFORCEMENTS = {"record", "alert", "block", "terminate"}
RULE_ID_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:")
RULE_VELOCITY_MODES = {"count", "distinct_targets"}
RULE_VELOCITY_MAX_WINDOW_S = 3600.0
RULE_VELOCITY_MAX_THRESHOLD = 1_000_000
RULE_PRIORITY_LIMIT = 100_000
RULE_PATH_ENV_VARS = ("systemroot", "systemdrive", "programdata", "programfiles",
                      "programfiles(x86)")
_RULE_VELOCITY_KEYS = {"window_s", "threshold", "mode", "target_field", "actor_fields",
                       "sustain_window_s", "sustain_threshold", "cooldown_s"}
_RULE_STRING_OPS = {"equals", "not_equals", "iequals", "contains", "icontains",
                    "startswith", "endswith", "glob", "regex", "iregex"}
_RULE_NUMERIC_OPS = {"gt", "gte", "lt", "lte"}
_RULE_BITMASK_OPS = {"bitmask_any", "bitmask_all"}
_FORBIDDEN_REGEX_TOKENS = ("\\1", "\\2", "\\3", "\\4", "\\5", "\\6", "\\7", "\\8", "\\9",
                           "(?=", "(?!", "(?<=", "(?<!", "(?P", "(?(")


def _validate_rule_regex(pattern: str) -> None:
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_RULE_REGEX_LENGTH:
        raise ProtocolError(ERR_RULE_INVALID,
                            f"regex must be a string of 1..{MAX_RULE_REGEX_LENGTH} chars")
    if any(token in pattern for token in _FORBIDDEN_REGEX_TOKENS):
        raise ProtocolError(ERR_RULE_INVALID,
                            "regex uses unsupported backreference/lookaround/named-group syntax")
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ProtocolError(ERR_RULE_INVALID, f"invalid regex: {exc}") from exc


def _validate_rule_leaf(node: dict[str, Any]) -> None:
    extra_keys = set(node) - {"field", "op", "value"}
    if extra_keys:
        raise ProtocolError(ERR_RULE_INVALID,
                            f"unexpected condition leaf keys: {sorted(extra_keys)}")
    field = node.get("field")
    op = node.get("op")
    if field not in RULE_FIELD_PATHS:
        raise ProtocolError(ERR_RULE_INVALID, f"unsupported field {field!r}")
    if op not in RULE_OPS:
        raise ProtocolError(ERR_RULE_INVALID, f"unsupported op {op!r}")
    if op == "exists":
        if "value" in node and not isinstance(node["value"], bool):
            raise ProtocolError(ERR_RULE_INVALID, "exists value must be boolean when provided")
        return
    if "value" not in node:
        raise ProtocolError(ERR_RULE_INVALID, "condition operator requires value")
    value = node["value"]
    if op in ("regex", "iregex"):
        _validate_rule_regex(value)
    elif op == "path_match":
        if not isinstance(value, str) or not 1 <= len(value) <= 512:
            raise ProtocolError(ERR_RULE_INVALID, "path_match value must be string <=512")
        if any(ord(ch) < 0x20 for ch in value):
            raise ProtocolError(ERR_RULE_INVALID, "path_match value must not contain control chars")
        index = 0
        while True:
            start = value.find("$(", index)
            if start < 0:
                break
            end = value.find(")", start + 2)
            if end < 0:
                raise ProtocolError(ERR_RULE_INVALID, "path_match has unclosed $(...) variable")
            name = value[start + 2:end].lower()
            if name not in RULE_PATH_ENV_VARS:
                raise ProtocolError(ERR_RULE_INVALID,
                                    f"path_match variable $({name}) is not allowed")
            index = end + 1
    elif op == "glob":
        if not isinstance(value, str) or not 1 <= len(value) <= MAX_RULE_REGEX_LENGTH:
            raise ProtocolError(ERR_RULE_INVALID, "glob value must be string <=512")
    elif op in _RULE_STRING_OPS:
        if isinstance(value, (dict, list)) or value is None:
            raise ProtocolError(ERR_RULE_INVALID, f"{op} value must be scalar")
    elif op in ("in", "not_in"):
        if not isinstance(value, list) or not 1 <= len(value) <= 256:
            raise ProtocolError(ERR_RULE_INVALID, f"{op} value must be a non-empty list")
        if any(isinstance(item, (dict, list)) or item is None for item in value):
            raise ProtocolError(ERR_RULE_INVALID, f"{op} list items must be scalar")
    elif op in _RULE_NUMERIC_OPS:
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(float(value)):
            raise ProtocolError(ERR_RULE_INVALID, f"{op} value must be a finite number")
    elif op in _RULE_BITMASK_OPS:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ProtocolError(ERR_RULE_INVALID, f"{op} value must be a non-negative integer")
    if isinstance(field, str) and field.startswith("labels") and op in (
            "gt", "gte", "lt", "lte", "bitmask_any", "bitmask_all"):
        raise ProtocolError(ERR_RULE_INVALID, "labels does not support numeric operators")


def _velocity_number(node: dict[str, Any], name: str, *, minimum: float,
                     maximum: float, required: bool = False,
                     default: float | None = None) -> float | None:
    if name not in node:
        if required:
            raise ProtocolError(ERR_RULE_INVALID, f"velocity.{name} is required")
        return default
    value = node[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(float(value)) or not minimum <= float(value) <= maximum:
        raise ProtocolError(ERR_RULE_INVALID,
                            f"velocity.{name} must be a finite number in [{minimum}, {maximum}]")
    return float(value)


def _velocity_field(node: dict[str, Any], name: str, *, default: str) -> str:
    value = node.get(name, default)
    if not isinstance(value, str) or value not in RULE_FIELD_PATHS:
        raise ProtocolError(ERR_RULE_INVALID, f"velocity.{name} is not a supported field")
    if value in ("event", "source", "category", "action", "labels"):
        raise ProtocolError(ERR_RULE_INVALID, f"velocity.{name} cannot use field {value!r}")
    return value


def validate_rule_velocity(node: Any) -> dict[str, Any]:
    """Validate DreamAV's original dual-window velocity clause (optional)."""
    if not isinstance(node, dict):
        raise ProtocolError(ERR_RULE_INVALID, "velocity must be an object")
    extra = set(node) - _RULE_VELOCITY_KEYS
    if extra:
        raise ProtocolError(ERR_RULE_INVALID,
                            f"unexpected velocity keys: {sorted(extra)}")
    window_s = _velocity_number(node, "window_s", minimum=0.05,
                                maximum=RULE_VELOCITY_MAX_WINDOW_S, required=True)
    threshold = node.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, int) \
            or not 1 <= threshold <= RULE_VELOCITY_MAX_THRESHOLD:
        raise ProtocolError(ERR_RULE_INVALID,
                            f"velocity.threshold must be int in 1..{RULE_VELOCITY_MAX_THRESHOLD}")
    mode = node.get("mode", "distinct_targets")
    if mode not in RULE_VELOCITY_MODES:
        raise ProtocolError(ERR_RULE_INVALID,
                            "velocity.mode must be distinct_targets or count")
    _velocity_field(node, "target_field", default="object.path")
    actor_fields = node.get("actor_fields")
    if actor_fields is not None:
        if not isinstance(actor_fields, list) or not 1 <= len(actor_fields) <= 4 \
                or not all(isinstance(item, str) for item in actor_fields) \
                or len(set(actor_fields)) != len(actor_fields):
            raise ProtocolError(ERR_RULE_INVALID,
                                "velocity.actor_fields must be 1..4 distinct field strings")
        for field in actor_fields:
            if field not in RULE_FIELD_PATHS or field in ("event", "source", "category",
                                                            "action", "labels"):
                raise ProtocolError(ERR_RULE_INVALID,
                                    f"velocity.actor_fields contains unsupported field {field!r}")
    sustain_window = _velocity_number(node, "sustain_window_s", minimum=0.0,
                                       maximum=RULE_VELOCITY_MAX_WINDOW_S, default=0.0)
    sustain_threshold = node.get("sustain_threshold")
    if sustain_window and sustain_window > 0:
        if sustain_window < (window_s or 0):
            raise ProtocolError(ERR_RULE_INVALID,
                                "velocity.sustain_window_s must be >= window_s")
        if isinstance(sustain_threshold, bool) or not isinstance(sustain_threshold, int) \
                or not 1 <= sustain_threshold <= RULE_VELOCITY_MAX_THRESHOLD:
            raise ProtocolError(
                ERR_RULE_INVALID,
                f"velocity.sustain_threshold must be int in 1..{RULE_VELOCITY_MAX_THRESHOLD}")
        if sustain_threshold < (threshold or 1):
            raise ProtocolError(ERR_RULE_INVALID,
                                "velocity.sustain_threshold must be >= threshold")
    elif sustain_threshold is not None:
        raise ProtocolError(ERR_RULE_INVALID,
                            "velocity.sustain_threshold requires sustain_window_s")
    _velocity_number(node, "cooldown_s", minimum=0.0, maximum=RULE_VELOCITY_MAX_WINDOW_S,
                     default=float(window_s or 0.0))
    return node


def validate_rule(rule: Any) -> dict[str, Any]:
    """Validate a ``dreamav.rule.v1`` definition (non-executable predicate tree)."""
    if not isinstance(rule, dict):
        raise ProtocolError(ERR_RULE_INVALID, "rule must be an object")
    if rule.get("schema") != "dreamav.rule.v1":
        raise ProtocolError(ERR_RULE_INVALID, "rule schema must be dreamav.rule.v1")
    raw_rule_id = rule.get("id")
    if not isinstance(raw_rule_id, str):
        raise ProtocolError(ERR_RULE_INVALID, "rule id must match [A-Za-z0-9._:-]{1,128}")
    rule_id = raw_rule_id
    if not rule_id or len(rule_id) > 128 or any(ch not in RULE_ID_CHARS for ch in rule_id):
        raise ProtocolError(ERR_RULE_INVALID, "rule id must match [A-Za-z0-9._:-]{1,128}")
    title = rule.get("title")
    if not isinstance(title, str) or not title.strip() or len(title) > 256:
        raise ProtocolError(ERR_RULE_INVALID, "rule title is required and <=256 chars")
    if rule.get("severity") not in SEVERITIES:
        raise ProtocolError(ERR_RULE_INVALID, "invalid rule severity")
    if rule.get("action_hint", "alert") not in RULE_ACTION_HINTS:
        raise ProtocolError(ERR_RULE_INVALID, "action_hint must be record/alert/block_candidate")
    # Optional Partner Loader fields.  They stay additive so existing
    # dreamav.rule.v1 documents remain valid; the loader enforces the pairing
    # between block/terminate enforcement and the peer's response.request
    # permission.
    if "enforcement" in rule and rule["enforcement"] not in RULE_ENFORCEMENTS:
        raise ProtocolError(ERR_RULE_INVALID,
                            "enforcement must be record/alert/block/terminate")
    if "enabled" in rule and not isinstance(rule["enabled"], bool):
        raise ProtocolError(ERR_RULE_INVALID, "enabled must be a boolean when provided")
    if "verdict_hint" in rule and rule["verdict_hint"] not in VERDICTS:
        raise ProtocolError(ERR_RULE_INVALID, "invalid verdict_hint")
    if "description" in rule and (not isinstance(rule["description"], str)
                                  or len(rule["description"]) > 2048):
        raise ProtocolError(ERR_RULE_INVALID, "description must be <=2048 chars")
    if "mitre" in rule:
        mitre = rule["mitre"]
        if not isinstance(mitre, list) or len(mitre) > 32 or not all(
                isinstance(item, str) and 1 <= len(item) <= 32 for item in mitre):
            raise ProtocolError(ERR_RULE_INVALID, "mitre must be <=32 strings")
    if "priority" in rule:
        priority = rule["priority"]
        if isinstance(priority, bool) or not isinstance(priority, int) \
                or abs(priority) > RULE_PRIORITY_LIMIT:
            raise ProtocolError(ERR_RULE_INVALID,
                                f"priority must be int in -{RULE_PRIORITY_LIMIT}..{RULE_PRIORITY_LIMIT}")
    if "velocity" in rule:
        validate_rule_velocity(rule["velocity"])
    events = rule.get("events")
    if not isinstance(events, list) or not events or len(events) > 128 or not all(
            isinstance(item, str) and 1 <= len(item) <= 128 for item in events):
        raise ProtocolError(ERR_RULE_INVALID, "events must be a non-empty string list")

    node_count = 0

    def _walk(node: Any, depth: int) -> None:
        nonlocal node_count
        if depth > 16:
            raise ProtocolError(ERR_RULE_INVALID, "condition nesting exceeds 16")
        node_count += 1
        if node_count > MAX_RULE_NODES:
            raise ProtocolError(ERR_RULE_INVALID, f"condition exceeds {MAX_RULE_NODES} nodes")
        if not isinstance(node, dict):
            raise ProtocolError(ERR_RULE_INVALID, "condition node must be an object")
        for key in ("all", "any"):
            if key in node:
                children = node[key]
                if not isinstance(children, list) or not children:
                    raise ProtocolError(ERR_RULE_INVALID, f"{key} must be a non-empty list")
                extra = set(node) - {key}
                if extra:
                    raise ProtocolError(ERR_RULE_INVALID, f"unexpected keys alongside {key}")
                for child in children:
                    _walk(child, depth + 1)
                return
        if "not" in node:
            if set(node) != {"not"}:
                raise ProtocolError(ERR_RULE_INVALID, "not node accepts only 'not'")
            _walk(node["not"], depth + 1)
            return
        _validate_rule_leaf(node)

    _walk(rule.get("condition"), 0)
    try:
        if len(canonical_json(rule)) > MAX_RULE_BYTES:
            raise ProtocolError(ERR_RULE_INVALID, "rule exceeds 64 KiB")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, ProtocolError):
            raise
        raise ProtocolError(ERR_RULE_INVALID, "rule is not JSON-serializable") from exc
    return rule


# ---------------------------------------------------------------------------
# Session helpers: replay protection, idempotency, pending table, rate limit
# ---------------------------------------------------------------------------
class ReplayWindow:
    """Per-direction sequence checker.

    ``window=0`` enforces strict in-order delivery (the recommended stream
    default).  ``window>0`` allows out-of-order delivery within ``window``
    frames while still rejecting duplicates, stale frames and too-far jumps.
    """

    def __init__(self, *, window: int = 0) -> None:
        if isinstance(window, bool) or not isinstance(window, int) or not 0 <= window <= 4096:
            raise ValueError("window must be 0..4096")
        self.window = window
        self.expected = 0
        self._pending: set[int] = set()

    def reset(self, expected: int = 0) -> None:
        self.expected = int(expected) & 0xFFFFFFFF
        self._pending.clear()

    def accept(self, seq: int) -> bool:
        seq = int(seq) & 0xFFFFFFFF
        if seq < self.expected:
            return False
        if not self.window:
            if seq != self.expected:
                return False
            self.expected = (self.expected + 1) & 0xFFFFFFFF
            return True
        if seq > self.expected + self.window:
            return False
        if seq in self._pending:
            return False
        self._pending.add(seq)
        while self.expected in self._pending:
            self._pending.remove(self.expected)
            self.expected = (self.expected + 1) & 0xFFFFFFFF
        return True


class IdempotencyCache:
    """Bounded TTL cache for request/response idempotency (LRU eviction)."""

    def __init__(self, *, ttl: float = IDEMPOTENCY_TTL,
                 max_entries: int = IDEMPOTENCY_MAX_ENTRIES,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if ttl <= 0 or not math.isfinite(float(ttl)):
            raise ValueError("ttl must be a positive finite number")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        self.ttl = float(ttl)
        self.max_entries = max_entries
        self._clock = clock
        self._rows: OrderedDict[str, tuple[float, Any]] = OrderedDict()

    def _prune(self, now: float) -> None:
        expired = [key for key, (expires, _value) in self._rows.items() if expires <= now]
        for key in expired:
            self._rows.pop(key, None)

    def get(self, key: str) -> tuple[bool, Any]:
        now = self._clock()
        self._prune(now)
        row = self._rows.get(str(key))
        if row is None:
            return False, None
        self._rows.move_to_end(str(key))
        return True, row[1]

    def put(self, key: str, value: Any) -> None:
        now = self._clock()
        self._prune(now)
        text_key = str(key)
        self._rows[text_key] = (now + self.ttl, value)
        self._rows.move_to_end(text_key)
        while len(self._rows) > self.max_entries:
            self._rows.popitem(last=False)

    def clear(self) -> None:
        self._rows.clear()

    def __len__(self) -> int:
        self._prune(self._clock())
        return len(self._rows)


class PendingTable:
    """Tracks in-flight requests with deadlines and bounded concurrency."""

    def __init__(self, *, max_pending: int = MAX_INFLIGHT_REQUESTS,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if isinstance(max_pending, bool) or not isinstance(max_pending, int) or max_pending <= 0:
            raise ValueError("max_pending must be a positive integer")
        self.max_pending = max_pending
        self._clock = clock
        self._rows: OrderedDict[str, float] = OrderedDict()

    def add(self, request_id: str, timeout: float = DEFAULT_REQUEST_TIMEOUT) -> float:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                or not math.isfinite(float(timeout)) or timeout <= 0:
            raise ProtocolError(ERR_INVALID_PARAMS, "timeout must be a positive finite number")
        key = str(request_id)
        if key in self._rows:
            raise ProtocolError(ERR_CONFLICT, "request id already pending", details={"id": key})
        if len(self._rows) >= self.max_pending:
            raise ProtocolError(ERR_BUSY, "too many in-flight requests", retryable=True,
                                details={"max_pending": self.max_pending})
        deadline = self._clock() + float(timeout)
        self._rows[key] = deadline
        return deadline

    def resolve(self, request_id: str | None) -> bool:
        if request_id is None:
            return False
        return self._rows.pop(str(request_id), None) is not None

    def cancel(self, request_id: str) -> bool:
        return self._rows.pop(str(request_id), None) is not None

    def expire(self, now: float | None = None) -> list[str]:
        current = self._clock() if now is None else float(now)
        expired = [key for key, deadline in self._rows.items() if deadline <= current]
        for key in expired:
            self._rows.pop(key, None)
        return expired

    def __len__(self) -> int:
        return len(self._rows)

    def __contains__(self, request_id: str) -> bool:
        return str(request_id) in self._rows


class TokenBucket:
    """Simple token-bucket rate limiter with retry hint."""

    def __init__(self, rate: float, burst: float | None = None, *,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if not isinstance(rate, (int, float)) or isinstance(rate, bool) \
                or not math.isfinite(float(rate)) or rate <= 0:
            raise ValueError("rate must be a positive finite number")
        self.rate = float(rate)
        self.capacity = float(burst if burst is not None else rate)
        if not math.isfinite(self.capacity) or self.capacity <= 0:
            raise ValueError("burst must be a positive finite number")
        self._clock = clock
        self._tokens = self.capacity
        self._updated = self._clock()

    def _refill(self) -> None:
        now = self._clock()
        elapsed = max(0.0, now - self._updated)
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
        self._updated = now

    def allow(self, tokens: float = 1.0) -> bool:
        cost = float(tokens)
        if not math.isfinite(cost) or cost <= 0 or cost > self.capacity:
            return False
        self._refill()
        if self._tokens + 1e-9 >= cost:
            self._tokens = max(0.0, self._tokens - cost)
            return True
        return False

    def retry_after_ms(self, tokens: float = 1.0) -> int:
        cost = float(tokens)
        if not math.isfinite(cost) or cost <= 0:
            return 0
        self._refill()
        missing = cost - self._tokens
        if missing <= 0:
            return 0
        return int(math.ceil(missing / self.rate * 1000.0))


class Session:
    """Authenticated session state with sequence/replay and timeout tracking.

    Direction mapping: the ``client`` role sends with ``c2s`` and receives with
    ``s2c``; the ``server`` role does the reverse.  After the 4-frame handshake
    both directions reset ``seq`` to 0 and switch to these session keys.
    """

    def __init__(self, *, session_id: str, peer_id: str, secret: bytes | str,
                 role: str = "client", version: str = PROTOCOL_VERSION,
                 nonce_c: str = "", nonce_s: str = "", recv_window: int = 0,
                 max_pending: int = MAX_INFLIGHT_REQUESTS,
                 idempotency_ttl: float = IDEMPOTENCY_TTL,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if role not in ("client", "server"):
            raise ValueError("role must be client or server")
        if version not in SUPPORTED_VERSIONS:
            raise ProtocolError(ERR_VERSION_UNSUPPORTED, f"unsupported protocol version {version!r}",
                                details={"supported": list(SUPPORTED_VERSIONS)})
        if not isinstance(session_id, str) or not session_id:
            raise ProtocolError(ERR_INVALID_PARAMS, "session_id is required")
        if not isinstance(peer_id, str) or not peer_id:
            raise ProtocolError(ERR_INVALID_PARAMS, "peer_id is required")
        self.session_id = session_id
        self.peer_id = peer_id
        self.role = role
        self.version = version
        self.nonce_c = str(nonce_c or "")
        self.nonce_s = str(nonce_s or "")
        if version == "1.1":
            if not self.nonce_c or not self.nonce_s:
                raise ProtocolError(ERR_INVALID_PARAMS,
                                    "v1.1 session requires both nonce_c and nonce_s")
            for name, nonce in (("nonce_c", self.nonce_c), ("nonce_s", self.nonce_s)):
                if not _HEX32_RE.fullmatch(nonce):
                    raise ProtocolError(ERR_INVALID_PARAMS,
                                        f"{name} must be 32 hex characters")
        self._clock = clock
        keys = derive_session_keys(secret, session_id, self.nonce_c, self.nonce_s,
                                   version=version)
        self._send_key = keys["c2s" if role == "client" else "s2c"]
        self._recv_key = keys["s2c" if role == "client" else "c2s"]
        self.send_seq = 0
        self.replay = ReplayWindow(window=recv_window)
        self.pending = PendingTable(max_pending=max_pending, clock=clock)
        self.idempotency = IdempotencyCache(ttl=idempotency_ttl, clock=clock)
        self.created_at = clock()
        self.last_activity = self.created_at
        self.closed = False

    def encode(self, message: dict[str, Any]) -> bytes:
        if self.closed:
            raise ProtocolError(ERR_SESSION_EXPIRED, "session is closed")
        validated = validate_envelope(message)
        if validated["v"] != self.version:
            raise ProtocolError(ERR_VERSION_UNSUPPORTED,
                                f"message version {validated['v']!r} does not match session "
                                f"{self.version!r}", details={"supported": [self.version]})
        seq = self.send_seq
        try:
            payload = canonical_json(validated)
        except (TypeError, ValueError) as exc:
            raise ProtocolError(ERR_INVALID_REQUEST,
                                "message is not JSON-serializable") from exc
        frame = pack_frame(payload, seq, self._send_key)
        self.send_seq = (seq + 1) & 0xFFFFFFFF
        self.last_activity = self._clock()
        return frame

    def send(self, stream: BinaryIO, message: dict[str, Any]) -> bytes:
        """Encode ``message`` and write it to a binary stream."""
        frame = self.encode(message)
        stream.write(frame)
        flush = getattr(stream, "flush", None)
        if callable(flush):
            flush()
        return frame

    def _accept(self, seq: int, payload: bytes) -> dict[str, Any]:
        try:
            if not self.replay.accept(seq):
                raise ProtocolError(ERR_REPLAY_DETECTED,
                                    "sequence replay/out-of-order detected",
                                    details={"seq": seq, "expected": self.replay.expected})
            message = decode_message(payload, expected_version=self.version)
        except ProtocolError:
            # Protocol violations are fail-closed: the caller must reconnect
            # and perform a fresh handshake instead of reusing this session.
            self.closed = True
            raise
        self.last_activity = self._clock()
        return message

    def decode(self, frame: bytes) -> dict[str, Any]:
        if self.closed:
            raise ProtocolError(ERR_SESSION_EXPIRED, "session is closed")
        try:
            seq, payload = parse_frame(frame, self._recv_key)
        except ProtocolError:
            self.closed = True
            raise
        return self._accept(seq, payload)

    def receive(self, stream: BinaryIO) -> dict[str, Any]:
        """Read exactly one frame from ``stream`` and validate it."""
        if self.closed:
            raise ProtocolError(ERR_SESSION_EXPIRED, "session is closed")
        try:
            seq, payload = read_frame(stream, self._recv_key)
        except EOFError:
            self.closed = True
            raise
        except ProtocolError:
            self.closed = True
            raise
        return self._accept(seq, payload)

    def track_request(self, message: dict[str, Any], *,
                      timeout: float = DEFAULT_REQUEST_TIMEOUT) -> float:
        if not isinstance(message, dict) or message.get("type") != "request" \
                or not _valid_identifier(message.get("id"), max_len=64):
            raise ProtocolError(ERR_INVALID_REQUEST,
                                "only request messages with a valid id can be tracked")
        deadline_ms = message.get("deadline_ms")
        if deadline_ms is not None:
            if isinstance(deadline_ms, bool) or not isinstance(deadline_ms, int) \
                    or not 1 <= deadline_ms <= 600_000:
                raise ProtocolError(ERR_INVALID_REQUEST, "invalid deadline_ms")
            timeout = min(float(timeout), deadline_ms / 1000.0)
        return self.pending.add(str(message.get("id")), timeout)

    def accept_response(self, message: dict[str, Any]) -> bool:
        if not isinstance(message, dict) or message.get("type") not in ("response", "error"):
            return False
        return self.pending.resolve(message.get("reply_to"))

    def expire_pending(self) -> list[str]:
        return self.pending.expire()

    def is_expired(self, idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
                   now: float | None = None) -> bool:
        current = self._clock() if now is None else float(now)
        return self.closed or (current - self.last_activity) > float(idle_timeout)

    def touch(self) -> None:
        self.last_activity = self._clock()

    def close(self) -> None:
        self.closed = True
        self.pending.expire(now=float("inf"))


__all__ = [name for name in globals() if not name.startswith("_")]