from __future__ import annotations

import json
import struct

import pytest

from dreamav.ipc import protocol as p


SECRET = "demo-secret"
PEER = "partner.demo"
NONCE_C = "11111111111111111111111111111111"
NONCE_S = "22222222222222222222222222222222"
SESSION = "33333333-3333-3333-3333-333333333333"


def test_protocol_vectors_match_documentation() -> None:
    assert p.preauth_key(SECRET).hex() == "d872c4b7160891196eef2b119c5eb52ab33ccc06aa2118004a0830fb7f488169"
    assert p.auth_proof(SECRET, PEER, NONCE_C, NONCE_S, SESSION) == (
        "b1f784b834d6e21757daf9dcb071b6ee6dce250b6ae655807af3706125981625")
    keys = p.derive_keys(SECRET, SESSION)
    assert keys["c2s"].hex() == "09f634962a04da974345bb14046dfdf77c194bfc3cc578050e0eddc1bb4afe3b"
    assert keys["s2c"].hex() == "134536a9432d551def58d75ea17b0d18c2e7fff152d956aa9e8d4a59de669317"
    message = {"v": "1.0", "id": "req-0001", "type": "request", "method": "session.ping",
               "params": {}, "ts": "2026-12-19T00:00:00Z"}
    payload = p.canonical_json(message)
    frame = p.pack_frame(payload, 0, p.preauth_key(SECRET))
    assert len(frame) == 148
    assert frame[8:40].hex() == "bb33fe1ea487ae25b9ab21aa2222366f4a093cbf3886c3e21000c679b9364eca"
    seq, decoded = p.parse_frame(frame, p.preauth_key(SECRET))
    assert seq == 0 and decoded == payload


def test_frame_tampering_and_oversize_are_rejected() -> None:
    key = p.derive_keys(SECRET, SESSION)["c2s"]
    frame = bytearray(p.pack_frame(b'{"x":1}', 7, key))
    frame[-1] ^= 0x01
    with pytest.raises(p.ProtocolError) as excinfo:
        p.parse_frame(bytes(frame), key)
    assert excinfo.value.code == p.ERR_UNAUTHENTICATED
    with pytest.raises(p.ProtocolError) as excinfo:
        p.pack_frame(b"x" * (p.MAX_FRAME_BYTES + 1), 0, key)
    assert excinfo.value.code == p.ERR_PAYLOAD_TOO_LARGE
    too_large = struct.pack(">I", p.MAX_FRAME_BYTES + 1) + b"\x00" * 36
    with pytest.raises(p.ProtocolError) as excinfo:
        p.parse_frame(too_large, key)
    assert excinfo.value.code == p.ERR_PAYLOAD_TOO_LARGE


def test_stream_round_trip_with_directional_keys() -> None:
    from io import BytesIO

    keys = p.derive_keys(SECRET, SESSION)
    stream = BytesIO()
    request = p.make_request("session.ping", {"nonce": "abc"}, request_id="r1")
    p.write_frame(stream, p.canonical_json(request), 0, keys["c2s"])
    reply = p.make_response("r1", {"pong": True})
    p.write_frame(stream, p.canonical_json(reply), 0, keys["s2c"])
    stream.seek(0)
    seq, payload = p.read_frame(stream, keys["c2s"])
    assert seq == 0 and json.loads(payload)["method"] == "session.ping"
    seq, payload = p.read_frame(stream, keys["s2c"])
    assert seq == 0 and json.loads(payload)["reply_to"] == "r1"
    with pytest.raises(EOFError):
        p.read_frame(stream, keys["s2c"])


def _event(**overrides):
    event = {
        "schema": "dreamav.event.v1", "event_id": "partner:1", "ts": "2026-12-19T00:00:00Z",
        "source": "partner:partner.demo", "category": "process", "action": "alerted",
        "severity": "high", "verdict": "suspicious",
        "subject": {"pid": 10, "image": r"C:\Users\Public\a.exe"},
        "object": {}, "labels": ["execution"],
    }
    event.update(overrides)
    return event


def test_event_validation() -> None:
    assert p.validate_event(_event())["event_id"] == "partner:1"
    with pytest.raises(p.ProtocolError) as excinfo:
        p.validate_event(_event(schema="other"))
    assert excinfo.value.code == p.ERR_UNSUPPORTED_EVENT
    with pytest.raises(p.ProtocolError) as excinfo:
        p.validate_event(_event(category="unknown"))
    assert excinfo.value.code == p.ERR_UNSUPPORTED_EVENT
    with pytest.raises(p.ProtocolError):
        p.validate_event(_event(severity="urgent"))
    with pytest.raises(p.ProtocolError):
        p.validate_event(_event(source=""))
    # 空列表等假值不能被当作缺省对象绕过类型校验。
    for bad in (
        _event(subject=[]),
        _event(object=""),
        _event(subject=[1]),
        _event(ts=123),
        _event(action={"x": 1}),
        _event(event_id="bad\nid"),
        _event(labels=["ok", 1]),
        _event(labels=["x" * 65]),
        _event(risk={"blob": "x" * 70000}),
    ):
        with pytest.raises(p.ProtocolError):
            p.validate_event(bad)


def _rule(**overrides):
    rule = {
        "schema": "dreamav.rule.v1", "id": "partner.vendor.encoded_ps",
        "title": "encoded PowerShell", "severity": "high", "action_hint": "alert",
        "events": ["process_create"],
        "condition": {"all": [
            {"field": "subject.command_line", "op": "iregex",
             "value": r"(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\b.*-enc(?:odedcommand)?\b"},
            {"field": "subject.image", "op": "exists"},
        ]},
    }
    rule.update(overrides)
    return rule


def test_rule_validation() -> None:
    assert p.validate_rule(_rule())["id"] == "partner.vendor.encoded_ps"
    for bad in (
        _rule(schema="x"),
        _rule(id="bad id"),
        _rule(severity="urgent"),
        _rule(action_hint="block"),
        _rule(events=[]),
        _rule(condition={"all": [{"field": "subject.cmdline", "op": "equals", "value": "x"}]}),
        _rule(condition={"all": [{"field": "subject.image", "op": "exec", "value": "x"}]}),
        _rule(condition={"all": [{"field": "subject.image", "op": "exists"}]}, title=""),
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            p.validate_rule(bad)
        assert excinfo.value.code == p.ERR_RULE_INVALID


def test_envelope_and_error_helpers() -> None:
    request = p.make_request("events.subscribe", {"sources": ["wesp"]}, request_id="r1")
    assert p.validate_envelope(request)["id"] == "r1"
    response = p.make_response("r1", {"subscription_id": "sub-1"})
    assert response["type"] == "response" and response["reply_to"] == "r1" and response["ok"] is True
    error = p.make_error("r1", p.ProtocolError(p.ERR_FORBIDDEN, "denied"))
    assert error["type"] == "error" and error["error"]["code"] == p.ERR_FORBIDDEN
    event_frame = p.make_event(_event(), subscription_id="sub-1", event_seq=3)
    assert event_frame["method"] == "event.notify"
    assert event_frame["params"]["event_seq"] == 3
    with pytest.raises(p.ProtocolError) as excinfo:
        p.validate_envelope({**request, "v": "2.0"})
    assert excinfo.value.code == p.ERR_VERSION_UNSUPPORTED
    # 更严格信封校验：版本必须为字符串、request 必须有 params、response 必须有 result。
    for bad in (
        {**request, "v": 1.1},
        {k: v for k, v in request.items() if k != "params"},
        {k: v for k, v in response.items() if k != "result"},
        {**response, "result": []},
        {"type": "request", "v": "1.1", "id": "x", "method": "m", "params": {},
         "deadline_ms": 0},
    ):
        with pytest.raises(p.ProtocolError):
            p.validate_envelope(bad)


# ---------------------------------------------------------------------------
# v1.1 session layer, replay protection, strict decoding and validation
# ---------------------------------------------------------------------------
def test_v11_vectors_and_negotiation() -> None:
    assert p.PROTOCOL_VERSION == "1.1"
    assert p.SUPPORTED_VERSIONS == ("1.1", "1.0")
    assert p.negotiate_version(["1.0"]) == "1.0"
    assert p.negotiate_version(["1.0", "1.1"]) == "1.1"
    assert p.negotiate_version({"min": "1.0", "max": "1.1"}) == "1.1"
    assert p.negotiate_version({"min": "1.0", "max": "1.0"}) == "1.0"
    with pytest.raises(p.ProtocolError) as excinfo:
        p.negotiate_version(["0.9", "2.0"])
    assert excinfo.value.code == p.ERR_VERSION_UNSUPPORTED
    assert p.server_auth_proof(SECRET, PEER, NONCE_C, NONCE_S, SESSION) == (
        "34792f1a6f795a7a566d6ad5a9fa91e76970f82c14613f14499fcc627570d390")
    keys = p.derive_session_keys(SECRET, SESSION, NONCE_C, NONCE_S)
    assert keys["c2s"].hex() == "c23eb63f3b937e99280a0b0297663035f784f03c033c6adb603bf862cfb9d15a"
    assert keys["s2c"].hex() == "ac09512dd350e1fe51840e64977e3322c647e40d4c7def4de73a9e3f1aaa596f"
    legacy = p.derive_session_keys(SECRET, SESSION, NONCE_C, NONCE_S, version="1.0")
    assert legacy == p.derive_keys(SECRET, SESSION)
    assert p.verify_proof(keys["c2s"].hex().upper(), keys["c2s"].hex()) is True
    assert p.verify_proof(keys["c2s"].hex(), "00" * 32) is False
    assert p.verify_proof("abc", None) is False  # type: ignore[arg-type]


def test_make_hello_and_v11_envelope_fields() -> None:
    from io import BytesIO

    hello = p.make_hello(PEER, name="Demo", version="2.0", pid=7, nonce_c=NONCE_C,
                         offered_max="1.1", capabilities=["events.read"])
    assert hello["v"] == "1.1" and hello["method"] == "session.hello"
    assert hello["params"]["client"]["nonce_c"] == NONCE_C
    assert hello["params"]["protocol"] == {"min": "1.0", "max": "1.1"}
    hello_frame = p.pack_hello_frame(p.canonical_json(hello))
    assert hello_frame[8:40] == b"\x00" * 32
    assert p.parse_hello_frame(hello_frame) == p.canonical_json(hello)
    with pytest.raises(p.ProtocolError):
        p.parse_hello_frame(hello_frame[:8] + b"\x01" * 32 + hello_frame[40:])
    with pytest.raises(p.ProtocolError):
        p.parse_hello_frame(hello_frame[:4] + struct.pack(">I", 1) + hello_frame[8:])
    with pytest.raises(p.ProtocolError):
        p.pack_hello_frame(b"x" * (p.MAX_HANDSHAKE_BYTES + 1))
    # Session.send/receive convenience methods.
    client = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="client",
                       version="1.1", nonce_c=NONCE_C, nonce_s=NONCE_S)
    server = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="server",
                       version="1.1", nonce_c=NONCE_C, nonce_s=NONCE_S)
    stream = BytesIO()
    client.send(stream, p.make_request("session.ping", {}, request_id="p1"))
    stream.seek(0)
    assert server.receive(stream)["method"] == "session.ping"
    request = p.make_request("scan.request", {"x": 1}, request_id="r1", deadline_ms=5000,
                             idempotency_key="idem-1", trace_id="trace-1")
    validated = p.validate_envelope(request)
    assert validated["deadline_ms"] == 5000 and validated["trace_id"] == "trace-1"
    with pytest.raises(p.ProtocolError):
        p.make_request("x", {}, deadline_ms=0)
    with pytest.raises(p.ProtocolError) as excinfo:
        p.validate_envelope({**request, "deadline_ms": -1})
    assert excinfo.value.code == p.ERR_INVALID_REQUEST
    with pytest.raises(p.ProtocolError):
        p.validate_envelope({**p.make_response("r1"), "reply_to": ""})
    with pytest.raises(p.ProtocolError):
        p.validate_envelope({**p.make_response("r1"), "ok": False})
    error = p.make_error("r1", p.ProtocolError(p.ERR_RATE_LIMITED, "slow down", retryable=True,
                                               retry_after_ms=1500))
    assert p.validate_envelope(error)["error"]["retry_after_ms"] == 1500
    with pytest.raises(p.ProtocolError):
        p.validate_envelope({**error, "error": {"code": "1", "message": "x"}})
    assert p.make_request("x", {}, version="1.0")["v"] == "1.0"
    with pytest.raises(p.ProtocolError) as excinfo:
        p.make_request("x", {}, version="9.9")
    assert excinfo.value.code == p.ERR_VERSION_UNSUPPORTED


def test_strict_decode_rejects_malformed_json() -> None:
    good = p.canonical_json(p.make_request("session.ping", {}, request_id="r1"))
    assert p.decode_message(good)["method"] == "session.ping"
    bad_payloads = [
        b'{"v":"1.1","v":"1.1"}',
        b'{"v":"1.1","id":"1","type":"request","method":"x","params":{"a":NaN}}',
        b"\xef\xbb\xbf" + good,
        b"\xff\xfe",
        b"[" + b"[" * 40 + b"]" * 40 + b"]",
        b"[]",
    ]
    for payload in bad_payloads:
        with pytest.raises(p.ProtocolError) as excinfo:
            p.decode_message(payload)
        assert excinfo.value.code in (p.ERR_PARSE, p.ERR_INVALID_REQUEST)
    v10 = p.canonical_json(p.make_request("session.ping", {}, request_id="r1", version="1.0"))
    assert p.decode_message(v10)["v"] == "1.0"
    with pytest.raises(p.ProtocolError) as excinfo:
        p.decode_message(v10, expected_version="1.1")
    assert excinfo.value.code == p.ERR_VERSION_UNSUPPORTED
    with pytest.raises(p.ProtocolError) as excinfo:
        p.decode_message(b'{"v":"1.1","id":"1","type":"request","method":"x","ts":1}')
    assert excinfo.value.code == p.ERR_INVALID_REQUEST


def test_session_round_trip_replay_and_versions() -> None:
    client = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="client",
                       version="1.1", nonce_c=NONCE_C, nonce_s=NONCE_S)
    server = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="server",
                       version="1.1", nonce_c=NONCE_C, nonce_s=NONCE_S)
    request = p.make_request("events.subscribe", {"sources": ["wesp"]}, request_id="r1")
    frame = client.encode(request)
    assert server.decode(frame)["method"] == "events.subscribe"
    with pytest.raises(p.ProtocolError) as excinfo:
        server.decode(frame)
    assert excinfo.value.code == p.ERR_REPLAY_DETECTED
    assert server.closed is True  # 协议违规 fail-closed，必须重新握手
    server = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="server",
                       version="1.1", nonce_c=NONCE_C, nonce_s=NONCE_S)
    reply = p.make_response("r1", {"subscription_id": "sub-1"})
    assert client.decode(server.encode(reply))["reply_to"] == "r1"
    # Version mismatch inside a session is rejected before framing.
    with pytest.raises(p.ProtocolError) as excinfo:
        client.encode(p.make_request("x", {}, version="1.0"))
    assert excinfo.value.code == p.ERR_VERSION_UNSUPPORTED
    # v1.0 sessions remain usable with the legacy KDF.
    old_client = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="client",
                           version="1.0")
    old_server = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="server",
                           version="1.0")
    old = p.make_request("session.ping", {}, request_id="r0", version="1.0")
    assert old_server.decode(old_client.encode(old))["v"] == "1.0"
    # Closed sessions fail fast.
    client.close()
    with pytest.raises(p.ProtocolError) as excinfo:
        client.encode(request)
    assert excinfo.value.code == p.ERR_SESSION_EXPIRED


def test_replay_window_in_order_and_out_of_order() -> None:
    strict = p.ReplayWindow()
    assert strict.accept(0) and strict.accept(1) and not strict.accept(1)
    assert not strict.accept(3)
    window = p.ReplayWindow(window=4)
    assert window.accept(2) and window.accept(0) and window.accept(1)
    assert window.expected == 3
    assert window.accept(3) and not window.accept(2)
    assert not window.accept(20)


def test_pending_idempotency_rate_limit_and_expiry() -> None:
    now = [100.0]
    clock = lambda: now[0]
    pending = p.PendingTable(max_pending=2, clock=clock)
    pending.add("a", timeout=5.0)
    pending.add("b", timeout=1.0)
    with pytest.raises(p.ProtocolError) as excinfo:
        pending.add("c")
    assert excinfo.value.code == p.ERR_BUSY
    now[0] = 102.0
    assert pending.expire() == ["b"]
    assert pending.resolve("a") is True and pending.resolve("a") is False
    cache = p.IdempotencyCache(ttl=10.0, max_entries=2, clock=clock)
    cache.put("k1", {"ok": 1})
    assert cache.get("k1") == (True, {"ok": 1})
    cache.put("k2", 2)
    cache.put("k3", 3)
    assert cache.get("k1")[0] is False  # LRU eviction
    now[0] = 120.0
    assert cache.get("k2")[0] is False  # TTL expiry
    bucket = p.TokenBucket(rate=10.0, burst=2.0, clock=clock)
    assert bucket.allow() and bucket.allow() and not bucket.allow()
    assert bucket.retry_after_ms() == 100
    now[0] = 120.1
    assert bucket.allow()
    with pytest.raises(ValueError):
        p.TokenBucket(rate=float("nan"))
    with pytest.raises(ValueError):
        p.TokenBucket(rate=1.0, burst=float("inf"))
    with pytest.raises(ValueError):
        p.IdempotencyCache(max_entries=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        p.PendingTable(max_pending=True)  # type: ignore[arg-type]
    with pytest.raises(p.ProtocolError):
        pending.add("z", timeout=float("nan"))

    session = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET,
                        role="client", version="1.0", clock=clock)
    request = p.make_request("scan.request", {"x": 1}, request_id="req-t", version="1.0")
    session.track_request(request, timeout=3.0)
    assert "req-t" in session.pending
    now[0] = 124.0
    assert session.expire_pending() == ["req-t"]
    assert session.is_expired(idle_timeout=5.0) is False
    now[0] = 130.0
    assert session.is_expired(idle_timeout=5.0) is True
    session.touch()
    assert session.is_expired(idle_timeout=5.0) is False
    now[0] = 200.0
    assert session.is_expired(idle_timeout=5.0) is True
    session.touch()
    assert session.is_expired(idle_timeout=5.0) is False


def test_rule_validation_hardening() -> None:
    for bad in (
        _rule(condition={"all": [{"field": "subject.command_line", "op": "regex",
                                   "value": "(?=lookahead)"}]}),
        _rule(condition={"all": [{"field": "subject.command_line", "op": "iregex",
                                   "value": r"(a)\1"}]}),
        _rule(condition={"all": [{"field": "subject.command_line", "op": "regex",
                                   "value": "a" * (p.MAX_RULE_REGEX_LENGTH + 1)}]}),
        _rule(condition={"all": [{"field": "subject.pid", "op": "in", "value": "1"}]}),
        _rule(condition={"all": [{"field": "subject.pid", "op": "gt", "value": True}]}),
        _rule(condition={"all": [{"field": "object.flags", "op": "bitmask_any", "value": -1}]}),
        _rule(condition={"all": [{"field": "subject.image", "op": "exists", "value": "yes"}]}),
        _rule(condition={"all": [{"field": "subject.image", "op": "exists"}], "any": []}),
        _rule(description="x" * 2049),
        _rule(verdict_hint="bad"),
        _rule(mitre="T1059"),
        _rule(title="x" * 257),
        _rule(id=123),
        _rule(condition={"all": [{"field": "subject.image", "op": "exists",
                                   "exec": "calc.exe"}]}),
    ):
        with pytest.raises(p.ProtocolError) as excinfo:
            p.validate_rule(bad)
        assert excinfo.value.code == p.ERR_RULE_INVALID
    deep = {"all": [{"field": "subject.image", "op": "exists"}]}
    for _ in range(17):
        deep = {"not": deep}
    with pytest.raises(p.ProtocolError):
        p.validate_rule(_rule(condition=deep))
    # Valid numeric/list/bitmask operators and v1.1 field additions still pass.
    ok = _rule(condition={"all": [
        {"field": "subject.pid", "op": "gt", "value": 100},
        {"field": "object.desired_access", "op": "bitmask_any", "value": 0x20},
        {"field": "subject.signer", "op": "in", "value": ["Evil", "Unknown"]},
        {"field": "subject.image", "op": "exists"},
    ]})
    assert p.validate_rule(ok)["id"] == "partner.vendor.encoded_ps"


def test_secret_nonce_and_session_fail_closed_hardening() -> None:
    for empty in ("", b"", bytearray()):
        with pytest.raises(p.ProtocolError):
            p.preauth_key(empty)
    with pytest.raises(p.ProtocolError):
        p.preauth_key(123)  # type: ignore[arg-type]
    with pytest.raises(p.ProtocolError):
        p.make_hello("bad peer id")
    with pytest.raises(p.ProtocolError):
        p.make_hello(PEER, nonce_c="abc")
    with pytest.raises(p.ProtocolError):
        p.make_hello(PEER, nonce_c=NONCE_C, pid=True)  # type: ignore[arg-type]
    with pytest.raises(p.ProtocolError):
        p.Session(session_id="", peer_id=PEER, secret=SECRET, version="1.1",
                  nonce_c=NONCE_C, nonce_s=NONCE_S)
    with pytest.raises(p.ProtocolError):
        p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, version="1.1",
                  nonce_c=NONCE_C, nonce_s="")
    with pytest.raises(p.ProtocolError):
        p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, version="1.1")
    with pytest.raises(p.ProtocolError):
        p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, version="1.1",
                  nonce_c="not-hex", nonce_s=NONCE_S)
    with pytest.raises(p.ProtocolError):
        p.make_hello(PEER, offered_min="1.1", offered_max="1.0")
    with pytest.raises(p.ProtocolError):
        p.make_hello(PEER, capabilities="system.read")
    with pytest.raises(p.ProtocolError):
        p.make_request("bad\nmethod", {})
    with pytest.raises(p.ProtocolError):
        p.make_request("x", {}, version="1.0", deadline_ms=1000)
    with pytest.raises(p.ProtocolError):
        p.make_response("r1", {}, version="1.0", trace_id="t1")
    with pytest.raises(p.ProtocolError):
        p.make_event(_event(), event_seq=-1)
    with pytest.raises(p.ProtocolError):
        p.make_event(_event(severity="bad"))
    with pytest.raises(p.ProtocolError):
        p.validate_envelope({**p.make_request("x", {}, version="1.0"), "trace_id": "t1"})
    with pytest.raises(p.ProtocolError):
        p.validate_envelope({**p.make_response("r1"), "deadline_ms": 1000})
    with pytest.raises(p.ProtocolError):
        p.decode_message('{"v":"1.1","id":"\ud800"}')
    with pytest.raises(p.ProtocolError):
        p.pack_hello_frame(123)  # type: ignore[arg-type]
    with pytest.raises(p.ProtocolError):
        p.parse_hello_frame("not-bytes")  # type: ignore[arg-type]
    # 非法帧/畸形 JSON 让会话 fail-closed，后续调用返回 ERR_SESSION_EXPIRED。
    client = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="client",
                       version="1.1", nonce_c=NONCE_C, nonce_s=NONCE_S)
    server = p.Session(session_id=SESSION, peer_id=PEER, secret=SECRET, role="server",
                       version="1.1", nonce_c=NONCE_C, nonce_s=NONCE_S)
    bad_frame = bytearray(client.encode(p.make_request("session.ping", {}, request_id="x1")))
    bad_frame[-1] ^= 0x01
    with pytest.raises(p.ProtocolError) as excinfo:
        server.decode(bytes(bad_frame))
    assert excinfo.value.code == p.ERR_UNAUTHENTICATED and server.closed is True
    with pytest.raises(p.ProtocolError) as excinfo:
        server.decode(bytes(bad_frame))
    assert excinfo.value.code == p.ERR_SESSION_EXPIRED
    with pytest.raises(p.ProtocolError):
        client.track_request({"type": "request"})
    with pytest.raises(p.ProtocolError):
        client.encode({"v": "1.1", "type": "request", "id": "x2", "method": "m",
                       "params": {"bad": {1, 2}}})
    assert client.closed is False


def test_custom_frame_limit_and_truncated_stream() -> None:
    from io import BytesIO

    key = p.derive_keys(SECRET, SESSION)["c2s"]
    frame = p.pack_frame(b"x" * 64, 3, key, max_frame_bytes=64)
    assert p.parse_frame(frame, key, max_frame_bytes=64)[0] == 3
    with pytest.raises(p.ProtocolError) as excinfo:
        p.parse_frame(frame, key, max_frame_bytes=32)
    assert excinfo.value.code == p.ERR_PAYLOAD_TOO_LARGE
    with pytest.raises(EOFError):
        p.read_frame(BytesIO(frame[:20]), key)
    # Huge frame header is rejected before reading its claimed payload.
    huge = struct.pack(">I", p.MAX_FRAME_BYTES + 1) + b"\x00" * 36
    with pytest.raises(p.ProtocolError) as excinfo:
        p.read_frame(BytesIO(huge), key)
    assert excinfo.value.code == p.ERR_PAYLOAD_TOO_LARGE