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