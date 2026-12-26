"""被动 TLS ClientHello 协商信号：版本/ALPN/group/后量子混合组，不解密、不保存密钥。"""
from __future__ import annotations

import struct

from dreamav.network.app_monitor import CaptureAnalyzer, compile_policy
from dreamav.network.app_protocol import ApplicationStream
from dreamav.network.capture import Packet


def _ext(kind: int, payload: bytes) -> bytes:
    return struct.pack("!HH", kind, len(payload)) + payload


def _vector(width: int, raw: bytes) -> bytes:
    return len(raw).to_bytes(width, "big") + raw


def _sni(host: str) -> bytes:
    name = host.encode("ascii")
    return _ext(0, _vector(2, b"\x00" + _vector(2, name)))


def _groups(values: list[int]) -> bytes:
    return _ext(10, _vector(2, b"".join(struct.pack("!H", value) for value in values)))


def _versions(values: list[int]) -> bytes:
    return _ext(43, _vector(1, b"".join(struct.pack("!H", value) for value in values)))


def _alpn(protocols: list[bytes]) -> bytes:
    return _ext(16, _vector(2, b"".join(_vector(1, item) for item in protocols)))


def _key_share(entries: list[tuple[int, bytes]]) -> bytes:
    raw = b"".join(struct.pack("!H", group) + _vector(2, key) for group, key in entries)
    return _ext(51, _vector(2, raw))


def _record(extensions: bytes = b"", *, version: bytes = b"\x03\x03") -> bytes:
    body = version + bytes(32) + bytes.fromhex("00000213010100")
    body += struct.pack("!H", len(extensions)) + extensions
    hello = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([22, 3, 3]) + len(hello).to_bytes(2, "big") + hello


def _hello(extensions: bytes) -> dict:
    stream = ApplicationStream()
    events = list(stream.feed(_record(extensions)))
    assert len(events) == 1
    return events[0]


def test_client_hello_exposes_offered_versions_alpn_groups_and_pq_hybrid_signal() -> None:
    extensions = (_sni("api.example.test")
                  + _versions([0x0304, 0x0303, 0x0A0A])
                  + _groups([0x001D, 0x11EC, 0x0017, 0x0A0A])
                  + _alpn([b"h2", b"http/1.1"])
                  + _key_share([(0x001D, b"\xaa" * 32), (0x11EC, b"\xbb" * 4)])
                  + _ext(0xFE0D, b""))
    event = _hello(extensions)
    assert event["sni"] is None and event["outer_sni"] == "api.example.test"
    assert event["ech_offered"] is True
    assert event["supported_versions"] == ["tls1.3", "tls1.2"]
    assert event["supported_groups"] == ["x25519", "x25519_mlkem768", "secp256r1"]
    assert event["key_share_groups"] == ["x25519", "x25519_mlkem768"]
    assert event["alpn"] == ["h2", "http/1.1"]
    assert event["pq_hybrid_offered"] is True
    assert event["legacy_version"] == "0x0303" and event["optional_extension_errors"] == []


def test_legacy_client_hello_remains_parsed_and_has_no_pq_signal() -> None:
    event = _hello(_sni("legacy.example.test"))
    assert event["sni"] == "legacy.example.test"
    assert event["supported_versions"] == [] and event["supported_groups"] == []
    assert event["key_share_groups"] == [] and event["alpn"] == []
    assert event["pq_hybrid_offered"] is False and event["optional_extension_errors"] == []
    no_ext = ApplicationStream()
    parsed, = no_ext.feed(_record())
    assert parsed["sni"] is None and parsed["pq_hybrid_offered"] is False


def test_malformed_optional_extension_is_marked_without_losing_sni() -> None:
    bad_groups = _ext(10, b"\x00\x03abc")  # 奇数 u16 向量长度
    bad_alpn = _ext(16, _vector(2, b"\x00"))
    bad_versions = _ext(43, b"\x00\x00")
    bad_key_share = _ext(51, _vector(2, b"\x00\x1d\x00\x00"))
    event = _hello(_sni("still.example.test") + bad_groups + bad_alpn + bad_versions + bad_key_share)
    assert event["sni"] == "still.example.test"
    assert event["supported_groups"] == [] and event["alpn"] == []
    assert event["supported_versions"] == [] and event["key_share_groups"] == []
    assert event["optional_extension_errors"] == ["0x000a", "0x0010", "0x002b", "0x0033"]
    assert event["pq_hybrid_offered"] is False


def test_observation_carries_pq_hybrid_offer_without_decrypting_traffic() -> None:
    handler = _record(_groups([0x11EC, 0x6399]))
    syn = Packet(((0, 0), ()), 1.0, ("192.0.2.17", 51001), ("192.0.2.43", 443),
                 "tcp", b"", seq=100, flags=2)
    analyzer = CaptureAnalyzer()
    analyzer.advance(syn.time)
    policy = (1, compile_policy({"version": 1, "rules": []}))
    assert list(analyzer.feed(syn, policy)) == []
    data = Packet(syn.scope, 1.1, syn.src, syn.dst, "tcp", handler, seq=101, flags=0x18)
    observed, = analyzer.feed(data, policy)
    assert observed["protocol"] == "tls" and observed["pq_hybrid_offered"] is True
    assert observed["supported_groups"] == ["x25519_mlkem768", "x25519kyber768draft00"]
    # 输出中没有任何密钥材料或密文字节，只包含协商标签。
    text = repr(observed)
    assert "bbbb" not in text and "key_exchange" not in observed
    assert observed["evaluation"] == "sni_not_observed"
