from __future__ import annotations

import ipaddress
import json
import struct
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from types import MappingProxyType

import pytest

from dreamav.network.app_monitor import CaptureAnalyzer, compile_policy
from dreamav.network.app_protocol import ApplicationStream, ProtocolError, parse_dns
from dreamav.network.capture import Packet, decode_frame, read_frames
from dreamav.policy_reload import ReloadablePolicy
from dreamav.scan import netmon


def test_endpoint_formatting() -> None:
    assert netmon._endpoint(("127.0.0.1", 80)) == "127.0.0.1:80"
    assert netmon._endpoint(("::1", 443)) == "[::1]:443"
    assert netmon._endpoint(None) == ""


def test_list_connections_shape() -> None:
    result = netmon.list_connections(limit=5, include_loopback=False)
    assert isinstance(result, dict)
    assert "connections" in result
    assert "total" in result
    if result.get("ok"):
        assert isinstance(result["connections"], list)
        assert len(result["connections"]) <= 5


def test_user_writable_path_marker(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setenv("TEMP", str(tmp_path / "temp"))
    target = tmp_path / "app" / "demo.exe"
    assert netmon._user_writable(str(target)) is True
    assert netmon._user_writable(r"C:\Windows\System32\notepad.exe") is False


def test_export_csv_writes_rows(tmp_path: Path, monkeypatch) -> None:
    import dreamav.config as config

    monkeypatch.setattr(config, "REPORTS_DIR", tmp_path)
    data = {"ok": True, "total": 1, "connections": [{
        "pid": 123, "process": "demo.exe, \"quoted\"", "exe": r"C:\demo.exe",
        "local": "127.0.0.1:1", "remote": "1.2.3.4:443", "status": "ESTABLISHED",
        "family": "IPv4", "type": "TCP",
    }]}
    result = netmon.export_csv(data)
    assert result["ok"] is True
    assert result["count"] == 1
    text = Path(result["path"]).read_text(encoding="utf-8-sig")
    assert "demo.exe" in text and "1.2.3.4:443" in text


@pytest.mark.parametrize(("framing", "body_start", "body_end"), [
    (b"Content-Length: 3", b"a", b"bc"),
    (b"Transfer-Encoding: chunked", b"3\r\nab", b"c\r\n0\r\nX-Tag: local\r\n\r\n"),
])
def test_http_split_headers_and_body_before_next_request(
        framing: bytes, body_start: bytes, body_end: bytes) -> None:
    stream = ApplicationStream()
    header = b"POST /first?x=1 HTTP/1.1\r\nHost: API.Example.Test:80\r\n" + framing + b"\r\n\r\n"
    assert list(stream.feed(header[:-1])) == []
    first, = stream.feed(header[-1:] + body_start)
    assert (first["method"], first["host"], first["url"]) == (
        "POST", "api.example.test", "http://api.example.test/first?x=1")
    assert stream.partial
    second, = stream.feed(body_end + (
        b"GET http://[2001:db8::17]:80/next?kind=two HTTP/1.1\r\nHost: [2001:0db8::17]\r\n\r\n"))
    assert (second["method"], second["host"], second["url"]) == (
        "GET", "2001:db8::17", "http://[2001:db8::17]/next?kind=two")
    assert not stream.partial


def _tcp_syn(port: int) -> Packet:
    return Packet(((0, 0), ()), 1.0, ("192.0.2.17", 51001), ("192.0.2.53", port),
                  "tcp", b"", seq=100, flags=2)


def test_tcp_reorders_and_deduplicates_bytes_across_policy_reload(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    policy = ReloadablePolicy(path, compile_policy, MappingProxyType({}))
    rule = {"id": "old-host", "field": "http.host", "value": "*.example.test"}
    path.write_text(json.dumps({"version": 1, "rules": [rule]}), encoding="utf-8")
    assert policy.refresh()
    old = policy.snapshot
    analyzer = CaptureAnalyzer()
    syn = _tcp_syn(80)
    analyzer.advance(syn.time)
    assert list(analyzer.feed(syn, old)) == []

    duplicate = {**rule, "id": "duplicate", "value": "*.Example.Test."}
    path.write_text(json.dumps({"version": 1, "rules": [rule, duplicate]}), encoding="utf-8")
    assert not policy.refresh(force=True)
    assert "Duplicate application rule match" in policy.error
    assert policy.snapshot is old
    path.write_text(json.dumps({"version": 1, "rules": [{**rule, "id": "new-host"}]}), encoding="utf-8")
    assert policy.refresh(force=True)
    new = policy.snapshot
    assert new[0] == old[0] + 1 and not policy.error

    request = b"GET /item HTTP/1.1\r\nHost: api.example.test\r\n\r\n"
    split = 23
    tail = replace(syn, seq=syn.seq + 1 + split, flags=0x18, payload=request[split:])
    head = replace(syn, seq=syn.seq + 1, flags=0x18, payload=request[:split])
    assert list(analyzer.feed(tail, new)) == []
    assert list(analyzer.feed(tail, new)) == []
    observed, = analyzer.feed(head, new)
    assert observed["policy_generation"] == old[0] and observed["alerts"] == ["old-host"]
    assert list(analyzer.feed(head, new)) == []
    assert list(analyzer.feed(tail, new)) == []

    next_syn = replace(syn, src=(syn.src[0], syn.src[1] + 1))
    assert list(analyzer.feed(next_syn, new)) == []
    observed, = analyzer.feed(replace(next_syn, flags=0x18, seq=syn.seq + 1, payload=request), new)
    assert observed["policy_generation"] == new[0] and observed["alerts"] == ["new-host"]
    assert analyzer.counts["http"] == 2


def _dns_messages() -> tuple[bytes, bytes]:
    name = bytes([3]) + b"www" + bytes([7]) + b"example" + bytes([4]) + b"test" + bytes(1)
    question = name + struct.pack("!HH", 1, 1)
    query = struct.pack("!6H", 456, 0x0100, 1, 0, 0, 0) + question
    answer = struct.pack("!HHHIH4s", 0xC00C, 1, 1, 60, 4, bytes([192, 0, 2, 42]))
    response = struct.pack("!6H", 456, 0x8180, 1, 1, 0, 0) + question + answer
    return query, response


def test_dns_over_tcp_correlates_response_on_correct_transport_and_direction() -> None:
    query, response = _dns_messages()
    analyzer = CaptureAnalyzer()
    client = _tcp_syn(53)
    server = replace(client, src=client.dst, dst=client.src, seq=900, flags=0x12)
    policy = (1, compile_policy({"version": 1, "rules": [
        {"id": "dns-example", "field": "dns.name", "value": "www.example.test"},
    ]}))
    analyzer.advance(client.time)
    assert list(analyzer.feed(client, policy)) == []
    assert list(analyzer.feed(server, policy)) == []

    framed = struct.pack("!H", len(query)) + query
    data = replace(client, flags=0x18, seq=client.seq + 1, payload=framed[:1])
    assert list(analyzer.feed(data, policy)) == []
    observed, = analyzer.feed(replace(data, seq=data.seq + 1, payload=framed[1:]), policy)
    assert not observed["response"] and observed["alerts"] == ["dns-example"]
    assert observed["questions"] == [{"name": "www.example.test", "type": "A", "class": 1}]

    unrelated, = analyzer.feed(replace(server, transport="udp", payload=response), policy)
    assert unrelated["response"] and not unrelated["matched_query"]
    framed_response = struct.pack("!H", len(response)) + response
    observed, = analyzer.feed(replace(server, flags=0x18, seq=server.seq + 1, payload=framed_response), policy)
    assert observed["matched_query"] and observed["alerts"] == []
    assert observed["answers"] == [{"name": "www.example.test", "type": "A", "class": 1,
                                    "ttl": 60, "value": "192.0.2.42"}]
    with pytest.raises(ProtocolError, match="direction"):
        list(analyzer.feed(replace(data, seq=data.seq + len(framed), payload=framed_response), policy))


@pytest.mark.parametrize("ech", [False, True])
def test_tls_client_hello_spans_records_and_never_matches_outer_sni(ech: bool) -> None:
    name = b"Edge.Example.Test"
    sni = struct.pack("!BH", 0, len(name)) + name
    extensions = struct.pack("!HHH", 0, len(sni) + 2, len(sni)) + sni
    if ech:
        extensions += struct.pack("!HH", 0xFE0D, 0)
    body = bytes.fromhex("0303") + bytes(32) + bytes.fromhex("00000213010100")
    body += struct.pack("!H", len(extensions)) + extensions
    hello = bytes([1]) + len(body).to_bytes(3, "big") + body
    record_a = struct.pack("!BHH", 22, 0x0303, 2) + hello[:2]
    record_b = struct.pack("!BHH", 22, 0x0303, len(hello) - 2) + hello[2:]

    analyzer = CaptureAnalyzer()
    syn = _tcp_syn(443)
    analyzer.advance(syn.time)
    policy = (1, compile_policy({"version": 1, "rules": [
        {"id": "known-sni", "field": "tls.sni", "value": "edge.example.test"},
    ]}))
    assert list(analyzer.feed(syn, policy)) == []
    first = record_a + record_b[:3]
    segment = replace(syn, seq=syn.seq + 1, flags=0x18, payload=first)
    assert list(analyzer.feed(segment, policy)) == []
    observed, = analyzer.feed(replace(segment, seq=segment.seq + len(first), payload=record_b[3:]), policy)
    assert observed["protocol"] == "tls" and observed["ech_offered"] is ech
    if ech:
        assert observed["sni"] is None and observed["outer_sni"] == "edge.example.test"
        assert observed["alerts"] == [] and observed["evaluation"] == "ech_inner_name_unavailable"
    else:
        assert observed["sni"] == "edge.example.test" and observed["outer_sni"] is None
        assert observed["alerts"] == ["known-sni"] and observed["evaluation"] == "matched"


def test_pcap_ethernet_vlan_and_ipv4_dns() -> None:
    query, _ = _dns_messages()
    udp = struct.pack("!4H", 51001, 53, len(query) + 8, 0) + query
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes([192, 0, 2, 17]), bytes([192, 0, 2, 53])) + udp
    ethernet = bytes(12) + struct.pack("!3H", 0x8100, 42, 0x0800) + ip
    pcap = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pcap += struct.pack("<4I", 1, 250_000, len(ethernet), len(ethernet)) + ethernet
    frame, = read_frames(BytesIO(pcap))
    assert frame.time == 1.25 and not frame.truncated
    packet = decode_frame(frame)
    assert packet == Packet(((0, 0), (42,)), 1.25, ("192.0.2.17", 51001),
                            ("192.0.2.53", 53), "udp", query)
    assert parse_dns(packet.payload)["questions"][0]["name"] == "www.example.test"


def _pcapng_block(kind: int, body: bytes) -> bytes:
    body += bytes(-len(body) % 4)
    size = len(body) + 12
    return struct.pack("<II", kind, size) + body + struct.pack("<I", size)


def test_pcapng_raw_ipv6_keeps_interface_and_timestamp() -> None:
    query, _ = _dns_messages()
    udp = struct.pack("!4H", 51001, 53, len(query) + 8, 0) + query
    source, destination = [ipaddress.IPv6Address(value).packed for value in ("2001:db8::17", "2001:db8::53")]
    ip = struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, source, destination) + udp
    section = _pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interface = _pcapng_block(1, struct.pack("<HHI", 229, 0, 65535))
    packet = _pcapng_block(6, struct.pack("<5I", 1, 0, 2_500_000, len(ip), len(ip)) + ip)
    frame, = read_frames(BytesIO(section + interface + interface + packet))
    assert frame.time == 2.5 and not frame.truncated
    assert decode_frame(frame) == Packet(((0, 1), ()), 2.5, ("2001:db8::17", 51001),
                                         ("2001:db8::53", 53), "udp", query)
