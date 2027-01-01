from __future__ import annotations

import struct

import pytest

from dreamav.network import wfp_client as abi
from dreamav.network import wfp_url_guard as url_guard


def test_url_filter_abi_layout_and_codes() -> None:
    assert abi.POLICY_DRIVER_VERSION == "2.0.0"
    assert abi.CAP_URL_FILTER == 2048
    assert abi.MAX_URL_DOMAINS == 524288
    assert abi.URL_FILTER_HEADER.size == 24
    assert abi.URL_ENTRY.size == 16
    assert abi.URL_FILTER_STATUS.size == 64
    assert abi.SET_URL_FILTER == 0x12A060
    assert abi.GET_URL_FILTER == 0x126064
    assert abi.CLEAR_URL_FILTER == 0x12A068
    assert abi.EVENT_FLAG_URL_FILTER == 128
    assert (abi.EVENT_FLAG_URL_DNS, abi.EVENT_FLAG_URL_TLS,
            abi.EVENT_FLAG_URL_HTTP) == (256, 512, 1024)


def test_url_domain_normalization_and_fnv1a64_hash() -> None:
    assert abi.normalize_url_domain("  *.Bad.Example. ") == "bad.example"
    assert abi.normalize_url_domain("bad..example") == ""
    assert abi.normalize_url_domain("bad example") == ""
    assert abi.normalize_url_domain("测试.example") == ""
    assert abi.url_domain_hash("A") == 0xAF63DC4C8601EC8C
    assert abi.url_domain_hash("Bad.Example.") == abi.url_domain_hash("bad.example")


def test_url_filter_request_is_sorted_deduplicated_and_strict() -> None:
    payload = abi.url_filter_request(["WWW.Example.org.", "example.com", "www.example.org"])
    header = abi.URL_FILTER_HEADER.unpack_from(payload)
    assert header == (abi.URL_FILTER_HEADER.size, abi.ABI, 2, 0, abi.ANY_GENERATION)
    entries = [abi.URL_ENTRY.unpack_from(payload, abi.URL_FILTER_HEADER.size + i * abi.URL_ENTRY.size)
               for i in range(2)]
    assert entries[0][0] < entries[1][0]
    assert [row[1] for row in entries] == [1, 2]
    assert all(row[2] == 0 for row in entries)
    assert len(payload) == abi.URL_FILTER_HEADER.size + 2 * abi.URL_ENTRY.size
    with pytest.raises(ValueError):
        abi.url_filter_request(["not a domain"])
    with pytest.raises(ValueError):
        abi.url_filter_request(["a.example"] * 1 + [f"d{i}.example" for i in range(abi.MAX_URL_DOMAINS + 1)])


def test_url_filter_status_and_event_decode() -> None:
    raw = abi.URL_FILTER_STATUS.pack(
        abi.URL_FILTER_STATUS.size, abi.ABI, 5, abi.MAX_URL_DOMAINS, 9,
        12, 1, 2, 3, 0, 0)
    status = abi._decode_url_filter_status(raw)
    assert status["count"] == 5 and status["generation"] == 9
    assert status["blocked_total"] == 6 and status["last_set_status"] == 0
    with pytest.raises(OSError):
        abi._decode_url_filter_status(raw[:-4])

    event_raw = abi.EVENT.pack(
        abi.EVENT.size, 42, abi.EVENT_FLAG_URL_FILTER | abi.EVENT_FLAG_URL_TLS,
        0, 2, 4, 6, 1, 133000000000000000, 0,
        b"\x7f\x00\x00\x01".ljust(16, b"\x00"), b"\xcb\x00\x71\x05".ljust(16, b"\x00"),
        50000, 443, 8, 8, b"evil.com".ljust(abi.EVENT_APP_ID_BYTES, b"\x00"), 0)
    event = abi.decode_event(event_raw)
    assert event["url_filter"] is True
    assert event["url_kind"] == "tls"
    assert event["url_domain"] == "evil.com"
    assert event["app_id"] == "evil.com"
    assert event["rule_id"] == 42


def test_select_driver_domains_prioritizes_high_confidence_when_truncated() -> None:
    data = {"entries": [
        {"domain": "phish.example", "categories": ["phishing"]},
        {"domain": "ransom.example", "categories": ["ransomware"]},
        {"domain": "unknown.example", "categories": ["unknown"]},
        {"domain": "malware.example", "categories": ["malware"]},
        {"domain": "RANSOM.example", "categories": ["ransomware"]},
        {"domain": "com", "categories": ["ransomware"]},
    ]}
    assert url_guard.select_driver_domains(data, limit=2) == ["ransom.example", "malware.example"]
    assert url_guard.select_driver_domains(data, limit=10) == [
        "phish.example", "ransom.example", "unknown.example", "malware.example"]


class _FakeUrlClient:
    def __init__(self, *, write: bool = False, flags: int = abi.READY | abi.CAP_URL_FILTER) -> None:
        self.write = write
        self.flags = flags
        self.domains: list[str] = []
        self.generation = 0

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def version(self):
        return {"version": "2.0.0", "capabilities": {"url_filter": bool(self.flags & abi.CAP_URL_FILTER)}}

    def _status(self):
        return {"count": len(self.domains), "capacity": abi.MAX_URL_DOMAINS,
                "generation": self.generation, "inspected": 10, "dns_blocked": 1,
                "tls_blocked": 2, "http_blocked": 3, "blocked_total": 6,
                "last_set_status": 0}

    def url_filter_status(self):
        return self._status()

    def set_url_filter(self, domains, generation=abi.ANY_GENERATION):
        assert generation == abi.ANY_GENERATION
        self.domains = list(domains)
        self.generation += 1
        return self._status()

    def clear_url_filter(self):
        self.domains = []
        self.generation += 1
        return self._status()


def test_url_driver_guard_syncs_explicit_domains_and_clears() -> None:
    fake = _FakeUrlClient()
    guard = url_guard.UrlDriverGuard()
    result = guard.sync_once(domains=["com", "Bad.Example", "evil.example", "bad.example"],
                             client_factory=lambda write=True: fake)
    assert result["ok"] is True and result["changed"] is True
    assert fake.domains == ["bad.example", "evil.example"]
    assert result["count"] == 2 and result["enforcement"] is True
    assert result["dns_blocked"] == 1 and result["tls_blocked"] == 2

    cleared = guard.sync_once(domains=[], client_factory=lambda write=True: fake)
    assert cleared["ok"] is True and cleared["count"] == 0
    assert cleared["enforcement"] is False and fake.domains == []

    legacy = url_guard.UrlDriverGuard()
    old = _FakeUrlClient(flags=abi.READY)
    failed = legacy.sync_once(domains=["bad.example"], client_factory=lambda write=True: old)
    assert failed["ok"] is False and failed["available"] is False
    assert "2.0.0" in failed["last_error"]
    assert old.domains == []
