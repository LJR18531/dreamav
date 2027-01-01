from __future__ import annotations

import base64
import gzip
import zlib

import pytest

from dreamav.cobra import (
    CobraEngine,
    StreamScanError,
    StreamScanSession,
    decode_candidates,
    list_codecs,
    register_codec,
    scan_stream,
    unregister_codec,
)


class _FakeEngine:
    def __init__(self) -> None:
        self.labels: list[str] = []

    def analyze(self, data: bytes, label: str):
        self.labels.append(label)
        if b"Invoke-Expression" in data:
            return {"verdict": "malicious", "score": 0.91,
                    "reasons": ["decoded script executes downloaded content"]}
        return {"verdict": "clean", "score": 0.0, "reasons": []}


def test_decode_candidates_nested_base64_gzip_chain():
    inner = b"<script>powershell Invoke-Expression $x</script>"
    blob = base64.b64encode(gzip.compress(inner))
    out = decode_candidates(blob)
    chains = [tuple(c["chain"]) for c in out["candidates"]]
    assert () in chains
    assert ("base64",) in chains
    assert ("base64", "gzip") in chains
    match = next(c for c in out["candidates"] if c["chain"] == ["base64", "gzip"])
    assert match["data"] == inner
    assert match["depth"] == 2


def test_decode_candidates_zlib_hex_and_limits():
    script = b"<script>eval(document.cookie)</script>"
    z = zlib.compress(script)
    out = decode_candidates(z)
    assert any(c["chain"] == ["zlib"] and c["data"] == script for c in out["candidates"])

    pe = b"MZ" + b"\x90" * 80
    h = pe.hex().encode("ascii")
    out2 = decode_candidates(h)
    assert any(c["chain"] == ["hex"] and c["data"] == pe for c in out2["candidates"])

    # Compression bomb: expansion above max_output must be rejected with an error.
    bomb = zlib.compress(b"A" * 200000)
    out3 = decode_candidates(bomb, max_output=4096)
    assert not any(len(c["data"]) > 4096 for c in out3["candidates"])
    assert any("上限" in e.get("error", "") for e in out3["errors"])


def test_decode_candidates_ignores_benign_base64():
    benign = base64.b64encode(b"hello world " * 20)
    out = decode_candidates(benign)
    assert [c["chain"] for c in out["candidates"]] == [[]]


def test_decode_candidates_respects_depth_and_candidate_caps():
    blob = base64.b64encode(zlib.compress(b"<script>eval(x)</script>"))
    out = decode_candidates(blob, max_depth=1)
    assert all(c["depth"] <= 1 for c in out["candidates"])
    assert not any(c["chain"] == ["base64", "zlib"] for c in out["candidates"])
    out2 = decode_candidates(blob, max_candidates=2)
    assert len(out2["candidates"]) == 2
    assert out2["truncated"] is True


def test_stream_scan_session_bounds_and_engine_dispatch():
    inner = b"<script>Invoke-Expression $x</script>"
    payload = gzip.compress(inner)
    engine = _FakeEngine()
    seen = []
    session = StreamScanSession(engine, name="download.bin",
                                max_buffer_bytes=1024,
                                on_candidate=lambda cand, row: seen.append(row["chain"]))
    chunks = [payload[i:i + 7] for i in range(0, len(payload), 7)]
    accepted = sum(session.feed(c) for c in chunks)
    assert accepted == len(payload)
    assert session.received_bytes == len(payload)
    assert session.truncated is False
    report = session.finish()
    assert report["ok"] is True
    assert report["verdict"] == "malicious"
    assert report["best_chain"] == ["gzip"]
    assert report["candidate_count"] >= 2
    assert report["truncated"] is False
    assert seen and ["gzip"] in seen
    assert any("[gzip]" in label for label in engine.labels)
    # finish is idempotent; feeding after finish is rejected.
    assert session.finish()["verdict"] == "malicious"
    with pytest.raises(StreamScanError):
        session.feed(b"more")


def test_stream_scan_session_truncates_oversized_stream():
    engine = _FakeEngine()
    report = scan_stream([b"A" * 700, b"B" * 700], engine,
                         name="big", max_buffer_bytes=1024)
    assert report["ok"] is True
    assert report["received_bytes"] == 1400
    assert report["scanned_bytes"] == 1024
    assert report["truncated"] is True


def test_plugin_codec_registration_roundtrip():
    def fake_codec(data: bytes, max_output: int) -> bytes | None:
        if data.startswith(b"XOR:"):
            out = bytes(b ^ 0x5A for b in data[4:])
            return out if len(out) <= max_output else None
        return None

    name = "unit_xor_codec"
    register_codec(name, fake_codec)
    try:
        assert name in list_codecs()
        blob = b"XOR:" + bytes(b ^ 0x5A for b in b"MZ" + b"\x00" * 64)
        out = decode_candidates(blob)
        assert any(c["chain"] == [name] for c in out["candidates"])
    finally:
        assert unregister_codec(name) is True
        assert unregister_codec(name) is False


def test_cobra_engine_stream_api_and_capabilities():
    engine = CobraEngine(include_builtin_dna=True)
    assert engine.capabilities()["stream"]["plugin_registration"] is True
    report = engine.scan_stream([gzip.compress(b"$x='powershell -enc AAAA'; Invoke-Expression $x")],
                                name="run.ps1")
    assert report["ok"] is True
    assert any(row["chain"] == ["gzip"] for row in report["results"])
    assert report["verdict"] in ("clean", "suspicious", "malicious")
    assert report["candidate_count"] >= 2
