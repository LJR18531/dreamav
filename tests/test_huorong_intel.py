"""DreamAV 本地情报库（火绒只读转换）测试。"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from dreamav.config import load_config
from dreamav.intel.huorong_extract import (
    huorong_fingerprint_key12,
    iter_records,
    parse_named_blob,
)
from dreamav.intel.store import INTEL_DB, IntelStore, huorong_stream_fingerprint


# ---------------------------------------------------------------- 解析原语
def test_fingerprint_key12_matches_known_names() -> None:
    # 火绒 scancc 缓存中 Whitelist:960F955B69DF65A8 对应 payload
    white_payload = bytes.fromhex("eff23653da945c601b968589")
    assert huorong_fingerprint_key12(white_payload) == 0x960F955B69DF65A8
    # 隔离区检测名 Trojan/Generic!89071036CEDE0CE9 对应 payload
    black_payload = bytes.fromhex("bf64a080538b439538ea29a4")
    assert huorong_fingerprint_key12(black_payload) == 0x89071036CEDE0CE9
    assert huorong_fingerprint_key12(b"short") == 0


def test_iter_records_and_named_blob() -> None:
    payload = b"\x03abc\x00{\"k\":1}"
    record_size = 12 + len(payload)
    sf = 0x20000000 | record_size
    unpacked = b"\x00" * 41 + (123).to_bytes(8, "little") + sf.to_bytes(4, "little") + payload
    rows = list(iter_records(unpacked))
    assert len(rows) == 1
    assert rows[0][0] == 123
    assert rows[0][2] == payload
    name, data = parse_named_blob(payload)
    assert name == "abc"
    assert data == b'{"k":1}'
    assert parse_named_blob(b"") == ("", b"")
    assert parse_named_blob(b"\x00[1,2]") == ("", b"[1,2]")


def test_stream_fingerprint_stable_vector() -> None:
    h1, h2 = huorong_stream_fingerprint(b"hello world")
    assert (h1, h2) == (2025088699, 6168097563219773003)
    assert 0 <= h1 <= 0xFFFFFFFF
    assert 0 <= h2 <= 0xFFFFFFFFFFFFFFFF
    # 不同大小参与 h1 计算
    assert huorong_stream_fingerprint(b"hello world", size=4096 * 2) != (h1, h2)


# ---------------------------------------------------------------- 情报库读取
pytestmark_intel = pytest.mark.skipif(not INTEL_DB.is_file(), reason="尚未生成 DreamAV 情报库")


@pytestmark_intel
def test_intel_store_counts_and_lookup() -> None:
    store = IntelStore(INTEL_DB)
    assert store.available()
    status = store.status()
    counts = status["counts"]
    assert counts["fingerprint_white"] > 200_000
    assert counts["fingerprint_black"] > 150_000
    assert counts["domains"] > 50_000
    assert counts["trusted_domains"] > 100
    assert counts["ips"] > 1_000
    assert counts["drivers"] > 200
    assert counts["software_whitelist"] >= 80

    white = store.lookup_fingerprint(0x5336F2EF, 0x8985961B605C94DA)
    assert white and white["kind"] == "white"
    assert white["key"] == "960F955B69DF65A8"

    black = store.lookup_fingerprint(0x80A064BF, 0xA429EA3895438B53)
    assert black and black["kind"] == "black"
    assert black["name"] == "Trojan/Generic!89071036CEDE0CE9"

    fraud = store.lookup_domain("www.shuazuanle.cn")
    assert fraud and "huorong_fraud" in fraud["categories"]
    phish = store.lookup_domain_suffix("sub.qumaduo501.com")
    assert phish and "huorong_phising" in phish["categories"] and phish["match_type"] == "suffix"
    assert any(item["category"] == "shop" for item in store.classify_domain("jd.com"))
    assert store.is_trusted_domain("www.12321.cn")
    assert not store.is_trusted_domain("not-trusted-example.com")
    ip_hit = store.lookup_ip("103.224.212.222")
    assert ip_hit and ip_hit["memo"] == "反挖矿"
    assert store.lookup_ip("104.16.24.10") and store.lookup_ip("104.16.24.10")["memo"] == "反微软监视"
    drv = store.lookup_driver(filename="se64a.sys")
    assert drv and drv["sha256"].startswith("6cb51ae8")
    assert store.lookup_software("APP:cmd")
    assert store.lookup_software("cmd.exe")
    assert store.lookup_risk_software("PsExec")
    assert store.policies("wlst")
    assert store.policies("ipflt")


@pytestmark_intel
def test_url_library_merges_intel_pack() -> None:
    from dreamav.scan import url_library

    hit = url_library.lookup_domain("qumaduo501.com")
    assert hit is not None
    assert "huorong_phising" in (hit.get("categories") or [])
    # 搜索也能命中情报库域名
    results = url_library.search("qumaduo501", limit=10)
    assert any(item.get("domain") == "qumaduo501.com" for item in results)


@pytestmark_intel
def test_scan_engine_intel_fingerprint_short_circuit() -> None:
    from dreamav.scan.engine import ScanEngine
    from dreamav.scan.verdict import Verdict

    cfg = load_config()
    cfg.set("cache.enabled", False)
    engine = ScanEngine(cfg, engines=["hashes"])

    class FakeIntel:
        def __init__(self, kind: str) -> None:
            self.kind = kind

        def lookup_fingerprint(self, h1: int, h2: int):
            return {"kind": self.kind, "name": f"test-{self.kind}", "key": "0"}

        def status(self):
            return {"ok": True}

    data = b"plain text sample without PE header\n"
    engine.intel = FakeIntel("white")
    r_white = engine.scan_bytes(data, "sample.txt")
    assert r_white.verdict is Verdict.CLEAN
    assert any("情报库白名单指纹命中" in reason for reason in r_white.reasons)

    engine.intel = FakeIntel("black")
    r_black = engine.scan_bytes(data, "sample.txt")
    assert r_black.verdict is Verdict.MALICIOUS
    assert any("情报库黑名单指纹命中" in reason for reason in r_black.reasons)
    assert r_black.engines.get("intel_fingerprint") == 1.0

    # PE 头不走非 PE 流指纹分支
    pe_like = b"MZ" + b"\x00" * 100
    r_pe = engine.scan_bytes(pe_like, "fake.exe")
    assert not any("情报库" in reason for reason in r_pe.reasons)


@pytestmark_intel
def test_webapi_intel_status_and_lookup() -> None:
    from dreamav.gui_web.api import WebApi

    api = WebApi()
    status = api.intel_status()
    assert status["ok"] is True and status["available"] is True
    assert status["counts"]["fingerprint_white"] > 200_000
    hit = api.intel_lookup("domain", "qumaduo501.com")
    assert hit["ok"] is True and hit["hit"] and "huorong_phising" in hit["hit"]["categories"]
    trust = api.intel_lookup("trusted_domain", "www.12321.cn")
    assert trust["ok"] is True and trust["hit"]["trusted"] is True
    ip = api.intel_lookup("ip", "103.224.212.222")
    assert ip["ok"] is True and ip["hit"]["memo"] == "反挖矿"
    drv = api.intel_lookup("driver", filename="se64a.sys")
    assert drv["ok"] is True and drv["hit"]["sha256"].startswith("6cb51ae8")
    assert api.intel_lookup("unknown-kind", "x")["ok"] is False


def test_intel_store_missing_db_is_safe(tmp_path: Path) -> None:
    store = IntelStore(tmp_path / "missing.sqlite3")
    assert not store.available()
    assert store.lookup_fingerprint(1, 2) is None
    assert store.lookup_domain("example.com") is None
    assert store.lookup_ip("1.1.1.1") is None
    assert store.lookup_driver(filename="x.sys") is None
    assert store.lookup_software("cmd") is None
    assert store.status()["ok"] is False