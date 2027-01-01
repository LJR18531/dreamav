"""DreamAV 0.78.0 受信任根证书信任库只读巡检（cert_guard）回归测试。"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from dreamav.scan import cert_guard

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)


def _cert(subject: str, issuer: str | None = None, *, store: str = "LocalMachine",
          self_signed: bool | None = None, sig: str = "sha256RSA", key_size: int = 2048,
          not_before: str = "2020-01-01T00:00:00+00:00",
          not_after: str = "2040-01-01T00:00:00+00:00",
          friendly: str = "", thumbprint: str = "AABBCCDD") -> dict:
    issuer = subject if issuer is None else issuer
    return {
        "kind": "root_cert", "store": store, "subject": subject, "issuer": issuer,
        "thumbprint": thumbprint, "friendly_name": friendly,
        "signature_algorithm": sig, "key_size": key_size,
        "self_signed": self_signed, "not_before": not_before, "not_after": not_after,
    }


def test_known_public_ca_is_clean() -> None:
    for subject in (
        "CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation",
        "CN=DigiCert Global Root G2, O=DigiCert Inc",
        "CN=DST Root CA X3, O=Digital Signature Trust Co.",
        "CN=Go Daddy Class 2 Certification Authority, O=The Go Daddy Group, Inc.",
        "CN=Hellenic Academic and Research Institutions RootCA 2015, O=HARICA",
        "CN=OISTE WISeKey Global Root GB CA, O=WISeKey",
        "CN=GlobalSign Root CA, O=GlobalSign nv-sa",
    ):
        row = cert_guard.analyze_root_cert(_cert(subject), now=NOW)
        assert row["severity"] == "none", (subject, row["severity"], row["reasons"])
        assert row["risky"] is False


def test_mitm_root_is_high() -> None:
    for subject in (
        "CN=Yakit MITM Root CA, O=Yakit",
        "CN=PortSwigger CA, O=PortSwigger",
        "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST_FiddlerRoot",
        "CN=mitmproxy, O=mitmproxy",
        "CN=localhost",
    ):
        row = cert_guard.analyze_root_cert(_cert(subject, store="CurrentUser"), now=NOW)
        assert row["severity"] == "high", (subject, row["severity"])
        assert "root_cert_mitm" in row["issues"]


def test_machine_name_cn_is_high(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COMPUTERNAME", "LAPTOP-TEST123")
    row = cert_guard.analyze_root_cert(
        _cert("CN=LAPTOP-TEST123", store="CurrentUser"), now=NOW)
    assert row["severity"] == "high"
    assert "root_cert_mitm" in row["issues"]


def test_private_label_user_high_machine_medium() -> None:
    user = cert_guard.analyze_root_cert(
        _cert("CN=MyDriverTest", store="CurrentUser"), now=NOW)
    assert user["severity"] == "high"
    machine = cert_guard.analyze_root_cert(
        _cert("CN=MyDriverTest", store="LocalMachine"), now=NOW)
    assert machine["severity"] == "medium"
    game = cert_guard.analyze_root_cert(
        _cert("O=ETALIEN Game Booster CA", store="CurrentUser"), now=NOW)
    assert game["severity"] == "high"


def test_inspection_vendor_is_low() -> None:
    for subject in (
        "CN=Kaspersky Anti-Virus Personal Root Certificate, O=Kaspersky Lab",
        "CN=ESET SSL Filter CA, O=ESET",
        "CN=Bitdefender SSL Inspection CA, O=Bitdefender",
        "CN=Zscaler Root CA, O=Zscaler Inc.",
    ):
        row = cert_guard.analyze_root_cert(_cert(subject, store="CurrentUser"), now=NOW)
        assert row["severity"] == "low", (subject, row["severity"])
        assert "root_cert_tls_inspection" in row["issues"]


def test_distrusted_ca_is_medium() -> None:
    row = cert_guard.analyze_root_cert(
        _cert("CN=WoSign CA Free SSL Certificate G2, O=WoSign CA Limited"), now=NOW)
    assert row["severity"] == "medium"
    assert "root_cert_distrusted_ca" in row["issues"]


def test_unknown_self_signed_is_medium() -> None:
    user = cert_guard.analyze_root_cert(
        _cert("CN=Contoso Unknown Root, O=Contoso Org", store="CurrentUser"), now=NOW)
    assert user["severity"] == "medium"
    machine = cert_guard.analyze_root_cert(
        _cert("CN=Contoso Unknown Root, O=Contoso Org", store="LocalMachine"), now=NOW)
    assert machine["severity"] == "medium"


def test_sha1_and_weak_key_are_medium() -> None:
    sha1 = cert_guard.analyze_root_cert(
        _cert("CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation",
              sig="sha1RSA"), now=NOW)
    assert sha1["severity"] == "medium"
    assert "root_cert_sha1" in sha1["issues"]
    weak = cert_guard.analyze_root_cert(
        _cert("CN=DigiCert Global Root G2, O=DigiCert Inc", key_size=1024), now=NOW)
    assert weak["severity"] == "medium"
    assert "root_cert_weak_key" in weak["issues"]


def test_expired_low_and_not_yet_valid_medium() -> None:
    expired = cert_guard.analyze_root_cert(
        _cert("CN=DigiCert Global Root G2, O=DigiCert Inc",
              not_after="2020-01-01T00:00:00+00:00"), now=NOW)
    assert expired["severity"] == "low"
    assert "root_cert_expired" in expired["issues"]
    future = cert_guard.analyze_root_cert(
        _cert("CN=DigiCert Global Root G2, O=DigiCert Inc",
              not_before="2030-01-01T00:00:00+00:00"), now=NOW)
    assert future["severity"] == "medium"
    assert "root_cert_not_yet_valid" in future["issues"]


def test_not_self_signed_root_is_low() -> None:
    row = cert_guard.analyze_root_cert(
        _cert("CN=DigiCert Global Root G2, O=DigiCert Inc",
              issuer="CN=Other Root, O=Other", self_signed=False), now=NOW)
    assert row["severity"] == "low"
    assert "root_cert_not_self_signed" in row["issues"]


def test_empty_and_unknown_kind_invalid() -> None:
    empty = cert_guard.analyze_root_cert(
        {"kind": "root_cert", "store": "LocalMachine", "subject": "", "issuer": "", "thumbprint": ""},
        now=NOW)
    assert empty["severity"] == "invalid"
    unknown = cert_guard.analyze_cert_record({"kind": "mystery", "name": "x"}, now=NOW)
    assert unknown["severity"] == "invalid"
    with pytest.raises(TypeError):
        cert_guard.analyze_root_cert("not a dict")


def test_audit_offline_counts_and_sort() -> None:
    records = [
        _cert("CN=Yakit MITM Root CA, O=Yakit", store="CurrentUser", thumbprint="T1"),
        _cert("CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation", thumbprint="T2"),
        _cert("CN=Kaspersky Anti-Virus Personal Root Certificate, O=Kaspersky Lab",
              store="CurrentUser", thumbprint="T3"),
        _cert("CN=Contoso Unknown Root, O=Nobody", store="CurrentUser", thumbprint="T4"),
    ]
    data = cert_guard.audit_root_certs(records, now=NOW)
    assert data["ok"] is True
    assert data["total"] == 4
    assert data["risky_count"] == 2  # high MITM + medium unknown
    assert data["clean_count"] == 1
    assert data["machine_count"] == 1
    assert data["user_count"] == 3
    # 默认不含 none，按严重度排序，high 在前
    assert data["items"][0]["severity"] == "high"
    assert all(item["severity"] != "none" for item in data["items"])
    full = cert_guard.audit_root_certs(records, include_clean=True, now=NOW)
    assert full["total"] == 4
    assert len(full["items"]) == 4


def test_audit_limit_and_bad_limit() -> None:
    records = [_cert(f"CN=Unknown Root {i}, O=Nobody", thumbprint=f"T{i}") for i in range(5)]
    data = cert_guard.audit_root_certs(records, limit=2, now=NOW)
    assert len(data["items"]) == 2
    assert data["truncated"] is True
    bad = cert_guard.audit_root_certs(records, limit="oops", now=NOW)
    assert bad["ok"] is True


def test_parse_enumerator_output() -> None:
    import json
    payload = {"ok": True, "roots": [
        {"Store": "CurrentUser", "Subject": "CN=Yakit MITM Root CA", "Issuer": "CN=Yakit MITM Root CA",
         "Thumbprint": "ABC", "SelfSigned": True, "SignatureAlgorithm": "sha256RSA", "KeySize": 2048,
         "NotBefore": "2020-01-01T00:00:00+00:00", "NotAfter": "2040-01-01T00:00:00+00:00"},
    ]}
    records = cert_guard.parse_cert_enumerator_output(json.dumps(payload))
    assert len(records) == 1
    assert records[0]["store"] == "CurrentUser"
    assert records[0]["self_signed"] is True
    # 单元素数组被折叠为对象也要兼容
    collapsed = {"ok": True, "roots": payload["roots"][0]}
    assert len(cert_guard.parse_cert_enumerator_output(json.dumps(collapsed))) == 1
    with pytest.raises(RuntimeError):
        cert_guard.parse_cert_enumerator_output(json.dumps({"ok": False, "error": "boom"}))
    with pytest.raises(RuntimeError):
        cert_guard.parse_cert_enumerator_output("not json")
    with pytest.raises(RuntimeError):
        cert_guard.parse_cert_enumerator_output("")


@pytest.mark.skipif(os.name != "nt", reason="仅 Windows 实机枚举根证书")
def test_real_machine_audit() -> None:
    data = cert_guard.audit_root_certs(limit=500)
    assert data["ok"] is True
    assert data["total"] > 0
    assert data["machine_count"] + data["user_count"] == data["total"]
    for item in data["items"]:
        assert item["severity"] in ("critical", "high", "medium", "low", "invalid")