"""可信签名名单：完整组织名等值匹配 + 链校验门槛。"""
from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from dreamav.scan import trusted_signers as ts


def test_library_size_target() -> None:
    """用户要求白签名库 3000+ 条目；同时保留真实基础主体计数口径。"""
    assert len(ts.TRUSTED_ORGS) >= 6000
    assert len(ts._BASE_ORGS) >= 450
    assert ts.cache_stats()["base_organizations"] == len(ts._BASE_ORGS)


def test_expanded_publishers_match_exact_org_values() -> None:
    subjects = [
        "C=US, O=Valve Corporation, CN=Valve Corporation",
        "C=CZ, O=JetBrains s.r.o., CN=JetBrains s.r.o.",
        "C=US, O=Zoom Video Communications, Inc., CN=Zoom Video Communications, Inc.",
        "C=US, O=GitHub, Inc., CN=GitHub, Inc.",
        "C=CN, O=腾讯科技（深圳）有限公司, CN=腾讯科技（深圳）有限公司",
        "C=CN, O=北京火绒网络科技有限公司, CN=北京火绒网络科技有限公司",
        "C=CN, O=Galaxy Edge Limited, CN=Galaxy Edge Limited",
        "C=AU, O=Blackmagic Design Pty Ltd, CN=Blackmagic Design Pty Ltd",
        "C=FI, O=The Qt Company Oy, CN=The Qt Company Oy",
        "C=CN, O=Guangzhou Kugou Technology Co., Ltd., CN=Guangzhou Kugou Technology Co., Ltd.",
        "C=CN, O=高途教育科技集团有限公司, CN=高途教育科技集团有限公司",
        "C=US, O=GitHub, CN=GitHub",
        "C=SG, O=BRIGHT ZENITH PRIVATE LIMITED, CN=BRIGHT ZENITH PRIVATE LIMITED",
        "C=US, O=Valve, CN=Valve",
        "C=IT, O=Arduino SA, CN=Arduino SA",
        "C=CH, O=Acronis International GmbH, CN=Acronis International GmbH",
        "C=CN, O=武汉初心科技有限公司, CN=武汉初心科技有限公司",
        "C=US, O=Ollama Inc., CN=Ollama Inc.",
    ]
    for subject in subjects:
        assert ts.publisher_match(subject), subject


def test_huorong_english_org_with_comma_in_name() -> None:
    subject = "C=CN, O=Beijing Huorong Network Technology Co., Ltd., CN=北京火绒网络科技有限公司"
    assert ts.publisher_match(subject)


def test_substring_impostor_is_rejected() -> None:
    for subject in (
        "C=CN, O=Evil Microsoft Fan Club",
        "C=CN, O=Microsoft Corporation Evil",
        "C=CN, O=Not Microsoft",
        "C=CN, O=Google LLC Fake",
        "C=CN, O=Yugoslav Loaded Embarrassed",
    ):
        assert ts.publisher_match(subject) == "", subject


def test_organization_match_for_company_names() -> None:
    assert ts.organization_match("Microsoft Corporation")
    assert ts.organization_match("Oracle America, Inc.")
    assert ts.organization_match("ALIBABA (CHINA) NETWORK TECHNOLOGY CO.,LTD.")
    assert ts.organization_match("Evil Microsoft Fan Club") == ""


def test_extra_publishers_from_config() -> None:
    subject = "C=CN, O=Example Software Co., Ltd."
    assert ts.publisher_match(subject) == ""
    assert ts.publisher_match(subject, extra=("Example Software Co., Ltd.",))


def test_signature_trusted_requires_real_file() -> None:
    subject = "C=US, O=Microsoft Corporation, CN=Microsoft Corporation"
    assert ts.signature_trusted("<memory>", subject) is False
    assert ts.signature_trusted("", subject) is False
    assert ts.signature_trusted("C:/definitely/not/here.exe", subject) is False
    # 名字不在名单里时，连链校验都不该触发
    assert ts.signature_trusted("C:/definitely/not/here.exe", "O=Evil Corp") is False


def test_chain_verification_is_cached(tmp_path, monkeypatch) -> None:
    file = tmp_path / "signed.exe"
    file.write_bytes(b"MZ" + b"\x00" * 32)
    calls: list[str] = []

    def fake_verify(path: str) -> int:
        calls.append(path)
        return 0

    monkeypatch.setattr("dreamav.guard.context.verify_embedded", fake_verify)
    ts._CHAIN_CACHE.clear()
    first = ts._chain_ok(str(file))
    second = ts._chain_ok(str(file))
    assert first is True and second is True
    assert len(calls) == 1, "同一路径/大小/mtime 不应重复做链校验"


def test_chain_failure_is_not_trusted(tmp_path, monkeypatch) -> None:
    file = tmp_path / "bad.exe"
    file.write_bytes(b"MZ")
    monkeypatch.setattr("dreamav.guard.context.verify_embedded",
                        lambda path: 0x800B0100)  # TRUST_E_NOSIGNATURE
    ts._CHAIN_CACHE.clear()
    assert ts._chain_ok(str(file)) is False


def test_signature_trusted_accepts_named_file_with_valid_chain(tmp_path, monkeypatch) -> None:
    file = tmp_path / "ok.exe"
    file.write_bytes(b"MZ")
    monkeypatch.setattr("dreamav.guard.context.verify_embedded", lambda path: 0)
    ts._CHAIN_CACHE.clear()
    subject = "C=US, O=Valve Corporation, CN=Valve Corporation"
    assert ts.signature_trusted(str(file), subject) is True


def test_system_catalog_signature_is_trusted() -> None:
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        "System32", "cmd.exe")
    if not os.path.isfile(path) or not ts._catalog_ok(path):
        pytest.skip("当前系统没有可用的 catalog 样本")
    assert ts.signature_trusted(path, "") is True


def test_catalog_outside_systemroot_is_not_trusted(tmp_path, monkeypatch) -> None:
    file = tmp_path / "third-party.exe"
    file.write_bytes(b"MZ")
    monkeypatch.setattr(ts, "_catalog_ok", lambda path: True)
    assert ts.signature_trusted(str(file), "") is False


def test_catalog_failure_is_not_trusted(monkeypatch) -> None:
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        "System32", "cmd.exe")
    monkeypatch.setattr(ts, "_catalog_ok", lambda item: False)
    monkeypatch.setattr(ts, "_chain_ok", lambda item: False)
    assert ts.signature_trusted(path, "") is False


def test_disk_cache_survives_process_restart(tmp_path, monkeypatch) -> None:
    file = tmp_path / "persist.exe"
    file.write_bytes(b"MZ")
    cache_file = tmp_path / "signature_cache.json"
    calls: list[str] = []

    def fake_verify(path: str) -> int:
        calls.append(path)
        return 0

    monkeypatch.setattr("dreamav.guard.context.verify_embedded", fake_verify)
    ts._reset_disk_cache(path=cache_file)
    ts._CHAIN_CACHE.clear()
    try:
        assert ts._chain_ok(str(file)) is True
        assert len(calls) == 1
        ts._flush_disk_cache()

        # 模拟进程重启：内存清空，但磁盘缓存还在
        ts._CHAIN_CACHE.clear()
        ts._DISK_CACHE.clear()
        ts._DISK_LOADED = False
        ts._DISK_NAMESPACE = ""
        calls.clear()
        assert ts._chain_ok(str(file)) is True
        assert calls == [], "第二次应从磁盘缓存命中，不再调用 WinVerifyTrust"
    finally:
        ts._reset_disk_cache()
        ts._CHAIN_CACHE.clear()


def test_cache_stats_reports_orgs_and_cache() -> None:
    stats = ts.cache_stats()
    assert stats["organizations"] >= 200
    assert stats["cache_file"].endswith("signature_cache.json")
    assert stats["cache_ttl_hours"] > 0


def test_trust_report_with_mocked_signature(tmp_path, monkeypatch) -> None:
    file = tmp_path / "vendor.exe"
    file.write_bytes(b"MZ")
    monkeypatch.setattr(
        "dreamav.scan.authstream.verify_authenticode_file",
        lambda path: SimpleNamespace(
            status="ok",
            signer_subject="C=US, O=Valve Corporation, CN=Valve Corporation",
        ),
    )
    monkeypatch.setattr(ts, "_chain_ok", lambda path: True)
    monkeypatch.setattr(ts, "_catalog_ok", lambda path: False)
    report = ts.trust_report(str(file))
    assert report["exists"] is True
    assert report["signature_status"] == "ok"
    assert report["matched_org"] == "Valve Corporation"
    assert report["embedded_ok"] is True
    assert report["trusted"] is True
    assert report["cache"]["organizations"] >= 200


def test_trust_report_missing_file(tmp_path) -> None:
    report = ts.trust_report(str(tmp_path / "nope.exe"))
    assert report["exists"] is False
    assert report["trusted"] is False
