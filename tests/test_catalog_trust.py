"""Windows Catalog 签名校验与 Guard 信任上下文接入。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.guard import context
from dreamav.guard import trust as trust_mod
from dreamav.trust import catalog

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Catalog API only")


def _system_file() -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    for name in ("notepad.exe", "cmd.exe", "kernel32.dll"):
        path = os.path.join(root, "System32", name)
        if os.path.isfile(path):
            return path
    pytest.skip("找不到系统目录测试文件")


def test_verify_catalog_real_system_file():
    path = _system_file()
    result = catalog.verify_catalog(path)
    assert result["verified"] is True
    assert result["ok"] is True
    assert result["hr"] == 0
    assert "catroot" in result["catalog"].lower()
    assert result["hash_algorithm"] in ("SHA256", "sha1")
    assert result["member_tag"]


def test_verify_catalog_unsigned_file_negative(tmp_path: Path):
    sample = tmp_path / "unsigned.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 256)
    result = catalog.verify_catalog(str(sample))
    assert result["verified"] is False
    assert result["catalog"] == ""


def test_verify_file_trust_unified_embedded_then_catalog(tmp_path: Path):
    system = catalog.verify_file_trust(_system_file())
    assert system["verified"] is True
    assert system["kind"] in ("catalog", "embedded")
    sample = tmp_path / "plain.exe"
    sample.write_bytes(b"not signed at all")
    plain = catalog.verify_file_trust(str(sample))
    assert plain["verified"] is False


def test_context_assess_prefers_catalog_verification(tmp_path: Path, monkeypatch):
    sample = tmp_path / "vendor-tool.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 128)
    context._SIGNATURE_CACHE.clear()
    monkeypatch.setattr(context, "verify_embedded", lambda _p: context.TRUST_E_NOSIGNATURE)
    monkeypatch.setattr(catalog, "verify_catalog", lambda _p: {
        "verified": True, "catalog": r"C:\Windows\System32\CatRoot\test.cat",
        "hash_algorithm": "SHA256", "hr": 0,
    })
    info = context.assess(str(sample))
    assert info.signed == "trusted"
    assert info.signature_kind == "catalog"
    assert info.catalog_path.endswith("test.cat")
    assert "Catalog 签名可验证" in info.reasons
    data = info.to_dict()
    assert data["signature_kind"] == "catalog"
    assert data["catalog_path"].endswith("test.cat")


def test_trust_evaluate_accepts_catalog_signed_third_party(tmp_path: Path, monkeypatch):
    sample = tmp_path / "signed-driver-helper.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 128)
    trust_mod._CACHE.clear()
    monkeypatch.setattr(trust_mod, "is_user_writable", lambda _p: False)
    monkeypatch.setattr(trust_mod, "verify_embedded", lambda _p: trust_mod.TRUST_E_NOSIGNATURE)
    monkeypatch.setattr(catalog, "verify_catalog", lambda _p: {
        "verified": True, "catalog": r"C:\Windows\System32\CatRoot\vendor.cat",
        "hr": 0,
    })
    info = trust_mod.evaluate(str(sample))
    assert info.level == trust_mod.LEVEL_PUBLISHER
    assert info.signature == "catalog"
    assert info.trusted is True


def test_context_live_system_file_is_catalog_trusted():
    path = _system_file()
    context._SIGNATURE_CACHE.clear()
    info = context.assess(path)
    assert info.signed in ("trusted", "system")
    if info.signature_kind:
        assert info.signature_kind in ("embedded", "catalog")
    if info.signed == "trusted":
        assert info.signature_kind in ("embedded", "catalog")
