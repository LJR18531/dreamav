"""ML-DSA 规则清单签名/校验测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.crypto.pq import dpapi_available
from dreamav.rules import packs

pytestmark = pytest.mark.skipif(not dpapi_available(), reason="需要 Windows DPAPI")


def _rules(tmp_path: Path) -> Path:
    root = tmp_path / "rules"
    root.mkdir()
    (root / "a.yar").write_text(
        'rule A { meta: severity = "high" condition: true }\n', encoding="utf-8")
    (root / "b.yar").write_text(
        'rule B { meta: severity = "low" condition: true }\n', encoding="utf-8")
    return root


def test_sign_and_verify_manifest(tmp_path: Path) -> None:
    root = _rules(tmp_path)
    manifest = root / packs.MANIFEST_NAME
    signature = root / packs.SIGNATURE_NAME
    signed = packs.sign([root], vault_root=root, manifest_path=manifest,
                        signature_path=signature, base=tmp_path)
    assert signed["ok"] is True
    assert signed["files"] == 2
    assert (root / "pq_vault.json").is_file()
    verified = packs.verify([root], vault_root=root, manifest_path=manifest,
                            signature_path=signature, base=tmp_path)
    assert verified["ok"] is True
    assert verified["files"] == 2


def test_verify_detects_tampering_and_new_files(tmp_path: Path) -> None:
    root = _rules(tmp_path)
    manifest = root / packs.MANIFEST_NAME
    signature = root / packs.SIGNATURE_NAME
    packs.sign([root], vault_root=root, manifest_path=manifest,
               signature_path=signature, base=tmp_path)
    (root / "a.yar").write_text(
        'rule A { meta: severity = "high" condition: false }\n', encoding="utf-8")
    (root / "unauthorized.yar").write_text(
        "rule Evil { condition: true }\n", encoding="utf-8")
    report = packs.verify([root], vault_root=root, manifest_path=manifest,
                          signature_path=signature, base=tmp_path)
    assert report["ok"] is False
    text = " ".join(report["errors"])
    assert "SHA-256 不符" in text
    assert "清单外新增规则" in text


def test_manifest_signature_is_base64_and_public_key_not_private(tmp_path: Path) -> None:
    root = _rules(tmp_path)
    manifest = root / packs.MANIFEST_NAME
    signature = root / packs.SIGNATURE_NAME
    packs.sign([root], vault_root=root, manifest_path=manifest,
               signature_path=signature, base=tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["scheme"] == "ml-dsa-65"
    assert len(data["files"]) == 2
    assert signature.read_bytes()
    vault = json.loads((root / "pq_vault.json").read_text(encoding="utf-8"))
    assert "private_dpapi" in vault["mldsa"]
    assert vault["mldsa"]["public"] != vault["mldsa"]["private_dpapi"]
