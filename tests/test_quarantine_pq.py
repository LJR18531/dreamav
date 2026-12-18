"""后量子隔离区测试（混合 KEM / DPAPI / 旧格式迁移）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dreamav.crypto.pq import dpapi_available
from dreamav.scan.quarantine import Quarantine

pytestmark = pytest.mark.skipif(not dpapi_available(), reason="需要 Windows DPAPI")


def _sample(tmp_path: Path) -> tuple[Path, bytes]:
    path = tmp_path / "sample.exe"
    data = b"MZ" + bytes(range(64)) * 2
    path.write_bytes(data)
    return path, data


def test_pq_quarantine_roundtrip(tmp_path: Path) -> None:
    src, data = _sample(tmp_path)
    root = tmp_path / "q"
    vault = Quarantine(root, pq=True)
    entry = vault.add(src, "a" * 64, "malicious", 0.99, ["测试"])
    assert entry.version == 2
    assert entry.encryption.startswith("x25519+mlkem768")
    blob = root / ("a" * 64 + ".quar")
    assert blob.is_file()
    assert blob.read_bytes() != data
    assert vault.read_bytes("a" * 64) == data
    restored = vault.restore("a" * 64, tmp_path / "restored.exe")
    assert restored.read_bytes() == data
    meta = json.loads((root / ("a" * 64 + ".json")).read_text(encoding="utf-8"))
    assert meta["aad_header"]["content_sha256"]
    assert meta["envelope"]["scheme"].startswith("x25519+mlkem768")
    assert meta["content_sha256"] == __import__("hashlib").sha256(data).hexdigest()


def test_pq_vault_private_key_is_dpapi_wrapped(tmp_path: Path) -> None:
    src, _data = _sample(tmp_path)
    root = tmp_path / "q"
    Quarantine(root, pq=True).add(src, "b" * 64, "malicious", 0.9, [])
    vault = json.loads((root / "pq_vault.json").read_text(encoding="utf-8"))
    assert vault["version"] == 1
    assert vault["hybrid"]["x25519_public"]
    assert vault["hybrid"]["x25519_private_dpapi"] != vault["hybrid"]["x25519_public"]
    assert "mlkem_private_dpapi" in vault["hybrid"]
    # 公钥 1184 字节，私钥密文不应等于明文私钥长度
    assert len(__import__("base64").b64decode(vault["hybrid"]["mlkem_public"])) == 1184


def test_migrate_legacy_xor_entry_to_pq(tmp_path: Path) -> None:
    src, data = _sample(tmp_path)
    root = tmp_path / "q"
    legacy = Quarantine(root, pq=False)
    entry = legacy.add(src, "c" * 64, "suspicious", 0.5, ["旧格式"])
    assert entry.version == 1
    fresh = Quarantine(root, pq=True)
    report = fresh.migrate_pq()
    assert report["migrated"] == 1
    meta = json.loads((root / ("c" * 64 + ".json")).read_text(encoding="utf-8"))
    assert meta["version"] == 2
    assert fresh.read_bytes("c" * 64) == data
    assert fresh.list_entries()[0]["version"] == 2
    assert (root / "pq_vault.json").is_file()
