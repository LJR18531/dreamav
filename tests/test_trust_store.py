"""Trust library: persistence, content binding, legacy hash sync."""
from __future__ import annotations

import hashlib
from pathlib import Path

from dreamav.trust.store import TrustStore, sha256_file


def test_trust_store_persists_and_syncs_legacy(tmp_path: Path) -> None:
    store_path = tmp_path / "trust.json"
    legacy = tmp_path / "hash_whitelist.txt"
    store = TrustStore(store_path, legacy)
    digest = "a" * 64
    entry, error = store.add_hash(digest, path=r"C:\Windows\System32\notepad.exe",
                                  size=12, note="test")
    assert entry is not None, error
    assert store.is_trusted_hash(digest)
    assert legacy.exists() and digest in legacy.read_text(encoding="utf-8")

    again = TrustStore(store_path, legacy)
    assert again.is_trusted_hash(digest)
    assert again.get(digest).path.endswith("notepad.exe")
    # exact path trust is bound to the stored digest
    assert again.is_trusted_path(r"C:\Windows\System32\notepad.exe", digest)
    assert not again.is_trusted_path(r"C:\Windows\System32\notepad.exe", "b" * 64)
    assert again.describe()["count"] == 1


def test_trust_store_add_file_and_remove(tmp_path: Path) -> None:
    file = tmp_path / "trusted.bin"
    payload = b"trusted content"
    file.write_bytes(payload)
    store = TrustStore(tmp_path / "trust.json", tmp_path / "legacy.txt")
    entry, error = store.add_file(file, source="user")
    assert entry is not None, error
    assert entry.sha256 == hashlib.sha256(payload).hexdigest()
    assert entry.path == str(file)
    assert store.is_trusted_path(file, sha256_file(file))
    ok, error = store.remove_hash(entry.sha256)
    assert ok, error
    assert not store.is_trusted_hash(entry.sha256)


def test_trust_store_imports_legacy_and_rejects_invalid(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.txt"
    legacy.write_text("# legacy\n" + "c" * 64 + "\n", encoding="utf-8")
    store = TrustStore(tmp_path / "trust.json", legacy)
    # 构造时已经自动导入；再次导入是幂等的。
    assert store.is_trusted_hash("c" * 64)
    assert store.import_legacy() == 0
    bad, error = store.add_hash("not-a-hash")
    assert bad is None and "格式" in error


def test_trust_entries_api_uses_store(tmp_path: Path, monkeypatch) -> None:
    import dreamav.trust.store as store_module
    from dreamav.gui_web.api import WebApi

    data_dir = tmp_path / "data"
    models = tmp_path / "models"
    monkeypatch.setattr(store_module, "DATA_DIR", data_dir)
    monkeypatch.setattr(store_module, "MODELS_DIR", models)
    api = WebApi()
    assert api.trust_entries()["ok"] is True
    assert api.trust_entries()["count"] == 0
