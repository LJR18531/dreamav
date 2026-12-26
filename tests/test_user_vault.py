"""独立用户保险库：Rust AEAD 后端 + Python 配额/清单/锁定契约。不加载驱动。"""
from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from dreamav.user_vault import UserVault, VaultError, _default_backend

pytestmark = pytest.mark.skipif(not _default_backend().is_file(),
                                reason="Rust vaultctl release backend is not built")
PASS = "correct horse battery staple"
PASS2 = "another long vault passphrase"


def _vault(tmp_path: Path, **kwargs: object) -> UserVault:
    vault = UserVault(tmp_path / "vault")
    vault.initialize(PASS, **kwargs)  # type: ignore[arg-type]
    vault.unlock(PASS)
    return vault


def _source(tmp_path: Path, name: str, data: bytes) -> Path:
    folder = tmp_path / "src"
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_bytes(data)
    return path


def _all_bytes(root: Path) -> bytes:
    chunks = []
    for path in root.rglob("*"):
        if path.is_file():
            chunks.append(path.read_bytes())
    return b"\n".join(chunks)


def test_initialize_locked_wrong_password_and_no_plaintext_at_rest(tmp_path: Path) -> None:
    vault = UserVault(tmp_path / "vault")
    state = vault.initialize(PASS)
    assert state["initialized"] and state["unlocked"] is False
    assert PASS not in (tmp_path / "vault" / "manifest.json").read_text(encoding="utf-8")
    for call in (vault.list_items, lambda: vault.extract("itm-0000000000000000", tmp_path / "x"),
                 lambda: vault.remove("itm-0000000000000000"),
                 lambda: vault.add_file(_source(tmp_path, "locked.txt", b"locked"))):
        with pytest.raises(VaultError, match="锁定|不存在"):
            call()
    with pytest.raises(VaultError):
        vault.unlock("wrong passphrase 123")
    assert vault.status()["unlocked"] is False
    assert vault.unlock(PASS)["unlocked"] is True

    marker = b"TOP-SECRET-DOCUMENT-CONTENT-4f6d08"
    src = _source(tmp_path, "Passport 私密扫描件.txt", marker)
    added = vault.add_file(src)
    assert added["ok"] and added["item"]["size"] == len(marker)
    assert src.read_bytes() == marker  # 复制加密，不移动/删除原件
    on_disk = _all_bytes(tmp_path / "vault")
    for forbidden in (marker, "Passport".encode(), "私密扫描件".encode("utf-8"),
                      str(src).encode("utf-8"), PASS.encode()):
        assert forbidden not in on_disk
    manifest = json.loads((tmp_path / "vault" / "manifest.json").read_text(encoding="utf-8"))
    assert "source_path" not in manifest["items"][0] and "name" not in manifest["items"][0]
    names = sorted(path.name for path in (tmp_path / "vault" / "items").iterdir())
    assert len(names) == 2 and all(".dvlt" in name for name in names)


def test_empty_binary_and_multichunk_roundtrip_survives_relock(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    payloads = {
        "empty.bin": b"",
        "tiny.bin": bytes(range(256)),
        "multi.bin": bytes((index * 37 + 11) % 251 for index in range(2 * 1024 * 1024 + 123)),
    }
    sources = {name: _source(tmp_path, name, data) for name, data in payloads.items()}
    for src in sources.values():
        assert vault.add_file(src)["ok"]
    listed = vault.list_items()
    assert {item["name"] for item in listed} == set(payloads)
    for item in listed:
        data = payloads[item["name"]]
        assert item["size"] == len(data) and item["sha256"] == hashlib.sha256(data).hexdigest()
    vault.lock()
    assert vault.status()["unlocked"] is False
    vault.unlock(PASS)
    for index, item in enumerate(vault.list_items()):
        dest = tmp_path / "restored" / f"out-{index}.bin"
        dest.parent.mkdir(exist_ok=True)
        result = vault.extract(item["id"], dest)
        assert dest.read_bytes() == payloads[item["name"]]
        assert result["sha256"] == item["sha256"]
        # 不覆盖已有文件
        dest.write_bytes(b"sentinel")
        with pytest.raises(VaultError, match="已存在"):
            vault.extract(item["id"], dest)
        assert dest.read_bytes() == b"sentinel"
    manifest = json.loads((tmp_path / "vault" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["used_bytes"] == sum(
        item["content_bytes"] + item["meta_bytes"] for item in manifest["items"])
    assert manifest["used_bytes"] > sum(len(data) for data in payloads.values())


def test_tamper_truncation_cross_item_substitution_and_aad_binding(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    one = _source(tmp_path, "one.dat", b"A" * 3000)
    two = _source(tmp_path, "two.dat", b"B" * 1700)
    a = vault.add_file(one)["item"]
    b = vault.add_file(two)["item"]
    items = tmp_path / "vault" / "items"
    a_content = items / f"{a['item_id']}.dvlt"
    b_content = items / f"{b['item_id']}.dvlt"
    original_a = a_content.read_bytes()
    original_b = b_content.read_bytes()

    def must_fail(destination: Path) -> None:
        with pytest.raises(VaultError):
            vault.extract(a["item_id"], destination)
        assert not destination.exists()
        assert not list(destination.parent.glob(".dreamav-extract-*.tmp"))

    try:
        # 密文内容篡改
        bad = bytearray(original_a)
        bad[len(bad) // 2] ^= 0x40
        a_content.write_bytes(bytes(bad))
        must_fail(tmp_path / "bad-cipher.bin")
        # 尾部截断：最后一字节属于认证终点
        a_content.write_bytes(original_a[:-1])
        must_fail(tmp_path / "truncated.bin")
        # 跨条目替换：不同 AAD/条目密钥必须拒绝
        a_content.write_bytes(original_b)
        must_fail(tmp_path / "swapped.bin")
        a_content.write_bytes(original_a)
    finally:
        a_content.write_bytes(original_a)
        b_content.write_bytes(original_b)
    # 恢复后依然可以提取，证明失败路径没有修改有效条目
    out = tmp_path / "ok.bin"
    assert vault.extract(a["item_id"], out)["size"] == 3000
    assert out.read_bytes() == b"A" * 3000


def test_quota_item_limit_cleanup_and_concurrent_adds(tmp_path: Path) -> None:
    vault = _vault(tmp_path, capacity_bytes=64 * 1024, max_file_bytes=32 * 1024, max_items=2)
    small = _source(tmp_path, "small-1.bin", b"x" * 10_000)
    too_big = _source(tmp_path, "too-big.bin", b"x" * 40_000)
    with pytest.raises(VaultError, match="单文件上限"):
        vault.add_file(too_big)
    assert vault.status()["item_count"] == 0
    assert not list((tmp_path / "vault" / "items").iterdir())
    assert vault.add_file(small)["ok"]
    second = _source(tmp_path, "small-2.bin", b"y" * 10_000)
    assert vault.add_file(second)["ok"]
    with pytest.raises(VaultError, match="条目数"):
        vault.add_file(_source(tmp_path, "third.bin", b"z" * 100))
    # 缩容不能低于已用密文，扩容立即反映在状态。
    used = vault.status()["used_bytes"]
    with pytest.raises(VaultError, match="小于当前"):
        vault.set_quota(capacity_bytes=used - 1)
    expanded = vault.set_quota(capacity_bytes=128 * 1024, max_file_bytes=64 * 1024)
    assert expanded["capacity_bytes"] == 128 * 1024 and expanded["max_file_bytes"] == 64 * 1024

    # 两个线程同时争最后一个条目名额：进程内锁保证不超卖。
    vault2 = _vault(tmp_path / "concurrent", capacity_bytes=64 * 1024,
                    max_file_bytes=32 * 1024, max_items=1)
    srcs = [_source(tmp_path, f"race-{i}.bin", b"r" * 4096) for i in range(2)]
    outcomes: list[bool] = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(vault2.add_file, src) for src in srcs]
        for future in futures:
            try:
                future.result()
                outcomes.append(True)
            except VaultError:
                outcomes.append(False)
    assert outcomes.count(True) == 1
    manifest = json.loads((tmp_path / "concurrent" / "vault" / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["items"]) == 1
    assert manifest["used_bytes"] == (
        manifest["items"][0]["content_bytes"] + manifest["items"][0]["meta_bytes"])
    assert len(list((tmp_path / "concurrent" / "vault" / "items").iterdir())) == 2


def test_add_failure_removes_temporary_and_published_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = _vault(tmp_path)
    src = _source(tmp_path, "atomic.bin", b"atomic data" * 128)
    original_write = vault._write_manifest

    def fail_on_item(manifest: dict) -> None:
        if manifest.get("items"):
            raise OSError("simulated manifest write failure")
        original_write(manifest)

    monkeypatch.setattr(vault, "_write_manifest", fail_on_item)
    with pytest.raises(OSError, match="simulated"):
        vault.add_file(src)
    assert not list((tmp_path / "vault" / "items").iterdir())
    assert vault.status()["item_count"] == 0 and vault.status()["used_bytes"] == 0
    monkeypatch.setattr(vault, "_write_manifest", original_write)

    def fail_meta(*_args: object, **_kwargs: object) -> None:
        raise VaultError("simulated metadata failure")

    monkeypatch.setattr(vault, "_seal_bytes", fail_meta)
    with pytest.raises(VaultError, match="simulated metadata"):
        vault.add_file(src)
    assert not list((tmp_path / "vault" / "items").iterdir())
    monkeypatch.undo()
    assert vault.add_file(src)["ok"]
    out = tmp_path / "atomic-out.bin"
    vault.extract(vault.list_items()[0]["id"], out)
    assert out.read_bytes() == src.read_bytes()


def test_remove_updates_quota_and_delete_does_not_touch_other_item(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    one = vault.add_file(_source(tmp_path, "keep.txt", b"keep me"))["item"]
    two = vault.add_file(_source(tmp_path, "remove.txt", b"remove me"))["item"]
    before = vault.status()["used_bytes"]
    result = vault.remove(two["item_id"])
    assert result["ok"] and result["removed"] == two["item_id"]
    after = vault.status()
    assert after["used_bytes"] == before - two["content_bytes"] - two["meta_bytes"]
    assert [item["id"] for item in vault.list_items()] == [one["item_id"]]
    with pytest.raises(VaultError, match="不存在"):
        vault.extract(two["item_id"], tmp_path / "removed-out.txt")
    with pytest.raises(VaultError, match="不存在"):
        vault.remove(two["item_id"])
    out = tmp_path / "kept-out.txt"
    vault.extract(one["item_id"], out)
    assert out.read_bytes() == b"keep me"


def test_change_passphrase_keeps_items_and_old_password_fails(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    item = vault.add_file(_source(tmp_path, "secret.txt", b"still here after rotate"))["item"]
    with pytest.raises(VaultError):
        vault.change_passphrase("wrong old passphrase", PASS2)
    assert vault.change_passphrase(PASS, PASS2)["changed"] is True
    assert vault.lock()["unlocked"] is False
    with pytest.raises(VaultError):
        vault.unlock(PASS)
    assert vault.unlock(PASS2)["unlocked"] is True
    out = tmp_path / "after-rotate.txt"
    vault.extract(item["item_id"], out)
    assert out.read_bytes() == b"still here after rotate"


def test_reject_non_regular_sources_and_dangerous_destinations(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    folder = tmp_path / "folder-source"
    folder.mkdir()
    with pytest.raises(VaultError, match="普通文件"):
        vault.add_file(folder)
    original = _source(tmp_path, "outside.txt", b"outside")
    added = vault.add_file(original)["item"]
    # 不能在保险库自己的目录里放置提取目标
    with pytest.raises(VaultError, match="保险库"):
        vault.extract(added["item_id"], tmp_path / "vault" / "items" / "escaped.txt")
    # 原文件在保险库目录内时拒绝重复封装
    inside = tmp_path / "vault" / "items" / "not-a-vault-item.txt"
    inside.write_bytes(b"inside")
    with pytest.raises(VaultError, match="保险库目录"):
        vault.add_file(inside)
    with pytest.raises(VaultError, match="目录不存在"):
        vault.extract(added["item_id"], tmp_path / "missing-dir" / "out.txt")
    # 状态不含任何文件明文
    assert "outside.txt" not in json.dumps(vault.status(), ensure_ascii=False)


def test_tampered_manifest_fails_closed(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    manifest_path = tmp_path / "vault" / "manifest.json"
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw["used_bytes"] += 1
    manifest_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(VaultError, match="不一致"):
        vault.status()
    raw["used_bytes"] -= 1
    raw["version"] = 2
    manifest_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(VaultError, match="版本"):
        vault.list_items()
