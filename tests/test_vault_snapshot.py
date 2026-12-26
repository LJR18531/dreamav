"""保险库加密快照：锁定可导出、完整性校验、可恢复性与已篡改检测。"""
from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.user_vault import UserVault, VaultError, _default_backend
from dreamav.vault_snapshot import export_snapshot, verify_snapshot

pytestmark = pytest.mark.skipif(not _default_backend().is_file(),
                                reason="Rust vaultctl release backend is not built")
PASS = "correct horse battery staple"


def _make_writable(root: Path) -> None:
    for current, dirs, files in os.walk(root):
        for name in files:
            try:
                os.chmod(Path(current) / name, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
        for name in dirs:
            try:
                os.chmod(Path(current) / name, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            except OSError:
                pass


def _snapshot(tmp_path: Path) -> tuple[UserVault, dict, Path]:
    vault = UserVault(tmp_path / "vault")
    vault.initialize(PASS, capacity_bytes=4 * 1024 * 1024, max_file_bytes=1024 * 1024, max_items=20)
    vault.unlock(PASS)
    first = tmp_path / "a.txt"
    second = tmp_path / "b.bin"
    first.write_bytes(b"top secret content one" * 100)
    second.write_bytes(bytes(range(256)) * 4)
    vault.add_file(first)
    vault.add_file(second)
    vault.lock()
    destination = tmp_path / "snapshots"
    destination.mkdir()
    result = vault.export_snapshot(destination)
    assert result["ok"]
    return vault, result, Path(result["snapshot_dir"])


def test_locked_vault_exports_encrypted_verifiable_snapshot_and_restores_to_new_root(tmp_path: Path) -> None:
    vault, result, snapshot = _snapshot(tmp_path)
    assert vault.status()["unlocked"] is False  # 导出不需要解锁
    assert result["item_count"] == 2 and result["file_count"] == 5
    assert result["total_bytes"] > 0 and len(result["manifest_sha256"]) == 64
    assert snapshot.parent == (tmp_path / "snapshots").resolve()
    assert snapshot.name.startswith("DreamAV-Vault-Snapshot-")
    assert result["note"] and "只读" in result["note"]
    verified = verify_snapshot(snapshot)
    assert verified["ok"] and verified["item_count"] == 2 and verified["file_count"] == 5
    assert verified["total_bytes"] == result["total_bytes"] and verified["read_only"] is True
    assert set(path.name for path in snapshot.iterdir()) == {"snapshot.json", "manifest.json", "items"}
    # 快照文件只包含密文，不含明文内容或原文件名。
    for path in snapshot.rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            assert b"top secret content" not in raw and b"a.txt" not in raw
    if os.name == "nt":
        for path in [snapshot / "manifest.json", snapshot / "snapshot.json", *(snapshot / "items").iterdir()]:
            assert path.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
    # 作为恢复演练：复制到全新空目录后直接用原口令解锁并提取。
    restored = tmp_path / "restored-vault"
    shutil.copytree(snapshot, restored)
    _make_writable(restored)
    recovered = UserVault(restored)
    assert recovered.unlock(PASS)["ok"]
    items = recovered.list_items()
    assert {item["name"] for item in items} == {"a.txt", "b.bin"}
    target = tmp_path / "extracted.txt"
    item = next(item for item in items if item["name"] == "a.txt")
    recovered.extract(item["id"], target)
    assert target.read_bytes() == b"top secret content one" * 100


def test_destination_boundaries_and_failed_commit_leaves_no_partial(tmp_path: Path) -> None:
    vault = UserVault(tmp_path / "vault")
    vault.initialize(PASS)
    snapshots = tmp_path / "snapshots"
    snapshots.mkdir()
    with pytest.raises(VaultError, match="目标"):
        vault.export_snapshot(vault.root)
    with pytest.raises(VaultError, match="上级"):
        vault.export_snapshot(tmp_path)
    with pytest.raises(VaultError, match="文件夹"):
        vault.export_snapshot(tmp_path / "missing")
    file_target = tmp_path / "not-a-dir.txt"
    file_target.write_text("x", encoding="utf-8")
    with pytest.raises(VaultError, match="文件夹"):
        vault.export_snapshot(file_target)
    import dreamav.vault_snapshot as module

    original_rename = module.os.rename
    def fail_rename(src, dst):
        raise OSError("simulated rename failure")
    module.os.rename = fail_rename  # type: ignore[assignment]
    try:
        with pytest.raises(VaultError, match="提交快照目录失败"):
            vault.export_snapshot(snapshots)
    finally:
        module.os.rename = original_rename  # type: ignore[assignment]
    assert list(snapshots.iterdir()) == []  # 临时目录被清理，没有半成品快照
    # 空保险库也能导出、校验及重新解锁。
    empty = vault.export_snapshot(snapshots, read_only=False)
    verified = verify_snapshot(empty["snapshot_dir"])
    assert verified["ok"] and verified["item_count"] == 0 and verified["file_count"] == 1
    assert verified["read_only"] is False


def test_verify_detects_tampering_missing_extra_and_unsafe_paths(tmp_path: Path) -> None:
    _vault, _result, snapshot = _snapshot(tmp_path)
    copy_root = tmp_path / "tamper"
    shutil.copytree(snapshot, copy_root)
    _make_writable(copy_root)
    # 1) 翻转密文字节
    content = next(path for path in (copy_root / "items").iterdir() if path.name.endswith(".dvlt"))
    raw = bytearray(content.read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    content.write_bytes(raw)
    checked = verify_snapshot(copy_root)
    assert checked["ok"] is False and any("哈希" in item or "大小" in item for item in checked["errors"])
    # 2) 未登记文件
    clean = tmp_path / "clean"
    shutil.copytree(snapshot, clean)
    _make_writable(clean)
    (clean / "items" / "extra.dvlt").write_bytes(b"extra")
    assert verify_snapshot(clean)["ok"] is False
    # 3) 缺失文件
    missing = tmp_path / "missing"
    shutil.copytree(snapshot, missing)
    _make_writable(missing)
    next((missing / "items").iterdir()).unlink()
    assert verify_snapshot(missing)["ok"] is False
    # 4) 路径穿越/不安全快照清单
    unsafe = tmp_path / "unsafe"
    shutil.copytree(snapshot, unsafe)
    _make_writable(unsafe)
    meta = json.loads((unsafe / "snapshot.json").read_text(encoding="utf-8"))
    meta["files"][0]["path"] = "../outside"
    (unsafe / "snapshot.json").write_text(json.dumps(meta), encoding="utf-8")
    result = verify_snapshot(unsafe)
    assert result["ok"] is False and any("不安全" in item or "不一致" in item for item in result["errors"])
    # 5) 非法格式版本
    bad = tmp_path / "bad"
    shutil.copytree(snapshot, bad)
    _make_writable(bad)
    (bad / "snapshot.json").write_text('{"format":"other","version":1}', encoding="utf-8")
    assert verify_snapshot(bad)["ok"] is False
    assert verify_snapshot(tmp_path / "does-not-exist")["ok"] is False


def test_snapshot_api_ui_wiring_and_read_only_export_is_available_while_locked(tmp_path: Path) -> None:
    from dreamav.gui_web import server

    api = WebApi(project_root=tmp_path)
    api._user_vault = UserVault(tmp_path / "vault")
    assert api.user_vault_initialize(PASS, 4, 2, 20)["ok"]
    assert api.user_vault_unlock(PASS)["ok"]
    source = tmp_path / "secret.txt"
    source.write_bytes(b"api snapshot test bytes")
    assert api.user_vault_add(str(source))["ok"]
    api.user_vault_lock()
    destination = tmp_path / "backup-target"
    destination.mkdir()
    exported = api.user_vault_snapshot_export(str(destination))
    assert exported["ok"] and exported["item_count"] == 1
    assert api.user_vault_snapshot_verify(exported["snapshot_dir"])["ok"]
    assert api.user_vault_snapshot_verify("")["ok"] is False
    assert api.user_vault_snapshot_export(str(api._user_vault.root))["ok"] is False
    for name in ("user_vault_snapshot_pick_folder", "user_vault_snapshot_export", "user_vault_snapshot_verify"):
        assert name in server._ALLOWED and name in server._GUARD_WRITES
        assert name in server._ACCESS_PROTECTED
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    app = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    vault_js = (root / "dreamav" / "gui_web" / "webui" / "vault.js").read_text(encoding="utf-8")
    snap_js = (root / "dreamav" / "gui_web" / "webui" / "vault_snapshot.js").read_text(encoding="utf-8")
    for token in ('id="vault-snapshot-card"', 'id="vault-snapshot-dest"', 'id="vault-snapshot-pick"',
                  'id="vault-snapshot-export"', 'id="vault-snapshot-verify"', 'id="vault-snapshot-verify-path"',
                  'src="vault_snapshot.js"', '第二位置灾备副本', '不能是保险库自身或其上级',
                  '不是不可变存储', '不是不可变存储；建议复制到移动盘'):
        assert token in html
    for token in ("user_vault_snapshot_pick_folder", "user_vault_snapshot_export", "user_vault_snapshot_verify"):
        assert token in app and token in snap_js
    assert "$('#vault-snapshot-card').hidden = true" in vault_js
    assert "fast" not in snap_js.lower()  # 不宣称快速/不可变等未实现保证
    for token in ("导出加密快照", "只读属性", "不是不可变存储", "完整性校验通过", "校验未通过",
                  "不具备数字签名", "恢复方式"):
        assert token in html or token in snap_js or token in " ".join(
            line for line in html.splitlines() if "恢复方式" in line or "数字签名" in line)
