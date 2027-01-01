"""启动项管理：枚举、可逆禁用/恢复（在 HKCU 测试键内真实读写）。"""
from __future__ import annotations

import winreg
from pathlib import Path

import pytest

from dreamav.scan import startup as st


def _delete_tree(root, path: str) -> None:
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            while True:
                try:
                    sub = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_tree(root, path + "\\" + sub)
    except FileNotFoundError:
        return
    try:
        winreg.DeleteKey(root, path)
    except FileNotFoundError:
        pass


def test_item_id_and_value_encoding() -> None:
    assert st._item_id("HKCU", r"Software\X\Run", "A") == r"HKCU|Software\X\Run|A"
    encoded = st._encode_backup_value("C:\\Program Files\\A\\a.exe")
    assert encoded == {"encoding": "text", "value": "C:\\Program Files\\A\\a.exe"}
    assert st._decode_backup_value(encoded) == "C:\\Program Files\\A\\a.exe"
    blob = st._encode_backup_value(b"\x00\x01abc")
    assert st._decode_backup_value(blob) == b"\x00\x01abc"


def test_disable_and_enable_roundtrip(tmp_path: Path, monkeypatch) -> None:
    test_path = r"Software\DreamAVTest\Run"
    _delete_tree(winreg.HKEY_CURRENT_USER, test_path)
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, test_path, 0, winreg.KEY_WRITE) as key:
        winreg.SetValueEx(key, "DemoApp", 0, winreg.REG_SZ, r"C:\Windows\System32\notepad.exe")
    monkeypatch.setattr(st, "RUN_KEYS", (
        ("HKCU", test_path, "HKCU 测试 Run"),
    ))
    monkeypatch.setattr(st, "BACKUP_PATH", tmp_path / "disabled.json")
    try:
        listed = st.startup_items()
        item = next((entry for entry in listed["items"] if entry["name"] == "DemoApp"), None)
        assert item is not None
        assert item["can_disable"] is True
        assert item["enabled"] is True

        disabled = st.disable_startup(item["id"])
        assert disabled["ok"] is True, disabled
        assert item["id"] in st._load_backup()
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, test_path, 0, winreg.KEY_READ) as key:
            with pytest.raises(FileNotFoundError):
                winreg.QueryValueEx(key, "DemoApp")

        listed = st.startup_items()
        assert any(entry["name"] == "DemoApp" and not entry["enabled"]
                   for entry in listed["items"])

        restored = st.enable_startup(item["id"])
        assert restored["ok"] is True, restored
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, test_path, 0, winreg.KEY_READ) as key:
            value, kind = winreg.QueryValueEx(key, "DemoApp")
        assert value == r"C:\Windows\System32\notepad.exe"
        assert kind == winreg.REG_SZ
        assert item["id"] not in st._load_backup()
    finally:
        _delete_tree(winreg.HKEY_CURRENT_USER, test_path)


def test_startup_folder_disable_and_enable_roundtrip(tmp_path: Path, monkeypatch) -> None:
    folder = tmp_path / "Startup"
    folder.mkdir()
    bat = folder / "DemoTask.bat"
    bat.write_text("@echo off\r\necho demo\r\n", encoding="utf-8")
    monkeypatch.setattr(st, "STARTUP_DIRS", (str(folder),))
    monkeypatch.setattr(st, "RUN_KEYS", ())
    monkeypatch.setattr(st, "BACKUP_PATH", tmp_path / "data" / "disabled.json")

    listed = st.startup_items()
    item = next(entry for entry in listed["items"] if entry["name"] == "DemoTask.bat")
    assert item["kind"] == "startup_folder"
    assert item["enabled"] is True and item["exists"] is True and item["can_disable"] is True

    disabled = st.disable_startup(item["id"])
    assert disabled["ok"] is True, disabled
    assert not bat.exists()
    entry = st._load_backup()[item["id"]]
    assert entry["kind"] == "startup_folder"
    backup_file = Path(entry["backup_path"])
    assert backup_file.is_file() and backup_file.parent == tmp_path / "data" / "files"

    listed = st.startup_items()
    off = next(entry for entry in listed["items"] if entry["id"] == item["id"])
    assert off["enabled"] is False and off["can_disable"] is True
    assert off["name"] == "DemoTask.bat" and off["original_path"] == str(bat)

    restored = st.enable_startup(item["id"])
    assert restored["ok"] is True, restored
    assert bat.is_file() and "echo demo" in bat.read_text(encoding="utf-8")
    assert not backup_file.exists()
    assert item["id"] not in st._load_backup()
    listed = st.startup_items()
    on = next(entry for entry in listed["items"] if entry["id"] == item["id"])
    assert on["enabled"] is True and on["can_disable"] is True

    again = st.disable_startup(item["id"])
    assert again["ok"] is True
    (tmp_path / "data" / "files").joinpath(Path(st._load_backup()[item["id"]]["backup_path"]).name).unlink()
    missing = st.enable_startup(item["id"])
    assert missing["ok"] is False and "备份文件不存在" in missing["error"]


def test_disable_unknown_item_rejected() -> None:
    result = st.disable_startup("HKCU|Software\\NoSuchKey|NoSuchValue")
    assert result["ok"] is False
    assert "不存在" in result["error"]


def test_startup_items_shape() -> None:
    result = st.startup_items()
    assert result["ok"] is True
    assert isinstance(result["items"], list)
    for item in result["items"]:
        assert {"id", "name", "source", "enabled", "exists", "can_disable"} <= set(item)
