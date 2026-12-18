"""资源管理器右键「使用 DreamAV 扫描」集成（仅当前用户 HKCU）。

只写 HKCU\\Software\\Classes\\* 和 Directory 下的每个用户右键菜单，不需要管理员，
也不改 HKLM/系统全局菜单。发布包里的命令行是：

    "DreamAV.exe" scan "<路径>" --quiet

源码运行时不注册（`sys.executable` 是 python.exe，直接注册会启动错误命令）。
"""

from __future__ import annotations

import os
import sys
from typing import Any

try:
    import winreg
except Exception:  # noqa: BLE001 - 非 Windows
    winreg = None  # type: ignore[assignment]

FILE_KEY = r"Software\Classes\*\shell\DreamAVScan"
DIR_KEY = r"Software\Classes\Directory\shell\DreamAVScan"
BACKGROUND_KEY = r"Software\Classes\Directory\Background\shell\DreamAVScan"
LABEL = "使用 DreamAV 扫描"


def _exe() -> str:
    if not getattr(sys, "frozen", False):
        return ""
    return str(os.path.abspath(sys.executable))


def _command(exe: str, target: str) -> str:
    return f'"{exe}" scan "{target}" --quiet'


def available() -> bool:
    return bool(_exe()) and winreg is not None


def _set_key(path: str, command: str, icon: str) -> None:
    assert winreg is not None
    key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_WRITE)
    try:
        winreg.SetValueEx(key, "MUIVerb", 0, winreg.REG_SZ, LABEL)
        winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, icon)
        with winreg.CreateKeyEx(key, "command", 0, winreg.KEY_WRITE) as sub:
            winreg.SetValueEx(sub, "", 0, winreg.REG_SZ, command)
    finally:
        key.Close()


def _delete_tree(path: str) -> bool:
    assert winreg is not None
    removed = False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ) as key:
            try:
                with winreg.OpenKey(key, "command", 0, winreg.KEY_READ) as sub:
                    sub.Close()
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path + r"\command")
                removed = True
            except FileNotFoundError:
                pass
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
        removed = True
    except FileNotFoundError:
        pass
    return removed


def status() -> dict[str, Any]:
    if not available():
        return {
            "ok": True, "available": False, "enabled": False,
            "reason": "请使用 DreamAV 发布包；源码运行时不注册右键菜单",
        }
    enabled = False
    command = ""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, FILE_KEY, 0, winreg.KEY_READ) as key:
            with winreg.OpenKey(key, "command", 0, winreg.KEY_READ) as sub:
                command = str(winreg.QueryValueEx(sub, "")[0])
        enabled = bool(command)
    except (OSError, FileNotFoundError):
        pass
    return {
        "ok": True, "available": True, "enabled": enabled,
        "executable": _exe(), "command": command,
        "label": LABEL,
    }


def enable() -> dict[str, Any]:
    if not available():
        return {"ok": False, "error": "请使用 DreamAV 发布包；源码运行时不注册右键菜单"}
    exe = _exe()
    _set_key(FILE_KEY, _command(exe, "%1"), exe)
    _set_key(DIR_KEY, _command(exe, "%1"), exe)
    # 目录空白处右键：%V 是当前目录
    _set_key(BACKGROUND_KEY, _command(exe, "%V"), exe)
    return {"ok": True, "enabled": True, **status()}


def disable() -> dict[str, Any]:
    if not available():
        return {"ok": True, "enabled": False}
    for key in (FILE_KEY, DIR_KEY, BACKGROUND_KEY):
        _delete_tree(key)
    return {"ok": True, "enabled": False, **status()}
