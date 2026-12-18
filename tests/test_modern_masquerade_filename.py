"""modern 层「伪装系统组件」不再依赖文件名硬判定的回归用例。

背景（leakfree_v1 消融）：平台侧把文件重命名为 <sha256>.bin 后，带版本信息的
正常 Windows 组件被 modern 判成「伪装系统组件」→ 分数 0.80+ → Malware。
修复：哈希/UUID/临时下载名、系统目录中的文件不算伪装；该分项降为弱证据（≤0.45）。
"""

from __future__ import annotations

from dreamav.scan.modern import (
    _in_system_directory,
    _looks_like_opaque_filename,
    _masquerade_exempt,
    _original_filename_mismatch,
    _system_component_masquerade,
)


def test_hash_named_ms_binary_is_not_masquerade() -> None:
    version = {"OriginalFilename": "CTFMON.EXE"}
    name = "a0df21d82daa60f8181589f4ce96441891b6e13716f353e9d71c8b303cf398d2.bin"
    assert _system_component_masquerade(name, version) == (False, None)


def test_32hex_hash_name_is_not_masquerade() -> None:
    version = {"OriginalFilename": "services.exe"}
    assert _system_component_masquerade("31c0f40b1b314c934731b500ecc52282a6c9d174418c78ef6c7c5f5b23ace298.exe", version) == (False, None)


def test_real_looking_masquerade_still_detected() -> None:
    version = {"OriginalFilename": "MDEServer.exe"}
    ok, original = _system_component_masquerade("GW2YHem.exe", version)
    assert ok is True and original == "MDEServer.exe"


def test_system_directory_exempt_requires_valid_signature() -> None:
    """仅凭路径不豁免；系统目录 + 有效签名才豁免（恶意也能放进 System32）。"""
    version = {"OriginalFilename": "services.exe"}
    path = r"C:\Windows\System32\weird.exe"
    assert _in_system_directory(path) is True
    assert _system_component_masquerade(path, version)[0] is True  # 路径本身不再豁免
    assert _masquerade_exempt(path, "ok") is True
    assert _masquerade_exempt(path, "unsigned") is False
    assert _masquerade_exempt(path, "unparsable") is False
    assert _masquerade_exempt(r"C:\Temp\weird.exe", "ok") is False


def test_original_filename_mismatch_ignores_opaque_names() -> None:
    """哈希名/下载临时名不触发「改名伪装」（+0.12 那条分支）。"""
    version = {"OriginalFilename": "chrome.exe"}
    hashname = "a0df21d82daa60f8181589f4ce96441891b6e13716f353e9d71c8b303cf398d2.bin"
    assert _original_filename_mismatch(hashname, version) == (False, "chrome.exe")
    assert _original_filename_mismatch("download (1).exe", version)[0] is False
    # 真实改名仍然命中
    ok, original = _original_filename_mismatch("GW2YHem.exe", version)
    assert ok is True and original == "chrome.exe"


def test_opaque_filename_helpers() -> None:
    assert _looks_like_opaque_filename("a0df21d82daa60f8181589f4ce96441891b6e13716f353e9d71c8b303cf398d2.bin")
    assert _looks_like_opaque_filename("download (1).exe")
    assert _looks_like_opaque_filename("tmp3f9a.exe")
    assert _looks_like_opaque_filename("31c0f40b-1b31-4c93-4731-b500ecc52282.exe")  # UUID
    assert _looks_like_opaque_filename("q_3f9a2b71c4d8e5f0a1b2.vir")  # 隔离区名
    assert _looks_like_opaque_filename("quarantine-20261218-0001.exe")
    assert _looks_like_opaque_filename("{7f3a2b71-c4d8-4e5f-a0a1-b2c3d4e5f601}.bin")
    assert not _looks_like_opaque_filename("GW2YHem.exe")
    assert not _looks_like_opaque_filename("notepad++.exe")


def test_fake_system_dir_path_without_signature_is_still_masquerade() -> None:
    """伪造系统目录路径：路径在 System32 但没有有效签名 → 仍然命中伪装判定。"""
    version = {"OriginalFilename": "svchost.exe"}
    path = r"C:\Windows\System32\GW2YHem.exe"
    ok, original = _system_component_masquerade(path, version)
    assert ok is True and original == "svchost.exe"
    assert _masquerade_exempt(path, "unsigned") is False
    assert _masquerade_exempt(path, "mismatch") is False