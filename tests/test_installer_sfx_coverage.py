"""安装包识别覆盖回归：小体积 7z 自解压 + 新通用安装器标记。

真实缺口：`_valid_7z_at` 把 NextHeaderOffset 当成相对文件起点（少加 32 字节），
并且要求 next_size>=32——小体积 7z 自解压包（编码头 20 字节）因此**完全识别不到**，
各种「魔改/精简」安装器最容易踩。这里用 notepad + py7zr 造最小 SFX 验证。
"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from dreamav.packers.installer import (
    detect_installer,
    detect_installer_file,
    unpack_installer_report,
)

NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")
REAL_7Z_SFX = Path("tools/unpack_tools/_downloads/7z2606-x64.exe")


def _pe_bytes() -> bytes:
    if not NOTEPAD.exists():
        pytest.skip("本机没有 notepad.exe")
    return NOTEPAD.read_bytes()


@pytest.mark.skipif(not NOTEPAD.exists(), reason="本机没有 notepad.exe")
def test_tiny_appended_7z_sfx_is_detected_and_unpacked(tmp_path: Path) -> None:
    py7zr = pytest.importorskip("py7zr")
    pe = _pe_bytes()
    source = tmp_path / "a.txt"
    source.write_bytes(b"DREAMAV_SFX_7Z_MARK")
    archive = tmp_path / "a.7z"
    with py7zr.SevenZipFile(archive, "w") as handle:
        handle.write(source, "a.txt")
    sample = tmp_path / "setup.exe"
    sample.write_bytes(pe + archive.read_bytes())

    fmt = detect_installer(sample.read_bytes(), sample.name)
    assert fmt is not None and fmt.key == "7z-sfx"
    report = unpack_installer_report(sample, temp_dir=tmp_path / "work")
    assert report.failed is False, report.reason
    names = [entry.name for entry in report.entries]
    assert any("a.txt" in name for name in names), names


def test_appended_zip_sfx_still_detected(tmp_path: Path) -> None:
    if not NOTEPAD.exists():
        pytest.skip("本机没有 notepad.exe")
    pe = _pe_bytes()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("inner.exe", pe)
    sample = tmp_path / "sfx.zip.exe"
    sample.write_bytes(pe + buffer.getvalue())
    fmt = detect_installer_file(sample)
    assert fmt is not None and fmt.key == "zip-sfx"


@pytest.mark.skipif(not REAL_7Z_SFX.exists(), reason="仓库里没有真实 7z 自解压样本")
def test_real_7z_sfx_still_detected() -> None:
    fmt = detect_installer_file(REAL_7Z_SFX)
    assert fmt is not None and fmt.key == "7z-sfx"


def test_new_generic_installer_markers(tmp_path: Path) -> None:
    if not NOTEPAD.exists():
        pytest.skip("本机没有 notepad.exe")
    for marker, expected in (
        (b"Qt Installer Framework", "generic-sfx"),
        (b"InstallAnywhere", "generic-sfx"),
        (b"Smart Install Maker", "generic-sfx"),
    ):
        data = bytearray(_pe_bytes())
        data[0x400:0x400 + len(marker)] = marker
        sample = tmp_path / (marker.decode().split()[0] + ".exe")
        sample.write_bytes(bytes(data))
        fmt = detect_installer(data, sample.name)
        assert fmt is not None and fmt.key == expected, (marker, fmt)
