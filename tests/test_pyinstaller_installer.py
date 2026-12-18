"""PyInstaller 单文件包识别与拆解的最小回归（不依赖 258MB 大样本）。

构造一个合成 CArchive：stub + 条目数据 + TOC + 88 字节 MEI cookie，
覆盖：识别、zlib 解压、非 PE 条目分类、路径穿越名清洗、伪造 ulen 的炸弹防护。
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path

import pytest

from dreamav.packers.installer import (
    PYINSTALLER_MAGIC,
    detect_installer,
    detect_installer_file,
    unpack_installer_report,
)

STUB = b"\x00" * 4096


def fake_pe(tag: bytes) -> bytes:
    """构造能通过 _looks_like_pe 的最小 PE 头（MZ + e_lfanew + PE\\0\\0）。"""
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\x00\x00"
    data[0x40 + 4:0x40 + 6] = struct.pack("<H", 0x8664)  # machine
    data[0x40 + 6:0x40 + 8] = struct.pack("<H", 1)  # section count
    data[0x40 + 20:0x40 + 22] = struct.pack("<H", 0xE0)  # optional header size
    data[0x48:0x48 + len(tag)] = tag
    return bytes(data)


def build_archive(entries: list[tuple[str, bytes, bool, bytes]], pyvers: int = 310) -> bytes:
    """entries: (name, data, compress, typecode)；返回完整 onefile 字节。"""
    blobs = bytearray()
    toc = bytearray()
    pos = 0
    for name, data, compress, typecode in entries:
        payload = zlib.compress(data) if compress else data
        raw_name = name.encode("utf-8") + b"\x00"
        entry_len = 18 + len(raw_name)
        toc += struct.pack("!IIIIBc", entry_len, pos, len(payload), len(data),
                           1 if compress else 0, typecode) + raw_name
        blobs += payload
        pos += len(payload)
    toc_offset = len(blobs)
    package_size = len(blobs) + len(toc) + 88
    cookie = (
        PYINSTALLER_MAGIC
        + struct.pack("!IIII", package_size, toc_offset, len(toc), pyvers)
        + b"python310.dll".ljust(64, b"\x00")
    )
    return STUB + bytes(blobs) + bytes(toc) + cookie


def test_detect_pyinstaller_bytes_and_file(tmp_path: Path) -> None:
    blob = build_archive([("main.pyc", b"x" * 1024, True, b"s")])
    fmt = detect_installer(blob, "app.exe")
    assert fmt is not None and fmt.key == "pyinstaller"
    assert "3.10" in fmt.evidence

    path = tmp_path / "app.exe"
    path.write_bytes(blob)
    fmt2 = detect_installer_file(path)
    assert fmt2 is not None and fmt2.key == "pyinstaller"


def test_reject_bad_cookie(tmp_path: Path) -> None:
    blob = bytearray(build_archive([("a.pyc", b"x", True, b"s")]))
    blob[-88:] = b"\x00" * 88  # 打掉 cookie
    assert detect_installer(bytes(blob)) is None
    assert detect_installer_file(tmp_path / "nope.exe") is None  # 文件不存在


def test_extract_entries_and_types(tmp_path: Path) -> None:
    pe = fake_pe(b"inner-payload")
    blob = build_archive([
        ("main.pyc", b"print(1)" * 20, True, b"s"),
        ("tools/app.exe", pe, True, b"b"),
        ("data/blob.bin", b"\x01\x02\x03" * 10, False, b"b"),
    ])
    path = tmp_path / "app.exe"
    path.write_bytes(blob)
    report = unpack_installer_report(path, max_entries=100, max_total_bytes=1 << 20,
                                     format_hint="pyinstaller", temp_dir=tmp_path / "work")
    assert report.failed is False, report.reason
    # 解包器会加 "0001_" 序号前缀防同名覆盖，目录结构保留
    payload = next(e for e in report.entries if "app.exe" in e.name)
    assert "tools/" in payload.name.replace("\\", "/")
    assert payload.data == pe
    assert payload.detected_type == "pe"
    assert sum(1 for e in report.entries if e.detected_type == "pe") == 1


def test_path_traversal_name_is_sanitized(tmp_path: Path) -> None:
    blob = build_archive([("../../evil.exe", fake_pe(b"evil"), False, b"b")])
    path = tmp_path / "app.exe"
    path.write_bytes(blob)
    report = unpack_installer_report(path, max_entries=10, max_total_bytes=1 << 20,
                                     format_hint="pyinstaller", temp_dir=tmp_path / "work")
    assert report.failed is False, report.reason
    for entry in report.entries:
        assert ".." not in entry.name.replace("pyinstaller:", "")
    # 解包目录里也不能出现工作目录之外的文件
    work = tmp_path / "work"
    assert all(p.is_relative_to(tmp_path) for p in work.rglob("*") if p.is_file())


def test_bomb_ulen_mismatch_is_dropped(tmp_path: Path) -> None:
    # 声明 ulen=16MB 但实际数据只有几个字节：解压长度不匹配应当被丢弃，而不是爆内存
    payload = zlib.compress(b"tiny")
    raw_name = b"bomb.bin\x00"
    toc = struct.pack("!IIIIBc", 18 + len(raw_name), 0, len(payload), 16 * 1024 * 1024, 1, b"b") + raw_name
    package_size = len(payload) + len(toc) + 88
    cookie = (PYINSTALLER_MAGIC
              + struct.pack("!IIII", package_size, len(payload), len(toc), 310)
              + b"python310.dll".ljust(64, b"\x00"))
    blob = STUB + payload + toc + cookie
    path = tmp_path / "bomb.exe"
    path.write_bytes(blob)
    report = unpack_installer_report(path, max_entries=10, max_total_bytes=1 << 20,
                                     format_hint="pyinstaller", temp_dir=tmp_path / "work")
    assert report.entries == []
    assert report.failed is True
