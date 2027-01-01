"""0.92.0 回归：PE 共享特征 Rust 热路径优化（关键字前缀表、宽字符串块扫描）。

验证优化后的 Rust 实现与 Python 参考实现在系统 PE、合成边界输入与重复调用上
逐项精确一致；只做纯库级/提取器级测试，不启动 GUI、常驻 Guard 或驱动。
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from dreamav import rust_core
from dreamav.features.pe_features import PEFeatureExtractor

PE_SYSTEM_CANDIDATES = [
    Path(r"C:\Windows\System32\notepad.exe"),
    Path(r"C:\Windows\System32\kernel32.dll"),
    Path(r"C:\Windows\System32\advapi32.dll"),
    Path(r"C:\Windows\System32\ntdll.dll"),
]


def _pe_stub() -> bytes:
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\0\0"
    data[0x44:0x46] = (0x014C).to_bytes(2, "little")  # i386
    data[0x46:0x48] = (1).to_bytes(2, "little")  # sections
    data[0x54:0x56] = (0xE0).to_bytes(2, "little")  # optional header size
    data[0x58:0x5A] = (0x010B).to_bytes(2, "little")  # PE32
    data[0x60:0x64] = (0x200).to_bytes(4, "little")  # SizeOfCode
    data[0x64:0x68] = (0x200).to_bytes(4, "little")  # SizeOfInitializedData
    data[0x78:0x7C] = (0x400000).to_bytes(4, "little")  # ImageBase
    data[0x7C:0x80] = (0x1000).to_bytes(4, "little")  # SectionAlignment
    data[0x80:0x84] = (0x200).to_bytes(4, "little")  # FileAlignment
    data[0x98:0x9C] = (0x4000).to_bytes(4, "little")  # SizeOfImage
    data[0x9C:0xA0] = (0x200).to_bytes(4, "little")  # SizeOfHeaders
    data[0xB0:0xB4] = (0x200).to_bytes(4, "little")  # NumberOfRvaAndSizes
    data[0xCC:0xD0] = (0x200).to_bytes(4, "little")  # CheckSum
    data[0xD4:0xD6] = (3).to_bytes(2, "little")  # Subsystem
    # 一个节区头：.text / VA=0x1000 / SizeOfRawData=0x200 / PointerToRawData=0x200
    sec = 0xD8
    data[sec:sec + 8] = b".text\0\0\0"
    data[sec + 8:sec + 12] = (0x200).to_bytes(4, "little")
    data[sec + 12:sec + 16] = (0x1000).to_bytes(4, "little")
    data[sec + 16:sec + 20] = (0x200).to_bytes(4, "little")
    data[sec + 20:sec + 24] = (0x200).to_bytes(4, "little")
    data[sec + 36:sec + 40] = (0x60000020).to_bytes(4, "little")
    payload = (
        b"PowerShell\x01http://evil.example\x011.2.3.4\x01a@b.com\x01"
        b"CurrentVersion\x01A\0B\0C\0D\0\x01xAA\0B\0C\0D\0y\x01"
    )
    data[0x200:0x200 + len(payload)] = payload
    return bytes(data)


def test_system_pe_vectors_match_python_reference():
    if not rust_core.shared_features_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_shared_features")
    extractor = PEFeatureExtractor()
    tested = 0
    for path in PE_SYSTEM_CANDIDATES:
        if not path.is_file():
            continue
        data = path.read_bytes()
        rust_result = extractor.extract(data)
        py_result = extractor._extract_python(data)
        assert rust_result.ok == py_result.ok is True  # noqa: E712
        assert rust_result.factors == py_result.factors, path.name
        assert np.array_equal(rust_result.vector, py_result.vector), path.name
        tested += 1
    if tested == 0:
        pytest.skip("no system PE fixture available")


def test_synthetic_string_edges_match_python_reference_and_repeat_stably():
    if not rust_core.shared_features_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_shared_features")
    extractor = PEFeatureExtractor()
    samples = [
        _pe_stub(),
        # 宽字符串跨 8 字节块边界、奇偶对齐、长度 4/5 的边界均需与参考实现一致。
        b"\x01".join([
            b"AAAA",
            b"WIDE" * 2,
            b"xAA\0B\0C\0D\0y",
            b"1\0A\0B\0C\0D\0\0\0E\0F\0G\0H\0",
        ]) + b"\x00" * 16,
        # 全部关键字（大小写混合）与 URL / IP / 邮箱 / 注册表路径混排。
        b"\x01".join(
            (kw.upper() if idx % 2 else kw.swapcase()).encode("ascii")
            for idx, kw in enumerate([
                "CreateRemoteThread", "IsDebuggerPresent", "LoadLibrary",
                "GetProcAddress", "PowerShell", "cmd.exe", "WScript.Shell",
                "http://x.example", "https://y.example", "1.2.3.4",
                "a@b.com", "CurrentVersion", "RSA", "AES",
            ])
        ),
    ]
    for sample in samples:
        expected = extractor._extract_python(sample)
        got1 = extractor.extract(sample)
        got2 = extractor.extract(sample)
        assert got1.factors == expected.factors
        assert np.array_equal(got1.vector, expected.vector)
        # 第二次调用必须与第一次完全一致：验证静态前缀表/匹配器没有跨调用污染。
        assert got2.factors == expected.factors
        assert np.array_equal(got2.vector, expected.vector)


def test_shared_rust_short_input_and_binary_noise_match_python_reference():
    if not rust_core.shared_features_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_shared_features")
    extractor = PEFeatureExtractor()
    seed = 0x12345678
    noise = bytearray()
    for _ in range(4096):
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        noise.append((seed >> 16) & 0xFF)
    for sample in (b"", b"A", b"AB", b"A\0B\0", bytes(noise)):
        expected = extractor._extract_python(sample)
        got = extractor.extract(sample)
        assert got.factors == expected.factors
        assert np.array_equal(got.vector, expected.vector)
