"""在线 YARA DNA 导入工具的字面量解析回归测试。"""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_tool():
    path = Path(__file__).resolve().parents[1] / "tools" / "import_online_yara_dna.py"
    spec = importlib.util.spec_from_file_location("dreamav_import_online_yara_dna_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_extract_hex_runs_accepts_concatenated_bytes() -> None:
    tool = _load_tool()
    raw = b"ABCDEFGHIJKL"
    assert tool._extract_hex_runs(raw.hex()) == [raw]
    assert tool._extract_hex_runs(f"{raw[:6].hex()} {raw[6:].hex()}") == [raw]
    # 通配符/跳转会把 hex 块切分为固定字节段，短于 DNA 窗口的段应丢弃。
    assert tool._extract_hex_runs("??04142434445464748494a4b4c") == []
    assert tool._extract_hex_runs(f"41424344 ?? {raw.hex()}") == [raw]
    assert tool._extract_hex_runs("41424344 ?? 45464748494a4b4c") == []


def test_extract_literal_patterns_keeps_concatenated_hex() -> None:
    tool = _load_tool()
    raw = b"ABCDEFGHIJKL"
    text = (
        "rule ConcatenatedHex {\n"
        "  strings:\n"
        f"    $a = {{ {raw.hex()} }}\n"
        "  condition:\n"
        "    $a\n"
        "}\n"
    )
    assert tool._extract_literal_patterns(text) == [raw]
