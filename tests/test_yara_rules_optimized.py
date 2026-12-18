"""优化后的外部 YARA 规则可编译，且 scan_file 正确读取 meta.severity。"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.config import EXTERNAL_RULE_DIRS
from dreamav.rules.yara_engine import (
    YARA_AVAILABLE,
    YaraEngine,
    rule_file_is_mz_gated,
)


def test_rule_file_is_mz_gated_accepts_multiline_condition() -> None:
    """YARA 允许把 condition 换行写；旧正则只认同一行的 and，导致门控识别失败。"""
    multiline = (
        "rule A {\n"
        "    condition:\n"
        "        uint16(0) == 0x5A4D\n"
        "        and (filesize < 1MB)\n"
        "}\n"
    )
    assert rule_file_is_mz_gated(multiline) is True
    same_line = "rule A { condition: uint16(0) == 0x5A4D and true }"
    assert rule_file_is_mz_gated(same_line) is True
    # or 连接不等于「门」：非 MZ 输入仍可能命中
    assert rule_file_is_mz_gated("rule A { condition: uint16(0) == 0x5A4D or true }") is False
    # 混入一条无门规则 -> 整份文件不跳过
    mixed = multiline + "rule B { condition: true }\n"
    assert rule_file_is_mz_gated(mixed) is False


@pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python 未安装")
def test_non_mz_input_uses_gated_ruleset(tmp_path: Path) -> None:
    rule = tmp_path / "mz.yar"
    rule.write_text(
        'rule MZ_ONLY { strings: $a = "DREAMAV_MZ_MARK" '
        "condition: uint16(0) == 0x5A4D\n and $a }\n",
        encoding="utf-8",
    )
    engine = YaraEngine([tmp_path], enabled=True)
    assert engine.load() > 0
    assert engine.mz_gated_files == ["mz"]
    # 非 MZ 文本里带着标记串：全量规则集也不会命中（规则自带门），
    # 走跳过路径后必须同样为 0 命中。
    assert engine.scan_bytes(b"text DREAMAV_MZ_MARK") == []
    assert engine.stats["scan_non_mz"] + engine.stats["skipped_non_mz"] >= 1
    assert engine.scan_bytes(b"MZ" + b"\x00" * 16 + b"DREAMAV_MZ_MARK")


@pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python 未安装")
def test_external_rules_compile_cleanly():
    engine = YaraEngine(EXTERNAL_RULE_DIRS, enabled=True)
    count = engine.load(force=True)
    assert count > 0
    assert engine.load_errors == []


@pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python 未安装")
def test_scan_file_reads_meta_severity(tmp_path: Path):
    rule = tmp_path / "sev.yar"
    rule.write_text(
        'rule TEST_Severity { meta: severity = "high" strings: $a = "DREAMAV_SEV_MARKER" '
        'condition: uint16(0) == 0x5A4D and $a }\n',
        encoding="utf-8",
    )
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 32 + b"DREAMAV_SEV_MARKER")
    engine = YaraEngine([tmp_path], enabled=True)
    assert engine.load() > 0
    hits = engine.scan_file(sample)
    assert hits and hits[0].severity == "high"
