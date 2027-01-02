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
    if not any(any(Path(d).glob("*.yar*")) for d in EXTERNAL_RULE_DIRS):
        pytest.skip("外部 YARA 规则目录未配置")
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


@pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python 未安装")
def test_compile_cache_hit_invalidates_on_change_and_recovers_from_corruption(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "mz.yar").write_text(
        'rule MZ_CACHE_RULE { strings: $a = "YARA_CACHE_MZ_MARK" '
        'condition: uint16(0) == 0x5A4D and $a }\n',
        encoding="utf-8",
    )
    (rules / "any.yara").write_text(
        'rule ANY_CACHE_RULE { strings: $a = "YARA_CACHE_ANY_MARK" condition: $a }\n',
        encoding="utf-8",
    )
    cache = tmp_path / "cache"

    first = YaraEngine([rules], enabled=True, cache_dir=cache)
    assert first.load() == 2
    assert first.cache_status == "miss"
    assert first.mz_gated_files == ["mz"]
    full_hits = [h.rule for h in first.scan_bytes(b"MZ" + b"\x00" * 32 + b"YARA_CACHE_ANY_MARK")]
    non_mz_hits = [h.rule for h in first.scan_bytes(b"plain YARA_CACHE_ANY_MARK")]
    skipped = first.scan_bytes(b"plain YARA_CACHE_MZ_MARK")
    assert full_hits == ["ANY_CACHE_RULE"]
    assert non_mz_hits == ["ANY_CACHE_RULE"]
    assert skipped == []

    second = YaraEngine([rules], enabled=True, cache_dir=cache)
    assert second.load() == 2
    assert second.cache_status == "hit"
    assert second.rule_count == first.rule_count
    assert second.mz_gated_files == ["mz"]
    assert [h.rule for h in second.scan_bytes(b"MZ" + b"\x00" * 32 + b"YARA_CACHE_ANY_MARK")] == full_hits
    assert [h.rule for h in second.scan_bytes(b"plain YARA_CACHE_ANY_MARK")] == non_mz_hits
    assert second.scan_bytes(b"plain YARA_CACHE_MZ_MARK") == []

    # 规则正文变化后缓存键必须变化，不能复用旧编译结果。
    (rules / "any.yara").write_text(
        'rule ANY_CACHE_RULE_V2 { strings: $a = "YARA_CACHE_V2_MARK" condition: $a }\n',
        encoding="utf-8",
    )
    third = YaraEngine([rules], enabled=True, cache_dir=cache)
    assert third.load() == 2
    assert third.cache_status == "miss"
    assert third.scan_bytes(b"plain YARA_CACHE_ANY_MARK") == []
    assert [h.rule for h in third.scan_bytes(b"plain YARA_CACHE_V2_MARK")] == ["ANY_CACHE_RULE_V2"]

    # 缓存损坏时静默回退重新编译，不产生加载错误。
    for body in cache.glob("*.yrc"):
        body.write_bytes(b"corrupted-cache")
    fourth = YaraEngine([rules], enabled=True, cache_dir=cache)
    assert fourth.load() == 2
    assert fourth.cache_status == "invalid"
    assert fourth.load_errors == []
    assert [h.rule for h in fourth.scan_bytes(b"plain YARA_CACHE_V2_MARK")] == ["ANY_CACHE_RULE_V2"]
