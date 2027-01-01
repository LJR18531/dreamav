"""开源 YARA 规则包策略与同步工具测试（不依赖外网）。"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from dreamav.rules.yara_engine import PACK_MANIFEST_NAME, YaraEngine


def _load_sync_tool():
    path = Path(__file__).resolve().parents[1] / "tools" / "sync_open_source_yara.py"
    spec = importlib.util.spec_from_file_location("dreamav_sync_open_source_yara_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pack_manifest_severity_policy(tmp_path: Path) -> None:
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / PACK_MANIFEST_NAME).write_text(
        json.dumps({
            "schema": 1,
            "name": "test_pack",
            "default_severity": "high",
            "rule_severity": {"OverrideLow": "low"},
        }),
        encoding="utf-8",
    )
    (pack / "sample.yar").write_text(
        'rule DefaultHigh {\n'
        '  strings:\n    $a = "PACK_DEFAULT_HIGH_MARKER"\n'
        '  condition:\n    $a\n}\n'
        'rule OverrideLow : tc_detection malicious {\n'
        '  strings:\n    $b = "PACK_OVERRIDE_LOW_MARKER"\n'
        '  condition:\n    $b\n}\n'
        'rule ExplicitLow {\n'
        '  meta:\n    severity = "low"\n'
        '  strings:\n    $c = "PACK_EXPLICIT_LOW_MARKER"\n'
        '  condition:\n    $c\n}\n',
        encoding="utf-8",
    )
    engine = YaraEngine([tmp_path])
    engine.load()
    assert engine.available
    assert engine.load_errors == []
    assert engine.rule_count == 3
    policy = engine.describe()["pack_policies"]["test_pack"]
    assert policy["default_severity"] == "high"
    assert policy["rule_severity"] == {"OverrideLow": "low"}
    assert policy["files"] == 1

    hits = {h.rule: h for h in engine.scan_bytes(b"prefix PACK_DEFAULT_HIGH_MARKER suffix")}
    assert hits["DefaultHigh"].severity == "high"
    hits = {h.rule: h for h in engine.scan_bytes(b"prefix PACK_OVERRIDE_LOW_MARKER suffix")}
    assert hits["OverrideLow"].severity == "low"
    hits = {h.rule: h for h in engine.scan_bytes(b"prefix PACK_EXPLICIT_LOW_MARKER suffix")}
    assert hits["ExplicitLow"].severity == "low"


def test_pack_manifest_invalid_falls_back_without_breaking_rules(tmp_path: Path) -> None:
    pack = tmp_path / "badpack"
    pack.mkdir()
    (pack / PACK_MANIFEST_NAME).write_text("{not json", encoding="utf-8")
    (pack / "plain.yar").write_text(
        'rule PlainRule {\n'
        '  strings:\n    $a = "PACK_INVALID_MANIFEST_MARKER"\n'
        '  condition:\n    $a\n}\n',
        encoding="utf-8",
    )
    engine = YaraEngine([tmp_path])
    engine.load()
    assert engine.available
    assert any("规则包清单读取失败" in err for err in engine.load_errors)
    assert engine.pack_policies == {}
    hits = engine.scan_bytes(b"PACK_INVALID_MANIFEST_MARKER")
    assert len(hits) == 1 and hits[0].severity == "medium"


def test_legacy_rule_without_manifest_keeps_tag_behavior(tmp_path: Path) -> None:
    (tmp_path / "legacy.yar").write_text(
        'rule PlainPlain {\n'
        '  strings:\n    $a = "PACK_LEGACY_PLAIN_MARKER"\n'
        '  condition:\n    $a\n}\n'
        'rule TaggedMalware : malware {\n'
        '  strings:\n    $b = "PACK_LEGACY_TAG_MARKER"\n'
        '  condition:\n    $b\n}\n',
        encoding="utf-8",
    )
    engine = YaraEngine([tmp_path])
    engine.load()
    assert engine.available and engine.load_errors == []
    assert engine.pack_policies == {}
    plain = engine.scan_bytes(b"PACK_LEGACY_PLAIN_MARKER")
    tagged = engine.scan_bytes(b"PACK_LEGACY_TAG_MARKER")
    assert plain and plain[0].severity == "medium"
    assert tagged and tagged[0].severity == "high"


def _fake_source(root: Path, *, license_text: str | None = None) -> Path:
    src = root / "upstream"
    rules = src / "rules"
    rules.mkdir(parents=True)
    (src / "LICENSE").write_text(
        license_text
        if license_text is not None
        else "MIT License\nPermission is hereby granted, free of charge, to any person\n"
             "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND.\n",
        encoding="utf-8",
    )
    (rules / "normal.yar").write_text(
        'rule NormalRule : tc_detection malicious {\n'
        '  meta:\n    tc_detection_type = "Ransomware"\n'
        '  strings:\n    $a = "SYNC_NORMAL_MARKER"\n'
        '  condition:\n    $a\n}\n',
        encoding="utf-8",
    )
    (rules / "pua.yar").write_text(
        'rule PuaRule : tc_detection malicious {\n'
        '  meta:\n    tc_detection_type = "PUA"\n'
        '  strings:\n    $a = "SYNC_PUA_MARKER"\n'
        '  condition:\n    $a\n}\n',
        encoding="utf-8",
    )
    (rules / "skip").mkdir()
    (rules / "skip" / "excluded.yar").write_text(
        'rule ExcludedRule { condition: true }\n', encoding="utf-8"
    )
    return src


def _fake_spec(name: str = "test_pack") -> dict:
    return {
        "name": name,
        "title": "Test Pack",
        "repo_url": "https://example.invalid/test.git",
        "repo_url_human": "https://example.invalid/test",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "license_spdx": "MIT",
        "license_markers": ("Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED"),
        "rule_root": "rules",
        "default_severity": "high",
        "exclude_paths": ("skip/excluded.yar",),
        "downgrade_meta": {"tc_detection_type": ("PUA",)},
    }


def test_sync_stage_builds_manifest_license_and_downgrade(tmp_path: Path) -> None:
    tool = _load_sync_tool()
    src = _fake_source(tmp_path)
    stage = tmp_path / "stage"
    manifest = tool.build_pack_stage(_fake_spec(), src, stage)

    assert manifest["rules"] == 2
    assert manifest["rule_files"] == 2
    assert manifest["default_severity"] == "high"
    assert manifest["rule_severity"] == {"PuaRule": "medium"}
    assert manifest["excluded"] == [{
        "path": "skip/excluded.yar", "reason": "白名单显式排除（不适合默认文件扫描）",
    }]
    assert (stage / "LICENSE").read_text(encoding="utf-8").startswith("MIT License")
    assert not (stage / "skip" / "excluded.yar").exists()
    saved = json.loads((stage / PACK_MANIFEST_NAME).read_text(encoding="utf-8"))
    assert saved["name"] == "test_pack"
    assert saved["license_sha256"] == manifest["license_sha256"]
    assert {item["path"] for item in manifest["files"]} == {"normal.yar", "pua.yar"}

    # 安装后的目录直接交给 YaraEngine：包策略生效
    install_root = tmp_path / "install_root"
    install_root.mkdir()
    installed = install_root / "installed"
    tool._replace_dir(stage, installed)
    engine = YaraEngine([install_root])
    engine.load()
    assert engine.available and engine.load_errors == []
    hits = {h.rule: h for h in engine.scan_bytes(b"SYNC_PUA_MARKER")}
    assert hits["PuaRule"].severity == "medium"
    hits2 = {h.rule: h for h in engine.scan_bytes(b"SYNC_NORMAL_MARKER")}
    assert hits2["NormalRule"].severity == "high"


def test_sync_stage_rejects_license_and_broken_rule(tmp_path: Path) -> None:
    tool = _load_sync_tool()
    src = _fake_source(tmp_path, license_text="All rights reserved.\n")
    with pytest.raises(tool.SyncError, match="LICENSE"):
        tool.build_pack_stage(_fake_spec(), src, tmp_path / "stage_bad_license")

    src2 = _fake_source(tmp_path / "b2")
    (src2 / "rules" / "broken.yar").write_text("rule Broken { strings: $a = }", encoding="utf-8")
    with pytest.raises(tool.SyncError, match="broken.yar"):
        tool.build_pack_stage(_fake_spec(), src2, tmp_path / "stage_bad_rule")


def test_sync_all_conflict_is_atomic_and_check_passes(tmp_path: Path, monkeypatch) -> None:
    tool = _load_sync_tool()
    spec = _fake_spec()
    monkeypatch.setattr(tool, "PACK_SPECS", (spec,))
    src = _fake_source(tmp_path)
    dest = tmp_path / "dest"
    existing = tmp_path / "existing_rules"
    existing.mkdir()
    (existing / "local.yar").write_text("rule LocalRule { condition: true }\n", encoding="utf-8")
    conflict_dirs = (existing,)

    result = tool.sync_all(
        dest, source_dirs={"test_pack": src}, conflict_dirs=conflict_dirs, prune=False,
    )
    assert result["index"]["rules"] == 2
    assert (dest / "test_pack" / "normal.yar").is_file()
    assert (dest / "index.json").is_file()

    check = tool.check_installed(dest)
    assert check["ok"] is True, check["errors"]
    assert check["packs"]["test_pack"]["rule_severity"] == {"PuaRule": "medium"}

    # 远端更换规则，但本地已有同 stem 规则 -> 必须失败且旧安装原样保留
    src2 = _fake_source(tmp_path / "second")
    (src2 / "rules" / "local.yar").write_text(
        'rule ClashRule { strings: $a = "CLASH" condition: $a }\n', encoding="utf-8"
    )
    with pytest.raises(tool.SyncError, match="stem 与现有规则冲突"):
        tool.sync_all(dest, source_dirs={"test_pack": src2}, conflict_dirs=conflict_dirs)
    assert tool.check_installed(dest)["ok"] is True
    assert not (dest / "test_pack" / "local.yar").exists()


def test_sync_stage_include_filters_and_nested_license(tmp_path: Path) -> None:
    tool = _load_sync_tool()
    src = tmp_path / "upstream_filtered"
    (src / "rules" / "keep").mkdir(parents=True)
    (src / "rules" / "drop").mkdir(parents=True)
    (src / "licenses").mkdir()
    (src / "licenses" / "LICENSE.txt").write_text(
        "BSD 2-Clause License\n"
        "Redistributions of source code must retain the above copyright notice\n"
        "Redistributions in binary form must reproduce the above copyright notice\n"
        "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS\n",
        encoding="utf-8",
    )
    (src / "rules" / "keep" / "good.yar").write_text(
        'rule KeepGood { strings: $a = "FILTER_KEEP_MARKER" condition: $a }\n', encoding="utf-8"
    )
    (src / "rules" / "drop" / "noise.yar").write_text(
        'rule DropNoise { condition: true }\n', encoding="utf-8"
    )
    spec = {
        "name": "filtered_pack",
        "title": "Filtered Pack",
        "repo_url": "https://example.invalid/filtered.git",
        "repo_url_human": "https://example.invalid/filtered",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "license_spdx": "BSD-2-Clause",
        "license_file": "licenses/LICENSE.txt",
        "license_markers": ("Redistributions of source code must retain", "THIS SOFTWARE IS PROVIDED"),
        "rule_root": "rules",
        "include_paths": ("keep/good.yar",),
        "include_globs": ("keep/*.yar",),
        "default_severity": "medium",
    }
    stage = tmp_path / "stage_filtered"
    manifest = tool.build_pack_stage(spec, src, stage)
    assert manifest["rules"] == 1 and manifest["rule_files"] == 1
    assert manifest["source_license_file"] == "licenses/LICENSE.txt"
    assert manifest["selection"]["include_paths"] == ["keep/good.yar"]
    assert manifest["selection"]["include_globs"] == ["keep/*.yar"]
    assert (stage / "keep" / "good.yar").is_file()
    assert not (stage / "drop" / "noise.yar").exists()
    assert (stage / "LICENSE").read_text(encoding="utf-8").startswith("BSD 2-Clause License")

    bad = dict(spec, include_paths=("keep/missing.yar",), include_globs=())
    with pytest.raises(tool.SyncError, match="include_paths 中的文件不存在"):
        tool.build_pack_stage(bad, src, tmp_path / "stage_filtered_bad")

    bad_glob = dict(spec, include_paths=(), include_globs=("missing/*.yar",))
    with pytest.raises(tool.SyncError, match="include_globs 未匹配到任何规则文件"):
        tool.build_pack_stage(bad_glob, src, tmp_path / "stage_filtered_bad_glob")
