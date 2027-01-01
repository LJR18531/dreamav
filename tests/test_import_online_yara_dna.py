"""在线 YARA DNA 导入工具的字面量解析回归测试。"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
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


def _write_unique_rule(tool, path: Path, prefix: str, count: int = 5) -> None:
    literals: list[str] = []
    i = 0
    while len(literals) < count:
        candidate = f"{prefix}UniqueLiteral{i:04d}XYZ0123456789"
        if tool._hash_windows(candidate.encode("ascii")):
            literals.append(candidate)
        i += 1
    strings = "\n".join(f'    $s{idx} = "{lit}"' for idx, lit in enumerate(literals))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"rule test_{path.stem} {{\n  strings:\n{strings}\n  condition:\n    any of them\n}}\n",
        encoding="utf-8",
    )


def test_collect_new_yara_sources_maps_named_families(tmp_path: Path) -> None:
    tool = _load_tool()

    # Deadbits：同家族多文件合并，未映射的未具名规则跳过。
    _write_unique_rule(tool, tmp_path / "deadbits_rules/repo/rules/APT32_KerrDown.yara", "deadbits_a")
    _write_unique_rule(tool, tmp_path / "deadbits_rules/repo/rules/APT32_Ratsnif.yara", "deadbits_b")
    _write_unique_rule(tool, tmp_path / "deadbits_rules/repo/rules/UnnamedGeneric.yara", "deadbits_skip")
    # Tjnel：按文件名映射。
    _write_unique_rule(tool, tmp_path / "tjnel_repo/repo/trojans/konni.yara", "tjnel")
    # w33ts：只取 kworkerd.yar，跳过 goxlr 与测试夹具。
    _write_unique_rule(tool, tmp_path / "w33ts_rules/repo/rules/kworkerd.yar", "w33ts_kw")
    _write_unique_rule(tool, tmp_path / "w33ts_rules/repo/rules/goxlr.yar", "w33ts_skip")
    # PxlSecurity：Kylin 钓鱼套件。
    _write_unique_rule(
        tool,
        tmp_path / "pxlsecurity_ti/repo/kylin-phishing-kit/rules/kylin_phishing_kit.yar",
        "pxl_kylin",
    )
    # Cristianzsh：work/ 下具名家族。
    _write_unique_rule(
        tool,
        tmp_path / "cristianzsh_research/repo/work/rekoobe2026/rekoobe_variant.yar",
        "cristianzsh_rekoobe",
    )
    # Artful：三条 Lumma 链规则聚合为同一家族。
    _write_unique_rule(
        tool,
        tmp_path / "artful_lumma/repo/detections/yara/lumma_go.yar",
        "artful_lumma",
    )
    # BlueTeamCool：只收映射表中的活动目录。
    _write_unique_rule(
        tool,
        tmp_path / "blueteamcool_detections/repo/campaigns/prism-vertex-clickfix/rule.yar",
        "blueteam_prism",
    )
    _write_unique_rule(
        tool,
        tmp_path / "blueteamcool_detections/repo/campaigns/unmapped-campaign/rule.yar",
        "blueteam_skip",
    )
    # 必须保留 .git 标记，否则 _repo_base 会把 repo/ 下的唯一子目录当成仓库内容。
    for repo in (
        "deadbits_rules/repo",
        "tjnel_repo/repo",
        "w33ts_rules/repo",
        "pxlsecurity_ti/repo",
        "cristianzsh_research/repo",
        "artful_lumma/repo",
        "blueteamcool_detections/repo",
    ):
        (tmp_path / repo / ".git").mkdir()

    groups = tool.collect_rule_groups(tmp_path)

    deadbits = groups["Deadbits.APT32"]
    assert deadbits["origin"] == "Deadbits"
    assert deadbits["files"] == {
        "rules/APT32_KerrDown.yara",
        "rules/APT32_Ratsnif.yara",
    }
    assert "Deadbits.UnnamedGeneric" not in groups
    assert groups["Tjnel.Konni"]["origin"] == "Tjnel"
    assert groups["w33ts.Kworkerd"]["origin"] == "w33ts"
    assert "w33ts.GoXLR" not in groups
    assert groups["PxlSecurity.KylinPhishingKit"]["origin"] == "PxlSecurity"
    assert groups["Cristianzsh.Rekoobe"]["origin"] == "Cristianzsh"
    assert groups["Artful.LummaStealer"]["origin"] == "Artful"
    assert groups["BlueTeamCool.PrismVertex"]["origin"] == "BlueTeamCool"
    assert "BlueTeamCool.UnmappedCampaign" not in groups

    for origin in ("Deadbits", "Tjnel", "w33ts", "PxlSecurity", "Cristianzsh", "Artful", "BlueTeamCool"):
        meta = tool.SOURCE_META[origin]
        assert meta["url"].startswith("https://github.com/")
        assert meta["license"] and meta["author"]


def test_merge_seeds_preserves_other_origins(tmp_path: Path) -> None:
    tool = _load_tool()
    _write_unique_rule(tool, tmp_path / "rules/deadbits_rules/repo/rules/APT32_KerrDown.yara", "merge_deadbits")
    (tmp_path / "rules/deadbits_rules/repo/.git").mkdir()
    white = tmp_path / "white"
    white.mkdir()
    dna = tmp_path / "dna.json"
    dna.write_text(
        json.dumps(
            {
                "version": 1,
                "families": {
                    "OldSource.Keep": {
                        "note": "old seed",
                        "fragments": ["0000000000000001"],
                        "samples": [],
                        "kind": "seed",
                        "origin": "OldSource",
                    },
                    "Local.Keep": {
                        "note": "local",
                        "fragments": ["0000000000000002"],
                        "samples": [],
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    script = Path(__file__).resolve().parents[1] / "tools" / "import_online_yara_dna.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "--rules-root",
            str(tmp_path / "rules"),
            "--dna",
            str(dna),
            "--white",
            str(white),
            "--background",
            "0",
            "--merge-seeds",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    fams = json.loads(dna.read_text(encoding="utf-8"))["families"]
    assert "OldSource.Keep" in fams
    assert "Local.Keep" in fams
    assert "Deadbits.APT32" in fams
    assert fams["Deadbits.APT32"]["origin"] == "Deadbits"
