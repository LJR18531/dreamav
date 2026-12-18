"""静态情报层回归：导入组合 → 行为标签、框架指纹、升级门槛。

门槛的来历（tools/audit_import_combos.py，500 个真实良性 PE）：
anti_debug 58% → 必须两组不重叠且只能是弱标签；priv_esc 9.2% / service_install 3.8%
同样是弱标签；强组合（注入/键盘记录/下载器/勒索/反射加载）只在**≥2 个同时成立**
且未签名、非系统目录时才把「安全」抬到「可疑」。
"""
from __future__ import annotations

from pathlib import Path

from dreamav.scan import heuristics
from dreamav.scan.static_intel import (
    analyze_import_names,
    analyze_imports_pairs,
    framework_fingerprint,
)


def _pairs(*funcs: str, dll: str = "kernel32.dll"):
    return [(dll, name) for name in funcs]


def test_injection_requires_alloc_write_and_thread() -> None:
    partial = analyze_imports_pairs(_pairs("VirtualAllocEx", "WriteProcessMemory"))
    assert "injection" not in partial["ids"]
    full = analyze_imports_pairs(
        _pairs("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")
    )
    assert "injection" in full["ids"]
    assert full["strong_ids"] == ["injection"]


def test_anti_debug_groups_are_disjoint() -> None:
    # 旧版本两组都含 OutputDebugString，导致 58% 的良性文件命中反调试
    noisy = analyze_imports_pairs(_pairs("IsDebuggerPresent", "OutputDebugStringA"))
    assert "anti_debug" not in noisy["ids"]
    real = analyze_imports_pairs(_pairs("IsDebuggerPresent", "NtQueryInformationProcess"))
    assert "anti_debug" in real["ids"]
    assert real["strong_ids"] == []  # 弱标签，不参与升级


def test_analyze_import_names_matches_pairs() -> None:
    funcs = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
    by_pairs = analyze_imports_pairs(_pairs(*funcs))
    by_names = analyze_import_names(funcs, ["kernel32.dll"])
    assert by_pairs["ids"] == by_names["ids"]
    assert by_names["tags"][0]["evidence"]


def test_framework_fingerprint_epl_and_dotnet() -> None:
    epl = framework_fingerprint(["krnln.fnr"], [".text"], None)
    assert epl is not None and epl.id == "epl"
    by_section = framework_fingerprint([], [".epl"], None)
    assert by_section is not None and by_section.id == "epl"
    dotnet = framework_fingerprint([], [".text"], None, is_dotnet=True)
    assert dotnet is not None and dotnet.id == "dotnet"
    assert framework_fingerprint(["kernel32.dll"], [".text"], None) is None


def _factors(strong: list[str], **extra):
    factors = {
        "is_signed": False,
        "num_imports": 40,
        "behavior_strong_ids": strong,
        "behavior_tag_ids": strong,
        "behavior_tags": [{"id": name, "label": name} for name in strong],
        "behavior_score": 0.44,
    }
    factors.update(extra)
    return factors


def test_import_combo_needs_two_strong(tmp_path: Path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    assert heuristics.import_combo_check(str(sample), _factors(["reflective_load"])) is None
    hit = heuristics.import_combo_check(
        str(sample), _factors(["reflective_load", "injection"])
    )
    assert hit is not None and hit["kind"] == "import_combo"
    assert "reflective_load" in hit["tags"]


def test_import_combo_skips_signed_and_system_paths(tmp_path: Path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    two = ["reflective_load", "injection"]
    assert heuristics.import_combo_check(
        str(sample), _factors(two, is_signed=True)
    ) is None
    assert heuristics.import_combo_check(
        r"C:\Windows\System32\evil.exe", _factors(two)
    ) is None
    assert heuristics.import_combo_check(
        r"C:\Windows\System32\evil.exe", _factors(two), detached=True
    ) is not None


def test_run_all_includes_import_combo(tmp_path: Path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    hits = heuristics.run_all(str(sample), _factors(["injection", "downloader"]))
    assert any(hit["kind"] == "import_combo" for hit in hits)


def test_writable_executable_section_needs_extra_anomaly(tmp_path: Path) -> None:
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    we = [{"name": ".data", "executable": True, "writable": True, "entropy": 6.0}]
    # 只有 WE 节区：不产生线索
    assert heuristics.writable_executable_section_check(
        {"sections": we, "num_imports": 40, "overlay_size": 0}
    ) is None
    # WE + 无导入表：命中
    hit = heuristics.writable_executable_section_check(
        {"sections": we, "num_imports": 0, "overlay_size": 0}
    )
    assert hit is not None and hit["kind"] == "writable_executable_section"
    assert ".data" in hit["sections"]


def test_section_anomalies_entry_point_outside_sections() -> None:
    factors = {
        "entry_point": 0x9000,
        "sections": [{"name": ".text", "va": 0x1000, "virtual_size": 0x1000,
                      "raw_size": 0x1000, "executable": True}],
    }
    hit = heuristics.section_anomalies_check(factors)
    assert hit is not None and "不在任何节区" in hit["note"]

    inside = {
        "entry_point": 0x1500,
        "sections": [{"name": ".text", "va": 0x1000, "virtual_size": 0x2000,
                      "raw_size": 0x2000, "executable": True}],
    }
    assert heuristics.section_anomalies_check(inside) is None


def test_tls_without_imports() -> None:
    assert heuristics.tls_without_imports_check(
        {"valid_pe": True, "has_tls": True, "num_imports": 0}
    ) is not None
    assert heuristics.tls_without_imports_check(
        {"valid_pe": True, "has_tls": True, "num_imports": 12}
    ) is None
    assert heuristics.tls_without_imports_check(
        {"valid_pe": True, "has_tls": False, "num_imports": 0}
    ) is None


def test_packed_loader_combo_requires_multiple_structural_clues() -> None:
    base = {"valid_pe": True, "is_signed": False, "num_imports": 4,
            "overlay_size": 0, "entry_point": 0x1800,
            "sections": [{"name": ".text", "va": 0x1000, "virtual_size": 0x2000,
                          "raw_size": 0x2000, "entropy": 7.6, "executable": True}]}
    assert heuristics.packed_loader_combo_check(base)
    assert heuristics.packed_loader_combo_check({**base, "is_signed": True}) is None
    assert heuristics.packed_loader_combo_check({**base, "num_imports": 40}) is None
    assert heuristics.packed_loader_combo_check(
        {**base, "sections": [{**base["sections"][0], "entropy": 6.1}]}
    ) is None


def test_signed_dll_hijack_is_weak_unsigned_is_strong(tmp_path: Path) -> None:
    sample = tmp_path / "version.dll"
    sample.write_bytes(b"MZ")
    base = {
        "is_dll": True,
        "is_signed": False,
        "num_exports": 3,
        "sections": [],
    }
    unsigned = heuristics.dll_hijack_check(str(sample), base)
    assert unsigned is not None and unsigned["severity"] == "strong"

    signed = heuristics.dll_hijack_check(str(sample), {**base, "is_signed": True})
    assert signed is not None and signed["severity"] == "weak"


def test_heuristic_lift_needs_strong_or_two_weak() -> None:
    from dreamav.scan.engine import _heuristic_lift_allowed

    assert _heuristic_lift_allowed([{"severity": "strong"}])
    assert not _heuristic_lift_allowed([{"severity": "weak"}])
    assert _heuristic_lift_allowed([{"severity": "weak"}, {"severity": "weak"}])
    assert _heuristic_lift_allowed([{}])  # 旧格式按强线索


def test_obfuscated_exports_catalog_signed_is_weak(monkeypatch) -> None:
    factors = {"is_export_obfuscated": True, "is_signed": False}
    monkeypatch.setattr("dreamav.scan.trusted_signers._catalog_ok", lambda path: True)
    hit = heuristics.suspicious_exports_check(factors, "copy.dll")
    assert hit is not None and hit["severity"] == "weak"

    monkeypatch.setattr("dreamav.scan.trusted_signers._catalog_ok", lambda path: False)
    hit = heuristics.suspicious_exports_check(factors, "copy.dll")
    assert hit is not None and hit["severity"] == "strong"
