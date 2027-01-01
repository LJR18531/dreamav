"""0.91.0 Rustization regression tests.

Covers:
- Rust PE import/export table parsing + import feature summary C ABI;
- parity with the pure Python reference (tables, summary counts, full vector/factors);
- fallback when summary/table Rust helpers are unavailable;
- combined API-guard ingest + built-in rule evaluation C ABI parity and fallback.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pefile
import pytest

from dreamav import rust_core
from dreamav.api_guard import ApiBehaviorGuard
from dreamav.features import pe_features as pf
from dreamav.features.pe_features import PEFeatureExtractor
from dreamav.features.utils import stable_hash
from dreamav.guard import api_rulepack as rp
from dreamav.guard.api_defense import ApiDefenseManager

PE_SYSTEM_CANDIDATES = (
    Path(r"C:\Windows\System32\notepad.exe"),
    Path(r"C:\Windows\System32\kernel32.dll"),
    Path(r"C:\Windows\System32\advapi32.dll"),
)

RULE_EVENT = {
    "api": "WinHttpConnect",
    "pid": 1000,
    "create_time": 10,
    "target_pid": 2000,
    "image": r"C:\Tools\agent.exe",
    "target_image": r"C:\Windows\System32\victim.exe",
    "network_host": "45.77.1.2",
    "network_port": 443,
}


def _python_import_summary(data: bytes, pe: pefile.PE) -> dict[str, object]:
    lib_counts = [0] * 256
    func_counts = [0] * 512
    dll_names: list[str] = []
    funcs_per_dll: list[int] = []
    total_funcs = 0
    ordinal_imports = 0
    names: set[str] = set()
    for entry in pf._parse_import_table_python(data, pe):
        if entry.dll:
            dll_names.append(entry.dll)
            lib_counts[stable_hash(entry.dll, 256)] += 1
        funcs_per_dll.append(len(entry.functions) + entry.ordinals)
        for fname in entry.functions:
            total_funcs += 1
            if not fname:
                continue
            lower = fname.lower()
            func_counts[stable_hash(lower, 512)] += 1
            names.add(lower)
        total_funcs += entry.ordinals
        ordinal_imports += entry.ordinals
    return {
        "lib_counts": lib_counts,
        "func_counts": func_counts,
        "dll_names": dll_names,
        "funcs_per_dll": funcs_per_dll,
        "total_funcs": total_funcs,
        "ordinal_imports": ordinal_imports,
        "import_names": names,
    }


def test_pe_tables_and_combined_ingest_symbols_available():
    if not rust_core.pe_tables_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_tables_json")
    assert rust_core.pe_tables_summary_available()
    info = rust_core.info(refresh=True)
    scan = info.get("scan") or {}
    assert scan.get("pe_tables") is True
    assert scan.get("pe_tables_summary") is True
    assert "dreamav_pe_tables_json" in (scan.get("c_abi") or [])
    assert "dreamav_pe_tables_summary_json" in (scan.get("c_abi") or [])
    if rust_core.apiguard_ingest_rules_available():
        apiguard = info.get("apiguard") or {}
        assert apiguard.get("direct_ingest_rules") is True
        assert "dreamav_apiguard_ingest_rules_json" in (apiguard.get("c_abi") or [])


def test_pe_tables_rust_matches_python_reference():
    if not rust_core.pe_tables_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_tables_json")
    tested = 0
    for path in PE_SYSTEM_CANDIDATES:
        if not path.is_file():
            continue
        data = path.read_bytes()
        pe = pefile.PE(data=data, fast_load=True)
        try:
            py_imports = pf._parse_import_table_python(data, pe)
            py_export = pf._parse_export_table_python(data, pe)
            assert pf.parse_import_table(data, pe) == py_imports, path.name
            assert pf.parse_export_table(data, pe) == py_export, path.name
            flat, soh, is64 = pf._pe_table_inputs(pe)
            summary = rust_core.pe_tables_summary(data, flat, soh, is64)
            assert isinstance(summary, dict), path.name
            assert summary["export"]["num_functions"] == py_export.num_functions
            assert summary["export"]["num_names"] == py_export.num_names
            assert summary["export"]["names"] == py_export.names
            assert summary["export"]["ordinals"] == py_export.ordinals
            got = summary["import_features"]
            expected = _python_import_summary(data, pe)
            for key in ("lib_counts", "func_counts", "dll_names",
                        "funcs_per_dll", "total_funcs", "ordinal_imports"):
                assert got[key] == expected[key], (path.name, key)
            assert set(got["import_names"]) == expected["import_names"], path.name
            tested += 1
        finally:
            pe.close()
    if tested == 0:
        pytest.skip("no system PE fixture available")


def test_pe_extract_uses_rust_summary_with_exact_python_fallback(
    monkeypatch: pytest.MonkeyPatch,
):
    if not rust_core.pe_tables_summary_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_tables_summary_json")
    extractor = PEFeatureExtractor()
    for path in PE_SYSTEM_CANDIDATES:
        if not path.is_file():
            continue
        data = path.read_bytes()
        fast = extractor.extract(data)
        with monkeypatch.context() as patch:
            patch.setattr(pf, "_pe_tables_summary_rust", lambda _d, _p: None)
            # Force the pure Python reference: also disable the full Rust table path.
            patch.setattr(pf, "_pe_tables_rust", lambda _d, _p: None)
            reference = extractor.extract(data)
        assert fast.ok and reference.ok
        assert fast.factors == reference.factors, path.name
        assert np.array_equal(fast.vector, reference.vector), path.name
        return
    pytest.skip("no system PE fixture available")


def test_rust_core_pe_tables_wrappers_fallback_without_symbols(
    monkeypatch: pytest.MonkeyPatch,
):
    saved = rust_core._functions
    fake = dict(saved)
    fake["pe_tables"] = None
    fake["pe_tables_summary"] = None
    try:
        monkeypatch.setattr(rust_core, "_functions", fake)
        assert rust_core.pe_tables_available() is False
        assert rust_core.pe_tables_summary_available() is False
        assert rust_core.pe_tables(b"MZ", [], 0, False) is None
        assert rust_core.pe_tables_summary(b"MZ", [], 0, False) is None
    finally:
        rust_core._functions = saved


def test_combined_ingest_matches_separate_guard_and_rule_eval():
    rp.warmup(wait=True)
    assert rp.rust_backend_status()["state"] == "ready"
    if not rust_core.apiguard_ingest_rules_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_apiguard_ingest_rules_json")
    combined_guard = ApiBehaviorGuard(backend="rust")
    separate_guard = ApiBehaviorGuard(backend="rust")
    combined = combined_guard.ingest_with_rules(RULE_EVENT, now=100.0, limit=4)
    assert isinstance(combined, dict)
    separate = separate_guard.ingest(RULE_EVENT, now=100.0)
    assert combined["assessment"] == separate
    assert combined["rules_ready"] is True
    if combined["rule_evaluated"]:
        assert combined["rule_matches"] == rp.evaluate_builtin_api_rules(
            separate["event"], limit=4
        )


def test_manager_combined_ingest_matches_legacy_path():
    rp.warmup(wait=True)
    if not rust_core.apiguard_ingest_rules_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_apiguard_ingest_rules_json")
    fast = ApiDefenseManager()
    legacy = ApiDefenseManager()
    # Disable the combined helper on the legacy manager so it takes the old
    # guard.ingest + evaluate_builtin_api_rules path.
    legacy._guard.ingest_with_rules = lambda *args, **kwargs: None  # type: ignore[method-assign]
    fast_result = fast.ingest_event(RULE_EVENT, now=100.0)
    legacy_result = legacy.ingest_event(RULE_EVENT, now=100.0)
    assert fast_result["ok"] is True and legacy_result["ok"] is True
    assert fast_result["decision"] == legacy_result["decision"]
    assert fast_result["events"] and legacy_result["events"]
    fast_obj = fast_result["events"][0]["object"]
    legacy_obj = legacy_result["events"][0]["object"]
    assert fast_obj == legacy_obj
    assert fast_obj.get("rule_id") == "dreamav.api.command_and_control.connect_raw_ip_host"
    fast_stats = fast.status()["stats"]
    legacy_stats = legacy.status()["stats"]
    for key in ("events", "findings", "events_emitted", "rule_matches",
                "rule_findings", "rule_suppressed_cooldown"):
        assert fast_stats[key] == legacy_stats[key], key


def test_manager_falls_back_when_combined_symbol_missing(monkeypatch: pytest.MonkeyPatch):
    rp.warmup(wait=True)
    manager = ApiDefenseManager()
    import dreamav.api_guard as api_guard

    monkeypatch.setattr(api_guard.ApiBehaviorGuard, "ingest_with_rules",
                        lambda self, *args, **kwargs: None)
    result = manager.ingest_event(RULE_EVENT, now=100.0)
    assert result["ok"] is True
    assert result["events"]
    assert result["events"][0]["object"].get("rule_id") == (
        "dreamav.api.command_and_control.connect_raw_ip_host"
    )
    assert manager.status()["stats"]["rule_findings"] >= 1
