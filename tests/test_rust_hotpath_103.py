"""0.103.0 regression tests.

Covers:
- Rust shared-feature hot path (mixed 8-byte boundaries, wide pairs, high bytes)
  parity against the pure Python reference;
- Rust import-combo precomputation in the compact PE table summary + schema
  guarded Python fallback for old DLLs / drifted combo definitions;
- active-defense behavior-chain + API rule merge (no rule skip when findings
  already exist, no decision downgrade, fast vs legacy parity);
- read-only policy view on the active-defense hot path.
"""

from __future__ import annotations

from pathlib import Path
from types import MappingProxyType

import numpy as np
import pytest

from dreamav import rust_core
from dreamav.features import pe_features as pf
from dreamav.features.pe_features import PEFeatureExtractor
from dreamav.guard import api_rulepack as rp
from dreamav.guard.api_defense import ApiDefenseManager
from dreamav.scan import static_intel

SYSTEM_PES = (
    Path(r"C:\Windows\System32\notepad.exe"),
    Path(r"C:\Windows\System32\kernel32.dll"),
    Path(r"C:\Windows\System32\advapi32.dll"),
    Path(r"C:\Windows\System32\ntdll.dll"),
)


def _read_pe(path: Path) -> bytes:
    if not path.is_file():
        pytest.skip(f"system PE not present: {path}")
    return path.read_bytes()


def test_shared_features_parity_on_boundary_bytes_and_wide_pairs():
    if not rust_core.shared_features_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_shared_features")
    extractor = PEFeatureExtractor()
    mixed = bytearray()
    mixed.extend(b"\x00" * 32)
    mixed.extend(b" AAAAAAAA \x1f\x7f\x80\xff ")
    mixed.extend(b"A\x00B\x00C\x00D\x00")
    mixed.extend(b"X" * 17)
    mixed.extend(b"\x7fA\x00\x80\x00B\x00C\x00D\x00E\x00")
    mixed.extend(b"CurrentVersion http://a.example 1.2.3.4 a@b.example")
    mixed.extend(bytes((i * 37 + 11) % 256 for i in range(2048)))
    mixed.extend(b"W\x00I\x00D\x00E\x00" + b"\x00" * 24)
    data = bytes(mixed)
    py_result = extractor._extract_python(data)
    rust_result = extractor.extract(data)
    assert rust_result.dim == py_result.dim
    assert rust_result.factors == py_result.factors
    assert float(np.max(np.abs(rust_result.vector - py_result.vector))) <= 1e-5


def test_import_combo_matches_python_reference_for_all_combos():
    funcs = frozenset({
        "virtualallocex", "writeprocessmemory", "createremotethread",
        "setwindowshookexa", "getmessagea",
        "urldownloadtofilea", "shellexecutew",
        "cryptencrypt", "findfirstfileexw",
        "ldrloaddll", "virtualprotect", "getprocaddress",
        "isdebuggerpresent", "ntqueryinformationprocess",
        "openprocesstoken", "adjusttokenprivileges",
        "createservicew", "regsetvalueexw",
        "download",  # near-miss unrelated API
    })
    want = static_intel.analyze_import_names(funcs, frozenset())
    assert want["ids"] == [combo.id for combo in static_intel.IMPORT_COMBOS]
    matches = [
        {"id": combo.id, "evidence": combo.match(funcs)}
        for combo in static_intel.IMPORT_COMBOS
    ]
    got = static_intel.analyze_import_combo_matches(matches)
    assert got == want


def test_import_combo_summary_schema_and_malformed_guards():
    assert isinstance(static_intel.IMPORT_COMBO_SCHEMA, int)
    assert static_intel.analyze_import_combo_matches(None) is None
    assert static_intel.analyze_import_combo_matches([{"id": "unknown", "evidence": ["x"]}]) is None
    assert static_intel.analyze_import_combo_matches([
        {"id": "injection", "evidence": []},
    ]) is None
    assert static_intel.analyze_import_combo_matches([
        {"id": "injection", "evidence": ["virtualallocex"]},
        {"id": "injection", "evidence": ["virtualallocex"]},
    ]) is None
    assert static_intel.analyze_import_combo_matches([
        {"id": "injection", "evidence": [123]},
    ]) is None
    # An empty list is a valid "no combos matched" answer.
    empty = static_intel.analyze_import_combo_matches([])
    assert empty is not None and empty["ids"] == [] and empty["score"] == 0.0


def test_compact_import_summary_carries_rust_combos_and_matches_full_python():
    if not rust_core.pe_feature_tables_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_feature_tables_json")
    extractor = PEFeatureExtractor()
    for path in SYSTEM_PES:
        data = _read_pe(path)
        fast = extractor.extract(data)
        tags = fast.factors.get("behavior_tags") or []
        assert isinstance(tags, list), path.name
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(pf, "_pe_tables_summary_rust", lambda _data, _pe: None)
            full = extractor.extract(data)
        assert fast.factors.get("behavior_tags") == full.factors.get("behavior_tags"), path.name
        assert fast.factors.get("behavior_tag_ids") == full.factors.get("behavior_tag_ids"), path.name
        assert fast.factors.get("behavior_score") == full.factors.get("behavior_score"), path.name


def test_old_summary_or_schema_mismatch_falls_back_to_python_combos(monkeypatch: pytest.MonkeyPatch):
    if not rust_core.pe_feature_tables_available():
        pytest.skip("deployed dreamav_core.dll lacks dreamav_pe_feature_tables_json")
    data = _read_pe(SYSTEM_PES[1])
    extractor = PEFeatureExtractor()
    expected = extractor.extract(data)
    real_tables = rust_core.pe_feature_tables
    real_analyze = static_intel.analyze_import_names
    calls: list[str] = []

    def counting_analyze(names, dll_names=None):
        calls.append("python")
        return real_analyze(names, dll_names)

    def make_old(mode: str):
        def wrapper(*args, **kwargs):
            result = real_tables(*args, **kwargs)
            if isinstance(result, dict):
                result = dict(result)
                features = dict(result.get("import_features") or {})
                if mode == "missing":
                    features.pop("combos", None)
                    features.pop("combo_schema", None)
                else:
                    features["combo_schema"] = static_intel.IMPORT_COMBO_SCHEMA + 1
                result["import_features"] = features
            return result
        return wrapper

    monkeypatch.setattr(static_intel, "analyze_import_names", counting_analyze)
    for mode in ("missing", "schema"):
        calls.clear()
        monkeypatch.setattr(rust_core, "pe_feature_tables", make_old(mode))
        got = extractor.extract(data)
        assert calls == ["python"], mode
        assert got.factors.get("behavior_tags") == expected.factors.get("behavior_tags"), mode
        assert got.factors.get("behavior_tag_ids") == expected.factors.get("behavior_tag_ids"), mode


def _rule_event() -> dict:
    return {
        "api": "NtWriteVirtualMemory",
        "pid": 4242,
        "create_time": 123,
        "image": r"C:\Users\Public\dreamav-selftest.exe",
        "target_pid": 4,
        "target_image": r"C:\Windows\System32\lsass.exe",
        "synchronous": True,
    }


def test_active_defense_keeps_rules_when_behavior_findings_exist():
    rp.warmup(wait=True)
    assert rp.rust_backend_status()["state"] == "ready"
    policy = {
        "mode": "protect", "kernel_guard_enabled": False,
        "builtin_api_rules": True,
    }
    fast = ApiDefenseManager(policy)
    legacy = ApiDefenseManager(policy)
    legacy._guard.ingest_with_rules = lambda *args, **kwargs: None  # type: ignore[method-assign]
    try:
        fast_result = fast.ingest_event(_rule_event(), now=10.0)
        legacy_result = legacy.ingest_event(_rule_event(), now=10.0)
        for label, result, manager in (
            ("fast", fast_result, fast), ("legacy", legacy_result, legacy)
        ):
            assert result["ok"] is True, label
            assessment = result["assessment"]
            detectors = [row.get("detector") for row in assessment["findings"]]
            rule_ids = [row.get("rule_id") for row in assessment["findings"]
                        if row.get("rule_id")]
            assert "credential_access" in detectors, (label, detectors)
            assert "dreamav.api.memory_injection.remote_write_lsass" in rule_ids, (label, detectors)
            assert result["decision"]["action"] == "block", label
            # Existing behavior-chain block decision must not be replaced by a
            # weaker rule decision; rule findings augment the same assessment.
            assert result["decision"]["detector"] == "credential_access", label
            stats = manager.status()["stats"]
            assert stats["rule_matches"] >= 3, (label, stats)
            assert stats["rule_findings"] >= 1, (label, stats)
            rule_events = [ev for ev in result["events"]
                           if (ev.get("object") or {}).get("rule_id")]
            assert rule_events, label
        assert fast_result["decision"] == legacy_result["decision"]
        assert ([row.get("detector") for row in fast_result["assessment"]["findings"]]
                == [row.get("detector") for row in legacy_result["assessment"]["findings"]])
    finally:
        fast.close()
        legacy.close()


def test_active_defense_decision_merge_never_downgrades_block():
    existing = {"action": "block", "detector": "credential_access"}
    alert = {"action": "alert", "detector": "rule"}
    block = {"action": "block", "detector": "rule"}
    assert ApiDefenseManager._prefer_stronger_decision(existing, alert) == existing
    assert ApiDefenseManager._prefer_stronger_decision(alert, block) == block
    assert ApiDefenseManager._prefer_stronger_decision({}, alert) == alert


def test_active_defense_policy_view_is_read_only_and_updated_atomically():
    manager = ApiDefenseManager({
        "mode": "monitor", "kernel_guard_enabled": False, "builtin_api_rules": True,
    })
    try:
        view = manager._policy_snapshot()
        assert isinstance(view, MappingProxyType)
        assert view["mode"] == "monitor"
        with pytest.raises(TypeError):
            view["mode"] = "protect"  # type: ignore[index]
        manager.configure({"mode": "protect"})
        updated = manager._policy_snapshot()
        assert updated["mode"] == "protect"
        assert view["mode"] == "monitor", "old snapshot must stay immutable"
    finally:
        manager.close()
