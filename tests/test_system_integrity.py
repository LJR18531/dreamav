from __future__ import annotations

import os
from pathlib import Path

import pytest

from dreamav.guard import system_integrity


def test_check_system_integrity_detects_tamper_and_missing(tmp_path: Path):
    system_integrity.clear_cache()
    (tmp_path / "good.dll").write_bytes(b"good")
    (tmp_path / "bad.dll").write_bytes(b"bad")

    def verifier(path: str):
        if path.lower().endswith("good.dll"):
            return {"ok": True, "verified": True, "kind": "catalog",
                    "catalog": "x.cat", "hash_algorithm": "SHA256"}
        return {"ok": True, "verified": False, "kind": "none", "error": "not signed"}

    result = system_integrity.check_system_integrity(
        system_root=str(tmp_path), files=["good.dll", "bad.dll", "gone.dll"],
        verifier=verifier)
    assert result["checked"] == 3
    assert result["verified"] == 1
    assert result["failed"] == 1
    assert result["missing"] == 1
    assert result["ok"] is False
    assert result["severity"] == "critical"
    assert any(p.endswith("bad.dll") for p in result["tampered"])
    assert any(p.endswith("gone.dll") for p in result["missing_paths"])
    types = {f["type"] for f in result["findings"]}
    assert types == {"system_integrity.tampered", "system_integrity.missing"}


def test_check_system_integrity_clean_and_cached(tmp_path: Path):
    system_integrity.clear_cache()
    (tmp_path / "a.dll").write_bytes(b"a")
    calls = []

    def verifier(path: str):
        calls.append(path)
        return {"ok": True, "verified": True, "kind": "embedded"}

    first = system_integrity.check_system_integrity(
        system_root=str(tmp_path), files=["a.dll"], verifier=verifier)
    second = system_integrity.check_system_integrity(
        system_root=str(tmp_path), files=["a.dll"], verifier=verifier)
    assert first["ok"] is True and second["ok"] is True
    assert len(calls) == 1
    assert first["severity"] == "info"
    assert first["findings"] == []


def test_check_system_integrity_handles_verifier_exception(tmp_path: Path):
    system_integrity.clear_cache()
    (tmp_path / "a.dll").write_bytes(b"a")

    def verifier(path: str):
        raise RuntimeError("boom")

    result = system_integrity.check_system_integrity(
        system_root=str(tmp_path), files=["a.dll"], verifier=verifier)
    assert result["failed"] == 1
    assert "boom" in result["results"][0]["error"]


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_live_core_system_files_catalog_verified():
    system_integrity.clear_cache()
    result = system_integrity.check_system_integrity(
        files=[r"System32\ntdll.dll", r"System32\kernel32.dll", r"System32\cmd.exe"])
    assert result["checked"] == 3
    assert result["ok"] is True, result
    assert result["failed"] == 0
    assert all(r["verified"] for r in result["results"])
    assert all(r["kind"] in ("catalog", "embedded") for r in result["results"])
