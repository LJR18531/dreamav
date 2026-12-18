"""fpguard 规则 0：微软 .NET apphost 启动器模板不应被判死为恶意。

只降为可疑（cap=suspicious），不直接放行；确认可信应加信任库 SHA256。
"""
from __future__ import annotations

from dreamav.scan.fpguard import CAP_VERDICT, evaluate

APPHOST_PDB = (
    r"D:\a\_work\1\s\src\runtime\artifacts\obj\win-x64.Release"
    r"\corehost\apphost\standalone\apphost.pdb"
)


def _factors(**overrides):
    data = {
        "pdb_path": APPHOST_PDB,
        "is_dotnet": False,
        "file_size": 110080,
        "sections": [{"name": ".text"}, {"name": ".rdata"}, {"name": ".data"},
                     {"name": ".pdata"}, {"name": ".reloc"}, {"name": ".rsrc"}],
    }
    data.update(overrides)
    return data


def _run(factors=None, modern=None, engines=None, verdict="malicious"):
    return evaluate(
        factors=_factors() if factors is None else factors,
        modern=modern or {"version_info": {}, "signature": {"status": "unsigned"}},
        engines=engines or {"tree": 0.96, "cnn": 0.008},
        verdict=verdict,
        score=0.8544,
        filename=r"C:\build\SandboxCatchWeb.exe",
    )


def test_apphost_stub_downgraded_to_suspicious() -> None:
    result = _run()
    assert result.applied is True
    assert result.rule == "dotnet_apphost_stub"
    assert result.cap == CAP_VERDICT
    assert "apphost" in result.reason


def test_missing_pdb_path_not_downgraded() -> None:
    assert _run(factors=_factors(pdb_path="")).applied is False


def test_managed_assembly_not_downgraded() -> None:
    assert _run(factors=_factors(is_dotnet=True)).applied is False


def test_missing_reloc_section_not_downgraded() -> None:
    factors = _factors(sections=[{"name": ".text"}, {"name": ".pdata"}])
    assert _run(factors=factors).applied is False


def test_oversize_file_not_downgraded() -> None:
    assert _run(factors=_factors(file_size=2_000_000)).applied is False


def test_yara_hit_blocks_downgrade() -> None:
    assert _run(engines={"tree": 0.96, "cnn": 0.008, "yara": 1.0}).applied is False


def test_modern_malicious_evidence_blocks_downgrade() -> None:
    modern = {"verdict": "malicious", "detection": "Trojan.Demo",
              "version_info": {}, "signature": {"status": "unsigned"}}
    assert _run(modern=modern).applied is False


def test_non_malicious_verdict_ignored() -> None:
    assert _run(verdict="suspicious").applied is False
