"""0.87.0 检出/误报专题回归：有效签名 + UPX 加壳合法工具不判恶意，极端置信恶意仍判恶意。"""
from __future__ import annotations

from pathlib import Path

import pytest

from dreamav.config import load_config
from dreamav.scan.engine import ScanEngine

ROOT = Path(__file__).resolve().parents[1]
INSTALLERS = ROOT / "data" / "raw" / "white_installers_w30"
RUFUS = INSTALLERS / "Rufus_4.16_X64_portable_en-US.exe"
GPUZ = INSTALLERS / "TechPowerUp GPU-Z_2.72.0_Machine_X86_exe_zh-CN.exe"
# 带有效 Authenticode 签名 + UPX 加壳的恶意样本（外层 tree≈0.999，仍应判恶意）
SIGNED_UPX_MALWARE = ROOT / "data" / "dataset" / "test" / "black" / (
    "7b4574eae2550f59650a419a86feb1b410a45279cd513e77feb1dcdb738d372d.e-"
    "7b4574eae2550f59650a419a86feb1b410a45279cd513e77feb1dcdb738d372d")


def _engine() -> ScanEngine:
    cfg = load_config()
    cfg.set("engines.enabled", None)
    cfg.set("cache.enabled", False)
    cfg.set("knn.enabled", False)
    return ScanEngine(cfg, use_cnn=True, use_yara=True, use_enzyme=True, use_tree=True)


@pytest.mark.parametrize("sample", [RUFUS, GPUZ], ids=["rufus", "gpuz"])
def test_signed_upx_legit_tool_capped_not_malicious(sample: Path) -> None:
    if not sample.exists():
        pytest.skip("缺合法 UPX 加壳工具样本")
    result = _engine().scan_file(sample)
    assert result.verdict.value != "malicious", result.reasons
    assert result.score < 0.75, result.reasons
    assert any(c.get("stage") == "signed_upx_shell" for c in (result.counter_evidence or [])), result.counter_evidence


def test_signed_upx_extreme_confidence_malware_stays_malicious() -> None:
    if not SIGNED_UPX_MALWARE.exists():
        pytest.skip("缺带签名 UPX 恶意回归样本")
    result = _engine().scan_file(SIGNED_UPX_MALWARE)
    assert result.verdict.value == "malicious", result.reasons
    assert result.score >= 0.75, result.reasons
    assert not any(c.get("stage") == "signed_upx_shell" for c in (result.counter_evidence or [])), result.counter_evidence


PYTHON_EXT_SAMPLES = [
    Path(r"C:\Program Files (x86)\Alibaba\Aegis\AliSecCheckTmp\pylibs\third_party\Crypto\Cipher\_XOR.pyd"),
    Path(r"C:\Program Files\Thonny\DLLs\_ctypes.pyd"),
]
GO_TOOL_SAMPLES = [
    Path(r"D:\Program Files\Go\bin\gofmt.exe"),
    Path(r"D:\Program Files\Go\pkg\tool\windows_amd64\cgo.exe"),
]
GO_MALWARE = ROOT / "data" / "dataset" / "test" / "black" / (
    "ead0b4114887f8b79a888336e1cd67b7f99e5aa5f46cf681bd5d7f88d9022415.z-"
    "ead0b4114887f8b79a888336e1cd67b7f99e5aa5f46cf681bd5d7f88d9022415")


@pytest.mark.parametrize("sample", PYTHON_EXT_SAMPLES, ids=["pycryptodome_xor", "thonny_ctypes"])
def test_python_extension_module_exempt_from_model_score(sample: Path) -> None:
    if not sample.exists():
        pytest.skip("缺 Python 扩展模块样本")
    result = _engine().scan_file(sample)
    assert result.verdict.value == "clean", result.reasons
    assert any(c.get("stage") == "python_extension" for c in (result.counter_evidence or [])), result.counter_evidence


@pytest.mark.parametrize("sample", GO_TOOL_SAMPLES, ids=["gofmt", "cgo"])
def test_go_toolchain_tool_exempt_from_model_score(sample: Path) -> None:
    if not sample.exists():
        pytest.skip("缺 Go 工具链样本")
    result = _engine().scan_file(sample)
    assert result.verdict.value == "clean", result.reasons
    assert any(c.get("stage") == "go_toolchain_tool" for c in (result.counter_evidence or [])), result.counter_evidence


def test_go_malware_binary_stays_malicious() -> None:
    if not GO_MALWARE.exists():
        pytest.skip("缺 Go 恶意二进制回归样本")
    result = _engine().scan_file(GO_MALWARE)
    assert result.verdict.value == "malicious", result.reasons
    assert not any(c.get("stage") == "go_toolchain_tool" for c in (result.counter_evidence or [])), result.counter_evidence