"""fpguard 安全工具身份规则：火绒专杀 hrkill 等不应被判死为恶意。

只降为可疑（cap=suspicious），不直接放行；确认可信应加信任库 SHA256。
"""
from __future__ import annotations

from dreamav.scan.fpguard import CAP_VERDICT, evaluate


def _run(filename: str, version_info: dict | None = None, verdict: str = "malicious"):
    return evaluate(
        factors={},
        modern={"version_info": version_info or {}, "signature": {"status": "unsigned"}},
        engines={"tree": 0.96},
        verdict=verdict,
        score=0.96,
        filename=filename,
    )


def test_hrkill_filename_downgraded_to_suspicious() -> None:
    result = _run(r"C:\Users\x\Desktop\hrkill-1.0.0.201.exe")
    assert result.applied and result.rule == "security_tool_identity"
    assert result.cap == CAP_VERDICT


def test_huorong_version_info_downgraded() -> None:
    result = _run(
        r"C:\Tools\tool.exe",
        {"CompanyName": "北京火绒网络科技有限公司", "ProductName": "火绒安全软件"},
    )
    assert result.applied and result.rule == "security_tool_identity"


def test_normal_unsigned_file_not_downgraded() -> None:
    result = _run(r"C:\Users\x\Desktop\random.exe", {"CompanyName": "Some Games Ltd"})
    assert result.applied is False


def test_only_malicious_verdict_is_processed() -> None:
    result = _run(r"C:\Users\x\Desktop\hrkill-1.0.0.201.exe", verdict="suspicious")
    assert result.applied is False
