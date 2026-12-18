"""扫描报告的「全部文件（含安全）」开关。

默认报告只列告警（全盘扫描几万行会很难读）；`--html-all` / `include_clean=True`
时要在 HTML 里附带安全/错误清单，且不影响默认行为。
"""
from __future__ import annotations

from dreamav.report.builder import build_html, build_scan_report
from dreamav.scan.verdict import ScanResult, Verdict


def _result(path: str, verdict: Verdict, score: float) -> ScanResult:
    return ScanResult(path=path, sha256="0" * 64, size=16, verdict=verdict, score=score,
                      engines={"tree": score}, reasons=[])


def test_default_report_lists_only_flagged() -> None:
    results = [
        _result(r"C:\samples\bad.exe", Verdict.MALICIOUS, 0.99),
        _result(r"C:\samples\good.dll", Verdict.CLEAN, 0.01),
    ]
    default_html = build_html("scan", scan_results=results)
    assert "bad.exe" in default_html
    assert "good.dll" not in default_html

    full_html = build_html("scan", scan_results=results, include_clean=True)
    assert "good.dll" in full_html
    assert "全部文件（含安全）" in full_html


def test_scan_report_passes_include_clean(tmp_path) -> None:
    results = [_result(r"C:\samples\good.dll", Verdict.CLEAN, 0.01)]
    html_path, json_path = build_scan_report(results, {"tree": True}, out_dir=tmp_path, include_clean=True)
    text = html_path.read_text(encoding="utf-8")
    assert "good.dll" in text
    assert json_path.exists()
