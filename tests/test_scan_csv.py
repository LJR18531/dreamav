from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from dreamav.gui_web import api as api_module
from dreamav.gui_web.api import WebApi
from dreamav.scan.verdict import Verdict


def test_export_results_csv(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(api_module, "REPORTS_DIR", tmp_path)
    api = WebApi()
    api._results = [SimpleNamespace(
        path=r"D:\demo\bad.exe", verdict=Verdict.MALICIOUS,
        verdict_label="恶意", score=0.91, detection="demo",
        sha256="a" * 64, size=123, elapsed_ms=4.2, cached=False,
    )]
    result = api.export_results_csv()
    assert result["ok"] is True
    assert result["count"] == 1
    text = Path(result["path"]).read_text(encoding="utf-8-sig")
    assert "bad.exe" in text and "malicious" in text and "a" * 64 in text
