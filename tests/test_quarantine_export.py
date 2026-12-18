from __future__ import annotations

from pathlib import Path

from dreamav.gui_web import api as api_module
from dreamav.gui_web.api import WebApi
from dreamav.scan.quarantine import Quarantine


def test_export_quarantine_csv(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(api_module, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(api_module, "REPORTS_DIR", tmp_path / "reports")
    source = tmp_path / "bad.bin"
    source.write_bytes(b"demo")
    quarantine = Quarantine(tmp_path / "data" / "quarantine")
    quarantine.add(source, "b" * 64, "malicious", 0.91, ["demo"])
    result = WebApi().export_quarantine_csv()
    assert result["ok"] is True
    assert result["count"] == 1
    text = Path(result["path"]).read_text(encoding="utf-8-sig")
    assert "bad.bin" in text and "malicious" in text
