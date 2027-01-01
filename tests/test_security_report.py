from __future__ import annotations

import json
from pathlib import Path

from dreamav.gui_web import api as api_module
from dreamav.gui_web.api import WebApi


def test_security_report_writes_markdown_and_json(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(api_module, "REPORTS_DIR", tmp_path)
    result = WebApi().security_report()
    assert result["ok"] is True
    markdown = Path(result["markdown"])
    payload = Path(result["json"])
    assert markdown.is_file() and payload.is_file()
    text = markdown.read_text(encoding="utf-8")
    assert "DreamAV 安全体检报告" in text
    assert "防护检查" in text
    assert "安全评分" not in text and "评分构成" not in text
    data = json.loads(payload.read_text(encoding="utf-8"))
    assert "score" in data and "guard" in data and "limitations" in data
