from __future__ import annotations

from dreamav.gui_web.api import WebApi


def test_overview_contains_score_guard_history_url() -> None:
    result = WebApi().overview()
    assert result["ok"] is True
    assert "score" in result and result["score"]["ok"] is True
    assert "guard" in result and "running" in result["guard"]
    assert "history" in result and "summary" in result["history"]
    assert "url" in result and "count" in result["url"]
    assert 0 <= result["score"]["score"] <= 100
