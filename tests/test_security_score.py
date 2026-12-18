from __future__ import annotations

from dreamav.gui_web.api import WebApi


def test_security_score_shape() -> None:
    result = WebApi().security_score()
    assert result["ok"] is True
    assert 0 <= result["score"] <= 100
    assert result["grade"] in ("优秀", "良好", "一般", "风险")
    assert len(result["components"]) == 5
    assert "不是安全认证" in result["note"]
