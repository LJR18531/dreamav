from __future__ import annotations

import os

from dreamav.scan import process_actions


def test_refuse_critical_pid() -> None:
    result = process_actions.terminate(4)
    assert result["ok"] is False
    assert "关键" in result["error"]


def test_refuse_self() -> None:
    result = process_actions.terminate(os.getpid())
    assert result["ok"] is False
    assert "自身" in result["error"]


def test_invalid_pid() -> None:
    result = process_actions.terminate(0)
    assert result["ok"] is False
