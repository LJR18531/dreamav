"""R0 ``file-events`` collection loop: bounded waits, streaming, summaries."""
from __future__ import annotations

import io
import json
import time
from contextlib import redirect_stdout

import pytest

from dreamav.r0.__main__ import _collect_file_events, main


class FakeClient:
    """Scripted filter client: items are dicts or exception instances."""

    def __init__(self, script: list[object], *, delay: float = 0.0) -> None:
        self._script = list(script)
        self._delay = delay
        self.waits: list[float | None] = []

    def read_event(self, timeout: float | None = None) -> dict:
        self.waits.append(timeout)
        if not self._script:
            if self._delay:
                time.sleep(self._delay)
            raise TimeoutError("no event")
        item = self._script.pop(0)
        if isinstance(item, BaseException):
            if self._delay:
                time.sleep(self._delay)
            raise item
        assert isinstance(item, dict)
        return item


def test_idle_timeout_returns_empty_without_blocking() -> None:
    client = FakeClient([])
    result = _collect_file_events(client, limit=5, timeout=0.01, duration=0.0)
    assert result["ok"] is True
    assert result["count"] == 0
    assert result["events"] == []
    assert result["timed_out"] is True
    assert len(client.waits) == 1


def test_collects_up_to_limit_and_streams() -> None:
    events = [{"path": "a.exe"}, {"path": "b.exe"}, {"path": "c.exe"}]
    client = FakeClient(list(events))
    streamed: list[dict] = []
    result = _collect_file_events(client, limit=2, timeout=0.5, duration=0.0,
                                  emit=streamed.append)
    assert result["count"] == 2
    assert result["timed_out"] is False
    assert streamed == events[:2]
    assert client.waits == [0.5, 0.5]


def test_limit_reached_is_not_marked_timed_out() -> None:
    client = FakeClient([{"path": "a.exe"}, {"path": "b.exe"}])
    result = _collect_file_events(client, limit=2, timeout=0.5, duration=0.0)
    assert result["count"] == 2
    assert result["timed_out"] is False


def test_duration_window_keeps_waiting_after_idle_timeout() -> None:
    client = FakeClient([TimeoutError("idle"), {"path": "late.exe"}], delay=0.005)
    result = _collect_file_events(client, limit=5, timeout=0.01, duration=0.06)
    assert result["count"] == 1
    assert result["events"] == [{"path": "late.exe"}]
    assert result["timed_out"] is True
    assert len(client.waits) >= 3


def test_zero_limit_is_immediate() -> None:
    client = FakeClient([{"path": "never.exe"}])
    result = _collect_file_events(client, limit=0, timeout=1.0, duration=0.0)
    assert result["count"] == 0
    assert client.waits == []


def test_cli_reports_unavailable_filter_as_json_error(monkeypatch) -> None:
    from dreamav.r0 import __main__ as cli
    from dreamav.r0.filter_client import FilterError

    def boom(*_args, **_kwargs):
        raise FilterError("DreamAVFilter 端口未连接")

    monkeypatch.setattr(cli, "FilterClient", boom)
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = main(["file-events", "--limit", "3", "--timeout", "0.1"])
    payload = json.loads(buffer.getvalue())
    assert code == 2
    assert payload["ok"] is False
    assert "DreamAVFilter" in payload["error"]


@pytest.mark.parametrize("value,expected", [(0, 0), (-3, 0)])
def test_negative_and_zero_limits_are_clamped(value: int, expected: int) -> None:
    result = _collect_file_events(FakeClient([]), limit=value, timeout=0.01, duration=0.0)
    assert result["count"] == expected
