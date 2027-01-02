"""普通 ETW 采集/解析能力（不运行 logman，不触碰 ETW-TI）。"""

from __future__ import annotations

from pathlib import Path

from dreamav import etw


def test_etw_provider_and_capability_matrix_are_honest() -> None:
    assert "kernel-process" in etw.PROVIDERS
    caps = etw.capabilities()
    assert caps["etw_file"] is True
    # 官方 ETW-TI 授权仍不可得；实验性 sidecar 路径单独标记。
    assert caps["etw_ti"] is False
    assert caps["etw_ti_experimental"] is False
    assert "testsigning" in caps["reason"]
    assert "PPL-like" in caps["reason"]


def test_retired_trace_rejected_without_starting_logman(monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("no host calls")

    monkeypatch.setattr(etw, "_is_admin", forbidden)
    monkeypatch.setattr(etw, "_run", forbidden)
    session = etw.TraceSession()
    for result in (session.start(), session.start("ETW-TI")):
        assert not result["ok"] and "已停用" in result["error"]
    assert not session.status()["running"]


def test_parse_events_includes_event_data(tmp_path: Path) -> None:
    xml = tmp_path / "events.xml"
    xml.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><Provider Name="Microsoft-Windows-Kernel-Process"/>'
        '<EventID>1</EventID><TimeCreated SystemTime="2026-12-12T00:00:00Z"/>'
        '<Execution ProcessID="4242" ThreadID="1"/></System>'
        '<EventData><Data Name="ImageName">C:\\Windows\\System32\\cmd.exe</Data>'
        '<Data Name="ParentProcessID">100</Data></EventData>'
        '</Event></Events>\n', encoding="utf-8")
    rows = etw._parse_events(xml)
    assert len(rows) == 1
    assert rows[0]["provider"] == "Microsoft-Windows-Kernel-Process"
    assert rows[0]["event_id"] == "1"
    assert rows[0]["fields"]["ImageName"].endswith("cmd.exe")
    assert rows[0]["fields"]["ParentProcessID"] == "100"
