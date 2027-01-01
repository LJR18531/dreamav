from __future__ import annotations

import os
import subprocess
import sys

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


def test_terminate_runs_pre_termination_forensics(monkeypatch, tmp_path) -> None:
    calls = []

    def fake_capture(pid, **kwargs):
        calls.append((pid, kwargs))
        return {"ok": True, "pid": pid, "directory": str(tmp_path),
                "regions": 2, "total_bytes": 8192,
                "manifest": {"regions": [{}, {}], "total_bytes": 8192},
                "peb_findings": [{"type": "peb.test"}], "errors": []}

    import dreamav.forensics as forensics
    monkeypatch.setattr(forensics, "pre_termination_capture", fake_capture)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        result = process_actions.terminate(
            proc.pid, capture_forensics=True, forensics_dir=str(tmp_path),
            max_forensics_bytes=8192)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
    assert result["ok"] is True
    assert calls and calls[0][0] == proc.pid
    assert calls[0][1]["reason"] == "pre_terminate"
    assert result["forensics"]["ok"] is True
    assert result["forensics"]["regions"] == 2
