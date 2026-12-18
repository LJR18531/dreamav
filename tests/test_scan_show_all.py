from __future__ import annotations

import threading
import time
from pathlib import Path

from dreamav.gui_web.api import WebApi


def test_show_all_keeps_clean_results(tmp_path: Path) -> None:
    sample = tmp_path / "clean.txt"
    sample.write_text("harmless local test file\n", encoding="utf-8")
    api = WebApi()
    started = api.start_scan({
        "mode": "custom",
        "targets": [str(tmp_path)],
        "options": {
            "engines": ["hashes"],
            "depth": 0,
            "profile": "ultra",
            "show_all": True,
        },
    })
    assert started.get("ok") is True
    deadline = time.time() + 30
    while time.time() < deadline:
        if not api._progress.get("running") and api._thread and not api._thread.is_alive():
            break
        time.sleep(0.05)
    assert any(
        getattr(getattr(result, "verdict", None), "value", "") == "clean"
        for result in api._results
    ), api._results


def test_start_scan_rejects_finishing_thread() -> None:
    api = WebApi()
    release = threading.Event()
    old = threading.Thread(target=release.wait, daemon=True)
    old.start()
    try:
        api._thread = old
        api._progress["running"] = False
        result = api.start_scan({"mode": "quick", "targets": ["."]})
        assert result.get("ok") is False
        assert "收尾" in str(result.get("error") or "")
    finally:
        release.set()
        old.join(2)
