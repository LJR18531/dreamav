from __future__ import annotations

from pathlib import Path

from dreamav.gui_web.api import WebApi


def test_extract_reported_files_copies_without_moving(tmp_path: Path, monkeypatch) -> None:
    sample = tmp_path / "bad.exe"
    sample.write_bytes(b"demo-malware")
    target = tmp_path / "extracted"

    def fake_load(limit: int = 200):
        return [{
            "threats": [{
                "path": str(sample),
                "verdict": "malicious",
                "score": 0.99,
                "reasons": ["test"],
            }],
        }]

    monkeypatch.setattr("dreamav.scan.history.load", fake_load)
    api = WebApi()
    api._guard = None
    result = api.extract_reported_files(str(target), True)
    assert result["ok"] is True
    assert result["copied"] == 1
    assert sample.is_file()
    copied = list(target.glob("*.exe"))
    assert copied and copied[0].read_bytes() == b"demo-malware"
    assert (target / "manifest.csv").is_file()
