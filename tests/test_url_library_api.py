from __future__ import annotations

from pathlib import Path

from dreamav.gui_web.api import WebApi
from dreamav.scan import url_library


def test_webapi_url_library_import_export(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    api = WebApi()
    imported = api.url_import_text(
        "https://bad-one.com/a\nhttps://bad-two.net/b\nbad-one.com\n",
        source="Huorong 导出", source_file="huorong.json",
    )
    assert imported["ok"] is True and imported["count"] == 2
    status = api.url_library_status()
    assert status["ok"] is True and status["count"] == 2
    exported = api.url_export()
    assert "bad-one.com" in exported["text"] and exported["count"] == 2
    search = api.url_search("bad-", 10)
    assert search["ok"] is True and any(row["domain"] == "bad-one.com" for row in search["items"])
    lookup = api.url_lookup("bad-one.com")
    assert lookup["ok"] is True and lookup["found"] is True
    nested = api.url_lookup("login.bad-one.com")
    assert nested["ok"] is True and nested["found"] is True
    assert nested["item"]["domain"] == "bad-one.com"
    feed_status = api.url_feeds_status()
    assert feed_status["ok"] is True and "auto" in feed_status
    assert api.url_clear()["removed"] == 2
    assert api.url_library_status()["count"] == 0
