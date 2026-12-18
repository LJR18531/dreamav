from __future__ import annotations

from pathlib import Path

from dreamav.scan import url_library


def test_extract_domains_from_huorong_like_text() -> None:
    text = r'''
    {"rules":[
      {"name":"bad","url":"https://Bad-Domain.com:8443/path?q=1"},
      {"url":"http://evil-download.net/a.exe"},
      {"domain":"*.phish-login.org"}
    ]}
    bad-domain.com,https://evil-download.net/other
    not-a-domain.txt
    http://192.168.1.1/admin
    http://localhost:8080/
    '''
    domains = url_library.extract_domains(text)
    assert domains == ["bad-domain.com", "evil-download.net", "phish-login.org"], domains


def test_library_limit_is_5m() -> None:
    assert url_library.MAX_DOMAINS == 5_000_000


def test_import_export_and_clear(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "url_blacklist.json")
    text = "https://one.example-bad.com/x\nhttps://two.example-bad.net/y\none.example-bad.com\n"
    payload = url_library.import_text(text, source="Huorong 导出")
    assert payload["count"] == 2
    assert payload["source"] == "Huorong 导出"
    assert url_library.load()["domains"] == ["one.example-bad.com", "two.example-bad.net"]
    assert "one.example-bad.com" in url_library.export_text()
    status = url_library.status()
    assert status["count"] == 2 and status["ok"] is True
    assert url_library.clear() == 2
    assert url_library.status()["count"] == 0


def test_huorong_status_is_read_only_shape() -> None:
    status = url_library.huorong_status()
    assert "installed" in status and "databases" in status
    assert status["note"]
