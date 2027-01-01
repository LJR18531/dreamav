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


def test_lookup_domain_matches_only_label_boundaries(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    url_library.import_text("bad-example.com\n")
    assert url_library.lookup_domain("bad-example.com")
    assert url_library.lookup_domain("a.b.bad-example.com")["domain"] == "bad-example.com"
    assert url_library.lookup_domain("BAD-EXAMPLE.COM.")["domain"] == "bad-example.com"
    assert url_library.lookup_domain("notbad-example.com") is None
    assert url_library.lookup_domain("bad-example.com.evil") is None


def test_import_text_merges_existing_feed_sources(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    url_library.import_text("shared.bad-example.com\n", source="用户导入")
    assert url_library.lookup("shared.bad-example.com")["sources"] == ["用户导入"]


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


def test_gzip_payload_fallback_and_no_duplicate_index(tmp_path: Path, monkeypatch) -> None:
    import gzip
    import os
    import sqlite3

    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "url_blacklist.json")
    url_library.import_text("gz.example-bad.com\n", source="发布包")
    db = url_library._db_path()
    con = sqlite3.connect(db)
    try:
        indexes = {row[0] for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
    finally:
        con.close()
    assert "idx_domains_domain" not in indexes
    assert url_library.lookup("gz.example-bad.com")["sources"] == ["发布包"]

    plain = url_library.URL_LIBRARY_FILE
    gz_path = url_library._gzip_path()
    st = plain.stat()
    with plain.open("rb") as src, gzip.open(gz_path, "wb", compresslevel=9) as dst:
        dst.write(src.read())
    os.utime(gz_path, ns=(st.st_atime_ns, st.st_mtime_ns))
    plain.unlink()
    assert not plain.exists()
    assert url_library.load()["domains"] == ["gz.example-bad.com"]
    assert url_library.export_text().strip() == "gz.example-bad.com"
    assert url_library.status()["count"] == 1
    db.unlink()
    assert url_library.lookup("gz.example-bad.com")["domain"] == "gz.example-bad.com"


def test_huorong_status_is_read_only_shape() -> None:
    status = url_library.huorong_status()
    assert "installed" in status and "databases" in status
    assert status["note"]
