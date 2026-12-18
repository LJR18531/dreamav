from __future__ import annotations

from pathlib import Path

from dreamav.scan import url_feeds, url_library


def test_parse_hosts_formats() -> None:
    text = """
    # comment
    0.0.0.0 bad-one.example.com
    127.0.0.1 bad-two.example.net # inline
    bad-three.example.org
    not-a-domain.txt
    """
    domains = url_feeds.parse_hosts(text)
    assert domains == ["bad-one.example.com", "bad-two.example.net", "bad-three.example.org"]


def test_update_merges_public_feeds(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    fixtures = {
        url_feeds.PUBLIC_FEEDS[0]["url"]: "0.0.0.0 one.example-bad.com\n",
        url_feeds.PUBLIC_FEEDS[1]["url"]: "0.0.0.0 two.example-bad.net\n",
        url_feeds.PUBLIC_FEEDS[2]["url"]: "one.example-bad.com\nthree.example-bad.org\n",
    }

    def fake_fetch(url: str, timeout: float) -> str:
        return fixtures[url]

    feed_ids = [feed["id"] for feed in url_feeds.PUBLIC_FEEDS[:3]]
    result = url_feeds.update(feed_ids, fetcher=fake_fetch)
    assert result["ok"] is True
    assert result["count"] == 3
    data = url_library.load()
    assert data["domains"] == ["one.example-bad.com", "two.example-bad.net", "three.example-bad.org"]
    assert len(data["feeds"]) == 3
    status = url_feeds.status()
    assert status["count"] == 3 and len(status["feeds"]) == 3


def test_update_handles_one_feed_failure(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    good = url_feeds.PUBLIC_FEEDS[1]["url"]

    def fake_fetch(url: str, timeout: float) -> str:
        if url == good:
            return "0.0.0.0 good.example-bad.net\n"
        raise TimeoutError("simulated")

    result = url_feeds.update(fetcher=fake_fetch)
    assert result["ok"] is True
    assert result["count"] == 1
    assert any(not item["ok"] for item in result["feeds"])


def test_successful_feed_refresh_removes_revoked_domain(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    feed = url_feeds.PUBLIC_FEEDS[0]
    url_feeds.update([feed["id"]], fetcher=lambda _url, _timeout: "old-bad.example.com\n")
    url_feeds.update([feed["id"]], fetcher=lambda _url, _timeout: "new-bad.example.com\n")
    assert url_library.lookup("old-bad.example.com") is None
    assert url_library.lookup("new-bad.example.com")


def test_feed_revocation_preserves_local_and_other_feed_sources(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    a, b = url_feeds.PUBLIC_FEEDS[:2]
    fixtures = {a["id"]: "shared-bad.example.com\nlocal-bad.example.com\n",
                b["id"]: "shared-bad.example.com\n"}
    url_feeds.update([a["id"], b["id"]], fetcher=lambda url, _timeout:
                     fixtures[next(f["id"] for f in (a, b) if f["url"] == url)])
    # 本地导入同域保留已有 feed provenance。
    url_library.import_text("local-bad.example.com\n", source="用户导入")
    # 重新建立合并库后撤销 feed A 的域名贡献，同时保留 B 和本地来源。
    fixtures[a["id"]] = ""
    url_feeds.update([a["id"]], fetcher=lambda url, _timeout:
                     fixtures[next(f["id"] for f in (a, b) if f["url"] == url)])
    assert url_library.lookup("shared-bad.example.com")
    assert url_library.lookup("local-bad.example.com")
    row = url_library.lookup("shared-bad.example.com")
    assert row and row["categories"] == [b["category"]]


def test_failed_feed_retains_its_previous_contribution(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    feed = url_feeds.PUBLIC_FEEDS[0]
    url_feeds.update([feed["id"]], fetcher=lambda _url, _timeout: "kept-bad.example.com\n")
    result = url_feeds.update([feed["id"]], fetcher=lambda _url, _timeout:
                              (_ for _ in ()).throw(TimeoutError("offline")))
    assert result["ok"] is False
    assert url_library.lookup("kept-bad.example.com")
