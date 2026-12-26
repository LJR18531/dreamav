"""Web 永不拦截白名单：通配、原地编辑、版本冲突及查询桥接。"""
from __future__ import annotations

import json
import threading
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.scan import url_allowlist, url_library


def _files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(url_library, "URL_LIBRARY_FILE", tmp_path / "urls.json")
    monkeypatch.setattr(url_allowlist, "ALLOWLIST_FILE", tmp_path / "url_allowlist.json")


def test_normalize_pattern_supports_wildcard_and_rejects_broad_or_ambiguous_input() -> None:
    assert url_allowlist.normalize_pattern("*.DP.CleanIP.io.") == {
        "pattern": "*.dp.cleanip.io", "domain": "dp.cleanip.io", "wildcard": True}
    assert url_allowlist.normalize_pattern("Example.com") == {
        "pattern": "example.com", "domain": "example.com", "wildcard": False}
    assert url_allowlist.normalize_pattern("https://*.dp.cleanip.io/")["domain"] == "dp.cleanip.io"
    for bad in ("", "http://", "https://example.com/path", "example.com:8080",
                "user@example.com", "192.168.1.5", "localhost", "foo.local",
                "bad domain.com", "*.", "a" * 260 + ".com"):
        with pytest.raises(url_allowlist.AllowlistError):
            url_allowlist.normalize_pattern(bad)


def test_crud_edit_toggle_revision_and_domain_boundary(tmp_path: Path, monkeypatch) -> None:
    _files(tmp_path, monkeypatch)
    first = url_allowlist.add_rule("*.dp.cleanip.io", "CDN 随机前缀")
    assert first["pattern"] == "*.dp.cleanip.io" and first["revision"] == 1
    assert first["enabled"] is True
    with pytest.raises(url_allowlist.AllowlistError, match="已在白名单"):
        url_allowlist.add_rule("dp.cleanip.io")  # 同域的通配/非通配不重复创建
    second = url_allowlist.add_rule("example.com", "公司网站")
    assert url_allowlist.status()["count"] == 2

    # 域名边界：子域/自身命中，伪造后缀不命中，停用立即失效。
    assert url_allowlist.is_allowed("f10.abc.dp.cleanip.io")
    assert url_allowlist.is_allowed("dp.cleanip.io")
    assert url_allowlist.is_allowed("www.example.com")
    assert not url_allowlist.is_allowed("notdp.cleanip.io")
    assert not url_allowlist.is_allowed("dp.cleanip.io.evil")
    disabled = url_allowlist.update_rule(second["id"], enabled=False, expected_revision=1)
    assert disabled["revision"] == 2 and disabled["enabled"] is False
    assert not url_allowlist.is_allowed("www.example.com")
    assert url_allowlist.is_allowed("f10.abc.dp.cleanip.io")

    # 原地编辑：ID 不变，旧域名不再放行，新域名/备注持久化；过期 revision 拒绝覆盖。
    edited = url_allowlist.update_rule(first["id"], pattern="*.partner.example.net",
                                       note="改到合作方域名", expected_revision=1)
    assert edited["id"] == first["id"] and edited["revision"] == 2
    assert edited["domain"] == "partner.example.net" and edited["note"] == "改到合作方域名"
    assert not url_allowlist.is_allowed("f10.abc.dp.cleanip.io")
    assert url_allowlist.is_allowed("x.partner.example.net")
    with pytest.raises(url_allowlist.AllowlistError, match="已.*修改"):
        url_allowlist.update_rule(first["id"], note="stale", expected_revision=1)
    with pytest.raises(url_allowlist.AllowlistError, match="已.*修改"):
        url_allowlist.remove_rule(first["id"], expected_revision=1)
    assert url_allowlist.remove_rule(first["id"], expected_revision=2) is True
    assert not url_allowlist.remove_rule(first["id"], expected_revision=2)

    # 持久化与状态计数
    reloaded = json.loads((tmp_path / "url_allowlist.json").read_text(encoding="utf-8"))
    assert [row["id"] for row in reloaded["rules"]] == [second["id"]]
    status = url_allowlist.status()
    assert status["count"] == 1 and status["enabled_count"] == 0


def test_webapi_allowlist_overrides_only_matching_blocked_domains_and_supports_edit(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _files(tmp_path, monkeypatch)
    blocked = url_library.import_text(
        "https://f10.7899c7.dp.cleanip.io/x\nhttps://www.example.com/\nhttps://evil.test-bad.net/\n")
    assert blocked["count"] == 3
    api = WebApi()
    assert api.url_lookup("f10.7899c7.dp.cleanip.io")["found"] is True
    assert api.url_allowlist_add("*.dp.cleanip.io", "业务 CDN")["ok"] is True
    allowed = api.url_lookup("f10.7899c7.dp.cleanip.io")
    assert allowed["ok"] is True and allowed["found"] is False and allowed["allowed"] is True
    assert allowed["allow_rule"]["pattern"] == "*.dp.cleanip.io"
    # 白名单不误放其它域，也不删除原始黑名单（黑名单仍可搜索/导出）。
    assert api.url_lookup("www.example.com")["found"] is True
    assert api.url_lookup("evil.test-bad.net")["found"] is True
    assert api.url_search("dp.cleanip.io", 10)["items"][0]["domain"] == "f10.7899c7.dp.cleanip.io"

    status = api.url_allowlist_status()
    assert status["ok"] and status["count"] == 1
    record = status["rules"][0]
    # 原地编辑已有白名单；旧规则失效、新规则立即生效。
    edited = api.url_allowlist_update(record["id"], "example.com", "改到 example", None, 1)
    assert edited["ok"] is True and edited["rule"]["revision"] == 2
    assert api.url_lookup("www.example.com")["allowed"] is True
    assert api.url_lookup("f10.7899c7.dp.cleanip.io")["found"] is True
    stale = api.url_allowlist_update(record["id"], note="stale", expected_revision=1)
    assert stale["ok"] is False and "修改" in stale["error"]
    # 停用后黑名单恢复，重新启用后再次豁免。
    off = api.url_allowlist_update(record["id"], None, None, False, 2)
    assert off["ok"] and api.url_lookup("www.example.com")["found"] is True
    on = api.url_allowlist_update(record["id"], None, None, True, 3)
    assert on["ok"] and api.url_lookup("www.example.com")["allowed"] is True
    removed = api.url_allowlist_remove(record["id"], 4)
    assert removed["ok"] and api.url_lookup("www.example.com")["found"] is True


def test_corrupt_allowlist_fails_closed_without_disabling_blocking(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    _files(tmp_path, monkeypatch)
    (tmp_path / "url_allowlist.json").write_text("{broken", encoding="utf-8")
    url_library.import_text("bad-site.net\n")
    api = WebApi()
    status = api.url_allowlist_status()
    assert status["ok"] is False
    assert api.url_lookup("bad-site.net")["found"] is True  # 损坏白名单不能反向放行
    with pytest.raises(url_allowlist.AllowlistError):
        url_allowlist.add_rule("example.com")
    with pytest.raises(url_allowlist.AllowlistError):
        url_allowlist.list_rules()


def test_web_allowlist_ui_and_endpoint_gates_are_wired(monkeypatch: pytest.MonkeyPatch) -> None:
    from dreamav.gui_web import server

    for name in ("url_allowlist_status", "url_allowlist_add", "url_allowlist_update",
                 "url_allowlist_remove"):
        assert name in server._ALLOWED
    for name in ("url_allowlist_add", "url_allowlist_update", "url_allowlist_remove"):
        assert name in server._GUARD_WRITES and name in server._ACCESS_PROTECTED
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "url_allowlist.js").read_text(encoding="utf-8")
    app = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    for token in ("url-allowlist-card", "url-allow-pattern", "url-allow-save",
                  "url-allow-cancel", "url-allow-search", "url-allow-list",
                  'src="url_allowlist.js"'):
        assert token in html
    for token in ("url_allowlist_add", "url_allowlist_update", "url_allowlist_remove",
                  "url_allowlist_status", "data-allow-edit",
                  "url_allowlist_update', editing.id, pattern, note, null, editing.revision"):
        assert token in js
    assert "url_allowlist_update" in app and "window.confirm(" in js


def test_readonly_lookup_bridge_exposes_allowlist_and_hides_matching_blocks(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from http.server import ThreadingHTTPServer
    from dreamav.gui_web import server

    _files(tmp_path, monkeypatch)
    url_library.import_text("f10.abc.dp.cleanip.io\n")
    url_allowlist.add_rule("*.dp.cleanip.io")
    api = WebApi()
    handler = type("BoundAllowLookup", (server._LookupHandler,), {"api": api})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        with urllib.request.urlopen(base + "/api/url_allowlist", timeout=3) as response:
            data = json.loads(response.read().decode("utf-8"))
        assert data == {"ok": True, "domains": ["dp.cleanip.io"], "patterns": ["*.dp.cleanip.io"]}
        query = urllib.parse.urlencode({"domain": "f10.abc.dp.cleanip.io"})
        with urllib.request.urlopen(base + "/api/url_lookup?" + query, timeout=3) as response:
            result = json.loads(response.read().decode("utf-8"))
        assert result["ok"] is True and result["found"] is False and result["allowed"] is True
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)
