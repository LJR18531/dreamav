"""邮件正文 HTTP(S) 链接提取与本地恶意网址库/白名单比对（不访问链接）。"""
from __future__ import annotations

import hashlib
from email.message import EmailMessage
from pathlib import Path

from dreamav.gui_web.api import WebApi
from dreamav.scan.mail import extract_body_urls, scan_email_file
from dreamav.scan.verdict import ScanResult, Verdict


class FakeScanner:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, data: bytes, label: str) -> ScanResult:
        self.calls.append(label)
        return ScanResult(label, hashlib.sha256(data).hexdigest(), len(data), Verdict.CLEAN, 0.0,
                          reasons=["clean"])


def _body_mail() -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "账户安全验证"
    msg["From"] = "notice@example.test"
    msg.set_content("请访问 https://plain.test/a. 以及 hxxp://evil[.]test/login 。重复：https://plain.test/a")
    msg.add_alternative(
        '<p>点击 <a href="https://phish.test/x?b=2&amp;c=3">这里</a> 或 https://allow.test/ok</p>'
        '<a href="javascript:alert(1)">script</a><a href="mailto:x@example.test">mail</a>'
        '<img src="https://img.test/pixel.png"><a href="https://user:secret@cred.test/p">cred</a>',
        subtype="html")
    msg.add_attachment(b"https://attachment.test/ignored", maintype="text", subtype="plain",
                       filename="note.txt")
    return msg


def _write(tmp_path: Path, message: EmailMessage, name: str = "phish.eml") -> Path:
    path = tmp_path / name
    path.write_bytes(message.as_bytes())
    return path


def test_body_urls_are_normalized_deduplicated_and_never_from_attachments(tmp_path: Path) -> None:
    path = _write(tmp_path, _body_mail())
    urls, truncated = extract_body_urls(path.read_bytes())
    assert truncated is False
    by_url = {item["url"]: item for item in urls}
    assert "https://plain.test/a" in by_url and by_url["https://plain.test/a"]["source"] in ("text", "html_href")
    assert "http://evil.test/login" in by_url and by_url["http://evil.test/login"]["defanged"] is True
    assert "https://phish.test/x?b=2&c=3" in by_url
    assert "https://allow.test/ok" in by_url
    cred = by_url["https://cred.test/p"]
    assert cred["domain"] == "cred.test" and "secret" not in cred["url"] and "user" not in cred["url"]
    domains = {item["domain"] for item in urls}
    assert "img.test" not in domains and "attachment.test" not in domains and "example.test" not in domains
    assert len(urls) == len(by_url)  # 去重


def test_url_budget_and_body_byte_budget_mark_truncation(tmp_path: Path) -> None:
    msg = EmailMessage()
    msg.set_content("x" * 2000 + " " + " ".join(f"https://u{i}.test/{i}" for i in range(8)) + " " + "x" * 3000)
    data = msg.as_bytes()
    urls, truncated = extract_body_urls(data, max_urls=3)
    assert len(urls) == 3 and truncated is True
    urls2, truncated2 = extract_body_urls(data, max_urls=50, max_body_bytes=1024)
    assert truncated2 is True and len(urls2) < 8


def test_scan_report_local_lookup_results_and_verdict_precedence(tmp_path: Path) -> None:
    path = _write(tmp_path, _body_mail())

    def lookup(url: str, host: str):
        if host == "evil.test" or host == "phish.test":
            return {"verdict": "malicious", "matched_domain": "evil.test" if host == "evil.test" else host,
                    "match_type": "suffix" if host == "evil.test" else "exact",
                    "categories": ["钓鱼"], "sources": ["测试源"]}
        if host == "allow.test":
            return {"verdict": "allowed", "allow_pattern": "*.allow.test"}
        return {"verdict": "unknown"}

    scanner = FakeScanner()
    report = scan_email_file(path, scanner, url_lookup=lookup)
    assert report["ok"] and report["verdict"] == "malicious"
    assert report["attachment_count"] == 1 and scanner.calls == ["phish.eml!note.txt"]
    assert report["url_count"] == 5
    assert report["url_malicious_count"] == 2 and report["url_allowed_count"] == 1
    assert report["url_unknown_count"] == 2 and report["url_error_count"] == 0
    evil = next(item for item in report["urls"] if item["domain"] == "evil.test")
    assert evil["verdict"] == "malicious" and evil["matched_domain"] == "evil.test"
    assert evil["categories"] == ["钓鱼"] and "没有访问" in report["note"]
    # 未提供查询回调时只提取不判断；不能被误当作本地库恶意命中。
    unchecked = scan_email_file(path, FakeScanner())
    assert unchecked["verdict"] == "clean" and unchecked["url_malicious_count"] == 0
    assert all(item["verdict"] == "unchecked" for item in unchecked["urls"])
    assert "未检查" in unchecked["note"]
    # 单个查询异常导致无法完整判断；有恶意命中时恶意优先。
    def broken(url: str, host: str):
        if host == "evil.test":
            return {"verdict": "malicious"}
        raise RuntimeError("lookup failed")
    errored = scan_email_file(path, FakeScanner(), url_lookup=broken)
    assert errored["verdict"] == "malicious"
    error_by_domain = {item["domain"]: item["verdict"] for item in errored["urls"]}
    assert error_by_domain["evil.test"] == "malicious"
    assert all(value == "error" for domain, value in error_by_domain.items() if domain != "evil.test")
    # 无恶意命中但有查询错误 -> error；查询全正常但链接被截断 -> partial。
    safe_msg = EmailMessage()
    safe_msg.set_content("https://unknown.test/x")
    safe_path = _write(tmp_path, safe_msg, "safe.eml")
    assert scan_email_file(safe_path, FakeScanner(), url_lookup=broken)["verdict"] == "error"
    many = EmailMessage()
    many.set_content(" ".join(f"https://u{i}.test/x" for i in range(5)))
    many_path = _write(tmp_path, many, "many.eml")
    partial = scan_email_file(many_path, FakeScanner(), max_urls=2, url_lookup=lambda u, h: {"verdict": "unknown"})
    assert partial["verdict"] == "partial" and partial["urls_truncated"] is True and partial["limits_hit"] is True
    assert "达到上限" in partial["note"]


def test_api_uses_allowlist_before_local_url_library_and_never_calls_engine_on_plain_urls(
        tmp_path: Path, monkeypatch) -> None:
    from dreamav.scan import url_allowlist, url_library

    msg = EmailMessage()
    msg["Subject"] = "lookup"
    msg.set_content("https://bad.test/a https://allowed.test/b https://unknown.test/c")
    path = _write(tmp_path, msg, "api.eml")
    seen: list[tuple[str, str]] = []

    def fake_match(host: str):
        seen.append(("allow", host))
        return {"pattern": "allowed.test"} if host == "allowed.test" else None

    def fake_lookup(host: str):
        seen.append(("library", host))
        if host == "bad.test":
            return {"domain": "bad.test", "matched_domain": host, "match_type": "exact",
                    "categories": ["恶意"], "sources": ["fixture"]}
        return None

    monkeypatch.setattr(url_allowlist, "match_domain", fake_match)
    monkeypatch.setattr(url_library, "lookup_domain", fake_lookup)

    class ExplodingEngine:
        def scan_bytes(self, *args, **kwargs):
            raise AssertionError("无附件时不应调用附件引擎")

    api = WebApi(project_root=tmp_path)
    api.engine = ExplodingEngine()
    report = api.mail_scan(str(path))
    assert report["ok"] and report["verdict"] == "malicious"
    assert report["url_count"] == 3 and report["url_malicious_count"] == 1
    assert report["url_allowed_count"] == 1 and report["url_unknown_count"] == 1
    by_domain = {item["domain"]: item for item in report["urls"]}
    assert by_domain["allowed.test"]["verdict"] == "allowed"
    assert by_domain["allowed.test"]["allow_pattern"] == "allowed.test"
    assert by_domain["bad.test"]["verdict"] == "malicious"
    assert by_domain["unknown.test"]["verdict"] == "unknown"
    # 白名单域名不应进入本地黑名单查询。
    assert ("library", "allowed.test") not in seen

    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "mail_scan.js").read_text(encoding="utf-8")
    source = (root / "dreamav" / "scan" / "mail.py").read_text(encoding="utf-8")
    assert "正文 HTTP(S) 链接" in html and "不做邮件认证或发件人信誉判定" in html
    for token in ("URL_VERDICT_LABELS", "本地恶意网址库命中", "本地库未命中（不代表安全）",
                  "urls_truncated", "url_malicious_count", "未访问链接"):
        assert token in js
    for token in ("def extract_body_urls", "url_lookup: Callable", "_normalize_url_candidate"):
        assert token in source
    for forbidden in ("urllib.request", "requests.", "socket."):
        assert forbidden not in source
