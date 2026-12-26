"""邮件附件防护：标准 .eml 安全解码、大小上限、引擎结果与 API/UI 接线。"""
from __future__ import annotations

import hashlib
import json
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest

from dreamav.gui_web.api import WebApi
from dreamav.scan.mail import MailError, extract_attachments, scan_email_file
from dreamav.scan.verdict import ScanResult, Verdict


class FakeScanner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, bytes]] = []

    def __call__(self, data: bytes, label: str) -> ScanResult:
        self.calls.append((label, data))
        digest = hashlib.sha256(data).hexdigest()
        if b"RAISE" in data:
            raise RuntimeError("scanner failed")
        if b"EICAR-TEST-MALICIOUS" in data:
            return ScanResult(label, digest, len(data), Verdict.MALICIOUS, 0.99,
                              reasons=["测试恶意附件"])
        if b"SUSPICIOUS" in data:
            return ScanResult(label, digest, len(data), Verdict.SUSPICIOUS, 0.65,
                              reasons=["可疑特征"])
        return ScanResult(label, digest, len(data), Verdict.CLEAN, 0.01, reasons=["clean"])


def _write_eml(tmp_path: Path, message: EmailMessage, name: str = "sample.eml") -> Path:
    path = tmp_path / name
    path.write_bytes(message.as_bytes())
    return path


def _basic_mail() -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "季度报告与附件"
    msg["From"] = "sender@example.test"
    msg["To"] = "victim@example.test"
    msg["Message-ID"] = "<sample@example.test>"
    msg.set_content("这是正文，不应作为附件交给扫描器。")
    msg.add_attachment(b"EICAR-TEST-MALICIOUS payload", maintype="application",
                       subtype="octet-stream", filename="../../evil\\可疑文档.bin")
    msg.add_attachment(b"ordinary benign bytes", maintype="application", subtype="pdf",
                       filename="report.pdf")
    return msg


def test_eml_attachments_only_are_decoded_sanitized_and_scanned(tmp_path: Path) -> None:
    path = _write_eml(tmp_path, _basic_mail())
    scanner = FakeScanner()
    report = scan_email_file(path, scanner)
    assert report["ok"] is True and report["verdict"] == "malicious"
    assert report["message"]["subject"] == "季度报告与附件"
    assert report["attachment_count"] == 2 and report["limits_hit"] is False
    names = [item["filename"] for item in report["attachments"]]
    assert names == ["可疑文档.bin", "report.pdf"]
    assert [item["verdict"] for item in report["attachments"]] == ["malicious", "clean"]
    assert report["attachments"][0]["sha256"] == hashlib.sha256(b"EICAR-TEST-MALICIOUS payload").hexdigest()
    # 正文不进入附件扫描；标签包含邮件名和净化后的附件名，不包含路径穿越。
    assert len(scanner.calls) == 2
    labels = [label for label, _ in scanner.calls]
    assert labels[0] == "sample.eml!可疑文档.bin" and ".." not in labels[0]
    assert all("这是正文" not in data.decode("utf-8", "ignore") for _, data in scanner.calls)
    # 返回给界面的报告不含附件原始字节，可以安全 JSON 化。
    encoded = json.dumps(report, ensure_ascii=False)
    assert "EICAR-TEST-MALICIOUS payload" not in encoded
    assert all("data" not in item for item in report["attachments"])
    assert report["note"] and "未执行附件" in report["note"]


def test_inline_filename_and_nested_rfc822_attachments_are_found(tmp_path: Path) -> None:
    inner = EmailMessage()
    inner["Subject"] = "内嵌邮件"
    inner.set_content("inner body")
    inner.add_attachment(b"SUSPICIOUS nested bytes", maintype="application", subtype="octet-stream",
                         filename="nested.bin")
    outer = EmailMessage()
    outer["Subject"] = "outer"
    outer.set_content("outer body")
    outer.add_attachment(inner)
    # 内联但有文件名的图片也属于可被滥用的附件载体，应该扫描。
    outer.add_attachment(b"inline image bytes", maintype="image", subtype="png", filename="logo.png",
                         disposition="inline")
    path = _write_eml(tmp_path, outer, "nested.eml")
    scanner = FakeScanner()
    report = scan_email_file(path, scanner)
    names = [item["filename"] for item in report["attachments"]]
    assert "nested.bin" in names and "logo.png" in names
    assert report["verdict"] == "suspicious"
    assert [item["verdict"] for item in report["attachments"] if item["filename"] == "nested.bin"] == ["suspicious"]


def test_attachment_count_size_total_limits_are_explicit_partial(tmp_path: Path) -> None:
    msg = EmailMessage()
    msg["Subject"] = "limits"
    msg.set_content("body")
    msg.add_attachment(b"A" * 100, maintype="application", subtype="octet-stream", filename="a.bin")
    msg.add_attachment(b"B" * 100, maintype="application", subtype="octet-stream", filename="b.bin")
    path = _write_eml(tmp_path, msg)
    scanner = FakeScanner()
    report = scan_email_file(path, scanner, max_attachment_bytes=50)
    assert report["verdict"] == "partial" and report["limits_hit"] is True
    assert report["attachment_count"] == 0 and len(report["skipped"]) == 2
    assert all("单文件大小上限" in item["reason"] for item in report["skipped"])
    assert scanner.calls == []

    msg2 = EmailMessage()
    msg2.set_content("body")
    for index in range(3):
        msg2.add_attachment(bytes([index]) * 20, maintype="application", subtype="octet-stream",
                            filename=f"f{index}.bin")
    path2 = _write_eml(tmp_path, msg2, "many.eml")
    report2 = scan_email_file(path2, FakeScanner(), max_attachments=1)
    assert report2["attachment_count"] == 1 and len(report2["skipped"]) == 2
    assert all("数量超过上限" in item["reason"] for item in report2["skipped"])
    report3 = scan_email_file(path2, FakeScanner(), max_total_attachment_bytes=30)
    assert report3["attachment_count"] == 1 and len(report3["skipped"]) == 2
    assert all("总大小超过上限" in item["reason"] for item in report3["skipped"])
    with pytest.raises(MailError, match="超过"):
        scan_email_file(path, FakeScanner(), max_message_bytes=10)


def test_invalid_formats_scanner_errors_and_empty_attachments_are_reported(tmp_path: Path) -> None:
    msg_path = tmp_path / "outlook.msg"
    msg_path.write_bytes(b"not eml")
    with pytest.raises(MailError, match="MSG"):
        scan_email_file(msg_path, FakeScanner())
    txt = tmp_path / "mail.txt"
    txt.write_text("x", encoding="utf-8")
    with pytest.raises(MailError, match="只接受.*\\.msg"):
        scan_email_file(txt, FakeScanner())
    folder = tmp_path / "folder.eml"
    folder.mkdir()
    with pytest.raises(MailError, match="普通本地"):
        scan_email_file(folder, FakeScanner())

    msg = EmailMessage()
    msg.set_content("body")
    msg.add_attachment(b"RAISE me", maintype="application", subtype="octet-stream", filename="bad.bin")
    msg.add_attachment(b"", maintype="application", subtype="octet-stream", filename="empty.bin")
    path = _write_eml(tmp_path, msg, "errors.eml")
    report = scan_email_file(path, FakeScanner())
    assert report["ok"] is True and report["verdict"] == "error"
    by_name = {item["filename"]: item for item in report["attachments"]}
    assert by_name["bad.bin"]["verdict"] == "error" and "RuntimeError" in by_name["bad.bin"]["error"]
    assert by_name["empty.bin"]["verdict"] == "clean" and by_name["empty.bin"]["size"] == 0

    empty_msg = EmailMessage()
    empty_msg.set_content("only body")
    path2 = _write_eml(tmp_path, empty_msg, "noattach.eml")
    report2 = scan_email_file(path2, FakeScanner())
    assert report2["verdict"] == "clean" and report2["attachment_count"] == 0
    assert "未发现 MIME 附件" in report2["note"]
    headers, attachments, skipped = extract_attachments(b"not really a mime message")
    assert isinstance(headers, dict) and attachments == [] and skipped == []


def test_web_api_mail_scan_capabilities_and_ui_gates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from dreamav.gui_web import server

    scanner = FakeScanner()

    class Engine:
        def scan_bytes(self, data: bytes, label: str = "<memory>", **kwargs: Any) -> ScanResult:
            assert kwargs.get("detached") is True
            return scanner(data, label)

    api = WebApi(project_root=tmp_path)
    api.engine = Engine()
    caps = api.mail_capabilities()
    assert caps["ok"] and ".eml" in caps["supported_formats"] and ".msg" in caps["supported_formats"]
    assert ".pst" in caps["unsupported_formats"] and ".msg" not in caps["unsupported_formats"]
    assert any(item["name"] == "Outlook Classic" for item in caps["clients"])
    path = _write_eml(tmp_path, _basic_mail())
    report = api.mail_scan(str(path))
    assert report["ok"] and report["verdict"] == "malicious" and report["attachment_count"] == 2
    assert len(scanner.calls) == 2
    assert api.mail_scan("")["ok"] is False
    assert api.mail_scan(str(tmp_path / "outlook.msg"))["ok"] is False
    for name in ("mail_scan", "mail_pick_file", "mail_capabilities"):
        assert name in server._ALLOWED and name in server._GUARD_WRITES
        assert name in server._ACCESS_PROTECTED
    root = Path(__file__).resolve().parent.parent
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "mail_scan.js").read_text(encoding="utf-8")
    app = (root / "dreamav" / "gui_web" / "webui" / "app.js").read_text(encoding="utf-8")
    for token in ('data-view="mail"', 'id="mail-path"', 'id="mail-scan"', 'id="mail-pick"',
                  'id="mail-results"', 'src="mail_scan.js"', 'href="mail_scan.css"'):
        assert token in html
    assert "mail: { title: '邮件附件'" in app and "'mail_scan'" in app
    for token in ("mail_capabilities", "mail_scan", "mail_pick_file", "renderReport",
                  "mail-capabilities"):
        # 前三个是可调用 API；后几个用于确认展示的是安全边界和报告渲染。
        if token in ("mail_capabilities", "mail_scan", "mail_pick_file"):
            assert token in js
        else:
            assert token in js or token in html
    assert "dangerouslySetInnerHTML" not in js and "eval(" not in js
