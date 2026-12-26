"""Outlook MSG 基础解析：Windows 结构化存储实时创建 CFB 夹具并验证扫描/边界。"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from ctypes import POINTER, byref, c_long, c_ulong, c_void_p, c_wchar_p
from pathlib import Path
from typing import Any

import pytest

from dreamav.scan.mail import MailError, scan_email_file
from dreamav.scan.verdict import ScanResult, Verdict

pytestmark = pytest.mark.skipif(os.name != "nt", reason="MSG fixture creation uses Windows structured storage")


class _ComPtr:
    def __init__(self, value: int | c_void_p) -> None:
        self.ptr = value if isinstance(value, c_void_p) else c_void_p(value)
        if not self.ptr.value:
            raise OSError("null COM pointer")

    def call(self, index: int, *args: Any) -> int:
        vtbl = ctypes.cast(self.ptr, POINTER(POINTER(c_void_p))).contents
        assert not args
        fn = ctypes.WINFUNCTYPE(c_long, c_void_p)(vtbl[index])
        return int(fn(self.ptr))

    def release(self) -> None:
        try:
            self.call(2)
        except Exception:
            pass


class _CfbWriter:
    """最小 Windows IStorage 写入器，仅用于生成真实 CFB/OLE MSG 测试夹具。"""

    def __init__(self, path: Path) -> None:
        self.ole32 = ctypes.WinDLL("ole32", use_last_error=True)
        self.ole32.CoInitializeEx.argtypes = [c_void_p, c_ulong]
        self.ole32.CoInitializeEx.restype = c_long
        hr_init = self.ole32.CoInitializeEx(None, 2)
        self._uninit = hr_init in (0, 1)
        self.ole32.StgCreateDocfile.argtypes = [c_wchar_p, c_ulong, c_ulong, POINTER(c_void_p)]
        self.ole32.StgCreateDocfile.restype = c_long
        raw = c_void_p()
        hr = self.ole32.StgCreateDocfile(str(path), 0x1012, 0, byref(raw))
        if hr < 0:
            raise OSError(f"StgCreateDocfile failed 0x{hr & 0xFFFFFFFF:08x}")
        self.root = _ComPtr(raw)

    def _create(self, parent: _ComPtr, index: int, name: str) -> _ComPtr:
        raw = c_void_p()
        name_p = ctypes.create_unicode_buffer(name)
        vtbl = ctypes.cast(parent.ptr, POINTER(POINTER(c_void_p))).contents
        create = ctypes.WINFUNCTYPE(c_long, c_void_p, c_wchar_p, c_ulong, c_ulong,
                                    c_ulong, POINTER(c_void_p))(vtbl[index])
        hr = create(parent.ptr, ctypes.cast(name_p, c_wchar_p), c_ulong(0x1012),
                    c_ulong(0), c_ulong(0), byref(raw))
        if hr < 0:
            raise OSError(f"IStorage method {index} failed for {name!r}: 0x{hr & 0xFFFFFFFF:08x}")
        return _ComPtr(raw)

    def storage(self, name: str, parent: _ComPtr | None = None) -> _ComPtr:
        return self._create(parent or self.root, 5, name)

    def stream(self, name: str, data: bytes, parent: _ComPtr | None = None) -> None:
        pstm = self._create(parent or self.root, 3, name)
        try:
            if data:
                buf = ctypes.create_string_buffer(data, len(data))
                written = c_ulong(0)
                vtbl = ctypes.cast(pstm.ptr, POINTER(POINTER(c_void_p))).contents
                write = ctypes.WINFUNCTYPE(c_long, c_void_p, c_void_p, c_ulong, POINTER(c_ulong))(vtbl[4])
                hr = write(pstm.ptr, ctypes.cast(buf, c_void_p), c_ulong(len(data)), byref(written))
                if hr < 0 or written.value != len(data):
                    raise OSError(f"IStream::Write failed for {name!r}")
            vtbl = ctypes.cast(pstm.ptr, POINTER(POINTER(c_void_p))).contents
            commit = ctypes.WINFUNCTYPE(c_long, c_void_p)(vtbl[8])
            commit(pstm.ptr)
        finally:
            pstm.release()

    def close(self) -> None:
        try:
            vtbl = ctypes.cast(self.root.ptr, POINTER(POINTER(c_void_p))).contents
            commit = ctypes.WINFUNCTYPE(c_long, c_void_p)(vtbl[9])
            commit(self.root.ptr)
        except Exception:
            pass
        self.root.release()
        if self._uninit:
            try:
                self.ole32.CoUninitialize()
            except Exception:
                pass


def _put_msg(path: Path, *, attachments: list[dict[str, Any]] | None = None,
             subject: str = "Outlook 账单通知", sender: str = "billing@example.test",
             to: str = "victim@example.test", message_id: str = "<msg@example.test>",
             plain: str = "请查看 https://evil.test/pay 并核对。",
             html: str = '<p>链接 <a href="https://phish.test/login">登录</a></p>') -> Path:
    writer = _CfbWriter(path)
    try:
        writer.stream("__substg1.0_0037001F", subject.encode("utf-16-le"))
        writer.stream("__substg1.0_0C1A001F", sender.encode("utf-16-le"))
        writer.stream("__substg1.0_0E04001F", to.encode("utf-16-le"))
        writer.stream("__substg1.0_1035001F", message_id.encode("utf-16-le"))
        if plain:
            writer.stream("__substg1.0_1000001F", plain.encode("utf-16-le"))
        if html:
            writer.stream("__substg1.0_10130102", html.encode("utf-8"))
        for index, attachment in enumerate(attachments or []):
            storage = writer.storage(f"__attach_version1.0_#{index:08d}")
            try:
                if attachment.get("long_name") is not None:
                    writer.stream("__substg1.0_3707001F", str(attachment["long_name"]).encode("utf-16-le"), storage)
                if attachment.get("short_name") is not None:
                    writer.stream("__substg1.0_3704001F", str(attachment["short_name"]).encode("utf-16-le"), storage)
                if attachment.get("mime") is not None:
                    writer.stream("__substg1.0_370E001F", str(attachment["mime"]).encode("utf-16-le"), storage)
                if attachment.get("method") is not None:
                    writer.stream("__substg1.0_37050003", int(attachment["method"]).to_bytes(4, "little"), storage)
                if attachment.get("data") is not None:
                    writer.stream("__substg1.0_37010102", bytes(attachment["data"]), storage)
            finally:
                storage.release()
    finally:
        writer.close()
    return path


class FakeScanner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, bytes]] = []

    def __call__(self, data: bytes, label: str) -> ScanResult:
        self.calls.append((label, data))
        verdict = Verdict.MALICIOUS if b"EICAR" in data else Verdict.CLEAN
        return ScanResult(label, hashlib.sha256(data).hexdigest(), len(data), verdict,
                          1.0 if verdict is Verdict.MALICIOUS else 0.0, reasons=["测试命中"])


def _lookup(url: str, domain: str) -> dict[str, Any]:
    if domain == "evil.test":
        return {"verdict": "malicious", "matched_domain": domain, "categories": ["钓鱼"], "sources": ["fixture"]}
    return {"verdict": "unknown"}


def test_msg_fixture_reads_headers_attachments_urls_and_scans_in_memory(tmp_path: Path) -> None:
    path = _put_msg(tmp_path / "outlook.msg", attachments=[
        {"long_name": "invoice.pdf", "mime": "application/pdf", "data": b"EICAR-MSG-PAYLOAD"},
        {"short_name": "note.txt", "mime": "text/plain", "data": b"benign attachment"},
    ])
    scanner = FakeScanner()
    report = scan_email_file(path, scanner, url_lookup=_lookup)
    assert report["ok"] and report["format"] == "outlook-msg"
    assert report["message"]["subject"] == "Outlook 账单通知"
    assert report["message"]["from"] == "billing@example.test" and report["message"]["to"] == "victim@example.test"
    assert report["attachment_count"] == 2 and [item["filename"] for item in report["attachments"]] == ["invoice.pdf", "note.txt"]
    assert [item["verdict"] for item in report["attachments"]] == ["malicious", "clean"]
    assert [label for label, _ in scanner.calls] == ["outlook.msg!invoice.pdf", "outlook.msg!note.txt"]
    assert report["verdict"] == "malicious"
    assert report["url_count"] == 2 and report["url_malicious_count"] == 1
    domains = {item["domain"]: item["verdict"] for item in report["urls"]}
    assert domains == {"evil.test": "malicious", "phish.test": "unknown"}
    encoded = json.dumps(report, ensure_ascii=False)
    assert "EICAR-MSG-PAYLOAD" not in encoded and all("data" not in item for item in report["attachments"])


def test_msg_skips_embedded_reference_missing_and_oversize_attachments(tmp_path: Path) -> None:
    path = _put_msg(tmp_path / "limits.msg", attachments=[
        {"long_name": "embedded.bin", "method": 5, "data": b"ignored embedded"},
        {"long_name": "linked.bin", "method": 4, "data": b"ignored linked"},
        {"long_name": "missing.bin", "mime": "application/octet-stream"},
        {"long_name": "large.bin", "mime": "application/octet-stream", "data": b"x" * 500},
    ])
    report = scan_email_file(path, FakeScanner(), max_attachment_bytes=100)
    assert report["attachment_count"] == 0 and report["verdict"] == "partial"
    reasons = " | ".join(item["reason"] for item in report["skipped"])
    assert "引用型或嵌入 MSG" in reasons and "缺少二进制数据流" in reasons and "超过单文件大小上限" in reasons
    assert len(report["skipped"]) == 4
    # 主体正文链接仍然提取并比对，但无恶意命中时以附件跳过 partial 为准。
    assert report["url_count"] == 2 and report["url_malicious_count"] == 0
    assert report["limits_hit"] is True


def test_msg_invalid_ole_empty_ole_and_oversize_are_rejected_explicitly(tmp_path: Path) -> None:
    bad = tmp_path / "bad.msg"
    bad.write_bytes(b"not an OLE compound file")
    with pytest.raises(MailError, match="MSG 不是有效"):
        scan_email_file(bad, FakeScanner())
    empty = tmp_path / "empty.msg"
    writer = _CfbWriter(empty)
    writer.stream("__substg1.0_00000000", b"x")
    writer.close()
    with pytest.raises(MailError, match="未找到 Outlook 属性流"):
        scan_email_file(empty, FakeScanner())
    good = _put_msg(tmp_path / "oversize.msg")
    with pytest.raises(MailError, match="超过"):
        scan_email_file(good, FakeScanner(), max_message_bytes=100)
    # 无附件、无正文链接时也返回明确干净的 MSG 报告，不虚构附件。
    blank = _put_msg(tmp_path / "blank.msg", plain="", html="")
    report = scan_email_file(blank, FakeScanner())
    assert report["attachment_count"] == 0 and report["url_count"] == 0 and report["verdict"] == "clean"
    assert "未发现邮件附件或正文 HTTP(S) 链接" in report["note"]


def test_api_msg_upload_path_and_capabilities(tmp_path: Path) -> None:
    from dreamav.gui_web.api import WebApi

    path = _put_msg(tmp_path / "api.msg", attachments=[
        {"long_name": "dropper.exe", "mime": "application/octet-stream", "data": b"MZ EICAR api"}])

    class Engine:
        def scan_bytes(self, data: bytes, label: str = "", **kwargs: Any) -> ScanResult:
            assert kwargs.get("detached") is True
            return ScanResult(label, hashlib.sha256(data).hexdigest(), len(data), Verdict.MALICIOUS, 0.99,
                              reasons=["测试恶意"])

    api = WebApi(project_root=tmp_path)
    api.engine = Engine()
    caps = api.mail_capabilities()
    assert ".msg" in caps["supported_formats"] and ".pst" in caps["unsupported_formats"]
    report = api.mail_scan(str(path))
    assert report["ok"] and report["format"] == "outlook-msg"
    assert report["verdict"] == "malicious" and report["attachment_count"] == 1
    assert report["attachment_count"] == 1 and report["attachments"][0]["filename"] == "dropper.exe"
