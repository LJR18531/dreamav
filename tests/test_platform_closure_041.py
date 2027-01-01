"""0.41.0：邮件附件递归检测、自动加密隔离与恢复。"""
from __future__ import annotations

import io
import tarfile
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pytest

from dreamav.guard.experience import ExperienceCenter
from dreamav.guard.mail_quarantine import (
    MailAttachmentQuarantine,
    MailQuarantineError,
    safe_attachment_filename,
)
from dreamav.gui_web import server as server_module
from tests._msg_fixture import build_msg


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _eml_bytes(*, name: str, data: bytes, subject: str = "账单确认",
               sender: str = "billing@example.com") -> bytes:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = "user@example.com"
    msg.set_content("请查看附件")
    msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return msg.as_bytes()


# ---------------------------------------------------------------- 递归附件检测
def test_deep_archive_and_ooxml_macro_detection() -> None:
    inner = _zip_bytes({"payload.exe": b"MZ" + b"\x90" * 32, "readme.txt": b"hi"})
    outer = _zip_bytes({"docs/inner.zip": inner, "note.txt": b"hello"})
    verdict = ExperienceCenter._attachment_verdict("bundle.zip", outer, None)
    assert verdict["verdict"] == "malicious"
    assert "archive_contains_executable" in verdict["flags"]
    assert any("inner.zip!payload.exe" in item["path"] for item in verdict["nested_findings"])

    clean_zip = _zip_bytes({"notes.txt": b"hello", "data.csv": b"1,2,3"})
    clean = ExperienceCenter._attachment_verdict("clean.zip", clean_zip, None)
    assert clean["verdict"] == "clean"
    assert "archive" in clean["flags"]
    assert clean["risk_score"] == 0

    # 改名为普通 docx 但内含 VBA 宏工程
    macro_docx = _zip_bytes({
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<w:document/>",
        "word/vbaProject.bin": b"macro-bytes",
    })
    macro = ExperienceCenter._attachment_verdict("report.docx", macro_docx, None)
    assert macro["verdict"] == "suspicious"
    assert "vba_project" in macro["flags"]
    assert any("vbaProject.bin" in item["path"] for item in macro["nested_findings"])

    # 不支持的压缩格式不再静默当作清洁
    unknown = ExperienceCenter._attachment_verdict("archive.rar", b"Rar!\x1a\x07\x00data", None)
    assert unknown["verdict"] == "suspicious"
    assert "archive_unreadable" in unknown["flags"]


def test_tar_archive_detects_executable() -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        raw = b"MZ" + b"\x90" * 32
        info = tarfile.TarInfo("bin/tool.exe")
        info.size = len(raw)
        tf.addfile(info, io.BytesIO(raw))
    verdict = ExperienceCenter._attachment_verdict("bundle.tar", buf.getvalue(), None)
    assert verdict["verdict"] == "malicious"
    assert any("bin/tool.exe" in item["path"] for item in verdict["nested_findings"])


def test_archive_bomb_entry_and_path_guards(monkeypatch) -> None:
    traversal = _zip_bytes({"../outside.txt": b"escape", "ok.txt": b"ok"})
    res = ExperienceCenter._attachment_verdict("traversal.zip", traversal, None)
    assert res["verdict"] == "suspicious"
    assert "archive_path_traversal" in res["flags"]

    many = _zip_bytes({f"f{i}.txt": b"x" for i in range(205)})
    res_many = ExperienceCenter._attachment_verdict("many.zip", many, None)
    assert res_many["verdict"] == "suspicious"
    assert "archive_entry_limit" in res_many["flags"]

    from dreamav.guard import experience as exp_mod
    monkeypatch.setattr(exp_mod, "MAX_ARCHIVE_ENTRY_BYTES", 512)
    big = _zip_bytes({"big.bin": b"A" * 2048})
    res_big = ExperienceCenter._attachment_verdict("big.zip", big, None)
    assert res_big["verdict"] == "suspicious"
    assert "archive_entry_too_large" in res_big["flags"]


# ---------------------------------------------------------------- 自动隔离 / 恢复
def test_eml_malicious_attachment_auto_quarantined_and_restored(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "experience.json")
    eml = tmp_path / "bad.eml"
    payload = b"MZ" + b"\x90" * 256
    eml.write_bytes(_eml_bytes(name="invoice.pdf.exe", data=payload, subject="紧急账单"))
    result = exp.scan_eml(str(eml))
    assert result["ok"] and result["verdict"] == "malicious"
    assert result["quarantine_enabled"] is True
    assert result["quarantined_count"] == 1
    att = result["attachments"][0]
    assert att["quarantined"] is True and len(att["quarantine_id"]) == 64
    assert exp.mail_status()["stats"]["mail_quarantined"] == 1

    status = exp.mail_quarantine_status()
    assert status["ok"] and status["enabled"] is True
    assert status["count"] == 1 and status["total_bytes"] == len(payload)
    entry = status["entries"][0]
    assert entry["name"] == "invoice.pdf.exe"
    assert entry["subject"] == "紧急账单"
    assert entry["source"] == "eml"
    assert entry["encryption"]
    # 隔离区落盘内容不能是明文附件字节
    store = tmp_path / "mail_quarantine" / "store"
    blobs = list(store.glob(f"{entry['id']}.quar"))
    assert len(blobs) == 1 and blobs[0].read_bytes() != payload
    assert not blobs[0].read_bytes().startswith(b"MZ")

    restore_dir = tmp_path / "restore"
    restore_dir.mkdir()
    missing = exp.mail_quarantine_restore(entry["id"], str(tmp_path / "missing"))
    assert missing["ok"] is False and "目录不存在" in missing["error"]
    first = exp.mail_quarantine_restore(entry["id"], str(restore_dir))
    assert first["ok"] and Path(first["path"]).read_bytes() == payload
    assert Path(first["path"]).name == "invoice.pdf.exe"
    second = exp.mail_quarantine_restore(entry["id"], str(restore_dir))
    assert second["ok"] and Path(second["path"]).name == "invoice.pdf (2).exe"

    deleted = exp.mail_quarantine_delete(entry["id"])
    assert deleted["ok"] and exp.mail_quarantine_status()["count"] == 0
    assert not blobs[0].exists()


def test_quarantine_dedup_disable_and_clear(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "experience.json")
    eml = tmp_path / "dup.eml"
    eml.write_bytes(_eml_bytes(name="dropper.exe", data=b"MZ" + b"\x01" * 128))
    first = exp.scan_eml(str(eml))
    second = exp.scan_eml(str(eml))
    assert first["quarantined_count"] == 1 and second["quarantined_count"] == 1
    entry_second = second["attachments"][0]
    assert entry_second.get("quarantine_duplicate") is True
    status = exp.mail_quarantine_status()
    assert status["count"] == 1
    assert status["entries"][0]["ref_count"] == 2

    off = exp.configure_mail_quarantine({"enabled": False})
    assert off["ok"] and off["enabled"] is False
    third = exp.scan_eml(str(eml))
    assert third["quarantined_count"] == 0
    assert third["attachments"][0]["quarantined"] is False
    assert exp.mail_quarantine_status()["count"] == 1

    on = exp.configure_mail_quarantine({"enabled": True})
    assert on["ok"] and on["enabled"] is True
    cleared = exp.mail_quarantine_clear()
    assert cleared["ok"] and cleared["removed"] == 1
    assert exp.mail_quarantine_status()["count"] == 0


def test_quarantine_store_limits_and_filename_safety(tmp_path: Path) -> None:
    assert safe_attachment_filename(r"..\..\CON.exe") == "_CON.exe"
    assert safe_attachment_filename('bad<>:"|?*.exe').startswith("bad")
    assert safe_attachment_filename("..") == "attachment.bin"

    store = MailAttachmentQuarantine(tmp_path / "store", max_entries=1, max_total_bytes=1024)
    data = b"MZ" + b"\x02" * 64
    added = store.add(name="a.exe", data=data, verdict="malicious", risk_score=90,
                      reasons=["pe"], flags=["pe_binary"], source="eml",
                      source_path="x.eml", subject="s", from_addr="a@b")
    assert added["ok"] and added["duplicate"] is False
    with pytest.raises(MailQuarantineError):
        store.add(name="b.exe", data=b"MZ" + b"\x03" * 64, verdict="malicious",
                  risk_score=90, reasons=["pe"], flags=["pe_binary"])
    with pytest.raises(MailQuarantineError):
        store.add(name="empty.exe", data=b"", verdict="malicious", risk_score=1)
    with pytest.raises(MailQuarantineError):
        store.add(name="clean.txt", data=b"safe", verdict="clean", risk_score=0)
    dest = tmp_path / "dest"
    dest.mkdir()
    restored = store.restore(added["id"], str(dest))
    assert restored["ok"] and Path(restored["path"]).read_bytes() == data
    assert store.delete(added["id"])["ok"] is True
    assert store.status()["count"] == 0
    assert store.status()["store_bytes"] == 0


def test_msg_and_outlook_live_quarantine(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "experience.json")
    msg_path = tmp_path / "notice.msg"
    msg_path.write_bytes(build_msg(
        {"0037001F": "Outlook 恶意附件", "0065001F": "evil@example.com",
         "1000001F": "请打开附件"},
        [("payload.exe", b"MZ" + b"\x90" * 64)]))
    res = exp.scan_msg(str(msg_path))
    assert res["ok"] and res["verdict"] == "malicious"
    assert res["quarantined_count"] == 1
    assert exp.mail_quarantine_status()["entries"][0]["source"] == "msg"

    live = exp._handle_outlook_live_mail({
        "subject": "实时新邮件", "from": "live@example.com",
        "attachments": [{"name": "macro.docm", "data": b"PK\x03\x04macro"}],
        "texts": ["正文"],
    })
    assert live["verdict"] == "suspicious" and live["quarantined_count"] == 1
    entries = exp.mail_quarantine_status()["entries"]
    assert any(item["source"] == "outlook_com" for item in entries)
    assert any(item["name"] == "macro.docm" for item in entries)


def test_watch_scan_summary_reports_quarantine(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "experience.json")
    mail_dir = tmp_path / "mail"
    mail_dir.mkdir()
    (mail_dir / "bad.eml").write_bytes(_eml_bytes(name="run.exe", data=b"MZ" + b"\x04" * 64))
    configured = exp.configure_mail_watch({"enabled": True, "dirs": [str(mail_dir)],
                                           "interval": 30})
    assert configured["ok"]
    try:
        scan = exp.mail_watch_scan_once(include_existing=True)
        assert scan["ok"] and scan["scanned"] == 1
        assert scan["results"][0]["quarantined_count"] == 1
        assert exp.mail_quarantine_status()["count"] == 1
    finally:
        exp.stop_mail_watch()


def test_security_suite_api_whitelist_and_ui_markers(monkeypatch, tmp_path: Path) -> None:
    from dreamav.gui_web import api as api_mod
    monkeypatch.setattr(api_mod, "DATA_DIR", tmp_path / "data")
    api = api_mod.WebApi()
    suite = api._enh_security_suite()
    eml = tmp_path / "bad.eml"
    eml.write_bytes(_eml_bytes(name="evil.exe", data=b"MZ" + b"\x05" * 64))
    scan = api.mail_guard_scan(str(eml))
    assert scan["ok"] and scan["quarantined_count"] == 1
    status = api.mail_guard_quarantine_status()
    assert status["ok"] and status["count"] == 1
    entry_id = status["entries"][0]["id"]
    assert suite.status()["mail"]["quarantine"]["count"] == 1

    dest = tmp_path / "out"
    dest.mkdir()
    restored = api.mail_guard_quarantine_restore(entry_id, str(dest))
    assert restored["ok"] and Path(restored["path"]).exists()
    configured = api.mail_guard_quarantine_configure({"enabled": False})
    assert configured["ok"] and configured["enabled"] is False
    assert api.mail_guard_quarantine_delete(entry_id)["ok"] is True
    assert api.mail_guard_quarantine_clear()["ok"] is True
    assert api.mail_guard_quarantine_configure({"enabled": True})["enabled"] is True

    for name in ("mail_guard_quarantine_configure", "mail_guard_quarantine_restore",
                 "mail_guard_quarantine_delete", "mail_guard_quarantine_clear"):
        assert name in server_module._SECURITY_WRITES
    assert "mail_guard_quarantine_status" in server_module._SECURITY_READS
    for name in ("mail_guard_quarantine_status", "mail_guard_quarantine_restore",
                 "mail_guard_quarantine_delete", "mail_guard_quarantine_clear",
                 "mail_guard_quarantine_configure"):
        assert name in server_module._ALLOWED

    root = Path(__file__).resolve().parents[1]
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "security_suite.js").read_text(encoding="utf-8")
    for marker in ("suite-mail-quarantine-enabled", "suite-mail-quarantine-clear",
                   "suite-mail-quarantine-info", "suite-mail-quarantine-dest",
                   "suite-mail-quarantine-list"):
        assert marker in html, marker
    for marker in ("mail_guard_quarantine_status", "mail_guard_quarantine_configure",
                   "mail_guard_quarantine_restore", "mail_guard_quarantine_delete",
                   "mail_guard_quarantine_clear", "后量子加密", "混淆存储"):
        assert marker in js, marker