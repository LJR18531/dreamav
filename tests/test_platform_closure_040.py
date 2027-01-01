"""0.40.0：Outlook .msg 解析、COM 实时事件回调、保险库只读虚拟盘挂载。"""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from tests._msg_fixture import build_msg
from dreamav.guard.experience import ExperienceCenter
from dreamav.guard.outlook_live import OutlookLiveMonitor
from dreamav.guard.outlook_msg import MsgParseError, parse_msg_bytes
from dreamav.guard.vault import RansomVault, VaultError
from dreamav.gui_web import server as server_module


def _sample_msg(*, link: str = "https://steamcomunnity-login.example/login") -> bytes:
    return build_msg(
        {
            "0037001F": "紧急发票通知",
            "0C1A001F": "财务部",
            "0065001F": "billing@example.com",
            "1000001F": f"请查看附件并点击 {link}",
            "10130102": f'<html><body><a href="{link}">发票</a></body></html>'.encode(),
        },
        [
            ("invoice.pdf.exe", b"MZ" + b"\x90" * 120),
            ("guide.txt", b"hello guide"),
        ],
    )


# ---------------------------------------------------------------- .msg 解析
def test_msg_parser_extracts_metadata_and_attachments() -> None:
    raw = _sample_msg()
    parsed = parse_msg_bytes(raw)
    assert parsed["ok"] is True and parsed["format"] == "msg"
    assert parsed["subject"] == "紧急发票通知"
    assert "billing@example.com" in parsed["from"]
    assert "steamcomunnity-login.example" in parsed["body"]
    assert "<html>" in parsed["html"]
    names = [item["name"] for item in parsed["attachments"]]
    assert names == ["invoice.pdf.exe", "guide.txt"]
    assert parsed["attachments"][0]["data"].startswith(b"MZ")
    assert parsed["attachments"][1]["data"] == b"hello guide"


def test_msg_parser_rejects_invalid_and_empty_bytes() -> None:
    with pytest.raises(MsgParseError):
        parse_msg_bytes(b"not an ole compound file")
    with pytest.raises(MsgParseError):
        parse_msg_bytes(b"")


def test_msg_without_attachment_bytes_is_marked_skipped() -> None:
    raw = build_msg({"0037001F": "无附件正文", "1000001F": "hello"},
                    [("embedded.bin", b"")])
    parsed = parse_msg_bytes(raw)
    assert len(parsed["attachments"]) == 1
    assert parsed["attachments"][0]["skipped"] == "embedded_or_empty"
    assert "data" not in parsed["attachments"][0]


# ---------------------------------------------------------------- 邮件扫描与监听
def test_scan_msg_and_scan_mail_file_dispatch(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    msg_path = tmp_path / "notice.msg"
    msg_path.write_bytes(_sample_msg())
    result = exp.scan_msg(str(msg_path))
    assert result["ok"] is True and result["format"] == "msg"
    assert result["verdict"] == "malicious"
    verdicts = {a["name"]: a["verdict"] for a in result["attachments"]}
    assert verdicts["invoice.pdf.exe"] == "malicious"
    assert verdicts["guide.txt"] == "clean"
    assert result["phishing_link_count"] >= 1

    eml = tmp_path / "plain.eml"
    eml.write_text("Subject: hi\nFrom: a@example.com\nContent-Type: text/plain\n\nhello\n",
                   encoding="utf-8")
    assert exp.scan_mail_file(str(eml))["format"] == "eml"
    assert exp.scan_mail_file(str(msg_path))["format"] == "msg"
    unknown = exp.scan_mail_file(str(tmp_path / "note.txt"))
    assert unknown["ok"] is False and ".eml/.msg" in unknown["error"]
    missing = exp.scan_msg(str(tmp_path / "missing.msg"))
    assert missing["ok"] is False

    history = exp.mail_status()["history"]
    assert history and history[0]["format"] == "msg"
    assert ".msg" in exp.mail_status()["supported_formats"]


def test_mail_watch_collects_eml_and_msg(tmp_path: Path) -> None:
    watch = tmp_path / "maildir"
    watch.mkdir()
    (watch / "notice.msg").write_bytes(_sample_msg())
    (watch / "plain.eml").write_text(
        "Subject: 周报\nFrom: a@example.com\nContent-Type: text/plain\n\nhello\n",
        encoding="utf-8")
    (watch / "ignore.txt").write_text("not mail", encoding="utf-8")
    exp = ExperienceCenter(tmp_path / "exp.json")
    cfg = exp.configure_mail_watch({"enabled": False, "dirs": [str(watch)], "interval": 1})
    assert cfg["ok"] is True
    assert cfg["file_types"] == [".eml", ".msg"]
    scan = exp.mail_watch_scan_once()
    assert scan["ok"] is True and scan["scanned"] == 2
    formats = {Path(r["path"]).name: r["format"] for r in scan["results"]}
    assert formats == {"notice.msg": "msg", "plain.eml": "eml"}
    verdicts = {Path(r["path"]).name: r["verdict"] for r in scan["results"]}
    assert verdicts["notice.msg"] == "malicious"
    notes = exp.notifications(include_suppressed=True)["items"]
    assert any(n.get("app") == "mail_watch" and n.get("category") == "mail" for n in notes)


def test_outlook_live_callback_records_history_and_notification(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    result = exp._handle_outlook_live_mail({
        "subject": "实时新邮件", "from": "boss@example.com",
        "attachments": [{"name": "run.exe", "data": b"MZ" + b"\x90" * 64}],
        "texts": ["请点击 https://steamcomunnity-login.example/x"],
    })
    assert result["ok"] is True and result["format"] == "outlook_com"
    assert result["verdict"] == "malicious"
    assert exp.mail_status()["history"][0]["format"] == "outlook_com"
    notes = exp.notifications(include_suppressed=True)["items"]
    assert any(n.get("app") == "outlook_live" and n.get("category") == "mail" for n in notes)


def test_outlook_live_monitor_unavailable_and_fake_item(monkeypatch, tmp_path: Path) -> None:
    import dreamav.guard.outlook_live as live_mod
    monkeypatch.setattr(live_mod, "outlook_com_available", lambda: (False, "模拟未安装 Outlook"))
    collected: list[dict] = []
    monitor = OutlookLiveMonitor(on_mail=lambda payload: collected.append(payload) or {"verdict": "clean"})
    started = monitor.start()
    assert started["available"] is False and started["running"] is False
    assert "模拟未安装 Outlook" in started["reason"]

    class _FakeAtt:
        def __init__(self, name: str, data: bytes):
            self.FileName = name
            self._data = data

        def SaveAsFile(self, path: str) -> None:
            Path(path).write_bytes(self._data)

    class _FakeAttachments:
        def __init__(self):
            self._items = [_FakeAtt("evil.exe", b"MZ123456"), _FakeAtt("doc.txt", b"hello")]

        @property
        def Count(self) -> int:
            return len(self._items)

        def Item(self, index: int) -> _FakeAtt:
            return self._items[index - 1]

    class _FakeItem:
        Subject = "来自 Outlook 的新邮件"
        SenderEmailAddress = "sender@example.com"
        Body = "请查看附件"
        HTMLBody = "<html><body>hi</body></html>"
        Attachments = _FakeAttachments()

    monitor._handle_item(_FakeItem())
    assert len(collected) == 1
    payload = collected[0]
    assert payload["subject"] == "来自 Outlook 的新邮件"
    assert payload["from"] == "sender@example.com"
    assert [a["name"] for a in payload["attachments"]] == ["evil.exe", "doc.txt"]
    assert payload["attachments"][0]["data"] == b"MZ123456"
    st = monitor.status()
    assert st["received"] == 1 and st["scanned_attachments"] == 2
    assert st["last_verdict"] == "clean"


def test_mail_watch_outlook_live_config_and_unavailable(monkeypatch, tmp_path: Path) -> None:
    import dreamav.guard.outlook_live as live_mod
    monkeypatch.setattr(live_mod, "outlook_com_available", lambda: (False, "未检测到测试 Outlook"))
    monkeypatch.setattr(ExperienceCenter, "_auto_mail_watch_dirs", staticmethod(lambda: []))
    exp = ExperienceCenter(tmp_path / "exp.json")
    # 无目录且 Outlook 不可用：拒绝开启
    failed = exp.configure_mail_watch({"enabled": True, "dirs": [], "outlook_live": True})
    assert failed["ok"] is False and "Outlook COM 实时监听不可用" in failed["error"]
    # 有目录 + Outlook 开关：保存配置并明确报告不可用
    watch = tmp_path / "maildir"
    watch.mkdir()
    try:
        res = exp.configure_mail_watch({"enabled": True, "dirs": [str(watch)],
                                        "interval": 1, "outlook_live": True})
        assert res["ok"] is True and res["outlook_live_enabled"] is True
        assert res["running"] is True and res["dir_watch_running"] is True
        assert res["outlook_live"]["enabled"] is True
        assert res["outlook_live"]["available"] is False
        assert "未检测到测试 Outlook" in res["outlook_live"]["reason"]
        assert "不解析 PST/OST" in res["note"]
    finally:
        stopped = exp.stop_mail_watch()
    assert stopped["enabled"] is False and stopped["running"] is False
    assert stopped["outlook_live"]["running"] is False


# ---------------------------------------------------------------- 保险库虚拟盘
def _make_vault(tmp_path: Path, *, clock=None) -> tuple[RansomVault, Path]:
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("hello vault mount", encoding="utf-8")
    (src / "b.bin").write_bytes(b"MZ" + b"\x00" * 64)
    vault = RansomVault(tmp_path / "vault", clock=clock)
    vault.initialize("pass1234")
    vault.add_files([str(src)], tags=["test"])
    return vault, src


@pytest.mark.skipif(os.name != "nt", reason="虚拟盘挂载依赖 Windows subst")
def test_vault_mount_unmount_and_read_only(tmp_path: Path) -> None:
    vault, _ = _make_vault(tmp_path)
    try:
        before = vault.status()
        assert before["mount_supported"] is True
        assert before["mount"]["mounted"] is False
        status = vault.mount()
        mount = status["mount"]
        assert mount["mounted"] is True and mount["read_only"] is True
        assert mount["entries"] == 2 and set(f["name"] for f in mount["files"]) == {"a.txt", "b.bin"}
        drive_path = Path(mount["drive_path"])
        assert drive_path.exists()
        assert (drive_path / "a.txt").read_text(encoding="utf-8") == "hello vault mount"
        assert os.access(drive_path / "a.txt", os.W_OK) is False
        with pytest.raises(PermissionError):
            (drive_path / "a.txt").write_text("tamper", encoding="utf-8")

        # 入库后旧快照标记过期，再次 mount 自动刷新
        vault.add_entries_with_names([{"name": "c.txt", "data": b"new file"}])
        assert vault.status()["mount"]["stale"] is True
        refreshed = vault.mount()
        assert refreshed["mount"]["mounted"] is True and refreshed["mount"]["entries"] == 3
        assert (Path(refreshed["mount"]["drive_path"]) / "c.txt").read_bytes() == b"new file"

        # 再次入库 -> 删除 -> 卸载清理
        vault.unmount()
        after = vault.status()
        assert after["mount"]["mounted"] is False
        assert not drive_path.exists()
        assert not (tmp_path / "vault" / "mount").exists()
        # 幂等卸载
        assert vault.unmount()["mount"]["mounted"] is False
    finally:
        vault.remove_all()


@pytest.mark.skipif(os.name != "nt", reason="虚拟盘挂载依赖 Windows subst")
def test_vault_lock_and_ttl_auto_unmount(tmp_path: Path) -> None:
    now = [1000.0]
    vault, _ = _make_vault(tmp_path, clock=lambda: now[0])
    try:
        vault.unlock("pass1234", ttl_s=30)
        mounted = vault.mount()
        drive_path = Path(mounted["mount"]["drive_path"])
        assert drive_path.exists()
        vault.lock()
        assert vault.status()["locked"] is True
        assert vault.status()["mount"]["mounted"] is False
        assert not drive_path.exists()

        vault.unlock("pass1234", ttl_s=30)
        mounted2 = vault.mount()
        drive2 = Path(mounted2["mount"]["drive_path"])
        assert drive2.exists()
        now[0] += 31.0
        status = vault.status()
        assert status["locked"] is True
        assert status["mount"]["mounted"] is False
        assert not drive2.exists()
    finally:
        vault.remove_all()


def test_vault_mount_empty_and_locked_rejected(tmp_path: Path) -> None:
    vault = RansomVault(tmp_path / "vault")
    vault.initialize("pass1234")
    with pytest.raises(VaultError) as exc:
        vault.mount()
    assert "保险库为空" in str(exc.value)
    vault.lock()
    with pytest.raises(VaultError):
        vault.mount()
    vault.remove_all()


def test_vault_mount_api_dispatch_and_ui_static(monkeypatch, tmp_path: Path) -> None:
    from dreamav.gui_web import api as api_mod
    monkeypatch.setattr(api_mod, "DATA_DIR", tmp_path / "data")
    api = api_mod.WebApi()
    suite = api._enh_security_suite()
    try:
        assert api.ransom_vault_initialize("pass1234", 16)["ok"] is True
        src = tmp_path / "doc.txt"
        src.write_text("api mount", encoding="utf-8")
        assert api.ransom_vault_add([str(src)])["ok"] is True
        if os.name == "nt":
            mounted = api.ransom_vault_mount()
            assert mounted["ok"] is True and mounted["mount"]["mounted"] is True
            drive_path = Path(mounted["mount"]["drive_path"])
            assert (drive_path / "doc.txt").read_text(encoding="utf-8") == "api mount"
            unmounted = api.ransom_vault_unmount()
            assert unmounted["mount"]["mounted"] is False and not drive_path.exists()
        dispatch = suite.dispatch_vault("unmount", {})
        assert dispatch["ok"] is True and dispatch["mount"]["mounted"] is False
    finally:
        suite.vault.remove_all()

    assert "ransom_vault_mount" in server_module._SECURITY_WRITES
    assert "ransom_vault_unmount" in server_module._SECURITY_WRITES
    root = Path(__file__).resolve().parents[1]
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    js = (root / "dreamav" / "gui_web" / "webui" / "security_suite.js").read_text(encoding="utf-8")
    for marker in ("suite-vault-mount", "suite-vault-unmount", "suite-vault-mount-info",
                   "suite-mail-outlook-live", "suite-mail-outlook-info", ".msg"):
        assert marker in html, marker
    for marker in ("ransom_vault_mount", "ransom_vault_unmount", "outlook_live",
                   "suite-mail-outlook-live", "只读虚拟盘"):
        assert marker in js, marker