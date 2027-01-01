"""0.39.0：启动项失效语义、启动目录启停、场景配置界面与邮件目录实时监听。"""
from __future__ import annotations

import time
from email.message import EmailMessage
from pathlib import Path

from dreamav.guard.experience import ExperienceCenter
from dreamav.gui_web import server as server_module


def _write_eml(path: Path, *, attachment_name: str, data: bytes,
               subject: str = "账单确认", body: str = "hello") -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = "sender@example.com"
    msg["To"] = "user@example.com"
    msg.set_content(body)
    msg.add_attachment(data, maintype="application", subtype="octet-stream",
                       filename=attachment_name)
    path.write_bytes(msg.as_bytes())


def test_scenario_payload_exposes_config_for_ui(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    base = exp.scenario_status()
    assert base["auto_dnd_enabled"] is True
    assert base["muted_scenarios"] == ["game", "meeting"]
    assert base["confirm_polls"] == 2
    res = exp.configure_scenario({
        "auto_dnd": False,
        "scenario_confirm_polls": 4,
        "muted_scenarios": ["office", "unknown"],
        "custom_meeting_apps": ["zoom.exe", "Teams.exe"],
        "scenario_detection_enabled": True,
    })
    assert res["ok"] is True and res["auto_dnd_enabled"] is False
    assert res["confirm_polls"] == 4
    assert res["muted_scenarios"] == ["office"]
    assert res["configured_meeting_apps"] == ["zoom.exe", "Teams.exe"]
    again = exp.configure_scenario({"auto_dnd": True})
    assert again["auto_dnd_enabled"] is True
    bad = exp.configure_scenario({"scenario_confirm_polls": 99})
    assert bad["confirm_polls"] == 10


def test_mail_watch_validation_and_running_scan(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    try:
        missing = tmp_path / "no-such-dir"
        res = exp.configure_mail_watch({"enabled": True, "dirs": [str(missing)]})
        assert res["ok"] is False and "监控目录不存在" in res["error"]
        assert exp.configure_mail_watch({"enabled": True, "interval": 0})["ok"] is False
        assert exp.configure_mail_watch({"enabled": True, "interval": 999})["ok"] is False

        watch = tmp_path / "maildir"
        watch.mkdir()
        res = exp.configure_mail_watch({"enabled": True, "dirs": [str(watch)], "interval": 1})
        assert res["ok"] is True and res["enabled"] is True and res["running"] is True
        assert res["dirs"] == [str(watch.resolve())]
        assert res["file_types"] == [".eml", ".msg"]

        deadline = time.time() + 4
        st = res
        while time.time() < deadline:
            st = exp.mail_watch_status()
            if st["baseline_at"] > 0:
                break
            time.sleep(0.05)
        assert st["baseline_at"] > 0 and st["running"] is True

        _write_eml(watch / "invoice.eml", attachment_name="invoice.pdf.exe",
                   data=b"MZ" + b"\x90" * 64, subject="紧急发票")
        deadline = time.time() + 6
        while time.time() < deadline:
            st = exp.mail_watch_status()
            if st["scanned"] >= 1:
                break
            time.sleep(0.1)
        assert st["scanned"] >= 1
        notes = exp.notifications(include_suppressed=True)["items"]
        assert any(n.get("category") == "mail" and "邮件附件威胁" in str(n.get("title") or "")
                   for n in notes)
        hist = exp.mail_status()["history"]
        assert hist and hist[0]["verdict"] == "malicious"
    finally:
        stopped = exp.stop_mail_watch()
    assert stopped["ok"] is True and stopped["enabled"] is False and stopped["running"] is False
    assert exp.configure_mail_watch({"enabled": False})["running"] is False


def test_mail_watch_manual_scan_incremental_and_include_existing(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    watch = tmp_path / "maildir"
    watch.mkdir()
    _write_eml(watch / "clean.eml", attachment_name="report.pdf",
               data=b"%PDF-1.4 clean", subject="周报")
    _write_eml(watch / "bad.eml", attachment_name="setup.exe",
               data=b"MZ" + b"\x90" * 32, subject="恶意样件")
    # 留空目录：配置为关闭状态，避免线程基线抢先记录文件
    cfg = exp.configure_mail_watch({"enabled": False, "dirs": [str(watch)], "interval": 1})
    assert cfg["ok"] is True and cfg["running"] is False

    first = exp.mail_watch_scan_once()
    assert first["ok"] is True and first["scanned"] == 2 and first["pending"] == 2
    verdicts = {Path(r["path"]).name: r["verdict"] for r in first["results"]}
    assert verdicts == {"clean.eml": "clean", "bad.eml": "malicious"}

    second = exp.mail_watch_scan_once()
    assert second["scanned"] == 0 and second["pending"] == 0

    _write_eml(watch / "new.eml", attachment_name="new.pdf",
               data=b"%PDF-1.4 new", subject="新增邮件")
    third = exp.mail_watch_scan_once()
    assert third["scanned"] == 1
    assert Path(third["results"][0]["path"]).name == "new.eml"
    assert third["results"][0]["subject"] == "新增邮件"

    forced = exp.mail_watch_scan_once(include_existing=True)
    assert forced["scanned"] == 3

    # 非 .eml 文件与嵌套目录中的 .eml 处理
    (watch / "ignore.txt").write_text("not mail", encoding="utf-8")
    nested = watch / "sub" / "deep"
    nested.mkdir(parents=True)
    _write_eml(nested / "nested.eml", attachment_name="a.pdf", data=b"%PDF-1.4 x")
    fourth = exp.mail_watch_scan_once()
    assert fourth["scanned"] == 1
    assert Path(fourth["results"][0]["path"]).name == "nested.eml"


def test_mail_watch_persisted_config_resumes(tmp_path: Path) -> None:
    watch = tmp_path / "maildir"
    watch.mkdir()
    exp = ExperienceCenter(tmp_path / "exp.json")
    exp.configure_mail_watch({"enabled": True, "dirs": [str(watch)], "interval": 1})
    exp._stop_mail_watch()  # 模拟进程重启后的内存状态
    assert exp.mail_watch_status()["running"] is False
    try:
        resumed = exp.mail_watch_status(resume=True)
        assert resumed["enabled"] is True and resumed["running"] is True
    finally:
        exp.stop_mail_watch()


def test_mail_watch_api_wrappers(tmp_path: Path, monkeypatch) -> None:
    from dreamav.gui_web import api as api_mod
    monkeypatch.setattr(api_mod, "DATA_DIR", tmp_path / "data")
    api = api_mod.WebApi()
    watch = tmp_path / "maildir"
    watch.mkdir()
    res = api.mail_guard_watch_configure({"enabled": True, "dirs": [str(watch)], "interval": 1})
    assert res["ok"] is True and res["running"] is True
    try:
        st = api.mail_guard_watch_status()
        assert st["ok"] is True and st["running"] is True
        scan = api.mail_guard_watch_scan(True)
        assert scan["ok"] is True and scan["scanned"] == 0
        bad = api.mail_guard_watch_configure({"enabled": True, "interval": 0})
        assert bad["ok"] is False
    finally:
        off = api.mail_guard_watch_configure({"enabled": False})
    assert off["ok"] is True and off["running"] is False


def test_039_server_whitelist_and_ui_static() -> None:
    assert "mail_guard_watch_status" in server_module._SECURITY_READS
    assert "mail_guard_watch_configure" in server_module._SECURITY_WRITES
    assert "mail_guard_watch_scan" in server_module._SECURITY_WRITES
    root = Path(__file__).resolve().parents[1]
    html = (root / "dreamav" / "gui_web" / "webui" / "index.html").read_text(encoding="utf-8")
    suite_js = (root / "dreamav" / "gui_web" / "webui" / "security_suite.js").read_text(encoding="utf-8")
    enh_js = (root / "dreamav" / "gui_web" / "webui" / "enhancements.js").read_text(encoding="utf-8")
    for marker in ("suite-scenario-polls", "suite-meeting-apps", "suite-mute-game",
                   "suite-scenario-enabled", "suite-mail-watch-toggle", "enh-s-clean-broken",
                   'value="broken"', 'value="broken">失效项优先'):
        assert marker in html, marker
    for marker in ("mail_guard_watch_configure", "mail_guard_watch_status",
                   "custom_meeting_apps", "muted_scenarios", "scenario_confirm_polls",
                   "auto_dnd_enabled"):
        assert marker in suite_js, marker
    for marker in ("启动项损坏", "非风险", "item.can_disable"):
        assert marker in enh_js, marker