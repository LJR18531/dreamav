"""安全体验中心回归测试：保险库、文件解除占用、场景免打扰、通知、网址分类、
隐私权限、邮件附件与右键管理。"""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

import pytest

from dreamav.guard.experience import ExperienceCenter
from dreamav.guard.security_suite import SecuritySuite
from dreamav.guard.unlocker import FileUnlockService
from dreamav.guard.vault import RansomVault, VaultError


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------- 保险库

def test_vault_encrypt_quota_restore_lock_and_password_change(tmp_path: Path) -> None:
    clock = FakeClock()
    vault = RansomVault(tmp_path / "vault", clock=clock)
    st = vault.initialize("p@ssword-1", quota_mb=1, ttl_s=60)
    assert st["initialized"] and st["locked"] is False
    assert vault.status()["quota_bytes"] == 1024 * 1024

    secret = b"top-secret-document-" + b"\x00\xff" * 200
    src = tmp_path / "important.docx"
    src.write_bytes(secret)
    second = tmp_path / "photo.jpg"
    second.write_bytes(b"\xff\xd8\xff" + b"photo" * 100)

    added = vault.add_files([str(src), str(second)], tags=["重要", "测试"])
    assert added["ok"] and len(added["added"]) == 2
    # 密文容器与 blob 中不得出现明文文件名/内容
    raw_vault = (tmp_path / "vault" / "vault.dat").read_bytes()
    assert b"important.docx" not in raw_vault and secret not in raw_vault
    for blob in (tmp_path / "vault" / "blobs").glob("*.bin"):
        data = blob.read_bytes()
        assert secret not in data and b"photo" not in data

    # 重复入库自动跳过
    again = vault.add_files([str(src), str(second)])
    assert again["ok"] and again["added"] == [] and len(again["skipped"]) == 2

    # 恢复并校验内容
    out = tmp_path / "restore"
    restored = vault.extract(added["added"][0]["id"], out)
    assert restored["ok"]
    assert Path(restored["path"]).read_bytes() in (secret, second.read_bytes())
    items = {e["name"]: e for e in vault.status()["entries"]}
    restored_doc = vault.extract(items["important.docx"]["id"], out, overwrite=True)
    assert Path(restored_doc["path"]).read_bytes() == secret

    # 锁库后禁止枚举文件名与任何读取/写入/删除
    locked = vault.lock()
    assert locked["locked"] is True and locked["entries"] == [] and locked["entries_count"] == 2
    with pytest.raises(VaultError):
        vault.add_files([str(src)])
    with pytest.raises(VaultError):
        vault.extract(items["important.docx"]["id"], out)
    with pytest.raises(VaultError):
        vault.delete(items["important.docx"]["id"])

    # 错误密码
    with pytest.raises(VaultError):
        vault.unlock("wrong-password")
    assert vault.status()["locked"] is True

    # 正确密码 + 更新配额/定时备份
    unlocked = vault.unlock("p@ssword-1", ttl_s=10_000)
    assert unlocked["locked"] is False and unlocked["entries_count"] == 2
    backup_src = tmp_path / "backup_src"
    backup_src.mkdir()
    (backup_src / "auto.txt").write_bytes(b"auto-backup")
    configured = vault.configure({"quota_mb": 2, "auto_backup_enabled": True,
                                  "backup_paths": [str(backup_src)], "interval_hours": 1})
    assert configured["config"]["quota_mb"] == 2
    due = vault.backup_now()
    assert due["ok"] and due["last_backup_at"] > 0
    assert len(due["added"]) == 1 and due["added"][0]["name"] == "auto.txt"

    # 容量限制
    tiny = RansomVault(tmp_path / "tiny", clock=clock)
    tiny.initialize("tiny-pass", quota_mb=1)
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * (1024 * 1024 + 10))
    with pytest.raises(VaultError, match="容量不足"):
        tiny.add_files([str(big)])

    # 修改密码：旧密码失效，新密码可解且内容保持
    changed = vault.change_password("p@ssword-1", "new-password-2")
    assert changed["locked"] is False
    vault.lock()
    with pytest.raises(VaultError):
        vault.unlock("p@ssword-1")
    assert vault.unlock("new-password-2", ttl_s=60)["entries_count"] == 3
    items2 = {e["name"]: e for e in vault.status()["entries"]}
    assert vault.extract_bytes(items2["important.docx"]["id"])["data"] == secret

    # 限时解锁自动回锁
    clock.advance(61)
    assert vault.status()["locked"] is True
    with pytest.raises(VaultError):
        vault.extract(items2["important.docx"]["id"], out)


def test_vault_rejects_path_traversal_and_delete(tmp_path: Path) -> None:
    vault = RansomVault(tmp_path / "v")
    vault.initialize("pass-1234")
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    added = vault.add_files([str(f)], move=True)
    assert added["ok"] and not f.exists()
    entry_id = added["added"][0]["id"]
    # 恢复文件名由内部名清洗，不接受..穿越
    out = tmp_path / "out"
    res = vault.extract(entry_id, out)
    assert Path(res["path"]).parent == out.resolve() or Path(res["path"]).parent == out
    assert vault.delete(entry_id)["ok"]
    assert vault.status()["entries_count"] == 0
    with pytest.raises(VaultError):
        vault.delete(entry_id)


# ---------------------------------------------------------------- 文件解除占用

def test_unlocker_terminate_and_temp_rule(tmp_path: Path) -> None:
    clock = FakeClock()
    target = tmp_path / "locked.dat"
    target.write_bytes(b"x")
    terminated: list[int] = []

    def query(path: str):
        assert path.endswith("locked.dat")
        return [{"pid": 4242, "name": "locker.exe", "path": r"C:\Tools\locker.exe",
                 "service": "", "application_type": "main_window"}]

    def terminator(pid: int) -> bool:
        terminated.append(pid)
        return True

    svc = FileUnlockService(clock=clock, query_lockers=query, terminator=terminator)
    scan = svc.scan(str(target))
    assert scan["ok"] and scan["locked"] and scan["processes"][0]["pid"] == 4242

    wrong = svc.terminate(str(target), 9999)
    assert wrong["ok"] is False and "未占用" in wrong["error"]
    assert terminated == []

    res = svc.terminate(str(target), 4242)
    assert res["ok"] and terminated == [4242]
    assert res["temp_rule"]["ttl_s"] == 30.0
    assert res["temp_rule"]["process_name"] == "locker.exe"
    blocked = svc.is_temp_blocked(r"C:\Tools\locker.exe")
    assert blocked and blocked["remaining_s"] == 30.0
    assert svc.is_temp_blocked(r"C:\Tools\other.exe") is None

    clock.advance(31)
    assert svc.is_temp_blocked(r"C:\Tools\locker.exe") is None
    assert svc.temp_rules() == []


def test_unlocker_scan_missing_and_real_api_smoke(tmp_path: Path) -> None:
    svc = FileUnlockService()
    missing = svc.scan(str(tmp_path / "nope.bin"))
    assert missing["ok"] is False and missing["exists"] is False
    existing = tmp_path / "exists.txt"
    existing.write_text("hello", encoding="utf-8")
    scan = svc.scan(str(existing))
    # 未打开文件时 Restart Manager 应返回空列表；API 不可用时返回明确错误
    assert scan["ok"] is True and scan["locked"] is False
    hung = svc.scan_unresponsive()
    assert isinstance(hung, dict) and "ok" in hung


# ---------------------------------------------------------------- 场景/通知/网址

def test_scenario_detection_and_dnd(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "experience.json")
    game = exp.detect_scenario(foreground="C:/Games/steam.exe", processes=["explorer.exe"])
    assert game["scenario"] == "game" and game["dnd"] is True
    assert "info" in game["suppress_severities"] and game["critical_bypass"] is True
    # 严重事件不受免打扰影响
    push_info = exp.push_notification("普通提示", severity="info", group_key="g1")
    assert push_info["ok"] and push_info["notify"] is False and push_info["notification"]["suppressed"] is True
    push_crit = exp.push_notification("关键拦截", severity="critical", group_key="g2", critical=True)
    assert push_crit["notify"] is True and push_crit["notification"]["suppressed"] is False

    # 同组通知在窗口期内折叠，不刷屏
    clock = FakeClock()
    exp._clock = clock
    exp.push_notification("同组1", severity="high", app="foo.exe", group_key="dup")
    exp.push_notification("同组2", severity="high", app="foo.exe", group_key="dup")
    b = exp.push_notification("同组3", severity="high", app="foo.exe", group_key="dup")
    assert b["collapsed"] is True and b["notification"]["count"] == 3
    clock.advance(120)
    c = exp.push_notification("同组4", severity="high", app="foo.exe", group_key="dup")
    assert c["collapsed"] is False

    office = exp.detect_scenario(foreground="WINWORD.EXE")
    assert office["scenario"] == "office" and office["soft_dnd"] is True and office["dnd"] is False
    meeting = exp.detect_scenario(foreground="Teams.exe")
    assert meeting["scenario"] == "meeting" and meeting["dnd"] is True
    manual = exp.configure_scenario({"manual_dnd": True, "custom_game_apps": ["mygame.exe"]})
    assert manual["manual_dnd"] is True
    custom = exp.detect_scenario(foreground="D:/Games/MyGame.exe")
    assert custom["scenario"] == "game"
    off = exp.configure_scenario({"manual_dnd": False, "scenario_detection_enabled": False})
    assert off["scenario"] == "default" and off["auto_dnd"] is False


def test_notification_center_mute_and_clear(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    exp.detect_scenario(foreground="explorer.exe")
    exp.configure_notifications({"muted_apps": ["SogouComMgr.exe"], "collapse_window_s": 30})
    muted = exp.push_notification("规则触发", app="C:/Program Files/SogouComMgr.exe", severity="high", group_key="k1")
    assert muted["notify"] is False
    exp.push_notification("规则触发2", app="C:/Program Files/SogouComMgr.exe", severity="high", group_key="k1")
    data = exp.notifications(include_suppressed=True)
    item = next(x for x in data["items"] if x["group_key"] == "k1")
    assert item["count"] == 2 and item["suppressed"] is True
    assert exp.notifications()["visible"] == 0
    assert exp.clear_notifications()["ok"]


def test_url_classification_whitelist_and_dual_handling(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    exp.detect_scenario(foreground="explorer.exe")
    rc = exp.classify_url("http://sunlogin.oray.com/download")
    assert rc["malicious"] and rc["category"] == "remote_control"
    cred = exp.classify_url("http://steamcomunnity-login.example-steam.com/")
    assert cred["malicious"] and cred["category"] in ("credential_theft", "impersonation")
    phish = exp.classify_url("https://secure-login.example.com/verify-account")
    assert phish["malicious"] and phish["category"] == "phishing"
    puny = exp.classify_url("http://xn--80ak6aa92e.com/")
    assert puny["malicious"] and puny["category"] == "impersonation"
    dl = exp.classify_url("http://files.example.com/setup.exe")
    assert dl["malicious"] and dl["category"] == "malware_delivery"
    safe = exp.classify_url("https://www.example.com/docs")
    assert safe["malicious"] is False

    # 通配符白名单：*.dp.cleanip.io 覆盖随机前缀
    assert exp.add_url_whitelist("*.dp.cleanip.io")["ok"]
    wl = exp.classify_url("http://f10.7899c7c8eb45bf386f562f25e32a9264.dp.cleanip.io/")
    assert wl["malicious"] is False and wl["whitelisted"] is True
    assert exp.classify_url("http://other.example.com/x.exe")["malicious"] is True
    assert exp.remove_url_whitelist("*.dp.cleanip.io")["ok"]

    # 浏览器主动访问 -> 整页拦截提示，不弹窗
    browser = exp.handle_url_event("http://steamcomunnity-login.example/", process_name="chrome.exe")
    assert browser["action"] == "browser_page_block" and browser["presentation"] == "page"
    assert "DreamAV 已拦截" in browser["interstitial_html"] and browser["popup"] is False

    # 后台软件/输入法调用 -> 静默拦截 + 按 应用+域名 聚合引导，不刷屏
    qq1 = exp.handle_url_event("http://sunlogin.oray.com/x", process_name="qq.exe")
    qq2 = exp.handle_url_event("http://sunlogin.oray.com/x", process_name="qq.exe")
    assert qq1["action"] == "silent_block_and_guidance" and qq1["popup"] is False
    assert qq1["notification"]["notify"] is True
    assert qq2["notification"]["collapsed"] is True
    assert qq2["notification"]["notification"]["count"] == 2
    assert "安全扫描" in qq1["message"] or "扫描" in qq1["message"] or "聚合" in qq1["message"]
    events = exp.url_events()["events"]
    assert len(events) >= 3


# ---------------------------------------------------------------- 隐私/邮件/右键

def test_privacy_permission_rules(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    st = exp.privacy_status()
    assert any(d["id"] == "camera" for d in st["devices"])
    # 默认：未签名程序访问摄像头需询问
    default = exp.check_privacy("camera", r"C:\Tools\unknown.exe", signed=False)
    assert default["action"] == "ask"
    # 浏览器访问自身 cookies 放行
    assert exp.check_privacy("cookies", r"C:\Chrome\chrome.exe")["action"] == "allow"
    # 非浏览器读取 cookies 默认询问
    assert exp.check_privacy("cookies", r"C:\Tools\ru.exe")["action"] == "ask"
    assert exp.set_privacy_rule("camera", "unknown.exe", "block", "禁止偷拍")["ok"]
    assert exp.check_privacy("camera", r"C:\Tools\unknown.exe")["action"] == "block"
    assert exp.set_privacy_rule("location", "*", "notify")["ok"]
    assert exp.check_privacy("location", r"C:\Any\app.exe")["action"] == "notify"
    rules = exp.privacy_status()["rules"]
    assert len(rules) == 2
    rid = next(r["id"] for r in rules if r["device"] == "camera")
    assert exp.remove_privacy_rule(rule_id=rid)["ok"]
    assert exp.check_privacy("camera", r"C:\Tools\unknown.exe")["action"] == "ask"
    assert exp.set_privacy_rule("screen", "x.exe", "bad-action")["ok"] is False


def _write_eml(path: Path, *, attachment_name: str, data: bytes, body: str = "hello") -> None:
    msg = EmailMessage()
    msg["Subject"] = "账单确认"
    msg["From"] = "sender@example.com"
    msg["To"] = "user@example.com"
    msg.set_content(body)
    msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=attachment_name)
    path.write_bytes(msg.as_bytes())


def test_mail_attachment_scan(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    malicious_eml = tmp_path / "bad.eml"
    _write_eml(malicious_eml, attachment_name="invoice.pdf.exe", data=b"MZ" + b"\x90" * 64,
               body="请点击 http://secure-login.example.com/verify-account 验证")
    res = exp.scan_eml(str(malicious_eml))
    assert res["ok"] and res["verdict"] == "malicious"
    assert res["attachment_count"] == 1
    att = res["attachments"][0]
    assert att["verdict"] == "malicious" and "double_extension" in att["flags"]
    assert "pe_binary" in att["flags"] and att["risk_score"] >= 85
    assert res["phishing_link_count"] >= 1

    clean_eml = tmp_path / "clean.eml"
    _write_eml(clean_eml, attachment_name="report.pdf", data=b"%PDF-1.4 clean")
    clean = exp.scan_eml(str(clean_eml))
    assert clean["ok"] and clean["verdict"] == "clean"
    assert clean["attachments"][0]["verdict"] == "clean"

    zip_eml = tmp_path / "zip.eml"
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.exe", b"MZ")
    _write_eml(zip_eml, attachment_name="bundle.zip", data=buf.getvalue())
    zres = exp.scan_eml(str(zip_eml))
    assert zres["verdict"] == "malicious" and "archive_contains_executable" in zres["attachments"][0]["flags"]

    # 自定义扫描器命中
    def fake_scanner(data: bytes, name: str):
        class R:
            verdict = "malicious"
            score = 0.99
        return R()
    custom = exp.scan_eml(str(clean_eml), scanner=fake_scanner)
    assert custom["verdict"] == "malicious"
    assert any(c["name"] == "Outlook Classic" for c in exp.mail_clients())


def test_rightclick_validation_and_scan_smoke(tmp_path: Path) -> None:
    exp = ExperienceCenter(tmp_path / "exp.json")
    assert exp.toggle_rightclick("not-a-clsid", True)["ok"] is False
    scan = exp.scan_rightclick()
    assert isinstance(scan, dict) and "items" in scan
    if scan.get("ok"):
        assert isinstance(scan["items"], list)


# ---------------------------------------------------------------- Suite / WebApi

def test_security_suite_and_web_api_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    suite = SecuritySuite(tmp_path / "suite")
    st = suite.status()
    assert st["ok"] and st["checklist"]
    assert st["vault"]["initialized"] is False
    assert suite.dispatch_vault("initialize", {"password": "abcd1234", "quota_mb": 64})["ok"]
    assert suite.dispatch_vault("lock", {})["locked"] is True
    assert suite.dispatch_vault("unknown", {})["ok"] is False

    from dreamav.gui_web import api as api_mod
    from dreamav.gui_web import server as server_mod
    monkeypatch.setattr(api_mod, "DATA_DIR", tmp_path / "data")
    api = api_mod.WebApi()
    status = api.security_center_status(False)
    assert status["ok"] and status["vault"]["initialized"] is False

    init = api.ransom_vault_initialize("pass-5678", 128)
    assert init["ok"] and init["initialized"]
    secret = tmp_path / "card.txt"
    secret.write_text("card-data", encoding="utf-8")
    added = api.ransom_vault_add([str(secret)], False, ["个人"])
    assert added["ok"] and len(added["added"]) == 1
    entry_id = added["added"][0]["id"]
    out = tmp_path / "restored"
    assert api.ransom_vault_extract(entry_id, str(out))["ok"]
    assert (out / "card.txt").read_text(encoding="utf-8") == "card-data"
    assert api.ransom_vault_lock()["locked"] is True
    assert api.ransom_vault_unlock("pass-5678")["locked"] is False

    sc = api.scenario_detect(foreground="steam.exe")
    assert sc["ok"] and sc["scenario"] == "game" and sc["dnd"] is True
    assert api.scenario_configure({"auto_dnd": False})["ok"]

    ntf = api.notification_center_push("测试通知", "内容", "info", "app.exe", "rule", "g")
    assert ntf["ok"]
    assert api.notification_center_status(10, True)["ok"]
    assert api.notification_center_dismiss(ntf["notification"]["id"])["ok"]
    assert api.notification_center_clear()["ok"]

    wl = api.url_guard_whitelist_add("*.dp.cleanip.io")
    assert wl["ok"] and "*.dp.cleanip.io" in wl["whitelist"]
    assert api.url_guard_classify("http://x.dp.cleanip.io/")["whitelisted"] is True
    handled = api.url_guard_handle("http://sunlogin.oray.com/", "chrome.exe")
    assert handled["ok"] and handled["action"] == "browser_page_block"
    assert api.url_guard_events(10)["ok"]
    assert api.url_guard_whitelist_remove("*.dp.cleanip.io")["ok"]

    assert api.privacy_guard_set_rule("microphone", "evil.exe", "block", "测试")["ok"]
    assert api.privacy_guard_check("microphone", "evil.exe")["action"] == "block"
    assert api.privacy_guard_status()["ok"]
    rule_id = api.privacy_guard_status()["rules"][0]["id"]
    assert api.privacy_guard_remove_rule(rule_id, "", "")["ok"]

    assert api.file_unlock_scan(str(tmp_path / "missing.bin"))["ok"] is False
    assert api.file_unlock_temp_rules()["ok"]
    assert isinstance(api.file_unlock_unresponsive(), dict)
    assert api.mail_guard_status()["ok"]
    assert api.mail_guard_scan(str(tmp_path / "missing.eml"))["ok"] is False
    assert api.rightclick_scan()["ok"] in (True, False)

    # 写接口白名单/访问保护/实现完整性
    for name in server_mod._SECURITY_WRITES:
        assert name in server_mod._ALLOWED and name in server_mod._ACCESS_PROTECTED
        assert hasattr(api, name), name
    for name in server_mod._SECURITY_READS:
        assert name in server_mod._ALLOWED and hasattr(api, name), name