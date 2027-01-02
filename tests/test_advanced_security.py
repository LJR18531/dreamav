"""高级防护中心：策略、网络/隐私工具、Guard 集成、API/Server 白名单与 WebUI 静态回归。"""
from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

from dreamav.access_control import METHOD_PASSWORD, AccessControl
from dreamav.guard.advanced_defense import AdvancedDefenseCenter
from dreamav.guard.network_privacy import (
    EncryptedTrafficGuard,
    HighHeuristicPolicy,
    OemEngineManager,
    TrafficContentInspector,
    WebContentGuard,
    ZeroDayAutomatedGuard,
    assess_certificate,
    parse_client_hello,
)
from dreamav.guard.privacy_tools import (
    BrowserExtensionScanner,
    I18nCatalog,
    IdentityLeakMonitor,
    PasswordManager,
    PrivacyCleaner,
)
from dreamav.guard.protection_policies import (
    BruteForceDecisionPolicy,
    DriverControl,
    ExecutionControl,
    LogIntelligence,
    SensitiveDataGuard,
    SoftwareInstallGuard,
    ZeroTrustRansomGuard,
    detect_installer,
    parse_version,
    version_matches,
)
from dreamav.guard.unlocker import FileUnlockService

ROOT = Path(__file__).resolve().parents[1]


def _make_center(tmp_path: Path, **kw) -> AdvancedDefenseCenter:
    return AdvancedDefenseCenter(tmp_path / "guard", **kw)


# ---------------------------------------------------------------- 版本/安装拦截
def test_version_and_installer_detection() -> None:
    assert parse_version("2.10.3.1") == (2, 10, 3, 1)
    assert parse_version("bad") is None
    assert version_matches("2.1.0", ">=", "2.0.0") is True
    assert version_matches("2.1.0", "<", "2.0.0") is False
    assert version_matches("2.1.0", "=", "2.1.0.0") is True
    assert version_matches("2.1.0", "!=", "2.1.0") is False
    assert version_matches("2.1.0", "", "9.9") is True
    assert detect_installer("C:/Downloads/Setup_App.exe")["is_installer"] is True
    assert detect_installer("C:/Downloads/setup.msi")["is_installer"] is True
    assert detect_installer("C:/Tool/msiexec.exe", "/i pkg.msi /qn")["is_installer"] is True
    assert detect_installer("C:/Windows/notepad.exe")["is_installer"] is False


def test_software_install_guard_whitelist_uac_and_reject_delete(tmp_path: Path) -> None:
    g = SoftwareInstallGuard(tmp_path / "install.json")
    pkg = tmp_path / "BundleSetup.exe"
    pkg.write_bytes(b"MZ")
    r = g.evaluate(str(pkg), process_path=str(pkg))
    assert r["ok"] and r["decision"] == "ask" and r["status"] == "pending"
    eid = r["id"]
    assert any(x["id"] == eid for x in g.pending())
    # 允许并继承 UAC：同一发起程序后续安装直接放行
    d = g.decide(eid, True, remember_uac=True)
    assert d["ok"] and d["event"]["status"] == "allowed"
    r2 = g.evaluate(str(pkg), process_path=str(pkg))
    assert r2["decision"] == "allow_audit" and r2["uac_inherited"] is True
    # 拒绝并删除安装包
    pkg2 = tmp_path / "OtherSetup.exe"
    pkg2.write_bytes(b"MZ")
    r3 = g.evaluate(str(pkg2), process_path=str(pkg2))
    d3 = g.decide(r3["id"], False, delete_installer=True)
    assert d3["ok"] and d3["installer_deleted"] is True and not pkg2.exists()
    # 白名单：相同路径不再询问
    g.configure({"uac_inherit": False})
    assert g.add_whitelist(str(pkg), kind="process", note="可信安装器")["ok"]
    r4 = g.evaluate(str(pkg), process_path=str(pkg))
    assert r4["decision"] == "allow_audit" and r4["user_rule"] is True
    # 仅提示模式
    g.configure({"notify_only": True})
    r5 = g.evaluate(str(tmp_path / "ThirdSetup.exe"))
    assert r5["decision"] == "notify"
    # 捆绑安装拓扑
    assert g.record_install_action("A.exe", "B.exe", "registry_write", "HKCU\\Run\\X")["ok"]
    topo = g.topology("A.exe")
    assert topo["ok"] and any(n["id"] == "B.exe" for n in topo["graph"]["nodes"])


# ---------------------------------------------------------------- 驱动控制
def test_driver_control_exception_version_and_first_load(tmp_path: Path) -> None:
    d = DriverControl(tmp_path / "drv.json")
    assert d.configure({"enabled": True, "unknown_action": "notify"})["enabled"] is True
    assert d.add_exception("VendorX", match_type="publisher", version_op=">=", version="2.0.0")["ok"]
    hit = d.evaluate("C:/drv/x.sys", version="2.5.0", publisher="VendorX", signature_valid=True)
    assert hit["decision"] == "allow" and hit["reason"] == "exception"
    miss = d.evaluate("C:/drv/x.sys", version="1.9.0", publisher="VendorX", signature_valid=True)
    assert miss["decision"] != "allow" or miss["reason"] != "exception"
    # 首次加载未知驱动记录并可确认
    a = d.evaluate("C:/drv/unknown.sys", version="1.0.0", publisher="", signature_valid=False)
    assert a["first_load"] is True
    a["driver_path"] or "C:/drv/unknown.sys"
    st = d.status()
    assert st["first_load_count"] >= 1 and st["unacknowledged"] >= 1
    rec = next(x for x in st["first_loads"] if x.get("driver_path") == "C:/drv/unknown.sys")
    assert d.acknowledge_first_load(rec["key"])["ok"] is True
    # 自定义规则阻止
    d.add_rule("*", "C:/drv/bad.sys", "block", note="黑名单驱动")
    b = d.evaluate("C:/drv/bad.sys", initiator="C:/Apps/setup.exe", version="1.0", signature_valid=False)
    assert b["decision"] == "block" and b["formal_rule"] is True


# ---------------------------------------------------------------- 执行控制/敏感数据/零信任
def test_execution_control_and_unlocker_temp_rule_shared(tmp_path: Path) -> None:
    state = tmp_path / "unlocker_temp_rules.json"
    unlocker = FileUnlockService(state_path=state)
    ctl = ExecutionControl(tmp_path / "exec.json", unlocker)
    assert ctl.add_rule("阻止恶意程序", "name", "evil_test_123.exe", "block", note="单测")["ok"]
    assert ctl.add_rule("禁止路径", "path", "C:/Bad/*", "allow")["ok"]
    v = ctl.evaluate("C:/Temp/evil_test_123.exe", name="evil_test_123.exe")
    assert v["action"] == "block" and v["matched"] is True
    assert len(ctl.search("恶意")) == 1
    # 临时规则真实消费（另一个 Service 实例写入共享状态文件）
    other = FileUnlockService(state_path=state)
    with other._lock:
        other._load_state_locked()
        added = other._add_temp_rule_locked("C:/Temp/locked_host.exe", source_file="C:/Docs/locked.dll", pid=4242)
    assert added is not None
    v2 = ctl.evaluate("C:/Temp/locked_host.exe", name="locked_host.exe")
    assert v2["action"] == "block" and v2["temporary"] is True and v2["reason"] == "temp_unlocker"
    assert ctl.status()["temp_rules"], "临时规则应出现在状态中"
    # 清除后不再阻止
    other.clear_temp_rules()
    assert ctl.evaluate("C:/Temp/locked_host.exe")["action"] == "none"
    # 更新与删除
    rid = ctl.get("rules")[0]["id"]
    assert ctl.update_rule(rid, {"enabled": False})["ok"]
    assert ctl.evaluate("C:/Temp/evil_test_123.exe", name="evil_test_123.exe")["action"] != "block"
    assert ctl.remove_rule(rid)["ok"]


def test_sensitive_data_and_zero_trust_policies(tmp_path: Path) -> None:
    s = SensitiveDataGuard(tmp_path / "sen.json")
    st = s.status()
    assert st["modes"]["cookies"] == "ask" and st["modes"]["audio_capture"] == "ask"
    r = s.check("cookies", "C:/Apps/Unknown/stealer.exe", signed=False)
    assert r["action"] == "ask"
    assert s.add_rule("cookies", "C:/Apps/Trusted/browser.exe", "allow", note="允许")["ok"]
    assert s.check("cookies", "C:/Apps/Trusted/browser.exe")["action"] == "allow"
    # 浏览器访问自己的 Cookies 直接放行
    assert s.check("cookies", "C:/Program Files/Chrome/Application/chrome.exe")["action"] == "allow"
    assert s.configure({"modes": {"screen": "block"}})["ok"]
    assert s.check("screen", "C:/Apps/Unknown/rec.exe", signed=False)["action"] == "block"

    z = ZeroTrustRansomGuard(tmp_path / "zt.json")
    res = z.check("C:/Apps/Unknown/enc.exe", "C:/Docs/report.docx", signed=False)
    assert res["action"] in ("ask", "block") and res["protected"] is True
    assert z.check("C:/Windows/System32/notepad.exe", "C:/Docs/report.docx", signed=True)["action"] == "allow"
    q = z.check_quarantine_access("C:/Apps/Unknown/peek.exe", str(tmp_path / "quarantine" / "evil.bin"),
                                  quarantine_root=str(tmp_path / "quarantine"))
    assert q["action"] == "block" and q.get("suspicious") is True


# ---------------------------------------------------------------- 智能日志
def test_log_intelligence_merge_cancel_and_lifecycle(tmp_path: Path) -> None:
    calls = []
    logs = LogIntelligence(tmp_path / "logs.json", block_callback=lambda addr, blocked: calls.append((addr, blocked)))
    e1 = logs.ingest({"kind": "network", "action": "blocked", "blocked": True, "address": "1.2.3.4",
                      "process_name": "evil.exe", "pid": 10, "detail": "C2"})
    e2 = logs.ingest({"kind": "network", "action": "blocked", "blocked": True, "address": "1.2.3.4",
                      "process_name": "evil.exe", "pid": 10, "detail": "C2"})
    assert e1["id"] == e2["id"] and e2["occurrences"] == 2
    assert logs.blocked()["count"] == 1
    found = logs.search("1.2.3.4", address="1.2.3.4", app="evil.exe", pid=10)
    assert found["count"] == 1 and found["items"][0]["auto_block_rule"]["rule"] == "auto_block_from_log"
    res = logs.cancel_auto_block(event_id=e1["id"], add_allow=True)
    assert res["ok"] is True and calls == [("1.2.3.4", False)]
    assert logs.blocked()["count"] == 0
    again = logs.search(address="1.2.3.4")
    assert "auto_block_rule" not in again["items"][0]
    logs.record_lifecycle("exit_abnormal", "崩溃测试")
    assert logs.search(kind="system")["count"] == 1
    # 重启后仍保留事件与放行规则
    reloaded = LogIntelligence(tmp_path / "logs.json")
    assert reloaded.stats()["total"] >= 2
    assert reloaded.compact_repeated()["ok"] is True


# ---------------------------------------------------------------- 密码保护策略
def test_password_protection_policy_semantics(tmp_path: Path) -> None:
    ac = AccessControl(tmp_path / "access.json")
    ac.configure(method=METHOD_PASSWORD, password="correct-horse")
    pv = ac.protection_preview()
    assert pv["ok"] and pv["readonly"] is True
    assert ac.uninstall_requirement()["requires_password"] is True  # 默认保护项开启，卸载必须密码
    assert ac.protection_update({"enabled": True}, password="wrong")["ok"] is False
    assert ac.protection_update({"enabled": True}, password="correct-horse")["ok"] is True
    assert ac.protection_update({"uninstall_requires_password": False},
                                password="correct-horse")["config"]["uninstall_requires_password"] is True
    assert ac.requires_password_for("exit")["requires_password"] is True
    assert ac.requires_password_for("gray_update")["requires_password"] is False
    assert ac.authorize("exit", password="wrong")["authorized"] is False
    assert ac.authorize("exit", password="correct-horse")["authorized"] is True
    assert ac.authorize("uninstall", password="correct-horse")["required"] is True


# ---------------------------------------------------------------- 爆破询问
def test_bruteforce_ask_policy_pending_and_respond(tmp_path: Path) -> None:
    events = []
    b = BruteForceDecisionPolicy(tmp_path / "brute.json")
    b.set_enforcers(block=lambda ip: events.append(("block", ip)) or {"ok": True},
                    allow=lambda ip: events.append(("allow", ip)) or {"ok": True})
    b.configure({"action": "ask"})
    det = {"ip": "9.9.9.9", "protocol": "ssh", "count": 12, "actor": "attacker", "detail": "多次失败"}
    h = b.handle_detection(det)
    assert h["ok"] and h["decision"] == "ask" and h["action"] == "ask" and h["status"] == "pending"
    assert len(b.pending()) == 1
    r = b.respond(h["id"], "block")
    assert r["ok"] and "9.9.9.9" in b.get("permanent_blacklist") and events[-1] == ("block", "9.9.9.9")
    h2 = b.handle_detection({**det, "ip": "8.8.8.8"})
    r2 = b.respond(h2["id"], "allow")
    assert r2["ok"] and "8.8.8.8" in b.get("permanent_allowlist") and events[-1] == ("allow", "8.8.8.8")
    # 自动阻止模式不再产生询问
    b.configure({"action": "block"})
    h3 = b.handle_detection({**det, "ip": "7.7.7.7"})
    assert h3["action"] == "block" and not h3.get("pending")


# ---------------------------------------------------------------- 流量抓取/抓包工具
def test_traffic_inspector_parse_and_profiles() -> None:
    t = TrafficContentInspector()
    raw = ("POST http://evil.test/login HTTP/1.1\r\nHost: evil.test\r\n"
           "Cookie: sid=abcdef\r\n\r\nusername=a&password=supersecret")
    parsed = TrafficContentInspector.parse_http(raw)
    assert parsed["ok"] and parsed["method"] == "POST" and parsed["url"] == "http://evil.test/login"
    res = t.ingest({"raw_http": raw, "direction": "outbound", "process": "C:/Apps/browser.exe"})
    assert res["ok"] and res["risk_score"] >= 50 and res["recommended_action"] == "block"
    assert "credential_exposure" in res["flags"] and "insecure_http_auth" in res["flags"]
    q = t.query(host="evil.test", flag="credential_exposure")
    assert q["count"] >= 1
    for profile in ("performance", "privacy", "network"):
        rep = t.run_profile(profile, processes=[{"name": "demo.exe", "pid": 1, "cpu": 1.0, "memory": 1024, "status": "running"}])
        assert rep["ok"] and rep["profile"] == profile and rep["report"]["title"]
    assert t.export_capture()["ok"] is True
    assert t.clear()["ok"] is True


# ---------------------------------------------------------------- 加密流量/后量子证书
def test_encrypted_traffic_auto_whitelist_and_pq_cert() -> None:
    now = [1000.0]
    import tempfile
    td = tempfile.mkdtemp(prefix="dreamav_enc_")
    try:
        g = EncryptedTrafficGuard(Path(td) / "enc.json", clock=lambda: now[0])
        g.configure({"enabled": True, "auto_whitelist_on_error": True, "error_threshold": 3, "window_s": 300})
        for i in range(2):
            r = g.record_scan_error("app.example.com", "握手解析失败")
            assert r["auto_whitelisted"] is None
            now[0] += 1
        r3 = g.record_scan_error("app.example.com", "握手解析失败")
        assert r3["auto_whitelisted"] and r3["auto_whitelisted"]["reason"] == "scan_anomaly"
        assert g.is_whitelisted("sub.app.example.com") is not None
        assert g.is_whitelisted("other.example.com") is None
        # 手动白名单通配
        assert g.add_whitelist("*.trusted.test", note="人工")["ok"]
        assert g.is_whitelisted("a.b.trusted.test") is not None
        assert g.remove_whitelist("*.trusted.test")["ok"]
        # 无有效握手数据时不可崩溃
        bad = g.inspect_handshake("bad.example", b"\x16\x03\x01\x00")
        assert bad["ok"] is False
        assert g.inspect_certificate("bad.example", b"\x30\x00")["ok"] in (True, False)
    finally:
        import shutil
        shutil.rmtree(td, ignore_errors=True)
    # 后量子证书算法 OID 识别（ML-DSA-65 = 2.16.840.1.101.3.4.3.18）
    oid = bytes.fromhex("0609608648016503040312")
    algos = assess_certificate(b"\x30" + oid)
    assert "ML-DSA-65" in algos["algorithms"] and algos["pq_ready"] is True and algos["state"] == "post_quantum"
    # 无法解析的 ClientHello 返回错误而不抛出
    assert parse_client_hello(b"not-a-hello")["ok"] is False


# ---------------------------------------------------------------- Web 排除项/合并/分类
def test_web_content_guard_exclusions_merge_and_categories(tmp_path: Path) -> None:
    w = WebContentGuard(tmp_path / "web.json")
    st = w.status()
    assert st["popup_for_url_block"] is True and 443 in st["scan_https_ports"] and 8443 in st["scan_https_ports"]
    a = w.add_exclusion("a1.dp.cleanip.io", kind="domain", note="随机前缀")
    b = w.add_exclusion("b2.dp.cleanip.io", kind="domain", note="随机前缀")
    c = w.add_exclusion("c3.dp.cleanip.io", kind="domain", note="随机前缀")
    assert a["ok"] and b["ok"] and c["ok"]
    first_id = a["item"]["id"]
    assert w.edit_exclusion(first_id, "keep.dp.cleanip.io", "编辑后")["ok"]
    m = w.merge_exclusions("dp.cleanip.io")
    assert m["ok"] and m["pattern"] == "*.dp.cleanip.io" and m["count"] == 1
    merged = w.status()["exclusions"][0]
    assert "*.dp.cleanip.io" == merged["pattern"] and len(merged["merged_from"]) == 3
    assert w.is_excluded("https://x9.dp.cleanip.io/a") is not None
    # 弹窗开关与端口配置
    cfg = w.configure({"popup_for_url_block": False, "scan_https_ports": [443], "blocked_categories": ["gambling"]})
    assert cfg["popup_for_url_block"] is False and cfg["scan_https_ports"] == [443]
    # 受信任进程跳过
    w.configure({"trusted_processes": ["msedge.exe"]})
    assert w.should_scan("https://evil.test/x", "C:/Program Files/Edge/msedge.exe")["scan"] is False
    assert w.should_scan("https://evil.test/x", "C:/Apps/other.exe")["scan"] is True
    # 网址白名单
    assert w.add_whitelist("https://trusted.example/*")["ok"]
    assert w.is_whitelisted("https://trusted.example/a/b") is not None
    assert w.evaluate_url("https://trusted.example/a", process_path="C:/Apps/x.exe")["action"] != "block"
    # 内容分类
    assert "gambling" in WebContentGuard.classify_content("澳门赌场 百家乐 投注 博彩")
    ev = w.record_event({"url": "https://evil.test", "action": "block", "category": "phishing"})
    assert ev["ok"] and w.status()["events"]


# ---------------------------------------------------------------- 高启发/0 日/OEM
def test_high_heuristic_defaults_and_archive_record_only(tmp_path: Path) -> None:
    h = HighHeuristicPolicy(tmp_path / "hh.json")
    st = h.status()
    assert st["usb"] is False and st["download"] is False and st["web"] is False
    # 未开启时跳过
    r = h.evaluate("usb", "setup.exe", signed=False)
    assert r["ok"] and r["apply"] is False and r["heuristic"] is False and r["reason"]
    h.configure({"download": True})
    exe = h.evaluate("download", "unsigned.exe", signed=False)
    assert exe["ok"] and exe["heuristic"] is True and exe["apply"] is True and exe["action"] == "heuristic_scan"
    arc = h.evaluate("download", "bundle.zip", signed=False, archive_malicious=True)
    assert arc["record_only"] is True and arc["action"] == "record_only"


def test_zeroday_burst_and_chain_alerts(tmp_path: Path) -> None:
    now = [100.0]
    z = ZeroDayAutomatedGuard(tmp_path / "zd.json", clock=lambda: now[0])
    # 连续 8 次同主体事件触发短时批量告警
    alerts = []
    for i in range(9):
        now[0] += 0.2
        r = z.observe({"kind": "process", "action": "blocked", "name": "worker.exe", "process_name": "worker.exe",
                       "pid": 5, "detail": "test"})
        if r.get("alert"):
            alerts.append(r["alert"])
    assert alerts and any(a["rule"] == "rapid_automation" for a in alerts)
    assert alerts[0]["recommended_action"] == "isolate_process"
    # 多阶段行为链（同主体；阶段由事件内容匹配）
    now[0] += 120
    chain = None
    probes = [
        {"kind": "process", "action": "created", "detail": "powershell -enc AAA"},
        {"kind": "process", "action": "observed", "detail": "whoami /all 探测"},
        {"kind": "registry", "action": "write", "detail": "写入 RunKey 启动项"},
        {"kind": "file", "action": "write", "detail": "读取 lsass 凭据"},
        {"kind": "process", "action": "blocked", "detail": "vssadmin 删除卷影"},
    ]
    for probe in probes:
        now[0] += 0.1
        r = z.observe({"process_name": "dropper.exe", "pid": 77, "detail": probe["detail"],
                       "kind": probe["kind"], "action": probe["action"]})
        if r.get("alert") and r["alert"]["rule"] == "multi_stage_chain":
            chain = r["alert"]
    assert chain is not None and len(chain["evidence"]) >= 3
    assert z.clear()["ok"] is True


def test_oem_engine_slot_protocol(tmp_path: Path) -> None:
    oem = OemEngineManager(tmp_path / "oem.json")
    slot = oem.status()["slots"][0]
    assert slot["enabled"] is False and slot["installed"] is False
    assert oem.scan("slot1", str(tmp_path / "x.bin"))["ok"] is False
    script = tmp_path / "oem_engine.py"
    script.write_text(
        "import json, sys\nprint('noise')\nprint(json.dumps({'verdict': 'malicious', 'score': 92, 'detail': 'synthetic'}))\n",
        encoding="utf-8")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"demo")
    cmd = [sys.executable, str(script)]
    assert oem.configure("slot1", {"command": cmd, "enabled": True, "timeout_s": 15})["ok"]
    assert oem.probe("slot1")["installed"] is True
    res = oem.scan("slot1", str(sample))
    assert res["ok"] and res["verdict"] == "malicious" and res["score"] == 92
    assert oem.status()["last_scan"]["verdict"] == "malicious"


# ---------------------------------------------------------------- 密码管理器/隐私/插件/多语言
def test_password_manager_roundtrip(tmp_path: Path) -> None:
    pm = PasswordManager(tmp_path / "pm.dat")
    assert pm.status()["initialized"] is False
    assert pm.initialize("master-pass-1")["ok"] and pm.status()["unlocked"] is True
    assert pm.add_entry("GitHub", "me@example.com", "S3cret!Pass", url="https://github.com", notes="2FA")["ok"]
    lst = pm.list_entries()
    assert lst["count"] == 1 and lst["items"][0]["password_masked"] != "S3cret!Pass"
    eid = lst["items"][0]["id"]
    assert pm.reveal(eid)["item"]["password"] == "S3cret!Pass"
    assert pm.lock()["ok"] and pm.status()["locked"] is True
    assert pm.list_entries()["ok"] is False
    assert pm.unlock("wrong-pass")["ok"] is False
    assert pm.unlock("master-pass-1")["ok"] is True
    assert pm.change_password("master-pass-1", "master-pass-2")["ok"]
    assert pm.lock()["ok"] and pm.unlock("master-pass-1")["ok"] is False and pm.unlock("master-pass-2")["ok"]
    # 磁盘文件不含明文密码
    blob = (tmp_path / "pm.dat").read_bytes()
    assert b"S3cret!Pass" not in blob and b"GitHub" not in blob
    gen = PasswordManager.generate_password(24)
    assert len(gen["password"]) == 24 and gen["strength"]["entropy_bits"] > 100


def test_identity_leak_monitor_offline_k_anonymity(tmp_path: Path) -> None:
    mon = IdentityLeakMonitor(tmp_path / "id.json")
    email = "victim@example.com"
    assert mon.add_account(email, "主邮箱")["ok"]
    assert mon.add_account("bad-email")["ok"] is False
    full = hashlib.sha1(email.encode()).hexdigest().upper()
    assert mon.add_local_hash("XYZ")["ok"] is False
    assert mon.add_local_hash(full)["ok"] is True
    r = mon.check(email)
    assert r["ok"] and r["breached"] is True and r["source"] == "local"
    assert r["prefix"] == full[:5]
    r2 = mon.check("clean@example.com")
    assert r2["ok"] and r2["breached"] is False
    allr = mon.check_accounts()
    assert allr["ok"] and allr["count"] == 1 and allr["breached"] == 1
    st = mon.status()
    assert st["local_hash_count"] == 1 and len(st["events"]) >= 2


def test_privacy_cleaner_protects_browser_data(tmp_path: Path) -> None:
    root = tmp_path / "User Data"
    (root / "Default" / "Cache").mkdir(parents=True)
    (root / "Default" / "Cache" / "data_0").write_bytes(b"x" * 1024)
    (root / "Default" / "Crashpad" / "reports").mkdir(parents=True)
    (root / "Default" / "Crashpad" / "reports" / "abc.dmp").write_bytes(b"d" * 100)
    (root / "Default" / "Cookies").write_bytes(b"cookie")
    (root / "Default" / "Login Data").write_bytes(b"login")
    (root / "Default" / "History").write_bytes(b"history")
    (root / "Default" / "Bookmarks").write_bytes(b"bookmarks")
    c = PrivacyCleaner(tmp_path / "cleaner.json")
    assert c.configure({"roots": [str(root)]})["ok"]
    scan = c.scan([str(root)])
    names = {i["name"] for i in scan["items"]}
    assert "data_0" in names and "abc.dmp" in names
    assert not names & {"Cookies", "Login Data", "History", "Bookmarks"}
    assert scan["skipped_protected"] >= 4
    dry = c.clean(dry_run=True)
    assert dry["ok"] and dry["count"] == len(scan["items"])
    assert (root / "Default" / "Cache" / "data_0").exists(), "预览清理不应删除文件"
    actual = c.clean([i["id"] for i in scan["items"]], dry_run=False)
    assert actual["ok"] and actual["count"] == len(scan["items"])
    assert not (root / "Default" / "Cache" / "data_0").exists()
    for keep in ("Cookies", "Login Data", "History", "Bookmarks"):
        assert (root / "Default" / keep).exists()


def test_browser_extension_scanner_and_quarantine(tmp_path: Path) -> None:
    ext_root = tmp_path / "Extensions"
    ext = ext_root / "abcdefghijklmnop" / "1.0"
    ext.mkdir(parents=True)
    (ext / "manifest.json").write_text(json.dumps({
        "manifest_version": 3, "name": "Risky Helper", "version": "1.0",
        "permissions": ["cookies", "history", "tabs", "downloads", "webRequest", "management"],
        "host_permissions": ["<all_urls>"],
        "content_scripts": [{"matches": ["<all_urls>"], "js": ["main.js"]}],
    }), encoding="utf-8")
    # 一个 .xpi 插件
    xpi = ext_root / "simple.xpi"
    with zipfile.ZipFile(xpi, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"name": "Simple XPI", "version": "2.0", "permissions": []}))
    s = BrowserExtensionScanner(tmp_path / "ext.json")
    scan = s.scan([str(ext_root)])
    assert scan["ok"] and scan["count"] == 2
    by_id = {i["id"]: i for i in scan["items"]}
    risky = by_id["abcdefghijklmnop"]
    assert risky["level"] in ("high", "medium") and risky["score"] > 0 and risky["reasons"]
    assert by_id["xpi:simple"]["format"] == "xpi"
    rm = s.remove_extension("abcdefghijklmnop")
    assert rm["ok"] and rm["removed"]["backup_path"]
    assert not (ext_root / "abcdefghijklmnop").exists()
    assert Path(rm["removed"]["backup_path"]).exists()
    # 未扫描/不存在的插件拒绝
    assert s.remove_extension("not-there")["ok"] is False
    assert s.status()["removed"]


def test_i18n_catalog_locales_and_bundle(tmp_path: Path) -> None:
    cat = I18nCatalog(tmp_path / "locale.json")
    codes = [x["code"] for x in cat.supported()]
    for code in ("zh-CN", "zh-TW", "en", "de", "pt", "ja", "es"):
        assert code in codes
    assert cat.set_locale("en")["ok"]
    b = cat.bundle()
    assert b["ok"] and b["locale"] == "en"
    for key in ("app.name", "nav.advanced", "adv.title", "adv.card.install", "adv.card.i18n", "adv.card.passwords", "adv.status.ok"):
        assert b["translations"].get(key), f"缺少翻译键 {key}"
    assert cat.translate("adv.card.driver") == b["translations"]["adv.card.driver"]
    assert cat.set_locale("xx-XX")["ok"] is False
    assert cat.set_locale("zh-CN")["ok"]
    # 持久化
    assert I18nCatalog(tmp_path / "locale.json").get_locale() == "zh-CN"


# ---------------------------------------------------------------- 聚合层 query/action 白名单
def test_advanced_center_status_query_action_and_whitelists(tmp_path: Path) -> None:
    c = _make_center(tmp_path)
    st = c.status()
    assert st["ok"] is True
    assert len(st["sections"]) == 21 and len(st["checklist"]) >= 20
    assert all("id" in x and "label" in x for x in st["checklist"])
    domains_reads = {
        "install": ("status", {}), "driver": ("status", {}), "execution": ("status", {}),
        "sensitive": ("status", {}), "zerotrust": ("status", {}),
        "logs": ("status", {}), "logs2": ("stats", {}), "logs3": ("tail", {"limit": 5}),
        "password_guard": ("preview", {}), "brute": ("status", {}),
        "traffic": ("status", {}), "capture": ("status", {}), "encrypted": ("status", {}),
        "web": ("status", {}), "heuristic": ("status", {}), "zeroday": ("status", {}),
        "acceleration": ("status", {}), "oem": ("status", {}),
        "passwords": ("status", {}), "identity": ("status", {}),
        "cleaner": ("status", {}), "extensions": ("status", {}), "i18n": ("status", {}),
    }
    for name, (act, payload) in domains_reads.items():
        dom = name.rstrip("23")
        res = c.query(dom, act, payload)
        assert res.get("ok") is True, f"{dom}.{act} -> {res}"
    # 只读域不可写，写域不可读
    assert c.query("install", "configure", {})["ok"] is False
    assert c.action("install", "status", {})["ok"] is False
    assert c.query("nope", "status", {})["ok"] is False
    # 写动作闭环
    r = c.action("web", "configure", {"popup_for_url_block": False, "scan_https_ports": [443]})
    assert r["ok"] and c.query("web", "status")["popup_for_url_block"] is False
    r = c.action("heuristic", "configure", {"usb": True})
    assert r["ok"] and c.query("heuristic", "status")["usb"] is True
    # logs query status 与 stats 兼容
    assert c.query("logs", "status")["ok"] is True
    # 加密握手 hex 解码不崩溃
    assert c.action("encrypted", "inspect_certificate", {"domain": "x.test", "cert_hex": "3000"})["ok"] in (True, False)


# ---------------------------------------------------------------- Guard 集成
def _make_guard(tmp_path: Path, **cfg):
    from dreamav.guard.core import Guard
    opts = {"mode": "monitor", "file": False, "autostart": False, "process": False,
            "registry": False, "services": False, "tasks": False, "browser": False,
            "behavior_rules": False, "adaptive_defense": False}
    opts.update(cfg)
    return Guard(opts, data_dir=str(tmp_path))


def test_guard_consumes_execution_rule_and_reports_advanced(tmp_path: Path) -> None:
    g = _make_guard(tmp_path, mode="protect")
    try:
        assert g.advanced_status()["ok"] is True
        added = g.advanced_action("execution", "add_rule", {
            "name": "拦截 EICAR 启动器", "match_type": "name", "pattern": "evil_test_123.exe",
            "action": "block", "note": "guard-test"})
        assert added["ok"] is True
        g._on_process("C:/Temp/evil_test_123.exe", 999999, "evil_test_123.exe", "")
        events = g.events(50)
        hit = [e for e in events if e.get("exec_rule") == "拦截 EICAR 启动器"]
        assert hit, f"未找到执行控制事件：{events[-5:]}"
        assert hit[-1]["action"] == "failed" and hit[-1]["exec_action"] == "block"
        st = g.status()
        assert "advanced" in st and st["advanced"]["ok"] is True
        # 审计动作写日志 + 执行控制规则
        assert g.advanced_action("execution", "add_rule", {
            "name": "审计 cmd", "match_type": "name", "pattern": "audit_test_123.exe", "action": "audit"})["ok"]
        g._on_process("C:/Temp/audit_test_123.exe", 888888, "audit_test_123.exe", "")
        logs = g.advanced_query("logs", "search", {"query": "evil_test_123", "limit": 20})
        assert logs["ok"] and logs["count"] >= 1
    finally:
        g.audit.close()


def test_guard_bruteforce_ask_pending_and_approve(tmp_path: Path, monkeypatch) -> None:
    g = _make_guard(tmp_path, mode="protect")
    try:
        res = g.advanced_action("brute", "configure", {"action": "ask"})
        assert res["ok"] is True
        assert g.bruteforce_action == "ask"
        # monitor 的封禁调用在 ask 模式下不应真正封禁
        g._on_bruteforce_event({"ip": "6.6.6.6", "protocol": "rdp", "count": 20,
                                "actor": "x", "detail": "暴力破解", "blocked_ip": "6.6.6.6"})
        pending = g.advanced_query("brute", "pending")
        assert pending["ok"] and pending["items"], "ask 模式应生成待处理询问"
        pid = pending["items"][0]["id"]
        assert g.advanced_action("brute", "respond", {"decision_id": pid, "choice": "block"})["ok"]
        assert "6.6.6.6" in g.bruteforce_status().get("permanent_blacklist", [])
    finally:
        g.audit.close()


def test_guard_status_pending_and_advanced_isolated_on_error(tmp_path: Path) -> None:
    g = _make_guard(tmp_path)
    try:
        g._pending_status = g._pending_status if hasattr(g, "_pending_status") else None
        # status 在 advanced 故障时仍不崩溃
        original = g._advanced
        g._advanced = None
        st = g.status()
        assert "advanced" in st
        g._advanced = original
    finally:
        g.audit.close()


# ---------------------------------------------------------------- Web API / Server 白名单
def test_webapi_advanced_endpoints_and_server_whitelist(tmp_path: Path, monkeypatch) -> None:
    import dreamav.gui_web.api as api_mod

    monkeypatch.setattr(api_mod, "DATA_DIR", tmp_path)
    api = api_mod.WebApi()
    # 高级中心可懒加载
    st = api.advanced_status()
    assert st["ok"] is True and len(st["sections"]) == 21
    assert api.advanced_query("heuristic", "status")["ok"] is True
    assert api.advanced_query("heuristic", "configure", {"usb": True})["ok"] is False
    r = api.advanced_action("heuristic", "configure", {"usb": True})
    assert r["ok"] is True and api.advanced_query("heuristic", "status")["usb"] is True
    bundle = api.i18n_bundle("en")
    assert bundle["ok"] and bundle["locale"] == "en"
    assert api.i18n_bundle("zh-CN")["ok"] is True
    # 白名单动作被服务器登记
    from dreamav.gui_web import server as server_mod
    assert "advanced_action" in server_mod._ADVANCED_WRITES
    for name in ("advanced_status", "advanced_query", "i18n_bundle"):
        assert name in server_mod._ADVANCED_READS and name in server_mod._ALLOWED
    assert "advanced_action" in server_mod._ACCESS_PROTECTED
    assert "advanced_action" in server_mod._ALLOWED


def test_webui_advanced_suite_static_assets() -> None:
    web = ROOT / "dreamav" / "gui_web" / "webui"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "advanced_suite.js").read_text(encoding="utf-8")
    css = (web / "advanced_suite.css").read_text(encoding="utf-8")
    app = (web / "app.js").read_text(encoding="utf-8")
    assert 'data-view="advanced"' not in html and 'data-toolbox-target="advanced"' not in html
    # 原高级防护中心 22 张卡已迁入「设置 → 高级设置」折叠分组（界面语言在「软件设置」）
    for group in ("programs", "account", "network", "engine", "privacy", "overview"):
        assert f'id="settings-adv-{group}"' in html, group
    for group in ("programs", "account", "network", "engine", "privacy", "software"):
        assert f'id="adv-group-{group}"' in html, group
    assert "clarity.css" in html and "clarity.js" in html
    assert "advanced_suite.js" in html and "advanced_suite.css" in html
    assert "DreamAVAdvancedSuite" in js and "window.DreamAVAdvancedSuite" in js
    assert "advanced_status" in js and "advanced_action" in js and "i18n_bundle" in js
    assert ".adv-grid-2" in css
    assert "DreamAVAdvancedSuite.open" in app and "name === 'advanced'" in app
    # 前端必须覆盖所有卡片域（密码保护策略已并入主动防御的访问与密码保护卡片）
    for key in ("install", "driver", "exec", "sensitive", "zerotrust", "logs", "brute",
                "traffic", "capture", "encrypted", "web", "heuristic", "zeroday", "accel", "oem",
                "passwords", "identity", "cleaner", "extensions", "i18n", "memory"):
        assert f"adv-card-{key}" in js or f"adv-body-{key}" in js or f"['{key}'" in js
    assert "adv-card-pwdguard" not in js and "pwdguard" not in js
    assert 'id="access-card"' in html and 'id="access-policy-options"' in html
    assert "access_protection_update" in app and "renderAccessPolicy" in app


# ---------------------------------------------------------------- HVM 恶意文件名健壮性
def test_hvm_handles_malicious_filenames(tmp_path: Path) -> None:
    from dreamav.cobra.hvm import hvm_unpack

    weird = ["..\\..\\evil.exe", "a" * 300 + ".exe", "空格 换行\n\t.exe", "CON.txt.exe", "😀🦠.exe", "%s%s%s%d.exe"]
    for name in weird:
        out = hvm_unpack(b"MZ" + b"\x00" * 128, name=name, budget=0)
        assert isinstance(out, dict) and "unpacked" in out
    # 真实文件扫描后原文件名与内容保持不变
    victim = tmp_path / ("长" * 80 + " & 测试.exe")
    victim.write_bytes(b"MZ" + b"\x90" * 64 + b"This program cannot be run in DOS mode.\r\n$")
    before_name = victim.name
    before_bytes = victim.read_bytes()
    result = hvm_unpack(victim.read_bytes(), name=victim.name, budget=0)
    assert isinstance(result, dict)
    assert victim.exists() and victim.name == before_name and victim.read_bytes() == before_bytes