"""1.01 安全体验中心新增只读小工具（本地账户/活动连接/事件日志）与 USB 截断修复回归。"""
from __future__ import annotations

from pathlib import Path

from dreamav.scan import (
    connection_audit,
    eventlog_audit,
    local_account_audit,
    usb_storage_audit,
)

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ 本地账户与管理员组体检
def _account_snapshot(**overrides):
    base = {
        "ok": True,
        "users": [
            {"name": "Administrator", "sid": "S-1-5-21-1-500", "enabled": False,
             "password_required": True, "description": "built-in admin"},
            {"name": "Guest", "sid": "S-1-5-21-1-501", "enabled": False,
             "password_required": False, "description": "built-in guest"},
            {"name": "Alice", "sid": "S-1-5-21-1-1001", "enabled": True,
             "password_required": True, "last_logon": "2027-01-01T08:00:00+08:00"},
            {"name": "DefaultAccount", "sid": "S-1-5-21-1-503", "enabled": True,
             "password_required": False},
        ],
        "admin_members": [
            {"name": "Administrator", "sid": "S-1-5-21-1-500"},
            {"name": "Alice", "sid": "S-1-5-21-1-1001"},
        ],
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_local_accounts_clean_and_risky_configs():
    clean = local_account_audit.scan_local_accounts(snapshot=_account_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok"
    assert clean["user_count"] == 4 and clean["enabled_count"] == 2
    assert clean["admin_count"] == 2 and clean["findings"] == []
    assert clean["finding_count"] == 0

    risky = local_account_audit.scan_local_accounts(snapshot=_account_snapshot(users=[
        {"name": "Administrator", "sid": "S-1-5-21-1-500", "enabled": True,
         "password_required": False},
        {"name": "Guest", "sid": "S-1-5-21-1-501", "enabled": True,
         "password_required": False},
        {"name": "Bob", "sid": "S-1-5-21-1-1002", "enabled": True,
         "password_required": False},
        {"name": "Disabled", "sid": "S-1-5-21-1-1003", "enabled": False,
         "password_required": False},
        {"name": "DefaultAccount", "sid": "S-1-5-21-1-503", "enabled": True,
         "password_required": False},
    ]))
    assert risky["ok"] is True and risky["status"] == "warn"
    codes = [f["code"] for f in risky["findings"]]
    assert codes.count("builtin_administrator_enabled") == 1
    assert codes.count("guest_account_enabled") == 1
    assert codes.count("password_not_required") == 1  # 只对普通账户 Bob；系统账户与禁用账户不告警
    assert risky["medium_count"] == 3 and risky["high_count"] == 0
    assert risky["findings"][0]["severity"] == "medium"
    assert {f["account"] for f in risky["findings"]} == {"Administrator", "Guest", "Bob"}


def test_local_accounts_dedupe_cap_warnings_and_errors():
    dup = {"name": "Alice", "sid": "S-1-5-21-1-1001", "enabled": True,
           "password_required": True}
    dup_upper = {"name": "ALICE", "sid": "s-1-5-21-1-1001", "enabled": True,
                 "password_required": True}
    res = local_account_audit.scan_local_accounts(snapshot=_account_snapshot(
        users=[dup, dup_upper], admin_members={"name": "Alice", "sid": "S-1-5-21-1-1001"},
        warnings=["w1", "w2"]))
    assert res["user_count"] == 1 and res["admin_count"] == 1
    assert res["warnings"] == ["w1", "w2"]

    many = [{"name": f"u{i}", "sid": f"S-1-5-21-1-{1000 + i}", "enabled": True,
             "password_required": True} for i in range(205)]
    capped = local_account_audit.scan_local_accounts(snapshot=_account_snapshot(users=many))
    assert capped["user_count"] == 205 and capped["enabled_count"] == 205
    assert len(capped["users"]) == 200

    failed = local_account_audit.scan_local_accounts(snapshot={"ok": False, "warnings": ["读取失败细节"]})
    assert failed["ok"] is False and "读取失败细节" in failed["error"]
    boom = local_account_audit.scan_local_accounts(
        collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = local_account_audit.scan_local_accounts(collector=lambda: 123)
    assert bad["ok"] is False and "格式无效" in bad["error"]
    assert "不读取密码哈希" in local_account_audit.scan_local_accounts(snapshot=_account_snapshot())["note"]


# ------------------------------------------------------------------ 活动连接与进程外联体检
_TEMP_ENV = {
    "USERPROFILE": r"C:\Users\alice",
    "LOCALAPPDATA": r"C:\Users\alice\AppData\Local",
    "TEMP": r"C:\Users\alice\AppData\Local\Temp",
    "TMP": r"C:\Users\alice\AppData\Local\Temp",
    "SYSTEMROOT": r"C:\Windows",
    "PUBLIC": r"C:\Users\Public",
}


def test_connection_parse_netstat_established():
    text = (
        "\n活动连接\n\n"
        "  协议  本地地址          外部地址        状态           PID\n"
        "  TCP    127.0.0.1:5000     127.0.0.1:6000    ESTABLISHED     100\n"
        "  TCP    10.0.0.5:5001      93.184.216.34:443 ESTABLISHED     200\n"
        "  TCP    [::1]:5002         [::1]:6001        已建立          300\n"
        "  TCP    [fe80::1]:5003     [2606:4700::1111]:443 ESTABLISHED 400\n"
        "  TCP    0.0.0.0:135        0.0.0.0:0         LISTENING       500\n"
        "  UDP    0.0.0.0:5353       *:*                               600\n"
        "  TCP    10.0.0.5:5001      93.184.216.34:443 ESTABLISHED     200\n"
    )
    rows = connection_audit.parse_netstat_established(text)
    assert len(rows) == 4  # 重复行、LISTENING、UDP 被忽略
    assert rows[0]["remote_address"] == "127.0.0.1" and rows[0]["pid"] == 100
    assert rows[1]["remote_address"] == "93.184.216.34" and rows[1]["remote_port"] == 443
    assert rows[2]["remote_address"] == "::1" and rows[2]["state"] == "已建立"
    assert rows[3]["remote_address"] == "2606:4700::1111"


def test_connection_audit_staging_detection_and_low_noise():
    rows = [
        {"proto": "tcp", "local_address": "127.0.0.1", "local_port": 5000,
         "remote_address": "127.0.0.1", "remote_port": 6000, "pid": 100},
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5001,
         "remote_address": "93.184.216.34", "remote_port": 443, "pid": 200},
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5002,
         "remote_address": "93.184.216.34", "remote_port": 443, "pid": 300},
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5003,
         "remote_address": "10.0.0.1", "remote_port": 445, "pid": 400},
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5004,
         "remote_address": "93.184.216.34", "remote_port": 443, "pid": 500},
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 5005,
         "remote_address": "8.8.8.8", "remote_port": 53, "pid": 600},
    ]
    paths = {
        200: r"C:\Users\alice\AppData\Local\Doubao\Application\Doubao.exe",
        300: r"C:\Users\alice\AppData\Local\Temp\payload.exe",
        400: r"C:\Users\alice\Downloads\tool.exe",
        500: r"C:\Users\alice\Downloads2\not_staging.exe",
        600: "",
    }
    res = connection_audit.scan_connections(connections=rows, path_resolver=paths.get, env=_TEMP_ENV)
    assert res["ok"] is True and res["status"] == "warn"
    assert res["total_established_count"] == 6 and res["loopback_count"] == 1
    assert res["connection_count"] == 5 and res["public_count"] == 4 and res["private_count"] == 1
    assert res["process_count"] == 5
    assert res["high_count"] == 1 and res["medium_count"] == 1
    findings = {f["pid"]: f for f in res["findings"]}
    assert set(findings) == {300, 400}  # 普通 AppData、Downloads2 边界、路径未知均不告警
    assert findings[300]["severity"] == "high" and findings[300]["code"] == "staging_process_outbound"
    assert findings[400]["severity"] == "medium"
    assert "路径未知" not in str(findings)
    # 正常应用（Doubao）不因位于 AppData 下被误报
    normal = [p for p in res["processes"] if p["pid"] == 200][0]
    assert normal["staging"] is False

    loopback_only = connection_audit.scan_connections(
        connections=[rows[0]], path_resolver=lambda pid: paths[300], env=_TEMP_ENV)
    assert loopback_only["ok"] is True and loopback_only["status"] == "ok"
    assert loopback_only["findings"] == [] and loopback_only["loopback_count"] == 1


def test_connection_audit_pagination_and_errors():
    many = [
        {"proto": "tcp", "local_address": "10.0.0.5", "local_port": 40000 + i,
         "remote_address": "93.184.216.34", "remote_port": 443 + i, "pid": 700,
         "executable_path": r"C:\Users\alice\AppData\Local\Temp\many.exe"}
        for i in range(120)
    ]
    res = connection_audit.scan_connections(connections=many, env=_TEMP_ENV)
    assert res["connection_count"] == 120 and len(res["connections"]) == 100
    assert res["truncated"] is True and res["process_count"] == 1
    assert res["high_count"] == 1 and res["finding_count"] == 1
    assert res["findings"][0]["connection_count"] == 120

    failed = connection_audit.scan_connections(collector=lambda: {"ok": False, "error": "netstat 失败"})
    assert failed["ok"] is False and "netstat 失败" in failed["error"]
    boom = connection_audit.scan_connections(
        collector=lambda: (_ for _ in ()).throw(OSError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = connection_audit.scan_connections(connections=123)
    assert bad["ok"] is False and "格式无效" in bad["error"]
    parsed = connection_audit.scan_connections(
        connections="  TCP 10.0.0.5:5002 93.184.216.34:443 ESTABLISHED 300",
        path_resolver=lambda pid: paths_for_test(pid), env=_TEMP_ENV,
    )
    assert parsed["ok"] is True and parsed["connection_count"] == 1
    assert parsed["high_count"] == 1
    assert "不发起连接" in parsed["note"]


def paths_for_test(pid: int) -> str:
    return r"C:\Users\alice\AppData\Local\Temp\payload.exe" if pid == 300 else ""


# ------------------------------------------------------------------ 事件日志服务与审计可见性体检
def _eventlog_snapshot(**overrides):
    base = {
        "ok": True,
        "service_present": True,
        "service_start": 2,
        "logs": [
            {"name": "Application", "enabled": True, "max_size": 20971520,
             "file_size": 1000, "record_count": 10, "mode": "Circular"},
            {"name": "System", "enabled": True, "max_size": 20971520,
             "file_size": 2000, "record_count": 20, "mode": "Circular"},
        ],
        "cleared_events": [],
        "warnings": [],
    }
    base.update(overrides)
    return base


def test_eventlog_clean_and_service_states():
    clean = eventlog_audit.scan_eventlog_audit(snapshot=_eventlog_snapshot())
    assert clean["ok"] is True and clean["status"] == "ok"
    assert clean["service_start"] == 2 and clean["service_start_label"] == "自动"
    assert clean["log_count"] == 2 and clean["findings"] == []
    assert clean["logs"][0]["max_size_text"] == "20.0 MB"

    disabled = eventlog_audit.scan_eventlog_audit(snapshot=_eventlog_snapshot(service_start=4))
    assert disabled["status"] == "warn"
    assert {f["code"] for f in disabled["findings"]} == {"eventlog_service_disabled"}
    assert disabled["medium_count"] == 1

    manual = eventlog_audit.scan_eventlog_audit(snapshot=_eventlog_snapshot(service_start=3))
    assert manual["status"] == "ok" and manual["low_count"] == 1
    assert {f["code"] for f in manual["findings"]} == {"eventlog_service_manual"}

    missing = eventlog_audit.scan_eventlog_audit(snapshot=_eventlog_snapshot(
        service_present=False, service_start=None))
    assert {f["code"] for f in missing["findings"]} == {"eventlog_service_missing"}
    assert missing["medium_count"] == 1

    denied = eventlog_audit.scan_eventlog_audit(snapshot=_eventlog_snapshot(
        service_present=False, service_start=None, service_error="拒绝访问",
        warnings=["读取 EventLog 服务配置失败：拒绝访问"]))
    assert denied["ok"] is True and denied["findings"] == []  # 读取失败不等于服务缺失
    assert denied["warnings"] == ["读取 EventLog 服务配置失败：拒绝访问"]


def test_eventlog_logs_cleared_events_and_dedupe():
    snap = _eventlog_snapshot(
        logs=[
            {"name": "Application", "enabled": False, "max_size": 20971520},
            {"name": "System", "enabled": True, "max_size": 1024 * 1024},
            {"name": "application", "enabled": True, "max_size": 20971520},
        ],
        cleared_events=[
            {"log": "System", "id": 104, "time": "2027-01-01T00:00:00Z"},
            {"log": "Security", "id": 1102, "time": "2027-01-01T01:00:00Z"},
        ],
    )
    res = eventlog_audit.scan_eventlog_audit(snapshot=snap)
    assert res["ok"] is True and res["status"] == "warn"
    assert res["log_count"] == 2  # Application 重复行去重（大小写不敏感）
    codes = [f["code"] for f in res["findings"]]
    assert codes.count("event_log_disabled") == 1
    assert codes.count("event_log_small") == 1
    assert codes.count("audit_log_cleared") == 2  # 按日志聚合：System / Security 各 1 条
    assert res["medium_count"] == 3 and res["low_count"] == 1
    assert res["cleared_count"] == 2
    cleared = [f for f in res["findings"] if f["code"] == "audit_log_cleared"]
    assert all("管理员维护" in f["detail"] for f in cleared)
    assert any("System" in f["title"] for f in cleared)
    assert any("Security" in f["title"] for f in cleared)

    duplicate_cleared = eventlog_audit.scan_eventlog_audit(snapshot=_eventlog_snapshot(
        cleared_events=[
            {"log": "System", "id": 104, "time": "2027-01-01T00:00:00Z"},
            {"log": "System", "id": 104, "time": "2027-01-01T02:00:00Z"},
        ]))
    assert duplicate_cleared["medium_count"] == 1
    assert duplicate_cleared["cleared_count"] == 2


def test_eventlog_errors_and_warnings():
    failed = eventlog_audit.scan_eventlog_audit(snapshot={"ok": False, "warnings": ["权限不足"]})
    assert failed["ok"] is False and "权限不足" in failed["error"]
    boom = eventlog_audit.scan_eventlog_audit(
        collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert boom["ok"] is False and "boom" in boom["error"]
    bad = eventlog_audit.scan_eventlog_audit(collector=list)
    assert bad["ok"] is False and "格式无效" in bad["error"]
    warn = eventlog_audit.scan_eventlog_audit(snapshot=_eventlog_snapshot(
        warnings=["Security 日志需要管理员权限读取"]))
    assert warn["ok"] is True and warn["warnings"] == ["Security 日志需要管理员权限读取"]
    assert "不清空或修改日志" in eventlog_audit.scan_eventlog_audit(
        snapshot=_eventlog_snapshot())["note"]


# ------------------------------------------------------------------ USB 设备超过 200 条修复
def test_usb_storage_restored_count_and_truncation_over_200():
    devices = [
        {"class_key": "Disk&Ven_Acme&Prod_Stick&Rev_1.0", "serial": f"S{i}", "service": "disk"}
        for i in range(205)
    ]
    res = usb_storage_audit.scan_usb_storage(snapshot={
        "ok": True, "devices": devices, "write_protect_present": True, "write_protect": 1,
    })
    assert res["ok"] is True and res["device_count"] == 205
    assert len(res["devices"]) == 200 and res["truncated"] is True
    assert res["class_count"] == 1
    assert res["low_count"] == 0 and res["medium_count"] == 0  # 正常别名/序列号不误报
    history = [f for f in res["findings"] if f["code"] == "usb_storage_history"]
    assert len(history) == 1 and "205" in history[0]["detail"]
    assert "205 条实例记录" in history[0]["detail"]


# ------------------------------------------------------------------ 静态接线
def test_new_tools_static_wiring_101():
    server = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite = (ROOT / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (ROOT / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for name in ("local_account_scan", "connection_scan", "eventlog_scan"):
        assert f'"{name}"' in server
        assert f"def {name}(" in api
        assert f"def {name}(" in suite
    for checklist in ("local_account", "connection_audit", "eventlog_audit"):
        assert f'"id": "{checklist}"' in suite
    for card in ("suite-accounts-card", "suite-conns-card", "suite-eventlog-card"):
        assert card in html and card in clarity
    for func in ("renderLocalAccounts", "scanLocalAccounts", "bindLocalAccounts",
                 "renderConnections", "scanConnections", "bindConnections",
                 "renderEventLog", "scanEventLog", "bindEventLog"):
        assert f"function {func}(" in js
    for elem in ("suite-accounts-scan", "suite-conns-scan", "suite-eventlog-scan"):
        assert elem in html and elem in js
    assert "bindLocalAccounts();" in js
    assert "bindConnections();" in js
    assert "bindEventLog();" in js
    assert "api('local_account_scan')" in js
    assert "api('connection_scan')" in js
    assert "api('eventlog_scan')" in js
