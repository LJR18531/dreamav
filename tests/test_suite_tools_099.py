"""0.99 安全体验中心新增小工具与既有小工具缺陷修复回归测试。"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from dreamav.scan import (
    cert_health,
    disk_health,
    junk_cleaner,
    path_env_audit,
    port_exposure,
    uninstall_leftover,
    windows_update,
)

ROOT = Path(__file__).resolve().parents[1]
GIB = 1024 ** 3


# ------------------------------------------------------------------ PATH 环境变量安全体检
def test_path_env_audit_findings_and_duplicate_entries():
    if os.name != "nt":
        pytest.skip("Windows PATH 规则测试")
    env = {
        "SystemRoot": r"C:\Windows",
        "TEMP": r"C:\Users\alice\AppData\Local\Temp",
        "TMP": r"C:\Users\alice\AppData\Local\Temp",
        "USERPROFILE": r"C:\Users\alice",
        "LOCALAPPDATA": r"C:\Users\alice\AppData\Local",
        "APPDATA": r"C:\Users\alice\AppData\Roaming",
        "PUBLIC": r"C:\Users\Public",
    }
    existing = {
        p.casefold() for p in (
            r"C:\Windows\System32",
            r"C:\Program Files\App",
            r"C:\Quoted Tools",
            r"C:\Users\alice\AppData\Local\Programs",
            r"C:\Users\alice\Downloads",
            r"C:\Users\alice\AppData\Local\Temp\bin",
            r"C:\Tools",
        )
    }
    machine = (
        r"C:\Windows\System32;C:\Program Files\App;C:\Program Files\App;"
        r'"C:\Quoted Tools";C:\Users\alice\AppData\Local\Temp;C:\Users\Public;'
        r"C:\Missing;relative\bin;;C:\Windows\System32;%UNKNOWN_VAR%\bin"
    )
    user = r"%LOCALAPPDATA%\Programs;C:\Users\alice\Downloads;%TEMP%\bin"
    res = path_env_audit.audit_path_environment(
        machine_path=machine, user_path=user, env=env,
        path_exists=lambda p: os.path.normcase(os.path.normpath(p)) in existing,
    )
    assert res["ok"] is True
    assert res["status"] == "warn"
    assert res["high_count"] == 0
    assert res["medium_count"] >= 4
    assert res["layer_counts"] == {"machine": 10, "user": 3}
    codes = {f["code"] for f in res["findings"]}
    assert {
        "empty_path_entry", "quoted_path_entry", "relative_path_entry",
        "writable_machine_path", "missing_directory", "duplicate_path_entry",
        "unresolved_variable", "volatile_user_path",
    } <= codes
    assert "system32_missing" not in codes
    writable = [f for f in res["findings"] if f["code"] == "writable_machine_path"]
    assert any("\\temp" in f["entry"].casefold() for f in writable)
    assert any("\\public" in f["entry"].casefold() for f in writable)
    assert all(f["severity"] == "medium" for f in writable)
    assert sum(1 for f in res["findings"] if f["code"] == "duplicate_path_entry") == 2
    assert sum(1 for f in res["findings"] if f["code"] == "volatile_user_path") == 2
    dup_entries = [e for e in res["entries"] if e.get("duplicate")]
    assert len(dup_entries) == 2
    # 用户层 LOCALAPPDATA\Programs 不应被当成系统层用户可写路径而误报。
    assert not any(
        "appdata\\local\\programs" in f["entry"].casefold()
        for f in res["findings"] if f["code"] == "writable_machine_path"
    )
    assert "不修改环境变量" in res["note"]


def test_path_env_empty_control_chars_and_unresolved_does_not_crash():
    if os.name != "nt":
        pytest.skip("Windows PATH 规则测试")
    res = path_env_audit.audit_path_environment(
        machine_path="", user_path="", env={"SystemRoot": r"C:\Windows"},
        path_exists=lambda _p: False,
    )
    assert res["ok"] is True
    assert res["entry_count"] == 0
    assert {f["code"] for f in res["findings"]} == {"system32_missing"}
    assert res["status"] == "ok"

    res2 = path_env_audit.audit_path_environment(
        machine_path="C:\\Windows\\System32;\x00\x07", user_path="",
        env={"SystemRoot": r"C:\Windows"},
        path_exists=lambda _p: True,
    )
    assert res2["ok"] is True
    assert any("控制字符" in e for e in res2["errors"])
    assert {f["code"] for f in res2["findings"]} == {"empty_path_entry"}


# ------------------------------------------------------------------ 证书信任库体检
def _utc(dt):  # noqa: ANN001
    return dt.isoformat()


def _cert_rows():
    base = datetime(2027, 1, 1, tzinfo=timezone.utc)

    def row(subject, thumb, after_days=None, *, before_days=-365, alg="sha256RSA", private=False, raw_after=None):
        item = {
            "store": "LocalMachine\\Root", "subject": subject, "thumbprint": thumb,
            "signature_algorithm": alg, "has_private_key": private,
            "not_before": _utc(base + timedelta(days=before_days)),
        }
        if raw_after is not None:
            item["not_after"] = raw_after
        else:
            item["not_after"] = _utc(base + timedelta(days=after_days))
        return item

    rows = [
        row("CN=Healthy", "AA", 365),
        row("CN=SHA1 Root", "BB", 365, alg="sha1RSA"),
        row("CN=Expired", "CC", -10),
        row("CN=Expiring", "DD", 10),
        row("CN=MD5 Root", "EE", 365, alg="md5RSA"),
        row("CN=Private Root", "FF", 365, private=True),
        row("CN=Future", "11", 365, before_days=10),
        row("CN=Unknown", "22", raw_after="not-a-date"),
        "ignored-row",
    ]
    return rows, base.timestamp()


def test_cert_health_analysis_priorities_and_low_noise():
    rows, now = _cert_rows()
    res = cert_health.analyze_certificates(rows, now=now)
    assert res["ok"] is True
    assert res["status"] == "warn"
    assert res["certificate_count"] == 8
    assert res["store_count"] == 1
    assert res["high_count"] == 1
    assert res["medium_count"] == 2
    assert res["low_count"] == 4
    assert res["invalid_time_count"] == 1
    codes = [f["code"] for f in res["findings"]]
    assert codes.count("weak_signature_md5") == 1
    assert codes.count("certificate_expiring_soon") == 1
    assert codes.count("trusted_cert_private_key") == 1
    assert codes.count("certificate_not_yet_valid") == 1
    assert codes.count("expired_certificates") == 1
    assert codes.count("unknown_expiry_certificates") == 1
    # SHA1 只按存储聚合一条低关注提示，不逐证书告警。
    sha1_findings = [f for f in res["findings"] if f["code"] == "legacy_sha1_certificates"]
    assert len(sha1_findings) == 1 and sha1_findings[0]["severity"] == "low"
    summary = res["store_summary"][0]
    assert summary["store"] == "LocalMachine\\Root"
    assert summary["certificate_count"] == 8
    assert summary["expired_count"] == 1
    assert summary["expiring_count"] == 1
    assert summary["md5_count"] == 1
    assert summary["sha1_count"] == 1
    assert summary["private_key_count"] == 1
    assert summary["unknown_expiry_count"] == 1
    assert summary["not_yet_valid_count"] == 1
    assert summary["attention_count"] == 4
    subjects = {item["subject"] for item in res["items"]}
    assert "CN=Healthy" not in subjects
    assert "CN=SHA1 Root" not in subjects
    assert "CN=Expired" not in subjects and "CN=Unknown" not in subjects
    assert len(res["items"]) == 4 and res["attention_count"] == 4
    md5_item = next(i for i in res["items"] if i["subject"] == "CN=MD5 Root")
    assert md5_item["status"] == "weak_signature_md5" and md5_item["severity"] == "high"
    assert "不导入/导出/删除/修改证书" in res["note"]

    expired_only = cert_health.analyze_certificates([rows[2]], now=now)
    assert expired_only["high_count"] == 0 and expired_only["medium_count"] == 0
    assert expired_only["low_count"] == 1 and expired_only["status"] == "ok"
    assert expired_only["items"] == []
    assert "expired_certificates" in {f["code"] for f in expired_only["findings"]}

    # 已过期的旧 MD5 根证书不再作为高关注弱签名告警，只按过期聚合提示。
    expired_md5 = dict(rows[4])
    expired_md5["subject"] = "CN=Old MD5 Root"
    expired_md5["thumbprint"] = "EE22"
    expired_md5["not_before"] = _utc(datetime(2000, 1, 1, tzinfo=timezone.utc))
    expired_md5["not_after"] = _utc(datetime(2010, 1, 1, tzinfo=timezone.utc))
    old = cert_health.analyze_certificates([expired_md5], now=now)
    assert old["high_count"] == 0 and old["medium_count"] == 0
    assert old["store_summary"][0]["md5_count"] == 1
    assert {f["code"] for f in old["findings"]} == {"expired_certificates"}
    assert old["items"] == []

    # 同一证书同时出现在 LocalMachine 与 CurrentUser 存储中时，只报一次、只展示一次。
    dup_a = dict(rows[3])
    dup_a["store"] = "LocalMachine\\Root"
    dup_a["thumbprint"] = "ABCDEF"
    dup_b = dict(dup_a)
    dup_b["store"] = "CurrentUser\\Root"
    dup = cert_health.analyze_certificates([dup_a, dup_b], now=now)
    assert dup["certificate_count"] == 2 and dup["medium_count"] == 1
    assert dup["attention_count"] == 1 and len(dup["items"]) == 1
    assert dup["items"][0]["store"] == "LocalMachine\\Root"


def test_cert_health_scan_collector_partial_and_errors():
    rows, now = _cert_rows()
    expiring = rows[3]

    def fail_collector():
        return {"ok": False, "error": "访问被拒绝"}

    res = cert_health.scan_cert_health(collector=fail_collector, now=now)
    assert res["ok"] is False and "访问被拒绝" in res["error"]
    assert res["items"] == [] and res["findings"] == []

    res = cert_health.scan_cert_health(collector=lambda: (_ for _ in ()).throw(RuntimeError("boom")), now=now)
    assert res["ok"] is False and "boom" in res["error"]

    res = cert_health.scan_cert_health(
        collector=lambda: {"ok": True, "rows": expiring, "errors": ["LocalMachine\\CA: 拒绝访问"], "truncated": False},
        now=now,
    )
    assert res["ok"] is True
    assert res["certificate_count"] == 1
    assert res["items"][0]["subject"] == "CN=Expiring"
    assert any("部分读取失败" in w for w in res["warnings"])
    assert "truncated" in res and res["truncated"] is False

    res = cert_health.scan_cert_health(collector=lambda: "bad", now=now)
    assert res["ok"] is False and "格式无效" in res["error"]

    res = cert_health.scan_cert_health(rows={"rows": expiring}, now=now)
    assert res["ok"] is True and res["certificate_count"] == 1


# ------------------------------------------------------------------ 磁盘健康与空间体检
def _disk(name, health="Healthy", op="OK", size=512 * GIB, media="SSD"):
    return {"friendly_name": name, "media_type": media, "health_status": health,
            "operational_status": op, "size": size, "bus_type": "NVMe"}


def _volume(letter, size, remaining, *, dtype="Fixed", health="Healthy", op="OK", fs="NTFS", name=""):
    return {"drive_letter": letter, "friendly_name": name, "file_system": fs,
            "drive_type": dtype, "health_status": health, "operational_status": op,
            "size": size, "size_remaining": remaining}


def test_disk_health_thresholds_identical_disks_and_skips():
    disks = [
        _disk("Disk A"),
        _disk("Disk A"),  # 同型号同容量两块盘都必须保留
        _disk("Disk B", health="Warning"),
        _disk("Disk C", op="Predictive Failure"),
        _disk("Disk D", health="Unknown"),
    ]
    volumes = [
        _volume("C", 100 * GIB, 4 * GIB),          # 4% -> high
        _volume("D", 100 * GIB, 8 * GIB),          # 8% -> medium
        _volume("E", 100 * GIB, 14 * GIB),         # 14% -> low
        _volume("F", 100 * GIB, 50 * GIB),         # 正常
        _volume("G", 10 * GIB, 0, dtype="CD-ROM"), # 跳过光驱
        _volume("H", 10 * GIB, 0, dtype="Removable"),  # 跳过可移动盘
        _volume("", 500 * 1024 * 1024, 0, name="Recovery"),  # 无盘符跳过容量判断
        _volume("Y", 100 * 1024 * 1024, 1024 * 1024),  # 小于 256 MiB 跳过
        _volume("V", 100 * GIB, 50 * GIB, health="Warning"),
    ]
    res = disk_health.analyze_disk_health(disks, volumes)
    assert res["ok"] is True and res["status"] == "warn"
    assert res["disk_count"] == 5
    assert res["volume_count"] == 9
    assert res["high_count"] == 2
    assert res["medium_count"] == 3
    assert res["low_count"] == 1
    by_code = {}
    for f in res["findings"]:
        by_code.setdefault(f["code"], []).append(f)
    assert len(by_code["low_disk_space"]) == 3
    assert {f["target"] for f in by_code["low_disk_space"]} == {"volume:C", "volume:D", "volume:E"}
    assert all(f["severity"] == "high" for f in by_code["low_disk_space"] if f["target"] == "volume:C")
    assert all(f["severity"] == "medium" for f in by_code["low_disk_space"] if f["target"] == "volume:D")
    assert all(f["severity"] == "low" for f in by_code["low_disk_space"] if f["target"] == "volume:E")
    assert len(by_code["disk_health_warning"]) == 2
    assert len(by_code["disk_operational_issue"]) == 1
    assert by_code["disk_operational_issue"][0]["severity"] == "high"
    assert not any(f["target"] in ("volume:F", "volume:G", "volume:H", "volume:Recovery", "volume:Y")
                   for f in res["findings"])
    c_vol = next(v for v in res["volumes"] if v["drive_letter"] == "C")
    assert c_vol["free_percent"] == 4.0
    assert len([d for d in res["disks"] if d["name"] == "Disk A"]) == 2
    assert "不运行 chkdsk/format/clean" in res["note"]

    healthy = disk_health.analyze_disk_health([_disk("Disk A")], [_volume("F", 100 * GIB, 50 * GIB)])
    assert healthy["status"] == "ok" and healthy["finding_count"] == 0


def test_disk_health_scan_collector_partial_and_clamps():
    res = disk_health.scan_disk_health(collector=lambda: {"ok": False, "errors": ["Get-PhysicalDisk 被拒绝"]})
    assert res["ok"] is False and "Get-PhysicalDisk" in res["error"]
    res = disk_health.scan_disk_health(collector=lambda: (_ for _ in ()).throw(OSError("denied")))
    assert res["ok"] is False and "denied" in res["error"]
    res = disk_health.scan_disk_health(collector=lambda: "bad")
    assert res["ok"] is False and "格式无效" in res["error"]

    res = disk_health.scan_disk_health(
        collector=lambda: {
            "ok": True, "disks": _disk("Single"),
            "volumes": _volume("C", 100 * GIB, 200 * GIB),
            "errors": ["Get-PhysicalDisk 不可用"],
        },
    )
    assert res["ok"] is True
    assert res["disk_count"] == 1 and res["volume_count"] == 1
    assert res["volumes"][0]["size_remaining"] == 100 * GIB
    assert res["volumes"][0]["free_percent"] == 100.0
    assert any("部分磁盘/卷查询失败" in w for w in res["warnings"])
    assert res["finding_count"] == 0

    res = disk_health.scan_disk_health(disks=[_disk("Only")], volumes=[])
    assert res["ok"] is True and res["disk_count"] == 1
    res = disk_health.scan_disk_health(collector=lambda: [_disk("ListDisk")])
    assert res["ok"] is True and res["disk_count"] == 1


# ------------------------------------------------------------------ 既有小工具缺陷修复
def test_port_exposure_public_directory_detected_after_normalization():
    if os.name != "nt":
        pytest.skip("Windows 路径规则测试")
    raw = [{"proto": "tcp", "local_address": "0.0.0.0", "local_port": 8080, "pid": 4242}]
    res = port_exposure.analyze_listeners(raw, path_resolver=lambda _pid: r"C:\Users\Public\dropper.exe")
    assert res["ok"] is True
    assert res["listeners"][0]["user_writable"] is True
    assert any(f["code"] == "user_writable_listener" for f in res["findings"])

    tmp_path = os.path.join(os.environ.get("TEMP") or r"C:\Temp", "agent.exe")
    res = port_exposure.analyze_listeners(raw, path_resolver=lambda _pid: tmp_path)
    assert res["listeners"][0]["user_writable"] is True
    res = port_exposure.analyze_listeners(raw, path_resolver=lambda _pid: r"C:\Program Files\Agent\agent.exe")
    assert res["listeners"][0]["user_writable"] is False


def test_junk_cleaner_rechecks_reparse_ancestor_before_unlink(tmp_path, monkeypatch):
    root = tmp_path / "temp"
    root.mkdir()
    old = 1_700_000_000.0
    target = root / "old.tmp"
    target.write_text("x", encoding="utf-8")
    os.utime(target, (old, old))
    calls = []
    unlink_calls = []
    monkeypatch.setattr(junk_cleaner, "_has_reparse_ancestor", lambda p, r: calls.append((p, r)) or len(calls) >= 2)
    res = junk_cleaner.clean_junk(
        [str(target)], confirm=True, roots=[{"path": str(root)}],
        backup_dir=str(tmp_path / "backup"), now=old + 200 * 3600,
        unlink_fn=lambda p: unlink_calls.append(p),
    )
    assert res["executed"] is True and res["ok"] is True
    assert res["removed_count"] == 0 and res["skipped_count"] == 1
    assert unlink_calls == []
    assert len(calls) == 2
    assert "祖先目录" in res["skipped"][0]["reason"]
    assert target.exists()
    assert Path(res["backup_path"]).is_file()


def test_windows_update_install_script_normalizes_guid_braces():
    script = windows_update._install_script(["12345678-1234-1234-1234-123456789abc"])
    assert "-replace '^\\{|\\}$'" in script
    assert "$want -contains $uidNorm" in script
    assert "ToLowerInvariant" in script
    assert "$ids -contains" not in script


def test_uninstall_leftover_duplicate_keys_case_insensitive(tmp_path):
    entries = [{
        "hive": "HKLM64", "subkey": "AppX",
        "values": {
            "DisplayName": "Old App",
            "InstallLocation": r"C:\Missing\OldApp",
            "UninstallString": r"C:\Missing\OldApp\unins.exe",
        },
    }]
    calls = []
    res = uninstall_leftover.clean_uninstall_leftovers(
        ["HKLM64:AppX", "HKLM64:appx"], confirm=True, entries=entries,
        backup_dir=str(tmp_path), path_exists=lambda _p: False,
        deleter=lambda hive, parent, subkey: calls.append((hive, parent, subkey)),
    )
    assert res["ok"] is True and res["executed"] is True
    assert res["removed_count"] == 1
    assert len(calls) == 1
    saved = json.loads(Path(res["backup_path"]).read_text(encoding="utf-8"))
    assert len(saved["items"]) == 1


# ------------------------------------------------------------------ 静态接线
def test_new_tools_static_wiring_099():
    server = (ROOT / "dreamav/gui_web/server.py").read_text(encoding="utf-8")
    api = (ROOT / "dreamav/gui_web/api.py").read_text(encoding="utf-8")
    suite = (ROOT / "dreamav/guard/security_suite.py").read_text(encoding="utf-8")
    html = (ROOT / "dreamav/gui_web/webui/index.html").read_text(encoding="utf-8")
    js = (ROOT / "dreamav/gui_web/webui/security_suite.js").read_text(encoding="utf-8")
    clarity = (ROOT / "dreamav/gui_web/webui/clarity.js").read_text(encoding="utf-8")
    for name in ("path_env_scan", "cert_health_scan", "disk_health_scan", "firewall_audit"):
        assert f'"{name}"' in server
        assert f"def {name}(" in api
    for checklist in ("path_env", "cert_health", "disk_health", "firewall_audit"):
        assert f'"id": "{checklist}"' in suite
    for card in ("suite-pathenv-card", "suite-cert-card", "suite-disk-card", "suite-firewall-card"):
        assert card in html and card in clarity
    for func in ("renderPathEnv", "scanPathEnv", "bindPathEnv", "renderCertHealth", "scanCertHealth",
                 "bindCertHealth", "renderDiskHealth", "scanDiskHealth", "bindDiskHealth",
                 "renderFirewallAudit", "scanFirewallAudit", "bindFirewallAudit"):
        assert f"function {func}(" in js
    for elem in ("suite-pathenv-scan", "suite-cert-scan", "suite-disk-scan", "suite-firewall-scan"):
        assert elem in html and elem in js
    assert "bindPathEnv();" in js and "bindCertHealth();" in js
    assert "bindDiskHealth();" in js and "bindFirewallAudit();" in js
