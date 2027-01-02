"""Rust 化回归：1.11 批次（卸载残留 / 磁盘健康 / 证书信任库体检）。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from dreamav import rust_core
from dreamav.scan import cert_health, disk_health, uninstall_leftover

_NEW_TOOLS = {"uninstall_leftover", "disk_health", "cert_health"}
GIB = 1024 ** 3


def _exists(path: str) -> bool:
    return path == r"C:\Exists" or path.startswith("C:\\Exists\\")


def _uninstall_entries():
    def entry(subkey, **values):
        base = {"DisplayName": "旧软件", "DisplayVersion": "1.0",
                "InstallLocation": r"C:\Missing\OldApp",
                "UninstallString": r"C:\Missing\OldApp\unins000.exe"}
        base.update(values)
        return {"hive": "HKLM64", "subkey": subkey, "values": base}

    return [
        entry("StaleBoth", DisplayName="B旧软件", EstimatedSize="5120"),
        entry("StaleExe", DisplayName="a旧软件", InstallLocation="",
              UninstallString=r"C:\Missing\App\unins.exe /S"),
        entry("StaleDir", DisplayName="无命令项", UninstallString="",
              InstallLocation=r"C:\Missing\Dir"),
        entry("IncompleteExe", DisplayName="目录仍在", InstallLocation=r"C:\Exists",
              UninstallString=r"C:\Missing\unins.exe /S"),
        entry("IncompleteNoInfo", DisplayName="无路径项", InstallLocation="", UninstallString=""),
        entry("Normal", DisplayName="正常软件", InstallLocation=r"C:\Exists",
              UninstallString=r"C:\Exists\unins.exe"),
        entry("ExistingExe", DisplayName="缺目录有程序", InstallLocation=r"C:\Missing",
              UninstallString=r"C:\Exists\unins.exe"),
        entry("Msi", DisplayName="MSI 软件", InstallLocation=r"C:\Missing",
              UninstallString="MsiExec.exe /I{ABC}"),
        entry("QuietMsi", DisplayName="Quiet MSI", InstallLocation=r"C:\Missing",
              UninstallString=r"C:\Missing\setup.exe", QuietUninstallString="msiexec /x {A}"),
        entry("MissingWithCmd", DisplayName="缺目录有命令", InstallLocation=r"C:\Missing",
              UninstallString=r"C:\Missing\setup.exe /S"),
        entry("MissingDirNoCmd", DisplayName="缺目录无命令", InstallLocation=r"C:\Missing",
              UninstallString=""),
        entry("NoLocationCmd", DisplayName="无目录有命令", InstallLocation="",
              UninstallString=r"C:\Missing\setup.exe"),
        entry("SysComp", DisplayName="组件", SystemComponent=1),
        entry("Hotfix", DisplayName="KB1", ReleaseType="Security Update"),
        entry("Child", DisplayName="子项", ParentKeyName="Parent"),
        entry("NoName", DisplayName="", InstallLocation=r"C:\Missing"),
        entry("BadKey", DisplayName="坏键", InstallLocation=r"C:\Missing"),
        entry("EstNegative", DisplayName="负数大小", EstimatedSize=-99,
              InstallLocation=r"C:\Missing", UninstallString=r"C:\Missing\a.exe"),
        entry("EstBad", DisplayName="坏大小", EstimatedSize="abc",
              InstallLocation=r"C:\Missing", UninstallString=r"C:\Missing\a.exe"),
        entry("Quoted", DisplayName="带引号", InstallLocation=r"C:\Exists",
              UninstallString=r'"C:\Exists\unins.exe" /S'),
        entry("UnquotedSpace", DisplayName="空格路径", InstallLocation=r"C:\Missing",
              UninstallString=r"C:\Program Files\Good App\unins000.exe /S"),
        {"hive": "BAD", "subkey": "RawKey", "key_id": "HKLM64:RawKey",
         "values": {"DisplayName": "原始键", "InstallLocation": r"C:\Missing"}},
        entry("Bad\\Sub", DisplayName="非法子键", InstallLocation=r"C:\Missing"),
        "not-a-dict",
    ], _exists


def test_batch_111_tools_registered():
    info = rust_core.tools_info(refresh=True)
    assert info["tool_count"] == 39
    assert _NEW_TOOLS <= set(info["tools"])


def test_batch_111_delegates_to_rust(monkeypatch):
    calls = []

    def fake(tool, snapshot):
        calls.append((tool, isinstance(snapshot, dict)))
        return {"ok": True, "result": {"__rust_sentinel__": tool},
                "stale": [], "__rust_sentinel__": tool}

    monkeypatch.setattr(rust_core, "tool_analyze", fake)
    entries, exists = _uninstall_entries()
    r1 = uninstall_leftover.analyze_entry(entries[0], path_exists=exists)
    r2 = uninstall_leftover.scan_uninstall_leftovers(entries=entries[:2], path_exists=exists)
    r3 = disk_health.analyze_disk_health([], [])
    r4 = cert_health.analyze_certificates([], now=1.0)
    assert r1 == {"__rust_sentinel__": "uninstall_leftover"}
    assert r2["__rust_sentinel__"] == "uninstall_leftover" and r2["ok"] is True
    assert r3["__rust_sentinel__"] == "disk_health" and r3["ok"] is True
    assert r4["__rust_sentinel__"] == "cert_health" and r4["ok"] is True
    assert [c[0] for c in calls] == [
        "uninstall_leftover", "uninstall_leftover", "disk_health", "cert_health"]
    assert all(c[1] for c in calls)


def test_uninstall_leftover_cases_and_parity(monkeypatch):
    entries, exists = _uninstall_entries()
    live_each = [uninstall_leftover.analyze_entry(e, path_exists=exists)
                 for e in entries if isinstance(e, dict)]
    live_scan = uninstall_leftover.scan_uninstall_leftovers(entries=entries, path_exists=exists)
    assert live_scan["ok"] is True
    stale_keys = {a["key_id"] for a in live_scan["stale"]}
    assert stale_keys == {
        "HKLM64:StaleBoth", "HKLM64:StaleExe", "HKLM64:StaleDir",
        "HKLM64:QuietMsi", "HKLM64:MissingWithCmd", "HKLM64:MissingDirNoCmd",
        "HKLM64:NoLocationCmd", "HKLM64:EstNegative", "HKLM64:EstBad",
        "HKLM64:UnquotedSpace", "HKLM64:BadKey", "HKLM64:RawKey",
    }
    # 排序按 display_name.casefold()，大小写不敏感：a旧软件 在 B旧软件 前
    names = [a["display_name"] for a in live_scan["stale"]]
    assert names.index("a旧软件") < names.index("B旧软件")
    # 非法子键 / 原始 key_id
    bad_sub = next(a for a in live_each if a["subkey"] == "Bad\\Sub")
    assert bad_sub["skipped"] is True and "键名不受支持" in bad_sub["skip_reason"]
    raw = next(a for a in live_each if a["subkey"] == "RawKey")
    assert raw["key_id"] == "HKLM64:RawKey" and raw["stale"] is True and raw["removable"] is True
    # 空格路径未加引号必须完整解析，不误切成 C:\Program
    space = next(a for a in live_each if a["subkey"] == "UnquotedSpace")
    assert space["stale"] is True and len(space["reasons"]) == 2
    # 大小负值截断、非法大小归零
    neg = next(a for a in live_each if a["subkey"] == "EstNegative")
    bad_size = next(a for a in live_each if a["subkey"] == "EstBad")
    assert neg["estimated_size_kb"] == 0 and bad_size["estimated_size_kb"] == 0
    # 目录存在仅卸载程序缺失 -> 不可清理 incomplete
    inc = next(a for a in live_each if a["subkey"] == "IncompleteExe")
    assert inc["incomplete"] is True and inc["stale"] is False and inc["removable"] is False

    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py_each = [uninstall_leftover.analyze_entry(e, path_exists=exists)
               for e in entries if isinstance(e, dict)]
    py_scan = uninstall_leftover.scan_uninstall_leftovers(entries=entries, path_exists=exists)
    assert live_each == py_each
    live_scan.pop("generated_at")
    py_scan.pop("generated_at")
    assert live_scan == py_scan


def test_uninstall_leftover_clean_uses_rust_review(tmp_path, monkeypatch):
    entries, exists = _uninstall_entries()
    calls = []
    live = uninstall_leftover.clean_uninstall_leftovers(
        ["HKLM64:StaleBoth", "HKLM64:StaleBoth", "HKCU32:Missing", "HKLM64:Normal"],
        confirm=True, entries=entries, backup_dir=tmp_path / "live.json",
        deleter=lambda *a: calls.append(a), path_exists=exists)
    assert live["ok"] is True and live["removed_count"] == 1
    assert calls == [("HKLM64", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "StaleBoth")]
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    calls2 = []
    py = uninstall_leftover.clean_uninstall_leftovers(
        ["HKLM64:StaleBoth", "HKLM64:StaleBoth", "HKCU32:Missing", "HKLM64:Normal"],
        confirm=True, entries=entries, backup_dir=tmp_path / "py.json",
        deleter=lambda *a: calls2.append(a), path_exists=exists)
    for key in ("ok", "executed", "removed", "removed_count", "failed", "failed_count", "rejected"):
        assert live[key] == py[key]
    assert calls == calls2


def _disk_cases():
    def disk(name, health="Healthy", op="OK", size=512 * GIB, media="SSD", **extra):
        base = {"friendly_name": name, "media_type": media, "health_status": health,
                "operational_status": op, "size": size, "bus_type": "NVMe"}
        base.update(extra)
        return base

    def vol(letter, size, remaining, *, dtype="Fixed", health="Healthy", op="OK",
            fs="NTFS", name="", **extra):
        base = {"drive_letter": letter, "friendly_name": name, "file_system": fs,
                "drive_type": dtype, "health_status": health, "operational_status": op,
                "size": size, "size_remaining": remaining}
        base.update(extra)
        return base

    disks = [
        disk("Disk A"),
        disk("Disk A"),
        disk("Disk B", health="Warning"),
        disk("Disk C", op="Predictive Failure"),
        disk("Disk D", health="Unknown"),
        disk("Disk E", health="Unhealthy", op="Degraded, PredictiveFailure"),
        disk("Disk F", op=["Stressed", "Offline"]),
        disk("Disk G", op="degraded;stressed", health="critical"),
        disk("Disk H", op="OK", health="Healthy", media="HDD"),
        disk("", health="", op="", size=0),
        disk(123, health=True, op="", size="2048"),
        "not-a-dict",
    ]
    volumes = [
        vol("C", 100 * GIB, 4 * GIB),
        vol("D", 100 * GIB, 8 * GIB),
        vol("E", 100 * GIB, 14 * GIB),
        vol("F", 100 * GIB, 50 * GIB),
        vol("G", 10 * GIB, 0, dtype="CD-ROM"),
        vol("H", 10 * GIB, 0, dtype="Removable"),
        vol("I", 10 * GIB, 0, dtype="Network"),
        vol("J", 10 * GIB, 0, dtype="5"),
        vol("K", 10 * GIB, 0, dtype="RAM disk"),
        vol("L", 10 * GIB, 5 * GIB, dtype="Weird"),
        vol("", 500 * 1024 * 1024, 0, name="Recovery"),
        vol("Y", 100 * 1024 * 1024, 1024 * 1024),
        vol("V", 100 * GIB, 50 * GIB, health="Warning"),
        vol("W", 100 * GIB, 50 * GIB, op="Lost Communication"),
        vol("Z", 0, 0, name="Zero"),
        vol("C", 100 * GIB, 4 * GIB),  # duplicate
        vol("c:", "107374182400", "4294967296"),  # alternate keys, duplicate by normalized key? size str same
        vol(67, 100 * GIB, "1073741824"),  # int drive letter C -> high again with different target? same target but different free ratio? dedupe?
        vol("Q", 100 * GIB, 500 * GIB),  # clamp remaining to size -> 100%
        vol("R", 100 * GIB, -5),  # clamp to 0 -> high (but prev negative? remaining max 0)
        vol("S", 100 * GIB, "12.9"),  # tiny -> high
        vol("T", 100 * GIB, "nan"),  # remaining None
        vol("U", 100 * GIB, "inf"),  # remaining None
        vol("X", 100 * GIB, True),  # bool remaining None
        "not-a-dict",
    ]
    return disks, volumes, ["  err 1  ", "", None, "x" * 400, 123]


def test_disk_health_cases_and_parity(monkeypatch):
    disks, volumes, errors = _disk_cases()
    live = disk_health.analyze_disk_health(disks, volumes, errors=errors)
    assert live["ok"] is True and live["status"] == "warn"
    assert live["disk_count"] == 10
    # 9 named disks + 1 disk with numeric name/string size; empty invalid one skipped
    codes = {}
    for f in live["findings"]:
        codes.setdefault(f["code"], []).append(f)
    assert len(codes["low_disk_space"]) == 5
    assert {"volume:C", "volume:D", "volume:E", "volume:R", "volume:S"} == {
        f["target"] for f in codes["low_disk_space"]}
    assert all(f["severity"] == "high"
               for f in codes["low_disk_space"] if f["target"] in ("volume:R", "volume:S"))
    assert len(codes["disk_operational_issue"]) >= 1
    num_disk = next(d for d in live["disks"] if d["name"] == "123")
    assert num_disk["size"] == 2048 and num_disk["health_status"] == "True"
    # Q 剩余超过总容量被钳制为 100%
    q = next(v for v in live["volumes"] if v["drive_letter"] == "Q")
    assert q["size_remaining"] == 100 * GIB and q["free_percent"] == 100.0
    # R 负剩余钳制为 0 -> 高关注
    r = next(v for v in live["volumes"] if v["drive_letter"] == "R")
    assert r["size_remaining"] == 0
    # T/U/X 剩余不可解析 -> None
    for letter in ("T", "U", "X"):
        item = next(v for v in live["volumes"] if v["drive_letter"] == letter)
        assert item["size_remaining"] is None and item["free_ratio"] is None
    # W 运行状态 Lost Communication -> high
    assert any(f["target"] == "volume:W" and f["severity"] == "high"
               for f in codes["disk_operational_issue"])
    # 错误列表保留原始空白但过滤空白项，且截断到 300 字符
    assert live["errors"][0] == "  err 1  "
    assert live["errors"][1] == "None"
    assert len(live["errors"]) == 4 and len(live["errors"][2]) == 300
    assert len(live["warnings"]) == 4  # 4 non-empty errors <= 5
    assert any("部分磁盘/卷查询失败" in w for w in live["warnings"])

    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = disk_health.analyze_disk_health(disks, volumes, errors=errors)
    assert live == py


def test_disk_health_empty_and_scan_paths(monkeypatch):
    live = disk_health.analyze_disk_health(None, None)
    assert live["ok"] is True and live["status"] == "ok"
    assert live["disks"] == [] and live["volumes"] == [] and live["findings"] == []
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = disk_health.analyze_disk_health(None, None)
    assert live == py
    monkeypatch.undo()
    scan = disk_health.scan_disk_health(collector=lambda: {
        "ok": True, "disks": [], "volumes": [], "errors": "single error message"})
    assert scan["ok"] is True and scan["errors"] == ["single error message"]
    assert any("部分磁盘/卷查询失败" in w for w in scan["warnings"])


def _cert_cases():
    base = datetime(2027, 1, 1, tzinfo=timezone.utc)

    def row(store, subject, thumb, after_days, *, before_days=-365, alg="sha256RSA",
            private=False, raw_after=None, raw_before=None):
        item = {
            "store": store, "subject": subject, "thumbprint": thumb,
            "signature_algorithm": alg, "has_private_key": private,
            "not_before": raw_before if raw_before is not None else (base + timedelta(days=before_days)).isoformat(),
        }
        item["not_after"] = raw_after if raw_after is not None else (base + timedelta(days=after_days)).isoformat()
        return item

    rows = [
        row("LocalMachine\\Root", "CN=Healthy", "AA", 365),
        row("LocalMachine\\Root", "CN=SHA1 Root", "BB", 365, alg="sha1RSA"),
        row("LocalMachine\\Root", "CN=Expired", "CC", -10),
        row("LocalMachine\\Root", "CN=Expiring", "DD", 10),
        row("LocalMachine\\Root", "CN=MD5 Root", "EE", 365, alg="md5RSA"),
        row("LocalMachine\\Root", "CN=Private Root", "FF", 365, private=True),
        row("LocalMachine\\Root", "CN=Future", "11", 365, before_days=10),
        row("LocalMachine\\Root", "CN=Unknown", "22", 0, raw_after="not-a-date"),
        row("LocalMachine\\Root", "CN=Tie", "33", 5, private=True),  # expiring + private tie
        row("LocalMachine\\Root", "CN=ExpiredMD5", "44", -5, alg="md5RSA"),
        row("LocalMachine\\Root", "CN=Cross", "55", 10),
        row("CurrentUser\\Root", "CN=Cross", "55", 10),
        row("CurrentUser\\Root", "CN=MD5 Future", "66", 365, before_days=10, alg="md5RSA"),
        row("LocalMachine\\CA", "CN=NoThumb", "", 365),
        row("CurrentUser\\CA", "", "77", -2),  # subject empty -> "(无主题)"
        row("Weird/Store", "CN=Weird", "88", 365, alg="sha-1RSA"),
        row("LocalMachine\\Root", "CN=EmptyThumbSubject", "   ", 365),  # ignored (no subject/thumb)
        row("LocalMachine\\Root", "CN=BadAlg", "99", 365, alg=""),
        "ignored",
    ]
    return rows, base.timestamp()


def test_cert_health_cases_and_parity(monkeypatch):
    rows, now = _cert_cases()
    live = cert_health.analyze_certificates(rows, now=now)
    assert live["ok"] is True
    assert live["certificate_count"] == 18
    assert live["store_count"] == 5
    by_subject = {item["subject"]: item for item in live["items"]}
    # 同级优先级 expiring(3) 与 private(3) 共存时 Python max 取先出现项 expiring。
    tie = by_subject["CN=Tie"]
    assert tie["status"] == "certificate_expiring_soon"
    assert tie["codes"] == ["certificate_expiring_soon", "trusted_cert_private_key"]
    assert tie["severity"] == "medium"
    # 跨存储同指纹：finding 去重、items 去重（先出现的 LocalMachine 保留）
    cross = [i for i in live["items"] if i["subject"] == "CN=Cross"]
    assert len(cross) == 1 and cross[0]["store"] == "LocalMachine\\Root"
    assert sum(1 for f in live["findings"] if f["code"] == "certificate_expiring_soon"
               and f["certificate_key"] == "55") == 1
    # 同一存储内重复计数与摘要
    cur = next(s for s in live["store_summary"] if s["store"] == "CurrentUser\\Root")
    assert cur["certificate_count"] == 2  # Cross(LocalMachine 后同指纹) + MD5 Future
    # 过期 MD5 不再高关注
    assert not any(f["code"] == "weak_signature_md5" and f["severity"] == "high"
                   and "ExpiredMD5" in f["certificate_key"] for f in live["findings"])
    # 未生效的 MD5 证书只报 not_yet_valid（future 分支跳过 MD5 检查），
    # 但 summary.md5_count 仍统计事实。
    future_alg = next(i for i in live["items"] if i["subject"] == "CN=MD5 Future")
    assert future_alg["codes"] == ["certificate_not_yet_valid"]
    lm = next(s for s in live["store_summary"] if s["store"] == "LocalMachine\\Root")
    assert lm["md5_count"] == 2
    # 无主题证书归一化为 "(无主题)" 并聚合过期
    no_subject = next(v for v in live["store_summary"] if v["store"] == "CurrentUser\\CA")
    assert no_subject["expired_count"] == 1
    # Weird/Store 反斜杠规范化
    assert any(s["store"] == "Weird\\Store" for s in live["store_summary"])

    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = cert_health.analyze_certificates(rows, now=now)
    assert live == py


def test_cert_health_input_forms_and_scan(monkeypatch):
    base = datetime(2027, 1, 1, tzinfo=timezone.utc)
    item = {"store": "LocalMachine\\Root", "subject": "CN=One", "thumbprint": "AB",
            "signature_algorithm": "sha256RSA",
            "not_before": (base - timedelta(days=1)).isoformat(),
            "not_after": (base + timedelta(days=10)).isoformat()}
    now = base.timestamp()
    live = cert_health.analyze_certificates(item, now=now)
    assert live["certificate_count"] == 1 and live["items"][0]["subject"] == "CN=One"
    empty = cert_health.analyze_certificates("bad", now=now)
    assert empty["ok"] is True and empty["certificate_count"] == 0
    scan = cert_health.scan_cert_health(collector=lambda: {
        "ok": True, "rows": [item], "errors": ["LocalMachine\\CA: err"], "truncated": True}, now=now)
    assert scan["ok"] is True and scan["truncated"] is True
    assert scan["errors"] == ["LocalMachine\\CA: err"]
    assert scan["warnings"] == ["证书存储部分读取失败：LocalMachine\\CA: err"]
    monkeypatch.setattr(rust_core, "tool_analyze", lambda *a, **k: None)
    py = cert_health.analyze_certificates(item, now=now)
    assert live == py
    assert empty == cert_health.analyze_certificates("bad", now=now)
