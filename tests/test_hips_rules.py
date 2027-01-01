"""DreamAV 原创 HIPS 规则包回归：自测、反例、lint 与真实 Guard 事件形状。"""

from __future__ import annotations

import json
from pathlib import Path

from dreamav.guard.hips_rules import HIPS_DOMAINS, HIPS_RULE_PACKS, hips_rule_catalog
from dreamav.guard.rule_studio import RULE_PACKS, BehaviorRuleStudio


def _installed_studio(tmp_path: Path, pack_ids: list[str] | None = None) -> BehaviorRuleStudio:
    studio = BehaviorRuleStudio(tmp_path / "rule_studio.json")
    packs = [p for p in HIPS_RULE_PACKS if pack_ids is None or p["id"] in pack_ids]
    for pack in packs:
        result = studio.install_pack(pack["id"])
        assert result.get("ok"), (pack["id"], result)
    return studio


def test_hips_catalog_is_complete_and_original() -> None:
    catalog = hips_rule_catalog()
    assert catalog["origin"] == "dreamav-original"
    assert catalog["total_packs"] == 8
    assert catalog["total_rules"] == 53
    assert catalog["total_tests"] == 145
    assert len(HIPS_DOMAINS) == 5
    assert {d["pack"] for d in HIPS_DOMAINS}.issubset({p["id"] for p in HIPS_RULE_PACKS})

    # 兼容旧包 ID/规则数不变，避免已安装用户规则或历史引用失效。
    by_id = {pack["id"]: pack for pack in HIPS_RULE_PACKS}
    assert len(by_id["pack_script_behavior"]["rules"]) == 4
    assert len(by_id["pack_persistence_files"]["rules"]) == 4
    assert len(by_id["pack_network_memory"]["rules"]) == 2
    assert RULE_PACKS is HIPS_RULE_PACKS

    payload = json.dumps(HIPS_RULE_PACKS, ensure_ascii=False).lower()
    for forbidden in ("huorong", "火绒", "kaspersky", "卡巴斯基", "qihoo", "360",
                      "sysdiag", "hipsdaemon"):
        assert forbidden not in payload, forbidden
    for pack in HIPS_RULE_PACKS:
        for rule in pack["rules"]:
            assert rule["id"].startswith("pack_")
            assert "hips" in [str(tag).lower() for tag in rule.get("tags", [])]
            tests = rule.get("tests") or []
            assert any(t["expect_match"] for t in tests), rule["id"]
            assert any(not t["expect_match"] for t in tests), rule["id"]


def test_hips_all_packs_selftest_and_lint_clean(tmp_path: Path) -> None:
    studio = _installed_studio(tmp_path)
    listed = studio.rule_packs()
    assert listed["ok"] is True and listed["total"] == 8
    assert sum(pack["rule_count"] for pack in listed["packs"]) == 53
    assert all(pack["installed"] is True for pack in listed["packs"])
    result = studio.run_rule_tests()
    assert result["ok"] is True
    assert result["all_passed"] is True
    assert result["total"] == 145
    assert result["passed"] == 145
    assert result["failed"] == 0

    lint = studio.lint()
    counts = lint["counts"]
    assert lint["ok"] is True
    assert counts["error"] == 0
    assert counts["warning"] == 0


def test_rule_studio_reads_guard_command_and_remote_address(tmp_path: Path) -> None:
    studio = _installed_studio(tmp_path, ["pack_script_behavior"])
    # Guard 的 process 事件把命令行放在 command 字段，而不是 cmdline。
    result = studio.evaluate_event({
        "kind": "process", "action": "observed",
        "path": r"C:\Windows\System32\powershell.exe",
        "command": "powershell.exe -NoProfile -enc SQBFAFgA",
    })
    assert result["matched"] is True
    assert "pack_ps_encoded_command" in {m["rule_id"] for m in result["matches"]}

    studio2 = _installed_studio(tmp_path / "net")
    add = studio2.add_rule({
        "id": "test_net_remote_address",
        "name": "remote_address 映射",
        "expression": {"all": [
            {"field": "event.kind", "op": "eq", "value": "network"},
            {"field": "network.host", "op": "eq", "value": "203.0.113.9"},
        ]},
        "actions": ["observe"], "severity": "medium",
    })
    assert add.get("ok"), add
    net = studio2.evaluate_event({
        "kind": "network", "action": "wfp_blocked",
        "path": r"C:\Windows\System32\powershell.exe",
        "remote_address": "203.0.113.9", "remote_port": 4444,
    })
    assert net["matched"] is True

    studio3 = _installed_studio(tmp_path / "port", ["pack_network_memory"])
    port = studio3.evaluate_event({
        "kind": "network", "action": "wfp_blocked",
        "path": r"C:\Windows\System32\powershell.exe",
        "remote_address": "203.0.113.9", "remote_port": 4444,
    })
    assert "pack_script_suspicious_port" in {m["rule_id"] for m in port["matches"]}


def test_hips_rules_match_real_guard_event_shapes(tmp_path: Path) -> None:
    studio = _installed_studio(tmp_path, ["pack_hips_persistence"])

    ifeo = studio.evaluate_event({
        "kind": "registry", "action": "observed",
        "path": (r"HKLM\Software\Microsoft\Windows NT\CurrentVersion"
                 r"\Image File Execution Options\notepad.exe\Debugger"),
        "detail": "注册表加固目标变化",
    })
    assert "pack_hips_reg_ifeo_debugger" in {m["rule_id"] for m in ifeo["matches"]}

    autostart = studio.evaluate_event({
        "kind": "autostart", "action": "observed",
        "path": r"C:\Users\Public\Temp\upd.exe", "severity": "high",
        "entry": {"kind": "reg", "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                  "name": "Updater", "command": r"C:\Users\Public\Temp\upd.exe -silent"},
    })
    assert "pack_hips_autostart_user_writable" in {m["rule_id"] for m in autostart["matches"]}

    service = studio.evaluate_event({
        "kind": "service", "action": "observed", "path": "evil",
        "detail": r"服务/驱动配置变化：evil [ImagePath]（∅ → C:\Users\Public\Temp\evil.exe）",
    })
    assert "pack_hips_service_image_userdir" in {m["rule_id"] for m in service["matches"]}

    startup = studio.evaluate_event({
        "kind": "autostart", "action": "observed",
        "path": (r"C:\Users\Public\AppData\Roaming\Microsoft\Windows"
                 r"\Start Menu\Programs\Startup\upd.bat"),
    })
    assert "pack_hips_startup_dir_observed" in {m["rule_id"] for m in startup["matches"]}

    task = studio.evaluate_event({
        "kind": "task", "action": "observed", "task": "Updater",
        "path": r"C:\Users\Public\Temp\updater.exe",
    })
    assert "pack_hips_task_user_writable" in {m["rule_id"] for m in task["matches"]}


def test_hips_rules_do_not_fire_on_benign_guard_shapes(tmp_path: Path) -> None:
    studio = _installed_studio(tmp_path, ["pack_hips_persistence"])
    benign = [
        {"kind": "registry", "action": "observed",
         "path": (r"HKLM\Software\Microsoft\Windows NT\CurrentVersion"
                  r"\Image File Execution Options\notepad.exe\GlobalFlag")},
        {"kind": "autostart", "action": "observed",
         "path": r"C:\Program Files\Vendor\app.exe",
         "entry": {"kind": "reg", "key": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                   "name": "Vendor", "command": r"\"C:\Program Files\Vendor\app.exe\" --startup"}},
        {"kind": "service", "action": "observed", "path": "vendor",
         "detail": r"服务/驱动配置变化：vendor [ImagePath]（∅ → C:\Program Files\Vendor\agent.exe）"},
        {"kind": "task", "action": "observed", "task": "Cleanup",
         "path": r"C:\Windows\System32\cleanmgr.exe"},
    ]
    for event in benign:
        result = studio.evaluate_event(event)
        assert result["matched"] is False, (event, result["matches"])


def _proc(command: str, path: str, **extra: object) -> dict[str, object]:
    event: dict[str, object] = {
        "kind": "process", "action": "observed", "path": path,
        "name": path.rsplit("\\", 1)[-1], "command": command,
    }
    event.update(extra)
    return event


def test_all_hips_packs_benign_corpus_has_no_matches(tmp_path: Path) -> None:
    """常见合法运维/系统活动在全部 53 条规则下都不应产生命中。"""
    studio = _installed_studio(tmp_path)
    powershell = r"C:\Windows\System32\powershell.exe"
    cmd = r"C:\Windows\System32\cmd.exe"
    win = r"C:\Windows\System32"
    benign: list[dict[str, object]] = [
        _proc("powershell.exe -NoProfile -Command Get-Date", powershell),
        _proc("powershell.exe -NoProfile -Encoding UTF8 -Command Get-Date", powershell),
        _proc("powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Users\\alice\\build.ps1", powershell),
        _proc("powershell.exe -Command Invoke-WebRequest -Uri https://example.invalid/status -UseBasicParsing", powershell),
        _proc("powershell.exe -Command Set-MpPreference -ScanScheduleDay 1", powershell),
        _proc("powershell.exe -Command Get-Help Clear-EventLog", powershell),
        _proc("powershell.exe -Command Get-WmiObject -Namespace root\\subscription -Class __EventFilter", powershell),
        _proc("powershell.exe -Command [Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')", powershell),
        _proc("powershell.exe -Command [Convert]::FromBase64String('SGVsbG8=')", powershell),
        _proc("powershell.exe -Command Get-CimInstance Win32_OperatingSystem", powershell),
        _proc("powershell.exe Get-Process lsass", powershell),
        _proc("set COMPlus_ETWEnabled=1", cmd),
        _proc(r"certutil.exe -hashfile C:\Windows\notepad.exe SHA256", win + r"\certutil.exe"),
        _proc("bitsadmin.exe /list /allusers", win + r"\bitsadmin.exe"),
        _proc(r"msiexec.exe /i C:\Program Files\Vendor\setup.msi /qn", win + r"\msiexec.exe"),
        _proc(r"schtasks.exe /query /tn powershell-updater", win + r"\schtasks.exe"),
        _proc(r"schtasks.exe /create /tn powershell-updater /tr C:\Program Files\Vendor\backup.exe /sc daily",
              win + r"\schtasks.exe"),
        _proc("wmic.exe process get name", win + r"\wbem\wmic.exe"),
        _proc(r"regsvr32.exe /s C:\Windows\System32\vbscript.dll", win + r"\regsvr32.exe"),
        _proc(r"regsvr32.exe /s /i:C:\Program Files\Vendor\reg.ocx", win + r"\regsvr32.exe"),
        _proc(r"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL", win + r"\rundll32.exe"),
        _proc("mshta.exe about:blank", win + r"\mshta.exe"),
        _proc(r"reg.exe query HKLM\Software\Microsoft\Windows Defender", win + r"\reg.exe"),
        _proc(r"sc.exe query windefend", win + r"\sc.exe"),
        _proc(r"auditpol.exe /get /category:*", win + r"\auditpol.exe"),
        _proc(r"vssadmin.exe list shadows", win + r"\vssadmin.exe"),
        _proc(r"wbadmin.exe get versions", win + r"\wbadmin.exe"),
        _proc(r"bcdedit.exe /enum", win + r"\bcdedit.exe"),
        _proc(r"wevtutil.exe qe System /c:2", win + r"\wevtutil.exe"),
        _proc(r"ntdsutil.exe /?", win + r"\ntdsutil.exe"),
        _proc(r"fsutil.exe usn queryjournal C:", win + r"\fsutil.exe"),
        _proc(r"netsh.exe advfirewall show allprofiles", win + r"\netsh.exe"),
        _proc(r"netsh.exe interface portproxy show all", win + r"\netsh.exe"),
        _proc(r'netsh.exe advfirewall firewall add rule name=Web dir=in action=allow '
              r'program="C:\Program Files\Vendor\web.exe" enable=yes', win + r"\netsh.exe"),
        _proc(r"icacls.exe C:\Users\Public\docs /grant alice:F", win + r"\icacls.exe"),
        _proc(r"takeown.exe /f C:\Users\Public\notes.txt", win + r"\takeown.exe"),
        _proc(r"procdump.exe -ma notepad.exe C:\Temp\notepad.dmp", r"C:\Tools\procdump.exe"),
        _proc(r'windbg.exe -c "bp WriteProcessMemory"', r"C:\Program Files\Windows Kits\Debuggers\windbg.exe"),
        _proc(r"diag.exe /? tokens", r"C:\Tools\diag.exe"),
        {"kind": "registry", "action": "set", "target": r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunMRU|MRUList"},
        {"kind": "registry", "action": "observed",
         "path": r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe\GlobalFlag"},
        {"kind": "registry", "action": "set", "target": r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows|Shell"},
        {"kind": "registry", "action": "set",
         "target": r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon|AutoAdminLogon"},
        {"kind": "registry", "action": "set",
         "target": r"HKLM\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32"},
        {"kind": "registry", "action": "set",
         "target": r"HKLM\Software\Policies\Microsoft\Windows Defender|PUAProtection"},
        {"kind": "registry", "action": "set",
         "target": r"HKLM\System\CurrentControlSet\Control\Lsa|LmCompatibilityLevel"},
        {"kind": "registry", "action": "set", "target": r"HKLM\Software\Vendor\App|Theme"},
        {"kind": "file", "action": "write", "target": r"C:\Users\Public\Temp\readme.txt"},
        {"kind": "file", "action": "create", "target": r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\notes.txt"},
        {"kind": "file", "action": "create", "target": r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\OneDrive.lnk"},
        {"kind": "file", "action": "write", "target": r"C:\Windows\System32\drivers\disk.sys"},
        {"kind": "network", "action": "wfp_blocked", "path": powershell, "remote_address": "203.0.113.9",
         "remote_port": 443},
        {"kind": "network", "action": "wfp_blocked", "path": r"C:\Program Files\Browser\browser.exe",
         "remote_address": "203.0.113.9", "remote_port": 4444},
        {"kind": "driver", "action": "load", "target_path": r"C:\Windows\System32\drivers\disk.sys"},
        {"kind": "memory", "action": "protect", "process_path": r"C:\Temp\worker.exe",
         "verdict": "info", "new_protection": "PAGE_READONLY"},
        {"kind": "autostart", "action": "observed", "path": r"C:\Program Files\Vendor\app.exe",
         "entry": {"kind": "reg", "key": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                   "name": "Vendor", "command": r"\"C:\Program Files\Vendor\app.exe\" --startup"}},
        {"kind": "autostart", "action": "observed",
         "path": r"C:\Users\alice\AppData\Local\Discord\Update.exe",
         "entry": {"kind": "reg", "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                   "name": "Discord", "command": r"C:\Users\alice\AppData\Local\Discord\Update.exe --processStart Discord.exe"}},
        {"kind": "autostart", "action": "observed",
         "path": r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\OneDrive.lnk"},
        {"kind": "service", "action": "observed", "path": "vendor",
         "detail": r"服务/驱动配置变化：vendor [ImagePath]（∅ → C:\Program Files\Vendor\agent.exe）"},
        {"kind": "task", "action": "observed", "task": "Cleanup",
         "path": r"C:\Windows\System32\cleanmgr.exe"},
    ]
    failures: list[tuple[dict[str, object], list[str]]] = []
    for event in benign:
        result = studio.evaluate_event(event)
        if result["matched"]:
            failures.append((event, [m["rule_id"] for m in result["matches"]]))
    assert failures == []
