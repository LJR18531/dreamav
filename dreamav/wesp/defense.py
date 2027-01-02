"""Declarative WESP active-defence rules.

The catalog is shared by the WESP notification monitor and the collaboration
protocol adapter.  Rules evaluate only decoded event fields, never open files
or execute commands, and are deliberately conservative: high-confidence
behaviour yields a malicious/suspicious verdict, while broad telemetry (volume,
KTM, routine handle queries) is left to plain monitoring.

Native blocking rules are documented separately as :class:`NativeBlockRule`
specs and are only published to ``wesp.sys`` when the operator opts in through
``wesp.active_block`` *and* the event reports the ``BLOCK`` capability.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..magicdot import commandline_findings as magicdot_commandline_findings
from ..magicdot import has_nt_device_prefix, is_magicdot_path
from .constants import (
    BLOCK_REASON_ACCESS_DENIED,
    BLOCK_REASON_VIRUS_INFECTED,
    EVENT_TYPE_BY_NAME,
    EVENT_TYPES,
    PROCESS_CREATE,
    PROCESS_PROPERTY_IDS,
)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VERDICT_BY_SEVERITY = {"info": "info", "low": "info", "medium": "suspicious",
                       "high": "suspicious", "critical": "malicious"}

USER_WRITABLE_TOKENS = (
    "\\temp\\", "\\downloads\\", "\\desktop\\", "\\public\\", "\\startup\\",
    "\\windows\\temp\\", "\\appdata\\local\\temp\\", "\\$recycle.bin\\",
    "$recycle.bin\\", "\\users\\public\\", "\\start menu\\programs\\startup\\",
)
EXCLUDED_APP_ROOTS = ("\\appdata\\local\\programs\\", "\\appdata\\local\\microsoft\\",
                      "\\appdata\\roaming\\code\\", "\\appdata\\local\\programs\\python\\",
                      "\\appdata\\local\\microsoft\\edgeupdate\\",
                      "\\appdata\\local\\google\\update\\")
PERSISTENCE_REG_TOKENS = (
    "\\currentversion\\run", "\\currentversion\\runonce", "\\winlogon",
    "image file execution options", "appinit_dlls", "\\policies\\explorer\\run",
    "\\currentversion\\policies\\run", "\\currentversion\\windows\\load",
    "\\currentversion\\windows\\run", "\\environment\\userinitmprlogonscript",
)
TAMPER_REG_TOKENS = (
    "\\policies\\microsoft\\windows defender", "\\windows defender\\",
    "\\policies\\system\\enablelua", "\\policies\\system\\consentpromptbehavioradmin",
    "\\lsa\\", "\\security providers\\", "\\sharedaccess\\parameters\\firewallpolicy",
    "\\windowsfirewall\\", "\\currentversion\\policies\\system\\enablelua",
)
SYSTEM_PROCESS_NAMES = {
    "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe", "smss.exe",
    "wininit.exe", "svchost.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe",
    "conhost.exe", "lsaiso.exe", "fontdrvhost.exe", "dwm.exe", "explorer.exe",
}
CRITICAL_PROCESS_NAMES = {
    "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe", "smss.exe",
    "wininit.exe", "lsaiso.exe",
}
SECURITY_PROCESS_NAMES = {
    "msmpeng.exe", "mpdefendercoreservice.exe", "mpcmdrun.exe", "windefend.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe", "smartscreen.exe",
    "senseir.exe", "sensecncproxy.exe", "wscsvc.exe",
    "dreamav.exe", "dreamavd.exe", "dreamavservice.exe",
    "dreamav.webhost.exe", "dreamav.guard.exe", "dreamav.brewtotalservice.exe",
}
CREDENTIAL_FILE_TOKENS = (
    "\\windows\\system32\\config\\sam", "\\windows\\system32\\config\\system",
    "\\windows\\system32\\config\\security", "\\ntds\\ntds.dit",
    "\\windows\\ntds\\ntds.dit", "\\windows\\repair\\sam", "\\windows\\repair\\system",
)
CREDENTIAL_REGISTRY_TOKENS = (
    "hklm\\sam\\sam", "hklm\\security\\policy", "\\lsa\\secrets",
    "\\control\\lsa\\secrets", "\\sam\\sam\\domains\\account",
)
FSCTL_DANGEROUS_CODES = {
    0x00090018: "FSCTL_LOCK_VOLUME",
    0x00090020: "FSCTL_DISMOUNT_VOLUME",
    0x00090083: "FSCTL_ALLOW_EXTENDED_DASD_IO",
}
# 这些事件是纯遥测/上下文，没有足够区分度的独立告警规则；保留订阅用于关联分析。
# worker 对 thread_terminate 直接丢弃；其余仅在没有规则命中时按上游策略记录/过滤。
TELEMETRY_ONLY_EVENTS = {
    "file_cleanup", "fs_lock_file", "fs_unlock_file",
    "ktm_transaction_commit", "ktm_transaction_rollback",
    "thread_terminate", "volume_mount", "volume_dismount",
}
SCRIPT_EXTENSIONS = (".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".msi", ".msix",
                     ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta",
                     ".jar", ".lnk", ".iso", ".img", ".url", ".reg", ".chm", ".cpl")
DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|bmp|txt|zip|rar|7z|csv|mp4|mp3|wav)"
    r"\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|ps1|hta|lnk)$", re.IGNORECASE)
LOLBIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("certutil_download", re.compile(
        r"(?:^|\s)(?:certutil(?:\.exe)?)\b.*(?:-urlcache|-verifyctl|-split)\b.*https?://",
        re.IGNORECASE)),
    ("certutil_decode", re.compile(
        r"(?:^|\s)certutil(?:\.exe)?\b.*-decode\b", re.IGNORECASE)),
    ("bitsadmin_transfer", re.compile(
        r"(?:^|\s)bitsadmin(?:\.exe)?\b.*(?:/transfer|/addfile)\b", re.IGNORECASE)),
    ("mshta_remote", re.compile(
        r"(?:^|\s)mshta(?:\.exe)?\b.*(?:https?://|javascript:|vbscript:)", re.IGNORECASE)),
    ("regsvr32_scrobj", re.compile(
        r"(?:^|\s)regsvr32(?:\.exe)?\b.*(?:scrobj\.dll|/i:https?://)", re.IGNORECASE)),
    ("rundll32_script", re.compile(
        r"(?:^|\s)rundll32(?:\.exe)?\b.*(?:javascript:|vbscript:|url\.dll.*https?://)", re.IGNORECASE)),
    ("wmic_process_create", re.compile(
        r"(?:^|\s)wmic(?:\.exe)?\b.*process\b.*call\b.*create\b", re.IGNORECASE)),
    ("wscript_remote", re.compile(
        r"(?:^|\s)(?:wscript|cscript)(?:\.exe)?\b.*(?:\\\\[a-z0-9_.\-]+\\|https?://)",
        re.IGNORECASE)),
    ("msiexec_remote", re.compile(
        r"(?:^|\s)msiexec(?:\.exe)?\b.*(?:https?://|\\\\[a-z0-9_.\-]+\\|"
        r"\s(?:/i|/q|/y|/z)[^\n]*(?:\\temp\\|\\appdata\\|\\users\\public\\|\\downloads\\))",
        re.IGNORECASE)),
    ("forfiles_proxy_exec", re.compile(
        r"(?:^|\s)forfiles(?:\.exe)?\b.*\s/c\b.*(?:cmd|powershell|pwsh|mshta|wscript|cscript)"
        r"(?:\.exe)?\b", re.IGNORECASE)),
)
ENCODED_PS_RE = re.compile(
    r"(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\b.*(?:-(?:enc(?:odedcommand)?|ec)\b|"
    r"-e\s+[A-Za-z0-9+/=]{16,})", re.IGNORECASE)
POWERSHELL_DOWNLOAD_RE = re.compile(
    r"(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\b.*(?:downloadstring|downloadfile|downloaddata|"
    r"invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|\biex\b|invoke-expression|"
    r"net\.webclient|start-bitstransfer|frombase64string)", re.IGNORECASE)
POWERSHELL_HIDDEN_BYPASS_RE = re.compile(
    r"(?:^|\s)(?:powershell|pwsh)(?:\.exe)?\b[^\n]*"
    r"(?=.*(?:-w(?:indowstyle)?\s+(?:hidden|1)\b))"
    r"(?=.*(?:-(?:ep|executionpolicy)\s+bypass\b))", re.IGNORECASE)
RECOVERY_TAMPER_RE = re.compile(
    r"(?:vssadmin(?:\.exe)?\b.*delete\b.*shadows|wmic\b.*shadowcopy\b.*delete|"
    r"wbadmin\b.*delete\b.*(?:catalog|backup)|bcdedit\b.*recoveryenabled\b.*no|"
    r"bcdedit\b.*bootstatuspolicy\b.*ignoreallfailures|"
    r"wevtutil\b.*(?:\bcl\b|clear-log)|clear-eventlog\b|"
    r"sc(?:\.exe)?\b.*delete\b.*(?:windefend|mpssvc|wscsvc|sense)|"
    r"sc(?:\.exe)?\b.*stop\b.*(?:windefend|mpssvc)|"
    r"sc(?:\.exe)?\b.*config\b.*(?:windefend|mpssvc|wscsvc|sense)\b.*start\s*=\s*disabled|"
    r"netsh\b[^\n]*(?:advfirewall|firewall)\b[^\n]*(?:set\b[^\n]*state\b[^\n]*(?:off|disable)|opmode\b[^\n]*disable)|"
    r"set-netfirewallprofile\b[^\n]*-enabled\s+\$?(?:false|0)\b|"
    r"fsutil\b.*usn\b.*deletejournal|auditpol\b.*/clear|"
    r"reg(?:\.exe)?\s+(?:add|delete)\b[^\n]*\\windows defender\b|"
    r"set-mppreference\b[^\n]*\s-disable(?:realtimemonitoring|behaviormonitoring|"
    r"ioavprotection|scriptscanning|blockatfirstseen|antispyware)\b[^\n]{0,16}?"
    r"(?:\$true\b|\btrue\b|\b1\b)|"
    r"(?:add|set)-mppreference\b[^\n]*\s-exclusion(?:path|extension|process|ipaddress)\b)",
    re.IGNORECASE)
DISK_WIPE_RE = re.compile(
    r"(?:\bbootsect(?:\.exe)?\b[^\n]*\s/(?:mbr|fixmbr|fixboot|nt60|nt52|ntfs|fat|fat32|"
    r"exfat|ufs|upd|force|device|sys|all)\b|"
    r"\bformat(?:\.com)?\s+(?:[a-z]:|\\\\\.\\[a-z]:)|"
    r"\bdiskpart(?:\.exe)?\b[^\n]*\s/s\b|"
    r"\b(?:clear-disk|clear-volume|format-volume|initialize-disk|remove-partition)\b|"
    r"\b(?:dd|ddrescue|hddrawcopy|rawcopy|ddcopy|hdclone)(?:\.exe)?\b[^\n]*"
    r"(?:\\\\\.\\physicaldrive\d+|physicaldrive\d+)|"
    r"\\\\\.\\physicaldrive\d+[^\n]*\b(?:write|writeallbytes|writealltext|set-content|"
    r"out-file|streamwriter|createfile)\b|"
    r"\bmountvol(?:\.exe)?\b[^\n]*\s/(?:d|r|p)\b|"
    r"\b(?:dismount-volume|remove-mountpoint)\b|"
    r"\bcipher(?:\.exe)?\b[^\n]*\s/w\b)", re.IGNORECASE)
BITLOCKER_TAMPER_RE = re.compile(
    r"(?:\bmanage-bde(?:\.exe)?\b[^\n]*(?:\s-off\b|\s-protectors?\b[^\n]*"
    r"\s-(?:delete|deleteall)\b)|\bdisable-bitlocker\b|"
    r"\bremove-bitlockerkeyprotector\b)", re.IGNORECASE)
ACCOUNT_ADMIN_TAMPER_RE = re.compile(
    r"(?:\bnet(?:\.exe)?\s+user\b[^\n]*\s/add\b|"
    r"\bnet(?:\.exe)?\s+localgroup\s+(?:administrators|administratoren|管理员)\b"
    r"[^\n]*\s/add\b|"
    r"\bnet(?:\.exe)?\s+group\s+(?:administrators|domain admins|enterprise admins)\b"
    r"[^\n]*\s/add\b|\bnew-localuser\b|"
    r"\badd-localgroupmember\b[^\n]*-group\s+(?:administrators|administratoren|管理员)\b)",
    re.IGNORECASE)
PASSWORD_POLICY_TAMPER_RE = re.compile(
    r"(?:\bnet(?:\.exe)?\s+accounts\b[^\n]*/(?:minpwlen[:\s]+0|lockoutthreshold[:\s]+0|"
    r"maxpwage[:\s]+unlimited|uniquepw[:\s]+0)\b|"
    r"\bnet(?:\.exe)?\s+user\b[^\n]*\s/passwordreq\s*:\s*no\b)", re.IGNORECASE)
EVENTLOG_TAMPER_RE = re.compile(
    r"(?:\bwevtutil(?:\.exe)?\s+(?:sl|set-log)\b[^\n]*/(?:e|enabled)\s*:\s*false\b|"
    r"\bclear-eventlog\b|"
    r"\b(?:sc(?:\.exe)?\s+(?:stop|config)\b|net(?:\.exe)?\s+stop\b|stop-service\b)"
    r"[^\n]*\beventlog\b|"
    r"\bset-service\b[^\n]*\beventlog\b[^\n]*-startuptype\s+disabled\b)", re.IGNORECASE)
CREDENTIAL_DUMP_RE = re.compile(
    r"(?:procdump(?:64)?(?:\.exe)?\b[^\n]*\blsass(?:\.exe)?\b|"
    # Signed/whitelisted LOLBins used for LSASS minidumps: Git minidumper,
    # minidump64, .NET createdump, sqldumper, WerFault.  Output filename often
    # contains lsass_gitmd, so match lsass without requiring a trailing dot.
    r"(?:(?:minidumper|minidump64|minidump)(?:\.exe)?\b|"
    r"(?:createdump|sqldumper|werfault)(?:\.exe)?\b[^\n]*lsass)|"
    r"comsvcs\.dll[^\n]*(?:minidump|#24)|"
    r"dbgcore\.dll[^\n]*minidumpwritedump|dbghelp\.dll[^\n]*minidumpwritedump|"
    r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|"
    r"ntdsutil(?:\.exe)?\b[^\n]*(?:ac\s+i\s+ntds|ifm|create\s+full)|"
    r"esentutl(?:\.exe)?\b[^\n]*\bntds\.dit\b)", re.IGNORECASE)
SCHEDTASKS_ABUSE_RE = re.compile(
    r"(?:^|\s)schtasks(?:\.exe)?\b[^\n]*\s/create\b[^\n]*"
    r"(?:\\temp\\|\\users\\public\\|\\appdata\\|\\downloads\\|"
    r"powershell(?:\.exe)?\b|pwsh(?:\.exe)?\b|cmd(?:\.exe)?\s+/c\b|"
    r"wscript(?:\.exe)?\b|cscript(?:\.exe)?\b|mshta(?:\.exe)?\b|"
    r"regsvr32(?:\.exe)?\b|rundll32(?:\.exe)?\b)", re.IGNORECASE)
AMSI_BYPASS_RE = re.compile(
    r"(?:amsiinitfailed|amsiutils|(?:^|[\s\\/\"'])amsi\.dll\b|"
    r"system\.management\.automation\.amsi|"
    r"reflection\.assembly[^\n]*gettype[^\n]*amsi|"
    r"amsi[^\n]*(?:bypass|setfake|patch))", re.IGNORECASE)
SUSPICIOUS_PIPE_RE = re.compile(
    r"(?:psexec|paexec|csexec|remcom|msagent_|win_svc|lsadump|meterpreter|beacon|"
    r"sliver|cobalt|dnspy|fiddler|powershell|wmi_|msrpc_)", re.IGNORECASE)
UAC_BYPASS_REG_TOKENS = (
    "\\classes\\ms-settings\\shell\\open\\command",
    "\\classes\\mscfile\\shell\\open\\command",
    "\\classes\\exefile\\shell\\open\\command",
)
COM_HIJACK_RE = re.compile(
    r"\\classes\\clsid\\\{[0-9a-f-]{8,}\}\\(?:inprocserver32|localserver32|treatas)\b")
SHELL_EXT_TOKENS = (
    "\\shellex\\contextmenuhandlers", "\\shellex\\propertysheethandlers",
    "\\classes\\directory\\shellex\\", "\\classes\\allfilesystemobjects\\shellex\\",
    "\\classes\\folder\\shellex\\", "\\shellex\\iconhandler",
    "\\explorer\\shelliconoverlayidentifiers", "\\explorer\\shell extensions",
    "\\browser helper objects",
)
WINSOCK_PARAMS_TOKENS = (
    "\\services\\winsock2\\parameters\\protocol_catalog9",
    "\\services\\winsock2\\parameters\\namespace_catalog5",
    "\\services\\winsock\\parameters\\",
)
POLICY_RESTRICT_VALUES = {
    "disabletaskmgr", "disableregistrytools", "disablecmd", "norun",
    "nofolderoptions", "nocontrolpanel", "enablelua", "consentpromptbehavioradmin",
}
REG_WRITE_EVENTS = (
    "reg_create_key", "reg_set_value", "reg_delete_key", "reg_delete_value",
    "reg_rename_key", "reg_replace_key", "reg_restore_key", "reg_load_key",
    "reg_set_key_security",
)
CREDENTIAL_TRUSTED_PROCESSES = SECURITY_PROCESS_NAMES | CRITICAL_PROCESS_NAMES | {
    "svchost.exe", "services.exe", "winlogon.exe", "lsass.exe", "lsaiso.exe",
    "wininit.exe", "system", "system idle process", "registry", "memcompression",
    "trustedinstaller.exe", "tiworker.exe",
}
BENIGN_DOWNLOAD_WRITERS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "iexplore.exe", "code.exe", "slack.exe", "discord.exe", "teams.exe",
    "ms-teams.exe", "onedrive.exe", "dropbox.exe", "winrar.exe", "7zfm.exe",
}
LSASS_DANGEROUS_ACCESS = 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0001
PROCESS_VM_WRITE = 0x0020
PROCESS_CREATE_THREAD = 0x0002


def _norm(path: str) -> str:
    return str(path or "").replace("/", "\\").lower()


def _base(path: str) -> str:
    value = str(path or "").replace("/", "\\").rstrip("\\")
    return value.rsplit("\\", 1)[-1].lower()


def _system_root() -> str:
    return os.environ.get("SystemRoot", r"C:\Windows").replace("/", "\\").lower().rstrip("\\")


def _is_system_binary(path: str) -> bool:
    lower = _norm(path)
    root = _system_root()
    if not lower:
        return True
    if lower == root + "\\explorer.exe":
        return True
    allowed = (root + "\\system32\\", root + "\\syswow64\\",
               root + "\\winsxs\\", root + "\\servicing\\")
    return any(lower.startswith(prefix) for prefix in allowed)


def _is_exact_system_path(image: str) -> bool:
    """True only for the canonical System32/SysWOW64/Windows location of a process."""
    lower = _norm(image)
    base = _base(image)
    root = _system_root()
    if not lower or not base:
        return False
    return lower in (root + "\\system32\\" + base, root + "\\syswow64\\" + base,
                     root + "\\" + base)


def _is_trusted_credential_reader(event: dict[str, Any]) -> bool:
    image = str(event.get("image") or event.get("source_image") or "")
    base = _base(image)
    if not base:
        return False
    if base in CREDENTIAL_TRUSTED_PROCESSES:
        if base.startswith("dreamav"):
            return not _is_user_writable(image)
        return _is_exact_system_path(image)
    return False


def _actor_is_user_writable(event: dict[str, Any]) -> bool:
    image = str(event.get("image") or event.get("source_image") or "")
    return bool(image) and _is_user_writable(image)


def _is_user_writable(path: str) -> bool:
    lower = _norm(path)
    if not lower or any(token in lower for token in EXCLUDED_APP_ROOTS):
        return False
    return any(token in lower for token in USER_WRITABLE_TOKENS)


def _registry_path(path: str) -> str:
    lower = _norm(path)
    if lower.startswith("\\registry\\machine\\"):
        return "hklm\\" + lower[len("\\registry\\machine\\"):]
    if lower.startswith("\\registry\\user\\"):
        return "hku\\" + lower[len("\\registry\\user\\"):]
    return lower


def _event_path(event: dict[str, Any]) -> str:
    return str(event.get("path") or event.get("image") or "")


def _is_file_write(event: dict[str, Any]) -> bool:
    return event.get("event") in ("file_create", "file_write")


def _basename_matches(event: dict[str, Any], names: set[str]) -> bool:
    return _base(_event_path(event)) in names


@dataclass(frozen=True)
class DefenseRule:
    id: str
    label: str
    events: tuple[str, ...]
    severity: str
    description: str
    mitre: tuple[str, ...] = ()
    action_hint: str = "alert"
    matcher: Callable[[dict[str, Any]], bool] = field(
        default=lambda _event: False, repr=False, compare=False)
    verdict: str = ""

    def evaluate(self, event: dict[str, Any]) -> dict[str, Any] | None:
        if event.get("event") not in self.events:
            return None
        try:
            if not self.matcher(event):
                return None
        except (TypeError, ValueError, KeyError, AttributeError):
            return None
        return {
            "id": self.id,
            "label": self.label,
            "severity": self.severity,
            "verdict": self.verdict or VERDICT_BY_SEVERITY[self.severity],
            "action_hint": self.action_hint,
            "mitre": list(self.mitre),
            "description": self.description,
        }


# ---------------------------------------------------------------------------
# Matchers
# ---------------------------------------------------------------------------
def _process_create_masquerade(event: dict[str, Any]) -> bool:
    image = event.get("image") or ""
    return bool(image) and _base(image) in SYSTEM_PROCESS_NAMES and \
        not _is_exact_system_path(image)


def _process_create_user_writable(event: dict[str, Any]) -> bool:
    return _is_user_writable(event.get("image") or "")


def _process_create_lolbin(event: dict[str, Any]) -> bool:
    line = str(event.get("command_line") or "")
    return any(pattern.search(line) for _, pattern in LOLBIN_PATTERNS)


def _process_create_encoded_ps(event: dict[str, Any]) -> bool:
    line = str(event.get("command_line") or "")
    return bool(ENCODED_PS_RE.search(line))


def _process_create_ps_download(event: dict[str, Any]) -> bool:
    line = str(event.get("command_line") or "")
    return bool(POWERSHELL_DOWNLOAD_RE.search(line))


def _process_create_ps_hidden_bypass(event: dict[str, Any]) -> bool:
    line = str(event.get("command_line") or "")
    return bool(POWERSHELL_HIDDEN_BYPASS_RE.search(line))


def _process_create_tamper(event: dict[str, Any]) -> bool:
    return bool(RECOVERY_TAMPER_RE.search(str(event.get("command_line") or "")))


def _process_create_credential_dump(event: dict[str, Any]) -> bool:
    return bool(CREDENTIAL_DUMP_RE.search(str(event.get("command_line") or "")))


def _process_create_magicdot(event: dict[str, Any]) -> bool:
    """Detect MagicDot-style trailing dot/space aliases in image/command line."""
    image = str(event.get("image") or "")
    if image and (is_magicdot_path(image) or has_nt_device_prefix(image)):
        return True
    return bool(magicdot_commandline_findings(event.get("command_line") or ""))


def _file_magicdot(event: dict[str, Any]) -> bool:
    path = str(_event_path(event) or "")
    return bool(path) and is_magicdot_path(path)


def _process_create_security_masquerade(event: dict[str, Any]) -> bool:
    image = str(event.get("image") or "")
    return bool(image) and _base(image) in SECURITY_PROCESS_NAMES and \
        _is_user_writable(image)


def _process_create_scheduled_task(event: dict[str, Any]) -> bool:
    return bool(SCHEDTASKS_ABUSE_RE.search(str(event.get("command_line") or "")))


def _process_create_amsi_bypass(event: dict[str, Any]) -> bool:
    return bool(AMSI_BYPASS_RE.search(str(event.get("command_line") or "")))


def _process_create_disk_wipe(event: dict[str, Any]) -> bool:
    return bool(DISK_WIPE_RE.search(str(event.get("command_line") or "")))


def _process_create_bitlocker_tamper(event: dict[str, Any]) -> bool:
    return bool(BITLOCKER_TAMPER_RE.search(str(event.get("command_line") or "")))


def _process_create_account_admin_tamper(event: dict[str, Any]) -> bool:
    return bool(ACCOUNT_ADMIN_TAMPER_RE.search(str(event.get("command_line") or "")))


def _process_create_password_policy_tamper(event: dict[str, Any]) -> bool:
    return bool(PASSWORD_POLICY_TAMPER_RE.search(str(event.get("command_line") or "")))


def _process_create_eventlog_tamper(event: dict[str, Any]) -> bool:
    return bool(EVENTLOG_TAMPER_RE.search(str(event.get("command_line") or "")))


def _thread_remote_create(event: dict[str, Any]) -> bool:
    flags = int(event.get("flags") or 0)
    return bool(event.get("remote")) or bool(flags & 0x00000001)


def _image_load_user_writable(event: dict[str, Any]) -> bool:
    return _is_user_writable(event.get("image") or "")


def _file_double_extension(event: dict[str, Any]) -> bool:
    return bool(DOUBLE_EXT_RE.search(_base(_event_path(event))))


def _file_trailing_dot_space(event: dict[str, Any]) -> bool:
    name = _base(_event_path(event))
    return bool(name) and (name.endswith(".") or name.endswith(" ")) and name.strip(" .") != name


def _file_startup_drop(event: dict[str, Any]) -> bool:
    lower = _norm(_event_path(event))
    return ("\\startup\\" in lower or "\\start menu\\programs\\startup\\" in lower) and \
        lower.endswith(SCRIPT_EXTENSIONS)


def _file_user_writable_drop(event: dict[str, Any]) -> bool:
    path = _event_path(event)
    if not _is_user_writable(path) or not _norm(path).endswith(SCRIPT_EXTENSIONS):
        return False
    # 浏览器下载/常见客户端保存可执行文件属于日常行为，避免“下载 exe 即告警”。
    actor = _base(event.get("image") or event.get("source_image") or "")
    if actor in BENIGN_DOWNLOAD_WRITERS and "\\downloads\\" in _norm(path):
        return False
    return True


def _is_sensitive_fs_target(path: str) -> bool:
    lower = _norm(path)
    if not lower:
        return False
    root = _system_root()
    if "\\startup\\" in lower or "\\start menu\\programs\\startup\\" in lower:
        return True
    if lower.endswith((".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".ps1", ".bat",
                       ".cmd", ".vbs", ".js", ".hta", ".lnk")):
        return True
    if lower in (root + "\\system32\\drivers\\etc\\hosts",
                 root + "\\system32\\drivers\\etc\\networks"):
        return True
    return lower.startswith(root + "\\system32\\config\\") or \
        lower.startswith(root + "\\system32\\drivers\\")


def _fs_security_change(event: dict[str, Any]) -> bool:
    path = _event_path(event)
    if not path or not _is_sensitive_fs_target(path):
        return False
    return not _is_trusted_credential_reader(event)


def _fs_set_info_sensitive(event: dict[str, Any]) -> bool:
    lower = _norm(_event_path(event))
    if not lower:
        return False
    return lower.endswith((".sys", ".dll", ".exe")) and (
        lower.startswith(_system_root() + "\\") or "\\startup\\" in lower)


def _fs_section_user_writable(event: dict[str, Any]) -> bool:
    return _is_user_writable(_event_path(event)) and _norm(_event_path(event)).endswith(
        (".exe", ".dll", ".scr", ".sys", ".ocx"))


def _reg_persistence(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    if not any(token in path for token in PERSISTENCE_REG_TOKENS):
        return False
    return event.get("event") in (
        "reg_create_key", "reg_set_value", "reg_rename_key", "reg_replace_key",
        "reg_restore_key", "reg_load_key")


def _reg_service_write(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    value_name = str(event.get("value_name") or "").lower()
    if "\\currentcontrolset\\services\\" not in path and "\\controlset001\\services\\" not in path:
        return False
    if value_name:
        return value_name in ("imagepath", "servicedll", "parameters")
    return event.get("event") in ("reg_create_key", "reg_set_value", "reg_rename_key")


def _reg_tamper(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    if not any(token in path for token in TAMPER_REG_TOKENS):
        return False
    return event.get("event") in (
        "reg_create_key", "reg_set_value", "reg_delete_key", "reg_delete_value",
        "reg_rename_key", "reg_replace_key", "reg_restore_key", "reg_load_key",
        "reg_set_key_security")


def _reg_hive_load(event: dict[str, Any]) -> bool:
    return event.get("event") in ("reg_load_key", "reg_restore_key", "reg_replace_key")


def _reg_ifEO(event: dict[str, Any]) -> bool:
    return "image file execution options" in _registry_path(event.get("path") or "")


def _handle_lsass(event: dict[str, Any]) -> bool:
    target = event.get("target_image") or ""
    if _base(target) not in ("lsass.exe", "lsaiso.exe"):
        return False
    access = int(event.get("desired_access") or 0)
    return bool(access & LSASS_DANGEROUS_ACCESS)


def _handle_critical_process_write(event: dict[str, Any]) -> bool:
    target = event.get("target_image") or ""
    if _base(target) not in CRITICAL_PROCESS_NAMES or _base(target) in ("lsass.exe", "lsaiso.exe"):
        return False
    access = int(event.get("desired_access") or 0)
    return bool(access & (PROCESS_VM_WRITE | PROCESS_CREATE_THREAD))


def _handle_dreamav_token_query(event: dict[str, Any]) -> bool:
    """Query-info handle to DreamAV's own processes is the token-blinding prerequisite."""
    target = event.get("target_image") or ""
    base = _base(target)
    if not base.startswith("dreamav"):
        return False
    access = int(event.get("desired_access") or 0)
    return bool(access & (0x0400 | 0x1000))  # PROCESS_QUERY_INFORMATION | LIMITED


def _driver_user_writable(event: dict[str, Any]) -> bool:
    return _is_user_writable(event.get("path") or "")


def _driver_non_microsoft(event: dict[str, Any]) -> bool:
    path = _norm(event.get("path") or "")
    root = _system_root()
    if path.startswith("\\systemroot\\"):
        path = root + path[len("\\systemroot"):]
    publisher = _norm(event.get("publisher") or "")
    issuer = _norm(event.get("issuer") or "")
    if "microsoft" in publisher or "microsoft" in issuer:
        return False
    return bool(path) and not path.startswith(root + "\\system32\\drivers\\")


def _pipe_suspicious(event: dict[str, Any]) -> bool:
    return bool(SUSPICIOUS_PIPE_RE.search(str(event.get("path") or "")))


def _process_terminate_security(event: dict[str, Any]) -> bool:
    return _base(event.get("image") or event.get("path") or "") in SECURITY_PROCESS_NAMES


def _thread_start_user_writable(event: dict[str, Any]) -> bool:
    path = _norm(event.get("image") or "")
    return _is_user_writable(path) and path.endswith(
        (".exe", ".dll", ".scr", ".com", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta"))


def _credential_path(path: str) -> bool:
    lower = _norm(path)
    return bool(lower) and any(token in lower for token in CREDENTIAL_FILE_TOKENS)


def _file_credential_access(event: dict[str, Any]) -> bool:
    return _credential_path(_event_path(event)) and not _is_trusted_credential_reader(event)


def _fs_credential_query(event: dict[str, Any]) -> bool:
    return _credential_path(_event_path(event)) and not _is_trusted_credential_reader(event)


def _fs_fsctl_user_writable_caller(event: dict[str, Any]) -> bool:
    return _is_user_writable(event.get("image") or "") and _fs_security_change(event)


def _fs_set_ea_user_writable(event: dict[str, Any]) -> bool:
    path = _norm(_event_path(event))
    return bool(path) and path.endswith(SCRIPT_EXTENSIONS) and (
        _is_user_writable(path) or "\\startup\\" in path)


def _reg_credential_access(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    return bool(path) and any(token in path for token in CREDENTIAL_REGISTRY_TOKENS) \
        and not _is_trusted_credential_reader(event)


def _reg_hive_save(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    if not path:
        return False
    if path.startswith(("hklm\\sam", "hklm\\security")):
        return True
    return any(token in path for token in CREDENTIAL_REGISTRY_TOKENS)


def _reg_uac_bypass(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    if event.get("event") not in REG_WRITE_EVENTS or not path:
        return False
    return any(token in path for token in UAC_BYPASS_REG_TOKENS)


def _reg_com_hijack(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    if event.get("event") not in REG_WRITE_EVENTS or not path:
        return False
    # 仅对当前用户 Classes 下的 COM 劫持高置信告警；HKLM 注册属于常见安装行为。
    if not path.startswith(("hku\\", "hkcu\\")):
        return False
    actor = str(event.get("image") or event.get("source_image") or "")
    if actor and not _is_user_writable(actor):
        return False
    return bool(COM_HIJACK_RE.search(path))


def _reg_shell_extension_hijack(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    if event.get("event") not in REG_WRITE_EVENTS or not path:
        return False
    actor = str(event.get("image") or event.get("source_image") or "")
    if actor and not _is_user_writable(actor):
        return False
    return any(token in path for token in SHELL_EXT_TOKENS)


def _reg_winsock_tamper(event: dict[str, Any]) -> bool:
    path = _registry_path(event.get("path") or "")
    if event.get("event") not in REG_WRITE_EVENTS or not path:
        return False
    return any(token in path for token in WINSOCK_PARAMS_TOKENS)


def _reg_policy_restriction(event: dict[str, Any]) -> bool:
    if event.get("event") not in REG_WRITE_EVENTS:
        return False
    path = _registry_path(event.get("path") or "")
    if "\\policies\\system" not in path and "\\currentversion\\policies\\system" not in path:
        return False
    value_name = str(event.get("value_name") or "").strip().lower()
    return value_name in POLICY_RESTRICT_VALUES


def _file_system_binary_drop(event: dict[str, Any]) -> bool:
    target = _norm(_event_path(event))
    root = _system_root()
    if not target.startswith((root + "\\system32\\", root + "\\syswow64\\")):
        return False
    if not target.endswith((".exe", ".dll", ".sys", ".scr", ".com", ".ocx",
                            ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta")):
        return False
    if "\\temp\\" in target:
        return False
    return _actor_is_user_writable(event)


def _volume_fsctl_dangerous(event: dict[str, Any]) -> bool:
    try:
        return int(event.get("control_code") or 0) in FSCTL_DANGEROUS_CODES
    except (TypeError, ValueError):
        return False


RULES: tuple[DefenseRule, ...] = (
    # Process creation
    DefenseRule("wesp.process.masquerade_system_name",
                "WESP 进程名伪装系统进程", ("process_create",), "high",
                "系统进程名出现在 Windows 系统目录之外",
                ("T1036.005",), "alert", _process_create_masquerade),
    DefenseRule("wesp.process.user_writable_image",
                "WESP 用户可写目录启动进程", ("process_create",), "medium",
                "进程映像位于临时目录、下载目录、桌面或公共目录",
                ("T1204.002",), "alert", _process_create_user_writable),
    DefenseRule("wesp.process.lolbin_download_execute",
                "WESP LOLBin 下载/执行行为", ("process_create",), "high",
                "certutil/bitsadmin/mshta/regsvr32/rundll32/wmic 用于下载或执行",
                ("T1218", "T1105"), "alert", _process_create_lolbin),
    DefenseRule("wesp.process.encoded_powershell",
                "WESP 编码 PowerShell 命令", ("process_create",), "high",
                "PowerShell/Pwsh 使用 -EncodedCommand 或 -enc 参数",
                ("T1059.001", "T1027"), "alert", _process_create_encoded_ps),
    DefenseRule("wesp.process.powershell_download",
                "WESP PowerShell 下载/加载载荷", ("process_create",), "high",
                "PowerShell 调用 DownloadString/Invoke-WebRequest/WebClient 等下载执行原语",
                ("T1059.001", "T1105"), "alert", _process_create_ps_download),
    DefenseRule("wesp.process.powershell_hidden_bypass",
                "WESP 隐藏窗口并绕过执行策略的 PowerShell", ("process_create",), "high",
                "PowerShell 同时使用隐藏窗口与 -ExecutionPolicy Bypass，常见于无窗口载荷",
                ("T1059.001", "T1564.003", "T1027"), "alert",
                _process_create_ps_hidden_bypass),
    DefenseRule("wesp.process.recovery_or_defender_tamper",
                "WESP 破坏恢复或安全组件命令", ("process_create",), "high",
                "删除卷影副本、禁用恢复环境、清空日志或关闭 Defender/防火墙",
                ("T1490", "T1562.001"), "block_candidate", _process_create_tamper),
    DefenseRule("wesp.process.credential_dump_command",
                "WESP 凭据转储命令", ("process_create",), "critical",
                "Procdump/minidumper/minidump64/createdump/sqldumper/comsvcs 转储 LSASS、"
                "reg save 导出 SAM/SYSTEM/SECURITY、ntdsutil/esentutl 提取 NTDS",
                ("T1003.001", "T1003.002", "T1003.003"), "block_candidate",
                _process_create_credential_dump),
    DefenseRule("wesp.process.magicdot_path",
                "WESP MagicDot 路径伪装", ("process_create",), "critical",
                "进程映像或命令行使用尾部点/空格路径分量、\\??\\ NT 设备前缀，"
                "可隐藏目录或伪装系统路径（如 C:\\Windows.\\System32\\svchost.exe）",
                ("T1036.005", "T1036.006", "T1562.001"), "block_candidate",
                _process_create_magicdot),
    DefenseRule("wesp.process.security_masquerade",
                "WESP 用户可写目录伪装安全组件", ("process_create",), "high",
                "Defender/安全中心/DreamAV 进程名出现在临时、下载或公共等用户可写目录",
                ("T1036.005", "T1562.001"), "alert", _process_create_security_masquerade),
    DefenseRule("wesp.process.scheduled_task_abuse",
                "WESP 计划任务滥用", ("process_create",), "high",
                "schtasks 创建指向用户可写目录或脚本解释器/LOLBin 的计划任务",
                ("T1053.005",), "alert", _process_create_scheduled_task),
    DefenseRule("wesp.process.amsi_bypass_command",
                "WESP AMSI 绕过命令", ("process_create",), "high",
                "命令行包含 AmsiInitFailed/AmsiUtils/amsi.dll 等常见 AMSI 绕过标识",
                ("T1562.001", "T1027"), "alert", _process_create_amsi_bypass),
    DefenseRule("wesp.process.disk_or_volume_wipe",
                "WESP 磁盘/卷破坏命令", ("process_create",), "critical",
                "bootsect/format/diskpart 脚本/清盘 cmdlet/原始物理盘写入/删除挂载点/擦除空闲空间",
                ("T1561.002", "T1485"), "block_candidate", _process_create_disk_wipe),
    DefenseRule("wesp.process.bitlocker_tamper",
                "WESP BitLocker 保护器/加密关闭", ("process_create",), "critical",
                "manage-bde -off、删除密钥保护器、Disable-BitLocker 或 Remove-BitLockerKeyProtector",
                ("T1562.001", "T1486"), "block_candidate", _process_create_bitlocker_tamper),
    DefenseRule("wesp.process.local_account_tamper",
                "WESP 本地账户创建/提权", ("process_create",), "high",
                "net user /add、加入管理员组、New-LocalUser 或 Add-LocalGroupMember",
                ("T1136.001", "T1098"), "alert", _process_create_account_admin_tamper),
    DefenseRule("wesp.process.password_policy_tamper",
                "WESP 口令/锁定策略弱化", ("process_create",), "high",
                "net accounts 把最短口令/锁定阈值归零、口令永不过期或 net user /passwordreq:no",
                ("T1562.001", "T1098"), "alert", _process_create_password_policy_tamper),
    DefenseRule("wesp.process.eventlog_tamper",
                "WESP 事件日志停用/清空", ("process_create",), "high",
                "wevtutil sl /e:false、停用/禁用 eventlog 服务或 Clear-EventLog",
                ("T1562.001", "T1070.001"), "alert", _process_create_eventlog_tamper),
    # Thread creation
    DefenseRule("wesp.thread.remote_create",
                "WESP 远程线程创建", ("thread_create",), "high",
                "线程创建标志包含 REMOTE_CREATE，可能用于注入",
                ("T1055",), "alert", _thread_remote_create),
    # Image loads
    DefenseRule("wesp.image.user_writable_load",
                "WESP 用户可写目录镜像加载", ("process_load_image",), "medium",
                "进程从临时/下载/桌面等用户可写目录加载 DLL/驱动映像",
                ("T1574",), "alert", _image_load_user_writable),
    # File operations
    DefenseRule("wesp.file.double_extension",
                "WESP 双扩展名伪装文件", ("file_create", "file_write"), "high",
                "写入伪装成文档或图片的可执行文件",
                ("T1036.007",), "block_candidate", _file_double_extension),
    DefenseRule("wesp.file.trailing_dot_space",
                "WESP 尾部点/空格伪装文件", ("file_create", "file_write", "file_open"), "high",
                "文件名或任一目录分量以点或空格结尾（MagicDot 别名），可能绕过扩展名检查或隐藏文件",
                ("T1036.006",), "block_candidate", _file_magicdot),
    DefenseRule("wesp.file.startup_drop",
                "WESP 启动目录落地脚本/程序", ("file_create", "file_write"), "critical",
                "在启动目录创建可执行文件或脚本", ("T1547.001",),
                "block_candidate", _file_startup_drop),
    DefenseRule("wesp.file.user_writable_drop",
                "WESP 用户可写目录落地可执行文件", ("file_create", "file_write"), "medium",
                "在临时/下载/桌面/公共目录写入可执行文件或脚本",
                ("T1204",), "alert", _file_user_writable_drop),
    DefenseRule("wesp.file.system_binary_drop",
                "WESP 用户目录进程写入系统二进制目录", ("file_create", "file_write"), "critical",
                "位于用户可写目录的进程向 System32/SysWOW64 写入可执行文件/驱动/脚本",
                ("T1543", "T1574", "T1222"), "block_candidate", _file_system_binary_drop),
    # File system operations
    DefenseRule("wesp.fs.security_descriptor_change",
                "WESP 敏感文件 ACL 修改", ("fs_set_file_security",), "high",
                "修改系统目录、启动目录或 Program Files 下的文件安全描述符",
                ("T1222.001",), "alert", _fs_security_change),
    DefenseRule("wesp.fs.set_information_sensitive",
                "WESP 敏感可执行文件属性修改", ("fs_set_file_information",), "medium",
                "修改系统目录或启动目录中的可执行文件/驱动属性",
                ("T1036",), "alert", _fs_set_info_sensitive),
    DefenseRule("wesp.fs.user_writable_section",
                "WESP 用户可写目录映像节创建", ("fs_create_file_section",), "medium",
                "从用户可写目录创建可执行/DLL 文件节",
                ("T1574",), "alert", _fs_section_user_writable),
    # Registry operations
    DefenseRule("wesp.reg.persistence_write",
                "WESP 注册表自启动持久化", (
                    "reg_create_key", "reg_set_value", "reg_rename_key",
                    "reg_replace_key", "reg_restore_key", "reg_load_key"), "high",
                "写入 Run/RunOnce/Winlogon/IFEO/AppInit 等自启动项",
                ("T1547.001", "T1546.012"), "alert", _reg_persistence),
    DefenseRule("wesp.reg.ifeo_hijack",
                "WESP IFEO 劫持写入", (
                    "reg_create_key", "reg_set_value", "reg_rename_key",
                    "reg_replace_key"), "high",
                "修改 Image File Execution Options 键值（调试器/劫持）",
                ("T1546.012",), "alert", _reg_ifEO),
    DefenseRule("wesp.reg.service_imagepath",
                "WESP 服务配置写入", (
                    "reg_create_key", "reg_set_value", "reg_rename_key",
                    "reg_delete_key", "reg_delete_value"), "medium",
                "修改 Service ImagePath/ServiceDll 等服务配置",
                ("T1543.003",), "alert", _reg_service_write),
    DefenseRule("wesp.reg.security_tamper",
                "WESP 安全配置篡改", (
                    "reg_create_key", "reg_set_value", "reg_delete_key",
                    "reg_delete_value", "reg_rename_key", "reg_replace_key",
                    "reg_restore_key", "reg_load_key", "reg_set_key_security"), "critical",
                "修改 Defender/LSA/UAC/防火墙策略等安全配置",
                ("T1562.001", "T1112"), "block_candidate", _reg_tamper),
    DefenseRule("wesp.reg.hive_load_restore",
                "WESP 注册表配置单元加载/替换", (
                    "reg_load_key", "reg_restore_key", "reg_replace_key"), "high",
                "加载或替换注册表配置单元，可能用于持久化或绕过",
                ("T1112",), "alert", _reg_hive_load),
    # Object manager handles
    DefenseRule("wesp.handle.lsass_dangerous_access",
                "WESP LSASS 危险句柄访问", ("ob_create_handle", "ob_duplicate_handle"), "critical",
                "进程请求对 LSASS 的读取/写入/创建线程/复制句柄权限",
                ("T1003.001", "T1055"), "block_candidate", _handle_lsass),
    DefenseRule("wesp.handle.critical_process_write",
                "WESP 关键系统进程写入句柄", ("ob_create_handle", "ob_duplicate_handle"), "high",
                "进程请求对关键系统进程的写入或远程线程权限",
                ("T1055",), "block_candidate", _handle_critical_process_write),
    DefenseRule("wesp.handle.dreamav_token_query",
                "WESP 安全进程令牌查询句柄（令牌盲化前兆）",
                ("ob_create_handle", "ob_duplicate_handle"), "high",
                "其他进程以 PROCESS_QUERY_INFORMATION/PROCESS_QUERY_LIMITED_INFORMATION "
                "打开 DreamAV 进程，可能准备 OpenProcessToken 后清空特权或降低完整性级别",
                ("T1134.001", "T1562.001"), "alert", _handle_dreamav_token_query),
    # Boot / driver
    DefenseRule("wesp.driver.boot_user_writable",
                "WESP 用户可写目录启动驱动", ("boot_load_driver",), "critical",
                "启动驱动位于用户可写目录", ("T1542.001",),
                "block_candidate", _driver_user_writable),
    DefenseRule("wesp.driver.boot_non_microsoft",
                "WESP 非微软启动驱动", ("boot_load_driver",), "medium",
                "非微软签名发布者的驱动位于系统驱动目录之外并随启动加载",
                ("T1542.001",), "alert", _driver_non_microsoft),
    # Pipe / mailslot
    DefenseRule("wesp.pipe.suspicious_name",
                "WESP 可疑命名管道/邮槽", ("pipe_create", "mailslot_create"), "high",
                "创建与常见横向移动或 C2 工具匹配的管道/邮槽名称",
                ("T1021.002", "T1055"), "alert", _pipe_suspicious),
    # Termination / thread lifecycle
    DefenseRule("wesp.process.terminate_security_process",
                "WESP 安全组件进程被终止", ("process_terminate",), "high",
                "Defender、安全中心或 DreamAV 进程收到终止事件，可能为对抗防御",
                ("T1562.001", "T1489"), "alert", _process_terminate_security),
    DefenseRule("wesp.thread.start_user_writable_image",
                "WESP 用户可写目录线程启动", ("thread_start",), "medium",
                "线程起点位于临时/下载/桌面等用户可写目录中的可执行映像",
                ("T1055",), "alert", _thread_start_user_writable),
    # Credential stores / file access
    DefenseRule("wesp.file.sensitive_credential_access",
                "WESP 敏感凭据存储访问", ("file_open", "file_read"), "high",
                "打开或读取 SAM/SYSTEM/SECURITY/NTDS.dit 等本地凭据存储",
                ("T1003.002", "T1003.003"), "alert", _file_credential_access),
    DefenseRule("wesp.fs.credential_store_query",
                "WESP 凭据存储元数据查询", (
                    "fs_query_file_information", "fs_query_directory_information",
                    "fs_query_open_file"), "medium",
                "查询凭据存储文件或目录的文件信息/打开句柄",
                ("T1003.002",), "alert", _fs_credential_query),
    DefenseRule("wesp.fs.fsctl_from_user_writable",
                "WESP 用户可写目录进程发起敏感 FSCTL", ("fs_fsctl_file",), "high",
                "位于用户可写目录的进程对系统/启动目录文件发起文件系统控制操作",
                ("T1562",), "alert", _fs_fsctl_user_writable_caller),
    DefenseRule("wesp.fs.extended_attribute_user_writable",
                "WESP 用户可写目录可执行文件写入扩展属性", ("fs_set_ea",), "medium",
                "在临时/启动目录中的可执行文件或脚本上设置扩展属性",
                ("T1036",), "alert", _fs_set_ea_user_writable),
    # Registry credential stores and hive export
    DefenseRule("wesp.reg.credential_hive_access",
                "WESP 凭据注册表配置单元访问", (
                    "reg_open_key", "reg_query_key", "reg_query_value",
                    "reg_enum_key", "reg_enum_value"), "high",
                "访问 SAM/SECURITY/LSA Secrets 等凭据相关注册表配置单元",
                ("T1003.002", "T1003.004"), "alert", _reg_credential_access),
    DefenseRule("wesp.reg.hive_save",
                "WESP 敏感配置单元导出", ("reg_save_key",), "high",
                "保存/导出 SAM、SECURITY 或 LSA 等敏感注册表配置单元",
                ("T1003.002", "T1112"), "alert", _reg_hive_save),
    DefenseRule("wesp.reg.uac_bypass_hijack",
                "WESP UAC 绕过注册表劫持", REG_WRITE_EVENTS, "critical",
                "写入 ms-settings/mscfile/exefile 的 shell\\open\\command 以绕过 UAC",
                ("T1546.015", "T1548.002"), "block_candidate", _reg_uac_bypass),
    DefenseRule("wesp.reg.com_hijack",
                "WESP 用户级 COM 劫持", REG_WRITE_EVENTS, "high",
                "写入 HKCU Classes\\CLSID 的 InprocServer32/LocalServer32/TreatAs 劫持 COM",
                ("T1546.015",), "alert", _reg_com_hijack),
    DefenseRule("wesp.reg.shell_extension_hijack",
                "WESP Shell 扩展/上下文菜单持久化", REG_WRITE_EVENTS, "medium",
                "写入 Shell 扩展处理器、覆盖图标或 BHO 等资源管理器扩展注册项",
                ("T1546.001", "T1547"), "alert", _reg_shell_extension_hijack),
    DefenseRule("wesp.reg.winsock_tamper",
                "WESP WinSock 目录篡改", REG_WRITE_EVENTS, "high",
                "修改 WinSock2 Protocol_Catalog9/NameSpace_Catalog5 或 WinSock Parameters，可能用于网络劫持",
                ("T1112", "T1557"), "alert", _reg_winsock_tamper),
    DefenseRule("wesp.reg.policy_restriction",
                "WESP 系统策略限制/禁用安全工具入口", REG_WRITE_EVENTS, "high",
                "写入 Policies\\System 的 DisableTaskMgr/DisableRegistryTools/DisableCMD/EnableLUA 等值",
                ("T1562.001", "T1112"), "alert", _reg_policy_restriction),
    # Volume operations
    DefenseRule("wesp.volume.fsctl_dangerous",
                "WESP 危险卷 FSCTL", ("volume_fsctl",), "high",
                "对卷执行锁定、卸载或扩展 DASD IO 等高风险控制操作",
                ("T1562.001", "T1485"), "alert", _volume_fsctl_dangerous),
)

RULES_BY_EVENT: dict[str, tuple[DefenseRule, ...]] = {}
for _rule in RULES:
    for _event_name in _rule.events:
        RULES_BY_EVENT[_event_name] = (*RULES_BY_EVENT.get(_event_name, ()), _rule)


def evaluate_event(event: dict[str, Any], *, rules: tuple[DefenseRule, ...] = RULES
                   ) -> list[dict[str, Any]]:
    """Evaluate a decoded WESP event and return all matching rules sorted by severity."""
    name = str(event.get("event") or "")
    if rules is RULES:
        candidates = RULES_BY_EVENT.get(name, ())
    else:
        candidates = tuple(rule for rule in rules if name in rule.events)
    matches: list[dict[str, Any]] = []
    for rule in candidates:
        match = rule.evaluate(event)
        if match is not None:
            matches.append(match)
    matches.sort(key=lambda row: (-SEVERITY_RANK.get(row["severity"], 0), row["id"]))
    return matches


def primary_match(event: dict[str, Any]) -> dict[str, Any] | None:
    matches = evaluate_event(event)
    return matches[0] if matches else None


def catalog_summary() -> dict[str, Any]:
    all_events = set(EVENT_TYPES.values())
    events_covered = sorted({name for rule in RULES for name in rule.events})
    telemetry_only = sorted(all_events - set(events_covered) - TELEMETRY_ONLY_EVENTS)
    return {
        "rule_count": len(RULES),
        "events_total": len(all_events),
        "events_covered": events_covered,
        "telemetry_only": sorted(TELEMETRY_ONLY_EVENTS),
        "unclassified_events": telemetry_only,
        "by_severity": {level: sum(1 for rule in RULES if rule.severity == level)
                        for level in ("critical", "high", "medium", "low", "info")},
        "block_candidates": [rule.id for rule in RULES if rule.action_hint == "block_candidate"],
    }


# ---------------------------------------------------------------------------
# Opt-in native WESP blocking rules (compiled by worker.py when active_block=True)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class NativeBlockRule:
    id: str
    event_type: int
    property_id: int
    pattern: str
    reason: int = BLOCK_REASON_VIRUS_INFECTED
    case_sensitive: bool = False
    order_group: int = 50
    description: str = ""


NATIVE_BLOCK_RULES: tuple[NativeBlockRule, ...] = (
    NativeBlockRule("native.process.vss_shadow_delete", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"],
                    "*vssadmin*delete*shadows*",
                    description="阻止删除卷影副本的 vssadmin 命令"),
    NativeBlockRule("native.process.wmic_shadow_delete", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"],
                    "*wmic*shadowcopy*delete*",
                    description="阻止通过 WMI 删除卷影副本"),
    NativeBlockRule("native.process.wbadmin_catalog_delete", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"],
                    "*wbadmin*delete*catalog*",
                    description="阻止删除备份编录"),
    NativeBlockRule("native.process.bcdedit_recovery_disable", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"],
                    "*bcdedit*recoveryenabled*no*",
                    description="阻止关闭恢复环境"),
    NativeBlockRule("native.process.wevtutil_clear_log", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*wevtutil*cl*",
                    reason=BLOCK_REASON_ACCESS_DENIED,
                    description="阻止清空事件日志（可能影响管理员排障，默认关闭）"),
    NativeBlockRule("native.process.firewall_disable", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"],
                    "*netsh*advfirewall*set*state*off*",
                    reason=BLOCK_REASON_ACCESS_DENIED,
                    description="阻止关闭 Windows 防火墙（可能影响管理员操作，默认关闭）"),
    NativeBlockRule("native.process.fsutil_usn_delete", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"],
                    "*fsutil*usn*deletejournal*",
                    description="阻止删除 USN 变更日志（常见反取证/破坏日志）"),
    NativeBlockRule("native.process.bcdedit_bootstatuspolicy", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"],
                    "*bcdedit*bootstatuspolicy*ignoreallfailures*",
                    description="阻止忽略启动失败以隐藏启动故障"),
    NativeBlockRule("native.process.procdump_lsass", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*procdump*lsass*",
                    description="阻止 Procdump 转储 LSASS 内存"),
    NativeBlockRule("native.process.comsvcs_minidump", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*comsvcs*minidump*",
                    description="阻止 comsvcs.dll MiniDump 转储 LSASS"),
    NativeBlockRule("native.process.minidumper_lsass", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*minidumper*lsass*",
                    description="阻止 minidumper 等白名单转储工具读取 LSASS"),
    NativeBlockRule("native.process.minidump64_lsass", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*minidump64*lsass*",
                    description="阻止 minidump64 转储 LSASS"),
    NativeBlockRule("native.process.createdump_lsass", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*createdump*lsass*",
                    description="阻止 .NET createdump 转储 LSASS"),
    NativeBlockRule("native.process.sqldumper_lsass", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*sqldumper*lsass*",
                    description="阻止 sqldumper 转储 LSASS"),
    NativeBlockRule("native.process.reg_save_hive", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*reg*save*hklm*",
                    description="阻止 reg save 导出 HKLM 配置单元（SAM/SYSTEM/SECURITY）"),
    NativeBlockRule("native.process.certutil_download", PROCESS_CREATE,
                    PROCESS_PROPERTY_IDS["command_line"], "*certutil*urlcache*http*",
                    description="阻止 certutil 从 HTTP(S) 下载文件"),
)


def native_block_rules_for(event_type: int) -> list[NativeBlockRule]:
    return [rule for rule in NATIVE_BLOCK_RULES if rule.event_type == event_type]


def event_name_of(code: int) -> str:
    return EVENT_TYPES.get(int(code), str(code))


def code_of(name: str) -> int:
    return EVENT_TYPE_BY_NAME[name]