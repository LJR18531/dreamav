"""隐藏执行 PowerShell 的“智能判断”层（v2）。

背景
----
系统加固/命令行规则里，``powershell -w hidden`` 单条命中误报很高：企业运维、
软件安装器、IDE、计划任务都会用隐藏窗口执行 PowerShell。长期误报治理经验
指出：靠用户逐个反馈误报无法收敛，应该用
**父进程信誉 + 操作进程签名 + 命令安全性 + 目标敏感性** 综合打分，低于阈值
时放行，而不是“一条规则一律告警”。

v2 在 v1 的加减分框架上补了四类证据：

1. **真实文件身份优先**：Guard 传入 ``trust.evaluate`` 的结果；签名无效、系统目录
   冒牌或位于用户可写目录的 powershell 直接 +4，不再能靠伪造路径字串降分。
   父进程同样先看签名/路径；名称信任只作为没有路径信息时的弱降权。
2. **参数归一化**：识别 PowerShell 参数缩写（``-e/-ec/-enc``、``-w/-win/-windowstyle``）
   与 ``-w h`` 等隐藏窗口写法；反引号/^ 拼接的混淆词先归一化再匹配，避免简单
   绕字。
3. **命令语义**：只读 cmdlet 白名单必须覆盖整条管道（任一段不是只读、出现链式
   分号/换行/子表达式都不再降分）；删除系统目录、卷影、凭据转储、关闭 Defender、
   写敏感注册表等是硬告警证据，不能靠父进程降分洗白。
4. **目标敏感性**：按语句解析注册表路径，只有同一语句出现写操作且落到 Run/Winlogon/
   LSA/Defender/IFEO 等敏感键才加分；单纯读取 Run 键不按持久化处理。

本模块只处理 ``cmd.ps_hidden`` 的智能降误报，不执行命令、不联网、不落盘。
默认通过 ``guard.smart_hidden=true`` 启用；关闭后恢复“命中即告警”的旧行为。
"""
from __future__ import annotations

import ntpath
import os
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .. import rust_core as _rust_core

__all__ = [
    "ENCODED_SWITCH_PATTERN",
    "HIDDEN_POWERSHELL_PATTERN",
    "SmartDecision",
    "is_hidden_powershell",
    "judge_hidden_powershell",
    "risk_factor_hits",
    "smartguard_status",
]

# PowerShell 参数允许无歧义前缀；实测 5.1 接受 -w/-wi/-win/-wind/-windo/-window/
# -windowst/-WindowStyle 搭配 Hidden 或 h。这里只识别隐藏窗口值，普通 -WindowStyle
# Normal / Maximized 不会命中。
HIDDEN_POWERSHELL_PATTERN = (
    r"(?<![A-Za-z0-9_])(?:(?:powershell|pwsh)(?:\.exe)?|ps\.exe)\b[^\n]*?\s"
    r"-(?:windowstyle|windowstyl|windowsty|windowst|windows|window|windo|"
    r"wind|win|wi|w)\s+"
    r"[\"']?(?:hidden|hidde|hidd|hid|hi|h)[\"']?(?=\s|$)"
)
_HIDDEN_PS_RE = re.compile(HIDDEN_POWERSHELL_PATTERN, re.IGNORECASE)

# Windows PowerShell / pwsh 对 -EncodedCommand、-EncodedArguments 接受无歧义前缀。
# 覆盖 e/en/enc/encodedc/encodedco... 等全部前缀，同时允许参数被引号/逗号包裹
# （例如 Start-Process ... -ArgumentList '-EncodedCommand',<base64>）。
def _switch_prefixes(word: str) -> tuple[str, ...]:
    return tuple(word[:i] for i in range(1, len(word) + 1))


_ENCODED_SWITCH_WORDS = sorted(set(
    _switch_prefixes("encoded") + _switch_prefixes("encodedcommand")
    + _switch_prefixes("encodedarguments") + ("ec",)
), key=len, reverse=True)
ENCODED_SWITCH_PATTERN = r"-(?:" + "|".join(_ENCODED_SWITCH_WORDS) + r")\b"

THRESHOLD = 4
MAX_SCORE = 10

# 常见、可解释的运维父进程。这里只决定“降多少”，不做白名单：
# 即使父进程是 explorer，命令里带下载/编码仍会告警。
_TRUSTED_PARENTS = frozenset({
    "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe",
    "conhost.exe", "code.exe", "devenv.exe", "msiexec.exe", "services.exe",
    "taskhostw.exe", "wininit.exe", "userinit.exe", "sihost.exe",
})
_HIGH_RISK_PARENTS = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "mspub.exe", "visio.exe", "onenote.exe", "eqnedt32.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe",
    "dllhost.exe", "wsmprovhost.exe", "installutil.exe", "regasm.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
    "acrord32.exe", "acrobat.exe", "foxitreader.exe",
})
# 这些签名系统父进程通常代表安装器/计划任务/服务上下文。
_SERVICE_INSTALLER_PARENTS = frozenset({
    "msiexec.exe", "taskhostw.exe", "services.exe", "sihost.exe",
    "wininit.exe", "userinit.exe", "trustedinstaller.exe",
})

_SAFE_READONLY_CMDLETS = frozenset({
    "get-childitem", "gci", "ls", "dir",
    "get-item", "gi",
    "get-content", "gc", "type", "cat",
    "get-process", "gps", "ps",
    "get-service", "gsv",
    "get-winevent", "get-eventlog", "get-event",
    "get-itemproperty", "gp", "get-itempropertyvalue",
    "get-ciminstance", "get-wmiobject", "get-computerinfo",
    "get-date", "get-location", "gl", "pwd",
    "get-command", "get-help", "help", "get-member", "gm", "get-module", "get-job",
    "select-string", "sls",
    "test-path",
    "select-object", "select", "where-object", "where", "?",
    "sort-object", "sort", "measure-object", "measure",
    "format-table", "ft", "format-list", "fl", "format-wide",
    "out-string", "convertto-json", "convertto-csv", "convertto-xml",
    "write-output", "write", "echo", "write-host",
    "start-sleep", "sleep",
    "resolve-path", "join-path", "split-path",
})

# (id, pattern, weight, hard_alert, reason)
# 模式文本只保留一份定义：优先由 Rust smartguard 引擎编译并匹配；含前瞻/后顾
# 等 Rust regex 不支持的少量规则按原顺序由 Python 补评（Rust 不可用时全量回退）。
_RISK_FACTOR_SPECS: tuple[tuple[str, str, int, bool, str], ...] = (
    ("encoded",
     r"(?:^|[\s'\"])" + ENCODED_SWITCH_PATTERN + r"(?=[\s'\",:]|$)",
     5, True, "PowerShell 编码命令参数（-e/-enc/-EncodedCommand）"),
    ("download",
     r"downloadstring(?:async)?|downloadfile(?:async)?|downloaddata(?:async)?|"
     r"invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|net\.webclient|"
     r"system\.net\.webclient|start-bitstransfer|httpclient|"
     r"\bbitsadmin(?:\.exe)?\b|\bcertutil(?:\.exe)?\b[^\n]*-urlcache\b|"
     r"\b(?:curl|wget)(?:\.exe)?\b[^\n]*(?:https?://|-uri\b)",
     4, True, "PowerShell 下载原语"),
    ("iex",
     r"(?<![\w./\\-])iex\b(?![\w.-])|invoke-expression|\binvoke-command\b|"
     r"\[(?:scriptblock|system\.management\.automation\.scriptblock)\]"
     r"\s*::\s*create\b",
     4, True, "IEX/Invoke-Expression 等动态执行"),
    ("frombase64",
     r"frombase64string|frombase64transform|"
     r"getstring\s*\(\s*\[(?:system\.)?convert\]::frombase64",
     4, True, "Base64 解码后执行"),
    ("obfuscated_escapes",
     r"(?:[a-z0-9_][`^]){2,}[a-z0-9_]",
     4, True, "命令关键字用大量反引号/^ 拆分混淆"),
    ("string_obfuscation",
     r"(?:^|\s)-bxor\b|\[(?:system\.)?char\[\]\]|"
     r"\[(?:system\.)?char\]\s*0x",
     4, True, "字符编码/异或构造字符串（常见免杀）"),
    ("tamper_protection",
     r"set-mppreference\b[^\n]*(?:-disable|-exclusion)|"
     r"(?:add|remove)-mppreference\b[^\n]*(?:exclusion|preference)|"
     r"mpcmdrun(?:\.exe)?\b[^\n]*-removedefinitions\b|"
     r"\b(?:sc|net)(?:\.exe)?\s+stop\s+windefend\b|"
     r"stop-service\b[^\n]*windefend\b|"
     r"netsh(?:\.exe)?\b[^\n]*advfirewall[^\n]*state\s+off\b|"
     r"set-netfirewallprofile\b[^\n]*-enabled\s+(?:\$?false|0)\b|"
     r"wevtutil(?:\.exe)?\b[^\n]*(?:\bcl\b|clear-log)|"
     r"clear-eventlog\b|auditpol(?:\.exe)?\b[^\n]*\/clear\b|"
     r"disableantispyware|disablerealtimemonitoring",
     5, True, "关闭/削弱 Defender、防火墙或清理安全日志"),
    ("destructive_system",
     r"(?:^|[\s;&|])format(?:\.com)?\s+[a-z]:|"
     r"\bvssadmin(?:\.exe)?\b[^\n]*delete\s+shadows\b|"
     r"\bwbadmin(?:\.exe)?\b[^\n]*delete\b|"
     r"\bbcdedit(?:\.exe)?\b[^\n]*(?:/set|/delete)\b|"
     r"\bcipher(?:\.exe)?\b[^\n]*\s/w\b|"
     r"\bfsutil(?:\.exe)?\b[^\n]*usn\b[^\n]*deletejournal\b|"
     r"\bdiskpart(?:\.exe)?\b[^\n]*\bclean\b|"
     r"\b(?:clear-disk|format-volume|remove-partition)\b",
     5, True, "格式化/擦除磁盘、删除卷影或破坏启动配置"),
    ("destructive_recursive",
     r"\b(?:remove-item|ri|rm|rmdir|rd|del|erase)(?:\.exe)?\b"
     r"(?=[^\n;|]*(?:-recurse\b|/s\b))"
     r"(?=[^\n;|]*(?:[a-z]:\\?(?=[\"'\s]|$)|"
     r"[a-z]:\\(?:windows|system32|program files|programdata|users)"
     r"(?=\\|[\"'\s]|$)|"
     r"\$env:(?:systemroot|windir|programfiles|programdata|userprofile)\b|"
     r"hk(?:lm|cu|cr|u|cc):\\))[^\n;|]*",
     4, True, "递归删除盘符/系统/用户根目录等大范围路径"),
    ("credential_access",
     r"\bmimikatz\b|sekurlsa::|procdump(?:\.exe)?\b[^\n]*lsass\b|"
     r"comsvcs\.dll[^\n]*minidump|"
     r"\breg(?:\.exe)?\s+save\b[^\n]*hklm\\(?:sam|system|security)\b|"
     r"\bntdsutil\b",
     5, True, "凭据转储/注册表蜂巢导出"),
    ("persist",
     r"schtasks(?:\.exe)?\b[^\n]*\/create\b|"
     r"(?:register|new|set)-scheduledtask\b|"
     r"\b(?:sc|register-service)(?:\.exe)?\b[^\n]*\bcreate\b|"
     r"\bnew-service\b|"
     r"(?:copy-item|move-item|set-content|out-file|new-item|add-content)\b[^\n]*"
     r"(?:startup|start menu)[^\n]*[\\/][^\n]*\.(?:lnk|ps1|exe|bat|cmd|vbs|js|url)\b",
     4, True, "计划任务/服务/启动目录持久化"),
    ("registry_import",
     r"\breg(?:\.exe)?\s+(?:import|restore|load|unload)\b|"
     r"\bregedit(?:\.exe)?\b[^\n]*(?:\/s\b|-s\b)",
     4, True, "不透明/静默导入注册表文件"),
    ("bypass",
     r"(?:^|\s)-(?:exec(?:utionpolicy)?|ep|execution)\s+bypass\b|"
     r"(?:^|\s)-(?:nop|noprofile|noni|noninteractive)\b",
     1, False, "绕过执行策略/无配置文件参数"),
    ("start_process_user_path",
     r"\bstart-process\b[^\n]*(?:\\appdata\\|\\temp\\|\\users\\public\\|"
     r"\\downloads\\|\\desktop\\|\\documents\\|\\programdata\\|"
     r"\$env:(?:temp|tmp|appdata|localappdata|userprofile|public|programdata)\b)"
     r"[^\n]*\.(?:exe|scr|com|bat|cmd|ps1|vbs|js|hta)\b",
     2, False, "Start-Process 指向用户可写目录中的可执行文件/脚本"),
    ("user_script",
     r"-(?:f|fi|fil|file)\s+[\"']?(?:[^\n]*(?:\\temp\\|\\appdata\\|\\users\\public\\|"
     r"\\downloads\\|\\desktop\\|\\documents\\|\\programdata\\)|"
     r"\$env:(?:temp|tmp|appdata|localappdata|userprofile|public|programdata)\b|"
     r"\\\\[^\\\s]+\\)[^\n]*\.(?:ps1|bat|cmd|vbs|js|hta)\b",
     3, True, "执行用户可写目录/环境变量/UNC 路径里的脚本"),
    ("stdin_command",
     r"(?:^|[\s'\"])-(?:c|co|com|comm|comma|comman|command)\s+[\"']?-(?=[\s'\"]|$)",
     4, True, "-Command - 从标准输入读取并执行脚本"),
    ("dynamic_invocation",
     r"(?:^|[\s;|'\"])&\s*(?:[\"']?\$|[\"']?\(|&|\{|\[)|"
     r"\bstart-process\b[^\n]*\s\$[a-z_]\w*\b",
     4, True, "通过变量/表达式动态调用命令（call operator / 动态 Start-Process）"),
    ("user_path_invocation",
     r"(?:^|[;\r\n|'\"(\s])(?:&|\.|start-process\s+(?:-filepath\s+)?)\s*[\"']?"
     r"(?:(?:[a-z]:\\|\\)(?:users|programdata|temp|windows\\temp)\\?|"
     r"\\\\[^\\\s]+\\|\$env:(?:temp|tmp|appdata|localappdata|userprofile|public|programdata)\b|"
     r"%[a-z0-9_]+%)"
     r"[^\r\n;|]*\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|exe|com|scr|dll|msi)\b",
     4, True, "直接调用用户可写目录/UNC/环境变量中的脚本或可执行文件"),
    ("critical_process_termination",
     r"\b(?:stop-process|taskkill|kill|terminate|pskill)(?:\.exe)?\b[^\n]*"
     r"(?:lsass|csrss|winlogon|services|smss|wininit|svchost|msmpeng|windefend)\b",
     4, True, "终止 LSASS/CSRSS/Winlogon/Defender 等关键进程"),
    ("remote_script",
     r"https?://|\\\\[a-z0-9_.-]+\\",
     2, False, "命令行包含远程 URL/UNC 路径"),
    ("state_change",
     r"(?<![\w-])(?:set|new|remove|stop|restart|start|disable|enable|clear|"
     r"rename|copy|move|install|uninstall|register|unregister)-"
     r"(?:itemproperty|item|service|process|content|scheduledtask|"
     r"mp\w+|netfirewallrule|localuser)\b|"
     r"\bstart-process\b|\breg(?:\.exe)?\s+(?:add|delete)\b|"
     r"\bschtasks(?:\.exe)?\b[^\n]*\/create\b|"
     r"\bsc(?:\.exe)?\s+create\b|\bnet(?:\.exe)?\s+user\b",
     2, False, "对系统/进程/文件做写入或服务变更"),
)

_SAFE_ALLOWED_FACTORS = frozenset({"encoded", "bypass"})
_RAW_TARGET_FACTORS = frozenset({"obfuscated_escapes"})

_SMARTGUARD_LOCK = threading.RLock()
_SMARTGUARD_STATE = "unloaded"  # unloaded | ready | disabled
_SMARTGUARD_UNSUPPORTED: tuple[int, ...] = ()
_SMARTGUARD_PY_RULES: tuple[tuple[int, re.Pattern[str]], ...] = ()
_SMARTGUARD_INFO: dict[str, Any] = {}
_PY_RISK_RE: tuple[re.Pattern[str], ...] | None = None


def _smartguard_disable() -> None:
    global _SMARTGUARD_STATE, _SMARTGUARD_UNSUPPORTED, _SMARTGUARD_PY_RULES
    with _SMARTGUARD_LOCK:
        _SMARTGUARD_STATE = "disabled"
        _SMARTGUARD_UNSUPPORTED = ()
        _SMARTGUARD_PY_RULES = ()


def _smartguard_ensure() -> bool:
    global _SMARTGUARD_STATE, _SMARTGUARD_UNSUPPORTED, _SMARTGUARD_PY_RULES
    global _SMARTGUARD_INFO
    state = _SMARTGUARD_STATE
    if state == "ready":
        return True
    if state == "disabled":
        return False
    with _SMARTGUARD_LOCK:
        if _SMARTGUARD_STATE == "ready":
            return True
        if _SMARTGUARD_STATE == "disabled":
            return False
        try:
            if not _rust_core.available() or not _rust_core.smartguard_available():
                _SMARTGUARD_STATE = "disabled"
                return False
            payload = [
                {
                    "index": index,
                    "id": spec[0],
                    "pattern": spec[1],
                    "target": "raw" if spec[0] in _RAW_TARGET_FACTORS else "normalized",
                    "skip_when_safe": spec[0] not in _SAFE_ALLOWED_FACTORS,
                }
                for index, spec in enumerate(_RISK_FACTOR_SPECS)
            ]
            result = _rust_core.call("smartguard.load", rules=payload)
            if not isinstance(result, dict) or not result.get("engine"):
                _SMARTGUARD_STATE = "disabled"
                return False
            py_rules: list[tuple[int, re.Pattern[str]]] = []
            for item in result.get("unsupported") or []:
                try:
                    index = int(item.get("index"))
                except (AttributeError, TypeError, ValueError):
                    continue
                if (0 <= index < len(_RISK_FACTOR_SPECS)
                        and item.get("id") == _RISK_FACTOR_SPECS[index][0]):
                    spec = _RISK_FACTOR_SPECS[index]
                    py_rules.append((index, re.compile(spec[1], re.IGNORECASE | re.DOTALL)))
            py_rules.sort(key=lambda entry: entry[0])
            _SMARTGUARD_UNSUPPORTED = tuple(index for index, _ in py_rules)
            _SMARTGUARD_PY_RULES = tuple(py_rules)
            _SMARTGUARD_INFO = dict(result)
            _SMARTGUARD_STATE = "ready"
            return True
        except Exception:  # noqa: BLE001 - Rust 引擎不可用时静默回退 Python
            _SMARTGUARD_STATE = "disabled"
            _SMARTGUARD_UNSUPPORTED = ()
            _SMARTGUARD_PY_RULES = ()
            return False


def smartguard_status() -> dict[str, Any]:
    """隐藏 PowerShell 风险因子匹配引擎状态（rust/python 回退与闭源规则包计数）。"""
    ready = _smartguard_ensure()
    return {
        "backend": "rust" if ready else "python",
        "state": _SMARTGUARD_STATE,
        "rule_count": len(_RISK_FACTOR_SPECS),
        "supported": int(_SMARTGUARD_INFO.get("supported") or 0) if ready else 0,
        "unsupported": ([_RISK_FACTOR_SPECS[index][0] for index in _SMARTGUARD_UNSUPPORTED]
                        if ready else []),
        "private_configured": bool(_SMARTGUARD_INFO.get("private_configured")) if ready else False,
        "private_rules": int(_SMARTGUARD_INFO.get("private_rules") or 0) if ready else 0,
    }


def _python_risk_re() -> tuple[re.Pattern[str], ...]:
    global _PY_RISK_RE
    with _SMARTGUARD_LOCK:
        if _PY_RISK_RE is None:
            _PY_RISK_RE = tuple(
                re.compile(spec[1], re.IGNORECASE | re.DOTALL)
                for spec in _RISK_FACTOR_SPECS
            )
        return _PY_RISK_RE


def _python_risk_hits(normalized: str, raw: str, kind: str) -> list[tuple[str, int, bool, str]]:
    patterns = _python_risk_re()
    hits: list[tuple[str, int, bool, str]] = []
    for index, (factor_id, _pattern, weight, hard, reason) in enumerate(_RISK_FACTOR_SPECS):
        if kind == "safe" and factor_id not in _SAFE_ALLOWED_FACTORS:
            continue
        target = raw if factor_id in _RAW_TARGET_FACTORS else normalized
        if patterns[index].search(target):
            hits.append((factor_id, weight, hard, reason))
    return hits


def _rust_risk_hits(
    normalized: str, raw: str, kind: str
) -> list[tuple[str, int, bool, str]] | None:
    if not _smartguard_ensure():
        return None
    safe = kind == "safe"
    try:
        result = _rust_core.call("smartguard.scan", normalized=normalized, raw=raw, safe=safe)
    except Exception:  # noqa: BLE001 - 运行期失败降级到 Python 全量匹配
        _smartguard_disable()
        return None
    if not isinstance(result, dict):
        _smartguard_disable()
        return None
    if not isinstance(result.get("public_hits"), list) or not isinstance(result.get("private_hits", []), list):
        return None
    matched: set[int] = set()
    for item in result["public_hits"]:
        index = item.get("index") if isinstance(item, dict) else None
        if (type(index) is not int or not 0 <= index < len(_RISK_FACTOR_SPECS)
                or item.get("id") != _RISK_FACTOR_SPECS[index][0]
                or (safe and item["id"] not in _SAFE_ALLOWED_FACTORS)):
            return None
        matched.add(index)
    # 含前瞻/后顾等 Rust regex 不支持的少量规则由 Python 按原顺序补评。
    for index, pattern in _SMARTGUARD_PY_RULES:
        factor_id = _RISK_FACTOR_SPECS[index][0]
        if safe and factor_id not in _SAFE_ALLOWED_FACTORS:
            continue
        target = raw if factor_id in _RAW_TARGET_FACTORS else normalized
        if pattern.search(target):
            matched.add(index)
    hits: list[tuple[str, int, bool, str]] = []
    for index in sorted(matched):
        factor_id, _pattern, weight, hard, reason = _RISK_FACTOR_SPECS[index]
        hits.append((factor_id, weight, hard, reason))
    seen = {item[0] for item in hits}
    for item in result.get("private_hits") or []:
        if not isinstance(item, dict):
            continue
        factor_id = str(item.get("id") or "")
        if not factor_id or factor_id in seen:
            continue
        try:
            weight = int(item.get("weight"))
        except (TypeError, ValueError):
            continue
        if weight <= 0:
            continue
        hard = bool(item.get("hard"))
        reason = str(item.get("reason") or factor_id)
        seen.add(factor_id)
        hits.append((factor_id, weight, hard, reason))
    return hits


def risk_factor_hits(normalized: str, raw: str, kind: str) -> list[tuple[str, int, bool, str]]:
    """返回命中的风险因子（公共基线 + 本地闭源规则包），保持告警顺序。

    Rust 引擎不可用或运行期异常时回退到纯 Python 公共规则；本地闭源规则包
    只在 Rust 原生引擎内存在并参与匹配。
    """
    hits = _rust_risk_hits(normalized, raw, kind)
    if hits is None:
        hits = _python_risk_hits(normalized, raw, kind)
    return hits

_SENSITIVE_REG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\\currentversion\\run(?:once|services)?(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\currentversion\\policies\\explorer\\run(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\winlogon(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\(?:currentcontrolset|controlset\d{3})\\control\\lsa(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\control\\lsa(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\securityproviders(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\microsoft\\windows defender(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\image file execution options(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\currentversion\\windows(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\active setup\\installed components(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\currentversion\\policies\\system(?:\\|$)", re.IGNORECASE),
    re.compile(r"\\currentversion\\explorer\\(?:user )?shell folders(?:\\|$)", re.IGNORECASE),
)

_REG_PATH_RE = re.compile(
    r"(?:registry::)?(?:hklm|hkcu|hkcr|hku|hkcc|hkey_local_machine|"
    r"hkey_current_user|hkey_classes_root|hkey_users|hkey_current_config)"
    r"(?::|\\)[^\s\"'`;|,)]*", re.IGNORECASE)
_REG_QUOTED_PATH_RE = re.compile(
    r"([\"'])((?:registry::)?(?:hklm|hkcu|hkcr|hku|hkcc|hkey_local_machine|"
    r"hkey_current_user|hkey_classes_root|hkey_users|hkey_current_config)"
    r"(?::|\\)[^\"']+)\1", re.IGNORECASE)
_REG_WRITE_RE = re.compile(
    r"(?:(?<![\w-])(?:reg(?:\.exe)?\s+(?:add|delete|import|restore|load|unload)\b|"
    r"(?:set|new|remove|rename|clear|copy|move)-item(?:property)?\b)|"
    r"\.(?:setvalue|deletevalue|createvalue|createsubkey|deletesubkey(?:tree)?|delete)\s*\()",
    re.IGNORECASE)
# 相对路径调用当前目录脚本/程序（如 `& .\build.ps1`、`Start-Process .\a.exe`）。
# 该类调用既可能是正常构建脚本（WorkBuddy 等已签名应用的构建任务），也可能是
# 攻击者把当前目录切到投放目录后执行相对路径载荷；是否硬告警取决于父进程上下文。
_RELATIVE_LOCAL_CALL_RE = re.compile(
    r"(?:^|[;\r\n|'\"(\s])(?:&|\.)\s*[\"']?\.[\\/][^\r\n;|]*"
    r"\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|exe|com|scr|dll|msi)\b|"
    r"\bstart-process\b[^\r\n;|]*\s[\"']?\.[\\/][^\r\n;|]*"
    r"\.(?:exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|dll|msi)\b",
    re.IGNORECASE)
@dataclass
class SmartDecision:
    allow: bool
    score: int
    verdict: str  # allow / alert
    reasons: list[str] = field(default_factory=list)
    factors: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allow": bool(self.allow),
            "score": int(self.score),
            "verdict": self.verdict,
            "reasons": self.reasons[:8],
            "factors": self.factors,
        }


@dataclass(frozen=True)
class _Trust:
    level: str = ""
    signature: str = ""
    publisher: str = ""
    reason: str = ""
    user_writable: bool = False
    impostor: bool = False

    @property
    def supplied(self) -> bool:
        return bool(self.level)

    def summary(self) -> dict[str, Any]:
        if not self.supplied:
            return {}
        return {
            "level": self.level,
            "signature": self.signature,
            "publisher": self.publisher,
            "reason": self.reason,
            "user_writable": bool(self.user_writable),
            "impostor": bool(self.impostor),
        }


def _trust_from(value: Any) -> _Trust:
    if value is None:
        return _Trust()
    if isinstance(value, Mapping):
        getter = value.get
    else:
        def getter(key: str, default: Any = None) -> Any:
            return getattr(value, key, default)
    level = str(getter("level", "") or "").strip().lower()
    return _Trust(
        level=level,
        signature=str(getter("signature", "") or "").lower(),
        publisher=str(getter("publisher", "") or ""),
        reason=str(getter("reason", "") or ""),
        user_writable=bool(getter("user_writable", False)),
        impostor=bool(getter("impostor", False)),
    )


def _norm_win(path: str) -> str:
    text = str(path or "").strip().strip("\"'")
    if not text:
        return ""
    return ntpath.normcase(ntpath.normpath(text))


def _norm_win_raw(path: str) -> str:
    text = str(path or "").strip().strip("\"'")
    if not text:
        return ""
    return ntpath.normpath(text)


def _system_root() -> str:
    return ntpath.normcase(ntpath.normpath(
        os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"))


def _program_roots() -> tuple[str, ...]:
    roots: list[str] = []
    for key, fallback in (("ProgramFiles", r"C:\Program Files"),
                          ("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        raw = os.environ.get(key) or fallback
        roots.append(ntpath.normcase(ntpath.normpath(raw)))
    return tuple(dict.fromkeys(roots))


def _canonical_powershell_paths() -> frozenset[str]:
    root = _system_root()
    candidates = {
        root + r"\system32\windowspowershell\v1.0\powershell.exe",
        root + r"\syswow64\windowspowershell\v1.0\powershell.exe",
    }
    for prog in _program_roots():
        candidates.add(prog + r"\powershell\7\pwsh.exe")
        candidates.add(prog + r"\powershell\7-preview\pwsh.exe")
    return frozenset(candidates)


def _canonical_system_parents() -> frozenset[str]:
    root = _system_root()
    return frozenset({
        root + r"\explorer.exe",
        root + r"\system32\cmd.exe",
        root + r"\system32\windowspowershell\v1.0\powershell.exe",
        root + r"\system32\conhost.exe",
        root + r"\system32\services.exe",
        root + r"\system32\taskhostw.exe",
        root + r"\system32\wininit.exe",
        root + r"\system32\userinit.exe",
        root + r"\system32\sihost.exe",
        root + r"\system32\msiexec.exe",
    })


def _is_user_writable(path: str) -> bool:
    text = _norm_win(path)
    if not text:
        return False
    markers = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\",
               "\\desktop\\", "\\documents\\", "\\programdata\\")
    return any(marker in text for marker in markers)


def _is_under_program_roots(path: str) -> bool:
    text = _norm_win(path)
    return bool(text) and any(text.startswith(root + "\\") for root in _program_roots())


def is_hidden_powershell(cmdline: str) -> bool:
    return bool(_HIDDEN_PS_RE.search(str(cmdline or "")))


def _split_cmdline(text: str) -> list[str]:
    """按 Windows 命令行习惯粗分 token；只为识别顶层 -Command/-File。"""
    tokens: list[str] = []
    buf: list[str] = []
    quote = ""
    i = 0
    raw = str(text or "")
    while i < len(raw):
        ch = raw[i]
        if quote:
            if ch == "\\" and i + 1 < len(raw) and raw[i + 1] == quote and quote == '"':
                buf.append(quote)
                i += 2
                continue
            if ch == quote:
                quote = ""
            else:
                buf.append(ch)
        elif ch in ("'", '"'):
            quote = ch
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _next_arg_span(raw: str, start: int) -> tuple[int, int, str] | None:
    """返回下一个命令行参数的 (start, end, 去外层引号文本)，保留内部引号。"""
    n = len(raw)
    i = start
    while i < n and raw[i].isspace():
        i += 1
    if i >= n:
        return None
    token_start = i
    quote = ""
    while i < n:
        ch = raw[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n and raw[i + 1] == '"':
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
        elif ch in ("'", '"'):
            quote = ch
            i += 1
        elif ch.isspace():
            break
        else:
            i += 1
    token = raw[token_start:i].strip("\"'")
    return token_start, i, token


def _command_body(cmdline: str) -> str:
    """取 -Command/-c 后的原始脚本文本；保留内部单双引号，遇到 -File 返回空。"""
    raw = str(cmdline or "")
    first = _next_arg_span(raw, 0)
    if first is None:
        return ""
    command_switch = re.compile(r"^-(?:c|co|com|comm|comma|comman|command)$", re.IGNORECASE)
    file_switch = re.compile(r"^-(?:f|fi|fil|file)$", re.IGNORECASE)
    pos = first[1]
    while True:
        item = _next_arg_span(raw, pos)
        if item is None:
            return ""
        _, end, token = item
        low = token.lower()
        if file_switch.match(low):
            return ""
        if command_switch.match(low):
            body = raw[end:].strip()
            if len(body) >= 2 and body[0] == body[-1] and body[0] in ("'", '"'):
                body = body[1:-1].strip()
            return body
        pos = end


def _deobfuscate(text: str) -> str:
    value = str(text or "")
    # PowerShell 反引号行续接、cmd 的 ^ 行续接会拆开关键字；先合并成空格，再处理
    # 字母之间插入的反引号/^。这样 `Set-MpPreference ` + 换行 + `-Disable...`
    # 之类的规则绕过不会漏掉。
    value = re.sub(r"`[ \t]*\r?\n", " ", value)
    value = re.sub(r"\^[ \t]*\r?\n", " ", value)
    for _ in range(4):
        updated = re.sub(r"(?<=[A-Za-z0-9_])[`^](?=[A-Za-z0-9_])", "", value)
        if updated == value:
            break
        value = updated
    return value


def _split_statements(command: str) -> list[str]:
    """按顶层语句分隔符切分（跳过引号内部），用于把注册表路径绑定到写操作。"""
    out: list[str] = []
    buf: list[str] = []
    quote = ""
    i = 0
    text = str(command or "")
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(text) and text[i + 1] == '"':
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch in (";", "|", "\r", "\n"):
            if ch == "|" and i + 1 < len(text) and text[i + 1] == "|":
                i += 1
            if buf:
                out.append("".join(buf))
                buf = []
        elif ch == "&" and i + 1 < len(text) and text[i + 1] == "&":
            if buf:
                out.append("".join(buf))
                buf = []
            i += 1
        else:
            buf.append(ch)
        i += 1
    if buf:
        out.append("".join(buf))
    return out


def _normalize_registry_path(raw: str) -> str:
    text = raw.strip().rstrip(".,:")
    low = text.lower()
    low = re.sub(r"^registry::", "", low)
    for long, short in (
        ("hkey_local_machine", "hklm"), ("hkey_current_user", "hkcu"),
        ("hkey_classes_root", "hkcr"), ("hkey_users", "hku"),
        ("hkey_current_config", "hkcc"),
    ):
        if low.startswith(long):
            low = short + low[len(long):]
            break
    low = low.replace(":", "\\")
    low = re.sub(r"\\+", r"\\", low)
    return low


def _registry_targets(command: str) -> list[dict[str, str]]:
    """提取语句级“写操作 + 注册表目标”，并标注敏感度。只读查询不命中。"""
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    last_paths: list[str] = []

    def paths_in(clause: str) -> list[str]:
        quoted_paths: list[str] = []
        masked = clause
        for match in _REG_QUOTED_PATH_RE.finditer(clause):
            quoted_paths.append(match.group(2).rstrip(".,:)"))
            # 用等长空白遮住带空格的引号路径，避免下面无引号正则只截到
            # "Windows" 或 "Image File" 等不完整前缀。
            masked = masked[:match.start()] + (" " * (match.end() - match.start())) + masked[match.end():]
        return quoted_paths + [
            match.group(0).rstrip(".,:)") for match in _REG_PATH_RE.finditer(masked)]

    for clause in _split_statements(command):
        # PowerShell 字符串拼接常被用来拆开敏感键名：
        # 'HKCU:\...\CurrentVersion\' + 'Run'；仅合并显式 `' + '` 字面量，
        # 不影响普通参数或带变量的表达式。
        for _ in range(4):
            joined = re.sub(r"(['\"])\s*\+\s*['\"]", "", clause)
            if joined == clause:
                break
            clause = joined
        write = _REG_WRITE_RE.search(clause)
        raw_paths = [path for path in paths_in(clause) if path]
        if raw_paths:
            last_paths = list(raw_paths)
        if not write:
            continue
        operation = write.group(0).strip()
        # 变量引用的注册表对象：$k = Get-Item 'HKCU:\\...\\Run'; $k.Del`ete()
        # 或 $k = 'HKCU:\\...\\Run'; Set-ItemProperty -Path $k ...。写语句里没有
        # 字面路径时沿用紧邻上一条语句里的注册表目标（只限 *-ItemProperty/
        # 注册表对象方法，避免把读 Run 后的普通 Remove-Item 文件误判为写注册表）。
        if not raw_paths and last_paths and (
                operation.startswith(".")
                or re.match(r"(?:set|new|remove|rename|clear|copy|move)-itemproperty\b",
                            operation, re.IGNORECASE)):
            raw_paths = list(last_paths)
        for raw in raw_paths:
            if not raw:
                continue
            normalized = _normalize_registry_path(raw)
            sensitive = any(pattern.search(normalized) for pattern in _SENSITIVE_REG_PATTERNS)
            key = (normalized, operation.lower())
            if key in seen:
                continue
            seen.add(key)
            found.append({
                "path": raw[:240],
                "operation": operation[:60],
                "sensitivity": "sensitive" if sensitive else "normal",
            })
            if len(found) >= 8:
                return found
    return found


def _body_kind(body: str) -> str:
    """返回 safe / mixed / unknown。

    - safe：整条命令只由只读 cmdlet 的简单管道组成，可降分；
    - mixed：开头看似只读、后面用语句分隔符链入非只读命令（借合法前缀掩护）；
      普通“只读查询 | 运维变更”管道不按 mixed 处理（由具体风险因子判断）；
    - unknown：其他/没有脚本文本。
    """
    if not body.strip():
        return "unknown"
    raw = body.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        raw = raw[1:-1].strip()
    blocked = any(token in raw for token in (
        "`", "$(", "@(", "${", "&", "{", "}", ">", "<"))
    has_chain = bool(re.search(r"[;\r\n]|&&|\|\|", raw))
    statements = [part.strip() for part in re.split(r"\r?\n|;|&&|\|\|", raw)
                  if part.strip()]
    segments: list[str] = []
    safe_flags: list[bool] = []
    for statement in statements:
        for part in statement.split("|"):
            segment = part.strip()
            if not segment:
                continue
            segments.append(segment)
            match = re.match(r"^[\"']?([A-Za-z?][A-Za-z0-9_-]*)\b", segment)
            verb = match.group(1).lower() if match else ""
            safe_flags.append(verb in _SAFE_READONLY_CMDLETS and not blocked)
    if not segments:
        return "unknown"
    if all(safe_flags) and not has_chain:
        return "safe"
    # 只有语句分隔符（; / 换行 / && / ||）后混入非只读命令才算“借合法前缀掩护”。
    # Get-Service X | Restart-Service 属于常见运维管道，不在此列。
    if has_chain and safe_flags and safe_flags[0] and not all(safe_flags):
        return "mixed"
    return "unknown"


def judge_hidden_powershell(
    exe: str,
    cmdline: str,
    *,
    parent_pid: int = 0,
    parent_name: str = "",
    parent_exe: str = "",
    process_trust: Any = None,
    parent_trust: Any = None,
) -> SmartDecision:
    """对“隐藏窗口执行 PowerShell”做综合评分（v2）。

    评分是可解释的加减分，不是黑盒概率：
    - 基础 3 分（隐藏窗口本身有嫌疑）；
    - 进程/父进程优先使用 Guard 的签名与路径信任结论；用户可写/冒牌/无签名
      进程 +4，签名非 Microsoft 的 powershell +2；
    - 已验证的系统父进程 -2、已签名父进程 -1；仅名称匹配且无路径时只弱降 -1；
    - Office/浏览器/脚本宿主父进程始终 +3，不能靠签名洗白；
    - 下载/编码/动态执行/凭据转储/删除卷影/关闭 Defender 等为硬证据，强制告警；
    - 整条 -Command 都是只读 cmdlet 时 -1；只读前缀后接副作用命令反而 +3；
    - 低于 4 且不含硬证据才放行；放行仍写审计事件。
    """
    exe_text = str(exe or "")
    cmd = str(cmdline or "")
    reasons: list[str] = []
    contributors: list[dict[str, Any]] = []
    factors: dict[str, Any] = {"base": 3, "parent": parent_name or "",
                               "parent_pid": int(parent_pid or 0),
                               "threshold": THRESHOLD}
    hard_factors: list[str] = []
    score = 3

    def add(delta: int, reason: str, factor_id: str | None = None,
            *, hard: bool = False) -> None:
        nonlocal score
        score += int(delta)
        contributors.append({"id": factor_id or "context", "delta": int(delta),
                             "reason": reason})
        reasons.append(reason)
        if factor_id is not None:
            factors.setdefault("matched_factors", []).append(factor_id)
        if hard and factor_id is not None and factor_id not in hard_factors:
            hard_factors.append(factor_id)

    # ---------------- 操作进程：文件身份优先于路径字符串
    proc_trust = _trust_from(process_trust)
    factors["process_trust"] = proc_trust.summary()
    trusted_path = _norm_win(exe_text) in _canonical_powershell_paths()
    factors["canonical_powershell_path"] = bool(trusted_path)
    proc_verified = (
        proc_trust.level in ("system", "publisher") and not proc_trust.impostor)
    # 签名已通过校验的发布者程序（例如用户级安装的 Microsoft pwsh、AppData
    # 下的已签名应用）不应仅因所在目录可由用户写入就当作冒牌；目录只对
    # 未验证/无签名/冒牌的进程作为风险证据。替换文件后签名会变，缓存按
    # (路径, 大小, mtime) 失效。
    proc_untrusted = bool(
        proc_trust.impostor
        or proc_trust.level == "untrusted"
        or (not proc_verified and (proc_trust.user_writable or not trusted_path))
    )
    if proc_untrusted:
        why = proc_trust.reason or ("位于用户可写目录" if proc_trust.user_writable else "签名无效/不可信")
        add(4, f"PowerShell 进程不可信：{why}", "untrusted_process")
    elif proc_trust.level == "system":
        add(-1, "PowerShell 是已验证的系统签名映像", "trusted_process_signature")
    elif proc_trust.level == "publisher":
        publisher = proc_trust.publisher or "未知发布者"
        if "microsoft" in publisher.lower() or trusted_path:
            add(-1, f"PowerShell 具有有效签名（{publisher}）", "trusted_process_signature")
        else:
            add(2, f"名为 PowerShell 的进程由非 Microsoft 主体签名（{publisher}）",
                "signed_non_microsoft_process")
    elif trusted_path:
        add(-1, "PowerShell 位于规范系统安装路径（未取得签名结论，按路径弱降权）",
            "canonical_powershell_path")
    else:
        add(4, "PowerShell 不在受信任系统/Program Files 路径（可能是复制/重命名的解释器）",
            "untrusted_process_path")

    # ---------------- 父进程：路径/签名优先，名称只作弱证据
    parent = ntpath.basename(str(parent_name or "").replace("/", "\\")).lower()
    parent_exe_text = str(parent_exe or "")
    parent_exe_base = ntpath.basename(parent_exe_text.replace("/", "\\")).lower()
    mismatch = bool(parent and parent_exe_base and parent != parent_exe_base)
    if mismatch:
        factors["parent_name_path_mismatch"] = True
        add(1, "父进程名称与可执行文件路径不一致（可能是 PID 复用/伪造父进程）",
            "parent_identity_mismatch")
        parent = parent or parent_exe_base
        parent_exe_base = ""
        parent_exe_text = ""
    elif not parent and parent_exe_base:
        parent = parent_exe_base
    p_trust = _trust_from(parent_trust)
    high_risk_parent = parent in _HIGH_RISK_PARENTS
    factors["parent_exe"] = parent_exe_text
    factors["parent_trust"] = p_trust.summary()
    parent_verified = (
        p_trust.level in ("system", "publisher") and not p_trust.impostor)
    parent_untrusted = bool(
        parent_exe_base and (
            p_trust.impostor or p_trust.level == "untrusted"
            or (not parent_verified and (
                p_trust.user_writable or _is_user_writable(parent_exe_text)))
        ))
    if high_risk_parent:
        add(3, f"父进程 {parent} 是 Office/浏览器/脚本宿主/代理执行器（漏洞利用链高发）",
            "high_risk_parent")
    if parent_untrusted:
        add(3, "父进程映像不可信或位于用户可写目录", "untrusted_parent")
    if parent_exe_text and not high_risk_parent and not parent_untrusted:
        if p_trust.level == "system":
            add(-2, f"父进程 {parent} 具有已验证的系统签名", "trusted_parent_signature")
        elif p_trust.level == "publisher":
            add(-1, f"父进程 {parent} 具有有效第三方签名", "trusted_parent_publisher")
        elif _norm_win(parent_exe_text) in _canonical_system_parents():
            add(-2, f"父进程 {parent} 位于规范系统路径", "canonical_parent_path")
        elif _is_under_program_roots(parent_exe_text) and parent in _TRUSTED_PARENTS:
            add(-1, f"父进程 {parent} 位于受保护 Program Files 路径", "parent_program_files")
        elif not p_trust.supplied and parent in _TRUSTED_PARENTS:
            add(-1, f"父进程名称 {parent} 属于常见运维场景（路径未验证，弱降权）",
                "parent_name_only")
    elif not parent_exe_text and parent and not high_risk_parent:
        if parent in _TRUSTED_PARENTS:
            add(-1, f"父进程名称 {parent} 属于常见运维场景（未验证路径，弱降权）",
                "parent_name_only")

    # ---------------- 命令归一化与风险证据
    normalized = _deobfuscate(cmd)
    factors["deobfuscated"] = normalized != cmd
    body = _command_body(cmd)
    kind = _body_kind(body)
    factors["command_body_kind"] = kind
    factors["safe_readonly_command"] = kind == "safe"
    for factor_id, weight, hard, reason in risk_factor_hits(normalized, cmd, kind):
        factors[factor_id] = True
        add(weight, f"{reason}（+{weight}）", factor_id, hard=hard)
    # 相对路径调用（`& .\x.ps1`、`Start-Process .\x.exe`）：只有已签名发布者
    # 父进程（在 Program Files 中且信任预热中）或已验证安装器/服务上下文
    # 才按正常构建/安装任务处理；explorer/cmd/脚本宿主等系统宿主不能借
    # “系统签名父进程”直接豁免，否则快捷方式切换工作目录即可绕过。
    if _RELATIVE_LOCAL_CALL_RE.search(normalized):
        factors["relative_local_execution"] = True
        parent_allows_relative = bool(
            parent_exe_text and not high_risk_parent and not parent_untrusted
            and (
                p_trust.level == "publisher"
                or (p_trust.level == "system" and parent in _SERVICE_INSTALLER_PARENTS)
                or (not p_trust.supplied and _is_under_program_roots(parent_exe_text))
            )
        )
        if parent_allows_relative:
            add(0, "隐藏 PowerShell 以相对路径调用本地脚本/程序（父进程为已签名发布者/安装器上下文）",
                "relative_local_execution")
        else:
            add(4, "隐藏 PowerShell 以相对路径调用当前目录脚本/程序（父进程上下文不足以信任）",
                "relative_local_execution", hard=True)
    # 注册表写入通常位于 -Command 的脚本文本内；若对整条宿主命令行切分，
    # 外层双引号会让内部的 `;`/`|` 被误认为引号内文本，导致变量删除/赋值链
    # （$k = Get-Item '...Run'; $k.Delete()）漏掉。
    targets = _registry_targets(_deobfuscate(body) if body else normalized)
    factors["registry_targets"] = targets
    if any(item["sensitivity"] == "sensitive" for item in targets):
        factors["sensitive_registry_write"] = True
        sample = next(item["path"] for item in targets if item["sensitivity"] == "sensitive")
        add(5, f"写入敏感注册表键（{sample[:120]}；Run/Winlogon/LSA/Defender 等）",
            "sensitive_registry_write", hard=True)

    if kind == "safe":
        add(-1, "整条 -Command 仅运行本地只读 cmdlet（无下载/编码/写入/持久化）",
            "safe_readonly_command")
    elif kind == "mixed":
        add(3, "只读命令前缀后拼接了非只读命令/脚本块（借正常命令掩护）",
            "mixed_readonly_prefix")

    # 已验证的安装器/计划任务/服务父进程执行用户目录脚本，是软件安装/更新的
    # 常见形态。仅当“user_script”是唯一硬证据、进程和父进程都可信时放宽；
    # 一旦同时出现编码/下载/持久化/敏感注册表等任何其他硬证据，仍强制告警。
    if (hard_factors == ["user_script"] and parent in _SERVICE_INSTALLER_PARENTS
            and not parent_untrusted and parent_exe_text
            and (p_trust.level in ("system", "publisher")
                 or _norm_win(parent_exe_text) in _canonical_system_parents())
            and not proc_trust.impostor and not proc_trust.user_writable
            and proc_trust.level != "untrusted"
            and (proc_trust.level in ("system", "publisher") or trusted_path)):
        hard_factors.remove("user_script")
        factors["installer_script_exception"] = True
        add(-1, f"父进程 {parent} 是已验证的安装器/计划任务/服务上下文，脚本位于临时/安装目录",
            "installer_script_context")

    score = max(0, min(MAX_SCORE, score))
    allow = score < THRESHOLD and not hard_factors
    factors["score"] = score
    factors["hard_factors"] = hard_factors
    factors["contributors"] = contributors
    if allow:
        return SmartDecision(True, score, "allow",
                             reasons + [f"综合评分 {score}/10 低于阈值 {THRESHOLD} 且无硬证据：按智能判断放行"],
                             factors)
    if hard_factors:
        detail = f"含硬证据 {', '.join(hard_factors[:4])}：强制保留告警"
    else:
        detail = f"综合评分 {score}/10 达到阈值 {THRESHOLD}：保留告警"
    return SmartDecision(False, score, "alert", reasons + [detail], factors)
