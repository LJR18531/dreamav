"""DreamAV 主程序内置 API 主动防御规则包（原创规则，不依赖合作加载器）。

规则文件采用 ``dreamav.rule.v1`` 条件树，直接匹配 ``normalize_api_call`` 产出的
``api_call`` 事件上下文（``api`` / ``subject`` / ``object``）。设计目标：

* **原生 API 全覆盖**：对原生 API Hook 的 37 个操作族（内存注入、进程创建、
  服务控制、注册表持久化、文件/启动盘、驱动装卸、网络下载/外联、模块侧加载、
  防御规避、令牌/凭据、命名管道）提供高置信度补充规则；
* **低误报**：破坏性操作以"非 Windows/Program Files 可信目录调用方"或
  "可疑载荷/路径"为前提；普通软件安装、系统更新、磁盘管理工具、
  正常浏览器/办公软件调用均不作为阻断目标；
* **主程序独享**：合作加载器仍为零内置规则，本规则包不进入合作方网关。

规则引擎复用 ``dreamav.partner.engine.match_condition``，规则元数据可经
``rulepack_summary()`` 查询；每条规则在导入时只做静态构造，测试统一调用
``dreamav.ipc.protocol.validate_rule`` 校验。
"""
from __future__ import annotations

from collections import Counter
import re
import threading
import time
from typing import Any

from ..command_context import command_evidence
from ..partner.engine import match_condition

API_RULEPACK_VERSION = "1.8.0"
API_RULEPACK_NAMESPACE = "dreamav.api"

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_RULES: list[dict[str, Any]] = []
_SEEN_IDS: set[str] = set()


# --------------------------------------------------------------------------- helpers
def _leaf(field: str, op: str, value: Any = True) -> dict[str, Any]:
    return {"field": field, "op": op, "value": value}


def _eq(field: str, value: Any) -> dict[str, Any]:
    return _leaf(field, "equals", value)


def _in(field: str, values: list[Any] | tuple[Any, ...]) -> dict[str, Any]:
    return _leaf(field, "in", list(values))


def _contains(field: str, value: str) -> dict[str, Any]:
    return _leaf(field, "icontains", value)


def _regex(field: str, pattern: str) -> dict[str, Any]:
    return _leaf(field, "regex", pattern)


def _path(field: str, pattern: str) -> dict[str, Any]:
    return _leaf(field, "path_match", pattern)


def _mask(field: str, bits: int) -> dict[str, Any]:
    return _leaf(field, "bitmask_any", bits)


def _gte(field: str, value: int | float) -> dict[str, Any]:
    return _leaf(field, "gte", value)


def _all(*nodes: dict[str, Any]) -> dict[str, Any]:
    return {"all": list(nodes)}


def _any(*nodes: dict[str, Any]) -> dict[str, Any]:
    return {"any": list(nodes)}


def _not(node: dict[str, Any]) -> dict[str, Any]:
    return {"not": node}


def _any_path(field: str, patterns: tuple[str, ...] | list[str]) -> dict[str, Any]:
    return _any(*[_path(field, pattern) for pattern in patterns])


def _any_contains(field: str, values: tuple[str, ...] | list[str]) -> dict[str, Any]:
    return _any(*[_contains(field, value) for value in values])


_SUSPICIOUS_CALLER_PATTERNS = (
    r"*\Temp\*",
    r"*\Users\Public\*",
    r"*\AppData\*",
    r"*\Downloads\*",
    r"*\Windows\Temp\*",
    r"*Recycle*\*",
)
# 不含 AppData 的高风险路径：用于更新器、按用户安装应用也会频繁触发的操作，
# 避免把 AppData\Local\Programs 下的正常应用误判为恶意。
_HIGH_RISK_CALLER_PATTERNS = (
    r"*\Temp\*",
    r"*\Users\Public\*",
    r"*\Downloads\*",
    r"*\Windows\Temp\*",
    r"*Recycle*\*",
)
_SUSPICIOUS_TARGET_PATTERNS = _HIGH_RISK_CALLER_PATTERNS
_SEVERE_CALLER_PATTERNS = (
    r"*\Users\Public\*",
    r"*Recycle*\*",
    r"*\Windows\Temp\*",
)
# 文件落地/启动项载荷中的可疑路径（不含 AppData，避免拦截按用户安装应用）。
_SUSPICIOUS_PAYLOAD_PATH_REGEX = r"(?i)(\\users\\public\\|\\downloads\\|\\temp\\)"
_WINDOWS_OWNED_PATTERNS = (
    r"*\Windows\*",
    r"*\Program Files\*",
    r"*\Program Files (x86)\*",
)
_SCRIPT_HOST_PATTERNS = (
    r"*\powershell.exe",
    r"*\pwsh.exe",
    r"*\cmd.exe",
    r"*\wscript.exe",
    r"*\cscript.exe",
    r"*\mshta.exe",
    r"*\rundll32.exe",
    r"*\regsvr32.exe",
    r"*\certutil.exe",
    r"*\bitsadmin.exe",
    r"*\installutil.exe",
    r"*\msbuild.exe",
    r"*\msiexec.exe",
)
_BROWSER_OFFICE_PATTERNS = (
    r"*\chrome.exe",
    r"*\msedge.exe",
    r"*\firefox.exe",
    r"*\iexplore.exe",
    r"*\winword.exe",
    r"*\excel.exe",
    r"*\powerpnt.exe",
    r"*\outlook.exe",
    r"*\acrord32.exe",
    r"*\acrobat.exe",
)
_SENSITIVE_CALLER = _any_path("subject.image", _SUSPICIOUS_CALLER_PATTERNS)
_HIGH_RISK_CALLER = _any_path("subject.image", _HIGH_RISK_CALLER_PATTERNS)
_SEVERE_CALLER = _any_path("subject.image", _SEVERE_CALLER_PATTERNS)
_KERNEL_OWNED_CALLER = _any_path("subject.image", _WINDOWS_OWNED_PATTERNS)
_SCRIPT_HOST_CALLER = _any_path("subject.image", _SCRIPT_HOST_PATTERNS)
_BROWSER_OFFICE_CALLER = _any_path("subject.image", _BROWSER_OFFICE_PATTERNS)
_DREAMAV_PATTERNS = (r"*\dreamav*",)
_NOT_KERNEL_OWNED_CALLER = _not(_KERNEL_OWNED_CALLER)
_NOT_DREAMAV_CALLER = _not(_any_path("subject.image", _DREAMAV_PATTERNS))
# 非 Windows/Program Files 且不在 AppData 下的调用方：用于通用网络外联告警，
# 避免按用户安装应用（Electron/数据库客户端/更新器）连接内网 IP 或非常见端口时产生噪声。
_NON_APPDATA_CALLER = _all(_NOT_KERNEL_OWNED_CALLER,
                           _not(_path("subject.image", r"*\AppData\*")))

_SECURITY_PROCESS_PATTERNS = {
    "lsass": r"*\lsass.exe",
    "winlogon": r"*\winlogon.exe",
    "services": r"*\services.exe",
    "wininit": r"*\wininit.exe",
    "csrss": r"*\csrss.exe",
    "smss": r"*\smss.exe",
    "lsaiso": r"*\lsaiso.exe",
}
_SECURITY_CORE_PATTERNS = {
    "winlogon": r"*\winlogon.exe",
    "services": r"*\services.exe",
    "wininit": r"*\wininit.exe",
    "csrss": r"*\csrss.exe",
    "smss": r"*\smss.exe",
    "lsaiso": r"*\lsaiso.exe",
}
_SECURITY_SERVICE_NAMES = (
    "windefend",
    "sense",
    "wscsvc",
    "securityhealthservice",
    "mpssvc",
    "bfe",
    "mssense",
    "mpdefendercoreservice",
    "nissrv",
    "msmpeng",
)
_DREAMAV_SERVICE_NAMES = (
    "dreamav",
    "dreamavguard",
    "dreamavkernel",
    "dreamavfilter",
    "dreamavwfp",
    "dreamavarp",
    "dreamavapiguard",
    "dreamavservice",
)


def _add(slug: str, title: str, severity: str, enforcement: str, category: str,
         mitre: list[str], condition: dict[str, Any], description: str, score: float, *,
         operation: str | tuple[str, ...] | None = None,
         api: str | tuple[str, ...] | None = None) -> None:
    rule_id = f"{API_RULEPACK_NAMESPACE}.{category}.{slug}"
    if rule_id in _SEEN_IDS:
        raise RuntimeError(f"duplicate API rule id: {rule_id}")
    _SEEN_IDS.add(rule_id)
    index: dict[str, list[str]] = {}
    guard_nodes: list[dict[str, Any]] = []
    if api is not None:
        names = [api] if isinstance(api, str) else list(api)
        guard_nodes.append(_eq("api.name", names[0]) if len(names) == 1
                           else _in("api.name", names))
        index["api"] = names
    if operation is not None:
        ops = [operation] if isinstance(operation, str) else list(operation)
        guard_nodes.append(_eq("api.operation", ops[0]) if len(ops) == 1
                           else _in("api.operation", ops))
        if "api" not in index:
            index["operations"] = ops
    full_condition = _all(*(guard_nodes + [condition])) if guard_nodes else condition
    action_hint = ("block_candidate" if enforcement in ("block", "terminate")
                   else ("alert" if enforcement == "alert" else "record"))
    rule = {
        "schema": "dreamav.rule.v1",
        "id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "action_hint": action_hint,
        "enforcement": enforcement,
        "enabled": True,
        "priority": int(score),
        "verdict_hint": "malicious" if severity in ("high", "critical") else "suspicious",
        "mitre": list(mitre),
        "events": ["api_call"],
        "condition": full_condition,
        "dreamav": {
            "category": category,
            "score": float(score),
            "index": index,
            "pack": "builtin-api",
        },
    }
    _RULES.append(rule)


def _target_rule(slug: str, title: str, operation: str, target_patterns: dict[str, str],
                 *, severity: str = "critical", enforcement: str = "block",
                 category: str = "memory_injection", mitre: list[str] | None = None,
                 score: float = 97.0, extra: dict[str, Any] | None = None,
                 description_prefix: str = "") -> None:
    for name, pattern in target_patterns.items():
        nodes = [_path("object.target_image", pattern)]
        if extra is not None:
            nodes.append(extra)
        _add(
            f"{slug}_{name}",
            f"{title}（{name}）",
            severity, enforcement, category,
            mitre or ["T1055"],
            _all(*nodes),
            description_prefix or f"检测到调用方对目标进程 {name} 执行 {operation} 操作。",
            score, operation=operation,
        )


# ===========================================================================
# 1. 内存注入与远程执行（T1055 / T1134 / T1106）
# ===========================================================================
_REMOTE_WRITE = _all(_eq("object.remote", True))
_TARGET_RULE_PREFIX = "target"

_target_rule("remote_write", "远程写进程内存到关键系统进程", "write",
             {"lsass": _SECURITY_PROCESS_PATTERNS["lsass"]},
             description_prefix="远程写入 lsass 进程内存，疑似凭据窃取或注入。")
_target_rule("remote_write", "远程写进程内存到关键系统进程", "write",
             _SECURITY_CORE_PATTERNS,
             description_prefix="远程写入关键系统进程内存，疑似进程注入。")

_add("remote_write_dreamav", "远程写 DreamAV 进程内存", "critical", "block",
     "memory_injection", ["T1055", "T1562.001"],
     _all(_eq("api.operation", "write"), _eq("object.remote", True),
          _any_path("object.target_image", _DREAMAV_PATTERNS)),
     "非自身进程向 DreamAV 进程写入内存，疑似绕过或篡改安全软件。", 98.0, operation="write")

_add("remote_write_suspicious_caller", "可疑目录进程远程写内存", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "write"), _eq("object.remote", True), _SENSITIVE_CALLER),
     "位于临时目录、公共目录、AppData 或下载目录的进程执行远程内存写入。", 95.0, operation="write")

_add("remote_write_browser_office", "浏览器/办公进程远程写内存", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "write"), _eq("object.remote", True), _BROWSER_OFFICE_CALLER),
     "浏览器或办公软件进程向其他进程写入内存，疑似漏洞利用后的代码注入。", 93.0, operation="write")

_add("remote_write_any", "远程写其他进程内存", "medium", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "write"), _eq("object.remote", True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程跨进程写入内存，作为行为链补漏告警。", 78.0, operation="write")

_add("remote_read_lsass", "读取 lsass 进程内存", "critical", "block",
     "credential_access", ["T1003.001"],
     _all(_eq("api.operation", "read"), _eq("object.remote", True),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"])),
     "跨进程读取 lsass 内存，疑似凭据转储。", 98.0, operation="read")

_add("remote_read_suspicious_caller", "可疑目录进程读取远程进程内存", "high", "block",
     "credential_access", ["T1003"],
     _all(_eq("api.operation", "read"), _eq("object.remote", True), _SENSITIVE_CALLER),
     "位于可疑目录的进程读取其他进程内存。", 92.0, operation="read")

_add("remote_read_security_core", "读取关键系统进程内存", "high", "alert",
     "credential_access", ["T1003"],
     _all(_eq("api.operation", "read"), _eq("object.remote", True),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values()))),
     "读取 winlogon/services/wininit/csrss/smss/lsaiso 等关键进程内存。", 90.0, operation="read")

# ---- 进程句柄访问权限 -----------------------------------------------------
_HIGH_PROCESS_ACCESS = 0x00000AFA  # CREATE_THREAD|VM_OPERATION|VM_READ|VM_WRITE|DUP_HANDLE|CREATE_PROCESS|SET_INFORMATION|SUSPEND_RESUME
_PROCESS_WRITE_ACCESS = 0x0000026A  # CREATE_THREAD|VM_OPERATION|VM_WRITE|DUP_HANDLE|SET_INFORMATION

_add("open_lsass_write_access", "以写入/线程权限打开 lsass", "critical", "block",
     "credential_access", ["T1003.001", "T1055"],
     _all(_eq("api.operation", "open_process"), _path("object.target_image", "*"),
          _mask("object.desired_access", _HIGH_PROCESS_ACCESS),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"]),
          _NOT_KERNEL_OWNED_CALLER),
     "以内存写、远程线程、复制句柄等敏感权限打开 lsass 进程。", 98.0, operation="open_process")

_add("open_security_core_write_access", "以写入/线程权限打开关键系统进程", "critical", "block",
     "memory_injection", ["T1055", "T1562.001"],
     _all(_eq("api.operation", "open_process"),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values())),
          _mask("object.desired_access", _PROCESS_WRITE_ACCESS),
          _NOT_KERNEL_OWNED_CALLER),
     "以远程线程、内存写、复制句柄等权限打开关键系统进程。", 96.0, operation="open_process")

_add("open_dreamav_write_access", "以写入/线程权限打开 DreamAV 进程", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "open_process"), _any_path("object.target_image", _DREAMAV_PATTERNS),
          _mask("object.desired_access", _PROCESS_WRITE_ACCESS), _NOT_DREAMAV_CALLER),
     "以注入或篡改相关权限打开 DreamAV 进程句柄。", 98.0, operation="open_process")

_add("open_process_suspicious_caller", "高风险目录进程申请高权限进程句柄", "high", "block",
     "credential_access", ["T1134", "T1055"],
     _all(_eq("api.operation", "open_process"), _HIGH_RISK_CALLER,
          _mask("object.desired_access", _HIGH_PROCESS_ACCESS)),
     "临时/公共/下载目录进程以内存读写、远程线程或复制句柄权限打开其他进程。", 92.0,
     operation="open_process")

# ---- 可执行内存与节映射 ---------------------------------------------------
_add("alloc_rwx", "申请可读可写可执行内存", "high", "alert",
     "memory_injection", ["T1055.012"],
     _all(_eq("api.operation", "alloc"), _eq("api.protection_executable", True),
          _eq("api.protection_writable", True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程申请 RWX 内存区域，常见于壳代码、反射加载或进程镂空。", 82.0, operation="alloc")

_add("alloc_exec_suspicious_caller", "高风险目录进程申请可执行内存", "high", "alert",
     "memory_injection", ["T1055.012"],
     _all(_eq("api.operation", "alloc"), _eq("api.protection_executable", True),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程申请可执行内存区域。", 86.0, operation="alloc")

_add("alloc_remote_lsass", "在 lsass 进程申请内存", "critical", "block",
     "credential_access", ["T1003.001", "T1055"],
     _all(_eq("api.operation", "alloc"), _eq("object.remote", True),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"])),
     "在其他进程（lsass）上下文申请内存。", 98.0, operation="alloc")

_add("alloc_remote_security_core", "在关键系统进程申请内存", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "alloc"), _eq("object.remote", True),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values()))),
     "在关键系统进程上下文申请内存。", 96.0, operation="alloc")

_add("alloc_remote_any", "远程申请进程内存", "medium", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "alloc"), _eq("object.remote", True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程跨进程申请内存，配合远程写内存/远程线程可构成注入链。", 78.0,
     operation="alloc")

_add("protect_exec_lsass", "修改 lsass 内存为可执行保护", "critical", "block",
     "credential_access", ["T1003.001", "T1055"],
     _all(_eq("api.operation", "protect"), _eq("object.remote", True),
          _eq("api.protection_executable", True),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"])),
     "将 lsass 进程内存页改为可执行保护。", 98.0, operation="protect")

_add("protect_exec_security_core", "修改关键系统进程内存为可执行保护", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "protect"), _eq("object.remote", True),
          _eq("api.protection_executable", True),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values()))),
     "将关键系统进程内存页改为可执行保护。", 96.0, operation="protect")

_add("protect_exec_suspicious_caller", "高风险目录进程修改内存为可执行保护", "high", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "protect"), _eq("api.protection_executable", True),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程调用 NtProtectVirtualMemory/VirtualProtectEx 设置可执行保护。", 88.0,
     operation="protect")

_add("protect_rwx", "内存页改为可写且可执行", "high", "alert",
     "memory_injection", ["T1055.012"],
     _all(_eq("api.operation", "protect"), _eq("api.protection_executable", True),
          _eq("api.protection_writable", True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程将内存页改为 RWX 等可写可执行保护，常见于注入与反射加载。", 82.0,
     operation="protect")

_add("protect_exec_remote_any", "远程修改其他进程内存为可执行保护", "medium", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "protect"), _eq("object.remote", True),
          _eq("api.protection_executable", True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程跨进程修改内存页为可执行保护。", 78.0, operation="protect")

_add("mapview_exec_lsass", "在 lsass 映射可执行节", "critical", "block",
     "credential_access", ["T1003.001", "T1055"],
     _all(_eq("api.operation", "mapview"), _eq("object.remote", True),
          _eq("api.protection_executable", True),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"])),
     "向 lsass 进程映射可执行内存节。", 98.0, operation="mapview")

_add("mapview_exec_security_core", "在关键系统进程映射可执行节", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "mapview"), _eq("object.remote", True),
          _eq("api.protection_executable", True),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values()))),
     "向关键系统进程映射可执行内存节。", 96.0, operation="mapview")

_add("mapview_exec_suspicious_caller", "高风险目录进程映射可执行节", "high", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "mapview"), _eq("api.protection_executable", True),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程映射可执行节，疑似反射加载或模块注入。", 88.0, operation="mapview")

_add("mapview_exec_remote_any", "远程映射可执行节", "medium", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "mapview"), _eq("object.remote", True),
          _eq("api.protection_executable", True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程跨进程映射可执行内存节。", 78.0, operation="mapview")

_add("section_exec_suspicious_caller", "高风险目录进程创建可执行内存节", "high", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "section"), _eq("api.protection_executable", True),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程调用 NtCreateSection 创建可执行内存节。", 88.0,
     operation="section")

_add("section_exec_script_host", "脚本宿主创建可执行内存节", "high", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "section"), _eq("api.protection_executable", True),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或系统命令行工具创建可执行内存节，疑似反射加载。", 85.0, operation="section")

# ---- 远程线程 / APC / 上下文 ---------------------------------------------
_target_rule("remote_thread", "远程创建线程到关键系统进程", "thread_create",
             {"lsass": _SECURITY_PROCESS_PATTERNS["lsass"],
              **_SECURITY_CORE_PATTERNS},
             mitre=["T1055.002"],
             description_prefix="远程线程注入关键系统进程。")
_add("remote_thread_dreamav", "向 DreamAV 进程远程创建线程", "critical", "block",
     "memory_injection", ["T1055.002", "T1562.001"],
     _all(_eq("api.operation", "thread_create"), _eq("object.remote", True),
          _any_path("object.target_image", _DREAMAV_PATTERNS)),
     "向 DreamAV 进程创建远程线程，疑似注入或篡改安全软件。", 98.0, operation="thread_create")
_add("remote_thread_suspicious_caller", "可疑目录进程创建远程线程", "high", "block",
     "memory_injection", ["T1055.002"],
     _all(_eq("api.operation", "thread_create"), _eq("object.remote", True), _SENSITIVE_CALLER),
     "可疑目录进程创建远程线程。", 95.0, operation="thread_create")
_add("remote_thread_browser_office", "浏览器/办公进程创建远程线程", "high", "block",
     "memory_injection", ["T1055.002"],
     _all(_eq("api.operation", "thread_create"), _eq("object.remote", True),
          _BROWSER_OFFICE_CALLER),
     "浏览器或办公进程创建远程线程，疑似漏洞利用后执行。", 93.0, operation="thread_create")
_add("remote_thread_any", "创建远程线程", "medium", "alert",
     "memory_injection", ["T1055.002"],
     _all(_eq("api.operation", "thread_create"), _eq("object.remote", True),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程跨进程创建线程行为。", 78.0, operation="thread_create")

_target_rule("remote_apc", "向关键系统进程投递 APC", "apc",
             {"lsass": _SECURITY_PROCESS_PATTERNS["lsass"],
              **_SECURITY_CORE_PATTERNS},
             mitre=["T1055.004"],
             description_prefix="向关键系统进程线程投递 APC 执行代码。")
_add("apc_suspicious_caller", "可疑目录进程投递远程 APC", "high", "block",
     "memory_injection", ["T1055.004"],
     _all(_eq("api.operation", "apc"), _eq("object.remote", True), _SENSITIVE_CALLER),
     "可疑目录进程向其他进程投递 APC。", 92.0, operation="apc")
_add("apc_any", "投递远程 APC", "medium", "alert",
     "memory_injection", ["T1055.004"],
     _all(_eq("api.operation", "apc"), _eq("object.remote", True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程跨进程投递 APC 行为。", 78.0, operation="apc")

_target_rule("set_context", "篡改关键系统进程线程上下文", "set_context",
             {"lsass": _SECURITY_PROCESS_PATTERNS["lsass"],
              **_SECURITY_CORE_PATTERNS},
             mitre=["T1055.003"],
             description_prefix="修改关键系统进程线程上下文，疑似线程劫持。")
_add("set_context_suspicious_caller", "可疑目录进程修改远程线程上下文", "high", "block",
     "memory_injection", ["T1055.003"],
     _all(_eq("api.operation", "set_context"), _eq("object.remote", True), _SENSITIVE_CALLER),
     "可疑目录进程设置其他进程线程上下文。", 92.0, operation="set_context")
_add("set_context_any", "修改远程线程上下文", "medium", "alert",
     "memory_injection", ["T1055.003"],
     _all(_eq("api.operation", "set_context"), _eq("object.remote", True),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程跨进程设置线程上下文。", 78.0, operation="set_context")

_add("suspend_security_core", "挂起/恢复关键系统进程线程", "high", "alert",
     "memory_injection", ["T1055"],
     _all(_in("api.operation", ["suspend", "resume"]), _eq("object.remote", True),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values()))),
     "挂起或恢复关键系统进程中的线程。", 86.0, operation=("suspend", "resume"))
_add("suspend_dreamav", "挂起/恢复 DreamAV 进程线程", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_in("api.operation", ["suspend", "resume"]), _eq("object.remote", True),
          _any_path("object.target_image", _DREAMAV_PATTERNS)),
     "尝试挂起 DreamAV 进程线程以中断防御。", 96.0, operation=("suspend", "resume"))
_add("suspend_suspicious_caller", "可疑目录进程挂起/恢复远程线程", "high", "block",
     "memory_injection", ["T1055"],
     _all(_in("api.operation", ["suspend", "resume"]), _eq("object.remote", True),
          _SENSITIVE_CALLER),
     "可疑目录进程挂起或恢复其他进程线程。", 88.0, operation=("suspend", "resume"))

_add("unmap_security_core", "解除关键系统进程内存映射", "high", "alert",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "unmap"), _eq("object.remote", True),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values()))),
     "解除关键系统进程中的内存映射。", 84.0, operation="unmap")

# ---- 进程转储 -------------------------------------------------------------
_target_rule("dump", "转储关键系统进程内存", "dump",
             {"lsass": _SECURITY_PROCESS_PATTERNS["lsass"],
              **_SECURITY_CORE_PATTERNS},
             category="credential_access", mitre=["T1003.001"],
             description_prefix="调用 MiniDumpWriteDump 转储关键系统进程。", score=98.0)
_add("dump_suspicious_caller", "可疑目录进程转储其他进程", "high", "alert",
     "credential_access", ["T1003"],
     _all(_eq("api.operation", "dump"), _eq("object.remote", True), _SENSITIVE_CALLER),
     "可疑目录进程转储其他进程内存。", 90.0, operation="dump")

# ---- 进程终止 -------------------------------------------------------------
_add("terminate_lsass", "非系统调用方终止 lsass", "critical", "block",
     "defense_tamper", ["T1562.001", "T1489"],
     _all(_eq("api.operation", "process_terminate"),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"]),
          _NOT_KERNEL_OWNED_CALLER),
     "Windows 目录之外的调用方终止 lsass 进程。", 97.0, operation="process_terminate")
_add("terminate_security_core", "非系统调用方终止关键系统进程", "critical", "block",
     "defense_tamper", ["T1562.001", "T1489"],
     _all(_eq("api.operation", "process_terminate"),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values())),
          _NOT_KERNEL_OWNED_CALLER),
     "Windows 目录之外的调用方终止关键系统进程。", 97.0, operation="process_terminate")
_add("terminate_dreamav", "外部进程终止 DreamAV 进程", "critical", "block",
     "defense_tamper", ["T1562.001", "T1489"],
     _all(_eq("api.operation", "process_terminate"),
          _any_path("object.target_image", _DREAMAV_PATTERNS),
          _not(_any_path("subject.image", _DREAMAV_PATTERNS))),
     "非 DreamAV 自身进程终止 DreamAV 进程。", 99.0, operation="process_terminate")
_add("terminate_suspicious_caller", "高风险目录进程终止其他进程", "high", "alert",
     "defense_tamper", ["T1489"],
     _all(_eq("api.operation", "process_terminate"), _eq("object.remote", True),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程终止其他进程。", 86.0, operation="process_terminate")
_add("terminate_script_host_security", "脚本宿主终止安全/系统进程", "high", "block",
     "defense_tamper", ["T1489", "T1562.001"],
     _all(_eq("api.operation", "process_terminate"),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values())
                    + (_SECURITY_PROCESS_PATTERNS["lsass"],)),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或系统命令行工具终止关键系统进程。", 94.0, operation="process_terminate")


# ===========================================================================
# 2. 窗口/消息钩子（T1056.001 / T1562）
# ===========================================================================
_HIGH_RISK_HOOK_IDS = (2, 3, 5, 7, 13, 14)

_add("hook_global_suspicious_module", "全局高风险钩子来自可疑模块", "high", "alert",
     "defense_evasion", ["T1056.001"],
     _all(_eq("api.operation", "hook"), _eq("object.thread_id", 0),
          _in("object.hook_id", list(_HIGH_RISK_HOOK_IDS)),
          _any(_eq("object.module", ""),
               _any_path("object.module", _SUSPICIOUS_CALLER_PATTERNS))),
     "安装全局键盘/低级输入钩子，模块路径为空或位于临时/用户可写目录。", 88.0, operation="hook")
_add("hook_global_suspicious_caller", "可疑目录进程安装全局高风险钩子", "critical", "block",
     "defense_evasion", ["T1056.001"],
     _all(_eq("api.operation", "hook"), _eq("object.thread_id", 0),
          _in("object.hook_id", list(_HIGH_RISK_HOOK_IDS)), _SENSITIVE_CALLER),
     "可疑目录进程安装全局键盘或低级输入钩子，疑似键盘记录/消息劫持。", 95.0,
     operation="hook")
_add("hook_suspicious_caller", "可疑目录进程安装窗口钩子", "high", "alert",
     "defense_evasion", ["T1056.001"],
     _all(_eq("api.operation", "hook"), _SENSITIVE_CALLER),
     "可疑目录进程调用 SetWindowsHookEx/NtSetWindowsHookEx 安装钩子。", 86.0, operation="hook")
_add("hook_script_host", "脚本宿主安装窗口钩子", "medium", "alert",
     "defense_evasion", ["T1056.001"],
     _all(_eq("api.operation", "hook"), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具安装窗口消息钩子。", 78.0, operation="hook")
_add("hook_module_suspicious_path", "从高风险路径加载钩子模块", "high", "alert",
     "defense_evasion", ["T1056.001"],
     _all(_eq("api.operation", "hook"),
          _any_path("object.module", _SUSPICIOUS_TARGET_PATTERNS)),
     "SetWindowsHookEx 指定的钩子模块位于临时/公共/下载/回收站目录。", 90.0,
     operation="hook")


# ===========================================================================
# 3. 进程创建与命令行（T1059 / T1204 / T1562）
# ===========================================================================
_COMMAND_LINE = "object.command_line"
_POWERSHELL_CMDLINE = _regex(_COMMAND_LINE, r"(?i)(powershell|pwsh)(\.exe)?[^\r\n]*\s-(enc|encodedcommand|e)\b")

_add("cmd_powershell_encoded", "命令行使用 PowerShell 编码参数", "critical", "block",
     "execution", ["T1059.001", "T1027"],
     _regex(_COMMAND_LINE, r"(?i)(powershell|pwsh)(\.exe)?[^\r\n]*\s-(enc|encodedcommand|e)\b"),
     "进程命令行使用 PowerShell 编码命令参数，常见于无文件攻击。", 96.0, operation="process_create")
_add("cmd_powershell_frombase64", "命令行使用 FromBase64String", "critical", "block",
     "execution", ["T1059.001", "T1027"],
     _all(_regex(_COMMAND_LINE, r"(?i)(powershell|pwsh)"), _contains(_COMMAND_LINE, "frombase64string")),
     "PowerShell 命令行调用 FromBase64String 解码执行代码。", 95.0, operation="process_create")
_add("cmd_powershell_downloadstring", "命令行使用 PowerShell 下载执行", "critical", "block",
     "execution", ["T1059.001", "T1105"],
     _all(_regex(_COMMAND_LINE, r"(?i)(powershell|pwsh)"),
          _any_contains(_COMMAND_LINE, ("downloadstring", "downloadfile", "net.webclient",
                                         "invoke-webrequest", "start-bitstransfer"))),
     "PowerShell 命令行通过网络下载脚本或文件。", 94.0, operation="process_create")
_add("cmd_powershell_iex", "命令行使用 Invoke-Expression", "high", "block",
     "execution", ["T1059.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)(powershell|pwsh)"),
          _any_contains(_COMMAND_LINE, ("invoke-expression", "iex(", "iex "))),
     "PowerShell 命令行使用 Invoke-Expression/IEX 动态执行字符串。", 92.0, operation="process_create")
_add("cmd_powershell_hidden_bypass", "命令行使用隐藏窗口并绕过执行策略", "high", "block",
     "execution", ["T1059.001", "T1564.003"],
     _all(_regex(_COMMAND_LINE, r"(?i)(powershell|pwsh)"), _contains(_COMMAND_LINE, "hidden"),
          _contains(_COMMAND_LINE, "bypass")),
     "PowerShell 同时使用隐藏窗口与执行策略绕过参数。", 93.0, operation="process_create")
_add("cmd_powershell_amsi", "命令行尝试规避 AMSI", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)(powershell|pwsh)"),
          _any_contains(_COMMAND_LINE, ("amsiutils", "amsiinitfailed", "amsicontext",
                                         "amsiscanbuffer"))),
     "PowerShell 命令行引用 AMSI 内部接口，疑似规避脚本扫描。", 92.0, operation="process_create")
_add("cmd_certutil_download", "certutil 下载或解码", "high", "block",
     "execution", ["T1105", "T1140"],
     _all(_regex(_COMMAND_LINE, r"(?i)certutil(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("-urlcache", "-decode", "-decodehex", "http://", "https://"))),
     "certutil 被用于下载或解码载荷（LOLBin）。", 93.0, operation="process_create")
_add("cmd_bitsadmin_transfer", "bitsadmin 传输文件", "high", "alert",
     "execution", ["T1105"],
     _all(_regex(_COMMAND_LINE, r"(?i)bitsadmin(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("/transfer", "http://", "https://"))),
     "bitsadmin 被用于下载文件，常见于持久化下载器。", 90.0, operation="process_create")
_add("cmd_mshta_remote", "mshta 执行远程或脚本载荷", "critical", "block",
     "execution", ["T1218.005"],
     _all(_regex(_COMMAND_LINE, r"(?i)mshta(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("http://", "https://", "javascript:", "vbscript:"))),
     "mshta 执行 URL 或内联脚本，疑似 LOLBin 执行。", 95.0, operation="process_create")
_add("cmd_regsvr32_scrobj", "regsvr32 执行脚本组件", "critical", "block",
     "execution", ["T1218.010"],
     _all(_regex(_COMMAND_LINE, r"(?i)regsvr32(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("scrobj.dll", "/i:http", "http://", "https://"))),
     "regsvr32 加载远程脚本组件或 URL。", 95.0, operation="process_create")
_add("cmd_rundll32_script", "rundll32 执行脚本或远程模块", "high", "block",
     "execution", ["T1218.011"],
     _all(_regex(_COMMAND_LINE, r"(?i)rundll32(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("javascript:", "vbscript:", "mshtml", "http://", "https://"))),
     "rundll32 命令行包含脚本协议或远程地址。", 93.0, operation="process_create")
_add("cmd_wmic_create", "wmic 远程/本地创建进程", "high", "alert",
     "execution", ["T1047"],
     _regex(_COMMAND_LINE, r"(?i)wmic(\.exe)?\b[^\r\n]*process[^\r\n]*call[^\r\n]*create"),
     "wmic 通过 process call create 创建进程。", 86.0, operation="process_create")
_add("cmd_schtasks_create", "schtasks 创建计划任务", "high", "alert",
     "persistence", ["T1053.005"],
     _regex(_COMMAND_LINE, r"(?i)schtasks(\.exe)?\b[^\r\n]*(/create|/change)"),
     "schtasks 创建或修改计划任务，用于持久化或提权。", 85.0, operation="process_create")
_add("cmd_sc_service_change_suspicious", "高风险目录进程通过 sc 修改服务", "high", "alert",
     "defense_tamper", ["T1562.001", "T1543.003"],
     _all(_regex(_COMMAND_LINE, r"(?i)sc(\.exe)?\b[^\r\n]*(create|config|delete)\b"),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程通过 sc 创建、修改或删除服务（正常安装器亦可能触发，仅告警）。", 86.0,
     operation="process_create")
_add("cmd_sc_stop_security", "命令行停止安全服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)(sc(\.exe)?\s+(stop|delete)|net(\.exe)?\s+stop)\s+\S*"),
          _regex(_COMMAND_LINE, r"(?i)(windefend|sense|wscsvc|securityhealthservice|mpssvc|bfe|"
                              r"dreamav\w*|mpdefendercoreservice|nissrv)")),
     "命令行尝试停止或删除安全服务/DreamAV 服务。", 96.0, operation="process_create")
_add("cmd_vssadmin_delete_shadows", "vssadmin 删除卷影副本", "critical", "block",
     "impact", ["T1490"],
     _regex(_COMMAND_LINE, r"(?i)vssadmin(\.exe)?\b[^\r\n]*delete[^\r\n]*shadows"),
     "vssadmin 删除卷影副本，典型勒索软件前置行为。", 97.0, operation="process_create")
_add("cmd_wbadmin_delete_backup", "wbadmin 删除备份", "high", "block",
     "impact", ["T1490"],
     _regex(_COMMAND_LINE, r"(?i)wbadmin(\.exe)?\b[^\r\n]*delete[^\r\n]*(backup|catalog|systemstate)"),
     "wbadmin 删除备份或系统状态备份。", 93.0, operation="process_create")
_add("cmd_bcdedit_disable_recovery", "bcdedit 禁用恢复或完整性校验", "critical", "block",
     "impact", ["T1490", "T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)bcdedit(\.exe)?\b[^\r\n]*(recoveryenabled\s+no|"
                           r"bootstatuspolicy\s+ignoreallfailures|nointegritychecks\s+on|"
                           r"testsigning\s+on|disableelamdrivers\s+yes)"),
     "bcdedit 修改启动恢复/完整性校验配置。", 96.0, operation="process_create")
_add("cmd_wevtutil_clear", "wevtutil 清除事件日志", "high", "alert",
     "defense_evasion", ["T1070.001"],
     _regex(_COMMAND_LINE, r"(?i)wevtutil(\.exe)?\b[^\r\n]*(clear-log|cl\s)"),
     "wevtutil 清除事件日志，疑似清除攻击痕迹。", 90.0, operation="process_create")
_add("cmd_taskkill_security", "taskkill 终止安全或系统进程", "high", "block",
     "defense_tamper", ["T1562.001", "T1489"],
     _all(_regex(_COMMAND_LINE, r"(?i)taskkill(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)(lsass|winlogon|services\.exe|windefend|msmpeng|"
                              r"securityhealthservice|dreamav\w*)")),
     "taskkill 命令行针对安全或关键系统进程。", 94.0, operation="process_create")
_add("cmd_net_stop_security", "net stop 停止安全服务", "high", "block",
     "defense_tamper", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)net(\.exe)?\s+stop\s+(windefend|sense|wscsvc|"
                           r"securityhealthservice|mpssvc|bfe|dreamav\w*|mpdefendercoreservice)"),
     "net stop 针对安全或 DreamAV 服务。", 94.0, operation="process_create")
_add("cmd_ps_stop_security", "PowerShell 停止安全服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)(stop-service|spsv)\b"),
          _regex(_COMMAND_LINE, r"(?i)(windefend|sense|wscsvc|securityhealthservice|mpssvc|bfe|"
                              r"dreamav\w*|mpdefendercoreservice|nissrv)")),
     "PowerShell Stop-Service 针对安全或 DreamAV 服务。", 95.0, operation="process_create")
_add("cmd_ps_disable_security", "PowerShell 禁用安全服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)(set-service|sc\.exe\s+config)\b"),
          _regex(_COMMAND_LINE, r"(?i)(windefend|sense|wscsvc|securityhealthservice|mpssvc|bfe|"
                              r"dreamav\w*|mpdefendercoreservice|nissrv)"),
          _regex(_COMMAND_LINE, r'''(?i)(?:-startuptype\s+|\bstart=\s*)["']?disabled\b''')),
     "PowerShell Set-Service/sc config 将安全或 DreamAV 服务启动类型设为禁用。", 96.0,
     operation="process_create")
_add("cmd_mp_preference_disable", "关闭 Defender 实时监控偏好", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)\b(set-mppreference|add-mppreference)\b[^;|\r\n]*"
                            r'''-disablerealtimemonitoring(?:\s+|:\s*)["']?(?:\$?true|1)\b'''),
     "PowerShell Set-MpPreference 关闭实时监控。", 95.0, operation="process_create")
_add("cmd_lsass_dump", "命令行转储 lsass 凭据", "critical", "block",
     "credential_access", ["T1003.001"],
     _all(_contains(_COMMAND_LINE, "lsass"),
          _any(_regex(_COMMAND_LINE, r"(?i)procdump(\.exe)?\b[^\r\n]*-ma"),
               _contains(_COMMAND_LINE, "comsvcs.dll"),
               _contains(_COMMAND_LINE, "minidump"),
               _regex(_COMMAND_LINE, r"(?i)rundll32[^\r\n]*comsvcs[^\r\n]*minidump"))),
     "命令行使用 procdump/comsvcs MiniDump 等方式转储 lsass。", 97.0, operation="process_create")
_add("cmd_reg_save_hives", "命令行导出 SAM/SYSTEM/SECURITY 注册表配置单元", "critical", "block",
     "credential_access", ["T1003.002"],
     _all(_regex(_COMMAND_LINE, r"(?i)reg(\.exe)?\s+save\b"),
          _regex(_COMMAND_LINE, r"(?i)(hklm|hkey_local_machine)\\(sam|system|security)\b")),
     "reg save 导出 SAM/SYSTEM/SECURITY 配置单元，疑似凭据提取。", 96.0, operation="process_create")
_add("cmd_ntdsutil_esentutl", "命令行导出域控数据库或用户配置", "high", "alert",
     "credential_access", ["T1003.003"],
     _regex(_COMMAND_LINE, r"(?i)(ntdsutil(\.exe)?\b|esentutl(\.exe)?\b[^\r\n]*ntds\.dit)"),
     "命令行涉及 ntdsutil/esentutl 与域控数据库，疑似凭据提取。", 88.0, operation="process_create")
_add("cmd_lolbin_installutil", "命令行使用 InstallUtil/MSBuild 执行载荷", "high", "alert",
     "execution", ["T1218.004", "T1127.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)(installutil|msbuild)(\.exe)?\b"),
          _any(_contains(_COMMAND_LINE, "http://"), _contains(_COMMAND_LINE, "https://"),
               _path("subject.image", r"*\Temp\*"), _path("subject.image", r"*\Users\Public\*"))),
     "InstallUtil/MSBuild 从可疑来源或可疑目录执行代码。", 90.0, operation="process_create")
_add("shell_execute_script_suspicious", "高风险目录进程通过 ShellExecute 执行脚本", "high", "alert",
     "execution", ["T1204", "T1059"],
     _all(_regex("api.name", r"(?i)ShellExecuteEx[AW]?"), _SEVERE_CALLER,
          _regex(_COMMAND_LINE, r"(?i)\.(hta|vbs|vbe|js|jse|ps1|bat|cmd|scr|pif|lnk)\b")),
     "公共/回收站/Windows Temp 目录进程通过 ShellExecuteEx 执行脚本或快捷方式。", 88.0,
     operation="process_create")
_add("logon_process_suspicious_caller", "可疑目录进程使用显式凭据创建进程", "high", "block",
     "execution", ["T1134.002"],
     _all(_eq("api.name", "CreateProcessWithLogonW"), _SENSITIVE_CALLER),
     "可疑目录进程调用 CreateProcessWithLogonW 使用另一用户凭据启动进程。", 94.0,
     operation="process_create")
_add("logon_process_script_host", "脚本宿主使用显式凭据创建进程", "high", "block",
     "execution", ["T1134.002"],
     _all(_eq("api.name", "CreateProcessWithLogonW"), _SCRIPT_HOST_CALLER),
     "脚本宿主调用 CreateProcessWithLogonW 启动进程。", 92.0, operation="process_create")
_add("create_user_process_suspicious_caller", "可疑目录进程调用 NtCreateUserProcess", "high", "block",
     "execution", ["T1106"],
     _all(_eq("api.name", "NtCreateUserProcess"), _SENSITIVE_CALLER),
     "可疑目录进程直接调用 NtCreateUserProcess 创建进程，可能绕过 Win32 层。", 93.0,
     operation="process_create")
_add("create_as_user_suspicious_caller", "可疑目录进程调用 CreateProcessAsUser", "high", "block",
     "execution", ["T1134.002"],
     _all(_in("api.name", ["CreateProcessAsUserW", "CreateProcessAsUserA"]), _SENSITIVE_CALLER),
     "可疑目录进程调用 CreateProcessAsUser 创建进程。", 93.0, operation="process_create")
_add("create_with_token_suspicious_caller", "可疑目录进程使用令牌创建进程", "high", "block",
     "defense_evasion", ["T1134.001"],
     _all(_eq("api.name", "CreateProcessWithTokenW"), _SENSITIVE_CALLER),
     "可疑目录进程调用 CreateProcessWithTokenW 使用令牌创建进程。", 94.0,
     operation="process_create")


# ===========================================================================
# 3. 服务控制与配置（T1543.003 / T1562.001）
# ===========================================================================
_SERVICE_ACTION = "object.service_action"
_SERVICE_BINARY = "object.service_binary"
_SERVICE_NAME = "object.service_name"

_add("service_create_suspicious_binary", "创建指向可疑目录的服务", "critical", "block",
     "service", ["T1543.003"],
     _all(_eq(_SERVICE_ACTION, "create"), _path(_SERVICE_BINARY, r"*\Temp\*")),
     "CreateService 的服务二进制路径位于 Temp 目录。", 96.0, operation="service")
_add("service_create_public_binary", "创建指向公共目录的服务", "critical", "block",
     "service", ["T1543.003"],
     _all(_eq(_SERVICE_ACTION, "create"), _any_path(_SERVICE_BINARY, (
         r"*\Users\Public\*", r"*\AppData\*", r"*\Downloads\*", r"*Recycle*\*"))),
     "CreateService 的服务二进制路径位于公共/用户可写目录。", 96.0, operation="service")
_add("service_create_script_payload", "创建脚本宿主服务", "critical", "block",
     "service", ["T1543.003", "T1059"],
     _all(_eq(_SERVICE_ACTION, "create"),
          _regex(_SERVICE_BINARY, r"(?i)(powershell|pwsh|cmd(\.exe)?|mshta|rundll32|"
                                  r"regsvr32|wscript|cscript|certutil|bitsadmin)(\.exe)?\b")),
     "服务二进制路径指向脚本宿主或 LOLBin。", 96.0, operation="service")
_add("service_create_untrusted_location", "服务二进制不在受信目录", "high", "alert",
     "service", ["T1543.003"],
     _all(_eq(_SERVICE_ACTION, "create"),
          _not(_any_path(_SERVICE_BINARY, _WINDOWS_OWNED_PATTERNS)), _path(_SERVICE_BINARY, "*")),
     "CreateService 的服务二进制不在 Windows/Program Files 目录，可能是第三方或恶意服务。", 82.0,
     operation="service")
_add("service_config_suspicious_binary", "修改服务指向可疑目录", "critical", "block",
     "service", ["T1543.003", "T1562.001"],
     _all(_eq(_SERVICE_ACTION, "config"),
          _any_path(_SERVICE_BINARY, (r"*\Temp\*", r"*\Users\Public\*", r"*\AppData\*",
                                      r"*\Downloads\*"))),
     "ChangeServiceConfig 将服务二进制修改到可疑目录。", 96.0, operation="service")
_add("service_config_script_payload", "修改服务为脚本宿主载荷", "critical", "block",
     "service", ["T1543.003", "T1059"],
     _all(_eq(_SERVICE_ACTION, "config"),
          _regex(_SERVICE_BINARY, r"(?i)(powershell|pwsh|cmd(\.exe)?|mshta|rundll32|"
                                  r"regsvr32|wscript|cscript|certutil|bitsadmin)(\.exe)?\b")),
     "ChangeServiceConfig 将服务二进制改为脚本宿主或 LOLBin。", 96.0, operation="service")
_add("service_config_security_service", "修改安全服务配置", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "config"),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in _SECURITY_SERVICE_NAMES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改安全服务（如 Defender/防火墙/安全中心）的配置。", 95.0,
     operation="service")
_add("service_config_trustedinstaller", "修改 TrustedInstaller 服务配置", "critical", "block",
     "defense_tamper", ["T1562.001", "T1543.003"],
     _all(_eq(_SERVICE_ACTION, "config"),
          _leaf(_SERVICE_NAME, "iequals", "trustedinstaller"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 TrustedInstaller 服务配置，疑似借 Windows Modules Installer 高权限执行载荷或恢复被停用服务。", 96.0,
     operation="service")
_add("service_start_trustedinstaller_suspicious", "可疑目录进程启动 TrustedInstaller 服务", "high", "block",
     "privilege_escalation", ["T1134.002", "T1543.003"],
     _all(_eq(_SERVICE_ACTION, "start"),
          _leaf(_SERVICE_NAME, "iequals", "trustedinstaller"),
          _SENSITIVE_CALLER),
     "可疑目录进程启动 TrustedInstaller 服务，疑似借其高权限身份执行父进程伪造或载荷。", 93.0,
     operation="service")
_add("service_config_dreamav", "修改 DreamAV 服务配置", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "config"), _contains(_SERVICE_NAME, "dreamav"),
          _NOT_DREAMAV_CALLER),
     "外部调用方修改 DreamAV 自身服务配置，疑似关闭或劫持自保护。", 99.0, operation="service")
_add("service_delete_security", "删除安全服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "delete"),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in _SECURITY_SERVICE_NAMES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除安全服务。", 96.0, operation="service")
_add("service_delete_dreamav", "删除 DreamAV 服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "delete"), _contains(_SERVICE_NAME, "dreamav"),
          _NOT_DREAMAV_CALLER),
     "外部调用方删除 DreamAV 服务。", 99.0, operation="service")
_add("service_delete_suspicious_caller", "可疑目录进程删除服务", "high", "alert",
     "service", ["T1543.003", "T1562.001"],
     _all(_eq(_SERVICE_ACTION, "delete"), _SENSITIVE_CALLER),
     "可疑目录进程调用 DeleteService（正常卸载器亦可能触发，仅告警）。", 86.0, operation="service")
_add("service_stop_security", "停止安全服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "control"), _eq("object.service_control", 1),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in _SECURITY_SERVICE_NAMES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方 ControlService(STOP) 停止安全服务。", 96.0, operation="service")
_add("service_stop_dreamav", "停止 DreamAV 服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "control"), _eq("object.service_control", 1),
          _contains(_SERVICE_NAME, "dreamav"), _NOT_DREAMAV_CALLER),
     "外部调用方 ControlService(STOP) 停止 DreamAV 服务。", 99.0, operation="service")
_add("service_stop_suspicious_caller", "可疑目录进程停止服务", "high", "alert",
     "service", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "control"), _eq("object.service_control", 1), _SENSITIVE_CALLER),
     "可疑目录进程调用 ControlService 停止服务（安装升级器亦可能触发，仅告警）。", 86.0,
     operation="service")
_add("service_stop_script_host", "脚本宿主停止服务", "medium", "alert",
     "service", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "control"), _eq("object.service_control", 1),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或系统命令行工具调用 ControlService 停止服务。", 76.0, operation="service")
_add("service_shutdown_security", "向安全服务发送关机控制", "high", "alert",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "control"), _eq("object.service_control", 5),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in _SECURITY_SERVICE_NAMES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方向安全服务发送 SERVICE_CONTROL_SHUTDOWN。", 88.0, operation="service")
_add("service_start_suspicious_caller", "高风险目录进程启动服务", "medium", "alert",
     "service", ["T1543.003"],
     _all(_eq(_SERVICE_ACTION, "start"), _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程调用 StartService 启动服务。", 76.0, operation="service")
_add("service_create_core_name", "创建与系统关键服务同名的服务", "high", "block",
     "service", ["T1543.003"],
     _all(_eq(_SERVICE_ACTION, "create"),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in (
              "lsass", "winlogon", "services", "lsm", "samss", "netlogon",
              "rpcss", "dcomlaunch", "gpsvc", "eventlog", "schedule")])),
     "CreateService 使用与核心系统服务同名的服务名。", 90.0, operation="service")
_add("service_delete_core_windows", "删除核心 Windows 服务", "high", "block",
     "impact", ["T1489"],
     _all(_eq(_SERVICE_ACTION, "delete"),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in (
              "rpcss", "dcomlaunch", "gpsvc", "samss", "netlogon", "eventlog",
              "schedule", "lanmanworkstation", "lanmanserver", "cryptsvc")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方 DeleteService 删除 Windows 核心服务，可能导致系统不可用。", 92.0,
     operation="service")
_add("service_control_core_windows", "停止核心 Windows 服务", "high", "alert",
     "impact", ["T1489"],
     _all(_eq(_SERVICE_ACTION, "control"), _eq("object.service_control", 1),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in (
              "rpcss", "dcomlaunch", "gpsvc", "samss", "netlogon", "eventlog",
              "schedule", "lanmanworkstation", "lanmanserver", "cryptsvc")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方 ControlService(STOP) 停止 Windows 核心服务。", 88.0, operation="service")


# ===========================================================================
# 4. 注册表持久化与防御篡改（T1547 / T1112 / T1562.001）
# ===========================================================================
_REG = "object.registry_path"
_REG_VAL = "object.value_name"
_REG_DATA = "object.value_data"
_REG_TARGET = "object.registry_target"


def _policy_bit(enabled: bool) -> dict[str, Any]:
    """Match the whole DWORD (including zero-padded hex), not a substring."""
    pattern = r"(?i)^\s*(?:true|(?:0x)?0*1)\s*$" if enabled else r"(?i)^\s*(?:false|(?:0x)?0+)\s*$"
    return _any(_regex(_REG_DATA, pattern), _eq(_REG_DATA, int(enabled)), _eq(_REG_DATA, enabled))


def _service_key(name: str) -> dict[str, Any]:
    return _regex(_REG, rf"(?i)\\services\\{re.escape(name)}(?:\\|$)")


_AUTORUN_SUBKEYS = (
    r"\currentversion\run",
    r"\currentversion\runonce",
    r"\currentversion\runservices",
    r"\currentversion\policies\explorer\run",
)
_AUTORUN_PATTERN = r"(?i)\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)\b"
_SUSPICIOUS_PAYLOAD_REGEX = (
    r"(?i)(powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin"
    r"|cmd\.exe\s+/c|javascript:|vbscript:)"
)
_EXECUTABLE_EXT_REGEX = (
    r"(?i)\.(exe|dll|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|lnk|pif|reg)\b"
)

# ---- 启动项写入：可疑载荷 / 可疑调用方 ------------------------------------
_add("reg_run_payload_suspicious", "启动项写入可疑命令载荷", "critical", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"), _regex(_REG, _AUTORUN_PATTERN),
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_REGEX)),
     "向 Run/RunOnce 启动项写入 PowerShell/mshta/脚本宿主等可疑命令。", 95.0, operation="registry_set")
_add("reg_run_payload_suspicious_path", "启动项写入可疑目录可执行文件", "critical", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"), _regex(_REG, _AUTORUN_PATTERN),
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_PATH_REGEX),
          _regex(_REG_DATA, _EXECUTABLE_EXT_REGEX)),
     "向启动项写入位于公共/下载/临时目录的可执行文件（不含 AppData 正常按用户安装）。", 95.0,
     operation="registry_set")
_add("reg_run_suspicious_caller", "可疑目录进程写入指向可疑路径的启动项", "critical", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"), _regex(_REG, _AUTORUN_PATTERN),
          _SENSITIVE_CALLER,
          _any_path(_REG_DATA, _SUSPICIOUS_TARGET_PATTERNS)),
     "可疑目录进程写入的启动项载荷仍位于临时/公共/下载/回收站目录。", 95.0,
     operation="registry_set")
_add("reg_run_script_host", "脚本宿主修改启动项", "medium", "alert",
     "persistence", ["T1547.001", "T1059"],
     _all(_eq("api.operation", "registry_set"), _regex(_REG, _AUTORUN_PATTERN),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具修改启动项。", 78.0, operation="registry_set")

# ---- Winlogon / AppInit / AppCert / ShellService 等高危键 -----------------
_add("reg_winlogon_suspicious", "Winlogon 写入可疑载荷", "critical", "block",
     "persistence", ["T1547.004"],
     _all(_eq("api.operation", "registry_set"),
          _any(_contains(_REG, r"\currentversion\winlogon"),
               _contains(_REG, r"\winlogon\notify"),
               _contains(_REG, r"\winlogon\specialaccounts")),
          _any(_regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_REGEX),
               _regex(_REG_DATA, r"(?i)(\\users\\public\\|\\appdata\\|\\temp\\|\\downloads\\)")),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方向 Winlogon/Notify/SpecialAccounts 写入可疑外壳或载荷路径。", 96.0,
     operation="registry_set")
_add("reg_winlogon_sensitive_values", "修改 Winlogon 敏感值", "high", "alert",
     "persistence", ["T1547.004"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\currentversion\winlogon"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "shell", "userinit", "taskman", "vmapplet", "appsetup", "system",
              "cachedlogonscount", "autoadminlogon")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 Winlogon Shell/Userinit 等敏感值。", 88.0, operation="registry_set")
_add("reg_appinit_dlls", "写入 AppInit_DLLs 注入项", "critical", "block",
     "persistence", ["T1546.010"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\windows\appinit_dlls"),
          _path(_REG_DATA, "*"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 AppInit_DLLs，使 DLL 被加载到多个用户态进程。", 93.0,
     operation="registry_set")
_add("reg_appcertdlls", "写入 AppCertDlls 注入项", "critical", "block",
     "persistence", ["T1546.009"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\appcertdlls"),
          _path(_REG_DATA, "*"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 AppCertDlls，使 DLL 被加载到创建进程 API 的进程。", 94.0,
     operation="registry_set")
_add("reg_shellservice_sync", "写入 ShellServiceObjectDelayLoad 持久化", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _any(_contains(_REG, r"\shellserviceobjectdelayload"),
               _contains(_REG, r"\sharedtaskscheduler")),
          _path(_REG_DATA, "*"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 ShellServiceObjectDelayLoad/SharedTaskScheduler 实现开机加载。", 92.0,
     operation="registry_set")
_add("reg_ifeo_debugger", "设置 IFEO Debugger 劫持启动", "critical", "block",
     "persistence", ["T1546.012"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\image file execution options"),
          _leaf(_REG_VAL, "iequals", "debugger"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方设置 Image File Execution Options\\Debugger，劫持目标进程启动。", 95.0,
     operation="registry_set")
_add("reg_ifeo_globalflag", "修改 IFEO GlobalFlag", "high", "alert",
     "persistence", ["T1546.012"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\image file execution options"),
          _leaf(_REG_VAL, "iequals", "globalflag"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 IFEO GlobalFlag，可能配合 Debugger 注入或劫持进程。", 86.0,
     operation="registry_set")
_add("reg_ifeo_create_suspicious", "可疑目录进程创建 IFEO 子键", "high", "block",
     "persistence", ["T1546.012"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\image file execution options"),
          _SENSITIVE_CALLER),
     "可疑目录进程写入 IFEO 键。", 92.0, operation="registry_set")
_add("reg_lsa_packages", "修改 LSA 安全包或通知包", "critical", "block",
     "credential_access", ["T1546.008", "T1556"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\control\lsa"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "security packages", "authentication packages", "notification packages",
              "osconfig", "runasdefaultuser", "disabledomaincreds")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 LSA Security/Authentication/Notification Packages 等敏感值。", 96.0,
     operation="registry_set")
_add("reg_security_providers", "修改 SecurityProviders", "critical", "block",
     "credential_access", ["T1556"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\control\securityproviders"),
          _path(_REG_DATA, "*"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 SecurityProviders，可能替换凭据安全提供程序。", 95.0,
     operation="registry_set")
_add("reg_bootexecute", "修改 BootExecute 启动执行项", "critical", "block",
     "persistence", ["T1542.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\session manager\bootexecute"),
          _path(_REG_DATA, "*"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 Session Manager\\BootExecute，影响系统启动阶段执行。", 94.0,
     operation="registry_set")
_add("reg_pending_rename", "写入 PendingFileRenameOperations", "high", "alert",
     "persistence", ["T1070.004"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\session manager\pendingfilerenameoperations"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 PendingFileRenameOperations，可能在重启时替换系统文件。", 86.0,
     operation="registry_set")
_add("reg_active_setup", "写入 Active Setup 启动项", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\active setup\installed components"),
          _any(_regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_REGEX),
               _any_path(_REG_DATA, _SUSPICIOUS_TARGET_PATTERNS)),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方向 Active Setup Installed Components 写入可疑 StubPath 载荷。", 92.0,
     operation="registry_set")
_add("reg_policies_explorer_run", "写入策略启动项", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\policies\explorer\run"),
          _path(_REG_DATA, "*"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 Policies\\Explorer\\Run 启动项。", 91.0, operation="registry_set")
_add("reg_uac_disable_lua", "关闭 UAC EnableLUA", "critical", "block",
     "privilege_escalation", ["T1548.002", "T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\policies\system"),
          _leaf(_REG_VAL, "iequals", "enablelua"), _policy_bit(False),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 EnableLUA 设为 0，关闭用户账户控制。", 95.0, operation="registry_set")
_add("reg_uac_consent_prompt", "修改 UAC 提示策略", "high", "alert",
     "privilege_escalation", ["T1548.002"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\policies\system"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "consentpromptbehavioradmin", "promptonsecuredesktop", "filteradministratortoken")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 UAC 提示行为/安全桌面策略。", 88.0, operation="registry_set")
_add("reg_uac_bypass_ms_settings", "写入 ms-settings UAC 绕过项", "critical", "block",
     "privilege_escalation", ["T1548.002"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\ms-settings\shell\open\command")),
     "写入 ms-settings\\Shell\\Open\\command，典型 UAC 绕过位置。", 94.0, operation="registry_set")
_add("reg_uac_bypass_mscfile", "写入 mscfile UAC 绕过项", "critical", "block",
     "privilege_escalation", ["T1548.002"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\mscfile\shell\open\command")),
     "写入 mscfile\\Shell\\Open\\command，典型 UAC 绕过位置。", 94.0, operation="registry_set")
_add("reg_uac_bypass_exefile", "写入 exefile UAC 绕过项", "critical", "block",
     "privilege_escalation", ["T1548.002"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\exefile\shell\open\command")),
     "写入 exefile\\Shell\\Open\\command，典型 UAC 绕过位置。", 93.0, operation="registry_set")
_add("reg_wdigest_logon", "开启 WDigest 明文凭据缓存", "critical", "block",
     "credential_access", ["T1003.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\wdigest"),
          _leaf(_REG_VAL, "iequals", "uselogoncredential"), _policy_bit(True),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 WDigest UseLogonCredential 设为 1，恢复明文凭据缓存。", 94.0,
     operation="registry_set")
_add("reg_defender_disable", "关闭 Windows Defender 防护项", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _regex(_REG, r"(?i)\\windows defender(?:\\|$)"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "disableantispyware", "disableantivirus", "disablerealtimemonitoring",
              "disablescriptscanning", "disableioavprotection", "disablebehaviormonitoring")]),
          _policy_bit(True), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 Windows Defender 禁用策略值。", 94.0, operation="registry_set")
_add("reg_defender_policy_disable", "修改 Defender 策略禁用实时保护", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\windows defender\\real-time protection(?:\\|$)"),
          _leaf(_REG_VAL, "iequals", "disablerealtimemonitoring"), _policy_bit(True),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方通过策略键关闭 Defender 实时保护。", 94.0, operation="registry_set")
_add("reg_firewall_disable", "关闭 Windows 防火墙", "high", "block",
     "defense_evasion", ["T1562.004"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\(?:sharedaccess\\parameters\\firewallpolicy|policies\\microsoft\\windowsfirewall)(?:\\|$)"),
          _any(_all(_regex(_REG_VAL, r"(?i)^enablefirewall(?:group)?$"), _policy_bit(False)),
               _all(_leaf(_REG_VAL, "iequals", "disablefirewall"), _policy_bit(True))),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改启用或禁用策略，关闭防火墙。", 91.0, operation="registry_set")
_add("reg_smartscreen_disable", "关闭 SmartScreen", "high", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\smartscreen"),
          _any(_all(_leaf(_REG_VAL, "iequals", "enablesmartscreen"), _policy_bit(False)),
               _all(_leaf(_REG_VAL, "iequals", "disable"), _policy_bit(True))),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 SmartScreen 启用状态。", 84.0, operation="registry_set")
_add("reg_run_policy_disable", "修改运行策略项", "high", "alert",
     "defense_evasion", ["T1112"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\policies\explorer"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "norun", "norunonce", "disableregistrytools", "notaskmgr",
              "nofolderoptions", "disablesystemrestore")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改禁用运行/注册表编辑器/任务管理器等策略项。", 82.0,
     operation="registry_set")

# ---- 安全服务/DreamAV 注册表项 -------------------------------------------
for _svc in _SECURITY_SERVICE_NAMES:
    _add(f"reg_security_service_{_svc}", f"修改安全服务注册表项（{_svc}）", "critical", "block",
         "defense_tamper", ["T1562.001"],
         _all(_eq("api.operation", "registry_set"), _service_key(_svc),
              _NOT_KERNEL_OWNED_CALLER),
         f"非受信目录调用方写入安全服务 {_svc} 的注册表配置，疑似禁用或劫持安全防护。", 95.0,
         operation="registry_set")
_add("reg_trustedinstaller_service_tamper", "修改 TrustedInstaller 服务注册表配置", "critical", "block",
     "defense_tamper", ["T1562.001", "T1543.003"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\services\trustedinstaller"),
          _any(_leaf(_REG_VAL, "iequals", "Start"), _leaf(_REG_VAL, "iequals", "ImagePath")),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 TrustedInstaller 服务的 Start/ImagePath，疑似借其高权限身份执行载荷。", 96.0,
     operation="registry_set")
_add("reg_trustedinstaller_service_delete", "删除 TrustedInstaller 服务注册表配置", "critical", "block",
     "defense_tamper", ["T1562.001", "T1543.003"],
     _all(_eq("api.operation", "registry_delete"),
          _contains(_REG, r"\services\trustedinstaller"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除 TrustedInstaller 服务注册表项或值，疑似破坏或重配服务配置。", 95.0,
     operation="registry_delete")
_FIRMWARE_VAR = "object.value_name"
_FIRMWARE_SENSITIVE_RE = (
    r"(?i)^(secureboot|pk|kek|db|dbx|bootorder|bootnext|bootcurrent|"
    r"boot[0-9a-f]{4}|setupmode|custommode|auditmode|deployedmode|osindications)$"
)
_add("firmware_secure_boot_tamper", "可疑进程篡改 UEFI 安全启动/启动变量", "critical", "block",
     "defense_tamper", ["T1542.001", "T1562.001"],
     _all(_eq("api.operation", "firmware_set"),
          _regex(_FIRMWARE_VAR, _FIRMWARE_SENSITIVE_RE),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 UEFI 安全启动信任链（PK/KEK/db/dbx/SecureBoot）或启动顺序/启动项固件变量。", 96.0,
     operation="firmware_set")
_add("firmware_env_write_suspicious", "可疑目录进程写入 UEFI 固件变量", "high", "block",
     "defense_tamper", ["T1542.001"],
     _all(_eq("api.operation", "firmware_set"), _SENSITIVE_CALLER),
     "可疑目录进程调用 SetFirmwareEnvironmentVariable 修改 UEFI 固件变量，可能劫持持久化启动或篡改固件配置。", 92.0,
     operation="firmware_set")
_add("firmware_env_write", "进程修改 UEFI 固件变量", "medium", "alert",
     "defense_tamper", ["T1542.001"],
     _eq("api.operation", "firmware_set"),
     "进程调用固件环境变量 API 写入 UEFI 变量；正常固件/系统更新也会使用，作为引导链篡改观测。", 72.0,
     operation="firmware_set")
_add("reg_dreamav_set", "修改 DreamAV 注册表", "critical", "block",
     "defense_tamper", ["T1562.001", "T1112"],
     _all(_eq("api.operation", "registry_set"),
          _any(_contains(_REG, r"\software\dreamav"), _contains(_REG, r"\services\dreamav")),
          _NOT_DREAMAV_CALLER),
     "外部调用方修改 DreamAV 自身注册表键，疑似篡改配置或自保护。", 99.0,
     operation="registry_set")
_add("reg_dreamav_delete", "删除 DreamAV 注册表", "critical", "block",
     "defense_tamper", ["T1562.001", "T1112"],
     _all(_eq("api.operation", "registry_delete"),
          _any(_contains(_REG, r"\software\dreamav"), _contains(_REG, r"\services\dreamav")),
          _NOT_DREAMAV_CALLER),
     "外部调用方删除 DreamAV 自身注册表键。", 99.0, operation="registry_delete")
_add("reg_security_service_delete", "删除安全服务注册表项", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "registry_delete"),
          _any(*[_service_key(name) for name in _SECURITY_SERVICE_NAMES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除安全服务注册表项，可能使安全服务无法启动或卸载。", 95.0,
     operation="registry_delete")
_add("reg_lsa_delete", "删除 LSA/安全提供程序注册表项", "critical", "block",
     "credential_access", ["T1562.001", "T1112"],
     _all(_eq("api.operation", "registry_delete"),
          _any(_contains(_REG, r"\control\lsa"), _contains(_REG, r"\control\securityproviders"),
               _contains(_REG, r"\currentversion\winlogon")),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除 LSA/SecurityProviders/Winlogon 注册表键或值。", 95.0,
     operation="registry_delete")
_add("reg_sensitive_delete_suspicious", "可疑目录进程删除敏感注册表项", "high", "block",
     "defense_tamper", ["T1112"],
     _all(_eq("api.operation", "registry_delete"), _SENSITIVE_CALLER,
          _any(_contains(_REG, r"\services\\"), _contains(_REG, r"\policies\\"),
               _contains(_REG, r"\windows defender"), _contains(_REG, r"\currentversion\run"))),
     "可疑目录进程删除服务/策略/Defender/启动项相关注册表键。", 92.0, operation="registry_delete")
_add("reg_delete_suspicious_caller", "可疑目录进程删除注册表", "medium", "alert",
     "defense_evasion", ["T1112"],
     _all(_eq("api.operation", "registry_delete"), _SENSITIVE_CALLER),
     "可疑目录进程删除注册表项，作为防御规避观测。", 74.0, operation="registry_delete")
_add("reg_delete_security_services_key", "删除 Services 关键子树", "critical", "block",
     "impact", ["T1562.001"],
     _all(_eq("api.operation", "registry_delete"),
          _regex(_REG, r"(?i)hkey_local_machine\\system\\currentcontrolset\\services$")),
     "删除整个 Services 注册表子树，具有系统破坏性。", 98.0, operation="registry_delete")

# ---- 注册表恢复/重命名/新建 ---------------------------------------------
_add("reg_restore_sensitive", "恢复注册表到敏感系统键", "critical", "block",
     "defense_evasion", ["T1112", "T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _in("api.name", ["RegRestoreKeyW", "RegRestoreKeyA", "NtRestoreKey"]),
          _any(_contains(_REG, r"\control\lsa"), _contains(_REG, r"\control\securityproviders"),
               _contains(_REG, r"\currentversion\winlogon"), _contains(_REG, r"\services\\"),
               _contains(_REG, r"\software\dreamav"), _contains(_REG, r"\software\microsoft\windows defender")),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方通过 RegRestoreKey/NtRestoreKey 向 LSA/Winlogon/服务/安全软件键恢复配置单元。", 96.0,
     operation="registry_set")
_add("reg_restore_suspicious_caller", "可疑目录进程恢复注册表配置单元", "high", "block",
     "defense_evasion", ["T1112"],
     _all(_eq("api.operation", "registry_set"),
          _in("api.name", ["RegRestoreKeyW", "RegRestoreKeyA", "NtRestoreKey"]),
          _SENSITIVE_CALLER),
     "可疑目录进程调用注册表恢复 API。", 93.0, operation="registry_set")
_add("reg_restore_hklm_system", "恢复 HKLM\\SYSTEM 注册表配置单元", "high", "alert",
     "defense_evasion", ["T1112"],
     _all(_eq("api.operation", "registry_set"),
          _in("api.name", ["RegRestoreKeyW", "RegRestoreKeyA", "NtRestoreKey"]),
          _contains(_REG, r"hkey_local_machine\system"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方向 HKLM\\SYSTEM 恢复注册表配置单元，可能替换服务或启动配置。", 88.0,
     operation="registry_set")
_add("reg_rename_sensitive", "重命名敏感系统注册表键", "critical", "block",
     "defense_evasion", ["T1112", "T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _in("api.name", ["RegRenameKey", "NtRenameKey"]),
          _any(_contains(_REG, r"\control\lsa"), _contains(_REG, r"\currentversion\winlogon"),
               _contains(_REG, r"\services\\"), _contains(_REG, r"\software\dreamav"),
               _contains(_REG, r"\software\microsoft\windows defender")),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方重命名 LSA/Winlogon/服务/安全软件注册表键。", 94.0, operation="registry_set")
_add("reg_rename_suspicious_caller", "可疑目录进程重命名注册表键", "high", "block",
     "defense_evasion", ["T1112"],
     _all(_eq("api.operation", "registry_set"),
          _in("api.name", ["RegRenameKey", "NtRenameKey"]), _SENSITIVE_CALLER),
     "可疑目录进程调用 RegRenameKey/NtRenameKey。", 90.0, operation="registry_set")
_add("reg_rename_to_security_name", "重命名注册表键为安全服务名称", "high", "alert",
     "defense_evasion", ["T1112"],
     _all(_eq("api.operation", "registry_set"),
          _in("api.name", ["RegRenameKey", "NtRenameKey"]),
          _contains(_REG_TARGET, "dreamav")),
     "将注册表键重命名为包含 DreamAV 的名称。", 92.0, operation="registry_set")
_add("reg_create_sensitive", "在敏感系统键下新建子键", "high", "alert",
     "persistence", ["T1112"],
     _all(_eq("api.operation", "registry_set"),
          _in("api.name", ["RegCreateKeyExW", "RegCreateKeyExA", "NtCreateKey"]),
          _any(_contains(_REG, r"\currentversion\winlogon"), _contains(_REG, r"\control\lsa"),
               _contains(_REG, r"\software\dreamav")),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方在 Winlogon/LSA/DreamAV 键下创建子键。", 86.0, operation="registry_set")
_add("reg_set_payload_script_host", "脚本宿主写入可疑命令到注册表", "medium", "alert",
     "execution", ["T1059"],
     _all(_eq("api.operation", "registry_set"), _SCRIPT_HOST_CALLER,
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_REGEX)),
     "脚本宿主向注册表写入包含 PowerShell/mshta/脚本宿主的载荷。", 78.0, operation="registry_set")
_add("reg_set_executable_suspicious_path", "注册表写入可疑目录可执行路径", "medium", "alert",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_PATH_REGEX),
          _regex(_REG_DATA, _EXECUTABLE_EXT_REGEX)),
     "注册表值包含位于公共/下载/临时目录的可执行文件路径。", 76.0, operation="registry_set")


# ===========================================================================
# 5. 文件、启动盘与模块侧加载（T1485 / T1490 / T1546 / T1574.001）
# ===========================================================================
_FILE = "object.file_path"
_FILE_TARGET = "object.file_target"

_BOOT_KERNEL_FILES = {
    "ntoskrnl": r"*\ntoskrnl.exe",
    "hal": r"*\hal.dll",
    "ci": r"*\ci.dll",
    "bootmgr": r"*\bootmgr*",
    "winload": r"*\winload.exe",
    "winload_efi": r"*\winload.efi",
    "winresume": r"*\winresume.exe",
    "winresume_efi": r"*\winresume.efi",
}
_CORE_SYSTEM_FILES = {
    "lsass": r"*\lsass.exe",
    "services": r"*\services.exe",
    "winlogon": r"*\winlogon.exe",
    "wininit": r"*\wininit.exe",
    "csrss": r"*\csrss.exe",
    "smss": r"*\smss.exe",
}
_SYSTEM_DLL_FILES = {
    "kernel32": r"*\kernel32.dll",
    "ntdll": r"*\ntdll.dll",
    "advapi32": r"*\advapi32.dll",
    "user32": r"*\user32.dll",
    "rpcrt4": r"*\rpcrt4.dll",
    "ole32": r"*\ole32.dll",
    "lsasrv": r"*\lsasrv.dll",
}
_HIVE_FILES = {
    "sam": r"*\system32\config\sam",
    "system": r"*\system32\config\system",
    "security": r"*\system32\config\security",
    "default": r"*\system32\config\default",
    "software": r"*\system32\config\software",
    "bcd": r"*\boot\bcd",
}
_STARTUP_DIR_PATTERNS = (
    r"*\Start Menu\Programs\Startup\*",
    r"*\Microsoft\Windows\Start Menu\Programs\Startup\*",
    r"*\Windows\Start Menu\Programs\StartUp\*",
)


def _file_rules(slug: str, title: str, operation: str, patterns: dict[str, str],
                category: str, mitre: list[str], description: str, score: float) -> None:
    for name, pattern in patterns.items():
        _add(f"{slug}_{name}", f"{title}（{name}）", "critical", "block", category, mitre,
             _all(_path(_FILE, pattern), _NOT_KERNEL_OWNED_CALLER), description, score,
             operation=operation)


_file_rules("delete_boot_kernel", "删除启动/内核文件", "file_delete", _BOOT_KERNEL_FILES,
            "impact", ["T1485", "T1562.001"],
            "非受信目录调用方删除 Windows 启动管理器、内核或启动加载文件，可能导致系统无法启动。", 98.0)
_file_rules("delete_core_system", "删除关键系统可执行文件", "file_delete", _CORE_SYSTEM_FILES,
            "impact", ["T1485", "T1562.001"],
            "非受信目录调用方删除 lsass/winlogon/services 等关键系统进程映像。", 97.0)
_file_rules("delete_system_dll", "删除核心系统 DLL", "file_delete", _SYSTEM_DLL_FILES,
            "impact", ["T1485"],
            "非受信目录调用方删除 ntdll/kernel32/advapi32 等核心系统 DLL。", 95.0)
_file_rules("delete_hive", "删除注册表配置单元或 BCD", "file_delete", _HIVE_FILES,
            "impact", ["T1485", "T1490"],
            "非受信目录调用方删除 SAM/SYSTEM/SECURITY/SOFTWARE 配置单元或 BCD 存储。", 98.0)

_add("delete_dreamav", "删除 DreamAV 文件", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_any_path(_FILE, _DREAMAV_PATTERNS), _NOT_DREAMAV_CALLER),
     "外部调用方尝试删除 DreamAV 程序、驱动或配置目录下的文件。", 99.0, operation="file_delete")
_add("delete_driver_suspicious_caller", "可疑目录进程删除驱动文件", "critical", "block",
     "impact", ["T1562.001"],
     _all(_path(_FILE, r"*\Windows\System32\drivers\*"),
          _any(_path(_FILE, r"*.sys"), _path(_FILE, r"*.inf")), _SENSITIVE_CALLER),
     "可疑目录进程删除 System32\\drivers 下的驱动文件。", 94.0, operation="file_delete")
_add("delete_system32_suspicious_caller", "可疑目录进程删除 System32 文件", "high", "block",
     "impact", ["T1485"],
     _all(_path(_FILE, r"*\Windows\System32\*"), _SENSITIVE_CALLER),
     "可疑目录进程删除 Windows\\System32 目录下的文件。", 93.0, operation="file_delete")
_add("delete_shadow_storage_suspicious", "可疑目录进程删除卷影副本文件", "high", "alert",
     "impact", ["T1490"],
     _all(_path(_FILE, r"*\System Volume Information\*"), _SENSITIVE_CALLER),
     "可疑目录进程删除 System Volume Information 下的卷影副本/还原点数据。", 90.0,
     operation="file_delete")
_add("delete_programdata_security", "删除 ProgramData 安全产品数据", "high", "alert",
     "defense_tamper", ["T1562.001"],
     _all(_path(_FILE, r"*\ProgramData\*"), _SENSITIVE_CALLER,
          _any(_path(_FILE, r"*\definition*"), _path(_FILE, r"*\quarantine*"),
               _path(_FILE, r"*\signature*"), _path(_FILE, r"*\logs\*"))),
     "可疑目录进程删除安全软件定义、隔离区或日志数据。", 88.0, operation="file_delete")

# ---- 文件移动 -------------------------------------------------------------
_file_rules("move_boot_kernel", "移动启动/内核文件", "file_move", _BOOT_KERNEL_FILES,
            "impact", ["T1485", "T1562.001"],
            "非受信目录调用方移动 Windows 启动管理器、内核或启动加载文件。", 97.0)
_file_rules("move_core_system", "移动关键系统可执行文件", "file_move", _CORE_SYSTEM_FILES,
            "impact", ["T1485"],
            "非受信目录调用方移动 lsass/winlogon/services 等关键系统文件。", 96.0)
_file_rules("move_system_dll", "移动核心系统 DLL", "file_move", _SYSTEM_DLL_FILES,
            "impact", ["T1485"],
            "非受信目录调用方移动 ntdll/kernel32/advapi32 等核心系统 DLL。", 93.0)
_add("move_to_startup_dir", "移动可执行文件到开机启动目录", "critical", "block",
     "persistence", ["T1547.001"],
     _all(_any_path(_FILE_TARGET, _STARTUP_DIR_PATTERNS),
          _not(_path(_FILE_TARGET, r"*.lnk")),
          _not(_path(_FILE_TARGET, r"*.url")),
          _NOT_KERNEL_OWNED_CALLER),
     "将非快捷方式文件移动到当前用户或公共启动目录实现开机自启。", 95.0, operation="file_move")
_add("move_to_drivers_suspicious", "可疑目录进程向 drivers 目录写入驱动", "critical", "block",
     "persistence", ["T1543.003"],
     _all(_path(_FILE_TARGET, r"*\Windows\System32\drivers\*"), _SENSITIVE_CALLER,
          _NOT_DREAMAV_CALLER),
     "可疑目录进程将文件移动到 System32\\drivers 目录。", 94.0, operation="file_move")
_add("move_to_system32_severe", "公共/回收站/Windows Temp 进程向 System32 写入文件", "critical", "block",
     "impact", ["T1036"],
     _all(_path(_FILE_TARGET, r"*\Windows\System32\*"), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程将文件移动到 Windows\\System32 目录。", 94.0,
     operation="file_move")
_add("move_to_system32_risky", "高风险目录进程向 System32 写入文件", "high", "alert",
     "impact", ["T1036"],
     _all(_path(_FILE_TARGET, r"*\Windows\System32\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程将文件移动到 Windows\\System32 目录（安装器亦可能触发，仅告警）。", 88.0,
     operation="file_move")
_add("move_from_severe_to_trusted", "将高风险目录文件移动到受信目录", "high", "alert",
     "persistence", ["T1036"],
     _all(_SEVERE_CALLER, _any_path(_FILE, _SEVERE_CALLER_PATTERNS),
          _any_path(_FILE_TARGET, _WINDOWS_OWNED_PATTERNS)),
     "公共/回收站/Windows Temp 目录进程将可疑文件移动到 Windows 或 Program Files 目录。", 88.0,
     operation="file_move")
_add("move_dreamav", "移动 DreamAV 文件", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_any_path(_FILE, _DREAMAV_PATTERNS), _NOT_DREAMAV_CALLER),
     "外部调用方尝试移动 DreamAV 程序、驱动或配置目录下的文件。", 99.0, operation="file_move")

# ---- 原始磁盘与设备控制 ---------------------------------------------------
_HIGH_DEVICE_ACCESS = 0x500C0006  # GENERIC_WRITE|GENERIC_ALL|FILE_WRITE_DATA|FILE_APPEND_DATA|WRITE_DAC|WRITE_OWNER
_RAW_DISK_PATTERNS = (r"*PhysicalDrive*", r"*Harddisk*")
_VSS_PATTERNS = (r"*VolumeShadowCopy*",)

_add("device_rawdisk_write", "非系统工具获取原始磁盘写权限", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_open"), _any_path(_FILE, _RAW_DISK_PATTERNS),
          _mask("object.desired_access", _HIGH_DEVICE_ACCESS), _NOT_KERNEL_OWNED_CALLER),
     "Windows/Program Files 之外的进程以写权限打开 PhysicalDrive/Harddisk 设备。", 97.0,
     operation="device_open")
_add("device_rawdisk_write_suspicious", "可疑目录进程以写权限打开原始磁盘", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_open"), _any_path(_FILE, _RAW_DISK_PATTERNS),
          _mask("object.desired_access", _HIGH_DEVICE_ACCESS), _SENSITIVE_CALLER),
     "可疑目录进程以写权限打开原始磁盘设备，疑似引导区/分区破坏。", 98.0,
     operation="device_open")
_add("device_rawdisk_read_suspicious", "可疑目录进程读取原始磁盘", "high", "alert",
     "discovery", ["T1006"],
     _all(_eq("api.operation", "device_open"), _any_path(_FILE, _RAW_DISK_PATTERNS),
          _SENSITIVE_CALLER),
     "可疑目录进程打开原始磁盘设备读取扇区数据。", 88.0, operation="device_open")
_add("device_rawdisk_any", "打开原始磁盘设备", "medium", "alert",
     "impact", ["T1006"],
     _all(_eq("api.operation", "device_open"), _any_path(_FILE, _RAW_DISK_PATTERNS),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程打开原始磁盘设备，作为磁盘级操作观测。", 72.0, operation="device_open")
_add("device_vss_write", "以写权限打开卷影副本设备", "critical", "block",
     "impact", ["T1490"],
     _all(_eq("api.operation", "device_open"), _any_path(_FILE, _VSS_PATTERNS),
          _mask("object.desired_access", _HIGH_DEVICE_ACCESS)),
     "以写权限打开 VolumeShadowCopy 设备，疑似删除或破坏卷影副本。", 96.0, operation="device_open")
_add("device_vss_read_suspicious", "可疑目录进程读取卷影副本设备", "high", "alert",
     "credential_access", ["T1003"],
     _all(_eq("api.operation", "device_open"), _any_path(_FILE, _VSS_PATTERNS), _SENSITIVE_CALLER),
     "可疑目录进程打开卷影副本设备读取历史文件。", 88.0, operation="device_open")
_add("device_volume_write_suspicious", "可疑目录进程写入原始卷设备", "critical", "block",
     "impact", ["T1562.001"],
     _all(_eq("api.operation", "device_open"), _path(_FILE, r"*\Volume*"),
          _mask("object.desired_access", _HIGH_DEVICE_ACCESS), _SENSITIVE_CALLER),
     "可疑目录进程以写权限打开原始卷设备。", 94.0, operation="device_open")
_add("device_volume_read_suspicious", "可疑目录进程读取原始卷设备", "high", "alert",
     "discovery", ["T1006"],
     _all(_eq("api.operation", "device_open"), _path(_FILE, r"*\Volume*"), _SENSITIVE_CALLER),
     "可疑目录进程打开原始卷设备读取扇区。", 86.0, operation="device_open")
_RAW_VOLUME_DRIVE_REGEX = r"(?i)^(\\\\\.\\|\\\\\?\\|\\\?\?\\|\\device\\)[a-z]:$"
_add("device_rawvolume_drive_write", "以写权限打开盘符原始卷设备", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_open"), _regex(_FILE, _RAW_VOLUME_DRIVE_REGEX),
          _mask("object.desired_access", _HIGH_DEVICE_ACCESS), _NOT_KERNEL_OWNED_CALLER),
     "非系统/Program Files 进程以写权限打开 \\\\.\\C: 这类盘符原始卷设备，疑似绕过文件系统直接破坏卷数据。",
     97.0, operation="device_open")
_add("device_rawvolume_drive_read_suspicious", "可疑目录进程读取盘符原始卷", "high", "alert",
     "discovery", ["T1006"],
     _all(_eq("api.operation", "device_open"), _regex(_FILE, _RAW_VOLUME_DRIVE_REGEX),
          _SENSITIVE_CALLER),
     "可疑目录进程打开 \\\\.\\C: 这类盘符原始卷设备读取磁盘布局。", 86.0, operation="device_open")
_add("device_rawvolume_drive_write_data", "直接向盘符原始卷设备写入数据", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_write"), _regex(_FILE, _RAW_VOLUME_DRIVE_REGEX),
          _NOT_KERNEL_OWNED_CALLER),
     "非系统/Program Files 进程通过 WriteFile/NtWriteFile 向 \\\\.\\C: 这类盘符原始卷设备直接写入数据，疑似覆盖卷引导扇区或破坏文件系统。",
     98.0, operation="device_write")
_add("device_rawdisk_write_data", "直接向原始磁盘设备写入数据", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_write"), _any_path(_FILE, _RAW_DISK_PATTERNS),
          _NOT_KERNEL_OWNED_CALLER),
     "非系统/Program Files 进程通过 WriteFile/NtWriteFile 向 PhysicalDrive/Harddisk 设备直接写入数据，疑似覆盖 MBR/GPT 或擦除磁盘。",
     98.0, operation="device_write")
_add("device_volume_write_data", "直接向原始卷设备写入数据", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_write"), _path(_FILE, r"*\Volume*"),
          _NOT_KERNEL_OWNED_CALLER),
     "非系统/Program Files 进程通过 WriteFile/NtWriteFile 向 Volume 设备直接写入数据，疑似绕过文件系统破坏卷内容。",
     96.0, operation="device_write")
_add("device_vss_write_data", "向卷影副本设备直接写入数据", "critical", "block",
     "impact", ["T1490"],
     _all(_eq("api.operation", "device_write"), _any_path(_FILE, _VSS_PATTERNS)),
     "进程通过 WriteFile/NtWriteFile 向 VolumeShadowCopy 设备直接写入数据，疑似破坏卷影副本。",
     96.0, operation="device_write")
_add("section_rawdisk_write", "为原始磁盘/卷设备创建可写内存映射", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "section"), _eq("api.protection_writable", True),
          _any(_any_path(_FILE, _RAW_DISK_PATTERNS),
               _path(_FILE, r"*\Volume*"),
               _regex(_FILE, _RAW_VOLUME_DRIVE_REGEX)),
          _NOT_KERNEL_OWNED_CALLER),
     "非系统/Program Files 进程为原始磁盘、卷或盘符设备创建可写内存映射，疑似绕过 WriteFile 直接改写分区表、引导扇区或卷数据。",
     98.0, operation="section")

_DESTRUCTIVE_IOCTLS = {
    # Values must match Windows SDK ntdddisk.h CTL_CODE definitions:
    # CTL_CODE(IOCTL_DISK_BASE=7, function, METHOD_BUFFERED=0, FILE_READ_ACCESS|FILE_WRITE_ACCESS=3)
    "set_partition_info": 0x0007C008,
    "set_drive_layout": 0x0007C010,
    "format_tracks": 0x0007C018,
    "format_tracks_ex": 0x0007C02C,
    "set_partition_info_ex": 0x0007C04C,
    "set_drive_layout_ex": 0x0007C054,
    "create_disk": 0x0007C058,
    "delete_drive_layout": 0x0007C100,
    "format_drive": 0x0007C3CC,
    # winioctl.h FSCTL_LOCK_VOLUME / FSCTL_DISMOUNT_VOLUME (FILE_DEVICE_FILE_SYSTEM=9)
    "lock_volume": 0x00090018,
    "dismount_volume": 0x00090020,
}
for _name, _code in _DESTRUCTIVE_IOCTLS.items():
    _add(f"ioctl_{_name}_untrusted", f"非受信进程发送破坏性磁盘控制码（{_name}）", "critical", "block",
         "impact", ["T1562.001", "T1485"],
         _all(_eq("api.operation", "device_control"), _eq("object.ioctl_code", _code),
              _NOT_KERNEL_OWNED_CALLER),
         f"Windows/Program Files 之外的进程发送破坏性磁盘 IOCTL {_name}。", 96.0,
         operation="device_control")
_add("ioctl_destructive_any", "发送破坏性磁盘控制码", "medium", "alert",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_control"),
          _in("object.ioctl_code", list(_DESTRUCTIVE_IOCTLS.values())),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程发送写磁盘/改分区/格式化/删除分区布局等破坏性 IOCTL。", 78.0,
     operation="device_control")

# ---- 模块侧加载 -----------------------------------------------------------
_MODULE = "object.module"
_add("module_load_temp_alert", "从 Temp 加载非系统模块", "medium", "alert",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "module_load"), _path(_MODULE, r"*\Temp\*"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程从 Temp 目录加载模块（部分安装器亦会触发，仅告警）。", 78.0,
     operation="module_load")
_add("module_load_suspicious_public", "从公共/下载目录加载非系统模块", "critical", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "module_load"),
          _any_path(_MODULE, (r"*\Users\Public\*", r"*\Downloads\*", r"*Recycle*\*")),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程从公共目录、下载目录或回收站加载模块。", 94.0, operation="module_load")
_add("module_load_severe_caller_appdata", "高风险目录进程加载 AppData 模块", "high", "alert",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "module_load"), _SEVERE_CALLER, _path(_MODULE, r"*\AppData\*")),
     "公共/回收站/Windows Temp 目录进程加载 AppData 目录下的模块。", 89.0,
     operation="module_load")
_add("module_load_script_host", "脚本宿主加载外部模块", "medium", "alert",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "module_load"), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具加载非系统路径模块。", 78.0, operation="module_load")
_add("module_load_dreamav_path", "从 DreamAV 目录之外加载仿冒模块", "high", "alert",
     "defense_evasion", ["T1574.001"],
     _all(_eq("api.operation", "module_load"), _contains(_MODULE, "dreamav"),
          _not(_any_path(_MODULE, (r"*\Program Files\DreamAV\*", r"*\Program Files (x86)\DreamAV\*",
                                   r"*\ProgramData\DreamAV\*")))),
     "LdrLoadDll 加载包含 DreamAV 名称但不在 DreamAV 安装目录的模块。", 88.0,
     operation="module_load")

# 高价值侧加载 DLL：位于系统/Program Files 之外时告警（不直接阻断，避免误伤正常自带运行库）
_SIDELOAD_DLLS = (
    "version.dll", "winmm.dll", "dbghelp.dll", "cryptsp.dll", "dwmapi.dll",
    "uxtheme.dll", "propsys.dll", "comctl32.dll", "profapi.dll", "mswsock.dll",
    "wshbth.dll", "mpr.dll", "netutils.dll", "srvcli.dll", "wlbsctrl.dll",
    "textinputframework.dll", "edputil.dll", "windowscodecs.dll", "d3d9.dll",
    "usp10.dll", "msimg32.dll", "olepro32.dll", "rasadhlp.dll", "secur32.dll",
    "userenv.dll", "winhttp.dll", "wininet.dll", "urlmon.dll", "ncrypt.dll",
    "ntasn1.dll", "wldap32.dll", "iertutil.dll", "wintrust.dll",
)
for _dll in _SIDELOAD_DLLS:
    _slug = _dll.rsplit(".", 1)[0].replace("_", "-")
    if _slug == "winmm":
        _slug = "winmm"
    _add(f"sideload_{_slug}", f"侧加载候选模块 {_dll}", "high", "alert",
         "persistence", ["T1574.001"],
         _all(_eq("api.operation", "module_load"), _path(_MODULE, f"*\\{_dll}"),
              _any_path(_MODULE, _SUSPICIOUS_TARGET_PATTERNS), _NOT_KERNEL_OWNED_CALLER),
         f"从临时/公共/下载/回收站目录加载高价值 DLL {_dll}，疑似 DLL 侧加载。", 88.0,
         operation="module_load")

# ---- DLL 搜索路径劫持（T1574.001/T1574.002）--------------------------------
_DLL_SEARCH_PATH_APIS = ["SetDllDirectoryA", "SetDllDirectoryW", "AddDllDirectory"]
_add("dll_search_path_risky_dir", "将 DLL 搜索目录设为临时/公共/下载/回收站或网络路径",
     "critical", "block", "persistence", ["T1574.001", "T1574.002"],
     _all(_eq("api.operation", "module_load"), _in("api.name", _DLL_SEARCH_PATH_APIS),
          _any(_any_path(_MODULE, _SUSPICIOUS_TARGET_PATTERNS),
               _regex(_MODULE, r"(?i)^\\\\"))),
     "调用 SetDllDirectory/AddDllDirectory 把 DLL 搜索目录指向临时/公共/下载/回收站或 UNC 网络路径，疑似 DLL 搜索顺序劫持。",
     94.0, operation="module_load")
_add("dll_search_path_relative", "将 DLL 搜索目录设为相对或上级遍历路径", "high", "alert",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "module_load"), _in("api.name", _DLL_SEARCH_PATH_APIS),
          _regex(_MODULE, r"(?i)^(\.\\|\.\.\\|[a-z]:[^\\])")),
     "调用 SetDllDirectory/AddDllDirectory 把 DLL 搜索目录设为相对路径、上级目录遍历或盘符相对路径，篡改 DLL 搜索顺序。",
     86.0, operation="module_load")

# ---- DLL 模块删除/移动与硬链接/符号链接植入（T1574.001）--------------------
_SYSTEM_DLL_PATH_REGEX = r"(?i)^.*\\windows\\(system32|syswow64|winsxs)\\.*\.(dll|ocx|cpl)$"
_PROGRAM_DLL_PATH_REGEX = r"(?i)^.*\\program files( \(x86\))?\\.*\.(dll|ocx|cpl)$"
_DLL_LINK_APIS = ["CreateHardLinkA", "CreateHardLinkW",
                  "CreateSymbolicLinkA", "CreateSymbolicLinkW"]
_add("delete_system_dll_module", "删除系统目录 DLL 模块", "critical", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "file_delete"), _regex(_FILE, _SYSTEM_DLL_PATH_REGEX),
          _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程删除 System32/SysWOW64/WinSxS 中的 DLL/OCX/CPL 模块，疑似为同名恶意模块让位实施 DLL 劫持。",
     95.0, operation="file_delete")
_add("move_system_dll_module", "移动或重命名系统目录 DLL 模块", "critical", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "file_move"), _regex(_FILE, _SYSTEM_DLL_PATH_REGEX),
          _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程移动或重命名 System32/SysWOW64/WinSxS 中的 DLL 模块，疑似为 DLL 劫持清理/替换文件。",
     95.0, operation="file_move")
_add("delete_program_dll_module", "可疑进程删除程序目录 DLL 模块", "high", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "file_delete"), _regex(_FILE, _PROGRAM_DLL_PATH_REGEX),
          _SENSITIVE_CALLER),
     "来自临时/公共/下载/AppData 目录的进程删除 Program Files 下的 DLL/OCX/CPL 模块，疑似为 DLL 侧加载让位。",
     90.0, operation="file_delete")
_add("move_program_dll_module", "可疑进程移动或重命名程序目录 DLL 模块", "high", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "file_move"), _regex(_FILE, _PROGRAM_DLL_PATH_REGEX),
          _SENSITIVE_CALLER),
     "来自临时/公共/下载/AppData 目录的进程移动或重命名 Program Files 下的 DLL 模块，疑似实施 DLL 侧加载/劫持。",
     90.0, operation="file_move")
_add("link_dll_into_system_dir", "通过硬链接/符号链接向系统目录植入 DLL", "critical", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "file_write"), _in("api.name", _DLL_LINK_APIS),
          _regex(_FILE, _SYSTEM_DLL_PATH_REGEX), _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程调用 CreateHardLink/CreateSymbolicLink 在系统目录创建 DLL/OCX/CPL 链接，疑似 DLL 植入/劫持。",
     96.0, operation="file_write")
_add("link_dll_into_program_dir", "可疑进程通过链接向程序目录植入 DLL", "high", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "file_write"), _in("api.name", _DLL_LINK_APIS),
          _regex(_FILE, _PROGRAM_DLL_PATH_REGEX), _SENSITIVE_CALLER),
     "来自临时/公共/下载/AppData 目录的进程通过硬链接/符号链接在 Program Files 创建 DLL 模块链接，疑似 DLL 侧加载植入。",
     91.0, operation="file_write")


# ===========================================================================
# 6. 驱动加载与卸载（T1543.003 / T1562.001 / T1014）
# ===========================================================================
_DRIVER_PATH = "object.driver_path"
_DRIVER_SERVICE = "object.driver_service"
_PROTECTED_DRIVER_SERVICES = (
    "dreamavkernel", "dreamavfilter", "dreamavwfp", "dreamavguard", "dreamavarp",
    "dreamavapiguard", "wdfilter", "wdboot", "wdnisdrv", "mssense", "mssecflt",
)

_add("driver_load_temp", "从 Temp 目录加载内核驱动", "critical", "block",
     "rootkit", ["T1014", "T1543.003"],
     _path(_DRIVER_PATH, r"*\Temp\*"),
     "驱动映像路径位于 Temp 目录。", 97.0, operation="driver_load")
_add("driver_load_public", "从公共/用户目录加载内核驱动", "critical", "block",
     "rootkit", ["T1014", "T1543.003"],
     _all(_eq("api.operation", "driver_load"),
          _any_path(_DRIVER_PATH, (r"*\Users\Public\*", r"*\AppData\*", r"*\Downloads\*",
                                   r"*Recycle*\*"))),
     "驱动映像路径位于公共目录、AppData 或下载目录。", 97.0, operation="driver_load")
_add("driver_load_suspicious_caller", "可疑目录进程加载内核驱动", "critical", "block",
     "rootkit", ["T1014", "T1543.003"],
     _all(_eq("api.operation", "driver_load"), _SENSITIVE_CALLER),
     "可疑目录进程调用 NtLoadDriver 加载内核驱动。", 96.0, operation="driver_load")
_add("driver_load_script_host", "脚本宿主加载内核驱动", "critical", "block",
     "rootkit", ["T1014"],
     _all(_eq("api.operation", "driver_load"), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具调用 NtLoadDriver。", 94.0, operation="driver_load")
_add("driver_load_service_suspicious_name", "可疑名称服务加载内核驱动", "high", "alert",
     "rootkit", ["T1014"],
     _all(_eq("api.operation", "driver_load"),
          _regex(_DRIVER_SERVICE, r"(?i)(^|\\)(temp|test|demo|poc|hack|root|evil|bad|tmp)[\\_0-9]*")),
     "驱动服务名包含临时/测试/可疑前缀。", 82.0, operation="driver_load")
_add("driver_load_path_suspicious_ext", "驱动映像不在标准驱动目录", "high", "alert",
     "rootkit", ["T1014"],
     _all(_eq("api.operation", "driver_load"), _path(_DRIVER_PATH, r"*.sys"),
          _not(_any_path(_DRIVER_PATH, (r"*\Windows\System32\drivers\*", r"*\Windows\System32\*",
                                        r"*\Program Files\*", r"*\Program Files (x86)\*")))),
     "驱动映像位于非标准目录，可能为手工部署的恶意驱动。", 86.0, operation="driver_load")

_add("driver_unload_security", "卸载安全或 DreamAV 驱动", "critical", "block",
     "defense_tamper", ["T1562.001", "T1014"],
     _all(_eq("api.operation", "driver_unload"),
          _any(*[_leaf(_DRIVER_SERVICE, "iequals", name) for name in _PROTECTED_DRIVER_SERVICES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方通过 NtUnloadDriver 卸载安全防护或 DreamAV 驱动服务。", 97.0,
     operation="driver_unload")
_add("driver_unload_dreamav_path", "卸载 DreamAV 驱动映像", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "driver_unload"), _any_path(_DRIVER_PATH, _DREAMAV_PATTERNS),
          _NOT_DREAMAV_CALLER),
     "外部调用方通过 NtUnloadDriver 卸载 DreamAV 安装目录下的驱动。", 99.0,
     operation="driver_unload")
_add("driver_unload_suspicious_caller", "可疑目录进程卸载驱动", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "driver_unload"), _SENSITIVE_CALLER),
     "可疑目录进程调用 NtUnloadDriver。", 93.0, operation="driver_unload")
_add("driver_unload_script_host", "脚本宿主卸载驱动", "high", "alert",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "driver_unload"), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具调用 NtUnloadDriver。", 88.0, operation="driver_unload")
_add("driver_unload_any", "卸载内核驱动", "medium", "alert",
     "defense_tamper", ["T1562.001"],
     _eq("api.operation", "driver_unload"),
     "任意进程卸载内核驱动，作为驱动生命周期观测。", 72.0, operation="driver_unload")


# ===========================================================================
# 7. 网络下载与外联（T1105 / T1071 / T1041）
# ===========================================================================
_URL = "object.url"
_HOST = "object.network_host"
_PORT = "object.network_port"

_add("download_to_startup", "下载文件到启动目录", "critical", "block",
     "persistence", ["T1105", "T1547.001"],
     _all(_eq("api.operation", "network_download"), _any_path(_FILE, _STARTUP_DIR_PATTERNS)),
     "通过 URLDownloadToFile/InternetOpenUrl 下载到开机启动目录。", 96.0, operation="network_download")
_add("download_to_drivers", "下载文件到 drivers 目录", "critical", "block",
     "persistence", ["T1105", "T1543.003"],
     _all(_eq("api.operation", "network_download"), _path(_FILE, r"*\Windows\System32\drivers\*")),
     "下载文件保存到 System32\\drivers 目录。", 96.0, operation="network_download")
_add("download_to_system32", "下载文件到 System32 目录", "critical", "block",
     "persistence", ["T1105"],
     _all(_eq("api.operation", "network_download"), _path(_FILE, r"*\Windows\System32\*")),
     "下载文件保存到 System32 目录。", 95.0, operation="network_download")
_add("download_executable_suspicious", "高风险目录进程下载可执行/脚本文件", "high", "alert",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"), _SEVERE_CALLER,
          _regex(_FILE, _EXECUTABLE_EXT_REGEX)),
     "公共/回收站/Windows Temp 目录进程下载 exe/dll/ps1/bat 等可执行或脚本文件到本地。", 88.0,
     operation="network_download")
_add("download_script_host", "脚本宿主下载文件", "high", "alert",
     "execution", ["T1105", "T1059"],
     _all(_eq("api.operation", "network_download"), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具调用网络下载 API。", 88.0, operation="network_download")
_add("download_http_executable", "通过明文 HTTP 下载可执行文件", "high", "alert",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, r"(?i)^http://"),
          _regex(_FILE, _EXECUTABLE_EXT_REGEX)),
     "通过明文 HTTP 下载可执行文件或脚本。", 86.0, operation="network_download")
_add("download_http_executable_suspicious", "高风险目录进程通过明文 HTTP 下载可执行文件", "high", "block",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, r"(?i)^http://"),
          _regex(_FILE, _EXECUTABLE_EXT_REGEX), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程通过明文 HTTP 下载可执行文件或脚本。", 92.0,
     operation="network_download")
_add("download_url_archive_or_script", "下载脚本/压缩包到可疑目录", "medium", "alert",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)\.(ps1|vbs|vbe|js|jse|hta|bat|cmd|scr|zip|rar|7z|iso|img|lnk)(\?|$)"),
          _regex(_FILE, _SUSPICIOUS_PAYLOAD_PATH_REGEX)),
     "从网络下载脚本、压缩包或镜像文件到公共/下载/临时目录。", 78.0, operation="network_download")
_add("download_url_raw_ip", "从裸 IP 地址下载文件", "high", "alert",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?(/|$)"),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程从裸 IP 地址下载文件，常见于恶意载荷投递。", 88.0,
     operation="network_download")
_add("download_url_raw_ip_suspicious", "可疑目录进程从裸 IP 下载文件", "high", "block",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?(/|$)"), _HIGH_RISK_CALLER),
     "高风险目录进程从裸 IP 地址下载文件。", 93.0, operation="network_download")
_add("download_url_onion", "从 Tor 隐藏服务下载文件", "high", "alert",
     "command_and_control", ["T1105", "T1090.003"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, r"(?i)\.onion(/|$)")),
     "URL 指向 .onion 隐藏服务。", 90.0, operation="network_download")
_add("download_url_shortener", "通过短链接下载文件", "medium", "alert",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://(bit\.ly|t\.cn|tinyurl\.com|goo\.gl|is\.gd|cutt\.ly|"
                       r"rb\.gy|shorturl\.at|ow\.ly)/")),
     "URL 使用短链接服务下载文件，目标地址被隐藏。", 78.0, operation="network_download")
_add("download_windows_temp_suspicious", "可疑目录进程下载到 Windows\\Temp", "high", "block",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"), _SENSITIVE_CALLER,
          _path(_FILE, r"*\Windows\Temp\*")),
     "可疑目录进程将文件下载到 Windows\\Temp 目录。", 90.0, operation="network_download")
_add("download_to_public_or_downloads", "下载可执行文件到公共/下载/Windows Temp", "medium", "alert",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_FILE, r"(?i)(\\users\\public\\|\\downloads\\|\\windows\\temp\\)"),
          _regex(_FILE, _EXECUTABLE_EXT_REGEX)),
     "下载可执行或脚本文件到公共/下载/Windows Temp 目录。", 78.0, operation="network_download")

_COMMON_C2_PORTS = [4444, 1337, 31337, 6667, 6697, 9001, 9050, 1080, 4443, 5555, 7777,
                    8888, 9999, 12345, 27374, 65535]
_TOP_BACKDOOR_PORTS = [4444, 1337, 31337, 12345, 27374]
_REMOTE_ADMIN_PORTS = [22, 23, 445, 139, 3389, 5900, 5985, 5986]
_SUSPECT_HOST_REGEX = (
    r"(?i)(\.ngrok\.io|\.serveo\.net|\.trycloudflare\.com|\.duckdns\.org|\.no-ip\.org|"
    r"\.ddns\.net|\.hopto\.org|\.zapto\.org|\.sytes\.net|\.3utilities\.com|\.onion)$"
)
_FREE_TLD_REGEX = r"(?i)\.(tk|ml|ga|cf|gq|top|xyz|click|buzz|cyou|rest)(:\d+)?$"
_RAW_IP_HOST_REGEX = r"(?i)^\d{1,3}(\.\d{1,3}){3}$"

_add("connect_top_backdoor_port", "连接高危后门端口", "medium", "alert",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _TOP_BACKDOOR_PORTS),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接 4444/1337/31337/12345/27374 等常见后门端口。", 82.0,
     operation="network_connect")
_add("connect_top_backdoor_port_suspicious", "可疑目录进程连接高危后门端口", "high", "block",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _TOP_BACKDOOR_PORTS),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接常见后门端口。", 93.0, operation="network_connect")
_add("connect_c2_port", "连接非常见端口", "medium", "alert",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _COMMON_C2_PORTS),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接非常见服务端口，可能为 C2 或代理通道。", 74.0,
     operation="network_connect")
_add("connect_c2_port_suspicious", "可疑目录进程连接非常见端口", "high", "block",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _COMMON_C2_PORTS),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接非常见端口。", 90.0, operation="network_connect")
_add("connect_raw_ip_host", "连接裸 IP 主机", "medium", "alert",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _RAW_IP_HOST_REGEX),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接裸 IP 地址。", 74.0, operation="network_connect")
_add("connect_raw_ip_host_suspicious", "可疑目录进程连接裸 IP 主机", "high", "block",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _RAW_IP_HOST_REGEX),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接裸 IP 地址。", 90.0, operation="network_connect")
_add("connect_suspicious_tunnel_domain", "连接动态 DNS/隧道域名", "medium", "alert",
     "command_and_control", ["T1071", "T1090"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _SUSPECT_HOST_REGEX),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接动态 DNS 或内网穿透隧道域名。", 78.0,
     operation="network_connect")
_add("connect_suspicious_tunnel_domain_caller", "可疑目录进程连接动态 DNS/隧道域名", "high", "block",
     "command_and_control", ["T1071", "T1090"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _SUSPECT_HOST_REGEX),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接动态 DNS 或隧道域名。", 91.0, operation="network_connect")
_add("connect_free_tld", "连接免费顶级域主机", "low", "alert",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _FREE_TLD_REGEX),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接 .tk/.ml/.ga/.cf/.gq/.top/.xyz 等滥用较多的免费顶级域。",
     62.0, operation="network_connect")
_add("connect_free_tld_suspicious", "可疑目录进程连接免费顶级域主机", "high", "alert",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _FREE_TLD_REGEX),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接免费顶级域主机。", 84.0, operation="network_connect")
_add("connect_remote_admin_port_suspicious", "可疑目录进程连接远程管理端口", "high", "block",
     "lateral_movement", ["T1021", "T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _REMOTE_ADMIN_PORTS),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接 SSH/SMB/RDP/WinRM/VNC 等远程管理端口。", 90.0,
     operation="network_connect")
_add("connect_remote_admin_port_any", "连接远程管理端口", "medium", "alert",
     "lateral_movement", ["T1021"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _REMOTE_ADMIN_PORTS),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接 SSH/SMB/RDP/WinRM/VNC 等远程管理端口，作为横向移动观测。",
     72.0, operation="network_connect")
_add("connect_temp_unusual_port", "高风险目录进程连接非常见端口", "high", "alert",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _HIGH_RISK_CALLER,
          _not(_in(_PORT, [80, 443, 8080, 8443]))),
     "临时/公共/下载目录进程连接非常见 HTTP 端口。", 86.0, operation="network_connect")


# ===========================================================================
# 8. 防御规避、凭据与令牌（T1562 / T1620 / T1134 / T1555）
# ===========================================================================
_INFO_CLASS = "object.information_class"
_INFO_VALUE = "object.information_value"
_PRIV_MASK = "object.privilege_mask"

_add("evasion_hide_thread_suspicious", "可疑目录进程隐藏线程", "critical", "block",
     "defense_evasion", ["T1564.003", "T1622"],
     _all(_eq("api.operation", "defense_evasion"), _eq(_INFO_CLASS, 17), _SENSITIVE_CALLER),
     "调用 NtSetInformationThread(ThreadHideFromDebugger) 隐藏线程。", 94.0,
     operation="defense_evasion")
_add("evasion_hide_thread_any", "隐藏线程（反调试）", "medium", "alert",
     "defense_evasion", ["T1622"],
     _all(_eq("api.operation", "defense_evasion"), _eq(_INFO_CLASS, 17),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程调用 ThreadHideFromDebugger 隐藏线程。", 78.0, operation="defense_evasion")
_add("evasion_hide_thread_script", "脚本宿主隐藏线程", "high", "block",
     "defense_evasion", ["T1622"],
     _all(_eq("api.operation", "defense_evasion"), _eq(_INFO_CLASS, 17), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具隐藏线程。", 92.0, operation="defense_evasion")
_add("evasion_thread_break_on_termination", "设置线程终止即中断进程", "medium", "alert",
     "defense_evasion", ["T1622"],
     _all(_eq("api.operation", "defense_evasion"), _eq("api.name", "NtSetInformationThread"),
          _eq(_INFO_CLASS, 29), _eq(_INFO_VALUE, 1), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程设置 ThreadBreakOnTermination，线程退出时触发调试中断。", 78.0,
     operation="defense_evasion")
_add("evasion_thread_break_suspicious", "可疑进程设置线程终止调试中断", "critical", "block",
     "defense_evasion", ["T1622"],
     _all(_eq("api.operation", "defense_evasion"), _eq(_INFO_CLASS, 29), _eq(_INFO_VALUE, 1),
          _SENSITIVE_CALLER),
     "可疑目录进程设置 ThreadBreakOnTermination。", 93.0, operation="defense_evasion")
_add("evasion_process_break_on_termination", "设置进程终止即中断", "medium", "alert",
     "defense_evasion", ["T1622"],
     _all(_eq("api.operation", "defense_evasion"), _eq("api.name", "NtSetInformationProcess"),
          _eq(_INFO_CLASS, 29), _eq(_INFO_VALUE, 1), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程设置 ProcessBreakOnTermination，进程退出时触发调试中断。", 78.0,
     operation="defense_evasion")
_add("evasion_process_instrumentation", "设置进程插桩回调", "high", "alert",
     "defense_evasion", ["T1562"],
     _all(_eq("api.operation", "defense_evasion"), _eq(_INFO_CLASS, 40),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程设置 ProcessInstrumentationCallback，可劫持系统调用返回路径。", 84.0,
     operation="defense_evasion")
_add("evasion_process_instrumentation_suspicious", "可疑进程设置插桩回调", "critical", "block",
     "defense_evasion", ["T1562"],
     _all(_eq("api.operation", "defense_evasion"), _eq(_INFO_CLASS, 40), _SENSITIVE_CALLER),
     "可疑目录进程设置 ProcessInstrumentationCallback。", 94.0, operation="defense_evasion")
_add("evasion_process_instrumentation_script", "脚本宿主设置插桩回调", "high", "block",
     "defense_evasion", ["T1562"],
     _all(_eq("api.operation", "defense_evasion"), _eq(_INFO_CLASS, 40), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具设置进程插桩回调。", 92.0, operation="defense_evasion")

# ---- DPAPI 解密 -----------------------------------------------------------
_add("dpapi_suspicious_caller", "高风险目录进程调用 DPAPI 解密", "high", "block",
     "credential_access", ["T1555.004", "T1555.003"],
     _all(_eq("api.operation", "dpapi_decrypt"), _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程调用 CryptUnprotectData 解密 DPAPI 数据，疑似窃取浏览器/系统凭据。", 93.0,
     operation="dpapi_decrypt")
_add("dpapi_appdata_caller", "AppData 进程解密较大 DPAPI 数据", "medium", "alert",
     "credential_access", ["T1555"],
     _all(_eq("api.operation", "dpapi_decrypt"), _path("subject.image", r"*\AppData\*"),
          _gte("object.size", 4096)),
     "AppData 目录进程解密 4 KiB 以上 DPAPI 密文（按用户安装应用可能触发，仅告警）。", 78.0,
     operation="dpapi_decrypt")
_add("dpapi_script_host", "脚本宿主调用 DPAPI 解密", "high", "block",
     "credential_access", ["T1555"],
     _all(_eq("api.operation", "dpapi_decrypt"), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具调用 DPAPI 解密。", 92.0, operation="dpapi_decrypt")
_add("dpapi_large_blob_suspicious", "高风险目录进程解密大块 DPAPI 数据", "high", "alert",
     "credential_access", ["T1555"],
     _all(_eq("api.operation", "dpapi_decrypt"), _gte("object.size", 8192), _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程对较大 DPAPI 密文执行解密。", 86.0, operation="dpapi_decrypt")
_add("dpapi_from_non_trusted_directory", "高风险目录进程解密 DPAPI 数据", "medium", "alert",
     "credential_access", ["T1555"],
     _all(_eq("api.operation", "dpapi_decrypt"), _HIGH_RISK_CALLER,
          _gte("object.size", 4096)),
     "临时/公共/下载目录进程解密 4 KiB 以上 DPAPI 数据。", 82.0,
     operation="dpapi_decrypt")

# ---- 令牌使用与特权修改 ---------------------------------------------------
_add("token_use_suspicious_caller", "可疑目录进程使用令牌操作", "high", "block",
     "privilege_escalation", ["T1134"],
     _all(_eq("api.operation", "token_use"), _SENSITIVE_CALLER),
     "可疑目录进程冒用/复制令牌或使用令牌创建进程。", 94.0, operation="token_use")
_add("token_use_script_host", "脚本宿主使用令牌操作", "high", "block",
     "privilege_escalation", ["T1134"],
     _all(_eq("api.operation", "token_use"), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具冒用/复制令牌或使用令牌创建进程。", 92.0, operation="token_use")
_add("token_use_remote_sensitive_caller", "可疑进程使用远程令牌", "critical", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token_use"), _eq("object.remote", True), _SENSITIVE_CALLER),
     "可疑目录进程使用来源为其他进程的高权限令牌。", 96.0, operation="token_use")
_add("token_use_dreamav_impersonation", "非受信进程冒用高权限令牌", "medium", "alert",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token_use"),
          _in("api.name", ["ImpersonateLoggedOnUser", "SetThreadToken"]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程调用 ImpersonateLoggedOnUser/SetThreadToken 切换线程令牌。", 78.0,
     operation="token_use")
_add("token_privilege_remote_debug", "远程令牌启用调试/系统特权", "critical", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"), _in("api.name", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]),
          _mask(_PRIV_MASK, 0x1F), _eq("object.remote", True)),
     "对来源为其他进程的令牌启用 SeDebug/SeTcb/SeAssignPrimaryToken/SeCreateToken/SeLoadDriver 特权。", 96.0,
     operation="token")
_add("token_privilege_suspicious_caller", "可疑目录进程启用高危令牌特权", "high", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]),
          _mask(_PRIV_MASK, 0x1F), _SENSITIVE_CALLER),
     "可疑目录进程启用调试/系统/加载驱动等高危令牌特权。", 93.0, operation="token")
_add("token_privilege_script_host", "脚本宿主启用高危令牌特权", "high", "alert",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]),
          _mask(_PRIV_MASK, 0x1F), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具启用高危令牌特权（管理员脚本亦可能触发，仅告警）。", 88.0,
     operation="token")
_add("token_privilege_debug_any", "进程启用高危令牌特权", "medium", "alert",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]),
          _mask(_PRIV_MASK, 0x1F), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程启用 SeDebug/SeTcb/SeAssignPrimaryToken/SeCreateToken/SeLoadDriver 特权。", 74.0,
     operation="token")
_add("token_privilege_backup_restore", "启用备份/还原/取得所有权特权", "medium", "alert",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]),
          _mask(_PRIV_MASK, 0x0E0), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程启用 SeBackup/SeRestore/SeTakeOwnership 特权，可能读取受保护文件。", 74.0,
     operation="token")
_add("token_set_information_remote", "修改远程令牌信息", "critical", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["SetTokenInformation", "NtSetInformationToken"]),
          _eq("object.remote", True)),
     "对来源为其他进程的令牌调用 SetTokenInformation/NtSetInformationToken。", 95.0,
     operation="token")
_add("token_set_information_suspicious", "可疑目录进程修改令牌信息", "high", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["SetTokenInformation", "NtSetInformationToken"]), _SENSITIVE_CALLER),
     "可疑目录进程调用 SetTokenInformation/NtSetInformationToken 修改令牌。", 93.0,
     operation="token")
_add("token_duplicate_suspicious", "可疑目录进程复制令牌", "high", "alert",
     "privilege_escalation", ["T1134"],
     _all(_eq("api.operation", "token"), _eq("api.name", "DuplicateTokenEx"),
          _SENSITIVE_CALLER),
     "可疑目录进程调用 DuplicateTokenEx 复制令牌。", 88.0, operation="token")


# ===========================================================================
# 9. 命名管道与 RPC（T1021.003 / T1055）
# ===========================================================================
_PIPE = "object.pipe_name"
_SENSITIVE_PIPES = (
    "lsarpc", "samr", "svcctl", "winreg", "spoolss", "epmapper", "atsvc",
    "schedsvc", "netlogon", "lsass", "samss", "dnscache",
)

for _pipe in _SENSITIVE_PIPES:
    _add(f"pipe_open_{_pipe}_suspicious", f"可疑目录进程访问敏感 RPC 管道（{_pipe}）", "high", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_open"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _SENSITIVE_CALLER),
         f"可疑目录进程打开系统命名管道 \\\\.\\pipe\\{_pipe}。", 92.0, operation="pipe_open")
    _add(f"pipe_create_{_pipe}_untrusted", f"非系统进程创建敏感 RPC 管道（{_pipe}）", "critical", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_create"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _NOT_KERNEL_OWNED_CALLER),
         f"非 Windows/Program Files 进程创建 \\\\.\\pipe\\{_pipe}，疑似命名管道仿冒。", 96.0,
         operation="pipe_create")

_add("pipe_open_sensitive_script_host", "脚本宿主访问敏感 RPC 管道", "high", "block",
     "lateral_movement", ["T1021.003"],
     _all(_eq("api.operation", "pipe_open"),
          _any(*[_path(_PIPE, f"*\\pipe\\{p}") for p in _SENSITIVE_PIPES]),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具访问系统 RPC 命名管道。", 92.0, operation="pipe_open")
_add("pipe_open_sensitive_untrusted", "非受信进程访问敏感 RPC 管道", "high", "alert",
     "lateral_movement", ["T1021.003"],
     _all(_eq("api.operation", "pipe_open"),
          _any(*[_path(_PIPE, f"*\\pipe\\{p}") for p in _SENSITIVE_PIPES]),
          _NOT_KERNEL_OWNED_CALLER),
     "Windows/Program Files 之外的进程访问系统 RPC 命名管道。", 86.0, operation="pipe_open")
_add("pipe_create_suspicious_caller", "高风险目录进程创建命名管道", "medium", "alert",
     "lateral_movement", ["T1021.003"],
     _all(_eq("api.operation", "pipe_create"), _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程创建命名管道，疑似横向通信或仿冒服务。", 78.0, operation="pipe_create")
_add("pipe_open_suspicious_caller", "高风险目录进程打开命名管道", "medium", "alert",
     "lateral_movement", ["T1021.003"],
     _all(_eq("api.operation", "pipe_open"), _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程打开命名管道。", 76.0, operation="pipe_open")
_add("pipe_create_sensitive_browser_office", "浏览器/办公进程创建敏感管道", "high", "block",
     "lateral_movement", ["T1021.003"],
     _all(_eq("api.operation", "pipe_create"),
          _any(*[_path(_PIPE, f"*\\pipe\\{p}") for p in _SENSITIVE_PIPES]),
          _BROWSER_OFFICE_CALLER),
     "浏览器或办公进程创建系统 RPC 命名管道。", 90.0, operation="pipe_create")


# ===========================================================================
# 10. 扩展覆盖：命令行、注册表、服务、内存、网络、凭据、管道、文件与钩子
#     （第二轮规则扩展，全部为原创高置信度条件）
# ===========================================================================
_PS_CMD = r"(?i)(powershell|pwsh)(\.exe)?\b"

# ---- 10.1 进程命令行与 LOLBin（execution / defense_evasion / impact / 横向） ----
_add("cmd_powershell_reflection_assembly", "PowerShell 通过反射加载程序集", "high", "block",
     "execution", ["T1059.001", "T1620"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _any_contains(_COMMAND_LINE, ("[reflection.assembly]", "system.reflection.assembly"))),
     "PowerShell 命令行通过反射动态加载程序集，常见于无文件载荷执行。", 93.0,
     operation="process_create")
_add("cmd_powershell_addtype_dllimport", "PowerShell 动态编译 P/Invoke 代码", "high", "alert",
     "execution", ["T1059.001", "T1620"],
     _all(_regex(_COMMAND_LINE, _PS_CMD), _contains(_COMMAND_LINE, "add-type"),
          _contains(_COMMAND_LINE, "dllimport")),
     "PowerShell Add-Type 配合 DllImport 在内存中编译调用原生 API。", 88.0,
     operation="process_create")
_add("cmd_powershell_securestring_marshal", "PowerShell 处理明文凭据字符串", "high", "alert",
     "credential_access", ["T1059.001", "T1555"],
     _all(_regex(_COMMAND_LINE, _PS_CMD), _contains(_COMMAND_LINE, "securestring"),
          _any_contains(_COMMAND_LINE, ("marshal", "zerofreehdglobal", "bstrtosecurestring"))),
     "PowerShell 命令行转换/释放 SecureString 或 BSTR 凭据内容。", 86.0,
     operation="process_create")
_add("cmd_powershell_rest_download", "PowerShell 使用 HTTP 客户端下载", "high", "alert",
     "execution", ["T1105", "T1059.001"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _any_contains(_COMMAND_LINE, ("invoke-restmethod", "httpclient", "system.net.webrequest"))),
     "PowerShell 通过 Invoke-RestMethod/HttpClient/WebRequest 发起网络下载，可能与下载执行链组合。", 88.0,
     operation="process_create")
_add("cmd_powershell_etw_patch", "PowerShell 尝试干扰 ETW 事件跟踪", "high", "alert",
     "defense_evasion", ["T1562.006", "T1059.001"],
     _all(_regex(_COMMAND_LINE, _PS_CMD), _contains(_COMMAND_LINE, "etw"),
          _any_contains(_COMMAND_LINE, ("patch", "hook", "bypass", "disable", "nttraceevent"))),
     "PowerShell 命令行引用 ETW 补丁、钩子或禁用操作，疑似规避行为遥测。", 88.0,
     operation="process_create")
_add("cmd_powershell_clear_eventlog", "PowerShell 清除事件日志", "high", "alert",
     "defense_evasion", ["T1070.001", "T1059.001"],
     _all(_regex(_COMMAND_LINE, _PS_CMD), _contains(_COMMAND_LINE, "clear-eventlog")),
     "PowerShell 调用 Clear-EventLog 清除 Windows 事件日志。", 90.0, operation="process_create")
_add("cmd_powershell_disable_firewall", "PowerShell 关闭防火墙配置", "high", "block",
     "defense_evasion", ["T1562.004", "T1059.001"],
     _regex(_COMMAND_LINE, r"(?i)set-netfirewallprofile[^\r\n]*-enabled\s+(\$false|false|0)"),
     "PowerShell Set-NetFirewallProfile 关闭防火墙配置。", 94.0, operation="process_create")
_add("cmd_powershell_defender_exclusion", "PowerShell 添加 Defender 排除项", "high", "alert",
     "defense_evasion", ["T1562.001", "T1059.001"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _regex(_COMMAND_LINE, r"(?i)(add|set)-mppreference[^\r\n]*-exclusion")),
     "PowerShell 通过 Add-MpPreference/Set-MpPreference 添加 Defender 排除路径或进程。", 90.0,
     operation="process_create")
_add("cmd_powershell_defender_disable", "PowerShell 关闭 Defender 行为/脚本/IOAV 防护", "high", "block",
     "defense_evasion", ["T1562.001", "T1059.001"],
     _regex(_COMMAND_LINE, r"(?i)(set|add)-mppreference[^\r\n]*-disable"
                           r"(behavior|script|ioav|antispyware|antivirus)\w*\s+(\$true|1|true)"),
     "PowerShell 关闭 Defender 行为监控、脚本扫描、IOAV 或反间谍/反病毒开关。", 94.0,
     operation="process_create")
_add("cmd_powershell_scheduled_task", "PowerShell 注册计划任务", "high", "alert",
     "persistence", ["T1053.005", "T1059.001"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _any_contains(_COMMAND_LINE, ("register-scheduledtask", "new-scheduledtaskaction"))),
     "PowerShell 创建计划任务动作或注册计划任务。", 88.0, operation="process_create")
_add("cmd_powershell_service_install", "PowerShell 安装指向可疑目录的服务", "critical", "block",
     "service", ["T1543.003", "T1059.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)(new-service|sc\.exe\s+create)\b"),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\temp\\|\\windows\\temp\\)"),
          _regex(_COMMAND_LINE, _EXECUTABLE_EXT_REGEX)),
     "PowerShell New-Service/sc create 将服务二进制指向公共/Temp 目录。", 95.0,
     operation="process_create")
_add("cmd_powershell_kill_security", "PowerShell 终止安全或关键系统进程", "critical", "block",
     "defense_tamper", ["T1562.001", "T1489"],
     _all(_regex(_COMMAND_LINE, r"(?i)\b(stop-process|kill)\b"),
          _regex(_COMMAND_LINE, r"(?i)(lsass|winlogon|services\.exe|windefend|msmpeng|"
                              r"securityhealthservice|dreamav\w*)")),
     "PowerShell Stop-Process/kill 针对安全软件或关键系统进程。", 95.0,
     operation="process_create")
_add("cmd_msiexec_remote", "msiexec 安装远程 MSI 包", "high", "block",
     "execution", ["T1218.007", "T1105"],
     _all(_regex(_COMMAND_LINE, r"(?i)msiexec(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("http://", "https://"))),
     "msiexec 命令行从 HTTP/HTTPS 地址安装远程 MSI 包。", 93.0, operation="process_create")
_add("cmd_regasm_remote", "regasm 加载远程程序集", "high", "block",
     "execution", ["T1218", "T1218.009"],
     _all(_regex(_COMMAND_LINE, r"(?i)regasm(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("http://", "https://", "scrobj.dll"))),
     "regasm 加载远程 URL 或脚本组件程序集。", 93.0, operation="process_create")
_add("cmd_cmstp_remote", "cmstp 执行 INF 或远程配置", "high", "block",
     "execution", ["T1218.003"],
     _all(_regex(_COMMAND_LINE, r"(?i)cmstp(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("/s", "http://", "https://", ".inf"))),
     "cmstp 通过 /s、INF 或远程 URL 静默执行连接配置文件，常见 LOLBin 滥用。", 92.0,
     operation="process_create")
_add("cmd_odbcconf_remote", "odbcconf 执行远程或临时目录 DLL", "high", "alert",
     "execution", ["T1218.008"],
     _all(_regex(_COMMAND_LINE, r"(?i)odbcconf(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("http://", "https://", "\\temp\\", "\\users\\public\\"))),
     "odbcconf 从远程地址或可疑目录加载 DLL 注册驱动。", 86.0, operation="process_create")
_add("cmd_pcalua_remote", "pcalua 执行可疑文件", "high", "alert",
     "execution", ["T1202"],
     _all(_regex(_COMMAND_LINE, r"(?i)pcalua(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("http://", "https://", "\\users\\public\\", "\\temp\\"))),
     "pcalua 命令行执行远程地址或可疑目录文件。", 86.0, operation="process_create")
_add("cmd_wsh_cscript_remote", "Windows 脚本宿主执行远程脚本", "high", "block",
     "execution", ["T1059.007", "T1105"],
     _all(_regex(_COMMAND_LINE, r"(?i)(wscript|cscript)(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("http://", "https://", "\\\\"))),
     "wscript/cscript 命令行包含 HTTP 或 UNC 远程脚本地址。", 93.0, operation="process_create")
_add("cmd_forfiles_shell", "forfiles 调用脚本宿主执行命令", "high", "alert",
     "execution", ["T1202"],
     _all(_regex(_COMMAND_LINE, r"(?i)forfiles(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("cmd", "powershell", "cscript", "wscript"))),
     "forfiles 配合 cmd/powershell/cscript 执行间接命令。", 86.0, operation="process_create")
_add("cmd_curl_download_payload", "curl/wget 下载文件到可疑目录", "high", "alert",
     "execution", ["T1105"],
     _all(_regex(_COMMAND_LINE, r"(?i)(curl|wget)(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("-o ", "--output", "-outfile")),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\temp\\|\\windows\\temp\\)"),
          _any_contains(_COMMAND_LINE, ("http://", "https://"))),
     "curl/wget 将远程文件输出到公共/Temp 目录。", 88.0, operation="process_create")
_add("cmd_bitsadmin_notify", "bitsadmin 设置完成通知命令", "high", "block",
     "execution", ["T1197", "T1105"],
     _all(_regex(_COMMAND_LINE, r"(?i)bitsadmin(\.exe)?\b"),
          _contains(_COMMAND_LINE, "/setnotifycmdline")),
     "bitsadmin 设置作业完成后的通知命令行，可持久化执行载荷。", 92.0,
     operation="process_create")
_add("cmd_wmic_shadowcopy_delete", "wmic 删除卷影副本", "critical", "block",
     "impact", ["T1490"],
     _all(_regex(_COMMAND_LINE, r"(?i)wmic(\.exe)?\b"), _contains(_COMMAND_LINE, "shadowcopy"),
          _contains(_COMMAND_LINE, "delete")),
     "wmic 调用 shadowcopy delete 删除卷影副本，典型勒索软件破坏行为。", 96.0,
     operation="process_create")
_add("cmd_bcdedit_delete", "bcdedit 删除启动配置项", "high", "block",
     "impact", ["T1562.001", "T1490"],
     _all(_regex(_COMMAND_LINE, r"(?i)bcdedit(\.exe)?\b"),
          _any_contains(_COMMAND_LINE, ("/delete", "deletevalue"))),
     "bcdedit 删除启动配置项或值，可能破坏启动恢复能力。", 91.0, operation="process_create")
_add("cmd_vssadmin_resize_storage", "vssadmin 调整卷影存储空间", "high", "alert",
     "impact", ["T1490"],
     _regex(_COMMAND_LINE, r"(?i)vssadmin(\.exe)?\b[^\r\n]*resize\s+shadowstorage"),
     "vssadmin 调整卷影副本存储上限，可能压缩恢复点空间。", 86.0, operation="process_create")
_add("cmd_wevtutil_disable_channel", "wevtutil 禁用事件日志通道", "high", "alert",
     "defense_evasion", ["T1562.002", "T1070.001"],
     _regex(_COMMAND_LINE, r"(?i)wevtutil(\.exe)?\b[^\r\n]*\bsl\s[^\r\n]*(/e:false|/enabled:false)"),
     "wevtutil sl 将事件日志通道设置为禁用，疑似规避审计。", 90.0, operation="process_create")
_add("cmd_auditpol_clear", "auditpol 清除审核策略", "high", "alert",
     "defense_evasion", ["T1562.002"],
     _all(_regex(_COMMAND_LINE, r"(?i)auditpol(\.exe)?\b"), _contains(_COMMAND_LINE, "/clear")),
     "auditpol /clear 清除本地审核策略配置，疑似清除审计痕迹。", 88.0, operation="process_create")
_add("cmd_scsdset_sensitive", "sc sdset 修改安全/DreamAV 服务权限", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)sc(\.exe)?\s+sdset\b"),
          _regex(_COMMAND_LINE, r"(?i)(windefend|sense|wscsvc|securityhealthservice|mpssvc|bfe|"
                              r"dreamav\w*|mpdefendercoreservice|nissrv|wdfilter)")),
     "sc sdset 改写安全服务或 DreamAV 驱动的服务安全描述符，疑似削弱自保护。", 95.0,
     operation="process_create")
_add("cmd_icacls_dreamav", "icacls/cacls 修改 DreamAV 文件权限", "high", "block",
     "defense_tamper", ["T1562.001", "T1222"],
     _all(_regex(_COMMAND_LINE, r"(?i)(icacls|cacls)(\.exe)?\b"), _contains(_COMMAND_LINE, "dreamav")),
     "icacls/cacls 针对 DreamAV 目录或文件修改 ACL，疑似强行取得控制权。", 95.0,
     operation="process_create")
_add("cmd_takeown_dreamav", "takeown 获取 DreamAV 文件所有权", "high", "block",
     "defense_tamper", ["T1562.001", "T1222"],
     _all(_regex(_COMMAND_LINE, r"(?i)takeown(\.exe)?\b"), _contains(_COMMAND_LINE, "dreamav")),
     "takeown 针对 DreamAV 文件或目录获取所有权。", 94.0, operation="process_create")
_add("cmd_icacls_defender", "icacls/cacls 修改 Defender 文件权限", "high", "alert",
     "defense_tamper", ["T1562.001", "T1222"],
     _all(_regex(_COMMAND_LINE, r"(?i)(icacls|cacls)(\.exe)?\b"),
          _contains(_COMMAND_LINE, "windows defender")),
     "icacls/cacls 针对 Windows Defender 目录修改 ACL。", 88.0, operation="process_create")
_add("cmd_takeown_defender", "takeown 获取 Defender 文件所有权", "high", "alert",
     "defense_tamper", ["T1562.001", "T1222"],
     _all(_regex(_COMMAND_LINE, r"(?i)takeown(\.exe)?\b"), _contains(_COMMAND_LINE, "windows defender")),
     "takeown 针对 Windows Defender 文件或目录获取所有权。", 88.0, operation="process_create")
_add("cmd_whoami_privilege", "whoami 枚举令牌权限或组", "low", "alert",
     "discovery", ["T1033", "T1069.001"],
     _regex(_COMMAND_LINE, r"(?i)whoami(\.exe)?\b[^\r\n]*\s/(priv|groups|all)\b"),
     "whoami 查询当前令牌特权、组或全部安全上下文信息。", 60.0, operation="process_create")
_add("cmd_net_localgroup_admin", "枚举本地或域管理员组", "low", "alert",
     "discovery", ["T1069.001", "T1069.002"],
     _regex(_COMMAND_LINE, r"(?i)net(\.exe)?\s+(localgroup|group)\b[^\r\n]*(admin|administrators)"),
     "net localgroup/group 枚举管理员组成员，作为侦察观测。", 58.0, operation="process_create")
_add("cmd_nltest_domain", "nltest 探测域与控制器信息", "low", "alert",
     "discovery", ["T1482"],
     _regex(_COMMAND_LINE, r"(?i)nltest(\.exe)?\b[^\r\n]*(/domain|/dclist|/dsgetdc)"),
     "nltest 查询域信任、域控制器或站点信息。", 58.0, operation="process_create")
_add("cmd_dsquery_directory", "dsquery 查询目录服务对象", "low", "alert",
     "discovery", ["T1069.002", "T1087.002"],
     _regex(_COMMAND_LINE, r"(?i)dsquery(\.exe)?\b"),
     "dsquery 查询 Active Directory 用户、组或计算机对象。", 56.0, operation="process_create")
_add("cmd_recon_network_high_risk", "高风险目录进程执行网络侦察命令", "low", "alert",
     "discovery", ["T1016", "T1049"],
     _all(_HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)\b(ipconfig|netstat|arp|route|nslookup)(\.exe)?\b")),
     "临时/公共/下载目录进程执行网络配置、连接或路由侦察命令。", 62.0,
     operation="process_create")
_add("cmd_recon_system_high_risk", "高风险目录进程执行系统侦察命令", "low", "alert",
     "discovery", ["T1082", "T1057"],
     _all(_HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)\b(systeminfo|tasklist|driverquery|wmic\s+(os|computersystem)\b)")),
     "临时/公共/下载目录进程执行系统信息、进程或驱动查询命令。", 62.0,
     operation="process_create")
_add("cmd_schtasks_remote", "schtasks 操作远程主机计划任务", "high", "alert",
     "lateral_movement", ["T1053.005", "T1021"],
     _all(_regex(_COMMAND_LINE, r"(?i)schtasks(\.exe)?\b[^\r\n]*\s/s\s+\S+"),
          _any_contains(_COMMAND_LINE, ("/create", "/run", "/change", "/delete"))),
     "schtasks 使用 /s 指定远程主机创建/运行/修改/删除计划任务。", 88.0,
     operation="process_create")
_add("cmd_wmic_remote_node", "wmic 操作远程节点", "high", "alert",
     "lateral_movement", ["T1047", "T1021"],
     _all(_regex(_COMMAND_LINE, r"(?i)wmic(\.exe)?\b"), _contains(_COMMAND_LINE, "/node:")),
     "wmic 通过 /node: 指定远程节点执行管理操作。", 88.0, operation="process_create")
_add("cmd_sc_remote_computer", "sc 操作远程主机服务", "high", "alert",
     "lateral_movement", ["T1543.003", "T1021"],
     _regex(_COMMAND_LINE, r"(?i)\bsc(\.exe)?\s+\\\\"),
     "sc 命令行通过 \\\\主机 远程创建、配置或启动服务。", 88.0, operation="process_create")
_add("cmd_psexec_remote", "psexec 连接远程主机", "high", "alert",
     "lateral_movement", ["T1021", "T1569.002"],
     _regex(_COMMAND_LINE, r"(?i)psexec(64)?(\.exe)?\b[^\r\n]*\\\\"),
     "psexec 命令行指定远程主机，疑似远程服务执行。", 88.0, operation="process_create")
_add("cmd_winrs_remote", "winrs 执行远程命令", "high", "alert",
     "lateral_movement", ["T1021", "T1059.003"],
     _regex(_COMMAND_LINE, r"(?i)winrs(\.exe)?\b[^\r\n]*-r:"),
     "winrs 使用 -r: 指定远程目标执行命令。", 88.0, operation="process_create")

# ---- 10.2 注册表持久化与防御篡改补充 ---------------------------------------
_add("reg_com_hijack_inprocserver32", "COM 劫持写入可疑 InprocServer32", "high", "block",
     "persistence", ["T1546.015"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\clsid\{"), _contains(_REG, r"\inprocserver32"),
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_PATH_REGEX),
          _regex(_REG_DATA, _EXECUTABLE_EXT_REGEX), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 CLSID\\InprocServer32 指向公共/下载/临时目录 DLL，疑似 COM 劫持持久化。", 92.0,
     operation="registry_set")
_add("reg_com_hijack_localserver32", "COM 劫持写入可疑 LocalServer32", "high", "block",
     "persistence", ["T1546.015"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\clsid\{"), _contains(_REG, r"\localserver32"),
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_PATH_REGEX),
          _regex(_REG_DATA, _EXECUTABLE_EXT_REGEX), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 CLSID\\LocalServer32 指向公共/下载/临时目录可执行文件，疑似 COM 劫持持久化。", 92.0,
     operation="registry_set")
_add("reg_services_imagepath_suspicious", "服务 ImagePath 指向可疑目录", "critical", "block",
     "persistence", ["T1543.003"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, "\\currentcontrolset\\services\\"),
          _leaf(_REG_VAL, "iequals", "imagepath"),
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_PATH_REGEX), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将服务 ImagePath 写入公共/下载/临时目录路径。", 95.0,
     operation="registry_set")
_add("reg_services_servicedll_suspicious", "服务 ServiceDll 指向可疑目录", "critical", "block",
     "persistence", ["T1543.003"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, "\\currentcontrolset\\services\\"),
          _leaf(_REG_VAL, "iequals", "servicedll"),
          _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_PATH_REGEX), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 svchost 服务 ServiceDll 指向公共/下载/临时目录。", 96.0,
     operation="registry_set")
_add("reg_services_failurecommand_suspicious", "服务 FailureCommand 写入可疑载荷", "high", "alert",
     "persistence", ["T1543.003"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, "\\currentcontrolset\\services\\"),
          _leaf(_REG_VAL, "iequals", "failurecommand"),
          _any(_regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_REGEX),
               _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_PATH_REGEX)),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方设置服务失败恢复命令为脚本宿主或可疑目录程序。", 90.0,
     operation="registry_set")
_add("reg_netsh_helper_dll", "注册 Netsh 帮助程序 DLL", "high", "block",
     "persistence", ["T1546.007"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\microsoft\netsh"),
          _regex(_REG_DATA, r"(?i)\.dll\b"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方在 NetSh 键下注册 helper DLL，可随 netsh 启动加载。", 92.0,
     operation="registry_set")
_add("reg_timeprovider_dll", "注册时间提供程序 DLL", "medium", "alert",
     "persistence", ["T1546"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, "\\timeproviders\\"),
          _regex(_REG_DATA, r"(?i)\.dll\b"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方注册 W32Time TimeProviders DLL，可能实现延迟加载持久化。", 82.0,
     operation="registry_set")
_add("reg_print_monitor_dll", "注册打印监视器 DLL", "high", "alert",
     "persistence", ["T1547"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, "\\control\\print\\monitors\\"),
          _regex(_REG_DATA, r"(?i)\.dll\b"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方注册打印监视器 DLL，可被 Print Spooler 加载。", 86.0,
     operation="registry_set")
_add("reg_winsock_catalog_write", "修改 Winsock 分层服务目录", "high", "alert",
     "persistence", ["T1547"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\winsock2\parameters\protocol_catalog9\catalog_entries"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 Winsock2 协议目录项，可能劫持网络流量或实现持久化。", 88.0,
     operation="registry_set")
_add("reg_credential_provider_write", "注册凭据提供程序", "high", "alert",
     "credential_access", ["T1547", "T1556"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\credential providers"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 Credential Providers 注册项，可能截获登录凭据。", 90.0,
     operation="registry_set")
_add("reg_amsi_provider_write", "注册 AMSI 提供程序", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\microsoft\amsi\providers"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 Microsoft\\AMSI\\Providers，可能伪造/干扰脚本反恶意软件扫描接口。", 94.0,
     operation="registry_set")
_add("reg_safeboot_modify", "修改安全模式启动配置", "high", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\control\safeboot"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 SafeBoot 配置，可能隐藏启动项或禁用安全模式。", 86.0,
     operation="registry_set")
_add("reg_windows_update_disable", "关闭 Windows 自动更新策略", "medium", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\windowsupdate\au"),
          _leaf(_REG_VAL, "iequals", "noautoupdate"), _policy_bit(True),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 Windows Update AU\\NoAutoUpdate 设为 1，可能阻止补丁更新。", 82.0,
     operation="registry_set")
_add("reg_lsa_audit_disable", "修改 LSA 审核策略", "medium", "alert",
     "defense_evasion", ["T1562.002"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\control\lsa"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "auditbaseobjects", "scenoapplylegacyauditpolicy")]),
          _policy_bit(False), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方关闭 LSA 对象审核或旧版审核策略。", 82.0, operation="registry_set")
_add("reg_delete_defender_key", "删除 Windows Defender 注册表键", "high", "block",
     "defense_tamper", ["T1562.001", "T1112"],
     _all(_eq("api.operation", "registry_delete"),
          _contains(_REG, r"\software\microsoft\windows defender"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除 Windows Defender 注册表键或值，疑似破坏安全软件配置。", 92.0,
     operation="registry_delete")


# ---- 10.3 服务/驱动/设备与自保护补充 ---------------------------------------
_add("service_create_kernel_driver_suspicious", "创建指向可疑目录的内核驱动服务", "critical", "block",
     "rootkit", ["T1014", "T1543.003"],
     _all(_eq(_SERVICE_ACTION, "create"), _regex(_SERVICE_BINARY, r"(?i)\.sys$"),
          _any_path(_SERVICE_BINARY, _SUSPICIOUS_TARGET_PATTERNS)),
     "CreateService 创建的内核驱动服务映像位于临时/公共/下载/回收站目录。", 96.0,
     operation="service")
_add("service_config_kernel_driver_suspicious", "修改内核驱动服务指向可疑目录", "critical", "block",
     "rootkit", ["T1014", "T1543.003"],
     _all(_eq(_SERVICE_ACTION, "config"), _regex(_SERVICE_BINARY, r"(?i)\.sys$"),
          _any_path(_SERVICE_BINARY, _SUSPICIOUS_TARGET_PATTERNS)),
     "ChangeServiceConfig 将内核驱动服务映像改为临时/公共/下载/回收站目录。", 96.0,
     operation="service")
_add("service_create_dreamav_impersonation", "创建仿冒 DreamAV 名称的可疑服务", "critical", "block",
     "defense_tamper", ["T1562.001", "T1543.003"],
     _all(_eq(_SERVICE_ACTION, "create"), _contains(_SERVICE_NAME, "dreamav"),
          _any_path(_SERVICE_BINARY, _SUSPICIOUS_TARGET_PATTERNS), _NOT_DREAMAV_CALLER),
     "外部调用方创建名称含 DreamAV 且指向可疑目录的服务，疑似仿冒安全服务。", 96.0,
     operation="service")
_add("service_config_protected_driver", "修改受保护驱动服务配置", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "config"),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in _PROTECTED_DRIVER_SERVICES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 DreamAV/Defender 驱动服务配置，疑似卸载或劫持保护驱动。", 96.0,
     operation="service")
_add("service_delete_protected_driver", "删除受保护驱动服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq(_SERVICE_ACTION, "delete"),
          _any(*[_leaf(_SERVICE_NAME, "iequals", name) for name in _PROTECTED_DRIVER_SERVICES]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除 DreamAV/Defender 驱动服务配置。", 96.0, operation="service")
_add("driver_load_dreamav_impersonation", "非 DreamAV 路径加载 DreamAV 驱动服务名", "critical", "block",
     "rootkit", ["T1014", "T1562.001"],
     _all(_eq("api.operation", "driver_load"), _contains(_DRIVER_SERVICE, "dreamav"),
          _not(_any_path(_DRIVER_PATH, _DREAMAV_PATTERNS)), _NOT_DREAMAV_CALLER),
     "NtLoadDriver 使用含 DreamAV 的驱动服务名加载非 DreamAV 目录驱动，疑似仿冒自保护驱动。", 96.0,
     operation="driver_load")
_add("driver_load_security_name_impersonation", "非系统调用方加载安全驱动同名驱动", "critical", "block",
     "defense_tamper", ["T1014", "T1562.001"],
     _all(_eq("api.operation", "driver_load"),
          _any(*[_leaf(_DRIVER_SERVICE, "iequals", name) for name in _PROTECTED_DRIVER_SERVICES]),
          _NOT_KERNEL_OWNED_CALLER),
     "Windows/Program Files 之外进程加载与安全/DreamAV 驱动同名的驱动服务。", 95.0,
     operation="driver_load")
_add("driver_unload_core_boot_driver", "卸载核心启动/文件系统驱动", "critical", "block",
     "impact", ["T1562.001", "T1490"],
     _all(_eq("api.operation", "driver_unload"),
          _any(*[_leaf(_DRIVER_SERVICE, "iequals", name) for name in (
              "disk", "volmgr", "volsnap", "mountmgr", "partmgr", "storport", "ntfs",
              "refs", "fltmgr", "fileinfo", "cng", "acpi", "pci")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方卸载磁盘、卷、文件系统或总线核心驱动，可能导致系统蓝屏或数据不可用。", 95.0,
     operation="driver_unload")
_add("device_physical_memory_untrusted", "非受信进程打开物理内存设备", "critical", "block",
     "rootkit", ["T1014", "T1562.001"],
     _all(_eq("api.operation", "device_open"), _path(_FILE, r"*PhysicalMemory*"),
          _NOT_KERNEL_OWNED_CALLER),
     "Windows/Program Files 之外的进程打开物理内存设备，疑似内核内存读写或绕过安全监控。", 94.0,
     operation="device_open")
_add("device_dreamav_open_untrusted", "外部进程打开 DreamAV 设备", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "device_open"), _any_path(_FILE, _DREAMAV_PATTERNS),
          _NOT_DREAMAV_CALLER),
     "外部调用方打开 DreamAV 驱动控制设备，疑似探测或篡改安全驱动。", 96.0,
     operation="device_open")

# ---- 10.4 内存注入补充（Explorer/Svchost 目标与严重目录升级） ----------------
_add("open_explorer_write_access_suspicious", "高风险目录进程以写入权限打开 explorer", "high", "block",
     "memory_injection", ["T1055", "T1134"],
     _all(_eq("api.operation", "open_process"), _HIGH_RISK_CALLER,
          _path("object.target_image", r"*\explorer.exe"),
          _mask("object.desired_access", _HIGH_PROCESS_ACCESS)),
     "临时/公共/下载目录进程以内存读写/远程线程/复制句柄权限打开 explorer.exe。", 92.0,
     operation="open_process")
_add("remote_write_explorer_suspicious", "高风险目录进程向 explorer 写入内存", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "write"), _eq("object.remote", True), _HIGH_RISK_CALLER,
          _path("object.target_image", r"*\explorer.exe")),
     "临时/公共/下载目录进程远程写入 explorer.exe 内存，疑似桌面进程注入。", 95.0,
     operation="write")
_add("remote_thread_explorer_suspicious", "高风险目录进程在 explorer 创建远程线程", "critical", "block",
     "memory_injection", ["T1055.002"],
     _all(_eq("api.operation", "thread_create"), _eq("object.remote", True), _HIGH_RISK_CALLER,
          _path("object.target_image", r"*\explorer.exe")),
     "临时/公共/下载目录进程在 explorer.exe 中创建远程线程。", 95.0, operation="thread_create")
_add("remote_write_svchost_suspicious", "高风险目录进程向 svchost 写入内存", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "write"), _eq("object.remote", True), _HIGH_RISK_CALLER,
          _path("object.target_image", r"*\svchost.exe")),
     "临时/公共/下载目录进程远程写入 svchost.exe 内存，疑似服务宿主注入。", 95.0,
     operation="write")
_add("remote_thread_svchost_suspicious", "高风险目录进程在 svchost 创建远程线程", "critical", "block",
     "memory_injection", ["T1055.002"],
     _all(_eq("api.operation", "thread_create"), _eq("object.remote", True), _HIGH_RISK_CALLER,
          _path("object.target_image", r"*\svchost.exe")),
     "临时/公共/下载目录进程在 svchost.exe 中创建远程线程。", 95.0, operation="thread_create")
_add("remote_apc_explorer_suspicious", "高风险目录进程向 explorer 排队 APC", "critical", "block",
     "memory_injection", ["T1055.004"],
     _all(_eq("api.operation", "apc"), _eq("object.remote", True), _HIGH_RISK_CALLER,
          _path("object.target_image", r"*\explorer.exe")),
     "临时/公共/下载目录进程向 explorer.exe 线程排队 APC，疑似 APC 注入。", 94.0,
     operation="apc")
_add("set_context_explorer_suspicious", "高风险目录进程修改 explorer 线程上下文", "high", "block",
     "memory_injection", ["T1055.003"],
     _all(_eq("api.operation", "set_context"), _eq("object.remote", True), _HIGH_RISK_CALLER,
          _path("object.target_image", r"*\explorer.exe")),
     "临时/公共/下载目录进程修改 explorer.exe 线程上下文，疑似线程劫持。", 92.0,
     operation="set_context")
_add("section_exec_severe_caller", "公共/回收站/Windows Temp 进程创建可执行节", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "section"), _eq("api.protection_executable", True), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程创建可执行内存节，疑似反射加载。", 94.0,
     operation="section")
_add("alloc_exec_severe_caller", "公共/回收站/Windows Temp 进程申请可执行内存", "critical", "block",
     "memory_injection", ["T1055.012"],
     _all(_eq("api.operation", "alloc"), _eq("api.protection_executable", True), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程申请可执行内存区域。", 92.0, operation="alloc")
_add("protect_exec_severe_caller", "公共/回收站/Windows Temp 进程设置可执行保护", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "protect"), _eq("api.protection_executable", True), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程将内存页设为可执行保护。", 92.0, operation="protect")
_add("mapview_exec_severe_caller", "公共/回收站/Windows Temp 进程映射可执行节", "critical", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "mapview"), _eq("api.protection_executable", True), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程映射可执行内存节。", 92.0, operation="mapview")
_add("unmap_dreamav", "从 DreamAV 进程解除内存映射", "critical", "block",
     "memory_injection", ["T1055", "T1562.001"],
     _all(_eq("api.operation", "unmap"), _path("object.target_image", r"*\dreamav*")),
     "从 DreamAV 进程解除已映射内存区域，疑似篡改或破坏安全软件代码。", 97.0,
     operation="unmap")

# ---- 10.5 网络补充：数据库/明文服务端口、下载伪装与落地位置 ------------------
_DB_SERVICE_PORTS = [1433, 1521, 3306, 5432, 6379, 11211, 27017, 9200, 9300, 5984, 9042]
_LEGACY_CLEARTEXT_PORTS = [21, 69, 161, 512, 513, 514]
_add("connect_database_service_port", "连接数据库/缓存服务端口", "medium", "alert",
     "command_and_control", ["T1190", "T1046"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _DB_SERVICE_PORTS),
          _NOT_KERNEL_OWNED_CALLER, _not(_path("subject.image", r"*\AppData\*"))),
     "Windows/Program Files/AppData 之外进程连接 SQL Server、MySQL、PostgreSQL、Redis、Memcached、MongoDB、Elasticsearch 等服务端口。",
     74.0, operation="network_connect")
_add("connect_database_service_port_suspicious", "可疑目录进程连接数据库/缓存服务端口", "high", "block",
     "command_and_control", ["T1190", "T1046"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _DB_SERVICE_PORTS),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程连接数据库或缓存服务端口，疑似凭据窃取或横向访问。", 90.0,
     operation="network_connect")
_add("connect_legacy_cleartext_port", "连接明文遗留服务端口", "medium", "alert",
     "command_and_control", ["T1071", "T1046"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _LEGACY_CLEARTEXT_PORTS),
          _NOT_KERNEL_OWNED_CALLER, _not(_path("subject.image", r"*\AppData\*"))),
     "Windows/Program Files/AppData 之外进程连接 FTP/TFTP/SNMP/Rexec/Rlogin/Rsh 等明文遗留服务端口。", 74.0,
     operation="network_connect")
_add("connect_legacy_cleartext_port_suspicious", "可疑目录进程连接明文遗留服务端口", "high", "block",
     "command_and_control", ["T1071", "T1046"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _LEGACY_CLEARTEXT_PORTS),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程连接 FTP/TFTP/SNMP 等明文遗留服务端口。", 88.0, operation="network_connect")
_add("download_script_severe_caller", "公共/回收站/Windows Temp 进程下载脚本", "high", "block",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"), _SEVERE_CALLER,
          _regex(_FILE, r"(?i)\.(ps1|vbs|vbe|js|jse|hta|bat|cmd|scr|lnk|reg)\b")),
     "公共/回收站/Windows Temp 目录进程下载脚本、快捷方式或注册表文件。", 93.0,
     operation="network_download")
_add("download_url_unc_share", "从 UNC/SMB 路径下载文件", "high", "alert",
     "lateral_movement", ["T1105", "T1021.002"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, r"(?i)^(\\\\|smb://|file://)")),
     "通过 URLDownloadToFile/InternetOpenUrl 从 UNC、SMB 或 file 路径拉取文件。", 88.0,
     operation="network_download")
_add("download_url_double_extension", "下载双扩展名伪装文件", "critical", "block",
     "execution", ["T1036.007", "T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|gif|txt|rtf|zip)\."
                       r"(exe|scr|com|bat|cmd|ps1|vbs|js|hta)(\?|$)")),
     "下载 URL 使用文档/图片/压缩包扩展名包裹可执行或脚本扩展名（双扩展名伪装）。", 94.0,
     operation="network_download")
_add("download_url_punycode", "从 Punycode 域名下载文件", "high", "alert",
     "command_and_control", ["T1071", "T1036"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, r"(?i)https?://[^/\s]*xn--")),
     "下载 URL 使用 xn-- Punycode 国际化域名，可能用于仿冒域名欺骗。", 86.0,
     operation="network_download")
_add("download_to_recycle", "下载文件到回收站目录", "critical", "block",
     "execution", ["T1105", "T1036"],
     _all(_eq("api.operation", "network_download"), _path(_FILE, r"*Recycle*\*")),
     "网络下载保存到回收站目录，正常软件不会向回收站目录下载载荷。", 94.0,
     operation="network_download")
_add("download_to_programdata_root", "下载可执行文件到 ProgramData 顶层", "medium", "alert",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_FILE, r"(?i)\\programdata\\[^\\]+\.(exe|dll|scr|ps1|bat|cmd|vbs|js|hta)$")),
     "下载可执行或脚本文件到 ProgramData 根目录顶层（非常规安装子目录）。", 78.0,
     operation="network_download")
_add("download_to_user_root", "下载可执行文件到用户目录顶层", "high", "alert",
     "execution", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_FILE, r"(?i)\\users\\[^\\]+\\[^\\]+\.(exe|dll|scr|com|bat|cmd|ps1|vbs|js|hta)$")),
     "下载可执行或脚本文件到用户目录顶层（非 Downloads/AppData 子目录）。", 86.0,
     operation="network_download")
_add("download_url_nonstandard_port", "从非标准端口下载文件", "high", "alert",
     "command_and_control", ["T1105", "T1571"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://[^/:\s]+:\d{2,5}(/|$)"),
          _not(_regex(_URL, r"(?i)^https?://[^/\s]+:(80|443|8080|8443)(/|$)"))),
     "下载 URL 使用 80/443/8080/8443 之外的非标准端口，疑似隐蔽 C2 投递。", 86.0,
     operation="network_download")


# ---- 10.6 凭据/令牌补充 ----------------------------------------------------
_add("open_lsass_read_access_suspicious", "高风险目录进程以读取/查询权限打开 lsass", "high", "block",
     "credential_access", ["T1003.001"],
     _all(_eq("api.operation", "open_process"),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"]),
          _mask("object.desired_access", 0x0410), _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程以 PROCESS_QUERY_INFORMATION/PROCESS_VM_READ 权限打开 lsass，疑似凭据读取。", 93.0,
     operation="open_process")
_add("token_privilege_severe_caller", "公共/回收站/Windows Temp 进程启用高危特权", "critical", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]),
          _mask(_PRIV_MASK, 0x1F), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程启用调试/系统/加载驱动等高危令牌特权。", 94.0,
     operation="token")
_add("token_privilege_many_any", "单次调整五项以上令牌特权", "medium", "alert",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]),
          _gte("object.privilege_count", 5), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程一次调整 5 项以上令牌特权，疑似提权准备。", 76.0, operation="token")
_add("token_set_information_severe_caller", "公共/回收站/Windows Temp 进程修改令牌信息", "critical", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"),
          _in("api.name", ["SetTokenInformation", "NtSetInformationToken"]), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程调用 SetTokenInformation/NtSetInformationToken。", 94.0,
     operation="token")
_add("token_duplicate_severe_caller", "公共/回收站/Windows Temp 进程复制令牌", "critical", "block",
     "privilege_escalation", ["T1134"],
     _all(_eq("api.operation", "token"), _eq("api.name", "DuplicateTokenEx"), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程调用 DuplicateTokenEx 复制令牌。", 93.0,
     operation="token")
_add("token_use_severe_caller", "公共/回收站/Windows Temp 进程使用令牌操作", "critical", "block",
     "privilege_escalation", ["T1134"],
     _all(_eq("api.operation", "token_use"), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程冒用、复制令牌或使用令牌创建进程。", 94.0,
     operation="token_use")
_add("dpapi_severe_caller", "公共/回收站/Windows Temp 进程解密 DPAPI", "critical", "block",
     "credential_access", ["T1555"],
     _all(_eq("api.operation", "dpapi_decrypt"), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程调用 DPAPI 解密，疑似凭据窃取。", 95.0,
     operation="dpapi_decrypt")
_add("cmd_vssadmin_list_high_risk", "高风险目录进程枚举卷影副本", "low", "alert",
     "discovery", ["T1490", "T1003"],
     _all(_HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)vssadmin(\.exe)?\b[^\r\n]*list\s+shadows")),
     "临时/公共/下载目录进程使用 vssadmin list shadows 枚举历史卷影副本。", 64.0,
     operation="process_create")

# ---- 10.7 敏感命名管道扩展 ------------------------------------------------
_EXTRA_SENSITIVE_PIPES = ("efsrpc", "drsuapi", "wkssvc", "srvsvc", "browser", "ntsvcs")
for _pipe in _EXTRA_SENSITIVE_PIPES:
    _add(f"pipe_open_{_pipe}_suspicious", f"可疑目录进程访问敏感 RPC 管道（{_pipe}）", "high", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_open"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _SENSITIVE_CALLER),
         f"可疑目录进程打开系统命名管道 \\\\.\\pipe\\{_pipe}。", 91.0, operation="pipe_open")
    _add(f"pipe_create_{_pipe}_untrusted", f"非系统进程创建敏感 RPC 管道（{_pipe}）", "critical", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_create"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _NOT_KERNEL_OWNED_CALLER),
         f"非 Windows/Program Files 进程创建 \\\\.\\pipe\\{_pipe}，疑似命名管道仿冒或中继攻击。", 95.0,
         operation="pipe_create")

# ---- 10.8 模块加载补充 -----------------------------------------------------
_add("module_load_unc_path", "从 UNC 网络路径加载模块", "high", "block",
     "persistence", ["T1574.001", "T1021.002"],
     _all(_eq("api.operation", "module_load"), _regex(_MODULE, r"(?i)^\\\\"),
          _HIGH_RISK_CALLER),
     "临时/公共/下载目录进程从 \\\\主机\\共享 路径加载 DLL，可能被用于远程侧加载。", 92.0,
     operation="module_load")
_add("module_load_explorer_suspicious", "explorer 从可疑目录加载模块", "high", "alert",
     "defense_evasion", ["T1574.001"],
     _all(_eq("api.operation", "module_load"), _path("subject.image", r"*\explorer.exe"),
          _any_path(_MODULE, _SUSPICIOUS_TARGET_PATTERNS)),
     "explorer.exe 从临时/公共/下载/回收站目录加载模块，疑似 Shell 扩展侧加载。", 89.0,
     operation="module_load")
_add("module_load_browser_office_suspicious", "浏览器/办公进程从可疑目录加载模块", "high", "alert",
     "defense_evasion", ["T1574.001"],
     _all(_eq("api.operation", "module_load"), _BROWSER_OFFICE_CALLER,
          _any_path(_MODULE, _SUSPICIOUS_TARGET_PATTERNS)),
     "浏览器或办公软件从临时/公共/下载/回收站目录加载模块，疑似非标准模块注入。", 89.0,
     operation="module_load")

# ---- 10.9 文件/启动配置补充 ------------------------------------------------
_BCD_STORE_FILES = {
    "bios": r"*\Boot\BCD",
    "efi": r"*\EFI\Microsoft\Boot\BCD",
}
_BCD_STORE_PATTERNS = tuple(_BCD_STORE_FILES.values())
_EFI_LOADER_FILES = {
    "bootmgfw": r"*\EFI\Microsoft\Boot\bootmgfw.efi",
    "bootmgr_efi": r"*\EFI\Microsoft\Boot\bootmgr.efi",
    "bootx64": r"*\EFI\Boot\bootx64.efi",
    "bootia32": r"*\EFI\Boot\bootia32.efi",
    "bootaa64": r"*\EFI\Boot\bootaa64.efi",
    "bootarm64": r"*\EFI\Boot\bootarm64.efi",
    "bootriscv64": r"*\EFI\Boot\bootriscv64.efi",
}
_EFI_LOADER_PATTERNS = tuple(_EFI_LOADER_FILES.values())
_WINRE_FILES = {
    "recovery": r"*\Recovery\WindowsRE\WinRE.wim",
    "system32": r"*\Windows\System32\Recovery\WinRE.wim",
}
_WINRE_PATTERNS = tuple(_WINRE_FILES.values())
_add("delete_bcd_store", "删除启动配置数据存储 BCD", "critical", "block",
     "impact", ["T1490", "T1562.001"],
     _all(_eq("api.operation", "file_delete"), _any_path(_FILE, _BCD_STORE_PATTERNS)),
     "删除 BIOS/UEFI 启动配置数据库 BCD，可能导致系统无法启动。", 96.0, operation="file_delete")
_add("delete_efi_bootloaders", "删除 UEFI 启动加载器", "critical", "block",
     "impact", ["T1490", "T1562.001"],
     _all(_eq("api.operation", "file_delete"), _any_path(_FILE, _EFI_LOADER_PATTERNS)),
     "删除 EFI 分区 bootmgfw.efi/bootmgr.efi 启动加载器。", 96.0, operation="file_delete")
_add("delete_winre_image", "删除 Windows 恢复环境映像", "high", "block",
     "impact", ["T1490"],
     _all(_eq("api.operation", "file_delete"), _any_path(_FILE, _WINRE_PATTERNS)),
     "删除 WinRE.wim 恢复环境映像，破坏系统恢复能力。", 93.0, operation="file_delete")
_add("move_bcd_store_away", "移动或重命名启动配置数据库 BCD", "critical", "block",
     "impact", ["T1490", "T1562.001"],
     _all(_eq("api.operation", "file_move"), _any_path(_FILE, _BCD_STORE_PATTERNS),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方移动 BCD 存储，可能导致系统无法引导。", 95.0, operation="file_move")
_add("move_system32_to_public", "将 System32 文件移动到可疑目录", "high", "alert",
     "impact", ["T1036", "T1070"],
     _all(_eq("api.operation", "file_move"), _path(_FILE, r"*\Windows\System32\*"),
          _any_path(_FILE_TARGET, _SUSPICIOUS_TARGET_PATTERNS), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 System32 文件移动到临时/公共/下载/回收站目录。", 89.0,
     operation="file_move")

# ---- 10.10 启动链路写入覆盖（UEFI 引导器 / BCD / 内核 / WinRE） ---------------
_file_rules("write_boot_kernel", "覆盖启动/内核文件", "file_write", _BOOT_KERNEL_FILES,
            "impact", ["T1485", "T1562.001"],
            "非受信目录调用方以写权限打开 Windows 启动管理器、内核或启动加载文件，覆盖后可能导致系统无法启动。", 98.0)
_file_rules("write_efi_bootloader", "覆盖 UEFI 启动加载器", "file_write", _EFI_LOADER_FILES,
            "impact", ["T1485", "T1542"],
            "非受信目录调用方写入 UEFI 启动分区 bootmgfw.efi/bootx64.efi 等启动加载器，疑似引导破坏。", 98.0)
_file_rules("write_bcd_store", "覆盖启动配置数据库 BCD", "file_write", _BCD_STORE_FILES,
            "impact", ["T1485", "T1490"],
            "非受信目录调用方写入 BIOS/UEFI 启动配置数据库 BCD，可能导致系统无法引导。", 96.0)
_file_rules("write_winre_image", "覆盖 Windows 恢复环境映像", "file_write", _WINRE_FILES,
            "impact", ["T1490"],
            "非受信目录调用方写入 WinRE.wim 恢复环境映像，可能破坏系统恢复能力。", 94.0)
for _name, _pattern in _EFI_LOADER_FILES.items():
    _add(f"move_to_efi_bootloader_{_name}", f"移动文件覆盖 UEFI 启动加载器（{_name}）",
         "critical", "block", "impact", ["T1485", "T1542"],
         _all(_eq("api.operation", "file_move"), _path(_FILE_TARGET, _pattern),
              _NOT_KERNEL_OWNED_CALLER),
         f"非受信目录调用方将文件移动到 UEFI 启动加载器位置 {_name}.efi，疑似覆盖引导文件。",
         97.0, operation="file_move")
for _name, _pattern in _BCD_STORE_FILES.items():
    _add(f"move_to_bcd_store_{_name}", f"移动文件覆盖启动配置数据库 BCD（{_name}）",
         "critical", "block", "impact", ["T1485", "T1490"],
         _all(_eq("api.operation", "file_move"), _path(_FILE_TARGET, _pattern),
              _NOT_KERNEL_OWNED_CALLER),
         f"非受信目录调用方将文件移动到 BCD 存储位置（{_name}），疑似覆盖启动配置。",
         96.0, operation="file_move")
_add("move_driver_out_of_system32", "将驱动文件移出 drivers 目录", "high", "alert",
     "impact", ["T1036", "T1562.001"],
     _all(_eq("api.operation", "file_move"), _path(_FILE, r"*\Windows\System32\drivers\*.sys"),
          _any_path(_FILE_TARGET, _SUSPICIOUS_TARGET_PATTERNS), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 System32\\drivers 下的驱动文件移动到可疑目录。", 90.0,
     operation="file_move")
_add("delete_event_log_files", "删除 Windows 事件日志文件", "high", "block",
     "defense_evasion", ["T1070.001"],
     _all(_eq("api.operation", "file_delete"), _path(_FILE, r"*\winevt\Logs\*.evtx"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方直接删除 winevt\\Logs 事件日志文件，疑似清除审计痕迹。", 92.0,
     operation="file_delete")
_add("move_event_log_files", "移动 Windows 事件日志文件", "high", "alert",
     "defense_evasion", ["T1070.001"],
     _all(_eq("api.operation", "file_move"), _path(_FILE, r"*\winevt\Logs\*.evtx"),
          _any_path(_FILE_TARGET, _SUSPICIOUS_TARGET_PATTERNS), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 winevt\\Logs 事件日志文件移动到可疑目录，疑似移除审计痕迹。", 88.0,
     operation="file_move")
_add("delete_defender_files", "删除 Windows Defender 文件", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "file_delete"), _path(_FILE, r"*\Windows Defender\*"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除 Windows Defender 目录文件，疑似破坏安全软件。", 93.0,
     operation="file_delete")
_add("move_defender_files", "移动 Windows Defender 文件", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "file_move"), _path(_FILE, r"*\Windows Defender\*"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方移动 Windows Defender 目录文件，疑似破坏安全软件。", 93.0,
     operation="file_move")

# ---- 10.10 全局钩子补充 ----------------------------------------------------
_add("hook_global_script_host", "脚本宿主安装全局高风险钩子", "high", "block",
     "defense_evasion", ["T1056.001"],
     _all(_eq("api.operation", "hook"), _eq("object.thread_id", 0),
          _in("object.hook_id", list(_HIGH_RISK_HOOK_IDS)), _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具安装全局键盘/低级输入钩子，疑似键盘记录。", 93.0,
     operation="hook")


# ===========================================================================
# 11. 第三轮扩展：精细字段、父子进程与高置信度行为面（1.2.0）
# ===========================================================================
_BROWSER_PATTERNS = (
    r"*\chrome.exe",
    r"*\msedge.exe",
    r"*\firefox.exe",
    r"*\iexplore.exe",
)
_SECURITY_SYSTEM_TARGET_PATTERNS = tuple(_SECURITY_PROCESS_PATTERNS.values()) + (
    r"*\explorer.exe",
    r"*\svchost.exe",
)
_OPEN_PROCESS_TOKEN_APIS = ("OpenProcessToken", "NtOpenProcessToken",
                            "NtOpenProcessTokenEx")
_OPEN_THREAD_TOKEN_APIS = ("OpenThreadToken", "OpenThreadTokenEx",
                           "NtOpenThreadToken", "NtOpenThreadTokenEx")
_APPDATA_CALLER_PATH = r"*\AppData\*"
_REG_PAYLOAD_PATH_RE = (r"(?i)(\\users\\public\\|\\windows\\temp\\|\\temp\\|\\downloads\\|"
                        r"\$recycle\.bin\\|^\\\\)")
_FREE_TLD_URL_REGEX = (r"(?i)^https?://[^/\s]+\.(tk|ml|ga|cf|gq|top|xyz|click|buzz|"
                       r"cyou|rest)(:\d+)?(/|$)")
_REVERSE_SHELL_PORTS = [1234, 6666, 55555, 54321, 31338, 44445]
_DIRECTORY_SERVICE_PORTS = [88, 389, 636, 3268, 3269]

# ---- 11.1 进程/线程/令牌/句柄精细规则 ---------------------------------------
_add("open_lsass_vm_read_appdata", "AppData 进程以 VM_READ 打开 lsass", "high", "block",
     "credential_access", ["T1003.001"],
     _all(_eq("api.operation", "open_process"),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"]),
          _mask("object.desired_access", 0x0010), _path("subject.image", _APPDATA_CALLER_PATH)),
     "按用户安装目录（AppData）下的进程请求 PROCESS_VM_READ 打开 lsass，疑似读取凭据。",
     92.0, operation="open_process")
_add("open_system_process_appdata_write", "AppData 进程以写权限打开系统进程", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "open_process"),
          _any_path("object.target_image", _SECURITY_SYSTEM_TARGET_PATTERNS),
          _mask("object.desired_access", 0x002A), _path("subject.image", _APPDATA_CALLER_PATH)),
     "AppData 下进程以 CREATE_THREAD/VM_WRITE/VM_OPERATION 打开系统或安全进程，疑似进程注入。",
     93.0, operation="open_process")
_add("open_browser_vm_read_suspicious", "高风险目录进程读取浏览器内存", "high", "block",
     "credential_access", ["T1003.001", "T1555.003"],
     _all(_eq("api.operation", "open_process"),
          _any_path("object.target_image", _BROWSER_PATTERNS),
          _mask("object.desired_access", 0x0010), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程以 PROCESS_VM_READ 打开浏览器进程，疑似窃取 Cookie/密码。",
     91.0, operation="open_process")
_add("open_browser_vm_read_appdata", "AppData 进程读取浏览器内存（观察）", "medium", "alert",
     "credential_access", ["T1003.001", "T1555.003"],
     _all(_eq("api.operation", "open_process"),
          _any_path("object.target_image", _BROWSER_PATTERNS),
          _mask("object.desired_access", 0x0010), _path("subject.image", _APPDATA_CALLER_PATH)),
     "AppData 下进程以 PROCESS_VM_READ 打开浏览器进程，作为信息窃取观察项（不阻断）。",
     72.0, operation="open_process")
_add("mapview_lsass_sensitive", "可疑目录进程映射 lsass 内存", "critical", "block",
     "credential_access", ["T1003.001"],
     _all(_eq("api.operation", "mapview"),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"]),
          _SENSITIVE_CALLER),
     "临时/公共/下载/AppData/回收站目录进程映射 lsass 内存节，疑似绕过 ReadProcessMemory 读取凭据。",
     96.0, operation="mapview")
_add("mapview_security_core_high_risk", "高风险目录进程映射系统进程内存", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "mapview"),
          _any_path("object.target_image", _SECURITY_SYSTEM_TARGET_PATTERNS),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程映射系统或安全进程内存节，疑似 section 注入或读取。",
     91.0, operation="mapview")
_add("evasion_process_exception_port_suspicious", "可疑目录进程设置异常端口", "critical", "block",
     "defense_evasion", ["T1055.011"],
     _all(_eq("api.operation", "defense_evasion"),
          _eq("api.name", "NtSetInformationProcess"), _eq(_INFO_CLASS, 8),
          _SENSITIVE_CALLER),
     "可疑目录进程设置 ProcessExceptionPort（信息类 8），疑似异常处理劫持或进程注入。",
     94.0, operation="defense_evasion")
_add("evasion_process_access_token_untrusted", "非受信进程替换进程访问令牌", "critical", "block",
     "privilege_escalation", ["T1134"],
     _all(_eq("api.operation", "defense_evasion"),
          _eq("api.name", "NtSetInformationProcess"), _eq(_INFO_CLASS, 9),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程通过 NtSetInformationProcess(ProcessAccessToken=9) 替换进程令牌，疑似令牌窃取提权。",
     95.0, operation="defense_evasion")
_add("evasion_thread_impersonation_token_high_risk", "高风险目录进程设置线程模拟令牌", "high", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "defense_evasion"),
          _eq("api.name", "NtSetInformationThread"), _eq(_INFO_CLASS, 5),
          _SENSITIVE_CALLER),
     "可疑目录进程通过 NtSetInformationThread(ThreadImpersonationToken=5) 设置线程令牌，疑似令牌冒用。",
     92.0, operation="defense_evasion")
_add("evasion_process_device_map_high_risk", "高风险目录进程修改进程设备映射", "high", "alert",
     "defense_evasion", ["T1562"],
     _all(_eq("api.operation", "defense_evasion"),
          _eq("api.name", "NtSetInformationProcess"), _eq(_INFO_CLASS, 23),
          _HIGH_RISK_CALLER),
     "高风险目录进程设置 ProcessDeviceMap（信息类 23），可能用于隐藏或重定向磁盘设备。",
     80.0, operation="defense_evasion")
_add("create_process_suspended_severe", "严重目录进程以挂起方式创建进程", "high", "block",
     "memory_injection", ["T1055.012"],
     _all(_eq("api.operation", "process_create"),
          _mask("object.creation_flags", 0x00000004), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程以 CREATE_SUSPENDED 创建进程，疑似进程镂空/替换镜像。",
     91.0, operation="process_create")
_add("create_process_debug_severe", "严重目录进程以调试方式创建进程", "high", "block",
     "memory_injection", ["T1106"],
     _all(_eq("api.operation", "process_create"),
          _mask("object.creation_flags", 0x00000003), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程以 DEBUG_PROCESS/DEBUG_ONLY_THIS_PROCESS 创建子进程，疑似调试器注入。",
     91.0, operation="process_create")
_add("open_thread_token_sensitive_high_risk", "高风险目录进程打开敏感进程线程令牌", "high", "block",
     "credential_access", ["T1134.001"],
     _all(_eq("api.operation", "token"), _in("api.name", list(_OPEN_THREAD_TOKEN_APIS)),
          _any_path("object.target_image", _SECURITY_SYSTEM_TARGET_PATTERNS),
          _HIGH_RISK_CALLER),
     "高风险目录进程调用 OpenThreadToken/NtOpenThreadToken 打开系统或安全进程的线程令牌。",
     91.0, operation="token")
_add("logon_user_high_risk", "高风险目录进程调用 LogonUser", "high", "block",
     "privilege_escalation", ["T1078", "T1134.002"],
     _all(_eq("api.operation", "token"), _in("api.name", ["LogonUserW", "LogonUserA"]),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程调用 LogonUser 创建登录会话，疑似凭据冒用。",
     91.0, operation="token")
_add("logon_user_script_host", "脚本宿主调用 LogonUser", "high", "alert",
     "privilege_escalation", ["T1078", "T1134.002"],
     _all(_eq("api.operation", "token"), _in("api.name", ["LogonUserW", "LogonUserA"]),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具调用 LogonUser 创建登录会话，作为凭据滥用观察。", 84.0, operation="token")
_add("open_process_token_sensitive_high_risk", "高风险目录进程打开敏感进程令牌句柄", "high", "block",
     "credential_access", ["T1134.001"],
     _all(_eq("api.operation", "token"), _in("api.name", list(_OPEN_PROCESS_TOKEN_APIS)),
          _any_path("object.target_image", _SECURITY_SYSTEM_TARGET_PATTERNS),
          _HIGH_RISK_CALLER),
     "高风险目录进程通过 OpenProcessToken/NtOpenProcessToken 打开系统或安全进程令牌。",
     93.0, operation="token")
_add("open_process_token_lsass_appdata", "AppData 进程打开 lsass 令牌句柄", "high", "block",
     "credential_access", ["T1134.001"],
     _all(_eq("api.operation", "token"), _in("api.name", list(_OPEN_PROCESS_TOKEN_APIS)),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"]),
          _path("subject.image", _APPDATA_CALLER_PATH)),
     "AppData 下进程打开 lsass 进程令牌句柄，疑似凭据/令牌窃取。", 93.0, operation="token")
_add("duplicate_token_plain_high_risk", "高风险目录进程复制令牌（DuplicateToken）", "high", "block",
     "privilege_escalation", ["T1134"],
     _all(_eq("api.operation", "token"), _eq("api.name", "DuplicateToken"),
          _HIGH_RISK_CALLER),
     "高风险目录进程调用 DuplicateToken 复制访问令牌。", 91.0, operation="token")

# ---- 11.2 命令行与 LOLBin 高置信度补充 -------------------------------------
_add("cmd_powershell_mimikatz_keywords", "命令行出现凭据转储工具特征", "critical", "block",
     "credential_access", ["T1003"],
     _regex(_COMMAND_LINE, r"(?i)(sekurlsa::|lsadump::|kerberos::golden|mimikatz)"),
     "命令行包含 sekurlsa::/lsadump::/kerberos::golden/mimikatz 等凭据转储工具特征。", 97.0,
     operation="process_create")
_add("cmd_powershell_minidump_lsass", "命令行通过 MiniDumpWriteDump 转储 lsass", "critical", "block",
     "credential_access", ["T1003.001"],
     _all(_contains(_COMMAND_LINE, "lsass"),
          _regex(_COMMAND_LINE, r"(?i)minidumpwritedump")),
     "命令行同时出现 lsass 与 MiniDumpWriteDump，疑似通过原生 API 转储 lsass。", 96.0,
     operation="process_create")
_add("cmd_rundll32_unc_path", "rundll32 从 UNC 路径加载模块", "high", "block",
     "execution", ["T1218.011", "T1021.002"],
     _all(_regex(_COMMAND_LINE, r"(?i)rundll32(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)rundll32(\.exe)?\b[^\r\n]*\\\\")),
     "rundll32 命令行引用 UNC 网络路径模块，疑似远程 DLL 执行。", 94.0, operation="process_create")
_add("cmd_regsvr32_unc_path", "regsvr32 从 UNC 路径注册模块", "high", "block",
     "execution", ["T1218.010", "T1021.002"],
     _all(_regex(_COMMAND_LINE, r"(?i)regsvr32(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)regsvr32(\.exe)?\b[^\r\n]*\\\\")),
     "regsvr32 命令行引用 UNC 网络路径 DLL，疑似远程模块注册/侧加载。", 94.0,
     operation="process_create")
_add("cmd_mshta_severe_path", "mshta 执行严重目录或 UNC 脚本", "critical", "block",
     "execution", ["T1218.005"],
     _regex(_COMMAND_LINE, r"(?i)mshta(\.exe)?\b[^\r\n]*(\\\\|\\users\\public\\|\\downloads\\|\$recycle\.bin\\)"),
     "mshta 命令行引用 UNC、公共目录、下载目录或回收站路径，疑似执行恶意 HTA。", 95.0,
     operation="process_create")
_add("cmd_wscript_severe_path", "wscript/cscript 执行严重目录或 UNC 脚本", "high", "block",
     "execution", ["T1059.005", "T1021.002"],
     _regex(_COMMAND_LINE, r"(?i)(wscript|cscript)(\.exe)?\b[^\r\n]*(\\\\|\\users\\public\\|\\downloads\\|\$recycle\.bin\\)"),
     "wscript/cscript 命令行引用 UNC、公共目录、下载目录或回收站脚本，疑似脚本执行链。", 92.0,
     operation="process_create")
_add("cmd_rundll32_severe_path", "rundll32 执行严重目录 DLL", "critical", "block",
     "execution", ["T1218.011"],
     _regex(_COMMAND_LINE, r"(?i)rundll32(\.exe)?\b[^\r\n]*(\\users\\public\\|\\downloads\\|\$recycle\.bin\\)"),
     "rundll32 命令行引用公共/下载/回收站目录 DLL，疑似侧加载执行。", 93.0, operation="process_create")
_add("cmd_schtasks_high_risk_create", "高风险目录进程创建可疑计划任务", "high", "block",
     "persistence", ["T1053.005"],
     _all(_regex(_COMMAND_LINE, r"(?i)schtasks(\.exe)?\b[^\r\n]*/create\b"),
          _HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)(powershell|pwsh|\bcmd\b|wscript|cscript|mshta|regsvr32|rundll32|"
                                  r"certutil|bitsadmin|\\users\\public\\|\\\\|\\downloads\\|\$recycle\.bin\\)")),
     "高风险目录进程使用 schtasks /create 创建包含脚本宿主或可疑路径的计划任务。", 92.0,
     operation="process_create")
_add("cmd_reg_add_disable_security", "reg add 关闭安全防护配置", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)reg(\.exe)?\s+add\b"),
          _regex(_COMMAND_LINE, r"(?i)(windows defender|enablelua|consentpromptbehavioradmin|"
                                  r"promptonsecuredesktop|enablefirewall|disableantispyware|"
                                  r"disablerealtimemonitoring|runasppl)")),
     "reg add 命令行涉及 Defender/UAC/防火墙/LSA 防护开关，疑似关闭安全配置。", 93.0,
     operation="process_create")
_add("cmd_sc_create_driver_suspicious", "sc create 注册可疑内核驱动服务", "critical", "block",
     "rootkit", ["T1543.003", "T1014"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bsc(\.exe)?\s+create\b"),
          _regex(_COMMAND_LINE, r"(?i)\.sys\b"),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\appdata\\|\\temp\\|\\downloads\\|"
                                  r"\$recycle\.bin\\|binpath\s*=\s*\"?\\\\)")),
     "sc create 命令行创建指向公共/AppData/Temp/下载/回收站或 UNC 路径的 .sys 驱动服务。",
     95.0, operation="process_create")
_add("cmd_dism_disable_defender", "DISM 移除 Windows Defender 功能", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)dism(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)(/disable-feature|/remove-capability)"),
          _contains(_COMMAND_LINE, "windows-defender")),
     "DISM 命令行禁用或移除 Windows-Defender 功能。", 92.0, operation="process_create")
_add("cmd_wusa_uninstall_defender", "wusa 卸载 Defender 更新", "high", "block",
     "defense_evasion", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)wusa(\.exe)?\b[^\r\n]*/uninstall\b[^\r\n]*(windows-defender|kb:?2267602)"),
     "wusa 命令行卸载 Windows-Defender 相关更新包。", 90.0, operation="process_create")
_add("cmd_diskpart_script_suspicious", "diskpart 执行可疑目录脚本", "high", "block",
     "impact", ["T1561.002"],
     _all(_regex(_COMMAND_LINE, r"(?i)diskpart(\.exe)?\b[^\r\n]*/s\s+"),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\downloads\\|\$recycle\.bin\\|\\\\|\\temp\\|\\appdata\\)")),
     "diskpart 通过 /s 执行来自公共/下载/临时/AppData/回收站或 UNC 路径的脚本。", 90.0,
     operation="process_create")
_DISKPART_INLINE_WIPE = (
    r"(?i)(?:\bdiskpart(?:\.exe)?\b[^\r\n]*(?:\bclean\b|delete\s+partition|create\s+partition"
    r"|\bformat\b|convert\s+(?:mbr|gpt))|\bclean\b[^\r\n]*\|\s*diskpart(?:\.exe)?\b)"
)
_add("cmd_diskpart_inline_wipe_suspicious", "可疑目录进程内联执行 diskpart 清盘", "critical", "block",
     "impact", ["T1561.002"],
     _all(_regex(_COMMAND_LINE, _DISKPART_INLINE_WIPE), _SENSITIVE_CALLER),
     "可疑目录进程在命令行中以内联方式调用 diskpart clean/delete/format/convert，疑似破坏分区表或引导。", 95.0,
     operation="process_create")
_add("cmd_diskpart_inline_wipe", "命令行内联 diskpart 清盘/删分区", "high", "alert",
     "impact", ["T1561.002"],
     _regex(_COMMAND_LINE, _DISKPART_INLINE_WIPE),
     "命令行以内联方式调用 diskpart clean/delete/format/convert，正常维护少见，作为磁盘破坏观测。", 80.0,
     operation="process_create")
_add("cmd_bootrec_repair_suspicious", "可疑目录进程调用 bootrec 修复/重写引导", "critical", "block",
     "impact", ["T1542.001", "T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bbootrec(?:\.exe)?\b[^\r\n]*\s/(?:fixmbr|fixboot|scanos|rebuildbcd)\b"),
          _SENSITIVE_CALLER),
     "可疑目录进程调用 bootrec /fixmbr /fixboot /scanos /rebuildbcd，疑似篡改 MBR、引导扇区或 BCD。", 94.0,
     operation="process_create")
_add("cmd_bootrec_repair", "调用 bootrec 修复/重写引导", "medium", "alert",
     "impact", ["T1542.001"],
     _regex(_COMMAND_LINE, r"(?i)\bbootrec(?:\.exe)?\b[^\r\n]*\s/(?:fixmbr|fixboot|scanos|rebuildbcd)\b"),
     "调用 bootrec 修复/重写 MBR、引导扇区或 BCD，正常恢复环境排障也会使用。", 76.0,
     operation="process_create")
_add("cmd_bcdboot_rewrite_suspicious", "可疑目录进程调用 bcdboot 重写引导文件", "critical", "block",
     "impact", ["T1542.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bbcdboot(?:\.exe)?\b[^\r\n]*(?:[a-z]:\\|\s/[sfldp]\b)"),
          _SENSITIVE_CALLER),
     "可疑目录进程调用 bcdboot 重写 BCD/EFI 引导文件，疑似破坏或替换启动配置。", 94.0,
     operation="process_create")
_add("cmd_bcdboot_rewrite", "调用 bcdboot 重写引导文件", "medium", "alert",
     "impact", ["T1542.001"],
     _regex(_COMMAND_LINE, r"(?i)\bbcdboot(?:\.exe)?\b[^\r\n]*(?:[a-z]:\\|\s/[sfldp]\b)"),
     "调用 bcdboot 重写启动配置与引导文件，正常系统安装/修复也会使用。", 74.0,
     operation="process_create")
_add("cmd_mountvol_mount_efi_suspicious", "可疑目录进程挂载 EFI 系统分区", "critical", "block",
     "impact", ["T1562.001", "T1542"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bmountvol(?:\.exe)?\b[^\r\n]*\s/s\b"),
          _SENSITIVE_CALLER),
     "可疑目录进程调用 mountvol /S 挂载 EFI 系统分区，常见于覆盖 UEFI 启动加载器或破坏分区表。", 95.0,
     operation="process_create")
_add("cmd_mountvol_mount_efi", "挂载 EFI 系统分区", "medium", "alert",
     "discovery", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)\bmountvol(?:\.exe)?\b[^\r\n]*\s/s\b"),
     "调用 mountvol /S 挂载 EFI 系统分区，正常磁盘维护较少使用，作为引导区篡改观测。", 72.0,
     operation="process_create")
_add("cmd_net_user_add_high_risk", "高风险目录进程创建本地用户", "medium", "alert",
     "persistence", ["T1136.001"],
     _all(_HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)net(\.exe)?\s+user\b[^\r\n]*/add\b")),
     "高风险目录进程使用 net user /add 创建本地账户。", 74.0, operation="process_create")
_add("cmd_net_localgroup_add_high_risk", "高风险目录进程添加本地组成员", "medium", "alert",
     "privilege_escalation", ["T1098"],
     _all(_HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)net(\.exe)?\s+(localgroup|group)\b[^\r\n]*/add\b")),
     "高风险目录进程使用 net localgroup /add 将账户加入本地组。", 76.0, operation="process_create")
_add("cmd_netsh_firewall_disable", "netsh 关闭或重置防火墙", "high", "block",
     "defense_evasion", ["T1562.004"],
     _regex(_COMMAND_LINE, r"(?i)netsh(\.exe)?\b[^\r\n]*(advfirewall\s+set\s+\S+\s+state\s+off|"
                           r"firewall\s+set\s+opmode\s+mode=disable|advfirewall\s+reset)"),
     "netsh 命令行关闭 Windows 防火墙或重置防火墙策略。", 92.0, operation="process_create")
_add("cmd_office_child_lolbin", "浏览器/办公软件启动命令行工具", "high", "block",
     "execution", ["T1204", "T1059"],
     _all(_BROWSER_OFFICE_CALLER,
          _regex(_COMMAND_LINE, r"(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta|regsvr32|"
                                  r"rundll32|certutil|bitsadmin|curl)(\.exe)?\b")),
     "浏览器或办公进程创建 powershell/cmd/wscript/mshta 等子进程，疑似文档或网页漏洞执行链。",
     92.0, operation="process_create")
_add("cmd_mshta_child_shell", "mshta 启动脚本宿主或命令行子进程", "critical", "block",
     "execution", ["T1218.005"],
     _all(_path("subject.image", r"*\mshta.exe"),
          _regex(_COMMAND_LINE, r"(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta|regsvr32|"
                                  r"rundll32|certutil|bitsadmin)(\.exe)?\b")),
     "mshta.exe 子进程命令行包含脚本宿主或 LOLBin，疑似 HTA 恶意执行链。", 94.0,
     operation="process_create")
_add("cmd_powershell_public_script", "高风险目录进程执行公共/下载目录脚本", "high", "alert",
     "execution", ["T1059.001"],
     _all(_HIGH_RISK_CALLER, _regex(_COMMAND_LINE, _PS_CMD),
          _regex(_COMMAND_LINE, r"(?i)(-file|\.ps1)[^\r\n]*(\\users\\public\\|\\downloads\\|\$recycle\.bin\\)")),
     "高风险目录进程通过 PowerShell 执行公共/下载/回收站目录的脚本文件。", 84.0,
     operation="process_create")
_add("cmd_icacls_windows_dir_everyone", "icacls 向 Everyone 开放 Windows 目录权限", "high", "alert",
     "defense_tamper", ["T1222.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)icacls(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)(everyone|\*s-1-1-0)"),
          _regex(_COMMAND_LINE, r"(?i)\\windows\\(system32|syswow64)")),
     "icacls 向 Everyone 或 S-1-1-0 授予 Windows/System32 目录权限，疑似安全配置篡改。", 86.0,
     operation="process_create")

# ---- 11.3 注册表精细规则 ----------------------------------------------------
_add("reg_lsa_runasppl_disable", "关闭 LSA 进程保护 RunAsPPL", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\control\\lsa$"),
          _regex(_REG_VAL, r"(?i)^runasppl$"),
          _regex(_REG_DATA, r"(?i)^\s*(0|0x0|false)\s*$")),
     "将 Control\\Lsa\\RunAsPPL 设置为 0/false，关闭 LSA 保护，便于凭据转储。", 93.0,
     operation="registry_set")
_add("reg_winlogon_notify_suspicious", "Winlogon Notify 写入可疑 DLL", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\winlogon\\notify\\"),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE)),
     "在 Winlogon\\Notify 下写入位于公共/临时/下载/回收站或 UNC 路径的 DLL，疑似登录劫持持久化。",
     93.0, operation="registry_set")
_add("reg_winlogon_notify_untrusted", "非受信进程写入 Winlogon Notify", "high", "alert",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\winlogon\\notify\\"), _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程写入 Winlogon\\Notify 键，作为遗留登录钩子持久化观察。",
     86.0, operation="registry_set")
_add("reg_ifeo_silent_process_exit", "IFEO SilentProcessExit 监控进程", "high", "block",
     "persistence", ["T1546.012"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\image file execution options\\[^\\]+\\silentprocessexit$"),
          _regex(_REG_VAL, r"(?i)^monitorprocess$"),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE)),
     "写入 IFEO SilentProcessExit 的 MonitorProcess 指向可疑路径，疑似静默退出劫持持久化。",
     92.0, operation="registry_set")
_add("reg_context_menu_handler_severe_caller", "严重目录进程注册上下文菜单处理器", "high", "block",
     "persistence", ["T1546.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\shellex\\contextmenuhandlers\\"), _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程写入 Shell 上下文菜单处理器，疑似资源管理器持久化。",
     92.0, operation="registry_set")
_add("reg_com_interface_proxy_high_risk", "高风险目录进程设置 COM 接口代理", "high", "block",
     "persistence", ["T1546.015"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\interface\\\{[0-9a-f-]+\}\\proxystubclsid(32)?$"),
          _HIGH_RISK_CALLER),
     "高风险目录进程写入 COM Interface\\{GUID}\\ProxyStubClsid32，疑似 COM 接口代理劫持。",
     91.0, operation="registry_set")
_add("reg_secure_desktop_disable", "关闭 UAC 安全桌面", "high", "alert",
     "privilege_escalation", ["T1548.002"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\policies\\system$"),
          _regex(_REG_VAL, r"(?i)^promptonsecuredesktop$"),
          _regex(_REG_DATA, r"(?i)^\s*0\s*$")),
     "将 Policies\\System\\PromptOnSecureDesktop 设为 0，关闭 UAC 安全桌面确认。", 86.0,
     operation="registry_set")
_add("reg_consent_prompt_admin_weak", "弱化 UAC 管理员同意提示", "high", "alert",
     "privilege_escalation", ["T1548.002"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\policies\\system$"),
          _regex(_REG_VAL, r"(?i)^consentpromptbehavioradmin$"),
          _regex(_REG_DATA, r"(?i)^\s*(0|2)\s*$")),
     "将 Policies\\System\\ConsentPromptBehaviorAdmin 设为 0 或 2，弱化 UAC 管理员同意提示。",
     86.0, operation="registry_set")
_add("reg_local_account_token_filter", "关闭远程 UAC 令牌过滤", "high", "alert",
     "privilege_escalation", ["T1548.002"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\policies\\system$"),
          _regex(_REG_VAL, r"(?i)^localaccounttokenfilterpolicy$"),
          _regex(_REG_DATA, r"(?i)^\s*1\s*$")),
     "将 LocalAccountTokenFilterPolicy 设为 1，允许本地管理员远程完整令牌访问。", 84.0,
     operation="registry_set")
_add("reg_print_processor_driver_suspicious", "打印处理器指向可疑驱动", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\control\\print\\environments\\windows[^\\]*\\print processors\\"),
          _regex(_REG_VAL, r"(?i)^driver$"),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE)),
     "打印处理器 Driver 指向公共/临时/下载/回收站或 UNC 路径，疑似打印服务持久化/加载。",
     92.0, operation="registry_set")
_add("reg_knowndlls_write_suspicious", "非受信进程修改 KnownDLLs", "high", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\knowndlls(\\|$)"), _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程写入 KnownDLLs 键，疑似系统 DLL 劫持。", 93.0,
     operation="registry_set")
_add("reg_knowndlls_delete_suspicious", "非受信进程删除 KnownDLLs 配置", "critical", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "registry_delete"),
          _regex(_REG, r"(?i)\\knowndlls(\\|$)"), _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程删除 KnownDLLs 键或值，可能破坏系统 DLL 重定向保护或为 DLL 劫持创造条件。",
     94.0, operation="registry_delete")
_add("process_create_section_handle_suspicious", "通过 SectionHandle 直接创建进程（进程幽灵/替身注入）",
     "critical", "block", "memory_injection", ["T1055.012"],
     _all(_eq("api.operation", "process_create"),
          _in("api.name", ["NtCreateProcess", "NtCreateProcessEx"]),
          _gte("object.section_handle", 1), _SENSITIVE_CALLER),
     "可疑/未知路径进程调用 NtCreateProcess/NtCreateProcessEx 并传入 SectionHandle 从内存节区创建进程，疑似 Process Ghosting/Doppelgänging 或节区注入。",
     95.0, operation="process_create")

# ---- 11.4 启动文件/驱动/服务补充 -------------------------------------------
_add("move_efi_bootloaders", "移动 UEFI 启动加载器", "critical", "block",
     "impact", ["T1490", "T1562.001"],
     _all(_eq("api.operation", "file_move"), _any_path(_FILE, _EFI_LOADER_PATTERNS),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方移动 EFI 启动加载器，可能导致系统无法启动。", 96.0, operation="file_move")
_add("move_winre_image", "移动 Windows 恢复环境映像", "high", "block",
     "impact", ["T1490"],
     _all(_eq("api.operation", "file_move"), _any_path(_FILE, _WINRE_PATTERNS),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方移动 WinRE.wim 恢复环境映像，破坏系统恢复能力。", 93.0,
     operation="file_move")
_add("driver_load_unc_path", "从 UNC 网络路径加载内核驱动", "critical", "block",
     "rootkit", ["T1014", "T1021.002"],
     _all(_eq("api.operation", "driver_load"), _regex(_DRIVER_PATH, r"(?i)^\\\\")),
     "NtLoadDriver 加载位于 UNC 网络路径的驱动文件，疑似远程内核载荷。", 96.0,
     operation="driver_load")
_add("service_create_unc_binary", "创建 UNC 路径二进制服务", "critical", "block",
     "service", ["T1543.003", "T1021.002"],
     _all(_eq(_SERVICE_ACTION, "create"), _regex(_SERVICE_BINARY, r"(?i)^\\\\")),
     "CreateService 的服务二进制路径为 UNC 网络路径，疑似远程服务执行。", 95.0,
     operation="service")
_add("service_config_unc_binary", "服务配置改为 UNC 路径二进制", "critical", "block",
     "service", ["T1543.003", "T1021.002"],
     _all(_eq(_SERVICE_ACTION, "config"), _regex(_SERVICE_BINARY, r"(?i)^\\\\")),
     "ChangeServiceConfig 将服务二进制改为 UNC 网络路径。", 95.0, operation="service")
_add("service_config_recycle_binary", "服务配置指向回收站二进制", "critical", "block",
     "service", ["T1543.003"],
     _all(_eq(_SERVICE_ACTION, "config"), _path(_SERVICE_BINARY, r"*Recycle*\*")),
     "ChangeServiceConfig 将服务二进制修改到回收站目录。", 95.0, operation="service")
_add("service_create_security_name_impersonation", "创建仿冒安全软件名称的服务", "high", "block",
     "defense_tamper", ["T1036.004"],
     _all(_eq(_SERVICE_ACTION, "create"),
          _regex(_SERVICE_NAME, r"(?i)(windefend|msmpeng|mpdefender|securityhealth|"
                                 r"wscsvc|sense|mpssvc|bfe|nissrv)"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方创建名称仿冒 Windows 安全组件或 DreamAV 的服务。", 92.0, operation="service")

# ---- 11.5 网络端口与下载补充 -------------------------------------------------
_add("connect_reverse_shell_port_suspicious", "高风险目录进程连接反连端口", "high", "block",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _REVERSE_SHELL_PORTS),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接 1234/6666/55555/54321 等非常见反连端口。", 91.0,
     operation="network_connect")
_add("connect_reverse_shell_port_alert", "连接非常见反连端口（观察）", "low", "alert",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _REVERSE_SHELL_PORTS),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接非常见反连端口，作为低权重观察。", 64.0,
     operation="network_connect")
_add("connect_dns_port_suspicious", "高风险目录进程直连 DNS 端口", "high", "block",
     "command_and_control", ["T1071.004", "T1571"],
     _all(_eq("api.operation", "network_connect"), _eq(_PORT, 53), _HIGH_RISK_CALLER),
     "高风险目录进程直接连接 53 端口，疑似 DNS 隧道或绕过系统解析器。", 90.0,
     operation="network_connect")
_add("connect_dns_port_alert", "直连 DNS 端口（观察）", "low", "alert",
     "command_and_control", ["T1071.004"],
     _all(_eq("api.operation", "network_connect"), _eq(_PORT, 53), _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程直接连接 53 端口，作为 DNS 隧道观察。", 62.0,
     operation="network_connect")
_add("connect_directory_service_port_suspicious", "高风险目录进程连接目录服务端口", "high", "block",
     "credential_access", ["T1110", "T1087"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _DIRECTORY_SERVICE_PORTS),
          _HIGH_RISK_CALLER),
     "高风险目录进程连接 LDAP/LDAPS/Kerberos/GC（88/389/636/3268/3269）端口，疑似域凭据攻击或侦察。",
     89.0, operation="network_connect")
_add("connect_directory_service_port_alert", "连接目录服务端口（观察）", "low", "alert",
     "discovery", ["T1087"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _DIRECTORY_SERVICE_PORTS),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接目录服务端口，作为域侦察低权重观察。", 64.0,
     operation="network_connect")
_add("connect_rpc_endpoint_mapper_suspicious", "高风险目录进程连接 RPC 135 端口", "high", "block",
     "lateral_movement", ["T1021", "T1571"],
     _all(_eq("api.operation", "network_connect"), _eq(_PORT, 135), _HIGH_RISK_CALLER),
     "高风险目录进程连接 RPC Endpoint Mapper（135）端口，疑似远程服务/横向移动。", 89.0,
     operation="network_connect")
_add("connect_rpc_endpoint_mapper_alert", "连接 RPC 135 端口（观察）", "low", "alert",
     "lateral_movement", ["T1021"],
     _all(_eq("api.operation", "network_connect"), _eq(_PORT, 135), _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接 RPC 135 端口，作为横向移动观察。", 62.0,
     operation="network_connect")
_add("download_url_free_tld_suspicious", "高风险目录进程从免费顶级域下载", "high", "block",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, _FREE_TLD_URL_REGEX),
          _HIGH_RISK_CALLER),
     "高风险目录进程从 .tk/.ml/.ga/.cf/.gq/.top/.xyz 等免费顶级域下载文件。", 91.0,
     operation="network_download")
_add("download_url_free_tld_alert", "从免费顶级域下载（观察）", "medium", "alert",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, _FREE_TLD_URL_REGEX),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程从免费顶级域下载文件，作为中权重观察。", 76.0,
     operation="network_download")
_add("download_url_ftp_suspicious", "高风险目录进程通过 FTP 下载", "high", "block",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"), _regex(_URL, r"(?i)^ftp://"),
          _HIGH_RISK_CALLER),
     "高风险目录进程使用 FTP 下载文件，疑似绕过 HTTP 检测的载荷投递。", 88.0,
     operation="network_download")
_add("download_url_embedded_credentials", "下载 URL 内嵌凭据", "high", "alert",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://[^/@\s]+:[^/@\s]*@"), _NOT_KERNEL_OWNED_CALLER),
     "下载 URL 在 authority 中内嵌 user:password@，疑似隐藏真实主机或凭据窃取/投递。", 84.0,
     operation="network_download")
_add("download_url_double_encoded", "下载 URL 含双重编码或畸形编码", "high", "alert",
     "command_and_control", ["T1027", "T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)(%252e|%252f|%255c|%c0%af|%e0%80%af)"), _NOT_KERNEL_OWNED_CALLER),
     "下载 URL 包含双重百分号编码或非法 UTF-8 斜杠编码，疑似 WAF/解析器绕过。", 86.0,
     operation="network_download")
_add("download_to_unc_destination", "下载文件直接写入 UNC 共享", "high", "block",
     "lateral_movement", ["T1105", "T1021.002"],
     _all(_eq("api.operation", "network_download"), _regex(_FILE, r"(?i)^\\\\"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将网络下载文件直接保存到 UNC 共享路径，疑似横向传播载荷。", 90.0,
     operation="network_download")
_add("download_url_obfuscated_host", "下载 URL 使用十进制/十六进制主机", "high", "alert",
     "command_and_control", ["T1027", "T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://(0x[0-9a-f]+|[0-9]{8,12})(:\d+)?(/|$)"),
          _NOT_KERNEL_OWNED_CALLER),
     "下载 URL 主机使用十进制或十六进制整数表示 IP，疑似绕过 URL 黑名单。", 86.0,
     operation="network_download")

# ---- 11.6 侦察、管道与设备补充 ----------------------------------------------
_add("cmd_security_product_enum_high_risk", "高风险目录进程枚举安全防护状态", "low", "alert",
     "discovery", ["T1518.001"],
     _all(_HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)(get-mpcomputerstatus|get-mppreference|"
                                  r"get-ciminstance[^\r\n]*(antivirus|defender)|"
                                  r"wmic[^\r\n]*(antivirus|defender)|"
                                  r"netsh[^\r\n]*advfirewall[^\r\n]*show|"
                                  r"sc(\.exe)?\s+query\s+(windefend|sense|wscsvc|securityhealthservice|"
                                  r"mpssvc|bfe|dreamav))")),
     "高风险目录进程通过 PowerShell/WMI/netsh/sc 枚举 Defender、防火墙或安全服务状态。", 68.0,
     operation="process_create")
_add("cmd_ad_recon_high_risk", "高风险目录进程执行域侦察", "low", "alert",
     "discovery", ["T1087.002", "T1482"],
     _all(_HIGH_RISK_CALLER,
          _regex(_COMMAND_LINE, r"(?i)(get-ad(user|computer|group|domain)|get-domain|"
                                  r"get-net(user|computer|group)|adfind|sharphound|bloodhound|"
                                  r"net\s+group\s+[\"/]?domain)")),
     "高风险目录进程使用 AD 查询命令或 BloodHound/SharpHound/AdFind 进行域侦察。", 66.0,
     operation="process_create")
_EXTRA_SENSITIVE_PIPES_WAVE3 = ("eventlog", "keysvc")
for _pipe in _EXTRA_SENSITIVE_PIPES_WAVE3:
    _add(f"pipe_open_{_pipe}_suspicious", f"可疑目录进程访问敏感 RPC 管道（{_pipe}）", "high", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_open"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _SENSITIVE_CALLER),
         f"可疑目录进程打开系统命名管道 \\\\.\\pipe\\{_pipe}。", 91.0, operation="pipe_open")
    _add(f"pipe_create_{_pipe}_untrusted", f"非系统进程创建敏感 RPC 管道（{_pipe}）", "critical", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_create"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _NOT_KERNEL_OWNED_CALLER),
         f"非 Windows/Program Files 进程创建 \\\\.\\pipe\\{_pipe}，疑似命名管道仿冒或中继攻击。", 95.0,
         operation="pipe_create")
_add("device_ksecdd_open_untrusted", "非受信进程直接打开 KsecDD 设备", "high", "block",
     "credential_access", ["T1555.004"],
     _all(_eq("api.operation", "device_open"),
          _regex(_FILE, r"(?i)^(\\\\\.\\|\\\\\?\\|\\device\\)ksecdd$"),
          _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程直接打开 \\Device\\KsecDD 内核对密钥设备，疑似绕过 DPAPI/LSA 接口读取机密。",
     91.0, operation="device_open")


# ===========================================================================
# 12. 第四轮扩展：令牌信息类、父子进程异常、保护配置与横向面（1.3.0）
# ===========================================================================
_TOKEN_INFO_APIS = ["SetTokenInformation", "NtSetInformationToken"]
_ADJUST_TOKEN_PRIV_APIS = ["AdjustTokenPrivileges", "NtAdjustPrivilegesToken"]
_MAIL_PORTS = [25, 110, 143, 465, 587, 993, 995]
_DOCKER_API_PORTS = [2375, 2376]
_CHILD_SHELL_CMD_REGEX = (
    r"(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|"
    r"certutil|bitsadmin|installutil|msbuild)(\.exe)?\b"
)

# ---- 12.1 令牌信息类与特权精细规则 ------------------------------------------
for _slug, _class, _title, _sev, _enf, _cat, _mitre, _desc, _score in (
    ("uiaccess", 26, "设置 TokenUIAccess", "high", "block", "privilege_escalation",
     ["T1548"], "非受信目录进程设置 TokenUIAccess，可使窗口绕过 UIPI 与高完整性界面交互。", 94.0),
    ("integrity", 25, "修改令牌完整性级别", "high", "block", "privilege_escalation",
     ["T1134"], "非受信目录进程修改令牌完整性级别，疑似提升或伪造进程完整度。", 93.0),
    ("mandatory_policy", 27, "修改令牌强制完整性策略", "critical", "block", "defense_evasion",
     ["T1134", "T1562"], "非受信目录进程修改 TokenMandatoryPolicy，可能关闭强制完整性检查。", 94.0),
    ("session", 12, "修改令牌会话 ID", "high", "block", "privilege_escalation",
     ["T1134"], "非受信目录进程通过 SetTokenInformation 修改令牌会话 ID，疑似跨会话令牌冒用。", 92.0),
    ("default_dacl", 6, "修改令牌默认 DACL", "high", "block", "privilege_escalation",
     ["T1134"], "非受信目录进程修改令牌默认 DACL，可能放宽新建对象权限。", 92.0),
    ("restricted_sids", 11, "修改令牌受限 SID", "high", "block", "privilege_escalation",
     ["T1134"], "非受信目录进程修改 TokenRestrictedSids，疑似移除沙箱/限制令牌约束。", 92.0),
    ("impersonation_level", 9, "修改令牌模拟级别", "high", "alert", "privilege_escalation",
     ["T1134.001"], "非受信目录进程修改 TokenImpersonationLevel，可能将模拟级别提升为 Delegation。", 86.0),
    ("origin", 17, "修改令牌来源标识", "high", "alert", "defense_evasion",
     ["T1134"], "非受信目录进程修改 TokenOrigin，可能混淆令牌来源审计。", 86.0),
):
    _add(f"token_info_{_slug}_untrusted", f"非受信进程{_title}", _sev, _enf, _cat, _mitre,
         _all(_eq("api.operation", "token"), _in("api.name", _TOKEN_INFO_APIS),
              _eq("object.token_information_class", _class), _NOT_KERNEL_OWNED_CALLER),
         _desc, _score, operation="token")

_add("token_privilege_restore_high_risk", "高风险目录进程启用 SeRestorePrivilege", "high", "block",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"), _in("api.name", _ADJUST_TOKEN_PRIV_APIS),
          _mask(_PRIV_MASK, 0x100), _HIGH_RISK_CALLER),
     "高风险目录进程调用 AdjustTokenPrivileges 启用 SeRestorePrivilege，可覆盖任意受保护文件。",
     92.0, operation="token")
_add("token_privilege_restore_untrusted", "非受信进程启用 SeRestorePrivilege（观察）", "medium", "alert",
     "privilege_escalation", ["T1134.001"],
     _all(_eq("api.operation", "token"), _in("api.name", _ADJUST_TOKEN_PRIV_APIS),
          _mask(_PRIV_MASK, 0x100), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程启用 SeRestorePrivilege，作为备份还原特权滥用观察。", 78.0, operation="token")
_add("token_privilege_disable_all_remote", "禁用远程令牌全部特权", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "token"), _in("api.name", _ADJUST_TOKEN_PRIV_APIS),
          _eq("object.disable_all", True), _eq("object.remote", True)),
     "对其他进程来源的令牌调用 AdjustTokenPrivileges(DisableAllPrivileges=TRUE)，可能剥夺其安全/管理特权。",
     92.0, operation="token")

# ---- 12.2 进程/句柄/原生创建补充 --------------------------------------------
_add("open_browser_write_access_appdata", "AppData 进程以写入权限打开浏览器", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "open_process"),
          _any_path("object.target_image", _BROWSER_PATTERNS),
          _mask("object.desired_access", _PROCESS_WRITE_ACCESS),
          _path("subject.image", _APPDATA_CALLER_PATH)),
     "AppData 下进程以内存写/远程线程权限打开浏览器进程，疑似注入或凭据窃取。", 92.0,
     operation="open_process")
_add("open_dreamav_read_access_appdata", "AppData 进程读取 DreamAV 进程内存", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "open_process"), _any_path("object.target_image", _DREAMAV_PATTERNS),
          _mask("object.desired_access", 0x0010), _path("subject.image", _APPDATA_CALLER_PATH)),
     "AppData 下进程以 PROCESS_VM_READ 打开 DreamAV 进程，疑似读取配置或密钥。", 92.0,
     operation="open_process")
_add("open_process_token_sensitive_appdata", "AppData 进程打开核心系统进程令牌句柄", "high", "block",
     "credential_access", ["T1134.001"],
     _all(_eq("api.operation", "token"), _in("api.name", list(_OPEN_PROCESS_TOKEN_APIS)),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values())),
          _path("subject.image", _APPDATA_CALLER_PATH)),
     "AppData 下进程通过 OpenProcessToken/NtOpenProcessToken 打开安全核心系统进程令牌。", 92.0,
     operation="token")
_add("create_as_user_script_host", "脚本宿主调用 CreateProcessAsUser", "high", "block",
     "execution", ["T1134.002", "T1059"],
     _all(_eq("api.operation", "process_create"),
          _in("api.name", ["CreateProcessAsUserW", "CreateProcessAsUserA"]),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具调用 CreateProcessAsUser 使用令牌创建新进程。", 92.0,
     operation="process_create")
_add("create_with_token_script_host", "脚本宿主调用 CreateProcessWithToken", "high", "block",
     "execution", ["T1134.001", "T1059"],
     _all(_eq("api.operation", "token_use"),
          _in("api.name", ["CreateProcessWithTokenW", "CreateProcessWithTokenA"]),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具调用 CreateProcessWithToken 使用令牌创建新进程。", 92.0,
     operation="token_use")
_add("create_native_process_script_host", "脚本宿主直接调用原生进程创建 API", "high", "alert",
     "execution", ["T1106", "T1059"],
     _all(_eq("api.operation", "process_create"),
          _in("api.name", ["NtCreateUserProcess", "RtlCreateUserProcess"]),
          _SCRIPT_HOST_CALLER),
     "脚本宿主或命令行工具直接调用 NtCreateUserProcess/RtlCreateUserProcess 创建进程，疑似绕过 Win32 层。",
     88.0, operation="process_create")

# ---- 12.3 命令行高置信度补充 -------------------------------------------------
_add("cmd_winexec_severe_target", "WinExec 执行严重目录或 UNC 可执行文件", "high", "block",
     "execution", ["T1204"],
     _all(_eq("api.operation", "process_create"), _eq("api.name", "WinExec"),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\downloads\\|\$recycle\.bin\\|^\\\\)"),
          _regex(_COMMAND_LINE, _EXECUTABLE_EXT_REGEX)),
     "WinExec 命令行指向公共/下载/回收站或 UNC 路径的可执行文件。", 91.0, operation="process_create")
_add("cmd_powershell_webrequest_outfile_severe", "PowerShell 下载写入公共/回收站/UNC", "high", "block",
     "command_and_control", ["T1105"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _regex(_COMMAND_LINE,
                 r"(?i)(-outfile|downloadfile|start-bitstransfer)[^\r\n]*"
                 r"(\\users\\public\\|\$recycle\.bin\\|\\\\)")),
     "PowerShell 下载参数将文件写入公共目录、回收站或 UNC 共享路径。", 91.0,
     operation="process_create")
_add("cmd_powershell_tcpclient_high_risk", "PowerShell 使用 TcpClient 读写网络流", "high", "alert",
     "command_and_control", ["T1059.001"],
     _all(_regex(_COMMAND_LINE, _PS_CMD), _contains(_COMMAND_LINE, "tcpclient"),
          _contains(_COMMAND_LINE, "getstream")),
     "PowerShell 命令行出现 TcpClient 与 GetStream，疑似反弹 Shell 或自定义 C2 通信。", 86.0,
     operation="process_create")
_add("cmd_bash_curl_pipe_shell", "bash/WSL 管道执行远程脚本", "high", "alert",
     "execution", ["T1059.004", "T1105"],
     _regex(_COMMAND_LINE, r"(?i)\b(bash|wsl)(\.exe)?\b[^\r\n]*(curl|wget)[^\r\n]*\|[^\r\n]*(sh|bash)\b"),
     "bash/WSL 命令行将 curl/wget 下载内容直接通过管道交给 shell 执行。", 88.0,
     operation="process_create")
_add("cmd_format_high_risk", "命令行格式化驱动器", "high", "block",
     "impact", ["T1485"],
     _regex(_COMMAND_LINE, r"(?i)(^|[\\/\s\"])format(\.com|\.exe)?\b[^\r\n]*\b[a-z]:"),
     "命令行调用 format 格式化磁盘驱动器，疑似破坏数据。", 94.0, operation="process_create")
_add("cmd_reg_delete_security_key", "reg delete 删除安全防护注册表键", "high", "block",
     "defense_tamper", ["T1562.001", "T1112"],
     _regex(_COMMAND_LINE, r"(?i)reg(\.exe)?\s+delete\b[^\r\n]*(windows defender|securityhealth|"
                           r"dreamav|\\lsa\\|securityproviders|windefend|wscsvc|mpssvc\b|bfe\b|"
                           r"msmpeng|mpdefender)"),
     "reg delete 命令行删除 Defender、LSA、SecurityProviders、DreamAV 或安全服务注册表键。", 93.0,
     operation="process_create")
_add("cmd_reg_add_defender_exclusion", "reg add 添加 Defender 排除项", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)reg(\.exe)?\s+add\b[^\r\n]*\\windows defender\\exclusions\\"),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\temp\\|\\downloads\\|\\windows\\temp\\|"
                                r"\\appdata\\|\\\$recycle\.bin\\)")),
     "reg add 命令行向 Windows Defender Exclusions 添加公共/临时/下载/AppData 等高风险目录排除项。", 93.0,
     operation="process_create")
_add("cmd_reg_add_disable_powershell_logging", "reg add 关闭 PowerShell 日志策略", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)reg(\.exe)?\s+add\b[^\r\n]*\\powershell\\"
                                r"(scriptblocklogging|modulelogging|transcription)\b"),
          _regex(_COMMAND_LINE, r"(?i)(/d\s+0\b|dword:0*0\b)")),
     "reg add 命令行将 PowerShell ScriptBlock/Module/Transcription 日志策略设为 0。", 92.0,
     operation="process_create")
_add("cmd_manage_bde_off_high_risk", "命令行关闭 BitLocker 保护", "high", "alert",
     "impact", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)manage-bde(\.exe)?\b[^\r\n]*(-off\b|-protection\s+off\b)"),
     "manage-bde 命令行关闭驱动器 BitLocker 保护或解密卷。", 86.0, operation="process_create")
_add("cmd_cipher_wipe_high_risk", "命令行覆盖擦除空闲空间", "high", "alert",
     "defense_evasion", ["T1070.004"],
     _regex(_COMMAND_LINE, r"(?i)cipher(\.exe)?\b[^\r\n]*/w"),
     "cipher 命令行使用 /w 覆盖擦除磁盘空闲空间，疑似反取证。", 86.0, operation="process_create")
_add("cmd_at_exec_severe_path", "at 计划任务执行严重目录或 UNC 程序", "high", "block",
     "persistence", ["T1053.002"],
     _regex(_COMMAND_LINE, r"(?i)\bat(\.exe)?\b[^\r\n]*(\\users\\public\\|\\downloads\\|"
                           r"\$recycle\.bin\\|\\\\)"),
     "at 命令行计划执行公共/下载/回收站或 UNC 路径程序。", 90.0, operation="process_create")
_add("cmd_disable_computer_restore", "命令行禁用系统还原", "high", "alert",
     "impact", ["T1490"],
     _regex(_COMMAND_LINE, r"(?i)(disable-computerrestore\b|set-computerrestore[^\r\n]*-disable\b|"
                           r"enable-computerrestore[^\r\n]*-disable\b|srstop\b)"),
     "命令行禁用当前驱动器系统还原，可能为勒索/破坏行为清除恢复能力。", 86.0,
     operation="process_create")
_add("cmd_certutil_addstore_root", "certutil 向根证书存储安装证书", "high", "alert",
     "defense_evasion", ["T1553.004"],
     _regex(_COMMAND_LINE, r"(?i)certutil(\.exe)?\b[^\r\n]*-addstore\b[^\r\n]*\broot\b"),
     "certutil 命令行使用 -addstore 将证书加入 Root 根证书存储，可能用于 TLS 中间人信任。", 86.0,
     operation="process_create")

# ---- 12.4 注册表防护配置补充 -------------------------------------------------
_add("reg_root_cert_install_high_risk", "高风险目录进程安装根证书", "high", "block",
     "defense_evasion", ["T1553.004"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\microsoft\\systemcertificates\\root\\certificates(\\|$)"),
          _HIGH_RISK_CALLER),
     "高风险目录进程向 SystemCertificates\\Root\\Certificates 写入根证书，疑似 TLS 中间人凭据劫持。",
     92.0, operation="registry_set")
_add("reg_root_cert_install_alert", "非 AppData 非受信进程安装根证书（观察）", "low", "alert",
     "defense_evasion", ["T1553.004"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\microsoft\\systemcertificates\\root\\certificates(\\|$)"),
          _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程向 Root\\Certificates 写入证书，作为根证书滥用低权重观察。",
     64.0, operation="registry_set")
_add("reg_defender_exclusions_write", "写入 Windows Defender 排除项", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, "\\windows defender\\exclusions\\"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 Windows Defender Exclusions 排除路径/扩展，疑似绕过 Defender 扫描。", 93.0,
     operation="registry_set")
_add("reg_vbs_hvci_disable", "关闭 VBS/HVCI 防护", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\(deviceguard|hypervisor enforced code integrity)$"),
          _regex(_REG_VAL, r"(?i)^(enablevirtualizationbasedsecurity|enabled)$"),
          _regex(_REG_DATA, r"(?i)^\s*0\s*$"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方关闭 DeviceGuard VBS 或 HVCI 内存完整性保护。", 93.0, operation="registry_set")
_add("reg_powershell_logging_disable", "关闭 PowerShell 日志策略", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\powershell\\(scriptblocklogging|modulelogging|transcription)$"),
          _regex(_REG_VAL, r"(?i)^(enablescriptblocklogging|enabled|enabletranscripting)$"),
          _regex(_REG_DATA, r"(?i)^\s*0\s*$"), _SENSITIVE_CALLER),
     "可疑目录进程写入 PowerShell ScriptBlock/Module/Transcription 日志策略为 0。", 92.0,
     operation="registry_set")
_add("reg_ifeo_silent_process_exit_untrusted", "非受信进程写入 IFEO SilentProcessExit", "high", "alert",
     "persistence", ["T1546.012"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\image file execution options\\[^\\]+\\silentprocessexit$"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 IFEO SilentProcessExit 键，可能配置静默退出监控进程。", 86.0,
     operation="registry_set")
_add("reg_defender_disable_scanning", "关闭 Defender 计划扫描或网络文件扫描", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\windows defender"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "disablecatchupfullscan", "disablecatchupquickscan",
              "disablescanningnetworkfiles", "disableblockatfirstseen")]),
          _regex(_REG_DATA, r"(?i)^\s*1\s*$"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方关闭 Defender 计划扫描、网络文件扫描或 BlockAtFirstSeen。", 92.0,
     operation="registry_set")
_add("reg_firewall_policy_delete", "删除防火墙策略注册表项", "high", "block",
     "defense_evasion", ["T1562.004"],
     _all(_eq("api.operation", "registry_delete"),
          _regex(_REG, r"(?i)\\sharedaccess\\parameters\\firewallpolicy\\"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方删除防火墙策略注册表键，疑似移除出站/入站限制。", 91.0,
     operation="registry_delete")
_add("reg_system_restore_policy_disable", "禁用系统还原策略", "high", "block",
     "defense_evasion", ["T1490"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\systemrestore$"),
          _regex(_REG_VAL, r"(?i)^(disablesr|disableconfig)$"),
          _regex(_REG_DATA, r"(?i)^\s*1\s*$"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方写入 SystemRestore DisableSR/DisableConfig=1，禁用系统还原。", 90.0,
     operation="registry_set")
_add("reg_defender_disable_notifications", "关闭 Defender 告警通知", "medium", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\windows defender"),
          _leaf(_REG_VAL, "iequals", "disablenotifications"),
          _regex(_REG_DATA, r"(?i)^\s*1\s*$"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方关闭 Windows Defender 告警通知，降低安全事件可见性。", 82.0,
     operation="registry_set")

# ---- 12.5 文件/设备/命名管道补充 --------------------------------------------
_add("delete_hosts_file_untrusted", "非受信进程删除 hosts 文件", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "file_delete"),
          _regex(_FILE, r"(?i)\\system32\\drivers\\etc\\hosts$"), _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程删除 hosts 文件，疑似解除域名屏蔽或破坏解析。", 90.0,
     operation="file_delete")
_add("move_hosts_file_untrusted", "非受信进程移动 hosts 文件", "high", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "file_move"),
          _regex(_FILE, r"(?i)\\system32\\drivers\\etc\\hosts$"), _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程移动/替换 hosts 文件，作为解析劫持观察。", 86.0,
     operation="file_move")
_add("delete_amcache_sensitive", "可疑目录进程删除 Amcache", "high", "alert",
     "defense_evasion", ["T1070.004"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\AppCompat\Programs\Amcache.hve"), _SENSITIVE_CALLER),
     "可疑目录进程删除 Amcache.hve 执行历史数据库，疑似反取证。", 86.0, operation="file_delete")
_add("delete_srum_sensitive", "可疑目录进程删除 SRUM 数据", "medium", "alert",
     "defense_evasion", ["T1070.004"],
     _all(_eq("api.operation", "file_delete"), _path(_FILE, r"*\System32\sru\*"), _SENSITIVE_CALLER),
     "可疑目录进程删除 System32\\sru 资源使用监控数据，疑似反取证。", 76.0,
     operation="file_delete")
_add("delete_prefetch_sensitive", "可疑目录进程删除 Prefetch", "low", "alert",
     "defense_evasion", ["T1070.004"],
     _all(_eq("api.operation", "file_delete"), _path(_FILE, r"*\Windows\Prefetch\*"),
          _SENSITIVE_CALLER),
     "可疑目录进程删除 Windows\\Prefetch 预读文件（清理工具亦可能触发，仅低权重告警）。", 70.0,
     operation="file_delete")
_add("device_harddiskvolume_write_suspicious", "高风险目录进程写入 HarddiskVolume 设备", "critical", "block",
     "impact", ["T1562.001", "T1485"],
     _all(_eq("api.operation", "device_open"),
          _regex(_FILE, r"(?i)^(\\\\\.\\|\\\\\?\\|\\\?\?\\|\\device\\)harddiskvolume"),
          _mask("object.desired_access", _HIGH_DEVICE_ACCESS), _HIGH_RISK_CALLER),
     "高风险目录进程以写权限打开 \\Device\\HarddiskVolumeN 原始卷设备，疑似绕过磁盘过滤直接破坏卷数据。",
     96.0, operation="device_open")
_add("device_harddiskvolume_write_sensitive", "可疑目录进程写入 HarddiskVolume 设备（观察）", "high", "alert",
     "impact", ["T1562.001"],
     _all(_eq("api.operation", "device_open"),
          _regex(_FILE, r"(?i)^(\\\\\.\\|\\\\\?\\|\\\?\?\\|\\device\\)harddiskvolume"),
          _mask("object.desired_access", _HIGH_DEVICE_ACCESS), _SENSITIVE_CALLER),
     "可疑目录进程（含 AppData）以写权限打开 HarddiskVolume 原始卷设备，作为卷直接写入观察。", 88.0,
     operation="device_open")

_EXTRA_SENSITIVE_PIPES_WAVE4 = (
    ("scerpc", "scerpc"),
    ("certsrv", "certsrv"),
    ("termsrv", "termsrv"),
    ("sqlquery", r"sql\query"),
)
for _slug, _pipe in _EXTRA_SENSITIVE_PIPES_WAVE4:
    _add(f"pipe_open_{_slug}_suspicious", f"可疑目录进程访问敏感 RPC 管道（{_slug}）", "high", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_open"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _SENSITIVE_CALLER),
         f"可疑目录进程打开系统命名管道 \\\\.\\pipe\\{_pipe}。", 91.0, operation="pipe_open")
    _add(f"pipe_create_{_slug}_untrusted", f"非系统进程创建敏感 RPC 管道（{_slug}）", "critical", "block",
         "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_create"), _path(_PIPE, f"*\\pipe\\{_pipe}"),
              _NOT_KERNEL_OWNED_CALLER),
         f"非 Windows/Program Files 进程创建 \\\\.\\pipe\\{_pipe}，疑似命名管道仿冒或中继攻击。", 95.0,
         operation="pipe_create")

# ---- 12.6 网络端口与下载混淆补充 --------------------------------------------
_add("connect_mail_port_suspicious", "高风险目录进程连接邮件协议端口", "high", "block",
     "command_and_control", ["T1571", "T1048"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _MAIL_PORTS), _HIGH_RISK_CALLER),
     "高风险目录进程连接 SMTP/POP3/IMAP 邮件端口，疑似通过邮件协议外传数据或 C2。", 88.0,
     operation="network_connect")
_add("connect_mail_port_alert", "连接邮件协议端口（观察）", "low", "alert",
     "command_and_control", ["T1048"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _MAIL_PORTS), _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接邮件协议端口，作为数据外传低权重观察。", 60.0,
     operation="network_connect")
_add("connect_docker_api_port_suspicious", "高风险目录进程连接 Docker API 端口", "high", "block",
     "command_and_control", ["T1609"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _DOCKER_API_PORTS), _HIGH_RISK_CALLER),
     "高风险目录进程连接 Docker Engine API 2375/2376，疑似接管容器或宿主机。", 89.0,
     operation="network_connect")
_add("connect_docker_api_port_alert", "连接 Docker API 端口（观察）", "low", "alert",
     "command_and_control", ["T1609"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _DOCKER_API_PORTS), _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程连接 Docker API 端口，作为容器接口探测观察。", 62.0,
     operation="network_connect")
_add("download_url_ipv6_literal_suspicious", "高风险目录进程从 IPv6 字面量下载", "high", "block",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://\[[0-9a-f:]+\]"), _HIGH_RISK_CALLER),
     "高风险目录进程从 IPv6 字面量地址下载文件，疑似绕过域名情报。", 90.0,
     operation="network_download")
_add("download_url_ipv6_literal_alert", "从 IPv6 字面量下载（观察）", "medium", "alert",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://\[[0-9a-f:]+\]"), _NON_APPDATA_CALLER),
     "非 AppData 下的非受信目录进程从 IPv6 字面量地址下载文件，作为中权重观察。", 74.0,
     operation="network_download")
_add("download_url_null_byte", "下载 URL 含空字节编码", "high", "alert",
     "command_and_control", ["T1027", "T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)(%00|%2500)"), _NOT_KERNEL_OWNED_CALLER),
     "下载 URL 包含 %00/%2500 空字节编码，疑似解析器截断绕过。", 86.0,
     operation="network_download")
_add("download_url_at_in_authority", "下载 URL authority 含 @ 混淆", "high", "alert",
     "command_and_control", ["T1027", "T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://[^/\s]*@"), _NOT_KERNEL_OWNED_CALLER),
     "下载 URL 的 authority 包含 @ 符号，疑似用 user@host 形式混淆真实下载主机。", 86.0,
     operation="network_download")
_add("download_url_backslash_in_authority", "下载 URL authority 含反斜杠", "high", "alert",
     "command_and_control", ["T1027", "T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://[^/\s]*\\"), _NOT_KERNEL_OWNED_CALLER),
     "下载 URL 的 authority 包含反斜杠，疑似 URL 解析差异绕过。", 84.0,
     operation="network_download")

# ---- 12.7 凭据访问与侦察命令行补充 ------------------------------------------
_add("cmd_netsh_wlan_key_clear", "命令行导出明文 Wi-Fi 密码", "high", "alert",
     "credential_access", ["T1555"],
     _regex(_COMMAND_LINE, r"(?i)netsh(\.exe)?\b[^\r\n]*\bwlan\b[^\r\n]*show[^\r\n]*profile"
                           r"[^\r\n]*key\s*=\s*clear"),
     "netsh wlan show profile ... key=clear 命令行读取已保存 Wi-Fi 明文密码。", 86.0,
     operation="process_create")
_add("cmd_vaultcmd_listcreds", "命令行枚举 Windows Vault 凭据", "high", "alert",
     "credential_access", ["T1555.004"],
     _regex(_COMMAND_LINE, r"(?i)vaultcmd(\.exe)?\b[^\r\n]*/listcreds"),
     "vaultcmd /listcreds 命令行枚举 Windows Vault 中的凭据列表。", 84.0,
     operation="process_create")
_add("cmd_powershell_dpapi_unprotect", "PowerShell 调用 DPAPI Unprotect", "high", "alert",
     "credential_access", ["T1555"],
     _all(_regex(_COMMAND_LINE, _PS_CMD), _contains(_COMMAND_LINE, "protecteddata"),
          _contains(_COMMAND_LINE, "unprotect")),
     "PowerShell 命令行通过 ProtectedData.Unprotect 解密 DPAPI 保护数据。", 86.0,
     operation="process_create")

# ---- 12.8 异常父子进程与启动快捷方式 ----------------------------------------
_add("cmd_lsass_child_process", "lsass 创建子进程", "critical", "block",
     "execution", ["T1059"],
     _all(_eq("api.operation", "process_create"), _path("subject.image", r"*\lsass.exe")),
     "lsass.exe 创建子进程，正常系统不会发生，疑似凭据转储或代码注入链。", 96.0,
     operation="process_create")
for _parent, _parent_slug, _sev, _enf, _cat, _score in (
    ("services.exe", "services", "critical", "block", "execution", 95.0),
    ("svchost.exe", "svchost", "high", "alert", "execution", 86.0),
    ("spoolsv.exe", "spoolsv", "critical", "block", "execution", 95.0),
    ("winlogon.exe", "winlogon", "high", "block", "execution", 93.0),
    ("wmiprvse.exe", "wmiprvse", "high", "alert", "execution", 88.0),
):
    _add(f"cmd_{_parent_slug}_child_shell", f"{_parent} 启动脚本宿主或 LOLBin 子进程", _sev, _enf,
         _cat, ["T1059"],
         _all(_eq("api.operation", "process_create"),
              _path("subject.image", rf"*\{_parent}"),
              _regex(_COMMAND_LINE, _CHILD_SHELL_CMD_REGEX)),
         f"{_parent} 创建命令行或脚本宿主子进程，疑似服务/系统进程被利用执行脚本。", _score,
         operation="process_create")
_add("move_to_startup_shortcut_severe", "严重目录进程向启动目录写入快捷方式", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "file_move"), _any_path(_FILE_TARGET, _STARTUP_DIR_PATTERNS),
          _any(_path(_FILE_TARGET, r"*.lnk"), _path(_FILE_TARGET, r"*.url")),
          _SEVERE_CALLER),
     "公共/回收站/Windows Temp 目录进程将快捷方式移动到开机启动目录。", 92.0,
     operation="file_move")


# ===========================================================================
# 13. 第五轮扩展：R3 高置信度、低误报行为面（1.4.0）
# ===========================================================================
# 设计原则：
# - 只对“正常软件几乎不会发生”的组合做 block；其余使用高优先级 alert 供研判。
# - 内存/句柄类用“高危调用方 + 高价值目标”双约束，不拦截 AppData 正常按用户安装应用。
# - 命令行类基于恶意特征明确的组合（LOLBin + 特定高危参数/可疑路径），不依赖父进程路径，
#   即使攻击者经由 cmd.exe / powershell.exe 间接执行也能命中。
# - 注册表/文件类针对防御核心路径或明确可疑载荷路径，正常安装/更新流程不触发。

# ---- 13.1 内存、线程、令牌与进程句柄（高置信度） ----------------------------
_add("read_dreamav_memory_sensitive", "可疑目录进程读取 DreamAV 进程内存", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "read"), _eq("api.remote", True), _path("object.target_image", _DREAMAV_PATTERNS[0]),
          _SENSITIVE_CALLER, _NOT_DREAMAV_CALLER),
     "公共/临时/下载/AppData 等目录进程读取 DreamAV 进程内存，疑似窃取安全软件配置或尝试篡改。",
     94.0, operation="read")
_add("read_security_core_high_risk_block", "高风险目录进程读取系统核心进程内存", "high", "block",
     "credential_access", ["T1003.001"],
     _all(_eq("api.operation", "read"), _eq("api.remote", True), _eq("object.remote", True),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values())),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程跨进程读取 winlogon/services/wininit/csrss/smss/lsaiso 内存。",
     93.0, operation="read")
_add("read_browser_memory_high_risk", "高风险目录进程读取浏览器进程内存", "high", "block",
     "credential_access", ["T1003.001"],
     _all(_eq("api.operation", "read"), _eq("api.remote", True), _eq("object.remote", True),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程跨进程读取浏览器内存，疑似窃取 Cookie、会话或保存的凭据。",
     92.0, operation="read")
_add("write_browser_memory_high_risk", "高风险目录进程写入浏览器进程内存", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "write"), _eq("api.remote", True), _eq("object.remote", True),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程向浏览器进程写入内存，疑似注入或劫持。",
     92.0, operation="write")
_add("alloc_dreamav_exec_sensitive", "可疑目录进程在 DreamAV 中分配可执行内存", "high", "block",
     "defense_tamper", ["T1055"],
     _all(_eq("api.operation", "alloc"), _eq("api.remote", True), _eq("api.protection_executable", True),
          _path("object.target_image", _DREAMAV_PATTERNS[0]),
          _SENSITIVE_CALLER, _NOT_DREAMAV_CALLER),
     "除 DreamAV 自身外，来自公共/临时/AppData 的进程在 DreamAV 进程中申请可执行内存。",
     94.0, operation="alloc")
_add("alloc_exec_browser_high_risk", "高风险目录进程在浏览器中分配可执行内存", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "alloc"), _eq("api.remote", True), _eq("api.protection_executable", True),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程在浏览器进程中分配可执行内存，疑似远程注入。",
     92.0, operation="alloc")
_add("protect_dreamav_exec_sensitive", "可疑目录进程修改 DreamAV 内存为可执行", "high", "block",
     "defense_tamper", ["T1055"],
     _all(_eq("api.operation", "protect"), _eq("api.remote", True), _eq("api.protection_executable", True),
          _path("object.target_image", _DREAMAV_PATTERNS[0]),
          _SENSITIVE_CALLER, _NOT_DREAMAV_CALLER),
     "非 DreamAV 自身的高风险调用方将 DreamAV 进程内存页改为可执行，疑似代码注入或篡改。",
     94.0, operation="protect")
_add("protect_exec_browser_high_risk", "高风险目录进程修改浏览器内存为可执行", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "protect"), _eq("api.remote", True), _eq("api.protection_executable", True),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程将浏览器内存页权限改为可执行，疑似注入载荷。",
     92.0, operation="protect")
_add("mapview_dreamav_exec_sensitive", "可疑目录进程向 DreamAV 映射可执行视图", "high", "block",
     "defense_tamper", ["T1055"],
     _all(_eq("api.operation", "mapview"), _eq("api.remote", True), _eq("api.protection_executable", True),
          _path("object.target_image", _DREAMAV_PATTERNS[0]),
          _SENSITIVE_CALLER, _NOT_DREAMAV_CALLER),
     "非 DreamAV 进程的可疑目录调用方向 DreamAV 映射可执行内存节，疑似跨进程注入。",
     94.0, operation="mapview")
_add("mapview_browser_exec_high_risk", "高风险目录进程向浏览器映射可执行视图", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "mapview"), _eq("api.remote", True), _eq("api.protection_executable", True),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程向浏览器映射可执行内存节。",
     91.0, operation="mapview")
_add("apc_dreamav_sensitive", "可疑目录进程向 DreamAV 线程排队 APC", "critical", "block",
     "defense_tamper", ["T1055.004"],
     _all(_eq("api.operation", "apc"), _eq("api.remote", True), _path("object.target_image", _DREAMAV_PATTERNS[0]),
          _SENSITIVE_CALLER, _NOT_DREAMAV_CALLER),
     "非 DreamAV 自身进程向 DreamAV 线程插入 APC，疑似远程代码执行或篡改。",
     96.0, operation="apc")
_add("set_context_dreamav_sensitive", "可疑目录进程劫持 DreamAV 线程上下文", "critical", "block",
     "defense_tamper", ["T1055.003"],
     _all(_eq("api.operation", "set_context"), _eq("api.remote", True), _path("object.target_image", _DREAMAV_PATTERNS[0]),
          _SENSITIVE_CALLER, _NOT_DREAMAV_CALLER),
     "非 DreamAV 自身进程修改 DreamAV 线程上下文（RIP/EIP），疑似劫持执行流。",
     96.0, operation="set_context")
_add("thread_create_browser_high_risk", "高风险目录进程在浏览器中创建远程线程", "high", "block",
     "memory_injection", ["T1055.002"],
     _all(_eq("api.operation", "thread_create"), _eq("api.remote", True),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程在浏览器进程中创建远程线程。",
     92.0, operation="thread_create")
_add("apc_browser_high_risk", "高风险目录进程向浏览器线程排队 APC", "high", "block",
     "memory_injection", ["T1055.004"],
     _all(_eq("api.operation", "apc"), _eq("api.remote", True), _any_path("object.target_image", _BROWSER_PATTERNS),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程向浏览器线程插入 APC。",
     91.0, operation="apc")
_add("set_context_browser_high_risk", "高风险目录进程劫持浏览器线程上下文", "high", "block",
     "memory_injection", ["T1055.003"],
     _all(_eq("api.operation", "set_context"), _eq("api.remote", True),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程修改浏览器线程上下文。",
     91.0, operation="set_context")
_add("open_browser_write_access_high_risk", "高风险目录进程以写权限打开浏览器进程", "high", "block",
     "memory_injection", ["T1055"],
     _all(_eq("api.operation", "open_process"), _eq("api.remote", True),
          _any_path("object.target_image", _BROWSER_PATTERNS),
          _mask("object.desired_access", _PROCESS_WRITE_ACCESS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程请求 PROCESS_VM_WRITE/OPERATION/CREATE_THREAD 打开浏览器进程。",
     92.0, operation="open_process")
_add("open_browser_token_high_risk", "高风险目录进程请求浏览器进程令牌", "high", "block",
     "credential_access", ["T1134"],
     _all(_eq("api.operation", "token"), _eq("api.remote", True), _in("api.name", _OPEN_PROCESS_TOKEN_APIS),
          _any_path("object.target_image", _BROWSER_PATTERNS), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程打开浏览器进程令牌，疑似窃取用户令牌或提权。",
     92.0, operation="token")
_add("duplicate_token_ex_high_risk", "高风险目录进程复制进程令牌", "high", "block",
     "credential_access", ["T1134.001"],
     _all(_eq("api.operation", "token"), _eq("api.remote", True), _in("api.name", ("DuplicateTokenEx", "DuplicateToken")),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程调用 DuplicateToken/DuplicateTokenEx 复制令牌。",
     90.0, operation="token")

# ---- 13.2 命令行与 LOLBin 高置信度组合 --------------------------------------
_add("cmd_fltmc_unload_filter", "命令行卸载文件系统过滤驱动", "high", "block",
     "defense_tamper", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)\bfltmc(\.exe)?\s+unload\b"),
     "fltmc unload 卸载文件系统微过滤驱动，常见于安全软件驱动对抗或关闭防护。", 91.0,
     operation="process_create")
_add("cmd_fsutil_usn_deletejournal", "命令行删除 USN 变更日志", "high", "block",
     "defense_evasion", ["T1070.004"],
     _regex(_COMMAND_LINE, r"(?i)\bfsutil(\.exe)?\s+usn\b[^\r\n]*\bdeletejournal\b"),
     "fsutil usn deletejournal 清除 NTFS USN 日志，属于典型反取证行为。", 91.0,
     operation="process_create")
_add("cmd_auditpol_disable_all", "命令行禁用全部审核策略", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bauditpol(\.exe)?\b[^\r\n]*\/set\b"),
          _regex(_COMMAND_LINE, r"(?i)\/category:\*"),
          _regex(_COMMAND_LINE, r"(?i)\/success:disable"),
          _regex(_COMMAND_LINE, r"(?i)\/failure:disable")),
     "auditpol /set /category:* 同时关闭成功与失败审核，意图抹除安全审计记录。", 92.0,
     operation="process_create")
_add("cmd_bcdedit_hypervisorlaunchtype_off", "命令行关闭 Hypervisor 启动", "high", "block",
     "defense_evasion", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)\bbcdedit(\.exe)?\b[^\r\n]*\bhypervisorlaunchtype\s+off\b"),
     "bcdedit 关闭 hypervisorlaunchtype 会禁用 VBS/HVCI 等基于虚拟化的安全能力。", 94.0,
     operation="process_create")
_add("cmd_bcdedit_safeboot", "命令行设置安全模式启动", "high", "alert",
     "defense_evasion", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)\bbcdedit(\.exe)?\b[^\r\n]*\bsafeboot\b"),
     "bcdedit 配置 safeboot 启动项，可能被用于在安全模式下绕过安全软件卸载防护。", 84.0,
     operation="process_create")
_add("cmd_diskshadow_script_suspicious", "diskshadow 加载可疑目录脚本", "high", "block",
     "impact", ["T1490"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bdiskshadow(\.exe)?\b[^\r\n]*\/s\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)(\\users\\public\\|\\downloads\\|\\temp\\|\$recycle\.bin\\|\\\\)")),
     "diskshadow /s 加载位于公共/下载/临时/回收站或 UNC 路径的脚本，常用于删除卷影副本。",
     92.0, operation="process_create")
_add("cmd_shadowcopy_remove_powershell", "PowerShell 删除系统卷影副本", "critical", "block",
     "impact", ["T1490"],
     _all(_regex(_COMMAND_LINE, _PS_CMD), _leaf(_COMMAND_LINE, "icontains", "win32_shadowcopy"),
          _any(_leaf(_COMMAND_LINE, "icontains", "remove-ciminstance"),
               _leaf(_COMMAND_LINE, "icontains", "remove-wmiobject"),
               _leaf(_COMMAND_LINE, "icontains", ".delete("))),
     "PowerShell 通过 WMI/CIM 查询并删除 Win32_ShadowCopy，典型勒索前卷影破坏。", 94.0,
     operation="process_create")
_add("cmd_disable_bitlocker_cmdlet", "PowerShell 关闭 BitLocker 保护", "high", "alert",
     "impact", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)\b(disable-bitlocker|manage-bde(\.exe)?\b[^\r\n]*-off\b)"),
     "调用 Disable-BitLocker 或 manage-bde -off 关闭磁盘加密保护。", 86.0,
     operation="process_create")
_add("cmd_wevtutil_clear_core_channel", "wevtutil 清除核心事件日志", "high", "block",
     "defense_evasion", ["T1070.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bwevtutil(\.exe)?\b[^\r\n]*\b(clear-log|cl)\b"),
          _regex(_COMMAND_LINE, r"(?i)\b(security|system|application)\b")),
     "wevtutil 清除 Security/System/Application 核心日志通道，属于反取证行为。", 93.0,
     operation="process_create")
_add("cmd_powershell_clear_core_eventlog", "PowerShell 清除核心事件日志", "high", "block",
     "defense_evasion", ["T1070.001"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _regex(_COMMAND_LINE, r"(?i)\b(clear-eventlog|remove-eventlog)\b"),
          _regex(_COMMAND_LINE, r"(?i)\b(security|system|application)\b")),
     "PowerShell 清除 Security/System/Application 核心日志通道。", 93.0,
     operation="process_create")
_add("cmd_sc_create_service_suspicious_binary", "sc create 指向可疑目录服务程序", "critical", "block",
     "service", ["T1543.003"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bsc(\.exe)?\s+create\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)binpath\s*=\s*\"?[^\r\n]*(\\users\\public\\|\\downloads\\|\\temp\\|\$recycle\.bin\\|\\\\)")),
     "sc create 创建的服务 binPath 位于公共/下载/临时/回收站或 UNC 路径，疑似持久化服务。",
     94.0, operation="process_create")
_add("cmd_sc_config_security_disabled", "sc config 禁用安全服务启动", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_regex(_COMMAND_LINE,
                 r"(?i)\bsc(\.exe)?\s+config\s+(windefend|sense|wscsvc|securityhealthservice|mpssvc|bfe|dreamav\w*|mpdefendercoreservice|nissrv|msmpeng|mssense)\b"),
          _regex(_COMMAND_LINE, r"(?i)start\s*=\s*disabled\b")),
     "sc config 将 Defender/防火墙/安全中心/DreamAV 等服务启动类型设置为 disabled。", 95.0,
     operation="process_create")
_add("cmd_schtasks_create_system_suspicious", "schtasks 以 SYSTEM/最高权限创建可疑任务", "high", "block",
     "persistence", ["T1053.005"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bschtasks(\.exe)?\b[^\r\n]*\/create\b"),
          _regex(_COMMAND_LINE, r"(?i)(\/ru\s+system\b|\/rl\s+highest\b)"),
          _regex(_COMMAND_LINE,
                 r"(?i)(powershell|pwsh|wscript|cscript|mshta|regsvr32|rundll32|certutil|bitsadmin|\\users\\public\\|\\downloads\\|\\temp\\|\\\\)")),
     "schtasks /create 指定 SYSTEM 或 Highest 权限，且任务命令包含脚本宿主/LOLBin 或可疑路径。",
     93.0, operation="process_create")
_add("cmd_reg_add_ifeo_debugger", "reg add 设置 IFEO Debugger 劫持", "critical", "block",
     "persistence", ["T1546.012"],
     _all(_regex(_COMMAND_LINE, r"(?i)\breg(\.exe)?\s+add\b"),
          _leaf(_COMMAND_LINE, "icontains", "image file execution options"),
          _regex(_COMMAND_LINE, r"(?i)\/v\s+debugger\b")),
     "通过 reg add 写入 Image File Execution Options 的 Debugger 值，典型 IFEO 劫持持久化。",
     96.0, operation="process_create")
_add("cmd_reg_add_ifeo_silentprocessexit", "reg add 设置 IFEO SilentProcessExit", "high", "block",
     "persistence", ["T1546.012"],
     _all(_regex(_COMMAND_LINE, r"(?i)\breg(\.exe)?\s+add\b"),
          _leaf(_COMMAND_LINE, "icontains", "silentprocessexit")),
     "通过 reg add 配置 IFEO SilentProcessExit 监视/调试器，可用于进程劫持或凭据窃取。",
     93.0, operation="process_create")
_add("cmd_reg_add_appinit_dlls", "reg add 写入 AppInit_DLLs", "high", "block",
     "persistence", ["T1546.010"],
     _all(_regex(_COMMAND_LINE, r"(?i)\breg(\.exe)?\s+add\b"),
          _leaf(_COMMAND_LINE, "icontains", "appinit_dlls")),
     "通过 reg add 写入 AppInit_DLLs，全局 DLL 注入持久化。", 94.0,
     operation="process_create")
_add("cmd_reg_add_winlogon_suspicious", "reg add 篡改 Winlogon 启动项", "critical", "block",
     "persistence", ["T1547.004"],
     _all(_regex(_COMMAND_LINE, r"(?i)\breg(\.exe)?\s+add\b"),
          _leaf(_COMMAND_LINE, "icontains", "currentversion\\winlogon"),
          _regex(_COMMAND_LINE, r"(?i)\/v\s+(userinit|shell)\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)(\\users\\public\\|\\downloads\\|\\temp\\|\$recycle\.bin\\|\\\\)")),
     "通过 reg add 把 Winlogon Userinit/Shell 指向公共/下载/临时/回收站或 UNC 路径。", 95.0,
     operation="process_create")
_add("cmd_reg_add_com_hijack_suspicious", "reg add 写入可疑 COM 劫持项", "high", "block",
     "persistence", ["T1546.015"],
     _all(_regex(_COMMAND_LINE, r"(?i)\breg(\.exe)?\s+add\b"),
          _regex(_COMMAND_LINE, r"(?i)\\classes\\clsid\\\{[^}]+\}\\(inprocserver32|localserver32)\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)(\\users\\public\\|\\downloads\\|\\temp\\|\$recycle\.bin\\|\\\\)")),
     "通过 reg add 将 CLSID 的 InprocServer32/LocalServer32 指向可疑目录或 UNC。", 94.0,
     operation="process_create")
_add("cmd_reg_add_wdigest_cleartext", "reg add 开启 WDigest 明文凭据缓存", "critical", "block",
     "credential_access", ["T1112"],
     _all(_regex(_COMMAND_LINE, r"(?i)\breg(\.exe)?\s+add\b"),
          _leaf(_COMMAND_LINE, "icontains", "wdigest"),
          _regex(_COMMAND_LINE, r"(?i)\/v\s+uselogoncredential\b"),
          _regex(_COMMAND_LINE, r"(?i)\/d\s+1\b")),
     "通过 reg add 将 WDigest UseLogonCredential 设为 1，使内存中缓存明文凭据。", 95.0,
     operation="process_create")
_add("cmd_cmd_public_script_exec", "cmd /c 执行可疑目录脚本", "high", "block",
     "execution", ["T1059.003"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bcmd(\.exe)?\s+\/c\b"),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\downloads\\|\\windows\\temp\\|\$recycle\.bin\\)"),
          _regex(_COMMAND_LINE, r"(?i)\.(bat|cmd|ps1|vbs|vbe|js|jse|hta)\b")),
     "cmd /c 直接执行位于公共/下载/Windows Temp/回收站的脚本文件。", 91.0,
     operation="process_create")
_add("cmd_rundll32_temp_dll", "rundll32 加载临时目录 DLL", "high", "block",
     "execution", ["T1218.011"],
     _all(_regex(_COMMAND_LINE, r"(?i)\brundll32(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)\\temp\\[^\r\n]*\.dll\b")),
     "rundll32 从临时目录加载 DLL，常见于恶意投放后的无文件/侧加载执行。", 92.0,
     operation="process_create")
_add("cmd_regsvr32_temp_dll", "regsvr32 加载临时目录 DLL", "high", "block",
     "execution", ["T1218.010"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bregsvr32(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)\\temp\\[^\r\n]*\.dll\b")),
     "regsvr32 从临时目录注册/执行 DLL。", 92.0, operation="process_create")
_add("cmd_curl_upload_suspicious", "curl/wget 向外部上传文件", "high", "alert",
     "command_and_control", ["T1041"],
     _regex(_COMMAND_LINE, r"(?i)\b(curl|wget)(\.exe)?\b[^\r\n]*(\s-T\s|--upload-file\b|\s-F\s)"),
     "curl/wget 使用 -T/--upload-file/-F 上传本地数据，可能为凭据或文件外传。", 84.0,
     operation="process_create")
_add("cmd_powershell_upload_suspicious", "PowerShell 上传或 Post 数据", "high", "alert",
     "command_and_control", ["T1041"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _regex(_COMMAND_LINE, r"(?i)(invoke-webrequest|invoke-restmethod|uploadfile|uploaddata|uploadstring)"),
          _regex(_COMMAND_LINE, r"(?i)(-method\s+(post|put)\b|-infile\b|upload(file|data|string))")),
     "PowerShell 使用 Invoke-WebRequest/RestMethod 上传文件或 Post 数据。", 86.0,
     operation="process_create")
_add("cmd_powershell_hidden_suspicious_target", "PowerShell 隐藏窗口执行可疑路径载荷", "high", "block",
     "defense_evasion", ["T1564.003"],
     _all(_regex(_COMMAND_LINE, _PS_CMD),
          _regex(_COMMAND_LINE, r"(?i)(-w(indowstyle)?\s+hidden\b)"),
          _regex(_COMMAND_LINE, r"(?i)(\\users\\public\\|\\downloads\\|\\windows\\temp\\|\$recycle\.bin\\|\\\\)"),
          _regex(_COMMAND_LINE, _EXECUTABLE_EXT_REGEX)),
     "PowerShell 隐藏窗口执行位于公共/下载/Windows Temp/回收站或 UNC 的可执行/脚本载荷。",
     92.0, operation="process_create")
_add("cmd_bitsadmin_transfer_suspicious_dest", "bitsadmin 下载到可疑目录", "high", "block",
     "command_and_control", ["T1105"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bbitsadmin(\.exe)?\b[^\r\n]*\/transfer\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)(\\users\\public\\|\\downloads\\|\\windows\\temp\\|\$recycle\.bin\\|\\\\)")),
     "bitsadmin /transfer 将文件下载到公共/下载/Windows Temp/回收站或 UNC 路径。", 91.0,
     operation="process_create")
_add("cmd_wmic_process_terminate_security", "wmic 终止安全进程", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bwmic(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)\bprocess\b"),
          _regex(_COMMAND_LINE, r"(?i)(terminate|delete)\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)(lsass|csrss|wininit|winlogon|services|windefend|msmpeng|dreamav|securityhealthservice|mpssvc|smartscreen)")),
     "wmic process ... delete/terminate 终止安全软件或核心系统进程。", 94.0,
     operation="process_create")
_add("cmd_wmic_service_delete_security", "wmic 删除安全服务", "critical", "block",
     "defense_tamper", ["T1562.001"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bwmic(\.exe)?\b"),
          _regex(_COMMAND_LINE, r"(?i)\bservice\b"),
          _regex(_COMMAND_LINE, r"(?i)\b(delete|call\s+delete)\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)(windefend|sense|wscsvc|securityhealthservice|mpssvc|bfe|dreamav\w*|mpdefendercoreservice|nissrv|msmpeng|mssense)")),
     "wmic service ... delete 删除 Defender/防火墙/安全中心/DreamAV 服务。", 95.0,
     operation="process_create")
_add("cmd_wmic_process_create_suspicious", "wmic 创建可疑进程", "high", "block",
     "execution", ["T1047"],
     _all(_regex(_COMMAND_LINE, r"(?i)\bwmic(\.exe)?\b[^\r\n]*\bprocess\b[^\r\n]*\bcall\s+create\b"),
          _regex(_COMMAND_LINE,
                 r"(?i)(powershell|pwsh|mshta|regsvr32|rundll32|certutil|bitsadmin|\\users\\public\\|\\temp\\|\\\\)")),
     "wmic process call create 启动 PowerShell/mshta/脚本宿主或位于可疑路径/UNC 的程序。",
     92.0, operation="process_create")

# ---- 13.3 注册表高置信度持久化与防御篡改 ------------------------------------
_add("reg_runonceex_payload_suspicious", "RunOnceEx 写入可疑载荷", "critical", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\currentversion\\runonceex\b"),
          _any(_regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_REGEX),
               _all(_regex(_REG_DATA, _REG_PAYLOAD_PATH_RE),
                    _regex(_REG_DATA, _EXECUTABLE_EXT_REGEX)))),
     "向 RunOnceEx 写入脚本宿主/可疑命令或位于可疑目录的可执行载荷。", 94.0,
     operation="registry_set")
_add("reg_runonceex_suspicious_caller", "可疑目录进程写入指向可疑路径的 RunOnceEx", "critical", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\currentversion\\runonceex\b"),
          _SENSITIVE_CALLER, _any_path(_REG_DATA, _SUSPICIOUS_TARGET_PATTERNS)),
     "公共/临时/AppData 等目录进程向 RunOnceEx 写入指向可疑路径的值。", 93.0,
     operation="registry_set")
_add("reg_bho_inprocserver32_suspicious", "BHO InprocServer32 指向可疑路径 DLL", "high", "block",
     "persistence", ["T1546.015"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\browser helper objects\\"),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE),
          _regex(_REG_DATA, r"(?i)\.dll\b")),
     "浏览器辅助对象（BHO）CLSID 的 InprocServer32 指向公共/下载/临时/回收站或 UNC 的 DLL。",
     93.0, operation="registry_set")
_add("reg_aedebug_debugger_suspicious", "AeDebug 调试器指向可疑路径", "critical", "block",
     "persistence", ["T1546.012"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\aedebug$"),
          _leaf(_REG_VAL, "iequals", "debugger"),
          _any(_regex(_REG_DATA, _REG_PAYLOAD_PATH_RE),
               _regex(_REG_DATA, _SUSPICIOUS_PAYLOAD_REGEX))),
     "将 AeDebug 的 Debugger 指向可疑目录/脚本宿主，崩溃时自动执行恶意载荷。", 94.0,
     operation="registry_set")
_add("reg_screensaver_executable_suspicious", "屏幕保护程序指向可疑路径", "high", "block",
     "persistence", ["T1546.002"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\control panel\\desktop$"),
          _leaf(_REG_VAL, "iequals", "scrnsave.exe"),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE)),
     "桌面 SCRNSAVE.EXE 被设置为公共/下载/临时/回收站或 UNC 路径的可执行文件。", 91.0,
     operation="registry_set")
_add("reg_user_shell_folders_startup_suspicious", "用户 Shell Folders 启动目录被改向可疑路径", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\explorer\\user shell folders$"),
          _any(_leaf(_REG_VAL, "iequals", "startup"),
               _leaf(_REG_VAL, "iequals", "common startup")),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE)),
     "User Shell Folders 的 Startup/Common Startup 被指向公共/下载/临时/回收站或 UNC。", 91.0,
     operation="registry_set")
_add("reg_network_provider_order_high_risk", "高风险目录进程修改网络提供者顺序", "high", "alert",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\control\\networkprovider\\order$"),
          _leaf(_REG_VAL, "iequals", "providerorder"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程修改 NetworkProvider ProviderOrder，可能劫持网络认证链路。",
     84.0, operation="registry_set")
_add("reg_powershell_executionpolicy_bypass", "PowerShell 执行策略改为 Bypass", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\powershell\\[1](\\.*)?$"),
          _leaf(_REG_VAL, "iequals", "executionpolicy"),
          _regex(_REG_DATA, r"(?i)^(bypass|unrestricted)$"), _NOT_KERNEL_OWNED_CALLER),
     "非系统目录进程将 PowerShell ExecutionPolicy 设为 Bypass/Unrestricted。", 90.0,
     operation="registry_set")
_add("reg_defender_tamper_protection_disable", "修改 Defender 篡改保护开关", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\windows defender\\features$"),
          _leaf(_REG_VAL, "iequals", "tamperprotection"),
          _regex(_REG_DATA, r"^(0|4)$"), _NOT_KERNEL_OWNED_CALLER),
     "非系统目录进程将 Defender Features\\TamperProtection 改为 0/4，尝试关闭篡改保护。",
     93.0, operation="registry_set")
_add("reg_office_vbawarnings_enable_all", "开启 Office 全部宏", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG,
                 r"(?i)\\microsoft\\office\\(16\.0|15\.0|14\.0|12\.0)\\(excel|word|powerpoint|access)\\security$"),
          _leaf(_REG_VAL, "iequals", "vbawarnings"),
          _regex(_REG_DATA, r"^1$"), _NOT_KERNEL_OWNED_CALLER),
     "非系统目录进程把 Office VBAWarnings 改为 1（启用所有宏且不提示）。", 90.0,
     operation="registry_set")
_add("reg_office_accessvbom_enable", "开启 Office AccessVBOM", "high", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG,
                 r"(?i)\\microsoft\\office\\(16\.0|15\.0|14\.0|12\.0)\\(excel|word|powerpoint|access)\\security$"),
          _leaf(_REG_VAL, "iequals", "accessvbom"),
          _regex(_REG_DATA, r"^1$"), _NOT_KERNEL_OWNED_CALLER),
     "非系统目录进程把 Office AccessVBOM 改为 1，允许宏访问 VBA 工程对象模型。", 86.0,
     operation="registry_set")
_add("reg_print_monitor_high_risk_block", "高风险目录进程写入打印监视器 DLL", "high", "block",
     "persistence", ["T1547.001", "T1574.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\control\\print\\monitors\\"),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE), _regex(_REG_DATA, r"(?i)\.dll\b"),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程向 Print Monitors 写入指向可疑路径的 DLL，疑似打印服务侧加载持久化。",
     92.0, operation="registry_set")
_add("reg_winsock_layered_provider_high_risk", "严重目录进程写入分层 Winsock 提供者", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\winsock2\\parameters\\protocol_catalog9\\catalog_entries"),
          _SEVERE_CALLER),
     "临时/公共/下载/回收站目录进程写入分层 Winsock 协议目录，可能劫持网络流量。", 91.0,
     operation="registry_set")
_add("reg_timeprovider_dll_high_risk", "高风险目录进程写入时间提供者 DLL", "high", "block",
     "persistence", ["T1547.001"],
     _all(_eq("api.operation", "registry_set"),
          _regex(_REG, r"(?i)\\timeproviders\\"),
          _regex(_REG_DATA, _REG_PAYLOAD_PATH_RE), _regex(_REG_DATA, r"(?i)\.dll\b"),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程向 TimeProviders 写入指向可疑路径的 DLL。", 91.0,
     operation="registry_set")

# ---- 13.4 文件删除、移动与破坏（防御核心路径） ------------------------------
_add("delete_regback_hives_sensitive", "删除注册表备份 hive", "high", "block",
     "impact", ["T1490"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\Windows\System32\config\RegBack\*"), _SENSITIVE_CALLER),
     "从公共/临时/下载/AppData 等目录进程删除 System32\\config\\RegBack 下的注册表备份。",
     92.0, operation="file_delete")
_add("move_regback_hives_sensitive", "移动注册表备份 hive", "high", "alert",
     "impact", ["T1490"],
     _all(_eq("api.operation", "file_move"),
          _path(_FILE, r"*\Windows\System32\config\RegBack\*"), _SENSITIVE_CALLER),
     "可疑目录进程移动 System32\\config\\RegBack 注册表备份。", 86.0,
     operation="file_move")
_add("delete_group_policy_disk_high_risk", "高风险目录进程删除组策略文件", "high", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "file_delete"),
          _any(_path(_FILE, r"*\Windows\System32\GroupPolicy\*"),
               _path(_FILE, r"*\Windows\System32\GroupPolicyUsers\*")),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程删除本机组策略或用户策略目录文件。", 91.0,
     operation="file_delete")
_add("move_group_policy_disk_high_risk", "高风险目录进程移动组策略文件", "high", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "file_move"),
          _any(_path(_FILE, r"*\Windows\System32\GroupPolicy\*"),
               _path(_FILE, r"*\Windows\System32\GroupPolicyUsers\*")),
          _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程移动本机组策略文件。", 86.0,
     operation="file_move")
_add("delete_scheduled_task_file_high_risk", "高风险目录进程删除计划任务文件", "high", "block",
     "defense_evasion", ["T1070.004"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\Windows\System32\Tasks\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程删除 System32\\Tasks 下的计划任务定义文件。", 90.0,
     operation="file_delete")
_add("move_scheduled_task_file_high_risk", "高风险目录进程移动计划任务文件", "high", "block",
     "defense_evasion", ["T1070.004"],
     _all(_eq("api.operation", "file_move"),
          _path(_FILE, r"*\Windows\System32\Tasks\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程移动 System32\\Tasks 下的计划任务定义文件。", 90.0,
     operation="file_move")
_add("delete_catroot2_high_risk", "高风险目录进程删除 CatRoot2 签名目录库", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\Windows\System32\CatRoot2\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程删除 CatRoot2，可能破坏驱动/更新签名校验数据库。", 90.0,
     operation="file_delete")
_add("delete_wbem_repository_high_risk", "高风险目录进程删除 WMI 仓库", "high", "block",
     "defense_tamper", ["T1562.001"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\Windows\System32\wbem\Repository\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程删除 WMI Repository，常见于反取证或破坏系统管理数据。",
     91.0, operation="file_delete")
_add("delete_system_volume_information_high_risk", "高风险目录进程删除卷影存储目录", "high", "block",
     "impact", ["T1490"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\System Volume Information\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程删除 System Volume Information 内容，疑似破坏还原点/卷影。",
     92.0, operation="file_delete")
_add("delete_windows_image_backup_high_risk", "高风险目录进程删除系统映像备份", "high", "block",
     "impact", ["T1490"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\WindowsImageBackup\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程删除 WindowsImageBackup 系统映像备份。", 91.0,
     operation="file_delete")
_add("move_windows_image_backup_high_risk", "高风险目录进程移动系统映像备份", "high", "alert",
     "impact", ["T1490"],
     _all(_eq("api.operation", "file_move"),
          _path(_FILE, r"*\WindowsImageBackup\*"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程移动 WindowsImageBackup 系统映像备份。", 86.0,
     operation="file_move")
_add("delete_ntds_database_sensitive", "删除活动目录数据库 ntds.dit", "critical", "block",
     "impact", ["T1485"],
     _all(_eq("api.operation", "file_delete"),
          _path(_FILE, r"*\NTDS\ntds.dit"), _SENSITIVE_CALLER),
     "可疑目录进程删除域控制器 NTDS\\ntds.dit 数据库文件，属于破坏性攻击。", 95.0,
     operation="file_delete")
_add("move_ntds_database_sensitive", "移动活动目录数据库 ntds.dit", "critical", "block",
     "credential_access", ["T1003.003"],
     _all(_eq("api.operation", "file_move"),
          _path(_FILE, r"*\NTDS\ntds.dit"), _SENSITIVE_CALLER),
     "可疑目录进程移动域控制器 NTDS\\ntds.dit，疑似窃取凭据数据库或破坏。", 94.0,
     operation="file_move")

# ---- 13.5 敏感管道、模块加载与云元数据外联 --------------------------------
for _pipe_slug, _pipe_name in (
    ("protected_storage", "protected_storage"),
    ("cryptsvc", "cryptsvc"),
    ("docker_engine", "docker_engine"),
):
    # Docker CLI 可能被便携下载到 Downloads/Temp 后运行，打开 docker_engine 只用更窄的严重目录
    # （公共/回收站/Windows Temp）作为阻断前提，避免误伤正常便携开发工具；伪造管道仍禁止。
    _pipe_open_caller = _SEVERE_CALLER if _pipe_slug == "docker_engine" else _HIGH_RISK_CALLER
    _pipe_open_label = "严重目录" if _pipe_slug == "docker_engine" else "高风险目录"
    _pipe_open_scope = ("公共/回收站/Windows Temp 目录进程" if _pipe_slug == "docker_engine"
                        else "临时/公共/下载/回收站目录进程")
    _add(f"pipe_open_{_pipe_slug}_high_risk", f"{_pipe_open_label}进程连接敏感管道 {_pipe_name}",
         "high", "block", "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_open"),
              _path(_PIPE, rf"*\pipe\{_pipe_name}"), _pipe_open_caller),
         f"{_pipe_open_scope}打开命名管道 {_pipe_name}，疑似滥用系统服务接口。",
         92.0, operation="pipe_open")
    _add(f"pipe_create_{_pipe_slug}_untrusted", f"非系统进程伪造敏感管道 {_pipe_name}",
         "critical", "block", "lateral_movement", ["T1021.003"],
         _all(_eq("api.operation", "pipe_create"),
              _path(_PIPE, rf"*\pipe\{_pipe_name}"), _NOT_KERNEL_OWNED_CALLER),
         f"非 Windows/Program Files 进程创建与敏感服务同名的 {_pipe_name} 管道，疑似命名管道仿冒劫持。",
         95.0, operation="pipe_create")

_add("module_load_windows_temp_block", "非系统进程从 Windows Temp 加载模块", "high", "block",
     "persistence", ["T1574.001"],
     _all(_eq("api.operation", "module_load"),
          _path(_MODULE, r"*\Windows\Temp\*"), _NOT_KERNEL_OWNED_CALLER),
     "非 Windows/Program Files 进程从 Windows\\Temp 加载 DLL/模块，疑似侧加载或投放。",
     92.0, operation="module_load")
_add("module_load_dreamav_impersonation_suspicious", "可疑目录进程加载 DreamAV 同名模块", "high", "block",
     "defense_tamper", ["T1574.001"],
     _all(_eq("api.operation", "module_load"),
          _path(_MODULE, _DREAMAV_PATTERNS[0]), _SENSITIVE_CALLER, _NOT_DREAMAV_CALLER),
     "可疑目录进程加载包含 dreamav 名称的模块，疑似仿冒安全软件模块实施劫持或窃取。", 92.0,
     operation="module_load")
_add("connect_cloud_metadata_high_risk", "高风险目录进程访问云实例元数据", "high", "block",
     "credential_access", ["T1552.005"],
     _all(_eq("api.operation", "network_connect"),
          _regex(_HOST, r"(?i)^169\.254\.(169\.254|170\.2)$"), _HIGH_RISK_CALLER),
     "临时/公共/下载/回收站目录进程连接 169.254.169.254/170.2 云元数据地址，疑似窃取实例凭据。",
     91.0, operation="network_connect")
_add("connect_cloud_metadata_non_appdata", "非 AppData 外部进程访问云实例元数据", "medium", "alert",
     "credential_access", ["T1552.005"],
     _all(_eq("api.operation", "network_connect"),
          _regex(_HOST, r"(?i)^169\.254\.(169\.254|170\.2)$"), _NON_APPDATA_CALLER),
     "非 Windows/Program Files/AppData 的进程访问云实例元数据地址，需人工确认是否为云管理工具。",
     72.0, operation="network_connect")


# ===========================================================================
# 索引与查询
# ===========================================================================
_BY_API: dict[str, list[dict[str, Any]]] = {}
_BY_OPERATION: dict[str, list[dict[str, Any]]] = {}
for _rule in _RULES:
    _meta = _rule["dreamav"]
    _idx = _meta.get("index") if isinstance(_meta.get("index"), dict) else {}
    _bucket = None
    if isinstance(_idx.get("api"), list):
        _bucket = _BY_API
        _keys = _idx["api"]
    elif isinstance(_idx.get("operations"), list):
        _bucket = _BY_OPERATION
        _keys = _idx["operations"]
    else:
        _keys = []
    if _bucket is not None:
        for _key in _keys:
            _bucket.setdefault(str(_key), []).append(_rule)

for _bucket in (_BY_API, _BY_OPERATION):
    for _key in list(_bucket):
        _bucket[_key].sort(
            key=lambda r: (_SEVERITY_ORDER.get(str(r.get("severity")), 0),
                           float(r["dreamav"]["score"]), str(r["id"])),
            reverse=True,
        )

BUILTIN_API_RULES: tuple[dict[str, Any], ...] = tuple(_RULES)
_RULE_BY_ID = {item["id"]: item for item in BUILTIN_API_RULES}


_RUST_LOCK = threading.Lock()
_RUST_STATE = "unloaded"  # unloaded | ready | disabled
_RUST_LAST_ERROR = ""
_RUST_RULE_COUNT = 0
_RUST_WARMUP_STARTED = False
_RUST_LOAD_MODE = ""
_RUST_LOAD_MS = 0.0


def _rust_rule_payload() -> list[dict[str, Any]]:
    # 直接复用模块内静态规则对象，避免额外复制 761 条规则字典及其条件树。
    return _RULES


def _rust_ensure_loaded() -> bool:
    global _RUST_STATE, _RUST_LAST_ERROR, _RUST_RULE_COUNT
    global _RUST_LOAD_MODE, _RUST_LOAD_MS
    if _RUST_STATE == "ready":
        return True
    if _RUST_STATE == "disabled":
        return False
    with _RUST_LOCK:
        if _RUST_STATE == "ready":
            return True
        if _RUST_STATE == "disabled":
            return False
        try:
            from .. import rust_core

            if not rust_core.available():
                _RUST_STATE = "disabled"
                _RUST_LAST_ERROR = "dreamav_core 不可用"
                return False
            payload = _rust_rule_payload()
            started = time.perf_counter()
            uses_direct = bool(
                getattr(rust_core, "apirules_uses_direct_loader", lambda: False)()
            )
            direct_loader = getattr(rust_core, "apirules_load", None)
            if direct_loader is not None and uses_direct:
                result = direct_loader(payload)
                mode = "direct-c-abi"
            else:
                result = rust_core.call("apirules.load", rules=payload)
                mode = "json-dispatch"
            load_ms = (time.perf_counter() - started) * 1000.0
            if not isinstance(result, dict) or not result.get("loaded"):
                raise RuntimeError("Rust 规则包加载未返回 loaded")
            if result.get("count", len(payload)) != len(payload):
                raise RuntimeError("Rust 规则数量与本地规则包不符")
            _RUST_RULE_COUNT = len(payload)
            _RUST_LOAD_MODE = mode
            _RUST_LOAD_MS = round(load_ms, 2)
            _RUST_STATE = "ready"
            _RUST_LAST_ERROR = ""
            return True
        except Exception as exc:  # noqa: BLE001 - 任何 Rust 异常都保持 Python 同语义回退
            _RUST_STATE = "disabled"
            _RUST_LAST_ERROR = f"{type(exc).__name__}: {exc}"
            return False


def _rust_evaluate_mode() -> str:
    if _RUST_STATE != "ready":
        return ""
    try:
        from .. import rust_core

        direct = bool(getattr(rust_core, "apirules_uses_direct_evaluator", lambda: False)())
        return "direct-c-abi" if direct else "json-dispatch"
    except Exception:  # noqa: BLE001
        return "json-dispatch"


def rust_backend_status() -> dict[str, Any]:
    """返回内置规则 Rust 评估器状态（不主动触发加载）。"""
    return {
        "state": _RUST_STATE,
        "error": _RUST_LAST_ERROR,
        "rule_count": _RUST_RULE_COUNT,
        "warmup_started": _RUST_WARMUP_STARTED,
        "load_mode": _RUST_LOAD_MODE,
        "load_ms": _RUST_LOAD_MS,
        "evaluate_mode": _rust_evaluate_mode(),
    }


def warmup_async() -> None:
    """后台预加载 Rust 规则包；加载期间事件仍走同语义 Python 回退。"""
    global _RUST_WARMUP_STARTED
    if _RUST_STATE != "unloaded":
        return
    with _RUST_LOCK:
        if _RUST_STATE != "unloaded" or _RUST_WARMUP_STARTED:
            return
        _RUST_WARMUP_STARTED = True
    threading.Thread(
        target=_rust_ensure_loaded,
        name="dreamav-apirules-warmup",
        daemon=True,
    ).start()


def warmup(*, wait: bool = False) -> dict[str, Any]:
    """预热 Rust 规则评估器；``wait=True`` 用于自检/测试确认已加载。"""
    if wait:
        _rust_ensure_loaded()
    else:
        warmup_async()
    return rust_backend_status()


def _rust_evaluate_builtin(context: dict[str, Any], limit: int) -> list[dict[str, Any]] | None:
    if _RUST_STATE == "unloaded":
        # 不在首个 API 事件的热路径上同步加载（约 30 ms）；先走 Python 回退，
        # 由后台线程完成加载，后续事件自动切换到 Rust 评估器。
        warmup_async()
        return None
    if _RUST_STATE != "ready":
        return None
    try:
        from .. import rust_core

        bounded_limit = max(0, int(limit))
        uses_direct = bool(
            getattr(rust_core, "apirules_uses_direct_evaluator", lambda: False)()
        )
        direct_evaluator = getattr(rust_core, "apirules_evaluate", None)
        if direct_evaluator is not None and uses_direct:
            result = direct_evaluator(context, bounded_limit)
        else:
            result = rust_core.call(
                "apirules.evaluate", context=context, limit=bounded_limit)
        if not isinstance(result, dict):
            return None
        matches = result.get("matches")
        if not isinstance(matches, list) or len(matches) > bounded_limit:
            return None
        seen: set[str] = set()
        for match in matches:
            if not isinstance(match, dict):
                return None
            rid = match.get("rule_id")
            rule = _RULE_BY_ID.get(rid)
            if (rule is None or rid in seen or match.get("severity") != rule["severity"]
                    or match.get("enforcement") != rule["enforcement"]
                    or match.get("score") != rule["dreamav"]["score"]):
                return None
            seen.add(rid)
        return matches
    except Exception as exc:  # noqa: BLE001
        global _RUST_LAST_ERROR
        _RUST_LAST_ERROR = f"{type(exc).__name__}: {exc}"
        return None


def evaluate_builtin_api_rules(context: dict[str, Any], *, limit: int = 4) -> list[dict[str, Any]]:
    """对归一化后的 ``api_call`` 上下文执行内置规则，返回按严重度排序的命中列表。"""
    if not isinstance(context, dict) or context.get("event") != "api_call":
        return []
    obj = context.get("object")
    if isinstance(obj, dict) and isinstance(obj.get("command_line"), str) and obj["command_line"]:
        command = command_evidence(obj["command_line"])
        if command != obj["command_line"]:
            context = {**context, "object": {**obj, "command_line": command}}
    rust_matches = _rust_evaluate_builtin(context, limit)
    if rust_matches is not None:
        return rust_matches
    api = context.get("api") if isinstance(context.get("api"), dict) else {}
    name = str(api.get("name") or "")
    operation = str(api.get("operation") or "")
    candidates: list[dict[str, Any]] = []
    candidates.extend(_BY_API.get(name, ()))
    candidates.extend(_BY_OPERATION.get(operation, ()))
    matches: list[dict[str, Any]] = []
    for rule in candidates:
        if not match_condition(rule["condition"], context):
            continue
        meta = rule["dreamav"]
        matches.append({
            "rule_id": str(rule["id"]),
            "title": str(rule["title"]),
            "description": str(rule.get("description") or ""),
            "severity": str(rule.get("severity") or "medium"),
            "score": float(meta.get("score") or rule.get("priority") or 0.0),
            "enforcement": str(rule.get("enforcement") or "alert"),
            "category": str(meta.get("category") or ""),
            "mitre": list(rule.get("mitre") or []),
        })
    matches.sort(key=lambda m: (
        _SEVERITY_ORDER.get(str(m.get("severity")), 0),
        float(m.get("score") or 0.0),
        str(m.get("rule_id") or ""),
    ), reverse=True)
    return matches[:max(0, int(limit))]


def rulepack_summary() -> dict[str, Any]:
    """返回规则包统计与规则目录（供主程序状态页与文档使用）。"""
    categories = Counter(str(r["dreamav"]["category"]) for r in _RULES)
    enforcements = Counter(str(r.get("enforcement") or "alert") for r in _RULES)
    severities = Counter(str(r.get("severity") or "medium") for r in _RULES)
    return {
        "version": API_RULEPACK_VERSION,
        "namespace": API_RULEPACK_NAMESPACE,
        "count": len(_RULES),
        "categories": dict(sorted(categories.items())),
        "enforcements": dict(sorted(enforcements.items())),
        "severities": dict(sorted(severities.items())),
        "rules": [
            {
                "id": str(r["id"]),
                "title": str(r["title"]),
                "severity": str(r["severity"]),
                "enforcement": str(r["enforcement"]),
                "category": str(r["dreamav"]["category"]),
                "score": float(r["dreamav"]["score"]),
                "mitre": list(r.get("mitre") or []),
            }
            for r in _RULES
        ],
    }


__all__ = [
    "API_RULEPACK_VERSION",
    "API_RULEPACK_NAMESPACE",
    "BUILTIN_API_RULES",
    "evaluate_builtin_api_rules",
    "rulepack_summary",
]
