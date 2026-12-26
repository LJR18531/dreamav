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
from typing import Any

from ..partner.engine import match_condition

API_RULEPACK_VERSION = "1.0.0"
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
    r"*\Recycle*\*",
)
# 不含 AppData 的高风险路径：用于更新器、按用户安装应用也会频繁触发的操作，
# 避免把 AppData\Local\Programs 下的正常应用误判为恶意。
_HIGH_RISK_CALLER_PATTERNS = (
    r"*\Temp\*",
    r"*\Users\Public\*",
    r"*\Downloads\*",
    r"*\Windows\Temp\*",
    r"*\Recycle*\*",
)
_SUSPICIOUS_TARGET_PATTERNS = _HIGH_RISK_CALLER_PATTERNS
_SEVERE_CALLER_PATTERNS = (
    r"*\Users\Public\*",
    r"*\Recycle*\*",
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
     _all(_eq("api.operation", "open_process"), _eq("object.target_image", "*"),
          _mask("object.desired_access", _HIGH_PROCESS_ACCESS),
          _path("object.target_image", _SECURITY_PROCESS_PATTERNS["lsass"])),
     "以内存写、远程线程、复制句柄等敏感权限打开 lsass 进程。", 98.0, operation="open_process")

_add("open_security_core_write_access", "以写入/线程权限打开关键系统进程", "critical", "block",
     "memory_injection", ["T1055", "T1562.001"],
     _all(_eq("api.operation", "open_process"),
          _any_path("object.target_image", tuple(_SECURITY_CORE_PATTERNS.values())),
          _mask("object.desired_access", _PROCESS_WRITE_ACCESS)),
     "以远程线程、内存写、复制句柄等权限打开关键系统进程。", 96.0, operation="open_process")

_add("open_dreamav_write_access", "以写入/线程权限打开 DreamAV 进程", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "open_process"), _any_path("object.target_image", _DREAMAV_PATTERNS),
          _mask("object.desired_access", _PROCESS_WRITE_ACCESS)),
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
          _contains(_COMMAND_LINE, "disabled")),
     "PowerShell Set-Service/sc config 将安全或 DreamAV 服务启动类型设为禁用。", 96.0,
     operation="process_create")
_add("cmd_mp_preference_disable", "关闭 Defender 实时监控偏好", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _regex(_COMMAND_LINE, r"(?i)(set-mppreference|add-mppreference)[^\r\n]*"
                           r"disablerealtimemonitoring[^\r\n]*(\$true|1|true)"),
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
         r"*\Users\Public\*", r"*\AppData\*", r"*\Downloads\*", r"*\Recycle*\*"))),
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
          _leaf(_REG_VAL, "iequals", "enablelua"), _eq(_REG_DATA, "0"),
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
          _leaf(_REG_VAL, "iequals", "uselogoncredential"), _eq(_REG_DATA, "1"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方将 WDigest UseLogonCredential 设为 1，恢复明文凭据缓存。", 94.0,
     operation="registry_set")
_add("reg_defender_disable", "关闭 Windows Defender 防护项", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\windows defender"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "disableantispyware", "disableantivirus", "disablerealtimemonitoring",
              "disablescriptscanning", "disableioavprotection", "disablebehaviormonitoring")]),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改 Windows Defender 禁用策略值。", 94.0, operation="registry_set")
_add("reg_defender_policy_disable", "修改 Defender 策略禁用实时保护", "critical", "block",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"),
          _contains(_REG, r"\windows defender\real-time protection"),
          _leaf(_REG_VAL, "iequals", "disablerealtimemonitoring"), _eq(_REG_DATA, "1"),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方通过策略键关闭 Defender 实时保护。", 94.0, operation="registry_set")
_add("reg_firewall_disable", "关闭 Windows 防火墙", "high", "block",
     "defense_evasion", ["T1562.004"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\sharedaccess\parameters\firewallpolicy"),
          _any(*[_leaf(_REG_VAL, "iequals", name) for name in (
              "enablefirewall", "disablefirewall", "enablefirewallgroup")]),
          _contains(_REG_DATA, "0"), _NOT_KERNEL_OWNED_CALLER),
     "非受信目录调用方修改防火墙策略值为 0（关闭防火墙）。", 91.0, operation="registry_set")
_add("reg_smartscreen_disable", "关闭 SmartScreen", "high", "alert",
     "defense_evasion", ["T1562.001"],
     _all(_eq("api.operation", "registry_set"), _contains(_REG, r"\smartscreen"),
          _any(_leaf(_REG_VAL, "iequals", "enablesmartscreen"), _leaf(_REG_VAL, "iequals", "disable")),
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
         _all(_eq("api.operation", "registry_set"), _contains(_REG, f"\\services\\{_svc}"),
              _NOT_KERNEL_OWNED_CALLER),
         f"非受信目录调用方写入安全服务 {_svc} 的注册表配置，疑似禁用或劫持安全防护。", 95.0,
         operation="registry_set")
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
     _all(_eq("api.operation", "registry_delete"), _contains(_REG, r"\services\\"),
          _any(*[_contains(_REG, f"\\services\\{name}") for name in _SECURITY_SERVICE_NAMES]),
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

_DESTRUCTIVE_IOCTLS = {
    "disk_write_data": 0x00070004,
    "set_partition_info": 0x00070048,
    "set_drive_layout": 0x00070054,
    "format_tracks": 0x0007C018,
    "format_tracks_ex": 0x0007C02C,
    "create_disk": 0x0007C058,
    "delete_drive_layout": 0x0007C080,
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
          _any_path(_MODULE, (r"*\Users\Public\*", r"*\Downloads\*", r"*\Recycle*\*")),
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
                                   r"*\Recycle*\*"))),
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
          _regex(_URL, r"(?i)^https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?(/|$)")),
     "URL 使用裸 IP 地址下载文件，常见于恶意载荷投递。", 88.0, operation="network_download")
_add("download_url_raw_ip_suspicious", "可疑目录进程从裸 IP 下载文件", "high", "block",
     "command_and_control", ["T1105"],
     _all(_eq("api.operation", "network_download"),
          _regex(_URL, r"(?i)^https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?(/|$)"), _SENSITIVE_CALLER),
     "可疑目录进程从裸 IP 地址下载文件。", 93.0, operation="network_download")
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
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程连接 4444/1337/31337/12345/27374 等常见后门端口。", 82.0,
     operation="network_connect")
_add("connect_top_backdoor_port_suspicious", "可疑目录进程连接高危后门端口", "high", "block",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _TOP_BACKDOOR_PORTS),
          _SENSITIVE_CALLER),
     "可疑目录进程连接常见后门端口。", 93.0, operation="network_connect")
_add("connect_c2_port", "连接非常见端口", "medium", "alert",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _COMMON_C2_PORTS),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程连接非常见服务端口，可能为 C2 或代理通道。", 74.0, operation="network_connect")
_add("connect_c2_port_suspicious", "可疑目录进程连接非常见端口", "high", "block",
     "command_and_control", ["T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _COMMON_C2_PORTS),
          _SENSITIVE_CALLER),
     "可疑目录进程连接非常见端口。", 90.0, operation="network_connect")
_add("connect_raw_ip_host", "连接裸 IP 主机", "medium", "alert",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _RAW_IP_HOST_REGEX),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程连接裸 IP 地址。", 74.0, operation="network_connect")
_add("connect_raw_ip_host_suspicious", "可疑目录进程连接裸 IP 主机", "high", "block",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _RAW_IP_HOST_REGEX),
          _SENSITIVE_CALLER),
     "可疑目录进程连接裸 IP 地址。", 90.0, operation="network_connect")
_add("connect_suspicious_tunnel_domain", "连接动态 DNS/隧道域名", "medium", "alert",
     "command_and_control", ["T1071", "T1090"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _SUSPECT_HOST_REGEX),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程连接动态 DNS 或内网穿透隧道域名。", 78.0, operation="network_connect")
_add("connect_suspicious_tunnel_domain_caller", "可疑目录进程连接动态 DNS/隧道域名", "high", "block",
     "command_and_control", ["T1071", "T1090"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _SUSPECT_HOST_REGEX),
          _SENSITIVE_CALLER),
     "可疑目录进程连接动态 DNS 或隧道域名。", 91.0, operation="network_connect")
_add("connect_free_tld", "连接免费顶级域主机", "low", "alert",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _FREE_TLD_REGEX),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程连接 .tk/.ml/.ga/.cf/.gq/.top/.xyz 等滥用较多的免费顶级域。", 62.0,
     operation="network_connect")
_add("connect_free_tld_suspicious", "可疑目录进程连接免费顶级域主机", "high", "alert",
     "command_and_control", ["T1071"],
     _all(_eq("api.operation", "network_connect"), _regex(_HOST, _FREE_TLD_REGEX),
          _SENSITIVE_CALLER),
     "可疑目录进程连接免费顶级域主机。", 84.0, operation="network_connect")
_add("connect_remote_admin_port_suspicious", "可疑目录进程连接远程管理端口", "high", "block",
     "lateral_movement", ["T1021", "T1571"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _REMOTE_ADMIN_PORTS),
          _SENSITIVE_CALLER),
     "可疑目录进程连接 SSH/SMB/RDP/WinRM/VNC 等远程管理端口。", 90.0, operation="network_connect")
_add("connect_remote_admin_port_any", "连接远程管理端口", "medium", "alert",
     "lateral_movement", ["T1021"],
     _all(_eq("api.operation", "network_connect"), _in(_PORT, _REMOTE_ADMIN_PORTS),
          _NOT_KERNEL_OWNED_CALLER),
     "非受信目录进程连接 SSH/SMB/RDP/WinRM/VNC 等远程管理端口，作为横向移动观测。", 72.0,
     operation="network_connect")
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


def evaluate_builtin_api_rules(context: dict[str, Any], *, limit: int = 4) -> list[dict[str, Any]]:
    """对归一化后的 ``api_call`` 上下文执行内置规则，返回按严重度排序的命中列表。"""
    if not isinstance(context, dict) or context.get("event") != "api_call":
        return []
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