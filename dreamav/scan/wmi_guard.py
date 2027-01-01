"""WMI 事件订阅持久化只读巡检（新防护项目）。

只读枚举 ``root/subscription`` 命名空间中的：
- ``__EventFilter``（事件过滤器）；
- ``CommandLineEventConsumer`` / ``ActiveScriptEventConsumer`` /
  ``LogFileEventConsumer`` / ``NTEventLogEventConsumer`` / ``SMTPEventConsumer``（事件消费者）；
- ``__FilterToConsumerBinding``（绑定关系）。

通过系统自带 Windows PowerShell 的 ``Get-CimInstance`` 只读查询并解析 JSON，不创建/修改/删除
任何 WMI 订阅、不执行消费者命令或脚本。识别：
- Windows 内置 SCM 事件日志订阅（``SCM Event Log Filter`` / ``SCM Event Log Consumer``）视为正常；
- CommandLineEventConsumer：任意命令行消费者至少 high，指向用户可写目录、UNC/远程、
  脚本宿主/编码/隐藏窗口/下载执行参数时 critical；
- ActiveScriptEventConsumer：任意脚本消费者至少 high，脚本内容包含下载执行/编码/隐藏/
  COM 敏感调用或脚本文件位于用户可写/远程路径时 critical；
- 其他消费者 medium（需确认来源）；绑定关系继承消费者/过滤器最高风险；孤立绑定 low。
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from typing import Any

KIND_LABELS = {
    "wmi_filter": "WMI 事件过滤器",
    "wmi_consumer": "WMI 事件消费者",
    "wmi_binding": "WMI 过滤器-消费者绑定",
}
CONSUMER_CLASSES = (
    "CommandLineEventConsumer",
    "ActiveScriptEventConsumer",
    "LogFileEventConsumer",
    "NTEventLogEventConsumer",
    "SMTPEventConsumer",
)
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}
_EVENT_TRIGGER_TOKENS = (
    "__instancecreationevent", "__instancemodificationevent", "__instancedeletionevent",
    "__intervaltimerinstruction", "__timerevent", "win32_processstarttrace",
    "win32_process", "commandline", "registrykeychangeevent", "__classcreationevent",
    "__namespacecreationevent",
)
_COMMAND_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "cmd.exe", "cmd /c", "cmd /k", "certutil", "bitsadmin", "msiexec",
    "-enc", "-encodedcommand", "hidden", "downloadstring", "downloadfile",
    "frombase64string", "invoke-expression", "http://", "https://", "\\\\",
    "\\users\\public", "%public%", "%temp%", "%appdata%", "\\temp\\",
)
_SCRIPT_SUSPICIOUS_TOKENS = (
    "powershell", "pwsh", "frombase64", "base64string", "downloadstring", "downloadfile",
    "invoke-expression", "iex", "wscript.shell", "createobject", "adodb.stream",
    "mshta", "cmd.exe", "/c ", "hidden", "bypass", "certutil", "bitsadmin",
    "http://", "https://", "winhttp", "xmlhttp", "shellexecute", "eval(",
)
_REF_RE = re.compile(r'^\s*([A-Za-z0-9_]+)\s*\(\s*Name\s*=\s*"([^"]*)"\s*\)')
_TARGET_RE = re.compile(r'^(.*?\.(?:exe|com|bat|cmd|ps1|vbs|js|hta|msi|dll|scr))(?:\s|$)', re.IGNORECASE)

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$f = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Select-Object Name,Query,EventNamespace)
$c = @()
foreach ($cls in @('CommandLineEventConsumer','ActiveScriptEventConsumer','LogFileEventConsumer','NTEventLogEventConsumer','SMTPEventConsumer')) {
  $items = @(Get-CimInstance -Namespace root/subscription -ClassName $cls -ErrorAction SilentlyContinue)
  foreach ($i in $items) {
    $row = [ordered]@{
      Class = $cls; Name = $i.Name;
      CommandLineTemplate = $i.CommandLineTemplate; ExecutablePath = $i.ExecutablePath;
      ScriptText = $i.ScriptText; ScriptFileName = $i.ScriptFileName; ScriptingEngine = $i.ScriptingEngine;
      LogFileName = $i.LogFileName; Destination = $i.Destination; ProviderName = $i.ProviderName; Text = $i.Text
    }
    $c += [pscustomobject]$row
  }
}
$b = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ Filter = [string]$_.Filter; Consumer = [string]$_.Consumer }
})
[pscustomobject]@{ ok = $true; filters = @($f); consumers = @($c); bindings = @($b) } | ConvertTo-Json -Depth 6 -Compress
"""


def _is_user_writable_path(path: str) -> bool:
    if not path:
        return False
    try:
        target = os.path.normcase(os.path.abspath(os.path.expandvars(str(path))))
    except (OSError, ValueError):
        return False
    roots: list[str] = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(os.path.normcase(os.path.abspath(value)))
    for sub in ("Downloads", "Desktop", "Documents"):
        value = os.environ.get("USERPROFILE")
        if value:
            roots.append(os.path.normcase(os.path.abspath(os.path.join(value, sub))))
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    roots.append(os.path.normcase(os.path.abspath(os.path.join(system_root, "Temp"))))
    roots.append(r"c:\users\public")
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _extract_target(command: str) -> str:
    raw = str(command or "").strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 1:
            return raw[1:end].strip()
    match = _TARGET_RE.match(raw)
    if match:
        return match.group(1).strip().strip('"')
    return raw.split(None, 1)[0].strip().strip('"')


def _hits(text: str, tokens: tuple[str, ...]) -> list[str]:
    low = str(text or "").lower()
    return [token for token in tokens if token in low]


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "target": "",
        "value": "",
        "consumer_class": "",
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1:
        score = min(100, score + 5)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def is_builtin_scm_filter(record: dict[str, Any]) -> bool:
    name = str(record.get("name") or "").strip().lower()
    query = str(record.get("query") or "").strip().lower()
    return name == "scm event log filter" and "msft_scmeventlogevent" in query


def is_builtin_scm_consumer(record: dict[str, Any]) -> bool:
    name = str(record.get("name") or "").strip().lower()
    cls = str(record.get("consumer_class") or record.get("Class") or "").strip().lower()
    return name == "scm event log consumer" and cls in ("nteventlogeventconsumer", "nteventlogconsumer", "")


def analyze_filter(record: dict[str, Any]) -> dict[str, Any]:
    name = str(record.get("name") or "").strip()
    query = str(record.get("query") or "").strip()
    namespace = str(record.get("event_namespace") or record.get("EventNamespace") or "").strip()
    row = _base_row("wmi_filter", name, str(record.get("location") or "root/subscription:__EventFilter"))
    row["query"] = query
    row["event_namespace"] = namespace
    row["value"] = query
    if not name or not query:
        row["severity"] = "invalid"
        row["issues"].append("empty_wmi_filter")
        row["reasons"].append("WMI 事件过滤器缺少名称或查询语句（失效/损坏）")
        return _finish(row)
    if is_builtin_scm_filter(record):
        row["reasons"].append("Windows 内置 SCM 事件日志过滤器（MSFT_SCMEventLogEvent，正常）")
        return _finish(row)
    stripped = query.strip()
    # WQL 语句以 SELECT 开头（大小写不敏感）是最基本合法性校验
    if not stripped.lower().startswith("select "):
        row["issues"].append("malformed_wmi_query")
        row["reasons"].append("WMI 过滤器查询不是有效的 WQL SELECT 语句，请确认来源")
        row["severity"] = "medium"
        return _finish(row)
    hits = _hits(query, _EVENT_TRIGGER_TOKENS)
    if hits:
        row["issues"].append("wmi_event_trigger_filter")
        row["reasons"].append(f"WMI 事件过滤器监听进程/注册表/定时器等事件（{', '.join(hits[:4])}），常被用于无文件持久化，请结合绑定消费者确认")
        row["severity"] = "medium"
    else:
        row["issues"].append("wmi_nonstandard_filter")
        row["reasons"].append("存在非内置 WMI 事件过滤器，请确认是否由监控/管理软件创建")
        row["severity"] = "low"
    return _finish(row)


def analyze_consumer(record: dict[str, Any]) -> dict[str, Any]:
    cls = str(record.get("consumer_class") or record.get("Class") or record.get("class") or "").strip()
    name = str(record.get("name") or "").strip()
    location = str(record.get("location") or f"root/subscription:{cls or '__EventConsumer'}")
    row = _base_row("wmi_consumer", name, location)
    row["consumer_class"] = cls
    cls_low = cls.lower()
    if not cls or not name:
        row["severity"] = "invalid"
        row["issues"].append("empty_wmi_consumer")
        row["reasons"].append("WMI 事件消费者缺少类别或名称（失效/损坏）")
        return _finish(row)
    if is_builtin_scm_consumer(record):
        row["reasons"].append("Windows 内置 SCM 事件日志消费者（NTEventLogEventConsumer，正常）")
        return _finish(row)
    if cls_low == "commandlineeventconsumer":
        template = str(record.get("command_line_template") or record.get("CommandLineTemplate") or "").strip()
        executable = str(record.get("executable_path") or record.get("ExecutablePath") or "").strip()
        command = template or executable
        row["value"] = command
        row["target"] = _extract_target(command)
        if not command:
            row["severity"] = "invalid"
            row["issues"].append("empty_command_consumer")
            row["reasons"].append("CommandLineEventConsumer 缺少命令行与可执行路径（失效/损坏）")
            return _finish(row)
        target = row["target"]
        remote = target.startswith(("\\\\", "//")) or "\\\\" in command or "http://" in command.lower() or "https://" in command.lower()
        user_writable = bool(target and not remote and _is_user_writable_path(target))
        hits = _hits(command, _COMMAND_SUSPICIOUS_TOKENS)
        if user_writable:
            row["issues"].append("user_writable_wmi_command")
            row["reasons"].append(f"WMI 命令行消费者指向用户可写目录，可在事件触发时执行任意程序：{target}")
        if remote:
            row["issues"].append("remote_wmi_command")
            row["reasons"].append("WMI 命令行消费者包含 UNC/远程或 HTTP(S) 路径")
        if hits:
            row["issues"].append("suspicious_wmi_command")
            row["reasons"].append(f"WMI 命令行包含脚本宿主/隐藏窗口/编码/下载等可疑参数：{', '.join(hits[:5])}")
        if user_writable or remote or hits:
            row["severity"] = "critical"
        else:
            row["severity"] = "high"
            row["issues"].append("wmi_command_consumer")
            row["reasons"].append("存在 CommandLineEventConsumer（事件触发时执行命令行），常被用于无文件持久化，请确认来源")
        return _finish(row)
    if cls_low == "activescripteventconsumer":
        script_text = str(record.get("script_text") or record.get("ScriptText") or "")
        script_file = str(record.get("script_file_name") or record.get("ScriptFileName") or "").strip()
        engine = str(record.get("scripting_engine") or record.get("ScriptingEngine") or "").strip()
        combined = f"{script_text}\n{script_file}"
        row["value"] = (script_text[:300] + ("…" if len(script_text) > 300 else "")) or script_file
        row["target"] = script_file
        row["scripting_engine"] = engine
        if not script_text.strip() and not script_file:
            row["severity"] = "invalid"
            row["issues"].append("empty_script_consumer")
            row["reasons"].append("ActiveScriptEventConsumer 缺少脚本内容与脚本文件（失效/损坏）")
            return _finish(row)
        file_remote = script_file.startswith(("\\\\", "//"))
        file_writable = bool(script_file and not file_remote and _is_user_writable_path(script_file))
        hits = _hits(combined, _SCRIPT_SUSPICIOUS_TOKENS)
        if file_writable:
            row["issues"].append("user_writable_wmi_script")
            row["reasons"].append(f"WMI 脚本消费者引用用户可写脚本文件：{script_file}")
        if file_remote:
            row["issues"].append("remote_wmi_script")
            row["reasons"].append(f"WMI 脚本消费者引用 UNC/远程脚本文件：{script_file}")
        if hits:
            row["issues"].append("suspicious_wmi_script")
            row["reasons"].append(f"WMI 脚本内容包含下载执行/编码/隐藏/COM 敏感调用：{', '.join(hits[:5])}")
        if file_writable or file_remote or hits:
            row["severity"] = "critical"
        else:
            row["severity"] = "high"
            row["issues"].append("wmi_active_script_consumer")
            row["reasons"].append("存在 ActiveScriptEventConsumer（事件触发时执行 VBScript/JScript 脚本），常被用于无文件持久化，请确认来源")
        return _finish(row)
    if cls_low == "logfileeventconsumer":
        log_file = str(record.get("log_file_name") or record.get("LogFileName") or "").strip()
        row["value"] = log_file
        row["target"] = log_file
        if log_file and _is_user_writable_path(log_file):
            row["severity"] = "high"
            row["issues"].append("user_writable_wmi_log")
            row["reasons"].append(f"WMI 日志消费者写入用户可写目录，请确认来源：{log_file}")
        else:
            row["severity"] = "medium"
            row["issues"].append("wmi_log_consumer")
            row["reasons"].append("存在 LogFileEventConsumer（WMI 事件写入日志文件），请确认是否由监控/管理软件创建")
        return _finish(row)
    if cls_low == "smtpeventconsumer":
        row["value"] = str(record.get("destination") or record.get("Destination") or "")
        row["severity"] = "medium"
        row["issues"].append("wmi_smtp_consumer")
        row["reasons"].append("存在 SMTPEventConsumer（WMI 事件发送邮件），请确认是否由管理软件创建")
        return _finish(row)
    if cls_low == "nteventlogeventconsumer":
        row["severity"] = "medium"
        row["issues"].append("wmi_eventlog_consumer")
        row["reasons"].append("存在非内置 NTEventLogEventConsumer（WMI 事件写入系统事件日志），请确认来源")
        return _finish(row)
    row["severity"] = "medium"
    row["issues"].append("wmi_unknown_consumer")
    row["reasons"].append(f"存在未知/较少见的 WMI 事件消费者类别：{cls}，请确认来源")
    return _finish(row)


def parse_binding_ref(text: str) -> tuple[str, str]:
    match = _REF_RE.match(str(text or ""))
    if not match:
        return "", ""
    return match.group(1), match.group(2)


def analyze_binding(record: dict[str, Any], filters: dict[str, dict[str, Any]] | None = None,
                    consumers: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    filter_name = str(record.get("filter_name") or "").strip()
    consumer_name = str(record.get("consumer_name") or "").strip()
    filter_class = str(record.get("filter_class") or "").strip()
    consumer_class = str(record.get("consumer_class") or "").strip()
    if (not filter_name or not consumer_name) and (record.get("filter_ref") or record.get("consumer_ref")):
        f_cls, f_name = parse_binding_ref(record.get("filter_ref") or "")
        c_cls, c_name = parse_binding_ref(record.get("consumer_ref") or "")
        filter_name = filter_name or f_name
        consumer_name = consumer_name or c_name
        filter_class = filter_class or f_cls
        consumer_class = consumer_class or c_cls
    location = str(record.get("location") or "root/subscription:__FilterToConsumerBinding")
    row = _base_row("wmi_binding", f"{filter_name} -> {consumer_name}", location)
    row["filter_name"] = filter_name
    row["consumer_name"] = consumer_name
    row["filter_class"] = filter_class
    row["consumer_class"] = consumer_class
    row["value"] = f"{filter_class or '__EventFilter'}({filter_name}) -> {consumer_class or 'consumer'}({consumer_name})"
    if not filter_name or not consumer_name:
        row["severity"] = "invalid"
        row["issues"].append("invalid_wmi_binding")
        row["reasons"].append("WMI 绑定关系缺少过滤器或消费者名称（失效/损坏）")
        return _finish(row)
    if filter_name.lower() == "scm event log filter" and consumer_name.lower() == "scm event log consumer":
        row["reasons"].append("Windows 内置 SCM 事件日志过滤器-消费者绑定（正常）")
        return _finish(row)
    filter_row = (filters or {}).get(filter_name.lower())
    consumer_row = (consumers or {}).get(consumer_name.lower())
    if filters is None and consumers is None:
        # 未提供上下文（离线单条）时，非内置绑定无法确认两端内容
        row["severity"] = "medium"
        row["issues"].append("unresolved_wmi_binding")
        row["reasons"].append("存在非内置 WMI 过滤器-消费者绑定（未提供两端详情），请结合过滤器与消费者一并确认")
        return _finish(row)
    if filter_row is None or consumer_row is None:
        row["severity"] = "low"
        row["issues"].append("orphan_wmi_binding")
        missing = "过滤器" if filter_row is None else "消费者"
        row["reasons"].append(f"WMI 绑定引用的{missing}不存在（可能是残留绑定，仅记录）")
        return _finish(row)
    combined = max((str(filter_row.get("severity") or "none"), str(consumer_row.get("severity") or "none")),
                   key=lambda level: _SEVERITY_RANK.get(level, 0))
    if combined in ("critical", "high", "medium"):
        row["severity"] = combined
        row["issues"].append("wmi_suspicious_binding")
        row["reasons"].append(
            f"非内置 WMI 绑定：{filter_name}（{filter_row.get('severity')}）绑定到 "
            f"{consumer_class or consumer_row.get('consumer_class') or '消费者'} {consumer_name}（{consumer_row.get('severity')}），"
            "事件触发时可自动执行对应动作")
    else:
        row["severity"] = "low"
        row["issues"].append("wmi_nonstandard_binding")
        row["reasons"].append("存在非内置 WMI 绑定，但两端均未命中高风险规则，请确认是否由监控软件创建")
    return _finish(row)


def analyze_wmi_record(record: dict[str, Any],
                       filters: dict[str, dict[str, Any]] | None = None,
                       consumers: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("WMI 订阅记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "wmi_filter":
        return analyze_filter(record)
    if kind == "wmi_consumer":
        return analyze_consumer(record)
    if kind == "wmi_binding":
        return analyze_binding(record, filters, consumers)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的 WMI 巡检记录类型（失效/损坏）")
    return _finish(row)


def _run_wmi_powershell(timeout: float = 15.0) -> str:
    exe = shutil.which("powershell") or shutil.which("powershell.exe")
    if not exe:
        candidate = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows",
                                 "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        exe = candidate if os.path.isfile(candidate) else ""
    if not exe:
        exe = shutil.which("pwsh") or ""
    if not exe:
        raise RuntimeError("未找到 Windows PowerShell/pwsh，无法只读查询 WMI 订阅")
    encoded = base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode("ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", encoded],
            capture_output=True, timeout=timeout, creationflags=flags)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"调用 PowerShell 查询 WMI 订阅失败：{type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")[:300] if proc.stderr else ""
        raise RuntimeError(f"PowerShell 查询 WMI 订阅失败（退出码 {proc.returncode}）：{err}")
    raw = proc.stdout
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def parse_wmi_enumerator_output(text: str) -> dict[str, Any]:
    """解析枚举器输出的 JSON（容忍单元素数组被折叠为对象）。"""
    raw = str(text or "").strip()
    if not raw:
        raise RuntimeError("WMI 查询没有返回内容")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"WMI 查询输出不是有效 JSON：{exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("WMI 查询输出格式无效")
    if data.get("ok") is False:
        raise RuntimeError(str(data.get("error") or "WMI 查询返回失败"))
    return {
        "filters": _as_list(data.get("filters")),
        "consumers": _as_list(data.get("consumers")),
        "bindings": _as_list(data.get("bindings")),
    }


def normalize_wmi_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for item in data.get("filters") or []:
        if not isinstance(item, dict):
            continue
        records.append({
            "kind": "wmi_filter",
            "name": str(item.get("Name") or item.get("name") or ""),
            "query": str(item.get("Query") or item.get("query") or ""),
            "event_namespace": str(item.get("EventNamespace") or item.get("event_namespace") or ""),
            "location": "root/subscription:__EventFilter",
        })
    for item in data.get("consumers") or []:
        if not isinstance(item, dict):
            continue
        records.append({
            "kind": "wmi_consumer",
            "consumer_class": str(item.get("Class") or item.get("consumer_class")
                                   or item.get("__CLASS") or item.get("class") or ""),
            "name": str(item.get("Name") or item.get("name") or ""),
            "command_line_template": str(item.get("CommandLineTemplate") or ""),
            "executable_path": str(item.get("ExecutablePath") or ""),
            "script_text": str(item.get("ScriptText") or ""),
            "script_file_name": str(item.get("ScriptFileName") or ""),
            "scripting_engine": str(item.get("ScriptingEngine") or ""),
            "log_file_name": str(item.get("LogFileName") or ""),
            "destination": str(item.get("Destination") or ""),
            "provider_name": str(item.get("ProviderName") or ""),
            "text": str(item.get("Text") or ""),
            "location": f"root/subscription:{item.get('Class') or '__EventConsumer'}",
        })
    for item in data.get("bindings") or []:
        if not isinstance(item, dict):
            continue
        filter_ref = str(item.get("Filter") or item.get("filter_ref") or "")
        consumer_ref = str(item.get("Consumer") or item.get("consumer_ref") or "")
        f_cls, f_name = parse_binding_ref(filter_ref)
        c_cls, c_name = parse_binding_ref(consumer_ref)
        records.append({
            "kind": "wmi_binding",
            "filter_ref": filter_ref, "consumer_ref": consumer_ref,
            "filter_class": f_cls, "filter_name": f_name,
            "consumer_class": c_cls, "consumer_name": c_name,
            "location": "root/subscription:__FilterToConsumerBinding",
        })
    return records


def enumerate_wmi_subscriptions() -> list[dict[str, Any]]:
    """只读查询 root/subscription 的过滤器/消费者/绑定；不执行任何消费者动作。"""
    if os.name != "nt":
        raise RuntimeError("仅 Windows 支持 WMI 订阅巡检；离线分析请传入 records")
    return normalize_wmi_records(parse_wmi_enumerator_output(_run_wmi_powershell()))


def audit_wmi_subscriptions(records: list[dict[str, Any]] | None = None, *,
                            limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检 WMI 事件订阅持久化；可传入 records 离线分析。"""
    if records is None:
        try:
            records = enumerate_wmi_subscriptions()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    normalized = [record for record in (records or []) if isinstance(record, dict)]
    filters: dict[str, dict[str, Any]] = {}
    consumers: dict[str, dict[str, Any]] = {}
    judged: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for record in normalized:
        if record.get("kind") == "wmi_filter":
            judged.append((record, analyze_filter(record)))
        elif record.get("kind") == "wmi_consumer":
            judged.append((record, analyze_consumer(record)))
    for record, row in judged:
        if row["kind"] == "wmi_filter":
            filters[row["name"].lower()] = row
        elif row["kind"] == "wmi_consumer":
            consumers[row["name"].lower()] = row
    analyzed: list[dict[str, Any]] = [row for _record, row in judged]
    for record in normalized:
        if record.get("kind") == "wmi_binding":
            analyzed.append(analyze_binding(record, filters, consumers))
        elif record.get("kind") not in ("wmi_filter", "wmi_consumer"):
            analyzed.append(analyze_wmi_record(record))
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "by_severity": by_severity,
        "filters_count": sum(1 for row in analyzed if row["kind"] == "wmi_filter"),
        "consumers_count": sum(1 for row in analyzed if row["kind"] == "wmi_consumer"),
        "bindings_count": sum(1 for row in analyzed if row["kind"] == "wmi_binding"),
        "note": "只读查询 root/subscription 的 WMI 事件过滤器、事件消费者与绑定关系，"
                "不修改/删除订阅、不执行消费者命令或脚本；Windows 内置 SCM 事件日志订阅视为正常。",
    }
