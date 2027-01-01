"""主动防御档位预设（首次使用向导 / 主动防御面板 / guard_start 共用）。

每个档位只描述“主动防御的默认策略”，不直接修改用户已保存的自定义规则：
- ``options`` 与 :meth:`dreamav.gui_web.api.WebApi.guard_start` 的 options 字段一一对应；
- ``guard_start`` 会先用档位补全调用方没有显式给出的字段，再用调用方显式字段覆盖；
- 选择自研驱动（R0）作为主动防御后端且驱动可用时，非“仅监控”档位会默认打开
  R0 精确阻止、注册表写前阻断、关键进程句柄保护，让后端选择真正接入启动链路。
"""

from __future__ import annotations

from typing import Any

DEFAULT_PRESET = "balanced"
PRESET_VERSION = 1

# 所有档位共享的监控模块（只决定“看什么”，处置强度由 mode/action 决定）。
_ALL_WATCH_MODULES: dict[str, Any] = {
    "file": True,
    "autostart": True,
    "process": True,
    "registry": True,
    "services": True,
    "tasks": True,
    "browser": True,
    "self_protection": True,
}

DEFENSE_PRESETS: tuple[dict[str, Any], ...] = (
    {
        "id": "balanced",
        "label": "标准防护",
        "tag": "推荐",
        "icon": "i-shield",
        "summary": "日常使用首选：监控模块全开，明确恶意的落地文件自动隔离，可疑行为先告警。",
        "bullets": [
            "文件落地、自启动、进程、注册表、服务/驱动、计划任务、浏览器与自我保护全部开启",
            "防护模式自动处置明确威胁；系统加固先告警，不自动改写系统设置",
            "父子链行为规则、敏感动作防护、内存防护（仅记录）与 self-PPL 自保护开启",
            "内置命令行 / 注册表 / 文件规则全部生效，可在规则中心继续增删或导入规则包",
        ],
        "caution": "系统加固保持“只告警”，不会自动回滚注册表；需要更强处置时可选严格防护。",
        "options": {
            "mode": "protect",
            "ask": True,
            "api_defense": True,
            "hardening": "alert",
            "audit_mode": "important",
            **_ALL_WATCH_MODULES,
            "include_system_processes": False,
            "behavior_rules": True,
            "self_ppl": True,
            "behavior_action": "alert",
            "sensitive_action": "alert",
            "etw_ti": "auto",
            "vulnerable_driver": False,
            "r0_block": False,
            "r0_registry_block": False,
            "key_process_protection": False,
            "lateral_defense": False,
            "lateral_block": False,
            "bruteforce_defense": False,
            "bruteforce_block": False,
            "memory_protection": True,
            "memory_sensitivity": "medium",
            "memory_action": "record",
            "memory_quarantine": True,
        },
    },
    {
        "id": "strict",
        "label": "严格防护",
        "tag": "强力",
        "icon": "i-alert",
        "summary": "高强度对抗：自动回滚系统加固项并阻断敏感动作，适合测试机/高价值主机。",
        "bullets": [
            "系统加固自动回滚；命中敏感动作（引导区/磁盘/账户口令/卷影备份）时终止发起进程",
            "行为链命中后挂起子进程，内存防护命中高置信线索时自动处理并备份到隔离区",
            "启用漏洞驱动拦截、ETW-TI 内核行为源、横向渗透与暴破攻击关联分析",
            "自研驱动（R0）可用时额外启用进程阻止名单、注册表写前阻断、关键进程句柄保护",
        ],
        "caution": "严格档位会真实阻止、回滚或结束进程，可能影响系统更新、安装器或运维脚本；启动时仍需逐项确认。",
        "options": {
            "mode": "protect",
            "ask": True,
            "api_defense": True,
            "hardening": "restore",
            "audit_mode": "important",
            **_ALL_WATCH_MODULES,
            "include_system_processes": False,
            "behavior_rules": True,
            "self_ppl": True,
            "behavior_action": "suspend",
            "sensitive_action": "block",
            "etw_ti": "auto",
            "vulnerable_driver": True,
            "r0_block": True,
            "r0_registry_block": True,
            "key_process_protection": True,
            "lateral_defense": True,
            "lateral_block": False,
            "bruteforce_defense": True,
            "bruteforce_block": False,
            "memory_protection": True,
            "memory_sensitivity": "high",
            "memory_action": "auto",
            "memory_quarantine": True,
        },
    },
    {
        "id": "monitor",
        "label": "仅监控",
        "tag": "观察",
        "icon": "i-eye",
        "summary": "先看后动：只记录和告警，不隔离文件、不回滚注册表、不结束进程。",
        "bullets": [
            "监控模块与行为规则照常工作，所有命中只记录事件、写入安全日志",
            "防护模式保持 monitor，系统加固只告警，敏感动作只告警",
            "不启用 R0 进程阻止、注册表写前阻断、关键进程句柄保护与内存自动处置",
            "适合首次部署时观察一段时间，确认误报后再切换到标准或严格防护",
        ],
        "caution": "仅监控不会阻止任何威胁，只适合观察期；确认环境正常后请切换到标准防护。",
        "options": {
            "mode": "monitor",
            "ask": False,
            "api_defense": True,
            "hardening": "alert",
            "audit_mode": "important",
            **_ALL_WATCH_MODULES,
            "include_system_processes": False,
            "behavior_rules": True,
            "self_ppl": True,
            "behavior_action": "alert",
            "sensitive_action": "alert",
            "etw_ti": "off",
            "vulnerable_driver": False,
            "r0_block": False,
            "r0_registry_block": False,
            "key_process_protection": False,
            "lateral_defense": False,
            "lateral_block": False,
            "bruteforce_defense": False,
            "bruteforce_block": False,
            "memory_protection": True,
            "memory_sensitivity": "medium",
            "memory_action": "record",
            "memory_quarantine": True,
        },
    },
)

_BY_ID = {item["id"]: item for item in DEFENSE_PRESETS}


def preset_ids() -> tuple[str, ...]:
    return tuple(item["id"] for item in DEFENSE_PRESETS)


def get_preset(preset_id: str | None) -> dict[str, Any]:
    """Return the preset definition (unknown/empty falls back to the default)."""
    key = str(preset_id or "").strip().lower()
    return _BY_ID.get(key, _BY_ID[DEFAULT_PRESET])


def public_presets() -> list[dict[str, Any]]:
    """JSON-safe preset list for the web UI."""
    return [
        {
            "id": item["id"],
            "label": item["label"],
            "tag": item["tag"],
            "icon": item["icon"],
            "summary": item["summary"],
            "bullets": list(item["bullets"]),
            "caution": item["caution"],
            "recommended": item["id"] == DEFAULT_PRESET,
            "options": dict(item["options"]),
        }
        for item in DEFENSE_PRESETS
    ]


def resolve_guard_options(
    options: dict[str, Any] | None = None,
    *,
    preset_id: str | None = None,
    backend: str = "wesp",
    r0_available: bool = False,
) -> dict[str, Any]:
    """Build guard_start options: preset defaults → backend defaults → caller overrides.

    Only keys explicitly supplied by the caller override the preset, so an empty or
    partial options dict still starts with the full, consistent rule profile.
    """
    preset = get_preset(preset_id)
    merged: dict[str, Any] = dict(preset["options"])
    if (str(backend or "").lower() == "r0" and r0_available
            and preset["id"] != "monitor"):
        merged.update({
            "r0_block": True,
            "r0_registry_block": True,
            "key_process_protection": True,
            "self_ppl": True,
        })
    explicit = {str(k): v for k, v in (options or {}).items() if v is not None and str(k) != "preset"}
    merged.update(explicit)
    merged["preset"] = preset["id"]
    return merged