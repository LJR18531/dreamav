"""DreamAV 主动防御 AI 配置助手（原创）。

能力边界
--------
- 接入任意 OpenAI 兼容的 ``/chat/completions`` 服务（云端或本地推理均可），
  API Key 仅保存在本机配置文件中，接口状态/日志/错误信息均做脱敏，不回传明文；
- 用自然语言生成“行为规则/防护设置”的**待确认计划**：AI 只能输出受限动作
  （``add_rule`` / ``update_rule`` / ``delete_rule`` / ``toggle_rule`` /
  ``set_setting``），全部动作先在规则工作台副本上逐个校验并生成预览/静态体检，
  由用户确认后才通过 Guard 现有接口应用；
- 不允许 AI 修改自身接口地址/密钥，避免通过提示注入把上下文转发到其它端点；
- 所有 AI 配置的规则/设置都复用现有持久化、策略快照、审计事件与可逆/安全边界，
  不绕过既有处置链。
"""

from __future__ import annotations

import copy
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .rule_studio import (
    KNOWN_FIELDS,
    SEVERITY_ORDER,
    TEMPLATES,
    VALID_ACTIONS,
    VALID_OPS,
    BehaviorRuleStudio,
)

AI_SCHEMA = "dreamav.guard_ai/v1"
MAX_CHAT_CHARS = 4000
MAX_ACTIONS = 20
PLAN_TTL_S = 600.0
MAX_PENDING_PLANS = 20
MAX_HISTORY_SESSIONS = 20
MAX_HISTORY_MESSAGES = 12
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MIN_TIMEOUT_S = 5.0
MAX_TIMEOUT_S = 180.0
MAX_TOOL_ROUNDS_HARD = 8
MAX_TOOL_CALLS_PER_ROUND = 8
MAX_TOOL_CALLS_TOTAL = 24
MAX_TOOL_RESULT_CHARS = 6000
MAX_HTTP_RETRIES_HARD = 3
_RETRYABLE_HTTP_STATUS = frozenset((408, 409, 425, 429, 500, 502, 503, 504))

DEFAULT_AI_CONFIG: dict[str, Any] = {
    "enabled": False,
    "provider": "openai_compatible",
    "base_url": "https://api.openai.com/v1",
    "api_key": "",
    "model": "gpt-4o-mini",
    "temperature": 0.2,
    "max_tokens": 800,
    "timeout_s": 45.0,
    # 网络抖动 / 429 / 5xx 时的重试次数（指数退避，幂等重试同一请求）。
    "request_retries": 1,
    # 允许模型调用只读诊断工具（查规则详情、规则体检、修订历史、最近事件等）。
    # 工具不修改任何状态；所有规则/设置变更仍只能通过待确认计划并由用户手动确认。
    "tool_calling": True,
    "max_tool_rounds": 4,
    # 历史兼容字段：AI 可以自主决定/生成任意规则与设置修改，但任何落地都必须
    # 经过用户在预览计划后手动确认，不再支持自动应用。
    "allow_apply": False,
    "manual_confirm_required": True,
    "system_prompt": "",
    # 可选语音朗读（默认关闭）：默认从随程序内置的本地资源（webui/lvdou/）加载，
    # 离线可用；也允许填写 http/https 资源根地址。模型在浏览器 WebAssembly 中运行，
    # 不在 DreamAV 进程内常驻模型，也不向第三方接口发送对话内容。
    "tts_enabled": False,
    "tts_engine": "lvdou",
    "tts_asset_base_url": "",
    "tts_speed": 1.0,
    "tts_auto_read": True,
    "tts_max_chars": 600,
}

# 留空表示使用随 WebUI 一起分发的本地资源（webui/lvdou/）。
DEFAULT_TTS_ASSET_BASE_URL = ""
# 0.87.0 的旧默认值：加载旧配置时自动迁移为本地资源。
LEGACY_TTS_ASSET_BASE_URL = "https://di404.github.io/lvdou-tts/"
TTS_LOCAL_ASSET_FILES: tuple[str, ...] = (
    "lvdou.wasm", "models/lvdou.lvd", "g2p.wasm", "models/g2p.zg2u",
)
TTS_LOCAL_ASSET_EXPECTED_BYTES: dict[str, int] = {
    "lvdou.wasm": 16114,
    "models/lvdou.lvd": 89163,
    "g2p.wasm": 13067,
    "models/g2p.zg2u": 10318,
}
TTS_LOCAL_ASSET_DIR = (
    Path(__file__).resolve().parent.parent / "gui_web" / "webui" / "lvdou"
)
_LOCAL_TTS_STATUS_CACHE: dict[str, Any] | None = None


def local_tts_asset_status() -> dict[str, Any]:
    """检查随 WebUI 内置的本地绿豆 TTS 资源是否完整（只读、结果缓存）。"""
    global _LOCAL_TTS_STATUS_CACHE
    if _LOCAL_TTS_STATUS_CACHE is not None:
        return copy.deepcopy(_LOCAL_TTS_STATUS_CACHE)
    files: list[dict[str, Any]] = []
    missing: list[str] = []
    invalid: list[str] = []
    total = 0
    for rel in TTS_LOCAL_ASSET_FILES:
        path = TTS_LOCAL_ASSET_DIR / rel
        if not path.is_file():
            missing.append(rel)
            continue
        size = path.stat().st_size
        total += size
        expected = TTS_LOCAL_ASSET_EXPECTED_BYTES.get(rel)
        if expected is not None and size != expected:
            invalid.append(rel)
        files.append({"name": rel, "bytes": size})
    status = {
        "available": not missing and not invalid,
        "root": "lvdou/",
        "file_count": len(files),
        "expected_count": len(TTS_LOCAL_ASSET_FILES),
        "total_bytes": total,
        "files": files,
        "missing": missing,
        "invalid": invalid,
        "source": "https://di404.github.io/lvdou-tts/",
    }
    _LOCAL_TTS_STATUS_CACHE = status
    return copy.deepcopy(status)


TTS_ENGINES: list[dict[str, Any]] = [
    {
        "id": "lvdou",
        "label": "绿豆 TTS（lvdou-tts）",
        "homepage": "https://github.com/di404/lvdou-tts",
        "default_asset_base_url": DEFAULT_TTS_ASSET_BASE_URL,
        "local_asset_root": "lvdou/",
        "asset_files": list(TTS_LOCAL_ASSET_FILES),
        "note": "89 KB 中文语音合成模型，默认从随程序内置的本地资源目录加载，"
                "在浏览器 WebAssembly 中离线运行；资源地址留空即使用本地资源，"
                "也可填写 http:// 或 https:// 静态资源根地址。",
    },
]

PROVIDER_PRESETS: list[dict[str, str]] = [
    {
        "id": "openai_compatible",
        "label": "OpenAI 兼容",
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
        "hint": "适用于 OpenAI 及兼容 /v1/chat/completions 的服务",
    },
    {
        "id": "deepseek",
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "hint": "OpenAI 兼容协议",
    },
    {
        "id": "ollama",
        "label": "Ollama 本地",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen2.5:7b",
        "hint": "本机模型，API Key 可留空",
    },
    {
        "id": "custom",
        "label": "自定义兼容接口",
        "base_url": "",
        "model": "",
        "hint": "填写任意 OpenAI 兼容根地址",
    },
]

# 只读诊断工具：模型可在对话中按需调用，帮助它在生成规则/设置计划前获取精确现状。
# 工具只读且不暴露密钥，不提供任何写入、执行、网络或文件读取能力。
AI_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_guard_status",
            "description": "读取主动防御当前运行状态、计数和最近事件摘要。只读。",
            "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_rules",
            "description": "按关键词或文件夹筛选当前行为规则，返回 id、名称、模板、启停状态、动作与严重级别。只读。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "匹配规则 id、名称、模板、文件夹或描述的关键词"},
                    "folder": {"type": "string", "description": "限定文件夹（不区分大小写）"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 80},
                },
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_rule",
            "description": "读取指定行为规则的完整定义（表达式、参数、动作、信任项数量等）。只读。",
            "parameters": {
                "type": "object",
                "properties": {"rule_id": {"type": "string", "description": "已有规则 id"}},
                "required": ["rule_id"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lint_rules",
            "description": "运行行为规则静态体检，返回问题计数与告警发现（误报风险、过宽条件、冲突等）。只读。",
            "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_rule_history",
            "description": "读取最近的行为规则修订历史（操作、规则 id、时间，不含完整快照）。只读。",
            "parameters": {
                "type": "object",
                "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 30}},
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_rule_templates",
            "description": "列出可用的行为规则模板、参数结构与允许的动作。只读。",
            "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_recent_events",
            "description": "读取主动防御最近事件，可按关键词过滤，用于解释告警、排查误报或确认规则效果。只读。",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 20},
                    "query": {"type": "string", "description": "匹配事件动作、路径、级别、详情或 verdict 的关键词"},
                },
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_setting_schema",
            "description": "读取可调整的防护设置当前值、类型、可选值或数值范围。只读。",
            "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "validate_rule_draft",
            "description": "在隔离副本上校验一条待提交的规则草稿（字段与 add_rule 的 rule 相同）：检查模板/表达式/动作/测试用例是否合法并给出静态体检提示，不修改任何规则或统计。",
            "parameters": {
                "type": "object",
                "properties": {
                    "rule": {"type": "object", "description": "待验证的规则草稿对象"},
                    "replace_rule_id": {
                        "type": "string",
                        "description": "可选；按更新已有规则校验时填目标规则 id，留空按新增规则校验",
                    },
                },
                "required": ["rule"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_rule_tests",
            "description": "只读运行已保存规则的自测用例，返回通过/失败统计与失败用例详情；可指定 rule_id，留空运行全部有测试用例的规则。",
            "parameters": {
                "type": "object",
                "properties": {
                    "rule_id": {"type": "string", "description": "可选；只运行指定规则的自测用例"},
                },
                "additionalProperties": False,
            },
        },
    },
]
AI_TOOL_NAMES = tuple(item["function"]["name"] for item in AI_TOOL_DEFINITIONS)

# AI 可配置的 Guard 运行时设置白名单（只暴露可在运行中安全热更新的字段）。
AI_SETTING_SPECS: list[dict[str, Any]] = [
    {
        "key": "mode", "label": "防护模式", "type": "select",
        "choices": ["monitor", "protect"], "description": "monitor 只告警；protect 允许执行处置动作",
    },
    {
        "key": "ask", "label": "询问确认", "type": "bool",
        "description": "命中高危规则时是否先询问用户",
    },
    {
        "key": "hardening", "label": "注册表加固", "type": "select",
        "choices": ["off", "alert", "restore"], "description": "off 关闭；alert 只告警；restore 自动回滚",
    },
    {
        "key": "behavior_rules", "label": "行为规则", "type": "bool",
        "description": "启用父子链/行为规则匹配",
    },
    {
        "key": "behavior_action", "label": "行为规则动作", "type": "select",
        "choices": ["alert", "suspend", "terminate"],
        "description": "alert 只告警；suspend/terminate 仅在 protect 模式生效",
    },
    {
        "key": "scenario_action", "label": "多阶段场景动作", "type": "select",
        "choices": ["alert", "suspend", "terminate"],
        "description": "alert 只告警；suspend/terminate 仅在 protect 模式生效",
    },
    {
        "key": "adaptive_defense", "label": "自适应防御", "type": "bool",
        "description": "按对象累计风险积分并分级升级",
    },
    {
        "key": "adaptive_action", "label": "自适应处置动作", "type": "select",
        "choices": ["alert", "suspend", "terminate"],
        "description": "alert 只告警；suspend/terminate 仅在 protect 模式生效",
    },
    {
        "key": "adaptive_threshold", "label": "自适应阈值", "type": "number",
        "min": 40.0, "max": 120.0, "step": 1.0,
        "description": "风险积分达到该值触发 contain 级别",
    },
    {
        "key": "adaptive_half_life_s", "label": "风险半衰期（秒）", "type": "number",
        "min": 15.0, "max": 3600.0, "step": 15.0,
        "description": "风险积分按时间衰减的半衰期",
    },
    {
        "key": "adaptive_recovery_quiet_s", "label": "恢复静默期（秒）", "type": "number",
        "min": 5.0, "max": 600.0, "step": 5.0,
        "description": "无新信号达到该时长后允许降级/释放",
    },
    {
        "key": "adaptive_cooldown_s", "label": "自适应冷却（秒）", "type": "number",
        "min": 30.0, "max": 3600.0, "step": 30.0,
        "description": "同一对象重复升级之间的最小冷却时间",
    },
    {
        "key": "smart_hidden", "label": "隐藏窗口智能判断", "type": "bool",
        "description": "综合父进程/命令行/签名评分，降低隐藏 PowerShell 误报",
    },
    {
        "key": "sensitive_action", "label": "敏感动作拦截", "type": "select",
        "choices": ["alert", "block"],
        "description": "alert 只告警；block 仅在 protect 模式终止调用进程",
    },
]

_SETTING_SPEC_MAP: dict[str, dict[str, Any]] = {item["key"]: item for item in AI_SETTING_SPECS}

ALLOWED_ACTION_TYPES = ("add_rule", "update_rule", "delete_rule", "toggle_rule", "set_setting")
_ACTION_ALIASES = {
    "add": "add_rule", "create_rule": "add_rule", "rule_add": "add_rule",
    "update": "update_rule", "edit_rule": "update_rule", "rule_update": "update_rule",
    "delete": "delete_rule", "remove_rule": "delete_rule", "rule_delete": "delete_rule",
    "toggle_rule": "toggle_rule", "set_enabled": "toggle_rule", "rule_toggle": "toggle_rule",
    "set_setting": "set_setting", "update_setting": "set_setting", "setting": "set_setting",
}

_JSON_FENCE_RE = re.compile(r"^```(?:json|JSON)?\s*|\s*```$")
_REDACT_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{6,}")


class AiRequestError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _scrub_secret(text: Any, secret: str = "") -> str:
    out = str(text or "")
    if secret and len(secret) >= 4:
        out = out.replace(secret, "***")
    out = _REDACT_RE.sub(r"\1***", out)
    return out


def _bool_value(value: Any, name: str = "value") -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value in (0, 1):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "on", "enable", "enabled"):
        return True
    if text in ("false", "0", "no", "off", "disable", "disabled", ""):
        return False
    raise ValueError(f"{name} 必须是布尔值")


def _bounded_float(value: Any, name: str, low: float, high: float) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} 必须是数字")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} 必须是数字") from None
    if not math.isfinite(number):
        raise ValueError(f"{name} 必须是有限数字")
    if number < low or number > high:
        raise ValueError(f"{name} 必须在 {low:g} 到 {high:g} 之间")
    return number


def _bounded_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} 必须是整数")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} 必须是整数") from None
    if isinstance(value, float) and not value.is_integer():
        raise ValueError(f"{name} 必须是整数")
    if number < low or number > high:
        raise ValueError(f"{name} 必须在 {low} 到 {high} 之间")
    return number


def normalize_setting_value(key: str, value: Any) -> Any:
    """按白名单校验收斂一个设置值，非法输入抛 ValueError。"""
    spec = _SETTING_SPEC_MAP.get(str(key or "").strip())
    if spec is None:
        raise ValueError(f"不支持通过 AI 修改的设置项: {key}")
    kind = spec["type"]
    if kind == "bool":
        return _bool_value(value, spec["key"])
    if kind == "select":
        text = str(value or "").strip().lower()
        if text not in spec["choices"]:
            raise ValueError(f"设置 {key} 只能是: {', '.join(spec['choices'])}")
        return text
    if kind == "number":
        number = _bounded_float(value, spec["key"], float(spec["min"]), float(spec["max"]))
        if "step" in spec and float(spec["step"]).is_integer():
            return int(round(number)) if float(number).is_integer() else round(number, 3)
        return round(number, 3)
    raise ValueError(f"未知设置类型: {kind}")


def normalize_settings_changes(changes: Any) -> dict[str, Any]:
    if not isinstance(changes, dict) or not changes:
        raise ValueError("设置变更必须是非空对象")
    out: dict[str, Any] = {}
    for raw_key, raw_value in changes.items():
        key = str(raw_key or "").strip()
        out[key] = normalize_setting_value(key, raw_value)
    return out


def settings_schema() -> list[dict[str, Any]]:
    return copy.deepcopy(AI_SETTING_SPECS)


def _validate_base_url(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("base_url 不能为空")
    if len(text) > 500:
        raise ValueError("base_url 过长")
    try:
        parsed = urllib.parse.urlparse(text)
        port_ok = parsed.port  # 触发非法端口校验
        _ = port_ok
    except ValueError:
        raise ValueError("base_url 格式无效") from None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("base_url 必须是 http:// 或 https:// 开头的有效地址")
    if parsed.username or parsed.password:
        raise ValueError("base_url 不允许包含账号或密码")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url 不允许包含查询参数或片段")
    return text.rstrip("/")


def _api_root(base_url: str) -> str:
    root = str(base_url or "").strip().rstrip("/")
    if root.endswith("/chat/completions"):
        return root[: -len("/chat/completions")]
    parsed = urllib.parse.urlparse(root)
    if (parsed.path or "/") in ("", "/"):
        return root + "/v1"
    return root


def _chat_url(base_url: str) -> str:
    root = str(base_url or "").strip().rstrip("/")
    if root.endswith("/chat/completions"):
        return root
    return _api_root(root) + "/chat/completions"


def _models_url(base_url: str) -> str:
    return _api_root(base_url) + "/models"


def _validate_tts_asset_base_url(raw: Any) -> str:
    """校验绿豆 TTS 静态资源根地址；空串表示使用内置本地资源。

    非空时仅允许 http/https 地址，禁止内嵌凭据、空白或控制字符。
    """
    text = str(raw or "").strip()
    if not text:
        return ""
    if len(text) > 500:
        raise ValueError("TTS 资源地址过长（最多 500 字符）")
    if any(ch.isspace() for ch in text) or any(ord(ch) < 32 for ch in text):
        raise ValueError("TTS 资源地址不能包含空白或控制字符")
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("TTS 资源地址必须是 http:// 或 https:// 地址，留空使用内置本地资源")
    if parsed.username or parsed.password:
        raise ValueError("TTS 资源地址不能内嵌用户名或密码")
    return text if text.endswith("/") else text + "/"


def _clamp_loaded_config(raw: dict[str, Any]) -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_AI_CONFIG)
    if not isinstance(raw, dict):
        return cfg
    if "enabled" in raw:
        try:
            cfg["enabled"] = _bool_value(raw.get("enabled"), "enabled")
        except ValueError:
            pass
    # 强制手动确认：无论旧配置如何，自动应用开关始终视为关闭。
    cfg["allow_apply"] = False
    cfg["manual_confirm_required"] = True
    provider = str(raw.get("provider") or cfg["provider"]).strip()[:40]
    if provider:
        cfg["provider"] = provider
    base_url = str(raw.get("base_url") or "").strip()
    if base_url:
        try:
            cfg["base_url"] = _validate_base_url(base_url)
        except ValueError:
            pass
    if isinstance(raw.get("api_key"), str):
        cfg["api_key"] = raw["api_key"].strip()[:1000]
    if isinstance(raw.get("model"), str):
        cfg["model"] = raw["model"].strip()[:120]
    for key, low, high in (("temperature", 0.0, 2.0), ("timeout_s", MIN_TIMEOUT_S, MAX_TIMEOUT_S)):
        if key in raw:
            try:
                cfg[key] = _bounded_float(raw[key], key, low, high)
            except ValueError:
                pass
    if "max_tokens" in raw:
        try:
            cfg["max_tokens"] = _bounded_int(raw["max_tokens"], "max_tokens", 64, 4096)
        except ValueError:
            pass
    if "tool_calling" in raw:
        try:
            cfg["tool_calling"] = _bool_value(raw.get("tool_calling"), "tool_calling")
        except ValueError:
            pass
    if "max_tool_rounds" in raw:
        try:
            cfg["max_tool_rounds"] = _bounded_int(
                raw["max_tool_rounds"], "max_tool_rounds", 0, MAX_TOOL_ROUNDS_HARD)
        except ValueError:
            pass
    if "request_retries" in raw:
        try:
            cfg["request_retries"] = _bounded_int(
                raw["request_retries"], "request_retries", 0, MAX_HTTP_RETRIES_HARD)
        except ValueError:
            pass
    if isinstance(raw.get("system_prompt"), str):
        cfg["system_prompt"] = raw["system_prompt"][:2000]
    for key in ("tts_enabled", "tts_auto_read"):
        if key in raw:
            try:
                cfg[key] = _bool_value(raw.get(key), key)
            except ValueError:
                pass
    tts_engine = str(raw.get("tts_engine") or cfg["tts_engine"]).strip()[:40]
    if any(item["id"] == tts_engine for item in TTS_ENGINES):
        cfg["tts_engine"] = tts_engine
    if "tts_asset_base_url" in raw:
        try:
            normalized = _validate_tts_asset_base_url(raw.get("tts_asset_base_url"))
        except ValueError:
            pass
        else:
            # 0.87.0 曾把官方 Pages 地址作为默认值保存；升级到内置本地资源后
            # 自动迁移旧默认值，避免老配置继续联网加载。
            if normalized.rstrip("/") == LEGACY_TTS_ASSET_BASE_URL.rstrip("/"):
                cfg["tts_asset_base_url"] = ""
            else:
                cfg["tts_asset_base_url"] = normalized
    if "tts_speed" in raw:
        try:
            cfg["tts_speed"] = round(
                _bounded_float(raw["tts_speed"], "tts_speed", 0.6, 1.6), 2)
        except ValueError:
            pass
    if "tts_max_chars" in raw:
        try:
            cfg["tts_max_chars"] = _bounded_int(
                raw["tts_max_chars"], "tts_max_chars", 80, 2000)
        except ValueError:
            pass
    return cfg


def _apply_config_patch(existing: dict[str, Any], patch: Any) -> dict[str, Any]:
    if not isinstance(patch, dict):
        raise ValueError("配置必须是对象")
    allowed_keys = set(DEFAULT_AI_CONFIG) | {
        "schema", "clear_api_key", "api_key_set", "api_key_hint", "chat_url", "models_url",
    }
    unknown = sorted(key for key in patch if key not in allowed_keys)
    if unknown:
        raise ValueError(f"不支持的配置项: {', '.join(unknown)}")
    cfg = copy.deepcopy(existing)
    if "clear_api_key" in patch:
        if _bool_value(patch.get("clear_api_key"), "clear_api_key"):
            cfg["api_key"] = ""
    if "api_key" in patch:
        raw_key = patch.get("api_key")
        if raw_key is None:
            pass
        elif not isinstance(raw_key, str):
            raise ValueError("api_key 必须是字符串")
        else:
            key_text = raw_key.strip()
            # 空串/占位符表示保留现有密钥，避免 UI 回显时误覆盖。
            if key_text and not key_text.startswith(("•", "…", "***")):
                cfg["api_key"] = key_text[:1000]
    if "enabled" in patch:
        cfg["enabled"] = _bool_value(patch["enabled"], "enabled")
    if "allow_apply" in patch:
        _bool_value(patch["allow_apply"], "allow_apply")
        # 强制人工确认：任何自动应用请求都不会被接受。
        cfg["allow_apply"] = False
        cfg["manual_confirm_required"] = True
    if "manual_confirm_required" in patch:
        if not _bool_value(patch["manual_confirm_required"], "manual_confirm_required"):
            raise ValueError("AI 规则/设置修改必须保留人工确认，不能关闭")
        cfg["manual_confirm_required"] = True
        cfg["allow_apply"] = False
    if "provider" in patch:
        provider = str(patch["provider"] or "").strip()[:40]
        if not provider:
            raise ValueError("provider 不能为空")
        cfg["provider"] = provider
    if "base_url" in patch:
        cfg["base_url"] = _validate_base_url(patch["base_url"])
    if "model" in patch:
        model = patch["model"]
        if not isinstance(model, str):
            raise ValueError("model 必须是字符串")
        cfg["model"] = model.strip()[:120]
    if "temperature" in patch:
        cfg["temperature"] = round(_bounded_float(patch["temperature"], "temperature", 0.0, 2.0), 3)
    if "max_tokens" in patch:
        cfg["max_tokens"] = _bounded_int(patch["max_tokens"], "max_tokens", 64, 4096)
    if "timeout_s" in patch:
        cfg["timeout_s"] = round(
            _bounded_float(patch["timeout_s"], "timeout_s", MIN_TIMEOUT_S, MAX_TIMEOUT_S), 1)
    if "tool_calling" in patch:
        cfg["tool_calling"] = _bool_value(patch["tool_calling"], "tool_calling")
    if "max_tool_rounds" in patch:
        cfg["max_tool_rounds"] = _bounded_int(
            patch["max_tool_rounds"], "max_tool_rounds", 0, MAX_TOOL_ROUNDS_HARD)
    if "request_retries" in patch:
        cfg["request_retries"] = _bounded_int(
            patch["request_retries"], "request_retries", 0, MAX_HTTP_RETRIES_HARD)
    if "system_prompt" in patch:
        prompt = patch["system_prompt"]
        if not isinstance(prompt, str):
            raise ValueError("system_prompt 必须是字符串")
        cfg["system_prompt"] = prompt[:2000]
    if "tts_enabled" in patch:
        cfg["tts_enabled"] = _bool_value(patch["tts_enabled"], "tts_enabled")
    if "tts_auto_read" in patch:
        cfg["tts_auto_read"] = _bool_value(patch["tts_auto_read"], "tts_auto_read")
    if "tts_engine" in patch:
        engine = str(patch["tts_engine"] or "").strip()[:40]
        if not any(item["id"] == engine for item in TTS_ENGINES):
            raise ValueError("不支持的 TTS 引擎")
        cfg["tts_engine"] = engine
    if "tts_asset_base_url" in patch:
        cfg["tts_asset_base_url"] = _validate_tts_asset_base_url(
            patch["tts_asset_base_url"])
    if "tts_speed" in patch:
        cfg["tts_speed"] = round(
            _bounded_float(patch["tts_speed"], "tts_speed", 0.6, 1.6), 2)
    if "tts_max_chars" in patch:
        cfg["tts_max_chars"] = _bounded_int(
            patch["tts_max_chars"], "tts_max_chars", 80, 2000)
    if cfg["enabled"]:
        if not cfg["base_url"]:
            raise ValueError("启用 AI 前必须填写 base_url")
        if not cfg["model"]:
            raise ValueError("启用 AI 前必须填写模型名称")
    return cfg


def mask_ai_config(cfg: dict[str, Any] | None) -> dict[str, Any]:
    raw = cfg if isinstance(cfg, dict) else {}
    out = {key: copy.deepcopy(raw.get(key, DEFAULT_AI_CONFIG.get(key)))
           for key in DEFAULT_AI_CONFIG if key != "api_key"}
    key = str(raw.get("api_key") or "")
    out["api_key_set"] = bool(key)
    if not key:
        out["api_key_hint"] = ""
    elif len(key) >= 8:
        out["api_key_hint"] = "••••" + key[-4:]
    else:
        out["api_key_hint"] = "已设置"
    out["chat_url"] = _chat_url(out.get("base_url") or "")
    out["models_url"] = _models_url(out.get("base_url") or "")
    return out


class AiConfigStore:
    """AI 配置的本地 JSON 持久化（原子写入，读取时做宽松校验）。"""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path else None
        self.load_error = ""
        self._lock = threading.RLock()
        self._config = copy.deepcopy(DEFAULT_AI_CONFIG)
        self.reload()

    def reload(self) -> dict[str, Any]:
        with self._lock:
            self._config = copy.deepcopy(DEFAULT_AI_CONFIG)
            self.load_error = ""
            if self.path is not None:
                try:
                    if self.path.exists():
                        raw = json.loads(self.path.read_text(encoding="utf-8"))
                        if not isinstance(raw, dict):
                            raise ValueError("配置文件不是 JSON 对象")
                        self._config = _clamp_loaded_config(raw)
                except Exception as exc:  # noqa: BLE001 - 损坏配置回退默认值并报告
                    self.load_error = f"{type(exc).__name__}: {exc}"
            return copy.deepcopy(self._config)

    @property
    def config(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._config)

    def save(self, cfg: dict[str, Any]) -> None:
        clean = copy.deepcopy(cfg)
        with self._lock:
            self._config = clean
            if self.path is None:
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".tmp")
            payload = {"schema": AI_SCHEMA, **clean}
            data = json.dumps(payload, ensure_ascii=False, indent=2)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(data)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            self.load_error = ""

    def status(self) -> dict[str, Any]:
        with self._lock:
            cfg = copy.deepcopy(self._config)
            saved = bool(self.path is not None and self.path.exists())
        masked = mask_ai_config(cfg)
        return {
            "config": masked,
            "configured": bool(cfg.get("base_url") and cfg.get("model")),
            "saved": saved,
            "api_key_set": bool(cfg.get("api_key")),
            "load_error": self.load_error,
            "path": str(self.path) if self.path else "",
        }


def _urllib_transport(method: str, url: str, headers: dict[str, str],
                      body: bytes | None, timeout: float) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    handlers = [urllib.request.ProxyHandler({})] if host in ("127.0.0.1", "localhost", "::1") else []
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(request, timeout=timeout) as response:
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise RuntimeError("AI 响应超过大小上限")
            return int(getattr(response, "status", 200) or 200), data
    except urllib.error.HTTPError as exc:
        try:
            data = exc.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        except Exception:  # noqa: BLE001
            data = b""
        return int(exc.code), data


def _compact_json(value: Any, limit: int) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except Exception:  # noqa: BLE001
        text = str(value)
    if len(text) > limit:
        return text[: max(0, limit - 1)] + "…"
    return text


class GuardAiAssistant:
    """AI 配置助手：OpenAI 兼容接入 + 规则/设置计划校验与应用。"""

    def __init__(
        self,
        config_path: str | os.PathLike[str] | None = None,
        *,
        rule_studio: BehaviorRuleStudio | None = None,
        settings_provider: Callable[[], dict[str, Any]] | None = None,
        settings_applier: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        context_provider: Callable[[], dict[str, Any]] | None = None,
        events_provider: Callable[[int], list[dict[str, Any]]] | None = None,
        on_change: Callable[[], None] | None = None,
        transport: Callable[..., tuple[int, bytes]] | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._store = AiConfigStore(config_path)
        self._config = self._store.config
        self._rule_studio = rule_studio
        self._settings_provider = settings_provider
        self._settings_applier = settings_applier
        self._context_provider = context_provider
        self._events_provider = events_provider
        self._on_change = on_change
        self._transport = transport or _urllib_transport
        self._clock = clock or time.time
        self._sleep = sleep or time.sleep
        self._lock = threading.RLock()
        self._history: dict[str, list[dict[str, str]]] = {}
        self._plans: dict[str, dict[str, Any]] = {}
        self._stats: dict[str, Any] = {
            "config_updates": 0, "chats": 0, "errors": 0, "plans": 0,
            "applied": 0, "rejected": 0, "last_error": "",
            "last_latency_ms": 0.0, "last_plan_id": "", "last_test": {},
            "tool_calls": 0, "tool_errors": 0, "tool_rounds": 0, "last_tools": [],
            "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
            "last_usage": {}, "http_retries": 0, "retry_successes": 0,
        }

    # ------------------------------------------------------------ 配置与状态
    @property
    def enabled(self) -> bool:
        with self._lock:
            return bool(self._config.get("enabled") and self._config.get("base_url")
                        and self._config.get("model"))

    def flush(self) -> dict[str, Any]:
        with self._lock:
            try:
                self._store.save(self._config)
                return {"ok": True}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _status_locked(self) -> dict[str, Any]:
        self._purge_plans_locked()
        masked = mask_ai_config(self._config)
        tts_assets = local_tts_asset_status()
        tts_engines = copy.deepcopy(TTS_ENGINES)
        for engine in tts_engines:
            if isinstance(engine, dict):
                engine["local_assets"] = copy.deepcopy(tts_assets)
        return {
            "ok": True,
            "enabled": bool(self._config.get("enabled")),
            "configured": bool(self._config.get("base_url") and self._config.get("model")),
            "saved": bool(self._store.path is not None and Path(self._store.path).exists()),
            "ready": bool(self._config.get("enabled") and self._config.get("base_url")
                          and self._config.get("model")),
            "config": masked,
            "providers": copy.deepcopy(PROVIDER_PRESETS),
            "tts_engines": tts_engines,
            "tts_assets": tts_assets,
            "settings_schema": copy.deepcopy(AI_SETTING_SPECS),
            "actions": list(ALLOWED_ACTION_TYPES),
            "tool_calling": bool(self._config.get("tool_calling", True)),
            "tools": list(AI_TOOL_NAMES),
            "rule_templates": len(TEMPLATES),
            "stats": copy.deepcopy(self._stats),
            "pending_plans": sum(1 for p in self._plans.values() if p.get("status") == "pending"),
            "sessions": len(self._history),
            "rule_studio_ready": self._rule_studio is not None,
            "settings_ready": self._settings_provider is not None and self._settings_applier is not None,
            "load_error": self._store.load_error,
            "storage": str(self._store.path) if self._store.path else "",
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_locked()

    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            try:
                cfg = _apply_config_patch(self._config, patch if patch is not None else {})
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
            try:
                self._store.save(cfg)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"保存 AI 配置失败: {type(exc).__name__}: {exc}"}
            self._config = cfg
            self._stats["config_updates"] += 1
            return self._status_locked()

    # ------------------------------------------------------------ HTTP 访问
    def _request_json(self, method: str, url: str, payload: Any, cfg: dict[str, Any]) -> Any:
        key = str(cfg.get("api_key") or "")
        headers = {"Accept": "application/json", "User-Agent": "DreamAV-AI/1.0"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        timeout = float(cfg.get("timeout_s") or 45.0)
        try:
            retries = max(0, min(MAX_HTTP_RETRIES_HARD, int(cfg.get("request_retries", 1))))
        except (TypeError, ValueError):
            retries = 1
        attempt = 0
        while True:
            try:
                status, raw = self._transport(method, url, headers, body, timeout)
            except Exception as exc:  # noqa: BLE001 - 网络/超时统一转成可读错误
                if attempt < retries:
                    attempt += 1
                    with self._lock:
                        self._stats["http_retries"] += 1
                    self._sleep(min(2.0, 0.4 * attempt))
                    continue
                raise AiRequestError(
                    _scrub_secret(f"无法连接 AI 服务：{type(exc).__name__}: {exc}", key)) from None
            text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
            data: Any = None
            if text.strip():
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    data = None
            if status < 200 or status >= 300:
                message = ""
                if isinstance(data, dict):
                    err = data.get("error")
                    if isinstance(err, dict):
                        message = str(err.get("message") or err.get("msg") or err.get("type") or "")
                    elif isinstance(err, str):
                        message = err
                    if not message:
                        message = str(data.get("message") or data.get("detail") or data.get("msg") or "")
                if not message:
                    message = text.strip()[:300] or f"HTTP {status}"
                if status in _RETRYABLE_HTTP_STATUS and attempt < retries:
                    attempt += 1
                    with self._lock:
                        self._stats["http_retries"] += 1
                    self._sleep(min(2.0, 0.4 * attempt))
                    continue
                raise AiRequestError(
                    _scrub_secret(f"AI 服务返回 HTTP {status}：{message[:300]}", key), status=status)
            if text.strip() and data is None:
                raise AiRequestError("AI 服务返回内容不是合法 JSON", status=status)
            if attempt > 0:
                with self._lock:
                    self._stats["retry_successes"] += 1
            return data if data is not None else {}

    def _fetch_models(self, cfg: dict[str, Any]) -> list[str]:
        data = self._request_json("GET", _models_url(cfg["base_url"]), None, cfg)
        rows = data.get("data") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            return []
        models: list[str] = []
        for item in rows:
            model_id = item.get("id") if isinstance(item, dict) else item
            if isinstance(model_id, str) and model_id.strip() and model_id.strip() not in models:
                models.append(model_id.strip())
            if len(models) >= 60:
                break
        return models

    @staticmethod
    def _chat_message_parts(data: Any) -> tuple[str, list[dict[str, Any]]]:
        if not isinstance(data, dict):
            raise AiRequestError("AI 响应格式无效")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise AiRequestError("AI 响应缺少 choices")
        first = choices[0]
        message = first.get("message") if isinstance(first.get("message"), dict) else {}
        content = message.get("content") if message else first.get("text")
        if isinstance(content, list):
            parts: list[str] = []
            for block in content:
                if isinstance(block, str):
                    parts.append(block)
                elif isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
            content = "".join(parts)
        if content is None:
            content = ""
        calls: list[dict[str, Any]] = []
        raw_calls = message.get("tool_calls") if isinstance(message, dict) else None
        if isinstance(raw_calls, list):
            for idx, item in enumerate(raw_calls):
                if not isinstance(item, dict):
                    continue
                fn = item.get("function") if isinstance(item.get("function"), dict) else {}
                name = str(fn.get("name") or item.get("name") or "").strip()
                if not name:
                    continue
                calls.append({
                    "id": str(item.get("id") or f"call_{idx}"),
                    "name": name[:80],
                    "arguments": fn.get("arguments", item.get("arguments", {})),
                })
        if not calls and isinstance(message, dict):
            legacy = message.get("function_call")
            if isinstance(legacy, dict):
                legacy_name = str(legacy.get("name") or "").strip()
                if legacy_name:
                    calls.append({
                        "id": "call_legacy_0",
                        "name": legacy_name[:80],
                        "arguments": legacy.get("arguments", {}),
                    })
        return str(content), calls

    @staticmethod
    def _extract_chat_content(data: Any) -> str:
        content, _calls = GuardAiAssistant._chat_message_parts(data)
        return content

    @staticmethod
    def _extract_usage(data: Any) -> dict[str, int]:
        """从 OpenAI 兼容响应中提取 token 用量；旧服务未返回 usage 时全为 0。"""
        out = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        if not isinstance(data, dict):
            return out
        usage = data.get("usage")
        if not isinstance(usage, dict):
            return out

        def to_int(value: Any) -> int:
            if isinstance(value, bool):
                return 0
            try:
                return max(0, int(value))
            except (TypeError, ValueError):
                return 0

        prompt = to_int(usage.get("prompt_tokens", usage.get("input_tokens", 0)))
        completion = to_int(usage.get("completion_tokens", usage.get("output_tokens", 0)))
        total = to_int(usage.get("total_tokens", 0))
        if total <= 0:
            total = prompt + completion
        out["prompt_tokens"] = prompt
        out["completion_tokens"] = completion
        out["total_tokens"] = total
        return out

    @staticmethod
    def _compact_rule(raw_rule: dict[str, Any]) -> dict[str, Any]:
        """压缩规则详情供模型阅读：trust 只留前 8 条，超长时折叠 expression/tests/params。"""
        rule = copy.deepcopy(raw_rule)
        trust = rule.get("trust")
        if isinstance(trust, list):
            rule["trust_count"] = len(trust)
            rule["trust"] = trust[:8]
        if len(json.dumps(rule, ensure_ascii=False, separators=(",", ":"))) > 4800:
            for key in ("expression", "tests", "params"):
                if key in rule:
                    rule[key] = {"_compact": _compact_json(rule[key], 1000)}
        return rule

    @staticmethod
    def _compact_test_run(raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            return {"ok": False, "error": "规则自测返回格式无效"}
        if not raw.get("ok"):
            return {"ok": False, "error": str(raw.get("error") or "规则自测失败")[:300]}
        rows = raw.get("rule_results")
        rows = rows if isinstance(rows, list) else []
        out_rows: list[dict[str, Any]] = []
        truncated = len(rows) > 12
        for row in rows[:12]:
            if not isinstance(row, dict):
                continue
            failures = row.get("failures") if isinstance(row.get("failures"), list) else []
            if len(failures) > 8:
                truncated = True
            out_failures = []
            for item in failures[:8]:
                if not isinstance(item, dict):
                    continue
                out_failures.append({
                    key: item.get(key)
                    for key in ("test_id", "test_name", "expected_match",
                                "actual_matched", "note", "error")
                    if key in item
                })
            out_rows.append({
                "rule_id": row.get("rule_id"), "rule_name": row.get("rule_name"),
                "enabled": bool(row.get("enabled", True)),
                "total": int(row.get("total") or 0),
                "passed": int(row.get("passed") or 0),
                "failed": int(row.get("failed") or 0),
                "failures": out_failures,
            })
        return {
            "ok": True,
            "all_passed": bool(raw.get("all_passed")),
            "rules_checked": int(raw.get("rules_checked") or 0),
            "rules_with_tests": int(raw.get("rules_with_tests") or 0),
            "total": int(raw.get("total") or 0),
            "passed": int(raw.get("passed") or 0),
            "failed": int(raw.get("failed") or 0),
            "rule_results": out_rows,
            "truncated": truncated,
        }

    @staticmethod
    def _preview_rule_test_summary(studio: BehaviorRuleStudio, rule_id: str) -> dict[str, Any]:
        """在隔离预览工作台里运行目标规则的自测用例，返回精简摘要。"""
        try:
            run = studio.run_rule_tests(rule_id)
        except Exception:  # noqa: BLE001
            return {}
        if not isinstance(run, dict) or not run.get("ok"):
            return {}
        total = int(run.get("total") or 0)
        if total <= 0:
            return {}
        rows = run.get("rule_results") or []
        first = rows[0] if rows and isinstance(rows[0], dict) else {}
        return {
            "total": total,
            "passed": int(run.get("passed") or 0),
            "failed": int(run.get("failed") or 0),
            "all_passed": bool(run.get("all_passed")),
            "failures": [
                {k: item.get(k) for k in ("test_id", "test_name", "expected_match",
                                          "actual_matched", "note", "error") if k in item}
                for item in (first.get("failures") or [])[:5] if isinstance(item, dict)
            ],
        }

    def _chat_completion_data(self, cfg: dict[str, Any], messages: list[dict[str, Any]], *,
                              max_tokens: int | None = None, temperature: float | None = None,
                              tools: list[dict[str, Any]] | None = None) -> Any:
        payload: dict[str, Any] = {
            "model": cfg["model"],
            "messages": messages,
            "temperature": float(cfg.get("temperature", 0.2) if temperature is None else temperature),
            "max_tokens": int(cfg.get("max_tokens", 800) if max_tokens is None else max_tokens),
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        return self._request_json("POST", _chat_url(cfg["base_url"]), payload, cfg)

    def _chat_completion(self, cfg: dict[str, Any], messages: list[dict[str, str]], *,
                         max_tokens: int | None = None, temperature: float | None = None) -> str:
        data = self._chat_completion_data(
            cfg, messages, max_tokens=max_tokens, temperature=temperature)
        return self._extract_chat_content(data)

    # ------------------------------------------------------------ 只读诊断工具
    def _setting_rows(self) -> list[dict[str, Any]]:
        settings_values: dict[str, Any] = {}
        if self._settings_provider is not None:
            try:
                raw = self._settings_provider() or {}
                if isinstance(raw, dict):
                    settings_values = dict(raw)
            except Exception:  # noqa: BLE001 - 上下文读取失败不应阻断对话
                settings_values = {}
        rows = []
        for spec in AI_SETTING_SPECS:
            item: dict[str, Any] = {
                "key": spec["key"], "label": spec["label"], "type": spec["type"],
                "current": settings_values.get(spec["key"]),
                "description": spec.get("description", ""),
            }
            if spec.get("choices"):
                item["choices"] = list(spec["choices"])
            if spec["type"] == "number":
                item["min"] = spec["min"]
                item["max"] = spec["max"]
            rows.append(item)
        return rows

    @staticmethod
    def _tool_limit(args: dict[str, Any], key: str, default: int, low: int, high: int) -> int:
        raw = args.get(key, default)
        if isinstance(raw, bool):
            raise ValueError(f"参数 {key} 必须是整数")
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise ValueError(f"参数 {key} 必须是整数") from None
        return max(low, min(high, value))

    @staticmethod
    def _tool_text(args: dict[str, Any], key: str, max_len: int = 120) -> str:
        raw = args.get(key, "")
        if raw is None:
            return ""
        return str(raw).strip()[:max_len]

    def _context_snapshot(self) -> dict[str, Any]:
        if self._context_provider is None:
            return {}
        try:
            raw = self._context_provider() or {}
            return dict(raw) if isinstance(raw, dict) else {}
        except Exception:  # noqa: BLE001
            return {}

    def _execute_ai_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        """执行一个只读诊断工具；任何异常都转成结构化错误给模型，不抛出到对话层。"""
        tool = str(name or "").strip()
        if tool not in AI_TOOL_NAMES:
            return {"ok": False, "error": f"未知工具或不支持的工具: {tool or '空'}"}
        if arguments is None:
            args: Any = {}
        elif isinstance(arguments, str):
            text = arguments.strip()
            if not text:
                args = {}
            else:
                if len(text) > 4000:
                    return {"ok": False, "error": "工具参数过长"}
                try:
                    args = json.loads(text)
                except json.JSONDecodeError:
                    return {"ok": False, "error": "工具参数不是合法 JSON"}
        else:
            args = arguments
        if not isinstance(args, dict):
            return {"ok": False, "error": "工具参数必须是 JSON 对象"}
        try:
            if tool == "get_guard_status":
                result: Any = {"guard": self._context_snapshot(), "settings": self._setting_rows()}
            elif tool == "get_setting_schema":
                result = {"settings": self._setting_rows()}
            elif tool == "list_rule_templates":
                result = {"templates": [
                    {
                        "id": tid, "name": tpl.name, "schema": dict(tpl.schema),
                        "allowed_actions": list(tpl.allowed_actions),
                        "default_actions": list(tpl.default_actions),
                    }
                    for tid, tpl in TEMPLATES.items()
                ]}
            elif tool == "list_rules":
                if self._rule_studio is None:
                    raise ValueError("主动防御规则工作台未就绪")
                query = self._tool_text(args, "query", 120).casefold()
                folder = self._tool_text(args, "folder", 120).casefold()
                limit = self._tool_limit(args, "limit", 40, 1, 80)
                matched: list[dict[str, Any]] = []
                for rule in self._rule_studio.list_rules():
                    if folder and str(rule.get("folder") or "").casefold() != folder:
                        continue
                    if query:
                        haystack = " ".join(str(rule.get(key) or "") for key in (
                            "id", "name", "template", "folder", "description")).casefold()
                        if query not in haystack:
                            continue
                    matched.append({
                        "id": rule.get("id"), "name": rule.get("name"),
                        "folder": rule.get("folder"), "template": rule.get("template"),
                        "enabled": bool(rule.get("enabled", True)),
                        "actions": list(rule.get("actions") or []),
                        "severity": rule.get("severity"), "priority": rule.get("priority"),
                        "description": str(rule.get("description") or "")[:200],
                    })
                result = {
                    "rules": matched[:limit], "total": len(matched),
                    "truncated": len(matched) > limit,
                }
            elif tool == "get_rule":
                if self._rule_studio is None:
                    raise ValueError("主动防御规则工作台未就绪")
                rule_id = self._tool_text(args, "rule_id", 100)
                if not rule_id:
                    raise ValueError("缺少 rule_id")
                raw_rule = self._rule_studio.get_rule(rule_id)
                if raw_rule is None:
                    raise ValueError(f"规则不存在: {rule_id}")
                result = {"rule": self._compact_rule(raw_rule)}
            elif tool == "lint_rules":
                if self._rule_studio is None:
                    raise ValueError("主动防御规则工作台未就绪")
                lint = self._rule_studio.lint()
                findings = list(lint.get("findings") or [])
                result = {
                    "counts": dict(lint.get("counts") or {}),
                    "findings": findings[:40], "finding_total": len(findings),
                }
            elif tool == "get_rule_history":
                if self._rule_studio is None:
                    raise ValueError("主动防御规则工作台未就绪")
                limit = self._tool_limit(args, "limit", 15, 1, 30)
                history = self._rule_studio.history(limit=limit, include_snapshots=False)
                result = history if isinstance(history, dict) else {"history": history}
            elif tool == "get_recent_events":
                limit = self._tool_limit(args, "limit", 10, 1, 20)
                query = self._tool_text(args, "query", 120).casefold()
                rows: list[dict[str, Any]] = []
                if self._events_provider is not None:
                    try:
                        raw_rows = self._events_provider(min(50, max(limit * 2, limit + 10))) or []
                        rows = [dict(item) for item in raw_rows if isinstance(item, dict)]
                    except Exception:  # noqa: BLE001
                        rows = []
                if not rows:
                    ctx = self._context_snapshot()
                    raw_recent = ctx.get("recent_events") if isinstance(ctx, dict) else None
                    if isinstance(raw_recent, list):
                        rows = [dict(item) for item in raw_recent if isinstance(item, dict)]
                if query:
                    rows = [row for row in rows if query in json.dumps(
                        row, ensure_ascii=False, default=str).casefold()]
                result = {"events": rows[:limit], "total": len(rows)}
            elif tool == "validate_rule_draft":
                if self._rule_studio is None:
                    raise ValueError("主动防御规则工作台未就绪")
                draft = args.get("rule")
                if not isinstance(draft, dict) or not draft:
                    raise ValueError("rule 必须是非空规则对象")
                replace_id = self._tool_text(args, "replace_rule_id", 100)
                preview = self._preview_studio_locked()
                if preview is None:
                    raise ValueError("主动防御规则工作台未就绪")
                if replace_id:
                    res = preview.update_rule(replace_id, copy.deepcopy(draft), save=False)
                else:
                    res = preview.add_rule(copy.deepcopy(draft), save=False)
                if not res.get("ok"):
                    result = {
                        "valid": False, "replace_rule_id": replace_id,
                        "error": str(res.get("error") or "规则草稿无效")[:500],
                        "warnings": [],
                    }
                else:
                    normalized = res["rule"]
                    rule_id = str(normalized.get("id") or "")
                    tests_summary = self._preview_rule_test_summary(preview, rule_id)
                    lint = preview.lint()
                    touched = [
                        item for item in (lint.get("findings") or [])
                        if str(item.get("rule_id") or "") == rule_id
                    ][:20]
                    result = {
                        "valid": True,
                        "replace_rule_id": replace_id,
                        "rule": self._compact_rule(normalized),
                        "warnings": list(res.get("warnings") or [])[:10],
                        "tests": tests_summary,
                        "lint": {
                            "counts": dict(lint.get("counts") or {}),
                            "findings": touched,
                        },
                    }
            elif tool == "run_rule_tests":
                if self._rule_studio is None:
                    raise ValueError("主动防御规则工作台未就绪")
                rule_id = self._tool_text(args, "rule_id", 100)
                raw_run = self._rule_studio.run_rule_tests(rule_id or None)
                if isinstance(raw_run, dict) and not raw_run.get("ok"):
                    raise ValueError(str(raw_run.get("error") or "规则自测失败"))
                result = self._compact_test_run(raw_run)
            else:
                raise ValueError(f"不支持的工具: {tool}")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": _scrub_secret(str(exc), str(self._config.get("api_key") or ""))[:300]}
        return {"ok": True, "result": result}

    def _chat_with_tools(self, cfg: dict[str, Any], messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]], dict[str, int]]:
        """OpenAI 兼容 function-calling 循环：只执行只读工具，最终回答仍是 JSON 计划。"""
        tools_on = bool(cfg.get("tool_calling", True))
        try:
            max_rounds = int(cfg.get("max_tool_rounds", 4))
        except (TypeError, ValueError):
            max_rounds = 4
        max_rounds = max(0, min(MAX_TOOL_ROUNDS_HARD, max_rounds))
        trace: list[dict[str, Any]] = []
        usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        total_calls = 0
        for round_index in range(max_rounds + 1):
            allow_tools = tools_on and round_index < max_rounds
            try:
                data = self._chat_completion_data(
                    cfg, messages, tools=AI_TOOL_DEFINITIONS if allow_tools else None)
            except AiRequestError as exc:
                # 部分本地/兼容服务不认识 tools 字段：首次请求失败为 400/404/422 时
                # 自动退回不带工具的普通对话，保持旧服务可用。
                if allow_tools and round_index == 0 and exc.status in (400, 404, 422):
                    tools_on = False
                    continue
                raise
            got_usage = self._extract_usage(data)
            for key in usage:
                usage[key] += got_usage.get(key, 0)
            content, calls = self._chat_message_parts(data)
            if not allow_tools or not calls:
                return content, trace, usage
            assistant_calls = []
            for call in calls:
                raw_args = call.get("arguments")
                if not isinstance(raw_args, str):
                    raw_args = json.dumps(raw_args if raw_args is not None else {}, ensure_ascii=False)
                assistant_calls.append({
                    "id": call["id"], "type": "function",
                    "function": {"name": call["name"], "arguments": raw_args},
                })
            messages.append({
                "role": "assistant", "content": content or None,
                "tool_calls": assistant_calls,
            })
            for idx, call in enumerate(calls):
                if idx >= MAX_TOOL_CALLS_PER_ROUND or total_calls >= MAX_TOOL_CALLS_TOTAL:
                    payload: dict[str, Any] = {
                        "ok": False, "error": "工具调用超过单轮/单次对话上限，已跳过"}
                    summary = "超过上限"
                else:
                    total_calls += 1
                    payload = self._execute_ai_tool(call["name"], call.get("arguments"))
                    if payload.get("ok"):
                        result = payload.get("result")
                        if isinstance(result, dict):
                            if isinstance(result.get("rules"), list):
                                summary = f"规则 {len(result['rules'])} 条"
                            elif isinstance(result.get("events"), list):
                                summary = f"事件 {len(result['events'])} 条"
                            elif isinstance(result.get("findings"), list):
                                summary = f"体检发现 {len(result['findings'])} 项"
                            elif isinstance(result.get("valid"), bool):
                                summary = "草稿有效" if result["valid"] else "草稿无效"
                            elif isinstance(result.get("all_passed"), bool):
                                summary = f"自测 {result.get('passed', 0)}/{result.get('total', 0)} 通过"
                            elif isinstance(result.get("rule"), dict):
                                summary = f"规则 {result['rule'].get('id') or ''}"
                            else:
                                summary = "已返回"
                        else:
                            summary = "已返回"
                    else:
                        summary = str(payload.get("error") or "失败")
                tool_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
                if len(tool_text) > MAX_TOOL_RESULT_CHARS:
                    tool_text = json.dumps({
                        "ok": bool(payload.get("ok")), "truncated": True,
                        "preview": tool_text[:MAX_TOOL_RESULT_CHARS - 120],
                    }, ensure_ascii=False)
                messages.append({
                    "role": "tool", "tool_call_id": call["id"], "content": tool_text,
                })
                trace.append({
                    "round": round_index + 1, "name": call["name"],
                    "ok": bool(payload.get("ok")), "summary": summary[:200],
                })
        return "", trace, usage

    def test_connection(self, override: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            base = copy.deepcopy(self._config)
        if override:
            try:
                cfg = _apply_config_patch(base, override)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
        else:
            cfg = base
        if not cfg.get("base_url"):
            return {"ok": False, "error": "请先填写 base_url"}
        if not cfg.get("model"):
            return {"ok": False, "error": "请先填写模型名称"}
        started = time.time()
        result: dict[str, Any]
        try:
            models = self._fetch_models(cfg)
            result = {
                "ok": True, "mode": "models", "model_count": len(models),
                "models": models[:15], "latency_ms": round((time.time() - started) * 1000, 1),
                "message": f"连接成功，模型接口可用（{len(models)} 个模型）",
            }
        except AiRequestError as exc:
            # 部分兼容服务未实现 /models；仅在明确 404/405/400 时回退到最小对话测试。
            if exc.status not in (400, 404, 405):
                result = {"ok": False, "error": str(exc),
                          "latency_ms": round((time.time() - started) * 1000, 1)}
            else:
                try:
                    sample = self._chat_completion(
                        cfg, [{"role": "user", "content": "ping"}], max_tokens=8, temperature=0)
                    result = {
                        "ok": True, "mode": "chat", "sample": sample[:80],
                        "latency_ms": round((time.time() - started) * 1000, 1),
                        "message": "连接成功，对话接口可用",
                    }
                except Exception as exc2:  # noqa: BLE001
                    result = {"ok": False, "error": str(exc2),
                              "latency_ms": round((time.time() - started) * 1000, 1)}
        with self._lock:
            self._stats["last_test"] = {
                "ok": bool(result.get("ok")), "at": self._clock(),
                "mode": result.get("mode", ""),
                "error": _scrub_secret(result.get("error") or "", str(cfg.get("api_key") or ""))[:300],
                "latency_ms": result.get("latency_ms", 0.0),
            }
            if not result.get("ok"):
                self._stats["errors"] += 1
        return result

    # ------------------------------------------------------------ 会话历史
    @staticmethod
    def _session_key(session_id: Any) -> str:
        text = str(session_id or "").strip()[:64]
        return text or "default"

    def _trim_history_locked(self, session_id: str) -> None:
        rows = self._history.get(session_id) or []
        if len(rows) > MAX_HISTORY_MESSAGES:
            rows = rows[-MAX_HISTORY_MESSAGES:]
        self._history[session_id] = rows
        while len(self._history) > MAX_HISTORY_SESSIONS:
            oldest = next((key for key in self._history if key != session_id), None)
            if oldest is None:
                break
            self._history.pop(oldest, None)

    def _append_history_note_locked(self, session_id: Any, note: str) -> None:
        """把计划应用/拒绝结果写入会话历史，供下一轮 AI 了解已发生的变更。"""
        key = self._session_key(session_id)
        text = str(note or "").strip()[:600]
        if not text:
            return
        rows = self._history.get(key) or []
        rows.append({"role": "system", "content": text})
        self._history[key] = rows[-MAX_HISTORY_MESSAGES:]
        self._trim_history_locked(key)

    def history(self, session_id: str = "default") -> dict[str, Any]:
        key = self._session_key(session_id)
        with self._lock:
            return {"ok": True, "session_id": key,
                    "messages": copy.deepcopy(self._history.get(key) or [])}

    def clear_history(self, session_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if session_id is None:
                count = sum(len(rows) for rows in self._history.values())
                self._history.clear()
                return {"ok": True, "cleared": count}
            key = self._session_key(session_id)
            count = len(self._history.pop(key, []) or [])
            return {"ok": True, "cleared": count, "session_id": key}

    # ------------------------------------------------------------ 上下文与提示词
    def _build_context_locked(self) -> dict[str, Any]:
        settings_rows = self._setting_rows()
        templates = []
        for tid, tpl in TEMPLATES.items():
            templates.append({
                "id": tid, "name": tpl.name,
                "schema": dict(tpl.schema),
                "allowed_actions": list(tpl.allowed_actions),
                "default_actions": list(tpl.default_actions),
            })
        rules: list[dict[str, Any]] = []
        rules_total = 0
        rule_note = ""
        if self._rule_studio is None:
            rule_note = "主动防御规则工作台未就绪"
        else:
            try:
                raw_rules = self._rule_studio.list_rules()
            except Exception as exc:  # noqa: BLE001
                raw_rules = []
                rule_note = f"读取规则失败: {type(exc).__name__}"
            rules_total = len(raw_rules)
            for rule in raw_rules[:40]:
                brief = {
                    "id": rule.get("id"), "name": rule.get("name"),
                    "folder": rule.get("folder"), "template": rule.get("template"),
                    "enabled": bool(rule.get("enabled", True)),
                    "actions": list(rule.get("actions") or []),
                    "severity": rule.get("severity"), "priority": rule.get("priority"),
                    "params": rule.get("params") or {},
                    "expression": rule.get("expression"),
                    "trust_count": len(rule.get("trust") or []),
                }
                # 单条规则过长时省略表达式细节，避免上下文超限。
                if len(json.dumps(brief, ensure_ascii=False, separators=(",", ":"))) > 1400:
                    brief["params"] = {}
                    brief["expression"] = {"_truncated": _compact_json(rule.get("expression"), 700)}
                rules.append(brief)
        guard_info: dict[str, Any] = {}
        if self._context_provider is not None:
            try:
                raw_ctx = self._context_provider() or {}
                if isinstance(raw_ctx, dict):
                    guard_info = raw_ctx
            except Exception:  # noqa: BLE001
                guard_info = {}
        ctx = {
            "guard": guard_info,
            "rule_execution_semantics": (
                "规则命中产生 rule_match 审计建议事件，不绕过 Guard 既有处置链；"
                "monitor 模式只告警，protect 模式才执行阻断/终止等处置"
            ),
            "available_rule_templates": templates,
            "rule_fields": sorted(KNOWN_FIELDS),
            "rule_operators": list(VALID_OPS),
            "rule_actions": list(VALID_ACTIONS),
            "rule_severities": list(SEVERITY_ORDER),
            "current_rules": rules,
            "rules_total": rules_total,
            "rules_truncated": rules_total > len(rules),
            "rule_note": rule_note,
            "configurable_settings": settings_rows,
            "action_schema": {
                "add_rule": {"type": "add_rule", "rule": {
                    "id": "可选，唯一 id", "name": "规则名", "template": "模板 id",
                    "params": {}, "expression": "custom 模板必填条件树",
                    "actions": ["observe", "notify"], "severity": "medium",
                    "enabled": True, "description": "可选", "folder": "可选",
                }},
                "update_rule": {"type": "update_rule", "rule_id": "已有规则 id", "patch": {}},
                "delete_rule": {"type": "delete_rule", "rule_id": "已有规则 id"},
                "toggle_rule": {"type": "toggle_rule", "rule_id": "已有规则 id", "enabled": True},
                "set_setting": {"type": "set_setting", "key": "设置 key", "value": "新值"},
            },
        }
        text = json.dumps(ctx, ensure_ascii=False, separators=(",", ":"))
        if len(text) > 26000:
            # 极限情况下逐步移除较早的规则明细，保留设置/模板说明。
            while len(rules) > 5 and len(text) > 26000:
                rules = rules[: max(5, len(rules) // 2)]
                ctx["current_rules"] = rules
                ctx["rules_truncated"] = True
                text = json.dumps(ctx, ensure_ascii=False, separators=(",", ":"))
            if len(text) > 30000:
                text = text[:30000] + "…(上下文已截断)"
        return ctx

    def _system_messages_locked(self) -> list[dict[str, str]]:
        base_prompt = (
            "你是 DreamAV 主动防御的 AI 配置助手，使用中文回答。"
            "用户授予你自主决定规则与设置修改方案的权限：你可以根据用户意图和上下文自主设计新规则、"
            "调整规则条件、来源/备注、启停或删除规则，并调整已开放的防护设置，不必反复向用户索要细节。\n"
            "输出要求：只输出一个 JSON 对象，不要 Markdown 代码块或额外解释文字，格式为 "
            '{"reply":"给用户的简洁说明","actions":[...]}。\n'
            f"actions 最多 {MAX_ACTIONS} 项，可为空数组。支持的动作类型：\n"
            '1) {"type":"add_rule","rule":{...}}；规则可用模板/参数见上下文，custom 模板必须给 expression（'
            '{"all":[{field,op,value},...]} / {"any":[...]} / {"not":{...}}，叶条件 field/op/value）。\n'
            '2) {"type":"update_rule","rule_id":"已有 id","patch":{...}}；\n'
            '3) {"type":"delete_rule","rule_id":"已有 id"}；\n'
            '4) {"type":"toggle_rule","rule_id":"已有 id","enabled":true/false}；\n'
            '5) {"type":"set_setting","key":"设置 key","value":新值}。\n'
            "约束：\n"
            "- 只能使用上下文中列出的模板、操作符、规则动作与设置 key；不要编造 rule_id 或字段；\n"
            "- 用户没有明确要求强处置（block/deny/terminate/suspend）时，优先使用 observe/notify；\n"
            "- 涉及删除规则、切换到 protect 模式或强处置动作时，在 reply 中明确说明影响；\n"
            "- 你自主生成的所有动作都只会成为待确认计划，必须由用户预览并手动确认后才会应用，绝对不会自动执行；"
            " reply 中不要声称已经修改成功，必须提示用户在计划预览中确认；\n"
            "- 永远不要输出、猜测或索取 API Key；不要尝试修改 AI 自身的接口地址或密钥；\n"
            "- 需要精确规则定义、规则体检结果、修订历史、最近告警事件或完整设置范围时，"
            "优先调用提供的只读工具（get_rule/list_rules/lint_rules/get_rule_history/"
            "get_recent_events/list_rule_templates/get_setting_schema/get_guard_status/"
            "validate_rule_draft/run_rule_tests）查询现状，不要凭空猜测 rule_id 或规则内容；"
            "工具只能读取或校验草稿，不能修改任何状态；\n"
            "- 新增或修改规则时，可在规则对象的 tests 数组中提供 1~4 条有代表性的正/反自测用例"
            "（每项 {\"id\":\"pos\",\"name\":\"应命中\",\"expect_match\":true,\"event\":{...}}），"
            "并在输出最终计划前调用 validate_rule_draft 校验草稿与自测结果，草稿无效时先修正再提交；\n"
            "- 完成必要的只读工具调用后，最终回答仍必须只输出上述 JSON 对象（reply + actions），"
            "不要输出 Markdown 或额外解释；\n"
            "- 如果用户只是问问题/查状态，直接回答并把 actions 置为 []。"
        )
        extra = str(self._config.get("system_prompt") or "").strip()
        if extra:
            base_prompt += "\n用户附加要求：" + extra
        context_text = json.dumps(self._build_context_locked(), ensure_ascii=False, separators=(",", ":"))
        return [
            {"role": "system", "content": base_prompt},
            {"role": "system", "content": "当前上下文（JSON）：\n" + context_text},
        ]

    # ------------------------------------------------------------ 输出解析与计划校验
    @staticmethod
    def _parse_ai_output(content: str) -> tuple[str, list[Any], bool]:
        raw = str(content or "").strip()
        cleaned = _JSON_FENCE_RE.sub("", raw).strip()
        parsed: Any = None
        parse_ok = True
        if cleaned:
            try:
                parsed = json.loads(cleaned)
            except json.JSONDecodeError:
                start = cleaned.find("{")
                end = cleaned.rfind("}")
                if start >= 0 and end > start:
                    try:
                        parsed = json.loads(cleaned[start:end + 1])
                    except json.JSONDecodeError:
                        parsed = None
                if parsed is None:
                    parse_ok = False
        if not parse_ok or parsed is None:
            text = raw[:8000] if raw else "（AI 未返回内容）"
            # 如果模型直接返回了动作数组也尽量接受。
            return text, [], False
        if isinstance(parsed, list):
            return "已生成操作计划，请确认后应用。" if parsed else "（AI 未返回内容）", parsed[:MAX_ACTIONS + 1], True
        if isinstance(parsed, str):
            return parsed[:8000], [], True
        if not isinstance(parsed, dict):
            return raw[:8000], [], False
        reply = parsed.get("reply")
        if reply is None:
            reply = parsed.get("message") or parsed.get("text") or ""
        reply_text = str(reply).strip()[:8000]
        actions = parsed.get("actions")
        if actions is None:
            actions = []
        elif isinstance(actions, dict):
            actions = [actions]
        elif not isinstance(actions, list):
            actions = []
        if not reply_text:
            reply_text = "已生成操作计划，请确认后应用。" if actions else "（AI 未返回内容）"
        return reply_text, actions, True

    def _preview_studio_locked(self) -> BehaviorRuleStudio | None:
        if self._rule_studio is None:
            return None
        preview = BehaviorRuleStudio(None)
        try:
            rules = self._rule_studio.export_rules().get("rules") or []
        except Exception:  # noqa: BLE001
            rules = []
        for rule in rules:
            try:
                preview.add_rule(copy.deepcopy(rule), save=False)
            except Exception:  # noqa: BLE001 - 已失效规则不进入预览
                continue
        return preview

    @staticmethod
    def _rule_summary(rule: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": rule.get("id"), "name": rule.get("name"),
            "template": rule.get("template"), "enabled": bool(rule.get("enabled", True)),
            "actions": list(rule.get("actions") or []), "severity": rule.get("severity"),
            "trust_count": len(rule.get("trust") or []),
        }

    def _normalize_action(self, raw: Any) -> list[dict[str, Any]]:
        if not isinstance(raw, dict):
            raise ValueError("动作必须是对象")
        raw_type = str(raw.get("type") or raw.get("action") or "").strip().lower()
        if raw_type == "set_settings":
            settings = raw.get("settings")
            if not isinstance(settings, dict) or not settings:
                raise ValueError("set_settings 需要非空 settings 对象")
            return [{"type": "set_setting", "key": str(k), "value": v} for k, v in settings.items()]
        action_type = _ACTION_ALIASES.get(raw_type, raw_type)
        if action_type not in ALLOWED_ACTION_TYPES:
            raise ValueError(f"不支持的 AI 动作类型: {raw_type or '空'}")
        if action_type == "add_rule":
            rule = raw.get("rule")
            if not isinstance(rule, dict):
                rule = raw.get("payload") if isinstance(raw.get("payload"), dict) else None
            if not isinstance(rule, dict):
                rule = {k: copy.deepcopy(v) for k, v in raw.items() if k not in ("type", "action")}
            rule = copy.deepcopy(rule)
            if not rule:
                raise ValueError("add_rule 缺少 rule")
            if not rule.get("id"):
                rule["id"] = "ai_" + uuid.uuid4().hex[:10]
            return [{"type": "add_rule", "rule": rule}]
        if action_type == "update_rule":
            rule_id = str(raw.get("rule_id") or raw.get("id") or "").strip()
            patch = raw.get("patch") if isinstance(raw.get("patch"), dict) else raw.get("updates")
            if not isinstance(patch, dict):
                patch = {k: copy.deepcopy(v) for k, v in raw.items()
                         if k not in ("type", "action", "rule_id", "id", "patch", "updates")}
            patch = copy.deepcopy(patch)
            for key in ("rule_id", "type", "action"):
                patch.pop(key, None)
            if not rule_id:
                raise ValueError("update_rule 缺少 rule_id")
            if not patch:
                raise ValueError("update_rule 缺少 patch")
            return [{"type": "update_rule", "rule_id": rule_id, "patch": patch}]
        if action_type in ("delete_rule", "toggle_rule"):
            rule_id = str(raw.get("rule_id") or raw.get("id") or "").strip()
            if not rule_id:
                raise ValueError(f"{action_type} 缺少 rule_id")
            if action_type == "delete_rule":
                return [{"type": "delete_rule", "rule_id": rule_id}]
            if "enabled" not in raw:
                raise ValueError("toggle_rule 缺少 enabled")
            return [{"type": "toggle_rule", "rule_id": rule_id,
                     "enabled": _bool_value(raw.get("enabled"), "enabled")}]
        # set_setting
        key = str(raw.get("key") or raw.get("setting") or raw.get("name") or "").strip()
        if not key:
            raise ValueError("set_setting 缺少 key")
        if "value" not in raw:
            raise ValueError("set_setting 缺少 value")
        if key not in _SETTING_SPEC_MAP:
            raise ValueError(f"不支持通过 AI 修改的设置项: {key}")
        return [{"type": "set_setting", "key": key, "value": raw.get("value")}]

    def _validate_plan_actions_locked(
            self, raw_actions: Iterable[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool, dict[str, Any]]:
        raw_list = list(raw_actions or [])
        actions_out: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        valid = True
        too_many = len(raw_list) > MAX_ACTIONS
        if too_many:
            raw_list = raw_list[:MAX_ACTIONS]
        preview = self._preview_studio_locked() if self._rule_studio is not None else None
        preview_settings: dict[str, Any] = {}
        if self._settings_provider is not None:
            try:
                got = self._settings_provider() or {}
                if isinstance(got, dict):
                    preview_settings = dict(got)
            except Exception:  # noqa: BLE001
                preview_settings = {}

        def add_invalid(raw: Any, error: str) -> None:
            nonlocal valid
            valid = False
            kind = str(raw.get("type") or raw.get("action") or "unknown") if isinstance(raw, dict) else "invalid"
            actions_out.append({
                "type": kind, "invalid": True,
                "raw": _compact_json(raw, 400) if not isinstance(raw, str) else raw[:400],
            })
            results.append({
                "index": len(actions_out) - 1, "type": kind, "status": "error",
                "error": error, "summary": f"无效动作：{error}",
            })

        for raw in raw_list:
            try:
                normalized_list = self._normalize_action(raw)
            except Exception as exc:  # noqa: BLE001
                add_invalid(raw, str(exc))
                continue
            if len(actions_out) + len(normalized_list) > MAX_ACTIONS:
                add_invalid(raw, f"动作数量超过上限 {MAX_ACTIONS}")
                continue
            for action in normalized_list:
                kind = action["type"]
                summary = ""
                preview_obj: dict[str, Any] = {}
                error = ""
                try:
                    if kind == "add_rule":
                        if preview is None:
                            raise ValueError("主动防御规则工作台未就绪，无法校验规则")
                        res = preview.add_rule(action["rule"], save=False)
                        if not res.get("ok"):
                            raise ValueError(str(res.get("error") or "规则无效"))
                        normalized_rule = res["rule"]
                        action = {"type": "add_rule", "rule": copy.deepcopy(normalized_rule)}
                        summary = f"新增规则「{normalized_rule.get('name')}」（{normalized_rule.get('id')}）"
                        tests_summary = self._preview_rule_test_summary(preview, str(normalized_rule.get("id") or ""))
                        preview_obj = {"rule": self._rule_summary(normalized_rule),
                                       "warnings": list(res.get("warnings") or [])}
                        if tests_summary:
                            preview_obj["tests"] = tests_summary
                            summary += f"；自测 {tests_summary['passed']}/{tests_summary['total']} 通过"
                    elif kind == "update_rule":
                        if preview is None:
                            raise ValueError("主动防御规则工作台未就绪，无法校验规则")
                        old = preview.get_rule(action["rule_id"])
                        if old is None:
                            raise ValueError(f"规则不存在: {action['rule_id']}")
                        res = preview.update_rule(action["rule_id"], action["patch"], save=False)
                        if not res.get("ok"):
                            raise ValueError(str(res.get("error") or "更新失败"))
                        new_rule = res["rule"]
                        action = {"type": "update_rule", "rule_id": action["rule_id"],
                                  "patch": copy.deepcopy(action["patch"])}
                        summary = f"更新规则「{new_rule.get('name')}」（{action['rule_id']}）"
                        tests_summary = self._preview_rule_test_summary(preview, str(action["rule_id"]))
                        preview_obj = {"before": self._rule_summary(old),
                                       "after": self._rule_summary(new_rule)}
                        if tests_summary:
                            preview_obj["tests"] = tests_summary
                            summary += f"；自测 {tests_summary['passed']}/{tests_summary['total']} 通过"
                    elif kind == "delete_rule":
                        if preview is None:
                            raise ValueError("主动防御规则工作台未就绪，无法校验规则")
                        old = preview.get_rule(action["rule_id"])
                        if old is None:
                            raise ValueError(f"规则不存在: {action['rule_id']}")
                        res = preview.delete_rule(action["rule_id"], save=False)
                        if not res.get("ok"):
                            raise ValueError(str(res.get("error") or "删除失败"))
                        summary = f"删除规则「{old.get('name')}」（{action['rule_id']}）"
                        preview_obj = {"deleted": self._rule_summary(old)}
                    elif kind == "toggle_rule":
                        if preview is None:
                            raise ValueError("主动防御规则工作台未就绪，无法校验规则")
                        old = preview.get_rule(action["rule_id"])
                        if old is None:
                            raise ValueError(f"规则不存在: {action['rule_id']}")
                        res = preview.set_enabled(action["rule_id"], action["enabled"], save=False)
                        if not res.get("ok"):
                            raise ValueError(str(res.get("error") or "切换失败"))
                        summary = (f"{'启用' if action['enabled'] else '停用'}规则"
                                   f"「{old.get('name')}」（{action['rule_id']}）")
                        preview_obj = {"before": bool(old.get("enabled", True)),
                                       "after": bool(action["enabled"])}
                    elif kind == "set_setting":
                        if self._settings_provider is None or self._settings_applier is None:
                            raise ValueError("主动防御未启动，无法修改防护设置")
                        value = normalize_setting_value(action["key"], action["value"])
                        old_value = preview_settings.get(action["key"])
                        action = {"type": "set_setting", "key": action["key"], "value": value}
                        preview_settings[action["key"]] = value
                        summary = f"设置 {action['key']}：{old_value} → {value}"
                        preview_obj = {"key": action["key"], "before": old_value, "after": value}
                    else:
                        raise ValueError(f"不支持的 AI 动作类型: {kind}")
                except Exception as exc:  # noqa: BLE001
                    valid = False
                    error = str(exc)
                    summary = f"无效动作：{error}"
                actions_out.append(action)
                results.append({
                    "index": len(actions_out) - 1, "type": kind,
                    "status": "ok" if not error else "error",
                    "error": error, "summary": summary, **preview_obj,
                })

        if too_many:
            valid = False
            actions_out.append({"type": "overflow", "invalid": True, "raw": ""})
            results.append({
                "index": len(actions_out) - 1, "type": "overflow", "status": "error",
                "error": f"动作数量超过上限 {MAX_ACTIONS}", "summary": "超出动作上限",
            })
        lint_info: dict[str, Any] = {"counts": {}, "findings": []}
        if preview is not None:
            try:
                lint = preview.lint()
                touched = {
                    str(a.get("rule_id") or (a.get("rule") or {}).get("id") or "")
                    for a in actions_out if a.get("type") in ("add_rule", "update_rule", "delete_rule", "toggle_rule")
                }
                touched.discard("")
                findings = [f for f in (lint.get("findings") or [])
                            if str(f.get("rule_id") or "") in touched][:20]
                lint_info = {"counts": dict(lint.get("counts") or {}), "findings": findings}
            except Exception:  # noqa: BLE001
                pass
        return actions_out, results, valid and not too_many, lint_info

    def _purge_plans_locked(self) -> None:
        now = self._clock()
        expired = [pid for pid, plan in self._plans.items()
                   if float(plan.get("expires_at") or 0) < now]
        for pid in expired:
            self._plans.pop(pid, None)
        while len(self._plans) > MAX_PENDING_PLANS:
            oldest = min(self._plans, key=lambda pid: float(self._plans[pid].get("created") or 0))
            self._plans.pop(oldest, None)

    def _new_plan_locked(self, raw_actions: Iterable[Any], message: str,
                         session_id: str) -> dict[str, Any]:
        actions, results, valid, lint = self._validate_plan_actions_locked(raw_actions)
        now = self._clock()
        plan = {
            "id": "plan_" + uuid.uuid4().hex[:12],
            "schema": "dreamav.ai_plan/v1",
            "created": now,
            "expires_at": now + PLAN_TTL_S,
            "session_id": session_id,
            "message": str(message or "")[:500],
            "actions": actions,
            "results": results,
            "valid": bool(valid),
            "lint": lint,
            "status": "pending",
            "applied": False,
            "applied_at": 0.0,
            "applied_results": [],
            "reject_reason": "",
            "last_error": "",
        }
        self._plans[plan["id"]] = plan
        self._stats["plans"] += 1
        self._stats["last_plan_id"] = plan["id"]
        self._purge_plans_locked()
        return plan

    # ------------------------------------------------------------ 对话
    def chat(self, message: str, *, session_id: str = "default",
             auto_apply: bool = False) -> dict[str, Any]:
        text = str(message or "").strip()
        if not text:
            return {"ok": False, "error": "请输入要发送给 AI 的内容"}
        if len(text) > MAX_CHAT_CHARS:
            return {"ok": False, "error": f"消息过长（最多 {MAX_CHAT_CHARS} 字符）"}
        key = self._session_key(session_id)
        with self._lock:
            cfg = copy.deepcopy(self._config)
            if not cfg.get("enabled"):
                return {"ok": False, "error": "AI 助手未启用，请先在配置中开启并保存"}
            if not cfg.get("base_url") or not cfg.get("model"):
                return {"ok": False, "error": "AI 配置不完整，请填写接口地址与模型名称"}
            system_messages = self._system_messages_locked()
            history = copy.deepcopy(self._history.get(key) or [])
        # 不持锁执行网络请求，避免 status/配置查询被长请求阻塞。
        messages: list[dict[str, Any]] = list(system_messages)
        for item in history[-8:]:
            role = item.get("role")
            content = str(item.get("content") or "")
            if role in ("user", "assistant") and content:
                messages.append({"role": role, "content": content[:2000]})
            elif role == "system" and content:
                # 计划应用/拒绝的结果摘要：让模型知道上一轮提交的方案是否已落地。
                messages.append({"role": "system", "content": content[:600]})
        messages.append({"role": "user", "content": text})
        started = time.time()
        try:
            content, tool_trace, usage = self._chat_with_tools(cfg, messages)
        except Exception as exc:  # noqa: BLE001
            error = _scrub_secret(str(exc), str(cfg.get("api_key") or ""))[:500]
            with self._lock:
                self._stats["errors"] += 1
                self._stats["last_error"] = error
            return {"ok": False, "error": error}
        latency_ms = round((time.time() - started) * 1000, 1)
        reply, raw_actions, parse_ok = self._parse_ai_output(content)
        with self._lock:
            # 应用规则/设置期间状态可能变化，因此这里基于最新状态校验计划。
            self._stats["chats"] += 1
            self._stats["last_latency_ms"] = latency_ms
            if tool_trace:
                self._stats["tool_calls"] += len(tool_trace)
                self._stats["tool_errors"] += sum(1 for item in tool_trace if not item.get("ok"))
                self._stats["tool_rounds"] += max(int(item.get("round") or 0) for item in tool_trace)
            self._stats["last_tools"] = [dict(item) for item in tool_trace[-12:]]
            for stat_key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                self._stats[stat_key] = int(self._stats.get(stat_key) or 0) + int(usage.get(stat_key) or 0)
            self._stats["last_usage"] = dict(usage)
            rows = self._history.get(key) or []
            rows.append({"role": "user", "content": text[:2000]})
            rows.append({"role": "assistant", "content": reply[:2000]})
            self._history[key] = rows[-MAX_HISTORY_MESSAGES:]
            self._trim_history_locked(key)
            plan = None
            apply_result: dict[str, Any] | None = None
            apply_blocked = ""
            if raw_actions:
                plan = self._new_plan_locked(raw_actions, text, key)
                # 安全约束：无论 auto_apply 或历史 allow_apply 如何设置，AI 只负责
                # 自主决策并生成/修改计划，落地前必须由用户手动确认。
                if auto_apply or self._config.get("allow_apply"):
                    apply_blocked = (
                        "AI 已自主生成修改计划；所有规则与设置修改必须由用户预览后手动确认，"
                        "不会自动应用。")
                elif not plan.get("valid"):
                    apply_blocked = "计划包含无效项，请修正后再手动确认"
            return {
                "ok": True,
                "reply": reply,
                "session_id": key,
                "plan": copy.deepcopy(plan) if plan else None,
                "apply_result": copy.deepcopy(apply_result) if apply_result else None,
                "apply_blocked": apply_blocked,
                "applied": bool(plan and plan.get("applied")),
                "parse_ok": parse_ok,
                "latency_ms": latency_ms,
                "tool_trace": copy.deepcopy(tool_trace),
                "usage": dict(usage),
                "history_count": len(self._history.get(key) or []),
                "stats": copy.deepcopy(self._stats),
            }

    # ------------------------------------------------------------ 计划应用/拒绝/查询
    def _apply_plan_locked(self, plan: dict[str, Any], *,
                           confirmed: bool = False) -> dict[str, Any]:
        str(plan.get("id") or "")
        if not confirmed:
            return {"ok": False, "confirmation_required": True,
                    "error": "所有 AI 规则/设置修改必须由用户手动确认后才能应用",
                    "plan": copy.deepcopy(plan)}
        if not plan.get("valid"):
            return {"ok": False, "error": "计划包含无效项，不能应用", "plan": copy.deepcopy(plan)}
        if self._rule_studio is None and any(a.get("type") in ("add_rule", "update_rule", "delete_rule", "toggle_rule")
                                             for a in plan.get("actions") or []):
            return {"ok": False, "error": "主动防御规则工作台未就绪，不能应用规则计划",
                    "plan": copy.deepcopy(plan)}
        # 应用前基于最新状态重新校验，防止预览后规则/设置已被其他操作改变。
        revalidated, results, valid, lint = self._validate_plan_actions_locked(plan.get("actions") or [])
        plan["results"] = results
        plan["lint"] = lint
        plan["valid"] = bool(valid)
        if not valid:
            errors = [item.get("error") for item in results if item.get("status") == "error"]
            message = "计划已失效：" + "；".join(str(x) for x in errors[:3] if x)
            plan["last_error"] = message
            return {"ok": False, "error": message, "plan": copy.deepcopy(plan)}
        actions = revalidated
        applied_entries: list[dict[str, Any]] = []
        pending_settings: dict[str, Any] = {}
        settings_old: dict[str, Any] = {}
        current_settings: dict[str, Any] = {}
        if self._settings_provider is not None:
            try:
                got = self._settings_provider() or {}
                if isinstance(got, dict):
                    current_settings = dict(got)
            except Exception:  # noqa: BLE001
                current_settings = {}
        settings_applied = False

        def rollback() -> list[str]:
            notes: list[str] = []
            for entry in reversed(applied_entries):
                kind = entry["type"]
                rb = entry.get("rollback") or {}
                try:
                    if kind == "add_rule" and self._rule_studio is not None:
                        res = self._rule_studio.delete_rule(str(rb.get("id") or ""))
                        if not res.get("ok"):
                            notes.append(f"撤销新增规则失败: {res.get('error')}")
                    elif kind == "update_rule" and self._rule_studio is not None:
                        res = self._rule_studio.update_rule(str(rb.get("id") or ""), rb.get("old") or {})
                        if not res.get("ok"):
                            notes.append(f"恢复更新规则失败: {res.get('error')}")
                    elif kind == "delete_rule" and self._rule_studio is not None:
                        res = self._rule_studio.add_rule(rb.get("old") or {})
                        if not res.get("ok"):
                            notes.append(f"恢复删除规则失败: {res.get('error')}")
                    elif kind == "toggle_rule" and self._rule_studio is not None:
                        res = self._rule_studio.set_enabled(str(rb.get("id") or ""), bool(rb.get("old_enabled")))
                        if not res.get("ok"):
                            notes.append(f"恢复规则状态失败: {res.get('error')}")
                except Exception as exc:  # noqa: BLE001
                    notes.append(f"规则回滚异常: {type(exc).__name__}: {exc}")
            if settings_applied and settings_old and self._settings_applier is not None:
                try:
                    res = self._settings_applier(dict(settings_old)) or {}
                    if not res.get("ok"):
                        notes.append(f"恢复设置失败: {res.get('error')}")
                except Exception as exc:  # noqa: BLE001
                    notes.append(f"设置回滚异常: {type(exc).__name__}: {exc}")
            return notes

        try:
            for action, result in zip(actions, results):
                kind = action["type"]
                if kind == "add_rule":
                    res = self._rule_studio.add_rule(copy.deepcopy(action["rule"]))
                    if not res.get("ok"):
                        raise RuntimeError(str(res.get("error") or "新增规则失败"))
                    rid = str((res.get("rule") or {}).get("id") or action["rule"].get("id") or "")
                    applied_entries.append({"type": kind, "rollback": {"id": rid}})
                elif kind == "update_rule":
                    rid = str(action["rule_id"])
                    old_rule = self._rule_studio.get_rule(rid)
                    if old_rule is None:
                        raise RuntimeError(f"规则不存在: {rid}")
                    res = self._rule_studio.update_rule(rid, copy.deepcopy(action["patch"]))
                    if not res.get("ok"):
                        raise RuntimeError(str(res.get("error") or "更新规则失败"))
                    applied_entries.append({"type": kind, "rollback": {"id": rid, "old": old_rule}})
                elif kind == "delete_rule":
                    rid = str(action["rule_id"])
                    old_rule = self._rule_studio.get_rule(rid)
                    if old_rule is None:
                        raise RuntimeError(f"规则不存在: {rid}")
                    res = self._rule_studio.delete_rule(rid)
                    if not res.get("ok"):
                        raise RuntimeError(str(res.get("error") or "删除规则失败"))
                    applied_entries.append({"type": kind, "rollback": {"id": rid, "old": old_rule}})
                elif kind == "toggle_rule":
                    rid = str(action["rule_id"])
                    old_rule = self._rule_studio.get_rule(rid)
                    if old_rule is None:
                        raise RuntimeError(f"规则不存在: {rid}")
                    res = self._rule_studio.set_enabled(rid, bool(action["enabled"]))
                    if not res.get("ok"):
                        raise RuntimeError(str(res.get("error") or "切换规则失败"))
                    applied_entries.append({
                        "type": kind,
                        "rollback": {"id": rid, "old_enabled": bool(old_rule.get("enabled", True))},
                    })
                elif kind == "set_setting":
                    key_name = str(action["key"])
                    if key_name not in settings_old:
                        settings_old[key_name] = current_settings.get(key_name)
                    pending_settings[key_name] = action["value"]
                else:
                    raise RuntimeError(f"未知动作类型: {kind}")
            if pending_settings:
                if self._settings_applier is None:
                    raise RuntimeError("防护设置应用器未就绪")
                res = self._settings_applier(dict(pending_settings)) or {}
                if not res.get("ok"):
                    raise RuntimeError(str(res.get("error") or "应用设置失败"))
                settings_applied = True
            plan["status"] = "applied"
            plan["applied"] = True
            plan["confirmed_by_user"] = True
            plan["confirmed_at"] = self._clock()
            plan["applied_at"] = self._clock()
            plan["applied_results"] = [
                {"index": idx, "type": action["type"],
                 "summary": (results[idx].get("summary") if idx < len(results) else "")}
                for idx, action in enumerate(actions)
            ]
            plan["last_error"] = ""
            plan["actions"] = copy.deepcopy(actions)
            self._stats["applied"] += 1
        except Exception as exc:  # noqa: BLE001
            error_text = str(exc)
            notes = rollback()
            message = f"应用计划失败：{error_text}"
            if notes:
                message += "；回滚提示：" + "；".join(notes[:3])
            plan["last_error"] = message
            self._stats["errors"] += 1
            self._stats["last_error"] = message[:500]
            return {"ok": False, "error": message, "rolled_back": True,
                    "rollback_notes": notes, "plan": copy.deepcopy(plan)}
        try:
            if self._on_change is not None:
                self._on_change()
        except Exception:  # noqa: BLE001
            pass
        summaries = [str(entry.get("summary") or entry.get("type") or "")
                     for entry in (plan.get("applied_results") or [])]
        self._append_history_note_locked(
            plan.get("session_id"),
            f"计划 {plan.get('id')} 已由用户确认并应用：{'；'.join(summaries)[:420]}")
        return {
            "ok": True, "plan": copy.deepcopy(plan),
            "applied": copy.deepcopy(plan.get("applied_results") or []),
        }

    def apply_plan(self, plan_id: str, *, confirmed: bool = False) -> dict[str, Any]:
        """应用待确认计划。必须显式传入 ``confirmed=True``（用户已手动确认）。"""
        with self._lock:
            self._purge_plans_locked()
            plan = self._plans.get(str(plan_id or ""))
            if plan is None:
                return {"ok": False, "error": "计划不存在或已过期"}
            if plan.get("status") == "applied":
                return {"ok": False, "error": "该计划已经应用过", "plan": copy.deepcopy(plan)}
            if plan.get("status") == "rejected":
                return {"ok": False, "error": "该计划已被拒绝", "plan": copy.deepcopy(plan)}
            if not confirmed:
                return {"ok": False, "confirmation_required": True,
                        "error": "AI 修改必须由用户手动确认：请先预览计划，再确认应用",
                        "plan": copy.deepcopy(plan)}
            return self._apply_plan_locked(plan, confirmed=True)

    def reject_plan(self, plan_id: str, reason: str = "") -> dict[str, Any]:
        with self._lock:
            self._purge_plans_locked()
            plan = self._plans.get(str(plan_id or ""))
            if plan is None:
                return {"ok": False, "error": "计划不存在或已过期"}
            if plan.get("status") == "applied":
                return {"ok": False, "error": "计划已应用，无法拒绝", "plan": copy.deepcopy(plan)}
            if plan.get("status") != "rejected":
                plan["status"] = "rejected"
                plan["reject_reason"] = str(reason or "")[:200]
                self._stats["rejected"] += 1
                self._append_history_note_locked(
                    plan.get("session_id"),
                    f"计划 {plan.get('id')} 已被用户拒绝，未做任何修改"
                    + (f"；原因：{plan['reject_reason']}" if plan["reject_reason"] else ""))
            return {"ok": True, "plan": copy.deepcopy(plan)}

    def list_plans(self) -> dict[str, Any]:
        with self._lock:
            self._purge_plans_locked()
            plans = sorted(self._plans.values(), key=lambda p: float(p.get("created") or 0), reverse=True)
            return {"ok": True, "plans": copy.deepcopy(plans[:MAX_PENDING_PLANS])}

    def get_plan(self, plan_id: str) -> dict[str, Any]:
        with self._lock:
            self._purge_plans_locked()
            plan = self._plans.get(str(plan_id or ""))
            if plan is None:
                return {"ok": False, "error": "计划不存在或已过期"}
            return {"ok": True, "plan": copy.deepcopy(plan)}