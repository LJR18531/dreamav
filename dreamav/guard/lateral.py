"""横向渗透防护：从 Windows 事件日志关联「管理共享访问 → 服务安装 / 计划任务」。

为什么需要
==========
单机上很难看到「横向移动」的完整链路，但 PsExec/SMBExec/atexec 一类工具在
目标机上会留下很固定的顺序：

1. 先用管理员凭据访问 ``C$``/``ADMIN$``/``IPC$``（5140/5145，Security 日志）；
2. 随后安装服务（7045 System 日志 / 4697 Security 日志）或创建计划任务
   （4698 Security 日志）来执行载荷。

把「同一来源 IP / 同一账号」的这两类事件在时间窗内关联，比单独看任何一条
都更有信号。本模块就是这条关联规则的事后检测实现。

规则
====
- ``lateral.remote_service_install``（critical）：窗口内同 IP 的管理共享访问
  → 7045/4697 服务安装。
- ``lateral.remote_task_create``（critical）：窗口内同 IP 的管理共享访问
  → 4698 计划任务创建。
- ``lateral.service_userdir``（high）：7045/4697 的 ``ImagePath`` 落在用户可写
  目录（AppData/Temp/Downloads/Public/ProgramData）；没有 IP 也报。
- ``lateral.admin_share_access``（medium）：5140/5145 命中管理共享且来源非本地；
  默认开启，可配置关闭以避免运维环境刷屏。

能力边界
========
- **纯用户态、事后检测**：轮询 ``wevtutil`` 读取已落盘事件，不能阻止 SMB 连接、
  服务安装或计划任务；本模块没有网络层拦截能力，也不伪装成 IPS。
- 依赖 Windows 审核策略：默认安装的 Windows 通常**不记录** 5140/5145/4697/4698，
  需要在「本地安全策略 → 审核策略」中开启对象访问/共享访问等审核项；7045 属于
  System 日志，通常默认记录，但读取需要管理员权限。
- 事件日志可以被 ``wevtutil cl`` 清空（本仓库命令行规则会对清日志告警）；清空后
  这里只能看到空结果，不能据此判断「没有横向行为」。
- 真实封禁由调用方注入 ``blocker(ip)``；模块本身不直接改防火墙，避免在误判或
  单元测试时动到真实网络配置。``block_s`` 只是本模块的封禁冷却时间。
"""

from __future__ import annotations

import math
import os
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "LateralConfig",
    "LateralEvent",
    "LateralMonitor",
    "LateralRule",
    "SecurityLogSource",
    "RULES",
    "RULE_ADMIN_SHARE_ACCESS",
    "RULE_REMOTE_SERVICE_INSTALL",
    "RULE_REMOTE_TASK_CREATE",
    "RULE_SERVICE_USERDIR",
    "SHARE_EVENT_IDS",
    "SERVICE_EVENT_IDS",
    "TASK_EVENT_IDS",
    "admin_share_name",
    "is_local_ip",
    "parse_event_time",
    "parse_event_xml",
    "parse_wevtutil_xml",
    "service_image_path",
    "user_writable_path",
]

RULE_REMOTE_SERVICE_INSTALL = "lateral.remote_service_install"
RULE_REMOTE_TASK_CREATE = "lateral.remote_task_create"
RULE_SERVICE_USERDIR = "lateral.service_userdir"
RULE_ADMIN_SHARE_ACCESS = "lateral.admin_share_access"

SHARE_EVENT_IDS = frozenset({5140, 5145})
SERVICE_EVENT_IDS = frozenset({4697, 7045})
TASK_EVENT_IDS = frozenset({4698})
SECURITY_EVENT_IDS = frozenset({5140, 5145, 4697, 4698})
SYSTEM_EVENT_IDS = frozenset({7045})

# 去重/记录缓存上界：事件日志轮询会反复读到最近 N 条，靠 EventRecordID 去重。
MAX_SEEN_RECORDS = 4096
DEFAULT_EVENT_COUNT = 100
WEVTUTIL = "wevtutil.exe"

# 用户可写目录（按小写、反斜杠归一化后的子串匹配）。
_USER_WRITABLE_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\programdata\\",
)

_IMAGE_EXT = r"(?:exe|dll|sys|scr|com|bat|cmd|ps1|vbs|js|jse|wsf|msi|hta|lnk)"
_IMAGE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[\\/]|\\\\[^\\/\"\s]+[\\/]|%[^%\"\s]+%[\\/])[^\r\n\"]*?\."
    + _IMAGE_EXT
    + r"\b",
    re.IGNORECASE,
)
_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", re.IGNORECASE)
_EVENT_TAG_RE = re.compile(r"<Event\b.*?</Event>", re.IGNORECASE | re.DOTALL)
_SEVERITY_SCORE = {"critical": 92.0, "high": 80.0, "medium": 55.0}


# ---------------------------------------------------------------- 规则元数据
@dataclass(frozen=True)
class LateralRule:
    """一条横向渗透关联规则的静态说明（供状态/UI 展示）。"""

    id: str
    label: str
    severity: str
    technique: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "severity": self.severity,
            "technique": self.technique,
            "note": self.note,
        }


RULES: tuple[LateralRule, ...] = (
    LateralRule(
        RULE_REMOTE_SERVICE_INSTALL,
        "管理共享访问后远程安装服务",
        "critical",
        "T1021.002",
        "同一来源在窗口内先访问 C$/ADMIN$/IPC$，随后安装服务；常见于 PsExec/SMBExec。",
    ),
    LateralRule(
        RULE_REMOTE_TASK_CREATE,
        "管理共享访问后远程创建计划任务",
        "critical",
        "T1053.005",
        "同一来源在窗口内先访问管理共享，随后创建计划任务；atexec/远程 schtasks 常见。",
    ),
    LateralRule(
        RULE_SERVICE_USERDIR,
        "服务映像位于用户可写目录",
        "high",
        "T1543.003",
        "服务 ImagePath 指向 AppData/Temp/Downloads/Public/ProgramData，正常驱动/服务很少这样部署。",
    ),
    LateralRule(
        RULE_ADMIN_SHARE_ACCESS,
        "远端访问管理共享",
        "medium",
        "T1021.002",
        "管理共享被远端访问本身可能是合法运维；作为关联证据和低置信告警，可配置关闭。",
    ),
)
RULES_BY_ID = {rule.id: rule for rule in RULES}


# ---------------------------------------------------------------- 小工具
def _text(value: Any) -> str:
    """转字符串并去掉 XML/NUL 噪声；``None`` → 空串。"""
    return str(value if value is not None else "").strip().strip("\x00")


def _int(value: Any, default: int = 0) -> int:
    """宽松整数解析；非法值返回 ``default``，绝不抛异常。"""
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        pass
    try:
        return int(_text(value), 0)
    except (TypeError, ValueError):
        return default


def _float(value: Any, default: float = 0.0) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return parsed if math.isfinite(parsed) else default


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "enabled")
    return bool(value)


def _as_tuple(value: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if isinstance(value, str):
        parts = [item for item in re.split(r"[,;\s]+", value) if item]
        return tuple(parts) or default
    try:
        return tuple(str(item).strip() for item in value if str(item).strip())
    except TypeError:
        return default


def _decode_output(raw: Any) -> str:
    """解码 ``wevtutil`` 输出。

    实测（Windows 11 + 中文系统）``wevtutil qe ... /f:xml`` 重定向输出是
    **本地 ANSI 代码页（cp936）**，而不是 UTF-8；先按 UTF-8 试，失败再按
    ``mbcs``/gb18030 解，避免中文字段变成乱码。
    """
    if isinstance(raw, str):
        return raw.lstrip("\ufeff")
    try:
        data = bytes(raw or b"")
    except (TypeError, ValueError):
        return ""
    for encoding in ("utf-8-sig", "mbcs", "gb18030", "latin-1"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace")


def _norm_ip(value: Any) -> str:
    text = _text(value)
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text.strip().lower()


def is_local_ip(ip: str) -> bool:
    """空值/占位符/回环地址视为本地来源。

    只判定回环与占位符（事件里的本机访问通常是 ``-`` 或 ``127.0.0.1``），
    不做主机网卡反查：那会引入网络依赖，也让单元测试不可复现。
    """
    text = _norm_ip(ip)
    if not text or text in ("-", "::", "::1", "0.0.0.0"):
        return True
    if text.startswith("127.") or text.startswith("::ffff:127."):
        return True
    return text == "localhost" or text.endswith(".localhost")


def admin_share_name(share: str) -> str:
    """把 5140/5145 的 ``ShareName`` 归一化成共享名。

    真实事件里的值经常是 ``\\\\*\\C$``，所以取最后一个反斜杠后的部分再比较。
    """
    text = _text(share).replace("/", "\\").rstrip("\\")
    if not text:
        return ""
    return text.rsplit("\\", 1)[-1].strip().lower()


def service_image_path(image: str) -> str:
    """从服务 ``ImagePath`` 中取出可执行文件路径，去掉参数/引号/``\\??\\`` 前缀。"""
    text = _text(image)
    if not text:
        return ""
    if text.lower().startswith("\\??\\"):
        text = text[4:]
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return text[1:end].strip()
    match = _IMAGE_PATH_RE.search(text)
    if match is not None:
        return match.group(0).strip().strip('"')
    return text.split(" ", 1)[0].strip().strip('"')


def user_writable_path(image: str) -> bool:
    """``ImagePath`` 是否落在用户可写目录（AppData/Temp/Downloads/Public/ProgramData）。"""
    path = service_image_path(image) or _text(image)
    if not path:
        return False
    text = path.replace("/", "\\").lower()
    try:
        expanded = os.path.expandvars(text)
    except Exception:  # noqa: BLE001 - 环境变量展开失败不影响字面量判断
        expanded = text
    for candidate in (text, expanded):
        padded = "\\" + candidate.strip("\\") + "\\"
        if any(marker in padded for marker in _USER_WRITABLE_MARKERS):
            return True
    return False


def _field(fields: Mapping[str, str], *names: str) -> str:
    """按不区分大小写的字段名取值；空值和 ``-`` 视为缺失。"""
    lowered = {str(key).lower(): value for key, value in fields.items()}
    for name in names:
        value = lowered.get(name.lower())
        text = _text(value)
        if text and text != "-":
            return text
    return ""


def _same_user(left: str, right: str) -> bool:
    """比较两个账号名；兼容 ``DOMAIN\\user`` 与 ``user`` 写法。"""
    def norm(value: str) -> str:
        text = _text(value).lower()
        if "\\" in text:
            text = text.rsplit("\\", 1)[-1]
        return text

    first, second = norm(left), norm(right)
    return bool(first) and bool(second) and first == second


# ---------------------------------------------------------------- 事件对象
@dataclass(frozen=True)
class LateralEvent:
    """从事件日志归一化出来的一条事件。"""

    event_id: int = 0
    log: str = ""
    timestamp: float = 0.0       # TimeCreated（unix 秒），0 表示解析不到
    record_id: int = 0
    ip: str = ""
    user: str = ""
    share: str = ""
    service: str = ""
    image: str = ""
    task: str = ""
    fields: dict[str, str] = field(default_factory=dict)

    @property
    def is_remote(self) -> bool:
        return bool(_norm_ip(self.ip)) and not is_local_ip(self.ip)

    @property
    def is_share_event(self) -> bool:
        return self.event_id in SHARE_EVENT_IDS

    @property
    def is_service_event(self) -> bool:
        return self.event_id in SERVICE_EVENT_IDS

    @property
    def is_task_event(self) -> bool:
        return self.event_id in TASK_EVENT_IDS

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "log": self.log,
            "timestamp": self.timestamp,
            "record_id": self.record_id,
            "ip": self.ip,
            "user": self.user,
            "share": self.share,
            "service": self.service,
            "image": self.image,
            "task": self.task,
            "fields": dict(self.fields),
        }


# ---------------------------------------------------------------- XML 解析
def _local(tag: Any) -> str:
    """去掉 XML 命名空间，只保留本地标签名。"""
    return str(tag or "").rsplit("}", 1)[-1]


def parse_event_time(value: str) -> float:
    """把事件 ``SystemTime`` 转成 unix 时间；解析失败返回 0.0。"""
    raw = _text(value)
    if not raw:
        return 0.0
    normalized = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        # 兼容 7 位以上小数秒的旧实现
        match = re.match(r"^(.*\.\d{6})\d+(.*)$", normalized)
        if match is None:
            return 0.0
        try:
            parsed = datetime.fromisoformat(match.group(1) + match.group(2))
        except ValueError:
            return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return float(parsed.timestamp())
    except (OSError, OverflowError, ValueError):
        return 0.0


def _system_value(system: ET.Element | None, tag_name: str) -> str:
    if system is None:
        return ""
    for child in system.iter():
        if _local(child.tag) == tag_name:
            return _text(child.text)
    return ""


def _event_from_node(node: ET.Element, log: str,
                     fallback_event_id: int = 0) -> LateralEvent:
    """把单个 ``<Event>`` 元素转成 :class:`LateralEvent`。"""
    system = None
    event_data = None
    for child in list(node):
        name = _local(child.tag)
        if name == "System":
            system = child
        elif name == "EventData":
            event_data = child

    fields: dict[str, str] = {}
    if event_data is not None:
        for data in event_data:
            if _local(data.tag) != "Data":
                continue
            key = _text(data.get("Name") or data.get("name"))
            if key:
                fields[key] = (data.text or "").strip().strip("\x00")
    if not fields:
        # 少数 Provider 把字段包在 UserData/EventXML 里，做一次兜底。
        for data in node.iter():
            if _local(data.tag) != "Data":
                continue
            key = _text(data.get("Name") or "")
            if key and key not in fields:
                fields[key] = (data.text or "").strip().strip("\x00")

    event_id = _int(_system_value(system, "EventID"), 0) or int(fallback_event_id or 0)
    record_id = _int(_system_value(system, "EventRecordID"), 0)
    timestamp = 0.0
    if system is not None:
        for child in system.iter():
            if _local(child.tag) == "TimeCreated":
                timestamp = parse_event_time(child.get("SystemTime") or "")
                break
    channel = _system_value(system, "Channel") or log

    return LateralEvent(
        event_id=event_id,
        log=channel,
        timestamp=timestamp,
        record_id=record_id,
        ip=_field(fields, "IpAddress", "IpAddressV4", "IpAddressV6",
                  "SourceAddress", "ClientAddress"),
        user=_field(fields, "SubjectUserName", "AccountName", "TargetUserName",
                    "UserName"),
        share=_field(fields, "ShareName"),
        service=_field(fields, "ServiceName"),
        image=_field(fields, "ImagePath", "ServiceFileName", "ImageName",
                     "ServiceImagePath"),
        task=_field(fields, "TaskName"),
        fields=fields,
    )


def parse_event_xml(xml_text: str | bytes, *, log: str = "",
                    fallback_event_id: int = 0) -> list[LateralEvent]:
    """解析 ``wevtutil ... /f:xml`` 输出（可能包含多个 ``<Event>``）。

    解析失败/空输入返回 ``[]``，不抛异常；单条事件解析失败只跳过该条。
    """
    text = _decode_output(xml_text).lstrip("\ufeff").replace("\x00", "")
    text = _XML_DECL_RE.sub("", text).strip()
    if not text:
        return []
    nodes: list[ET.Element] = []
    try:
        root = ET.fromstring(text)
        if _local(root.tag) == "Event":
            nodes = [root]
        else:
            nodes = [item for item in root.iter() if _local(item.tag) == "Event"]
    except ET.ParseError:
        # wevtutil 多个事件是并列的 <Event>，没有共同根节点，补一个根再解析。
        try:
            root = ET.fromstring(f"<Events>{text}</Events>")
            nodes = [item for item in root.iter() if _local(item.tag) == "Event"]
        except ET.ParseError:
            nodes = []
            for match in _EVENT_TAG_RE.finditer(text):
                try:
                    nodes.append(ET.fromstring(match.group(0)))
                except ET.ParseError:
                    continue
    events: list[LateralEvent] = []
    for node in nodes:
        try:
            events.append(_event_from_node(node, log, fallback_event_id))
        except Exception:  # noqa: BLE001 - 单条坏数据不能中断整批解析
            continue
    return events


def parse_wevtutil_xml(xml_text: str | bytes, *, log: str = "",
                       fallback_event_id: int = 0) -> list[LateralEvent]:
    """``parse_event_xml`` 的显式别名，语义一致。"""
    return parse_event_xml(xml_text, log=log, fallback_event_id=fallback_event_id)


def _event_sort_key(event: LateralEvent) -> tuple[float, int, str, int]:
    return (float(event.timestamp or 0.0), 0 if event.timestamp else 1,
            str(event.log), int(event.record_id or 0))


# ---------------------------------------------------------------- 日志源
class SecurityLogSource:
    """通过 ``wevtutil`` 读取 Security/System 日志中的横向渗透相关事件。

    每个事件 ID 单独查询，并且明确区分日志：5140/5145/4697/4698 在 Security，
    7045 在 System。权限不足/日志不可读时返回 ``[]`` 并把错误写进 :meth:`status`，
    绝不向调用方抛异常。

    ``runner`` 可注入以便测试：签名 ``runner(args: list[str]) -> (code, stdout,
    stderr)``，``stdout``/``stderr`` 可以是 ``str`` 或 ``bytes``。
    """

    QUERIES: tuple[tuple[str, int], ...] = (
        ("Security", 5140),
        ("Security", 5145),
        ("Security", 4697),
        ("Security", 4698),
        ("System", 7045),
    )

    def __init__(self, *, count: int = DEFAULT_EVENT_COUNT, timeout: float = 8.0,
                 runner: Callable[[list[str]], tuple[int, Any, Any]] | None = None
                 ) -> None:
        self.count = max(1, _int(count, DEFAULT_EVENT_COUNT))
        self.timeout = max(1.0, _float(timeout, 8.0))
        self._runner = runner
        self.error = ""
        self.errors = 0
        self.events = 0
        self.last_read = 0.0
        self._errors_by_query: dict[str, str] = {}

    # ------------------------------------------------------------ 执行
    def _default_runner(self, args: list[str]) -> tuple[int, bytes, bytes]:
        kwargs: dict[str, Any] = {"capture_output": True, "timeout": self.timeout}
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        proc = subprocess.run(args, **kwargs)
        return proc.returncode, proc.stdout or b"", proc.stderr or b""

    def _run(self, args: list[str]) -> tuple[int, Any, Any]:
        runner = self._runner or self._default_runner
        return runner(args)

    def _note_error(self, scope: str, message: str) -> None:
        text = _text(message) or "未知错误"
        self.error = f"{scope}: {text}"
        self.errors += 1
        self._errors_by_query[scope] = text

    def query_args(self, log: str, event_id: int) -> list[str]:
        """构造一条 ``wevtutil`` 查询命令（便于诊断/测试断言）。"""
        query = f"*[System[(EventID={int(event_id)})]]"
        return [
            WEVTUTIL, "qe", str(log), f"/q:{query}", "/f:xml",
            f"/c:{self.count}", "/rd:true",
        ]

    # ------------------------------------------------------------ 读取
    def read(self) -> list[LateralEvent]:
        """读取最近一批相关事件（按事件时间升序）；失败返回空列表。"""
        events: list[LateralEvent] = []
        for log, event_id in self.QUERIES:
            scope = f"{log}/{event_id}"
            args = self.query_args(log, event_id)
            try:
                code, stdout, stderr = self._run(args)
            except Exception as exc:  # noqa: BLE001 - 权限/超时/进程启动失败都不能崩
                self._note_error(scope, f"{type(exc).__name__}: {exc}")
                continue
            if _int(code, -1) != 0:
                detail = _decode_output(stderr).strip() or _decode_output(stdout).strip()
                self._note_error(scope, detail or f"wevtutil 退出码 {code}")
                continue
            try:
                parsed = parse_wevtutil_xml(_decode_output(stdout), log=log,
                                            fallback_event_id=event_id)
            except Exception as exc:  # noqa: BLE001 - 解析失败只影响本查询
                self._note_error(scope, f"解析事件 XML 失败: {type(exc).__name__}: {exc}")
                continue
            events.extend(parsed)
        events.sort(key=_event_sort_key)
        self.events += len(events)
        self.last_read = time.time()
        return events

    # ------------------------------------------------------------ 状态
    def status(self) -> dict[str, Any]:
        return {
            "backend": "wevtutil",
            "queries": [f"{log}/{event_id}" for log, event_id in self.QUERIES],
            "count": self.count,
            "last_read": self.last_read,
            "events": self.events,
            "errors": self.errors,
            "error": self.error,
            "errors_by_query": dict(self._errors_by_query),
        }


# ---------------------------------------------------------------- 配置
@dataclass(frozen=True)
class LateralConfig:
    """横向渗透检测配置；``admin_shares`` 默认 C$/ADMIN$/IPC$。"""

    enabled: bool = True
    window_s: float = 60.0
    block: bool = False
    block_s: float = 900.0
    allow_ips: tuple[str, ...] = ()
    admin_shares: tuple[str, ...] = ("C$", "ADMIN$", "IPC$")
    alert_admin_shares: bool = True
    poll_s: float = 5.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "enabled", bool(self.enabled))
        object.__setattr__(self, "window_s", max(0.0, _float(self.window_s, 60.0)))
        object.__setattr__(self, "block", bool(self.block))
        object.__setattr__(self, "block_s", max(0.0, _float(self.block_s, 900.0)))
        object.__setattr__(self, "allow_ips", tuple(
            item for item in (_norm_ip(ip) for ip in
                              _as_tuple(self.allow_ips, ())) if item))
        object.__setattr__(self, "admin_shares", _as_tuple(
            self.admin_shares, ("C$", "ADMIN$", "IPC$")))
        object.__setattr__(self, "alert_admin_shares", bool(self.alert_admin_shares))
        object.__setattr__(self, "poll_s", max(0.1, _float(self.poll_s, 5.0)))

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | Any | None
                     ) -> "LateralConfig":
        """从 dict 或同名字段对象构造；未知键忽略，非法值回落到默认。"""
        if isinstance(raw, cls):
            return raw

        def pick(name: str, default: Any) -> Any:
            if isinstance(raw, Mapping):
                return raw.get(name, default)
            return getattr(raw, name, default)

        alert = pick("alert_admin_shares", None)
        if alert is None:
            alert = pick("admin_share_alert", True)
        return cls(
            enabled=_as_bool(pick("enabled", True), True),
            window_s=_float(pick("window_s", 60.0), 60.0),
            block=_as_bool(pick("block", False), False),
            block_s=_float(pick("block_s", 900.0), 900.0),
            allow_ips=_as_tuple(pick("allow_ips", ()), ()),
            admin_shares=_as_tuple(pick("admin_shares", ("C$", "ADMIN$", "IPC$")),
                                   ("C$", "ADMIN$", "IPC$")),
            alert_admin_shares=_as_bool(alert, True),
            poll_s=_float(pick("poll_s", 5.0), 5.0),
        )


@dataclass(frozen=True)
class _ShareAccess:
    """窗口内的一条管理共享访问记录（已归一化来源 IP）。"""

    ts: float
    ip: str
    user: str
    share: str
    record_id: int = 0


# ---------------------------------------------------------------- 监控器
class LateralMonitor:
    """横向渗透关联监控（纯用户态、轮询式、可注入时钟/日志源/封禁器）。

    典型用法::

        source = SecurityLogSource()
        monitor = LateralMonitor({"block": True}, guard.record_external_event,
                                 source=source, blocker=block_ip)
        while running:
            monitor.poll()
            time.sleep(monitor.config.poll_s)
    """

    def __init__(
        self,
        config: Mapping[str, Any] | LateralConfig | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        source: Any | None = None,
        blocker: Callable[[str], Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = LateralConfig.from_mapping(config)
        self._on_event = on_event
        self._source = source if source is not None else SecurityLogSource()
        self._blocker = blocker
        self._clock = clock or time.monotonic

        self._lock = threading.Lock()
        self._shares: deque[_ShareAccess] = deque()
        self._recent: deque[tuple[float, str]] = deque()   # (ts, 去重键)
        self._seen_order: deque[tuple[str, int]] = deque()
        self._seen_set: set[tuple[str, int]] = set()
        self._blocked: dict[str, float] = {}               # ip -> 冷却截止(clock)

        self._events = 0
        self._detections = 0
        self._by_rule = {rule.id: 0 for rule in RULES}
        self._blocked_count = 0
        self._block_errors = 0
        self._errors = 0
        self._error = ""
        self._last_poll = 0.0
        self._last_event: dict[str, Any] | None = None

    # ------------------------------------------------------------ 属性
    @property
    def enabled(self) -> bool:
        return bool(self.config.enabled)

    @property
    def source(self) -> Any:
        return self._source

    # ------------------------------------------------------------ 状态
    def status(self) -> dict[str, Any]:
        now = self._safe_now()
        with self._lock:
            events = self._events
            detections = self._detections
            by_rule = dict(self._by_rule)
            blocked_count = self._blocked_count
            block_errors = self._block_errors
            errors = self._errors
            error = self._error
            last_poll = self._last_poll
            last_event = dict(self._last_event) if self._last_event else None
            blocked_ips = [
                {"ip": ip, "remaining_s": round(max(0.0, until - now), 1)}
                for ip, until in sorted(self._blocked.items())
            ]
        source_status: dict[str, Any] = {}
        source = self._source
        if source is not None and hasattr(source, "status"):
            try:
                raw = source.status()
                source_status = dict(raw) if isinstance(raw, Mapping) else {}
            except Exception as exc:  # noqa: BLE001 - 状态读取失败不影响主状态
                source_status = {"error": f"{type(exc).__name__}: {exc}"}
        return {
            "enabled": self.enabled,
            "events": events,
            "detections": detections,
            "by_rule": by_rule,
            "blocked": blocked_count,
            "blocked_ips": blocked_ips,
            "block_errors": block_errors,
            "errors": errors,
            "error": error,
            "last_poll": last_poll,
            "last_event": last_event,
            "window_s": self.config.window_s,
            "rules": [rule.to_dict() for rule in RULES],
            "source": source_status,
        }

    def forget_block(self, ip: str) -> bool:
        """用户手动解除封禁后清除该 IP 的冷却记录（不调用后端）。"""
        name = str(ip or "")
        with self._lock:
            return self._blocked.pop(name, None) is not None

    # ------------------------------------------------------------ 错误/封禁
    def _note_error(self, message: str) -> None:
        text = _text(message) or "未知错误"
        self._error = text
        self._errors += 1

    def _record_checked(self, event: LateralEvent) -> bool:
        """``EventRecordID`` 去重；返回 True 表示这条记录已经处理过。"""
        if not event.record_id:
            return False
        key = (str(event.log or "").lower(), int(event.record_id))
        with self._lock:
            if key in self._seen_set:
                return True
            self._seen_set.add(key)
            self._seen_order.append(key)
            while len(self._seen_order) > MAX_SEEN_RECORDS:
                old = self._seen_order.popleft()
                self._seen_set.discard(old)
        return False

    def _ip_allowed(self, ip: str) -> bool:
        text = _norm_ip(ip)
        return bool(text) and text in self.config.allow_ips

    def _safe_now(self) -> float:
        """读取注入时钟；状态/轮询状态更新不允许因时钟异常中断。"""
        try:
            return float(self._clock())
        except Exception:  # noqa: BLE001 - 时钟异常只影响时间戳展示
            return 0.0

    def _call_blocker(self, ip: str) -> tuple[bool, str]:
        blocker = self._blocker
        if blocker is None:
            return False, "未配置 blocker"
        try:
            result = blocker(ip)
        except Exception as exc:  # noqa: BLE001 - 封禁失败只报告，不打断检测
            return False, f"{type(exc).__name__}: {exc}"
        if isinstance(result, Mapping):
            ok = _as_bool(result.get("ok", True), True)
            return ok, "" if ok else _text(result.get("error")) or "blocker 返回失败"
        if result is False:
            return False, "blocker 返回 False"
        return True, ""

    # ------------------------------------------------------------ 窗口
    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.config.window_s
        while self._shares and self._shares[0].ts < cutoff:
            self._shares.popleft()
        while self._recent and self._recent[0][0] < cutoff:
            self._recent.popleft()
        for ip in [key for key, until in self._blocked.items() if until <= now]:
            del self._blocked[ip]

    def _is_duplicate_locked(self, key: str, now: float) -> bool:
        cutoff = now - self.config.window_s
        return any(item == key and ts >= cutoff for ts, item in self._recent)

    # ------------------------------------------------------------ 关联
    def _match_share_locked(self, event: LateralEvent,
                            now: float) -> _ShareAccess | None:
        """找窗口内先于服务/任务事件的管理共享访问。

        有 IP 时按 IP 关联；没有 IP 时按账号关联。找不到就返回 ``None``，
        调用方不会为事件臆造来源 IP。
        """
        ip = _norm_ip(event.ip)
        use_ip = bool(ip) and not is_local_ip(ip)
        user = event.user
        for record in reversed(self._shares):
            if record.ts > now:
                continue
            if use_ip:
                if record.ip and record.ip == ip:
                    return record
            elif user and _same_user(record.user, user):
                return record
        return None

    # ------------------------------------------------------------ 事件构造
    def _detection(self, event: LateralEvent, rule_id: str, detail: str,
                   **extra: Any) -> dict[str, Any]:
        rule = RULES_BY_ID.get(rule_id) or RULES[0]
        data: dict[str, Any] = {
            "kind": "lateral",
            "action": "observed",
            "path": event.image or event.task or event.share or "",
            "verdict": rule.severity,
            "score": _SEVERITY_SCORE.get(rule.severity, 55.0),
            "detail": detail,
            "rule": rule.id,
            "label": rule.label,
            "technique": rule.technique,
            "event_id": event.event_id,
            "log": event.log,
            "record_id": event.record_id,
            "event_time": event.timestamp,
            "ip": event.ip,
            "user": event.user,
            "share": event.share,
            "service": event.service,
            "image": event.image,
            "task": event.task,
            "window_s": self.config.window_s,
        }
        for key, value in extra.items():
            if value is not None:
                data[key] = value
        return data

    # ------------------------------------------------------------ 规则评估
    def _evaluate_locked(self, event: LateralEvent, now: float
                         ) -> list[tuple[str, dict[str, Any], str]]:
        """返回 ``[(去重键, 检测字典, 需封禁的 IP)]``（锁内调用，不回调外部）。"""
        results: list[tuple[str, dict[str, Any], str]] = []
        if event.event_id in SHARE_EVENT_IDS:
            name = admin_share_name(event.share)
            if not name or not event.is_remote or self._ip_allowed(event.ip):
                return results
            shares = {admin_share_name(item) for item in self.config.admin_shares}
            if name not in shares:
                return results
            self._shares.append(_ShareAccess(
                ts=now, ip=_norm_ip(event.ip), user=event.user,
                share=event.share, record_id=event.record_id))
            if self.config.alert_admin_shares:
                detail = (f"来源 {event.ip} 访问管理共享 {event.share}"
                          f"（账号 {event.user or '未知'}）")
                results.append((f"admin_share|{_norm_ip(event.ip)}",
                                self._detection(event, RULE_ADMIN_SHARE_ACCESS,
                                                detail, ip_source="event"),
                                ""))
            return results

        if event.event_id in SERVICE_EVENT_IDS:
            if user_writable_path(event.image):
                image_path = service_image_path(event.image) or event.image
                key_source = event.service or image_path or f"record:{event.record_id}"
                detail = (f"服务 {event.service or '(未命名)'} 的映像位于用户可写目录："
                          f"{image_path}")
                results.append((f"service_userdir|{key_source.lower()}",
                                self._detection(event, RULE_SERVICE_USERDIR, detail),
                                ""))
            matched = self._match_share_locked(event, now)
            if matched is not None:
                source_ip = matched.ip if not event.is_remote else _norm_ip(event.ip)
                ip_source = "event" if event.is_remote else "user_correlated"
                detail = (
                    f"来源 {source_ip or '未知'} 在 {self.config.window_s:.0f} 秒内先访问"
                    f"管理共享 {matched.share}（账号 {matched.user or '未知'}），"
                    f"随后安装服务 {event.service or '(未命名)'}"
                    f"（ImagePath={event.image or '未知'}）"
                )
                results.append((
                    f"remote_service_install|{source_ip or event.service.lower()}",
                    self._detection(event, RULE_REMOTE_SERVICE_INSTALL, detail,
                                    ip=source_ip, ip_source=ip_source,
                                    correlated_user=matched.user,
                                    correlated_share=matched.share),
                    source_ip,
                ))
            return results

        if event.event_id in TASK_EVENT_IDS:
            matched = self._match_share_locked(event, now)
            if matched is not None:
                source_ip = matched.ip if not event.is_remote else _norm_ip(event.ip)
                ip_source = "event" if event.is_remote else "user_correlated"
                detail = (
                    f"来源 {source_ip or '未知'} 在 {self.config.window_s:.0f} 秒内先访问"
                    f"管理共享 {matched.share}（账号 {matched.user or '未知'}），"
                    f"随后创建计划任务 {event.task or '(未命名)'}"
                )
                results.append((
                    f"remote_task_create|{source_ip or event.task.lower()}",
                    self._detection(event, RULE_REMOTE_TASK_CREATE, detail,
                                    ip=source_ip, ip_source=ip_source,
                                    correlated_user=matched.user,
                                    correlated_share=matched.share),
                    "",
                ))
        return results

    # ------------------------------------------------------------ 入口
    def handle_event(self, event: Any, *, at: float | None = None
                     ) -> list[dict[str, Any]]:
        """处理一条合成/真实事件，返回本次产生的检测（并回调 ``on_event``）。"""
        if not self.enabled:
            return []
        item = self._coerce_event(event)
        if item is None:
            return []
        try:
            now = self._clock() if at is None else float(at)
        except Exception as exc:  # noqa: BLE001 - 注入时钟异常不能打断监控
            self._note_error(f"时钟读取失败: {type(exc).__name__}: {exc}")
            return []
        candidates: list[tuple[str, dict[str, Any], str]] = []
        with self._lock:
            self._events += 1
            self._last_event = item.to_dict()
            self._prune_locked(now)
            try:
                candidates = self._evaluate_locked(item, now)
            except Exception as exc:  # noqa: BLE001 - 规则异常只记录
                self._note_error(f"规则评估失败: {type(exc).__name__}: {exc}")
                return []

        detections: list[dict[str, Any]] = []
        pending_block: list[tuple[dict[str, Any], str]] = []
        with self._lock:
            for key, detection, block_ip in candidates:
                if self._is_duplicate_locked(key, now):
                    continue
                self._recent.append((now, key))
                self._detections += 1
                rule_id = str(detection.get("rule") or "")
                if rule_id in self._by_rule:
                    self._by_rule[rule_id] += 1
                if block_ip and self.config.block:
                    if self._ip_allowed(block_ip):
                        detection["block_status"] = "allow"
                    elif self._blocked.get(block_ip, 0.0) > now:
                        detection["block_status"] = "duplicate"
                    else:
                        detection["block_status"] = "pending"
                        pending_block.append((detection, block_ip))
                detections.append(detection)

        block_results: dict[str, tuple[bool, str]] = {}
        for detection, block_ip in pending_block:
            ok, error = self._call_blocker(block_ip)
            block_results[block_ip] = (ok, error)
            with self._lock:
                if ok:
                    self._blocked[block_ip] = now + self.config.block_s
                    self._blocked_count += 1
                else:
                    self._block_errors += 1
        for detection in detections:
            status = detection.get("block_status")
            if status == "pending":
                ip = _norm_ip(detection.get("ip") or "")
                ok, error = block_results.get(ip, (False, "未执行"))
                detection["blocked"] = ok
                detection["block_status"] = "ok" if ok else "failed"
                if error:
                    detection["block_error"] = error
                    self._note_error(f"封禁 {ip} 失败: {error}")
            elif "blocked" not in detection:
                detection["blocked"] = False
            callback = self._on_event
            if callback is not None:
                try:
                    callback(detection)
                except Exception as exc:  # noqa: BLE001 - 单个回调失败不能中断监控
                    self._note_error(f"告警回调失败: {type(exc).__name__}: {exc}")
        return detections

    def poll(self) -> list[dict[str, Any]]:
        """从日志源拉取一次事件并处理；返回新检测。日志源失败返回 ``[]``。"""
        if not self.enabled:
            return []
        source = self._source
        if source is None or not hasattr(source, "read"):
            self._note_error("日志源不可用（没有 read 方法）")
            return []
        try:
            raw = source.read()
        except Exception as exc:  # noqa: BLE001 - 权限/进程/解析错误都走状态
            self._note_error(f"读取事件日志失败: {type(exc).__name__}: {exc}")
            with self._lock:
                self._last_poll = self._safe_now()
            return []
        try:
            events = [self._coerce_event(item) for item in (raw or [])]
        except Exception as exc:  # noqa: BLE001 - 日志源返回怪异数据也不能崩
            self._note_error(f"事件数据非法: {type(exc).__name__}: {exc}")
            events = []
        detections: list[dict[str, Any]] = []
        for event in sorted((item for item in events if item is not None),
                            key=_event_sort_key):
            if self._record_checked(event):
                continue
            detections.extend(self.handle_event(event))
        with self._lock:
            self._last_poll = self._safe_now()
        return detections

    @staticmethod
    def _coerce_event(item: Any) -> LateralEvent | None:
        """接受 :class:`LateralEvent`、dict 或同名字段对象。"""
        if isinstance(item, LateralEvent):
            return item
        if item is None:
            return None

        def pick(name: str, default: Any = None) -> Any:
            if isinstance(item, Mapping):
                return item.get(name, default)
            return getattr(item, name, default)

        event_id = _int(pick("event_id", pick("EventID", 0)))
        raw_fields = pick("fields", {})
        fields: dict[str, str] = {}
        if isinstance(raw_fields, Mapping):
            fields = {str(key): _text(value) for key, value in raw_fields.items()}
        event = LateralEvent(
            event_id=event_id,
            log=_text(pick("log", "")),
            timestamp=_float(pick("timestamp", 0.0), 0.0),
            record_id=_int(pick("record_id", 0)),
            ip=_text(pick("ip", "")),
            user=_text(pick("user", "")),
            share=_text(pick("share", "")),
            service=_text(pick("service", "")),
            image=_text(pick("image", "")),
            task=_text(pick("task", "")),
            fields=fields,
        )
        if not event.event_id and not any((event.ip, event.user, event.share,
                                           event.service, event.image, event.task)):
            return None
        return event
