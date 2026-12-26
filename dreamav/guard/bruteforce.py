"""暴破攻击防护：从 Security 日志 4625 统计失败登录，按来源 IP 临时封禁。

数据与能力边界
--------------
- 事件源是 Windows 安全日志中的 4625（登录失败）。必须先在「本地安全策略 →
  审核策略 → 审核登录事件」中启用「失败」，否则读到的永远是空列表；这时
  ``status()['source']['events'] == 0`` 只表示「没有数据」，不表示「没有攻击」。
- 读取 Security 日志需要管理员权限。权限不足时 wevtutil 返回非零退出码，本模块
  把 stderr 摘要写进 ``status()['error']``，不抛异常，也不假装已经启用。
- 4625 的 ``IpPort`` 是**客户端源端口**，不是被攻击的服务端口。服务类型优先按
  ``LogonType`` 推断：10（RemoteInteractive）→ RDP，3/8/9（Network）→ SMB；只有
  IpPort 恰好命中 ``protocols`` 配置时才直接用它。因此 1433 SQL、135 RPC、21 FTP
  无法从 4625 可靠区分，会退化成 ``LOGON<类型>`` 标签，状态里不隐藏这一点。
- 真正的封禁由调用方注入 ``blocker(ip)`` / ``unblocker(ip)``：可直接复用
  :mod:`dreamav.network.wfp` 或 :class:`dreamav.cloudmirror.netblock.NetworkBlocker`。
  本模块不直接调用防火墙，也不把 blocker 的失败伪装成成功：失败写进 detection 的
  ``block_error`` 与 ``status()['error']``。
- 去重：优先使用 ``EventRecordID`` 游标，只统计上次轮询之后的新事件；没有
  EventRecordID 的注入源按（时间、IP、用户、状态）指纹去重。重复轮询同一批
  事件不会重复计数、重复告警或重复调用 blocker。
- 时间语义：事件窗口用事件自带的 unix 时间戳（TimeCreated）；封禁到期用注入的
  单调时钟 ``clock``（默认 :func:`time.monotonic`）。两者分离是为了让测试完全
  离线、可复现：不读真实事件日志，也不碰真实防火墙。
- 每次轮询最多读取 ``SecurityLogSource(count=200)`` 条最新事件（上限 1000）。
  两次轮询之间若发生超过该数量的失败登录，最旧的部分会漏计，需要调大 count。
"""

from __future__ import annotations

import ipaddress
import locale
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable

__all__ = [
    "BruteForceConfig",
    "BruteForceMonitor",
    "DEFAULT_PROTOCOLS",
    "EVENT_ID",
    "SecurityLogSource",
    "is_local_ip",
    "normalize_ip",
    "parse_events",
]

EVENT_ID = 4625
DEFAULT_PROTOCOLS: dict[int, str] = {
    3389: "RDP",
    1433: "SQL",
    445: "SMB",
    135: "RPC",
    21: "FTP",
}

# 4625 的 IpPort 是客户端源端口，服务端口只能由登录类型近似推断。
# 10=RemoteInteractive（RDP）、3=Network（SMB）、8=NetworkCleartext、9=NewCredentials。
LOGON_TYPE_PORTS: dict[str, int] = {"10": 3389, "3": 445, "8": 445, "9": 445}

# 回环地址永远不处置：本机自连不是暴破来源，封 127.0.0.1 只会伤到自己。
NEVER_LOCAL_IPS = frozenset({"127.0.0.1", "::1"})

WEVTUTIL_QUERY = f"*[System[(EventID={EVENT_ID})]]"
MAX_EVENTS_PER_QUERY = 1000
MAX_RECENT = 20
MAX_SEEN_SIGNATURES = 2048
UNBLOCK_RETRY_S = 60.0

_EVENT_SPLIT = re.compile(r"(?=<Event[\s>])")
_SYSTEM_TIME = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?$"
)


# ---------------------------------------------------------------- 基础转换
def _as_text(value: Any) -> str:
    """wevtutil 用 ``-`` 表示空值；统一转成空串，其余保留原文。"""
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text in ("-", "\u2014") else text


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "enabled"):
        return True
    if text in ("0", "false", "no", "off", "disabled", ""):
        return False
    return default


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(default)


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _seconds_text(value: float) -> str:
    number = float(value or 0.0)
    if number.is_integer():
        return f"{number:.0f}"
    return f"{number:g}"


# ---------------------------------------------------------------- IP
def normalize_ip(value: Any) -> str:
    """把日志里的 IP 文本规范成可比较的形式；非法/空值返回空串。

    去掉引号与 IPv6 方括号；IPv4-mapped IPv6（``::ffff:1.2.3.4``）还原成 IPv4，
    避免同一来源因写法不同被拆成两个计数桶。非法地址返回空串——无法确认它
    不是本机地址时不参与统计，更不会被送进 blocker。
    """
    text = str(value or "").strip().strip("\"'[]")
    if not text or text == "-":
        return ""
    if "%" in text:
        # IPv6 区域编号（fe80::1%12）只在本机有意义，不能作为防火墙远端地址。
        return ""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return ""
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return str(address)


def is_local_ip(value: Any) -> bool:
    """是否本机/本地网段地址（回环、私网、链路本地、保留、组播、未指定）。"""
    text = normalize_ip(value)
    if not text:
        return False
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if address.is_loopback or address.is_unspecified:
        return True
    return bool(
        address.is_private
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
    )


# ---------------------------------------------------------------- 4625 解析
def _local_name(tag: str) -> str:
    """``{namespace}System`` → ``System``；不带命名空间的标签原样返回。"""
    text = str(tag or "")
    return text.rsplit("}", 1)[-1]


def _parse_system_time(value: Any) -> float:
    """把 ``2026-12-13T01:50:49.8255496Z`` 转成 unix 秒；失败返回 0.0。"""
    match = _SYSTEM_TIME.match(str(value or "").strip())
    if match is None:
        return 0.0
    fraction = (match.group(7) or "")[:6].ljust(6, "0")
    try:
        moment = datetime(
            int(match.group(1)), int(match.group(2)), int(match.group(3)),
            int(match.group(4)), int(match.group(5)), int(match.group(6)),
            int(fraction), tzinfo=timezone.utc,
        )
    except ValueError:
        return 0.0
    seconds = moment.timestamp()
    zone = match.group(8) or ""
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        seconds -= sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    return seconds


def _decode_output(payload: bytes | str | None) -> str:
    """wevtutil 走管道时按控制台代码页（中文系统是 cp936）输出，不是 UTF-8。

    先按 BOM 处理 UTF-16/UTF-8-BOM，再优先按 UTF-8 严格解码；失败时回退到系统
    首选编码/``mbcs``，避免中文用户名/工作站名变成乱码。
    """
    if payload is None:
        return ""
    if isinstance(payload, str):
        return payload
    if not payload:
        return ""
    if payload.startswith((b"\xff\xfe", b"\xfe\xff")):
        return payload.decode("utf-16", "replace")
    if payload.startswith(b"\xef\xbb\xbf"):
        return payload.decode("utf-8-sig", "replace")
    encodings: list[str] = []
    preferred = locale.getpreferredencoding(False) or "utf-8"
    for name in ("utf-8", preferred, "mbcs"):
        if name and name.lower() not in {item.lower() for item in encodings}:
            encodings.append(name)
    for name in encodings:
        try:
            return payload.decode(name)
        except (LookupError, UnicodeDecodeError):
            continue
    return payload.decode("utf-8", "replace")


def _event_fragments(text: str) -> list[str]:
    """``wevtutil /f:xml`` 把多个 ``<Event>`` 直接首尾相接输出，需要逐段解析。"""
    stripped = str(text or "").strip()
    if not stripped:
        return []
    fragments: list[str] = []
    for piece in _EVENT_SPLIT.split(stripped):
        piece = piece.strip()
        if not piece:
            continue
        start = piece.find("<Event")
        if start < 0:
            continue
        end = piece.rfind("</Event>")
        if end < 0:
            continue
        fragments.append(piece[start:end + len("</Event>")])
    return fragments


def _parse_event_xml(fragment: str) -> dict[str, Any] | None:
    """解析单个 4625 事件；非 4625 / 结构不符 / XML 损坏时返回 None。"""
    try:
        root = ET.fromstring(fragment)
    except ET.ParseError:
        return None
    if _local_name(root.tag) != "Event":
        return None
    system: ET.Element | None = None
    event_data: ET.Element | None = None
    for child in root:
        name = _local_name(child.tag)
        if name == "System":
            system = child
        elif name == "EventData":
            event_data = child
    if system is None:
        return None
    event_id = 0
    record_id = 0
    created = ""
    for element in system:
        name = _local_name(element.tag)
        if name == "EventID":
            event_id = _as_int((element.text or "").strip(), 0)
        elif name == "EventRecordID":
            record_id = _as_int((element.text or "").strip(), 0)
        elif name == "TimeCreated":
            created = str(element.attrib.get("SystemTime") or "").strip()
    if event_id != EVENT_ID:
        return None
    data: dict[str, str] = {}
    if event_data is not None:
        for element in event_data:
            if _local_name(element.tag) != "Data":
                continue
            key = str(element.attrib.get("Name") or "").strip().lower()
            if key:
                data[key] = (element.text or "").strip()

    def field(*names: str) -> str:
        for name in names:
            text = _as_text(data.get(name.lower(), ""))
            if text:
                return text
        return ""

    return {
        "event_id": event_id,
        "record_id": record_id,
        "ts": _parse_system_time(created),
        "system_time": created,
        "ip": field("IpAddress"),
        "port": _as_int(field("IpPort"), 0),
        "user": field("TargetUserName"),
        "domain": field("TargetDomainName"),
        "logon_type": field("LogonType"),
        "status": field("Status"),
        "sub_status": field("SubStatus"),
        "workstation": field("WorkstationName"),
        "subject_user": field("SubjectUserName"),
    }


def parse_events(payload: bytes | str | None) -> list[dict[str, Any]]:
    """解析 ``wevtutil qe Security /f:xml`` 的输出，按时间升序返回事件。"""
    text = _decode_output(payload)
    parsed: list[dict[str, Any]] = []
    for fragment in _event_fragments(text):
        event = _parse_event_xml(fragment)
        if event is not None:
            parsed.append(event)
    parsed.sort(key=lambda item: (item.get("ts", 0.0), item.get("record_id", 0)))
    return parsed


# ---------------------------------------------------------------- 日志源
def _default_runner(command: list[str], timeout: float) -> Any:
    return subprocess.run(
        command,
        capture_output=True,
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        check=False,
    )


class SecurityLogSource:
    """通过 wevtutil 读取 Security 日志中最新的 4625 失败登录事件。

    ``runner`` 可注入：接收完整命令行列表，返回带 ``returncode`` / ``stdout`` /
    ``stderr`` 的对象（``subprocess.CompletedProcess`` 即可）。测试不需要真实
    事件日志，也不需要管理员权限。任何读取/解析异常都只记录到 :meth:`status`，
    :meth:`poll` 永远返回列表而不是抛异常。
    """

    def __init__(
        self,
        *,
        count: int = 200,
        runner: Callable[[list[str]], Any] | None = None,
        executable: str = "wevtutil",
        timeout: float = 20.0,
        log_name: str = "Security",
    ) -> None:
        self.count = max(1, min(_as_int(count, 200), MAX_EVENTS_PER_QUERY))
        self.executable = str(executable or "wevtutil")
        self.timeout = max(1.0, _as_float(timeout, 20.0))
        self.log_name = str(log_name or "Security")
        self._runner = runner if runner is not None else partial(
            _default_runner, timeout=self.timeout)
        self._error = ""
        self._errors = 0
        self._queries = 0
        self._parsed = 0
        self._last_query_at = 0.0

    def command(self) -> list[str]:
        """实际执行的命令行；单独暴露便于诊断和离线测试。"""
        return [
            self.executable,
            "qe",
            self.log_name,
            f"/q:{WEVTUTIL_QUERY}",
            "/f:xml",
            f"/c:{self.count}",
            "/rd:true",
        ]

    def _note_error(self, message: str) -> None:
        self._error = str(message or "").strip()
        if self._error:
            self._errors += 1

    def poll(self) -> list[dict[str, Any]]:
        """读取最近事件；失败返回空列表并在 ``status()`` 中留下错误。"""
        self._queries += 1
        self._last_query_at = time.time()
        try:
            proc = self._runner(self.command())
        except Exception as exc:  # noqa: BLE001 - 读取失败不能杀死轮询线程
            self._note_error(f"无法执行 wevtutil：{type(exc).__name__}: {exc}")
            return []
        returncode = getattr(proc, "returncode", None)
        if returncode is None:
            self._note_error("wevtutil 执行器返回了无效结果（缺少 returncode）")
            return []
        stdout = _decode_output(getattr(proc, "stdout", b""))
        stderr = _decode_output(getattr(proc, "stderr", b""))
        if int(returncode) != 0:
            detail = stderr.strip() or "日志不可读（通常需要管理员权限）"
            self._note_error(f"wevtutil 读取 {self.log_name} 失败（rc={returncode}）："
                             f"{detail[:300]}")
            return []
        events = parse_events(stdout)
        self._parsed += len(events)
        if stdout.strip() and not events:
            self._note_error("wevtutil 输出无法解析为 4625 事件 XML")
            return []
        if not self._error:
            return events
        # 之前失败过、这次成功：清掉过期错误，避免 UI 一直显示旧状态。
        self._error = ""
        return events

    def status(self) -> dict[str, Any]:
        return {
            "event_id": EVENT_ID,
            "log": self.log_name,
            "count": self.count,
            "queries": self._queries,
            "events": self._parsed,
            "last_query_at": self._last_query_at,
            "errors": self._errors,
            "error": self._error,
            "note": "4625 需要管理员权限，并需在审核策略中启用「审核登录事件（失败）」；"
                    "events=0 且 error 为空只表示窗口内没有可读的失败登录。",
        }


# ---------------------------------------------------------------- 配置
@dataclass(frozen=True)
class BruteForceConfig:
    """暴破防护配置；``BruteForceConfig.from_settings`` 可解析 JSON 风格的 dict。"""

    enabled: bool = False
    threshold: int = 5
    window_s: float = 300.0
    block_s: float = 600.0
    poll_s: float = 5.0
    allow_ips: tuple[str, ...] = ()
    include_local: bool = False
    protocols: dict[int, str] = field(
        default_factory=lambda: dict(DEFAULT_PROTOCOLS))

    @classmethod
    def from_settings(cls, settings: dict[str, Any] | None) -> "BruteForceConfig":
        cfg = dict(settings or {})
        raw_protocols = cfg.get("protocols")
        protocols: dict[int, str] = {}
        if isinstance(raw_protocols, (dict, list, tuple)):
            items = (raw_protocols.items() if isinstance(raw_protocols, dict)
                     else [tuple(item) for item in raw_protocols
                           if isinstance(item, (list, tuple)) and len(item) == 2])
            for key, value in items:
                port = _as_int(key, 0)
                name = str(value or "").strip()
                if 0 < port <= 65535 and name:
                    protocols[port] = name[:32]
        if not protocols:
            protocols = dict(DEFAULT_PROTOCOLS)
        return cls(
            enabled=_as_bool(cfg.get("enabled"), False),
            threshold=max(1, _as_int(cfg.get("threshold"), 5)),
            window_s=max(1.0, _as_float(cfg.get("window_s"), 300.0)),
            block_s=max(0.0, _as_float(cfg.get("block_s"), 600.0)),
            poll_s=max(1.0, _as_float(cfg.get("poll_s"), 5.0)),
            allow_ips=_parse_allow_ips(cfg.get("allow_ips")),
            include_local=_as_bool(cfg.get("include_local"), False),
            protocols=protocols,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "threshold": self.threshold,
            "window_s": self.window_s,
            "block_s": self.block_s,
            "poll_s": self.poll_s,
            "allow_ips": list(self.allow_ips),
            "include_local": self.include_local,
            "protocols": {str(port): name for port, name in self.protocols.items()},
        }


def _parse_allow_ips(value: Any) -> tuple[str, ...]:
    items: list[str] = []
    if isinstance(value, str):
        items = [part for part in re.split(r"[,;\s]+", value) if part]
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = [str(item) for item in value if item is not None]
    elif value is not None:
        items = [str(value)]
    found: list[str] = []
    for item in items:
        address = normalize_ip(item)
        if address and address not in found:
            found.append(address)
    return tuple(found)


def _result_state(response: Any, action: str) -> tuple[bool, str]:
    """把 blocker/unblocker 的返回值归一成 ``(是否成功, 错误文本)``。

    支持 None/True 表示成功，False 表示失败，dict 读取 ``ok``/``error``，
    字符串按错误文本处理；其余按真值判断。任何返回值都不会让轮询抛异常。
    """
    if response is None or response is True:
        return True, ""
    if response is False:
        return False, f"{action}接口返回失败"
    if isinstance(response, dict):
        if response.get("ok"):
            return True, ""
        return False, str(response.get("error") or f"{action}接口返回失败")[:300]
    if isinstance(response, str):
        text = response.strip()
        return (True, "") if not text else (False, text[:300])
    return bool(response), "" if response else f"{action}接口返回失败"


# ---------------------------------------------------------------- 监控器
class BruteForceMonitor:
    """按 (来源 IP, 协议) 统计 4625，超阈值告警并调用注入的 blocker 临时封 IP。

    ``source`` 默认是 :class:`SecurityLogSource`；也可以注入任何带 ``poll()``
    方法（或本身是零参数 callable）的对象，返回事件 dict 列表。事件 dict 支持
    ``ts``（unix 秒）、``record_id``、``ip``、``port``、``logon_type``、``user``
    等键，缺省值按空处理。

    ``blocker(ip)`` / ``unblocker(ip)`` 由调用方注入；未注入时只告警并在
    ``detection['block_error']`` / ``status()['error']`` 中明确说明。

    ``clock``（默认 :func:`time.monotonic`）用于封禁到期与轮询时间记账；
    ``wall_clock``（默认 :func:`time.time`）只在事件缺少时间戳时兜底。两个时钟
    都可以注入，测试因此不依赖真实时间、事件日志和防火墙。

    ``poll_s`` 只被 :meth:`start` 的后台线程使用；调用方自己驱动 ``poll()`` 时
    按自己的节奏调用即可。``status()['recent']`` 是最近告警，``recent_events``
    是最近原始事件，``error`` 是最近一次错误文本（``errors`` 为累计次数）。
    """

    def __init__(
        self,
        config: BruteForceConfig | dict[str, Any] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        source: Any | None = None,
        blocker: Callable[[str], Any] | None = None,
        unblocker: Callable[[str], Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
        *,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config if isinstance(config, BruteForceConfig) else \
            BruteForceConfig.from_settings(config)
        self._on_event = on_event
        self._source = source if source is not None else SecurityLogSource()
        self._blocker = blocker
        self._unblocker = unblocker
        self._clock = clock
        self._wall_clock = wall_clock
        self._allow = frozenset(self.config.allow_ips)
        self._lock = threading.RLock()
        self._poll_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # 窗口计数：(ip, protocol) -> 事件时间戳列表
        self._hits: dict[tuple[str, str], list[float]] = {}
        # 已经告警过的 (ip, protocol)，解封/封禁到期后清理，允许下一轮重新告警
        self._alerted: set[tuple[str, str]] = set()
        # 当前封禁记录：ip -> {until, blocked, ...}
        self._blocks: dict[str, dict[str, Any]] = {}
        self._recent: list[dict[str, Any]] = []
        self._recent_events: list[dict[str, Any]] = []
        self._seen_signatures: dict[tuple[Any, ...], float] = {}
        self._cursor_rid = 0
        self._last_event_ts = 0.0
        self._events = 0
        self._ignored = 0
        self._detections = 0
        self._unblocks = 0
        self._polls = 0
        self._last_poll_at = 0.0
        self._last_poll_epoch = 0.0
        self._last_poll_events = 0
        self._error = ""
        self._errors = 0

    # ------------------------------------------------------------ 轮询
    def poll(self) -> dict[str, Any]:
        """拉取一次新事件：处理窗口计数、告警、封禁到期解封。

        任何异常都在内部消化并记录到 ``status()['error']``；返回值只用于诊断。
        并发调用时后来者直接跳过（``skipped=True``），不会排队堆叠 wevtutil。
        """
        if not self._poll_lock.acquire(blocking=False):
            with self._lock:
                return self._poll_snapshot(skipped=True, enabled=self.config.enabled)
        enabled = self.config.enabled
        try:
            with self._lock:
                self._polls += 1
                self._last_poll_at = self._clock()
                self._last_poll_epoch = self._wall_clock()
            if not enabled:
                return self._poll_snapshot(skipped=False, enabled=False)
            unblocked = self._release_expired()
            events, error = self._fetch_events()
            if error:
                self._note_error(error)
            consumed = self._consume(events)
            detections = [self._raise_detection(key, bucket)
                          for key, bucket in consumed["candidates"]]
            with self._lock:
                self._last_poll_events = len(events)
            return {
                "ok": not bool(error),
                "enabled": True,
                "skipped": False,
                "fetched": len(events),
                "new": consumed["new"],
                "ignored": consumed["ignored"],
                "detections": detections,
                "unblocked": unblocked,
                "error": error,
            }
        except Exception as exc:  # noqa: BLE001 - 轮询失败不能让 Guard 线程崩
            message = f"暴破防护轮询异常：{type(exc).__name__}: {exc}"
            self._note_error(message)
            return self._poll_snapshot(skipped=False, enabled=enabled, error=message)
        finally:
            self._poll_lock.release()

    def _poll_snapshot(self, *, skipped: bool, enabled: bool,
                       error: str = "") -> dict[str, Any]:
        with self._lock:
            fetched = self._last_poll_events
        return {
            "ok": not bool(error),
            "enabled": bool(enabled),
            "skipped": bool(skipped),
            "fetched": 0,
            "new": 0,
            "ignored": 0,
            "detections": [],
            "unblocked": [],
            "error": error or ("" if skipped else self._error),
            "last_fetched": fetched,
        }

    def _fetch_events(self) -> tuple[list[dict[str, Any]], str]:
        source = self._source
        if source is None:
            return [], "未配置安全日志源"
        fetch = getattr(source, "poll", None)
        if not callable(fetch):
            fetch = source if callable(source) else None
        if fetch is None:
            return [], "安全日志源不可用（缺少 poll()）"
        try:
            payload = fetch()
        except Exception as exc:  # noqa: BLE001 - 读取失败只记录
            return [], f"读取安全日志失败：{type(exc).__name__}: {exc}"
        if payload is None:
            return [], ""
        try:
            events = list(payload)
        except TypeError:
            return [], "安全日志源返回了非可迭代结果"
        clean = [event for event in events if isinstance(event, dict)]
        if len(clean) != len(events):
            self._note_error("安全日志源返回了非 dict 事件，已跳过")
        return clean, ""

    def _consume(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """在事件窗口内累计计数，返回达到阈值且未告警过的 (ip, protocol)。"""
        candidates: list[tuple[tuple[str, str], list[float]]] = []
        fresh = 0
        ignored = 0
        latest_ts = 0.0
        with self._lock:
            for event in events:
                ts = self._accept_locked(event)
                if ts <= 0.0:
                    continue
                fresh += 1
                self._events += 1
                latest_ts = max(latest_ts, ts)
                ip = normalize_ip(event.get("ip"))
                if not ip:
                    ignored += 1
                    self._ignored += 1
                    continue
                if ip in self._allow:
                    ignored += 1
                    self._ignored += 1
                    continue
                if ip in NEVER_LOCAL_IPS:
                    # 回环永远不处置：封 127.0.0.1/::1 只会阻断本机自身通信。
                    ignored += 1
                    self._ignored += 1
                    continue
                if not self.config.include_local and is_local_ip(ip):
                    ignored += 1
                    self._ignored += 1
                    continue
                protocol, port = self._protocol_for(event)
                key = (ip, protocol)
                self._hits.setdefault(key, []).append(ts)
                self._remember_event_locked(ts, event, ip, protocol, port)
            # 窗口基准取「本机当前时间」和「本批最新事件时间」的较大值：日志里
            # 可能夹带补写/时钟偏差事件，但绝不能因此把旧事件当新事件放进来。
            reference = max(self._wall_clock(), latest_ts)
            cutoff = reference - self.config.window_s
            for key in list(self._hits):
                bucket = [item for item in self._hits[key] if item >= cutoff]
                if not bucket:
                    self._hits.pop(key, None)
                    continue
                self._hits[key] = bucket
                if len(bucket) > self.config.threshold and key not in self._alerted:
                    self._alerted.add(key)
                    candidates.append((key, list(bucket)))
        return {"candidates": candidates, "new": fresh, "ignored": ignored}

    def _accept_locked(self, event: dict[str, Any]) -> float:
        """按 EventRecordID 游标（或签名指纹）判断事件是否是新事件。

        返回有效时间戳；``0.0`` 表示重复/陈旧事件。必须在 ``self._lock`` 内调用。
        """
        ts = _as_float(event.get("ts"), 0.0)
        if ts <= 0.0:
            ts = float(self._wall_clock())
        record_id = _as_int(event.get("record_id"), 0)
        if record_id > 0:
            if record_id <= self._cursor_rid and ts <= self._last_event_ts:
                return 0.0
            self._cursor_rid = max(self._cursor_rid, record_id)
        else:
            signature = (
                round(ts, 6), _as_text(event.get("ip")),
                _as_text(event.get("logon_type")), _as_text(event.get("user")),
                _as_text(event.get("workstation")), _as_text(event.get("status")),
                _as_text(event.get("sub_status")),
            )
            if signature in self._seen_signatures:
                return 0.0
            self._seen_signatures[signature] = ts
            while len(self._seen_signatures) > MAX_SEEN_SIGNATURES:
                self._seen_signatures.pop(next(iter(self._seen_signatures)))
        self._last_event_ts = max(self._last_event_ts, ts)
        return ts

    def _protocol_for(self, event: dict[str, Any]) -> tuple[str, int]:
        """推断事件对应的服务名/端口；无法确定时退化成 ``LOGON<类型>`` 标签。"""
        port = _as_int(event.get("port"), 0)
        protocols = self.config.protocols
        if port in protocols:
            return str(protocols[port]), port
        logon_type = _as_text(event.get("logon_type"))
        hint = LOGON_TYPE_PORTS.get(logon_type)
        if hint is not None and hint in protocols:
            return str(protocols[hint]), hint
        return (f"LOGON{logon_type}" if logon_type else "OTHER"), 0

    def _remember_event_locked(self, ts: float, event: dict[str, Any], ip: str,
                               protocol: str, port: int) -> None:
        record = {
            "ts": ts,
            "system_time": _as_text(event.get("system_time")),
            "ip": ip,
            "protocol": protocol,
            "port": port,
            "logon_type": _as_text(event.get("logon_type")),
            "user": _as_text(event.get("user")),
            "domain": _as_text(event.get("domain")),
            "status": _as_text(event.get("status")),
            "sub_status": _as_text(event.get("sub_status")),
            "workstation": _as_text(event.get("workstation")),
            "record_id": _as_int(event.get("record_id"), 0),
        }
        self._recent_events.append(record)
        if len(self._recent_events) > MAX_RECENT:
            del self._recent_events[:-MAX_RECENT]

    # ------------------------------------------------------------ 告警/封禁
    def _raise_detection(self, key: tuple[str, str],
                         bucket: list[float]) -> dict[str, Any]:
        ip, protocol = key
        window_text = _seconds_text(self.config.window_s)
        blocked, block_error = self._block(ip, protocol)
        detail = (f"{window_text} 秒内来自 {ip} 的 {protocol} 登录失败 "
                  f"{len(bucket)} 次，超过阈值 {self.config.threshold}")
        if blocked:
            detail += f"；已临时封禁 {_seconds_text(self.config.block_s)} 秒"
        elif block_error:
            detail += f"；未封禁：{block_error}"
        detection: dict[str, Any] = {
            "rule": "bruteforce.detected",
            "ip": ip,
            "count": len(bucket),
            "protocol": protocol,
            "window_s": self.config.window_s,
            "threshold": self.config.threshold,
            "severity": "high",
            "verdict": "suspicious",
            "detail": detail,
            "first_event_at": bucket[0],
            "last_event_at": bucket[-1],
            "blocked": blocked,
            "block_error": block_error,
            "block_s": self.config.block_s,
        }
        with self._lock:
            self._detections += 1
            self._recent.append(detection)
            if len(self._recent) > MAX_RECENT:
                del self._recent[:-MAX_RECENT]
        if self._on_event is not None:
            try:
                self._on_event(detection)
            except Exception as exc:  # noqa: BLE001 - 单条告警回调失败不能中断轮询
                self._note_error(f"on_event 回调失败：{type(exc).__name__}: {exc}")
        return detection

    def _block(self, ip: str, protocol: str) -> tuple[bool, str]:
        """同一 IP 只调用一次 blocker；失败也在 block_s 内保持冷却，避免刷屏。"""
        with self._lock:
            if ip in self._blocks:
                return False, ""
        if self.config.block_s <= 0:
            return False, "block_s<=0，按配置不封禁"
        if self._blocker is None:
            return False, "未注入 blocker，只告警"
        try:
            response = self._blocker(ip)
        except Exception as exc:  # noqa: BLE001 - blocker 失败只告警
            blocked, error = False, f"blocker 异常：{type(exc).__name__}: {exc}"
        else:
            blocked, error = _result_state(response, "封禁")
        now = self._clock()
        with self._lock:
            self._blocks[ip] = {
                "ip": ip,
                "protocol": protocol,
                "blocked": blocked,
                "blocked_at": now,
                "until": now + self.config.block_s,
                "retry_at": 0.0,
                "error": error if not blocked else "",
            }
        if not blocked:
            self._note_error(f"封禁 {ip} 失败：{error}")
        return blocked, (error if not blocked else "")

    def _release_expired(self) -> list[str]:
        """处理到期封禁：调用一次 unblocker；失败按 ``UNBLOCK_RETRY_S`` 重试。"""
        now = self._clock()
        with self._lock:
            due = [record for record in self._blocks.values()
                   if record.get("until", 0.0) <= now
                   and record.get("retry_at", 0.0) <= now]
        unblocked: list[str] = []
        for record in due:
            ip = str(record.get("ip") or "")
            if not ip:
                continue
            if not record.get("blocked"):
                # blocker 当初失败：没有规则需要撤销，直接清掉状态并允许重新累计。
                self._forget_ip(ip)
                continue
            if self._unblocker is None:
                self._forget_ip(ip)
                self._note_error(f"封禁到期但未注入 unblocker：{ip} 的规则未撤销")
                continue
            try:
                response = self._unblocker(ip)
            except Exception as exc:  # noqa: BLE001 - 解封失败只记录
                blocked, error = False, f"unblocker 异常：{type(exc).__name__}: {exc}"
            else:
                blocked, error = _result_state(response, "解封")
            if blocked:
                self._forget_ip(ip)
                with self._lock:
                    self._unblocks += 1
                unblocked.append(ip)
                continue
            with self._lock:
                record["error"] = error
                record["retry_at"] = now + UNBLOCK_RETRY_S
            self._note_error(f"解封 {ip} 失败：{error}")
        return unblocked

    def _forget_ip(self, ip: str) -> None:
        """清理一个 IP 的封禁状态、窗口计数和告警去重；下一轮从零开始累计。"""
        with self._lock:
            self._blocks.pop(ip, None)
            for key in [item for item in self._hits if item[0] == ip]:
                self._hits.pop(key, None)
            for key in [item for item in self._alerted if item[0] == ip]:
                self._alerted.discard(key)

    def forget_block(self, ip: str) -> bool:
        """用户手动解除封禁后同步清理本地封禁/计数状态（不调用后端）。"""
        name = str(ip or "")
        with self._lock:
            present = name in self._blocks
            self._forget_ip(name)
            return present

    def _note_error(self, message: str) -> None:
        text = str(message or "").strip()
        if not text:
            return
        with self._lock:
            self._errors += 1
            self._error = text

    # ------------------------------------------------------------ 生命周期
    def start(self) -> bool:
        """启动后台轮询线程（按 ``poll_s``）；已禁用或已在运行时返回 False/True。"""
        if not self.config.enabled:
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run, name="guard-bruteforce", daemon=True)
            self._thread.start()
        return True

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll()
            except Exception as exc:  # noqa: BLE001 - poll 已兜底，这里再兜一层
                self._note_error(f"后台轮询异常：{type(exc).__name__}: {exc}")
            if self._stop.wait(self.config.poll_s):
                break

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.ident is not None:
            thread.join(timeout=max(0.1, float(timeout)))
        with self._lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None

    def alive(self) -> bool:
        thread = self._thread
        return bool(thread is not None and thread.is_alive())

    # ------------------------------------------------------------ 状态
    def status(self) -> dict[str, Any]:
        """返回可 JSON 序列化的状态快照：事件/告警/封禁/错误/轮询时间等。"""
        now = self._clock()
        with self._lock:
            recent = [dict(item) for item in self._recent[-MAX_RECENT:]]
            recent_events = [dict(item) for item in self._recent_events[-MAX_RECENT:]]
            blocked = []
            blocked_ips = []
            for record in self._blocks.values():
                item = dict(record)
                item["remaining_s"] = max(0.0, float(record.get("until", 0.0)) - now)
                blocked.append(item)
                if record.get("blocked"):
                    blocked_ips.append(str(record.get("ip") or ""))
            snapshot = {
                "enabled": self.config.enabled,
                "running": self.alive(),
                "events": self._events,
                "ignored": self._ignored,
                "detections": self._detections,
                "recent": recent,
                "recent_events": recent_events,
                "blocked": blocked,
                "blocked_ips": blocked_ips,
                "unblocks": self._unblocks,
                "polls": self._polls,
                "last_poll_at": self._last_poll_at,
                "last_poll_epoch": self._last_poll_epoch,
                "last_poll_events": self._last_poll_events,
                "errors": self._errors,
                "error": self._error,
                **self.config.to_dict(),
            }
        source_status: dict[str, Any] = {}
        source = self._source
        status_fn = getattr(source, "status", None)
        if callable(status_fn):
            try:
                payload = status_fn()
                if isinstance(payload, dict):
                    source_status = dict(payload)
            except Exception as exc:  # noqa: BLE001 - 诊断信息失败不影响主状态
                source_status = {"error": f"{type(exc).__name__}: {exc}"}
        snapshot["source"] = source_status
        source_error = str(source_status.get("error") or "").strip()
        if source_error and not snapshot["error"]:
            # 日志源自己兜住了错误（返回空列表），这里把它提升到顶层，界面不会
            # 因为「events=0」误以为在正常防护。
            snapshot["error"] = f"安全日志源：{source_error}"
        return snapshot
