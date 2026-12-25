"""ETW-TI（Microsoft-Windows-Threat-Intelligence）行为源。

ETW-TI 是内核 provider，普通会话无权订阅；DreamAV 通过实验性的自保护
（PPL-like EPROCESS patch）让 sidecar 自己获得订阅权限。本模块只做两件事：

- 把 TI 事件映射成跨进程高危行为（远程分配/写入/读内存、APC、线程上下文等）；
- 通过 ``LiveSidecar`` 常驻消费（sidecar 打开每进程 VmLogging、只订阅跨进程
  关键字），失败时明确报告，不假装已启用。

这不是微软 PPL/ELAM 授权：任何内核驱动都能撤销该 patch，事件也可能被
BYOVD/内核漏洞关闭。检测结果只是告警，不是内核拦截。
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import etw_sidecar

PROVIDER_NAME = "Microsoft-Windows-Threat-Intelligence"


@dataclass(frozen=True)
class ThreatIntelRule:
    event_id: str
    operation: str
    severity: str
    score: float
    note: str


# 事件 ID/关键字来自本机 ``wevtutil gp Microsoft-Windows-Threat-Intelligence``
# 清单（Windows 11 26100）。不同 Windows 版本的清单可能变化；规则按 ID 匹配，
# 未知 ID 只计数不告警。
RULES: dict[str, ThreatIntelRule] = {
    "1": ThreatIntelRule("1", "remote_alloc", "high", 82.0,
                         "跨进程分配虚拟内存（VirtualAllocEx 类）"),
    "2": ThreatIntelRule("2", "remote_protect", "high", 84.0,
                         "跨进程修改内存保护（VirtualProtectEx 类）"),
    "3": ThreatIntelRule("3", "remote_mapview", "high", 80.0,
                         "跨进程映射内存视图（MapViewOfFile 类）"),
    "4": ThreatIntelRule("4", "remote_apc", "high", 88.0,
                         "向远程线程排队 APC（APC 注入）"),
    "5": ThreatIntelRule("5", "remote_thread_context", "high", 86.0,
                         "修改远程线程上下文（线程劫持）"),
    "13": ThreatIntelRule("13", "remote_read", "medium", 68.0,
                          "读取其他进程内存（凭据窃取/侦察）"),
    "14": ThreatIntelRule("14", "remote_write", "high", 90.0,
                          "写入其他进程内存（代码注入）"),
    "21": ThreatIntelRule("21", "remote_alloc_kernel_caller", "high", 84.0,
                          "内核调用方跨进程分配内存"),
    "22": ThreatIntelRule("22", "remote_protect_kernel_caller", "high", 86.0,
                          "内核调用方跨进程修改内存保护"),
    "23": ThreatIntelRule("23", "remote_mapview_kernel_caller", "high", 82.0,
                          "内核调用方跨进程映射内存"),
    "24": ThreatIntelRule("24", "remote_apc_kernel_caller", "high", 90.0,
                          "内核调用方向远程线程排队 APC"),
    "25": ThreatIntelRule("25", "remote_thread_context_kernel_caller", "high", 88.0,
                          "内核调用方修改远程线程上下文"),
}

# 本地操作（自身进程）不进入告警面，避免把正常分配/保护当成注入。
LOCAL_EVENT_IDS = {"6", "7", "8", "11", "12", "15", "16", "17", "18", "19", "20",
                   "26", "27", "28"}


def _field(fields: dict[str, Any], *names: str) -> str:
    """TI 字段名在不同 Windows 版本有大小写差异，按不区分大小写查找。"""
    lowered = {str(key).lower(): value for key, value in fields.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None and str(value).strip() not in ("", "-"):
            return str(value)
    return ""


def _pid(value: str) -> int:
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        return 0


def evaluate(event: dict[str, Any]) -> dict[str, Any] | None:
    """把一条 ETW-TI 事件映射成告警；本地操作/未知事件返回 None。"""
    if str(event.get("provider", "")) != PROVIDER_NAME:
        return None
    event_id = str(event.get("event_id", ""))
    if event_id in LOCAL_EVENT_IDS:
        return None
    rule = RULES.get(event_id)
    if rule is None:
        return None
    fields = event.get("fields")
    if not isinstance(fields, dict):
        return None
    calling_pid = _pid(_field(fields, "CallingProcessId", "CallerProcessId",
                              "SourceProcessId", "ProcessId"))
    target_pid = _pid(_field(fields, "TargetProcessId", "TargetPID"))
    if not target_pid:
        return None
    # 远程事件必须真的跨进程；同 PID 的结果交给本地规则，避免误报。
    if calling_pid and calling_pid == target_pid:
        return None
    detail = rule.note
    size = _field(fields, "RegionSize", "Size")
    address = _field(fields, "BaseAddress", "Address")
    protection = _field(fields, "ProtectionMask", "Protection")
    extras = []
    if address:
        extras.append(f"地址 {address}")
    if size:
        extras.append(f"大小 {size}")
    if protection:
        extras.append(f"保护 {protection}")
    if extras:
        detail = f"{detail}（{'，'.join(extras)}）"
    return {
        "provider": PROVIDER_NAME,
        "event_id": event_id,
        "operation": rule.operation,
        "severity": rule.severity,
        "score": rule.score,
        "note": detail,
        "calling_pid": calling_pid,
        "target_pid": target_pid,
        "calling_process": _field(fields, "CallingProcessName", "SourceImage"),
        "target_process": _field(fields, "TargetProcessName", "TargetImage"),
        "calling_create_time": _field(fields, "CallingProcessCreateTime",
                                      "CallerProcessCreateTime"),
        "target_create_time": _field(fields, "TargetProcessCreateTime"),
        "protection": protection,
        "address": address,
        "size": size,
        "desired_access": _field(fields, "DesiredAccess", "GrantedAccess", "AccessMask"),
    }


class ThreatIntelWatcher:
    """常驻 ETW-TI 消费者；start() 失败时明确返回 False。"""

    def __init__(
        self,
        on_hit: Callable[[dict[str, Any]], None],
        *,
        on_error: Callable[[str], None] | None = None,
        executable: Path | str | None = None,
        sidecar_factory: Callable[..., Any] | None = None,
        startup_timeout: float = 4.0,
    ) -> None:
        self._on_hit = on_hit
        self._on_error = on_error
        self._executable = Path(executable) if executable else None
        self._sidecar_factory = sidecar_factory
        self._startup_timeout = max(1.0, float(startup_timeout))
        self._sidecar: Any | None = None
        self.events = 0
        self.hits = 0
        self.parse_errors = 0
        self.unknown_events = 0
        self.error = ""
        self.backend = "etw-ti"
        self._lock = threading.Lock()
        # Serialize start/stop so a repeated start() can never leak a second
        # self-PPL sidecar or race with stop().
        self._lifecycle_lock = threading.RLock()

    def _note_error(self, message: str) -> None:
        text = str(message or "").strip()
        if text and not self.error:
            self.error = text
        if text and self._on_error is not None:
            try:
                self._on_error(f"ETW-TI 行为源：{text}")
            except Exception:  # noqa: BLE001
                pass

    def _on_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events += 1
        hit = evaluate(event)
        if hit is None:
            with self._lock:
                self.unknown_events += 1
            return
        with self._lock:
            self.hits += 1
        try:
            self._on_hit(hit)
        except Exception as exc:  # noqa: BLE001 - 单条告警失败不能杀死消费线程
            self._note_error(f"告警回调失败: {type(exc).__name__}: {exc}")

    def start(self) -> bool:
        with self._lifecycle_lock:
            if self.alive():
                return True
            if self._sidecar_factory is None:
                try:
                    if not etw_sidecar.available():
                        self._note_error("ETW sidecar 不存在，无法启用 ETW-TI")
                        return False
                except Exception as exc:  # noqa: BLE001
                    self._note_error(f"{type(exc).__name__}: {exc}")
                    return False
                factory = etw_sidecar.LiveSidecar
                executable = self._executable or etw_sidecar.sidecar_path()
            else:
                factory = self._sidecar_factory
                executable = self._executable
            sidecar: Any | None = None
            try:
                sidecar = factory(
                    self._on_event,
                    on_error=self._note_error,
                    executable=executable,
                    keywords=etw_sidecar.ETW_TI_REMOTE_KEYWORDS,
                    startup_timeout=self._startup_timeout,
                    provider=etw_sidecar.PROVIDER_ETW_TI,
                    self_ppl=True,
                    enable_vm_logging=True,
                )
                if sidecar.start():
                    self._sidecar = sidecar
                    return True
                status = sidecar.status() if hasattr(sidecar, "status") else {}
                self._note_error(str(status.get("error") or "ETW-TI sidecar 启动失败"))
            except Exception as exc:  # noqa: BLE001
                self._note_error(f"{type(exc).__name__}: {exc}")
            if sidecar is not None:
                try:
                    sidecar.stop(timeout=2.0)
                except Exception:  # noqa: BLE001
                    pass
            return False

    def alive(self) -> bool:
        sidecar = self._sidecar
        return sidecar is not None and bool(sidecar.alive())

    def stop(self, timeout: float = 3.0) -> None:
        with self._lifecycle_lock:
            sidecar = self._sidecar
            self._sidecar = None
        if sidecar is not None:
            try:
                sidecar.stop(timeout=timeout)
            except Exception:  # noqa: BLE001
                pass

    def status(self) -> dict[str, Any]:
        sidecar = self._sidecar
        sidecar_status = sidecar.status() if sidecar is not None else {}
        with self._lock:
            events = self.events
            hits = self.hits
            unknown = self.unknown_events
        return {
            "backend": self.backend,
            "provider": PROVIDER_NAME,
            "running": self.alive(),
            "events": events,
            "hits": hits,
            "unknown_events": unknown,
            "error": self.error,
            "sidecar": sidecar_status,
        }
