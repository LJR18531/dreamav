"""系统事件生命周期日志：本体启停原因、进程创建、驱动加载与防火墙变更。

设计要点：
- 进程创建/驱动加载/防火墙变更/系统事件监控启停直接写入
  ``data/logs/guard.jsonl``（与 Guard 审计相同的 JSONL 格式），
  因此日志中心“主动防御”来源无需新增解析器即可检索、按时间筛选与导出；
- 程序本体的启动/退出（``record_app_start`` / ``record_app_exit``）属于运行
  日志，只写 ``dreamav.log``（日志中心“运行日志”来源），不再混进主动防御日志；
- Guard 启动时开启后台轮询：进程创建基于 psutil 快照差分，驱动加载基于
  ``EnumServicesStatusExW``（真实内核驱动服务），防火墙变更基于注册表策略与
  规则快照差分；
- 所有轮询均为只读、异常隔离、有节流上限，任何失败只累加错误计数，不影响
  主动防御主流程；事件始终带 ``persist: true``，确保 important 模式下也落盘。
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
import winreg
from ctypes import wintypes
from pathlib import Path
from typing import Any

_WRITE_LOCK = threading.Lock()

DEFAULT_SETTINGS: dict[str, Any] = {
    "enabled": True,
    "process_create": True,
    "driver_load": True,
    "firewall_change": True,
    "process_interval": 1.5,
    "driver_interval": 4.0,
    "firewall_interval": 8.0,
    "max_process_per_poll": 24,
}

_EVENT_KINDS = {
    "app_start": "system",
    "app_exit": "system",
    "app_exit_abnormal": "system",
    "monitor_started": "system",
    "monitor_stopped": "system",
    "process_create": "process",
    "driver_load": "driver",
    "firewall_change": "firewall",
}


def _short(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[: max(0, limit - 3)] + "..."


def _now_text(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def normalize_event(event_type: str, reason: str = "", *, ts: float | None = None,
                    **extra: Any) -> dict[str, Any]:
    """构造与 LogCenter ``_parse_guard`` 兼容的事件字典。"""
    etype = str(event_type or "event").strip().lower() or "event"
    now = float(ts if ts is not None else time.time())
    label = {
        "app_start": "启动",
        "app_exit": "退出",
        "app_exit_abnormal": "异常退出",
        "monitor_started": "系统事件监控启动",
        "monitor_stopped": "系统事件监控停止",
    }.get(etype)
    detail = _short(reason, 1800) or (label or etype)
    if label and not detail.startswith(label):
        detail = f"{label}：{detail}"
    event: dict[str, Any] = {
        "ts": round(now, 3),
        "time": _now_text(now),
        "kind": _EVENT_KINDS.get(etype, "system"),
        "action": etype,
        "verdict": "error" if etype.endswith("abnormal") else "info",
        "severity": "error" if etype.endswith("abnormal") else "info",
        "rule": f"system_event:{etype}",
        "detail": detail,
        "source": "lifecycle",
        "persist": True,
    }
    for key, value in extra.items():
        if value is None or value == "":
            continue
        if key in ("cmdline", "command_line"):
            event["command_line"] = _short(value, 4000)
        elif key in ("parent_pid", "ppid"):
            try:
                event["parent_pid"] = int(value)
            except (TypeError, ValueError):
                continue
        elif key == "pid":
            try:
                event["pid"] = int(value)
            except (TypeError, ValueError):
                continue
        elif key in ("detail", "reason"):
            continue
        else:
            event[key] = value if isinstance(value, (int, float, bool)) else _short(value, 1000)
    return event


def append_guard_event(log_path: Path | str | None, event: dict[str, Any]) -> bool:
    """线程安全地追加一行 JSON 到 guard.jsonl；失败返回 False 不抛异常。"""
    if log_path is None:
        return False
    path = Path(log_path)
    try:
        line = json.dumps(event, ensure_ascii=False, default=str) + "\n"
        payload = line.encode("utf-8")
        with _WRITE_LOCK:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o644)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
        return True
    except (OSError, TypeError, ValueError):
        return False


def record_system_event(log_path: Path | str | None, event_type: str, reason: str = "",
                        **extra: Any) -> dict[str, Any]:
    """独立记录一次系统生命周期事件（WebApi / app.run 也可直接调用）。"""
    event = normalize_event(event_type, reason, **extra)
    event["_persisted"] = append_guard_event(log_path, event)
    return event


def _app_log_persisted(logger: logging.Logger, level: int) -> bool:
    """判断这条应用生命周期日志是否真的会写入运行日志（dreamav.log）。"""
    if not logger.isEnabledFor(level):
        return False
    node: logging.Logger | None = logger
    while node is not None:
        if node.handlers:
            return True
        if not node.propagate:
            break
        node = node.parent
    return bool(logging.getLogger().handlers)


def _log_app_lifecycle(event_type: str, reason: str = "", **extra: Any) -> dict[str, Any]:
    """应用本体的启动/退出只写运行日志（dreamav.log → 日志中心“运行日志”），不写主动防御日志。"""
    event = normalize_event(event_type, reason, **extra)
    logger = logging.getLogger("dreamav.lifecycle")
    level = logging.ERROR if event_type.endswith("abnormal") else logging.INFO
    verb = {
        "app_start": "程序启动",
        "app_exit": "程序退出",
        "app_exit_abnormal": "程序异常退出",
    }.get(event_type, "程序事件")
    parts = [f"{verb}：{_short(reason, 500) or '—'}"]
    version = extra.get("version")
    if version:
        parts.append(f"版本 {version}")
    if event.get("pid"):
        parts.append(f"PID {event['pid']}")
    process = extra.get("process")
    if process:
        parts.append(str(process))
    message = " · ".join(parts)
    try:
        logger.log(level, message)
        event["_persisted"] = _app_log_persisted(logger, level)
    except Exception:  # noqa: BLE001 - 生命周期日志失败不影响调用方
        event["_persisted"] = False
    event["log_target"] = "app"
    return event


def record_app_start(reason: str = "图形界面启动", **extra: Any) -> dict[str, Any]:
    extra.setdefault("pid", os.getpid())
    return _log_app_lifecycle("app_start", reason, **extra)


def record_app_exit(reason: str = "正常退出", abnormal: bool = False,
                    **extra: Any) -> dict[str, Any]:
    extra.setdefault("pid", os.getpid())
    event_type = "app_exit_abnormal" if abnormal else "app_exit"
    return _log_app_lifecycle(event_type, reason, **extra)


# ------------------------------------------------------------------ Windows 驱动
class _ServiceStatusProcess(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _EnumServiceStatusProcessW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatusProcess", _ServiceStatusProcess),
    ]


def _state_label(state: int) -> str:
    return {
        1: "已停止", 2: "启动中", 3: "停止中", 4: "运行中",
        5: "继续挂起", 6: "暂停挂起", 7: "已暂停",
    }.get(int(state), f"状态 {state}")


class _ProcessEntry32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
_KERNEL32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_KERNEL32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_KERNEL32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
_KERNEL32.Process32FirstW.restype = wintypes.BOOL
_KERNEL32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W)]
_KERNEL32.Process32NextW.restype = wintypes.BOOL
_KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
_KERNEL32.CloseHandle.restype = wintypes.BOOL
_KERNEL32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_KERNEL32.OpenProcess.restype = wintypes.HANDLE
_KERNEL32.GetProcessTimes.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
_KERNEL32.GetProcessTimes.restype = wintypes.BOOL


def _process_creation_time(pid: int) -> float:
    """读取进程创建时间（Unix 秒）；受保护进程或无权限时返回 0.0。"""
    handle = _KERNEL32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return 0.0
    try:
        creation = wintypes.FILETIME()
        exit_time = wintypes.FILETIME()
        kernel = wintypes.FILETIME()
        user = wintypes.FILETIME()
        ok = _KERNEL32.GetProcessTimes(
            handle, ctypes.byref(creation), ctypes.byref(exit_time),
            ctypes.byref(kernel), ctypes.byref(user))
        if not ok:
            return 0.0
        ticks = (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
        return max(0.0, (ticks - 116444736000000000) / 10_000_000.0)
    finally:
        _KERNEL32.CloseHandle(handle)


def _toolhelp_processes() -> dict[int, dict[str, Any]]:
    """毫秒级枚举系统进程基础信息（PID/父 PID/进程名/创建时间）。"""
    snap = _KERNEL32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return {}
    out: dict[int, dict[str, Any]] = {}
    try:
        entry = _ProcessEntry32W()
        entry.dwSize = ctypes.sizeof(_ProcessEntry32W)
        ok = _KERNEL32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            if pid > 4:
                out[pid] = {
                    "pid": pid,
                    "ppid": int(entry.th32ParentProcessID),
                    "name": str(entry.szExeFile or ""),
                    "exe": "",
                    "cmdline": [],
                    "create_time": _process_creation_time(pid),
                }
            entry.dwSize = ctypes.sizeof(_ProcessEntry32W)
            ok = _KERNEL32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _KERNEL32.CloseHandle(snap)
    return out


def enumerate_running_drivers() -> dict[str, dict[str, Any]]:
    """返回当前运行中的内核驱动服务 {服务名: {display_name, state}}。"""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE
    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL
    advapi32.EnumServicesStatusExW.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), wintypes.LPCWSTR,
    ]
    advapi32.EnumServicesStatusExW.restype = wintypes.BOOL

    scm = advapi32.OpenSCManagerW(None, None, 0x0004)  # SC_MANAGER_ENUMERATE_SERVICE
    if not scm:
        return {}
    try:
        service_driver = 0x0000000B
        service_active = 0x00000001
        out: dict[str, dict[str, Any]] = {}
        resume = wintypes.DWORD(0)
        for _ in range(32):  # 分页上限，避免异常情况下死循环
            needed = wintypes.DWORD(0)
            returned = wintypes.DWORD(0)
            ok = advapi32.EnumServicesStatusExW(
                scm, 0, service_driver, service_active, None, 0,
                ctypes.byref(needed), ctypes.byref(returned),
                ctypes.byref(resume), None,
            )
            if ok or needed.value == 0:
                break
            buffer = ctypes.create_string_buffer(needed.value)
            resume.value = 0
            returned = wintypes.DWORD(0)
            ok = advapi32.EnumServicesStatusExW(
                scm, 0, service_driver, service_active, buffer, needed.value,
                ctypes.byref(needed), ctypes.byref(returned),
                ctypes.byref(resume), None,
            )
            if not ok:
                break
            array = ctypes.cast(buffer, ctypes.POINTER(_EnumServiceStatusProcessW))
            for index in range(int(returned.value)):
                row = array[index]
                name = str(row.lpServiceName or "").strip()
                if not name:
                    continue
                state = int(row.ServiceStatusProcess.dwCurrentState)
                if state != 4:  # 只记录真正处于运行中的驱动
                    continue
                out[name] = {
                    "display_name": str(row.lpDisplayName or name),
                    "state": state,
                }
            if int(returned.value) == 0:
                break
        return out
    finally:
        advapi32.CloseServiceHandle(scm)


def driver_image_path(service_name: str) -> str:
    """从服务注册表项读取驱动镜像路径。"""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            rf"SYSTEM\CurrentControlSet\Services\{service_name}",
        ) as key:
            try:
                value, _kind = winreg.QueryValueEx(key, "ImagePath")
            except OSError:
                return ""
            return str(value or "").strip()
    except OSError:
        pass
    return ""


# ------------------------------------------------------------------ 防火墙快照
_FIREWALL_BASE = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
_PROFILE_KEYS = (("域", "DomainProfile"), ("专用", "StandardProfile"), ("公用", "PublicProfile"))


def _reg_dword(key: Any, name: str) -> int | None:
    try:
        value, _kind = winreg.QueryValueEx(key, name)
        return int(value)
    except (OSError, TypeError, ValueError):
        return None


def _firewall_rule_name(raw: str) -> str:
    text = str(raw or "")
    for part in text.split("|"):
        if part.lower().startswith("name="):
            return part[5:].strip() or text[:80]
    return text[:80]


def read_firewall_snapshot() -> dict[str, Any] | None:
    """读取 Windows 防火墙开关、默认动作与规则集合的快照。"""
    profiles: dict[str, dict[str, int | None]] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FIREWALL_BASE) as base:
            for label, sub in _PROFILE_KEYS:
                try:
                    with winreg.OpenKey(base, sub) as key:
                        profiles[label] = {
                            "enabled": _reg_dword(key, "EnableFirewall"),
                            "inbound": _reg_dword(key, "DefaultInboundAction"),
                            "outbound": _reg_dword(key, "DefaultOutboundAction"),
                        }
                except OSError:
                    continue
    except OSError:
        return None
    if not profiles:
        return None
    rules: dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FIREWALL_BASE + r"\FirewallRules") as key:
            index = 0
            while index < 20000:
                try:
                    name, raw, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                value = raw if isinstance(raw, str) else str(raw or "")
                key_name = _firewall_rule_name(value) or str(name)
                rules[key_name] = hashlib.sha1(value.encode("utf-8", "replace")).hexdigest()[:16]
    except OSError:
        rules = {}
    return {"profiles": profiles, "rules": rules}


def _action_label(value: int | None) -> str:
    return {0: "允许", 1: "阻止", 2: "仅入站允许", 3: "仅出站允许"}.get(
        -1 if value is None else int(value), "未知")


class LifecycleMonitor:
    """后台系统事件监控：进程创建、驱动加载与 Windows 防火墙变更。"""

    def __init__(self, data_dir: Path | str, log_path: Path | str | None = None, *,
                 settings: dict[str, Any] | None = None,
                 now_func: Any = None) -> None:
        self.data_dir = Path(data_dir)
        self.log_path = Path(log_path) if log_path else self.data_dir / "logs" / "guard.jsonl"
        self.settings_path = self.data_dir / "guard" / "system_events.json"
        self._now = now_func or time.time
        self._cfg = self._load_settings(settings or {})
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._started_at = 0.0
        self._counters: dict[str, int] = {
            "process_create": 0, "driver_load": 0, "firewall_change": 0,
            "lifecycle": 0, "errors": 0, "events": 0,
        }
        self._last_error = ""
        self._pid_ctime: dict[int, float] = {}
        self._drivers: dict[str, dict[str, Any]] | None = None
        self._firewall: dict[str, Any] | None = None
        self._last_poll: dict[str, float] = {"process": 0.0, "driver": 0.0, "firewall": 0.0}
        self._on_driver_load: Any = None

    def set_driver_callback(self, callback: Any) -> None:
        """设置新驱动加载回调；用于把用户态服务监控接入驱动控制策略。"""
        self._on_driver_load = callback if callable(callback) else None

    # ------------------------------------------------------------ 配置/状态
    def _load_settings(self, override: dict[str, Any]) -> dict[str, Any]:
        cfg = dict(DEFAULT_SETTINGS)
        try:
            raw = json.loads(self.settings_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict):
                cfg.update({k: v for k, v in raw.items() if k in DEFAULT_SETTINGS})
        except (OSError, ValueError, TypeError):
            pass
        cfg.update({k: v for k, v in (override or {}).items() if k in DEFAULT_SETTINGS})
        for key in ("enabled", "process_create", "driver_load", "firewall_change"):
            cfg[key] = bool(cfg.get(key, True))
        for key, low, high in (
            ("process_interval", 0.5, 60.0), ("driver_interval", 1.0, 120.0),
            ("firewall_interval", 2.0, 300.0),
        ):
            try:
                cfg[key] = max(low, min(high, float(cfg.get(key, DEFAULT_SETTINGS[key]))))
            except (TypeError, ValueError):
                cfg[key] = float(DEFAULT_SETTINGS[key])
        try:
            cfg["max_process_per_poll"] = max(1, min(200, int(cfg.get("max_process_per_poll", 24))))
        except (TypeError, ValueError):
            cfg["max_process_per_poll"] = int(DEFAULT_SETTINGS["max_process_per_poll"])
        return cfg

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        merged = dict(self._cfg)
        merged.update({k: v for k, v in (patch or {}).items() if k in DEFAULT_SETTINGS})
        self._cfg = self._load_settings(merged)
        try:
            self.settings_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.settings_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self._cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self.settings_path)
        except OSError:
            pass
        return {"ok": True, "settings": dict(self._cfg), "status": self.status()}

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": bool(self._cfg.get("enabled")),
                "running": bool(self._thread is not None and self._thread.is_alive()),
                "started_at": self._started_at,
                "log_path": str(self.log_path),
                "settings": dict(self._cfg),
                "counters": dict(self._counters),
                "last_error": self._last_error,
                "last_poll": dict(self._last_poll),
                "known_drivers": len(self._drivers or {}),
                "known_processes": len(self._pid_ctime),
                "firewall_rules": len((self._firewall or {}).get("rules") or {}),
            }

    # ------------------------------------------------------------ 启动/停止
    def start(self, reason: str = "主动防御已启动") -> dict[str, Any]:
        if not self._cfg.get("enabled"):
            return {"ok": True, "running": False, "reason": "disabled"}
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return {"ok": True, "running": True}
            self._stop.clear()
            self._started_at = float(self._now())
            self._thread = threading.Thread(
                target=self._run, name="dreamav-system-events", daemon=True)
            self._thread.start()
        self._record("monitor_started", reason,
                     detail=f"系统事件监控已启动：进程创建、驱动加载、Windows 防火墙变更（{reason}）")
        return {"ok": True, "running": True}

    def stop(self, reason: str = "主动防御已停止", timeout: float = 2.5) -> dict[str, Any]:
        thread = self._thread
        self._stop.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.1, float(timeout)))
        alive = bool(thread is not None and thread.is_alive())
        if not alive:
            self._thread = None
        self._record("monitor_stopped", reason,
                     detail=f"系统事件监控已停止（{reason}）")
        return {"ok": not alive, "running": alive}

    # ------------------------------------------------------------ 事件记录
    def _record(self, event_type: str, reason: str, **extra: Any) -> dict[str, Any]:
        event = normalize_event(event_type, reason, ts=self._now(), **extra)
        event["_persisted"] = append_guard_event(self.log_path, event)
        with self._lock:
            self._counters["events"] += 1
            if event_type in self._counters:
                self._counters[event_type] += 1
            elif event_type.startswith("monitor_"):
                self._counters["lifecycle"] += 1
        return event

    def _note_error(self, exc: BaseException) -> None:
        with self._lock:
            self._counters["errors"] += 1
            self._last_error = f"{type(exc).__name__}: {exc}"

    # ------------------------------------------------------------ 轮询主循环
    def _run(self) -> None:
        while not self._stop.is_set():
            now = time.monotonic()
            try:
                if self._cfg.get("process_create") and now >= self._last_poll["process"]:
                    self._last_poll["process"] = now + float(self._cfg["process_interval"])
                    self._poll_processes()
                if self._cfg.get("driver_load") and now >= self._last_poll["driver"]:
                    self._last_poll["driver"] = now + float(self._cfg["driver_interval"])
                    self._poll_drivers()
                if self._cfg.get("firewall_change") and now >= self._last_poll["firewall"]:
                    self._last_poll["firewall"] = now + float(self._cfg["firewall_interval"])
                    self._poll_firewall()
            except Exception as exc:  # noqa: BLE001 - 监控失败不能影响 Guard
                self._note_error(exc)
            self._stop.wait(0.25)

    @staticmethod
    def _snapshot_processes() -> dict[int, dict[str, Any]]:
        """用 Toolhelp 快照枚举进程，仅在发现新 PID 时再读取镜像与命令行。

        psutil.process_iter 会为每个进程读取 PEB 以获取 exe/cmdline，在
        Windows 上单轮可能耗时数秒并占用 GIL；若放在 1.5 秒轮询里会拖慢
        Guard 启动与正常退出。这里热路径只做一次内核快照，成本为毫秒级。
        """
        out = _toolhelp_processes()
        if out:
            return out
        # 回退：极少数受限环境无法创建快照时再使用 psutil（仅基础字段）。
        try:
            import psutil
        except Exception:  # noqa: BLE001
            return {}
        for proc in psutil.process_iter(["pid", "ppid", "name", "create_time"]):
            try:
                info = proc.info or {}
                pid = int(info.get("pid") or 0)
                if pid <= 4:
                    continue
                out[pid] = {
                    "pid": pid,
                    "ppid": int(info.get("ppid") or 0),
                    "name": str(info.get("name") or ""),
                    "exe": "",
                    "cmdline": [],
                    "create_time": float(info.get("create_time") or 0.0),
                }
            except Exception:  # noqa: BLE001
                continue
        return out

    @staticmethod
    def _process_details(pid: int, base: dict[str, Any]) -> dict[str, Any]:
        """按需读取新进程的镜像路径与命令行，失败时退回快照里的基础信息。"""
        info = dict(base)
        info.setdefault("exe", "")
        info.setdefault("cmdline", [])
        try:
            import psutil

            proc = psutil.Process(pid)
            try:
                info["exe"] = proc.exe() or ""
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                pass
            try:
                info["cmdline"] = list(proc.cmdline() or [])
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                pass
            if not info.get("name"):
                try:
                    info["name"] = proc.name() or ""
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    pass
        except Exception:  # noqa: BLE001
            pass
        return info

    def _poll_processes(self) -> int:
        current = self._snapshot_processes()
        with self._lock:
            baseline = not self._pid_ctime
            previous = self._pid_ctime
            new_pids: list[int] = []
            if not baseline:
                for pid, info in current.items():
                    old_ct = previous.get(pid)
                    try:
                        ct = float(info.get("create_time") or 0.0)
                    except (TypeError, ValueError):
                        ct = 0.0
                    if pid not in previous:
                        new_pids.append(pid)
                    elif old_ct and ct and abs(ct - old_ct) > 1.5:
                        # PID 复用：同一 PID 出现了新的创建时间，视为新进程。
                        new_pids.append(pid)
            self._pid_ctime = {}
            for pid, info in current.items():
                try:
                    self._pid_ctime[pid] = float(info.get("create_time") or 0.0)
                except (TypeError, ValueError):
                    self._pid_ctime[pid] = 0.0
        if baseline:
            return 0
        if not new_pids:
            return 0
        new_pids.sort(key=lambda pid: (current.get(pid, {}).get("create_time") or 0.0), reverse=True)
        limit = int(self._cfg.get("max_process_per_poll", 24))
        selected = new_pids[:limit]
        omitted = max(0, len(new_pids) - len(selected))
        for pid in selected:
            info = self._process_details(pid, current.get(pid, {}))
            raw_cmd = info.get("cmdline") or []
            try:
                cmdline = subprocess.list2cmdline([str(x) for x in raw_cmd]) if raw_cmd else ""
            except (TypeError, ValueError):
                cmdline = " ".join(str(x) for x in raw_cmd)
            exe = str(info.get("exe") or "").strip()
            name = str(info.get("name") or "").strip() or (Path(exe).name if exe else f"PID {pid}")
            try:
                ppid = int(info.get("ppid") or 0)
            except (TypeError, ValueError):
                ppid = 0
            detail = f"进程创建：{name}（PID {pid}，父进程 {ppid}）"
            if exe:
                detail += f" · {exe}"
            if cmdline:
                detail += f" · 命令行：{_short(cmdline, 1200)}"
            self._record(
                "process_create", detail, pid=pid, parent_pid=ppid,
                process=exe or name, path=exe, process_name=name,
                command_line=cmdline, command=name,
                omitted=omitted if pid == selected[0] and omitted else None,
            )
        return len(selected)

    def _poll_drivers(self) -> int:
        current = enumerate_running_drivers()
        if not current:
            return 0
        with self._lock:
            baseline = self._drivers is None
            previous = self._drivers or {}
            new_names = [name for name in current if name not in previous]
            self._drivers = current
        if baseline or not new_names:
            return 0
        for name in sorted(new_names)[:40]:
            row = current.get(name, {})
            image = driver_image_path(name)
            display = str(row.get("display_name") or name)
            label = display if display.casefold() == name.casefold() else f"{display}（{name}）"
            detail = f"驱动加载：{label} · {_state_label(int(row.get('state') or 4))}"
            if image:
                detail += f" · {image}"
            self._record(
                "driver_load", detail, service_name=name, display_name=display,
                driver_path=image, path=image, action_scope="audit_only",
            )
            callback = self._on_driver_load
            if callable(callback):
                try:
                    callback(name, dict(row), image)
                except Exception as exc:  # noqa: BLE001 - 驱动控制失败不能中断系统事件日志
                    with self._lock:
                        self._counters["errors"] += 1
                    self._last_error = f"驱动控制回调: {type(exc).__name__}: {exc}"
        return len(new_names)

    def _poll_firewall(self) -> int:
        current = read_firewall_snapshot()
        if current is None:
            return 0
        with self._lock:
            baseline = self._firewall is None
            previous = self._firewall or {}
            self._firewall = current
        if baseline:
            return 0
        old_profiles = previous.get("profiles") or {}
        new_profiles = current.get("profiles") or {}
        changes: list[str] = []
        disabled_any = False
        for label, _sub in _PROFILE_KEYS:
            old = old_profiles.get(label)
            new = new_profiles.get(label)
            if not old or not new:
                continue
            if old.get("enabled") != new.get("enabled"):
                before = "已启用" if old.get("enabled") == 1 else "已停用"
                after = "已启用" if new.get("enabled") == 1 else "已停用"
                changes.append(f"{label}配置防火墙：{before} → {after}")
                if new.get("enabled") != 1:
                    disabled_any = True
            if old.get("inbound") != new.get("inbound"):
                changes.append(f"{label}配置默认入站：{_action_label(old.get('inbound'))} → "
                               f"{_action_label(new.get('inbound'))}")
            if old.get("outbound") != new.get("outbound"):
                changes.append(f"{label}配置默认出站：{_action_label(old.get('outbound'))} → "
                               f"{_action_label(new.get('outbound'))}")
        old_rules = previous.get("rules") or {}
        new_rules = current.get("rules") or {}
        added = sorted(set(new_rules) - set(old_rules))
        removed = sorted(set(old_rules) - set(new_rules))
        modified = sorted(name for name in (set(old_rules) & set(new_rules))
                          if old_rules.get(name) != new_rules.get(name))
        if added:
            sample = "、".join(added[:3]) + (" 等" if len(added) > 3 else "")
            changes.append(f"新增规则 {len(added)} 条（{sample}）")
        if removed:
            sample = "、".join(removed[:3]) + (" 等" if len(removed) > 3 else "")
            changes.append(f"删除规则 {len(removed)} 条（{sample}）")
        if modified:
            sample = "、".join(modified[:3]) + (" 等" if len(modified) > 3 else "")
            changes.append(f"修改规则 {len(modified)} 条（{sample}）")
        if not changes:
            return 0
        detail = "Windows 防火墙配置变更：" + "；".join(changes)
        event = normalize_event(
            "firewall_change", detail, ts=self._now(),
            profiles=", ".join(
                f"{label}={'启用' if (new_profiles.get(label) or {}).get('enabled') == 1 else '停用'}"
                for label, _ in _PROFILE_KEYS if label in new_profiles),
            rules_added=len(added), rules_removed=len(removed), rules_modified=len(modified),
            added_rules="、".join(added[:12]), removed_rules="、".join(removed[:12]),
            modified_rules="、".join(modified[:12]),
        )
        if disabled_any:
            event["verdict"] = "warning"
            event["severity"] = "warning"
        event["_persisted"] = append_guard_event(self.log_path, event)
        with self._lock:
            self._counters["firewall_change"] += 1
            self._counters["events"] += 1
        return 1


__all__ = [
    "DEFAULT_SETTINGS", "LifecycleMonitor", "append_guard_event",
    "driver_image_path", "enumerate_running_drivers", "normalize_event",
    "read_firewall_snapshot", "record_app_exit", "record_app_start",
    "record_system_event",
]