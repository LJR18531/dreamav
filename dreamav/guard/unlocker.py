"""文件解除占用工具（独立安全工具，从文件粉碎中剥离）。

功能：
- 通过 Windows Restart Manager 查询占用目标文件的进程（无需驱动、无需内核权限）；
- 可枚举当前无响应的可见窗口进程，供界面一键定位；
- 结束占用进程前重新扫描确认该 PID 确实持有目标文件句柄，防止误杀；
- 解除占用后自动生成 30 秒“临时程序执行控制”规则，降低服务/启动器竞态拉起概率。

非 Windows 或 API 不可用时返回明确错误，不静默失败。
"""

from __future__ import annotations

import ctypes
import json
import os
import tempfile
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from pathlib import Path
from typing import Any

TEMP_RULE_TTL_S = 30.0
MAX_TEMP_RULES = 128

# Restart Manager 常量
CCH_RM_SESSION_KEY = 32
CCH_RM_MAX_APP_NAME = 255
CCH_RM_MAX_SVC_NAME = 63
RM_INVALID_SESSION = -1
ERROR_SUCCESS = 0
ERROR_MORE_DATA = 234
RM_APP_TYPE_NAMES = {
    0: "unknown", 1: "main_window", 2: "other_window", 3: "service",
    4: "explorer", 5: "console", 6: "critical",
}


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", _FILETIME)]


class _RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("Process", _RM_UNIQUE_PROCESS),
        ("strAppName", wintypes.WCHAR * (CCH_RM_MAX_APP_NAME + 1)),
        ("strServiceShortName", wintypes.WCHAR * (CCH_RM_MAX_SVC_NAME + 1)),
        ("ApplicationType", wintypes.DWORD),
        ("AppStatus", wintypes.DWORD),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    ]


def _process_image(pid: int) -> str:
    if os.name != "nt" or pid <= 0:
        return ""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return ""
        try:
            size = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(size.value)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return buf.value
            return ""
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return ""


def _query_restart_manager(path: str) -> list[dict[str, Any]]:
    """调用 Windows Restart Manager 枚举占用指定文件的进程。"""
    if os.name != "nt":
        raise RuntimeError("文件解除占用仅支持 Windows")
    rstrtmgr = ctypes.WinDLL("rstrtmgr", use_last_error=True)
    session = wintypes.DWORD()
    key = ctypes.create_unicode_buffer(CCH_RM_SESSION_KEY + 1)
    rstrtmgr.RmStartSession.argtypes = [
        ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.LPWSTR]
    rstrtmgr.RmStartSession.restype = wintypes.DWORD
    rstrtmgr.RmRegisterResources.argtypes = [
        wintypes.DWORD, wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR),
        wintypes.UINT, ctypes.c_void_p, wintypes.UINT, ctypes.c_void_p]
    rstrtmgr.RmRegisterResources.restype = wintypes.DWORD
    rstrtmgr.RmGetList.argtypes = [
        wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
        ctypes.POINTER(_RM_PROCESS_INFO), ctypes.POINTER(wintypes.DWORD)]
    rstrtmgr.RmGetList.restype = wintypes.DWORD
    rstrtmgr.RmEndSession.argtypes = [wintypes.DWORD]
    rstrtmgr.RmEndSession.restype = wintypes.DWORD

    code = rstrtmgr.RmStartSession(ctypes.byref(session), 0, key)
    if code != ERROR_SUCCESS:
        raise RuntimeError(f"RmStartSession 失败: {code}")
    try:
        resource = ctypes.c_wchar_p(path)
        code = rstrtmgr.RmRegisterResources(session, 1, ctypes.byref(resource), 0, None, 0, None)
        if code != ERROR_SUCCESS:
            raise RuntimeError(f"RmRegisterResources 失败: {code}")
        needed = wintypes.UINT(0)
        count = wintypes.UINT(0)
        reasons = wintypes.DWORD(0)
        code = rstrtmgr.RmGetList(session, ctypes.byref(needed), ctypes.byref(count),
                                  None, ctypes.byref(reasons))
        if code == ERROR_SUCCESS and needed.value == 0:
            return []
        if code not in (ERROR_SUCCESS, ERROR_MORE_DATA):
            raise RuntimeError(f"RmGetList 失败: {code}")
        alloc = max(1, int(needed.value))
        infos = (_RM_PROCESS_INFO * alloc)()
        count = wintypes.UINT(alloc)
        code = rstrtmgr.RmGetList(session, ctypes.byref(needed), ctypes.byref(count),
                                  infos, ctypes.byref(reasons))
        if code == ERROR_MORE_DATA:
            infos = (_RM_PROCESS_INFO * max(1, int(needed.value)))()
            count = wintypes.UINT(max(1, int(needed.value)))
            code = rstrtmgr.RmGetList(session, ctypes.byref(needed), ctypes.byref(count),
                                      infos, ctypes.byref(reasons))
        if code != ERROR_SUCCESS:
            raise RuntimeError(f"RmGetList 失败: {code}")
        out: list[dict[str, Any]] = []
        seen: set[int] = set()
        for index in range(int(count.value)):
            info = infos[index]
            pid = int(info.Process.dwProcessId)
            if pid <= 0 or pid in seen:
                continue
            seen.add(pid)
            out.append({
                "pid": pid,
                "name": str(info.strAppName or ""),
                "service": str(info.strServiceShortName or ""),
                "path": _process_image(pid),
                "application_type": RM_APP_TYPE_NAMES.get(int(info.ApplicationType), "unknown"),
                "restartable": bool(info.bRestartable),
                "status": int(info.AppStatus),
            })
        return out
    finally:
        try:
            rstrtmgr.RmEndSession(session)
        except Exception:
            pass


def _enum_hung_windows() -> list[dict[str, Any]]:
    if os.name != "nt":
        raise RuntimeError("无响应进程扫描仅支持 Windows")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    result: list[dict[str, Any]] = []
    seen: set[int] = set()

    def _cb(hwnd: int, _lparam: int) -> bool:
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            if not user32.IsHungAppWindow(hwnd):
                return True
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value and pid.value not in seen:
                seen.add(pid.value)
                length = user32.GetWindowTextLengthW(hwnd)
                buf = ctypes.create_unicode_buffer(max(1, length + 1))
                user32.GetWindowTextW(hwnd, buf, max(1, length + 1))
                result.append({
                    "pid": int(pid.value),
                    "title": buf.value,
                    "path": _process_image(int(pid.value)),
                })
        except Exception:
            pass
        return True

    user32.EnumWindows.argtypes = [EnumWindowsProc, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.EnumWindows(EnumWindowsProc(_cb), 0)
    return result


class FileUnlockService:
    """文件占用扫描、进程结束与 30 秒临时执行控制规则。"""

    def __init__(self, *, clock: Callable[[], float] | None = None,
                 query_lockers: Callable[[str], list[dict[str, Any]]] | None = None,
                 terminator: Callable[[int], bool] | None = None,
                 state_path: Path | str | None = None) -> None:
        self._clock = clock or time.time
        self._query_lockers = query_lockers or _query_restart_manager
        self._terminator = terminator or self._default_terminate
        self._lock = threading.RLock()
        self._temp_rules: list[dict[str, Any]] = []
        self._last_scan: dict[str, Any] = {}
        self._state_path = Path(state_path) if state_path else None
        self._state_mtime = 0.0
        self._load_state_locked()

    @staticmethod
    def _default_terminate(pid: int) -> bool:
        if os.name != "nt":
            raise RuntimeError("结束进程仅支持 Windows")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        PROCESS_TERMINATE = 0x0001
        handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
        if not handle:
            raise RuntimeError(f"无法打开进程 {pid}（权限不足或进程已退出）")
        try:
            ok = bool(kernel32.TerminateProcess(handle, 1))
            if not ok:
                raise RuntimeError(f"结束进程 {pid} 失败（错误码 {ctypes.get_last_error()}）")
            return True
        finally:
            kernel32.CloseHandle(handle)

    def _load_state_locked(self) -> None:
        """从共享状态文件同步临时规则，供 Guard 与安全中心跨实例消费。"""
        path = self._state_path
        if path is None:
            return
        try:
            mtime = path.stat().st_mtime
        except OSError:
            self._state_mtime = 0.0
            return
        if mtime == self._state_mtime and self._temp_rules:
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return
        rows = data.get("rules") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            return
        valid = []
        for row in rows:
            if isinstance(row, dict) and row.get("process_path"):
                valid.append(dict(row))
        self._temp_rules = valid[-MAX_TEMP_RULES:]
        self._state_mtime = mtime

    def _save_state_locked(self) -> None:
        path = self._state_path
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps({"version": 1, "rules": self._temp_rules},
                                 ensure_ascii=False, indent=2)
            fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, path)
            finally:
                try:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
                except OSError:
                    pass
            try:
                self._state_mtime = path.stat().st_mtime
            except OSError:
                self._state_mtime = 0.0
        except OSError:
            # 状态落盘失败不影响内存中的即时规则。
            pass

    def _purge_locked(self) -> None:
        self._load_state_locked()
        now = self._clock()
        before = len(self._temp_rules)
        self._temp_rules = [r for r in self._temp_rules if float(r.get("expires_at") or 0) > now]
        if len(self._temp_rules) != before:
            self._save_state_locked()

    def scan(self, path: str) -> dict[str, Any]:
        """扫描哪些进程正在占用指定文件。"""
        text = str(path or "").strip().strip('"')
        if not text:
            return {"ok": False, "error": "请提供文件路径"}
        target = Path(os.path.expandvars(os.path.expanduser(text)))
        if not target.exists():
            return {"ok": False, "error": f"文件不存在: {text}", "exists": False,
                    "path": str(target), "locked": False, "processes": []}
        resolved = str(target.resolve())
        try:
            processes = self._query_lockers(resolved)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"扫描占用失败: {type(exc).__name__}: {exc}",
                    "path": resolved, "exists": True, "locked": False, "processes": []}
        cleaned: list[dict[str, Any]] = []
        seen: set[int] = set()
        for item in processes or []:
            if not isinstance(item, dict):
                continue
            try:
                pid = int(item.get("pid") or 0)
            except (TypeError, ValueError):
                continue
            if pid <= 0 or pid in seen:
                continue
            seen.add(pid)
            cleaned.append({
                "pid": pid,
                "name": str(item.get("name") or Path(str(item.get("path") or "")).name or f"PID {pid}"),
                "path": str(item.get("path") or ""),
                "service": str(item.get("service") or ""),
                "application_type": str(item.get("application_type") or "unknown"),
                "restartable": bool(item.get("restartable")),
            })
        result = {
            "ok": True,
            "path": resolved,
            "exists": True,
            "locked": bool(cleaned),
            "processes": cleaned,
            "scanned_at": self._clock(),
        }
        with self._lock:
            self._last_scan = dict(result)
        return result

    def scan_unresponsive(self) -> dict[str, Any]:
        """列出当前无响应的可见窗口进程。"""
        try:
            items = _enum_hung_windows()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "processes": []}
        return {"ok": True, "processes": items, "count": len(items)}

    def _add_temp_rule_locked(self, process_path: str, *, source_file: str,
                              pid: int) -> dict[str, Any] | None:
        exe = str(process_path or "").strip()
        if not exe:
            return None
        now = self._clock()
        base = Path(exe).name.casefold()
        rule = {
            "id": f"tempexec_{int(now)}_{pid}",
            "type": "program_execution_control",
            "scope": "temporary",
            "expires_at": now + TEMP_RULE_TTL_S,
            "ttl_s": TEMP_RULE_TTL_S,
            "process_path": exe,
            "process_name": Path(exe).name,
            "source_file": source_file,
            "pid": pid,
            "reason": "文件解除占用后的 30 秒临时程序执行控制，防止服务竞态拉起",
            "created_at": now,
        }
        # 同进程只保留一条，避免重复点击堆积
        self._temp_rules = [
            r for r in self._temp_rules
            if not (Path(str(r.get("process_path") or "")).name.casefold() == base
                    and r.get("process_path"))
        ]
        self._temp_rules.append(rule)
        if len(self._temp_rules) > MAX_TEMP_RULES:
            self._temp_rules = self._temp_rules[-MAX_TEMP_RULES:]
        self._save_state_locked()
        return dict(rule)

    def terminate(self, path: str, pid: int) -> dict[str, Any]:
        """结束确认占用目标文件的进程，并登记 30 秒临时执行控制规则。"""
        try:
            target_pid = int(pid)
        except (TypeError, ValueError):
            return {"ok": False, "error": "无效的进程 PID"}
        scan = self.scan(path)
        if not scan.get("ok"):
            return scan
        match = next((p for p in scan.get("processes", []) if int(p.get("pid") or 0) == target_pid), None)
        if match is None:
            return {"ok": False, "error": "进程当前未占用该文件，请重新扫描",
                    "path": scan.get("path", ""), "pid": target_pid}
        if target_pid == os.getpid():
            return {"ok": False, "error": "不能结束 DreamAV 自身进程"}
        try:
            self._terminator(target_pid)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"结束进程失败: {type(exc).__name__}: {exc}",
                    "pid": target_pid}
        proc_path = str(match.get("path") or "")
        with self._lock:
            self._purge_locked()
            temp_rule = self._add_temp_rule_locked(
                proc_path, source_file=str(scan.get("path") or ""), pid=target_pid)
        rescans = self.scan(path)
        return {
            "ok": True,
            "terminated": {"pid": target_pid, "name": match.get("name", ""), "path": proc_path},
            "temp_rule": temp_rule,
            "temp_rule_ttl_s": TEMP_RULE_TTL_S,
            "still_locked": bool(rescans.get("locked")),
            "processes": rescans.get("processes", []),
        }

    def temp_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            self._purge_locked()
            now = self._clock()
            return [{**r, "remaining_s": max(0, round(float(r["expires_at"]) - now, 1))}
                    for r in self._temp_rules]

    def is_temp_blocked(self, process_path: str) -> dict[str, Any] | None:
        exe = os.path.normcase(str(process_path or "").strip())
        if not exe:
            return None
        with self._lock:
            self._purge_locked()
            now = self._clock()
            for rule in reversed(self._temp_rules):
                if os.path.normcase(str(rule.get("process_path") or "")) == exe:
                    return {**rule, "remaining_s": max(0, round(float(rule["expires_at"]) - now, 1))}
        return None

    def clear_temp_rules(self) -> dict[str, Any]:
        with self._lock:
            self._load_state_locked()
            count = len(self._temp_rules)
            self._temp_rules.clear()
            self._save_state_locked()
            return {"ok": True, "cleared": count}