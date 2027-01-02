"""弹窗窗口巡检与规则拦截（原创，只隐藏匹配的可见顶层窗口）。

- 默认没有任何规则，不会自动拦截；
- 规则由用户显式配置（进程名 / 标题关键字 / 窗口类名，可组合，全部匹配才命中）；
- ``scan`` 只读枚举当前可见且有标题的顶层窗口；
- ``apply_once`` 必须显式 ``confirm is True`` 才执行，且只调用 ShowWindow(SW_HIDE)
  隐藏命中的窗口，**不结束任何进程**、不修改注册表、不自动后台循环拦截；
- 不信任客户端传入的窗口句柄：执行时重新枚举窗口并按规则匹配。
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

_MAX_WINDOWS = 300
_MAX_RULES = 200
_SW_HIDE = 0
_GWL_OWNER = 4
_SKIP_CLASSES = {"Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"}
_SHELL_TITLES = {"Program Manager"}
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _clean_text(value: Any, limit: int, *, field: str) -> str:
    text = str(value or "").strip()
    if _CTRL_RE.search(text):
        raise ValueError(f"{field} 不能包含控制字符")
    if len(text) > limit:
        raise ValueError(f"{field} 过长（最多 {limit} 个字符）")
    return text


def _is_user_writable(path: str) -> bool:
    if not path or os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\ProgramFilesDir",
            0, winreg.KEY_READ,
        ) as key:
            pf = str(winreg.QueryValueEx(key, "")[0] or r"C:\Program Files").rstrip("\\/").lower()
    except OSError:
        pf = r"c:\program files"
    low = os.path.abspath(path).lower()
    protected_roots = [
        pf, pf + " (x86)", r"c:\windows",
        os.path.join(os.environ.get("LOCALAPPDATA", r"c:\users\default\appdata\local"),
                     "Programs").lower(),
    ]
    if any(low == r or low.startswith(r + "\\") for r in protected_roots):
        return False
    return True


def _query_process_path(pid: int, kernel32: Any, cache: dict[int, str]) -> str:
    if pid in cache:
        return cache[pid]
    path = ""
    if os.name == "nt" and pid > 4:
        handle = kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if handle:
            try:
                size = ctypes.c_ulong(1024)
                buf = ctypes.create_unicode_buffer(size.value)
                if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    path = buf.value
            finally:
                kernel32.CloseHandle(handle)
    cache[pid] = path
    return path


def enumerate_windows(limit: int = _MAX_WINDOWS,
                      *, include_shell: bool = False) -> list[dict[str, Any]]:
    """Enumerate visible, titled top-level windows on Windows (read-only)."""
    if os.name != "nt":
        return []
    try:
        from ctypes import wintypes
    except Exception:  # noqa: BLE001
        return []
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except OSError:
        return []

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetWindow.restype = wintypes.HWND
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    out: list[dict[str, Any]] = []
    path_cache: dict[int, str] = {}
    cap = max(1, min(int(limit or _MAX_WINDOWS), _MAX_WINDOWS))

    def _callback(hwnd: Any, _lparam: Any) -> bool:
        try:
            if len(out) >= cap:
                return False
            if not user32.IsWindowVisible(hwnd):
                return True
            length = int(user32.GetWindowTextLengthW(hwnd) or 0)
            if length <= 0:
                return True
            title_buf = ctypes.create_unicode_buffer(min(length, 512) + 2)
            user32.GetWindowTextW(hwnd, title_buf, len(title_buf))
            title = (title_buf.value or "").strip()
            if not title or len(title) > 512:
                return True
            cls_buf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls_buf, len(cls_buf))
            cls = (cls_buf.value or "").strip()
            if (not include_shell) and (cls in _SKIP_CLASSES or title in _SHELL_TITLES):
                return True
            pid_dw = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_dw))
            pid = int(pid_dw.value)
            path = _query_process_path(pid, kernel32, path_cache)
            hwnd_int = int(hwnd or 0)
            out.append({
                "hwnd": hex(hwnd_int),
                "pid": pid,
                "process_name": os.path.basename(path) if path else ("System" if pid == 4 else ""),
                "process_path": path,
                "title": title[:200],
                "class_name": cls[:100],
                "has_owner": bool(user32.GetWindow(hwnd, _GWL_OWNER)),
                "user_writable": _is_user_writable(path),
            })
        except Exception:  # noqa: BLE001 - 单个窗口失败不影响枚举
            return True
        return True

    try:
        cb = WNDENUMPROC(_callback)
        user32.EnumWindows(cb, 0)
    except Exception:  # noqa: BLE001
        return []
    return out


def _hide_window(hwnd: Any) -> bool:
    if os.name != "nt":
        return False
    try:
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.IsWindow.argtypes = [wintypes.HWND]
        user32.IsWindow.restype = wintypes.BOOL
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.ShowWindow.restype = wintypes.BOOL
        value = int(hwnd, 16) if isinstance(hwnd, str) else int(hwnd)
        handle = wintypes.HWND(value)
        if not user32.IsWindow(handle):
            return False
        user32.ShowWindow(handle, _SW_HIDE)
        # ShowWindow 返回值表示窗口之前是否可见而不是成功与否，按实际可见状态复核。
        return not bool(user32.IsWindowVisible(handle))
    except Exception:  # noqa: BLE001
        return False


class PopupGuard:
    """Persist user-defined popup rules and hide matching visible windows on demand."""

    def __init__(self, state_path: str | Path, *,
                 notification_sink: Callable[[dict[str, Any]], Any] | None = None) -> None:
        self._path = Path(state_path)
        self._lock = threading.RLock()
        self._rules: list[dict[str, Any]] = []
        self._notification_sink = notification_sink
        self._load()

    def set_notification_sink(self, sink: Callable[[dict[str, Any]], Any] | None) -> None:
        """接入现有通知中心（如 ExperienceCenter.push_notification）。

        sink 接收事件字典，返回任意结果（通常为 push_notification 的返回值）。
        通知是否真正弹出由通知中心的静音应用/静默分类/免打扰/桌面通知设置决定。
        """
        self._notification_sink = sink

    # ------------------------------------------------------------- persistence
    def _load(self) -> None:
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._rules = []
            return
        rules = raw.get("rules") if isinstance(raw, dict) else raw
        out: list[dict[str, Any]] = []
        for item in rules or []:
            if not isinstance(item, dict) or len(out) >= _MAX_RULES:
                continue
            try:
                out.append(self._normalize_rule(item, rule_id=item.get("id")))
            except ValueError:
                continue
        self._rules = out

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_name(self._path.name + f".tmp.{os.getpid()}")
        payload = {"version": 1, "rules": self._rules,
                   "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self._path)

    @staticmethod
    def _normalize_rule(rule: dict[str, Any], *, rule_id: Any = None) -> dict[str, Any]:
        if not isinstance(rule, dict):
            raise ValueError("规则格式无效")
        process = _clean_text(rule.get("process"), 120, field="进程名")
        if process:
            process = os.path.basename(process.replace("/", "\\")).strip()
            if not process or process in (".", ".."):
                raise ValueError("进程名无效")
        title = _clean_text(rule.get("title"), 120, field="标题关键字")
        cls = _clean_text(rule.get("class_name"), 100, field="窗口类名")
        if not (process or title or cls):
            raise ValueError("进程名、标题关键字、窗口类名至少填写一项")
        enabled = rule.get("enabled", True)
        if not isinstance(enabled, bool):
            enabled = bool(enabled)
        notify = rule.get("notify", True)
        if not isinstance(notify, bool):
            notify = True
        rid = str(rule_id or "").strip()
        if not rid or not re.fullmatch(r"[A-Za-z0-9_-]{4,40}", rid):
            rid = "pop_" + uuid.uuid4().hex[:12]
        note = _clean_text(rule.get("note"), 200, field="备注")
        return {
            "id": rid, "process": process, "title": title,
            "class_name": cls, "enabled": enabled, "notify": notify, "note": note,
        }

    # ------------------------------------------------------------- rule CRUD
    def rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._rules]

    def status(self) -> dict[str, Any]:
        with self._lock:
            rules = [dict(r) for r in self._rules]
        return {
            "ok": True,
            "rule_count": len(rules),
            "enabled_rule_count": sum(1 for r in rules if r["enabled"]),
            "rules": rules,
            "note": "默认无规则；仅隐藏匹配窗口，不结束进程；隐藏事件可进入通知中心并遵循其静音/免打扰策略。",
        }

    def _save_locked(self, previous: list[dict[str, Any]]) -> tuple[bool, str]:
        """Persist current rules atomically; roll back memory state on storage failure."""
        try:
            self._save()
            return True, ""
        except OSError as exc:
            self._rules = previous
            return False, f"保存弹窗规则失败：{type(exc).__name__}: {exc}"

    def add_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        try:
            clean = self._normalize_rule(rule)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        with self._lock:
            if len(self._rules) >= _MAX_RULES:
                return {"ok": False, "error": f"弹窗规则最多 {_MAX_RULES} 条，请先删除旧规则"}
            previous = [dict(r) for r in self._rules]
            self._rules.append(clean)
            saved, error = self._save_locked(previous)
            if not saved:
                return {"ok": False, "error": error, "status": self.status()}
        return {"ok": True, "rule": dict(clean), "status": self.status()}

    def remove_rule(self, rule_id: str) -> dict[str, Any]:
        rid = str(rule_id or "").strip()
        with self._lock:
            before = len(self._rules)
            previous = [dict(r) for r in self._rules]
            self._rules = [r for r in self._rules if r["id"] != rid]
            if len(self._rules) == before:
                return {"ok": False, "error": "规则不存在", "status": self.status()}
            saved, error = self._save_locked(previous)
            if not saved:
                return {"ok": False, "error": error, "status": self.status()}
        return {"ok": True, "status": self.status()}

    def toggle_rule(self, rule_id: str, enabled: bool) -> dict[str, Any]:
        rid = str(rule_id or "").strip()
        with self._lock:
            for r in self._rules:
                if r["id"] == rid:
                    previous = [dict(x) for x in self._rules]
                    r["enabled"] = bool(enabled)
                    saved, error = self._save_locked(previous)
                    if not saved:
                        return {"ok": False, "error": error, "status": self.status()}
                    return {"ok": True, "rule": dict(r), "status": self.status()}
        return {"ok": False, "error": "规则不存在", "status": self.status()}

    def clear_rules(self) -> dict[str, Any]:
        with self._lock:
            previous = [dict(r) for r in self._rules]
            self._rules = []
            saved, error = self._save_locked(previous)
            if not saved:
                return {"ok": False, "error": error, "status": self.status()}
        return {"ok": True, "status": self.status()}

    # ------------------------------------------------------------- matching
    @staticmethod
    def rule_matches(rule: dict[str, Any], window: dict[str, Any]) -> bool:
        if not rule.get("enabled", True):
            return False
        process = str(rule.get("process") or "").casefold()
        title = str(rule.get("title") or "").casefold()
        cls = str(rule.get("class_name") or "").casefold()
        if not (process or title or cls):
            return False
        win_proc = str(window.get("process_name") or "").casefold()
        win_title = str(window.get("title") or "").casefold()
        win_cls = str(window.get("class_name") or "").casefold()
        if process and win_proc != process:
            return False
        if title and title not in win_title:
            return False
        if cls and cls != win_cls:
            return False
        return True

    def _match_windows(self, windows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rules = [r for r in self._rules if r["enabled"]]
        matched: list[dict[str, Any]] = []
        for win in windows:
            if not isinstance(win, dict):
                continue
            hit = [r for r in rules if self.rule_matches(r, win)]
            if hit:
                item = dict(win)
                item["matched_rules"] = [r["id"] for r in hit]
                item["matched_rule"] = hit[0]
                matched.append(item)
        return matched

    def scan(self, *, windows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        wins = list(windows) if windows is not None else enumerate_windows()
        with self._lock:
            hits = self._match_windows(wins)
        rule_ids = {wid for h in hits for wid in h.get("matched_rules", [])}
        return {
            "ok": True,
            "windows": wins[:400],
            "window_count": len(wins),
            "matched": hits,
            "matched_count": len(hits),
            "matched_rule_count": len(rule_ids),
            "note": "只读枚举；未隐藏或关闭任何窗口。",
        }

    # ------------------------------------------------------------- notification bridge
    def _emit_notifications(self, hits: list[dict[str, Any]],
                            results: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """把成功隐藏的窗口事件送入现有通知中心（遵守其静音/免打扰策略）。"""
        sink = self._notification_sink
        if sink is None:
            return []
        emitted: list[dict[str, Any]] = []
        for hit, result in zip(hits, results):
            if not result.get("hidden"):
                continue
            rule = hit.get("matched_rule") or {}
            if rule.get("notify", True) is not True:
                continue
            process_name = str(hit.get("process_name") or "")
            title = str(hit.get("title") or "")
            rule_id = str(rule.get("id") or "")
            event = {
                "type": "popup_guard.hidden",
                "title": f"已隐藏弹窗：{process_name or title[:40] or '未知窗口'}",
                "body": f"窗口“{title[:120]}”命中弹窗规则 {rule_id}（只隐藏窗口，未结束进程）。",
                "severity": "info",
                "app": process_name,
                "category": "popup_guard",
                "group_key": f"popup_guard:{rule_id}:{process_name.casefold()}",
                "rule_id": rule_id,
                "process_name": process_name,
                "window_title": title,
                "class_name": str(hit.get("class_name") or ""),
                "ts": time.time(),
            }
            try:
                response = sink(event)
                emitted.append(response if isinstance(response, dict)
                               else {"ok": True, "response": response})
                result["notified"] = True
            except Exception as exc:  # noqa: BLE001 - 通知失败不能影响窗口隐藏结果
                emitted.append({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
                result["notified"] = False
        return emitted

    def apply_once(self, *, confirm: bool = False,
                   windows: list[dict[str, Any]] | None = None,
                   hider: Callable[[Any], bool] | None = None) -> dict[str, Any]:
        with self._lock:
            enabled = [dict(r) for r in self._rules if r["enabled"]]
        if confirm is not True:
            return {
                "ok": False, "executed": False, "confirmation_required": True,
                "hidden_count": 0, "matched_count": 0,
                "message": "隐藏窗口会改变当前桌面显示；必须显式传入 confirm=True 才会执行。",
            }
        if not enabled:
            return {
                "ok": True, "executed": False, "hidden_count": 0, "matched_count": 0,
                "results": [], "message": "尚未配置已启用的弹窗拦截规则，未执行任何操作。",
            }
        wins = list(windows) if windows is not None else enumerate_windows()
        with self._lock:
            hits = self._match_windows(wins)
        hide_fn = hider or _hide_window
        results: list[dict[str, Any]] = []
        hidden = 0
        failed = 0
        for hit in hits:
            hwnd = hit.get("hwnd")
            rule = hit.get("matched_rule") or {}
            try:
                ok = bool(hide_fn(hwnd))
            except Exception:  # noqa: BLE001
                ok = False
            if ok:
                hidden += 1
            else:
                failed += 1
            results.append({
                "hwnd": hwnd, "title": hit.get("title", ""),
                "pid": hit.get("pid", 0),
                "process_name": hit.get("process_name", ""),
                "class_name": hit.get("class_name", ""),
                "rule_id": rule.get("id", ""),
                "hidden": ok,
            })
        notifications = self._emit_notifications(hits, results)
        delivered = sum(1 for n in notifications
                        if isinstance(n, dict) and n.get("ok") is not False)
        return {
            "ok": failed == 0,
            "executed": True,
            "hidden_count": hidden,
            "matched_count": len(hits),
            "failed_count": failed,
            "results": results,
            "notifications": notifications,
            "notification_count": delivered,
            "notification_attempts": len(notifications),
            "message": f"已隐藏 {hidden} 个匹配窗口（未结束任何进程）" + (f"，{failed} 个失败" if failed else ""),
            "note": "仅调用 ShowWindow(SW_HIDE)；目标程序可能自行重新显示窗口，本工具不自动循环拦截。隐藏事件会进入通知中心并遵循其静音/免打扰策略。",
        }
