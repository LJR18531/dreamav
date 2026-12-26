"""通知免打扰环境探测（只读）。

用途：当用户开启“全屏/游戏时降低打扰”时，前端据此只抑制低优先级警告弹窗；
待处置询问与恶意/隔离/阻断等紧急事件仍提醒，事件日志/审计不受影响。

边界：
- 使用 Windows ``SHQueryUserNotificationState`` 查询系统通知状态，
  并用 ``GetForegroundWindow`` + PID 得到前台进程名（仅名称，不读窗口内容/路径）。
- 只读；不修改系统专注助手/勿扰设置，不结束/挂起任何进程。
- 非 Windows、API 失败或未知状态一律按“不建议免打扰”处理（fail-open），
  避免因探测失败把安全告警一直静音。
- 全屏/游戏/演示/锁屏是主机的全局线索，不是 DreamAV 能强制控制的系统模式。
"""

from __future__ import annotations

import os
import time
from typing import Any

__all__ = ["QUIET_STATES", "classify_notification_state", "query_notification_environment"]

QUIET_STATES: dict[int, tuple[str, str]] = {
    1: ("not_present", "锁屏/屏保/全屏应用或演示（系统未细分）"),
    2: ("busy_fullscreen_or_presentation", "全屏应用或已启用演示设置"),
    3: ("d3d_fullscreen", "全屏 Direct3D 游戏/应用"),
    4: ("presentation_mode", "演示模式"),
    5: ("accepts_notifications", "正常桌面，可接收通知"),
    6: ("quiet_time", "Windows 专注/勿扰时间"),
    7: ("app_fullscreen", "全屏应用模式"),
}
_QUIET_CODES = {1, 2, 3, 4, 6, 7}


def classify_notification_state(state_code: Any, foreground_process: str = "") -> dict[str, Any]:
    """把 Windows QUNS 状态码映射为可解释的免打扰建议（纯函数）。"""
    code = state_code if type(state_code) is int else -1
    if code in QUIET_STATES:
        state, label = QUIET_STATES[code]
        quiet = code in _QUIET_CODES
        supported = True
    else:
        state, label = "unknown", "未知或不支持的通知状态"
        quiet = False
        supported = False
    proc = str(foreground_process or "")
    proc = "".join(ch for ch in proc if ch.isprintable() and ch not in "\r\n\t")[:120]
    return {
        "ok": True, "supported": supported, "quiet": quiet,
        "state_code": code if supported else -1, "state": state, "state_label": label,
        "foreground_process": proc, "checked_at": time.time(), "error": "",
        "note": "只读环境线索；紧急询问/恶意处置提醒不会被免打扰抑制。",
    }


def query_notification_environment() -> dict[str, Any]:
    """查询当前 Windows 通知状态与前台进程名；不修改任何系统状态。"""
    if os.name != "nt":
        result = classify_notification_state(-1)
        result["note"] = "通知免打扰环境探测仅支持 Windows；当前平台按不免打扰处理。"
        return result
    import ctypes
    from ctypes import wintypes

    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        state = ctypes.c_int(-1)
        query = shell32.SHQueryUserNotificationState
        query.argtypes = [ctypes.POINTER(ctypes.c_int)]
        query.restype = ctypes.c_long
        hr = query(ctypes.byref(state))
        if hr != 0:
            result = classify_notification_state(-1)
            result.update({"ok": False, "supported": True, "quiet": False,
                           "error": f"Windows 通知状态查询失败（HRESULT 0x{hr & 0xFFFFFFFF:08x}）"})
            return result
        foreground_name = ""
        try:
            get_foreground = user32.GetForegroundWindow
            get_foreground.restype = wintypes.HWND
            get_pid = user32.GetWindowThreadProcessId
            get_pid.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            get_pid.restype = wintypes.DWORD
            hwnd = get_foreground()
            pid = wintypes.DWORD(0)
            if hwnd:
                get_pid(hwnd, ctypes.byref(pid))
                if pid.value:
                    if pid.value == os.getpid():
                        foreground_name = "当前 DreamAV/Python 进程"
                    else:
                        import psutil

                        try:
                            foreground_name = psutil.Process(int(pid.value)).name()
                        except Exception:  # noqa: BLE001 - 进程已退出或无权访问
                            foreground_name = ""
        except Exception:  # noqa: BLE001 - 前台进程名只是辅助说明
            foreground_name = ""
        return classify_notification_state(int(state.value), foreground_name)
    except Exception as exc:  # noqa: BLE001
        result = classify_notification_state(-1)
        result.update({"ok": False, "supported": True, "quiet": False,
                       "error": f"免打扰环境探测失败：{type(exc).__name__}: {exc}"})
        return result
