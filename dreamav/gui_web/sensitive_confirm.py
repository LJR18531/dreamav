"""核心防护进程侧的敏感操作确认。

已知绕过链路：攻击者注入非核心 UI 组件后，借助 UI 组件自身的
权限/通道结束核心防护进程，单靠内核句柄剥离拦不住「核心进程被 UI 请求
诱导自行退出/关闭防护」。因此凡是能停止/削弱核心防护的本地 API，都必须由
**核心进程独立发起**一次交互确认——不能信任界面进程已经弹过确认框。

确认程序是独立短命子进程（``DreamAV.WebHost.exe --sensitive-confirm``）：
每次确认都会进入 Windows 隔离安全桌面（``CreateDesktopW`` + ``SwitchDesktop``），
铺满当前屏幕的模糊暗化背景（不再黑屏），并显示 DreamAV 自绘的密码输入框或确认框；
访问保护启用时收集 DreamAV 访问密码，再由核心校验密码哈希；决不弹 Windows 凭据界面
或询问 Windows 账户密码。通过 stdin/stdout 与核心交换结果；核心进程本身不创建任何
GUI 窗口（避免被 SetWinEventHook 注入）。
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..logging_setup import get_logger

log = get_logger("sensitive_confirm")

CONFIRM_ARG = "--sensitive-confirm"


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on", "enable", "enabled"):
            return True
        if text in ("0", "false", "no", "off", "disable", "disabled", ""):
            return False
    if value is None:
        return default
    return bool(value)


def confirmation_required(name: str, args: list[Any] | None) -> tuple[bool, str]:
    """返回 (是否需要核心侧交互确认, 面向用户的操作说明)。"""
    params = list(args or [])

    def arg(index: int, default: Any = None) -> Any:
        return params[index] if index < len(params) else default

    if name == "request_exit":
        return True, "退出 DreamAV（停止主动防御、托盘与核心自保护）"
    if name == "guard_stop":
        return True, "停止主动防御（Guard）"
    if name == "r0_self_protection_set":
        # 默认参数是 False，缺省调用同样是关闭保护，必须确认。
        if not _as_bool(arg(0, False), False):
            return True, "关闭 DreamAV 自保护"
        return False, ""
    if name == "r0_protect_self":
        action = str(arg(0, "enable") or "enable").lower()
        if action != "enable":
            return True, "解除 DreamAV 自身句柄保护"
        return False, ""
    if name == "r0_protect_system_processes":
        action = str(arg(0, "enable") or "enable").lower()
        clear = _as_bool(arg(2, False), False)
        if action == "disable" or clear:
            return True, "关闭关键系统进程句柄保护" + ("并清空名单" if clear else "")
        return False, ""
    if name in ("wfp_clear", "wfp_unblock"):
        return True, "解除网络控制 / WFP 拦截规则"
    if name in ("network_control_disable", "network_control_restore"):
        return True, "关闭或恢复网络控制策略"
    if name == "guard_decoys_disable":
        return True, "关闭主动防御诱饵文件保护"
    if name in ("file_protect_disable", "file_protect_revoke"):
        return True, "关闭或撤销高级文件保护"
    if name == "r0_file_stop":
        return True, "停止 R0 文件防护服务"
    if name == "r0_file_set_gate" and not _as_bool(arg(0, True), True):
        return True, "关闭 R0 文件防护执行门控"
    if name == "r0_file_set_protected_root":
        value = arg(0, None)
        if value in (None, False, "", 0):
            return True, "解除 R0 受保护目录"
        return False, ""
    if name == "wesp_set_file_events" and not _as_bool(arg(0, True), True):
        return True, "关闭 WESP 文件事件监控"
    if name in ("amsi_stop", "wesp_stop"):
        return True, "停止 AMSI / WESP 防护组件"
    if name == "onboarding_apply":
        return True, "安装/重装并加载内核与网络防护驱动"
    return False, ""


_TITLES = {
    "request_exit": ("退出 DreamAV", "确认退出", True),
    "guard_stop": ("停止主动防御", "停止防护", True),
    "r0_self_protection_set": ("关闭自保护", "关闭自保护", True),
    "r0_protect_self": ("解除自身保护", "解除保护", True),
    "r0_protect_system_processes": ("关闭关键进程保护", "关闭保护", True),
    "wfp_clear": ("解除网络控制", "解除规则", True),
    "wfp_unblock": ("解除网络拦截", "解除规则", True),
    "network_control_disable": ("关闭网络控制", "关闭策略", True),
    "network_control_restore": ("恢复网络", "恢复网络", True),
    "guard_decoys_disable": ("关闭诱饵保护", "关闭诱饵", True),
    "file_protect_disable": ("关闭文件保护", "关闭保护", True),
    "file_protect_revoke": ("撤销文件授权", "撤销授权", True),
    "r0_file_stop": ("停止 R0 文件防护", "停止防护", True),
    "r0_file_set_gate": ("关闭文件防护门控", "关闭门控", True),
    "r0_file_set_protected_root": ("解除受保护目录", "解除保护", True),
    "wesp_set_file_events": ("关闭 WESP 文件监控", "关闭监控", True),
    "amsi_stop": ("停止 AMSI 防护", "停止组件", True),
    "wesp_stop": ("停止 WESP 防护", "停止组件", True),
    "onboarding_apply": ("安装防护驱动", "安装并加载", True),
}


class InteractiveConfirmer:
    """敏感操作确认器（Windows 系统安全桌面密码 / 应用内顶层确认）；同一时间只允许一个确认窗口，拒绝后指数退避。"""

    def __init__(self, host_finder: Callable[[], Path | None] | None = None,
                 *, timeout: float = 300.0, cooldown: float = 1.0,
                 max_cooldown: float = 30.0) -> None:
        self._host_finder = host_finder
        self._timeout = float(timeout)
        self._cooldown = float(cooldown)
        self._max_cooldown = float(max_cooldown)
        self._lock = threading.Lock()
        self._rejects = 0
        self._last_reject = 0.0

    def _find_host(self) -> Path | None:
        if self._host_finder is not None:
            return self._host_finder()
        try:
            from .app import find_host

            return find_host()
        except Exception:
            return None

    def _run_helper(self, host: Path, request: dict[str, Any]) -> dict[str, Any]:
        proc = subprocess.Popen(
            [str(host), CONFIRM_ARG],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(host.parent),
        )
        payload = json.dumps(request, ensure_ascii=False).encode("utf-8")
        try:
            out, err = proc.communicate(payload, timeout=self._timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return {"ok": False, "cancelled": True, "secure": False,
                    "error": "安全确认超时，已取消操作"}
        if proc.returncode != 0:
            detail = (err or b"").decode("utf-8", "replace").strip()[:200]
            return {"ok": False, "cancelled": False, "secure": False,
                    "error": f"安全确认程序异常退出（{proc.returncode}）{detail}"}
        try:
            data = json.loads((out or b"{}").decode("utf-8", "replace"))
        except ValueError:
            return {"ok": False, "cancelled": False, "secure": False,
                    "error": "安全确认程序返回了无法解析的结果"}
        return data if isinstance(data, dict) else {
            "ok": False, "cancelled": False, "secure": False,
            "error": "安全确认程序返回格式错误",
        }

    def _cooldown_remaining(self) -> float:
        if self._last_reject <= 0:
            return 0.0
        delay = min(self._max_cooldown, self._cooldown * (2 ** max(0, self._rejects - 1)))
        return max(0.0, delay - (time.monotonic() - self._last_reject))

    def _reject(self, *, cancelled: bool, error: str, status: int = 403) -> dict[str, Any]:
        self._rejects += 1
        self._last_reject = time.monotonic()
        return {"ok": False, "cancelled": cancelled, "error": error, "status": status}

    def confirm(self, api: Any, action: str, args: list[Any] | None,
                reason: str) -> dict[str, Any]:
        if not reason:
            reason = action
        if not self._lock.acquire(blocking=False):
            return {"ok": False, "cancelled": False, "status": 409,
                    "error": "已有待确认的敏感操作，请先处理当前安全确认窗口"}
        try:
            remaining = self._cooldown_remaining()
            if remaining > 0:
                return {"ok": False, "cancelled": False, "status": 429,
                        "error": f"敏感确认过于频繁，请 {int(remaining + 0.999)} 秒后再试"}
            host = self._find_host()
            if host is None:
                return self._reject(
                    cancelled=False, status=503,
                    error="找不到安全桌面确认程序（DreamAV.WebHost.exe），已拒绝该操作")
            title, confirm_text, danger = _TITLES.get(
                action, ("敏感操作确认", "确认", True))
            try:
                password_required = bool(api.access_is_enabled())
            except Exception:
                password_required = True  # 状态未知按更严格处理
            if password_required:
                previous_error = ""
                for attempt in range(3):
                    message = (f"{reason}。\n"
                               "该确认由 DreamAV 核心防护进程独立发起，请在 DreamAV 安全桌面输入 DreamAV 访问密码（不是 Windows 账户密码）。")
                    if previous_error:
                        message = f"{previous_error}\n{message}"
                    result = self._run_helper(host, {
                        "mode": "password",
                        "title": title,
                        "message": message,
                        "confirm": confirm_text if attempt == 0 else "重试验证",
                    })
                    if not result.get("secure"):
                        detail = str(result.get("error") or "").strip()
                        error = "安全桌面不可用，已拒绝该操作" + (f"（{detail}）" if detail else "")
                        return self._reject(
                            cancelled=bool(result.get("cancelled")), error=error)
                    if result.get("cancelled") or not result.get("ok"):
                        return self._reject(
                            cancelled=True,
                            error=str(result.get("error") or "用户已取消确认"))
                    password = str(result.get("password") or "")
                    if not password:
                        previous_error = "未输入访问密码"
                        continue
                    try:
                        checked = api.access_verify_password(password)
                    except Exception as exc:  # noqa: BLE001
                        return self._reject(cancelled=False,
                                            error=f"访问密码校验失败：{exc}")
                    if checked.get("ok"):
                        self._rejects = 0
                        self._last_reject = 0.0
                        log.warning("敏感操作已通过核心安全确认: action=%s", action)
                        return {"ok": True, "cancelled": False, "error": ""}
                    previous_error = str(checked.get("error") or "访问密码不正确")
                    if checked.get("locked"):
                        return self._reject(cancelled=False, error=previous_error)
                return self._reject(cancelled=False,
                                    error=previous_error or "访问密码验证未通过")

            result = self._run_helper(host, {
                "mode": "confirm",
                "title": title,
                "message": (f"{reason}。\n"
                            "该确认由 DreamAV 核心防护进程独立发起，将在 DreamAV 安全桌面中确认；取消不会停止防护。"),
                "confirm": confirm_text,
                "danger": danger,
            })
            if not result.get("secure"):
                detail = str(result.get("error") or "").strip()
                error = "安全桌面不可用，已拒绝该操作" + (f"（{detail}）" if detail else "")
                return self._reject(cancelled=False, error=error)
            if result.get("ok"):
                self._rejects = 0
                self._last_reject = 0.0
                log.warning("敏感操作已通过核心安全确认: action=%s", action)
                return {"ok": True, "cancelled": False, "error": ""}
            if result.get("cancelled"):
                return self._reject(cancelled=True,
                                    error=str(result.get("error") or "用户已取消确认"))
            detail = str(result.get("error") or "").strip()
            return self._reject(
                cancelled=False,
                error="敏感操作确认失败，已拒绝该操作" + (f"（{detail}）" if detail else ""))
        finally:
            self._lock.release()