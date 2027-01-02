"""Windows 原生 Toast 的 Python 入口。

真实展示由 ``DreamAV.WebHost.exe --toast <标题> [正文]`` 完成：宿主使用
Windows.UI.Notifications 与注册到开始菜单的 DreamAV AppUserModelID（DreamAV.Desktop），
通知进入系统操作中心，不使用自绘窗口。本模块负责寻找宿主、参数清洗、超时与异常隔离，
供通知中心、高级防护 API 与后台任务复用。
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..config import PROJECT_ROOT
from ..logging_setup import get_logger

log = get_logger("native_toast")

_MAX_TITLE = 120
_MAX_BODY = 500
_SEND_LOCK = threading.Lock()


def _candidate_hosts() -> list[Path]:
    candidates: list[Path] = []
    override = os.environ.get("DREAMAV_WEBHOST_EXE", "").strip()
    if override:
        candidates.append(Path(override))
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        meipass = Path(getattr(sys, "_MEIPASS", str(exe_dir)))
        candidates.extend([
            exe_dir / "webhost" / "DreamAV.WebHost.exe",
            meipass / "webhost" / "DreamAV.WebHost.exe",
        ])
    webhost_src = PROJECT_ROOT / "csharp" / "src" / "DreamAV.WebHost" / "bin"
    candidates.extend([
        PROJECT_ROOT / "webhost" / "DreamAV.WebHost.exe",
        webhost_src / "Release" / "net11.0-windows10.0.19041.0" / "DreamAV.WebHost.exe",
        webhost_src / "Debug" / "net11.0-windows10.0.19041.0" / "DreamAV.WebHost.exe",
        webhost_src / "Release" / "net11.0-windows" / "DreamAV.WebHost.exe",
        webhost_src / "Debug" / "net11.0-windows" / "DreamAV.WebHost.exe",
        PROJECT_ROOT / "csharp" / "dist" / "webhost" / "DreamAV.WebHost.exe",
        PROJECT_ROOT / "csharp" / "dist" / "webhost-fd" / "DreamAV.WebHost.exe",
    ])
    seen: set[str] = set()
    unique: list[Path] = []
    for item in candidates:
        key = str(item)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def find_webhost() -> Path | None:
    """返回带 --toast 能力的 DreamAV.WebHost.exe；找不到返回 None。"""
    for candidate in _candidate_hosts():
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def supported() -> bool:
    """当前系统是否为支持原生 Toast 的 Windows 10 1809+。"""
    if os.name != "nt":
        return False
    try:
        version = sys.getwindowsversion()
        return (version.major, version.build) >= (10, 17763)
    except Exception:  # noqa: BLE001
        return False


def _clean_text(value: Any, limit: int) -> str:
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(ch for ch in text if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    text = text.strip()
    if len(text) > limit:
        text = text[: max(1, limit - 1)].rstrip() + "…"
    return text


def send(title: str, body: str = "", *, host: str | os.PathLike[str] | None = None,
         timeout: float = 8.0,
         runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    """发送一条 Windows 原生 Toast。

    返回 ``{"ok": bool, "host": str|None, "error": str}``。任何失败都只返回错误，
    不会抛出到调用方（通知失败不能影响安全检测主流程）。
    """
    safe_title = _clean_text(title, _MAX_TITLE) or "DreamAV 安全提醒"
    safe_body = _clean_text(body, _MAX_BODY)
    if not supported():
        return {"ok": False, "host": None, "error": "当前系统不支持 Windows 原生 Toast"}
    resolved = Path(host) if host is not None else find_webhost()
    if resolved is None or not resolved.is_file():
        return {"ok": False, "host": None, "error": "找不到 DreamAV.WebHost.exe，无法发送原生 Toast"}
    command = [str(resolved), "--toast", safe_title, safe_body]
    try:
        run = runner or subprocess.run
        kwargs: dict[str, Any] = {
            "capture_output": True, "timeout": max(1.0, float(timeout)), "check": False,
        }
        if runner is None and os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = run(command, **kwargs)
        code = int(getattr(proc, "returncode", -1))
        if code == 0:
            return {"ok": True, "host": str(resolved), "error": ""}
        stderr = getattr(proc, "stderr", b"") or b""
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        detail = str(stderr).strip()[:200]
        return {"ok": False, "host": str(resolved),
                "error": f"原生 Toast 宿主退出码 {code}" + (f": {detail}" if detail else "")}
    except subprocess.TimeoutExpired:
        return {"ok": False, "host": str(resolved), "error": "发送原生 Toast 超时"}
    except OSError as exc:
        return {"ok": False, "host": str(resolved), "error": f"启动原生 Toast 宿主失败: {exc}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "host": str(resolved), "error": f"发送原生 Toast 失败: {exc}"}


def send_async(title: str, body: str = "", *,
               callback: Callable[[dict[str, Any]], None] | None = None) -> threading.Thread:
    """后台线程发送原生 Toast，避免弹窗/子进程影响检测线程。"""
    def worker() -> None:
        result: dict[str, Any]
        try:
            with _SEND_LOCK:
                result = send(title, body)
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "host": None, "error": f"发送原生 Toast 异常: {exc}"}
        if not result.get("ok"):
            log.debug("原生 Toast 未发送: %s", result.get("error"))
        if callback is not None:
            try:
                callback(result)
            except Exception:  # noqa: BLE001
                pass

    thread = threading.Thread(target=worker, name="dreamav-native-toast", daemon=True)
    thread.start()
    return thread


def notify(title: str, body: str = "", severity: str = "info") -> threading.Thread:
    """桌面通知回调适配器（签名与 ExperienceCenter.set_desktop_notifier 一致）。"""
    text = f"[{str(severity or 'info').upper()}] {body}" if severity and severity not in ("info",) else body
    return send_async(title, text)


def status() -> dict[str, Any]:
    host = find_webhost()
    return {"supported": supported(), "available": host is not None,
            "host": str(host) if host is not None else "", "mode": "windows-native-toast"}