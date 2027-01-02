"""DreamAV 发布包启动器。

行为：
- 不带参数：启动本地 Web 界面（HTTP 服务 + 默认浏览器），等价于开发机的 ``dreamav gui``；
- 带参数：原样转给 CLI，例如 ``DreamAV.exe scan D:\\some\\file.exe --deep``、``DreamAV.exe status``。

打包后 ``sys.executable`` 是 exe 自己，``data/``（模型、规则、日志、隔离区）就在 exe 旁边，
靠环境变量 ``DREAMAV_ROOT`` 告诉 ``dreamav.config`` 去哪找。
"""

from __future__ import annotations

import os
import sys
import time
import webbrowser
from pathlib import Path


def app_root() -> Path:
    """发布包根目录：exe 所在目录；源码运行时是仓库根目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent



def _ensure_streams(attach_console: bool = False) -> None:
    """Windowed build has no stdio; attach parent console for CLI/WESP worker."""
    missing_output = sys.stdout is None or sys.stderr is None
    missing_input = attach_console and sys.stdin is None
    if not missing_output and not missing_input:
        return
    if attach_console:
        try:
            import ctypes

            ctypes.windll.kernel32.AttachConsole(-1)
        except Exception:
            pass
    if missing_input:
        try:
            sys.stdin = open("CONIN$", "r", encoding="utf-8")
        except OSError:
            pass
    for name in ("stdout", "stderr"):
        existing = getattr(sys, name)
        if existing is not None and not getattr(existing, "closed", False):
            continue
        try:
            if attach_console:
                stream = open("CONOUT$", "w", encoding="utf-8", errors="replace",
                              buffering=1)
            else:
                stream = os.fdopen(1 if name == "stdout" else 2, "w",
                                   encoding="utf-8", errors="replace",
                                   closefd=False, buffering=1)
        except Exception:
            stream = open(os.devnull, "w", encoding="utf-8")
        setattr(sys, name, stream)


def _safe_print(message: str, *, flush: bool = False) -> None:
    """Print launcher notices without crashing on a closed/invalid stdout."""
    stream = sys.stdout
    try:
        print(message, file=stream, flush=flush)
    except (OSError, ValueError, AttributeError):
        try:
            fallback = open(os.devnull, "w", encoding="utf-8")
            if stream is sys.stdout:
                sys.stdout = fallback
            elif stream is sys.stderr:
                sys.stderr = fallback
        except Exception:
            pass


def _ensure_worker_streams() -> None:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    get_std_handle = ctypes.WinDLL("kernel32", use_last_error=True).GetStdHandle
    get_std_handle.argtypes = [wintypes.DWORD]
    get_std_handle.restype = wintypes.HANDLE
    for name, number, mode, access in (("stdin", -10, "r", os.O_RDONLY),
                                       ("stdout", -11, "w", os.O_WRONLY)):
        if getattr(sys, name) is not None:
            continue
        handle = get_std_handle(number & 0xFFFFFFFF)
        if handle in (None, 0, ctypes.c_void_p(-1).value):
            raise OSError(f"WESP worker is missing its {name} pipe")
        fd = msvcrt.open_osfhandle(handle, access | os.O_BINARY | os.O_NOINHERIT)
        setattr(sys, name, os.fdopen(fd, mode, encoding="utf-8", errors="replace"))


def main() -> int:
    # 打包后目录扫描会用到 ProcessPoolExecutor，冻结环境必须调这个，否则子进程
    # 会重新跑整个 exe（表现为无限递归或子进程秒退）。
    import multiprocessing

    multiprocessing.freeze_support()

    root = app_root()
    if getattr(sys, "frozen", False):
        os.environ["DREAMAV_ROOT"] = str(root)
    else:
        os.environ.setdefault("DREAMAV_ROOT", str(root))

    # 平台常驻引擎：同一份 exe 复制成 DreamAV.BrewTotal.exe 即可按 BrewTotal
    # 规范通过 stdin/stdout 提供 NDJSON 服务（不需要图形界面/参数）。
    if getattr(sys, "frozen", False) and "brewtotal" in Path(sys.executable).name.lower():
        _ensure_worker_streams()
        from dreamav.protocol.brewtotal import run_server

        return int(run_server())

    argv = [a for a in sys.argv[1:]]
    if argv and argv[0] == "--wesp-worker":
        _ensure_worker_streams()
        from dreamav.wesp.worker import main as wesp_worker

        return int(wesp_worker(argv[1:]))

    check = argv == ["--ui-check"]
    if check:
        # Keep diagnostics independent of the live desktop, user profile and devices.
        os.environ["DREAMAV_NPU_ACCEL"] = "cpu"
        os.environ["DREAMAV_AI_WORKER"] = "0"
        argv = []
    _ensure_streams(attach_console=bool(argv))
    from dreamav.elevation import is_admin, request_elevation

    if argv:
        # 显式提权：先以管理员重启，再跑原来的命令
        if "--elevate" in argv:
            stripped = [a for a in argv if a != "--elevate"]
            if not is_admin():
                result = request_elevation(stripped)
                if result["ok"]:
                    _safe_print("已请求管理员权限，请在新窗口继续。", flush=True)
                    return 0
                _safe_print(f"[提示] 管理员权限请求失败或被取消（{result['error']}），以普通权限继续。",
                            flush=True)
            argv = stripped
        if argv and argv != ["gui"]:
            from dreamav.cli.__main__ import main as cli_main

            return int(cli_main(argv))

    # ---- 图形界面：优先原生 WebView2 窗口，宿主要是不在/起不来就退回浏览器 ----
    banner = f"""
  DreamAV  {root}
  ────────────────────────────────────────────────
  正在启动桌面窗口（找不到 WebView2 宿主时改用浏览器）；关闭窗口收至托盘。
"""
    _safe_print(banner, flush=True)
    try:
        from dreamav.gui_web.instance import single_desktop

        with single_desktop(check=check) as instance:
            if instance is None:
                return 0
            from dreamav.gui_web.app import run as run_gui

            return int(run_gui(instance=instance, check=check))
    except KeyboardInterrupt:
        _safe_print("\n  已退出。", flush=True)
        return 0
    except Exception as exc:
        _safe_print(f"\n[错误] 界面启动失败: {type(exc).__name__}: {exc}", flush=True)
        _safe_print("        可改用命令行: DreamAV.exe scan <文件或目录>", flush=True)
        if os.name == "nt" and not check:
            import ctypes

            detail = f"{type(exc).__name__}: {exc}".strip()
            if isinstance(exc, PermissionError):
                hint = "请确认安装目录可写，或是否已有管理员实例正在运行。"
            elif isinstance(exc, (ImportError, OSError)):
                hint = "部分运行库或文件未能加载，请重新完整解压发布包后再试。"
            else:
                hint = "请查看应用日志后重试。"
            ctypes.windll.user32.MessageBoxW(None, f"无法启动 DreamAV：\n{detail}\n\n{hint}",
                                            "DreamAV", 0x10)
        return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OSError:
        # A frozen windowed process may have no usable stdio at all; fail with
        # a status code instead of dumping a traceback to a broken stderr.
        raise SystemExit(1)
