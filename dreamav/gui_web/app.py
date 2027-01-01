"""图形界面入口：本地 API 服务 + WebView2 宿主窗口。

启动顺序：
1. 起 Python 本地 HTTP 服务（提供 /api/* 与静态页面）；
2. 启动 C# 的 WebView2 宿主窗口加载它；
3. 只有宿主在用户确认退出并通过 ``/api/request_exit`` 通知后端后正常退出，
   入口才停止本地服务与主动防御；宿主被强制结束/注入退出时回退到默认浏览器
   继续运行，避免关闭 UI 窗口壳就绕过进程自保护停掉核心防护。

宿主 exe 不存在时退回系统默认浏览器打开（功能一致，只是没有原生窗口外壳）。
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from ..config import PROJECT_ROOT
from ..logging_setup import get_logger, setup_logging
from ..win_isolation import SESSION_ENV, open_url_unprivileged, spawn_unprivileged
from .api import WebApi
from .server import ApiServer

log = get_logger("gui")

_HOST_CANDIDATES = (
    # 发布包：exe 旁边放一个 webhost/ 目录（build.ps1 从 csharp/dist/webhost-fd 复制）
    PROJECT_ROOT / "webhost" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "src" / "DreamAV.WebHost" / "bin" / "Release" / "net11.0-windows10.0.19041.0" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "src" / "DreamAV.WebHost" / "bin" / "Release" / "net10.0-windows10.0.19041.0" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "src" / "DreamAV.WebHost" / "bin" / "Debug" / "net11.0-windows10.0.19041.0" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "src" / "DreamAV.WebHost" / "bin" / "Debug" / "net10.0-windows10.0.19041.0" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "src" / "DreamAV.WebHost" / "bin" / "Debug" / "net11.0-windows" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "src" / "DreamAV.WebHost" / "bin" / "Release" / "net11.0-windows" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "dist" / "webhost" / "DreamAV.WebHost.exe",
    PROJECT_ROOT / "csharp" / "dist" / "webhost-fd" / "DreamAV.WebHost.exe",
)


def find_host() -> Path | None:
    for candidate in _HOST_CANDIDATES:
        if candidate.exists():
            return candidate
    return None


def run(initial_path: str | None = None) -> int:
    setup_logging(level="INFO")
    api = WebApi()
    exit_reason = ""
    abnormal = False
    try:
        api.record_app_start(reason="图形界面启动")
    except Exception:  # noqa: BLE001 - 生命周期日志失败不阻断界面启动
        pass
    server = ApiServer(api)
    try:
        server.start()
    except Exception as exc:
        try:
            api.record_app_exit(f"界面服务启动失败：{type(exc).__name__}: {exc}", abnormal=True)
        except Exception:  # noqa: BLE001
            pass
        raise
    url = server.launch_url
    log.info("界面已就绪: %s", server.url)
    print(f"本地界面服务: {server.url}")

    host = find_host()
    try:
        if host is not None:
            print(f"正在启动桌面窗口: {host.name}")
            try:
                # 非核心界面进程不继承管理员令牌；会话令牌放在仅子进程可见的环境变量里，
                # 不再出现在可被其它进程枚举的命令行中。页面地址在宿主内再拼回 fragment。
                child_env = os.environ.copy()
                child_env[SESSION_ENV] = server.session_token
                process = spawn_unprivileged(
                    [str(host), server.url],
                    cwd=str(host.parent),
                    env=child_env,
                )
                code = process.wait()
            except OSError as exc:
                print(f"宿主启动失败（{exc}），改用默认浏览器")
                code = 1
            if code == 0 and api.consume_exit_request():
                exit_reason = api.last_exit_reason() or "用户确认退出（界面关闭）"
                return 0
            if code == 0:
                print("桌面宿主已退出但未收到退出确认，主动防御继续后台运行；改用默认浏览器")
            else:
                # 宿主起不来（常见原因：没装 .NET 桌面运行时 / WebView2 运行时）
                print(f"宿主进程异常退出（返回码 {code}），改用默认浏览器打开")
        else:
            print("未找到桌面宿主（WebView2），改用默认浏览器")
        open_url_unprivileged(url)
        print("按 Ctrl+C 退出")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        exit_reason = "用户中断（Ctrl+C）"
    except BaseException as exc:
        abnormal = True
        exit_reason = f"未捕获异常：{type(exc).__name__}: {exc}"
        raise
    finally:
        try:
            api.record_app_exit(exit_reason or "程序正常结束", abnormal=abnormal)
        except Exception:  # noqa: BLE001
            pass
        server.stop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(run())
