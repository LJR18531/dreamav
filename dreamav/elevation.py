"""管理员权限（UAC）申请。

为什么需要：主动防御在 R3 里有两件事需要管理员——

- 删除 HKLM 的 Run/RunOnce 自启动值（HKCU 不需要）；
- 挂起/处理由高完整性进程启动的样本（会被系统拒绝）。

为什么不把 requireAdministrator 写进 exe 清单：同一个 exe 还要做 CLI 扫描与
BrewTotal 常驻引擎（平台侧以服务/非交互方式启动），强制 UAC 会让它们直接失败
（CreateProcess 740）。所以策略是：

- **GUI（无参数启动）自动申请一次**：ShellExecuteW("runas")，用户取消就以普通
  权限继续，并在界面上显示「管理员：否」；
- **CLI 默认不打扰**，需要时显式 `guard --elevate` 或 `DreamAV.exe --elevate ...`；
- 用环境变量 `DREAMAV_ELEVATION_TRIED=1` 防止「提权后仍非管理员」时反复弹窗。
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys

ELEVATION_TRIED_ENV = "DREAMAV_ELEVATION_TRIED"


def is_admin() -> bool:
    """当前进程是否已提升（High/System 完整性）。非 Windows 返回 False。"""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _join(args: list[str]) -> str:
    try:
        return subprocess.list2cmdline(args)
    except Exception:
        return " ".join(args)


def self_invocation(extra: list[str] | None = None) -> tuple[str, str]:
    """返回 (可执行文件, 参数串)，用于以相同入口重启自己。"""
    args = list(extra if extra is not None else sys.argv[1:])
    if getattr(sys, "frozen", False):
        return sys.executable, _join(args)
    return sys.executable, _join(["-m", "dreamav", *args])


def request_elevation(extra: list[str] | None = None) -> dict:
    """通过 UAC 以管理员身份重启自己；返回 {ok, code, error}。

    注意：调用成功后当前进程应当退出，不要继续跑两份实例。
    """
    exe, params = self_invocation(extra)
    # 子进程会继承环境：即使因为策略原因仍未提升，也不会再次弹窗
    os.environ[ELEVATION_TRIED_ENV] = "1"
    try:
        code = int(ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, os.getcwd(), 1,  # SW_SHOWNORMAL
        ))
    except Exception as exc:  # noqa: BLE001 - 提权失败不能让程序崩
        return {"ok": False, "code": -1, "error": f"{type(exc).__name__}: {exc}"}
    ok = code > 32  # ShellExecute 约定：>32 为成功，其余是错误码
    return {"ok": ok, "code": code, "error": "" if ok else f"ShellExecuteW 返回 {code}"}


def should_request_elevation() -> bool:
    """GUI 启动时是否该弹 UAC：仅 Windows、非管理员、且本次启动还没尝试过。"""
    return (
        os.name == "nt"
        and not is_admin()
        and os.environ.get(ELEVATION_TRIED_ENV) != "1"
    )


def elevation_status() -> dict:
    elevated = is_admin()
    if elevated:
        note = "已是管理员：HKLM 自启动处置与高完整性进程处理可用。"
    else:
        note = ("非管理员：HKLM 自启动删除、部分进程挂起会被系统拒绝；"
                "可关闭本程序后右键「以管理员身份运行」，或使用 guard --elevate。")
    return {"elevated": elevated, "note": note}
