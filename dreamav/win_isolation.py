"""UI / 核心权限隔离辅助（Windows）。

非核心界面进程（DreamAV.WebHost.exe）不应继承管理员令牌：攻击者一旦通过
``SetWinEventHook`` 等方式向界面进程注入 DLL，拿到管理员权限的注入代码就能
直接操作驱动/服务/系统目录。这里在核心进程已提权时，借用同一交互会话里
``explorer.exe`` 的普通用户令牌（UAC 过滤后的 medium 完整性）创建界面进程，
并把局部 API 需要的会话令牌放进只给子进程的启动环境，而不是命令行参数。

任何一步不可用（非 Windows、非管理员、找不到 explorer 令牌）都退回普通
``subprocess.Popen``，不阻断界面启动；核心自保护仍由核心侧安全桌面确认兜底。
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
import webbrowser
from ctypes import wintypes
from pathlib import Path

from .logging_setup import get_logger

log = get_logger("win_isolation")

SESSION_ENV = "DREAMAV_R0_SESSION"

# 最近一次 UI 进程启动的降权结果，供界面/诊断展示（不参与安全决策）。
_LAST_ISOLATION: dict[str, object] = {"demoted": None, "reason": "", "message": "", "at": 0.0}


def last_isolation() -> dict[str, object]:
    """返回最近一次调用 spawn_unprivileged 的降权状态快照。"""
    return dict(_LAST_ISOLATION)


def _record_isolation(demoted: bool | None, reason: str, message: str = "") -> None:
    _LAST_ISOLATION.update({
        "demoted": demoted, "reason": reason, "message": message, "at": time.time(),
    })

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_DUPLICATE = 0x0002
_TOKEN_ASSIGN_PRIMARY = 0x0001
_MAXIMUM_ALLOWED = 0x02000000
_TOKEN_PRIMARY = 1
_SECURITY_IMPERSONATION = 2
_TOKEN_ELEVATION_CLASS = 20
_TOKEN_INTEGRITY_LEVEL_CLASS = 25
_TOKEN_USER_CLASS = 1
_LOGON_WITH_PROFILE = 0x00000001
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_STARTF_USESTDHANDLES = 0x00000100
_WAIT_OBJECT_0 = 0x00000000
_WAIT_TIMEOUT = 0x00000102
_INFINITE = 0xFFFFFFFF
_STILL_ACTIVE = 259
_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_TERMINATE = 0x0001
_SYNCHRONIZE = 0x00100000


class ShellTokenUnavailable(OSError):
    """拿不到可用的 explorer 普通令牌；code 用于区分「预期不可用」与真实故障。"""

    def __init__(self, message: str, code: str = "unavailable") -> None:
        super().__init__(message)
        self.code = code


if os.name == "nt":
    from ctypes.wintypes import HANDLE, DWORD, WORD, LPWSTR

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_ = [("Label", _SID_AND_ATTRIBUTES)]

    class _TOKEN_ELEVATION(ctypes.Structure):
        _fields_ = [("TokenIsElevated", wintypes.DWORD)]


def _kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.TerminateProcess.restype = wintypes.BOOL
    k32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    k32.ProcessIdToSessionId.restype = wintypes.BOOL
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    return k32


def _advapi32():
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.DuplicateTokenEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    adv.DuplicateTokenEx.restype = wintypes.BOOL
    adv.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    adv.GetTokenInformation.restype = wintypes.BOOL
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    adv.ConvertSidToStringSidW.restype = wintypes.BOOL
    adv.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    adv.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    adv.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    adv.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    adv.CreateProcessWithTokenW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR,
        wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW), ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    adv.CreateProcessWithTokenW.restype = wintypes.BOOL
    return adv


def _token_integrity_rid(token: int) -> int:
    adv = _advapi32()
    needed = wintypes.DWORD(0)
    adv.GetTokenInformation(token, _TOKEN_INTEGRITY_LEVEL_CLASS, None, 0, ctypes.byref(needed))
    if not needed.value:
        return 0
    buffer = ctypes.create_string_buffer(needed.value)
    if not adv.GetTokenInformation(token, _TOKEN_INTEGRITY_LEVEL_CLASS,
                                    buffer, needed, ctypes.byref(needed)):
        return 0
    label = ctypes.cast(buffer, ctypes.POINTER(_TOKEN_MANDATORY_LABEL)).contents
    if not label.Label.Sid:
        return 0
    count = adv.GetSidSubAuthorityCount(label.Label.Sid)
    if not count or count.contents.value == 0:
        return 0
    rid = adv.GetSidSubAuthority(label.Label.Sid, int(count.contents.value) - 1)
    return int(rid.contents.value) if rid else 0


def _token_user_sid(token: int) -> str:
    adv = _advapi32()
    needed = wintypes.DWORD(0)
    adv.GetTokenInformation(token, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
    if not needed.value:
        return ""
    buffer = ctypes.create_string_buffer(needed.value)
    if not adv.GetTokenInformation(token, _TOKEN_USER_CLASS, buffer, needed, ctypes.byref(needed)):
        return ""
    user = ctypes.cast(buffer, ctypes.POINTER(_SID_AND_ATTRIBUTES)).contents
    text = wintypes.LPWSTR()
    try:
        if adv.ConvertSidToStringSidW(user.Sid, ctypes.byref(text)) and text.value:
            return str(text.value)
    finally:
        if text:
            _kernel32().LocalFree(ctypes.cast(text, ctypes.c_void_p))
    return ""


def process_token_info(pid: int) -> dict:
    """查询目标进程令牌：是否提权、完整性级别、用户 SID。失败返回 available=False。"""
    if os.name != "nt" or int(pid or 0) <= 0:
        return {"available": False, "elevated": False, "integrity": 0, "user": ""}
    k32, adv = _kernel32(), _advapi32()
    process = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not process:
        return {"available": False, "elevated": False, "integrity": 0, "user": "",
                "error": f"OpenProcess 失败: {ctypes.get_last_error()}"}
    token = wintypes.HANDLE()
    try:
        if not adv.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
            return {"available": False, "elevated": False, "integrity": 0, "user": "",
                    "error": f"OpenProcessToken 失败: {ctypes.get_last_error()}"}
        elev = _TOKEN_ELEVATION(0)
        returned = wintypes.DWORD(0)
        elevated = False
        if adv.GetTokenInformation(token, _TOKEN_ELEVATION_CLASS, ctypes.byref(elev),
                                   ctypes.sizeof(elev), ctypes.byref(returned)):
            elevated = bool(elev.TokenIsElevated)
        rid = _token_integrity_rid(token.value)
        user = _token_user_sid(token.value)
        return {"available": True, "elevated": elevated, "integrity": rid,
                "integrity_level": ("high" if rid >= 0x3000 else
                                    "medium" if rid >= 0x2000 else
                                    "low" if rid >= 0x1000 else "untrusted"),
                "user": user}
    finally:
        if token.value:
            k32.CloseHandle(token)
        k32.CloseHandle(process)


class IsolatedProcess:
    """CreateProcessWithTokenW 返回的进程句柄；接口与 Popen.wait/poll 兼容。"""

    demoted = True
    mechanism = "explorer_token"

    def __init__(self, pid: int, process_handle: int) -> None:
        self.pid = int(pid)
        self._handle = int(process_handle)
        self.returncode: int | None = None
        self.token = process_token_info(self.pid)

    def poll(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        if not self._handle:
            return self.returncode
        k32 = _kernel32()
        if k32.WaitForSingleObject(self._handle, 0) != _WAIT_OBJECT_0:
            return None
        code = wintypes.DWORD(0)
        k32.GetExitCodeProcess(self._handle, ctypes.byref(code))
        self.returncode = int(code.value)
        self._close()
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is not None:
            return self.returncode
        if not self._handle:
            return 0
        k32 = _kernel32()
        millis = _INFINITE if timeout is None else max(0, int(timeout * 1000))
        result = k32.WaitForSingleObject(self._handle, millis)
        if result == _WAIT_TIMEOUT:
            raise subprocess.TimeoutExpired(str(self.pid), timeout or 0)
        code = wintypes.DWORD(0)
        k32.GetExitCodeProcess(self._handle, ctypes.byref(code))
        self.returncode = int(code.value)
        self._close()
        return self.returncode

    def terminate(self) -> None:
        if self._handle:
            _kernel32().TerminateProcess(self._handle, 1)
        self._close()

    def _close(self) -> None:
        if self._handle:
            _kernel32().CloseHandle(self._handle)
            self._handle = 0


def _current_session_id() -> int:
    session = wintypes.DWORD(0)
    if not _kernel32().ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
        return 0
    return int(session.value)


def _find_shell_token() -> tuple[int, int, dict]:
    """复制当前会话 explorer.exe 的 primary token；返回 (token句柄, pid, 信息)。"""
    k32, adv = _kernel32(), _advapi32()
    snapshot = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snapshot or int(snapshot) == wintypes.HANDLE(-1).value:
        raise OSError("CreateToolhelp32Snapshot 失败")
    session_id = _current_session_id()
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    candidates: list[int] = []
    try:
        ok = k32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            if str(entry.szExeFile).lower() == "explorer.exe":
                pid = int(entry.th32ProcessID)
                other_session = wintypes.DWORD(0)
                if k32.ProcessIdToSessionId(pid, ctypes.byref(other_session)) and \
                        int(other_session.value) == session_id:
                    candidates.append(pid)
            ok = k32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snapshot)
    if not candidates:
        raise OSError("当前交互会话未找到 explorer.exe")

    last_error = ""
    for pid in candidates:
        process = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not process:
            last_error = f"OpenProcess(explorer {pid}) 失败: {ctypes.get_last_error()}"
            continue
        raw = wintypes.HANDLE()
        primary = wintypes.HANDLE()
        try:
            if not adv.OpenProcessToken(process, _TOKEN_DUPLICATE | _TOKEN_QUERY, ctypes.byref(raw)):
                last_error = f"OpenProcessToken(explorer {pid}) 失败: {ctypes.get_last_error()}"
                continue
            if not adv.DuplicateTokenEx(raw, _MAXIMUM_ALLOWED, None,
                                        _SECURITY_IMPERSONATION, _TOKEN_PRIMARY,
                                        ctypes.byref(primary)):
                last_error = f"DuplicateTokenEx 失败: {ctypes.get_last_error()}"
                continue
            info = {
                "elevated": False,
                "integrity": _token_integrity_rid(primary.value),
                "user": _token_user_sid(primary.value),
            }
            elev = _TOKEN_ELEVATION(0)
            returned = wintypes.DWORD(0)
            if adv.GetTokenInformation(primary, _TOKEN_ELEVATION_CLASS, ctypes.byref(elev),
                                       ctypes.sizeof(elev), ctypes.byref(returned)):
                info["elevated"] = bool(elev.TokenIsElevated)
            if info["elevated"]:
                last_error = "explorer token 仍为提权令牌"
                k32.CloseHandle(primary)
                continue
            return int(primary.value), pid, info
        finally:
            if raw.value:
                k32.CloseHandle(raw)
            k32.CloseHandle(process)
    if last_error == "explorer token 仍为提权令牌":
        # 常见于关闭了 UAC 或 explorer 以管理员身份运行的环境：整机都在高完整性下，
        # 没有 medium 令牌可借，不是降权实现故障。
        raise ShellTokenUnavailable(
            "当前会话的 explorer 本身以管理员权限运行，没有普通用户令牌可借用",
            code="explorer_elevated",
        )
    raise ShellTokenUnavailable(last_error or "无法获取 explorer 令牌")


def _environment_block(env: dict[str, str] | None) -> ctypes.Array | None:
    if env is None:
        return None
    items = sorted(f"{key}={value}" for key, value in env.items()
                   if key and "=" not in key and "\x00" not in f"{key}{value}")
    block = "\x00".join(items) + "\x00\x00"
    return ctypes.create_unicode_buffer(block)


def spawn_with_shell_token(command: list[str], *, cwd: str | None = None,
                           env: dict[str, str] | None = None) -> IsolatedProcess:
    """用 explorer.exe 的 medium/非提权令牌启动进程。仅应在提权进程里调用。"""
    if os.name != "nt":
        raise OSError("非 Windows 环境不支持令牌隔离")
    token, explorer_pid, token_info = _find_shell_token()
    k32, adv = _kernel32(), _advapi32()
    try:
        args = [str(item) for item in command]
        if not args:
            raise ValueError("command 不能为空")
        application = args[0]
        command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(args))
        startup = _STARTUPINFOW()
        startup.cb = ctypes.sizeof(startup)
        info = _PROCESS_INFORMATION()
        env_block = _environment_block(env)
        flags = _CREATE_UNICODE_ENVIRONMENT
        cwd_text = str(cwd) if cwd else None
        ok = adv.CreateProcessWithTokenW(
            wintypes.HANDLE(token), _LOGON_WITH_PROFILE,
            application, command_line, flags,
            ctypes.cast(env_block, ctypes.c_void_p) if env_block is not None else None,
            cwd_text, ctypes.byref(startup), ctypes.byref(info),
        )
        if not ok:
            raise OSError(f"CreateProcessWithTokenW 失败: {ctypes.get_last_error()}")
        k32.CloseHandle(info.hThread)
        child_pid = int(info.dwProcessId)
        child_info = process_token_info(child_pid)
        if child_info.get("available") and (
                child_info.get("elevated") or child_info.get("integrity", 0) >= 0x3000):
            k32.TerminateProcess(info.hProcess, 1)
            k32.CloseHandle(info.hProcess)
            raise OSError(f"降权校验失败：子进程仍是高完整性 ({child_info})")
        proc = IsolatedProcess(child_pid, int(info.hProcess))
        proc.token = child_info
        proc.explorer_pid = explorer_pid
        proc.explorer_token = token_info
        return proc
    finally:
        k32.CloseHandle(wintypes.HANDLE(token))


def spawn_unprivileged(command: list[str], *, cwd: str | None = None,
                       env: dict[str, str] | None = None) -> object:
    """启动非核心 UI 进程；已提权时尽量降为 explorer 的普通用户令牌。"""
    from .elevation import is_admin

    if os.name == "nt" and is_admin():
        try:
            proc = spawn_with_shell_token(command, cwd=cwd, env=env)
            log.info("已降权启动 UI 进程 pid=%s (integrity=%s, explorer=%s)",
                     proc.pid, proc.token.get("integrity_level", "?"),
                     getattr(proc, "explorer_pid", "?"))
            _record_isolation(True, "explorer_token",
                              f"界面进程以 explorer 普通令牌启动（pid={proc.pid}）")
            return proc
        except ShellTokenUnavailable as exc:
            if exc.code == "explorer_elevated":
                # 预期情况：explorer 自身就是提权进程，无普通令牌可借。用 info 级别，
                # 不把环境问题伪装成故障 WARNING。
                log.info("未降权启动 UI 进程：%s；界面进程按当前（管理员）权限运行", exc)
                _record_isolation(False, "explorer_elevated",
                                  "当前会话的 explorer 以管理员身份运行，无法借用普通令牌；"
                                  "界面进程按管理员权限启动")
            else:
                log.warning("UI 进程降权启动失败，退回普通启动: %s", exc)
                _record_isolation(False, "token_unavailable",
                                  f"无法借用 explorer 令牌：{exc}")
        except Exception as exc:  # noqa: BLE001 - 降权失败不阻断启动
            log.warning("UI 进程降权启动失败，退回普通启动: %s", exc)
            _record_isolation(False, "failed", f"降权启动失败：{exc}")
    else:
        _record_isolation(False, "core_not_elevated",
                          "核心进程未以管理员身份运行，界面进程无需降权")
    proc = subprocess.Popen(command, cwd=cwd, env=env)
    try:
        proc.demoted = False  # type: ignore[attr-defined]
    except Exception:
        pass
    return proc


def open_url_unprivileged(url: str) -> bool:
    """由普通权限打开本地界面地址，避免提权核心直接拉起高完整性浏览器。"""
    if os.name == "nt":
        try:
            from .elevation import is_admin

            if is_admin():
                try:
                    proc = spawn_with_shell_token(["explorer.exe", str(url)], cwd=None, env=None)
                    if hasattr(proc, "_close"):
                        proc._close()
                    return True
                except Exception as exc:  # noqa: BLE001
                    log.warning("降权打开浏览器失败，退回默认方式: %s", exc)
        except Exception:  # noqa: BLE001
            pass
    try:
        return bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001
        return False


def client_process_allowed(pid: int, *, require_elevated: bool = False,
                           expected_sid: str | None = None) -> dict:
    """检查客户端进程令牌（供本地 API 做调用方审计 / 权限判定）。"""
    info = process_token_info(pid)
    if not info.get("available"):
        return {"ok": False, **info, "error": info.get("error") or "无法读取调用方进程"}
    if expected_sid and info.get("user") and info["user"] != expected_sid:
        return {"ok": False, **info, "error": "调用方用户不匹配"}
    if require_elevated and not (info.get("elevated") and info.get("integrity", 0) >= 0x3000):
        return {"ok": False, **info, "error": "调用方不是提权进程"}
    return {"ok": True, **info}