"""访问密码与安全桌面验证。

两种验证方式：

1. ``windows_secure``：调用微软凭据界面
   ``CredUIPromptForWindowsCredentialsW``（``CREDUIWIN_SECURE_PROMPT``），在
   Windows 安全桌面输入当前 Windows 账户密码，再用 ``LogonUserW`` 验证。
   本模块不会看到或保存 Windows 密码明文之外的任何东西，验证后立即释放缓冲区。
2. ``app_password``：DreamAV 自己的访问密码，以 PBKDF2-HMAC-SHA256（随机盐）保存，
   不保存明文；连续失败会短暂锁定。

验证成功只发一个短时、进程内的随机令牌；关键 Web API 与 C# 托盘退出都要求先
拿令牌。忘记应用密码时，可在本机管理员命令行运行
``python -m dreamav access reset``（或删除 data/security/access.json）。
"""
from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

from .config import DATA_DIR

__all__ = ["AccessControl", "AccessError"]

METHOD_WINDOWS = "windows_secure"
METHOD_PASSWORD = "app_password"
METHODS = (METHOD_WINDOWS, METHOD_PASSWORD)
METHOD_LABELS = {
    METHOD_WINDOWS: "Windows 安全桌面验证",
    METHOD_PASSWORD: "DreamAV 访问密码",
}
TOKEN_TTL = 300.0
PBKDF2_ITERATIONS = 310_000
MIN_PASSWORD_LEN = 6
MAX_PASSWORD_LEN = 256
MAX_FAILURES = 5
LOCK_BASE_SECONDS = 30.0
LOCK_MAX_SECONDS = 300.0


class AccessError(ValueError):
    """输入或状态错误，可直接展示给用户。"""


def _default_path() -> Path:
    return Path(DATA_DIR) / "security" / "access.json"


def _atomic_write(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(document, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass


def _hash_password(password: str, salt: bytes | None = None,
                   iterations: int = PBKDF2_ITERATIONS) -> dict[str, Any]:
    raw = password.encode("utf-8")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", raw, salt, iterations)
    return {
        "algo": "pbkdf2-sha256",
        "iterations": int(iterations),
        "salt": salt.hex(),
        "hash": digest.hex(),
    }


def _check_password(password: str, stored: dict[str, Any]) -> bool:
    try:
        salt = bytes.fromhex(str(stored.get("salt") or ""))
        expected = bytes.fromhex(str(stored.get("hash") or ""))
        iterations = max(1, int(stored.get("iterations") or PBKDF2_ITERATIONS))
    except (ValueError, TypeError):
        return False
    if not salt or not expected:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(digest, expected)


# --------------------------------------------------------------------- Windows
class _CREDUI_INFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hwndParent", wintypes.HWND),
        ("pszMessageText", wintypes.LPWSTR),
        ("pszCaptionText", wintypes.LPWSTR),
        ("hbmBanner", ctypes.c_void_p),
    ]


def _windows_secure_available() -> bool:
    if os.name != "nt":
        return False
    try:
        ctypes.WinDLL("credui", use_last_error=True)
        ctypes.WinDLL("advapi32", use_last_error=True)
        return True
    except OSError:
        return False


def _prompt_windows_credentials(reason: str = "") -> dict[str, Any]:
    """显示微软安全桌面凭据窗口；返回用户名/域/密码供 LogonUserW 校验。

    仅由交互式桌面进程调用。测试中可替换本函数，不弹真实窗口。
    """
    if os.name != "nt":
        return {"ok": False, "error": "Windows 安全桌面只在 Windows 上可用"}
    try:
        credui = ctypes.WinDLL("credui", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        prompt = credui.CredUIPromptForWindowsCredentialsW
        prompt.argtypes = [
            ctypes.POINTER(_CREDUI_INFOW), wintypes.DWORD, ctypes.POINTER(wintypes.ULONG),
            ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG), ctypes.POINTER(wintypes.BOOL), wintypes.DWORD,
        ]
        prompt.restype = wintypes.DWORD
        unpack = credui.CredUnPackAuthenticationBufferW
        unpack.argtypes = [
            wintypes.DWORD, ctypes.c_void_p, wintypes.ULONG,
            wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
            wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
            wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
        ]
        unpack.restype = wintypes.BOOL
        cred_free = advapi.CredFree
        cred_free.argtypes = [ctypes.c_void_p]
        cred_free.restype = None

        message = (str(reason or "验证后继续").strip() or "验证后继续")
        info = _CREDUI_INFOW()
        info.cbSize = ctypes.sizeof(_CREDUI_INFOW)
        info.hwndParent = 0
        info.pszMessageText = "请输入当前 Windows 账户密码以继续。"
        info.pszCaptionText = "DreamAV 安全验证"
        info.hbmBanner = None
        auth_package = wintypes.ULONG(0)
        out_buffer = ctypes.c_void_p()
        out_size = wintypes.ULONG()
        save = wintypes.BOOL(False)
        # Microsoft 安全桌面；仅验证本次操作，不保存凭据。
        flags = 0x00000001 | 0x00001000  # CREDUIWIN_GENERIC | CREDUIWIN_SECURE_PROMPT
        del message
        rc = int(prompt(
            ctypes.byref(info), 0, ctypes.byref(auth_package), None, 0,
            ctypes.byref(out_buffer), ctypes.byref(out_size), ctypes.byref(save), flags,
        ))
        if rc != 0:
            if rc in (0x4C7,):  # ERROR_CANCELLED
                return {"ok": False, "cancelled": True, "error": "已取消验证"}
            return {"ok": False, "error": f"安全桌面凭据窗口返回错误 0x{rc & 0xFFFFFFFF:08X}"}
        if not out_buffer.value or not out_size.value:
            return {"ok": False, "error": "安全桌面没有返回凭据"}
        user_buf = ctypes.create_unicode_buffer(256)
        domain_buf = ctypes.create_unicode_buffer(256)
        pass_buf = ctypes.create_unicode_buffer(512)
        user_len = wintypes.ULONG(256)
        domain_len = wintypes.ULONG(256)
        pass_len = wintypes.ULONG(512)
        try:
            ok = unpack(
                0x00000001, out_buffer, out_size,  # CRED_PACK_PROTECTED_CREDENTIALS
                user_buf, ctypes.byref(user_len),
                domain_buf, ctypes.byref(domain_len),
                pass_buf, ctypes.byref(pass_len),
            )
            if not ok:
                return {"ok": False, "error": f"凭据解包失败（0x{ctypes.get_last_error() & 0xFFFFFFFF:08X}）"}
            return {
                "ok": True,
                "username": user_buf.value,
                "domain": domain_buf.value,
                "password": pass_buf.value,
            }
        finally:
            try:
                ctypes.memset(ctypes.addressof(pass_buf), 0, ctypes.sizeof(pass_buf))
            except Exception:
                pass
            try:
                cred_free(out_buffer)
            except Exception:
                pass
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"安全桌面不可用：{type(exc).__name__}: {exc}"}


def _logon_user_windows(username: str, domain: str, password: str) -> tuple[bool, str]:
    """用 LogonUserW 验证凭据；只返回 bool/错误文本，不保留密码。"""
    if os.name != "nt":
        return False, "Windows 安全验证只在 Windows 上可用"
    try:
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        logon = advapi.LogonUserW
        logon.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
            wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
        ]
        logon.restype = wintypes.BOOL
        close = kernel.CloseHandle
        close.argtypes = [wintypes.HANDLE]
        close.restype = wintypes.BOOL
        token = wintypes.HANDLE()
        ok = logon(username, domain or None, password, 2, 0, ctypes.byref(token))
        if ok:
            if token.value:
                close(token)
            return True, ""
        return False, f"Windows 凭据验证失败（错误码 {ctypes.get_last_error()}）"
    except Exception as exc:  # noqa: BLE001
        return False, f"Windows 凭据验证异常：{type(exc).__name__}: {exc}"


class AccessControl:
    """访问保护状态机：配置、密码验证、短时令牌与失败锁定。"""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else _default_path()
        self._lock = threading.RLock()
        self._tokens: dict[str, float] = {}
        self._failures: list[float] = []
        self._locked_until = 0.0
        self._config = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            value = json.loads(self.path.read_text(encoding="utf-8-sig"))
        except Exception:  # noqa: BLE001
            value = {}
        if not isinstance(value, dict):
            value = {}
        method = str(value.get("method") or METHOD_WINDOWS)
        if method not in METHODS:
            method = METHOD_WINDOWS
        return {
            "version": 1,
            "enabled": bool(value.get("enabled", False)),
            "method": method,
            "password": value.get("password") if isinstance(value.get("password"), dict) else {},
            "updated_at": value.get("updated_at"),
        }

    def _save(self) -> None:
        _atomic_write(self.path, self._config)

    # ------------------------------------------------------------- status
    def is_enabled(self) -> bool:
        with self._lock:
            return bool(self._config.get("enabled")) and self._configured_locked()

    def _configured_locked(self) -> bool:
        method = self._config.get("method")
        if method == METHOD_WINDOWS:
            return True
        if method == METHOD_PASSWORD:
            stored = self._config.get("password") or {}
            return bool(stored.get("salt") and stored.get("hash"))
        return False

    def status(self) -> dict[str, Any]:
        with self._lock:
            now = time.monotonic()
            remaining = max(0.0, self._locked_until - now)
            cfg = self._config
            method = cfg.get("method") or METHOD_WINDOWS
            return {
                "ok": True,
                "enabled": bool(cfg.get("enabled")) and self._configured_locked(),
                "method": method,
                "method_label": METHOD_LABELS.get(method, method),
                "has_password": bool((cfg.get("password") or {}).get("hash")),
                "locked": remaining > 0,
                "retry_after": int(remaining + 0.999) if remaining > 0 else 0,
                "token_ttl_seconds": int(TOKEN_TTL),
                "min_password_length": MIN_PASSWORD_LEN,
                "secure_desktop": {
                    "available": _windows_secure_available(),
                    "provider": "Microsoft CredUIPromptForWindowsCredentials (CREDUIWIN_SECURE_PROMPT)",
                },
                "path": str(self.path),
            }

    # ------------------------------------------------------------- setup
    def configure(self, *, method: str = METHOD_WINDOWS, password: str | None = None,
                  enabled: bool = True) -> dict[str, Any]:
        method = str(method or METHOD_WINDOWS)
        if method not in METHODS:
            raise AccessError("验证方式只能是 windows_secure 或 app_password")
        with self._lock:
            if not enabled:
                self._config["enabled"] = False
                self._config["updated_at"] = int(time.time())
                self._revoke_all_locked()
                self._save()
                return self.status()
            if method == METHOD_PASSWORD:
                if password is not None:
                    if len(password) < MIN_PASSWORD_LEN:
                        raise AccessError(f"访问密码至少 {MIN_PASSWORD_LEN} 位")
                    if len(password) > MAX_PASSWORD_LEN:
                        raise AccessError("访问密码过长")
                    if not password.strip():
                        raise AccessError("访问密码不能全是空白")
                    self._config["password"] = _hash_password(password)
                elif not ((self._config.get("password") or {}).get("salt")
                          and (self._config.get("password") or {}).get("hash")):
                    raise AccessError("请设置访问密码")
                self._config["method"] = METHOD_PASSWORD
            else:
                if password:
                    raise AccessError("Windows 安全桌面验证不使用应用密码")
                self._config["method"] = METHOD_WINDOWS
                # 切到 Windows 安全桌面后不保留旧的本地密码哈希。
                self._config["password"] = {}
            self._config["enabled"] = True
            self._config["updated_at"] = int(time.time())
            self._save()
            self._failures.clear()
            self._locked_until = 0.0
            self._revoke_all_locked()
            return self.status()

    # ------------------------------------------------------------- verify
    def _lock_remaining(self) -> float:
        return max(0.0, self._locked_until - time.monotonic())

    def _record_failure_locked(self) -> None:
        now = time.monotonic()
        self._failures = [stamp for stamp in self._failures if now - stamp < 120.0]
        self._failures.append(now)
        if len(self._failures) >= MAX_FAILURES:
            # 每 5 次失败加一档，最长 5 分钟；成功立即清零。
            over = len(self._failures) // MAX_FAILURES
            self._locked_until = now + min(LOCK_MAX_SECONDS, LOCK_BASE_SECONDS * (2 ** (over - 1)))

    def _issue_token_locked(self) -> dict[str, Any]:
        now = time.monotonic()
        self._tokens = {token: expires for token, expires in self._tokens.items() if expires > now}
        token = secrets.token_urlsafe(32)
        self._tokens[token] = now + TOKEN_TTL
        while len(self._tokens) > 32:
            oldest = min(self._tokens, key=self._tokens.get)
            self._tokens.pop(oldest, None)
        return {"token": token, "expires_in": int(TOKEN_TTL)}

    def _revoke_all_locked(self) -> None:
        self._tokens.clear()

    def revoke_all(self) -> None:
        with self._lock:
            self._revoke_all_locked()

    def verify_token(self, token: str | None) -> bool:
        text = str(token or "").strip()
        if not text:
            return False
        with self._lock:
            now = time.monotonic()
            self._tokens = {key: value for key, value in self._tokens.items() if value > now}
            expires = self._tokens.get(text)
            return bool(expires and expires > now)

    def verify_password(self, password: str) -> dict[str, Any]:
        with self._lock:
            if not self.is_enabled():
                return {"ok": False, "error": "访问保护尚未启用"}
            if self._config.get("method") != METHOD_PASSWORD:
                return {"ok": False, "error": "当前使用 Windows 安全桌面验证，不使用应用密码"}
            remaining = self._lock_remaining()
            if remaining > 0:
                return {"ok": False, "error": f"尝试次数过多，请 {int(remaining + 0.999)} 秒后再试",
                        "locked": True, "retry_after": int(remaining + 0.999)}
            stored = self._config.get("password") or {}
            if not _check_password(str(password or ""), stored):
                self._record_failure_locked()
                return {"ok": False, "error": "访问密码不正确"}
            self._failures.clear()
            self._locked_until = 0.0
            result = self._issue_token_locked()
            return {"ok": True, **result}

    def verify_windows_secure(self, reason: str = "") -> dict[str, Any]:
        with self._lock:
            if not self.is_enabled():
                return {"ok": False, "error": "访问保护尚未启用"}
            if self._config.get("method") != METHOD_WINDOWS:
                return {"ok": False, "error": "当前使用 DreamAV 访问密码，不调用安全桌面"}
            remaining = self._lock_remaining()
            if remaining > 0:
                return {"ok": False, "error": f"验证失败次数过多，请 {int(remaining + 0.999)} 秒后再试",
                        "locked": True, "retry_after": int(remaining + 0.999)}
        prompted = _prompt_windows_credentials(str(reason or "验证后继续"))
        if not prompted.get("ok"):
            return {"ok": False, "cancelled": bool(prompted.get("cancelled")),
                    "error": str(prompted.get("error") or "安全桌面验证已取消")}
        # 凭据只在本地栈上用于 LogonUserW；不写入日志、不返回给调用方。
        username = str(prompted.get("username") or "")
        domain = str(prompted.get("domain") or "")
        password = str(prompted.get("password") or "")
        try:
            verified, detail = _logon_user_windows(username, domain, password)
        finally:
            prompted.pop("password", None)
        if not verified:
            with self._lock:
                self._record_failure_locked()
            return {"ok": False, "error": detail or "Windows 账户密码不正确"}
        with self._lock:
            self._failures.clear()
            self._locked_until = 0.0
            result = self._issue_token_locked()
            return {"ok": True, "method": METHOD_WINDOWS, **result}

    def reset(self) -> dict[str, Any]:
        """本机管理员重置访问保护（删除配置与令牌）。"""
        with self._lock:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            self._config = self._load()
            self._tokens.clear()
            self._failures.clear()
            self._locked_until = 0.0
            return self.status()
