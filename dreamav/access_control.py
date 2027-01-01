"""访问密码与安全桌面验证。

DreamAV 只使用自己的访问密码，不要求输入 Windows 账户密码：

1. ``windows_secure``（安全桌面验证，默认推荐）：验证时由桌面宿主
   （C# ``SecurePrompt.PromptPassword``）通过 Windows 桌面隔离机制
   （``CreateDesktopW`` + ``SwitchDesktop``）进入独立安全桌面，铺满当前屏幕的
   模糊暗化背景，并显示 DreamAV 自绘的密码输入框收集 DreamAV 访问密码，
   再把密码交给本模块校验。输入不经过当前网页，不弹 Windows 凭据界面，
   也不出现自建桌面黑屏，更不验证 Windows 账户密码。
2. ``app_password``（页面内验证，快捷）：直接在界面里输入 DreamAV 访问密码。

两种方式共用同一个 DreamAV 访问密码，以 PBKDF2-HMAC-SHA256（随机盐）保存，
不保存明文；连续失败会短暂锁定。验证成功只发一个短时、进程内的随机令牌；
关键 Web API 与 C# 托盘退出都要求先拿令牌。忘记应用密码时，可在本机管理员
命令行运行 ``python -m dreamav access reset``（或删除 data/security/access.json）。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .config import DATA_DIR

__all__ = ["AccessControl", "AccessError"]

METHOD_WINDOWS = "windows_secure"
METHOD_PASSWORD = "app_password"
METHODS = (METHOD_WINDOWS, METHOD_PASSWORD)
METHOD_LABELS = {
    METHOD_WINDOWS: "安全桌面验证（DreamAV 密码）",
    METHOD_PASSWORD: "页面内访问密码",
}
TOKEN_TTL = 300.0
PBKDF2_ITERATIONS = 310_000
MIN_PASSWORD_LEN = 6
MAX_PASSWORD_LEN = 256
MAX_FAILURES = 5
LOCK_BASE_SECONDS = 30.0
LOCK_MAX_SECONDS = 300.0
SECURE_DESKTOP_PROVIDER = (
    "DreamAV 独立安全桌面（Windows 隔离桌面 CreateDesktopW/SwitchDesktop + "
    "模糊暗化全景背景 + DreamAV 自绘密码框，校验 DreamAV 访问密码）"
)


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


def _secure_desktop_available() -> bool:
    return os.name == "nt"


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
        # 两种验证方式都使用 DreamAV 自己的访问密码。
        stored = self._config.get("password") or {}
        return bool(stored.get("salt") and stored.get("hash"))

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
                    "available": _secure_desktop_available(),
                    "provider": SECURE_DESKTOP_PROVIDER,
                    "uses_app_password": True,
                },
                "path": str(self.path),
            }

    # ------------------------------------------------------------- setup
    def configure(self, *, method: str = METHOD_WINDOWS, password: str | None = None,
                  enabled: bool = True) -> dict[str, Any]:
        method = str(method or METHOD_WINDOWS)
        if method not in METHODS:
            raise AccessError("验证方式只能是安全桌面验证或页面内访问密码")
        with self._lock:
            if not enabled:
                self._config["enabled"] = False
                self._config["updated_at"] = int(time.time())
                self._revoke_all_locked()
                self._save()
                return self.status()
            if password is not None:
                if len(password) < MIN_PASSWORD_LEN:
                    raise AccessError(f"访问密码至少 {MIN_PASSWORD_LEN} 位")
                if len(password) > MAX_PASSWORD_LEN:
                    raise AccessError("访问密码过长")
                if not password.strip():
                    raise AccessError("访问密码不能全是空白")
                self._config["password"] = _hash_password(password)
            elif not self._configured_locked():
                raise AccessError("请设置 DreamAV 访问密码（至少 6 位）")
            self._config["method"] = method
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
        """校验 DreamAV 访问密码；安全桌面与页面内验证都走这里。"""
        with self._lock:
            if not self.is_enabled():
                return {"ok": False, "error": "访问保护尚未启用或尚未设置访问密码"}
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
            return {"ok": True, "method": self._config.get("method"), **result}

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