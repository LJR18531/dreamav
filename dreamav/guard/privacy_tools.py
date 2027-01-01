"""隐私与生产力工具：密码管理器、身份泄漏监控、隐私清理、浏览器插件管理、多语言目录。

全部为 DreamAV 原创实现，密码管理器复用标准 scrypt + AES-256-GCM；在线泄漏查询只在
调用方显式传入 fetcher/base_url 时才会联网，默认完全离线。
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import string
import tempfile
import threading
import time
import urllib.request
import zipfile
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from xml.etree import ElementTree

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
PASSWORD_MANAGER_AAD = b"dreamav-password-manager-v1"
DEFAULT_UNLOCK_TTL = 600.0


def _now() -> float:
    return time.time()


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(float(ts if ts is not None else _now())).strftime("%Y-%m-%d %H:%M:%S")


def _text(value: Any, limit: int = 512) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit]


def _atomic_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("密码不能为空")
    try:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N,
                              r=SCRYPT_R, p=SCRYPT_P, dklen=32,
                              maxmem=64 * 1024 * 1024)
    except (ValueError, MemoryError) as exc:
        raise ValueError(f"密钥派生失败: {exc}") from exc


def _write_private(path: Path, payload: dict[str, Any]) -> None:
    _atomic_bytes(path, json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"))


def _read_private(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    return value if isinstance(value, dict) else {}


# ===========================================================================
# 1. 密码管理器
# ===========================================================================

class PasswordManager:
    """独立加密密码库：scrypt 派生密钥，AES-256-GCM 加密整个清单。"""

    def __init__(self, path: Path | str, *, clock: Callable[[], float] | None = None,
                 unlock_ttl_s: float = DEFAULT_UNLOCK_TTL) -> None:
        self.path = Path(path)
        self._clock = clock or time.time
        self._ttl = max(30.0, float(unlock_ttl_s))
        self._lock = threading.RLock()
        self._key: bytes | None = None
        self._salt: bytes | None = None
        self._manifest: dict[str, Any] | None = None
        self._unlocked_until = 0.0

    def _doc(self) -> dict[str, Any]:
        return _read_private(self.path)

    def _has_vault(self) -> bool:
        doc = self._doc()
        return bool(doc.get("salt") and doc.get("nonce") and doc.get("ciphertext"))

    def _encrypt(self, manifest: dict[str, Any], salt: bytes, key: bytes) -> dict[str, Any]:
        nonce = os.urandom(12)
        plain = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, plain, PASSWORD_MANAGER_AAD)
        return {
            "version": 1, "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
            "updated_at": _iso(),
        }

    def initialize(self, password: str) -> dict[str, Any]:
        if len(str(password or "")) < 6:
            return {"ok": False, "error": "主密码至少 6 位"}
        with self._lock:
            if self.path.exists():
                return {"ok": False, "error": "密码库已存在，请解锁或修改主密码"}
            salt = os.urandom(16)
            key = _derive_key(password, salt)
            manifest = {"version": 1, "entries": [], "created_at": _iso(), "updated_at": _iso()}
            _write_private(self.path, self._encrypt(manifest, salt, key))
            self._key, self._salt, self._manifest = key, salt, manifest
            self._unlocked_until = self._clock() + self._ttl
            return {"ok": True, "initialized": True, "unlocked": True, **self._status_locked()}

    def unlock(self, password: str, ttl_s: float | None = None) -> dict[str, Any]:
        with self._lock:
            doc = self._doc()
            if not doc.get("salt"):
                return {"ok": False, "error": "密码库尚未初始化"}
            try:
                salt = base64.b64decode(doc["salt"])
                nonce = base64.b64decode(doc["nonce"])
                ct = base64.b64decode(doc["ciphertext"])
                key = _derive_key(str(password or ""), salt)
                plain = AESGCM(key).decrypt(nonce, ct, PASSWORD_MANAGER_AAD)
                manifest = json.loads(plain.decode("utf-8"))
                if not isinstance(manifest, dict):
                    raise ValueError("manifest invalid")
            except InvalidTag:
                return {"ok": False, "error": "主密码不正确"}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"密码库解密失败: {type(exc).__name__}: {exc}"}
            ttl = self._ttl if ttl_s is None else max(5.0, min(float(ttl_s), 86400.0))
            self._key, self._salt, self._manifest = key, salt, manifest
            self._unlocked_until = self._clock() + ttl
            return {"ok": True, "unlocked": True, "unlock_ttl_s": ttl, **self._status_locked()}

    def lock(self) -> dict[str, Any]:
        with self._lock:
            self._key = None
            self._salt = None
            self._manifest = None
            self._unlocked_until = 0.0
            return {"ok": True, "locked": True, **self._status_locked()}

    def _expire_locked(self) -> None:
        if self._key is not None and self._clock() >= self._unlocked_until:
            self._key = None
            self._salt = None
            self._manifest = None
            self._unlocked_until = 0.0

    def _require_unlocked(self) -> dict[str, Any] | None:
        self._expire_locked()
        if self._key is None or self._manifest is None or self._salt is None:
            return None
        return self._manifest

    def _persist_locked(self) -> None:
        assert self._manifest is not None and self._key is not None and self._salt is not None
        self._manifest["updated_at"] = _iso()
        _write_private(self.path, self._encrypt(self._manifest, self._salt, self._key))

    def add_entry(self, name: str, username: str = "", password: str = "",
                  url: str = "", notes: str = "", tags: Any = None) -> dict[str, Any]:
        with self._lock:
            manifest = self._require_unlocked()
            if manifest is None:
                return {"ok": False, "error": "密码库已锁定，请先解锁"}
            name = _text(name, 120).strip()
            if not name:
                return {"ok": False, "error": "条目名称不能为空"}
            if not str(password or ""):
                return {"ok": False, "error": "密码不能为空"}
            tags_l = [str(t).strip()[:32] for t in (tags or []) if str(t).strip()][:16] \
                if isinstance(tags, list) else []
            row = {
                "id": f"pw_{secrets.token_hex(6)}", "name": name,
                "username": _text(username, 200), "password": str(password),
                "url": _text(url, 500), "notes": _text(notes, 2000),
                "tags": tags_l, "created_at": _iso(), "updated_at": _iso(),
            }
            manifest.setdefault("entries", []).append(row)
            self._persist_locked()
            return {"ok": True, "item": self._mask(row), "count": len(manifest["entries"])}

    def update_entry(self, entry_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            manifest = self._require_unlocked()
            if manifest is None:
                return {"ok": False, "error": "密码库已锁定，请先解锁"}
            row = next((e for e in manifest.get("entries", []) if e.get("id") == str(entry_id)), None)
            if row is None:
                return {"ok": False, "error": "未找到该密码条目"}
            for key, limit in (("name", 120), ("username", 200), ("url", 500), ("notes", 2000)):
                if key in patch:
                    row[key] = _text(patch[key], limit)
            if "password" in patch and str(patch["password"]):
                row["password"] = str(patch["password"])
            if "tags" in patch and isinstance(patch["tags"], list):
                row["tags"] = [str(t).strip()[:32] for t in patch["tags"] if str(t).strip()][:16]
            row["updated_at"] = _iso()
            self._persist_locked()
            return {"ok": True, "item": self._mask(row)}

    def delete_entry(self, entry_id: str) -> dict[str, Any]:
        with self._lock:
            manifest = self._require_unlocked()
            if manifest is None:
                return {"ok": False, "error": "密码库已锁定，请先解锁"}
            rows = manifest.setdefault("entries", [])
            kept = [e for e in rows if e.get("id") != str(entry_id)]
            if len(kept) == len(rows):
                return {"ok": False, "error": "未找到该密码条目"}
            manifest["entries"] = kept
            self._persist_locked()
            return {"ok": True, "count": len(kept)}

    @staticmethod
    def _mask(row: dict[str, Any], reveal: bool = False) -> dict[str, Any]:
        out = {k: v for k, v in row.items() if k != "password"}
        if reveal:
            out["password"] = row.get("password", "")
        else:
            out["password_masked"] = "••••••••"
            out["password_length"] = len(str(row.get("password") or ""))
        return out

    def list_entries(self, query: str = "", reveal: bool = False) -> dict[str, Any]:
        with self._lock:
            manifest = self._require_unlocked()
            if manifest is None:
                return {"ok": False, "error": "密码库已锁定，请先解锁", "items": []}
            q = str(query or "").strip().casefold()
            rows = manifest.get("entries", [])
            if q:
                rows = [r for r in rows if q in json.dumps(
                    {k: v for k, v in r.items() if k != "password"}, ensure_ascii=False).casefold()]
            return {"ok": True, "items": [self._mask(r, reveal=bool(reveal)) for r in rows],
                    "count": len(rows), "locked": False}

    def reveal(self, entry_id: str) -> dict[str, Any]:
        with self._lock:
            manifest = self._require_unlocked()
            if manifest is None:
                return {"ok": False, "error": "密码库已锁定，请先解锁"}
            row = next((e for e in manifest.get("entries", []) if e.get("id") == str(entry_id)), None)
            if row is None:
                return {"ok": False, "error": "未找到该密码条目"}
            return {"ok": True, "item": self._mask(row, reveal=True)}

    def change_password(self, old_password: str, new_password: str) -> dict[str, Any]:
        if len(str(new_password or "")) < 6:
            return {"ok": False, "error": "新主密码至少 6 位"}
        with self._lock:
            unlock = self.unlock(old_password)
            if not unlock.get("ok"):
                return {"ok": False, "error": "原主密码不正确"}
            manifest = self._require_unlocked()
            assert manifest is not None
            new_salt = os.urandom(16)
            new_key = _derive_key(new_password, new_salt)
            doc = self._encrypt(manifest, new_salt, new_key)
            _write_private(self.path, doc)
            self._salt, self._key = new_salt, new_key
            self._unlocked_until = self._clock() + self._ttl
            return {"ok": True, "changed": True, **self._status_locked()}

    @staticmethod
    def generate_password(length: int = 20, *, symbols: bool = True,
                          digits: bool = True, uppercase: bool = True) -> dict[str, Any]:
        try:
            length = int(length)
        except (TypeError, ValueError):
            length = 20
        length = max(8, min(length, 256))
        alphabet = string.ascii_lowercase
        required = [secrets.choice(string.ascii_lowercase)]
        if uppercase:
            alphabet += string.ascii_uppercase
            required.append(secrets.choice(string.ascii_uppercase))
        if digits:
            alphabet += string.digits
            required.append(secrets.choice(string.digits))
        if symbols:
            symbols_set = "!@#$%^&*()-_=+[]{};:,.?"
            alphabet += symbols_set
            required.append(secrets.choice(symbols_set))
        pool = list(alphabet)
        rest = [secrets.choice(pool) for _ in range(max(0, length - len(required)))]
        chars = required + rest
        # Fisher-Yates 洗牌，避免必选字符固定在前面
        for i in range(len(chars) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            chars[i], chars[j] = chars[j], chars[i]
        password = "".join(chars[:length])
        return {"ok": True, "password": password, "length": len(password),
                "strength": PasswordManager.strength(password)}

    @staticmethod
    def strength(password: str) -> dict[str, Any]:
        pw = str(password or "")
        classes = sum([
            bool(re.search(r"[a-z]", pw)), bool(re.search(r"[A-Z]", pw)),
            bool(re.search(r"\d", pw)), bool(re.search(r"[^A-Za-z0-9]", pw)),
        ])
        unique = len(set(pw))
        pool = 26 * (2 if classes >= 2 else 1) + (10 if re.search(r"\d", pw) else 0) + \
            (32 if re.search(r"[^A-Za-z0-9]", pw) else 0)
        try:
            entropy = round(len(pw) * __import__("math").log2(max(2, pool)), 1)
        except ValueError:
            entropy = 0.0
        if len(pw) < 8 or (len(pw) < 12 and unique < 6):
            label = "弱"
        elif len(pw) < 12 or classes < 3 or entropy < 50:
            label = "中"
        elif len(pw) >= 14 and classes >= 3 and entropy >= 70:
            label = "很强"
        else:
            label = "强"
        return {"score": min(100, int(entropy)), "entropy_bits": entropy,
                "label": label, "length": len(pw), "classes": classes, "unique": unique}

    def _status_locked(self) -> dict[str, Any]:
        initialized = self._has_vault()
        unlocked = self._key is not None
        count = len((self._manifest or {}).get("entries", [])) if unlocked else None
        doc = self._doc()
        return {
            "initialized": initialized, "locked": initialized and not unlocked,
            "unlocked": unlocked, "entries_count": count,
            "unlock_remaining_s": max(0, int(self._unlocked_until - self._clock())) if unlocked else 0,
            "updated_at": doc.get("updated_at"),
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._expire_locked()
            return {"ok": True, **self._status_locked()}


# ===========================================================================
# 2. 身份泄漏监控
# ===========================================================================

class IdentityLeakMonitor:
    """邮箱身份泄漏监控：SHA-1 前 5 位 k-匿名查询，离线仅比对本地指纹。"""

    EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")

    def __init__(self, path: Path | str, *, fetcher: Callable[[str], Any] | None = None,
                 clock: Callable[[], float] | None = None) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._clock = clock or time.time
        self._fetcher = fetcher
        doc = _read_private(self.path)
        self._data = {
            "accounts": list(doc.get("accounts") or []),
            "events": list(doc.get("events") or []),
            "local_hashes": [str(x).upper() for x in (doc.get("local_hashes") or [])],
        }

    def _save(self) -> None:
        try:
            _write_private(self.path, self._data)
        except OSError:
            pass

    @staticmethod
    def _norm_email(email: str) -> str:
        return str(email or "").strip().lower()

    def add_account(self, email: str, note: str = "") -> dict[str, Any]:
        norm = self._norm_email(email)
        if not self.EMAIL_RE.match(norm):
            return {"ok": False, "error": "邮箱格式无效"}
        with self._lock:
            if any(a.get("email") == norm for a in self._data["accounts"]):
                return {"ok": False, "error": "该邮箱已在监控列表"}
            row = {"id": f"idm_{secrets.token_hex(5)}", "email": norm,
                   "note": _text(note, 200), "created_at": _iso(),
                   "last_checked": None, "last_breached": None, "breach_count": 0}
            self._data["accounts"].append(row)
            self._save()
            return {"ok": True, "item": dict(row), "count": len(self._data["accounts"])}

    def remove_account(self, account_id: str) -> dict[str, Any]:
        with self._lock:
            rows = self._data["accounts"]
            kept = [a for a in rows if a.get("id") != str(account_id)]
            self._data["accounts"] = kept
            self._save()
            return {"ok": len(kept) != len(rows), "count": len(kept)}

    def add_local_hash(self, hash_value: str) -> dict[str, Any]:
        h = str(hash_value or "").strip().upper()
        if not re.fullmatch(r"[0-9A-F]{40}", h):
            return {"ok": False, "error": "本地泄漏指纹需为 40 位 SHA-1 十六进制"}
        with self._lock:
            if h not in self._data["local_hashes"]:
                self._data["local_hashes"].append(h)
                if len(self._data["local_hashes"]) > 50000:
                    del self._data["local_hashes"][:50000]
                self._save()
            return {"ok": True, "count": len(self._data["local_hashes"])}

    def _query_online(self, prefix: str, fetcher: Callable[[str], Any] | None,
                      base_url: str) -> list[str]:
        fn = fetcher or self._fetcher
        if fn is not None:
            result = fn(prefix)
        elif base_url:
            req = urllib.request.Request(
                base_url.rstrip("/") + "/" + prefix,
                headers={"User-Agent": "DreamAV-IdentityLeakMonitor/1.0"})
            with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310
                result = resp.read(2_000_000).decode("utf-8", "replace")
        else:
            return []
        if isinstance(result, dict):
            result = result.get("suffixes") or result.get("data") or []
        if isinstance(result, (bytes, bytearray)):
            result = result.decode("utf-8", "replace")
        if isinstance(result, str):
            result = result.splitlines()
        out: list[str] = []
        for line in result if isinstance(result, (list, tuple)) else []:
            text = str(line).strip().upper()
            if ":" in text:
                text = text.split(":", 1)[0]
            if re.fullmatch(r"[0-9A-F]{35}", text):
                out.append(text)
        return out

    def check(self, email: str, *, fetcher: Callable[[str], Any] | None = None,
              base_url: str = "") -> dict[str, Any]:
        norm = self._norm_email(email)
        if not self.EMAIL_RE.match(norm):
            return {"ok": False, "error": "邮箱格式无效"}
        full = hashlib.sha1(norm.encode("utf-8")).hexdigest().upper()
        prefix, suffix = full[:5], full[5:]
        source = "local"
        suffixes: list[str] = []
        error = ""
        try:
            suffixes = self._query_online(prefix, fetcher, base_url)
            if suffixes:
                source = "online"
        except Exception as exc:  # noqa: BLE001
            error = f"在线查询失败，仅使用本地指纹: {type(exc).__name__}: {exc}"
        local_hit = full in set(self._data["local_hashes"])
        online_hit = suffix in set(suffixes)
        breached = bool(local_hit or online_hit)
        now = self._clock()
        with self._lock:
            for acc in self._data["accounts"]:
                if acc.get("email") == norm:
                    acc["last_checked"] = _iso(now)
                    acc["last_breached"] = breached
                    acc["breach_count"] = int(acc.get("breach_count") or 0) + (1 if breached else 0)
            event = {
                "id": f"idmev_{secrets.token_hex(5)}", "ts": now, "time": _iso(now),
                "email": norm, "prefix": prefix, "breached": breached,
                "source": source, "local_hit": local_hit, "online_hit": online_hit,
                "error": error, "note": _text("命中已泄漏指纹" if breached else "未命中已泄漏指纹", 120),
            }
            self._data["events"].append(event)
            if len(self._data["events"]) > 500:
                del self._data["events"][:-500]
            self._save()
        return {"ok": True, "email": norm, "breached": breached, "prefix": prefix,
                "local_hit": local_hit, "online_hit": online_hit, "source": source,
                "error": error, "event": event,
                "recommendation": "建议立即更换该邮箱关联账号的密码并开启两步验证" if breached
                else "当前未发现泄漏迹象；继续定期检查"}

    def check_accounts(self, *, fetcher: Callable[[str], Any] | None = None,
                       base_url: str = "") -> dict[str, Any]:
        results = []
        for acc in list(self._data["accounts"]):
            results.append(self.check(str(acc.get("email") or ""), fetcher=fetcher, base_url=base_url))
        return {"ok": True, "results": results, "count": len(results),
                "breached": sum(1 for r in results if r.get("breached"))}

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {"ok": True, "accounts": [dict(a) for a in self._data["accounts"]],
                    "events": [dict(e) for e in self._data["events"][-80:]],
                    "local_hash_count": len(self._data["local_hashes"]),
                    "online_default_enabled": False,
                    "note": "默认离线检查；配置在线查询或传入 fetcher 时只发送 SHA-1 前 5 位。"}


# ===========================================================================
# 3. 隐私清理
# ===========================================================================

_PROTECTED_NAMES = {
    "cookies", "login data", "login data for account", "history", "bookmarks",
    "web data", "logins.json", "key4.db", "key3.db", "prefs.js", "places.sqlite",
    "cookies.sqlite", "cert9.db", "profile", "preferences",
}
_CACHE_DIR_NAMES = {
    "cache", "code cache", "gpucache", "shadercache", "crashpad", "crash reports",
    "temp", "tmp", "cachestorage", "service worker",
}
_JUNK_SUFFIXES = {".tmp", ".temp", ".log", ".dmp", ".cache", ".old", ".bak"}


class PrivacyCleaner:
    """隐私清理：仅清理缓存/临时/崩溃转储，不碰 Cookie、登录数据、历史、书签等隐私本体。"""

    def __init__(self, path: Path | str, *, clock: Callable[[], float] | None = None) -> None:
        self.path = Path(path)
        self._clock = clock or time.time
        self._lock = threading.RLock()
        doc = _read_private(self.path)
        self._data: dict[str, Any] = {
            "roots": [str(r) for r in (doc.get("roots") or [])],
            "protected_names": list(doc.get("protected_names") or sorted(_PROTECTED_NAMES)),
            "history": list(doc.get("history") or []),
        }
        self._last_scan: dict[str, Any] = {"items": [], "roots": [], "ts": 0.0}
        self._scan_seq = 0

    def _save(self) -> None:
        try:
            _write_private(self.path, self._data)
        except OSError:
            pass

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        with self._lock:
            if "roots" in patch:
                roots = []
                for raw in patch["roots"] or []:
                    p = Path(os.path.expandvars(os.path.expanduser(str(raw)))).resolve()
                    if p.is_dir() and p not in roots:
                        roots.append(p)
                self._data["roots"] = [str(p) for p in roots[:20]]
                self._save()
            return self.status()

    @staticmethod
    def default_roots() -> list[str]:
        """常见浏览器缓存/临时目录候选（不存在则不返回）。"""
        local = os.environ.get("LOCALAPPDATA") or ""
        appdata = os.environ.get("APPDATA") or ""
        cands = []
        if local:
            for name in ("Google/Chrome/User Data", "Microsoft/Edge/User Data",
                         "BraveSoftware/Brave-Browser/User Data"):
                cands.append(Path(local) / name)
            cands.append(Path(local) / "Temp")
        if appdata:
            cands.append(Path(appdata) / "Mozilla/Firefox/Profiles")
        return [str(p) for p in cands if p.is_dir()]

    def _allowed_roots(self, roots: list[str] | None) -> list[Path]:
        raw = roots if roots is not None else self._data.get("roots") or []
        out = []
        for item in raw:
            p = Path(os.path.expandvars(os.path.expanduser(str(item)))).resolve()
            if p.is_dir():
                out.append(p)
        return out

    @staticmethod
    def _is_protected(rel_parts: tuple[str, ...], name: str, protected_names: set[str]) -> bool:
        low = name.casefold()
        if low in protected_names:
            return True
        if "user data" in [p.casefold() for p in rel_parts]:
            # 浏览器 User Data 根目录下的首层文件（Local State 等）一律保护
            return len(rel_parts) <= 2
        if "profiles" in [p.casefold() for p in rel_parts] and len(rel_parts) <= 3:
            return True
        return False

    @staticmethod
    def _is_junk(rel_parts: tuple[str, ...], name: str) -> bool:
        low = name.casefold()
        if Path(low).suffix in _JUNK_SUFFIXES:
            return True
        return any(part.casefold() in _CACHE_DIR_NAMES for part in rel_parts[:-1])

    def scan(self, roots: list[str] | None = None, *, max_files: int = 5000) -> dict[str, Any]:
        allowed = self._allowed_roots(roots)
        protected_names = {str(n).casefold() for n in self._data.get("protected_names", _PROTECTED_NAMES)}
        items: list[dict[str, Any]] = []
        skipped_protected = 0
        seen = 0
        for root in allowed:
            for base, dirs, files in os.walk(root, followlinks=False):
                # 防止目录符号链接穿越
                dirs[:] = [d for d in dirs if not (Path(base) / d).is_symlink()]
                for fname in files:
                    if seen >= max_files * 20 or len(items) >= max_files:
                        break
                    seen += 1
                    full = Path(base) / fname
                    try:
                        if full.is_symlink() or not full.is_file():
                            continue
                        rel = full.relative_to(root).parts
                    except (OSError, ValueError):
                        continue
                    if self._is_protected(rel, fname, protected_names):
                        skipped_protected += 1
                        continue
                    if not self._is_junk(rel, fname):
                        continue
                    try:
                        stat = full.stat()
                    except OSError:
                        continue
                    self._scan_seq += 1
                    items.append({
                        "id": f"cln_{self._scan_seq}", "path": str(full),
                        "name": fname, "size": int(stat.st_size),
                        "root": str(root), "mtime": stat.st_mtime,
                        "time": _iso(stat.st_mtime),
                        "category": "crash" if fname.casefold().endswith(".dmp") else "cache_temp",
                    })
                if len(items) >= max_files:
                    break
        total = sum(i["size"] for i in items)
        self._last_scan = {"items": items, "roots": [str(r) for r in allowed],
                           "ts": self._clock(), "seq": self._scan_seq}
        by_cat: dict[str, int] = {}
        for item in items:
            by_cat[item["category"]] = by_cat.get(item["category"], 0) + item["size"]
        return {"ok": True, "items": items, "count": len(items), "total_bytes": total,
                "total_mb": round(total / (1024 * 1024), 2), "by_category": by_cat,
                "roots": [str(r) for r in allowed], "skipped_protected": skipped_protected,
                "protected_note": "Cookie、登录数据、历史记录、书签与浏览器配置本体不会进入清理列表。"}

    def clean(self, item_ids: list[str] | None = None, *, dry_run: bool = True,
              roots: list[str] | None = None) -> dict[str, Any]:
        with self._lock:
            allowed = self._allowed_roots(roots)
            allowed_norm = [os.path.normcase(str(p)) for p in allowed]
            scan = self._last_scan
            if not scan.get("items") or roots is not None:
                scan = self.scan(roots=roots)
                self._last_scan = scan
            want = set(str(x) for x in item_ids) if item_ids else None
            selected = [i for i in scan.get("items", []) if want is None or i["id"] in want]
            removed, freed, kept, errors = [], 0, [], []
            for item in selected:
                path = Path(str(item["path"]))
                try:
                    norm = os.path.normcase(str(path.resolve(strict=False)))
                    if not any(norm == r or norm.startswith(r + os.sep) for r in allowed_norm):
                        kept.append({**item, "reason": "out_of_root"}); continue
                    if path.is_symlink() or not path.is_file():
                        kept.append({**item, "reason": "not_regular_file"}); continue
                    if dry_run:
                        removed.append(dict(item)); freed += int(item.get("size") or 0)
                    else:
                        size = path.stat().st_size
                        path.unlink()
                        removed.append(dict(item)); freed += size
                except OSError as exc:
                    errors.append({"path": str(path), "error": f"{type(exc).__name__}: {exc}"})
            result = {"ok": not errors, "dry_run": bool(dry_run),
                      "would_remove" if dry_run else "removed": removed,
                      "count": len(removed), "freed_bytes": freed,
                      "freed_mb": round(freed / (1024 * 1024), 2),
                      "skipped": kept, "errors": errors}
            if not dry_run and removed:
                history = self._data.setdefault("history", [])
                history.append({"ts": self._clock(), "time": _iso(), "count": len(removed),
                                "freed_bytes": freed, "roots": [str(r) for r in allowed]})
                if len(history) > 100:
                    del history[:-100]
                self._save()
                # 从扫描缓存剔除已删除项
                alive = [i for i in scan.get("items", []) if i not in selected]
                self._last_scan["items"] = alive
            return result

    def status(self) -> dict[str, Any]:
        return {"ok": True, "roots": list(self._data.get("roots") or []),
                "default_roots": self.default_roots(),
                "history": list(self._data.get("history") or [])[-20:],
                "last_scan_count": len(self._last_scan.get("items") or []),
                "protected_names": list(self._data.get("protected_names") or _PROTECTED_NAMES)}


# ===========================================================================
# 4. 浏览器插件扫描/卸载
# ===========================================================================

_EXT_PERMISSION_RISK: dict[str, int] = {
    "<all_urls>": 25, "webrequest": 15, "webrequestblocking": 20,
    "cookies": 15, "nativemessaging": 25, "debugger": 30, "proxy": 20,
    "clipboardread": 12, "history": 8, "tabs": 8, "downloads": 10,
    "management": 12, "scripting": 8, "declarativeNetRequest".lower(): 8,
    "bookmarks": 6, "identity": 10, "privacy": 6,
}
_RISKY_HOST_PATTERNS = ("*://*/*", "<all_urls>", "http://*/*", "https://*/*")


class BrowserExtensionScanner:
    def __init__(self, path: Path | str, *, clock: Callable[[], float] | None = None) -> None:
        self.path = Path(path)
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self.quarantine_root = self.path.parent / "quarantined_extensions"
        self._discovered: dict[str, dict[str, Any]] = {}
        self._removed: list[dict[str, Any]] = []
        doc = _read_private(self.path)
        self._data: dict[str, Any] = {"custom_roots": [str(r) for r in (doc.get("custom_roots") or [])],
                                      "removed": list(doc.get("removed") or [])}
        self._removed = list(self._data["removed"])

    def _save(self) -> None:
        try:
            _write_private(self.path, self._data)
        except OSError:
            pass

    @staticmethod
    def default_roots() -> list[str]:
        local = os.environ.get("LOCALAPPDATA") or ""
        appdata = os.environ.get("APPDATA") or ""
        out = []
        if local:
            for p in (
                Path(local) / "Google/Chrome/User Data",
                Path(local) / "Microsoft/Edge/User Data",
                Path(local) / "BraveSoftware/Brave-Browser/User Data",
            ):
                ext = p / "Extensions"
                if ext.is_dir():
                    out.append(str(ext))
        if appdata:
            prof = Path(appdata) / "Mozilla/Firefox/Profiles"
            if prof.is_dir():
                for p in prof.glob("*/extensions"):
                    if p.is_dir():
                        out.append(str(p))
        return out

    def configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            return {"ok": False, "error": "配置必须是对象"}
        if "roots" in patch:
            roots = []
            for raw in patch["roots"] or []:
                p = Path(os.path.expandvars(os.path.expanduser(str(raw)))).resolve()
                if p.is_dir():
                    roots.append(str(p))
            self._data["custom_roots"] = roots[:50]
            self._save()
        return self.status()

    @staticmethod
    def _manifest_risk(manifest: dict[str, Any]) -> dict[str, Any]:
        perms = []
        for key in ("permissions", "optional_permissions", "host_permissions"):
            val = manifest.get(key)
            if isinstance(val, list):
                perms.extend(str(x) for x in val if isinstance(x, str))
        content = manifest.get("content_scripts")
        host_matches = []
        if isinstance(content, list):
            for script in content:
                if isinstance(script, dict) and isinstance(script.get("matches"), list):
                    host_matches.extend(str(x) for x in script["matches"])
                    if isinstance(script.get("js"), list):
                        for js in script["js"]:
                            if str(js).lower().endswith(".js"):
                                pass
        all_hosts = [p for p in perms + host_matches if p in _RISKY_HOST_PATTERNS or p == "*://*/*"]
        score = 0
        reasons: list[str] = []
        if all_hosts:
            score += 25
            reasons.append("可读取所有网站数据（<all_urls> / *://*/*）")
        seen_perms = set()
        for perm in perms:
            low = perm.lower()
            if low in seen_perms:
                continue
            seen_perms.add(low)
            weight = _EXT_PERMISSION_RISK.get(low, 0)
            if weight:
                score += weight
                reasons.append(f"高风险权限：{perm}")
        score = min(100, score)
        level = "high" if score >= 45 else ("medium" if score >= 18 else "low")
        return {"score": score, "level": level, "reasons": reasons,
                "permissions": sorted(seen_perms), "all_hosts": bool(all_hosts)}

    def _read_manifest(self, path: Path, *, source: str) -> dict[str, Any] | None:
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        manifest: dict[str, Any] | None = None
        try:
            text = raw.decode("utf-8-sig")
            val = json.loads(text)
            if isinstance(val, dict):
                manifest = val
        except Exception:  # noqa: BLE001
            manifest = None
        if manifest is None and path.suffix.lower() == ".xpi":
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    for name in ("manifest.json",):
                        try:
                            val = json.loads(zf.read(name).decode("utf-8-sig"))
                            if isinstance(val, dict):
                                manifest = val
                                break
                        except Exception:  # noqa: BLE001
                            pass
            except Exception:  # noqa: BLE001
                manifest = None
        return manifest

    def scan(self, roots: list[str] | None = None, *, max_items: int = 500) -> dict[str, Any]:
        raw_roots = roots if roots is not None else (self._data.get("custom_roots") or [])
        if not raw_roots:
            raw_roots = self.default_roots()
        root_paths = [Path(r).resolve() for r in raw_roots if Path(r).is_dir()]
        discovered: dict[str, dict[str, Any]] = {}
        skipped = 0
        for root in root_paths:
            try:
                children = sorted(root.iterdir(), key=lambda p: p.name)[:max_items]
            except OSError:
                continue
            for child in children:
                if len(discovered) >= max_items:
                    break
                try:
                    if child.is_file() and child.suffix.lower() == ".xpi":
                        manifest = self._read_manifest(child, source="xpi")
                        if manifest is None:
                            continue
                        ext_id = f"xpi:{child.stem}"[:120]
                        risk = self._manifest_risk(manifest)
                        item = {
                            "id": ext_id, "name": str(manifest.get("name") or child.stem)[:120],
                            "version": str(manifest.get("version") or ""),
                            "description": _text(manifest.get("description") or "", 240),
                            "path": str(child), "root": str(root), "format": "xpi",
                            "removable": True, **risk,
                        }
                        discovered[ext_id] = item
                        continue
                    if not child.is_dir():
                        continue
                    # Chrome/Edge：Extensions/<id>/<version>/manifest.json
                    manifest_path = None
                    candidates = [child / "manifest.json"] + sorted(child.glob("*/manifest.json"))
                    for cand in candidates:
                        if cand.is_file():
                            manifest_path = cand
                            break
                    if manifest_path is None:
                        continue
                    manifest = self._read_manifest(manifest_path, source="dir")
                    if manifest is None:
                        skipped += 1
                        continue
                    ext_id = child.name
                    risk = self._manifest_risk(manifest)
                    item = {
                        "id": ext_id, "name": str(manifest.get("name") or ext_id)[:120],
                        "version": str(manifest.get("version") or ""),
                        "description": _text(manifest.get("description") or "", 240),
                        "path": str(child), "manifest_path": str(manifest_path),
                        "root": str(root), "format": "directory",
                        "manifest_version": manifest.get("manifest_version"),
                        "removable": True, **risk,
                    }
                    discovered[ext_id] = item
                except OSError:
                    continue
        with self._lock:
            self._discovered = discovered
            items = sorted(discovered.values(), key=lambda x: (-int(x.get("score") or 0), x.get("name", "")))
            return {"ok": True, "items": items, "count": len(items), "roots": [str(r) for r in root_paths],
                    "risky_count": sum(1 for x in items if x.get("level") in ("high", "medium")),
                    "skipped": skipped, "removed": self._removed[-50:]}

    def remove_extension(self, extension_id: str) -> dict[str, Any]:
        with self._lock:
            item = self._discovered.get(str(extension_id))
            if item is None:
                return {"ok": False, "error": "未找到该插件，请先扫描"}
            src = Path(str(item.get("path") or ""))
            root = Path(str(item.get("root") or ""))
            try:
                resolved = src.resolve()
                root_res = root.resolve()
                if resolved == root_res or root_res not in resolved.parents:
                    return {"ok": False, "error": "插件路径不在已扫描目录内，拒绝移动"}
                if not resolved.exists():
                    return {"ok": False, "error": "插件文件已不存在"}
                self.quarantine_root.mkdir(parents=True, exist_ok=True)
                tag = secrets.token_hex(4)
                dest = self.quarantine_root / f"{resolved.name}_{int(self._clock())}_{tag}"
                # 最多保留 100 份隔离备份，避免磁盘无限增长
                backups = sorted(self.quarantine_root.iterdir(), key=lambda p: p.stat().st_mtime)
                for old in backups[:-99]:
                    try:
                        if old.is_dir():
                            shutil.rmtree(old)
                        else:
                            old.unlink()
                    except OSError:
                        pass
                shutil.move(str(resolved), str(dest))
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"移动插件失败: {type(exc).__name__}: {exc}"}
            self._discovered.pop(str(extension_id), None)
            record = {"id": extension_id, "name": item.get("name", ""),
                      "original_path": str(src), "backup_path": str(dest),
                      "removed_at": _iso(), "note": "已移出浏览器插件目录，重新启动浏览器后生效"}
            self._removed.append(record)
            self._data["removed"] = self._removed[-200:]
            self._save()
            return {"ok": True, "removed": record,
                    "note": "插件文件已移至 DreamAV 隔离备份目录；如需彻底卸载，可在确认后删除备份。"}

    def restore_note(self, backup_path: str, target_path: str) -> dict[str, Any]:
        """仅返回恢复指引，不自动写回浏览器目录，避免被滥用为任意文件移动。"""
        return {"ok": True, "backup_path": str(backup_path), "target_path": str(target_path),
                "note": "备份保存在 DreamAV 数据目录的 quarantined_extensions 下，可由用户手动恢复。"}

    def status(self) -> dict[str, Any]:
        return {"ok": True, "default_roots": self.default_roots(),
                "custom_roots": list(self._data.get("custom_roots") or []),
                "quarantine_dir": str(self.quarantine_root),
                "removed": self._removed[-50:],
                "note": "支持 Chromium 目录型插件与 .xpi 插件包；卸载采用移动到隔离备份目录的可回退方式。"}


# ===========================================================================
# 5. 多语言界面目录（繁中/英/德/葡/日/西）
# ===========================================================================

_LOCALE_NAMES = {
    "zh-CN": "简体中文", "zh-TW": "繁體中文", "en": "English", "de": "Deutsch",
    "pt": "Português", "ja": "日本語", "es": "Español",
}

# 键集合覆盖主导航与新增高级防护中心；页面其他已有中文内容保持原文，由 data-i18n 渐进翻译。
_ZH_CN: dict[str, str] = {
    "app.name": "DreamAV",
    "nav.suite": "安全体验中心",
    "nav.advanced": "高级防护中心",
    "adv.title": "高级防护中心",
    "adv.subtitle": "软件安装拦截、驱动控制、流量内容、加密流量、隐私工具与 0 日攻击防护",
    "adv.refresh": "刷新",
    "adv.save": "保存",
    "adv.enabled": "已启用",
    "adv.disabled": "已关闭",
    "adv.add": "添加",
    "adv.remove": "删除",
    "adv.search": "搜索",
    "adv.empty": "暂无数据",
    "adv.preview": "仅预览",
    "adv.apply": "确认并应用",
    "adv.card.install": "软件安装拦截",
    "adv.card.driver": "驱动控制",
    "adv.card.exec": "程序执行控制",
    "adv.card.sensitive": "敏感数据防护",
    "adv.card.zerotrust": "零信任勒索防护",
    "adv.card.logs": "智能安全日志",
    "adv.card.password": "密码保护策略",
    "adv.card.brute": "爆破防护询问",
    "adv.card.traffic": "流量内容抓取",
    "adv.card.capture": "极简抓包工具",
    "adv.card.tls": "加密流量与后量子证书",
    "adv.card.web": "Web 扫描与排除项",
    "adv.card.heuristic": "高启发扫描范围",
    "adv.card.zeroday": "0 日与自动化攻击防护",
    "adv.card.accel": "NPU / 推理加速",
    "adv.card.oem": "可选外部引擎",
    "adv.card.passwords": "密码管理器",
    "adv.card.identity": "身份泄漏监控",
    "adv.card.cleaner": "隐私清理",
    "adv.card.extensions": "浏览器插件管理",
    "adv.card.i18n": "界面语言",
    "adv.card.memory": "内存自适应优化",
    "adv.status.ok": "运行正常",
    "adv.status.warn": "需要处理",
    "adv.dnd.note": "免打扰只影响通知展示，不关闭任何防护与拦截。",
}

_LOCALE_STRINGS: dict[str, dict[str, str]] = {
    "zh-CN": _ZH_CN,
    "zh-TW": {
        "app.name": "DreamAV", "nav.suite": "安全體驗中心", "nav.advanced": "進階防護中心",
        "adv.title": "進階防護中心", "adv.subtitle": "軟體安裝攔截、驅動控制、流量內容、加密流量、隱私工具與 0 日攻擊防護",
        "adv.refresh": "重新整理", "adv.save": "儲存", "adv.enabled": "已啟用", "adv.disabled": "已關閉",
        "adv.add": "新增", "adv.remove": "刪除", "adv.search": "搜尋", "adv.empty": "暫無資料",
        "adv.preview": "僅預覽", "adv.apply": "確認並套用",
        "adv.card.install": "軟體安裝攔截", "adv.card.driver": "驅動控制", "adv.card.exec": "程式執行控制",
        "adv.card.sensitive": "敏感資料防護", "adv.card.zerotrust": "零信任勒索防護", "adv.card.logs": "智慧安全日誌",
        "adv.card.password": "密碼保護策略", "adv.card.brute": "暴力破解防護詢問", "adv.card.traffic": "流量內容擷取",
        "adv.card.capture": "極簡抓包工具", "adv.card.tls": "加密流量與後量子憑證", "adv.card.web": "Web 掃描與排除項目",
        "adv.card.heuristic": "高啟發掃描範圍", "adv.card.zeroday": "0 日與自動化攻擊防護", "adv.card.accel": "NPU / 推論加速",
        "adv.card.oem": "可選外部引擎", "adv.card.passwords": "密碼管理器", "adv.card.identity": "身分洩漏監控",
        "adv.card.cleaner": "隱私清理", "adv.card.extensions": "瀏覽器擴充功能管理", "adv.card.i18n": "介面語言", "adv.card.memory": "記憶體自適應最佳化",
        "adv.status.ok": "運作正常", "adv.status.warn": "需要處理", "adv.dnd.note": "免打擾只影響通知顯示，不關閉任何防護與攔截。",
    },
    "en": {
        "app.name": "DreamAV", "nav.suite": "Security Center", "nav.advanced": "Advanced Protection",
        "adv.title": "Advanced Protection Center", "adv.subtitle": "Install guard, driver control, traffic inspection, encrypted traffic, privacy tools and zero-day defense",
        "adv.refresh": "Refresh", "adv.save": "Save", "adv.enabled": "Enabled", "adv.disabled": "Disabled",
        "adv.add": "Add", "adv.remove": "Remove", "adv.search": "Search", "adv.empty": "No data yet",
        "adv.preview": "Preview only", "adv.apply": "Confirm & apply",
        "adv.card.install": "Software Install Guard", "adv.card.driver": "Driver Control", "adv.card.exec": "Program Execution Control",
        "adv.card.sensitive": "Sensitive Data Guard", "adv.card.zerotrust": "Zero-Trust Ransomware Guard", "adv.card.logs": "Smart Security Logs",
        "adv.card.password": "Password Protection Policy", "adv.card.brute": "Brute-Force Prompts", "adv.card.traffic": "Traffic Content Capture",
        "adv.card.capture": "Simple Capture Tools", "adv.card.tls": "Encrypted Traffic & PQ Certificates", "adv.card.web": "Web Scan & Exclusions",
        "adv.card.heuristic": "High-Heuristic Scope", "adv.card.zeroday": "0-Day & Automated Attack Defense", "adv.card.accel": "NPU / Inference Acceleration",
        "adv.card.oem": "Optional External Engines", "adv.card.passwords": "Password Manager", "adv.card.identity": "Identity Leak Monitor",
        "adv.card.cleaner": "Privacy Cleaner", "adv.card.extensions": "Browser Extensions", "adv.card.i18n": "Interface Language", "adv.card.memory": "Adaptive Memory Optimizer",
        "adv.status.ok": "Healthy", "adv.status.warn": "Action needed", "adv.dnd.note": "Do Not Disturb only affects notifications; protection stays active.",
    },
    "de": {
        "app.name": "DreamAV", "nav.suite": "Sicherheitszentrum", "nav.advanced": "Erweiterter Schutz",
        "adv.title": "Erweitertes Schutzcenter", "adv.subtitle": "Installationsschutz, Treiberkontrolle, Datenverkehrsprüfung, verschlüsselter Verkehr, Datenschutzwerkzeuge und Zero-Day-Schutz",
        "adv.refresh": "Aktualisieren", "adv.save": "Speichern", "adv.enabled": "Aktiviert", "adv.disabled": "Deaktiviert",
        "adv.add": "Hinzufügen", "adv.remove": "Entfernen", "adv.search": "Suchen", "adv.empty": "Noch keine Daten",
        "adv.preview": "Nur Vorschau", "adv.apply": "Bestätigen & anwenden",
        "adv.card.install": "Software-Installationsschutz", "adv.card.driver": "Treiberkontrolle", "adv.card.exec": "Programmausführungskontrolle",
        "adv.card.sensitive": "Schutz sensibler Daten", "adv.card.zerotrust": "Zero-Trust-Ransomware-Schutz", "adv.card.logs": "Intelligente Sicherheitsprotokolle",
        "adv.card.password": "Kennwortschutzrichtlinie", "adv.card.brute": "Brute-Force-Abfragen", "adv.card.traffic": "Datenverkehrs-Erfassung",
        "adv.card.capture": "Einfache Erfassungswerkzeuge", "adv.card.tls": "Verschlüsselter Verkehr & PQ-Zertifikate", "adv.card.web": "Web-Scan & Ausnahmen",
        "adv.card.heuristic": "Hohe Heuristik-Abdeckung", "adv.card.zeroday": "0-Day- & automatisierte Angriffsabwehr", "adv.card.accel": "NPU / Inferenzbeschleunigung",
        "adv.card.oem": "Optionale externe Engines", "adv.card.passwords": "Passwort-Manager", "adv.card.identity": "Identitätsleck-Überwachung",
        "adv.card.cleaner": "Datenschutzbereinigung", "adv.card.extensions": "Browsererweiterungen", "adv.card.i18n": "Oberflächensprache", "adv.card.memory": "Adaptiver Speicheroptimierer",
        "adv.status.ok": "Betriebsbereit", "adv.status.warn": "Aktion erforderlich", "adv.dnd.note": "Nicht stören betrifft nur Benachrichtigungen; der Schutz bleibt aktiv.",
    },
    "pt": {
        "app.name": "DreamAV", "nav.suite": "Central de Segurança", "nav.advanced": "Proteção Avançada",
        "adv.title": "Central de Proteção Avançada", "adv.subtitle": "Bloqueio de instalação, controle de drivers, inspeção de tráfego, tráfego criptografado, privacidade e defesa contra zero-day",
        "adv.refresh": "Atualizar", "adv.save": "Salvar", "adv.enabled": "Ativado", "adv.disabled": "Desativado",
        "adv.add": "Adicionar", "adv.remove": "Remover", "adv.search": "Pesquisar", "adv.empty": "Sem dados",
        "adv.preview": "Apenas pré-visualizar", "adv.apply": "Confirmar e aplicar",
        "adv.card.install": "Bloqueio de Instalação de Software", "adv.card.driver": "Controle de Drivers", "adv.card.exec": "Controle de Execução de Programas",
        "adv.card.sensitive": "Proteção de Dados Sensíveis", "adv.card.zerotrust": "Proteção Zero-Trust contra Ransomware", "adv.card.logs": "Registros Inteligentes de Segurança",
        "adv.card.password": "Política de Proteção por Senha", "adv.card.brute": "Perguntas de Força Bruta", "adv.card.traffic": "Captura de Conteúdo de Tráfego",
        "adv.card.capture": "Ferramentas Simples de Captura", "adv.card.tls": "Tráfego Criptografado e Certificados PQ", "adv.card.web": "Verificação Web e Exclusões",
        "adv.card.heuristic": "Escopo Heurístico Avançado", "adv.card.zeroday": "Defesa contra Zero-Day e Ataques Automatizados", "adv.card.accel": "NPU / Aceleração de Inferência",
        "adv.card.oem": "Mecanismos Externos Opcionais", "adv.card.passwords": "Gerenciador de Senhas", "adv.card.identity": "Monitor de Vazamento de Identidade",
        "adv.card.cleaner": "Limpeza de Privacidade", "adv.card.extensions": "Extensões do Navegador", "adv.card.i18n": "Idioma da Interface", "adv.card.memory": "Otimização Adaptativa de Memória",
        "adv.status.ok": "Operacional", "adv.status.warn": "Ação necessária", "adv.dnd.note": "Não Perturbe afeta apenas notificações; a proteção continua ativa.",
    },
    "ja": {
        "app.name": "DreamAV", "nav.suite": "セキュリティセンター", "nav.advanced": "高度な保護",
        "adv.title": "高度な保護センター", "adv.subtitle": "ソフトウェアインストール制御、ドライバー制御、通信内容検査、暗号化通信、プライバシーツール、ゼロデイ防御",
        "adv.refresh": "更新", "adv.save": "保存", "adv.enabled": "有効", "adv.disabled": "無効",
        "adv.add": "追加", "adv.remove": "削除", "adv.search": "検索", "adv.empty": "データがありません",
        "adv.preview": "プレビューのみ", "adv.apply": "確認して適用",
        "adv.card.install": "ソフトウェアインストール制御", "adv.card.driver": "ドライバー制御", "adv.card.exec": "プログラム実行制御",
        "adv.card.sensitive": "機密データ保護", "adv.card.zerotrust": "ゼロトラストランサムウェア保護", "adv.card.logs": "スマートセキュリティログ",
        "adv.card.password": "パスワード保護ポリシー", "adv.card.brute": "ブルートフォース確認", "adv.card.traffic": "通信内容キャプチャ",
        "adv.card.capture": "かんたんキャプチャツール", "adv.card.tls": "暗号化通信と耐量子証明書", "adv.card.web": "Webスキャンと除外項目",
        "adv.card.heuristic": "高ヒューリスティックスコープ", "adv.card.zeroday": "ゼロデイ・自動攻撃防御", "adv.card.accel": "NPU / 推論アクセラレーション",
        "adv.card.oem": "オプション外部エンジン", "adv.card.passwords": "パスワードマネージャー", "adv.card.identity": "ID漏洩モニター",
        "adv.card.cleaner": "プライバシークリーナー", "adv.card.extensions": "ブラウザー拡張機能", "adv.card.i18n": "表示言語", "adv.card.memory": "メモリ適応最適化",
        "adv.status.ok": "正常", "adv.status.warn": "対応が必要", "adv.dnd.note": "おやすみモードは通知表示のみを抑え、保護とブロックは継続します。",
    },
    "es": {
        "app.name": "DreamAV", "nav.suite": "Centro de Seguridad", "nav.advanced": "Protección Avanzada",
        "adv.title": "Centro de Protección Avanzada", "adv.subtitle": "Bloqueo de instalación, control de controladores, inspección de tráfico, tráfico cifrado, privacidad y defensa zero-day",
        "adv.refresh": "Actualizar", "adv.save": "Guardar", "adv.enabled": "Activado", "adv.disabled": "Desactivado",
        "adv.add": "Añadir", "adv.remove": "Eliminar", "adv.search": "Buscar", "adv.empty": "Sin datos",
        "adv.preview": "Solo vista previa", "adv.apply": "Confirmar y aplicar",
        "adv.card.install": "Bloqueo de Instalación de Software", "adv.card.driver": "Control de Controladores", "adv.card.exec": "Control de Ejecución de Programas",
        "adv.card.sensitive": "Protección de Datos Sensibles", "adv.card.zerotrust": "Protección Zero-Trust contra Ransomware", "adv.card.logs": "Registros Inteligentes de Seguridad",
        "adv.card.password": "Política de Protección con Contraseña", "adv.card.brute": "Consultas de Fuerza Bruta", "adv.card.traffic": "Captura de Contenido de Tráfico",
        "adv.card.capture": "Herramientas Simples de Captura", "adv.card.tls": "Tráfico Cifrado y Certificados PQ", "adv.card.web": "Escaneo Web y Exclusiones",
        "adv.card.heuristic": "Alcance Heurístico Avanzado", "adv.card.zeroday": "Defensa contra Zero-Day y Ataques Automatizados", "adv.card.accel": "NPU / Aceleración de Inferencia",
        "adv.card.oem": "Motores Externos Opcionales", "adv.card.passwords": "Gestor de Contraseñas", "adv.card.identity": "Monitor de Fugas de Identidad",
        "adv.card.cleaner": "Limpieza de Privacidad", "adv.card.extensions": "Extensiones del Navegador", "adv.card.i18n": "Idioma de la Interfaz", "adv.card.memory": "Optimización Adaptativa de Memoria",
        "adv.status.ok": "Operativo", "adv.status.warn": "Requiere acción", "adv.dnd.note": "No molestar solo afecta a las notificaciones; la protección sigue activa.",
    },
}


class I18nCatalog:
    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.RLock()
        doc = _read_private(self.path) if self.path else {}
        locale = str(doc.get("locale") or "zh-CN")
        self._locale = locale if locale in _LOCALE_STRINGS else "zh-CN"

    @staticmethod
    def supported() -> list[dict[str, str]]:
        return [{"code": code, "name": _LOCALE_NAMES[code]} for code in _LOCALE_NAMES]

    def get_locale(self) -> str:
        with self._lock:
            return self._locale

    def set_locale(self, locale: str) -> dict[str, Any]:
        code = str(locale or "").strip()
        if code not in _LOCALE_STRINGS:
            return {"ok": False, "error": f"不支持的语言: {code}", "supported": self.supported()}
        with self._lock:
            self._locale = code
            if self.path:
                try:
                    _write_private(self.path, {"locale": code, "updated_at": _iso()})
                except OSError:
                    pass
            return {"ok": True, "locale": code, **self.bundle(code)}

    def bundle(self, locale: str | None = None) -> dict[str, Any]:
        code = str(locale or self.get_locale())
        if code not in _LOCALE_STRINGS:
            code = "zh-CN"
        translations = {**_ZH_CN, **_LOCALE_STRINGS[code]}
        return {"ok": True, "locale": code, "name": _LOCALE_NAMES[code],
                "fallback": "zh-CN", "supported": self.supported(),
                "keys": sorted(translations), "translations": translations,
                "note": "新增高级防护中心与主导航已完整翻译；其余既有页面可在后续按同一 data-i18n 机制继续补齐。"}

    def translate(self, key: str, locale: str | None = None) -> str:
        code = str(locale or self.get_locale())
        return _LOCALE_STRINGS.get(code, _ZH_CN).get(key) or _ZH_CN.get(key, key)

    def status(self) -> dict[str, Any]:
        return {"ok": True, "locale": self.get_locale(),
                "locale_name": _LOCALE_NAMES.get(self.get_locale(), ""),
                "supported": self.supported()}