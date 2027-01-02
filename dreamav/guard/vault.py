"""防勒索保险库：DreamAV 独立加密容器。

设计目标（与隔离区不同，这是用户主动存放核心资料的安全空间）：
- 独立容器文件 ``vault.dat`` 保存加密后的清单，``blobs/`` 保存逐文件 AES-256-GCM 密文；
- 密码经 scrypt 派生 256 位密钥，不在磁盘保存密码、密钥或明文文件名；
- 锁定状态下无法列出文件名、读取、写入、删除或恢复任何条目；
- 支持容量配额、手动/自动备份入库、定时备份配置、限时解锁（自动回锁）；
- 路径穿越、配额绕过、符号链接、超大文件都在入口校验。

本模块只使用 Python 标准库 + ``cryptography``，可脱离 Guard 独立运行。
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_MAGIC = b"DAV1"
VAULT_FILE = "vault.dat"
META_FILE = "meta.json"
CONFIG_FILE = "config.json"
BLOBS_DIR = "blobs"
MOUNT_DIR = "mount"
MOUNT_LETTERS = "ZYXWVUTSRQPONM"
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_BACKUP_FILES = 5000
DEFAULT_QUOTA_MB = 512
MAX_QUOTA_MB = 102400  # 100 GiB
DEFAULT_UNLOCK_TTL_S = 900.0
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
MANIFEST_AAD = b"dreamav-ransom-vault-manifest-v1"


class VaultError(Exception):
    """保险库操作错误（消息可直接展示给用户）。"""


def _derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise VaultError("保险库密码不能为空")
    try:
        return hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
            p=SCRYPT_P, dklen=32, maxmem=64 * 1024 * 1024,
        )
    except (ValueError, MemoryError) as exc:
        raise VaultError(f"密钥派生失败: {exc}") from exc


def _safe_name(name: str) -> str:
    raw = str(name or "").replace("\\", "/").split("/")[-1].strip()
    raw = "".join(ch for ch in raw if ch not in '<>:"|?*\x00\r\n')
    raw = raw.strip(". ")
    return raw[:180] or "unnamed"


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _mount_supported() -> bool:
    return os.name == "nt" and shutil.which("subst") is not None


def _run_subst(args: list[str]) -> subprocess.CompletedProcess[str] | None:
    subst = shutil.which("subst") or "subst"
    try:
        return subprocess.run(
            [subst, *args], capture_output=True, text=True, errors="ignore", timeout=10,
            creationflags=int(getattr(subprocess, "CREATE_NO_WINDOW", 0)))
    except (OSError, subprocess.SubprocessError):
        return None


def _force_remove_tree(path: Path) -> None:
    """删除可能含只读文件的挂载快照目录。"""
    if not path.exists():
        return
    for cur, dirs, files in os.walk(path, topdown=False):
        for name in files:
            fp = os.path.join(cur, name)
            try:
                os.chmod(fp, stat.S_IWRITE)
                os.unlink(fp)
            except OSError:
                pass
        for name in dirs:
            dp = os.path.join(cur, name)
            try:
                os.chmod(dp, stat.S_IWRITE)
                os.rmdir(dp)
            except OSError:
                pass
    try:
        os.chmod(path, stat.S_IWRITE)
        os.rmdir(path)
    except OSError:
        shutil.rmtree(path, ignore_errors=True)


def _drive_letter_in_use(letter: str) -> bool:
    if os.path.exists(f"{letter}:\\"):
        return True
    try:
        import ctypes
        mask = int(ctypes.windll.kernel32.GetLogicalDrives())
        return bool(mask & (1 << (ord(letter.upper()) - ord("A"))))
    except Exception:  # noqa: BLE001
        return False


class RansomVault:
    """独立加密文件保险库。"""

    def __init__(self, root: str | os.PathLike[str], *,
                 clock: Callable[[], float] | None = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._blobs_dir = self.root / BLOBS_DIR
        self._vault_path = self.root / VAULT_FILE
        self._meta_path = self.root / META_FILE
        self._config_path = self.root / CONFIG_FILE
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._key: bytes | None = None
        self._salt: bytes | None = None
        self._manifest: dict[str, Any] | None = None
        self._unlocked_until = 0.0
        self._last_error = ""
        self._config = self._load_config()
        self._mount: dict[str, Any] | None = None
        self._cleanup_orphan_mounts()

    def _cleanup_orphan_mounts(self) -> None:
        """清理上次异常退出遗留的明文挂载快照与对应 subst 盘符。"""
        mount_root = self.root / MOUNT_DIR
        if not mount_root.exists():
            return
        if os.name == "nt":
            proc = _run_subst([])
            if proc is not None and proc.returncode == 0:
                for line in (proc.stdout or "").splitlines():
                    if "=>" not in line:
                        continue
                    left, right = line.split("=>", 1)
                    letter = left.strip().rstrip(":\\").upper()
                    if len(letter) != 1 or not letter.isalpha():
                        continue
                    target = os.path.normcase(os.path.abspath(right.strip()))
                    if _is_within(Path(target), mount_root):
                        _run_subst([f"{letter}:", "/D"])
        try:
            for child in mount_root.iterdir():
                _force_remove_tree(child)
        except OSError:
            pass

    # ------------------------------------------------------------ 配置/状态
    def _load_config(self) -> dict[str, Any]:
        defaults: dict[str, Any] = {
            "quota_bytes": DEFAULT_QUOTA_MB * 1024 * 1024,
            "auto_backup_enabled": False,
            "backup_paths": [],
            "interval_hours": 24.0,
            "last_backup_at": 0.0,
            "auto_lock_minutes": 15.0,
        }
        try:
            if self._config_path.exists():
                raw = json.loads(self._config_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    quota = raw.get("quota_bytes")
                    if isinstance(quota, (int, float)) and quota > 0:
                        defaults["quota_bytes"] = int(min(quota, MAX_QUOTA_MB * 1024 * 1024))
                    defaults["auto_backup_enabled"] = bool(raw.get("auto_backup_enabled", False))
                    paths = raw.get("backup_paths")
                    if isinstance(paths, list):
                        defaults["backup_paths"] = [str(p) for p in paths[:64] if str(p).strip()]
                    try:
                        interval = float(raw.get("interval_hours") or 24.0)
                        defaults["interval_hours"] = max(0.1, min(interval, 24.0 * 30))
                    except (TypeError, ValueError):
                        pass
                    try:
                        defaults["last_backup_at"] = float(raw.get("last_backup_at") or 0.0)
                    except (TypeError, ValueError):
                        pass
                    try:
                        auto_lock = float(raw.get("auto_lock_minutes") or 15.0)
                        defaults["auto_lock_minutes"] = max(1.0, min(auto_lock, 24.0 * 60))
                    except (TypeError, ValueError):
                        pass
        except (OSError, ValueError, TypeError):
            pass
        return defaults

    def _save_config_locked(self) -> None:
        tmp = self._config_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._config, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
        os.replace(tmp, self._config_path)

    def _read_meta(self) -> dict[str, Any]:
        try:
            if self._meta_path.exists():
                raw = json.loads(self._meta_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return {
                        "entries_count": int(raw.get("entries_count") or 0),
                        "used_bytes": int(raw.get("used_bytes") or 0),
                    }
        except (OSError, ValueError, TypeError):
            pass
        return {"entries_count": 0, "used_bytes": 0}

    def _write_meta_locked(self) -> None:
        entries = list((self._manifest or {}).get("entries", {}).values())
        meta = {
            "entries_count": len(entries),
            "used_bytes": sum(int(item.get("size") or 0) for item in entries),
        }
        tmp = self._meta_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._meta_path)

    def _check_unlock_ttl_locked(self) -> None:
        if self._key is not None and self._unlocked_until > 0 \
                and self._clock() >= self._unlocked_until:
            self._unmount_locked()
            self._key = None
            self._salt = None
            self._manifest = None
            self._unlocked_until = 0.0

    def _require_unlocked_locked(self) -> dict[str, Any]:
        self._check_unlock_ttl_locked()
        if self._key is None or self._manifest is None:
            raise VaultError("保险库尚未解锁")
        return self._manifest

    def _seal_manifest_locked(self) -> bytes:
        if self._key is None or self._salt is None or self._manifest is None:
            raise VaultError("保险库未解锁")
        payload = json.dumps(self._manifest, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(12)
        ct = AESGCM(self._key).encrypt(nonce, payload, MANIFEST_AAD)
        return VAULT_MAGIC + self._salt + nonce + ct

    def _write_manifest_locked(self) -> None:
        data = self._seal_manifest_locked()
        tmp = self._vault_path.with_suffix(".dat.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, self._vault_path)
        self._write_meta_locked()
        if self._mount is not None:
            self._mount["stale"] = True

    def _read_header(self) -> tuple[bytes, bytes]:
        if not self._vault_path.exists():
            raise VaultError("保险库尚未初始化")
        raw = self._vault_path.read_bytes()
        if len(raw) < len(VAULT_MAGIC) + 16 + 12 + 16 or not raw.startswith(VAULT_MAGIC):
            raise VaultError("保险库容器损坏或格式不受支持")
        offset = len(VAULT_MAGIC)
        return raw[offset:offset + 16], raw[offset + 16:]

    def initialize(self, password: str, *, quota_mb: int | None = None,
                   ttl_s: float = DEFAULT_UNLOCK_TTL_S) -> dict[str, Any]:
        """首次创建保险库；创建后自动解锁。已存在时拒绝覆盖。"""
        with self._lock:
            if self._vault_path.exists():
                raise VaultError("保险库已经初始化，如需修改请使用修改密码")
            if not password or len(password) < 4:
                raise VaultError("保险库密码至少 4 个字符")
            if quota_mb is not None:
                self._set_quota_locked(quota_mb)
            self._salt = os.urandom(16)
            self._key = _derive_key(password, self._salt)
            now = self._clock()
            self._manifest = {"version": 1, "created": now, "entries": {}}
            self._blobs_dir.mkdir(parents=True, exist_ok=True)
            self._write_manifest_locked()
            self._save_config_locked()
            self._unlocked_until = now + max(1.0, float(ttl_s or DEFAULT_UNLOCK_TTL_S))
            return self.status()

    def unlock(self, password: str, *, ttl_s: float | None = None) -> dict[str, Any]:
        """解锁保险库；密码错误只返回统一错误，不泄露内部细节。"""
        with self._lock:
            self._check_unlock_ttl_locked()
            salt, rest = self._read_header()
            nonce, ct = rest[:12], rest[12:]
            key = _derive_key(str(password or ""), salt)
            try:
                plain = AESGCM(key).decrypt(nonce, ct, MANIFEST_AAD)
                manifest = json.loads(plain.decode("utf-8"))
                if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), dict):
                    raise VaultError("保险库清单格式损坏")
            except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
                self._last_error = "保险库密码错误或容器已损坏"
                raise VaultError(self._last_error) from exc
            ttl = self._config["auto_lock_minutes"] * 60.0 if ttl_s is None else float(ttl_s)
            ttl = max(1.0, min(ttl, 24.0 * 3600.0))
            now = self._clock()
            self._salt = salt
            self._key = key
            self._manifest = manifest
            self._unlocked_until = now + ttl
            self._last_error = ""
            meta = self._read_meta()
            if meta["entries_count"] != len(manifest.get("entries") or {}):
                self._write_meta_locked()
            return self.status()

    def lock(self) -> dict[str, Any]:
        with self._lock:
            self._unmount_locked()
            self._key = None
            self._salt = None
            self._manifest = None
            self._unlocked_until = 0.0
            return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._check_unlock_ttl_locked()
            unlocked = self._key is not None and self._manifest is not None
            if unlocked:
                entries = list((self._manifest or {}).get("entries", {}).values())
                public_entries = [self._public_entry(item) for item in
                                  sorted(entries, key=lambda x: -float(x.get("added_at") or 0))]
                used = sum(int(item.get("size") or 0) for item in entries)
                count = len(entries)
            else:
                meta = self._read_meta()
                public_entries = []
                used = int(meta["used_bytes"])
                count = int(meta["entries_count"])
            now = self._clock()
            return {
                "ok": True,
                "initialized": self._vault_path.exists(),
                "locked": not unlocked,
                "unlocked_until": round(self._unlocked_until, 3) if unlocked else 0,
                "unlock_remaining_s": max(0, int(self._unlocked_until - now)) if unlocked else 0,
                "entries_count": count,
                "used_bytes": used,
                "quota_bytes": int(self._config["quota_bytes"]),
                "quota_mb": round(self._config["quota_bytes"] / (1024 * 1024), 1),
                "used_mb": round(used / (1024 * 1024), 3),
                "entries": public_entries,
                "config": {
                    "quota_bytes": int(self._config["quota_bytes"]),
                    "quota_mb": round(self._config["quota_bytes"] / (1024 * 1024), 1),
                    "auto_backup_enabled": bool(self._config["auto_backup_enabled"]),
                    "backup_paths": list(self._config["backup_paths"]),
                    "interval_hours": float(self._config["interval_hours"]),
                    "last_backup_at": float(self._config["last_backup_at"]),
                    "auto_lock_minutes": float(self._config["auto_lock_minutes"]),
                },
                "last_error": self._last_error,
                "root": str(self.root),
                "mount_supported": _mount_supported(),
                "mount": self._mount_status_locked(),
            }

    def _mount_status_locked(self) -> dict[str, Any]:
        mount = self._mount
        supported = _mount_supported()
        if not isinstance(mount, dict):
            return {
                "mounted": False, "supported": supported, "drive": "", "drive_path": "",
                "read_only": True, "mounted_at": 0.0, "entries": 0, "files": [],
                "stale": False,
                "note": "挂载后生成只读明文快照并映射为独立盘符；锁定、自动回锁或卸载时自动清理。",
            }
        return {
            "mounted": True, "supported": supported,
            "drive": str(mount.get("drive") or ""),
            "drive_path": str(mount.get("drive_path") or ""),
            "read_only": True,
            "mounted_at": float(mount.get("mounted_at") or 0.0),
            "entries": len(mount.get("files") or []),
            "files": copy.deepcopy(mount.get("files") or []),
            "stale": bool(mount.get("stale")),
            "note": ("只读快照挂载：文件带只读属性，盘内修改或删除不会写回保险库；"
                     "锁定、自动回锁或卸载时自动移除盘符并清理明文快照。"),
        }

    # ------------------------------------------------------------ 只读虚拟盘挂载
    def _unmount_locked(self) -> None:
        mount = self._mount
        if not isinstance(mount, dict):
            return
        self._mount = None
        drive = str(mount.get("drive") or "")
        if drive and os.name == "nt":
            proc = _run_subst([f"{drive}:", "/D"])
            if proc is not None and proc.returncode != 0:
                self._last_error = f"取消虚拟盘 {drive}: 失败: {(proc.stderr or proc.stdout or '').strip()[:160]}"
        view_dir = str(mount.get("view_dir") or "")
        if view_dir:
            try:
                view_path = Path(view_dir)
                mount_root = self.root / MOUNT_DIR
                if _is_within(view_path, mount_root) and view_path.resolve() != mount_root.resolve():
                    _force_remove_tree(view_path)
            except OSError:
                pass
        try:
            mount_root = self.root / MOUNT_DIR
            if mount_root.exists() and not any(mount_root.iterdir()):
                mount_root.rmdir()
        except OSError:
            pass

    def _free_drive_letter_locked(self) -> str:
        for letter in MOUNT_LETTERS:
            if not _drive_letter_in_use(letter):
                return letter
        return ""

    def mount(self) -> dict[str, Any]:
        """把已解锁保险库解密为只读快照并映射到空闲盘符（Windows subst）。"""
        if not _mount_supported():
            raise VaultError("当前系统不支持虚拟盘挂载（需要 Windows subst）")
        with self._lock:
            self._check_unlock_ttl_locked()
            manifest = self._require_unlocked_locked()
            if self._mount is not None:
                drive = str(self._mount.get("drive") or "")
                if drive and os.path.exists(f"{drive}:\\") and not self._mount.get("stale"):
                    return self.status()
                # 旧挂载已失效或内容有变更：清理后重新挂载
                self._unmount_locked()
            entries = list(manifest.get("entries", {}).values())
            if not entries:
                raise VaultError("保险库为空，没有可挂载的文件")
            mount_root = self.root / MOUNT_DIR
            mount_root.mkdir(parents=True, exist_ok=True)
            view_dir = mount_root / ("v_" + uuid.uuid4().hex[:10])
            view_dir.mkdir(parents=True, exist_ok=True)
            files: list[dict[str, Any]] = []
            used_names: set[str] = set()
            try:
                for entry in sorted(entries, key=lambda item: str(item.get("name") or "").lower()):
                    blob_id = str(entry.get("blob_id") or "")
                    data = self._read_blob_locked(blob_id)
                    digest = hashlib.sha256(data).hexdigest()
                    if digest != str(entry.get("sha256") or ""):
                        raise VaultError("保险库内容哈希校验失败，无法挂载")
                    base = _safe_name(str(entry.get("name") or "file.bin"))
                    stem, ext = os.path.splitext(base)
                    name = base
                    suffix = 2
                    while name.lower() in used_names:
                        name = f"{stem} ({suffix}){ext}"
                        suffix += 1
                    used_names.add(name.lower())
                    target = view_dir / name
                    target.write_bytes(data)
                    try:
                        os.chmod(target, stat.S_IREAD)
                    except OSError:
                        pass
                    files.append({
                        "entry_id": str(entry.get("id") or ""), "name": name,
                        "size": len(data), "sha256": digest,
                    })
                letter = self._free_drive_letter_locked()
                if not letter:
                    raise VaultError("没有可用的空闲盘符，请先断开其他虚拟盘后重试")
                proc = _run_subst([f"{letter}:", str(view_dir)])
                if proc is None or proc.returncode != 0 or not os.path.exists(f"{letter}:\\"):
                    detail = "" if proc is None else (proc.stderr or proc.stdout or "").strip()[:160]
                    raise VaultError(f"虚拟盘映射失败: {detail or 'subst 返回错误'}")
                now = self._clock()
                self._mount = {
                    "drive": letter, "drive_path": f"{letter}:\\",
                    "view_dir": str(view_dir), "mounted_at": now,
                    "files": files, "stale": False,
                }
                self._last_error = ""
            except Exception:
                self._mount = None
                _force_remove_tree(view_dir)
                try:
                    if mount_root.exists() and not any(mount_root.iterdir()):
                        mount_root.rmdir()
                except OSError:
                    pass
                raise
            return self.status()

    def unmount(self) -> dict[str, Any]:
        """卸载只读虚拟盘并清理明文快照（幂等）。"""
        with self._lock:
            self._unmount_locked()
            return self.status()

    @staticmethod
    def _public_entry(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(entry.get("id") or ""),
            "name": str(entry.get("name") or ""),
            "source_path": str(entry.get("source_path") or ""),
            "size": int(entry.get("size") or 0),
            "sha256": str(entry.get("sha256") or ""),
            "added_at": float(entry.get("added_at") or 0),
            "tags": list(entry.get("tags") or []),
            "source": str(entry.get("source") or "manual"),
            "backup": bool(entry.get("backup")),
        }

    # ------------------------------------------------------------ 配置
    def _set_quota_locked(self, quota_mb: Any) -> None:
        try:
            value = float(quota_mb)
        except (TypeError, ValueError) as exc:
            raise VaultError("保险库容量必须是数字（MB）") from exc
        if value <= 0 or value > MAX_QUOTA_MB:
            raise VaultError(f"保险库容量需在 1 到 {MAX_QUOTA_MB} MB 之间")
        quota_bytes = int(value * 1024 * 1024)
        used = self._read_meta()["used_bytes"]
        if quota_bytes < used:
            raise VaultError("新容量小于当前已用空间")
        self._config["quota_bytes"] = max(1024 * 1024, quota_bytes)

    def configure(self, patch: dict[str, Any] | None = None) -> dict[str, Any]:
        """修改容量/定时备份等非敏感配置。"""
        patch = patch if isinstance(patch, dict) else {}
        with self._lock:
            if "quota_mb" in patch:
                self._set_quota_locked(patch.get("quota_mb"))
            if "auto_backup_enabled" in patch:
                self._config["auto_backup_enabled"] = bool(patch.get("auto_backup_enabled"))
            if "backup_paths" in patch:
                raw = patch.get("backup_paths")
                if not isinstance(raw, (list, tuple)):
                    raise VaultError("backup_paths 必须是路径数组")
                cleaned: list[str] = []
                for item in raw[:64]:
                    text = str(item or "").strip()
                    if text and text not in cleaned:
                        cleaned.append(text)
                self._config["backup_paths"] = cleaned
            if "interval_hours" in patch:
                try:
                    interval = float(patch.get("interval_hours"))
                except (TypeError, ValueError) as exc:
                    raise VaultError("备份间隔必须是数字（小时）") from exc
                if interval <= 0 or interval > 24 * 30:
                    raise VaultError("备份间隔需在 0.1 到 720 小时之间")
                self._config["interval_hours"] = interval
            if "auto_lock_minutes" in patch:
                try:
                    auto_lock = float(patch.get("auto_lock_minutes"))
                except (TypeError, ValueError) as exc:
                    raise VaultError("自动回锁时间必须是数字（分钟）") from exc
                if auto_lock < 1 or auto_lock > 24 * 60:
                    raise VaultError("自动回锁时间需在 1 到 1440 分钟之间")
                self._config["auto_lock_minutes"] = auto_lock
            self._save_config_locked()
            return self.status()

    # ------------------------------------------------------------ 文件写入
    def _collect_files(self, paths: Iterable[str]) -> list[Path]:
        files: list[Path] = []
        seen: set[str] = set()
        vault_root = self.root.resolve()

        def _inside_vault(p: Path) -> bool:
            try:
                p.resolve().relative_to(vault_root)
                return True
            except (OSError, RuntimeError, ValueError):
                return False

        for raw in paths:
            text = str(raw or "").strip().strip('"')
            if not text:
                continue
            p = Path(os.path.expandvars(os.path.expanduser(text)))
            try:
                resolved = p.resolve(strict=True)
            except (OSError, RuntimeError):
                raise VaultError(f"路径不存在: {text}")
            if _inside_vault(resolved):
                raise VaultError("不能把保险库自身目录加入保险库")
            if resolved.is_symlink():
                raise VaultError(f"不支持符号链接: {text}")
            if resolved.is_file():
                candidates = [resolved]
            elif resolved.is_dir():
                candidates = []
                for base, dirs, names in os.walk(resolved):
                    dirs[:] = [
                        d for d in dirs
                        if not (Path(base) / d).is_symlink()
                        and not _inside_vault(Path(base) / d)
                    ]
                    for name in sorted(names):
                        fp = Path(base) / name
                        if fp.is_symlink() or not fp.is_file():
                            continue
                        candidates.append(fp.resolve())
                        if len(candidates) > MAX_BACKUP_FILES:
                            raise VaultError(f"单次最多入库 {MAX_BACKUP_FILES} 个文件")
            else:
                raise VaultError(f"不支持的路径类型: {text}")
            for fp in candidates:
                key = os.path.normcase(str(fp))
                if key in seen:
                    continue
                seen.add(key)
                files.append(fp)
        return files

    def _encrypt_blob_locked(self, blob_id: str, data: bytes) -> None:
        if self._key is None:
            raise VaultError("保险库未解锁")
        nonce = os.urandom(12)
        aad = b"dreamav-ransom-vault-blob-v1:" + blob_id.encode("ascii")
        ct = AESGCM(self._key).encrypt(nonce, data, aad)
        self._blobs_dir.mkdir(parents=True, exist_ok=True)
        tmp = self._blobs_dir / f"{blob_id}.tmp"
        tmp.write_bytes(nonce + ct)
        os.replace(tmp, self._blobs_dir / f"{blob_id}.bin")

    def _read_blob_locked(self, blob_id: str) -> bytes:
        if self._key is None:
            raise VaultError("保险库未解锁")
        if not blob_id or not all(ch in "0123456789abcdef" for ch in blob_id.lower()):
            raise VaultError("保险库条目 ID 非法")
        path = self._blobs_dir / f"{blob_id}.bin"
        if not path.exists():
            raise VaultError("保险库密文文件缺失")
        raw = path.read_bytes()
        if len(raw) < 13:
            raise VaultError("保险库密文文件损坏")
        nonce, ct = raw[:12], raw[12:]
        aad = b"dreamav-ransom-vault-blob-v1:" + blob_id.encode("ascii")
        try:
            return AESGCM(self._key).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise VaultError("保险库密文校验失败") from exc

    def add_files(self, paths: Iterable[str], *, move: bool = False,
                  tags: Iterable[str] | None = None, source: str = "manual",
                  backup: bool = False) -> dict[str, Any]:
        """把文件/目录加密入库。先完成配额与重复校验，再逐个原子写入。"""
        if isinstance(paths, (str, os.PathLike)):
            paths = [str(paths)]
        if not isinstance(paths, (list, tuple, set)):
            raise VaultError("paths 必须是路径数组")
        tag_list = [str(t)[:30] for t in (tags or []) if str(t).strip()][:12]
        with self._lock:
            manifest = self._require_unlocked_locked()
            entries: dict[str, Any] = manifest["entries"]
            files = self._collect_files(paths)
            if not files:
                return {"ok": True, "added": [], "skipped": [], "message": "没有可入库的文件"}
            used = sum(int(item.get("size") or 0) for item in entries.values())
            quota = int(self._config["quota_bytes"])
            existing_by_source = {
                (str(item.get("source_path") or "").casefold(), str(item.get("sha256") or "")):
                item for item in entries.values()
            }
            plan: list[tuple[Path, bytes, str]] = []
            skipped: list[dict[str, Any]] = []
            added_names: list[str] = []
            for fp in files:
                try:
                    size = fp.stat().st_size
                except OSError as exc:
                    skipped.append({"path": str(fp), "reason": f"读取失败: {exc}"})
                    continue
                if size > MAX_FILE_BYTES:
                    raise VaultError(f"单个文件超过 {MAX_FILE_BYTES // (1024 * 1024)} MB 上限: {fp.name}")
                try:
                    data = fp.read_bytes()
                except OSError as exc:
                    skipped.append({"path": str(fp), "reason": f"读取失败: {exc}"})
                    continue
                sha = hashlib.sha256(data).hexdigest()
                if (str(fp).casefold(), sha) in existing_by_source:
                    skipped.append({"path": str(fp), "reason": "保险库中已存在相同来源与哈希的文件"})
                    continue
                if used + sum(len(item[1]) for item in plan) + len(data) > quota:
                    raise VaultError(
                        f"保险库容量不足：需再占用 {len(data) / (1024 * 1024):.2f} MB，"
                        f"剩余 {(quota - used - sum(len(i[1]) for i in plan)) / (1024 * 1024):.2f} MB")
                plan.append((fp, data, sha))
            now = self._clock()
            added: list[dict[str, Any]] = []
            for fp, data, sha in plan:
                blob_id = uuid.uuid4().hex
                self._encrypt_blob_locked(blob_id, data)
                entry_id = "v_" + uuid.uuid4().hex[:12]
                entry = {
                    "id": entry_id,
                    "blob_id": blob_id,
                    "name": _safe_name(fp.name),
                    "source_path": str(fp),
                    "size": len(data),
                    "sha256": sha,
                    "added_at": now,
                    "tags": tag_list,
                    "source": str(source or "manual")[:40],
                    "backup": bool(backup),
                }
                entries[entry_id] = entry
                added.append(self._public_entry(entry))
                added_names.append(str(fp))
            if added:
                self._write_manifest_locked()
                if move:
                    for fp, _data, _sha in plan:
                        try:
                            fp.unlink()
                        except OSError:
                            pass
            return {"ok": True, "added": added, "skipped": skipped,
                    "message": f"已入库 {len(added)} 个文件"}

    def add_entries_with_names(self, items: list[dict[str, Any]], *,
                               tags: Iterable[str] | None = None,
                               source: str = "manual") -> dict[str, Any]:
        """从内存字节直接入库（用于邮件/下载样本暂存），不落明文中间文件。"""
        tag_list = [str(t)[:30] for t in (tags or []) if str(t).strip()][:12]
        with self._lock:
            manifest = self._require_unlocked_locked()
            entries: dict[str, Any] = manifest["entries"]
            used = sum(int(item.get("size") or 0) for item in entries.values())
            quota = int(self._config["quota_bytes"])
            added: list[dict[str, Any]] = []
            for raw in items[:200]:
                if not isinstance(raw, dict):
                    continue
                data = raw.get("data")
                if not isinstance(data, (bytes, bytearray)):
                    raise VaultError("入库内容必须是字节")
                data = bytes(data)
                if len(data) > MAX_FILE_BYTES:
                    raise VaultError("单个文件超过大小上限")
                if used + len(data) > quota:
                    raise VaultError("保险库容量不足")
                blob_id = uuid.uuid4().hex
                self._encrypt_blob_locked(blob_id, data)
                now = self._clock()
                entry = {
                    "id": "v_" + uuid.uuid4().hex[:12],
                    "blob_id": blob_id,
                    "name": _safe_name(str(raw.get("name") or "memory.bin")),
                    "source_path": str(raw.get("source_path") or ""),
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "added_at": now,
                    "tags": tag_list,
                    "source": str(source or "memory")[:40],
                    "backup": False,
                }
                entries[entry["id"]] = entry
                used += len(data)
                added.append(self._public_entry(entry))
            if added:
                self._write_manifest_locked()
            return {"ok": True, "added": added, "message": f"已入库 {len(added)} 个文件"}

    # ------------------------------------------------------------ 读取/恢复/删除
    def extract(self, entry_id: str, dest_dir: str | os.PathLike[str], *,
                overwrite: bool = False) -> dict[str, Any]:
        with self._lock:
            manifest = self._require_unlocked_locked()
            entry = manifest["entries"].get(str(entry_id or ""))
            if not isinstance(entry, dict):
                raise VaultError("保险库条目不存在")
            data = self._read_blob_locked(str(entry.get("blob_id") or ""))
            if hashlib.sha256(data).hexdigest() != str(entry.get("sha256") or ""):
                raise VaultError("保险库内容哈希校验失败，可能已损坏")
            dest = Path(os.path.expandvars(os.path.expanduser(str(dest_dir or ""))))
            dest.mkdir(parents=True, exist_ok=True)
            name = _safe_name(str(entry.get("name") or "restored.bin"))
            target = dest / name
            if target.exists() and not overwrite:
                raise VaultError(f"目标文件已存在: {target}")
            tmp = target.with_name(target.name + ".dreamav-tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)
            return {"ok": True, "path": str(target), "size": len(data),
                    "entry": self._public_entry(entry)}

    def extract_bytes(self, entry_id: str) -> dict[str, Any]:
        """用于测试/内部预览：解密到内存并校验哈希。"""
        with self._lock:
            manifest = self._require_unlocked_locked()
            entry = manifest["entries"].get(str(entry_id or ""))
            if not isinstance(entry, dict):
                raise VaultError("保险库条目不存在")
            data = self._read_blob_locked(str(entry.get("blob_id") or ""))
            if hashlib.sha256(data).hexdigest() != str(entry.get("sha256") or ""):
                raise VaultError("保险库内容哈希校验失败")
            return {"ok": True, "data": data, "entry": self._public_entry(entry)}

    def delete(self, entry_id: str) -> dict[str, Any]:
        with self._lock:
            manifest = self._require_unlocked_locked()
            eid = str(entry_id or "")
            entry = manifest["entries"].pop(eid, None)
            if not isinstance(entry, dict):
                raise VaultError("保险库条目不存在")
            blob_id = str(entry.get("blob_id") or "")
            if blob_id and all(ch in "0123456789abcdef" for ch in blob_id.lower()):
                try:
                    (self._blobs_dir / f"{blob_id}.bin").unlink()
                except OSError:
                    pass
            self._write_manifest_locked()
            return {"ok": True, "deleted": eid}

    def change_password(self, old_password: str, new_password: str) -> dict[str, Any]:
        if not new_password or len(new_password) < 4:
            raise VaultError("新密码至少 4 个字符")
        with self._lock:
            old_salt, rest = self._read_header()
            nonce, ct = rest[:12], rest[12:]
            old_key = _derive_key(str(old_password or ""), old_salt)
            try:
                manifest = json.loads(AESGCM(old_key).decrypt(nonce, ct, MANIFEST_AAD).decode("utf-8"))
            except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
                raise VaultError("原密码错误") from exc
            if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), dict):
                raise VaultError("保险库清单格式损坏")
            # 先解密全部旧密文，再用新密钥重新加密，任一步失败不替换旧容器
            decrypted: dict[str, bytes] = {}
            for entry in manifest["entries"].values():
                blob_id = str(entry.get("blob_id") or "")
                path = self._blobs_dir / f"{blob_id}.bin"
                if not blob_id or not path.exists():
                    raise VaultError("保险库密文文件缺失，无法修改密码")
                raw = path.read_bytes()
                aad = b"dreamav-ransom-vault-blob-v1:" + blob_id.encode("ascii")
                try:
                    decrypted[blob_id] = AESGCM(old_key).decrypt(raw[:12], raw[12:], aad)
                except InvalidTag as exc:
                    raise VaultError("保险库密文校验失败") from exc
            new_salt = os.urandom(16)
            new_key = _derive_key(new_password, new_salt)
            # 先在内存中生成全部新密文，再统一替换；任何步骤失败都不破坏旧容器。
            new_blobs: dict[str, bytes] = {}
            for blob_id, data in decrypted.items():
                nonce_new = os.urandom(12)
                aad = b"dreamav-ransom-vault-blob-v1:" + blob_id.encode("ascii")
                new_blobs[blob_id] = nonce_new + AESGCM(new_key).encrypt(nonce_new, data, aad)
            old_manifest_payload = json.dumps(manifest, ensure_ascii=False, sort_keys=True,
                                              separators=(",", ":")).encode("utf-8")
            nonce_m = os.urandom(12)
            new_manifest = VAULT_MAGIC + new_salt + nonce_m + AESGCM(new_key).encrypt(
                nonce_m, old_manifest_payload, MANIFEST_AAD)
            old_blob_bytes: dict[str, bytes] = {}
            replaced: list[str] = []
            try:
                for blob_id, enc in new_blobs.items():
                    path = self._blobs_dir / f"{blob_id}.bin"
                    old_blob_bytes[blob_id] = path.read_bytes()
                    tmp = path.with_suffix(".bin.tmp")
                    tmp.write_bytes(enc)
                    os.replace(tmp, path)
                    replaced.append(blob_id)
                tmp_vault = self._vault_path.with_suffix(".dat.tmp")
                tmp_vault.write_bytes(new_manifest)
                os.replace(tmp_vault, self._vault_path)
            except Exception:
                for blob_id in replaced:
                    try:
                        (self._blobs_dir / f"{blob_id}.bin").write_bytes(old_blob_bytes[blob_id])
                    except OSError:
                        pass
                raise
            self._key, self._salt, self._manifest = new_key, new_salt, manifest
            self._unlocked_until = self._clock() + self._config["auto_lock_minutes"] * 60.0
            self._write_meta_locked()
            return self.status()

    # ------------------------------------------------------------ 定时备份
    def backup_now(self) -> dict[str, Any]:
        with self._lock:
            self._require_unlocked_locked()
            paths = list(self._config.get("backup_paths") or [])
            if not paths:
                return {"ok": True, "added": [], "skipped": [], "message": "尚未配置备份源路径"}
            existing = [str(p) for p in paths if Path(os.path.expandvars(os.path.expanduser(str(p)))).exists()]
            missing = [str(p) for p in paths if str(p) not in existing]
            result = self.add_files(existing, move=False, tags=["auto-backup"],
                                    source="scheduled", backup=True) if existing else {
                "ok": True, "added": [], "skipped": [], "message": "备份源路径均不存在"}
            self._config["last_backup_at"] = self._clock()
            self._save_config_locked()
            result["missing_paths"] = missing
            result["last_backup_at"] = self._config["last_backup_at"]
            return result

    def due_for_backup(self) -> bool:
        with self._lock:
            if not self._config.get("auto_backup_enabled"):
                return False
            if not self._config.get("backup_paths"):
                return False
            last = float(self._config.get("last_backup_at") or 0.0)
            interval = float(self._config.get("interval_hours") or 24.0) * 3600.0
            return self._clock() - last >= interval

    def export_plain_metadata(self) -> dict[str, Any]:
        """只返回不含密码/密钥的配置摘要（用于外层安全中心聚合）。"""
        st = self.status()
        return {k: st[k] for k in (
            "initialized", "locked", "entries_count", "used_bytes", "quota_bytes",
            "config", "unlocked_until", "unlock_remaining_s")}

    def remove_all(self) -> None:
        """仅供测试清理：删除整个保险库目录内容。"""
        with self._lock:
            self._unmount_locked()
            self._key = None
            self._manifest = None
            self._salt = None
            self._unlocked_until = 0.0
            if self.root.exists():
                shutil.rmtree(self.root, ignore_errors=True)
            self.root.mkdir(parents=True, exist_ok=True)
            self._config = self._load_config()