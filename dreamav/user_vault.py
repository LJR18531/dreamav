"""用户主动存放资料的独立加密保险库（首版核心存储）。

与隔离区/Guard 保护备份严格分离
--------------------------------
* 隔离区存放恶意样本，Guard 备份是自动还原基线且为明文；本模块使用独立目录、
  独立清单、独立口令与独立密钥，不复用它们的存储或解锁机制。
* 忘记口令不可恢复：没有 DPAPI、访问密码、Windows Hello 或厂商密钥后门。
* 文件内容和明文元数据（原文件名/路径/SHA-256）都用 Rust `dreamav-vaultctl`
  流式加密；清单只保存随机条目标识、密文大小和时间等粗粒度信息。
* 锁定状态不能列出条目明文、添加、提取或删除；`lock()` 丢弃内存中的密钥引用。
* 先做用户主动的手动加入/提取/删除/改密；不自动删除原件。自动/定时入库、勒索
  事件联动和 UI 属于后续切片。同用户已失陷、管理员/SYSTEM 或解锁期间的内存
  检查不在本模块的防护能力内，Python 不能保证内存密钥的可靠清零。
* 配额在进程内锁中校验并预留，密文先写临时文件再原子落位，最后原子提交清单。
  未登记清单的崩溃残留不计入有效条目；当前不支持多个进程同时写同一个保险库。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .config import DATA_DIR, PROJECT_ROOT

__all__ = [
    "DEFAULT_CAPACITY_BYTES",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_ITEMS",
    "UserVault",
    "VaultError",
]

DEFAULT_CAPACITY_BYTES = 1024 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_ITEMS = 4096
_CHUNK_SIZE = 1024 * 1024
_TAG_LEN = 16
_HEADER_LEN = 16
_MAX_METADATA_BYTES = 256 * 1024
_ITEM_ID = re.compile(r"^itm-[0-9a-f]{16}$")
_HEX = re.compile(r"^[0-9a-f]+$")


class VaultError(RuntimeError):
    """保险库错误；消息可直接展示，不包含口令或数据密钥。"""


def _is_hex(value: Any, chars: int) -> bool:
    return isinstance(value, str) and len(value) == chars and bool(_HEX.fullmatch(value))


def _ciphertext_size(plain_size: int, chunk_size: int = _CHUNK_SIZE) -> int:
    chunks = (plain_size + chunk_size - 1) // chunk_size if plain_size else 0
    return _HEADER_LEN + plain_size + chunks * (4 + _TAG_LEN) + 4 + _TAG_LEN


def _default_backend() -> Path:
    candidates: list[Path] = []
    override = os.environ.get("DREAMAV_VAULTCTL", "").strip()
    if override:
        candidates.append(Path(override))
        return candidates[0]
    bases = [PROJECT_ROOT]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bases.insert(0, Path(meipass))
    for base in bases:
        candidates.extend([
            base / "rust" / "dreamav-vaultctl" / "dreamav-vaultctl.exe",
            base / "rust" / "dreamav-vaultctl" / "target" / "release" / "dreamav-vaultctl.exe",
        ])
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


class UserVault:
    """独立保险库；所有密钥操作都必须先 ``unlock(passphrase)``。"""

    def __init__(self, root: Path | str | None = None, *,
                 backend: Path | str | None = None) -> None:
        self.root = Path(root) if root is not None else DATA_DIR / "user_vault"
        self.items_dir = self.root / "items"
        self.manifest_path = self.root / "manifest.json"
        self.backend = Path(backend) if backend is not None else _default_backend()
        self._lock = threading.RLock()
        self._dek: bytearray | None = None
        self._metadata_cache: dict[str, dict[str, Any]] = {}

    # ---------------------------------------------------------------- 后端调用
    def _backend(self) -> Path:
        if not self.backend.is_file():
            raise VaultError(
                "Rust 保险库后端未构建或缺失；请构建 rust/dreamav-vaultctl "
                "或设置 DREAMAV_VAULTCTL")
        return self.backend

    @staticmethod
    def _stderr_text(raw: bytes) -> str:
        text = raw.decode("utf-8", "replace").strip()
        return text[:300] or "未知错误"

    def _run(self, args: list[str], *, input_bytes: bytes, timeout: float = 30.0) -> bytes:
        try:
            proc = subprocess.run(
                [str(self._backend()), *args], input=input_bytes,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise VaultError(f"Rust 保险库后端调用失败：{type(exc).__name__}") from exc
        if proc.returncode != 0:
            raise VaultError(f"保险库后端拒绝操作：{self._stderr_text(proc.stderr)}")
        return proc.stdout

    @staticmethod
    def _check_passphrase_for_unlock(passphrase: str) -> str:
        if not isinstance(passphrase, str) or not passphrase:
            raise VaultError("保险库口令不能为空")
        if len(passphrase) > 1024 or any(ch in passphrase for ch in ("\0", "\n", "\r")):
            raise VaultError("保险库口令过长或包含控制字符")
        return passphrase

    @staticmethod
    def _validate_kdf(raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise VaultError("保险库口令元数据无效")
        if (raw.get("version") != 1 or raw.get("kdf") != "pbkdf2-hmac-sha256"
                or raw.get("cipher") != "aes-256-gcm"):
            raise VaultError("保险库口令元数据版本或算法不受支持")
        iterations = raw.get("iterations")
        if type(iterations) is not int or not 100_000 <= iterations <= 5_000_000:
            raise VaultError("保险库 KDF 参数无效")
        if (not _is_hex(raw.get("salt_hex"), 32) or not _is_hex(raw.get("nonce_hex"), 24)
                or not _is_hex(raw.get("wrapped_dek_hex"), 96)
                or raw.get("chunk_size") != _CHUNK_SIZE):
            raise VaultError("保险库口令元数据长度无效")
        return {
            "version": 1, "kdf": "pbkdf2-hmac-sha256", "cipher": "aes-256-gcm",
            "iterations": iterations, "salt_hex": raw["salt_hex"],
            "nonce_hex": raw["nonce_hex"], "wrapped_dek_hex": raw["wrapped_dek_hex"],
            "chunk_size": _CHUNK_SIZE,
        }

    @staticmethod
    def _kdf_flags(meta: dict[str, Any], prefix: str = "") -> list[str]:
        return [
            f"--{prefix}iterations", str(meta["iterations"]),
            f"--{prefix}salt-hex", meta["salt_hex"],
            f"--{prefix}nonce-hex", meta["nonce_hex"],
            f"--{prefix}wrapped-hex", meta["wrapped_dek_hex"],
        ]

    # ---------------------------------------------------------------- 清单
    def _validate_manifest(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict) or raw.get("version") != 1:
            raise VaultError("保险库清单版本不受支持")
        if not _is_hex(raw.get("vault_id"), 32):
            raise VaultError("保险库标识无效")
        kdf = self._validate_kdf(raw.get("kdf"))
        capacity = raw.get("capacity_bytes")
        max_file = raw.get("max_file_bytes")
        max_items = raw.get("max_items")
        used = raw.get("used_bytes")
        items = raw.get("items")
        if (type(capacity) is not int or capacity < 1
                or type(max_file) is not int or max_file < 1 or max_file > capacity
                or type(max_items) is not int or not 1 <= max_items <= 100_000
                or type(used) is not int or used < 0 or not isinstance(items, list)
                or len(items) > max_items):
            raise VaultError("保险库清单配额或条目字段无效")
        seen: set[str] = set()
        clean_items: list[dict[str, Any]] = []
        computed = 0
        for item in items:
            if not isinstance(item, dict) or set(item) != {
                    "id", "content_file", "meta_file", "content_bytes", "meta_bytes", "created"}:
                raise VaultError("保险库清单包含无效条目")
            item_id = item["id"]
            if not isinstance(item_id, str) or not _ITEM_ID.fullmatch(item_id) or item_id in seen:
                raise VaultError("保险库条目 ID 无效或重复")
            if (item["content_file"] != f"{item_id}.dvlt"
                    or item["meta_file"] != f"{item_id}.meta.dvlt"):
                raise VaultError("保险库条目文件名无效")
            content_bytes, meta_bytes = item["content_bytes"], item["meta_bytes"]
            if (type(content_bytes) is not int or not 0 <= content_bytes <= capacity
                    or type(meta_bytes) is not int or not 0 < meta_bytes <= _MAX_METADATA_BYTES + 1024):
                raise VaultError("保险库条目的密文大小无效")
            if type(item["created"]) not in (int, float) or not 0 < float(item["created"]) < 1e12:
                raise VaultError("保险库条目时间无效")
            computed += content_bytes + meta_bytes
            seen.add(item_id)
            clean_items.append(dict(item))
        if computed != used or used > capacity:
            raise VaultError("保险库清单容量计数不一致或超过配额")
        return {
            "version": 1, "vault_id": raw["vault_id"], "created": raw.get("created", 0.0),
            "updated": raw.get("updated", 0.0), "kdf": kdf,
            "capacity_bytes": capacity, "max_file_bytes": max_file,
            "max_items": max_items, "used_bytes": used, "items": clean_items,
        }

    def _read_manifest(self) -> dict[str, Any]:
        try:
            if self.manifest_path.stat().st_size > 16 * 1024 * 1024:
                raise VaultError("保险库清单过大，已拒绝读取")
            raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise VaultError("保险库尚未初始化") from exc
        except VaultError:
            raise
        except (OSError, ValueError) as exc:
            raise VaultError("保险库清单无法读取或不是有效 JSON") from exc
        return self._validate_manifest(raw)

    def _write_manifest(self, manifest: dict[str, Any]) -> None:
        # 写前再走严格校验，防止调用方把未经验证的内容写回磁盘。
        checked = self._validate_manifest(manifest)
        checked["updated"] = time.time()
        self.root.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(checked, ensure_ascii=False, separators=(",", ":")) + "\n"
        fd, tmp = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=str(self.root))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.manifest_path)
        finally:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass

    def _require_unlocked(self) -> bytearray:
        if self._dek is None:
            raise VaultError("保险库已锁定，请先用独立口令解锁")
        return self._dek

    def _clear_key(self) -> None:
        if self._dek is not None:
            self._dek[:] = b"\0" * len(self._dek)
        self._dek = None
        self._metadata_cache.clear()

    # ---------------------------------------------------------------- 密钥/AAD
    @staticmethod
    def _derive_item_key(dek: bytearray, purpose: str) -> bytes:
        return hmac.new(bytes(dek), b"DreamAVUserVaultItemKey1\0" + purpose.encode("ascii"),
                        hashlib.sha256).digest()

    @staticmethod
    def _aad(vault_id: str, item_id: str, purpose: str) -> bytes:
        return f"dreamav-user-vault-v1|{vault_id}|{item_id}|{purpose}".encode("ascii")

    # ---------------------------------------------------------------- 生命周期
    def initialized(self) -> bool:
        return self.manifest_path.is_file()

    def initialize(self, passphrase: str, *, capacity_bytes: int = DEFAULT_CAPACITY_BYTES,
                   max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
                   max_items: int = DEFAULT_MAX_ITEMS) -> dict[str, Any]:
        with self._lock:
            if self.manifest_path.exists():
                raise VaultError("保险库已经初始化；如需重建请先明确备份并手动移走旧目录")
            self._check_quota_values(capacity_bytes, max_file_bytes, max_items)
            self._check_passphrase_for_unlock(passphrase)
            stdout = self._run(["init"], input_bytes=passphrase.encode("utf-8") + b"\n", timeout=30.0)
            try:
                kdf = self._validate_kdf(json.loads(stdout.decode("utf-8")))
            except (UnicodeDecodeError, ValueError) as exc:
                raise VaultError("保险库后端返回了无效的初始化元数据") from exc
            now = time.time()
            manifest = {
                "version": 1, "vault_id": secrets.token_hex(16), "created": now,
                "updated": now, "kdf": kdf, "capacity_bytes": capacity_bytes,
                "max_file_bytes": max_file_bytes, "max_items": max_items,
                "used_bytes": 0, "items": [],
            }
            self.root.mkdir(parents=True, exist_ok=True)
            self.items_dir.mkdir(parents=True, exist_ok=True)
            self._write_manifest(manifest)
            return self.status()

    def _check_quota_values(self, capacity: Any, max_file: Any, max_items: Any) -> None:
        if type(capacity) is not int or capacity < 1:
            raise VaultError("保险库容量必须是正整数（字节）")
        if type(max_file) is not int or max_file < 1 or max_file > capacity:
            raise VaultError("单文件上限必须是正整数且不能超过保险库容量")
        if type(max_items) is not int or not 1 <= max_items <= 100_000:
            raise VaultError("条目上限必须在 1 到 100000 之间")

    def unlock(self, passphrase: str) -> dict[str, Any]:
        with self._lock:
            self._check_passphrase_for_unlock(passphrase)
            manifest = self._read_manifest()
            stdout = self._run(
                ["unwrap", *self._kdf_flags(manifest["kdf"])],
                input_bytes=passphrase.encode("utf-8") + b"\n", timeout=30.0)
            try:
                decoded = json.loads(stdout.decode("utf-8"))
                key_hex = decoded.get("dek_hex") if isinstance(decoded, dict) else None
                if not _is_hex(key_hex, 64):
                    raise ValueError("invalid key")
                key = bytearray.fromhex(key_hex)
            except (UnicodeDecodeError, ValueError, TypeError) as exc:
                raise VaultError("保险库解锁失败：口令不正确或口令元数据损坏") from exc
            self._clear_key()
            self._dek = key
            return self.status()

    def lock(self) -> dict[str, Any]:
        with self._lock:
            self._clear_key()
            return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            base: dict[str, Any] = {
                "ok": True, "root": str(self.root), "initialized": self.manifest_path.is_file(),
                "unlocked": self._dek is not None, "backend": str(self.backend),
            }
            if not base["initialized"]:
                base.update({"item_count": 0, "used_bytes": 0,
                             "capacity_bytes": 0, "max_file_bytes": 0, "max_items": 0})
                return base
            manifest = self._read_manifest()
            base.update({
                "vault_id": manifest["vault_id"],
                "item_count": len(manifest["items"]),
                "used_bytes": manifest["used_bytes"],
                "capacity_bytes": manifest["capacity_bytes"],
                "max_file_bytes": manifest["max_file_bytes"], "max_items": manifest["max_items"],
                "note": "锁定状态仅显示条目数与密文占用；文件名/路径需要解锁后解密。",
            })
            return base

    def set_quota(self, *, capacity_bytes: int | None = None,
                  max_file_bytes: int | None = None, max_items: int | None = None) -> dict[str, Any]:
        with self._lock:
            manifest = self._read_manifest()
            capacity = manifest["capacity_bytes"] if capacity_bytes is None else capacity_bytes
            max_file = manifest["max_file_bytes"] if max_file_bytes is None else max_file_bytes
            max_items = manifest["max_items"] if max_items is None else max_items
            if type(capacity) is int and capacity < manifest["used_bytes"]:
                raise VaultError("新容量小于当前已用密文空间，不能缩容")
            self._check_quota_values(capacity, max_file, max_items)
            if max_items < len(manifest["items"]):
                raise VaultError("新条目上限小于现有条目数")
            manifest["capacity_bytes"] = capacity
            manifest["max_file_bytes"] = max_file
            manifest["max_items"] = max_items
            self._write_manifest(manifest)
            return self.status()

    def change_passphrase(self, old_passphrase: str, new_passphrase: str) -> dict[str, Any]:
        with self._lock:
            self._require_unlocked()
            self._check_passphrase_for_unlock(old_passphrase)
            self._check_passphrase_for_unlock(new_passphrase)
            if len(new_passphrase) < 12:
                raise VaultError("新保险库口令至少 12 个字符")
            manifest = self._read_manifest()
            stdin = old_passphrase.encode("utf-8") + b"\n" + new_passphrase.encode("utf-8") + b"\n"
            stdout = self._run(["rewrap", *self._kdf_flags(manifest["kdf"], "old-")],
                               input_bytes=stdin, timeout=40.0)
            try:
                kdf = self._validate_kdf(json.loads(stdout.decode("utf-8")))
            except (UnicodeDecodeError, ValueError) as exc:
                raise VaultError("保险库后端返回了无效的改密元数据") from exc
            manifest["kdf"] = kdf
            self._write_manifest(manifest)
            return {"ok": True, "changed": True, "locked": False}

    # ---------------------------------------------------------------- 加密/解密
    @staticmethod
    def _fsync_file(path: Path) -> None:
        with path.open("r+b") as handle:
            handle.flush()
            os.fsync(handle.fileno())

    def _seal_stdin(self, output: Path, key: bytes, aad: bytes, source: Any,
                    *, max_bytes: int | None = None,
                    declared_size: int | None = None) -> tuple[int, str, int]:
        """从进程 stdin 流式加密；返回 (明文字节, SHA256, 密文字节)。"""
        if output.exists():
            raise VaultError("保险库临时输出已存在")
        proc = subprocess.Popen(
            [str(self._backend()), "seal-stdin", "--out", str(output),
             "--aad-hex", aad.hex()],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        digest = hashlib.sha256()
        written = 0
        stdout = b""
        stderr = b""
        try:
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            proc.stdin.write(key.hex().encode("ascii") + b"\n")
            while True:
                chunk = source.read(_CHUNK_SIZE)
                if not chunk:
                    break
                written += len(chunk)
                if max_bytes is not None and written > max_bytes:
                    raise VaultError("待加入文件超过单文件上限或读取期间增长")
                digest.update(chunk)
                proc.stdin.write(chunk)
            proc.stdin.close()
            stdout = proc.stdout.read()
            stderr = proc.stderr.read()
            returncode = proc.wait(timeout=120.0)
            if returncode != 0:
                raise VaultError(f"Rust 保险库加密失败：{self._stderr_text(stderr)}")
        except BaseException as exc:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=5.0)
            except Exception:  # noqa: BLE001
                pass
            try:
                output.unlink()
            except OSError:
                pass
            if isinstance(exc, (OSError, subprocess.SubprocessError)):
                raise VaultError(f"Rust 保险库加密进程失败：{type(exc).__name__}") from exc
            raise
        try:
            result = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            output.unlink(missing_ok=True)
            raise VaultError("Rust 保险库加密返回无效结果") from exc
        if (not isinstance(result, dict) or result.get("ok") is not True
                or result.get("bytes_read") != written):
            output.unlink(missing_ok=True)
            raise VaultError("Rust 保险库加密结果与发送字节不一致")
        if declared_size is not None and declared_size != written:
            output.unlink(missing_ok=True)
            raise VaultError("源文件在加密过程中发生变化，已放弃")
        size = output.stat().st_size
        if result.get("bytes_written") != size:
            output.unlink(missing_ok=True)
            raise VaultError("保险库密文字节数校验失败")
        return written, digest.hexdigest(), size

    def _seal_bytes(self, output: Path, key: bytes, aad: bytes, plaintext: bytes) -> int:
        if len(plaintext) > _MAX_METADATA_BYTES:
            raise VaultError("保险库元数据过大")
        stdout = self._run(
            ["seal-stdin", "--out", str(output), "--aad-hex", aad.hex()],
            input_bytes=key.hex().encode("ascii") + b"\n" + plaintext, timeout=15.0)
        try:
            result = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            output.unlink(missing_ok=True)
            raise VaultError("保险库元数据加密返回无效结果") from exc
        size = output.stat().st_size
        if (not isinstance(result, dict) or result.get("ok") is not True
                or result.get("bytes_read") != len(plaintext)
                or result.get("bytes_written") != size):
            output.unlink(missing_ok=True)
            raise VaultError("保险库元数据密文长度校验失败")
        return size

    def _open_small(self, path: Path, key: bytes, aad: bytes,
                    *, max_bytes: int) -> bytes:
        stdout = self._run(
            ["open-stdout", "--in", str(path), "--aad-hex", aad.hex()],
            input_bytes=key.hex().encode("ascii") + b"\n", timeout=15.0)
        if len(stdout) > max_bytes:
            raise VaultError("保险库解密元数据超过上限")
        return stdout

    def _open_content(self, item: dict[str, Any], key: bytes, aad: bytes,
                      destination: Path) -> tuple[Path, int, str]:
        """流式解密到目标目录内的临时文件；返回临时文件、字节数和 SHA256。"""
        temp_fd, temp_name = tempfile.mkstemp(prefix=".dreamav-extract-", suffix=".tmp",
                                              dir=str(destination.parent))
        temp_path = Path(temp_name)
        os.close(temp_fd)
        # Rust create output via stdout only; our temp file is for the extracted plaintext
        # and is replaced atomically only after authentication and digest verification.
        proc = subprocess.Popen(
            [str(self._backend()), "open-stdout", "--in",
             str(self.items_dir / item["content_file"]), "--aad-hex", aad.hex()],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        digest = hashlib.sha256()
        total = 0
        try:
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            proc.stdin.write(key.hex().encode("ascii") + b"\n")
            proc.stdin.close()
            with temp_path.open("r+b") as handle:
                while True:
                    chunk = proc.stdout.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self._manifest_size_limit(item):
                        raise VaultError("保险库解密输出超过清单声明的大小")
                    handle.write(chunk)
                    digest.update(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            stderr = proc.stderr.read()
            returncode = proc.wait(timeout=120.0)
            if returncode != 0:
                raise VaultError(f"Rust 保险库解密失败：{self._stderr_text(stderr)}")
        except BaseException as exc:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=5.0)
            except Exception:  # noqa: BLE001
                pass
            temp_path.unlink(missing_ok=True)
            if isinstance(exc, (OSError, subprocess.SubprocessError)):
                raise VaultError(f"Rust 保险库解密进程失败：{type(exc).__name__}") from exc
            raise
        return temp_path, total, digest.hexdigest()

    @staticmethod
    def _manifest_size_limit(item: dict[str, Any]) -> int:
        # Ciphertext = header + plaintext + per-chunk tags + final marker. The
        # plaintext can never exceed content_bytes minus framing.
        return max(0, int(item["content_bytes"]))

    # ---------------------------------------------------------------- 元数据/操作
    def _item(self, manifest: dict[str, Any], item_id: str) -> dict[str, Any]:
        item = next((row for row in manifest["items"] if row["id"] == item_id), None)
        if item is None:
            raise VaultError("保险库条目不存在")
        return item

    def _item_metadata(self, manifest: dict[str, Any], item: dict[str, Any],
                       dek: bytearray) -> dict[str, Any]:
        item_id = item["id"]
        cached = self._metadata_cache.get(item_id)
        if cached is not None:
            return dict(cached)
        meta_path = self.items_dir / item["meta_file"]
        key = self._derive_item_key(dek, "metadata")
        aad = self._aad(manifest["vault_id"], item_id, "metadata")
        raw = self._open_small(meta_path, key, aad, max_bytes=_MAX_METADATA_BYTES)
        try:
            meta = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise VaultError("保险库加密元数据损坏") from exc
        if (not isinstance(meta, dict) or meta.get("version") != 1
                or meta.get("vault_id") != manifest["vault_id"]
                or meta.get("item_id") != item_id
                or not isinstance(meta.get("name"), str) or not meta["name"]
                or not isinstance(meta.get("source_path"), str)
                or type(meta.get("size")) is not int or not 0 <= meta["size"] <= int(item["content_bytes"])
                or (meta.get("mtime_ns") is not None
                    and (type(meta.get("mtime_ns")) is not int or meta["mtime_ns"] < 0))
                or not _is_hex(meta.get("sha256"), 64)):
            raise VaultError("保险库条目元数据无效或与清单不匹配")
        clean = {
            "id": item_id, "name": meta["name"], "source_path": meta["source_path"],
            "size": meta["size"], "sha256": meta["sha256"],
            "created": float(meta.get("created", item["created"])),
            "mtime_ns": int(meta.get("mtime_ns") or 0),
            "content_bytes": int(item["content_bytes"]), "meta_bytes": int(item["meta_bytes"]),
        }
        self._metadata_cache[item_id] = clean
        return dict(clean)

    def add_file(self, source: Path | str) -> dict[str, Any]:
        """加密复制一个普通文件；不删除、不移动原件。"""
        with self._lock:
            dek = self._require_unlocked()
            manifest = self._read_manifest()
            if len(manifest["items"]) >= manifest["max_items"]:
                raise VaultError("保险库条目数已达上限")
            source_path = Path(source)
            try:
                info = source_path.lstat()
            except OSError as exc:
                raise VaultError("源文件不存在或无法访问") from exc
            if not stat.S_ISREG(info.st_mode):
                raise VaultError("只支持加入普通文件（不支持目录、符号链接或设备）")
            if info.st_size > manifest["max_file_bytes"]:
                raise VaultError("文件超过保险库单文件上限")
            try:
                source_path.resolve().relative_to(self.root.resolve())
                raise VaultError("不能把保险库目录内的文件再次加入（请选择原始文件）")
            except ValueError:
                pass
            item_id = f"itm-{secrets.token_hex(8)}"
            created = time.time()
            content_final = self.items_dir / f"{item_id}.dvlt"
            meta_final = self.items_dir / f"{item_id}.meta.dvlt"
            content_tmp = self.items_dir / f".{item_id}.{secrets.token_hex(4)}.content.tmp"
            meta_tmp = self.items_dir / f".{item_id}.{secrets.token_hex(4)}.meta.tmp"
            self.items_dir.mkdir(parents=True, exist_ok=True)
            content_key = self._derive_item_key(dek, "content")
            meta_key = self._derive_item_key(dek, "metadata")
            content_size = meta_size = 0
            try:
                try:
                    handle = source_path.open("rb")
                except OSError as exc:
                    raise VaultError("源文件无法打开") from exc
                with handle:
                    size, digest, content_size = self._seal_stdin(
                        content_tmp, content_key, self._aad(manifest["vault_id"], item_id, "content"),
                        handle, max_bytes=manifest["max_file_bytes"], declared_size=info.st_size)
                metadata = {
                    "version": 1, "vault_id": manifest["vault_id"], "item_id": item_id,
                    "name": source_path.name, "source_path": str(source_path.resolve()),
                    "size": size, "sha256": digest, "created": created,
                    "mtime_ns": int(info.st_mtime_ns),
                }
                metadata_bytes = json.dumps(metadata, ensure_ascii=False,
                                            separators=(",", ":")).encode("utf-8")
                if (manifest["used_bytes"] + content_size
                        + _ciphertext_size(len(metadata_bytes)) > manifest["capacity_bytes"]):
                    raise VaultError("保险库容量不足，已放弃加入")
                meta_size = self._seal_bytes(
                    meta_tmp, meta_key, self._aad(manifest["vault_id"], item_id, "metadata"),
                    metadata_bytes)
                self._fsync_file(content_tmp)
                self._fsync_file(meta_tmp)
                os.replace(content_tmp, content_final)
                os.replace(meta_tmp, meta_final)
                manifest["items"].append({
                    "id": item_id, "content_file": content_final.name,
                    "meta_file": meta_final.name, "content_bytes": content_size,
                    "meta_bytes": meta_size, "created": created,
                })
                manifest["used_bytes"] += content_size + meta_size
                self._write_manifest(manifest)
            except BaseException:
                for path in (content_tmp, meta_tmp, content_final, meta_final):
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise
            return {"ok": True, "item": {**metadata, "content_bytes": content_size,
                                         "meta_bytes": meta_size}}

    def list_items(self) -> list[dict[str, Any]]:
        with self._lock:
            dek = self._require_unlocked()
            manifest = self._read_manifest()
            return [self._item_metadata(manifest, item, dek) for item in manifest["items"]]

    def extract(self, item_id: str, destination: Path | str) -> dict[str, Any]:
        with self._lock:
            dek = self._require_unlocked()
            manifest = self._read_manifest()
            item = self._item(manifest, str(item_id))
            meta = self._item_metadata(manifest, item, dek)
            dest = Path(destination)
            if dest.exists() or dest.is_symlink():
                raise VaultError("提取目标已存在，为避免覆盖请指定新路径")
            if not dest.parent.is_dir():
                raise VaultError("提取目标所在目录不存在")
            try:
                dest.resolve().relative_to(self.root.resolve())
                raise VaultError("不能直接提取覆盖保险库目录内的文件")
            except ValueError:
                pass
            key = self._derive_item_key(dek, "content")
            aad = self._aad(manifest["vault_id"], item_id, "content")
            temp, size, digest = self._open_content(item, key, aad, dest)
            try:
                if size != meta["size"] or not hmac.compare_digest(digest, meta["sha256"]):
                    raise VaultError("保险库解密内容校验失败，已删除临时输出")
                try:
                    os.rename(temp, dest)
                except FileExistsError as exc:
                    raise VaultError("提取目标已存在，已取消") from exc
            except BaseException:
                temp.unlink(missing_ok=True)
                raise
            return {"ok": True, "item_id": item_id, "path": str(dest),
                    "size": size, "sha256": digest, "name": meta["name"]}

    def remove(self, item_id: str) -> dict[str, Any]:
        with self._lock:
            self._require_unlocked()
            manifest = self._read_manifest()
            item = self._item(manifest, str(item_id))
            manifest["items"] = [row for row in manifest["items"] if row["id"] != item_id]
            manifest["used_bytes"] -= item["content_bytes"] + item["meta_bytes"]
            self._write_manifest(manifest)
            self._metadata_cache.pop(item_id, None)
            warnings: list[str] = []
            for name in (item["content_file"], item["meta_file"]):
                try:
                    (self.items_dir / name).unlink(missing_ok=True)
                except OSError as exc:
                    warnings.append(f"清理 {name} 失败：{type(exc).__name__}")
            return {"ok": True, "removed": item_id, "warnings": warnings}

    def export_snapshot(self, destination_root: Path | str, *, read_only: bool = True) -> dict[str, Any]:
        """导出已加密保险库快照；可在锁定状态执行，不需要口令。"""
        from .vault_snapshot import export_snapshot

        return export_snapshot(self, destination_root, read_only=read_only)
