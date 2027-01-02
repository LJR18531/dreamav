"""隔离区。

默认使用**后量子混合加密**存储原始字节：
``X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM``，私钥用 Windows DPAPI
包裹（当前用户上下文）。即使未来其中一种 KEM 被攻破，另一种仍提供机密性；
复制隔离区文件到其他账户/机器不能直接解密。

旧版条目（XOR 流 + ``version`` 缺失）仍可读取；``migrate_pq()`` 可原地升级。
PQ/DPAPI 不可用时显式降级为旧 XOR 混淆，并在元数据里记录
``encryption="xor-obfuscation"``，不冒充已加密。

隔离条目布局：
    <quarantine>/<sha256>.quar   密文（v2）或 XOR 混淆字节（v1）
    <quarantine>/<sha256>.json   元数据（v2 含 envelope/version）
    <quarantine>/pq_vault.json   DPAPI 包裹的 PQ 私钥（首次隔离时创建）
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..config import QUARANTINE_DIR
from ..crypto.pq import (
    HYBRID_SCHEME,
    PQCryptoError,
    PQUnavailable,
    PQVault,
    open_hybrid,
    seal_hybrid,
)

_KEY = b"DreamAV-quarantine"
_VAULT_NAME = "pq_vault.json"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _normalize_sha(sha: str) -> str:
    """只接受 64 位十六进制 SHA-256，避免把任意字符串拼进文件名。"""
    value = str(sha or "").strip().lower()
    if not _SHA256_RE.match(value):
        raise ValueError("隔离条目的 SHA256 无效")
    return value


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """同目录临时文件 + fsync + 原子替换，避免崩溃时留下半截隔离文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                                    dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def _atomic_write_text(path: Path, text: str) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"))


def _keystream(nonce: bytes, length: int) -> bytes:
    """旧版 XOR 混淆流（只用于读取/v1 降级，不是加密）。"""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(_KEY + nonce + counter.to_bytes(8, "little")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, nonce: bytes) -> bytes:
    stream = _keystream(nonce, len(data))
    return bytes(a ^ b for a, b in zip(data, stream))


@dataclass
class QuarantineEntry:
    sha256: str
    original_path: str
    size: int
    verdict: str
    score: float
    reasons: list[str]
    quarantined_at: str
    nonce: str = ""
    version: int = 1
    encryption: str = "xor-obfuscation"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Quarantine:
    def __init__(self, root: Path | str | None = None, *, pq: bool | None = None) -> None:
        self.root = Path(root) if root else QUARANTINE_DIR
        self.root.mkdir(parents=True, exist_ok=True)
        if pq is None:
            try:
                from ..config import load_config

                pq = bool(load_config().get("quarantine.pq", True))
            except Exception:
                pq = True
        self.pq = bool(pq)
        self._vault: PQVault | None = None
        # 同一进程内 GUI/托盘/扫描线程会并发访问隔离区；用可重入锁保证
        # 密文与元数据成对更新、校验和还原不会读到写了一半的条目。
        self._lock = threading.RLock()

    def _paths(self, sha: str) -> tuple[Path, Path]:
        digest = _normalize_sha(sha)
        return self.root / f"{digest}.quar", self.root / f"{digest}.json"

    def _get_vault(self) -> PQVault:
        if self._vault is None:
            self._vault = PQVault(self.root)
        return self._vault

    def contains(self, sha: str) -> bool:
        try:
            blob, meta = self._paths(sha)
        except ValueError:
            return False
        with self._lock:
            return blob.exists() and meta.exists()

    # ------------------------------------------------------------ add
    def add(self, source: Path | str, sha256: str, verdict: str, score: float,
            reasons: list[str]) -> QuarantineEntry:
        source = Path(source)
        return self.add_bytes(str(source.resolve()), source.read_bytes(), sha256,
                              verdict, score, reasons)

    def add_bytes(self, original_path: str, data: bytes, sha256: str, verdict: str,
                  score: float, reasons: list[str]) -> QuarantineEntry:
        with self._lock:
            return self._write_entry(original_path, data, sha256, verdict, score,
                                     reasons, force_pq=self.pq)

    def _write_entry(self, original_path: str, data: bytes, sha256: str, verdict: str,
                     score: float, reasons: list[str], *, force_pq: bool,
                     quarantined_at: str | None = None) -> QuarantineEntry:
        sha256 = _normalize_sha(sha256)
        stamp = quarantined_at or time.strftime("%Y-%m-%dT%H:%M:%S")
        content_sha256 = hashlib.sha256(data).hexdigest()
        header = {
            "version": 2,
            "sha256": sha256,
            "content_sha256": content_sha256,
            "original_path": str(original_path),
            "size": len(data),
            "verdict": str(verdict),
            "score": float(score),
            "quarantined_at": stamp,
            "reasons": list(reasons),
        }
        aad = json.dumps(header, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
        blob_path, meta_path = self._paths(sha256)
        encryption = "xor-obfuscation"
        envelope: dict[str, Any] | None = None
        nonce_hex = os.urandom(16).hex()
        if force_pq:
            try:
                public_x, public_ml = self._get_vault().hybrid_public()
                envelope = seal_hybrid(data, x25519_public=public_x,
                                       mlkem_public=public_ml, aad=aad)
            except (PQCryptoError, PQUnavailable, OSError):
                envelope = None
        if envelope is not None:
            blob_bytes = b"QPQ2" + base64.b64decode(envelope["ciphertext"])
            encryption = HYBRID_SCHEME
        else:
            nonce = os.urandom(16)
            nonce_hex = nonce.hex()
            blob_bytes = _xor(data, nonce)
            encryption = "xor-obfuscation"
            header = dict(header)
            header["version"] = 1
        entry = QuarantineEntry(
            sha256=sha256, original_path=str(original_path), size=len(data),
            verdict=str(verdict), score=float(score), reasons=list(reasons),
            quarantined_at=stamp, nonce=nonce_hex,
            version=2 if envelope is not None else 1,
            encryption=encryption,
        )
        meta: dict[str, Any] = entry.to_dict()
        meta["content_sha256"] = content_sha256
        meta["aad_header"] = header
        if envelope is not None:
            meta["envelope"] = envelope
        old_blob = blob_path.read_bytes() if blob_path.is_file() else None
        try:
            _atomic_write_bytes(blob_path, blob_bytes)
            _atomic_write_text(meta_path, json.dumps(meta, indent=2, ensure_ascii=False))
        except Exception:
            # 写元数据失败时尽量恢复旧密文，避免留下“新密文 + 旧元数据”的错配。
            try:
                if old_blob is None:
                    if blob_path.exists():
                        blob_path.unlink()
                else:
                    _atomic_write_bytes(blob_path, old_blob)
            except OSError:
                pass
            raise
        return entry

    # ------------------------------------------------------------ read
    def _read_meta(self, sha256: str) -> dict[str, Any]:
        digest = _normalize_sha(sha256)
        _, meta_path = self._paths(digest)
        if not meta_path.is_file():
            raise FileNotFoundError(f"隔离区无此条目: {digest}")
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PQCryptoError(f"隔离元数据损坏: {exc}") from exc
        if not isinstance(data, dict):
            raise PQCryptoError("隔离元数据不是 JSON 对象")
        declared = str(data.get("sha256") or "").strip().lower()
        if declared and declared != digest:
            raise PQCryptoError("隔离元数据 SHA256 与条目文件名不一致")
        return data

    def _entry_bytes(self, sha256: str) -> tuple[dict[str, Any], bytes]:
        with self._lock:
            digest = _normalize_sha(sha256)
            meta = self._read_meta(digest)
            blob_path, _ = self._paths(digest)
            if not blob_path.is_file():
                raise FileNotFoundError(f"隔离区无此条目: {sha256}")
            version = meta.get("version")
            if version is None:
                version = 1
            if version == 2:
                envelope = meta.get("envelope")
                if not isinstance(envelope, dict):
                    raise PQCryptoError("隔离条目 v2 元数据缺少加密 envelope")
                header = meta.get("aad_header")
                if not isinstance(header, dict):
                    raise PQCryptoError("隔离元数据缺少 AAD header")
                declared = str(header.get("sha256") or "").strip().lower()
                if declared and declared != digest:
                    raise PQCryptoError("隔离 AAD header 的 SHA256 与条目不符")
                aad = json.dumps(header, ensure_ascii=False, sort_keys=True,
                                 separators=(",", ":")).encode("utf-8")
                private_x, private_ml = self._get_vault().hybrid_private()
                raw_blob = blob_path.read_bytes()
                if raw_blob.startswith(b"QPQ2"):
                    raw_blob = raw_blob[4:]
                envelope = dict(envelope)
                envelope["ciphertext"] = base64.b64encode(raw_blob).decode("ascii")
                data = open_hybrid(envelope, x25519_private=private_x,
                                   mlkem_private=private_ml, aad=aad)
            elif version == 1:
                nonce = bytes.fromhex(str(meta.get("nonce") or ""))
                data = _xor(blob_path.read_bytes(), nonce)
            else:
                raise PQCryptoError(f"不支持的隔离条目版本: {version!r}")
            expected = str(
                meta.get("content_sha256")
                or (meta.get("aad_header") or {}).get("content_sha256")
                or meta.get("sha256") or digest).strip().lower()
            if hashlib.sha256(data).hexdigest() != expected:
                raise PQCryptoError("隔离内容 SHA-256 校验失败")
            return meta, data

    def read_bytes(self, sha256: str) -> bytes:
        """不还原到磁盘，直接取明文（用于二次分析）。"""
        return self._entry_bytes(sha256)[1]

    def restore(self, sha256: str, target: Path | str | None = None, *,
                overwrite: bool = False) -> Path:
        """还原隔离文件。

        默认拒绝覆盖已存在的目标文件，并以原子写入避免只写回半截内容。
        ``overwrite=True`` 时才替换已有目标（先写同目录临时文件再原子替换）。
        """
        with self._lock:
            meta, data = self._entry_bytes(sha256)
            if target is None:
                original = str(meta.get("original_path") or "").strip()
                if not original:
                    raise ValueError("隔离条目缺少原路径，请显式指定还原目标")
                dest = Path(original)
                if not dest.is_absolute():
                    raise ValueError("隔离条目的原路径不是绝对路径，已拒绝还原")
            else:
                dest = Path(target)
            if dest.exists() and not overwrite:
                raise FileExistsError(f"目标已存在，拒绝覆盖：{dest}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if overwrite:
                _atomic_write_bytes(dest, data)
            else:
                # "xb" 原子拒绝覆盖，即使预检之后出现了同名文件。写入中途失败时
                # 清理本次创建的目标，避免磁盘上残留半截恶意样本或错误还原文件。
                handle = open(dest, "xb")
                try:
                    with handle:
                        handle.write(data)
                        handle.flush()
                        os.fsync(handle.fileno())
                except BaseException:
                    try:
                        if dest.exists():
                            dest.unlink()
                    except OSError:
                        pass
                    raise
            return dest

    def remove(self, sha256: str) -> bool:
        try:
            blob, meta_path = self._paths(sha256)
        except ValueError:
            return False
        with self._lock:
            removed = False
            for path in (blob, meta_path):
                if path.exists():
                    path.unlink()
                    removed = True
            return removed

    def verify_entry(self, sha256: str) -> dict[str, Any]:
        """校验单条隔离项：元数据、密文、解密结果、内容哈希与大小。"""
        with self._lock:
            return self._verify_entry_locked(sha256)

    def _verify_entry_locked(self, sha256: str) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ok": False, "sha256": str(sha256 or "").strip().lower(),
            "version": 0, "encryption": "", "size": 0,
            "expected_size": None, "original_path": "", "errors": [],
        }
        try:
            digest = _normalize_sha(sha256)
            result["sha256"] = digest
            blob_path, meta_path = self._paths(digest)
            if not meta_path.is_file():
                result["errors"].append("缺少元数据文件")
            if not blob_path.is_file():
                result["errors"].append("缺少密文文件")
            if result["errors"]:
                return result
            meta = self._read_meta(digest)
            result["version"] = int(meta.get("version") or 1)
            result["encryption"] = str(meta.get("encryption") or "")
            result["original_path"] = str(meta.get("original_path") or "")
            declared_size = meta.get("size")
            if isinstance(declared_size, int) and declared_size >= 0:
                result["expected_size"] = declared_size
            _meta, data = self._entry_bytes(digest)
            result["size"] = len(data)
            if result["expected_size"] is not None and result["expected_size"] != len(data):
                result["errors"].append(
                    f"大小不一致：元数据 {result['expected_size']} 字节，实际 {len(data)} 字节")
            if meta.get("content_sha256"):
                actual_sha = hashlib.sha256(data).hexdigest()
                if str(meta.get("content_sha256")).strip().lower() != actual_sha:
                    result["errors"].append("content_sha256 与解密内容不一致")
        except (ValueError, OSError, PQCryptoError, KeyError, TypeError) as exc:
            result["errors"].append(f"{type(exc).__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001 - 单条校验不能中断整库校验
            result["errors"].append(f"{type(exc).__name__}: {exc}")
        result["ok"] = not result["errors"]
        return result

    def verify_all(self) -> dict[str, Any]:
        """校验整个隔离区，并列出缺少元数据的孤立密文文件。"""
        with self._lock:
            failed: list[dict[str, Any]] = []
            checked = 0
            valid = 0
            orphan_blobs: list[str] = []
            meta_stems: set[str] = set()
            for meta_path in sorted(self.root.glob("*.json")):
                if meta_path.name == _VAULT_NAME:
                    continue
                checked += 1
                stem = meta_path.stem
                meta_stems.add(stem.lower())
                report = self.verify_entry(stem)
                if report.get("ok"):
                    valid += 1
                else:
                    failed.append({
                        "sha256": report.get("sha256", stem),
                        "errors": report.get("errors", []),
                    })
            for blob_path in sorted(self.root.glob("*.quar")):
                stem = blob_path.stem.lower()
                if stem not in meta_stems:
                    orphan_blobs.append(stem)
            for stem in orphan_blobs:
                failed.append({"sha256": stem, "errors": ["孤立密文文件（缺少元数据）"]})
            return {
                "ok": not failed,
                "checked": checked,
                "valid": valid,
                "failed": failed[:200],
                "failed_count": len(failed),
                "orphan_blobs": orphan_blobs[:200],
                "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            }

    def migrate_pq(self) -> dict[str, Any]:
        """把旧 XOR 条目原地升级为 PQ 混合加密；失败条目保持原样。"""
        with self._lock:
            migrated, failed, skipped = 0, [], 0
            for meta_path in sorted(self.root.glob("*.json")):
                if meta_path.name == _VAULT_NAME:
                    continue
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(meta, dict):
                    continue
                sha = str(meta.get("sha256") or meta_path.stem).strip().lower()
                if sha != meta_path.stem.lower() or not _SHA256_RE.match(sha):
                    failed.append({"sha256": sha,
                                   "error": "元数据 SHA256 与文件名不一致或格式无效"})
                    continue
                if meta.get("version") == 2 and meta.get("envelope"):
                    skipped += 1
                    continue
                try:
                    data = self.read_bytes(sha)
                    entry = self._write_entry(
                        str(meta.get("original_path") or ""), data, sha,
                        str(meta.get("verdict") or "unknown"),
                        float(meta.get("score") or 0.0),
                        list(meta.get("reasons") or []),
                        force_pq=True, quarantined_at=meta.get("quarantined_at"))
                    if entry.encryption == HYBRID_SCHEME:
                        migrated += 1
                    else:
                        failed.append({"sha256": sha, "error": "PQ 加密失败，保持旧格式"})
                except Exception as exc:  # noqa: BLE001 - 单条失败不影响其它条目
                    failed.append({"sha256": sha, "error": f"{type(exc).__name__}: {exc}"})
            return {"ok": not failed, "migrated": migrated, "skipped": skipped,
                    "failed": failed[:20]}

    def list_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            entries: list[dict[str, Any]] = []
            for meta_path in sorted(self.root.glob("*.json")):
                if meta_path.name == _VAULT_NAME:
                    continue
                try:
                    item = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(item, dict) or not item.get("sha256"):
                    continue
                item.setdefault("version", 1)
                item.setdefault("encryption", "xor-obfuscation")
                # 列表接口不返回 KEM 密文/AAD 细节，避免界面与导出里出现大块二进制文本。
                item.pop("envelope", None)
                item.pop("aad_header", None)
                entries.append(item)
            return entries

    def total_size(self) -> int:
        with self._lock:
            total = 0
            for path in self.root.glob("*.quar"):
                try:
                    total += path.stat().st_size
                except OSError:
                    continue
            return total
