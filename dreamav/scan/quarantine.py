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
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..config import QUARANTINE_DIR
from ..crypto.pq import HYBRID_SCHEME, PQCryptoError, PQUnavailable, PQVault, open_hybrid, seal_hybrid

_KEY = b"DreamAV-quarantine"
_VAULT_NAME = "pq_vault.json"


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

    def _paths(self, sha: str) -> tuple[Path, Path]:
        return self.root / f"{sha}.quar", self.root / f"{sha}.json"

    def _get_vault(self) -> PQVault:
        if self._vault is None:
            self._vault = PQVault(self.root)
        return self._vault

    def contains(self, sha: str) -> bool:
        blob, meta = self._paths(sha)
        return blob.exists() and meta.exists()

    # ------------------------------------------------------------ add
    def add(self, source: Path | str, sha256: str, verdict: str, score: float,
            reasons: list[str]) -> QuarantineEntry:
        source = Path(source)
        return self.add_bytes(str(source.resolve()), source.read_bytes(), sha256,
                              verdict, score, reasons)

    def add_bytes(self, original_path: str, data: bytes, sha256: str, verdict: str,
                  score: float, reasons: list[str]) -> QuarantineEntry:
        return self._write_entry(original_path, data, sha256, verdict, score,
                                 reasons, force_pq=self.pq)

    def _write_entry(self, original_path: str, data: bytes, sha256: str, verdict: str,
                     score: float, reasons: list[str], *, force_pq: bool,
                     quarantined_at: str | None = None) -> QuarantineEntry:
        sha256 = str(sha256 or "").strip().lower()
        if len(sha256) != 64:
            raise ValueError("隔离条目的 SHA256 无效")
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
                blob_path.write_bytes(b"QPQ2" + base64.b64decode(envelope["ciphertext"]))
                encryption = HYBRID_SCHEME
            except (PQCryptoError, PQUnavailable, OSError):
                envelope = None
        if envelope is None:
            nonce = os.urandom(16)
            nonce_hex = nonce.hex()
            blob_path.write_bytes(_xor(data, nonce))
            encryption = "xor-obfuscation"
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
        meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False),
                             encoding="utf-8")
        return entry

    # ------------------------------------------------------------ read
    def _read_meta(self, sha256: str) -> dict[str, Any]:
        _, meta_path = self._paths(sha256)
        if not meta_path.is_file():
            raise FileNotFoundError(f"隔离区无此条目: {sha256}")
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PQCryptoError(f"隔离元数据损坏: {exc}") from exc
        if not isinstance(data, dict):
            raise PQCryptoError("隔离元数据不是 JSON 对象")
        return data

    def _entry_bytes(self, sha256: str) -> tuple[dict[str, Any], bytes]:
        meta = self._read_meta(sha256)
        blob_path, _ = self._paths(sha256)
        if not blob_path.is_file():
            raise FileNotFoundError(f"隔离区无此条目: {sha256}")
        if meta.get("version") == 2 and isinstance(meta.get("envelope"), dict):
            header = meta.get("aad_header")
            if not isinstance(header, dict):
                raise PQCryptoError("隔离元数据缺少 AAD header")
            aad = json.dumps(header, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
            private_x, private_ml = self._get_vault().hybrid_private()
            raw_blob = blob_path.read_bytes()
            if raw_blob.startswith(b"QPQ2"):
                raw_blob = raw_blob[4:]
            envelope = dict(meta["envelope"])
            envelope["ciphertext"] = base64.b64encode(raw_blob).decode("ascii")
            data = open_hybrid(envelope, x25519_private=private_x,
                               mlkem_private=private_ml, aad=aad)
        else:
            nonce = bytes.fromhex(str(meta.get("nonce") or ""))
            data = _xor(blob_path.read_bytes(), nonce)
        expected = str(
            meta.get("content_sha256")
            or (meta.get("aad_header") or {}).get("content_sha256")
            or meta.get("sha256") or sha256).lower()
        if hashlib.sha256(data).hexdigest() != expected:
            raise PQCryptoError("隔离内容 SHA-256 校验失败")
        return meta, data

    def read_bytes(self, sha256: str) -> bytes:
        """不还原到磁盘，直接取明文（用于二次分析）。"""
        return self._entry_bytes(sha256)[1]

    def restore(self, sha256: str, target: Path | str | None = None) -> Path:
        meta, data = self._entry_bytes(sha256)
        dest = Path(target) if target else Path(str(meta.get("original_path") or sha256))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return dest

    def remove(self, sha256: str) -> bool:
        blob, meta_path = self._paths(sha256)
        removed = False
        for path in (blob, meta_path):
            if path.exists():
                path.unlink()
                removed = True
        return removed

    def migrate_pq(self) -> dict[str, Any]:
        """把旧 XOR 条目原地升级为 PQ 混合加密；失败条目保持原样。"""
        migrated, failed, skipped = 0, [], 0
        for meta_path in sorted(self.root.glob("*.json")):
            if meta_path.name == _VAULT_NAME:
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            sha = str(meta.get("sha256") or meta_path.stem).lower()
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
        return sum(p.stat().st_size for p in self.root.glob("*.quar") if p.exists())
