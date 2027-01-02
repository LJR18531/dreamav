"""邮件附件隔离区。

从 ``.eml`` / ``.msg``、目录监听与 Outlook COM 实时事件中提取出的恶意/可疑
附件，不会以明文落盘，而是交给 DreamAV 既有隔离区存储（PQ 混合加密，环境
不具备后量子/DPAPI 能力时按既有隔离区约定降级为混淆并在条目中如实标记）。
本模块只维护邮件维度的清单（原邮件主题/发件人/来源/附件名）与恢复、删除操作。

安全边界：
- 仅保存扫描裁决为 ``malicious`` / ``suspicious`` 的附件，且受条目数与总大小上限约束；
- 恢复需要显式目标目录，文件名做跨平台净化并禁止路径穿越；同名自动追加序号；
- 隔离的是邮件内的**附件副本**，不修改、不删除原邮件或邮箱中的邮件。
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..scan.quarantine import Quarantine

_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


class MailQuarantineError(ValueError):
    """邮件附件隔离区操作失败。"""


def safe_attachment_filename(name: Any, *, fallback: str = "attachment.bin") -> str:
    """把邮件附件名净化为单个安全文件名（不含目录、非法字符与控制字符）。"""
    text = str(name or "").replace("\\", "/").split("/")[-1].strip()
    cleaned: list[str] = []
    for ch in text:
        if ord(ch) < 0x20 or ch == "\x7f" or ch in '<>:"|?*':
            cleaned.append("_")
        else:
            cleaned.append(ch)
    result = "".join(cleaned).strip(" .")
    if not result or result in {".", ".."}:
        result = fallback
    stem = result.split(".")[0].strip().upper()
    if stem in _WINDOWS_RESERVED:
        result = "_" + result
    if len(result) > 120:
        suffix = Path(result).suffix[:20]
        result = result[: max(1, 120 - len(suffix))].rstrip(" .") + suffix
    return result or fallback


class MailAttachmentQuarantine:
    """邮件恶意/可疑附件的加密隔离清单存储。"""

    def __init__(self, root: str | Path, *, clock: Callable[[], float] | None = None,
                 max_entries: int = 500, max_total_bytes: int = 512 * 1024 * 1024,
                 pq: bool | None = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.store = Quarantine(self.root / "store", pq=pq)
        self._clock = clock or time.time
        self.max_entries = int(max_entries)
        self.max_total_bytes = int(max_total_bytes)
        self._lock = threading.RLock()
        self._manifest_path = self.root / "manifest.json"
        self._entries = self._load_manifest()

    # ------------------------------------------------------------ manifest
    def _load_manifest(self) -> list[dict[str, Any]]:
        if not self._manifest_path.is_file():
            return []
        try:
            raw = json.loads(self._manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            try:
                broken = self._manifest_path.with_name(
                    f"manifest.corrupt-{int(time.time())}.json")
                self._manifest_path.replace(broken)
            except OSError:
                pass
            return []
        items = raw.get("entries") if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            return []
        entries: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sha = str(item.get("id") or item.get("sha256") or "").strip().lower()
            if len(sha) != 64:
                continue
            item["id"] = sha
            item["sha256"] = sha
            entries.append(item)
        return entries

    def _save_locked(self) -> None:
        payload = {"version": 1, "entries": self._entries}
        tmp = self._manifest_path.with_name(f"{self._manifest_path.name}.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self._manifest_path)

    def _stamp(self) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(self._clock()))

    # ------------------------------------------------------------ add
    def _find_locked(self, entry_id: str) -> dict[str, Any] | None:
        key = str(entry_id or "").strip().lower()
        for item in self._entries:
            if item.get("id") == key:
                return item
        return None

    def add(self, *, name: str, data: bytes, verdict: str, risk_score: float,
            reasons: list[str] | None = None, flags: list[str] | None = None,
            source: str = "mail", source_path: str = "", subject: str = "",
            from_addr: str = "", nested_findings: list[dict[str, Any]] | None = None
            ) -> dict[str, Any]:
        """把单个恶意/可疑附件写入隔离区；同一 SHA-256 去重并累计引用次数。"""
        payload = bytes(data or b"")
        if not payload:
            raise MailQuarantineError("附件为空，无法隔离")
        verdict = str(verdict or "").lower()
        if verdict not in ("malicious", "suspicious"):
            raise MailQuarantineError("只有恶意或可疑附件可以进入隔离区")
        sha = hashlib.sha256(payload).hexdigest()
        stamp = self._stamp()
        safe_name = safe_attachment_filename(name)
        with self._lock:
            existing = self._find_locked(sha)
            if existing is not None:
                existing["last_seen_at"] = stamp
                existing["ref_count"] = int(existing.get("ref_count") or 1) + 1
                # 保留更严重的裁决与最新来源上下文，便于安全中心追溯。
                if verdict == "malicious":
                    existing["verdict"] = "malicious"
                    existing["risk_score"] = max(float(existing.get("risk_score") or 0),
                                                 float(risk_score or 0))
                existing["source"] = str(source or existing.get("source") or "mail")
                if source_path:
                    existing["source_path"] = str(source_path)
                if subject:
                    existing["subject"] = str(subject)[:300]
                if from_addr:
                    existing["from_addr"] = str(from_addr)[:300]
                self._save_locked()
                return {"ok": True, "id": sha, "duplicate": True, "entry": dict(existing)}
            if len(self._entries) >= self.max_entries:
                raise MailQuarantineError(
                    f"邮件附件隔离区已达条目上限（{self.max_entries}），请先清理旧条目")
            used = sum(int(item.get("size") or 0) for item in self._entries)
            if used + len(payload) > self.max_total_bytes:
                raise MailQuarantineError(
                    "邮件附件隔离区已达容量上限（"
                    f"{self.max_total_bytes // (1024 * 1024)} MB），请先清理旧条目")
            entry_meta = {
                "id": sha, "sha256": sha, "name": safe_name, "size": len(payload),
                "verdict": verdict, "risk_score": int(risk_score or 0),
                "reasons": [str(r)[:300] for r in (reasons or [])[:10]],
                "flags": [str(f)[:80] for f in (flags or [])[:16]],
                "nested_findings": list(nested_findings or [])[:20],
                "source": str(source or "mail")[:40],
                "source_path": str(source_path or "")[:500],
                "subject": str(subject or "")[:300],
                "from_addr": str(from_addr or "")[:300],
                "quarantined_at": stamp, "last_seen_at": stamp, "ref_count": 1,
            }
            stored = self.store.add_bytes(
                original_path=safe_name, data=payload, sha256=sha, verdict=verdict,
                score=float(risk_score or 0), reasons=list(entry_meta["reasons"]))
            entry_meta["encryption"] = stored.encryption
            entry_meta["storage_version"] = stored.version
            self._entries.append(entry_meta)
            try:
                self._save_locked()
            except Exception:
                self._entries.pop()
                try:
                    self.store.remove(sha)
                except Exception:  # noqa: BLE001
                    pass
                raise
            return {"ok": True, "id": sha, "duplicate": False, "entry": dict(entry_meta)}

    # ------------------------------------------------------------ query / lifecycle
    def list_entries(self, limit: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            ordered = sorted(self._entries, key=lambda item: (
                str(item.get("quarantined_at") or ""), str(item.get("id") or "")), reverse=True)
            if limit is not None and int(limit) > 0:
                ordered = ordered[:int(limit)]
            return [dict(item) for item in ordered]

    def status(self, limit: int | None = 100) -> dict[str, Any]:
        with self._lock:
            total = len(self._entries)
            used = sum(int(item.get("size") or 0) for item in self._entries)
            return {
                "ok": True, "count": total,
                "total_bytes": used,
                "max_entries": self.max_entries,
                "max_total_bytes": self.max_total_bytes,
                "entries": self.list_entries(limit=limit),
                "store_bytes": self.store.total_size(),
                "note": ("恶意/可疑邮件附件以 DreamAV 隔离区格式保存（优先后量子混合加密，"
                         "不可用时降级为混淆并如实标记）；只隔离附件副本，不改动原邮件。"),
            }

    def restore(self, entry_id: str, dest_dir: str) -> dict[str, Any]:
        with self._lock:
            entry = self._find_locked(entry_id)
            if entry is None:
                raise MailQuarantineError("隔离区中不存在该邮件附件")
            directory = Path(str(dest_dir or "").strip().strip('"'))
            if not directory.exists() or not directory.is_dir():
                raise MailQuarantineError(f"恢复目标目录不存在: {dest_dir}")
            base = safe_attachment_filename(entry.get("name"))
            target = directory / base
            stem, suffix = Path(base).stem, Path(base).suffix
            counter = 2
            while target.exists():
                target = directory / f"{stem} ({counter}){suffix}"
                counter += 1
                if counter > 1000:
                    raise MailQuarantineError("目标目录同名文件过多，无法恢复")
            # 双保险：净化后的文件名不允许把目标带出 dest_dir。
            resolved_dir = directory.resolve()
            if resolved_dir not in target.resolve().parents:
                raise MailQuarantineError("恢复目标路径越界")
            self.store.restore(entry["id"], target)
            return {"ok": True, "id": entry["id"], "path": str(target),
                    "name": target.name, "size": int(entry.get("size") or 0)}

    def delete(self, entry_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._find_locked(entry_id)
            if entry is None:
                return {"ok": False, "error": "隔离区中不存在该邮件附件"}
            self.store.remove(entry["id"])
            self._entries = [item for item in self._entries if item.get("id") != entry["id"]]
            self._save_locked()
            return {"ok": True, "id": entry["id"], "deleted": 1}

    def clear(self) -> dict[str, Any]:
        with self._lock:
            removed = 0
            for item in list(self._entries):
                try:
                    if self.store.remove(item["id"]):
                        removed += 1
                except Exception:  # noqa: BLE001
                    continue
            self._entries = []
            self._save_locked()
            return {"ok": True, "removed": removed}