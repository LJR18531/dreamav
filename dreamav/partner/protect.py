"""Partner-declarable protected-process registry.

The DreamAVKernel object callback can strip termination/suspend/write handles
from a bounded list of PIDs while handle-protection mode is enabled.  This
manager owns that list for the Partner Loader:

* every declaration records the live image path and (when available) the
  process creation stamp so PID reuse cannot inherit protection;
* ``builtin``/``loader`` declarations are immutable to partners; a partner can
  only remove declarations it owns;
* multiple owners may declare the same PID; the kernel entry is removed only
  after the last owner withdraws;
* declarations are persisted atomically and re-applied at loader startup.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from ..ipc import protocol as p
from .backend import BackendError
from .security import process_create_time, process_image_path

PROTECTION_SCHEMA = "dreamav.partner.protection.v1"
MAX_PROTECTED_PROCESSES = 64
VALID_OWNER_KINDS = ("partner", "builtin", "loader")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _norm_path(value: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(value))))


class ProcessProtectionManager:
    def __init__(self, backend: Any, state_path: str | os.PathLike[str], *,
                 image_lookup: Callable[[int], str | None] = process_image_path,
                 create_time_lookup: Callable[[int], int | None] = process_create_time,
                 current_pid: int | None = None) -> None:
        self.backend = backend
        self.state_path = Path(state_path)
        self._image_lookup = image_lookup
        self._create_time_lookup = create_time_lookup
        self._current_pid = int(os.getpid() if current_pid is None else current_pid)
        self._lock = threading.RLock()
        self._entries: list[dict[str, Any]] = self._load()

    # --------------------------------------------------------------- storage
    def _load(self) -> list[dict[str, Any]]:
        if not self.state_path.is_file():
            return []
        try:
            doc = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        if not isinstance(doc, dict) or doc.get("schema") != PROTECTION_SCHEMA:
            return []
        rows = doc.get("entries")
        if not isinstance(rows, list):
            return []
        entries: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            pid = row.get("process_id")
            owner = row.get("owner")
            image = row.get("image")
            create_time = row.get("create_time", 0)
            label = row.get("label", "")
            if isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= 0xFFFFFFFF:
                continue
            if not isinstance(owner, str) or not owner:
                continue
            if not isinstance(image, str) or not image:
                continue
            if isinstance(create_time, bool) or not isinstance(create_time, int) or create_time < 0:
                create_time = 0
            if not isinstance(label, str):
                label = ""
            entries.append({
                "process_id": pid, "image": image, "create_time": create_time,
                "label": label[:128], "owner": owner,
                "added_at": str(row.get("added_at") or _now()),
            })
        return entries

    def _save_locked(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        doc = {"schema": PROTECTION_SCHEMA, "updated": _now(), "entries": self._entries}
        payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".protection.", suffix=".tmp",
                                        dir=str(self.state_path.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.state_path)
        finally:
            try:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
            except OSError:
                pass

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _owner_kind(owner: str) -> str:
        if owner in ("builtin", "loader"):
            return owner
        return "partner"

    @staticmethod
    def _public_entry(entry: dict[str, Any], peer_id: str) -> dict[str, Any]:
        kind = ProcessProtectionManager._owner_kind(str(entry["owner"]))
        return {
            "process_id": int(entry["process_id"]),
            "image": str(entry["image"]),
            "create_time": int(entry.get("create_time") or 0),
            "label": str(entry.get("label") or ""),
            "owner": "self" if entry["owner"] == peer_id else kind,
            "owner_kind": "partner" if entry["owner"] == peer_id else kind,
            "added_at": str(entry.get("added_at") or ""),
        }

    def _live_matches(self, entry: dict[str, Any]) -> bool:
        pid = int(entry["process_id"])
        image = self._image_lookup(pid)
        if not image:
            return False
        if _norm_path(image) != _norm_path(str(entry["image"])):
            return False
        recorded = int(entry.get("create_time") or 0)
        if recorded:
            live = self._create_time_lookup(pid)
            if live is not None and int(live) != recorded:
                return False
        return True

    def _prune_locked(self) -> list[dict[str, Any]]:
        kept: list[dict[str, Any]] = []
        removed: list[dict[str, Any]] = []
        for entry in self._entries:
            if self._live_matches(entry):
                kept.append(entry)
            else:
                removed.append(entry)
        if len(kept) != len(self._entries):
            self._entries = kept
            self._save_locked()
        return removed

    def _validate_pid(self, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 0xFFFFFFFF:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "process_id must be an integer in 1..4294967295")
        return value

    @staticmethod
    def _validate_label(value: Any) -> str:
        if value is None:
            return ""
        if not isinstance(value, str) or len(value) > 128:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "label must be a string <=128 chars")
        return value

    # ---------------------------------------------------------------- public
    def _protect_locked(self, owner: str, process_id: Any, *, image: Any = None,
                        create_time: Any = None, label: Any = "",
                        require_partner: bool) -> dict[str, Any]:
        pid = self._validate_pid(process_id)
        clean_label = self._validate_label(label)
        if pid in (4,):
            raise p.ProtocolError(p.ERR_FORBIDDEN, "refusing to protect/system pid")
        if require_partner and pid == self._current_pid:
            raise p.ProtocolError(p.ERR_FORBIDDEN,
                                  "loader process protection is managed by the loader")
        if image is not None and (not isinstance(image, str) or not 1 <= len(image) <= 1024):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "image must be a path string <=1024 chars")
        if create_time is None:
            requested_ct = 0
        else:
            if isinstance(create_time, bool) or not isinstance(create_time, int) or create_time < 0:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "create_time must be int >= 0")
            requested_ct = create_time
        live_image = self._image_lookup(pid)
        if not live_image:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  f"process {pid} does not exist or is not queryable")
        if image is not None and _norm_path(image) != _norm_path(live_image):
            raise p.ProtocolError(p.ERR_CONFLICT,
                                  "declared image does not match the live process image")
        live_ct = self._create_time_lookup(pid) or 0
        if requested_ct and live_ct and requested_ct != live_ct:
            raise p.ProtocolError(p.ERR_CONFLICT,
                                  "declared create_time does not match the live process")
        stored_ct = int(live_ct or requested_ct)
        self._prune_locked()
        for entry in self._entries:
            if entry["owner"] == owner and int(entry["process_id"]) == pid:
                return {
                    "entry": self._public_entry(entry, owner if require_partner else "__builtin__"),
                    "already_protected": True,
                    "shared": any(int(other["process_id"]) == pid and other is not entry
                                  for other in self._entries),
                    "backend": {"ok": True, "already_present": True},
                }
        unique_pids = {int(item["process_id"]) for item in self._entries}
        if pid not in unique_pids and len(unique_pids) >= MAX_PROTECTED_PROCESSES:
            raise p.ProtocolError(
                p.ERR_PAYLOAD_TOO_LARGE,
                f"protected process limit reached ({MAX_PROTECTED_PROCESSES})",
                details={"max_protected_processes": MAX_PROTECTED_PROCESSES})
        try:
            result = self.backend.protect_process(pid)
        except BackendError as exc:
            raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(exc), retryable=True) from exc
        if not isinstance(result, dict) or not result.get("ok"):
            error = result.get("error") if isinstance(result, dict) else "backend rejected"
            raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(error or "backend rejected"),
                                  retryable=True)
        shared = pid in unique_pids
        entry = {"process_id": pid, "image": live_image, "create_time": stored_ct,
                 "label": clean_label, "owner": owner, "added_at": _now()}
        self._entries.append(entry)
        self._save_locked()
        return {
            "entry": self._public_entry(entry, owner if require_partner else "__builtin__"),
            "already_protected": False,
            "shared": shared,
            "backend": result,
        }

    def protect(self, peer_id: str, process_id: Any, *, image: Any = None,
                create_time: Any = None, label: Any = "") -> dict[str, Any]:
        with self._lock:
            return self._protect_locked(peer_id, process_id, image=image,
                                        create_time=create_time,
                                        label=label, require_partner=True)

    def add_builtin(self, process_id: Any, *, image: Any = None,
                    create_time: Any = None, label: Any = "",
                    owner: str = "builtin") -> dict[str, Any]:
        if owner not in ("builtin", "loader"):
            raise ValueError("builtin owner must be builtin or loader")
        with self._lock:
            return self._protect_locked(owner, process_id, image=image,
                                        create_time=create_time, label=label,
                                        require_partner=False)

    def unprotect(self, peer_id: str, process_id: Any) -> dict[str, Any]:
        pid = self._validate_pid(process_id)
        with self._lock:
            own = [entry for entry in self._entries
                   if entry["owner"] == peer_id and int(entry["process_id"]) == pid]
            if not own:
                if any(int(entry["process_id"]) == pid
                       and entry["owner"] in ("builtin", "loader")
                       for entry in self._entries):
                    raise p.ProtocolError(p.ERR_FORBIDDEN,
                                          "builtin/loader protected process cannot be removed")
                raise p.ProtocolError(p.ERR_NOT_FOUND,
                                      "process is not declared by this peer",
                                      details={"process_id": pid})
            remaining = [entry for entry in self._entries
                         if not (entry["owner"] == peer_id and int(entry["process_id"]) == pid)]
            still_declared = any(int(entry["process_id"]) == pid for entry in remaining)
            backend_result: dict[str, Any] = {"ok": True, "removed": False,
                                              "skipped": still_declared}
            if not still_declared:
                try:
                    backend_result = self.backend.unprotect_process(pid)
                except BackendError as exc:
                    raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(exc),
                                          retryable=True) from exc
                if not isinstance(backend_result, dict) or not backend_result.get("ok"):
                    error = backend_result.get("error") if isinstance(backend_result, dict) \
                        else "backend rejected"
                    raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE,
                                          str(error or "backend rejected"), retryable=True)
            self._entries = remaining
            self._save_locked()
            return {
                "process_id": pid,
                "removed": True,
                "driver_removed": bool(not still_declared and backend_result.get("removed", True)),
                "still_protected_by_builtin": any(
                    int(entry["process_id"]) == pid and entry["owner"] in ("builtin", "loader")
                    for entry in remaining),
                "shared_with_other_owners": still_declared,
                "backend": backend_result,
            }

    def list_for_peer(self, peer_id: str) -> list[dict[str, Any]]:
        with self._lock:
            self._prune_locked()
            visible: list[dict[str, Any]] = []
            for entry in self._entries:
                if entry["owner"] == peer_id or entry["owner"] in ("builtin", "loader"):
                    visible.append(self._public_entry(entry, peer_id))
            return visible

    def status(self, peer_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                backend_status = dict(self.backend.protection_status())
            except BackendError as exc:
                backend_status = {"available": False, "enabled": False, "error": str(exc)}
            except Exception as exc:  # noqa: BLE001 - status must not kill the service
                backend_status = {"available": False, "enabled": False,
                                  "error": f"{type(exc).__name__}: {exc}"}
            backend_status.pop("protected_pids", None)
            entries = self.list_for_peer(peer_id)
            own_count = sum(1 for entry in entries if entry["owner_kind"] == "partner")
            return {
                "peer_id": peer_id,
                "backend": backend_status,
                "entries": entries,
                "own_count": own_count,
                "visible_count": len(entries),
                "max_protected_processes": MAX_PROTECTED_PROCESSES,
                "note": "builtin/loader declarations are immutable; shared PIDs remain "
                        "protected until the last owner removes its declaration",
            }

    def restore(self) -> dict[str, Any]:
        """Prune stale declarations and re-apply live ones to the backend."""
        with self._lock:
            removed = self._prune_locked()
            report: dict[str, Any] = {"ok": True, "applied": [], "already": [],
                                      "failed": [], "pruned": removed}
            seen: set[int] = set()
            for entry in list(self._entries):
                pid = int(entry["process_id"])
                if pid in seen:
                    continue
                seen.add(pid)
                try:
                    result = self.backend.protect_process(pid)
                except BackendError as exc:
                    result = {"ok": False, "error": str(exc)}
                if isinstance(result, dict) and result.get("ok"):
                    if result.get("created") is False or result.get("already_present"):
                        report["already"].append(pid)
                    else:
                        report["applied"].append(pid)
                else:
                    report["failed"].append({
                        "process_id": pid,
                        "error": str(result.get("error") if isinstance(result, dict)
                                     else "backend rejected")})
            report["ok"] = not report["failed"]
            return report

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(entry) for entry in self._entries]


__all__ = ["ProcessProtectionManager", "PROTECTION_SCHEMA", "MAX_PROTECTED_PROCESSES"]