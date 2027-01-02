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
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..ipc import protocol as p
from .backend import BackendError
from .security import process_create_time, process_image_path

PROTECTION_SCHEMA = "dreamav.partner.protection.v1"
MAX_PROTECTED_PROCESSES = 64
MAX_PPL_PROCESSES = 16
VALID_PPL_LEVELS = ("antimalware",)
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
            ppl = row.get("ppl", "")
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
            if ppl not in VALID_PPL_LEVELS:
                ppl = ""
            entries.append({
                "process_id": pid, "image": image, "create_time": create_time,
                "label": label[:128], "owner": owner,
                "added_at": str(row.get("added_at") or _now()),
                "ppl": ppl,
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
            "ppl": str(entry.get("ppl") or ""),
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
                 "label": clean_label, "owner": owner, "added_at": _now(),
                 "ppl": ""}
        self._entries.append(entry)
        self._save_locked()
        return {
            "entry": self._public_entry(entry, owner if require_partner else "__builtin__"),
            "already_protected": False,
            "shared": shared,
            "backend": result,
        }

    @staticmethod
    def _validate_ppl_level(value: Any) -> str:
        if value is None or value == "":
            return "antimalware"
        if not isinstance(value, str) or value.strip().lower() not in VALID_PPL_LEVELS:
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                "level must be one of: " + ", ".join(VALID_PPL_LEVELS))
        return value.strip().lower()

    @staticmethod
    def _ppl_error(result: Any, pid: int) -> p.ProtocolError:
        data = result if isinstance(result, dict) else {}
        reason = str(data.get("reason") or "")
        code = data.get("reason_code")
        error = str(data.get("error") or "backend rejected PPL operation")
        details = {"process_id": pid, "reason": reason or "backend_unavailable",
                   "backend": data}
        if reason == "unsupported" or code == 1:
            return p.ProtocolError(
                p.ERR_BACKEND_UNAVAILABLE,
                f"PPL-like protection is not supported by this driver/backend: {error}",
                retryable=False, details={**details, "reason": "ppl_unsupported"})
        if reason == "forbidden" or code == 3:
            return p.ProtocolError(
                p.ERR_FORBIDDEN,
                f"refusing PPL-like protection for this process: {error}",
                details=details)
        if reason == "already_protected" or code == 4:
            return p.ProtocolError(
                p.ERR_CONFLICT,
                f"target process is already protected or cannot be reverted: {error}",
                details={**details, "reason": "target_already_protected"})
        if reason == "quota" or code == 5:
            return p.ProtocolError(
                p.ERR_PAYLOAD_TOO_LARGE,
                f"PPL-like process quota reached ({MAX_PPL_PROCESSES}): {error}",
                details={**details, "max_ppl_processes": MAX_PPL_PROCESSES})
        if reason == "invalid" or code == 2:
            return p.ProtocolError(p.ERR_INVALID_PARAMS,
                                   f"invalid PPL-like request: {error}", details=details)
        return p.ProtocolError(
            p.ERR_BACKEND_UNAVAILABLE,
            f"PPL-like backend call failed: {error}", retryable=True, details=details)

    def _entry_for_owner_locked(self, owner: str, pid: int) -> dict[str, Any] | None:
        for entry in self._entries:
            if entry["owner"] == owner and int(entry["process_id"]) == pid:
                return entry
        return None

    def _set_process_ppl_backend(self, pid: int, level: str) -> dict[str, Any]:
        setter = getattr(self.backend, "set_process_ppl", None)
        if not callable(setter):
            raise self._ppl_error(
                {"reason": "unsupported",
                 "error": "backend does not expose set_process_ppl"}, pid)
        try:
            result = setter(pid, level=level, confirmed=True)
        except BackendError as exc:
            raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(exc),
                                  retryable=True) from exc
        if not isinstance(result, dict) or not result.get("ok"):
            raise self._ppl_error(result, pid)
        return result

    def _clear_process_ppl_backend(self, pid: int) -> dict[str, Any]:
        clearer = getattr(self.backend, "clear_process_ppl", None)
        if not callable(clearer):
            raise self._ppl_error(
                {"reason": "unsupported",
                 "error": "backend does not expose clear_process_ppl"}, pid)
        try:
            result = clearer(pid)
        except BackendError as exc:
            raise p.ProtocolError(p.ERR_BACKEND_UNAVAILABLE, str(exc),
                                  retryable=True) from exc
        if not isinstance(result, dict) or not result.get("ok"):
            raise self._ppl_error(result, pid)
        return result

    def _apply_ppl_locked(self, owner: str, pid: int, level: str) -> dict[str, Any]:
        entry = self._entry_for_owner_locked(owner, pid)
        if entry is None:
            raise p.ProtocolError(p.ERR_NOT_FOUND,
                                  "process is not declared by this owner",
                                  details={"process_id": pid})
        shared = any(
            other is not entry and int(other["process_id"]) == pid
            and other.get("ppl") == level
            for other in self._entries)
        if entry.get("ppl") == level:
            driver = self._set_process_ppl_backend(pid, level)
            return {"level": level, "already_present": True,
                    "shared": shared or bool(driver.get("already_present")),
                    "backend": driver}
        if shared:
            entry["ppl"] = level
            self._save_locked()
            return {"level": level, "already_present": True, "shared": True,
                    "backend": {"ok": True, "backend": "shared",
                                "already_present": True}}
        unique_ppl = {int(item["process_id"]) for item in self._entries
                      if item.get("ppl")}
        if pid not in unique_ppl and len(unique_ppl) >= MAX_PPL_PROCESSES:
            raise p.ProtocolError(
                p.ERR_PAYLOAD_TOO_LARGE,
                f"PPL-like process quota exceeded ({MAX_PPL_PROCESSES})",
                details={"max_ppl_processes": MAX_PPL_PROCESSES})
        driver = self._set_process_ppl_backend(pid, level)
        entry["ppl"] = level
        self._save_locked()
        return {"level": level,
                "already_present": bool(driver.get("already_present", False)),
                "shared": False, "backend": driver}

    def set_ppl(self, peer_id: str, process_id: Any, *, level: Any = "antimalware",
                image: Any = None, create_time: Any = None,
                label: Any = "") -> dict[str, Any]:
        clean_level = self._validate_ppl_level(level)
        with self._lock:
            base = self._protect_locked(peer_id, process_id, image=image,
                                        create_time=create_time, label=label,
                                        require_partner=True)
            pid = int(base["entry"]["process_id"])
            try:
                ppl_result = self._apply_ppl_locked(peer_id, pid, clean_level)
            except Exception:
                if not base.get("already_protected"):
                    try:
                        self.unprotect(peer_id, pid)
                    except Exception:  # noqa: BLE001 - keep original failure
                        pass
                raise
            entry = self._entry_for_owner_locked(peer_id, pid)
            return {
                "entry": self._public_entry(entry, peer_id),
                "already_protected": bool(base.get("already_protected")),
                "shared": bool(base.get("shared")),
                "ppl": ppl_result,
                "backend": ppl_result.get("backend", {}),
            }

    def clear_ppl(self, peer_id: str, process_id: Any) -> dict[str, Any]:
        pid = self._validate_pid(process_id)
        with self._lock:
            own = self._entry_for_owner_locked(peer_id, pid)
            if own is None:
                if any(int(entry["process_id"]) == pid
                       and entry["owner"] in ("builtin", "loader")
                       and entry.get("ppl")
                       for entry in self._entries):
                    raise p.ProtocolError(
                        p.ERR_FORBIDDEN,
                        "builtin/loader PPL declaration cannot be removed")
                raise p.ProtocolError(p.ERR_NOT_FOUND,
                                      "process PPL is not declared by this peer",
                                      details={"process_id": pid})
            if not own.get("ppl"):
                others = any(other is not own and int(other["process_id"]) == pid
                             and other.get("ppl") for other in self._entries)
                return {
                    "process_id": pid, "cleared": False, "already_clear": True,
                    "driver_cleared": False, "shared_with_other_owners": others,
                    "entry": self._public_entry(own, peer_id),
                }
            others = any(other is not own and int(other["process_id"]) == pid
                         and other.get("ppl") for other in self._entries)
            driver_result: dict[str, Any] | None = None
            if not others:
                driver_result = self._clear_process_ppl_backend(pid)
            own["ppl"] = ""
            self._save_locked()
            return {
                "process_id": pid, "cleared": True,
                "driver_cleared": bool(
                    driver_result is not None and driver_result.get("ok")
                    and not driver_result.get("applied")),
                "shared_with_other_owners": others,
                "ppl": driver_result,
                "entry": self._public_entry(own, peer_id),
            }

    def protect(self, peer_id: str, process_id: Any, *, image: Any = None,
                create_time: Any = None, label: Any = "") -> dict[str, Any]:
        with self._lock:
            return self._protect_locked(peer_id, process_id, image=image,
                                        create_time=create_time,
                                        label=label, require_partner=True)

    def add_builtin(self, process_id: Any, *, image: Any = None,
                    create_time: Any = None, label: Any = "",
                    owner: str = "builtin", ppl: Any = None) -> dict[str, Any]:
        if owner not in ("builtin", "loader"):
            raise ValueError("builtin owner must be builtin or loader")
        clean_level = None
        if ppl not in (None, ""):
            clean_level = self._validate_ppl_level(ppl)
        with self._lock:
            result = self._protect_locked(owner, process_id, image=image,
                                          create_time=create_time, label=label,
                                          require_partner=False)
            if clean_level is None:
                return result
            pid = int(result["entry"]["process_id"])
            try:
                ppl_result = self._apply_ppl_locked(owner, pid, clean_level)
            except p.ProtocolError as exc:
                payload = dict(result)
                payload["ppl"] = None
                payload["ppl_error"] = exc.message
                return payload
            entry = self._entry_for_owner_locked(owner, pid)
            payload = dict(result)
            payload["entry"] = self._public_entry(entry, "__builtin__")
            payload["ppl"] = ppl_result
            return payload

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
            removed_had_ppl = any(entry.get("ppl") for entry in own)
            remaining_ppl = any(int(entry["process_id"]) == pid and entry.get("ppl")
                                for entry in remaining)
            ppl_clear_result: dict[str, Any] | None = None
            if removed_had_ppl and not remaining_ppl:
                try:
                    ppl_clear_result = self._clear_process_ppl_backend(pid)
                except p.ProtocolError as exc:
                    # A backend that cannot do PPL never applied it; keep normal
                    # unprotect usable in that case.
                    if exc.details.get("reason") != "ppl_unsupported":
                        raise
                    ppl_clear_result = None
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
                "ppl_cleared": bool(
                    ppl_clear_result is not None and ppl_clear_result.get("ok")
                    and not ppl_clear_result.get("applied")),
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

    def ppl_status(self, peer_id: str) -> dict[str, Any]:
        with self._lock:
            self._prune_locked()
            cap_fn = getattr(self.backend, "ppl_capability", None)
            if callable(cap_fn):
                try:
                    capability = dict(cap_fn())
                except BackendError as exc:
                    capability = {"available": False, "supported": False,
                                  "backend": "unknown", "error": str(exc)}
                except Exception as exc:  # noqa: BLE001 - status must not kill service
                    capability = {"available": False, "supported": False,
                                  "backend": "unknown",
                                  "error": f"{type(exc).__name__}: {exc}"}
            else:
                capability = {"available": False, "supported": False,
                              "backend": "unknown",
                              "error": "backend does not expose PPL capability"}
            capability.pop("protected_pids", None)
            getter = getattr(self.backend, "get_process_ppl", None)
            cache: dict[int, dict[str, Any]] = {}
            rows: list[dict[str, Any]] = []
            for entry in self._entries:
                if not (entry["owner"] == peer_id or entry["owner"] in ("builtin", "loader")):
                    continue
                pub = self._public_entry(entry, peer_id)
                pid = int(entry["process_id"])
                if pid not in cache:
                    if callable(getter):
                        try:
                            cache[pid] = dict(getter(pid))
                        except BackendError as exc:
                            cache[pid] = {"ok": False, "error": str(exc)}
                        except Exception as exc:  # noqa: BLE001
                            cache[pid] = {"ok": False,
                                          "error": f"{type(exc).__name__}: {exc}"}
                    else:
                        cache[pid] = {"ok": False,
                                      "error": "backend does not expose process PPL query"}
                driver = cache[pid]
                pub.update({
                    "ppl_supported": bool(driver.get(
                        "supported", capability.get("supported", False))),
                    "ppl_applied": bool(driver.get("applied", False)),
                    "ppl_tracked": bool(driver.get("tracked", False)),
                    "protection_hex": str(driver.get("protection_hex") or "0x00"),
                    "signature_level": int(driver.get("signature_level") or 0),
                    "section_signature_level": int(
                        driver.get("section_signature_level") or 0),
                    "ppl_error": str(driver.get("error") or ""),
                })
                rows.append(pub)
            return {
                "peer_id": peer_id,
                "backend": capability,
                "supported": bool(capability.get("supported", False)),
                "entries": rows,
                "count": len(rows),
                "max_ppl_processes": MAX_PPL_PROCESSES,
                "levels": list(VALID_PPL_LEVELS),
                "note": "PPL-like (experimental EPROCESS approximation) is not a "
                        "Microsoft PPL/ELAM grant; only non-system, currently "
                        "unprotected processes can be declared by a partner.",
            }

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
                "max_ppl_processes": MAX_PPL_PROCESSES,
                "note": "builtin/loader declarations are immutable; shared PIDs remain "
                        "protected until the last owner removes its declaration",
            }

    def restore(self) -> dict[str, Any]:
        """Prune stale declarations and re-apply live ones to the backend."""
        with self._lock:
            removed = self._prune_locked()
            report: dict[str, Any] = {"ok": True, "applied": [], "already": [],
                                      "failed": [], "pruned": removed,
                                      "ppl_applied": [], "ppl_failed": []}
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
            wanted_ppl: dict[int, str] = {}
            for entry in self._entries:
                if entry.get("ppl"):
                    wanted_ppl[int(entry["process_id"])] = str(entry["ppl"])
            setter = getattr(self.backend, "set_process_ppl", None)
            for pid, level in sorted(wanted_ppl.items()):
                if not callable(setter):
                    report["ppl_failed"].append({
                        "process_id": pid,
                        "error": "backend does not expose set_process_ppl"})
                    continue
                try:
                    result = setter(pid, level=level, confirmed=True)
                except BackendError as exc:
                    result = {"ok": False, "error": str(exc)}
                if isinstance(result, dict) and result.get("ok"):
                    report["ppl_applied"].append(pid)
                else:
                    report["ppl_failed"].append({
                        "process_id": pid,
                        "error": str(result.get("error") if isinstance(result, dict)
                                     else "backend rejected")})
            report["ok"] = not report["failed"] and not report["ppl_failed"]
            return report

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(entry) for entry in self._entries]


__all__ = ["MAX_PROTECTED_PROCESSES", "PROTECTION_SCHEMA", "ProcessProtectionManager"]