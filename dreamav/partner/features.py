"""Layered advanced file-protection and network-control policies.

Each capability has an operator-owned immutable ``builtin`` layer plus one
isolated layer per partner.  Effective policies are compiled from all enabled
layers with explicit conflict rules:

* File protection: a built-in protected path cannot be redefined, modified or
  granted to another process by a partner.  Partner items for distinct paths
  are merged; identical paths and grants are unioned (most permissive grant
  bits win for the same executable) and removing one owner's item never drops
  a path still owned by another layer.
* Network control: non-normal default-deny modes must agree.  Two different
  non-normal modes are rejected with ``ERR_CONFLICT`` instead of silently
  weakening one layer.  Block lists are unioned and always win over allow
  lists; such intersections are reported instead of creating an active
  allow/block contradiction.

The adapters wrap the existing DreamAVFilter protect port and DreamAVWfp
network-control backend; mock adapters keep unit tests deterministic.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from ..ipc import protocol as p

FILE_LAYER_SCHEMA = "dreamav.partner.file_layer.v1"
NETWORK_LAYER_SCHEMA = "dreamav.partner.network_layer.v1"
BUILTIN_POLICY_SCHEMA = "dreamav.partner.builtin.v1"
ACCESS_RULE_PATH_CHARS = 400
ACCESS_PROC_PATH_CHARS = 300
MAX_FILE_ITEMS_PER_PEER = 64
MAX_FILE_RULES_TOTAL = 64
MAX_FILE_GRANTS_PER_ITEM = 64
ACCESS_PERM_BITS = {"read": 1, "write": 2, "delete": 4, "rename": 8}
ACCESS_PERM_ORDER = ("read", "write", "delete", "rename")
_ALLOWED_PROCESS_EXTS = (".exe", ".com", ".scr")
_FILE_SHARE_READ_WRITE = 0x00000001 | 0x00000002 | 0x00000004
_FILE_READ_ATTRIBUTES = 0x00000080
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_INVALID_HANDLE_VALUE = -1


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _atomic_write_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


def _safe_peer_filename(peer_id: str) -> str:
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-")
    if not peer_id or len(peer_id) > 80 or any(ch not in allowed for ch in peer_id):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "invalid peer_id")
    return f"{peer_id}.json"


# ===========================================================================
# Built-in policy file
# ===========================================================================
def default_builtin_policy() -> dict[str, Any]:
    return {
        "schema": BUILTIN_POLICY_SCHEMA,
        "file_protect": {"enabled": False, "items": []},
        "network": {"enabled": False, "policy": None},
        "protected_processes": [],
    }


def load_builtin_policy(path: str | os.PathLike[str] | None) -> dict[str, Any]:
    """Load ``builtin_policy.json`` (operator-owned) without touching drivers."""
    if path is None or not Path(path).is_file():
        return default_builtin_policy()
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read builtin policy file: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("schema") != BUILTIN_POLICY_SCHEMA:
        raise ValueError(f"builtin policy file must use schema {BUILTIN_POLICY_SCHEMA}")
    doc = default_builtin_policy()
    allowed = set(doc) | {"description"}
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"unknown builtin policy keys: {sorted(unknown)}")
    file_section = raw.get("file_protect", doc["file_protect"])
    if not isinstance(file_section, dict):
        raise ValueError("builtin_policy.file_protect must be an object")
    if not isinstance(file_section.get("enabled", False), bool):
        raise ValueError("builtin_policy.file_protect.enabled must be boolean")
    items = file_section.get("items", [])
    if not isinstance(items, list) or len(items) > MAX_FILE_RULES_TOTAL:
        raise ValueError("builtin_policy.file_protect.items must be a list of <=64 items")
    doc["file_protect"] = {"enabled": bool(file_section.get("enabled", False)),
                           "items": copy.deepcopy(items)}
    network_section = raw.get("network", doc["network"])
    if not isinstance(network_section, dict):
        raise ValueError("builtin_policy.network must be an object")
    if not isinstance(network_section.get("enabled", False), bool):
        raise ValueError("builtin_policy.network.enabled must be boolean")
    policy = network_section.get("policy")
    if policy is not None and not isinstance(policy, dict):
        raise ValueError("builtin_policy.network.policy must be an object when provided")
    doc["network"] = {"enabled": bool(network_section.get("enabled", False)),
                      "policy": copy.deepcopy(policy)}
    protected = raw.get("protected_processes", [])
    if not isinstance(protected, list) or len(protected) > 64:
        raise ValueError("builtin_policy.protected_processes must be a list of <=64 items")
    for row in protected:
        if not isinstance(row, dict):
            raise ValueError("builtin protected_processes entries must be objects")
        if "ppl" in row and row.get("ppl") != "antimalware":
            raise ValueError("builtin protected_processes[].ppl only supports \"antimalware\"")
    doc["protected_processes"] = copy.deepcopy(protected)
    return doc


# ===========================================================================
# File-protection path validation (self-contained, no untracked dependency)
# ===========================================================================
def _strip_quotes(value: str) -> str:
    text = str(value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        text = text[1:-1].strip()
    return text


def _native_path(path: str) -> str:
    from ..r0.client import dos_to_native_path
    try:
        return dos_to_native_path(path)
    except Exception as exc:
        raise ValueError(f"cannot map local path to native device path: {exc}") from exc


def _path_kind(path: str) -> str:
    return "directory" if os.path.isdir(path) else "file"


def _critical_native_roots() -> list[tuple[str, str]]:
    candidates: list[tuple[str, str]] = []
    for env_name, label in (
        ("SystemRoot", "Windows system directory"), ("windir", "Windows system directory"),
        ("ProgramFiles", "Program Files"), ("ProgramFiles(x86)", "Program Files (x86)"),
        ("ProgramW6432", "Program Files"), ("ProgramData", "ProgramData"),
        ("USERPROFILE", "user profile"), ("APPDATA", "AppData\\Roaming"),
        ("LOCALAPPDATA", "AppData\\Local"),
    ):
        raw = os.environ.get(env_name)
        if not raw or not os.path.isdir(raw):
            continue
        try:
            native = _native_path(raw).rstrip("\\").lower()
        except ValueError:
            continue
        candidates.append((native, label))
    drive = os.environ.get("SystemDrive") or "C:"
    users = drive + "\\Users"
    if os.path.isdir(users):
        try:
            candidates.append((_native_path(users).rstrip("\\").lower(), "C:\\Users"))
        except ValueError:
            pass
    seen: set[str] = set()
    roots: list[tuple[str, str]] = []
    for native, label in candidates:
        if native not in seen:
            seen.add(native)
            roots.append((native, label))
    return roots


def _ensure_not_critical(native_path: str) -> None:
    lowered = native_path.rstrip("\\").lower()
    for root, label in _critical_native_roots():
        if lowered == root or root.startswith(lowered + "\\"):
            raise ValueError(f"cannot protect a critical system root or its ancestor ({label})")


def validate_protected_path(raw: Any, kind: str | None = None) -> dict[str, str]:
    text = _strip_quotes(str(raw or ""))
    if not text:
        raise ValueError("path cannot be empty")
    if "\x00" in text or any(ord(ch) < 32 for ch in text):
        raise ValueError("path contains control characters")
    text = os.path.expandvars(text)
    if not os.path.isabs(text):
        raise ValueError("an absolute local path is required")
    norm = os.path.normpath(text)
    drive, tail = os.path.splitdrive(norm)
    if (len(drive) != 2 or drive[1] != ":" or not drive[0].isalpha()
            or not tail.startswith("\\") or tail in ("\\", "")):
        raise ValueError("only local drive paths below a drive root are supported")
    if ":" in tail:
        raise ValueError("alternate data stream paths are not supported")
    if not os.path.exists(norm):
        raise ValueError(f"path does not exist or is not accessible: {norm}")
    try:
        if os.path.normcase(os.path.realpath(norm)) != os.path.normcase(norm):
            raise ValueError("symlinks, junctions and path aliases are not supported")
    except OSError as exc:
        raise ValueError(f"cannot resolve path: {exc}") from exc
    actual_kind = _path_kind(norm)
    wanted = str(kind or "").strip().lower()
    if wanted in ("folder", "dir", "directory"):
        wanted = "directory"
    elif wanted == "file":
        wanted = "file"
    elif wanted:
        raise ValueError("kind must be file or directory")
    if wanted and wanted != actual_kind:
        raise ValueError(f"path is a {actual_kind}, not a {wanted}")
    native = _native_path(norm)
    _ensure_not_critical(native)
    if len(native) > ACCESS_RULE_PATH_CHARS:
        raise ValueError(f"protected path exceeds {ACCESS_RULE_PATH_CHARS} characters")
    return {"path": norm, "native_path": native, "kind": actual_kind}


def validate_process_path(raw: Any) -> dict[str, str]:
    text = _strip_quotes(str(raw or ""))
    result = validate_protected_path(text, "file")
    if os.path.splitext(result["path"])[1].lower() not in _ALLOWED_PROCESS_EXTS:
        raise ValueError("authorized process must be an .exe, .com or .scr file")
    if len(result["native_path"]) > ACCESS_PROC_PATH_CHARS:
        raise ValueError(f"process path exceeds {ACCESS_PROC_PATH_CHARS} characters")
    return {"path": result["path"], "native_path": result["native_path"],
            "name": os.path.basename(result["path"])}


def normalize_permissions(value: Any) -> list[str]:
    if isinstance(value, str):
        raw_items = [part for part in value.replace("+", ",").replace(" ", ",").split(",") if part]
    elif isinstance(value, (list, tuple, set)):
        raw_items = list(value)
    else:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "permissions must be a list or comma-separated string")
    selected: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "permission items must be strings")
        name = item.strip().lower()
        if name not in ACCESS_PERM_BITS:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  f"unsupported permission: {item} (read/write/delete/rename)")
        selected.add(name)
    if not selected:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "at least one permission is required")
    return [name for name in ACCESS_PERM_ORDER if name in selected]


def permission_bits(permissions: Any) -> int:
    bits = 0
    for name in normalize_permissions(permissions):
        bits |= ACCESS_PERM_BITS[name]
    return bits


def _permissions_from_bits(bits: int) -> list[str]:
    return [name for name in ACCESS_PERM_ORDER if bits & ACCESS_PERM_BITS[name]]


def _policy_signature(policy: Any) -> str:
    return hashlib.sha256(json.dumps(policy, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _confirmed(result: dict[str, Any], *, network: bool = False) -> bool:
    return (result.get("applied") is True and result.get("ok", True) is True
            and result.get("available", True) is True and not result.get("error")
            and not result.get("conflict") and not result.get("degraded")
            and result.get("connected", True) is True and result.get("active", True) is True
            and (not network or result.get("wfp_enforced") is True))


def _adapter_status(adapter: Any) -> tuple[dict[str, Any], str]:
    try:
        status = dict(adapter.status())
        # The filter's public access_status endpoint also calls adapter.status()
        # directly. Never attach a digest of other peers' rules to that response.
        signature = status.pop("policy_signature", getattr(adapter, "_policy_signature", ""))
        return status, signature
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "applied": False, "error": f"{type(exc).__name__}: {exc}"}, ""


def _matches_live(status: dict[str, Any], live_signature: str, signature: str,
                  count: int, *, network: bool = False) -> bool:
    return (status.get("available") is True and _confirmed(status, network=network)
            and live_signature == signature and type(count) is int and count >= 0
            and type(status.get("rule_count")) is int and status["rule_count"] == count)


def _apply_confirmed(adapter: Any, result: dict[str, Any], signature: str,
                     count: int, *, network: bool = False) -> bool:
    if (result.get("ok") is not True or not _confirmed(result, network=network)
            or type(count) is not int or count < 0
            or type(result.get("rule_count")) is not int or result["rule_count"] != count):
        return False
    # Production adapters already read back the committed policy in apply().
    # For adapters without a verified receipt, require a matching live snapshot.
    if "verified_signature" in result:
        return result["verified_signature"] == signature
    status, live_signature = _adapter_status(adapter)
    return _matches_live(status, live_signature, signature, count, network=network)


# ===========================================================================
# File-protection manager + adapters
# ===========================================================================
class MockFileProtectAdapter:
    def __init__(self) -> None:
        self.applied = False
        self.applied_rules: list[dict[str, Any]] = []
        self.fail_error = ""
        self.fail_conflict = False
        self.apply_calls = 0
        self.clear_calls = 0

    def apply(self, rules: list[dict[str, Any]]) -> dict[str, Any]:
        self.apply_calls += 1
        if self.fail_error:
            return {"ok": False, "applied": False, "conflict": self.fail_conflict,
                    "error": self.fail_error}
        self.applied_rules = copy.deepcopy(rules)
        self.applied = bool(rules)
        return {"ok": True, "applied": True, "rule_count": len(rules),
                "permissions": sum(len(rule.get("processes", [])) for rule in rules)}

    def clear(self) -> dict[str, Any]:
        self.clear_calls += 1
        self.applied_rules = []
        self.applied = False
        return {"ok": True, "cleared": True}

    @property
    def _policy_signature(self) -> str:
        return _policy_signature(self.applied_rules)

    def status(self) -> dict[str, Any]:
        return {"available": True, "applied": self.applied,
                "rule_count": len(self.applied_rules), "backend": "mock"}

    def close(self) -> None:
        return None


class RealFileProtectAdapter:
    """Adapter for the existing DreamAVFilter protect port (single owner)."""

    def __init__(self, port: str | None = None) -> None:
        self._port = port
        self._client: Any | None = None
        self._expected: dict[str, int] = {}
        self._policy_signature = ""
        self._lock = threading.Lock()

    @staticmethod
    def _is_conflict(exc: Exception) -> bool:
        text = str(exc).lower()
        return any(token in text for token in ("busy", "0x800700aa", "正在使用", "占用"))

    @staticmethod
    def _matches_snapshot(raw: dict[str, Any], expected: dict[str, int]) -> bool:
        return bool(expected) and all(type(raw.get(key)) is int and raw[key] == value
                                      for key, value in expected.items())

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client
        from ..r0.filter_client import PROTECT_PORT, FilterClient
        client = FilterClient(self._port or PROTECT_PORT)
        client.open()
        self._client = client
        return client

    def apply(self, rules: list[dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            committed = False
            try:
                client = self._ensure_client()
                client.access_begin()
                for index, rule in enumerate(rules):
                    client.access_add_rule(rule["native_path"],
                                           directory=rule.get("kind") == "directory")
                    for proc in rule.get("processes", []):
                        bits = int(proc.get("permission_bits") or permission_bits(proc.get("permissions")))
                        client.access_add_process(index, proc["native_path"], permissions=bits)
                client.access_commit()
                committed = True
                self._expected = {}
                summary = client.access_status()
                expected = {"enabled": 1, "controller_connected": 1, "controller_pid": os.getpid(),
                            "rule_count": len(rules),
                            "process_count": sum(len(rule.get("processes", [])) for rule in rules)}
                generation = summary.get("generation")
                if (not rules or type(generation) is not int or not 0 <= generation <= 0xFFFFFFFF
                        or not self._matches_snapshot(summary, expected)):
                    return {"ok": False, "applied": False, "committed": True, "driver": summary,
                            "error": "DreamAVFilter did not confirm the committed policy"}
                self._policy_signature = _policy_signature(rules)
                self._expected = {**expected, "generation": generation}
                return {"ok": True, "applied": True, "rule_count": len(rules),
                        "verified_signature": self._policy_signature, "driver": summary}
            except Exception as exc:  # noqa: BLE001
                try:
                    if self._client is not None:
                        self._client.access_begin()
                except Exception:  # noqa: BLE001
                    pass
                return {"ok": False, "applied": False, "committed": committed,
                        "conflict": self._is_conflict(exc),
                        "error": f"{type(exc).__name__}: {exc}"}

    def clear(self) -> dict[str, Any]:
        with self._lock:
            try:
                client = self._ensure_client()
                client.access_clear()
                self._expected = {}
                return {"ok": True, "cleared": True}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "conflict": self._is_conflict(exc),
                        "error": f"{type(exc).__name__}: {exc}"}

    def status(self) -> dict[str, Any]:
        with self._lock:
            # Opening this exclusive port would claim ownership just to query status.
            if self._client is None:
                return {"available": False, "applied": False, "backend": "dreamav-filter",
                        "error": "DreamAVFilter protect port is not connected"}
            try:
                raw = self._client.access_status()
                return {"available": raw.get("controller_connected") == 1,
                        "applied": self._matches_snapshot(raw, self._expected),
                        "rule_count": raw.get("rule_count"),
                        "driver": raw, "backend": "dreamav-filter"}
            except Exception as exc:  # noqa: BLE001
                return {"available": False, "applied": False, "conflict": self._is_conflict(exc),
                        "backend": "dreamav-filter", "error": f"{type(exc).__name__}: {exc}"}

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                try:
                    self._client.close()
                except Exception:  # noqa: BLE001
                    pass
                self._client = None
                self._expected = {}


class FileProtectManager:
    def __init__(self, base_dir: str | os.PathLike[str], adapter: Any, *,
                 builtin_section: dict[str, Any] | None = None) -> None:
        self.base_dir = Path(base_dir)
        self.layers_dir = self.base_dir / "file_layers"
        self.runtime_path = self.base_dir / "file_applied.json"
        self.adapter = adapter
        self._lock = threading.RLock()
        section = builtin_section or {"enabled": False, "items": []}
        if not isinstance(section, dict) or not isinstance(section.get("enabled", False), bool):
            raise ValueError("builtin file_protect section must be an object with boolean enabled")
        self.builtin_enabled = bool(section.get("enabled", False))
        self.builtin_items = self._build_builtin_items(section.get("items") or [])

    def _build_builtin_items(self, rows: Any) -> list[dict[str, Any]]:
        if not isinstance(rows, list):
            raise ValueError("builtin file_protect.items must be a list")
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValueError(f"builtin file item #{index} must be an object")
            item = self._make_item(row, item_id=f"builtin:{index}", peer_id="builtin")
            key = os.path.normcase(item["native_path"])
            if key in seen:
                raise ValueError("builtin file_protect contains duplicate protected paths")
            seen.add(key)
            items.append(item)
        if len(items) > MAX_FILE_RULES_TOTAL:
            raise ValueError(f"builtin file_protect exceeds {MAX_FILE_RULES_TOTAL} items")
        return items

    def _make_item(self, row: dict[str, Any], *, item_id: str,
                   peer_id: str) -> dict[str, Any]:
        try:
            info = validate_protected_path(row.get("path"), row.get("kind"))
        except ValueError as exc:
            raise ValueError(f"invalid protected path: {exc}") from exc
        label = row.get("label", "")
        if not isinstance(label, str) or len(label) > 128:
            raise ValueError("label must be a string <=128 chars")
        raw_procs = row.get("processes") or []
        if not isinstance(raw_procs, list) or len(raw_procs) > MAX_FILE_GRANTS_PER_ITEM:
            raise ValueError(f"processes must be a list of <={MAX_FILE_GRANTS_PER_ITEM} items")
        processes: list[dict[str, Any]] = []
        seen_procs: set[str] = set()
        for proc in raw_procs:
            if not isinstance(proc, dict):
                raise ValueError("authorized process entry must be an object")
            try:
                pinfo = validate_process_path(proc.get("path"))
            except ValueError as exc:
                raise ValueError(f"invalid authorized process path: {exc}") from exc
            try:
                perms = normalize_permissions(proc.get("permissions", "read"))
            except p.ProtocolError as exc:
                raise ValueError(exc.message) from exc
            key = os.path.normcase(pinfo["native_path"])
            if key in seen_procs:
                raise ValueError(f"duplicate authorized process: {pinfo['path']}")
            seen_procs.add(key)
            processes.append({
                "path": pinfo["path"], "native_path": pinfo["native_path"],
                "permissions": perms, "permission_bits": permission_bits(perms),
            })
        return {
            "id": item_id, "path": info["path"], "native_path": info["native_path"],
            "kind": info["kind"], "label": label,
            "processes": processes, "owner": peer_id,
        }

    def _layer_path(self, peer_id: str) -> Path:
        return self.layers_dir / _safe_peer_filename(peer_id)

    def _load_layer(self, peer_id: str) -> dict[str, Any]:
        path = self._layer_path(peer_id)
        if not path.is_file():
            return {"schema": FILE_LAYER_SCHEMA, "peer_id": peer_id,
                    "enabled": True, "items": [], "updated": _utc_now()}
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise p.ProtocolError(p.ERR_CONFLICT,
                                  f"cannot read file-protection layer for peer: {exc}") from exc
        if (not isinstance(doc, dict) or doc.get("schema") != FILE_LAYER_SCHEMA
                or doc.get("peer_id") != peer_id or not isinstance(doc.get("items"), list)):
            raise p.ProtocolError(p.ERR_CONFLICT,
                                  "file-protection layer has an unsupported schema")
        doc.setdefault("enabled", True)
        return doc

    def _save_layer(self, peer_id: str, layer: dict[str, Any]) -> None:
        doc = {"schema": FILE_LAYER_SCHEMA, "peer_id": peer_id,
               "enabled": bool(layer.get("enabled", True)),
               "items": layer.get("items", []), "updated": _utc_now()}
        _atomic_write_json(self._layer_path(peer_id), doc)
        layer.update(doc)

    def _runtime(self) -> dict[str, Any]:
        if not self.runtime_path.is_file():
            return {"applied": False, "signature": "", "rule_count": 0}
        try:
            data = json.loads(self.runtime_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"applied": False}
        except (OSError, json.JSONDecodeError):
            return {"applied": False}

    def _save_runtime(self, applied: bool, signature: str, rule_count: int, *,
                      cleanup_pending: bool = False) -> None:
        _atomic_write_json(self.runtime_path, {
            "schema": "dreamav.partner.file_applied.v1", "applied": applied,
            "cleanup_pending": cleanup_pending,
            "signature": signature, "rule_count": rule_count, "updated": _utc_now()})

    def _all_peer_ids(self) -> list[str]:
        if not self.layers_dir.is_dir():
            return []
        ids = [path.stem for path in sorted(self.layers_dir.glob("*.json"))]
        return [pid for pid in ids if not pid.startswith(".")]

    def compile_effective(self) -> list[dict[str, Any]]:
        groups: dict[str, dict[str, Any]] = {}

        def add_item(item: dict[str, Any], owner: str) -> None:
            key = os.path.normcase(item["native_path"])
            group = groups.get(key)
            if group is None:
                group = {"path": item["path"], "native_path": item["native_path"],
                         "kind": item["kind"], "label": item.get("label", ""),
                         "owners": [], "procs": {}}
                groups[key] = group
            group["owners"].append(owner)
            if item["kind"] == "directory":
                group["kind"] = "directory"
            for proc in item.get("processes", []):
                pkey = os.path.normcase(proc["native_path"])
                existing = group["procs"].get(pkey)
                if existing is None:
                    existing = {"path": proc["path"], "native_path": proc["native_path"],
                                "permission_bits": 0, "permissions": []}
                    group["procs"][pkey] = existing
                existing["permission_bits"] |= int(
                    proc.get("permission_bits") or permission_bits(proc.get("permissions")))
        if self.builtin_enabled:
            for item in self.builtin_items:
                add_item(item, "builtin")
        for peer_id in self._all_peer_ids():
            layer = self._load_layer(peer_id)
            if not layer.get("enabled", False):
                continue
            for item in layer.get("items", []):
                if isinstance(item, dict) and item.get("native_path"):
                    add_item(item, peer_id)
        if len(groups) > MAX_FILE_RULES_TOTAL:
            raise p.ProtocolError(
                p.ERR_PAYLOAD_TOO_LARGE,
                f"effective file-protection rules exceed {MAX_FILE_RULES_TOTAL}",
                details={"max_file_rules": MAX_FILE_RULES_TOTAL})
        rules: list[dict[str, Any]] = []
        for key in sorted(groups):
            group = groups[key]
            processes = []
            for pkey in sorted(group["procs"]):
                proc = group["procs"][pkey]
                permissions = _permissions_from_bits(proc["permission_bits"])
                if not permissions:
                    continue
                processes.append({"path": proc["path"], "native_path": proc["native_path"],
                                  "permissions": permissions,
                                  "permission_bits": proc["permission_bits"]})
            rules.append({"path": group["path"], "native_path": group["native_path"],
                          "kind": group["kind"], "label": group["label"],
                          "processes": processes})
        return rules

    @staticmethod
    def _signature(rules: list[dict[str, Any]]) -> str:
        return _policy_signature(rules)

    def _apply_effective(self) -> dict[str, Any]:
        rules = self.compile_effective()
        signature = self._signature(rules)
        runtime = self._runtime()
        if not rules:
            if (runtime.get("applied") or runtime.get("cleanup_pending")) and hasattr(self.adapter, "clear"):
                result = self.adapter.clear()
                if result.get("ok"):
                    self._save_runtime(False, "", 0)
                    return {"ok": True, "applied": False, "cleared": True,
                            "rule_count": 0, "apply_error": ""}
                self._save_runtime(False, "", 0, cleanup_pending=True)
                return {"ok": False, "applied": False, "cleared": False, "rule_count": 0,
                        "apply_error": str(result.get("error") or "clear failed"),
                        "conflict": bool(result.get("conflict"))}
            return {"ok": True, "applied": False, "cleared": False, "rule_count": 0,
                    "apply_error": "", "skipped": "no effective file-protection rules"}
        result = self.adapter.apply(copy.deepcopy(rules))
        if _apply_confirmed(self.adapter, result, signature, len(rules)):
            self._save_runtime(True, signature, len(rules))
            return {"ok": True, "applied": True, "rule_count": len(rules),
                    "apply_error": "", "driver": result.get("driver", {}),
                    "signature": signature}
        if runtime.get("applied") or result.get("committed") is True:
            # An old success must not validate a failed retry of the same policy.
            # Keep the original cleanup obligation, not an enforcement claim.
            self._save_runtime(False, "", 0, cleanup_pending=True)
        return {"ok": False, "applied": False, "rule_count": len(rules),
                "apply_error": str(result.get("error") or "adapter rejected policy"),
                "conflict": bool(result.get("conflict")), "signature": signature}

    def _peer_item(self, layer: dict[str, Any], item_id: str) -> tuple[int, dict[str, Any]]:
        if item_id.startswith("builtin:"):
            raise p.ProtocolError(p.ERR_FORBIDDEN,
                                  "built-in file-protection items are immutable")
        for index, item in enumerate(layer.get("items", [])):
            if isinstance(item, dict) and item.get("id") == item_id:
                return index, item
        raise p.ProtocolError(p.ERR_NOT_FOUND, f"file-protection item not found: {item_id}",
                              details={"item_id": item_id})

    def add_path(self, peer_id: str, path: Any, kind: Any = None, label: Any = "") -> dict[str, Any]:
        with self._lock:
            layer = self._load_layer(peer_id)
            if len(layer.get("items", [])) >= MAX_FILE_ITEMS_PER_PEER:
                raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                      f"file-protection item quota exceeded ({MAX_FILE_ITEMS_PER_PEER})")
            if not isinstance(label, str) or len(label) > 128:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "label must be a string <=128 chars")
            try:
                info = validate_protected_path(path, kind)
            except ValueError as exc:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
            key = os.path.normcase(info["native_path"])
            for builtin in self.builtin_items:
                if os.path.normcase(builtin["native_path"]) == key:
                    raise p.ProtocolError(
                        p.ERR_CONFLICT,
                        "path is already protected by the immutable builtin layer",
                        details={"reason": "builtin_path_conflict"})
            for existing in layer.get("items", []):
                if isinstance(existing, dict) and os.path.normcase(
                        str(existing.get("native_path") or "")) == key:
                    raise p.ProtocolError(p.ERR_CONFLICT,
                                          "path is already protected in this peer layer",
                                          details={"item_id": existing.get("id")})
            item = self._make_item({"path": info["path"], "kind": info["kind"], "label": label},
                                   item_id=f"fp-{uuid.uuid4().hex[:12]}", peer_id=peer_id)
            layer.setdefault("items", []).append(item)
            self._save_layer(peer_id, layer)
            apply = self._apply_effective()
            return {"item": copy.deepcopy(item), "apply": apply}

    def remove_path(self, peer_id: str, item_id: Any) -> dict[str, Any]:
        if not isinstance(item_id, str) or not item_id:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "item_id must be a non-empty string")
        with self._lock:
            layer = self._load_layer(peer_id)
            index, item = self._peer_item(layer, item_id)
            del layer["items"][index]
            self._save_layer(peer_id, layer)
            apply = self._apply_effective()
            return {"deleted": True, "item_id": item_id, "item": copy.deepcopy(item),
                    "apply": apply}

    def grant(self, peer_id: str, item_id: Any, process_path: Any,
              permissions: Any) -> dict[str, Any]:
        if not isinstance(item_id, str) or not item_id:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "item_id must be a non-empty string")
        perms = normalize_permissions(permissions)
        with self._lock:
            layer = self._load_layer(peer_id)
            _idx, item = self._peer_item(layer, item_id)
            try:
                pinfo = validate_process_path(process_path)
            except ValueError as exc:
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc)) from exc
            procs = item.setdefault("processes", [])
            if len(procs) >= MAX_FILE_GRANTS_PER_ITEM and not any(
                    os.path.normcase(p["native_path"]) == os.path.normcase(pinfo["native_path"])
                    for p in procs):
                raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                      f"authorized process limit exceeded ({MAX_FILE_GRANTS_PER_ITEM})")
            entry = {"path": pinfo["path"], "native_path": pinfo["native_path"],
                     "permissions": perms, "permission_bits": permission_bits(perms)}
            replaced = False
            for index, proc in enumerate(procs):
                if os.path.normcase(proc["native_path"]) == os.path.normcase(pinfo["native_path"]):
                    procs[index] = entry
                    replaced = True
                    break
            if not replaced:
                procs.append(entry)
            self._save_layer(peer_id, layer)
            apply = self._apply_effective()
            return {"item_id": item_id, "process": copy.deepcopy(entry),
                    "updated": replaced, "apply": apply}

    def revoke(self, peer_id: str, item_id: Any, process_path: Any) -> dict[str, Any]:
        if not isinstance(item_id, str) or not item_id:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "item_id must be a non-empty string")
        if not isinstance(process_path, str) or not process_path:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "process_path must be a non-empty string")
        target = os.path.normcase(os.path.normpath(os.path.abspath(process_path)))
        with self._lock:
            layer = self._load_layer(peer_id)
            _idx, item = self._peer_item(layer, item_id)
            procs = item.get("processes", [])
            remaining = [proc for proc in procs
                         if os.path.normcase(str(proc.get("path") or "")) != target
                         and os.path.normcase(str(proc.get("native_path") or "")) != target]
            if len(remaining) == len(procs):
                raise p.ProtocolError(p.ERR_NOT_FOUND,
                                      "authorized process is not present on this item")
            item["processes"] = remaining
            self._save_layer(peer_id, layer)
            apply = self._apply_effective()
            return {"item_id": item_id, "revoked": True, "removed": len(procs) - len(remaining),
                    "apply": apply}

    def set_enabled(self, peer_id: str, enabled: Any) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "enabled must be a boolean")
        with self._lock:
            layer = self._load_layer(peer_id)
            layer["enabled"] = enabled
            self._save_layer(peer_id, layer)
            apply = self._apply_effective()
            return {"enabled": enabled, "apply": apply}

    def reapply(self) -> dict[str, Any]:
        with self._lock:
            return self._apply_effective()

    def status(self, peer_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                layer = self._load_layer(peer_id)
                layer_error = ""
            except p.ProtocolError as exc:
                layer = {"enabled": False, "items": []}
                layer_error = exc.message
            effective_error = ""
            rules: list[dict[str, Any]] = []
            try:
                rules = self.compile_effective()
            except p.ProtocolError as exc:
                effective_error = exc.message
            effective_count = len(rules)
            runtime = self._runtime()
            adapter_status, live_signature = _adapter_status(self.adapter)
            applied = (effective_count > 0 and not layer_error and not effective_error
                       and runtime.get("applied") is True and not runtime.get("cleanup_pending")
                       and type(runtime.get("rule_count")) is int and runtime["rule_count"] == effective_count
                       and runtime.get("signature") == self._signature(rules)
                       and _matches_live(adapter_status, live_signature, runtime["signature"], effective_count))
            adapter_status["applied"] = applied
            builtin_public = [{
                "id": item["id"], "path": item["path"], "kind": item["kind"],
                "label": item.get("label", ""), "immutable": True,
                "processes": copy.deepcopy(item.get("processes", [])),
            } for item in self.builtin_items]
            return {
                "peer_id": peer_id,
                "builtin": {"enabled": self.builtin_enabled, "items": builtin_public},
                "peer_layer": {"enabled": bool(layer.get("enabled", False)),
                               "items": copy.deepcopy(layer.get("items", [])),
                               "error": layer_error},
                "effective_rule_count": effective_count,
                "effective_error": effective_error,
                "applied": applied,
                "applied_rule_count": effective_count if applied else 0,
                "adapter": adapter_status,
                "limits": {"max_items_per_peer": MAX_FILE_ITEMS_PER_PEER,
                           "max_rules_total": MAX_FILE_RULES_TOTAL,
                           "max_grants_per_item": MAX_FILE_GRANTS_PER_ITEM},
            }

    def close(self) -> None:
        if hasattr(self.adapter, "close"):
            self.adapter.close()


# ===========================================================================
# Network-control manager + adapters
# ===========================================================================
class NetworkConflictError(ValueError):
    pass


class MockNetworkAdapter:
    def __init__(self) -> None:
        self.applied = False
        self.applied_rule_count = 0
        self.applied_policy: dict[str, Any] | None = None
        self.fail_error = ""
        self.fail_conflict = False
        self.apply_calls = 0
        self.disable_calls = 0

    def apply(self, policy: dict[str, Any]) -> dict[str, Any]:
        self.apply_calls += 1
        if self.fail_error:
            return {"ok": False, "applied": False, "conflict": self.fail_conflict,
                    "error": self.fail_error}
        plan = self.preview(policy)
        if not plan.get("ok"):
            return {**plan, "applied": False, "wfp_enforced": False}
        self.applied_policy = copy.deepcopy(policy)
        self.applied_rule_count = plan["rule_count"]
        self.applied = True
        return {"ok": True, "applied": True, "wfp_enforced": True, "rule_count": self.applied_rule_count,
                "warnings": plan.get("warnings", [])}

    def disable(self) -> dict[str, Any]:
        self.disable_calls += 1
        self.applied = False
        self.applied_rule_count = 0
        self.applied_policy = None
        return {"ok": True, "active": False}

    def preview(self, policy: dict[str, Any]) -> dict[str, Any]:
        from ..network_control import build_plan
        try:
            plan = build_plan(policy)
            return {"ok": True, "rule_count": len(plan.get("rules") or []),
                    "default_deny": list(plan.get("default_deny") or []),
                    "warnings": list(plan.get("warnings") or [])}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "rule_count": 0, "warnings": [], "error": str(exc)}

    def status(self) -> dict[str, Any]:
        return {"available": True, "applied": self.applied, "backend": "mock",
                "rule_count": self.applied_rule_count,
                "policy_signature": _policy_signature(self.applied_policy), "wfp_enforced": self.applied}

    def close(self) -> None:
        return None


class RealNetworkAdapter:
    """Adapter for the existing DreamAVWfp-backed ``NetworkControl``."""

    def __init__(self, state_path: str | os.PathLike[str]) -> None:
        self.state_path = Path(state_path)
        self._lock = threading.Lock()

    def _external_active(self) -> bool:
        from ..config import DATA_DIR
        default_path = Path(DATA_DIR) / "security" / "network_policy.json"
        if os.path.normcase(str(default_path)) == os.path.normcase(str(self.state_path)):
            return False
        if not default_path.is_file():
            return False
        try:
            doc = json.loads(default_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        return bool(isinstance(doc, dict) and doc.get("active") and doc.get("backend") != "disabled")

    @staticmethod
    def _enforced(state: dict[str, Any]) -> bool:
        # NetworkControl verifies the owned WFP rows against its saved fingerprint
        # and count. An active configuration alone is not evidence of enforcement.
        wfp = state.get("wfp") or {}
        count = state.get("rule_count")
        return (state.get("ok") is True and state.get("active") is True
                and type(count) is int and count >= 0
                and type(wfp.get("expected_rule_count")) is int and count == wfp["expected_rule_count"]
                and type(wfp.get("owned_rule_count")) is int and count == wfp["owned_rule_count"]
                and wfp.get("available") is True and state.get("wfp_enforced") is True
                and not state.get("degraded") and not state.get("conflict") and not state.get("error"))

    def apply(self, policy: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._external_active():
                return {"ok": False, "applied": False, "conflict": True,
                        "error": "DreamAV main network control is active; loader refuses to "
                                 "overwrite its WFP policy"}
            try:
                from ..network_control import NetworkControl
                control = NetworkControl(state_path=self.state_path)
                result = control.apply(policy)
                enforced = self._enforced(result) and result.get("policy") == policy
                return {"ok": enforced, "applied": enforced, "committed": result.get("active") is True,
                        "rule_count": result.get("rule_count"),
                        "verified_signature": _policy_signature(policy) if enforced else "",
                        "warnings": list(result.get("warnings") or []),
                        "error": str(result.get("error") or ("" if enforced else "WFP policy not confirmed")),
                        "wfp_enforced": enforced}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "applied": False,
                        "error": f"{type(exc).__name__}: {exc}"}

    def disable(self) -> dict[str, Any]:
        with self._lock:
            if self._external_active():
                return {"ok": False, "conflict": True,
                        "error": "DreamAV main network control is active; loader refuses to "
                                 "clear shared WFP rules"}
            try:
                from ..network_control import NetworkControl
                if not self.state_path.is_file():
                    return {"ok": True, "active": False, "skipped": True}
                control = NetworkControl(state_path=self.state_path)
                result = control.disable(reason="partner loader effective policy empty")
                return {"ok": bool(result.get("ok")), "active": False,
                        "error": str(result.get("error") or "")}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def preview(self, policy: dict[str, Any]) -> dict[str, Any]:
        try:
            from ..network_control import build_plan
            plan = build_plan(policy)
            return {"ok": True, "rule_count": len(plan.get("rules") or []),
                    "default_deny": list(plan.get("default_deny") or []),
                    "warnings": list(plan.get("warnings") or [])}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "rule_count": 0, "warnings": [], "error": str(exc)}

    def status(self) -> dict[str, Any]:
        try:
            if self._external_active():
                return {"available": True, "applied": False, "conflict": True,
                        "external_active": True, "backend": "dreamav-wfp"}
            if not self.state_path.is_file():
                return {"available": True, "applied": False, "backend": "dreamav-wfp"}
            from ..network_control import NetworkControl
            st = NetworkControl(state_path=self.state_path).status()
            enforced = self._enforced(st)
            return {"available": st.get("wfp", {}).get("available") is True,
                    "applied": enforced, "wfp_enforced": enforced,
                    "policy_signature": _policy_signature(st.get("policy")),
                    "rule_count": st.get("rule_count"),
                    "warnings": list(st.get("warnings") or []),
                    "backend": "dreamav-wfp"}
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "applied": False, "backend": "dreamav-wfp",
                    "error": f"{type(exc).__name__}: {exc}"}

    def close(self) -> None:
        return None


def _network_validate(policy: Any) -> dict[str, Any]:
    from ..network_control import NetworkControlError, validate_policy
    try:
        return validate_policy(policy)
    except NetworkControlError as exc:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"invalid network policy: {exc}") from exc


class NetworkPolicyManager:
    def __init__(self, base_dir: str | os.PathLike[str], adapter: Any, *,
                 builtin_section: dict[str, Any] | None = None) -> None:
        self.base_dir = Path(base_dir)
        self.layers_dir = self.base_dir / "network_layers"
        self.runtime_path = self.base_dir / "network_applied.json"
        self.adapter = adapter
        self._lock = threading.RLock()
        section = builtin_section or {"enabled": False, "policy": None}
        if not isinstance(section, dict) or not isinstance(section.get("enabled", False), bool):
            raise ValueError("builtin network section must be an object with boolean enabled")
        self.builtin_enabled = bool(section.get("enabled", False))
        raw_policy = section.get("policy")
        self.builtin_policy = _network_validate(raw_policy) if raw_policy is not None \
            else _network_validate(None)
        if self.builtin_enabled and raw_policy is None:
            raise ValueError("builtin network is enabled but policy is missing")

    def _layer_path(self, peer_id: str) -> Path:
        return self.layers_dir / _safe_peer_filename(peer_id)

    def _default_layer(self, peer_id: str) -> dict[str, Any]:
        return {"schema": NETWORK_LAYER_SCHEMA, "peer_id": peer_id, "enabled": False,
                "policy": _network_validate(None), "updated": _utc_now(), "configured": False}

    def _load_layer(self, peer_id: str) -> dict[str, Any]:
        path = self._layer_path(peer_id)
        if not path.is_file():
            return self._default_layer(peer_id)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise p.ProtocolError(p.ERR_CONFLICT,
                                  f"cannot read network layer for peer: {exc}") from exc
        if (not isinstance(doc, dict) or doc.get("schema") != NETWORK_LAYER_SCHEMA
                or doc.get("peer_id") != peer_id):
            raise p.ProtocolError(p.ERR_CONFLICT,
                                  "network layer has an unsupported schema")
        doc["policy"] = _network_validate(doc.get("policy"))
        doc["enabled"] = bool(doc.get("enabled", False))
        doc["configured"] = True
        return doc

    def _save_layer(self, peer_id: str, layer: dict[str, Any]) -> None:
        doc = {"schema": NETWORK_LAYER_SCHEMA, "peer_id": peer_id,
               "enabled": bool(layer.get("enabled", False)),
               "policy": _network_validate(layer.get("policy")), "updated": _utc_now()}
        _atomic_write_json(self._layer_path(peer_id), doc)
        layer.update(doc)
        layer["configured"] = True

    def _runtime(self) -> dict[str, Any]:
        if not self.runtime_path.is_file():
            return {"applied": False, "signature": ""}
        try:
            data = json.loads(self.runtime_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"applied": False}
        except (OSError, json.JSONDecodeError):
            return {"applied": False}

    def _save_runtime(self, applied: bool, signature: str, active: bool, *,
                      cleanup_pending: bool = False, rule_count: int = 0) -> None:
        _atomic_write_json(self.runtime_path, {
            "schema": "dreamav.partner.network_applied.v1", "applied": applied,
            "cleanup_pending": cleanup_pending, "rule_count": rule_count,
            "signature": signature, "active": active, "updated": _utc_now()})

    def _all_peer_ids(self) -> list[str]:
        if not self.layers_dir.is_dir():
            return []
        return [path.stem for path in sorted(self.layers_dir.glob("*.json"))
                if not path.stem.startswith(".")]

    def _merge_layers(self, override_peer: str | None = None,
                      override_layer: dict[str, Any] | None = None) -> dict[str, Any]:
        layers: list[tuple[str, dict[str, Any]]] = []
        if self.builtin_enabled:
            layers.append(("builtin", self.builtin_policy))
        peer_ids = self._all_peer_ids()
        if override_peer and override_peer not in peer_ids:
            peer_ids.append(override_peer)
        for peer_id in sorted(set(peer_ids)):
            if peer_id == override_peer and override_layer is not None:
                layer = override_layer
            else:
                layer = self._load_layer(peer_id)
            if layer.get("enabled"):
                layers.append((peer_id, layer["policy"]))
        if not layers:
            return {"active": False, "mode": "normal", "policy": None,
                    "layer_count": 0, "conflicts": []}
        non_normal = sorted({policy["mode"] for _owner, policy in layers
                             if policy["mode"] != "normal"})
        if len(non_normal) > 1:
            raise NetworkConflictError(
                "conflicting non-normal network modes across enabled layers: "
                + ", ".join(non_normal))
        mode = non_normal[0] if non_normal else "normal"
        base = _network_validate(None)
        base["mode"] = mode
        base["name"] = "DreamAV Partner Loader merged policy"
        base["allow_dns"] = all(bool(policy.get("allow_dns", True)) for _o, policy in layers)
        base["allow_dhcp"] = all(bool(policy.get("allow_dhcp", True)) for _o, policy in layers)
        for field in ("allow_programs", "block_programs", "allow_addresses",
                      "block_addresses", "allow_ports", "block_ports"):
            merged: list[str] = []
            for _owner, policy in layers:
                for item in policy.get(field) or []:
                    if item not in merged:
                        merged.append(item)
            base[field] = merged
        conflicts: list[dict[str, Any]] = []
        for allow_field, block_field, kind in (
            ("allow_programs", "block_programs", "program"),
            ("allow_addresses", "block_addresses", "address"),
            ("allow_ports", "block_ports", "port"),
        ):
            blocked = set(base[block_field])
            kept: list[str] = []
            for item in base[allow_field]:
                if item in blocked:
                    conflicts.append({"type": kind, "value": item,
                                      "resolution": "block_wins"})
                else:
                    kept.append(item)
            base[allow_field] = kept
        try:
            policy = _network_validate(base)
        except p.ProtocolError as exc:
            raise NetworkConflictError(
                f"merged network policy is inconsistent: {exc.message}") from exc
        return {"active": True, "mode": mode, "policy": policy,
                "layer_count": len(layers), "conflicts": conflicts}

    @staticmethod
    def _signature(merged: dict[str, Any]) -> str:
        return _policy_signature(merged)

    def _visible_conflicts(self, conflicts: list[dict[str, Any]], peer_layer: dict[str, Any],
                           include_builtin: bool = True) -> list[dict[str, Any]]:
        values: set[str] = set()
        layers = [peer_layer.get("policy") or {}]
        if include_builtin and self.builtin_enabled:
            layers.append(self.builtin_policy)
        for policy in layers:
            for field in ("allow_programs", "block_programs", "allow_addresses",
                          "block_addresses", "allow_ports", "block_ports"):
                values.update(str(item) for item in policy.get(field) or [])
        return [item for item in conflicts if str(item.get("value")) in values]

    def _summary(self, merged: dict[str, Any], peer_layer: dict[str, Any]) -> dict[str, Any]:
        return {
            "active": bool(merged.get("active")),
            "mode": merged.get("mode"),
            "layer_count": int(merged.get("layer_count", 0)),
            "conflicts": self._visible_conflicts(merged.get("conflicts") or [], peer_layer),
            "devices": {
                "allow_dns": (merged.get("policy") or {}).get("allow_dns"),
                "allow_dhcp": (merged.get("policy") or {}).get("allow_dhcp"),
            } if merged.get("active") else {},
        }

    def _apply_effective(self, peer_layer: dict[str, Any]) -> dict[str, Any]:
        try:
            merged = self._merge_layers()
        except NetworkConflictError as exc:
            return {"ok": False, "applied": False, "conflict": True,
                    "apply_error": str(exc), "effective": None}
        runtime = self._runtime()
        if not merged.get("active"):
            if (runtime.get("applied") or runtime.get("cleanup_pending")) and hasattr(self.adapter, "disable"):
                result = self.adapter.disable()
                if result.get("ok"):
                    self._save_runtime(False, "", False)
                    return {"ok": True, "applied": False, "active": False,
                            "disabled": True, "apply_error": "", "effective": None}
                self._save_runtime(False, "", False, cleanup_pending=True)
                return {"ok": False, "applied": False, "conflict": bool(result.get("conflict")),
                        "apply_error": str(result.get("error") or "disable failed"),
                        "effective": None}
            return {"ok": True, "applied": False, "active": False, "skipped": "no enabled layers",
                    "apply_error": "", "effective": None}
        signature = self._signature(merged)
        result = self.adapter.apply(copy.deepcopy(merged["policy"]))
        count = result.get("rule_count")
        if _apply_confirmed(self.adapter, result, _policy_signature(merged["policy"]), count, network=True):
            self._save_runtime(True, signature, True, rule_count=count)
            return {"ok": True, "applied": True, "active": True,
                    "rule_count": count,
                    "apply_error": "", "warnings": result.get("warnings") or [],
                    "signature": signature, "effective": self._summary(merged, peer_layer)}
        if runtime.get("applied") or result.get("committed") is True:
            self._save_runtime(False, "", True, cleanup_pending=True)
        return {"ok": False, "applied": False, "active": True,
                "conflict": bool(result.get("conflict")),
                "apply_error": str(result.get("error") or "adapter rejected policy"),
                "warnings": result.get("warnings") or [],
                "effective": self._summary(merged, peer_layer)}

    def set_policy(self, peer_id: str, policy: Any, enabled: Any = True) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "enabled must be a boolean")
        normalized = _network_validate(policy)
        candidate = {"schema": NETWORK_LAYER_SCHEMA, "peer_id": peer_id,
                     "enabled": enabled, "policy": normalized, "updated": _utc_now(),
                     "configured": True}
        with self._lock:
            try:
                self._merge_layers(override_peer=peer_id, override_layer=candidate)
            except NetworkConflictError as exc:
                raise p.ProtocolError(p.ERR_CONFLICT, str(exc),
                                      details={"reason": "network_mode_conflict"}) from exc
            self._save_layer(peer_id, candidate)
            apply = self._apply_effective(candidate)
            layer = self._load_layer(peer_id)
            return {"layer": copy.deepcopy(layer), "apply": apply}

    def set_enabled(self, peer_id: str, enabled: Any) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "enabled must be a boolean")
        with self._lock:
            candidate = self._load_layer(peer_id)
            candidate["enabled"] = enabled
            try:
                self._merge_layers(override_peer=peer_id, override_layer=candidate)
            except NetworkConflictError as exc:
                raise p.ProtocolError(p.ERR_CONFLICT, str(exc),
                                      details={"reason": "network_mode_conflict"}) from exc
            self._save_layer(peer_id, candidate)
            apply = self._apply_effective(candidate)
            return {"enabled": enabled, "apply": apply}

    def clear_policy(self, peer_id: str) -> dict[str, Any]:
        with self._lock:
            path = self._layer_path(peer_id)
            existed = path.is_file()
            if existed:
                path.unlink()
            apply = self._apply_effective(self._default_layer(peer_id))
            return {"cleared": existed, "apply": apply}

    def preview(self, peer_id: str, policy: Any = None) -> dict[str, Any]:
        with self._lock:
            if policy is not None:
                normalized = _network_validate(policy)
                candidate = {"enabled": True, "policy": normalized}
            else:
                candidate = self._load_layer(peer_id)
                candidate["policy"] = _network_validate(candidate.get("policy"))
            try:
                merged = self._merge_layers(override_peer=peer_id,
                                            override_layer=candidate)
            except NetworkConflictError as exc:
                raise p.ProtocolError(p.ERR_CONFLICT, str(exc),
                                      details={"reason": "network_mode_conflict"}) from exc
            if not merged.get("active"):
                return {"active": False, "plan": {"ok": True, "rule_count": 0, "warnings": []},
                        "effective": self._summary(merged, candidate)}
            plan = self.adapter.preview(merged["policy"]) if hasattr(self.adapter, "preview") \
                else {"ok": False, "error": "preview unavailable"}
            return {"active": True, "plan": plan,
                    "effective": self._summary(merged, candidate)}

    def reapply(self) -> dict[str, Any]:
        with self._lock:
            return self._apply_effective(self._default_layer("__system__"))

    def status(self, peer_id: str) -> dict[str, Any]:
        with self._lock:
            try:
                layer = self._load_layer(peer_id)
                layer_error = ""
            except p.ProtocolError as exc:
                layer = self._default_layer(peer_id)
                layer_error = exc.message
            merged: dict[str, Any] | None = None
            conflict = ""
            try:
                merged = self._merge_layers()
            except (NetworkConflictError, p.ProtocolError) as exc:
                conflict = str(exc)
            runtime = self._runtime()
            adapter_status, live_signature = _adapter_status(self.adapter)
            applied = (merged is not None and merged.get("active") is True and not layer_error
                        and runtime.get("applied") is True and runtime.get("active") is True
                        and not runtime.get("cleanup_pending") and runtime.get("signature") == self._signature(merged)
                        and _matches_live(adapter_status, live_signature, _policy_signature(merged["policy"]),
                                          runtime.get("rule_count"), network=True))
            adapter_status["applied"] = applied
            builtin_public = None
            if self.builtin_enabled:
                builtin_public = {"enabled": True, "policy": copy.deepcopy(self.builtin_policy)}
            else:
                builtin_public = {"enabled": False, "policy": None}
            return {
                "peer_id": peer_id,
                "builtin": builtin_public,
                "peer_layer": {
                    "configured": bool(layer.get("configured", False)),
                    "enabled": bool(layer.get("enabled", False)),
                    "policy": copy.deepcopy(layer.get("policy")),
                    "error": layer_error,
                },
                "effective": self._summary(merged, layer) if merged is not None else None,
                "effective_error": conflict,
                "applied": applied,
                "adapter": adapter_status,
                "limits": {"max_programs": 128, "max_addresses": 128, "max_ports": 128},
            }

    def close(self) -> None:
        if hasattr(self.adapter, "close"):
            self.adapter.close()


__all__ = [
    "ACCESS_PERM_BITS",
    "BUILTIN_POLICY_SCHEMA",
    "FILE_LAYER_SCHEMA",
    "NETWORK_LAYER_SCHEMA",
    "FileProtectManager",
    "MockFileProtectAdapter",
    "MockNetworkAdapter",
    "NetworkConflictError",
    "NetworkPolicyManager",
    "RealFileProtectAdapter",
    "RealNetworkAdapter",
    "default_builtin_policy",
    "load_builtin_policy",
    "normalize_permissions",
    "permission_bits",
    "validate_process_path",
    "validate_protected_path",
]
