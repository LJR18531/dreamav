"""Peer registry and authentication rate-limit helpers for the Partner Loader."""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..ipc import protocol as p

DEFAULT_PEERS_PATH = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "DreamAV" / "peers" / "peers.json"
DEFAULT_RULES_DIR = DEFAULT_PEERS_PATH.parent / "rules"
DEFAULT_LOG_DIR = DEFAULT_PEERS_PATH.parent / "logs"

# Conservative defaults when peers.json omits "permissions".  Writing rules,
# requesting active responses and reading raw scan/telemetry are opt-in.
DEFAULT_PERMISSIONS = (
    "system.read", "events.read", "events.publish", "rules.read", "rules.simulate",
)

MAX_AUTH_FAILURES = 5
AUTH_LOCKOUT_SECONDS = 60.0


@dataclass(frozen=True)
class Peer:
    peer_id: str
    name: str
    secret: bytes
    enabled: bool = True
    permissions: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_PERMISSIONS))
    binary_sha256: tuple[str, ...] = ()
    max_rules: int = 256
    notes: str = ""

    def has(self, permission: str) -> bool:
        return permission in self.permissions

    def public_dict(self) -> dict[str, Any]:
        return {
            "peer_id": self.peer_id,
            "name": self.name,
            "enabled": self.enabled,
            "permissions": sorted(self.permissions),
            "binary_sha256": list(self.binary_sha256),
            "max_rules": self.max_rules,
        }


class PeerRegistry:
    """Load ``peers.json`` and resolve authenticated peers.

    The file is reloaded automatically when its mtime changes, so an operator
    can revoke a peer or rotate a secret without restarting the pipe listener.
    """

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path or DEFAULT_PEERS_PATH)
        self._lock = threading.RLock()
        self._peers: dict[str, Peer] = {}
        self._mtime_ns: int | None = None
        self.reload(force=True)

    def reload(self, *, force: bool = False) -> None:
        with self._lock:
            try:
                stat = self.path.stat()
            except FileNotFoundError:
                if self._mtime_ns is not None or force:
                    self._peers = {}
                    self._mtime_ns = None
                return
            if not force and self._mtime_ns == stat.st_mtime_ns:
                return
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("schema") != "dreamav.peers.v1":
                raise ValueError("peers.json must use schema dreamav.peers.v1")
            rows = raw.get("peers")
            if not isinstance(rows, list):
                raise ValueError("peers.json peers must be a list")
            peers: dict[str, Peer] = {}
            for index, row in enumerate(rows):
                peer = _parse_peer(row, index)
                if peer.peer_id in peers:
                    raise ValueError(f"duplicate peer_id: {peer.peer_id}")
                peers[peer.peer_id] = peer
            self._peers = peers
            self._mtime_ns = stat.st_mtime_ns

    def get(self, peer_id: str) -> Peer | None:
        with self._lock:
            try:
                self.reload()
            except (OSError, ValueError, json.JSONDecodeError):
                # Keep the last known-good registry on a transient/broken edit.
                pass
            return self._peers.get(str(peer_id))

    def all(self) -> list[Peer]:
        with self._lock:
            return list(self._peers.values())

    def secrets(self) -> dict[str, bytes]:
        with self._lock:
            return {peer_id: peer.secret for peer_id, peer in self._peers.items()}


def _parse_peer(row: Any, index: int) -> Peer:
    if not isinstance(row, dict):
        raise ValueError(f"peers[{index}] must be an object")
    peer_id = row.get("peer_id")
    if not isinstance(peer_id, str) or not _valid_peer_id(peer_id):
        raise ValueError(f"peers[{index}].peer_id must match [A-Za-z0-9._:-]{{1,80}}")
    secret_hex = row.get("secret_hex")
    if not isinstance(secret_hex, str) or not secret_hex.strip():
        raise ValueError(f"peers[{index}] ({peer_id}) missing secret_hex")
    try:
        secret = bytes.fromhex(secret_hex.strip())
    except ValueError as exc:
        raise ValueError(f"peers[{index}] ({peer_id}) secret_hex is not valid hex") from exc
    if len(secret) < 16:
        raise ValueError(f"peers[{index}] ({peer_id}) secret must be at least 16 bytes")
    enabled = row.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError(f"peers[{index}] ({peer_id}) enabled must be boolean")
    raw_permissions = row.get("permissions", list(DEFAULT_PERMISSIONS))
    if not isinstance(raw_permissions, list) or not all(isinstance(item, str) for item in raw_permissions):
        raise ValueError(f"peers[{index}] ({peer_id}) permissions must be a string list")
    unknown = sorted(set(raw_permissions) - set(p.PERMISSIONS))
    if unknown:
        raise ValueError(f"peers[{index}] ({peer_id}) unknown permissions: {', '.join(unknown)}")
    hashes = row.get("binary_sha256", [])
    if isinstance(hashes, str):
        hashes = [hashes]
    if not isinstance(hashes, list) or not all(isinstance(item, str) for item in hashes):
        raise ValueError(f"peers[{index}] ({peer_id}) binary_sha256 must be a string list")
    clean_hashes: list[str] = []
    for item in hashes:
        value = item.strip().lower()
        if value:
            if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
                raise ValueError(f"peers[{index}] ({peer_id}) binary_sha256 must be 64 hex chars")
            clean_hashes.append(value)
    max_rules = row.get("max_rules", 256)
    if isinstance(max_rules, bool) or not isinstance(max_rules, int) or not 1 <= max_rules <= 4096:
        raise ValueError(f"peers[{index}] ({peer_id}) max_rules must be 1..4096")
    name = row.get("name", peer_id)
    notes = row.get("notes", "")
    if not isinstance(name, str) or not isinstance(notes, str):
        raise ValueError(f"peers[{index}] ({peer_id}) name/notes must be strings")
    return Peer(peer_id=peer_id, name=name[:128], secret=secret, enabled=enabled,
                permissions=frozenset(raw_permissions), binary_sha256=tuple(clean_hashes),
                max_rules=max_rules, notes=notes[:512])


def _valid_peer_id(peer_id: str) -> bool:
    if len(peer_id) > 80:
        return False
    return all(ch.isalnum() or ch in "._:-" for ch in peer_id)


class AuthLimiter:
    """In-memory per-peer lockout after repeated authentication failures."""

    def __init__(self, max_failures: int = MAX_AUTH_FAILURES,
                 lockout_seconds: float = AUTH_LOCKOUT_SECONDS,
                 clock=time.monotonic) -> None:
        self.max_failures = int(max_failures)
        self.lockout_seconds = float(lockout_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    def locked(self, peer_id: str) -> bool:
        now = self._clock()
        with self._lock:
            until = self._locked_until.get(peer_id, 0.0)
            if until > now:
                return True
            if until:
                self._locked_until.pop(peer_id, None)
                self._failures.pop(peer_id, None)
            return False

    def failure(self, peer_id: str) -> None:
        now = self._clock()
        with self._lock:
            count = self._failures.get(peer_id, 0) + 1
            self._failures[peer_id] = count
            if count >= self.max_failures:
                self._locked_until[peer_id] = now + self.lockout_seconds
                self._failures[peer_id] = 0

    def success(self, peer_id: str) -> None:
        with self._lock:
            self._failures.pop(peer_id, None)
            self._locked_until.pop(peer_id, None)