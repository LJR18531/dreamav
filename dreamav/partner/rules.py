"""Per-peer persistent rule store for the Partner Loader.

Each partner owns an isolated JSON file.  A peer can only read or modify its
own rules through the loader; rule IDs are therefore namespaced by the
authenticated peer identity without forcing a global naming convention.
"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from ..ipc import protocol as p
from .engine import rule_priority, validate_rule_for_loader


class RuleStoreError(ValueError):
    pass


class RuleStore:
    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.directory = Path(directory)
        self._lock = threading.RLock()
        # peer_id -> (mtime_ns, size, validated immutable tuple).  Event
        # evaluation runs against enabled_rules() on every driver event, so
        # avoiding a JSON parse + schema validation per event is important.
        self._cache: dict[str, tuple[int, int, tuple[dict[str, Any], ...],
                                    tuple[dict[str, Any], ...]]] = {}
        # peer_id -> (mtime_ns, size, {event_name: (rule, ...)}) hot index so
        # each event only visits rules registered for that event name.
        self._event_cache: dict[str, tuple[int, int, dict[str, tuple[dict[str, Any], ...]]]] = {}

    def _path(self, peer_id: str) -> Path:
        if not peer_id or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
                              for ch in peer_id) or len(peer_id) > 80:
            raise RuleStoreError("invalid peer_id for rule store path")
        return self.directory / f"{peer_id}.json"

    def _load_unlocked(self, peer_id: str) -> list[dict[str, Any]]:
        path = self._path(peer_id)
        if not path.is_file():
            return []
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuleStoreError(f"cannot read rule file for {peer_id}: {exc}") from exc
        if not isinstance(document, dict) or document.get("schema") != "dreamav.partner.rules.v1":
            raise RuleStoreError(f"rule file for {peer_id} has an unsupported schema")
        if document.get("peer_id") != peer_id:
            raise RuleStoreError(f"rule file for {peer_id} belongs to another peer")
        rows = document.get("rules")
        if not isinstance(rows, list):
            raise RuleStoreError(f"rule file for {peer_id} has invalid rules list")
        rules: list[dict[str, Any]] = []
        for row in rows:
            rules.append(validate_rule_for_loader(row))
        return rules

    def _load_cached_unlocked(self, peer_id: str) -> tuple[dict[str, Any], ...]:
        path = self._path(peer_id)
        try:
            stat = path.stat()
        except FileNotFoundError:
            self._cache.pop(peer_id, None)
            return ()
        cached = self._cache.get(peer_id)
        if cached is not None and cached[0] == stat.st_mtime_ns and cached[1] == stat.st_size:
            return cached[2]
        rules = tuple(self._load_unlocked(peer_id))
        enabled = tuple(rule for rule in rules if rule.get("enabled", True))
        self._cache[peer_id] = (stat.st_mtime_ns, stat.st_size, rules, enabled)
        return rules

    def _write_unlocked(self, peer_id: str, rules: list[dict[str, Any]]) -> None:
        self._cache.pop(peer_id, None)
        self._event_cache.pop(peer_id, None)
        path = self._path(peer_id)
        self.directory.mkdir(parents=True, exist_ok=True)
        document = {
            "schema": "dreamav.partner.rules.v1",
            "peer_id": peer_id,
            "updated": int(time.time()),
            "rules": rules,
        }
        payload = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=f".{peer_id}.", suffix=".tmp", dir=str(self.directory))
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

    def list_rules(self, peer_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(list(self._load_cached_unlocked(peer_id)))

    def enabled_rules(self, peer_id: str) -> tuple[dict[str, Any], ...]:
        """Return a cached, read-only view of enabled rules for fast evaluation.

        Internal callers must not mutate the returned rule dictionaries.
        """
        with self._lock:
            self._load_cached_unlocked(peer_id)
            cached = self._cache.get(peer_id)
            return cached[3] if cached is not None else ()

    def enabled_rules_by_event(self, peer_id: str) -> dict[str, tuple[dict[str, Any], ...]]:
        """Return a cached event -> ordered enabled-rules index (highest priority first)."""
        with self._lock:
            self._load_cached_unlocked(peer_id)
            path = self._path(peer_id)
            try:
                stat = path.stat()
            except FileNotFoundError:
                self._event_cache.pop(peer_id, None)
                return {}
            entry = self._event_cache.get(peer_id)
            if entry is not None and entry[0] == stat.st_mtime_ns and entry[1] == stat.st_size:
                return entry[2]
            cached = self._cache.get(peer_id)
            enabled = cached[3] if cached is not None else ()
            grouped: dict[str, list[dict[str, Any]]] = {}
            for rule in enabled:
                for event_name in rule.get("events") or []:
                    if isinstance(event_name, str) and event_name:
                        grouped.setdefault(event_name, []).append(rule)
            index: dict[str, tuple[dict[str, Any], ...]] = {}
            for event_name, rows in grouped.items():
                rows.sort(key=lambda item: (-rule_priority(item), str(item.get("id") or "")))
                index[event_name] = tuple(rows)
            self._event_cache[peer_id] = (stat.st_mtime_ns, stat.st_size, index)
            return index

    def get_rule(self, peer_id: str, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            for rule in self._load_cached_unlocked(peer_id):
                if rule.get("id") == rule_id:
                    return copy.deepcopy(rule)
            return None

    def create_rule(self, peer_id: str, rule: Any, *, max_rules: int = 256) -> dict[str, Any]:
        validated = validate_rule_for_loader(rule)
        rule_id = validated["id"]
        with self._lock:
            rules = self._load_unlocked(peer_id)
            if any(item.get("id") == rule_id for item in rules):
                raise p.ProtocolError(p.ERR_CONFLICT, f"rule already exists: {rule_id}",
                                      details={"rule_id": rule_id})
            if len(rules) >= int(max_rules):
                raise p.ProtocolError(p.ERR_PAYLOAD_TOO_LARGE,
                                      f"rule quota exceeded ({max_rules})",
                                      details={"max_rules": int(max_rules)})
            rules.append(validated)
            self._write_unlocked(peer_id, rules)
            return copy.deepcopy(validated)

    def update_rule(self, peer_id: str, rule_id: str, rule: Any, *,
                    max_rules: int = 256) -> dict[str, Any]:
        validated = validate_rule_for_loader(rule)
        if validated["id"] != rule_id:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "rule.id must match the rule_id being updated")
        with self._lock:
            rules = self._load_unlocked(peer_id)
            for index, item in enumerate(rules):
                if item.get("id") == rule_id:
                    rules[index] = validated
                    self._write_unlocked(peer_id, rules)
                    return copy.deepcopy(validated)
            raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule not found: {rule_id}",
                                  details={"rule_id": rule_id})

    def delete_rule(self, peer_id: str, rule_id: str) -> dict[str, Any]:
        with self._lock:
            rules = self._load_unlocked(peer_id)
            remaining = [item for item in rules if item.get("id") != rule_id]
            if len(remaining) == len(rules):
                raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule not found: {rule_id}",
                                      details={"rule_id": rule_id})
            self._write_unlocked(peer_id, remaining)
            return {"deleted": True, "rule_id": rule_id, "remaining": len(remaining)}

    def set_enabled(self, peer_id: str, rule_id: str, enabled: bool) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "enabled must be a boolean")
        with self._lock:
            rules = self._load_unlocked(peer_id)
            for index, item in enumerate(rules):
                if item.get("id") == rule_id:
                    updated = copy.deepcopy(item)
                    updated["enabled"] = enabled
                    rules[index] = updated
                    self._write_unlocked(peer_id, rules)
                    return copy.deepcopy(updated)
            raise p.ProtocolError(p.ERR_NOT_FOUND, f"rule not found: {rule_id}",
                                  details={"rule_id": rule_id})