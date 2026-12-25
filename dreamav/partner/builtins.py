"""Compatibility shim for a rule-free DreamAV Partner Loader.

The loader intentionally ships **zero** built-in event rules: every rule is
authored, signed by peer credentials, and maintained by the partner.  The old
``builtin.`` namespace stays reserved so stale rule IDs cannot collide with
future DreamAV additions, and these helpers are retained only so existing
clients importing them fail safe with an empty set.
"""
from __future__ import annotations

from typing import Any

BUILTIN_PREFIX = "builtin."


def builtin_rules() -> list[dict[str, Any]]:
    return []


def builtin_rules_by_event(rules: list[dict[str, Any]] | None = None
                           ) -> dict[str, list[dict[str, Any]]]:
    return {}


def public_builtin_rules() -> list[dict[str, Any]]:
    return []