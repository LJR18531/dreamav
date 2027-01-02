"""DreamAV Partner Loader package.

The loader is the single privileged bridge between partner products and the
DreamAV self-developed driver.  Partners never open ``\\\\.\\DreamAVKernel``
directly; they authenticate to the loader over the internal collaboration
protocol and use peer-scoped rule, event and response methods.
"""
from __future__ import annotations

from .api_guard import PartnerApiGuard
from .config import (
    DEFAULT_LOG_DIR,
    DEFAULT_PEERS_PATH,
    DEFAULT_RULES_DIR,
    Peer,
    PeerRegistry,
)
from .engine import evaluate_rule, match_condition, validate_rule_for_loader
from .features import FileProtectManager, NetworkPolicyManager, load_builtin_policy
from .protect import ProcessProtectionManager
from .service import LoaderService

__all__ = [
    "DEFAULT_LOG_DIR",
    "DEFAULT_PEERS_PATH",
    "DEFAULT_RULES_DIR",
    "FileProtectManager",
    "LoaderService",
    "NetworkPolicyManager",
    "PartnerApiGuard",
    "Peer",
    "PeerRegistry",
    "ProcessProtectionManager",
    "evaluate_rule",
    "load_builtin_policy",
    "match_condition",
    "validate_rule_for_loader",
]