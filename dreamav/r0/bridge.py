"""Sync a conservative subset of R3 rules into the R0 driver.

Stage 1.1 adds value-level registry rules and a small admin-configured
allow-list:

* hardening keys are blocked by default; installers legitimately write
  Run/services/tasks, so those remain R3-monitored;
* user ``registry + restore`` rules are synced at key or exact value granularity;
  wildcard value names are reported as skipped;
* the current DreamAV process is added to the driver allow-list so its own
  rollback is not blocked by R0. This is an administrative exemption, not a
  security boundary for untrusted processes;
* process rules with action ``terminate`` become exact-image pre-execution
  blocks. ``suspend`` is not silently converted into a block.

The driver starts in monitor mode. Never claim pre-execution blocking until the
caller explicitly applies block mode and verifies a test event.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from .client import (
    R0Client,
    R0Error,
    dos_to_native_path,
    native_registry_path,
    open_control,
    split_registry_path,
)


def _current_control_set() -> int | None:
    """读取当前 ControlSet 编号；注册表回调看到的是 ControlSetNNN，不是别名。"""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\Select") as key:
            value, _kind = winreg.QueryValueEx(key, "Current")
            number = int(value)
            return number if 0 < number < 100 else None
    except (OSError, ValueError, TypeError):
        return None


def _native_aliases(key: str) -> list[str]:
    """把 CurrentControlSet 同时展开为实际 ControlSetNNN 路径。"""
    native = native_registry_path(key)
    out = [native]
    marker = "\\currentcontrolset\\"
    lowered = native.lower()
    if marker in lowered:
        current = _current_control_set()
        if current is not None:
            index = lowered.index(marker)
            alias = (native[:index] + f"\\ControlSet{current:03d}\\" +
                     native[index + len(marker):])
            if alias.lower() != native.lower():
                out.append(alias)
    return out


def sync_registry(rules: Any, client: R0Client | None = None,
                  replace: bool = False, allow_self: bool = True) -> dict[str, Any]:
    """Add hardening + user registry restore rules to the driver.

    ``rules`` is a :class:`dreamav.guard.rules.RuleSet`-like object.
    Returns an explicit added/skipped/errors report; partial success is kept.
    """
    own = None
    added: list[str] = []
    allowed: list[str] = []
    skipped: list[dict[str, str]] = []
    errors: list[str] = []
    if load_error := getattr(rules, "load_error", ""):
        return {"ok": False, "added": [], "skipped": [], "errors": [load_error]}
    try:
        if client is None:
            own = R0Client().open()
            client = own
        if replace:
            client.clear_keys()
        if allow_self:
            try:
                native_self = dos_to_native_path(sys.executable)
                client.add_allow_process(native_self)
                allowed.append(native_self)
            except (OSError, ValueError, R0Error) as exc:
                errors.append(f"allow-self: {type(exc).__name__}: {exc}")

        seen: set[str] = set()
        targets = list(rules.enabled_reg_targets())
        for target in targets:
            if target.kind != "hardening":
                continue
            value_pattern = getattr(target, "value_pattern", None)
            if value_pattern and any(ch in str(value_pattern) for ch in "*?["):
                skipped.append({"path": target.key,
                                "reason": "R0 值级规则只支持精确值名"})
                continue
            try:
                for native in _native_aliases(target.key):
                    client.add_key(native, subtree=bool(target.subtree),
                                   value=value_pattern)
                    added.append(f"{target.key}|{value_pattern}" if value_pattern
                                 else target.key)
                    seen.add(f"{target.key.lower()}|{(value_pattern or '').lower()}")
            except (OSError, ValueError, R0Error) as exc:
                errors.append(f"{target.key}: {type(exc).__name__}: {exc}")

        for rule in getattr(rules, "user_rules", []) or []:
            if not getattr(rule, "enabled", False) or rule.target != "registry":
                continue
            if rule.action != "restore":
                continue
            key_raw, value_pattern = split_registry_path(str(rule.pattern))
            if value_pattern and any(ch in value_pattern for ch in "*?["):
                skipped.append({"path": rule.pattern,
                                "reason": "R0 值级规则只支持精确值名"})
                continue
            subtree = key_raw.rstrip("\\").endswith("*")
            key = key_raw.rstrip("\\").rstrip("*").rstrip("\\")
            identity = f"{key.lower()}|{(value_pattern or '').lower()}"
            if identity in seen:
                continue
            try:
                for native in _native_aliases(key):
                    client.add_key(native, subtree=subtree, value=value_pattern)
                    added.append(f"{key}|{value_pattern}" if value_pattern else key)
                seen.add(identity)
            except (OSError, ValueError, R0Error) as exc:
                errors.append(f"{rule.pattern}: {type(exc).__name__}: {exc}")
        return {"ok": not errors, "added": added, "allowed": allowed,
                "skipped": skipped, "errors": errors}
    except (OSError, R0Error) as exc:
        return {"ok": False, "added": added, "allowed": allowed,
                "skipped": skipped,
                "errors": errors + [f"{type(exc).__name__}: {exc}"]}
    finally:
        if own is not None:
            own.close()


def sync_processes(rules: Any, client: R0Client | None = None,
                   replace: bool = False) -> dict[str, Any]:
    """Sync exact-image terminate rules; suspend rules are reported, not guessed."""
    own = None
    added: list[str] = []
    skipped: list[dict[str, str]] = []
    errors: list[str] = []
    if load_error := getattr(rules, "load_error", ""):
        return {"ok": False, "added": [], "skipped": [], "errors": [load_error]}
    try:
        if client is None:
            own = R0Client().open()
            client = own
        if replace:
            client.clear_processes()
        for rule in getattr(rules, "user_rules", []) or []:
            if not getattr(rule, "enabled", False) or rule.target != "process":
                continue
            if rule.action != "terminate":
                if rule.action == "suspend":
                    skipped.append({"path": rule.pattern,
                                    "reason": "R0 首版不把挂起规则升级成阻止创建"})
                continue
            if any(ch in str(rule.pattern) for ch in "*?["):
                skipped.append({"path": rule.pattern,
                                "reason": "R0 首版进程规则只支持精确绝对路径"})
                continue
            try:
                client.add_process(str(Path(rule.pattern).expanduser().resolve()))
                added.append(str(rule.pattern))
            except (OSError, ValueError, R0Error) as exc:
                errors.append(f"{rule.pattern}: {type(exc).__name__}: {exc}")
        return {"ok": not errors, "added": added, "skipped": skipped, "errors": errors}
    except (OSError, R0Error) as exc:
        return {"ok": False, "added": added, "skipped": skipped,
                "errors": errors + [f"{type(exc).__name__}: {exc}"]}
    finally:
        if own is not None:
            own.close()


def apply_mode(mode: str, client: R0Client | None = None) -> dict[str, Any]:
    own = None
    try:
        if client is None:
            own = R0Client().open()
            client = own
        client.set_mode(mode)
        return {"ok": True, "mode": mode}
    except (OSError, ValueError, R0Error) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if own is not None:
            own.close()


def status(client: R0Client | None = None) -> dict[str, Any]:
    own = None
    try:
        if client is None:
            own = open_control()
            client = own
        return {"ok": True, "available": True,
                "read_only": bool(getattr(client, "read_only", False)),
                **client.status()}
    except (OSError, R0Error) as exc:
        return {"ok": False, "available": False, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if own is not None:
            own.close()
