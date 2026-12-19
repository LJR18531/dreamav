"""Loader-owned gateway exposing every DreamAV driver through one protocol API.

The partner process never opens a driver device or filter port directly.  It
asks the loader (``drivers.catalog/status/invoke``) and the loader calls the
corresponding DreamAV driver with its own privilege and ownership rules:

* ``DreamAVKernel`` — existing high-level methods plus direct read/scan actions
  through ``R0Backend``;
* ``DreamAVFilter`` — ``status`` via the status port; access-control writes go
  through ``file_protect.*`` (the loader owns the protect-port connection);
* ``DreamAVWfp`` — ``status/stats/rules`` read-only; policy writes go through
  ``network.*`` so DreamAV/network-control rules are preserved;
* ``DreamAVGuard`` — ``status``, ``set_policy`` and ``reset``.  Guard's policy
  is bound to the loader's control-port connection and resets to allow when the
  loader disconnects, exits or crashes.
"""
from __future__ import annotations

import copy
import ipaddress
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from ..ipc import protocol as p

CATALOG_VERSION = 1
GUARD_MODES = {"allow": 0, "audit": 1, "block": 2}
_GUARD_MODE_NAMES = {0: "allow", 1: "audit", 2: "block", 3: "managed"}
_KERNEL_MAX_REGIONS = 8192
_KERNEL_MAX_FINDINGS = 16
_KERNEL_MAX_THREAD_EVENTS = 64


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


DRIVER_CATALOG: dict[str, dict[str, Any]] = {
    "kernel": {
        "name": "DreamAVKernel",
        "kind": "kernel-control",
        "device": r"\\.\DreamAVKernel",
        "backend": "R0Backend / R0Client",
        "driver_version_min": "0.13.18",
        "related_methods": [
            "driver.status", "rules.*", "events.*", "response.request",
            "protection.*", "file_protect.*", "network.*",
        ],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "内核版本、模式、队列/规则计数与内核自保护摘要（R0Backend.status）",
            },
            "protection_status": {
                "permission": "driver.read", "params": {},
                "description": "句柄保护状态、保护进程数/上限与回调状态",
            },
            "self_protection_status": {
                "permission": "driver.read", "params": {},
                "description": "内核级自保护锚点/控制面锁定/卸载锁定状态",
            },
            "driver_policy": {
                "permission": "driver.read", "params": {},
                "description": "BYOVD 驱动拦截策略：规则数与哈希计数",
            },
            "memory_status": {
                "permission": "driver.read", "params": {},
                "description": "内核内存扫描器能力与计数",
            },
            "scan_memory": {
                "permission": "driver.read",
                "params": {
                    "process_id": "必填 int 1..4294967295",
                    "deep": "可选 bool，默认 false",
                    "include_mapped": "可选 bool，默认 false",
                    "max_regions": f"可选 int 1..{_KERNEL_MAX_REGIONS}，默认 {_KERNEL_MAX_REGIONS}",
                    "max_findings": f"可选 int 1..{_KERNEL_MAX_FINDINGS}，默认 {_KERNEL_MAX_FINDINGS}",
                },
                "description": "只读内核内存扫描；驱动拒绝访问时结果 ok=false 且 denied=true",
            },
            "image_audit_status": {
                "permission": "driver.read", "params": {},
                "description": "映像审计回调与队列状态",
            },
            "thread_audit_status": {
                "permission": "driver.read", "params": {},
                "description": "线程审计回调与队列状态",
            },
            "drain_thread_events": {
                "permission": "events.read",
                "params": {"limit": f"可选 int 1..{_KERNEL_MAX_THREAD_EVENTS}，默认 {_KERNEL_MAX_THREAD_EVENTS}"},
                "description": "读取并移除内核线程审计事件（消耗队列）",
            },
        },
    },
    "filter": {
        "name": "DreamAVFilter",
        "kind": "minifilter",
        "ports": {
            "status": r"\DreamAVFilterStatusPort",
            "protect": r"\DreamAVFilterProtectPort",
            "broker": r"\DreamAVFilterPort",
        },
        "backend": "dreamav.r0.filter_client",
        "related_methods": ["file_protect.status", "file_protect.add_path",
                            "file_protect.remove_path", "file_protect.grant",
                            "file_protect.revoke", "file_protect.set_enabled",
                            "file_protect.reapply"],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "只读打开状态端口读取门控/访问统计；不抢占单连接 broker 端口",
            },
        },
    },
    "wfp": {
        "name": "DreamAVWfp",
        "kind": "wfp-callout",
        "device": r"\\.\Global\DreamAVWfp",
        "backend": "dreamav.network.wfp_client",
        "related_methods": ["network.status", "network.preview", "network.set_policy",
                            "network.set_enabled", "network.clear", "network.reapply"],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "驱动加载/就绪/ABI/版本/能力与规则数",
            },
            "stats": {
                "permission": "driver.read", "params": {},
                "description": "WFP 分类/匹配/阻止统计与每条规则命中计数",
            },
            "rules": {
                "permission": "driver.read", "params": {},
                "description": "解码当前 WFP 规则表（含网络控制保留规则段）",
            },
        },
    },
    "guard": {
        "name": "DreamAVGuard",
        "kind": "minifilter-policy",
        "ports": {"status": r"\DreamAVGuardStatus", "control": r"\DreamAVGuardControl"},
        "backend": "dreamav.guard.driver_client",
        "related_methods": ["drivers.invoke(driver=guard,action=set_policy)",
                            "drivers.invoke(driver=guard,action=reset)"],
        "actions": {
            "status": {
                "permission": "driver.read", "params": {},
                "description": "通过状态端口读取文件/注册表/进程策略模式、审计与阻止计数",
            },
            "set_policy": {
                "permission": "driver.write",
                "params": {
                    "file_mode": "可选 allow|audit|block，缺省 allow（不支持 managed）",
                    "registry_mode": "可选 allow|audit|block，缺省 allow",
                    "process_mode": "可选 allow|audit|block，缺省 allow",
                    "image": "process_mode 非 allow 时必填受保护目录内直接子级 .exe 文件名；allow 时必须为空",
                    "sha256": "可选 64 位十六进制；需 image",
                    "signer": "可选 40 位十六进制证书指纹；需 image",
                },
                "description": "以 loader 进程持有 Guard 控制端口并应用策略；连接断开/loader 退出自动恢复 allow",
            },
            "reset": {
                "permission": "driver.write", "params": {},
                "description": "将 loader 持有的 Guard 策略恢复为 allow/allow/allow 并释放控制端口；不抢占他人连接",
            },
        },
    },
}


def _err(driver: str, action: str, message: str, *, reason: str = "driver_unavailable",
         retryable: bool = False, code: int | None = None) -> p.ProtocolError:
    return p.ProtocolError(
        code if code is not None else p.ERR_BACKEND_UNAVAILABLE,
        message, retryable=retryable,
        details={"driver": driver, "action": action, "reason": reason})


def _require_pid(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 0xFFFFFFFF:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "process_id must be an integer in 1..4294967295")
    return int(value)


def _optional_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, f"{name} must be a boolean")
    return value


def _optional_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              f"{name} must be an integer in {minimum}..{maximum}")
    return int(value)


def _normalize_guard_policy(params: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
    modes: dict[str, int] = {}
    for field_name in ("file_mode", "registry_mode", "process_mode"):
        raw = params.get(field_name, "allow")
        if not isinstance(raw, str) or raw.strip().lower() not in GUARD_MODES:
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                f"{field_name} must be one of: allow, audit, block")
        modes[field_name] = GUARD_MODES[raw.strip().lower()]
    image = params.get("image", "")
    if image is None:
        image = ""
    if not isinstance(image, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "image must be a string")
    image = image.strip()
    sha256 = params.get("sha256")
    signer = params.get("signer")
    if process_mode := modes["process_mode"]:
        if not image:
            raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                                  "image is required when process_mode is audit or block")
    elif image:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "image must be empty when process_mode is allow")
    if image:
        if (not image.lower().endswith(".exe") or "/" in image or "\\" in image
                or ":" in image or "\x00" in image or len(image) > 200):
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                "image must be a direct-child .exe file name under the Guard protected folder")
    if sha256 is not None and not isinstance(sha256, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "sha256 must be a string")
    if signer is not None and not isinstance(signer, str):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "signer must be a string")
    if (sha256 is not None or signer is not None) and not image:
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "sha256 and signer require image")
    import re
    if sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "sha256 must contain 64 hexadecimal digits")
    if signer is not None and not re.fullmatch(r"[0-9a-fA-F]{40}", signer):
        raise p.ProtocolError(p.ERR_INVALID_PARAMS,
                              "signer must contain a 40-digit certificate thumbprint")
    return {
        "file_mode": _GUARD_MODE_NAMES[modes["file_mode"]],
        "registry_mode": _GUARD_MODE_NAMES[modes["registry_mode"]],
        "process_mode": _GUARD_MODE_NAMES[modes["process_mode"]],
        "image": image,
        "sha256": sha256.lower() if isinstance(sha256, str) else None,
        "signer": signer.upper() if isinstance(signer, str) else None,
    }


def _guard_status_document(raw: dict[str, Any], *, port: str) -> dict[str, Any]:
    return {
        "available": True,
        "backend": "dreamav-guard",
        "port": port,
        "policy_version": int(raw.get("abi", raw.get("policy_version", 1)) or 1),
        "file_mode": _GUARD_MODE_NAMES.get(int(raw.get("file_mode", 0)),
                                            str(raw.get("file_mode"))),
        "registry_mode": _GUARD_MODE_NAMES.get(int(raw.get("registry_mode", 0)),
                                                str(raw.get("registry_mode"))),
        "process_mode": _GUARD_MODE_NAMES.get(int(raw.get("process_mode", 0)),
                                               str(raw.get("process_mode"))),
        "safe_mode": bool(raw.get("safe_mode", False)),
        "audited": {
            "file": int(raw.get("file_audited", 0)),
            "registry": int(raw.get("registry_audited", 0)),
            "process": int(raw.get("process_audited", 0)),
        },
        "blocked": {
            "file": int(raw.get("file_blocked", 0)),
            "registry": int(raw.get("registry_blocked", 0)),
            "process": int(raw.get("process_blocked", 0)),
        },
        "counters": {
            "file_audited": int(raw.get("file_audited", 0)),
            "registry_audited": int(raw.get("registry_audited", 0)),
            "registry_blocked": int(raw.get("registry_blocked", 0)),
            "process_audited": int(raw.get("process_audited", 0)),
            "process_blocked": int(raw.get("process_blocked", 0)),
            "file_blocked": int(raw.get("file_blocked", 0)),
            "file_completed": int(raw.get("file_completed", 0)),
            "file_name_errors": int(raw.get("file_name_errors", 0)),
        },
    }


def _decode_wfp_rule(row: bytes) -> dict[str, Any]:
    from ..network import wfp_client as wfp

    (size, rid, priority, flags, pid, local, remote, lp, rp, family,
     protocol, direction, action, app_size, reserved, _app, label) = wfp.RULE.unpack(row)

    def _endpoint(address: bytes, port: int, flag: int, shift: int) -> str:
        if not flags & flag:
            return ""
        if family not in (4, 6):
            return ""
        parsed = ipaddress.ip_address(address[:4] if family == 4 else address[:16])
        if flags & wfp.PREFIXED:
            prefix = (reserved >> shift) & 0xFF
            return str(ipaddress.ip_network(f"{parsed}/{prefix}", strict=False))
        return str(parsed)

    action_name = next((name for name, code in wfp.ACTIONS.items() if code == action),
                       str(action))
    protocol_name = next((name for name, code in wfp.PROTOCOLS.items() if code == protocol),
                         str(protocol))
    name = label.decode("utf-16-le", errors="replace").rstrip("\x00")
    return {
        "size": int(size),
        "rule_id": int(rid),
        "priority": int(priority),
        "enabled": bool(flags & wfp.ENABLED),
        "action": action_name,
        "direction": "inbound" if direction else "outbound",
        "protocol": protocol_name,
        "family": int(family),
        "local_address": _endpoint(local, 0, wfp.LOCAL_ADDRESS, 0),
        "remote_address": _endpoint(remote, 0, wfp.REMOTE_ADDRESS, 8),
        "local_port": int(lp),
        "remote_port": int(rp),
        "process_id": int(pid),
        "has_program": bool(app_size),
        "match_all": bool(flags & wfp.MATCH_ALL),
        "prefixed": bool(flags & wfp.PREFIXED),
        "network_policy": bool(flags & wfp.NETWORK_POLICY),
        "managed_by": "network-control" if flags & wfp.NETWORK_POLICY else "wfp",
        "name": name,
    }


class DriverGateway:
    """Common catalog/status/invoke validation and DreamAVKernel actions."""

    def __init__(self, backend: Any):
        self.backend = backend
        self._lock = threading.RLock()

    # --------------------------------------------------------------- catalog
    def catalog(self) -> dict[str, Any]:
        return {
            "catalog_version": CATALOG_VERSION,
            "drivers": copy.deepcopy(DRIVER_CATALOG),
            "permissions": {
                "read": "driver.read", "write": "driver.write",
                "events": "events.read",
            },
            "driver_order": ["kernel", "filter", "wfp", "guard"],
            "note": "Partners call drivers only through the loader; the loader "
                    "owns device handles and single-connection filter/Guard ports.",
        }

    @staticmethod
    def action_permission(driver: Any, action: Any) -> str:
        if not isinstance(driver, str) or not driver.strip():
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "driver must be a non-empty string")
        descriptor = DRIVER_CATALOG.get(driver.strip().lower())
        if descriptor is None:
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                "unknown driver; expected one of: " + ", ".join(DRIVER_CATALOG))
        if not isinstance(action, str) or not action.strip():
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "action must be a non-empty string")
        spec = descriptor["actions"].get(action.strip().lower())
        if spec is None:
            raise p.ProtocolError(
                p.ERR_INVALID_PARAMS,
                f"unknown action for {driver}; expected one of: "
                + ", ".join(descriptor["actions"]))
        return str(spec["permission"])

    # ---------------------------------------------------------------- status
    def status(self) -> dict[str, Any]:
        drivers: dict[str, Any] = {}
        for driver in DRIVER_CATALOG:
            try:
                value = self._driver_status(driver)
            except p.ProtocolError as exc:
                value = {"available": False, "driver": driver,
                         "error": exc.message,
                         "reason": exc.details.get("reason", "driver_unavailable")}
            except Exception as exc:  # noqa: BLE001 - status never breaks caller
                value = {"available": False, "driver": driver,
                         "error": f"{type(exc).__name__}: {exc}",
                         "reason": "driver_unavailable"}
            drivers[driver] = value
        available = [name for name, value in drivers.items() if value.get("available")]
        return {
            "ok": True,
            "catalog_version": CATALOG_VERSION,
            "drivers": drivers,
            "available": available,
            "all_available": len(available) == len(DRIVER_CATALOG),
            "checked_at": _utc_now(),
        }

    def invoke(self, driver: Any, action: Any, params: Any) -> dict[str, Any]:
        if not isinstance(driver, str) or not isinstance(action, str):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "driver and action must be strings")
        driver_id = driver.strip().lower()
        action_id = action.strip().lower()
        permission = self.action_permission(driver_id, action_id)
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
        with self._lock:
            if driver_id == "kernel":
                result = self._kernel_action(action_id, params)
            elif driver_id == "filter":
                result = self._filter_action(action_id, params)
            elif driver_id == "wfp":
                result = self._wfp_action(action_id, params)
            elif driver_id == "guard":
                result = self._guard_action(action_id, params)
            else:  # pragma: no cover - guarded by action_permission
                raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown driver")
        if not isinstance(result, dict):
            result = {"ok": True, "value": result}
        return {
            "driver": driver_id,
            "action": action_id,
            "permission": permission,
            "ok": bool(result.get("ok", True)),
            "result": result,
        }

    def close(self) -> None:
        return None

    # ---------------------------------------------------------------- kernel
    def _driver_status(self, driver: str) -> dict[str, Any]:
        if driver == "kernel":
            return self._kernel_status()
        if driver == "filter":
            return self._filter_status()
        if driver == "wfp":
            return self._wfp_status()
        if driver == "guard":
            return self._guard_status()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown driver")

    def _backend_result(self, method: str, *args: Any, allow_not_ok: bool = False,
                        **kwargs: Any) -> dict[str, Any]:
        fn = getattr(self.backend, method, None)
        if not callable(fn):
            raise _err("kernel", method, f"backend does not expose {method}")
        try:
            result = fn(*args, **kwargs)
        except p.ProtocolError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise _err("kernel", method, f"DreamAVKernel call failed: {type(exc).__name__}: {exc}",
                       retryable=True) from exc
        if not isinstance(result, dict):
            raise _err("kernel", method, "DreamAVKernel returned an invalid response")
        if "available" in result and not result.get("available"):
            raise _err("kernel", method,
                       str(result.get("error") or "DreamAVKernel is not available"))
        if result.get("ok") is False and not allow_not_ok:
            raise _err("kernel", method,
                       str(result.get("error") or "DreamAVKernel rejected the request"))
        return result

    def _kernel_status(self) -> dict[str, Any]:
        result = self._backend_result("status")
        return {
            "available": True,
            "component": "dreamav-kernel",
            "device": r"\\.\DreamAVKernel",
            **result,
        }

    def _kernel_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._kernel_status()
        if action == "protection_status":
            return self._backend_result("protection_status")
        if action == "self_protection_status":
            return self._backend_result("kernel_self_protection_status")
        if action == "driver_policy":
            return self._backend_result("kernel_driver_policy")
        if action == "memory_status":
            return self._backend_result("kernel_memory_status")
        if action == "image_audit_status":
            return self._backend_result("kernel_image_audit_status")
        if action == "thread_audit_status":
            return self._backend_result("kernel_thread_audit_status")
        if action == "scan_memory":
            pid = _require_pid(params.get("process_id"))
            deep = _optional_bool(params.get("deep", False), "deep")
            include_mapped = _optional_bool(params.get("include_mapped", False),
                                            "include_mapped")
            max_regions = _optional_int(params.get("max_regions", _KERNEL_MAX_REGIONS),
                                        "max_regions", 1, _KERNEL_MAX_REGIONS)
            max_findings = _optional_int(params.get("max_findings", _KERNEL_MAX_FINDINGS),
                                         "max_findings", 1, _KERNEL_MAX_FINDINGS)
            return self._backend_result(
                "kernel_scan_memory", pid, deep=deep, include_mapped=include_mapped,
                max_regions=max_regions, max_findings=max_findings, allow_not_ok=True)
        if action == "drain_thread_events":
            limit = _optional_int(params.get("limit", _KERNEL_MAX_THREAD_EVENTS),
                                  "limit", 1, _KERNEL_MAX_THREAD_EVENTS)
            return self._backend_result("kernel_thread_events", limit)
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown kernel action")

    # ------------------------------------------------------- subclass hooks
    def _filter_status(self) -> dict[str, Any]:
        raise _err("filter", "status", "DreamAVFilter gateway is not configured")

    def _filter_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._filter_status()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown filter action")

    def _wfp_status(self) -> dict[str, Any]:
        raise _err("wfp", "status", "DreamAVWfp gateway is not configured")

    def _wfp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._wfp_status()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown wfp action")

    def _guard_status(self) -> dict[str, Any]:
        raise _err("guard", "status", "DreamAVGuard gateway is not configured")

    def _guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._guard_status()
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown guard action")


class MockDriverGateway(DriverGateway):
    """Deterministic in-memory gateway used when the loader runs with MockBackend."""

    def __init__(self, backend: Any):
        super().__init__(backend)
        self.filter_available = True
        self.wfp_available = True
        self.wfp_ready = True
        self.guard_available = True
        self.guard_busy = False
        self.mock_wfp_rules: list[dict[str, Any]] = []
        self.mock_wfp_stats: dict[str, Any] = {
            "generation": 1, "classified": 0, "continued": 0, "blocked": 0,
            "no_action_right": 0, "matched": 0, "rule_count": 0,
            "last_set_status": "0x00000000", "matches": [],
        }
        self.guard_policy: dict[str, Any] = {
            "file_mode": "allow", "registry_mode": "allow",
            "process_mode": "allow", "image": "",
        }
        self.guard_owner = False

    def _filter_status(self) -> dict[str, Any]:
        if not self.filter_available:
            raise _err("filter", "status", "mock DreamAVFilter is not available")
        return {
            "available": True, "backend": "dreamav-filter", "mock": True,
            "port": r"\DreamAVFilterStatusPort", "protocol_version": 1,
            "connected": 0, "gate_enabled": 0, "fail_closed": 0, "timeout_ms": 0,
            "test_mode": 0, "generation": 0, "protected_root_enabled": 0,
            "protected_writes_blocked": 0, "access_enabled": 0,
            "access_rule_count": 0, "access_blocked_open": 0,
            "note": "Mock status; writes are exercised through file_protect.*",
        }

    def _wfp_status(self) -> dict[str, Any]:
        if not self.wfp_available:
            raise _err("wfp", "status", "mock DreamAVWfp is not available")
        return {
            "available": True, "backend": "dreamav-wfp", "mock": True,
            "loaded": True, "ready": bool(self.wfp_ready), "abi": 2,
            "version": "1.2.0", "limit": 4096, "rule_count": len(self.mock_wfp_rules),
            "engine_status": "0x00000000" if self.wfp_ready else "0x00000001",
            "capabilities": {"default_deny": True, "cidr": True},
            "error": "" if self.wfp_ready else "mock WFP engine is not ready",
        }

    def _require_mock_wfp(self) -> None:
        if not self.wfp_available:
            raise _err("wfp", "stats", "mock DreamAVWfp is not available")
        if not self.wfp_ready:
            raise _err("wfp", "stats", "mock DreamAVWfp is not ready")

    def _wfp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._wfp_status()
        self._require_mock_wfp()
        if action == "stats":
            stats = copy.deepcopy(self.mock_wfp_stats)
            stats.update({"ok": True, "backend": "dreamav-wfp", "mock": True,
                          "rule_count": len(self.mock_wfp_rules)})
            return stats
        if action == "rules":
            rules = copy.deepcopy(self.mock_wfp_rules)
            return {"ok": True, "backend": "dreamav-wfp", "mock": True,
                    "generation": 1, "count": len(rules), "rules": rules}
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown wfp action")

    def _guard_status(self) -> dict[str, Any]:
        if not self.guard_available:
            raise _err("guard", "status", "mock DreamAVGuard is not available")
        policy = self.guard_policy
        raw = {
            "abi": 1, "file_mode": GUARD_MODES.get(policy["file_mode"], 0),
            "registry_mode": GUARD_MODES.get(policy["registry_mode"], 0),
            "process_mode": GUARD_MODES.get(policy["process_mode"], 0),
            "safe_mode": 0, "file_audited": 0, "registry_audited": 0,
            "registry_blocked": 0, "process_audited": 0, "process_blocked": 0,
            "file_blocked": 0, "file_completed": 0, "file_name_errors": 0,
        }
        document = _guard_status_document(raw, port=r"\DreamAVGuardStatus")
        document.update({"mock": True, "image": policy["image"],
                         "owner": bool(self.guard_owner)})
        return document

    def _guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._guard_status()
        if not self.guard_available:
            raise _err("guard", action, "mock DreamAVGuard is not available")
        if action == "reset":
            if self.guard_busy:
                raise _err("guard", action, "mock DreamAVGuard control port is busy",
                           reason="driver_busy", code=p.ERR_CONFLICT)
            changed = bool(self.guard_owner)
            self.guard_policy = {"file_mode": "allow", "registry_mode": "allow",
                                 "process_mode": "allow", "image": ""}
            self.guard_owner = False
            return {"ok": True, "applied": True, "changed": changed,
                    "owner": False, "status": self._guard_status()}
        if action == "set_policy":
            clean = _normalize_guard_policy(params)
            if self.guard_busy:
                raise _err("guard", action, "mock DreamAVGuard control port is busy",
                           reason="driver_busy", code=p.ERR_CONFLICT)
            self.guard_policy = clean
            self.guard_owner = any(clean[name] != "allow"
                                   for name in ("file_mode", "registry_mode",
                                                "process_mode"))
            return {"ok": True, "applied": True, "owner": bool(self.guard_owner),
                    "policy": copy.deepcopy(clean), "status": self._guard_status()}
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown guard action")


class RealDriverGateway(DriverGateway):
    """Calls the real DreamAV drivers through their existing user-mode clients."""

    def __init__(self, backend: Any):
        super().__init__(backend)
        self._guard_client: Any | None = None

    def close(self) -> None:
        with self._lock:
            self._close_guard_client_locked()

    # ---------------------------------------------------------------- filter
    def _filter_status(self) -> dict[str, Any]:
        try:
            from ..r0.filter_client import STATUS_PORT, filter_status
            status = filter_status()
        except Exception as exc:  # noqa: BLE001
            raise _err("filter", "status",
                       f"DreamAVFilter query failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(status, dict) or not status.get("available"):
            error = status.get("error") if isinstance(status, dict) else ""
            raise _err("filter", "status",
                       f"DreamAVFilter is not available: {error or 'unknown error'}")
        return {"backend": "dreamav-filter", "port": STATUS_PORT,
                **status, "available": True}

    # ------------------------------------------------------------------- wfp
    def _wfp_status(self) -> dict[str, Any]:
        try:
            from ..network import wfp_client
            status = wfp_client.driver_status()
        except Exception as exc:  # noqa: BLE001
            raise _err("wfp", "status",
                       f"DreamAVWfp query failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(status, dict) or not status.get("loaded"):
            error = status.get("error") if isinstance(status, dict) else ""
            raise _err("wfp", "status",
                       f"DreamAVWfp is not available: {error or 'driver not loaded'}")
        return {"available": True, "backend": "dreamav-wfp", **status}

    def _wfp_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._wfp_status()
        try:
            from ..network import wfp_client
            with wfp_client.WfpClient() as client:
                version = client.version()
                if not version.get("ready"):
                    raise _err("wfp", action,
                               f"DreamAVWfp is not ready ({version.get('engine_status')})")
                if action == "stats":
                    stats = client.stats()
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            **stats, "error": ""}
                if action == "rules":
                    generation, rows = client.rules()
                    rules = [_decode_wfp_rule(row) for row in rows]
                    return {"ok": True, "backend": "dreamav-wfp", "available": True,
                            "generation": generation, "count": len(rules),
                            "rules": rules, "error": ""}
        except p.ProtocolError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise _err("wfp", action,
                       f"DreamAVWfp call failed: {type(exc).__name__}: {exc}",
                       retryable=True) from exc
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown wfp action")

    # ----------------------------------------------------------------- guard
    def _guard_status(self) -> dict[str, Any]:
        try:
            from ..guard.driver_client import GuardClient
            with GuardClient() as client:
                raw = client.status()
        except Exception as exc:  # noqa: BLE001
            raise _err("guard", "status",
                       f"DreamAVGuard is not available: {type(exc).__name__}: {exc}") from exc
        if not isinstance(raw, dict):
            raise _err("guard", "status", "DreamAVGuard returned an invalid status")
        document = _guard_status_document(raw, port=r"\DreamAVGuardStatus")
        document["owner"] = self._guard_client is not None
        return document

    def _close_guard_client_locked(self) -> None:
        client = self._guard_client
        self._guard_client = None
        if client is not None:
            try:
                client.__exit__(None, None, None)
            except Exception:  # noqa: BLE001 - closing must not mask result
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass

    def _ensure_guard_client_locked(self) -> Any:
        if self._guard_client is not None:
            return self._guard_client
        from ..guard.driver_client import GuardClient
        client = GuardClient(control=True)
        client.__enter__()
        self._guard_client = client
        return client

    @staticmethod
    def _map_guard_exception(action: str, exc: Exception) -> p.ProtocolError:
        if isinstance(exc, p.ProtocolError):
            return exc
        text = f"{type(exc).__name__}: {exc}"
        lowered = text.lower()
        busy_markers = ("0x800700aa", "busy", "正在使用", "device_busy")
        if any(marker in lowered for marker in busy_markers):
            return _err("guard", action,
                        "DreamAVGuard control port is busy or owned by another process: "
                        + text, reason="driver_busy", code=p.ERR_CONFLICT)
        if isinstance(exc, ValueError):
            return p.ProtocolError(p.ERR_INVALID_PARAMS, str(exc),
                                   details={"driver": "guard", "action": action,
                                            "reason": "invalid_guard_policy"})
        return _err("guard", action, f"DreamAVGuard call failed: {text}",
                    retryable=False)

    def _guard_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return self._guard_status()
        if not isinstance(params, dict):
            raise p.ProtocolError(p.ERR_INVALID_PARAMS, "params must be an object")
        try:
            if action == "reset":
                changed = self._guard_client is not None
                if self._guard_client is not None:
                    try:
                        self._guard_client.policy(0, 0, 0)
                    finally:
                        self._close_guard_client_locked()
                return {"ok": True, "applied": True, "changed": changed,
                        "owner": False, "status": self._guard_status()}
            if action == "set_policy":
                clean = _normalize_guard_policy(params)
                modes = {"allow": 0, "audit": 1, "block": 2}
                file_mode = modes[clean["file_mode"]]
                registry_mode = modes[clean["registry_mode"]]
                process_mode = modes[clean["process_mode"]]
                if not any((file_mode, registry_mode, process_mode)):
                    changed = self._guard_client is not None
                    if self._guard_client is not None:
                        try:
                            self._guard_client.policy(0, 0, 0)
                        finally:
                            self._close_guard_client_locked()
                    return {"ok": True, "applied": True, "changed": changed,
                            "owner": False, "policy": clean,
                            "status": self._guard_status()}
                had_client = self._guard_client is not None
                try:
                    from ..guard.driver_client import ALLOW, private_directories, verified_image
                    from contextlib import ExitStack
                    with ExitStack() as resources:
                        native_root = ""
                        native_image = ""
                        if file_mode != ALLOW or process_mode != ALLOW:
                            win_root, native_root_obj, _journal = resources.enter_context(
                                private_directories())
                            native_root = str(native_root_obj)
                            if clean["image"]:
                                native_image = f"{native_root}\\{clean['image']}"
                                resources.enter_context(verified_image(
                                    Path(win_root) / clean["image"], native_image,
                                    clean["sha256"], clean["signer"]))
                        elif clean["image"]:
                            raise ValueError("image is not allowed when modes are allow")
                        client = self._ensure_guard_client_locked()
                        client.policy(file_mode, registry_mode, process_mode,
                                      native_root if (file_mode != ALLOW or process_mode != ALLOW) else "",
                                      native_image)
                    status = self._guard_status()
                    return {"ok": True, "applied": True, "owner": True,
                            "policy": clean, "status": status}
                except Exception:
                    if not had_client:
                        self._close_guard_client_locked()
                    raise
        except Exception as exc:  # noqa: BLE001
            raise self._map_guard_exception(action, exc) from exc
        raise p.ProtocolError(p.ERR_INVALID_PARAMS, "unknown guard action")