from __future__ import annotations

import ipaddress
import uuid

from . import wfp
from . import wfp_client as abi
from .wfp_policy import is_netctl_row, split_owned

_DRIVER = "dreamav-wfp-callout"
_FIREWALL = "windows-firewall/wfp"


def _display(row: bytes) -> dict:
    _, rid, _, flags, pid, local, remote, lp, rp, family, protocol, direction, action, size, reserved, _, label = abi.RULE.unpack(row)
    endpoints = []
    for address, port, flag, shift in ((local, lp, abi.LOCAL_ADDRESS, 0),
                                       (remote, rp, abi.REMOTE_ADDRESS, 8)):
        if not flags & flag:
            host = "*"
        else:
            parsed = ipaddress.ip_address(address[:4] if family == 4 else address)
            if flags & abi.PREFIXED:
                prefix = (reserved >> shift) & 0xff
                host = str(ipaddress.ip_network(f"{parsed}/{prefix}", strict=False))
            else:
                host = str(parsed)
        endpoints.append(f"[{host}]:{port or '*'}")
    name = label.decode("utf-16-le", errors="replace").rstrip("\x00")
    endpoints_text = f"#{rid} {endpoints[0]} → {endpoints[1]}" + ("（全匹配）" if flags & abi.MATCH_ALL else "")
    return {"key": f"callout:{rid}", "DisplayName": (f"{name} {endpoints_text}" if name else endpoints_text)
            + (f" PID {pid}" if pid else "") + ("（指定应用）" if size else ""),
            "Direction": "Inbound" if direction else "Outbound", "Enabled": bool(flags & abi.ENABLED),
            "Action": "Block" if action == abi.ACTIONS["BLOCK"] else "Permit",
            "Protocol": next((name for name, code in abi.PROTOCOLS.items() if code == protocol), str(protocol)),
            "backend": _DRIVER, "managed_by": "network-control" if is_netctl_row(row) else "wfp-guard"}


def status() -> dict:
    driver = abi.driver_status()
    backend = _DRIVER if driver["ready"] else _FIREWALL
    fallback = wfp.list_rules()
    rows = [{**row, "key": row["DisplayName"], "backend": _FIREWALL} for row in fallback.get("rules", [])]
    warning = fallback.get("error", "")
    if driver["ready"]:
        try:
            with abi.WfpClient() as client:
                _, records = client.rules()
            rows.extend(_display(row) for row in records)
        except OSError as exc:
            warning = f"{warning} 驱动规则读取失败：{exc}".strip()
    return {"ok": driver["ready"] or fallback["ok"], "backend": backend,
            "driver_status": driver, "fallback": backend == _FIREWALL,
            "error": warning, "rules": rows}


def _require_ready(client: abi.WfpClient) -> dict:
    version = client.version()
    if not version["ready"]:
        raise OSError(f"DreamAVWfp 未就绪：{version['engine_status']}")
    return version


def _normalize_guard_label(name: object, default: str) -> tuple[str | None, str | None]:
    label = str(name or "").strip() or default
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in label):
        return None, "规则名不能包含控制字符且最多 63 个字符"
    try:
        encoded = label.encode("utf-16-le")
    except UnicodeEncodeError:
        return None, "规则名包含无效的 Unicode 字符"
    if len(encoded) >= 128:
        return None, "规则名不能包含控制字符且最多 63 个字符"
    return label, None


def _lease_display(lease: dict, *, process_id: int = 0, program: str = "",
                   label: str = "", ttl_seconds: int = 0) -> dict:
    direction = str(lease.get("direction") or "both")
    direction_text = {"both": "出/入站", "outbound": "出站", "inbound": "入站"}.get(direction, direction)
    target = f"PID {process_id}" if process_id else (program.replace("/", "\\").rsplit("\\", 1)[-1] or "AppId")
    title = f"隔离租约 #{lease['lease_id']} {label}".strip()
    if ttl_seconds:
        title += f" TTL {ttl_seconds}s"
    return {
        "key": f"lease:{lease['lease_id']}", "DisplayName": f"{title} {direction_text} {target}",
        "Direction": {"both": "Both", "outbound": "Outbound", "inbound": "Inbound"}.get(direction, direction),
        "Enabled": True, "Action": "Block", "Protocol": "ANY", "backend": _DRIVER,
        "managed_by": "wfp-guard", "lease": True, "lease_id": lease["lease_id"],
        "ttl_seconds": ttl_seconds, "expires": lease.get("expires", ""),
        "process_id": process_id, "app_id": program, "matches": lease.get("matches", 0),
    }


def events(after_sequence: int = 0, max_count: int = 0) -> dict:
    """读取 DreamAVWfp 内核阻断事件环形队列（仅 BLOCK 命中）。"""
    try:
        with abi.WfpClient() as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("events"):
                return {"ok": False, "unsupported": True,
                        "error": "DreamAVWfp 驱动过旧，不支持阻断事件遥测（需要 1.2.1 或更高版本）"}
            data = client.events(after_sequence, max_count)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, **data}


def clear_events() -> dict:
    try:
        with abi.WfpClient(write=True) as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("events"):
                return {"ok": False, "unsupported": True,
                        "error": "DreamAVWfp 驱动过旧，不支持阻断事件遥测（需要 1.2.1 或更高版本）"}
            client.clear_events()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER}


def _next_rule_id(existing: set[int]) -> int:
    rule_id = uuid.uuid4().int & 0xffffffff
    while not rule_id or rule_id in existing or abi.NETWORK_ID_START <= rule_id < abi.NETWORK_ID_LIMIT:
        rule_id = uuid.uuid4().int & 0xffffffff
    return rule_id


def contain_process(process_id: int = 0, program: str = "", direction: str = "both",
                    name: str = "", priority: int = 0x7FFFFFFF, ttl_seconds: int = 0) -> dict:
    """按 PID 和/或程序 AppId 在 DreamAVWfp 中立即隔离进程网络（出/入站阻断）。

    DreamAVWfp 1.3.0+ 使用内核托管的**瞬时隔离租约**：优先级高于静态规则表，
    按 PID 绑定的租约在该进程退出时由内核自动回收，可选 TTL 到点自动失效。
    旧驱动回退为静态规则表（``mode="static"``），但不能接受非零 TTL。
    返回 ``keys`` 列表（``lease:<id>`` 或 ``callout:<id>``），释放时调用 :func:`unblock`。
    驱动未就绪时明确失败，不静默回退到仅按 IP 的 Windows 防火墙路径。
    """
    if type(process_id) is bool or not isinstance(process_id, int) or not 0 <= process_id < (1 << 64):
        return {"ok": False, "error": "process_id 必须是 0..2**64-1 的整数"}
    if type(ttl_seconds) is bool or not isinstance(ttl_seconds, int) or not 0 <= ttl_seconds <= abi.LEASE_TTL_MAX:
        return {"ok": False, "error": f"ttl_seconds 必须是 0..{abi.LEASE_TTL_MAX} 的整数"}
    program = str(program or "").strip()
    if not process_id and not program:
        return {"ok": False, "error": "必须提供 process_id 或 program 至少一项"}
    direction = str(direction or "both").strip().lower()
    if direction == "both":
        directions = ("outbound", "inbound")
    elif direction in ("outbound", "inbound"):
        directions = (direction,)
    else:
        return {"ok": False, "error": "direction 只能是 both/outbound/inbound"}
    lease_flags = abi.LEASE_BOTH if direction == "both" else (
        abi.LEASE_OUTBOUND if direction == "outbound" else abi.LEASE_INBOUND)
    label = str(name or "").strip()
    if not label:
        if process_id:
            label = f"Contain-PID-{process_id}"
        else:
            basename = program.replace("/", "\\").rsplit("\\", 1)[-1]
            label = f"Contain-{basename}"[:63]
    if len(label) > 63:
        return {"ok": False, "error": "规则名最多 63 个字符"}
    selected = _DRIVER if abi.driver_status()["ready"] else _FIREWALL
    if selected != _DRIVER:
        return {"ok": False, "error": "按进程网络隔离需要 DreamAVWfp 驱动就绪，未回退到仅按 IP 的防火墙"}
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if (version.get("capabilities") or {}).get("leases"):
                app = abi.application_id(program) if program else b""
                lease = client.contain_lease(process_id, app, lease_flags, ttl_seconds, label)
                key = f"lease:{lease['lease_id']}"
                return {"ok": True, "backend": _DRIVER, "mode": "lease", "keys": [key],
                        "lease": lease,
                        "flow_eviction": bool((version.get("capabilities") or {}).get("flow_eviction")),
                        "rules": [_lease_display(lease, process_id=process_id, program=program,
                                                 label=label, ttl_seconds=ttl_seconds)]}
            if ttl_seconds:
                return {"ok": False, "unsupported": True,
                        "error": "DreamAVWfp 驱动过旧，不支持内核隔离租约（需要 1.3.0 或更高版本），"
                                 "无法安全执行带 TTL 的进程隔离"}
            for attempt in range(3):
                generation, rows = client.rules()
                if len(rows) + len(directions) > abi.MAX_RULES:
                    return {"ok": False, "error": f"WFP 规则总数将超过上限 {abi.MAX_RULES}"}
                existing = {abi.RULE.unpack(row)[1] for row in rows}
                new_rows: list[bytes] = []
                for item_direction in directions:
                    rule_id = _next_rule_id(existing)
                    existing.add(rule_id)
                    new_rows.append(abi.pack_rule(
                        rule_id, direction=item_direction, action="BLOCK",
                        process_id=process_id, program=program,
                        priority=priority, name=label,
                    ))
                try:
                    client.set_rules([*rows, *new_rows], generation)
                except OSError as exc:
                    if getattr(exc, "winerror", None) != abi.ERROR_REVISION_MISMATCH or attempt == 2:
                        raise
                    continue
                displayed = [_display(row) for row in new_rows]
                return {"ok": True, "backend": _DRIVER, "mode": "static",
                        "keys": [item["key"] for item in displayed],
                        "rules": displayed}
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"进程网络隔离失败：{type(exc).__name__}: {exc}"}
    return {"ok": False, "error": "进程网络隔离失败：规则并发修改，重试后仍冲突"}


def leases() -> dict:
    """读取 DreamAVWfp 内核托管的活动隔离租约（不包含静态规则表）。"""
    try:
        with abi.WfpClient() as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("leases"):
                return {"ok": False, "unsupported": True,
                        "error": "DreamAVWfp 驱动过旧，不支持内核隔离租约（需要 1.3.0 或更高版本）"}
            data = client.leases()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, **data}


def flow_stats() -> dict:
    """读取 DreamAVWfp TCP 流跟踪与租约追断统计（需要 1.4.0+）。"""
    try:
        with abi.WfpClient() as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("flow_eviction"):
                return {"ok": False, "unsupported": True,
                        "error": "DreamAVWfp 驱动过旧，不支持流感知租约追断（需要 1.4.0 或更高版本）"}
            data = client.flow_stats()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, **data}


def _unsupported_lockdown() -> dict:
    return {"ok": False, "unsupported": True,
            "error": "DreamAVWfp 驱动过旧，不支持内核网络应急锁定（需要 1.5.0 或更高版本）"}


def lockdown_status() -> dict:
    """读取 DreamAVWfp 内核应急网络锁定状态（需要 1.5.0+）。"""
    try:
        with abi.WfpClient() as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("lockdown"):
                return _unsupported_lockdown()
            data = client.lockdown()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "lockdown": data}


def enable_lockdown(ttl_seconds: int = 0, allow_process_ids: object = (),
                    name: str = "") -> dict:
    """启用内核托管的应急网络锁定：除回环与白名单 PID 外，阻断所有出入站。

    ``ttl_seconds=0`` 表示持续到显式释放；PID 白名单最多 8 个且进程退出后
    内核自动移除，避免 PID 复用误放行。创建时会追断已建立的未放行 TCP 流。
    """
    if type(ttl_seconds) is bool or not isinstance(ttl_seconds, int) or \
            not 0 <= ttl_seconds <= abi.LEASE_TTL_MAX:
        return {"ok": False, "error": f"ttl_seconds 必须是 0..{abi.LEASE_TTL_MAX} 的整数"}
    if isinstance(allow_process_ids, (int, str)) or allow_process_ids is None:
        return {"ok": False, "error": "allow_process_ids 必须是 PID 列表"}
    pids: list[int] = []
    try:
        values = list(allow_process_ids)
    except TypeError:
        return {"ok": False, "error": "allow_process_ids 必须是 PID 列表"}
    for value in values:
        if type(value) is bool or not isinstance(value, int) or not 0 < value < (1 << 32):
            return {"ok": False, "error": "allow_process_ids 必须是 1..2**32-1 的 PID"}
        if value in pids:
            return {"ok": False, "error": "allow_process_ids 不能重复"}
        pids.append(value)
    if len(pids) > abi.MAX_LOCKDOWN_ALLOW_PIDS:
        return {"ok": False, "error": f"allow_process_ids 最多 {abi.MAX_LOCKDOWN_ALLOW_PIDS} 个"}
    label, error = _normalize_guard_label(name, "Network-Lockdown")
    if error:
        return {"ok": False, "error": error}
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("lockdown"):
                return _unsupported_lockdown()
            data = client.set_lockdown(ttl_seconds, pids, label)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"启用网络应急锁定失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "mode": "kernel_lockdown",
            "key": "lockdown", "lockdown": data}


def release_lockdown() -> dict:
    """解除内核应急网络锁定（幂等）。"""
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("lockdown"):
                return _unsupported_lockdown()
            client.clear_lockdown()
            data = client.lockdown()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"解除网络应急锁定失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "released": True, "lockdown": data}


def _unsupported_egress_guard() -> dict:
    return {"ok": False, "unsupported": True,
            "error": "DreamAVWfp 驱动过旧，不支持内核出口速度守卫（需要 1.6.0 或更高版本）"}


def egress_guard_status() -> dict:
    """读取 DreamAVWfp 内核出口速度守卫状态（需要 1.6.0+）。"""
    try:
        with abi.WfpClient() as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("egress_guard"):
                return _unsupported_egress_guard()
            data = client.egress_guard()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "egress_guard": data}


def enable_egress_guard(*, mode: str = "monitor", window_seconds: int = 10,
                        connection_threshold: int = 64, target_threshold: int = 12,
                        cooldown_seconds: int = 30, allow_process_ids: object = (),
                        evict: bool = False, name: str = "") -> dict:
    """配置内核出口连接频率/目标分散度守卫（需要 1.6.0+）。

    ``mode=monitor`` 仅做窗口内遥测并发射一次 VELOCITY 事件；``mode=brake``
    还会阻断该 PID 的出口连接 ``cooldown_seconds`` 秒，并在 ``evict=True``
    时追断其既有出站 TCP 流。PID 0..4、回环与 allow_process_ids 不参与评估。
    """
    if not isinstance(mode, str) or mode.strip().lower() not in abi.EGRESS_MODES:
        return {"ok": False, "error": "mode 必须是 off/monitor/brake"}
    mode_name = mode.strip().lower()
    if mode_name == "off":
        return release_egress_guard()
    ranges = (
        ("window_seconds", window_seconds, 1, abi.EGRESS_WINDOW_MAX),
        ("connection_threshold", connection_threshold, 1, abi.EGRESS_CONNECTIONS_MAX),
        ("target_threshold", target_threshold, 1, abi.MAX_EGRESS_TARGETS),
    )
    for field, value, low, high in ranges:
        if type(value) is bool or not isinstance(value, int) or not low <= value <= high:
            return {"ok": False, "error": f"{field} 必须是 {low}..{high} 的整数"}
    low = 1 if mode_name == "brake" else 0
    if type(cooldown_seconds) is bool or not isinstance(cooldown_seconds, int) or \
            not low <= cooldown_seconds <= abi.EGRESS_COOLDOWN_MAX:
        return {"ok": False, "error":
                f"cooldown_seconds 必须是 {low}..{abi.EGRESS_COOLDOWN_MAX} 的整数"}
    if not isinstance(evict, bool):
        return {"ok": False, "error": "evict 必须是布尔值"}
    if isinstance(allow_process_ids, (int, str, bytes)) or allow_process_ids is None:
        return {"ok": False, "error": "allow_process_ids 必须是 PID 列表"}
    pids: list[int] = []
    try:
        values = list(allow_process_ids)
    except TypeError:
        return {"ok": False, "error": "allow_process_ids 必须是 PID 列表"}
    for value in values:
        if type(value) is bool or not isinstance(value, int) or not 0 < value < (1 << 32):
            return {"ok": False, "error": "allow_process_ids 必须是 1..2**32-1 的 PID"}
        if value in pids:
            return {"ok": False, "error": "allow_process_ids 不能重复"}
        pids.append(value)
    if len(pids) > abi.MAX_EGRESS_ALLOW_PIDS:
        return {"ok": False, "error": f"allow_process_ids 最多 {abi.MAX_EGRESS_ALLOW_PIDS} 个"}
    label, error = _normalize_guard_label(name, "Egress-Velocity-Guard")
    if error:
        return {"ok": False, "error": error}
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("egress_guard"):
                return _unsupported_egress_guard()
            data = client.set_egress_guard(
                mode=mode_name, window_seconds=window_seconds,
                connection_threshold=connection_threshold, target_threshold=target_threshold,
                cooldown_seconds=cooldown_seconds, allow_process_ids=pids,
                evict=evict, name=label)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"启用出口速度守卫失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "mode": "kernel_egress_guard",
            "key": "egress_guard", "egress_guard": data}


def release_egress_guard() -> dict:
    """关闭并清空内核出口速度守卫（幂等）。"""
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("egress_guard"):
                return _unsupported_egress_guard()
            client.clear_egress_guard()
            data = client.egress_guard()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"关闭出口速度守卫失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "released": True, "egress_guard": data}


def _unsupported_sweep_guard() -> dict:
    return {"ok": False, "unsupported": True,
            "error": "DreamAVWfp 驱动过旧，不支持内核入站扫描守卫（需要 1.7.0 或更高版本）"}


def sweep_guard_status() -> dict:
    """读取 DreamAVWfp 内核入站扫描守卫状态（需要 1.7.0+）。"""
    try:
        with abi.WfpClient() as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("sweep_guard"):
                return _unsupported_sweep_guard()
            data = client.sweep_guard()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "sweep_guard": data}


def enable_sweep_guard(*, mode: str = "monitor", window_seconds: int = 10,
                       connection_threshold: int = 64, port_threshold: int = 12,
                       cooldown_seconds: int = 60, allow_sources: object = (),
                       evict: bool = False, name: str = "") -> dict:
    """配置内核入站扫描/端口探测守卫（需要 1.7.0+）。

    ``mode=monitor`` 仅按来源地址窗口统计并发射一次 SWEEP 事件；``mode=brake``
    阻断该来源地址后续入站连接 ``cooldown_seconds`` 秒，``evict=True`` 时追断其
    既有入站 TCP 流。回环、未指定/组播来源与 allow_sources 不评估。
    """
    if not isinstance(mode, str) or mode.strip().lower() not in abi.SWEEP_MODES:
        return {"ok": False, "error": "mode 必须是 off/monitor/brake"}
    mode_name = mode.strip().lower()
    if mode_name == "off":
        return release_sweep_guard()
    ranges = (
        ("window_seconds", window_seconds, 1, abi.SWEEP_WINDOW_MAX),
        ("connection_threshold", connection_threshold, 1, abi.SWEEP_CONNECTIONS_MAX),
        ("port_threshold", port_threshold, 1, abi.MAX_SWEEP_PORTS),
    )
    for field, value, low, high in ranges:
        if type(value) is bool or not isinstance(value, int) or not low <= value <= high:
            return {"ok": False, "error": f"{field} 必须是 {low}..{high} 的整数"}
    low = 1 if mode_name == "brake" else 0
    if type(cooldown_seconds) is bool or not isinstance(cooldown_seconds, int) or \
            not low <= cooldown_seconds <= abi.SWEEP_COOLDOWN_MAX:
        return {"ok": False, "error":
                f"cooldown_seconds 必须是 {low}..{abi.SWEEP_COOLDOWN_MAX} 的整数"}
    if not isinstance(evict, bool):
        return {"ok": False, "error": "evict 必须是布尔值"}
    if isinstance(allow_sources, (int, str, bytes)) or allow_sources is None:
        return {"ok": False, "error": "allow_sources 必须是 IP 地址列表"}
    try:
        values = list(allow_sources)
    except TypeError:
        return {"ok": False, "error": "allow_sources 必须是 IP 地址列表"}
    sources: list[str] = []
    for value in values:
        try:
            _, _, _, canonical = abi._sweep_source_parts(value)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if canonical in sources:
            return {"ok": False, "error": "allow_sources 不能重复"}
        sources.append(canonical)
    if len(sources) > abi.MAX_SWEEP_ALLOW_SOURCES:
        return {"ok": False, "error": f"allow_sources 最多 {abi.MAX_SWEEP_ALLOW_SOURCES} 个"}
    label, error = _normalize_guard_label(name, "Inbound-Sweep-Guard")
    if error:
        return {"ok": False, "error": error}
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("sweep_guard"):
                return _unsupported_sweep_guard()
            data = client.set_sweep_guard(
                mode=mode_name, window_seconds=window_seconds,
                connection_threshold=connection_threshold, port_threshold=port_threshold,
                cooldown_seconds=cooldown_seconds, allow_sources=sources,
                evict=evict, name=label)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"启用入站扫描守卫失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "mode": "kernel_sweep_guard",
            "key": "sweep_guard", "sweep_guard": data}


def release_sweep_guard() -> dict:
    """关闭并清空内核入站扫描守卫（幂等）。"""
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("sweep_guard"):
                return _unsupported_sweep_guard()
            client.clear_sweep_guard()
            data = client.sweep_guard()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"关闭入站扫描守卫失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "released": True, "sweep_guard": data}


def _unsupported_port_scan_guard() -> dict:
    return {"ok": False, "unsupported": True,
            "error": "DreamAVWfp 驱动过旧，不支持内核出站端口扫描守卫（需要 1.8.0 或更高版本）"}


def port_scan_guard_status() -> dict:
    """读取 DreamAVWfp 内核出站端口扫描守卫状态（需要 1.8.0+）。"""
    try:
        with abi.WfpClient() as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("port_scan_guard"):
                return _unsupported_port_scan_guard()
            data = client.port_scan_guard()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "port_scan_guard": data}


def enable_port_scan_guard(*, mode: str = "monitor", window_seconds: int = 10,
                           host_threshold: int = 8, port_threshold: int = 16,
                           cooldown_seconds: int = 60, allow_process_ids: object = (),
                           evict: bool = False, name: str = "") -> dict:
    """配置内核出站端口扫描/横向探测守卫（需要 1.8.0+）。

    ``mode=monitor`` 按 PID 统计窗口内去重远端主机数与远端端口数并发射一次
    PORT_SCAN 事件；``mode=brake`` 阻断该 PID 后续出站连接 ``cooldown_seconds``
    秒，并在 ``evict=True`` 时追断其既有出站 TCP 流。PID 0..4、回环地址、
    未指定/组播/广播目标与 allow_process_ids 不参与评估。
    """
    if not isinstance(mode, str) or mode.strip().lower() not in abi.PORT_SCAN_MODES:
        return {"ok": False, "error": "mode 必须是 off/monitor/brake"}
    mode_name = mode.strip().lower()
    if mode_name == "off":
        return release_port_scan_guard()
    ranges = (
        ("window_seconds", window_seconds, 1, abi.PORT_SCAN_WINDOW_MAX),
        ("host_threshold", host_threshold, 1, abi.MAX_PORT_SCAN_HOSTS),
        ("port_threshold", port_threshold, 1, abi.MAX_PORT_SCAN_PORTS),
    )
    for field, value, low, high in ranges:
        if type(value) is bool or not isinstance(value, int) or not low <= value <= high:
            return {"ok": False, "error": f"{field} 必须是 {low}..{high} 的整数"}
    low = 1 if mode_name == "brake" else 0
    if type(cooldown_seconds) is bool or not isinstance(cooldown_seconds, int) or \
            not low <= cooldown_seconds <= abi.PORT_SCAN_COOLDOWN_MAX:
        return {"ok": False, "error":
                f"cooldown_seconds 必须是 {low}..{abi.PORT_SCAN_COOLDOWN_MAX} 的整数"}
    if not isinstance(evict, bool):
        return {"ok": False, "error": "evict 必须是布尔值"}
    if isinstance(allow_process_ids, (int, str, bytes)) or allow_process_ids is None:
        return {"ok": False, "error": "allow_process_ids 必须是 PID 列表"}
    pids: list[int] = []
    try:
        values = list(allow_process_ids)
    except TypeError:
        return {"ok": False, "error": "allow_process_ids 必须是 PID 列表"}
    for value in values:
        if type(value) is bool or not isinstance(value, int) or not 0 < value < (1 << 32):
            return {"ok": False, "error": "allow_process_ids 必须是 1..2**32-1 的 PID"}
        if value in pids:
            return {"ok": False, "error": "allow_process_ids 不能重复"}
        pids.append(value)
    if len(pids) > abi.MAX_PORT_SCAN_ALLOW_PIDS:
        return {"ok": False, "error":
                f"allow_process_ids 最多 {abi.MAX_PORT_SCAN_ALLOW_PIDS} 个"}
    label, error = _normalize_guard_label(name, "Port-Scan-Guard")
    if error:
        return {"ok": False, "error": error}
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("port_scan_guard"):
                return _unsupported_port_scan_guard()
            data = client.set_port_scan_guard(
                mode=mode_name, window_seconds=window_seconds,
                host_threshold=host_threshold, port_threshold=port_threshold,
                cooldown_seconds=cooldown_seconds, allow_process_ids=pids,
                evict=evict, name=label)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"启用端口扫描守卫失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "mode": "kernel_port_scan_guard",
            "key": "port_scan_guard", "port_scan_guard": data}


def release_port_scan_guard() -> dict:
    """关闭并清空内核出站端口扫描守卫（幂等）。"""
    try:
        with abi.WfpClient(write=True) as client:
            version = _require_ready(client)
            if not (version.get("capabilities") or {}).get("port_scan_guard"):
                return _unsupported_port_scan_guard()
            client.clear_port_scan_guard()
            data = client.port_scan_guard()
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"关闭端口扫描守卫失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "released": True, "port_scan_guard": data}


def release_lease(lease_id: int) -> dict:
    if type(lease_id) is bool or not isinstance(lease_id, int) or not 0 < lease_id < (1 << 32):
        return {"ok": False, "error": "lease_id 必须是 0..2**32-1 的整数"}
    try:
        with abi.WfpClient(write=True) as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("leases"):
                return {"ok": False, "unsupported": True,
                        "error": "DreamAVWfp 驱动过旧，不支持内核隔离租约（需要 1.3.0 或更高版本）"}
            client.release_lease(lease_id)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"释放隔离租约失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "released": lease_id, "lease_id": lease_id}


def renew_lease(lease_id: int, ttl_seconds: int) -> dict:
    if type(lease_id) is bool or not isinstance(lease_id, int) or not 0 < lease_id < (1 << 32):
        return {"ok": False, "error": "lease_id 必须是 0..2**32-1 的整数"}
    if type(ttl_seconds) is bool or not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= abi.LEASE_TTL_MAX:
        return {"ok": False, "error": f"ttl_seconds 必须是 1..{abi.LEASE_TTL_MAX} 的整数"}
    try:
        with abi.WfpClient(write=True) as client:
            version = client.version()
            if not version["ready"]:
                return {"ok": False, "error": f"DreamAVWfp 未就绪：{version['engine_status']}"}
            if not (version.get("capabilities") or {}).get("leases"):
                return {"ok": False, "unsupported": True,
                        "error": "DreamAVWfp 驱动过旧，不支持内核隔离租约（需要 1.3.0 或更高版本）"}
            lease = client.renew_lease(lease_id, ttl_seconds)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"续约隔离租约失败：{type(exc).__name__}: {exc}"}
    return {"ok": True, "backend": _DRIVER, "lease": lease}


def block(remote_address: str = "", remote_port: int | str = "", protocol: str = "TCP",
          direction: str = "Outbound", program: str = "", name: str = "", backend: str = "",
          local_port: int | str = "") -> dict:
    checked = wfp.validate_rule(remote_address, remote_port, protocol, direction, program,
                                local_port=local_port)
    if not checked["ok"]:
        return checked
    selected = _DRIVER if abi.driver_status()["ready"] else _FIREWALL
    if checked["local_port"] and selected == _DRIVER:
        # 自定义驱动规则结构只带远端端口，不伪造本机端口语义；本机端口阻断走系统防火墙。
        result = wfp.block(checked["address"], checked["port"], checked["protocol"],
                           checked["direction"], checked["program"], name,
                           local_port=checked["local_port"])
        if result.get("ok"):
            result["fallback_reason"] = "自定义驱动不支持本机端口选择器，已回退 Windows 防火墙"
        return result
    if backend and backend != selected:
        return {"ok": False, "error": "网络后端已切换，请刷新后重试"}
    if selected == _FIREWALL:
        return wfp.block(remote_address, remote_port, protocol, direction, program, name,
                         local_port=local_port)
    with abi.WfpClient(write=True) as client:
        _require_ready(client)
        generation, rows = client.rules()
        existing = {abi.RULE.unpack(row)[1] for row in rows}
        rule_id = _next_rule_id(existing)
        rule = abi.pack_rule(rule_id, direction=checked["direction"], protocol=checked["protocol"],
                             remote_address=checked["address"], remote_port=checked["port"],
                             program=checked["program"], name=name)
        client.set_rules([*rows, rule], generation)
        return {"ok": True, "backend": _DRIVER, "rule": _display(rule)}


def unblock(key: str) -> dict:
    if key.startswith("lease:"):
        try:
            lease_id = int(key.removeprefix("lease:"))
        except ValueError:
            return {"ok": False, "error": "无效的隔离租约键"}
        result = release_lease(lease_id)
        if result.get("ok"):
            return {"ok": True, "backend": _DRIVER, "removed": key, "mode": "lease",
                    "lease_id": lease_id}
        return result
    if not key.startswith("callout:"):
        return wfp.unblock(key)
    rid = int(key.removeprefix("callout:"))
    with abi.WfpClient(write=True) as client:
        generation, rows = client.rules()
        target = next((row for row in rows if abi.RULE.unpack(row)[1] == rid), None)
        if target is None:
            return {"ok": False, "error": "规则不存在或已更改"}
        if is_netctl_row(target):
            return {"ok": False, "error": "该规则由网络控制管理，请到网络控制面板修改策略"}
        retained = [row for row in rows if abi.RULE.unpack(row)[1] != rid]
        client.set_rules(retained, generation)
        return {"ok": True, "backend": _DRIVER, "removed": key}


def clear(backend: str) -> dict:
    if backend == _FIREWALL:
        return wfp.clear()
    if backend != _DRIVER:
        return {"ok": False, "error": "请先刷新并确认要清理的网络后端"}
    with abi.WfpClient(write=True) as client:
        generation, rows = client.rules()
        owned, retained = split_owned(rows)
        if retained:
            for attempt in range(3):
                try:
                    client.set_rules(owned, generation)
                    break
                except OSError as exc:
                    if getattr(exc, "winerror", None) != abi.ERROR_REVISION_MISMATCH or attempt == 2:
                        raise
                    generation, rows = client.rules()
                    owned, retained = split_owned(rows)
        return {"ok": True, "backend": _DRIVER, "removed": len(retained),
                "preserved_network_control": len(owned)}
