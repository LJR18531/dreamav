from __future__ import annotations

import ipaddress
import uuid

from . import wfp, wfp_client as abi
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


def _require_ready(client: abi.WfpClient) -> None:
    version = client.version()
    if not version["ready"]:
        raise OSError(f"DreamAVWfp 未就绪：{version['engine_status']}")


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
                    name: str = "", priority: int = 0x7FFFFFFF) -> dict:
    """按 PID 和/或程序 AppId 在 DreamAVWfp 中立即隔离进程网络（出/入站阻断）。

    返回 ``keys`` 列表，释放时逐个调用 :func:`unblock`。规则不占用网络控制保留
    编号段，也不修改网络控制规则；驱动未就绪时明确失败，不静默回退到仅按 IP
    的 Windows 防火墙路径。
    """
    if type(process_id) is bool or not isinstance(process_id, int) or not 0 <= process_id < (1 << 64):
        return {"ok": False, "error": "process_id 必须是 0..2**64-1 的整数"}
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
            _require_ready(client)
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
                return {"ok": True, "backend": _DRIVER,
                        "keys": [item["key"] for item in displayed],
                        "rules": displayed}
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"进程网络隔离失败：{type(exc).__name__}: {exc}"}
    return {"ok": False, "error": "进程网络隔离失败：规则并发修改，重试后仍冲突"}


def block(remote_address: str = "", remote_port: int | str = "", protocol: str = "TCP",
          direction: str = "Outbound", program: str = "", name: str = "", backend: str = "") -> dict:
    checked = wfp.validate_rule(remote_address, remote_port, protocol, direction, program)
    if not checked["ok"]:
        return checked
    selected = _DRIVER if abi.driver_status()["ready"] else _FIREWALL
    if backend and backend != selected:
        return {"ok": False, "error": "网络后端已切换，请刷新后重试"}
    if selected == _FIREWALL:
        return wfp.block(remote_address, remote_port, protocol, direction, program, name)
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
