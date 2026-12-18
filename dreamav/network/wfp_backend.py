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
        rule_id = uuid.uuid4().int & 0xffffffff
        while not rule_id or rule_id in existing or abi.NETWORK_ID_START <= rule_id < abi.NETWORK_ID_LIMIT:
            rule_id = uuid.uuid4().int & 0xffffffff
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
