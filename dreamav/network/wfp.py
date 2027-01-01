"""WFP-backed host firewall rules for DreamAV.

This module uses Windows Firewall cmdlets, which are implemented on top of the
Windows Filtering Platform (WFP). It is a packet/IP/port filter, not an
application-layer HTTP/DNS parser and not a custom WFP callout driver.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import subprocess
from typing import Any

PREFIX = "DreamAV-WFP-"


def _ps_quote(value: str) -> str:
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))"


def _run(script: str, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )


def _parse_port(raw: int | str, label: str = "端口") -> tuple[int, str]:
    text = str(raw or "").strip()
    if not text:
        return 0, ""
    try:
        port = int(text)
    except ValueError:
        return 0, f"{label}必须是数字"
    if port < 0 or port > 65535:
        return 0, f"{label}必须在 0..65535，0 表示任意"
    return port, ""


def validate_rule(remote_address: str = "", remote_port: int | str = "",
                  protocol: str = "TCP", direction: str = "Outbound",
                  program: str = "", local_port: int | str = "") -> dict[str, Any]:
    address = str(remote_address or "").strip()
    if address:
        try:
            if "%" in address:
                raise ValueError("scope ID")
            address = str(ipaddress.ip_address(address))
        except ValueError:
            return {"ok": False, "error": "远端地址必须是无区域编号的 IPv4/IPv6 地址"}
    port, error = _parse_port(remote_port, "端口")
    if error:
        return {"ok": False, "error": error}
    bound_port, error = _parse_port(local_port, "本机端口")
    if error:
        return {"ok": False, "error": error}
    protocol = str(protocol or "TCP").upper()
    if protocol not in ("TCP", "UDP", "ANY"):
        return {"ok": False, "error": "协议只能是 TCP/UDP/ANY"}
    direction = str(direction or "Outbound").capitalize()
    if direction not in ("Outbound", "Inbound"):
        return {"ok": False, "error": "方向只能是 Outbound/Inbound"}
    if not address and not port and not bound_port and not str(program or "").strip():
        return {"ok": False, "error": "至少填写远端地址、端口或程序"}
    return {"ok": True, "address": address, "port": port, "local_port": bound_port,
            "protocol": protocol, "direction": direction,
            "program": str(program or "").strip()}


def status() -> dict[str, Any]:
    try:
        script = (
            "$svc=Get-Service mpssvc -ErrorAction SilentlyContinue;"
            "$rules=Get-NetFirewallRule -DisplayName 'DreamAV-WFP-*' -ErrorAction SilentlyContinue;"
            "[pscustomobject]@{service=if($svc){$svc.Status.ToString()}else{'missing'};"
            "count=@($rules).Count}|ConvertTo-Json -Compress"
        )
        proc = _run(script)
        data = json.loads(proc.stdout.strip() or "{}")
        return {"ok": True, "backend": "windows-firewall/wfp",
                "admin": True, "service": data.get("service", ""),
                "count": int(data.get("count") or 0), "prefix": PREFIX}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def list_rules() -> dict[str, Any]:
    try:
        script = (
            "$rules=Get-NetFirewallRule -ErrorAction Stop |"
            " Where-Object { $_.DisplayName -like 'DreamAV-WFP-*' } |"
            " Select-Object DisplayName,Enabled,Direction,Action |"
            " ConvertTo-Json -Compress; $rules"
        )
        proc = _run(script)
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or "防火墙规则读取失败").strip()[:500]}
        raw = proc.stdout.strip()
        if not raw:
            return {"ok": True, "rules": []}
        data = json.loads(raw)
        rows = data if isinstance(data, list) else [data]
        return {"ok": True, "rules": rows}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def block(remote_address: str = "", remote_port: int | str = "",
          protocol: str = "TCP", direction: str = "Outbound",
          program: str = "", name: str = "", local_port: int | str = "") -> dict[str, Any]:
    checked = validate_rule(remote_address, remote_port, protocol, direction, program,
                            local_port=local_port)
    if not checked["ok"]:
        return checked
    import uuid
    display = PREFIX + (str(name or "").strip()[:60] or uuid.uuid4().hex[:8])
    parts = [
        "New-NetFirewallRule",
        f"-DisplayName {_ps_quote(display)}",
        f"-Direction {checked['direction']}",
        "-Action Block",
        "-Profile Any",
        "-Enabled True",
    ]
    if checked["address"]:
        parts.append(f"-RemoteAddress {_ps_quote(checked['address'])}")
    if checked["port"] or checked["local_port"]:
        if checked["protocol"] == "ANY":
            return {"ok": False, "error": "Windows 防火墙的端口规则需要指定 TCP 或 UDP"}
        parts.append(f"-Protocol {checked['protocol']}")
        if checked["local_port"]:
            parts.append(f"-LocalPort {checked['local_port']}")
        if checked["port"]:
            parts.append(f"-RemotePort {checked['port']}")
    elif checked["protocol"] != "ANY":
        parts.append(f"-Protocol {checked['protocol']}")
    if checked["program"]:
        parts.append(f"-Program {_ps_quote(checked['program'])}")
    script = " ".join(parts) + " -ErrorAction Stop; Write-Output 'created'"
    try:
        proc = _run(script, timeout=30)
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or proc.stdout or "防火墙规则创建失败").strip()[:500]}
        return {"ok": True, "rule": {"DisplayName": display,
                                    "Direction": checked["direction"],
                                    "Action": "Block",
                                    "LocalPort": checked["local_port"] or None,
                                    "RemotePort": checked["port"] or None},
                "backend": "windows-firewall/wfp"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def unblock(display_name: str) -> dict[str, Any]:
    name = str(display_name or "").strip()
    if not name.startswith(PREFIX):
        return {"ok": False, "error": "只能删除 DreamAV-WFP- 前缀的规则"}
    try:
        proc = _run("$name=" + _ps_quote(name) + "; "
                    "$rules=Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.DisplayName -eq $name }; "
                    "if (-not $rules) { throw 'DreamAV firewall rule not found.' }; "
                    "$rules | Remove-NetFirewallRule -ErrorAction Stop", timeout=30)
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or proc.stdout or "删除失败").strip()[:500]}
        return {"ok": True, "removed": name}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def clear() -> dict[str, Any]:
    try:
        proc = _run("$rules=Get-NetFirewallRule -ErrorAction Stop | "
                    "Where-Object { $_.DisplayName -like 'DreamAV-WFP-*' }; "
                    "$rules | Remove-NetFirewallRule -ErrorAction Stop; 'ok'", timeout=30)
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or proc.stdout or "清理失败").strip()[:500]}
        return {"ok": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
