"""只读网络连接视图：列出当前进程的 TCP/UDP 连接，供 GUI 排查可疑外联。

不结束进程、不封 IP、不修改防火墙；无管理员权限时只返回可枚举部分并明确提示。
"""

from __future__ import annotations

import csv
import io
import os
import time
from pathlib import Path
from typing import Any

try:
    import psutil
except Exception:  # noqa: BLE001
    psutil = None  # type: ignore[assignment]

_ACTIVE = {"ESTABLISHED", "SYN_SENT", "SYN_RECV", "CLOSE_WAIT", "LAST_ACK"}
_IGNORE = {"NONE", "TIME_WAIT", "CLOSE", "CLOSING", "DELETE_TCB"}
_SIG_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def _signature_info(path: str) -> dict[str, Any]:
    """缓存签名结果，避免网络自动刷新时反复 WinVerifyTrust。"""
    if not path or not os.path.isfile(path):
        return {"status": "unknown", "publisher": "", "trusted": False}
    key = os.path.normcase(os.path.abspath(path))
    now = time.time()
    cached = _SIG_CACHE.get(key)
    if cached and now - cached[0] < 1800:
        return cached[1]
    result: dict[str, Any] = {"status": "unknown", "publisher": "", "trusted": False}
    try:
        from . import trusted_signers
        from .authstream import verify_authenticode_file
        from .trusted_signers import publisher_match

        info = verify_authenticode_file(path)
        raw = str(getattr(info, "status", "") or "").lower()
        subject = str(getattr(info, "signer_subject", "") or "")
        status = "unknown"
        trusted = False
        if raw == "ok":
            # 摘要一致只证明文件与嵌入证书匹配；证书链也要过本地 WinVerifyTrust，防自签名伪造主体。
            chain_ok = bool(trusted_signers.embedded_chain_valid(path))
            status = "valid" if chain_ok else "invalid-chain"
            trusted = bool(chain_ok and publisher_match(subject))
        elif raw == "mismatch":
            status = "invalid"
        elif raw == "unsigned":
            status = "unsigned"
        elif raw == "unparsable":
            status = "unknown"
        # System32 等大量系统文件是 catalog 签名（PE 内没有证书表）：按哈希查本地 catalog。
        if status in ("unsigned", "unknown") and trusted_signers.catalog_trusted(path):
            status = "valid"
            trusted = True
            subject = subject or "Windows Catalog"
        result = {"status": status, "publisher": subject, "trusted": trusted}
    except Exception:  # noqa: BLE001
        pass
    _SIG_CACHE[key] = (now, result)
    return result


def _user_writable(path: str) -> bool:
    if not path:
        return False
    try:
        target = os.path.normcase(os.path.abspath(path))
    except (OSError, ValueError):
        return False
    roots = []
    for env in ("LOCALAPPDATA", "APPDATA", "TEMP", "USERPROFILE"):
        value = os.environ.get(env)
        if value:
            roots.append(os.path.normcase(os.path.abspath(value)))
    for sub in ("Downloads", "Desktop", "Documents"):
        value = os.environ.get("USERPROFILE")
        if value:
            roots.append(os.path.normcase(os.path.abspath(os.path.join(value, sub))))
    roots.append(r"c:\users\public")
    return any(target == root or target.startswith(root + os.sep) for root in roots)


def _endpoint(addr: Any) -> str:
    if not addr:
        return ""
    try:
        host, port = addr[0], addr[1]
    except (TypeError, IndexError):
        return str(addr)
    host = str(host or "")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}"


def _is_loopback(endpoint: str) -> bool:
    value = endpoint.strip().lower()
    return (value.startswith("127.") or value.startswith("[::1]")
            or value.startswith("::1]") or value == "::1")


def _is_wildcard(endpoint: str) -> bool:
    value = endpoint.strip().lower()
    return (value.startswith("0.0.0.0:") or value.startswith("[::]:")
            or value.startswith("*:"))


def list_connections(*, limit: int = 200, include_loopback: bool = False,
                     include_listening: bool = False,
                     verify_signatures: bool = False) -> dict[str, Any]:
    if psutil is None:
        return {"ok": False, "error": "psutil 不可用", "connections": [], "total": 0}
    if os.name != "nt":
        return {"ok": False, "error": "仅 Windows 提供该视图", "connections": [], "total": 0}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    try:
        raw = psutil.net_connections(kind="inet")
    except Exception as exc:  # noqa: BLE001 - AccessDenied 在非管理员下常见
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                "connections": [], "total": 0}
    names: dict[int, str] = {}
    paths: dict[int, str] = {}
    rows: list[dict[str, Any]] = []
    skipped = 0
    for conn in raw:
        status = str(getattr(conn, "status", "") or "").upper()
        is_udp = str(getattr(conn, "type", "")).endswith("DGRAM")
        listening_udp = bool(include_listening and is_udp and getattr(conn, "laddr", None)
                             and not getattr(conn, "raddr", None))
        if status in _IGNORE or status == "NONE":
            if not listening_udp:
                continue
            status = "LISTEN"
        if not include_listening and status not in _ACTIVE:
            skipped += 1
            continue
        local = _endpoint(getattr(conn, "laddr", None))
        remote = _endpoint(getattr(conn, "raddr", None))
        if not include_loopback and (_is_loopback(local) or _is_loopback(remote)
                                     or (not remote and not include_listening)):
            if status in _ACTIVE and not remote:
                skipped += 1
            continue
        pid = int(getattr(conn, "pid", 0) or 0)
        name = ""
        path = ""
        if pid:
            if pid not in names:
                try:
                    proc = psutil.Process(pid)
                    names[pid] = proc.name()
                    try:
                        paths[pid] = proc.exe()
                    except Exception:  # noqa: BLE001
                        paths[pid] = ""
                except Exception:  # noqa: BLE001
                    names[pid] = ""
                    paths[pid] = ""
            name = names[pid]
            path = paths.get(pid, "")
        sig = _signature_info(path) if verify_signatures else {"status": "", "publisher": "", "trusted": False}
        rows.append({
            "pid": pid,
            "process": name,
            "exe": path,
            "user_writable": _user_writable(path),
            "signature_status": sig.get("status", ""),
            "publisher": sig.get("publisher", ""),
            "trusted_publisher": bool(sig.get("trusted")),
            "local": local,
            "remote": remote,
            "status": status,
            "family": "IPv6" if getattr(conn, "family", None) == 10 else "IPv4",
            "type": "UDP" if str(getattr(conn, "type", "")).endswith("DGRAM") else "TCP",
        })
    rows.sort(key=lambda row: (row["status"] != "ESTABLISHED", row["process"].lower(),
                               row["remote"]))
    total = len(rows)
    return {
        "ok": True,
        "connections": rows[:limit],
        "total": total,
        "truncated": total > limit,
        "skipped": skipped,
        "note": "只读枚举；签名状态是辅助线索，不证明进程安全/恶意；"
                "不封 IP、不修改防火墙；非管理员时部分连接可能不可见。",
    }


# 端口监听暴露巡检：只读查看本机正在监听的 TCP/UDP 端口，不发送探测包。
PORT_SERVICES: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "high", "明文 FTP 文件服务"),
    22: ("SSH", "medium", "SSH 远程 Shell"),
    23: ("Telnet", "critical", "明文 Telnet 远程登录"),
    135: ("RPC", "critical", "Windows RPC 端点映射"),
    137: ("NetBIOS-NS", "high", "NetBIOS 名称服务"),
    138: ("NetBIOS-DGM", "high", "NetBIOS 数据报服务"),
    139: ("NetBIOS-SSN", "critical", "NetBIOS 会话服务"),
    445: ("SMB", "critical", "Windows 文件共享/SMB"),
    1433: ("MSSQL", "high", "Microsoft SQL Server"),
    1521: ("Oracle", "high", "Oracle 数据库监听"),
    2375: ("Docker API", "critical", "未加密 Docker 管理 API"),
    2376: ("Docker TLS", "high", "Docker TLS 管理 API"),
    3306: ("MySQL", "high", "MySQL 数据库"),
    3389: ("RDP", "critical", "Windows 远程桌面"),
    5432: ("PostgreSQL", "high", "PostgreSQL 数据库"),
    5900: ("VNC", "critical", "VNC 远程桌面"),
    5985: ("WinRM", "critical", "Windows 远程管理（HTTP）"),
    5986: ("WinRM TLS", "high", "Windows 远程管理（HTTPS）"),
    6379: ("Redis", "critical", "Redis 缓存/数据库"),
    6443: ("Kubernetes API", "high", "Kubernetes API Server"),
    9200: ("Elasticsearch", "high", "Elasticsearch HTTP API"),
    11211: ("Memcached", "critical", "Memcached 缓存服务"),
    27017: ("MongoDB", "high", "MongoDB 数据库"),
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_EXPOSURE_RANK = {"loopback": 0, "interface": 1, "all": 2}
_EXPOSURE_LABELS = {
    "loopback": "仅本机回环",
    "interface": "指定网卡/局域网可达",
    "all": "全部网卡（含局域网）",
}


def _listening_port(local: str) -> int:
    try:
        return int(str(local or "").rsplit(":", 1)[-1])
    except (TypeError, ValueError):
        return 0


def audit_listening_ports(*, limit: int = 200,
                          connections: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """只读巡检本机监听端口，对暴露在非回环地址上的高危服务分级。

    传入 ``connections`` 时使用给定连接行（用于测试或复用已采集结果）；
    否则只读调用 ``list_connections(include_listening=True)``。不会发包探测、
    不会结束进程、也不会自动修改防火墙或 WFP 规则。
    """
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    if connections is None:
        base = list_connections(limit=1000, include_loopback=True,
                                include_listening=True, verify_signatures=False)
        if not base.get("ok"):
            return {"ok": False, "error": base.get("error", "读取监听端口失败"),
                    "items": [], "total": 0, "exposed": 0, "high_risk": 0,
                    "by_severity": {}, "note": ""}
        rows_in = base.get("connections") or []
        truncated_source = bool(base.get("truncated"))
    else:
        rows_in = list(connections)
        truncated_source = False

    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in rows_in:
        status = str(row.get("status") or "").upper()
        kind = str(row.get("type") or "TCP").upper()
        if status != "LISTEN":
            continue
        local = str(row.get("local") or "").strip()
        port = _listening_port(local)
        if port <= 0:
            continue
        binds = [b for b in str(local).split("|") if b]
        if _is_loopback(local):
            exposure = "loopback"
        elif _is_wildcard(local):
            exposure = "all"
        else:
            exposure = "interface"
        pid = int(row.get("pid") or 0)
        process = str(row.get("process") or "")
        exe = str(row.get("exe") or "")
        key = (kind, port, pid, process.lower(), exe.lower())
        existing = grouped.get(key)
        if existing is None:
            existing = {
                "protocol": kind, "port": port, "pid": pid, "process": process, "exe": exe,
                "binds": [], "exposure": exposure, "user_writable": bool(row.get("user_writable")),
            }
            grouped[key] = existing
        for bind in binds:
            if bind not in existing["binds"]:
                existing["binds"].append(bind)
        if _EXPOSURE_RANK[exposure] > _EXPOSURE_RANK[existing["exposure"]]:
            existing["exposure"] = exposure
        existing["user_writable"] = existing["user_writable"] or bool(row.get("user_writable"))

    items: list[dict[str, Any]] = []
    for item in grouped.values():
        port = int(item["port"])
        exposure = str(item["exposure"])
        service, base_severity, service_note = PORT_SERVICES.get(
            port, ("未收录服务", "low", "未在内置高危端口清单中的监听端口"))
        reasons: list[str] = []
        if exposure == "loopback":
            severity = "info"
            score = 0
            reasons.append("仅绑定回环地址，外部主机无法直接连接")
            if port in PORT_SERVICES:
                reasons.append(f"{service}：{service_note}")
        else:
            if port in PORT_SERVICES:
                if base_severity == "critical":
                    severity = "critical" if exposure == "all" else "high"
                elif base_severity == "high":
                    severity = "high" if exposure == "all" else "medium"
                elif base_severity == "medium":
                    severity = "medium" if exposure == "all" else "low"
                else:
                    severity = "low"
                reasons.append(f"{service}：{service_note}")
            else:
                severity = "low"
            if item.get("user_writable"):
                reasons.append("监听进程位于用户可写目录，存在被替换/劫持风险")
                if severity == "low":
                    severity = "medium"
            score = int(round(_SEVERITY_RANK[severity] * 20 + _EXPOSURE_RANK[exposure] * 5))
            reasons.append(f"监听地址：{_EXPOSURE_LABELS.get(exposure, exposure)}")
        items.append({
            **item,
            "service": service,
            "severity": severity,
            "score": min(100, score),
            "exposure": exposure,
            "exposure_label": _EXPOSURE_LABELS.get(exposure, exposure),
            "exposed": exposure != "loopback",
            "risk_reason": "；".join(reasons),
            "rule_hint": f"{item['protocol']}:{port}",
            "recommended_action": "block_inbound" if exposure != "loopback" else "none",
            "blockable": exposure != "loopback",
        })
    items.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                row["port"], row["protocol"], row["pid"]))
    total = len(items)
    by_severity: dict[str, int] = {}
    for row in items:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    exposed = sum(1 for row in items if row["exposed"])
    high_risk = sum(1 for row in items if row["severity"] in ("critical", "high"))
    return {
        "ok": True,
        "items": items[:limit],
        "total": total,
        "truncated": total > limit or truncated_source,
        "exposed": exposed,
        "high_risk": high_risk,
        "by_severity": by_severity,
        "note": "仅只读枚举本机监听端口，不发送探测包、不结束进程、不自动修改防火墙；"
                "端口清单是风险提示，是否阻断请结合业务确认。",
    }


def export_csv(result: dict[str, Any] | None = None) -> dict[str, Any]:
    data = result or list_connections(limit=1000, include_loopback=False,
                                      verify_signatures=True)
    if not data.get("ok"):
        return {"ok": False, "error": data.get("error", "没有可导出的连接")}
    rows = data.get("connections") or []
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["pid", "process", "exe", "user_writable", "signature_status",
                     "publisher", "trusted_publisher", "local", "remote",
                     "status", "family", "type"])
    for item in rows:
        writer.writerow([
            item.get("pid", ""), item.get("process", ""), item.get("exe", ""),
            bool(item.get("user_writable")), item.get("signature_status", ""),
            item.get("publisher", ""), bool(item.get("trusted_publisher")),
            item.get("local", ""), item.get("remote", ""),
            item.get("status", ""), item.get("family", ""), item.get("type", ""),
        ])
    try:
        from ..config import REPORTS_DIR

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time() * 1000) % 1000:03d}"
        path = Path(REPORTS_DIR) / f"network_{stamp}.csv"
        path.write_text(buffer.getvalue(), encoding="utf-8-sig")
        return {"ok": True, "path": str(path), "count": len(rows),
                "total": data.get("total", len(rows))}
    except OSError as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
