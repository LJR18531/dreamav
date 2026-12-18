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
    if cached and now - cached[0] < 300:
        return cached[1]
    result: dict[str, Any] = {"status": "unknown", "publisher": "", "trusted": False}
    try:
        from .authstream import verify_authenticode_file
        from .trusted_signers import publisher_match

        info = verify_authenticode_file(path)
        status = str(getattr(info, "status", "") or "unknown")
        subject = str(getattr(info, "signer_subject", "") or "")
        result = {"status": status, "publisher": subject,
                  "trusted": bool(publisher_match(subject))}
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
    value = endpoint.lower()
    return (value.startswith("127.") or value.startswith("[::1]")
            or value.startswith("::1") or value.startswith("0.0.0.0")
            or value.startswith("[::]"))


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
        if status in _IGNORE or status == "NONE":
            continue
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
