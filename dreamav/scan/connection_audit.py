"""活动网络连接与外联进程体检（原创只读小工具）。

只读解析 Windows ``netstat -ano`` 中状态为 ESTABLISHED 的 TCP 连接，并按 PID
映射进程路径，汇总当前活动外联连接与进程；重点识别：
- 从临时目录、下载目录、公共目录等用户可写暂存位置运行的进程存在已建立的外联连接
  （此类位置是恶意载荷落地与执行的常见位置，普通已安装软件很少在此长期运行）。

本模块**只读**：只执行固定的 ``netstat -ano``，不主动发起或探测任何连接、不解析
远端内容、不结束进程、不修改防火墙；``connections`` / ``collector`` / ``path_resolver``
均可注入，便于离线测试。进程路径因权限不足无法读取时如实留空，不猜测、不据此告警。
"""
from __future__ import annotations

import ipaddress
import ntpath
import os
import subprocess
from typing import Any, Callable

from .. import rust_core

_MAX_ROWS = 2000
_MAX_CONNECTIONS = 100
_MAX_PROCESSES = 30
_MAX_FINDINGS = 100
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _decode_output(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    raw = bytes(data)
    for enc in ("utf-8", "mbcs", "gbk", "cp1252"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_endpoint(text: str) -> tuple[str, int]:
    """Parse '0.0.0.0:135', '[::]:135' or '*:*' into (host, port)."""
    raw = str(text or "").strip()
    if not raw:
        return "*", 0
    if raw.startswith("["):
        end = raw.find("]")
        if end <= 0:
            return raw, 0
        host = raw[1:end]
        rest = raw[end + 1:]
        if not rest.startswith(":"):
            return host or "*", 0
        try:
            return host or "*", int(rest[1:])
        except ValueError:
            return host or "*", 0
    host, sep, port_text = raw.rpartition(":")
    if not sep:
        return raw, 0
    try:
        port = int(port_text)
    except ValueError:
        port = 0
    return host or "*", port


def parse_netstat_established(text: str) -> list[dict[str, Any]]:
    """Parse Windows ``netstat -ano`` established TCP connections (pure)."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int, int]] = set()
    for line in str(text or "").splitlines():
        tokens = line.split()
        if len(tokens) < 5:
            continue
        if tokens[0].upper() != "TCP":
            continue
        local, foreign, state = tokens[1], tokens[2], tokens[3]
        state_up = state.upper()
        if state_up != "ESTABLISHED" and "已建立" not in state:
            continue
        try:
            pid = max(0, int(tokens[-1]))
        except ValueError:
            continue
        lhost, lport = _parse_endpoint(local)
        rhost, rport = _parse_endpoint(foreign)
        if lport <= 0 or rport <= 0 or not rhost or rhost == "*":
            continue
        key = (lhost.casefold(), lport, rhost.casefold(), rport, pid)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "proto": "tcp",
            "local_address": lhost,
            "local_port": lport,
            "remote_address": rhost,
            "remote_port": rport,
            "pid": pid,
            "state": state,
        })
        if len(rows) >= _MAX_ROWS:
            break
    return rows


def _netstat_exe() -> str:
    root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
    return os.path.join(root, "System32", "netstat.exe")


def _collect_netstat(timeout: float = 15.0) -> list[dict[str, Any]]:
    if os.name != "nt":
        raise OSError("活动网络连接体检仅支持 Windows")
    kwargs: dict[str, Any] = dict(capture_output=True, timeout=float(timeout), check=False,
                                  stdin=subprocess.DEVNULL)
    kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run([_netstat_exe(), "-ano"], **kwargs)  # noqa: S603 - fixed system command
    stdout = _decode_output(proc.stdout)
    stderr = _decode_output(proc.stderr)
    if int(proc.returncode) != 0:
        raise RuntimeError(f"netstat 退出码 {proc.returncode}：{(stderr or stdout).strip()[:300]}")
    return parse_netstat_established(stdout)


def _query_process_path(pid: int) -> str:
    if os.name != "nt" or pid <= 4:
        return ""
    try:
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        kernel32.QueryFullProcessImageNameW.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong),
        ]
        kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int
        handle = kernel32.OpenProcess(0x1000, 0, int(pid))
        if not handle:
            return ""
        try:
            size = ctypes.c_ulong(1024)
            buf = ctypes.create_unicode_buffer(size.value)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return str(buf.value or "")
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 - path unavailable is not an error
        return ""
    return ""


def _addr_scope(address: str) -> str:
    """Classify remote address as loopback/private/public/unknown."""
    text = str(address or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text.startswith("::ffff:"):
        text = text[7:]
    if text in ("", "*", "0.0.0.0", "::"):
        return "unknown"
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return "unknown"
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified or ip.is_multicast:
        return "unknown"
    if ip.is_private or ip.is_link_local or ip.is_reserved:
        return "private"
    return "public"


def _staging_roots(env: dict[str, str] | None = None) -> list[str]:
    source = {str(k).upper(): str(v) for k, v in (env if isinstance(env, dict) else os.environ).items()}
    user_profile = _norm_path(source.get("USERPROFILE", ""))
    local_appdata = _norm_path(source.get("LOCALAPPDATA", ""))
    if not local_appdata and user_profile:
        local_appdata = _norm_path(ntpath.join(user_profile, "AppData", "Local"))
    system_root = _norm_path(source.get("SYSTEMROOT") or source.get("WINDIR") or r"C:\Windows")
    public_root = _norm_path(source.get("PUBLIC", ""))
    if not public_root and user_profile:
        public_root = _norm_path(ntpath.join(ntpath.dirname(user_profile), "Public"))
    candidates = [
        source.get("TEMP", ""),
        source.get("TMP", ""),
        ntpath.join(local_appdata, "Temp") if local_appdata else "",
        ntpath.join(system_root, "Temp") if system_root else "",
        ntpath.join(user_profile, "Downloads") if user_profile else "",
        public_root,
    ]
    roots: list[str] = []
    for raw in candidates:
        norm = _norm_path(raw)
        if norm and norm not in roots:
            roots.append(norm)
    return roots


def _norm_path(path: str) -> str:
    text = str(path or "").strip().strip('"')
    if not text:
        return ""
    try:
        text = os.path.expandvars(text)
        return ntpath.normcase(ntpath.normpath(text))
    except (TypeError, ValueError):
        return text.casefold()


def _is_staging_path(path: str, roots: list[str]) -> bool:
    norm = _norm_path(path)
    if not norm:
        return False
    for root in roots:
        if norm == root or norm.startswith(root.rstrip("\\/") + ntpath.sep):
            return True
    return False


def _process_name(path: str, pid: int) -> str:
    if path:
        return ntpath.basename(path)
    if pid == 4:
        return "System"
    if pid == 0:
        return "System Idle Process"
    return ""


def _add_finding(findings: list[dict[str, Any]], severity: str, code: str,
                 title: str, detail: str, advice: str, item: dict[str, Any]) -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
        "pid": item["pid"],
        "process_name": item["process_name"],
        "executable_path": item["executable_path"],
        "connection_count": item["connections"],
        "public_count": item["public_count"],
    })


def _rust_analyze_connections(raw_connections: list[dict[str, Any]], *,
                               path_resolver: Callable[[int], str] | None = None,
                               env: dict[str, str] | None = None) -> dict[str, Any] | None:
    if not isinstance(raw_connections, list):
        return None
    resolver = path_resolver or _query_process_path
    paths: dict[int, str] = {}
    for row in raw_connections:
        if not isinstance(row, dict):
            continue
        if str(row.get("executable_path") or "").strip():
            continue
        pid = max(0, _to_int(row.get("pid"), 0))
        if pid <= 0 or pid in paths:
            continue
        try:
            paths[pid] = str(resolver(pid) or "")
        except Exception:  # noqa: BLE001 - path unavailable is not an error
            paths[pid] = ""
    source = env if isinstance(env, dict) else os.environ
    env_map = {str(k).upper(): str(v) for k, v in source.items()}
    return rust_core.tool_analyze(
        "connection_audit",
        {"ok": True, "connections": raw_connections, "paths": paths, "env": env_map},
    )


def analyze_connections(raw_connections: list[dict[str, Any]], *,
                        path_resolver: Callable[[int], str] | None = None,
                        env: dict[str, str] | None = None) -> dict[str, Any]:
    """Analyze established TCP connections; never probes or modifies the network."""
    rust_result = _rust_analyze_connections(
        raw_connections, path_resolver=path_resolver, env=env)
    if isinstance(rust_result, dict):
        return rust_result
    resolver = path_resolver or _query_process_path
    roots = _staging_roots(env)
    path_cache: dict[int, str] = {}
    connections: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int, int]] = set()
    loopback_count = 0
    invalid_count = 0

    for row in raw_connections or []:
        if not isinstance(row, dict):
            invalid_count += 1
            continue
        proto = str(row.get("proto") or "tcp").strip().lower()
        if proto not in ("tcp", "tcp6"):
            invalid_count += 1
            continue
        local_addr = str(row.get("local_address") or "").strip()
        remote_addr = str(row.get("remote_address") or row.get("remote_host") or "").strip()
        local_port = _to_int(row.get("local_port"), 0)
        remote_port = _to_int(row.get("remote_port"), 0)
        pid = max(0, _to_int(row.get("pid"), 0))
        if not remote_addr or remote_port <= 0 or remote_port > 65535:
            invalid_count += 1
            continue
        if remote_addr.startswith("[") and remote_addr.endswith("]"):
            remote_addr = remote_addr[1:-1]
        key = (local_addr.casefold(), max(0, local_port), remote_addr.casefold(), remote_port, pid)
        if key in seen:
            continue
        seen.add(key)
        scope = _addr_scope(remote_addr)
        if scope == "loopback":
            loopback_count += 1
            continue
        path = str(row.get("executable_path") or "").strip()
        if not path and pid > 0:
            if pid not in path_cache:
                try:
                    path_cache[pid] = str(resolver(pid) or "")
                except Exception:  # noqa: BLE001
                    path_cache[pid] = ""
            path = path_cache[pid]
        name = str(row.get("process_name") or "").strip() or _process_name(path, pid)
        connections.append({
            "proto": "tcp",
            "local_address": local_addr,
            "local_port": max(0, local_port),
            "remote_address": remote_addr,
            "remote_port": remote_port,
            "remote_scope": scope,
            "pid": pid,
            "process_name": name,
            "executable_path": path,
            "path_available": bool(path),
            "state": str(row.get("state") or "ESTABLISHED"),
        })

    grouped: dict[int, dict[str, Any]] = {}
    for conn in connections:
        pid = conn["pid"]
        item = grouped.get(pid)
        if item is None:
            item = {
                "pid": pid,
                "process_name": conn["process_name"],
                "executable_path": conn["executable_path"],
                "path_available": conn["path_available"],
                "connections": 0,
                "public_count": 0,
                "private_count": 0,
                "unknown_count": 0,
                "remote_samples": [],
                "staging": _is_staging_path(conn["executable_path"], roots),
            }
            grouped[pid] = item
        item["connections"] += 1
        if conn["remote_scope"] == "public":
            item["public_count"] += 1
        elif conn["remote_scope"] == "private":
            item["private_count"] += 1
        else:
            item["unknown_count"] += 1
        if len(item["remote_samples"]) < 3:
            sample = f"{conn['remote_address']}:{conn['remote_port']}"
            if sample not in item["remote_samples"]:
                item["remote_samples"].append(sample)

    processes = sorted(grouped.values(), key=lambda x: (-x["connections"], x["pid"]))[:_MAX_PROCESSES]
    findings: list[dict[str, Any]] = []
    for item in grouped.values():
        if not item["staging"] or not item["executable_path"]:
            continue
        severity = "high" if item["public_count"] > 0 else "medium"
        samples = "、".join(item["remote_samples"][:3])
        detail = (f"PID {item['pid']}（{item['process_name'] or '未知进程'}）位于临时/下载/公共目录："
                  f"{item['executable_path']}；当前已建立外联 {item['connections']} 条"
                  f"（公网 {item['public_count']}、内网 {item['private_count']}）"
                  + (f"，远端示例：{samples}" if samples else "") + "。")
        _add_finding(
            findings, severity, "staging_process_outbound",
            f"暂存目录进程存在已建立的外联连接：{item['process_name'] or ('PID ' + str(item['pid']))}",
            detail,
            "请核实该进程来源与用途；如非本人运行，建议保留证据后结束进程并用 DreamAV 扫描相关文件/目录。",
            item,
        )
    findings.sort(key=lambda x: (-_SEVERITY_RANK.get(x["severity"], 0), x["pid"]))
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    public_count = sum(1 for c in connections if c["remote_scope"] == "public")
    private_count = sum(1 for c in connections if c["remote_scope"] == "private")
    unknown_count = sum(1 for c in connections if c["remote_scope"] == "unknown")
    # seen 仅包含协议/端口有效且去重后的已建立 TCP 记录；不能把无效行也算入已建立连接数。
    total_established = len(seen)
    return {
        "ok": True,
        "status": "warn" if counts["high"] or counts["medium"] else "ok",
        "connections": connections[:_MAX_CONNECTIONS],
        "connection_count": len(connections),
        "total_established_count": total_established,
        "invalid_row_count": invalid_count,
        "loopback_count": loopback_count,
        "public_count": public_count,
        "private_count": private_count,
        "unknown_count": unknown_count,
        "process_count": len(grouped),
        "processes": processes[:_MAX_PROCESSES],
        "findings": findings[:_MAX_FINDINGS],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "truncated": len(connections) > _MAX_CONNECTIONS,
        "note": "只读解析 netstat -ano 的已建立 TCP 连接并映射进程路径；不发起连接、不探测远端、不结束进程、不修改防火墙；仅对临时/下载/公共目录进程的外联给出关注提示。",
    }


def _base_result() -> dict[str, Any]:
    return {
        "ok": False, "error": "", "status": "ok",
        "connections": [], "connection_count": 0, "total_established_count": 0,
        "invalid_row_count": 0, "loopback_count": 0, "public_count": 0, "private_count": 0, "unknown_count": 0,
        "process_count": 0, "processes": [], "findings": [],
        "high_count": 0, "medium_count": 0, "low_count": 0, "info_count": 0,
        "finding_count": 0, "truncated": False, "note": "",
    }


def scan_connections(*, connections: list[dict[str, Any]] | str | None = None,
                     collector: Callable[[], Any] | None = None,
                     path_resolver: Callable[[int], str] | None = None,
                     env: dict[str, str] | None = None,
                     timeout: float = 15.0) -> dict[str, Any]:
    """Run read-only active connection audit."""
    if connections is not None:
        raw: Any = connections
    else:
        try:
            raw = collector() if collector is not None else _collect_netstat(timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"读取活动网络连接失败：{type(exc).__name__}: {exc}"
            return result
    if isinstance(raw, str):
        raw = parse_netstat_established(raw)
    if isinstance(raw, dict):
        if raw.get("ok") is False:
            result = _base_result()
            result["error"] = str(raw.get("error") or "读取活动网络连接失败")
            return result
        raw = raw.get("connections") if isinstance(raw.get("connections"), list) else []
    if not isinstance(raw, list):
        result = _base_result()
        result["error"] = "活动网络连接采集结果格式无效"
        return result
    try:
        return analyze_connections(raw, path_resolver=path_resolver, env=env)
    except Exception as exc:  # noqa: BLE001
        result = _base_result()
        result["error"] = f"分析活动网络连接失败：{type(exc).__name__}: {exc}"
        return result


audit_connections = scan_connections
