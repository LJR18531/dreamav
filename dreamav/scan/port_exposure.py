"""本机监听端口与暴露面体检（原创只读小工具）。

只读解析 ``netstat -ano`` 的 TCP 监听与 UDP 端点，映射进程路径，并给出事实性提示：
- 区分仅回环（127.0.0.0/8、::1）与对外监听（0.0.0.0、::、指定网卡地址）；
- 对常见远程管理/共享/数据库/缓存端口的对外监听给出配置建议（不判定为漏洞或恶意）；
- 监听进程位于临时目录、下载目录、公共目录等用户可写位置时提升关注级别；
- **不修改防火墙、不结束进程、不连接或探测任何端口**，仅展示本机已有监听。

``listeners`` / ``collector`` / ``path_resolver`` 均可注入，便于离线测试；无管理员权限时
仅能读取 netstat 可见的端口，部分系统进程路径可能无法解析，此时如实标注而不是猜测。
"""
from __future__ import annotations

import os
import subprocess
from typing import Any, Callable

from .. import rust_core

_MAX_LISTENERS = 400
_MAX_FINDINGS = 300
_NON_LISTEN_STATES = {
    "ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT", "FIN_WAIT_1", "FIN_WAIT_2",
    "LAST_ACK", "CLOSING", "SYN_SENT", "SYN_RECEIVED", "DELETE_TCB",
}
# port -> (severity, service name, advice)
_PORT_RULES: dict[int, tuple[str, str, str]] = {
    23: ("high", "Telnet", "Telnet 明文远程登录端口对外监听；如非必要请禁用 Telnet 服务并改用加密远程管理。"),
    2375: ("high", "Docker API（明文）", "未加密的 Docker 远程 API 端口对外监听，可能被未授权控制容器；建议仅绑定回环或启用 TLS 认证。"),
    11211: ("high", "Memcached", "Memcached 默认无认证，对外监听可能被用于数据泄露或反射放大；建议仅监听回环或启用认证/防火墙限制。"),
    21: ("medium", "FTP", "FTP 明文文件传输端口对外监听；建议改用 SFTP/FTPS 或限制来源地址。"),
    69: ("medium", "TFTP", "TFTP 无认证文件传输端口对外监听；建议关闭或限制来源。"),
    135: ("medium", "RPC 端点映射", "RPC 端点映射端口对外监听；如非域环境必要，建议限制受信任网络访问。"),
    139: ("medium", "NetBIOS 会话", "NetBIOS 会话端口对外监听；可在非必要网卡上禁用 NetBIOS over TCP/IP。"),
    445: ("medium", "SMB 文件共享", "SMB 端口对外监听；建议仅允许受信任网络访问，并关闭不再使用的共享。"),
    1433: ("medium", "SQL Server", "数据库端口对外监听；建议限制来源地址或仅监听回环/内网管理网段。"),
    3306: ("medium", "MySQL", "数据库端口对外监听；建议仅监听回环/受信任网段并确认账号口令强度。"),
    5432: ("medium", "PostgreSQL", "数据库端口对外监听；建议仅监听回环/受信任网段并检查 pg_hba 访问控制。"),
    6379: ("medium", "Redis", "Redis 端口对外监听；建议仅监听回环/受信任网段并启用认证与访问控制。"),
    27017: ("medium", "MongoDB", "MongoDB 端口对外监听；建议启用认证并限制来源地址。"),
    9200: ("medium", "Elasticsearch", "Elasticsearch HTTP 端口对外监听；建议启用认证并限制来源地址。"),
    3389: ("medium", "远程桌面 RDP", "远程桌面端口对外监听；建议限制来源地址、启用网络级认证或通过 VPN 访问。"),
    5900: ("medium", "VNC", "VNC 远程桌面端口对外监听；建议确认强认证并限制来源地址。"),
    5985: ("medium", "WinRM（HTTP）", "WinRM 明文 HTTP 远程管理端口对外监听；建议限制来源或改用 HTTPS。"),
    5986: ("medium", "WinRM（HTTPS）", "WinRM HTTPS 远程管理端口对外监听；建议限制来源并强化凭据。"),
}
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _decode_output(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    try:
        raw = bytes(data)
    except Exception:  # noqa: BLE001
        return str(data)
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


def parse_netstat_output(text: str) -> list[dict[str, Any]]:
    """Parse Windows ``netstat -ano`` output into raw listener records (pure)."""
    rows: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        tokens = line.split()
        if len(tokens) < 4:
            continue
        proto = tokens[0].upper()
        if proto == "TCP" and len(tokens) >= 5:
            local, foreign, state = tokens[1], tokens[2], tokens[3]
            try:
                pid = int(tokens[-1])
            except ValueError:
                continue
            host, port = _parse_endpoint(local)
            _fhost, fport = _parse_endpoint(foreign)
            state_up = state.upper()
            is_listen = (state_up.startswith("LISTEN") or "侦听" in state
                         or (fport == 0 and state_up not in _NON_LISTEN_STATES))
            if not is_listen or port <= 0:
                continue
            rows.append({"proto": "tcp", "local_address": host, "local_port": port,
                         "pid": pid, "state": state})
        elif proto == "UDP" and len(tokens) >= 4:
            local = tokens[1]
            try:
                pid = int(tokens[-1])
            except ValueError:
                continue
            host, port = _parse_endpoint(local)
            if port <= 0:
                continue
            rows.append({"proto": "udp", "local_address": host, "local_port": port,
                         "pid": pid, "state": "LISTEN"})
    return rows


def _netstat_exe() -> str:
    root = os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows")
    return os.path.join(root, "System32", "netstat.exe")


def _collect_netstat(timeout: float = 15.0) -> list[dict[str, Any]]:
    if os.name != "nt":
        raise OSError("监听端口体检仅支持 Windows")
    kwargs: dict[str, Any] = dict(capture_output=True, timeout=float(timeout), check=False,
                                  stdin=subprocess.DEVNULL)
    kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run([_netstat_exe(), "-ano"], **kwargs)  # noqa: S603 - fixed system command
    stdout = _decode_output(proc.stdout)
    stderr = _decode_output(proc.stderr)
    if int(proc.returncode) != 0:
        raise RuntimeError(f"netstat 退出码 {proc.returncode}：{(stderr or stdout).strip()[:300]}")
    return parse_netstat_output(stdout)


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


def _normalize_scope(address: str) -> str:
    addr = str(address or "").strip().lower()
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    if addr.startswith("::ffff:"):
        addr = addr[7:]
    if addr in ("", "*", "0.0.0.0", "::"):
        return "all"
    if addr == "localhost" or addr == "::1" or addr.startswith("127."):
        return "loopback"
    return "specific"


def _is_user_writable_path(path: str) -> bool:
    if not path or os.name != "nt":
        return False
    low = os.path.normcase(os.path.normpath(os.path.abspath(path)))
    local = os.path.normcase(os.path.abspath(os.environ.get("LOCALAPPDATA")
                                             or os.path.join(os.path.expanduser("~"), "AppData", "Local")))
    system_root = os.path.normcase(os.path.abspath(os.environ.get("SystemRoot") or r"C:\Windows"))
    user_profile = os.path.abspath(os.path.expanduser("~"))
    roots_raw = [
        os.environ.get("TEMP") or os.path.join(local, "Temp"),
        os.environ.get("TMP") or os.path.join(local, "Temp"),
        os.path.join(local, "Temp"),
        os.path.join(system_root, "Temp"),
        os.path.join(user_profile, "Downloads"),
        os.environ.get("PUBLIC") or os.path.join(os.path.dirname(user_profile), "Public"),
    ]
    roots = []
    for raw in roots_raw:
        try:
            roots.append(os.path.normcase(os.path.abspath(os.path.normpath(str(raw)))))
        except (OSError, ValueError):
            continue
    for root in roots:
        try:
            if low == root or low.startswith(root + os.sep):
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


def _process_name(path: str, pid: int) -> str:
    if path:
        return os.path.basename(path)
    if pid == 4:
        return "System"
    if pid == 0:
        return "System Idle Process"
    return ""


def analyze_listeners(raw_listeners: list[dict[str, Any]], *,
                      path_resolver: Callable[[int], str] | None = None
                      ) -> dict[str, Any]:
    """Normalize raw listeners and build fact-based findings (no side effects)."""
    resolver = path_resolver or _query_process_path
    path_cache: dict[int, str] = {}
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, int]] = set()
    findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str, int, int, str]] = set()

    for row in raw_listeners or []:
        if not isinstance(row, dict):
            continue
        proto = str(row.get("proto") or "").strip().lower()
        if proto not in ("tcp", "udp"):
            continue
        port = _to_int(row.get("local_port"))
        if port < 1 or port > 65535:
            continue
        pid = max(0, _to_int(row.get("pid")))
        addr = str(row.get("local_address") or "*").strip() or "*"
        dedupe_key = (proto, addr.casefold(), port, pid)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        scope = _normalize_scope(addr)
        path = str(row.get("executable_path") or "").strip()
        if not path:
            if pid not in path_cache:
                try:
                    path_cache[pid] = str(resolver(pid) or "")
                except Exception:  # noqa: BLE001
                    path_cache[pid] = ""
            path = path_cache[pid]
        name = str(row.get("process_name") or "").strip() or _process_name(path, pid)
        exposed = scope != "loopback"
        item = {
            "proto": proto, "local_address": addr, "local_port": port,
            "pid": pid, "process_name": name, "executable_path": path,
            "path_available": bool(path),
            "address_scope": scope, "exposed": exposed,
            "user_writable": bool(exposed and _is_user_writable_path(path)),
            "state": str(row.get("state") or "LISTEN"),
        }
        items.append(item)

    items.sort(key=lambda x: (not x["exposed"], x["proto"], x["local_port"],
                              x["local_address"], x["pid"]))
    try:
        rust_result = rust_core.tool_analyze("port_exposure", {"listeners": items})
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退 Python 同语义实现
        rust_result = None
    for item in items:
        if not item["exposed"]:
            continue
        rule = _PORT_RULES.get(item["local_port"])
        if rule:
            severity, service, advice = rule
            # Windows 默认的 RPC/NetBIOS/SMB 系统服务在局域网中很常见，对系统进程降级为
            # 提示级，避免把默认系统监听当作安全告警；非系统进程仍按规则提示。
            if item["local_port"] in (135, 139, 445) and item["process_name"].casefold() in (
                    "system", "system idle process", "svchost.exe"):
                severity = "low"
                advice = advice + "（当前为 Windows 系统进程，可能属于默认系统服务）"
            code = "exposed_port"
            title = f"{item['proto'].upper()} {item['local_port']}（{service}）对外监听"
            detail = advice + (f" 当前进程：{item['process_name'] or '未知'}" if item["process_name"] else "")
            _add_finding(findings, seen_findings, severity, code, title, detail, item)
        if item["user_writable"]:
            code = "user_writable_listener"
            _add_finding(
                findings, seen_findings, "high", code,
                f"用户可写目录进程对外监听：{item['process_name'] or '未知进程'}",
                f"{item['proto'].upper()} {item['local_port']}，程序路径位于用户可写目录：{item['executable_path']}",
                item,
            )

    findings.sort(key=lambda x: (-_SEVERITY_RANK.get(x["severity"], 0), x["port"], x["proto"]))
    exposed_count = sum(1 for x in items if x["exposed"])
    high_count = sum(1 for x in findings if x["severity"] == "high")
    medium_count = sum(1 for x in findings if x["severity"] == "medium")
    low_count = sum(1 for x in findings if x["severity"] == "low")
    return {
        "ok": True,
        "listeners": items[:_MAX_LISTENERS],
        "listener_count": len(items),
        "exposed_count": exposed_count,
        "loopback_count": len(items) - exposed_count,
        "findings": findings[:_MAX_FINDINGS],
        "finding_count": len(findings),
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "status": "warn" if (high_count or medium_count) else "ok",
        "note": ("只读结果：仅列举本机当前监听的 TCP/UDP 端点并给出配置建议，不探测端口、"
                 "不修改防火墙、不结束进程；常见系统服务对外监听不一定代表漏洞，请结合使用场景判断。"),
    }


def _add_finding(findings: list[dict[str, Any]], seen: set[tuple[str, str, int, int, str]],
                 severity: str, code: str, title: str, detail: str, item: dict[str, Any]) -> None:
    key = (code, item["proto"], item["local_port"], item["pid"], item["local_address"].casefold())
    if key in seen:
        return
    seen.add(key)
    findings.append({
        "severity": severity, "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code, "title": title, "detail": detail,
        "proto": item["proto"], "port": item["local_port"], "address": item["local_address"],
        "pid": item["pid"], "process_name": item["process_name"],
        "process_path": item["executable_path"],
    })


def scan_port_exposure(*, listeners: list[dict[str, Any]] | None = None,
                       collector: Callable[[], Any] | None = None,
                       path_resolver: Callable[[int], str] | None = None,
                       timeout: float = 15.0) -> dict[str, Any]:
    """Read-only listener exposure check; never probes or modifies the system."""
    if listeners is not None:
        raw = list(listeners)
    else:
        try:
            if collector is not None:
                raw = collector()
            else:
                raw = _collect_netstat(timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"读取本机监听端口失败：{type(exc).__name__}: {exc}",
                    "listeners": [], "findings": [], "listener_count": 0, "exposed_count": 0}
    if isinstance(raw, dict):
        if raw.get("ok") is False:
            return {"ok": False, "error": str(raw.get("error") or "读取监听端口失败"),
                    "listeners": [], "findings": [], "listener_count": 0, "exposed_count": 0}
        raw = raw.get("listeners") if isinstance(raw.get("listeners"), list) else []
    if not isinstance(raw, list):
        return {"ok": False, "error": "监听端口采集结果格式无效",
                "listeners": [], "findings": [], "listener_count": 0, "exposed_count": 0}
    try:
        return analyze_listeners(raw, path_resolver=path_resolver)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"分析监听端口失败：{type(exc).__name__}: {exc}",
                "listeners": [], "findings": [], "listener_count": 0, "exposed_count": 0}
