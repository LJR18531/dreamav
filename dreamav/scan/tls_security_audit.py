"""TLS / Schannel 协议与 .NET 强加密配置体检（原创只读小工具）。

只读检查：
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols``
  下 SSL 2.0/3.0、PCT 1.0、TLS 1.0/1.1/1.2/1.3 在 Client/Server 侧的 ``Enabled`` 与
  ``DisabledByDefault`` 配置：仅在“显式默认启用旧协议”或“显式关闭现代协议”时给出提示；
  未配置的子项表示使用 Windows 默认值，不当作风险；
- .NET Framework 各运行时（64 位与 WOW64 32 位视图）的 ``SchUseStrongCrypto`` /
  ``SystemDefaultTlsVersions``：仅对显式设为 0 或值异常的配置给出提示。

本模块**只读**：只读取注册表并分析，不修改协议/加密策略、不重启服务、不发起 TLS
连接或网络请求；``snapshot`` 与 ``collector`` 均可注入，便于离线测试。
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SEVERITY_RANK = {"medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"medium": "需关注", "low": "提示", "info": "信息"}
_MAX_TEXT = 200
_SIDE_LABELS = {"client": "客户端", "server": "服务端"}
_PROTOCOL_ORDER = {
    "ssl 2.0": 0, "ssl 3.0": 1, "pct 1.0": 2,
    "tls 1.0": 3, "tls 1.1": 4, "tls 1.2": 5, "tls 1.3": 6,
}
_LEGACY_STRONG = ("ssl 2.0", "ssl 3.0", "pct 1.0", "ssl2", "ssl3")
_LEGACY_WEAK = ("tls 1.0", "tls 1.1")
_DOTNET_RUNTIME_RE = re.compile(r"^v\d+\.\d+(?:\.\d+)?$", re.IGNORECASE)
_MAX_PROTOCOLS = 32
_MAX_RUNTIMES = 16


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str:
    if value is None:
        return ""
    text = "".join(ch for ch in str(value) if ch >= " " or ch in "\t").strip()
    return text[:limit]


def _parse_tri_state(value: Any) -> tuple[str, int | None]:
    """Return ('missing'|'valid'|'invalid', int|None) for 0/1 registry values."""
    if value is None:
        return "missing", None
    if isinstance(value, bool):
        return "valid", int(value)
    if isinstance(value, int):
        return ("valid", value) if value in (0, 1) else ("invalid", None)
    if isinstance(value, str):
        text = value.strip()
        if text in ("0", "1"):
            return "valid", int(text)
        return "invalid", None
    return "invalid", None


def _read_key_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                     access: int) -> tuple[bool, dict[str, Any], str]:
    values = {name: None for name in names}
    try:
        with winreg.OpenKey(root, subkey, 0, access) as key:
            for name in names:
                try:
                    value, _kind = winreg.QueryValueEx(key, name)
                    values[name] = value
                except OSError:
                    values[name] = None
            return True, values, ""
    except FileNotFoundError:
        return False, values, ""
    except OSError as exc:
        return False, values, f"{type(exc).__name__}: {exc}"


def _enum_subkeys(winreg: Any, root: Any, subkey: str, access: int,
                  limit: int) -> tuple[bool, list[str], str]:
    names: list[str] = []
    try:
        with winreg.OpenKey(root, subkey, 0, access) as key:
            index = 0
            while index < limit:
                try:
                    names.append(str(winreg.EnumKey(key, index)))
                except OSError:
                    break
                index += 1
            return True, names, ""
    except FileNotFoundError:
        return False, names, ""
    except OSError as exc:
        return False, names, f"{type(exc).__name__}: {exc}"


def _collect_registry() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "TLS 安全配置体检仅支持 Windows"}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg 注册表模块"}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    warnings: list[str] = []
    protocols: list[dict[str, Any]] = []
    protocols_key = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
    protocols_present, proto_names, proto_err = _enum_subkeys(
        winreg, winreg.HKEY_LOCAL_MACHINE, protocols_key, access, _MAX_PROTOCOLS)
    if proto_err:
        warnings.append(f"读取 Schannel 协议配置失败：{proto_err}")
    for proto in proto_names:
        proto_clean = _clean_text(proto, 80)
        for side in ("Client", "Server"):
            exists, values, error = _read_key_values(
                winreg, winreg.HKEY_LOCAL_MACHINE,
                f"{protocols_key}\\{proto}\\{side}", ("Enabled", "DisabledByDefault"), access)
            if error:
                warnings.append(f"读取 {proto_clean}/{side} 配置失败：{error}")
                continue
            if not exists:
                continue
            protocols.append({
                "protocol": proto_clean,
                "side": side.casefold(),
                "enabled": values.get("Enabled"),
                "disabled_by_default": values.get("DisabledByDefault"),
            })

    dotnet: list[dict[str, Any]] = []
    for view, view_label, base_path in (
        ("64", "64 位", r"SOFTWARE\Microsoft\.NETFramework"),
        ("32", "32 位(WOW64)", r"SOFTWARE\WOW6432Node\Microsoft\.NETFramework"),
    ):
        exists, runtime_names, error = _enum_subkeys(
            winreg, winreg.HKEY_LOCAL_MACHINE, base_path, access, _MAX_RUNTIMES * 4)
        if error:
            warnings.append(f"读取 .NET Framework {view_label} 配置失败：{error}")
            continue
        if not exists:
            continue
        kept = 0
        for runtime in runtime_names:
            if not _DOTNET_RUNTIME_RE.match(runtime):
                continue
            if kept >= _MAX_RUNTIMES:
                warnings.append(f".NET Framework {view_label} 运行时数量超过 {_MAX_RUNTIMES}，已截断")
                break
            kept += 1
            rt_exists, values, rt_err = _read_key_values(
                winreg, winreg.HKEY_LOCAL_MACHINE, f"{base_path}\\{runtime}",
                ("SchUseStrongCrypto", "SystemDefaultTlsVersions"), access)
            if rt_err:
                warnings.append(f"读取 .NET {view_label} {runtime} 配置失败：{rt_err}")
                continue
            if not rt_exists:
                continue
            dotnet.append({
                "view": view,
                "view_label": view_label,
                "runtime": runtime,
                "sch_use_strong_crypto": values.get("SchUseStrongCrypto"),
                "system_default_tls_versions": values.get("SystemDefaultTlsVersions"),
            })

    if not protocols_present and not dotnet and not protocols and warnings:
        return {"ok": False, "error": "；".join(warnings)}
    return {
        "ok": True,
        "protocols_present": bool(protocols_present),
        "protocols": protocols,
        "dotnet": dotnet,
        "warnings": warnings,
    }


def _add_finding(findings: list[dict[str, Any]], severity: str, code: str,
                 title: str, detail: str, advice: str = "") -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
    })


def _base_result() -> dict[str, Any]:
    return {
        "ok": False,
        "error": "",
        "status": "ok",
        "protocols_present": False,
        "protocols": [],
        "protocol_count": 0,
        "legacy_enabled_count": 0,
        "dotnet": [],
        "dotnet_count": 0,
        "findings": [],
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
        "finding_count": 0,
        "warnings": [],
        "note": "",
    }


def _normalize_protocol(name: str) -> str:
    return " ".join(str(name or "").strip().casefold().replace("_", " ").split())


def _protocol_rank(name: str) -> tuple[int, str]:
    norm = _normalize_protocol(name)
    return _PROTOCOL_ORDER.get(norm, 99), norm


def _classify_protocol(norm: str) -> str:
    if norm in _LEGACY_STRONG or norm.startswith("ssl 2") or norm.startswith("ssl 3") or norm.startswith("pct"):
        return "legacy_strong"
    if norm in _LEGACY_WEAK:
        return "legacy_weak"
    if norm == "tls 1.2":
        return "tls12"
    if norm == "tls 1.3":
        return "tls13"
    return "other"


def _protocol_state(row: dict[str, Any]) -> tuple[str, str, int | None, int | None, bool]:
    """Return (state, label, enabled, disabled_by_default, invalid)."""
    en_state, enabled = _parse_tri_state(row.get("enabled", row.get("Enabled")))
    db_state, dbd = _parse_tri_state(row.get("disabled_by_default", row.get("DisabledByDefault")))
    if en_state == "invalid" or db_state == "invalid":
        return "invalid", "配置值异常", enabled, dbd, True
    if enabled is None and dbd is None:
        return "unconfigured", "未配置（系统默认）", enabled, dbd, False
    if enabled == 0:
        return "disabled", "已禁用", enabled, dbd, False
    if enabled == 1 and dbd in (0, None):
        return "enabled", "已启用", enabled, dbd, False
    if enabled == 1 and dbd == 1:
        return "optin", "仅按需启用（默认禁用）", enabled, dbd, False
    if enabled is None and dbd == 1:
        return "default_disabled", "未启用（默认禁用）", enabled, dbd, False
    return "partial", "部分配置（未设 Enabled）", enabled, dbd, False


def analyze_tls_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze injected/collected TLS registry snapshot; read-only."""
    if isinstance(snapshot, dict):
        rust_result = rust_core.tool_analyze("tls_security", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    result = _base_result()
    if not isinstance(snapshot, dict):
        result["error"] = "TLS 安全配置快照格式无效"
        return result
    if snapshot.get("ok") is False:
        result["error"] = _clean_text(snapshot.get("error"), 400) or "无法读取 TLS 安全配置"
        return result

    raw_warnings = snapshot.get("warnings")
    if isinstance(raw_warnings, str):
        raw_warnings = [raw_warnings]
    elif not isinstance(raw_warnings, list):
        raw_warnings = []
    warnings = [_clean_text(item, 300) for item in raw_warnings if _clean_text(item, 300)]
    findings: list[dict[str, Any]] = []

    raw_protocols = snapshot.get("protocols")
    if isinstance(raw_protocols, dict):
        raw_protocols = [raw_protocols]
    protocol_rows: list[dict[str, Any]] = []
    seen_protocols: set[tuple[str, str]] = set()
    invalid_names: list[str] = []
    legacy_enabled = 0
    for raw in raw_protocols if isinstance(raw_protocols, list) else []:
        if not isinstance(raw, dict):
            continue
        proto = _clean_text(raw.get("protocol") or raw.get("name"), 80)
        side = _clean_text(raw.get("side"), 20).casefold() or "client"
        if side not in ("client", "server"):
            side = "client"
        if not proto:
            continue
        key = (_normalize_protocol(proto), side)
        if key in seen_protocols:
            continue
        seen_protocols.add(key)
        if len(protocol_rows) >= _MAX_PROTOCOLS:
            warnings.append(f"协议配置项超过 {_MAX_PROTOCOLS} 条，已截断")
            break
        state, state_label, enabled, dbd, invalid = _protocol_state(raw)
        norm = _normalize_protocol(proto)
        category = _classify_protocol(norm)
        row = {
            "protocol": proto,
            "side": side,
            "side_label": _SIDE_LABELS.get(side, side),
            "enabled": enabled,
            "disabled_by_default": dbd,
            "state": state,
            "state_label": state_label,
            "category": category,
        }
        protocol_rows.append(row)
        if invalid:
            invalid_names.append(f"{proto}/{row['side_label']}")
            continue
        if state == "enabled" and category in ("legacy_strong", "legacy_weak"):
            legacy_enabled += 1
            if category == "legacy_strong":
                _add_finding(
                    findings, "medium", "legacy_ssl_enabled",
                    f"旧版 SSL/PCT 协议被显式启用：{proto}（{row['side_label']}）",
                    f"Schannel 中 {proto} 的 {row['side_label']} 配置为 Enabled=1 且 DisabledByDefault=0，旧版 SSL/PCT 存在已知密码学缺陷。",
                    f"如无必须兼容的旧设备，建议将 {proto} 的 {row['side_label']} 设为 Enabled=0、DisabledByDefault=1，或删除该覆盖项以使用系统安全默认值。",
                )
            else:
                _add_finding(
                    findings, "low", "legacy_tls_enabled",
                    f"旧版 TLS 协议被显式默认启用：{proto}（{row['side_label']}）",
                    f"Schannel 中 {proto} 配置为 Enabled=1 且 DisabledByDefault=0，较旧客户端/服务端可能协商到该旧协议；部分老设备兼容场景可能主动启用。",
                    f"如无旧设备兼容需求，建议禁用 {proto} 或改为 Enabled=1、DisabledByDefault=1 仅按需启用。",
                )
        elif state == "disabled" and category == "tls12":
            _add_finding(
                findings, "medium", "tls12_disabled",
                f"现代 TLS 1.2 被显式禁用：{row['side_label']}",
                f"Schannel 中 TLS 1.2 的 {row['side_label']} 配置为 Enabled=0，可能造成现代网站/服务无法建立安全连接或被迫降级到更旧协议。",
                f"建议移除 TLS 1.2 {row['side_label']} 的禁用配置，保持系统默认或启用 Enabled=1。",
            )
        elif state == "disabled" and category == "tls13":
            _add_finding(
                findings, "low", "tls13_disabled",
                f"TLS 1.3 被显式禁用：{row['side_label']}",
                f"Schannel 中 TLS 1.3 的 {row['side_label']} 配置为 Enabled=0；可能是兼容性调整，但会失去 TLS 1.3 的安全与性能优势。",
                f"确认是否存在兼容性限制；如无限制，可移除 TLS 1.3 {row['side_label']} 的禁用项以使用系统默认。",
            )
    if invalid_names:
        _add_finding(
            findings, "low", "schannel_value_invalid",
            "Schannel 协议配置值异常",
            "以下配置项的 Enabled/DisabledByDefault 不是 0/1：" + "、".join(invalid_names[:8]) + "。异常值可能被系统忽略或产生非预期行为。",
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议改为系统默认或标准启用/禁用组合。",
        )
    protocol_rows.sort(key=lambda row: (_protocol_rank(row["protocol"]),
                                        row["side"] != "client", row["side"]))

    raw_dotnet = snapshot.get("dotnet")
    if isinstance(raw_dotnet, dict):
        raw_dotnet = [raw_dotnet]
    dotnet_rows: list[dict[str, Any]] = []
    seen_dotnet: set[tuple[str, str]] = set()
    risky_dotnet: list[str] = []
    invalid_dotnet: list[str] = []
    for raw in raw_dotnet if isinstance(raw_dotnet, list) else []:
        if not isinstance(raw, dict):
            continue
        view = _clean_text(raw.get("view") or ("32" if "32" in _clean_text(raw.get("view_label")) else "64"), 8)
        view_label = _clean_text(raw.get("view_label"), 40) or ("32 位(WOW64)" if view == "32" else "64 位")
        runtime = _clean_text(raw.get("runtime"), 60)
        if not runtime:
            continue
        key = (view, runtime.casefold())
        if key in seen_dotnet:
            continue
        seen_dotnet.add(key)
        if len(dotnet_rows) >= _MAX_RUNTIMES * 2:
            warnings.append(f".NET 运行时配置项超过 {_MAX_RUNTIMES * 2} 条，已截断")
            break
        strong_state, strong = _parse_tri_state(raw.get("sch_use_strong_crypto", raw.get("SchUseStrongCrypto")))
        default_state, default_tls = _parse_tri_state(raw.get("system_default_tls_versions", raw.get("SystemDefaultTlsVersions")))
        label = f"{view_label} {runtime}"
        if strong_state == "invalid" or default_state == "invalid":
            state, state_label = "invalid", "配置值异常"
            invalid_dotnet.append(label)
        elif strong is None and default_tls is None:
            state, state_label = "unconfigured", "未配置（使用系统默认）"
        elif strong == 0 or default_tls == 0:
            state, state_label = "legacy", "显式关闭强加密/系统默认 TLS"
            risky_dotnet.append(label)
        elif strong == 1 and default_tls == 1:
            state, state_label = "hardened", "已启用强加密与系统默认 TLS"
        else:
            state, state_label = "partial", "部分配置"
        dotnet_rows.append({
            "view": view,
            "view_label": view_label,
            "runtime": runtime,
            "sch_use_strong_crypto": strong,
            "system_default_tls_versions": default_tls,
            "state": state,
            "state_label": state_label,
        })
    if risky_dotnet:
        _add_finding(
            findings, "low", "dotnet_legacy_tls_default",
            ".NET Framework 显式关闭强加密或系统默认 TLS",
            "以下 .NET 运行时配置中 SchUseStrongCrypto 或 SystemDefaultTlsVersions 被设为 0：" + "、".join(risky_dotnet[:8]) + "；可能允许旧 TLS 协议或旧加密套件。",
            "如非兼容旧服务所必需，建议移除这些值或设为 1，让 .NET 使用操作系统默认的安全 TLS 配置。",
        )
    if invalid_dotnet:
        _add_finding(
            findings, "low", "dotnet_value_invalid",
            ".NET Framework TLS 配置值异常",
            "以下 .NET 运行时配置值不是 0/1：" + "、".join(invalid_dotnet[:8]) + "。",
            "检查 SchUseStrongCrypto/SystemDefaultTlsVersions 注册表值是否为 0 或 1。",
        )
    dotnet_rows.sort(key=lambda row: (row["view"] != "64", row["runtime"].casefold()))

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    findings.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["code"], item["title"]))
    result.update({
        "ok": True,
        "status": "warn" if counts["high"] or counts["medium"] else "ok",
        "protocols_present": bool(snapshot.get("protocols_present", bool(protocol_rows))),
        "protocols": protocol_rows,
        "protocol_count": len(protocol_rows),
        "legacy_enabled_count": legacy_enabled,
        "dotnet": dotnet_rows,
        "dotnet_count": len(dotnet_rows),
        "findings": findings,
        "marked_count": counts["high"] + counts["medium"] + counts["low"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "info_count": counts["info"],
        "finding_count": len(findings),
        "warnings": warnings,
        "note": "只读检查 Schannel 协议 Enabled/DisabledByDefault 与 .NET Framework 强加密配置；未配置项视为系统默认，不修改注册表、不重启服务、不发起网络请求。",
    })
    return result


def scan_tls_security(*, snapshot: dict[str, Any] | None = None,
                      collector: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Run read-only TLS/Schannel security audit."""
    if snapshot is None:
        try:
            snapshot = collector() if collector is not None else _collect_registry()
        except Exception as exc:  # noqa: BLE001
            result = _base_result()
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
        if isinstance(snapshot, str):
            # 兼容注入 JSON 字符串的快照
            import json
            try:
                snapshot = json.loads(snapshot)
            except ValueError:
                pass
    if not isinstance(snapshot, dict):
        result = _base_result()
        result["error"] = "TLS 安全配置采集结果格式无效"
        return result
    return analyze_tls_security(snapshot)


audit_tls_security = scan_tls_security
