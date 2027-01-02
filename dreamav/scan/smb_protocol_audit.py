"""SMB 协议与签名安全配置只读体检（原创小工具）。

只读读取以下注册表项（不枚举共享、不访问网络、不发送 SMB 探测）：
- ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters``：
  ``RequireSecuritySignature``、``EnableSecuritySignature``、``RestrictNullSessAccess``、
  ``NullSessionPipes``、``NullSessionShares``、``SMB1``；
- ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters``：
  ``RequireSecuritySignature``、``EnableSecuritySignature``、``AllowInsecureGuestAuth``、
  ``EnablePlainTextPassword``；
- ``HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation``：
  ``AllowInsecureGuestAuth``（策略优先于工作站默认值）；
- ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10``：``Start``（SMB1 客户端驱动）。

低误报约束：未配置项按 Windows 默认处理，不告警；``NullSessionPipes``/``NullSessionShares``
中的空字符串和重复项会被清洗；组策略显式禁用不安全来宾登录时，即使工作站侧存在旧值也不告警。

本模块**只读**：不创建/修改/删除共享、不修改注册表、不启停服务、不连接任何网络共享、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_SERVER_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
_WORKSTATION_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation"
_SMB1_CLIENT_KEY = r"SYSTEM\CurrentControlSet\Services\mrxsmb10"
_SERVER_NAMES = (
    "RequireSecuritySignature",
    "EnableSecuritySignature",
    "RestrictNullSessAccess",
    "NullSessionPipes",
    "NullSessionShares",
    "SMB1",
)
_WORKSTATION_NAMES = (
    "RequireSecuritySignature",
    "EnableSecuritySignature",
    "AllowInsecureGuestAuth",
    "EnablePlainTextPassword",
)
_POLICY_NAMES = ("AllowInsecureGuestAuth",)
_SERVICE_LABELS = {0: "引导启动", 1: "系统启动", 2: "自动", 3: "手动", 4: "已禁用"}
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_LABEL = {"high": "高关注", "medium": "需关注", "low": "提示", "info": "信息"}


def _clean_text(value: Any, limit: int = 400) -> str:
    if value is None:
        return ""
    text = "True" if value is True else ("False" if value is False else str(value))
    filtered = "".join(ch for ch in text if ch >= " " or ch == "\t")
    return filtered.strip()[:limit]


def _to_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _warnings(snapshot: dict[str, Any]) -> list[str]:
    raw = snapshot.get("warnings")
    if isinstance(raw, str):
        items: list[Any] = [raw]
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    out: list[str] = []
    for item in items:
        text = _clean_text(item, 4096)
        if text:
            out.append(text)
    return out


def _string_list(value: Any) -> list[str]:
    """Normalize REG_MULTI_SZ / comma-separated lists; drop empties and duplicates."""
    if isinstance(value, str):
        items: list[Any] = re.split(r"[,\x00;]+", value)
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item is None:
            continue
        text = _clean_text(item, 260).strip().strip("\x00").strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
            if len(out) >= 50:
                break
    return out


def _error_result(error: str, warnings: list[str] | None = None, now: Any = 0.0) -> dict[str, Any]:
    return {
        "ok": False,
        "error": error,
        "server_require_signature": None,
        "server_enable_signature": None,
        "restrict_null_sess_access": None,
        "null_session_pipes": [],
        "null_session_shares": [],
        "server_smb1_enabled": None,
        "workstation_require_signature": None,
        "workstation_enable_signature": None,
        "workstation_allow_insecure_guest_auth": None,
        "policy_allow_insecure_guest_auth": None,
        "allow_insecure_guest_auth": None,
        "allow_insecure_guest_auth_source": "default",
        "workstation_enable_plaintext_password": None,
        "smb1_client_start": None,
        "smb1_client_label": "未知",
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings or [],
        "generated_at": now,
    }


def _add(findings: list[dict[str, Any]], severity: str, code: str,
         title: str, detail: str, advice: str) -> None:
    findings.append({
        "severity": severity,
        "severity_label": _SEVERITY_LABEL.get(severity, severity),
        "code": code,
        "title": title,
        "detail": detail,
        "advice": advice,
    })


def _section(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    raw = snapshot.get(name)
    return raw if isinstance(raw, dict) else {}


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "SMB 安全快照读取失败",
                             warnings, now)

    server = _section(snapshot, "server")
    workstation = _section(snapshot, "workstation")
    policy = _section(snapshot, "policy")
    server_req = _to_int(server.get("RequireSecuritySignature"))
    server_enable = _to_int(server.get("EnableSecuritySignature"))
    restrict_null = _to_int(server.get("RestrictNullSessAccess"))
    null_pipes = _string_list(server.get("NullSessionPipes"))
    null_shares = _string_list(server.get("NullSessionShares"))
    server_smb1 = _to_int(server.get("SMB1"))
    ws_req = _to_int(workstation.get("RequireSecuritySignature"))
    ws_enable = _to_int(workstation.get("EnableSecuritySignature"))
    ws_guest = _to_int(workstation.get("AllowInsecureGuestAuth"))
    ws_plaintext = _to_int(workstation.get("EnablePlainTextPassword"))
    policy_guest = _to_int(policy.get("AllowInsecureGuestAuth"))
    smb1_start = _to_int(snapshot.get("smb1_client_start"))
    smb1_label = _SERVICE_LABELS.get(smb1_start, "未知") if smb1_start is not None else "未知"

    if policy_guest is not None:
        guest_effective, guest_source = policy_guest, "policy"
    elif ws_guest is not None:
        guest_effective, guest_source = ws_guest, "workstation"
    else:
        guest_effective, guest_source = None, "default"

    findings: list[dict[str, Any]] = []
    if server_req == 0:
        _add(findings, "medium", "smb_server_signing_not_required",
             "SMB 服务端未要求签名",
             f"RequireSecuritySignature=0（EnableSecuritySignature={server_enable if server_enable is not None else '未配置'}）；"
             "允许未签名的 SMB 会话，存在中间人篡改、中继与会话劫持风险。",
             "将 LanmanServer\\Parameters\\RequireSecuritySignature 设为 1（或通过组策略要求 SMB 签名），并验证旧客户端兼容性。")
    elif server_enable == 0:
        _add(findings, "low", "smb_server_signing_disabled",
             "SMB 服务端签名支持被显式关闭",
             "EnableSecuritySignature=0；SMB 服务端不会启用消息签名，客户端也无法协商签名保护。",
             "将 LanmanServer\\Parameters\\EnableSecuritySignature 设为 1，并与 RequireSecuritySignature 配合启用。")

    if ws_req == 0:
        _add(findings, "medium", "smb_client_signing_not_required",
             "SMB 客户端未要求签名",
             f"LanmanWorkstation RequireSecuritySignature=0（EnableSecuritySignature={ws_enable if ws_enable is not None else '未配置'}）；"
             "客户端可连接未签名的 SMB 服务端，可能遭受中间人篡改或 NTLM 中继。",
             "将 LanmanWorkstation\\Parameters\\RequireSecuritySignature 设为 1，并确认文件服务器支持 SMB 签名。")
    elif ws_enable == 0:
        _add(findings, "low", "smb_client_signing_disabled",
             "SMB 客户端签名支持被显式关闭",
             "LanmanWorkstation EnableSecuritySignature=0；客户端无法协商 SMB 消息签名。",
             "将 LanmanWorkstation\\Parameters\\EnableSecuritySignature 设为 1，避免长期使用无签名 SMB 会话。")

    if restrict_null == 0:
        _add(findings, "high", "smb_null_session_access_allowed",
             "SMB 服务端允许空会话访问",
             "RestrictNullSessAccess=0；匿名/空会话可能枚举共享与命名管道，扩大信息泄露与攻击面。",
             "将 LanmanServer\\Parameters\\RestrictNullSessAccess 恢复为 1，并检查匿名访问相关策略。")
    if null_pipes:
        _add(findings, "medium", "smb_null_session_pipes_exposed",
             "SMB 空会话命名管道暴露",
             f"NullSessionPipes 非空：{'、'.join(null_pipes[:8])}；匿名会话可尝试访问这些命名管道。",
             "从 LanmanServer\\Parameters\\NullSessionPipes 移除不需要的管道，仅保留业务必需项并最小权限验证。")
    if null_shares:
        _add(findings, "high", "smb_null_session_shares_exposed",
             "SMB 空会话共享暴露",
             f"NullSessionShares 非空：{'、'.join(null_shares[:8])}；匿名会话可直接访问列出的共享。",
             "清空 LanmanServer\\Parameters\\NullSessionShares，删除匿名可访问共享并核对共享 ACL。")

    if guest_effective == 1:
        _add(findings, "medium", "smb_insecure_guest_auth_enabled",
             "允许不安全的来宾（Guest）登录",
             f"AllowInsecureGuestAuth=1（来源：{guest_source}）；客户端可无口令访问不安全的 SMB 服务端，易被中间人利用。",
             "禁用不安全的来宾登录：组策略将 LanmanWorkstation\\AllowInsecureGuestAuth 设为 0，并删除工作站侧非受控值。")
    if ws_plaintext == 1:
        _add(findings, "high", "smb_plaintext_password_enabled",
             "SMB 客户端允许发送明文口令",
             "LanmanWorkstation EnablePlainTextPassword=1；连接不支持加密/签名的旧服务端时可能发送明文口令。",
             "将 LanmanWorkstation\\Parameters\\EnablePlainTextPassword 设为 0（或删除），并停用只支持明文口令的旧设备。")
    if server_smb1 == 1:
        _add(findings, "medium", "smb1_server_enabled",
             "SMB1 服务端协议被启用",
             "LanmanServer\\Parameters\\SMB1=1；SMB1 协议已过时，缺少现代完整性保护，易受降级与中继攻击。",
             "禁用 SMB1 服务端功能（Set-SmbServerConfiguration -EnableSMB1Protocol $false 或关闭 SMB1 可选功能），并重启相关服务验证。")
    if smb1_start is not None and smb1_start in (0, 1, 2, 3):
        _add(findings, "medium", "smb1_client_enabled",
             "SMB1 客户端驱动未禁用",
             f"mrxsmb10 Start={smb1_start}（{smb1_label}）；SMB1 客户端仍可被触发，可能连接恶意 SMB1 服务端并遭受降级攻击。",
             "关闭 SMB1 客户端可选功能，并确认 mrxsmb10 的 Start=4（已禁用）后重启验证。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "server_require_signature": server_req,
        "server_enable_signature": server_enable,
        "restrict_null_sess_access": restrict_null,
        "null_session_pipes": null_pipes,
        "null_session_shares": null_shares,
        "server_smb1_enabled": server_smb1,
        "workstation_require_signature": ws_req,
        "workstation_enable_signature": ws_enable,
        "workstation_allow_insecure_guest_auth": ws_guest,
        "policy_allow_insecure_guest_auth": policy_guest,
        "allow_insecure_guest_auth": guest_effective,
        "allow_insecure_guest_auth_source": guest_source,
        "workstation_enable_plaintext_password": ws_plaintext,
        "smb1_client_start": smb1_start,
        "smb1_client_label": smb1_label,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 SMB 服务端/客户端签名、空会话、来宾登录、明文口令与 SMB1 配置；"
                 "未配置项按系统默认处理，不枚举或修改共享、不访问网络、不修改注册表、不启停服务、不联网。"),
    }


def analyze_smb_protocol(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected SMB protocol snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("SMB 安全快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("smb_protocol_audit", snapshot)
        if isinstance(rust_result, dict):
            return rust_result
    except Exception:  # noqa: BLE001 - 原生引擎异常时回退同语义 Python 实现
        pass
    return _analyze_python(snapshot)


def _read_values(winreg: Any, root: Any, subkey: str, names: tuple[str, ...],
                 access: int, warnings: list[str], label: str) -> dict[str, Any]:
    values: dict[str, Any] = {name: None for name in names}
    try:
        with winreg.OpenKey(root, subkey, 0, access) as handle:
            for name in names:
                try:
                    value, _kind = winreg.QueryValueEx(handle, name)
                    values[name] = value
                except OSError:
                    continue
    except FileNotFoundError:
        return values
    except OSError as exc:
        warnings.append(f"读取{label}失败：{type(exc).__name__}: {exc}")
    return values


def _collect_smb_protocol() -> dict[str, Any]:
    """Read SMB protocol settings (read-only). Returns an analysis snapshot."""
    if os.name != "nt":
        return {"ok": False, "error": "SMB 协议体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    server = _read_values(winreg, hklm, _SERVER_KEY, _SERVER_NAMES, access, warnings,
                          "SMB 服务端配置")
    workstation = _read_values(winreg, hklm, _WORKSTATION_KEY, _WORKSTATION_NAMES, access,
                               warnings, "SMB 客户端配置")
    policy = _read_values(winreg, hklm, _POLICY_KEY, _POLICY_NAMES, access, warnings,
                          "SMB 客户端策略")
    client_vals = _read_values(winreg, hklm, _SMB1_CLIENT_KEY, ("Start",), access, warnings,
                               "SMB1 客户端服务")
    return {
        "ok": True,
        "server": server,
        "workstation": workstation,
        "policy": policy,
        "smb1_client_start": client_vals.get("Start"),
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_smb_protocol(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_smb_protocol
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"SMB 协议体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("SMB 安全快照格式无效", [])
    try:
        return analyze_smb_protocol(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"SMB 协议体检分析失败：{type(exc).__name__}: {exc}", [])
