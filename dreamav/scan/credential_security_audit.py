"""Windows 凭据保护与登录凭据配置只读体检（原创小工具）。

只读读取以下注册表配置：
- WDigest ``UseLogonCredential``（明文凭据缓存开关）；
- LSA ``RunAsPPL`` / ``RunAsPPLBoot``、``LmCompatibilityLevel``、``NoLmHash``、
  ``RestrictAnonymousSAM``、``LimitBlankPasswordUse``；
- Winlogon ``AutoAdminLogon`` 以及 ``DefaultPassword`` **是否存在**（绝不读取或返回密码值）；
- CredSSP ``AllowEncryptionOracle`` 策略/系统配置。

本模块**只读**：不修改注册表、不调用 LSA/凭据接口、不导出或打印任何密码/凭据值、不联网。
Rust 引擎负责判定/聚合；原生库不可用或异常时回退本文件的同语义 Python 实现。
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from .. import rust_core

_WDIGEST_KEY = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
_LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"
_WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_CREDSSP_POLICY_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters"
_CREDSSP_SYSTEM_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa\Credssp\Parameters"
_LSA_NAMES = ("RunAsPPL", "RunAsPPLBoot", "LmCompatibilityLevel", "NoLmHash",
              "RestrictAnonymousSAM", "LimitBlankPasswordUse")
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


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return int(value) != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return False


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


def _error_result(error: str, warnings: list[str] | None = None, now: Any = 0.0) -> dict[str, Any]:
    return {
        "ok": False,
        "error": error,
        "wdigest_use_logon_credential": None,
        "lsa_ppl": None,
        "lsa_ppl_boot": None,
        "lm_compatibility_level": None,
        "no_lm_hash": None,
        "restrict_anonymous_sam": None,
        "limit_blank_password_use": None,
        "autologon_enabled": None,
        "default_password_present": False,
        "credssp_oracle": None,
        "credssp_oracle_source": "default",
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings or [],
        "generated_at": now,
    }


def _section_int(snapshot: dict[str, Any], section: str, key: str) -> int | None:
    obj = snapshot.get(section)
    if not isinstance(obj, dict):
        return None
    return _to_int(obj.get(key))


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


def _analyze_python(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = snapshot.get("generated_at", 0.0)
    warnings = _warnings(snapshot)
    if not snapshot.get("ok", True):
        return _error_result(_clean_text(snapshot.get("error"), 400) or "凭据保护快照读取失败",
                             warnings, now)

    wdigest = _section_int(snapshot, "wdigest", "UseLogonCredential")
    lsa_ppl = _section_int(snapshot, "lsa", "RunAsPPL")
    lsa_ppl_boot = _section_int(snapshot, "lsa", "RunAsPPLBoot")
    lm_compat = _section_int(snapshot, "lsa", "LmCompatibilityLevel")
    no_lm_hash = _section_int(snapshot, "lsa", "NoLmHash")
    restrict_anon = _section_int(snapshot, "lsa", "RestrictAnonymousSAM")
    limit_blank = _section_int(snapshot, "lsa", "LimitBlankPasswordUse")
    autologon = _section_int(snapshot, "winlogon", "AutoAdminLogon")
    winlogon = snapshot.get("winlogon") if isinstance(snapshot.get("winlogon"), dict) else {}
    if "DefaultPasswordPresent" in winlogon:
        default_present = _to_bool(winlogon.get("DefaultPasswordPresent"))
    else:
        default_present = bool(winlogon.get("DefaultPassword"))
    credssp_policy = _section_int(snapshot, "credssp_policy", "AllowEncryptionOracle")
    credssp_system = _section_int(snapshot, "credssp_system", "AllowEncryptionOracle")
    if credssp_policy is not None:
        credssp_oracle, credssp_source = credssp_policy, "policy"
    elif credssp_system is not None:
        credssp_oracle, credssp_source = credssp_system, "system"
    else:
        credssp_oracle, credssp_source = None, "default"

    findings: list[dict[str, Any]] = []
    if wdigest == 1:
        _add(findings, "high", "credential_wdigest_cleartext",
             "WDigest 被配置为缓存明文登录凭据",
             "UseLogonCredential=1；LSASS 内存中可能保留可被凭据窃取工具读取的明文口令。",
             "将 WDigest\\UseLogonCredential 设为 0（或删除该值），并重启后确认不再回退为明文缓存。")
    if lsa_ppl == 0 or lsa_ppl_boot == 0:
        _add(findings, "medium", "credential_lsa_ppl_disabled",
             "LSA 进程保护（RunAsPPL）被显式关闭",
             f"RunAsPPL={lsa_ppl if lsa_ppl is not None else '未设置'}，"
             f"RunAsPPLBoot={lsa_ppl_boot if lsa_ppl_boot is not None else '未设置'}；"
             "关闭后 LSASS 更易被高权限进程读取或注入。",
             "启用 LSA 保护（将 RunAsPPL 设为 1/2，RunAsPPLBoot 设为 2 并使用 UEFI 锁定时更佳），重启后生效。")
    if lm_compat is not None and lm_compat < 3:
        _add(findings, "medium", "credential_legacy_ntlm",
             "LAN Manager 身份验证级别低于仅 NTLMv2",
             f"LmCompatibilityLevel={lm_compat}（低于 3），仍可能允许弱 NTLM/LM 响应。",
             "将 LmCompatibilityLevel 设为 5（仅发送 NTLMv2 响应并拒绝 LM/NTLM），确认旧应用兼容性。")
    if no_lm_hash == 0:
        _add(findings, "medium", "credential_lm_hash_stored",
             "Windows 仍存储 LAN Manager 哈希",
             "NoLmHash=0；即使未使用 LM 认证，旧 LM 哈希仍可能削弱口令存储安全。",
             "将 NoLmHash 设为 1（禁止存储 LM 哈希），重启后生效。")
    if restrict_anon == 0:
        _add(findings, "medium", "credential_anonymous_sam_allowed",
             "匿名枚举 SAM 账户未受限",
             "RestrictAnonymousSAM=0；匿名连接可能枚举本地账户名。",
             "将 RestrictAnonymousSAM 设为 1，并同步检查 RestrictAnonymous 网络访问限制。")
    if limit_blank == 0:
        _add(findings, "high", "credential_blank_password_allowed",
             "允许空白口令账户进行本地登录",
             "LimitBlankPasswordUse=0；无口令账户可能被直接交互登录。",
             "将 LimitBlankPasswordUse 设为 1，并清理无口令本地账户。")
    if autologon == 1:
        extra = "；同时检测到 Winlogon DefaultPassword 存在值（明文存储）" if default_present else ""
        _add(findings, "high", "credential_autologon_enabled",
             "Windows 配置了自动登录",
             f"AutoAdminLogon=1{extra}。自动登录可能将口令保存在注册表或 LSA 秘密中。",
             "除非受控 Kiosk 场景，否则关闭自动登录并删除 Winlogon DefaultPassword，清理后重启。")
    elif default_present:
        _add(findings, "high", "credential_stored_default_password",
             "Winlogon DefaultPassword 存在明文默认口令值",
             "检测到 Winlogon\\DefaultPassword 非空；即使当前未启用自动登录，也不应保留明文口令。",
             "删除 Winlogon\\DefaultPassword 值并检查 AutoAdminLogon，随后更换相关账户口令。")
    if credssp_oracle == 2:
        _add(findings, "high", "credential_credssp_vulnerable",
             "CredSSP 加密 Oracle 修复被设为易受攻击",
             f"AllowEncryptionOracle=2（来源：{credssp_source}），可能允许 CVE-2018-0886 类降级攻击。",
             "移除 AllowEncryptionOracle=2，恢复“强制更新客户端”或保持系统已打补丁的默认策略。")

    findings.sort(key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["code"]))
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    return {
        "ok": True,
        "wdigest_use_logon_credential": wdigest,
        "lsa_ppl": lsa_ppl,
        "lsa_ppl_boot": lsa_ppl_boot,
        "lm_compatibility_level": lm_compat,
        "no_lm_hash": no_lm_hash,
        "restrict_anonymous_sam": restrict_anon,
        "limit_blank_password_use": limit_blank,
        "autologon_enabled": autologon,
        "default_password_present": default_present,
        "credssp_oracle": credssp_oracle,
        "credssp_oracle_source": credssp_source,
        "status": "warn" if (high or medium) else "ok",
        "findings": findings[:100],
        "finding_count": len(findings),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": ("只读体检：读取 WDigest、LSA、Winlogon 自动登录与 CredSSP 配置，"
                 "不输出/不修改任何密码或凭据值，不修改注册表、不调用 LSA/凭据接口、不联网。"),
    }


def analyze_credential_security(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Analyze a collected credential-security snapshot; Rust-first with Python fallback."""
    if not isinstance(snapshot, dict):
        return _error_result("凭据保护快照格式无效", [])
    try:
        rust_result = rust_core.tool_analyze("credential_security_audit", snapshot)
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


def _collect_credential_security() -> dict[str, Any]:
    """Read credential-protection settings (read-only); never returns password text."""
    if os.name != "nt":
        return {"ok": False, "error": "凭据保护体检仅支持 Windows", "warnings": []}
    try:
        import winreg
    except ImportError:
        return {"ok": False, "error": "无法加载 winreg", "warnings": []}
    warnings: list[str] = []
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    hklm = winreg.HKEY_LOCAL_MACHINE
    wdigest = _read_values(winreg, hklm, _WDIGEST_KEY, ("UseLogonCredential",),
                           access, warnings, "WDigest 配置")
    lsa = _read_values(winreg, hklm, _LSA_KEY, _LSA_NAMES, access, warnings, "LSA 安全配置")
    win_raw = _read_values(winreg, hklm, _WINLOGON_KEY, ("AutoAdminLogon", "DefaultPassword"),
                           access, warnings, "Winlogon 自动登录配置")
    # 只保留 DefaultPassword 是否存在，绝不把口令值带入快照或返回结果。
    winlogon = {
        "AutoAdminLogon": win_raw.get("AutoAdminLogon"),
        "DefaultPasswordPresent": bool(win_raw.get("DefaultPassword")),
    }
    credssp_policy = _read_values(winreg, hklm, _CREDSSP_POLICY_KEY,
                                  ("AllowEncryptionOracle",), access, warnings,
                                  "CredSSP 策略配置")
    credssp_system = _read_values(winreg, hklm, _CREDSSP_SYSTEM_KEY,
                                  ("AllowEncryptionOracle",), access, warnings,
                                  "CredSSP 系统配置")
    return {
        "ok": True,
        "wdigest": wdigest,
        "lsa": lsa,
        "winlogon": winlogon,
        "credssp_policy": credssp_policy,
        "credssp_system": credssp_system,
        "warnings": warnings,
        "generated_at": time.time(),
    }


def scan_credential_security(*, collector: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    collector = collector or _collect_credential_security
    try:
        snapshot = collector()
    except Exception as exc:  # noqa: BLE001 - 采集失败如实返回错误结果
        return _error_result(f"凭据保护体检失败：{type(exc).__name__}: {exc}", [])
    if not isinstance(snapshot, dict):
        return _error_result("凭据保护快照格式无效", [])
    try:
        return analyze_credential_security(snapshot)
    except Exception as exc:  # noqa: BLE001 - 防御性兜底，避免接口抛异常
        return _error_result(f"凭据保护体检分析失败：{type(exc).__name__}: {exc}", [])
