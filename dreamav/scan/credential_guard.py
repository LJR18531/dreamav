"""凭据暴露面只读巡检（新防护项目）——自动登录明文口令、WDigest 明文缓存与无人值守安装残留凭据。

只读检查：
- ``HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon`` 的
  ``AutoAdminLogon`` / ``DefaultPassword`` / ``DefaultUserName`` / ``DefaultDomainName``：
  识别启用的自动登录与注册表明文口令（报告不回显口令内容）；
- ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest`` 的
  ``UseLogonCredential``：等于 1 时 WDigest 会把明文口令留在 LSASS 内存，常被
  Mimikatz 等凭据窃取工具利用；未配置/0 为现代 Windows 默认（正常）；
- 无人值守安装/Sysprep 残留文件（Panther/Unattend.xml、Sysprep/Unattend.xml、
  Sysprep/sysprep.xml、C:\\unattend.xml 等，≤1 MB）：解析 XML 查找
  ``Password``/``AdministratorPassword`` 的 ``Value`` 或 ``cpassword`` 等可逆/明文凭据；
  不解析 DOCTYPE/ENTITY（避免 XXE/实体扩展），只报告字段位置与数量，不回显口令值。

规则（低误报、高检出）：
- 自动登录启用（AutoAdminLogon=1/true）→ medium；同时存在非空 ``DefaultPassword`` →
  high（明文凭据存于注册表）；未启用但残留非空 ``DefaultPassword`` → high；
- ``UseLogonCredential=1/true`` → high；0/false/未配置 → none；
- 无人值守文件中发现口令字段/``cpassword`` → high（凭据可被本地用户读取/解码，
  不输出明文）；仅存在文件但无凭据字段 → low 残留提示；
- 文件不存在、XML 损坏、含 DOCTYPE/ENTITY、无路径 → invalid（不计风险）。

本模块只读注册表与本地文件，不修改/删除任何配置或文件、不解码/回显任何口令、不执行命令、不联网。
"""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

KIND_LABELS = {
    "autologon_config": "自动登录配置",
    "wdigest_config": "WDigest 明文凭据缓存",
    "unattend_file": "无人值守安装文件",
}
UNATTEND_CANDIDATE_PATHS = (
    r"C:\Windows\Panther\Unattend.xml",
    r"C:\Windows\Panther\Unattend\Unattend.xml",
    r"C:\Windows\Panther\unattend\Unattend.xml",
    r"C:\Windows\System32\Sysprep\Unattend.xml",
    r"C:\Windows\System32\Sysprep\sysprep.xml",
    r"C:\unattend.xml",
)
MAX_UNATTEND_BYTES = 1024 * 1024
_UNSAFE_XML_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "invalid": 0, "none": 0}
_SCORES = {"critical": 92, "high": 78, "medium": 55, "low": 25, "invalid": 0, "none": 0}


def _base_row(kind: str, name: str, location: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "kind_label": KIND_LABELS.get(kind, kind or "未知类型"),
        "name": name,
        "location": location,
        "target": "",
        "value": "",
        "issues": [],
        "reasons": [],
        "risk_reason": "",
        "severity": "none",
        "risk": "none",
        "score": 0,
        "invalid": False,
        "risky": False,
    }


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    severity = row.get("severity") or "none"
    score = _SCORES.get(severity, 0)
    if severity in ("critical", "high", "medium", "low") and len(set(row.get("issues") or [])) > 1:
        score = min(100, score + 5)
    row["risk"] = severity
    row["score"] = score
    row["invalid"] = severity == "invalid"
    row["risky"] = severity in ("critical", "high", "medium")
    row["risk_reason"] = "；".join(row.get("reasons") or [])
    return row


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value if value is not None else "").strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return None


def analyze_autologon_config(record: dict[str, Any]) -> dict[str, Any]:
    """分析 Winlogon 自动登录配置；记录/输出绝不包含 DefaultPassword 原文。"""
    if not isinstance(record, dict):
        raise TypeError("自动登录配置记录必须是字典")
    location = str(record.get("location") or
                   r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")
    raw_auto = record.get("auto_admin_logon", record.get("AutoAdminLogon"))
    auto_enabled = _as_bool(raw_auto) if raw_auto is not None else False
    if raw_auto is not None and auto_enabled is None:
        row = _base_row("autologon_config", "Winlogon 自动登录", location)
        row["severity"] = "invalid"
        row["issues"].append("invalid_autologon_value")
        row["reasons"].append(f"AutoAdminLogon 取值无法识别：{raw_auto!r}（失效/损坏，不计入风险）")
        return _finish(row)
    if isinstance(record.get("has_default_password"), bool):
        has_password = bool(record["has_default_password"])
    else:
        raw_password = record.get("default_password", record.get("DefaultPassword"))
        has_password = bool(str(raw_password or "").strip())
    username = str(record.get("default_username", record.get("DefaultUserName")) or "").strip()
    domain = str(record.get("default_domain", record.get("DefaultDomainName")) or "").strip()
    account = f"{domain}\\{username}" if domain and username else (username or "")
    row = _base_row("autologon_config", "Winlogon 自动登录", location)
    row.update({"auto_admin_logon": bool(auto_enabled), "has_default_password": has_password,
                "default_username": username, "default_domain": domain})
    row["value"] = "；".join(part for part in (
        f"AutoAdminLogon={'1' if auto_enabled else '0'}",
        f"明文 DefaultPassword={'存在（已隐藏）' if has_password else '不存在'}",
        f"自动登录账户={account}" if account else "",
    ) if part)
    candidates: list[str] = []
    issues: list[str] = []
    reasons: list[str] = []

    def add(level: str, issue: str, reason: str) -> None:
        candidates.append(level)
        if issue not in issues:
            issues.append(issue)
        if reason not in reasons:
            reasons.append(reason)

    if auto_enabled:
        add("medium", "autologon_enabled",
            "系统启用自动登录（AutoAdminLogon=1），物理接触或远程控制台可获得自动登录会话；"
            "如非专用展示/测试设备建议禁用")
        if has_password:
            add("high", "winlogon_plaintext_password",
                "Winlogon\\DefaultPassword 注册表项保存了自动登录明文口令（可被读取注册表的进程/本地用户获取），"
                "请删除该项并改用 LSA 秘密或禁用自动登录")
    elif has_password:
        add("high", "winlogon_plaintext_password",
            "Winlogon\\DefaultPassword 注册表项残留明文口令（即使自动登录未启用也可能泄露当前/历史凭据），"
            "请立即删除该项并轮换对应账户口令")
    row["issues"] = issues
    row["reasons"] = reasons
    row["severity"] = max(candidates, key=lambda level: _SEVERITY_RANK.get(level, 0)) if candidates else "none"
    if not row["reasons"]:
        row["reasons"].append("未启用自动登录，且未发现 Winlogon\\DefaultPassword 明文口令")
    return _finish(row)


def analyze_wdigest_config(record: dict[str, Any]) -> dict[str, Any]:
    """分析 WDigest UseLogonCredential 配置（只读）。"""
    if not isinstance(record, dict):
        raise TypeError("WDigest 配置记录必须是字典")
    location = str(record.get("location") or
                   r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest")
    raw = record.get("use_logon_credential", record.get("UseLogonCredential"))
    row = _base_row("wdigest_config", "WDigest UseLogonCredential", location)
    if raw is None:
        row.update({"use_logon_credential": None, "configured": False})
        row["value"] = "（未配置 UseLogonCredential，系统默认不缓存明文凭据）"
        row["reasons"].append("WDigest UseLogonCredential 未配置（现代 Windows 默认不回退明文凭据缓存）")
        return _finish(row)
    parsed = _as_bool(raw)
    if parsed is None:
        row["severity"] = "invalid"
        row["issues"].append("invalid_wdigest_value")
        row["reasons"].append(f"UseLogonCredential 取值无法识别：{raw!r}（失效/损坏，不计入风险）")
        return _finish(row)
    row.update({"use_logon_credential": parsed, "configured": True})
    row["value"] = f"UseLogonCredential={'1（明文缓存已开启）' if parsed else '0（明文缓存关闭）'}"
    if parsed:
        row["severity"] = "high"
        row["issues"].append("wdigest_plaintext_cache")
        row["reasons"].append(
            "WDigest UseLogonCredential=1 会强制 WDigest 将明文口令缓存在 LSASS 内存中，"
            "可被 Mimikatz 等凭据窃取工具读取；建议删除该项或设为 0 后重启")
    else:
        row["reasons"].append("WDigest UseLogonCredential=0（明文凭据缓存在 LSASS 中已禁用）")
    return _finish(row)


def _local_tag(tag: Any) -> str:
    return str(tag or "").split("}")[-1].lower()


def _unattend_root(record: dict[str, Any]) -> tuple[ET.Element | None, str, str]:
    """返回 (XML root, error_code, error_message)；拒绝 DOCTYPE/ENTITY。"""
    path = str(record.get("path") or "").strip()
    text_value: Any = record.get("text")
    if isinstance(text_value, str):
        text = text_value
    else:
        if not path:
            return None, "missing_unattend_path", "无人值守安装记录缺少文件路径或文本内容（失效/损坏）"
        try:
            if not os.path.isfile(path):
                return None, "missing_unattend_file", f"无人值守安装文件不存在：{path}（失效/损坏）"
            if os.path.getsize(path) > MAX_UNATTEND_BYTES:
                return None, "oversized_unattend_file", (
                    f"无人值守安装文件超过 {MAX_UNATTEND_BYTES // 1024} KB 上限：{path}（失效/损坏）")
            with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            return None, "unreadable_unattend_file", (
                f"无人值守安装文件读取失败：{type(exc).__name__}: {exc}（失效/损坏）")
    if _UNSAFE_XML_RE.search(text):
        return None, "unsafe_unattend_xml", "无人值守安装文件包含 DOCTYPE/ENTITY，拒绝解析（防止 XXE/实体扩展）"
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return None, "malformed_unattend_xml", f"无人值守安装文件 XML 解析失败：{exc}（失效/损坏）"
    return root, "", ""


def analyze_unattend_file(record: dict[str, Any]) -> dict[str, Any]:
    """分析无人值守安装文件是否残留凭据；不回显任何口令值。"""
    if not isinstance(record, dict):
        raise TypeError("无人值守安装记录必须是字典")
    path = str(record.get("path") or "").strip()
    location = str(record.get("location") or path or "unattend.xml")
    row = _base_row("unattend_file", os.path.basename(path) or "unattend.xml", location)
    row["target"] = path
    root, error_code, error_msg = _unattend_root(record)
    if root is None:
        row["severity"] = "invalid"
        row["issues"].append(error_code)
        row["reasons"].append(error_msg)
        return _finish(row)
    credential_fields: list[dict[str, Any]] = []
    cpassword_fields: list[str] = []
    parent_map = {child: parent for parent in root.iter() for child in parent}
    for elem in root.iter():
        tag = _local_tag(elem.tag)
        for attr_name, attr_value in elem.attrib.items():
            if _local_tag(attr_name) == "cpassword" and str(attr_value or "").strip():
                cpassword_fields.append(tag or "(root)")
        if tag == "password":
            direct = (elem.text or "").strip()
            if direct:
                credential_fields.append({"path": "Password", "length": len(direct), "source": "text"})
            for child in elem:
                child_tag = _local_tag(child.tag)
                if child_tag == "value":
                    value = (child.text or "").strip()
                    if value:
                        credential_fields.append(
                            {"path": "Password/Value", "length": len(value), "source": "value"})
        elif tag in ("administratorpassword", "userpassword", "passwordvalue"):
            for child in elem.iter():
                if _local_tag(child.tag) == "value":
                    value = (child.text or "").strip()
                    if value:
                        credential_fields.append(
                            {"path": f"{tag}/Value", "length": len(value), "source": "value"})
        elif tag == "cpassword" and (elem.text or "").strip():
            cpassword_fields.append("cpassword")
    # 去重（避免 AdministratorPassword 被 Password 分支重复统计）
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for item in credential_fields:
        key = (item["path"], item["length"], item["source"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    credential_fields = deduped
    autologon = any(_local_tag(block.tag) == "autologon" for block in root.iter())
    row.update({
        "credential_fields": credential_fields,
        "credential_field_count": len(credential_fields),
        "cpassword_count": len(cpassword_fields),
        "has_autologon": autologon,
    })
    row["value"] = (f"{path or '(内联 XML)'} · 凭据字段 {len(credential_fields)} 个"
                    + (f" · cpassword {len(cpassword_fields)} 个" if cpassword_fields else "")
                    + (" · 含 AutoLogon" if autologon else ""))
    if credential_fields or cpassword_fields:
        row["severity"] = "high"
        row["issues"].append("unattend_credentials")
        detail = "、".join(f"{item['path']}（{item['length']} 字符）" for item in credential_fields[:5])
        if cpassword_fields:
            row["issues"].append("unattend_cpassword_exposed")
            detail = (detail + "；" if detail else "") + f"cpassword 属性/元素 {len(cpassword_fields)} 处"
        row["reasons"].append(
            f"无人值守安装文件残留明文/可逆凭据（{detail}），可被本地用户读取或解码（报告不回显口令值）；"
            "请删除残留文件并轮换相关账户口令")
        if autologon:
            row["reasons"].append("文件包含 AutoLogon 节点，可能保存自动登录账户与口令配置")
    else:
        row["severity"] = "low"
        row["issues"].append("unattend_leftover")
        row["reasons"].append(
            "发现无人值守安装/Sysprep 残留文件（未检测到口令字段），建议确认是否为安装遗留并清理")
    return _finish(row)


def analyze_credential_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("凭据暴露面巡检记录必须是字典")
    kind = str(record.get("kind") or "").strip()
    if kind == "autologon_config":
        return analyze_autologon_config(record)
    if kind == "wdigest_config":
        return analyze_wdigest_config(record)
    if kind == "unattend_file":
        return analyze_unattend_file(record)
    row = _base_row(kind, str(record.get("name") or ""), str(record.get("location") or ""))
    row["severity"] = "invalid"
    row["issues"].append("unknown_kind")
    row["reasons"].append("未知的凭据暴露面巡检记录类型（失效/损坏）")
    return _finish(row)


# ------------------------------------------------------------------ enumeration
def _read_access() -> int:
    access = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        access |= winreg.KEY_WOW64_64KEY
    return access


def _query_value(root: Any, path: str, name: str) -> Any:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(root, path, 0, _read_access()) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def enumerate_credential_exposure() -> list[dict[str, Any]]:
    """只读枚举 Winlogon 自动登录、WDigest 与无人值守安装残留文件；不修改系统。"""
    records: list[dict[str, Any]] = []
    if winreg is not None:
        root = winreg.HKEY_LOCAL_MACHINE
        winlogon = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        auto = _query_value(root, winlogon, "AutoAdminLogon")
        password_raw = _query_value(root, winlogon, "DefaultPassword")
        username = _query_value(root, winlogon, "DefaultUserName")
        domain = _query_value(root, winlogon, "DefaultDomainName")
        records.append({
            "kind": "autologon_config",
            "auto_admin_logon": auto,
            # 只携带布尔标记，避免在记录/日志/界面中泄露口令原文
            "has_default_password": bool(str(password_raw or "").strip()),
            "default_username": str(username or ""),
            "default_domain": str(domain or ""),
            "location": f"HKLM\\{winlogon}",
        })
        wdigest = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
        use_logon = _query_value(root, wdigest, "UseLogonCredential")
        records.append({
            "kind": "wdigest_config",
            "use_logon_credential": use_logon,
            "location": f"HKLM\\{wdigest}",
        })
    if os.name == "nt":
        seen: set[str] = set()
        for path in UNATTEND_CANDIDATE_PATHS:
            key = os.path.normcase(os.path.abspath(path))
            if key in seen:
                continue
            seen.add(key)
            try:
                if not os.path.isfile(path):
                    continue
            except OSError:
                continue
            records.append({"kind": "unattend_file", "path": path, "location": path})
    return records


def audit_credential_exposure(records: list[dict[str, Any]] | None = None, *,
                              limit: int = 200, include_clean: bool = False) -> dict[str, Any]:
    """只读巡检凭据暴露面（自动登录明文口令/WDigest/无人值守残留凭据）。"""
    if records is None:
        if os.name != "nt" or winreg is None:
            return {"ok": False, "error": "仅 Windows 支持凭据暴露面巡检；离线分析请传入 records",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
        try:
            records = enumerate_credential_exposure()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                    "items": [], "total": 0, "risky_count": 0, "invalid_count": 0,
                    "clean_count": 0, "by_severity": {}}
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    analyzed: list[dict[str, Any]] = []
    skipped = 0
    for record in records or []:
        if not isinstance(record, dict):
            skipped += 1
            continue
        try:
            analyzed.append(analyze_credential_record(record))
        except Exception:  # noqa: BLE001 - 单条异常不拖垮整体巡检
            skipped += 1
    by_severity: dict[str, int] = {}
    for row in analyzed:
        by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
    findings = [row for row in analyzed if include_clean or row["severity"] != "none"]
    findings.sort(key=lambda row: (-_SEVERITY_RANK.get(row["severity"], 0), -row["score"],
                                   row["kind"], row["name"].lower()))
    return {
        "ok": True,
        "items": findings[:limit],
        "total": len(analyzed),
        "findings_count": len(findings),
        "truncated": len(findings) > limit,
        "risky_count": sum(1 for row in analyzed if row["risky"]),
        "invalid_count": sum(1 for row in analyzed if row["severity"] == "invalid"),
        "clean_count": sum(1 for row in analyzed if row["severity"] == "none"),
        "skipped_count": skipped,
        "by_severity": by_severity,
        "autologon_count": sum(1 for row in analyzed if row["kind"] == "autologon_config"),
        "wdigest_count": sum(1 for row in analyzed if row["kind"] == "wdigest_config"),
        "unattend_count": sum(1 for row in analyzed if row["kind"] == "unattend_file"),
        "note": "只读检查 Winlogon 自动登录明文口令、WDigest UseLogonCredential 明文缓存与 Panther/Sysprep "
                "无人值守安装文件残留凭据；报告与记录不回显任何口令原文；不修改注册表/文件、不执行命令、不联网；"
                "自动登录与无人值守残留需结合实际部署/设备用途确认。",
    }
