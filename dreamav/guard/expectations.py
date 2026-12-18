"""注册表加固的语义判定：不把“所有变化”都当成同等危险。

火绒这类产品的加固规则不是简单“值变了就报”，而是知道 Winlogon Shell 应该是
explorer.exe、AppInit_DLLs 应该为空、Defender 的 Disable* 应该是 0/不存在。
这里把这类**预期/禁止值**写成规则，供 core 决定严重度、是否需要回滚/弹窗。

安全变化（例如 Shell 本来就是 explorer.exe、Defender 值改成 0）会标记 ``benign``：
更新基线但不回滚、不告警，避免和安全软件互相打架。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ChangeAssessment:
    severity: str = "medium"       # info|low|medium|high|critical
    benign: bool = False
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"severity": self.severity, "benign": self.benign,
                "reasons": list(self.reasons)}


def _value(change: dict[str, Any], key: str) -> Any:
    item = change.get(key)
    if isinstance(item, tuple) and len(item) >= 2:
        return item[1]
    return item


def _text(change: dict[str, Any], key: str) -> str:
    value = _value(change, key)
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, (list, tuple)):
        return " | ".join(str(item) for item in value)
    return str(value)


def _int_value(change: dict[str, Any], key: str, default: int = -1) -> int:
    value = _value(change, key)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe(reason: str) -> ChangeAssessment:
    return ChangeAssessment(severity="info", benign=True, reasons=[reason])


def _risk(severity: str, reason: str) -> ChangeAssessment:
    return ChangeAssessment(severity=severity, benign=False, reasons=[reason])


def _is_empty(text: str) -> bool:
    return not str(text or "").strip()


def assess_registry_change(target_id: str, change: dict[str, Any]) -> ChangeAssessment:
    """target_id 是内置 RegTarget.id（如 ``winlogon``），不是 ``reg.`` 前缀。"""
    tid = str(target_id or "")
    kind = str(change.get("change") or "")
    name = str(change.get("name") or "")
    field = str(change.get("field") or "")
    if kind == "key_added":
        return _risk("high", "新增受监控注册表键")
    if kind == "key_removed":
        return _risk("high", "受监控注册表键被删除")

    # 高信号持久化位置：按目标语义判断，避免“未知子键一律 critical”导致噪声。
    if tid == "appcert":
        if kind == "value_deleted" or _is_empty(_text(change, "new")):
            return _safe("AppCertDlls 为空")
        if kind in ("value_added", "value_modified"):
            return _risk("critical", f"AppCertDlls 被设置：{_text(change, 'new')}")
    if tid == "winlogon_notify":
        if kind in ("subkey_added", "key_added"):
            return _risk("critical", f"新增 Winlogon Notify DLL：{name or '子键'}")
        if kind in ("subkey_removed", "key_removed"):
            return ChangeAssessment(severity="medium", reasons=["Winlogon Notify 项被删除"])
    if tid in ("credential_providers", "bho"):
        label = "凭据提供程序" if tid == "credential_providers" else "浏览器辅助对象"
        if kind in ("subkey_added", "key_added"):
            return _risk("high", f"新增{label}：{name or '子键'}")
        if kind in ("field_added", "field_modified", "value_added", "value_modified"):
            return _risk("high", f"{label}注册内容被修改：{name or field or '默认值'}")
        if kind in ("subkey_removed", "key_removed", "field_deleted", "value_deleted"):
            return ChangeAssessment(severity="low", reasons=[f"{label}项被删除"])
    if tid in ("print_monitors", "time_providers"):
        label = "打印监视器" if tid == "print_monitors" else "时间提供程序"
        if kind in ("subkey_added", "key_added"):
            return _risk("high", f"新增{label}配置：{name or '子键'}")
        if kind in ("field_added", "field_modified"):
            new_text = _text(change, "new")
            try:
                from .context import is_user_writable

                if is_user_writable(new_text.split("|")[-1].strip()):
                    return _risk("critical", f"{label}指向用户可写路径：{new_text}")
            except Exception:
                pass
            return _risk("high", f"{label}字段 {field or name} 被修改：{new_text}")
        if kind in ("field_deleted", "subkey_removed"):
            return ChangeAssessment(severity="low", reasons=[f"{label}配置被删除"])
    if tid == "shell_service":
        if kind == "value_deleted" or _is_empty(_text(change, "new")):
            return _safe("ShellServiceObjectDelayLoad 项被删除")
        if kind in ("value_added", "value_modified"):
            return _risk("high", f"ShellServiceObjectDelayLoad 被修改：{name} → {_text(change, 'new')}")
    if tid == "netsh_helpers":
        if kind == "value_deleted":
            return ChangeAssessment(severity="low", reasons=["Netsh 帮助程序被删除"])
        if kind in ("value_added", "value_modified"):
            return _risk("critical", f"Netsh 帮助程序 DLL 被注册：{name} → {_text(change, 'new')}")

    if kind == "subkey_added":
        return _risk("high", "新增受监控子键")
    if kind == "subkey_removed":
        return _risk("medium", "受监控子键被删除")
    if kind in ("field_added", "field_modified", "field_deleted"):
        # 服务/IFEO 等字段变化
        if tid == "ifeo" and field == "Debugger":
            if kind == "field_deleted" or _is_empty(_text(change, "new")):
                return _safe("IFEO Debugger 为空")
            return _risk("critical", "IFEO Debugger 被设置（映像劫持）")
        if tid == "ifeo" and field in ("GlobalFlag", "VerifierDlls"):
            return _risk("high", f"IFEO {field} 被修改")
        return _risk("high", f"{tid} 子键字段 {field} 被修改")

    new = _text(change, "new")
    old = _text(change, "old")
    deleted = kind == "value_deleted"
    if not name:
        return _risk("medium", "未知值变化")

    system_root = os.path.expandvars(os.environ.get("SystemRoot") or r"C:\Windows").lower()

    def _system_exe(text: str, name: str) -> bool:
        first = str(text or "").replace("/", "\\").strip().strip('"').split(",")[0].split(" ")[0]
        first = os.path.expandvars(first).strip().lower()
        if os.path.basename(first) != name:
            return False
        # 裸文件名（如 explorer.exe）或 SystemRoot 下的完整路径才算系统文件；
        # C:\Temp\explorer.exe 明显不是。
        return "\\" not in first or first.startswith(system_root + "\\")

    if tid == "winlogon":
        if name.lower() == "shell":
            if _system_exe(new, "explorer.exe"):
                return _safe("Winlogon Shell = explorer.exe")
            return _risk("critical", f"Winlogon Shell 被改为 {new or '空'}")
        if name.lower() == "userinit":
            if _system_exe(new, "userinit.exe"):
                return _safe("Winlogon Userinit = userinit.exe")
            return _risk("critical", f"Winlogon Userinit 被改为 {new or '空'}")
        if name.lower() == "ginadll":
            if deleted or _is_empty(new):
                return _safe("Winlogon GinaDLL 为空")
            return _risk("critical", f"Winlogon GinaDLL 被设置：{new}")
        if name.lower() in ("taskman", "appsetup"):
            if deleted or _is_empty(new):
                return _safe(f"Winlogon {name} 为空")
            return _risk("high", f"Winlogon {name} 被设置")
        return _risk("high", f"Winlogon {name} 被修改")

    if tid == "uac":
        low = name.lower()
        if low == "enablelua":
            if not deleted and _int_value(change, "new", 0) == 1:
                return _safe("UAC EnableLUA = 1")
            return _risk("critical", f"UAC EnableLUA 被关闭/删除：{new or '空'}")
        if low == "consentpromptbehavioradmin":
            value = _int_value(change, "new", -1)
            if value == 0:
                return _risk("critical", "管理员提权不提示（ConsentPromptBehaviorAdmin=0）")
            if value in (1, 2, 5):
                return _safe(f"ConsentPromptBehaviorAdmin = {value}")
            return ChangeAssessment(severity="medium",
                                    reasons=[f"ConsentPromptBehaviorAdmin 改为 {value}"])
        if low == "promptonsecuredesktop":
            if _int_value(change, "new", 1) == 1 and not deleted:
                return _safe("UAC 安全桌面提示保持启用")
            return ChangeAssessment(severity="medium", reasons=["UAC 安全桌面提示被关闭"])
        if low == "filteradministratortoken":
            if _int_value(change, "new", 1) == 1 and not deleted:
                return _safe("FilterAdministratorToken = 1")
            return _risk("high", "内置管理员令牌过滤被关闭")
        if low == "localaccounttokenfilterpolicy":
            if _int_value(change, "new", 1) == 1 and not deleted:
                return _risk("high", "LocalAccountTokenFilterPolicy=1（远程 UAC 绕过风险）")
            return _safe("LocalAccountTokenFilterPolicy 关闭/为 0")
        return _risk("high", f"UAC 策略 {name} 被修改：{new or '空'}")

    if tid in ("appinit", "appinit.wow"):
        if name.lower() == "appinit_dlls":
            if deleted or _is_empty(new):
                return _safe("AppInit_DLLs 为空")
            return _risk("critical", f"AppInit_DLLs 被设置：{new}")
        if name.lower() == "loadappinit_dlls":
            if deleted or _int_value(change, "new", 0) == 0:
                return _safe("LoadAppInit_DLLs = 0")
            return _risk("critical", "LoadAppInit_DLLs 被启用")
        return _risk("high", f"{name} 被修改")

    if tid == "lsa":
        if kind == "value_added" or (not deleted and new != old):
            return _risk("critical", f"LSA 安全包被修改：{name}")
        return _risk("high", f"LSA 安全包被删除：{name}")

    if tid == "known_dlls":
        if deleted:
            return _risk("medium", f"KnownDLLs 映射被删除：{name}")
        return _risk("high", f"KnownDLLs 映射被修改：{name}")

    if tid == "session_manager":
        if name.lower() == "bootexecute":
            if " ".join(new.lower().split()) == "autocheck autochk *":
                return _safe("BootExecute 是系统自动检查")
            return _risk("critical", f"BootExecute 被修改：{new}")
        if name.lower() in ("setupexecute", "s0initialcommand"):
            if deleted or _is_empty(new):
                return _safe(f"Session Manager {name} 为空")
            return _risk("critical", f"Session Manager {name} 被设置")
        return _risk("high", f"Session Manager {name} 被修改")

    if tid == "defender_policy":
        if name.lower().startswith("disable"):
            if deleted or _int_value(change, "new", 0) == 0:
                return _safe(f"Defender {name} = 0/不存在")
            return _risk("critical", f"Defender {name} 被设为 {new}（尝试关闭防护）")
        return _risk("high", f"Defender 策略 {name} 被修改")

    if tid == "defender_exclusions":
        if deleted:
            return _safe("Defender 排除项被删除")
        # 排除项路径直接看值本身
        try:
            from .context import is_user_writable

            if is_user_writable(new):
                return _risk("critical", f"Defender 排除项指向用户可写目录：{new}")
        except Exception:
            pass
        return _risk("high", f"新增 Defender 排除项：{new}")

    if tid == "firewall":
        if name.lower() == "enablefirewall":
            if not deleted and _int_value(change, "new", 1) == 1:
                return _safe("防火墙保持启用")
            return _risk("critical", f"防火墙 EnableFirewall 被改为 {new or '空'}")
        if name.lower() == "disablenotifications":
            return _risk("medium", "防火墙通知被修改")
        return _risk("high", f"防火墙策略 {name} 被修改")

    if tid in ("ie_main",):
        if deleted:
            return _risk("medium", f"IE {name} 被删除")
        return _risk("medium", f"IE {name} 被改为 {new}")

    if tid == "internet_settings":
        low = new.lower()
        if name.lower() == "proxyenable":
            if deleted or _int_value(change, "new", 0) == 0:
                return _safe("系统代理关闭")
            return ChangeAssessment(severity="medium", reasons=["系统代理被启用"])
        if name.lower() == "proxyserver":
            if "127.0.0.1" in low or "localhost" in low:
                return ChangeAssessment(severity="low", reasons=["代理指向本机"])
            return _risk("high", f"系统代理被改为 {new}")
        if name.lower() == "autoconfigurl":
            if deleted or _is_empty(new):
                return _safe("PAC 自动配置为空")
            return _risk("high", f"PAC 自动配置被改为 {new}")
        return ChangeAssessment(severity="medium", reasons=[f"代理设置 {name} 被修改"])

    if tid in ("edge_policy", "chrome_policy"):
        return ChangeAssessment(severity="medium", reasons=[f"浏览器策略 {name} 被修改"])

    return ChangeAssessment(severity="medium", reasons=[f"受监控值 {name} 被修改"])
