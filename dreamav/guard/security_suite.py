"""DreamAV 安全中心聚合入口：保险库、文件解除占用、文件粉碎、场景免打扰、通知、
网址分类、隐私权限、邮件附件防护与右键菜单。

每个子模块均可独立使用；本层只做懒加载聚合与统一的 status，方便 Web API 与
桌面端复用。
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..scan import (
    app_control_audit,
    attack_surface_audit,
    autorun_policy_audit,
    cert_health,
    clock_sync_audit,
    connection_audit,
    crash_doctor,
    credential_security_audit,
    defender_audit,
    disk_health,
    eventlog_audit,
    exploit_mitigation_audit,
    firewall_guard,
    firewall_profile_audit,
    ifeo_security_audit,
    installer_update_audit,
    junk_cleaner,
    local_account_audit,
    name_resolution_audit,
    netlogon_ldap_audit,
    network_discovery_audit,
    office_macro_audit,
    path_env_audit,
    platform_security_audit,
    port_exposure,
    powershell_policy_audit,
    print_security_audit,
    proxy_security_audit,
    rdp_security_audit,
    recovery_readiness_audit,
    remote_access_audit,
    script_host_audit,
    smartscreen_audit,
    smb_protocol_audit,
    system_repair,
    tls_security_audit,
    uac_security_audit,
    uninstall_leftover,
    usb_storage_audit,
    wifi_security_audit,
    windows_update,
    winlogon_integrity_audit,
)
from .experience import ExperienceCenter
from .popup_guard import PopupGuard
from .shredder import FileShredder
from .unlocker import FileUnlockService
from .vault import RansomVault, VaultError


class SecuritySuite:
    def __init__(self, root: str | os.PathLike[str], *,
                 clock: Callable[[], float] | None = None,
                 scanner: Callable[[bytes, str], Any] | None = None,
                 unlocker_state_path: str | os.PathLike[str] | None = None,
                 r0_shred_client: Any | None = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.vault = RansomVault(self.root / "ransom_vault", clock=clock)
        self.unlocker = FileUnlockService(clock=clock, state_path=unlocker_state_path)
        self.shredder = FileShredder(self.root / "file_shred", clock=clock,
                                     r0_client=r0_shred_client)
        self.experience = ExperienceCenter(self.root / "experience.json", clock=clock)
        self.popup_guard = PopupGuard(self.root / "popup_guard.json")
        self.popup_guard.set_notification_sink(self._on_popup_event)
        self._scanner = scanner
        self._tick_lock = threading.Lock()
        self._last_tick = 0.0

    def set_scanner(self, scanner: Callable[[bytes, str], Any] | None) -> None:
        self._scanner = scanner

    def _scan_attachment(self, data: bytes, name: str) -> Any:
        if self._scanner is None:
            return None
        return self._scanner(data, name)

    # ------------------------------------------------------------ 聚合状态
    def status(self, *, run_due_backup: bool = False) -> dict[str, Any]:
        backup_result = None
        if run_due_backup:
            backup_result = self._run_due_backup()
        vault = self.vault.status()
        exp = self.experience
        scenario = exp.scenario_status()
        notif = exp.notifications(limit=20)
        mail = exp.mail_status()
        return {
            "ok": True,
            "vault": vault,
            "url_guard_whitelist": exp.url_whitelist(),
            "unlocker": {"temp_rules": self.unlocker.temp_rules()},
            "scenario": scenario,
            "notifications": {
                "visible": notif["visible"], "suppressed": notif["suppressed"],
                "total": notif["total"], "items": notif["items"][:10],
                "stats": notif["stats"],
            },
            "privacy": {k: v for k, v in exp.privacy_status().items() if k != "recent_events"},
            "mail": {"clients": mail["clients"], "stats": mail["stats"],
                     "quarantine_enabled": mail.get("quarantine_enabled", True),
                     "quarantine": {k: v for k, v in exp.mail_quarantine_status(limit=20).items()
                                    if k != "entries"}},
            "backup_result": backup_result,
            "checklist": [
                {"id": "vault", "label": "防勒索保险库", "ready": bool(vault.get("initialized"))},
                {"id": "scenario", "label": "场景免打扰", "ready": True},
                {"id": "url_classify", "label": "恶意网址分类与白名单", "ready": True},
                {"id": "privacy", "label": "隐私设备权限", "ready": True},
                {"id": "mail", "label": "邮件附件防护", "ready": True},
                {"id": "rightclick", "label": "右键菜单管理", "ready": os.name == "nt"},
                {"id": "unlocker", "label": "文件解除占用", "ready": os.name == "nt"},
                {"id": "file_shred", "label": "安全文件粉碎", "ready": True,
                 "r0": self.shredder.r0_status()},
                {"id": "popup_guard", "label": "弹窗窗口管控", "ready": True,
                 "rules": self.popup_guard.status()["enabled_rule_count"]},
                {"id": "system_repair", "label": "系统修复与补丁巡检", "ready": True},
                {"id": "uninstall_leftover", "label": "软件卸载残留清理", "ready": True},
                {"id": "port_exposure", "label": "本机监听端口与暴露面体检", "ready": os.name == "nt"},
                {"id": "crash_doctor", "label": "蓝屏与崩溃诊断", "ready": os.name == "nt"},
                {"id": "junk_cleaner", "label": "垃圾与临时文件清理", "ready": True},
                {"id": "path_env", "label": "PATH 环境变量安全体检", "ready": os.name == "nt"},
                {"id": "cert_health", "label": "系统证书信任库体检", "ready": os.name == "nt"},
                {"id": "disk_health", "label": "磁盘健康与空间体检", "ready": os.name == "nt"},
                {"id": "firewall_audit", "label": "防火墙入站规则与端口转发体检", "ready": os.name == "nt"},
                {"id": "clock_sync", "label": "系统时钟与时间同步体检", "ready": os.name == "nt"},
                {"id": "platform_security", "label": "固件与启动安全体检", "ready": os.name == "nt"},
                {"id": "usb_storage", "label": "USB 存储设备与写保护策略体检", "ready": os.name == "nt"},
                {"id": "local_account", "label": "本地账户与管理员组体检", "ready": os.name == "nt"},
                {"id": "connection_audit", "label": "活动网络连接与进程外联体检", "ready": os.name == "nt"},
                {"id": "eventlog_audit", "label": "系统日志服务与审计可见性体检", "ready": os.name == "nt"},
                {"id": "tls_security", "label": "TLS 与 .NET 强加密配置体检", "ready": os.name == "nt"},
                {"id": "print_security", "label": "打印服务与 Point-and-Print 策略体检", "ready": os.name == "nt"},
                {"id": "recovery_readiness", "label": "系统还原与卷影副本恢复能力体检", "ready": os.name == "nt"},
                {"id": "wifi_security", "label": "Wi-Fi 与 WLAN 配置安全体检", "ready": os.name == "nt"},
                {"id": "installer_update", "label": "Windows Installer 提权与更新源策略体检", "ready": os.name == "nt"},
                {"id": "exploit_mitigation", "label": "系统漏洞利用缓解配置体检", "ready": os.name == "nt"},
                {"id": "defender_audit", "label": "Microsoft Defender 防护配置与排除项体检", "ready": os.name == "nt"},
                {"id": "rdp_security", "label": "远程桌面（RDP）安全配置体检", "ready": os.name == "nt"},
                {"id": "office_macro", "label": "Microsoft Office 宏安全与受信任位置体检", "ready": os.name == "nt"},
                {"id": "credential_security", "label": "Windows 凭据保护与登录凭据配置体检", "ready": os.name == "nt"},
                {"id": "app_control", "label": "AppLocker / WDAC 与漏洞驱动阻止列表体检", "ready": os.name == "nt"},
                {"id": "uac_security", "label": "UAC 与管理员令牌策略体检", "ready": os.name == "nt"},
                {"id": "smb_protocol", "label": "SMB 协议、签名与空会话安全体检", "ready": os.name == "nt"},
                {"id": "firewall_profile", "label": "Windows 防火墙配置文件开关体检", "ready": os.name == "nt"},
                {"id": "remote_access", "label": "WinRM / RemoteRegistry / Telnet / OpenSSH 远程访问体检", "ready": os.name == "nt"},
                {"id": "netlogon_ldap", "label": "Netlogon 安全通道与域控 LDAP 签名/通道绑定体检", "ready": os.name == "nt"},
                {"id": "powershell_policy", "label": "PowerShell 日志策略与执行策略体检", "ready": os.name == "nt"},
                {"id": "attack_surface", "label": "Defender 受控文件夹访问 / 网络保护 / ASR 体检", "ready": os.name == "nt"},
                {"id": "winlogon_integrity", "label": "Winlogon 登录链完整性体检", "ready": os.name == "nt"},
                {"id": "smartscreen", "label": "SmartScreen 与 Web 内容信誉防护体检", "ready": os.name == "nt"},
                {"id": "name_resolution", "label": "LLMNR / NetBIOS / mDNS 名称解析体检", "ready": os.name == "nt"},
                {"id": "network_discovery", "label": "网络发现与 WebDAV 客户端服务体检", "ready": os.name == "nt"},
                {"id": "ifeo_security", "label": "IFEO 与 SilentProcessExit 劫持配置体检", "ready": os.name == "nt"},
                {"id": "proxy_security", "label": "WinINET 代理与 PAC 自动配置体检", "ready": os.name == "nt"},
                {"id": "script_host", "label": "Windows 脚本宿主与脚本文件关联体检", "ready": os.name == "nt"},
                {"id": "autorun_policy", "label": "自动播放与自动运行策略体检", "ready": os.name == "nt"},
            ],
        }

    def _run_due_backup(self) -> dict[str, Any] | None:
        now = time.time()
        with self._tick_lock:
            if now - self._last_tick < 5.0:
                return None
            self._last_tick = now
            try:
                if self.vault.due_for_backup() and not self.vault.status().get("locked"):
                    return self.vault.backup_now()
            except VaultError as exc:
                return {"ok": False, "error": str(exc)}
        return None

    # ------------------------------------------------------------ 保险库快捷方法
    def vault_initialize(self, password: str, quota_mb: int | None = None) -> dict[str, Any]:
        return self.vault.initialize(password, quota_mb=quota_mb)

    def vault_unlock(self, password: str, ttl_s: float | None = None) -> dict[str, Any]:
        return self.vault.unlock(password, ttl_s=ttl_s)

    def vault_lock(self) -> dict[str, Any]:
        return self.vault.lock()

    def vault_add(self, paths: Any, *, move: bool = False, tags: Any = None) -> dict[str, Any]:
        return self.vault.add_files(paths, move=move, tags=tags)

    def vault_extract(self, entry_id: str, dest_dir: str, *, overwrite: bool = False) -> dict[str, Any]:
        return self.vault.extract(entry_id, dest_dir, overwrite=overwrite)

    def vault_delete(self, entry_id: str) -> dict[str, Any]:
        return self.vault.delete(entry_id)

    def vault_configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        return self.vault.configure(patch)

    def vault_backup_now(self) -> dict[str, Any]:
        return self.vault.backup_now()

    def vault_change_password(self, old_password: str, new_password: str) -> dict[str, Any]:
        return self.vault.change_password(old_password, new_password)

    def vault_mount(self) -> dict[str, Any]:
        return self.vault.mount()

    def vault_unmount(self) -> dict[str, Any]:
        return self.vault.unmount()

    # ------------------------------------------------------------ 邮件附件
    def mail_scan(self, path: str, *, scanner: Callable[..., Any] | None = None) -> dict[str, Any]:
        return self.experience.scan_mail_file(path, scanner=scanner or self._scan_attachment)

    def mail_scan_bytes(self, data: bytes, name: str = "attachment.bin") -> dict[str, Any]:
        """直接对附件字节做风险裁决（供下载保护/实时扫描复用）。"""
        verdict = self.experience._attachment_verdict(str(name or "attachment.bin"),
                                                      bytes(data), self._scan_attachment)
        return {"ok": True, "name": str(name or "attachment.bin"),
                "size": len(data or b""), **verdict}

    def mail_quarantine_status(self, limit: int | None = 100) -> dict[str, Any]:
        return self.experience.mail_quarantine_status(limit=limit)

    def mail_quarantine_configure(self, patch: dict[str, Any]) -> dict[str, Any]:
        return self.experience.configure_mail_quarantine(patch)

    def mail_quarantine_restore(self, entry_id: str, dest_dir: str) -> dict[str, Any]:
        return self.experience.mail_quarantine_restore(entry_id, dest_dir)

    def mail_quarantine_delete(self, entry_id: str) -> dict[str, Any]:
        return self.experience.mail_quarantine_delete(entry_id)

    def mail_quarantine_clear(self) -> dict[str, Any]:
        return self.experience.mail_quarantine_clear()

    # ------------------------------------------------------------ 文件解除占用
    def unlocker_scan(self, path: str) -> dict[str, Any]:
        return self.unlocker.scan(path)

    def unlocker_terminate(self, path: str, pid: int) -> dict[str, Any]:
        return self.unlocker.terminate(path, pid)

    def unlocker_temp_rules(self) -> list[dict[str, Any]]:
        return self.unlocker.temp_rules()

    # ------------------------------------------------------------ 文件粉碎
    def file_shred_plan(self, path: str, *, recursive: bool = False,
                        passes: Any = 3) -> dict[str, Any]:
        return self.shredder.plan(str(path or ""), recursive=bool(recursive), passes=passes)

    def file_shred_execute(self, path: str, *, confirm: bool = False,
                           recursive: bool = False, passes: Any = 3) -> dict[str, Any]:
        return self.shredder.shred(str(path or ""), confirm=confirm is True,
                                   recursive=bool(recursive), passes=passes)

    def file_shred_history(self, limit: int = 50) -> dict[str, Any]:
        try:
            limit_n = max(1, min(500, int(limit)))
        except (TypeError, ValueError):
            limit_n = 50
        rows = self.shredder.history(limit=limit_n)
        return {"ok": True, "items": rows, "total": len(rows)}

    def file_shred_r0_status(self) -> dict[str, Any]:
        return self.shredder.r0_status()

    # ------------------------------------------------------------ 弹窗窗口管控
    def popup_status(self) -> dict[str, Any]:
        return self.popup_guard.status()

    def popup_scan(self) -> dict[str, Any]:
        return self.popup_guard.scan()

    def popup_add_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        return self.popup_guard.add_rule(rule if isinstance(rule, dict) else {})

    def popup_remove_rule(self, rule_id: str) -> dict[str, Any]:
        return self.popup_guard.remove_rule(str(rule_id or ""))

    def popup_toggle_rule(self, rule_id: str, enabled: bool) -> dict[str, Any]:
        return self.popup_guard.toggle_rule(str(rule_id or ""), bool(enabled))

    def popup_clear_rules(self) -> dict[str, Any]:
        return self.popup_guard.clear_rules()

    def popup_apply(self, *, confirm: bool = False) -> dict[str, Any]:
        res = self.popup_guard.apply_once(confirm=confirm is True)
        if isinstance(res, dict):
            res["notification_center"] = {
                "category": "popup_guard",
                "delivered": int(res.get("notification_count") or 0),
            }
        return res

    def _on_popup_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """弹窗管控事件写入现有通知中心（遵循静音应用/静默分类/免打扰/桌面通知）。"""
        if not isinstance(event, dict):
            return {"ok": False, "error": "无效的弹窗事件"}
        return self.experience.push_notification(
            str(event.get("title") or "弹窗已隐藏"),
            str(event.get("body") or ""),
            severity=str(event.get("severity") or "info"),
            app=str(event.get("app") or ""),
            category="popup_guard",
            group_key=str(event.get("group_key") or ""),
        )

    # ------------------------------------------------------------ 系统修复与补丁巡检
    def system_repair_report(self, *, include_integrity: bool = True) -> dict[str, Any]:
        return system_repair.system_health_report(include_integrity=include_integrity is not False)

    def system_repair_execute(self, action: str, *, confirm: bool = False) -> dict[str, Any]:
        return system_repair.repair_system(str(action or ""), confirm=confirm is True)

    def system_update_scan(self) -> dict[str, Any]:
        """匹配当前系统版本并查询 Windows Update 官方更新（只读，不下载）。"""
        return windows_update.scan_official_updates()

    def system_update_install(self, update_ids: Any = None, *, confirm: bool = False) -> dict[str, Any]:
        return windows_update.install_official_updates(update_ids, confirm=confirm is True)

    # ------------------------------------------------------------ 软件卸载残留清理
    def uninstall_leftover_scan(self) -> dict[str, Any]:
        return uninstall_leftover.scan_uninstall_leftovers()

    def uninstall_leftover_clean(self, keys: Any = None, *, confirm: bool = False) -> dict[str, Any]:
        return uninstall_leftover.clean_uninstall_leftovers(
            keys, confirm=confirm is True, backup_dir=self.root / "uninstall_leftover")

    # ------------------------------------------------------------ 监听端口暴露面体检
    def port_exposure_scan(self) -> dict[str, Any]:
        return port_exposure.scan_port_exposure()

    # ------------------------------------------------------------ 蓝屏与崩溃诊断
    def crash_doctor_scan(self, *, days: int = 30, limit: int = 200) -> dict[str, Any]:
        return crash_doctor.scan_crash_diagnostics(days=days, limit=limit)

    # ------------------------------------------------------------ 垃圾与临时文件清理
    def junk_cleaner_scan(self) -> dict[str, Any]:
        return junk_cleaner.scan_junk()

    def junk_cleaner_clean(self, paths: Any = None, *, confirm: bool = False) -> dict[str, Any]:
        return junk_cleaner.clean_junk(
            paths, confirm=confirm is True, backup_dir=self.root / "junk_cleaner")

    # ------------------------------------------------------------ PATH 环境变量安全体检
    def path_env_scan(self) -> dict[str, Any]:
        return path_env_audit.audit_path_environment()

    # ------------------------------------------------------------ 系统证书信任库体检
    def cert_health_scan(self) -> dict[str, Any]:
        return cert_health.scan_cert_health()

    # ------------------------------------------------------------ 磁盘健康与空间体检
    def disk_health_scan(self) -> dict[str, Any]:
        return disk_health.scan_disk_health()

    # ------------------------------------------------------------ 防火墙入站规则与端口转发体检
    def firewall_audit(self, *, include_clean: bool = False) -> dict[str, Any]:
        return firewall_guard.audit_firewall_settings(include_clean=include_clean is True)

    # ------------------------------------------------------------ 系统时钟与时间同步体检
    def clock_sync_scan(self) -> dict[str, Any]:
        return clock_sync_audit.scan_clock_sync()

    # ------------------------------------------------------------ 固件与启动安全体检
    def platform_security_scan(self) -> dict[str, Any]:
        return platform_security_audit.scan_platform_security()

    # ------------------------------------------------------------ USB 存储设备与写保护策略体检
    def usb_storage_scan(self) -> dict[str, Any]:
        return usb_storage_audit.scan_usb_storage()

    # ------------------------------------------------------------ 本地账户与管理员组体检
    def local_account_scan(self) -> dict[str, Any]:
        return local_account_audit.scan_local_accounts()

    # ------------------------------------------------------------ 活动网络连接与进程外联体检
    def connection_scan(self) -> dict[str, Any]:
        return connection_audit.scan_connections()

    # ------------------------------------------------------------ 系统日志服务与审计可见性体检
    def eventlog_scan(self) -> dict[str, Any]:
        return eventlog_audit.scan_eventlog_audit()

    # ------------------------------------------------------------ TLS 与 .NET 强加密配置体检
    def tls_security_scan(self) -> dict[str, Any]:
        return tls_security_audit.scan_tls_security()

    # ------------------------------------------------------------ 打印服务与 Point-and-Print 策略体检
    def print_security_scan(self) -> dict[str, Any]:
        return print_security_audit.scan_print_security()

    # ------------------------------------------------------------ 系统还原与卷影副本恢复能力体检
    def recovery_readiness_scan(self) -> dict[str, Any]:
        return recovery_readiness_audit.scan_recovery_readiness()

    # ------------------------------------------------------------ Wi-Fi 与 WLAN 配置安全体检
    def wifi_security_scan(self) -> dict[str, Any]:
        return wifi_security_audit.scan_wifi_security()

    # ------------------------------------------------------------ Windows Installer 提权与更新源策略体检
    def installer_update_scan(self) -> dict[str, Any]:
        return installer_update_audit.scan_installer_update()

    # ------------------------------------------------------------ 系统漏洞利用缓解配置体检
    def exploit_mitigation_scan(self) -> dict[str, Any]:
        return exploit_mitigation_audit.scan_exploit_mitigations()

    # ------------------------------------------------------------ Microsoft Defender 防护配置与排除项体检
    def defender_audit_scan(self) -> dict[str, Any]:
        return defender_audit.scan_defender_audit()

    # ------------------------------------------------------------ 远程桌面（RDP）安全配置体检
    def rdp_security_scan(self) -> dict[str, Any]:
        return rdp_security_audit.scan_rdp_security()

    # ------------------------------------------------------------ Microsoft Office 宏安全与受信任位置体检
    def office_macro_scan(self) -> dict[str, Any]:
        return office_macro_audit.scan_office_macro_audit()

    # ------------------------------------------------------------ Windows 凭据保护配置体检
    def credential_security_scan(self) -> dict[str, Any]:
        return credential_security_audit.scan_credential_security()

    # ------------------------------------------------------------ 应用程序控制与漏洞驱动阻止列表体检
    def app_control_scan(self) -> dict[str, Any]:
        return app_control_audit.scan_app_control()

    # ------------------------------------------------------------ UAC 与管理员令牌策略体检
    def uac_security_scan(self) -> dict[str, Any]:
        return uac_security_audit.scan_uac_security()

    # ------------------------------------------------------------ SMB 协议、签名与空会话安全体检
    def smb_protocol_scan(self) -> dict[str, Any]:
        return smb_protocol_audit.scan_smb_protocol()

    # ------------------------------------------------------------ Windows 防火墙配置文件开关体检
    def firewall_profile_scan(self) -> dict[str, Any]:
        return firewall_profile_audit.scan_firewall_profile()

    # ------------------------------------------------------------ 远程访问服务与 WinRM 安全配置体检
    def remote_access_scan(self) -> dict[str, Any]:
        return remote_access_audit.scan_remote_access()

    # ------------------------------------------------------------ Netlogon 安全通道与域控 LDAP 体检
    def netlogon_ldap_scan(self) -> dict[str, Any]:
        return netlogon_ldap_audit.scan_netlogon_ldap()

    # ------------------------------------------------------------ PowerShell 日志与执行策略体检
    def powershell_policy_scan(self) -> dict[str, Any]:
        return powershell_policy_audit.scan_powershell_policy()

    # ------------------------------------------------------------ Defender 攻击面缩减体检
    def attack_surface_scan(self) -> dict[str, Any]:
        return attack_surface_audit.scan_attack_surface()

    # ------------------------------------------------------------ Winlogon 登录链完整性体检
    def winlogon_integrity_scan(self) -> dict[str, Any]:
        return winlogon_integrity_audit.scan_winlogon_integrity()

    # ------------------------------------------------------------ SmartScreen 信誉防护体检
    def smartscreen_scan(self) -> dict[str, Any]:
        return smartscreen_audit.scan_smartscreen()

    # ------------------------------------------------------------ 名称解析安全体检
    def name_resolution_scan(self) -> dict[str, Any]:
        return name_resolution_audit.scan_name_resolution()

    # ------------------------------------------------------------ 网络发现服务暴露面体检
    def network_discovery_scan(self) -> dict[str, Any]:
        return network_discovery_audit.scan_network_discovery()

    # ------------------------------------------------------------ IFEO 与 SilentProcessExit 劫持配置体检
    def ifeo_security_scan(self) -> dict[str, Any]:
        return ifeo_security_audit.scan_ifeo_security()

    # ------------------------------------------------------------ WinINET 代理与 PAC 自动配置体检
    def proxy_security_scan(self) -> dict[str, Any]:
        return proxy_security_audit.scan_proxy_security()

    # ------------------------------------------------------------ Windows 脚本宿主与脚本文件关联体检
    def script_host_scan(self) -> dict[str, Any]:
        return script_host_audit.scan_script_host()

    # ------------------------------------------------------------ 自动播放与自动运行策略体检
    def autorun_policy_scan(self) -> dict[str, Any]:
        return autorun_policy_audit.scan_autorun_policy()

    # ------------------------------------------------------------ 入口分派（供 API 使用）
    def dispatch_vault(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        p = payload if isinstance(payload, dict) else {}
        act = str(action or "").strip().lower()
        try:
            if act == "status":
                return self.vault.status()
            if act == "initialize":
                return self.vault_initialize(str(p.get("password") or ""),
                                             p.get("quota_mb") if "quota_mb" in p else None)
            if act == "unlock":
                return self.vault_unlock(str(p.get("password") or ""), p.get("ttl_s"))
            if act == "lock":
                return self.vault_lock()
            if act == "mount":
                return self.vault_mount()
            if act == "unmount":
                return self.vault_unmount()
            if act == "add":
                return self.vault_add(p.get("paths") or [], move=bool(p.get("move")),
                                      tags=p.get("tags"))
            if act == "extract":
                return self.vault_extract(str(p.get("entry_id") or ""),
                                          str(p.get("dest_dir") or ""),
                                          overwrite=bool(p.get("overwrite")))
            if act == "delete":
                return self.vault_delete(str(p.get("entry_id") or ""))
            if act == "configure":
                return self.vault_configure(p)
            if act == "backup_now":
                return self.vault_backup_now()
            if act == "change_password":
                return self.vault_change_password(str(p.get("old_password") or ""),
                                                  str(p.get("new_password") or ""))
            return {"ok": False, "error": f"未知保险库操作: {action}"}
        except VaultError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"保险库操作异常: {type(exc).__name__}: {exc}"}