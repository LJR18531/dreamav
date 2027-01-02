"""WebView2 宿主用的本地 API 服务。

为什么不用 pywebview 内嵌：
pywebview 6.x + pythonnet 3.x 在 Windows 上有一个已知问题——桥接层序列化
``window.native`` 时会无限递归（报 ``maximum recursion depth exceeded``），
窗口根本起不来。与其赌版本，不如把界面交给真正的 WebView2 宿主：

    Python 本地 HTTP 服务（本文件）  ←→  C# WebView2 窗口（csharp/src/DreamAV.WebHost）

好处：界面与 Python 进程解耦，WebView2 是原生控件；同样的页面用浏览器打开也能用。

接口约定：``POST /api/<方法名>``，请求体 ``{"args": [...]}``，返回方法结果 JSON。
"""

from __future__ import annotations

import gzip
import hmac
import html as html_module
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from ..logging_setup import get_logger
from .api import WebApi
from .sensitive_confirm import InteractiveConfirmer, confirmation_required

log = get_logger("webserver")

WEBUI_DIR = Path(__file__).resolve().parent / "webui"
_MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".wasm": "application/wasm",
    ".lvd": "application/octet-stream",
    ".zg2u": "application/octet-stream",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
}

_R0_WRITES = {"r0_file_start", "r0_file_set_gate", "r0_file_set_protected_root", "r0_file_stop",
              "wfp_block", "wfp_unblock", "wfp_clear", "r0_protect_self",
              "r0_protect_system_processes", "r0_self_protection_set",
              "r0_set_boot_guard", "r0_clear_boot_guard", "r0_boot_guard_events",
              "r0_clear_boot_guard_events"}
_R0_READS = {"r0_file_status", "r0_file_events", "wfp_status",
             "r0_system_protection_status", "r0_self_protection_status",
             "r0_boot_guard_status"}
_GUARD_WRITES = {"guard_start", "guard_stop", "guard_memory_configure",
                 "api_defense_configure",
                 "guard_containment_rollback", "guard_policy_snapshot_rollback",
                 "guard_driver_passport_check",
                 "guard_rule_studio_add", "guard_rule_studio_update", "guard_rule_studio_delete",
                 "guard_rule_studio_toggle", "guard_rule_studio_import",
                 "guard_rule_studio_remember_choice", "guard_rule_studio_remember_trust",
                 "guard_rule_studio_remove_trust", "guard_rule_studio_clear_decisions",
                 "guard_rule_studio_rollback", "guard_rule_studio_install_pack",
                 "guard_rule_studio_set_tests",
                 "guard_ai_configure", "guard_ai_test", "guard_ai_chat",
                 "guard_ai_apply_plan", "guard_ai_reject_plan", "guard_ai_clear_history",
                 "request_exit",
                 "guard_clear_events", "guard_decide",
                 "guard_forget_prompt_decision", "guard_clear_prompt_decisions",
                 "onboarding_apply", "onboarding_decline",
                 "amsi_start", "amsi_stop",
                 "guard_decoys_enable", "guard_decoys_disable", "guard_decoys_repair",
                 "guard_rule_add", "guard_rule_remove", "guard_rule_toggle", "guard_rule_reload",
                 "guard_protected_add", "guard_protected_remove", "backend_set",
                 "wesp_start", "wesp_stop", "wesp_set_file_events", "wesp_set_scan_strength"}
_ACCESS_WRITES = {"access_configure", "access_verify_password", "access_revoke_tokens"}
_NETWORK_WRITES = {"network_control_apply", "network_control_disable",
                   "network_control_restore"}
_TRACE_WRITES = {"threat_trace_demo_start", "threat_trace_act",
                 "threat_trace_ignore", "threat_trace_prefs",
                 "threat_trace_case", "threat_trace_batch"}
_FILE_ACCESS_WRITES = {
    "file_protect_enable", "file_protect_disable", "file_protect_add",
    "file_protect_remove", "file_protect_grant", "file_protect_revoke",
    "file_protect_reapply", "file_protect_pick_file", "file_protect_pick_folder",
    "file_protect_pick_program",
}
_FILE_ACCESS_READS = {"file_protect_status", "file_protect_events"}
_OPS_WRITES = {
    "cobra_dna_learn", "cobra_dna_remove", "cobra_clean",
    "quarantine_batch", "quarantine_auto_clean_set", "quarantine_auto_clean_run",
    "startup_batch", "trust_cleanup", "guard_rule_feedback", "network_quick_block",
    "timeline_mark", "report_schedule_set", "report_schedule_run_now",
    "scan_history_remove",
    "engine_settings_save",
    "config_backup_export", "config_backup_restore", "scan_mark_false_positive",
    "scan_fp_feedback_export",
    "incident_playbook_execute", "autostart_set",
    "quarantine_delete", "quarantine_restore", "quarantine_add",
    "trust_add", "trust_add_file", "trust_add_path", "trust_remove", "trust_remove_paths",
    "startup_disable", "startup_enable",
}
# 安全体验中心（防勒索保险库/文件解除占用/场景/通知/网址/隐私/邮件/右键）
_SECURITY_WRITES = {
    "ransom_vault_initialize", "ransom_vault_unlock", "ransom_vault_lock",
    "ransom_vault_add", "ransom_vault_extract", "ransom_vault_delete",
    "ransom_vault_configure", "ransom_vault_backup_now", "ransom_vault_change_password",
    "ransom_vault_mount", "ransom_vault_unmount",
    "file_unlock_terminate",
    "file_shred_execute",
    "network_doctor_repair",
    "dhcp_guard_trust",
    "scenario_detect", "scenario_configure",
    "notification_center_push", "notification_center_dismiss",
    "notification_center_clear", "notification_center_configure",
    "url_guard_handle", "url_guard_whitelist_add", "url_guard_whitelist_remove",
    "privacy_guard_set_rule", "privacy_guard_remove_rule",
    "rightclick_toggle",
    "mail_guard_watch_configure", "mail_guard_watch_scan",
    "mail_guard_quarantine_configure", "mail_guard_quarantine_restore",
    "mail_guard_quarantine_delete", "mail_guard_quarantine_clear",
    "popup_guard_add_rule", "popup_guard_remove_rule", "popup_guard_toggle_rule",
    "popup_guard_clear_rules", "popup_guard_apply", "system_repair_execute",
    "system_update_install", "uninstall_leftover_clean", "junk_cleaner_clean",
}
_SECURITY_READS = {
    "security_center_status", "ransom_vault_status",
    "file_unlock_scan", "file_unlock_unresponsive", "file_unlock_temp_rules",
    "file_shred_plan", "file_shred_history", "file_shred_r0_status",
    "network_doctor_report", "dhcp_guard_audit",
    "scenario_status", "notification_center_status",
    "url_guard_classify", "url_guard_events",
    "privacy_guard_status", "privacy_guard_check",
    "mail_guard_status", "mail_guard_scan", "mail_guard_scan_bytes",
    "mail_guard_watch_status", "mail_guard_quarantine_status",
    "rightclick_scan",
    "popup_guard_status", "popup_guard_scan", "system_repair_report",
    "system_update_scan", "uninstall_leftover_scan",
    "port_exposure_scan", "crash_doctor_scan", "junk_cleaner_scan",
    "path_env_scan", "cert_health_scan", "disk_health_scan", "firewall_audit",
    "clock_sync_scan", "platform_security_scan", "usb_storage_scan",
    "local_account_scan", "connection_scan", "eventlog_scan",
    "tls_security_scan", "print_security_scan", "recovery_readiness_scan",
    "wifi_security_scan", "installer_update_scan", "exploit_mitigation_scan",
    "defender_audit_scan", "rdp_security_scan", "office_macro_scan",
    "credential_security_scan", "app_control_scan",
    "uac_security_scan", "smb_protocol_scan",
    "firewall_profile_scan", "remote_access_scan",
    "netlogon_ldap_scan", "powershell_policy_scan",
    "attack_surface_scan", "winlogon_integrity_scan", "smartscreen_scan",
    "name_resolution_scan", "network_discovery_scan",
    "ifeo_security_scan", "proxy_security_scan",
    "script_host_scan", "autorun_policy_scan",
}
# 高级防护中心：advanced_action 为写入口，advanced_query/status/i18n_bundle 只读
_ADVANCED_WRITES = {"advanced_action"}
_ADVANCED_READS = {"advanced_status", "advanced_query", "i18n_bundle"}
_ACCESS_PROTECTED = {
    "guard_start", "guard_stop", "guard_memory_configure", "api_defense_configure", "request_exit",
    "guard_containment_rollback", "guard_policy_snapshot_rollback",
    "guard_driver_passport_check",
    "guard_rule_studio_add", "guard_rule_studio_update", "guard_rule_studio_delete",
    "guard_rule_studio_toggle", "guard_rule_studio_import",
    "guard_rule_studio_remember_choice", "guard_rule_studio_remember_trust",
    "guard_rule_studio_remove_trust", "guard_rule_studio_clear_decisions",
    "guard_rule_studio_rollback", "guard_rule_studio_install_pack",
    "guard_rule_studio_set_tests",
    "guard_ai_configure", "guard_ai_test", "guard_ai_chat",
    "guard_ai_apply_plan", "guard_ai_reject_plan", "guard_ai_clear_history",
    *_SECURITY_WRITES,
    *_ADVANCED_WRITES,
    "guard_decoys_enable", "guard_decoys_disable", "guard_decoys_repair",
    "guard_clear_events", "guard_decide",
    "guard_forget_prompt_decision", "guard_clear_prompt_decisions",
    "guard_rule_add", "guard_rule_remove", "guard_rule_toggle", "guard_rule_reload",
    "guard_protected_add", "guard_protected_remove", "guard_rule_pack_import",
    "onboarding_apply", "amsi_start", "amsi_stop", "wesp_start", "wesp_stop",
    "wesp_set_file_events", "wesp_set_scan_strength", "backend_set", "etw_start", "etw_stop",
    "r0_file_start", "r0_file_set_gate", "r0_file_set_protected_root", "r0_file_stop",
    "r0_protect_self", "r0_protect_system_processes", "r0_self_protection_set",
    "r0_set_boot_guard", "r0_clear_boot_guard", "r0_boot_guard_events",
    "r0_clear_boot_guard_events",
    "wfp_block", "wfp_unblock", "wfp_clear",
    "network_control_apply", "network_control_disable", "network_control_restore",
    "file_protect_enable", "file_protect_disable", "file_protect_add",
    "file_protect_remove", "file_protect_grant", "file_protect_revoke",
    "file_protect_reapply",
    "quarantine_add", "quarantine_restore", "quarantine_delete",
    "trust_add", "trust_add_file", "trust_remove",
    "exclusions_add", "exclusions_remove", "url_import_text", "url_clear", "url_feeds_update",
    "startup_disable", "startup_enable", "schedule_add", "schedule_remove",
    "schedule_toggle", "schedule_run_now", "scan_plans_save", "scan_plans_delete",
    "clear_log", "set_log_settings",
    "shell_menu_enable", "shell_menu_disable", "network_terminate",
    "threat_trace_demo_start", "threat_trace_act",
    "mcp_save_config", "mcp_start", "mcp_stop", "mcp_ai", "mcp_ai_cancel",
}
_SESSION_HEADER = "X-DreamAV-R0-Session"
_ACCESS_HEADER = "X-DreamAV-Auth"

# 只允许这些方法被 HTTP 调用，避免把整个对象暴露出去
_ALLOWED = {
    "get_status", "list_drives", "quick_targets", "pick_folders",
    "access_status", "access_configure", "access_verify_password",
    "access_revoke_tokens",
    "network_control_status", "network_control_preview", "network_control_apply",
    "network_control_disable", "network_control_restore", "network_control_pick_program",
    *_FILE_ACCESS_READS, *_FILE_ACCESS_WRITES,
    "scan_presets", "list_dirs", "scan_categories", "resolve_scan_category",
    "expand_paths",
    "start_scan", "stop_scan", "pause_scan", "resume_scan", "scan_checkpoint",
    "scan_checkpoint_clear",
    "poll_events", "scan_running", "scan_set_show_clean",
    "engine_settings", "engine_settings_save",
    "autostart_status", "isolation_status", "app_update_check",
    "export_scan_data",
    "timeline_events", "timeline_sessions", "timeline_tree", "timeline_clear", "timeline_prune",
    "threat_trace_list", "threat_trace_detail", "threat_trace_export",
    "threat_trace_demo_start", "threat_trace_demo_status", "threat_trace_act",
    "threat_trace_ignore", "threat_trace_prefs",
    "threat_trace_case", "threat_trace_batch",
    "incident_evidence", "incident_respond",
    "mcp_config", "mcp_save_config", "mcp_status", "mcp_tools",
    "mcp_open_sample", "mcp_start", "mcp_stop",
    "mcp_ai", "mcp_ai_poll", "mcp_ai_cancel",
    "deep_capabilities", "deep_start", "deep_poll",
    "cobra_status", "cobra_inspect", "cobra_dna_learn", "cobra_dna_remove", "cobra_clean",
    "guard_start", "guard_stop", "guard_memory_configure", "api_defense_status",
    "api_defense_configure", "api_defense_self_test", "request_exit", "guard_status", "guard_events", "guard_clear_events",
    "guard_enhanced_status", "guard_behavior_explain", "guard_containment_rollback",
    "guard_policy_snapshot_rollback", "guard_driver_passport_check",
    "guard_rule_studio_status", "guard_rule_studio_list", "guard_rule_studio_lint",
    "guard_rule_studio_simulate", "guard_rule_studio_explain", "guard_rule_studio_export",
    "guard_rule_studio_preview_import", "guard_rule_studio_history",
    "guard_rule_studio_simulate_recent", "guard_rule_studio_packs",
    "guard_rule_studio_run_tests",
    "guard_rule_studio_add", "guard_rule_studio_update", "guard_rule_studio_delete",
    "guard_rule_studio_toggle", "guard_rule_studio_import",
    "guard_rule_studio_remember_choice", "guard_rule_studio_remember_trust",
    "guard_rule_studio_remove_trust", "guard_rule_studio_clear_decisions",
    "guard_rule_studio_rollback", "guard_rule_studio_install_pack",
    "guard_rule_studio_set_tests",
    "guard_ai_status", "guard_ai_history", "guard_ai_plans",
    "guard_ai_configure", "guard_ai_test", "guard_ai_chat",
    "guard_ai_apply_plan", "guard_ai_reject_plan", "guard_ai_clear_history",
    "onboarding_status", "onboarding_apply", "onboarding_decline", "onboarding_guide_complete",
    "amsi_start", "amsi_stop", "amsi_status",
    "guard_decoys", "guard_decoys_enable", "guard_decoys_disable", "guard_decoys_repair",
    *_R0_READS, *_R0_WRITES,
    "guard_prompts", "guard_decide", "guard_prompt_decisions",
    "guard_forget_prompt_decision", "guard_clear_prompt_decisions", "guard_rules", "guard_rules_search", "guard_rule_add",
    "guard_rule_pack_export", "guard_rule_pack_preview", "guard_rule_pack_import",
    "guard_rule_remove", "guard_rule_toggle", "guard_rule_test", "guard_protected_add",
    "guard_protected_remove", "guard_rule_reload",
    "startup_items", "startup_disable", "startup_enable",
    "scan_schedules", "schedule_add", "schedule_remove", "schedule_toggle",
    "schedule_run_now", "scan_history", "scan_history_clear", "scan_history_remove",
    "scan_plans_list", "scan_plans_save", "scan_plans_delete", "removable_drives",
    "removable_eject", "removable_auto", "removable_autorun_audit",
    "url_library_status", "url_driver_status", "url_import_text", "url_export", "url_clear",
    "intel_status", "intel_lookup", "defense_posture",
    "url_search", "url_lookup", "url_feeds_status", "url_feeds_update",
    "url_feeds_auto", "memory_scan", "network_connections", "network_terminate", "network_export",
    "network_listening_audit", "service_audit", "hosts_audit",
    "task_audit", "startup_hijack_audit",
    "assoc_audit", "network_config_audit", "network_change_history",
    "persistence_audit", "baseline_audit", "wmi_audit", "bits_audit", "path_audit",
    "boot_audit", "boot_history",
    "dns_audit", "route_audit", "browser_audit", "startup_risk_audit",
    "com_hijack_audit", "firewall_audit", "native_messaging_audit", "remote_access_audit",
    "credential_audit", "ps_audit", "logon_autostart_audit", "appcompat_audit", "svchost_audit",
    "pending_ops_audit", "firefox_audit", "browser_hijack_audit",
    "shellex_audit", "smb_audit", "cert_audit", "driver_audit", "injection_audit", "uac_audit", "office_audit",
    "network_stack_audit",
    "wfp_status", "wfp_block", "wfp_unblock", "wfp_clear",
    "etw_status", "etw_start", "etw_stop", "etw_events",
    "exclusions_status", "exclusions_add", "exclusions_remove",
    "shell_menu_status", "shell_menu_enable", "shell_menu_disable", "security_score",
    "backend_get", "backend_set", "wesp_status", "wesp_start", "wesp_stop", "wesp_events",
    "wesp_set_file_events", "wesp_set_scan_strength",
    "quarantine_add", "quarantine_list", "quarantine_restore", "quarantine_delete",
    "quarantine_verify",
    "trust_list", "trust_entries", "trust_add", "trust_remove", "trust_add_file",
    "trust_add_path", "trust_remove_paths",
    "log_tail", "log_query", "log_export", "log_export_batch", "log_export_history",
    "log_settings", "clear_log", "set_log_settings",
    "timeline_export",
    "export_report", "export_results_csv",
    "export_quarantine_csv", "export_trust_csv", "security_report", "overview", "open_path",
    "extract_reported_files",
    "quarantine_enhanced", "quarantine_batch", "quarantine_auto_clean_get",
    "quarantine_auto_clean_set", "quarantine_auto_clean_preview", "quarantine_auto_clean_run",
    "startup_enhanced", "startup_batch", "startup_snapshot_status",
    "startup_snapshot_save", "startup_snapshot_restore", "startup_snapshot_delete",
    "file_fingerprint", "diagnostics_report", "trust_enhanced", "trust_cleanup",
    "guard_rule_stats", "guard_rule_feedback", "network_enhanced", "network_quick_block",
    "timeline_mark", "timeline_marks", "report_schedule_get", "report_schedule_set",
    "report_schedule_run_now", "report_history", "config_backup_export", "config_backup_list",
    "config_backup_preview", "config_backup_restore", "scan_fp_list", "scan_mark_false_positive",
    "scan_fp_feedback_export",
    "incident_playbook_preview", "incident_playbook_execute", "incident_playbook_history",
    "global_search", "ops_audit",
    *_SECURITY_READS, *_SECURITY_WRITES,
    *_ADVANCED_READS, *_ADVANCED_WRITES,
}


_UI_CHECK_READS = frozenset({"get_status", "overview", "guard_status", "scan_running", "quick_targets",
                             "scan_fp_list", "scan_plans_list", "access_status", "onboarding_status"})


def _error_page(title: str, detail: str) -> bytes:
    safe_title = html_module.escape(str(title), quote=True)
    safe_detail = html_module.escape(str(detail), quote=True)
    return (
        "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{safe_title} - DreamAV</title>"
        "<style>body{margin:0;font:15px/1.7 'Microsoft YaHei UI',sans-serif;background:#f5f7fb;color:#1f2937}"
        "main{max-width:720px;margin:14vh auto;padding:32px 36px;background:#fff;border:1px solid #e5e7eb;"
        "border-radius:14px;box-shadow:0 2px 10px rgba(15,23,42,.05)}h1{margin:0 0 12px;font-size:22px}"
        "p{margin:0;color:#4b5563;white-space:pre-wrap;word-break:break-word}"
        "button{margin-top:20px;padding:8px 18px;border:0;border-radius:8px;background:#2563eb;color:#fff;"
        "font:inherit;cursor:pointer}</style><main>"
        f"<h1>{safe_title}</h1><p>{safe_detail}</p>"
        "<button onclick=\"location.reload()\">重新加载</button></main></html>"
    ).encode("utf-8")


def _static_missing_page() -> bytes:
    return _error_page(
        "界面资源缺失",
        "未找到 DreamAV 界面资源（webui/index.html 或 desktop.html.gz）。\n"
        "请确认已将发布包完整解压到本地目录，不要只复制 DreamAV.exe。",
    )


class _Handler(BaseHTTPRequestHandler):
    api: WebApi | None
    init_error = ""
    ui_check = False
    r0_authority: str
    r0_origin: str
    r0_session: str
    confirmer: object
    server_version = "DreamAV/2.0"

    def log_message(self, fmt: str, *args) -> None:  # 静音默认访问日志
        log.debug("%s - %s", self.address_string(), fmt % args)

    # ------------------------------------------------------------ 静态文件
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path in ("/", ""):
            path = "/index.html"
        try:
            if path == "/index.html" and (WEBUI_DIR / "desktop.html.gz").is_file():
                packed = (WEBUI_DIR / "desktop.html.gz").read_bytes()
                if "gzip" in self.headers.get("Accept-Encoding", "").lower().replace(" ", "").split(","):
                    self._send(200, packed, _MIME[".html"], compressed=True)
                else:
                    self._send(200, gzip.decompress(packed), _MIME[".html"])
                return
            target = (WEBUI_DIR / path.lstrip("/")).resolve()
            try:
                target.relative_to(WEBUI_DIR.resolve())
            except ValueError:
                self._send(403, b"forbidden", "text/plain")
                return
            if not target.is_file():
                if path == "/index.html":
                    self._send(503, _static_missing_page(), _MIME[".html"])
                else:
                    self._send(404, b"not found", "text/plain")
                return
            content = target.read_bytes()
            self._send(200, content, _MIME.get(target.suffix.lower(), "application/octet-stream"))
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # noqa: BLE001 - 静态资源故障也要返回可读页面，不能白屏
            log.exception("静态资源读取失败: %s", self.path)
            try:
                self._send(500, _error_page("界面资源加载失败", f"{type(exc).__name__}: {exc}"), _MIME[".html"])
            except (BrokenPipeError, ConnectionResetError):
                pass

    # ------------------------------------------------------------ API
    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/"):
            self._send(404, b"not found", "text/plain")
            return
        name = parsed.path[len("/api/"):].strip("/")
        if getattr(self, "init_error", ""):
            self._json(503, {"ok": False, "error": self.init_error})
            return
        if self.ui_check and name not in _UI_CHECK_READS:
            self._json(403, {"ok": False, "error": "界面自检仅允许读取首屏状态"})
            return
        if name not in _ALLOWED:
            self._json(400, {"ok": False, "error": f"未知接口: {name}"})
            return
        is_r0 = name in _R0_WRITES or name in _R0_READS
        writes_policy = (name in _R0_WRITES or name in _GUARD_WRITES
                         or name in _ACCESS_WRITES or name in _NETWORK_WRITES
                         or name in _FILE_ACCESS_WRITES or name in _TRACE_WRITES
                         or name in _OPS_WRITES or name in _SECURITY_WRITES
                         or name in _ADVANCED_WRITES)
        protected = is_r0 or writes_policy or name in _FILE_ACCESS_READS
        if protected and self.headers.get_all("Host") != [self.r0_authority]:
            self._json(403, {"ok": False, "error": "防护接口仅接受本地服务地址"})
            return
        if writes_policy and not self._authorized_write():
            self._json(403, {"ok": False, "error": "本地会话无效，请从 DreamAV 重新打开界面"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            limit = 4096 if is_r0 else 64 * 1024
            if protected and (not 0 < length <= limit or len(self.headers.get_all("Content-Length", [])) != 1 or
                              self.headers.get_all("Transfer-Encoding") or
                              self.headers.get_content_type() != "application/json"):
                raise ValueError("防护接口需要长度有效的 JSON 请求")
            body = self.rfile.read(length) if length else b"{}"
            if protected and len(body) != length:
                raise ValueError("请求体不完整")
            payload = json.loads(body or b"{}")
            if not isinstance(payload, dict) or (protected and not isinstance(payload.get("args", []), list)):
                raise ValueError("需要包含 args 数组的 JSON 对象")
            args = payload.get("args") or []
        except (ValueError, RecursionError) as exc:
            self._json(400, {"ok": False, "error": f"请求格式错误: {exc}"})
            return

        needs_confirm, confirm_reason = confirmation_required(name, args)
        if needs_confirm:
            # 敏感操作由核心进程独立弹安全桌面确认，不依赖界面进程已经确认过；
            # 访问保护密码也在这次确认里重新校验，所以这里不再只凭可缓存的页面令牌放行。
            log.warning("收到敏感操作请求: api=%s peer=%s:%s session_ok=True",
                        name, self.client_address[0], self.client_address[1])
        if name in _ACCESS_WRITES or name in _NETWORK_WRITES or name in _ACCESS_PROTECTED:
            # 首次设置访问保护（尚未启用）不需要旧密码；启用后修改方式、关闭保护、
            # 停止防护、改网络控制、装驱动、删隔离/信任等都必须先通过访问验证。
            # request_exit 例外：托盘退出不依赖页面令牌，访问保护改由核心侧
            # 独立安全桌面的确认器重新校验密码，避免界面进程缓存令牌绕过确认。
            required = name in _ACCESS_PROTECTED or self.api.access_is_enabled()
            if name == "access_verify_password":
                required = False
            if name == "access_configure" and not self.api.access_is_enabled():
                required = False
            bypass_access_precheck = needs_confirm and name == "request_exit"
            if required and not bypass_access_precheck and not self._authorized_access():
                self._json(403, {"ok": False, "needs_auth": True,
                                 "error": "此操作需要先验证访问密码"})
                return
        if needs_confirm:
            confirmer = getattr(self, "confirmer", None)
            if confirmer is None:
                confirmer = InteractiveConfirmer()
            try:
                decision = confirmer.confirm(self.api, name, args, confirm_reason)
            except Exception as exc:  # noqa: BLE001 - 确认器异常按拒绝处理
                log.exception("敏感操作确认器异常: api=%s", name)
                decision = {"ok": False, "cancelled": False,
                            "error": f"安全确认失败: {type(exc).__name__}: {exc}",
                            "status": 503}
            if not isinstance(decision, dict) or not decision.get("ok"):
                decision = decision if isinstance(decision, dict) else {}
                cancelled = bool(decision.get("cancelled"))
                error = str(decision.get("error") or "敏感操作未获核心安全确认")
                log.warning("敏感操作被拒绝: api=%s cancelled=%s reason=%s",
                            name, cancelled, error)
                self._json(int(decision.get("status") or 403),
                           {"ok": False, "cancelled": cancelled, "error": error})
                return

        method = getattr(self.api, name, None)
        if method is None:
            self._json(400, {"ok": False, "error": f"接口未实现: {name}"})
            return
        try:
            result = method(*args)
            self._json(200, result)
        except Exception as exc:  # 后端的异常不能让服务挂掉
            log.exception("接口 %s 执行失败", name)
            self._json(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

    def _authorized_write(self) -> bool:
        if self.headers.get_all("Origin") != [self.r0_origin]:
            return False
        values = self.headers.get_all(_SESSION_HEADER, [])
        return len(values) == 1 and values[0].isascii() and hmac.compare_digest(
            values[0], self.r0_session)

    def _authorized_access(self) -> bool:
        if not self.api.access_is_enabled():
            return True
        values = self.headers.get_all(_ACCESS_HEADER, [])
        if len(values) != 1:
            return False
        try:
            return bool(self.api.access_verify_token(values[0]))
        except Exception:
            return False

    # ------------------------------------------------------------ helpers
    def _json(self, status: int, payload) -> None:
        try:
            # default=str：即使某个字段是 Path/enum 之类的对象也不会把整个响应搞挂
            data = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        except Exception as exc:  # pragma: no cover - 理论上不会到这里
            log.exception("响应序列化失败")
            data = json.dumps({"ok": False, "error": f"序列化失败: {exc}"}, ensure_ascii=False).encode("utf-8")
            status = 500
        self._send(status, data, "application/json; charset=utf-8")

    def _send(self, status: int, body: bytes, content_type: str, *, compressed: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if compressed:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


LOOKUP_PORT = 17890


class _LookupHandler(BaseHTTPRequestHandler):
    """浏览器扩展用的只读本地查询桥，固定端口、仅 GET、仅 loopback。"""

    api: WebApi
    server_version = "DreamAVLookup/1.0"

    def log_message(self, fmt: str, *args) -> None:  # 静音
        log.debug("%s - %s", self.address_string(), fmt % args)

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._json(200, {"ok": True, "service": "dreamav-url-lookup"})
            return
        if parsed.path != "/api/url_lookup":
            self._json(404, {"ok": False, "error": "not found"})
            return
        if self.api is None:
            self._json(503, {"ok": False, "error": "本地服务尚未完成初始化"})
            return
        query = parse_qs(parsed.query)
        domain = str((query.get("domain") or [""])[0])
        url = str((query.get("url") or [""])[0])
        try:
            result = self.api.url_lookup(domain, url)
            self._json(200, result)
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})


class ApiServer:
    """在后台线程里跑 HTTP 服务，进程退出时自动停。"""

    def __init__(self, api: WebApi | None = None, host: str = "127.0.0.1", port: int = 0,
                 confirmer: object | None = None, *, ui_check: bool = False) -> None:
        address = ip_address(host)
        if address.version != 4 or not address.is_loopback:
            raise ValueError("DreamAV 本地服务只允许监听 IPv4 回环地址")
        self.init_error = ""
        if api is None:
            try:
                api = WebApi()
            except Exception as exc:  # noqa: BLE001 - 仍启动 HTTP 服务并给界面明确错误
                log.exception("本地 API 初始化失败")
                self.init_error = f"本地服务初始化失败：{type(exc).__name__}: {exc}"
        self.api = api
        self.ui_check = ui_check
        if ui_check and self.api is not None:
            self.api.user_desktop = True
        self._r0_session = secrets.token_urlsafe(32)
        self._confirmer = confirmer if confirmer is not None else InteractiveConfirmer()
        handler = type("BoundHandler", (_Handler,), {
            "api": self.api,
            "init_error": self.init_error,
            "ui_check": ui_check,
            "r0_session": self._r0_session,
            "confirmer": self._confirmer,
        })
        self.host = str(address)
        self._server = ThreadingHTTPServer((self.host, port), handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        handler.r0_authority = f"{self.host}:{self.port}"
        handler.r0_origin = f"http://{handler.r0_authority}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        # 固定端口的只读查询桥，供浏览器扩展做 5000 条以外的本地实时查询。
        self.lookup_port = 0
        if not ui_check and self.api is not None:
            try:
                port_value = int(os.environ.get("DREAMAV_LOOKUP_PORT", LOOKUP_PORT) or 0)
                if 0 <= port_value <= 65535:
                    self.lookup_port = port_value
            except ValueError:
                log.warning("查询桥端口无效，已跳过可选查询桥")
        self.lookup_url = ""
        self._lookup_server: ThreadingHTTPServer | None = None
        self._lookup_thread: threading.Thread | None = None
        if self.lookup_port > 0:
            try:
                lookup_handler = type("BoundLookupHandler", (_LookupHandler,), {"api": self.api})
                self._lookup_server = ThreadingHTTPServer((host, self.lookup_port), lookup_handler)
                self._lookup_server.daemon_threads = True
                self._lookup_thread = threading.Thread(
                    target=self._lookup_server.serve_forever, daemon=True)
                self.lookup_url = f"http://{host}:{self.lookup_port}"
            except OSError as exc:
                log.warning("URL 查询桥端口 %s 不可用: %s", self.lookup_port, exc)
                self._lookup_server = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    @property
    def session_token(self) -> str:
        return self._r0_session

    @property
    def launch_url(self) -> str:
        return f"{self.url}#r0-session={self._r0_session}"

    def start(self) -> str:
        self._thread.start()
        if self.ui_check:
            return self.url
        if self._lookup_thread is not None and self._lookup_server is not None:
            self._lookup_thread.start()
            log.info("URL 查询桥已启动: %s", self.lookup_url)
        if self.api is not None:
            try:
                self.api.start_scheduler()
            except Exception as exc:  # noqa: BLE001 - 计划失败不影响界面
                log.warning("扫描计划启动失败: %s", exc)
            try:
                self.api.start_removable_watcher()
            except Exception as exc:  # noqa: BLE001 - 盘符轮询失败不影响界面
                log.warning("可移动盘监测启动失败: %s", exc)
            if not getattr(self.api, "user_desktop", False):
                # Privileged recovery can wait on driver/WFP RPCs; never keep the
                # browser window blank while it runs.
                threading.Thread(target=self._restore_privileged_services,
                                 name="dreamav-restore-services", daemon=True).start()
            try:
                from ..config import load_config

                cfg = load_config()
                if bool(cfg.get("url_feeds.auto_update", True)):
                    self.api.start_url_auto_update(
                        True, float(cfg.get("url_feeds.interval_hours", 6) or 6))
            except Exception as exc:  # noqa: BLE001 - 公开源更新失败不影响界面
                log.warning("公开网址源自动更新启动失败: %s", exc)
        else:
            log.warning("本地 API 未初始化，界面仅显示错误页: %s", self.init_error)
        log.info("WebView2 API 服务已启动: %s", self.url)
        return self.url

    def _restore_privileged_services(self) -> None:
        if self.api is None:
            return
        try:
            # 上次进程异常退出或系统重启后，WFP 的易失规则表可能为空。
            # 状态文件仍为 active 时按已保存策略重新下发；规则已一致则不做修改。
            network = getattr(self.api, "_network_control", None)
            getter = getattr(self.api, "_get_network_control", None)
            if network is None and callable(getter):
                network = getter()
            reconcile = getattr(network, "reconcile", None)
            if callable(reconcile):
                restored = reconcile()
                if isinstance(restored, dict) and not restored.get("ok", True):
                    log.warning("网络控制 WFP 规则启动恢复未完成: %s",
                                restored.get("error") or restored.get("warnings"))
            # 后台跟随接口网段与 DNS/CDN 变化，只在下发结果变化时重新写入驱动。
            start_monitor = getattr(network, "start_monitor", None)
            if callable(start_monitor):
                start_monitor()
            # 把恶意网址库下发到 WFP 驱动内核过滤；驱动未加载/旧版时后台自动重试。
            from ..network import wfp_url_guard
            wfp_url_guard.start()
        except Exception as exc:  # noqa: BLE001 - 恢复失败不影响界面启动，状态面板会显示降级
            log.warning("网络控制 WFP 规则启动恢复异常: %s", exc)
        try:
            restored = self.api.restore_file_protection()
            if isinstance(restored, dict) and not restored.get("ok", True) and not restored.get("skipped"):
                log.warning("高级文件保护策略启动恢复未完成: %s", restored.get("error"))
        except Exception as exc:  # noqa: BLE001 - 恢复失败不影响界面启动，保护面板会显示降级
            log.warning("高级文件保护启动恢复异常: %s", exc)

    def stop(self) -> None:
        if self.ui_check:
            self._server.shutdown()
            self._server.server_close()
            return
        if self.api is None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            return
        try:
            from ..network import wfp_url_guard

            wfp_url_guard.stop()
        except Exception as exc:
            log.warning("恶意网址内核过滤同步停止失败: %s", exc)
        try:
            stop_monitor = getattr(getattr(self.api, "_network_control", None), "stop_monitor", None)
            if callable(stop_monitor):
                stop_monitor()
        except Exception as exc:
            log.warning("网络控制动态监测停止失败: %s", exc)
        try:
            self.api.shutdown_file_protect()
        except Exception as exc:
            log.warning("高级文件保护关闭失败: %s", exc)
        try:
            self.api.shutdown_r0_file()
        except Exception as exc:
            log.warning("R0 broker 停止失败: %s", exc)
        try:
            self.api.shutdown_cloudmirror()
        except Exception as exc:
            log.warning("云镜自动任务停止失败: %s", exc)
        try:
            self.api.shutdown_amsi()
        except Exception as exc:
            log.warning("AMSI broker 停止失败: %s", exc)
        try:
            self.api.stop_scheduler()
        except Exception:
            pass
        try:
            self.api.stop_removable_watcher()
        except Exception:
            pass
        try:
            self.api.stop_url_auto_update()
        except Exception:
            pass
        try:
            result = self.api.guard_stop()
            if not result["ok"]:
                log.warning("主动防御清理未完成: %s", result["error"])
        except Exception as exc:
            log.warning("主动防御停止失败: %s", exc)
        try:
            self._server.shutdown()
            self._server.server_close()
        except Exception:
            pass
        try:
            if self._lookup_server is not None:
                self._lookup_server.shutdown()
                self._lookup_server.server_close()
        except Exception:
            pass
