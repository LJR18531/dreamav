//! Security Suite read-only audit analyzers (Rust-first, Python fallback).
//!
//! Each analyzer receives a JSON snapshot already collected by the thin OS
//! collection layer and returns the complete result object. No analyzer reads
//! the registry, filesystem, network or launches processes on its own.

mod audits_a;
mod audits_b;
mod audits_c;
mod audits_d;
mod audits_e;
mod audits_f;
mod audits_g;
mod audits_h;
mod audits_i;
mod audits_j;
mod audits_k;
mod audits_l;
mod audits_m;
mod audits_n;
mod audits_o;
mod audits_p;
mod common;

use serde_json::{Value, json};

pub const TOOLS: &[&str] = &[
    "clock_sync",
    "platform_security",
    "usb_storage",
    "local_account",
    "connection_audit",
    "eventlog",
    "tls_security",
    "print_security",
    "recovery_readiness",
    "wifi_security",
    "installer_update",
    "exploit_mitigation",
    "path_env_audit",
    "service_audit",
    "port_exposure",
    "defender_audit",
    "uninstall_leftover",
    "disk_health",
    "cert_health",
    "rdp_security_audit",
    "office_macro_audit",
    "credential_security_audit",
    "app_control_audit",
    "uac_security_audit",
    "smb_protocol_audit",
    "firewall_profile_audit",
    "remote_access_audit",
    "netlogon_ldap_audit",
    "powershell_policy_audit",
    "attack_surface_audit",
    "winlogon_integrity_audit",
    "crash_doctor_audit",
    "smartscreen_audit",
    "name_resolution_audit",
    "network_discovery_audit",
    "ifeo_security_audit",
    "proxy_security_audit",
    "script_host_audit",
    "autorun_policy_audit",
];

pub fn info_json() -> Value {
    json!({
        "engine": "rust",
        "backend": "rust",
        "read_only": true,
        "ops": ["tools.info", "tools.analyze"],
        "tools": TOOLS,
        "tool_count": TOOLS.len(),
        "fallback": "python",
        "note": "Rust 负责分析/判定；操作系统采集层保持只读，缺失或异常时由 Python 同语义回退。",
    })
}

pub fn analyze(tool: &str, snapshot: &Value) -> Result<Value, String> {
    match tool {
        "clock_sync" => Ok(audits_a::clock_sync(snapshot)),
        "platform_security" => Ok(audits_a::platform_security(snapshot)),
        "usb_storage" => Ok(audits_a::usb_storage(snapshot)),
        "local_account" => Ok(audits_a::local_account(snapshot)),
        "connection_audit" => Ok(audits_d::connection_audit(snapshot)),
        "eventlog" => Ok(audits_b::eventlog(snapshot)),
        "tls_security" => Ok(audits_b::tls_security(snapshot)),
        "print_security" => Ok(audits_b::print_security(snapshot)),
        "recovery_readiness" => Ok(audits_b::recovery_readiness(snapshot)),
        "wifi_security" => Ok(audits_c::wifi_security(snapshot)),
        "installer_update" => Ok(audits_c::installer_update(snapshot)),
        "exploit_mitigation" => Ok(audits_c::exploit_mitigation(snapshot)),
        "path_env_audit" => Ok(audits_e::path_env(snapshot)),
        "service_audit" => Ok(audits_e::service_audit(snapshot)),
        "port_exposure" => Ok(audits_e::port_exposure(snapshot)),
        "defender_audit" => Ok(audits_e::defender_audit(snapshot)),
        "uninstall_leftover" => Ok(audits_f::uninstall_leftover(snapshot)),
        "disk_health" => Ok(audits_f::disk_health(snapshot)),
        "cert_health" => Ok(audits_f::cert_health(snapshot)),
        "rdp_security_audit" => Ok(audits_g::rdp_security(snapshot)),
        "office_macro_audit" => Ok(audits_g::office_macro(snapshot)),
        "credential_security_audit" => Ok(audits_h::credential_security(snapshot)),
        "app_control_audit" => Ok(audits_h::app_control(snapshot)),
        "uac_security_audit" => Ok(audits_i::uac_security(snapshot)),
        "smb_protocol_audit" => Ok(audits_i::smb_protocol(snapshot)),
        "firewall_profile_audit" => Ok(audits_j::firewall_profile(snapshot)),
        "remote_access_audit" => Ok(audits_j::remote_access(snapshot)),
        "netlogon_ldap_audit" => Ok(audits_k::netlogon_ldap(snapshot)),
        "powershell_policy_audit" => Ok(audits_k::powershell_policy(snapshot)),
        "attack_surface_audit" => Ok(audits_l::attack_surface(snapshot)),
        "winlogon_integrity_audit" => Ok(audits_l::winlogon_integrity(snapshot)),
        "crash_doctor_audit" => {
            let mode = snapshot.get("mode").and_then(Value::as_str).unwrap_or("scan");
            match mode {
                "extract" => {
                    let text = snapshot.get("text").and_then(Value::as_str).unwrap_or("");
                    Ok(json!({"code": audits_m::crash_extract_code(text)}))
                }
                "describe" => {
                    let code = snapshot.get("code").and_then(Value::as_str).unwrap_or("");
                    Ok(audits_m::crash_describe_code(code))
                }
                _ => Ok(audits_m::crash_doctor(snapshot)),
            }
        }
        "smartscreen_audit" => Ok(audits_m::smartscreen_audit(snapshot)),
        "name_resolution_audit" => Ok(audits_n::name_resolution_audit(snapshot)),
        "network_discovery_audit" => Ok(audits_n::network_discovery_audit(snapshot)),
        "ifeo_security_audit" => Ok(audits_o::ifeo_security_audit(snapshot)),
        "proxy_security_audit" => Ok(audits_o::proxy_security_audit(snapshot)),
        "script_host_audit" => Ok(audits_p::script_host_audit(snapshot)),
        "autorun_policy_audit" => Ok(audits_p::autorun_policy_audit(snapshot)),
        other => Err(format!("未知只读小工具：{other}")),
    }
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "tools.info" => Ok(info_json()),
        "tools.analyze" => {
            let tool = req
                .get("tool")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 tool 字段".to_string())?;
            let snapshot = req.get("snapshot").cloned().unwrap_or(Value::Null);
            analyze(tool, &snapshot)
        }
        other => Err(format!("未知操作：{other}")),
    }
}
