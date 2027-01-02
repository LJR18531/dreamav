//! Rust analyzers for Security Suite batch 1.15:
//! Windows Firewall profile audit and non-RDP remote-access services audit.
//!
//! Python only collects read-only registry facts and keeps a semantically
//! identical fallback. All rule decisions, aggregation, sorting and limits
//! are produced here from the collected JSON snapshot.

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, py_truthy,
    sort_findings, warnings_list,
};

fn opt_num_text(value: Option<i64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "未配置".to_string(),
    }
}

fn nested_int(entry: &Value, section: &str, key: &str) -> Option<i64> {
    entry.get(section).and_then(|v| v.get(key)).and_then(|v| py_int(Some(v)))
}

// ============================================================================
// 1. Firewall profile audit
// ============================================================================

fn firewall_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "profiles": [],
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings,
        "generated_at": now,
    })
}

const FIREWALL_PROFILES: [(&str, &str); 3] = [
    ("domain", "域"),
    ("private", "专用"),
    ("public", "公用"),
];

pub fn firewall_profile(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_value(snapshot.get("error"), 400);
        return firewall_error_result(
            if err.is_empty() { "防火墙配置文件快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let source_profiles = snapshot.get("profiles").filter(|v| v.is_object());
    let mut rows: Vec<Value> = Vec::new();
    let mut findings: Vec<Value> = Vec::new();

    for (pid, label) in FIREWALL_PROFILES {
        let entry = source_profiles.and_then(|v| v.get(pid)).filter(|v| v.is_object());
        let local_enable = entry.and_then(|e| nested_int(e, "local", "EnableFirewall"));
        let policy_enable = entry.and_then(|e| nested_int(e, "policy", "EnableFirewall"));
        let (enable_effective, enable_source) = if policy_enable.is_some() {
            (policy_enable, "policy")
        } else if local_enable.is_some() {
            (local_enable, "local")
        } else {
            (None, "default")
        };

        let local_inbound = entry.and_then(|e| nested_int(e, "local", "DefaultInboundAction"));
        let policy_inbound = entry.and_then(|e| nested_int(e, "policy", "DefaultInboundAction"));
        let (inbound_effective, inbound_source) = if policy_inbound.is_some() {
            (policy_inbound, "policy")
        } else if local_inbound.is_some() {
            (local_inbound, "local")
        } else {
            (None, "default")
        };

        let local_notify = entry.and_then(|e| nested_int(e, "local", "DisableNotifications"));
        let policy_notify = entry.and_then(|e| nested_int(e, "policy", "DisableNotifications"));
        let (notify_effective, notify_source) = if policy_notify.is_some() {
            (policy_notify, "policy")
        } else if local_notify.is_some() {
            (local_notify, "local")
        } else {
            (None, "default")
        };

        rows.push(json!({
            "profile": pid,
            "label": label,
            "local_enable_firewall": local_enable,
            "policy_enable_firewall": policy_enable,
            "firewall_enabled": enable_effective,
            "firewall_enabled_source": enable_source,
            "local_default_inbound_action": local_inbound,
            "policy_default_inbound_action": policy_inbound,
            "default_inbound_action": inbound_effective,
            "default_inbound_action_source": inbound_source,
            "notifications_disabled": notify_effective,
            "notifications_disabled_source": notify_source,
        }));

        if enable_effective == Some(0) {
            add_finding(
                &mut findings,
                "high",
                &format!("firewall_disabled_{pid}"),
                &format!("{label}配置文件防火墙已关闭"),
                format!(
                    "{label}配置文件 EnableFirewall=0（来源：{enable_source}；本地={}、策略={}）；入站连接不再由 Windows 防火墙过滤。",
                    opt_num_text(local_enable),
                    opt_num_text(policy_enable)
                ),
                &format!("在 Windows 安全中心或组策略中为{label}配置文件启用防火墙，并确认没有第三方策略覆盖。"),
            );
            continue;
        }

        if enable_effective == Some(1) && inbound_effective == Some(0) {
            add_finding(
                &mut findings,
                "high",
                &format!("firewall_inbound_allow_{pid}"),
                &format!("{label}配置文件默认允许入站"),
                format!(
                    "{label}配置文件 DefaultInboundAction=0（来源：{inbound_source}）；防火墙默认放行入站连接，即使防火墙处于启用状态也等同于未建立默认拒绝边界。"
                ),
                &format!("将{label}配置文件默认入站操作恢复为“阻止”（DefaultInboundAction=1），仅按需放行具体程序和端口。"),
            );
        }

        if enable_effective == Some(1) && notify_effective == Some(1) {
            add_finding(
                &mut findings,
                "low",
                &format!("firewall_notifications_disabled_{pid}"),
                &format!("{label}配置文件已关闭防火墙通知"),
                format!(
                    "{label}配置文件 DisableNotifications=1（来源：{notify_source}）；防火墙拦截或异常时不显示通知，可能掩盖攻击。"
                ),
                &format!("将{label}配置文件 DisableNotifications 恢复为 0，保留拦截通知。"),
            );
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "profiles": rows,
        "status": status,
        "findings": findings.iter().take(100).cloned().collect::<Vec<_>>(),
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取域/专用/公用防火墙配置文件的启用开关、默认入站动作与通知开关，组策略优先于本地值；未配置项按系统默认处理，不修改防火墙配置、不启停服务、不调用 netsh/PowerShell、不联网。",
    })
}

// ============================================================================
// 2. Remote access services audit
// ============================================================================

fn remote_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "winrm_present": false,
        "winrm_start": null,
        "winrm_start_label": "未知",
        "remote_registry_present": false,
        "remote_registry_start": null,
        "remote_registry_start_label": "未知",
        "telnet_present": false,
        "telnet_start": null,
        "telnet_start_label": "未知",
        "sshd_present": false,
        "sshd_start": null,
        "sshd_start_label": "未知",
        "wsman_accessible": false,
        "winrm_allow_unencrypted": null,
        "winrm_basic_auth": null,
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings,
        "generated_at": now,
    })
}

fn start_label(start: Option<i64>) -> &'static str {
    match start {
        Some(0) => "引导启动",
        Some(1) => "系统启动",
        Some(2) => "自动",
        Some(3) => "手动",
        Some(4) => "已禁用",
        _ => "未知",
    }
}

fn service_state(snapshot: &Value, pid: &str) -> (bool, Option<i64>) {
    let raw = snapshot
        .get("services")
        .and_then(|v| v.get(pid))
        .filter(|v| v.is_object());
    let present = raw
        .and_then(|v| v.get("present"))
        .map(|v| py_truthy(Some(v)))
        .unwrap_or(false);
    let start = raw.and_then(|v| v.get("start")).and_then(|v| py_int(Some(v)));
    (present, start)
}

fn value_to_bool_opt(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0),
        Some(Value::String(s)) => {
            let lower = s.trim().to_lowercase();
            match lower.as_str() {
                "1" | "true" | "yes" | "on" => Some(true),
                "0" | "false" | "no" | "off" => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn remote_access(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_value(snapshot.get("error"), 400);
        return remote_error_result(
            if err.is_empty() { "远程访问服务快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let (winrm_present, winrm_start) = service_state(snapshot, "winrm");
    let (remote_present, remote_start) = service_state(snapshot, "remote_registry");
    let (telnet_present, telnet_start) = service_state(snapshot, "telnet");
    let (sshd_present, sshd_start) = service_state(snapshot, "sshd");

    let wsman = snapshot.get("wsman").filter(|v| v.is_object());
    let wsman_accessible = wsman
        .and_then(|v| v.get("accessible"))
        .map(|v| py_truthy(Some(v)))
        .unwrap_or(false);
    let wsman_values = wsman.and_then(|v| v.get("values")).filter(|v| v.is_object());
    let allow_unencrypted = if wsman_accessible {
        value_to_bool_opt(wsman_values.and_then(|v| v.get("AllowUnencrypted")))
    } else {
        None
    };
    let basic_auth = if wsman_accessible {
        value_to_bool_opt(wsman_values.and_then(|v| v.get("AuthBasic")))
    } else {
        None
    };

    let mut findings: Vec<Value> = Vec::new();

    if winrm_present && winrm_start == Some(3) {
        add_finding(
            &mut findings,
            "low",
            "winrm_manual_start",
            "WinRM 服务为手动启动",
            "WinRM 服务启动类型为手动（Start=3），可被远程管理工具或攻击者按需拉起；请确认未配置监听与信任主机。",
            "若不使用 WinRM，将 WinRM 服务设为禁用（Start=4）；如确需使用，请限制监听地址、认证方式与信任主机。",
        );
    } else if winrm_present && matches!(winrm_start, Some(0..=2)) {
        add_finding(
            &mut findings,
            "medium",
            "winrm_remote_service_enabled",
            "WinRM 服务已启用自动启动",
            format!(
                "WinRM 服务启动类型为 {}（Start={}）；提供远程 PowerShell/WSMan 管理入口，可能被用于横向移动与远程命令执行。",
                start_label(winrm_start),
                winrm_start.unwrap_or(0)
            ),
            "如无集中管理需求，将 WinRM 服务设为禁用（Start=4）；如确需使用，请限制监听范围、启用 Kerberos/证书认证并移除不必要的信任主机。",
        );
    }
    if remote_present && remote_start == Some(3) {
        add_finding(
            &mut findings,
            "low",
            "remote_registry_manual_start",
            "RemoteRegistry 服务为手动启动",
            "RemoteRegistry 服务启动类型为手动（Start=3），远程注册表访问可被按需启用；请确认是否需要。",
            "如无远程注册表管理需求，将 RemoteRegistry 服务设为禁用（Start=4）。",
        );
    } else if remote_present && matches!(remote_start, Some(0..=2)) {
        add_finding(
            &mut findings,
            "medium",
            "remote_registry_enabled",
            "RemoteRegistry 服务已启用",
            format!(
                "RemoteRegistry 服务启动类型为 {}（Start={}）；允许远程读取/修改注册表，可能扩大横向移动面。",
                start_label(remote_start),
                remote_start.unwrap_or(0)
            ),
            "将 RemoteRegistry 服务设为禁用（Start=4），仅在确有受控管理需求时临时启用。",
        );
    }

    if telnet_present && telnet_start != Some(4) {
        let start_text = telnet_start
            .map(|v| v.to_string())
            .unwrap_or_else(|| "未配置".to_string());
        let telnet_label = match telnet_start {
            Some(0) => "引导启动",
            Some(1) => "系统启动",
            Some(2) => "自动",
            Some(3) => "手动",
            Some(4) => "已禁用",
            _ => "未知/未配置",
        };
        add_finding(
            &mut findings,
            "high",
            "telnet_service_enabled",
            "Telnet 服务端未禁用",
            format!(
                "Telnet 服务端存在且启动类型为 {telnet_label}（Start={start_text}）；Telnet 明文传输账号口令且缺乏完整性保护。"
            ),
            "禁用并移除 Telnet 服务端（Start=4），改用 SSH 或其他加密远程管理方式。",
        );
    }

    if sshd_present && sshd_start == Some(3) {
        add_finding(
            &mut findings,
            "low",
            "sshd_manual_start",
            "OpenSSH 服务端为手动启动",
            "sshd 服务启动类型为手动（Start=3），可被按需拉起；请确认是否部署了 OpenSSH 服务端及配置是否安全。",
            "如不提供 SSH 远程管理，将 sshd 服务设为禁用（Start=4）；如确需使用，请检查 sshd_config 的认证与监听配置。",
        );
    } else if sshd_present && matches!(sshd_start, Some(0..=2)) {
        add_finding(
            &mut findings,
            "medium",
            "sshd_auto_start",
            "OpenSSH 服务端已启用自动启动",
            format!(
                "sshd 服务启动类型为 {}（Start={}）；SSH 远程管理入口持续开放，需核查弱口令、密码认证与可见网络范围。",
                start_label(sshd_start),
                sshd_start.unwrap_or(0)
            ),
            "确认 SSH 服务端为业务所需；限制来源地址、优先使用密钥认证，并审查 sshd_config。",
        );
    }

    if allow_unencrypted == Some(true) {
        add_finding(
            &mut findings,
            "high",
            "winrm_allow_unencrypted",
            "WinRM 允许未加密流量",
            "WSMan AllowUnencrypted=True；凭据与远程命令可能以未加密形式传输，易被中间人窃听或篡改。",
            "将 WSMan AllowUnencrypted 设为 False，并使用 HTTPS/5986 或 Kerberos 消息加密。",
        );
    }
    if basic_auth == Some(true) {
        add_finding(
            &mut findings,
            "medium",
            "winrm_basic_auth",
            "WinRM 启用 Basic 认证",
            "WSMan AuthBasic=True；Basic 认证会以可逆/明文形式传输凭据，建议改用 Kerberos/Negotiate 或证书认证。",
            "将 WSMan AuthBasic 设为 False，并改用 Kerberos、Negotiate 或证书认证。",
        );
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "winrm_present": winrm_present,
        "winrm_start": winrm_start,
        "winrm_start_label": start_label(winrm_start),
        "remote_registry_present": remote_present,
        "remote_registry_start": remote_start,
        "remote_registry_start_label": start_label(remote_start),
        "telnet_present": telnet_present,
        "telnet_start": telnet_start,
        "telnet_start_label": start_label(telnet_start),
        "sshd_present": sshd_present,
        "sshd_start": sshd_start,
        "sshd_start_label": start_label(sshd_start),
        "wsman_accessible": wsman_accessible,
        "winrm_allow_unencrypted": allow_unencrypted,
        "winrm_basic_auth": basic_auth,
        "status": status,
        "findings": findings.iter().take(100).cloned().collect::<Vec<_>>(),
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 WinRM、RemoteRegistry、Telnet、OpenSSH sshd 服务启动类型与 WSMan AllowUnencrypted/AuthBasic；WSMan 配置不可访问或服务未安装按默认处理不告警；不启停服务、不修改注册表、不执行命令、不联网。",
    })
}
