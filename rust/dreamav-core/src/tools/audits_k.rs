//! Rust analyzers for Security Suite batch 1.16:
//! Netlogon/LDAP hardening audit and PowerShell logging/execution-policy audit.
//!
//! Python only collects read-only registry facts and keeps a semantically
//! identical fallback. All rule decisions, aggregation, sorting and limits
//! are produced here from the collected JSON snapshot.

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, py_truthy,
    sort_findings, warnings_list,
};

fn to_bool_opt(value: Option<&Value>) -> Option<bool> {
    let value = value?;
    match value {
        Value::Null => None,
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_f64().map(|f| f != 0.0),
        Value::String(s) => match s.trim().to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn flag_int(value: Option<&Value>) -> Option<i64> {
    to_bool_opt(value).map(|v| if v { 1 } else { 0 })
}

// ============================================================================
// 1. Netlogon / LDAP hardening audit
// ============================================================================

fn netlogon_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "netlogon_present": false,
        "ntds_present": false,
        "require_sign_or_seal": null,
        "sign_secure_channel": null,
        "seal_secure_channel": null,
        "require_strong_key": null,
        "disable_password_change": null,
        "maximum_password_age": null,
        "ldap_server_integrity": null,
        "ldap_enforce_channel_binding": null,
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

pub fn netlogon_ldap(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !py_truthy(snapshot.get("ok").or(Some(&Value::Bool(true)))) {
        let error = {
            let text = clean_value(snapshot.get("error"), 400);
            if text.is_empty() { "Netlogon/LDAP 快照读取失败".to_string() } else { text }
        };
        return netlogon_error_result(error, warnings, now);
    }
    let netlogon_present = py_truthy(snapshot.get("netlogon_present"));
    let ntds_present = py_truthy(snapshot.get("ntds_present"));
    let nl = snapshot.get("netlogon").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
    let ntds = snapshot.get("ntds").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));

    let require_sign_or_seal = py_int(nl.get("RequireSignOrSeal"));
    let sign = py_int(nl.get("SignSecureChannel"));
    let seal = py_int(nl.get("SealSecureChannel"));
    let strong = py_int(nl.get("RequireStrongKey"));
    let no_pwd = py_int(nl.get("DisablePasswordChange"));
    let max_age = py_int(nl.get("MaximumPasswordAge"));
    let integrity = py_int(ntds.get("LDAPServerIntegrity"));
    let binding = py_int(ntds.get("LdapEnforceChannelBinding"));

    let mut findings: Vec<Value> = Vec::new();
    if no_pwd == Some(1) {
        add_finding(
            &mut findings,
            "high",
            "netlogon_password_change_disabled",
            "Netlogon 已禁用计算机账户密码更新",
            "Netlogon\\Parameters 的 DisablePasswordChange=1；计算机账户密码不再自动轮换，机器账户凭据泄露后可长期滥用。",
            "将 DisablePasswordChange 恢复为 0（或删除该值），并检查计算机账户密码是否已长期未更新。",
        );
    }
    if require_sign_or_seal == Some(0) {
        add_finding(
            &mut findings,
            "high",
            "netlogon_require_sign_or_seal_disabled",
            "Netlogon 未要求安全通道签名或加密",
            "Netlogon\\Parameters 的 RequireSignOrSeal=0；域内 Netlogon 安全通道可被降级为不签名/不加密，易被中间人篡改或中继。",
            "将 RequireSignOrSeal 恢复为 1，并确认 SignSecureChannel 与 SealSecureChannel 同为 1。",
        );
    }
    if sign == Some(0) {
        add_finding(
            &mut findings,
            "high",
            "netlogon_signing_disabled",
            "Netlogon 安全通道签名已关闭",
            "Netlogon\\Parameters 的 SignSecureChannel=0；安全通道流量缺少完整性校验。",
            "将 SignSecureChannel 设为 1，并核查组策略安全选项“数字签名安全通道数据”。",
        );
    }
    if seal == Some(0) {
        add_finding(
            &mut findings,
            "high",
            "netlogon_sealing_disabled",
            "Netlogon 安全通道加密已关闭",
            "Netlogon\\Parameters 的 SealSecureChannel=0；安全通道流量未加密，可能泄露认证与目录数据。",
            "将 SealSecureChannel 设为 1，并核查组策略安全选项“加密安全通道数据”。",
        );
    }
    if strong == Some(0) {
        add_finding(
            &mut findings,
            "medium",
            "netlogon_strong_key_not_required",
            "Netlogon 未要求强密钥",
            "Netlogon\\Parameters 的 RequireStrongKey=0；安全通道可协商较弱的会话密钥。",
            "将 RequireStrongKey 设为 1，并保持 RequireSignOrSeal/SignSecureChannel/SealSecureChannel 开启。",
        );
    }
    if let Some(age) = max_age {
        if age > 30 {
            add_finding(
                &mut findings,
                "medium",
                "netlogon_password_age_excessive",
                "计算机账户密码最大周期过长",
                format!(
                    "Netlogon\\Parameters 的 MaximumPasswordAge={age} 天，超过默认 30 天；机器账户密码长期不轮换会增加凭据滥用窗口。"
                ),
                "如无特殊兼容需求，将 MaximumPasswordAge 恢复为 30 天或更短。",
            );
        }
    }

    if ntds_present && integrity.is_none() {
        add_finding(
            &mut findings,
            "high",
            "ldap_signing_not_configured",
            "域控制器未配置 LDAP 签名要求",
            "检测到 NTDS\\Parameters 但未设置 LDAPServerIntegrity；默认不要求 LDAP 签名，域内 LDAP 会话易被反射/中继。",
            "将 LDAPServerIntegrity 设为 2（要求 LDAP 签名），并在启用前确认所有客户端支持签名。",
        );
    } else if let Some(value) = integrity {
        if value != 2 {
            add_finding(
                &mut findings,
                "high",
                "ldap_signing_not_required",
                "域控制器 LDAP 签名未设为“要求”",
                format!(
                    "NTDS\\Parameters 的 LDAPServerIntegrity={value}（1 表示不要求、2 表示要求）；未强制签名时 LDAP 流量可被中继或篡改。"
                ),
                "将 LDAPServerIntegrity 设为 2，并遵循 Microsoft 的 LDAP 签名加固推进步骤。",
            );
        }
    }
    if ntds_present && binding.is_none() {
        add_finding(
            &mut findings,
            "medium",
            "ldap_channel_binding_not_configured",
            "域控制器未配置 LDAP 通道绑定",
            "检测到 NTDS\\Parameters 但未设置 LdapEnforceChannelBinding；默认从不强制通道绑定，难以防御 NTLM 中继类 LDAP 攻击。",
            "优先将 LdapEnforceChannelBinding 设为 2（始终强制），过渡期可评估设为 1。",
        );
    } else if binding == Some(1) {
        add_finding(
            &mut findings,
            "medium",
            "ldap_channel_binding_when_supported",
            "域控制器仅在支持时强制 LDAP 通道绑定",
            "NTDS\\Parameters 的 LdapEnforceChannelBinding=1；不支持通道绑定的客户端仍可绕过强制。",
            "在客户端兼容性确认后，将 LdapEnforceChannelBinding 提升为 2（始终强制）。",
        );
    } else if let Some(value) = binding {
        if value != 2 {
            add_finding(
                &mut findings,
                "high",
                "ldap_channel_binding_disabled",
                "域控制器未强制 LDAP 通道绑定",
                format!(
                    "NTDS\\Parameters 的 LdapEnforceChannelBinding={value}（0 表示从不强制）；LDAP 会话易受 NTLM 中继攻击。"
                ),
                "将 LdapEnforceChannelBinding 设为 2，并核查域内审计/中继防护策略。",
            );
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "netlogon_present": netlogon_present,
        "ntds_present": ntds_present,
        "require_sign_or_seal": require_sign_or_seal,
        "sign_secure_channel": sign,
        "seal_secure_channel": seal,
        "require_strong_key": strong,
        "disable_password_change": no_pwd,
        "maximum_password_age": max_age,
        "ldap_server_integrity": integrity,
        "ldap_enforce_channel_binding": binding,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 Netlogon 安全通道签名/加密/强密钥/计算机账户密码更新设置，以及域控制器 NTDS 的 LDAP 签名与通道绑定配置；未配置的 Netlogon 值按系统安全默认处理，NTDS 存在但未配置签名/通道绑定时按默认未加固提示；不修改注册表、不调用 LSA/Netlogon、不访问域控制器、不联网。",
    })
}

// ============================================================================
// 2. PowerShell logging / execution-policy audit
// ============================================================================

const PRODUCT_KEYS: [(&str, &str); 2] = [
    ("WindowsPowerShell", "Windows PowerShell"),
    ("PowerShellCore", "PowerShell 7"),
];
const CATEGORIES: [(&str, &str); 4] = [
    ("script_block_logging", "ScriptBlockLogging"),
    ("module_logging", "ModuleLogging"),
    ("transcription", "Transcription"),
    ("protected_event_logging", "ProtectedEventLogging"),
];

fn empty_products_output() -> Vec<Value> {
    PRODUCT_KEYS
        .iter()
        .map(|(name, _label)| {
            json!({
                "product": name,
                "script_block_logging": null,
                "module_logging": null,
                "transcription": null,
                "protected_event_logging": null,
                "logging_policy_present": false,
            })
        })
        .collect()
}

fn powershell_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "products": empty_products_output(),
        "execution_policy_effective": "",
        "execution_policy_source": "",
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

fn category_entry<'a>(snapshot: &'a Value, product: &str, field: &str) -> Option<&'a Value> {
    let entry = snapshot.get("products")?.get(product)?.get(field)?;
    if entry.is_object() { Some(entry) } else { None }
}

pub fn powershell_policy(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !py_truthy(snapshot.get("ok").or(Some(&Value::Bool(true)))) {
        let error = {
            let text = clean_value(snapshot.get("error"), 400);
            if text.is_empty() { "PowerShell 策略快照读取失败".to_string() } else { text }
        };
        return powershell_error_result(error, warnings, now);
    }

    let mut findings: Vec<Value> = Vec::new();
    let mut out_products: Vec<Value> = Vec::new();
    for (product, label) in PRODUCT_KEYS {
        let mut present: Vec<(&str, bool)> = Vec::new();
        let mut raw_values: Vec<(&str, Option<&Value>)> = Vec::new();
        let mut parsed: Vec<(&str, Option<i64>)> = Vec::new();
        for (field, _sub) in CATEGORIES {
            let entry = category_entry(snapshot, product, field);
            let is_present = entry.map(|e| py_truthy(e.get("present"))).unwrap_or(false);
            let raw = entry.and_then(|e| e.get("value")).filter(|v| !v.is_null());
            present.push((field, is_present));
            raw_values.push((field, raw));
            parsed.push((field, flag_int(raw)));
        }
        let any_present = present.iter().any(|(_, v)| *v);
        let get_parsed = |field: &str| parsed.iter().find(|(f, _)| *f == field).and_then(|(_, v)| *v);
        let get_present = |field: &str| present.iter().find(|(f, _)| *f == field).map(|(_, v)| *v).unwrap_or(false);
        let get_raw = |field: &str| raw_values.iter().find(|(f, _)| *f == field).and_then(|(_, v)| *v);

        out_products.push(json!({
            "product": product,
            "script_block_logging": get_parsed("script_block_logging"),
            "module_logging": get_parsed("module_logging"),
            "transcription": get_parsed("transcription"),
            "protected_event_logging": get_parsed("protected_event_logging"),
            "logging_policy_present": any_present,
        }));

        let script_parsed = get_parsed("script_block_logging");
        let script_present = get_present("script_block_logging");
        let script_raw = get_raw("script_block_logging");
        if script_parsed == Some(1) {
            // enabled
        } else if script_present && script_raw.is_some() && script_parsed.is_none() {
            let raw_text = clean_value(script_raw, 400);
            add_finding(
                &mut findings,
                "low",
                "powershell_script_block_logging_invalid",
                format!("{label} 脚本块日志策略取值无法识别"),
                format!("{label} 的 EnableScriptBlockLogging={raw_text} 无法识别为 0/1，策略可能损坏或写错。"),
                "将 EnableScriptBlockLogging 设为 1（启用）或 0（明确关闭），建议启用脚本块日志。",
            );
        } else if script_present && script_parsed == Some(0) {
            add_finding(
                &mut findings,
                "low",
                "powershell_script_block_logging_disabled",
                format!("{label} 已显式关闭脚本块日志"),
                format!("{label} 的 EnableScriptBlockLogging=0；攻击者执行编码/无文件脚本时缺少脚本内容审计与取证记录。"),
                "将 EnableScriptBlockLogging 设为 1，启用 PowerShell 脚本块日志。",
            );
        } else if any_present {
            add_finding(
                &mut findings,
                "low",
                "powershell_script_block_logging_not_configured",
                format!("{label} 已配置日志策略但未启用脚本块日志"),
                format!("{label} 存在 PowerShell 日志策略键，但未设置 EnableScriptBlockLogging 或值为空；可疑脚本内容不会被记录。"),
                "在 ScriptBlockLogging 下将 EnableScriptBlockLogging 设为 1，补齐脚本块日志。",
            );
        }

        for (field, sub) in CATEGORIES {
            if field == "script_block_logging" {
                continue;
            }
            let p = get_parsed(field);
            let is_present = get_present(field);
            let raw = get_raw(field);
            if is_present && raw.is_some() && p.is_none() {
                let raw_text = clean_value(raw, 400);
                add_finding(
                    &mut findings,
                    "low",
                    &format!("powershell_{field}_invalid"),
                    format!("{label} {sub} 策略取值无法识别"),
                    format!("{label} 的 {sub} 策略值 {raw_text} 无法识别为 0/1。"),
                    "检查该策略值，按需设为 1（启用）或 0（关闭）。",
                );
            } else if is_present && p == Some(0) {
                add_finding(
                    &mut findings,
                    "low",
                    &format!("powershell_{field}_disabled"),
                    format!("{label} 已显式关闭 {sub}"),
                    format!("{label} 的 {sub} 策略显式关闭；会削弱 PowerShell 活动审计与取证能力。"),
                    format!("如无特殊兼容需求，将 {sub} 策略设为 1。"),
                );
            }
        }
    }

    let ep = snapshot.get("execution_policy").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
    let fields = ["machine_policy", "user_policy", "user", "machine"];
    let values: Vec<String> = fields
        .iter()
        .map(|name| clean_value(ep.get(*name), 200))
        .collect();
    let mut effective = String::new();
    let mut source = String::new();
    for (idx, name) in fields.iter().enumerate() {
        if !values[idx].is_empty() {
            effective = values[idx].clone();
            source = (*name).to_string();
            break;
        }
    }
    let normalized = effective.to_lowercase();
    if !effective.is_empty() {
        let valid = ["restricted", "allsigned", "remotesigned", "unrestricted", "bypass", "undefined"];
        if !valid.contains(&normalized.as_str()) {
            add_finding(
                &mut findings,
                "low",
                "powershell_execution_policy_invalid",
                "PowerShell 执行策略取值无法识别",
                format!("生效执行策略为 {effective}（来源：{source}），无法识别为有效策略值，策略可能损坏或写错。"),
                "检查组策略与 ShellIds 下的 ExecutionPolicy 值，使用 Restricted/AllSigned/RemoteSigned 等有效值。",
            );
        } else if normalized == "unrestricted" || normalized == "bypass" {
            add_finding(
                &mut findings,
                "medium",
                "powershell_execution_policy_weak",
                "PowerShell 执行策略允许运行未签名脚本",
                format!("生效执行策略为 {effective}（来源：{source}）；Unrestricted/Bypass 会放宽脚本执行限制，增加脚本落地执行风险。"),
                "建议将执行策略设为 RemoteSigned 或 AllSigned，并通过 MachinePolicy/UserPolicy 统一管理。",
            );
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "products": out_products,
        "execution_policy_effective": effective,
        "execution_policy_source": source,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 Windows PowerShell/PowerShell 7 的脚本块日志、模块日志、转录、受保护事件日志策略与执行策略；未配置日志策略或未显式配置执行策略时不告警；不修改注册表/执行策略、不运行脚本、不加载 PowerShell 引擎、不联网。",
    })
}
