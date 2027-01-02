//! Rust analyzers for Security Suite batch 1.17:
//! Defender exploit-guard / ASR posture and Winlogon integrity audits.
//!
//! Python only collects read-only registry facts and keeps a semantically
//! identical fallback. All rule decisions, aggregation, sorting and limits
//! happen here from the collected JSON snapshot.

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, py_truthy,
    sort_findings, warnings_list,
};

// ============================================================================
// 1. Defender Exploit Guard / ASR audit
// ============================================================================

fn attack_surface_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "cfa_effective": null,
        "cfa_source": "",
        "network_protection_effective": null,
        "network_protection_source": "",
        "asr_global": null,
        "asr_rule_count": 0,
        "asr_disabled_count": 0,
        "asr_audit_count": 0,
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

/// Returns (parsed value, source, invalid).
fn effective_value(snapshot: &Value, section_name: &str) -> (Option<i64>, &'static str, bool) {
    let section = snapshot
        .get(section_name)
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    for source in ["policy", "local"] {
        if let Some(raw) = section.get(source).filter(|v| !v.is_null()) {
            let parsed = py_int(Some(raw));
            let label = if source == "policy" { "policy" } else { "local" };
            return (parsed, label, parsed.is_none());
        }
    }
    (None, "", false)
}

pub fn attack_surface(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !py_truthy(snapshot.get("ok").or(Some(&Value::Bool(true)))) {
        let error = {
            let text = clean_value(snapshot.get("error"), 400);
            if text.is_empty() { "攻击面缩减快照读取失败".to_string() } else { text }
        };
        return attack_surface_error_result(error, warnings, now);
    }

    let mut findings: Vec<Value> = Vec::new();
    let (cfa, cfa_source, cfa_invalid) = effective_value(snapshot, "cfa");
    let (np_val, np_source, np_invalid) = effective_value(snapshot, "network_protection");

    if cfa_invalid {
        add_finding(
            &mut findings,
            "low",
            "cfa_invalid_value",
            "受控文件夹访问策略取值无法识别",
            format!("受控文件夹访问生效值无法识别为 0/1/2（来源：{cfa_source}），策略可能损坏或写错。"),
            "将 EnableControlledFolderAccess 设为 1（阻止）或 2（仅审核），并检查组策略。",
        );
    } else if cfa == Some(0) {
        add_finding(
            &mut findings,
            "medium",
            "cfa_disabled",
            "受控文件夹访问已关闭",
            format!("受控文件夹访问生效值为 0（来源：{cfa_source}）；勒索软件可自由改写受保护的用户文档与关键目录。"),
            "在 Windows 安全中心 → 病毒和威胁防护 → 勒索软件防护中启用受控文件夹访问，或将 EnableControlledFolderAccess 设为 1。",
        );
    } else if cfa == Some(2) {
        add_finding(
            &mut findings,
            "low",
            "cfa_audit_only",
            "受控文件夹访问仅为审核模式",
            format!("受控文件夹访问生效值为 2（来源：{cfa_source}）；仅记录事件，不会阻止可疑程序改写受保护目录。"),
            "确认应用兼容性后，将 EnableControlledFolderAccess 从 2（仅审核）提升为 1（阻止）。",
        );
    } else if let Some(value) = cfa {
        if value != 1 {
            add_finding(
                &mut findings,
                "low",
                "cfa_unexpected_value",
                "受控文件夹访问取值非预期",
                format!("受控文件夹访问生效值为 {value}（来源：{cfa_source}），不在 0/1/2 期望范围内。"),
                "将 EnableControlledFolderAccess 设为 1（阻止）或 2（仅审核）。",
            );
        }
    }

    if np_invalid {
        add_finding(
            &mut findings,
            "low",
            "network_protection_invalid_value",
            "网络保护策略取值无法识别",
            format!("网络保护生效值无法识别为 0/1/2（来源：{np_source}），策略可能损坏或写错。"),
            "将 EnableNetworkProtection 设为 1（阻止）或 2（仅审核），并检查组策略。",
        );
    } else if np_val == Some(0) {
        add_finding(
            &mut findings,
            "medium",
            "network_protection_disabled",
            "网络保护已关闭",
            format!("网络保护生效值为 0（来源：{np_source}）；可拦截恶意 IP/域名的出站连接缺少阻止保护。"),
            "在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护中启用网络保护，或将 EnableNetworkProtection 设为 1。",
        );
    } else if np_val == Some(2) {
        add_finding(
            &mut findings,
            "low",
            "network_protection_audit_only",
            "网络保护仅为审核模式",
            format!("网络保护生效值为 2（来源：{np_source}）；仅记录事件，不会阻止恶意网络连接。"),
            "确认业务兼容性后，将 EnableNetworkProtection 从 2（仅审核）提升为 1（阻止）。",
        );
    } else if let Some(value) = np_val {
        if value != 1 {
            add_finding(
                &mut findings,
                "low",
                "network_protection_unexpected_value",
                "网络保护取值非预期",
                format!("网络保护生效值为 {value}（来源：{np_source}），不在 0/1/2 期望范围内。"),
                "将 EnableNetworkProtection 设为 1（阻止）或 2（仅审核）。",
            );
        }
    }

    let asr = snapshot
        .get("asr")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let asr_present = py_truthy(asr.get("present"));
    let asr_global_raw = asr.get("global").filter(|v| !v.is_null());
    let asr_global = py_int(asr_global_raw);
    let empty_map = serde_json::Map::new();
    let rules = asr.get("rules").and_then(Value::as_object).unwrap_or(&empty_map);
    let mut keys: Vec<&String> = rules.keys().collect();
    keys.sort();
    let mut disabled: Vec<String> = Vec::new();
    let mut audit: Vec<String> = Vec::new();
    let mut invalid: Vec<String> = Vec::new();
    for name in keys {
        let value = py_int(rules.get(name));
        match value {
            Some(0) => disabled.push(name.clone()),
            Some(2) => audit.push(name.clone()),
            Some(1) | Some(6) => {}
            _ => invalid.push(name.clone()),
        }
    }

    if let Some(raw) = asr_global_raw {
        if asr_global.is_none() {
            add_finding(
                &mut findings,
                "low",
                "asr_global_invalid_value",
                "ASR 全局开关取值无法识别",
                format!("ExploitGuard_ASR_Rules={} 无法识别为 0/1，策略可能损坏。", clean_value(Some(raw), 400)),
                "将 ExploitGuard_ASR_Rules 设为 1，并核查 ASR 规则配置。",
            );
        } else if asr_global == Some(0) && (asr_present || !rules.is_empty()) {
            add_finding(
                &mut findings,
                "medium",
                "asr_global_disabled",
                "Defender ASR 规则全局开关已关闭",
                "ExploitGuard_ASR_Rules=0；已配置的攻击面缩减规则不会生效，Office/脚本/凭据窃取等行为缺少 ASR 防护。",
                "将 ExploitGuard_ASR_Rules 设为 1，并按需启用关键 ASR 规则。",
            );
        }
    }

    let preview = |names: &[String]| -> String {
        let shown = names.iter().take(6).cloned().collect::<Vec<_>>().join("、");
        if names.len() > 6 { format!("{shown} 等") } else { shown }
    };
    if !disabled.is_empty() {
        add_finding(
            &mut findings,
            "low",
            "asr_rules_disabled",
            "存在被禁用的 ASR 规则",
            format!("共 {} 条 ASR 规则值为 0（关闭/禁用）：{}。", disabled.len(), preview(&disabled)),
            "核查禁用的 ASR 规则是否确有必要；如无兼容性冲突，建议启用关键规则并先以仅审核验证。",
        );
    }
    if !audit.is_empty() {
        add_finding(
            &mut findings,
            "low",
            "asr_rules_audit_only",
            "存在仅审核模式的 ASR 规则",
            format!("共 {} 条 ASR 规则值为 2（仅审核）：{}。", audit.len(), preview(&audit)),
            "确认业务兼容且模板无误报后，将关键规则从仅审核（2）提升为阻止（1）。",
        );
    }
    if !invalid.is_empty() {
        add_finding(
            &mut findings,
            "low",
            "asr_rules_invalid",
            "存在取值异常的 ASR 规则",
            format!("共 {} 条 ASR 规则取值不在 0/1/2/6 范围：{}。", invalid.len(), preview(&invalid)),
            "检查对应 GUID 的 ASR 规则值，修正为 0（关闭）、1（阻止）、2（仅审核）或 6（警告）。",
        );
    }
    if asr_present && rules.is_empty() {
        add_finding(
            &mut findings,
            "low",
            "asr_rules_not_configured",
            "已存在 ASR 策略键但未配置任何规则",
            "检测到 Defender Exploit Guard ASR 键，但 ASR\\Rules 下没有任何 GUID 规则值。",
            "按需配置关键 ASR 规则，先审核后阻止，避免一次性拦截业务脚本。",
        );
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "cfa_effective": cfa,
        "cfa_source": cfa_source,
        "network_protection_effective": np_val,
        "network_protection_source": np_source,
        "asr_global": asr_global,
        "asr_rule_count": rules.len(),
        "asr_disabled_count": disabled.len(),
        "asr_audit_count": audit.len(),
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 Defender Exploit Guard 的受控文件夹访问、网络保护与 ASR 规则配置；策略优先于本地值，未配置键时不告警；不修改注册表/Defender 设置、不调用 Defender 接口、不联网。",
    })
}

// ============================================================================
// 2. Winlogon integrity audit
// ============================================================================

fn winlogon_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "shell": "",
        "userinit": "",
        "notify_subkeys": [],
        "shell_modified": false,
        "userinit_modified": false,
        "notify_count": 0,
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

fn normalize_shell(raw: &str) -> String {
    let cleaned = clean_value(Some(&Value::String(raw.to_string())), 400);
    cleaned
        .trim()
        .trim_matches('"')
        .trim()
        .to_lowercase()
        .replace('/', "\\")
}

fn shell_modified(raw: &str) -> bool {
    let text = normalize_shell(raw);
    if text.is_empty() {
        false
    } else {
        text != "explorer.exe"
    }
}

fn userinit_modified(raw: &str) -> bool {
    let text = clean_value(Some(&Value::String(raw.to_string())), 400);
    let text = text.trim();
    if text.is_empty() {
        return false;
    }
    let parts: Vec<&str> = text.split(',').collect();
    let first = parts[0]
        .trim()
        .trim_matches('"')
        .trim()
        .to_lowercase()
        .replace('/', "\\");
    let base = first.rsplit('\\').next().unwrap_or(&first);
    if base != "userinit.exe" {
        return true;
    }
    parts[1..].iter().any(|part| !part.trim().is_empty())
}

pub fn winlogon_integrity(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !py_truthy(snapshot.get("ok").or(Some(&Value::Bool(true)))) {
        let error = {
            let text = clean_value(snapshot.get("error"), 400);
            if text.is_empty() { "Winlogon 快照读取失败".to_string() } else { text }
        };
        return winlogon_error_result(error, warnings, now);
    }
    let shell = clean_value(snapshot.get("shell"), 400);
    let userinit = clean_value(snapshot.get("userinit"), 400);
    let mut notify: Vec<String> = Vec::new();
    if let Some(Value::Array(items)) = snapshot.get("notify_subkeys") {
        for item in items {
            let text = clean_value(Some(item), 200);
            let text = text.trim().to_string();
            if !text.is_empty() && !notify.contains(&text) {
                notify.push(text);
            }
        }
    }
    notify.sort();
    let shell_mod = shell_modified(&shell);
    let userinit_mod = userinit_modified(&userinit);
    let mut findings: Vec<Value> = Vec::new();
    if shell_mod {
        add_finding(
            &mut findings,
            "high",
            "winlogon_shell_modified",
            "Winlogon Shell 登录壳被修改",
            format!("Winlogon\\Shell 当前值为“{shell}”，不是标准 explorer.exe；登录后会直接执行自定义程序，常见于登录持久化/劫持。"),
            "确认是否为受控 Kiosk 等有意配置；否则将 Shell 恢复为 explorer.exe，并排查近期改动来源。",
        );
    }
    if userinit_mod {
        add_finding(
            &mut findings,
            "high",
            "winlogon_userinit_modified",
            "Winlogon Userinit 登录初始化链被修改",
            format!("Winlogon\\Userinit 当前值为“{userinit}”，除标准 userinit.exe 外包含额外程序或首个程序异常；登录时会自动执行附加命令。"),
            "将 Userinit 恢复为标准值（%SystemRoot%\\System32\\userinit.exe,），并排查附加命令来源。",
        );
    }
    if !notify.is_empty() {
        let shown = notify.iter().take(6).cloned().collect::<Vec<_>>().join("、");
        let suffix = if notify.len() > 6 { " 等" } else { "" };
        add_finding(
            &mut findings,
            "high",
            "winlogon_notify_present",
            "存在 Winlogon Notify 持久化子键",
            format!("Winlogon\\Notify 下发现 {} 个子键：{shown}{suffix}；旧式 Winlogon 通知 DLL 入口常被用于登录持久化。", notify.len()),
            "核查各子键对应 DLL 的来源与签名；非必要项应备份后移除并重启确认。",
        );
    }
    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "shell": shell,
        "userinit": userinit,
        "notify_subkeys": notify,
        "shell_modified": shell_mod,
        "userinit_modified": userinit_mod,
        "notify_count": notify.len(),
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 Winlogon 的 Shell、Userinit 与 Notify 子键，识别登录链劫持；未配置/空值不告警；不修改注册表、不加载 DLL、不执行任何程序、不联网。",
    })
}
