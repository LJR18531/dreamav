//! Rust analyzers for Security Suite batch 1.12:
//! Remote Desktop (RDP) security configuration audit and Microsoft Office
//! macro / trusted-location audit.
//!
//! Python stays responsible for read-only registry collection and provides a
//! semantically identical fallback. All rule decisions, aggregation, sorting
//! and limits are produced here from the collected JSON snapshot.

use std::collections::{BTreeSet, HashSet};

use serde_json::{Value, json};

use super::common::{add_finding, clean_field, clean_value, py_int, sort_findings, warnings_list};

fn to_bool(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f == 1.0).unwrap_or(false),
        Some(Value::String(s)) => matches!(s.trim().to_lowercase().as_str(), "1" | "true" | "yes"),
        _ => false,
    }
}

fn section_int(snapshot: &Value, section: &str, key: &str) -> Option<i64> {
    snapshot.get(section).and_then(|v| v.get(key)).and_then(|v| py_int(Some(v)))
}

fn effective(snapshot: &Value, sections: &[&str], key: &str) -> (Option<i64>, String) {
    for section in sections {
        if let Some(value) = section_int(snapshot, section, key) {
            return (Some(value), (*section).to_string());
        }
    }
    (None, "default".to_string())
}

fn rdp_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "rdp_enabled": null,
        "enabled_source": "unknown",
        "deny_connections": null,
        "port": 3389,
        "port_source": "default",
        "nla_required": null,
        "security_layer": null,
        "security_layer_label": "未知",
        "min_encryption_level": null,
        "min_encryption_label": "未知",
        "clipboard_redirect_disabled": false,
        "drive_redirect_disabled": false,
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

pub fn rdp_security(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !super::common::py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_field(snapshot, "error", 400);
        return rdp_error_result(
            if err.is_empty() { "RDP 安全快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let (deny, deny_source) = effective(snapshot, &["policy", "top"], "fDenyTSConnections");
    let rdp_enabled: Value = match deny {
        Some(1) => json!(false),
        Some(0) => json!(true),
        _ => Value::Null,
    };
    let enabled_source = if matches!(deny, Some(0) | Some(1)) { deny_source } else { "unknown".to_string() };

    let raw_port = section_int(snapshot, "rdp_tcp", "PortNumber");
    let (port, port_source) = match raw_port {
        Some(p) if (1..=65535).contains(&p) => (p, "configured"),
        None => (3389, "default"),
        _ => (3389, "invalid_default"),
    };

    let (nla, _) = effective(snapshot, &["policy", "rdp_tcp"], "UserAuthentication");
    let (security_layer, _) = effective(snapshot, &["policy", "rdp_tcp"], "SecurityLayer");
    let (min_enc, _) = effective(snapshot, &["policy", "rdp_tcp"], "MinEncryptionLevel");
    let (clip, _) = effective(snapshot, &["policy", "rdp_tcp"], "fDisableClip");
    let (drive, _) = effective(snapshot, &["policy", "rdp_tcp"], "fDisableCdm");

    let sec_label = match security_layer {
        Some(0) => "旧版 RDP 安全层",
        Some(1) => "协商（Negotiate）",
        Some(2) => "SSL/TLS",
        _ => "未知",
    };
    let enc_label = match min_enc {
        Some(1) => "低",
        Some(2) => "客户端兼容",
        Some(3) => "高",
        Some(4) => "FIPS",
        _ => "未知",
    };

    let mut findings: Vec<Value> = Vec::new();
    if deny != Some(1) {
        if nla == Some(0) {
            add_finding(
                &mut findings,
                "medium",
                "rdp_nla_disabled",
                "远程桌面未强制网络级身份验证（NLA）",
                "UserAuthentication=0；未启用 NLA 时，未认证客户端可接触 RDP 登录前攻击面（如历史 BlueKeep 类漏洞）。",
                "启用“仅允许运行使用网络级别身份验证的远程桌面的计算机连接”（NLA），并限制 3389 仅对可信来源开放。",
            );
        } else if let Some(v) = nla {
            if v != 0 && v != 1 {
                add_finding(
                    &mut findings,
                    "low",
                    "rdp_invalid_nla_setting",
                    "远程桌面 NLA 配置值异常",
                    format!("UserAuthentication={v}，不是有效的 0/1 配置值。"),
                    "核对 Terminal Services 策略与 RDP-Tcp 配置，恢复明确的 NLA 开关值。",
                );
            }
        }
        if security_layer == Some(0) {
            add_finding(
                &mut findings,
                "medium",
                "rdp_legacy_security_layer",
                "远程桌面使用旧版 RDP 安全层",
                "SecurityLayer=0（RDP Security Layer），未使用 TLS/SSL 保护 RDP 会话。",
                "将 RDP 安全层设置为“协商”或“SSL/TLS”（SecurityLayer=1 或 2），并配置有效证书。",
            );
        } else if let Some(v) = security_layer {
            if !matches!(v, 0..=2) {
                add_finding(
                    &mut findings,
                    "low",
                    "rdp_invalid_security_layer",
                    "远程桌面安全层配置值异常",
                    format!("SecurityLayer={v}，不是有效的 0/1/2 配置值。"),
                    "核对 Terminal Services 策略与 RDP-Tcp 配置，恢复标准安全层。",
                );
            }
        }
        if min_enc == Some(1) {
            add_finding(
                &mut findings,
                "medium",
                "rdp_low_encryption",
                "远程桌面最小加密级别过低",
                "MinEncryptionLevel=1（低），允许弱加密的 RDP 会话。",
                "将最小加密级别提高到“高”或合适的 FIPS 级别。",
            );
        } else if min_enc == Some(2) {
            add_finding(
                &mut findings,
                "low",
                "rdp_client_compatible_encryption",
                "远程桌面最小加密级别为客户端兼容",
                "MinEncryptionLevel=2（客户端兼容），安全性低于“高”。",
                "如客户端支持，建议将最小加密级别提高到“高”。",
            );
        } else if let Some(v) = min_enc {
            if !matches!(v, 0..=4) || v == 0 {
                add_finding(
                    &mut findings,
                    "low",
                    "rdp_invalid_encryption_setting",
                    "远程桌面最小加密级别配置值异常",
                    format!("MinEncryptionLevel={v}，不是有效的 1-4 配置值。"),
                    "核对 Terminal Services 策略与 RDP-Tcp 配置，恢复标准加密级别。",
                );
            }
        }
    }
    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = super::common::find_counts(&findings);
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "rdp_enabled": rdp_enabled,
        "enabled_source": enabled_source,
        "deny_connections": deny,
        "port": port,
        "port_source": port_source,
        "nla_required": nla.map(|v| v == 1),
        "security_layer": security_layer,
        "security_layer_label": sec_label,
        "min_encryption_level": min_enc,
        "min_encryption_label": enc_label,
        "clipboard_redirect_disabled": clip == Some(1),
        "drive_redirect_disabled": drive == Some(1),
        "status": status,
        "findings": findings,
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 RDP 开关、NLA、安全层、最小加密级别与重定向配置，不修改注册表、不启停服务、不打开端口、不发起网络连接；RDP 已禁用时不产生弱配置告警。",
    })
}

// ============================================================================
// Microsoft Office macro security / trusted-location audit
// ============================================================================

fn office_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "office_detected": false,
        "versions": [],
        "settings": [],
        "trusted_location_count": 0,
        "trusted_locations": [],
        "truncated": false,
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

fn vba_label(value: Option<i64>) -> &'static str {
    match value {
        None => "未配置",
        Some(0) => "默认/未配置",
        Some(1) => "启用所有宏",
        Some(2) => "禁用并通知",
        Some(3) => "仅启用签名宏",
        Some(4) => "禁用所有宏",
        Some(_) => "未知",
    }
}

fn office_effective(record: &Value, key: &str) -> (Option<i64>, &'static str) {
    if let Some(value) = record.get("policy").and_then(|v| v.get(key)).and_then(|v| py_int(Some(v))) {
        return (Some(value), "policy");
    }
    if let Some(value) = record.get("user").and_then(|v| v.get(key)).and_then(|v| py_int(Some(v))) {
        return (Some(value), "user");
    }
    (None, "default")
}

fn is_broad_trusted_path(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed == "*" || trimmed == "/" || trimmed == "\\" {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = trimmed[2..].trim_matches(|c| c == '\\' || c == '/');
        if rest.is_empty() {
            return true;
        }
    }
    false
}

fn is_writable_trusted_path(path: &str) -> bool {
    let low = path.trim().to_lowercase().replace('/', "\\");
    let markers = [
        "%temp%", "%tmp%", "%public%", "%userprofile%\\downloads",
        "\\appdata\\local\\temp", "\\windows\\temp",
    ];
    if markers.iter().any(|m| low.contains(m)) {
        return true;
    }
    low.ends_with("\\users\\public")
        || low.contains("\\users\\public\\")
        || low.ends_with("\\downloads")
        || low.contains("\\downloads\\")
        || low.ends_with("\\temp")
        || low.contains("\\temp\\")
}

pub fn office_macro(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !super::common::py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_field(snapshot, "error", 400);
        return office_error_result(
            if err.is_empty() { "Office 宏安全快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let mut versions: Vec<String> = Vec::new();
    if let Some(list) = snapshot.get("versions").and_then(Value::as_array) {
        for item in list {
            let text = clean_value(Some(item), 20);
            if !text.is_empty() && !versions.contains(&text) {
                versions.push(text);
            }
            if versions.len() >= 50 {
                break;
            }
        }
    }
    versions.sort();

    let mut rows: Vec<Value> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut vba_enabled: Vec<String> = Vec::new();
    let mut vba_invalid: Vec<String> = Vec::new();
    let mut internet_macros: Vec<String> = Vec::new();
    let mut vbom_enabled: Vec<String> = Vec::new();
    if let Some(list) = snapshot.get("settings").and_then(Value::as_array) {
        for record in list {
            if !record.is_object() {
                continue;
            }
            let version_raw = clean_field(record, "version", 20);
            let version = if version_raw.is_empty() { "未知".to_string() } else { version_raw };
            let app_raw = clean_field(record, "app", 40).to_lowercase();
            let app = if app_raw.is_empty() { "unknown".to_string() } else { app_raw };
            if !seen.insert((version.clone(), app.clone())) {
                continue;
            }
            let (vba, vba_src) = office_effective(record, "VBAWarnings");
            let (vbom, vbom_src) = office_effective(record, "AccessVBOM");
            let (block, block_src) = office_effective(record, "BlockContentExecutionFromInternet");
            let label = format!("{version}/{app}");
            if vba == Some(1) {
                vba_enabled.push(label.clone());
            } else if let Some(v) = vba {
                if !matches!(v, 0..=4) {
                    vba_invalid.push(format!("{label}={v}"));
                }
            }
            if block == Some(0) {
                internet_macros.push(label.clone());
            }
            if vbom == Some(1) {
                vbom_enabled.push(label.clone());
            }
            rows.push(json!({
                "version": version,
                "app": app,
                "vba_warnings": vba,
                "vba_warnings_label": vba_label(vba),
                "vba_warnings_source": vba_src,
                "access_vbom": vbom,
                "access_vbom_source": vbom_src,
                "block_internet": block,
                "block_internet_source": block_src,
            }));
        }
    }
    rows.sort_by(|a, b| {
        let ka = (
            a.get("version").and_then(Value::as_str).unwrap_or("").to_string(),
            a.get("app").and_then(Value::as_str).unwrap_or("").to_string(),
        );
        let kb = (
            b.get("version").and_then(Value::as_str).unwrap_or("").to_string(),
            b.get("app").and_then(Value::as_str).unwrap_or("").to_string(),
        );
        ka.cmp(&kb)
    });
    rows.truncate(200);

    let mut locations: Vec<Value> = Vec::new();
    if let Some(list) = snapshot.get("trusted_locations").and_then(Value::as_array) {
        for (index, item) in list.iter().enumerate() {
            if !item.is_object() {
                continue;
            }
            let path = clean_field(item, "path", 500);
            if path.is_empty() {
                continue;
            }
            let scope_raw = clean_field(item, "scope", 20).to_lowercase();
            let scope = if scope_raw == "user" || scope_raw == "policy" { scope_raw } else { "user".to_string() };
            let version_raw = clean_field(item, "version", 20);
            let version = if version_raw.is_empty() { "未知".to_string() } else { version_raw };
            let app_raw = clean_field(item, "app", 40).to_lowercase();
            let app = if app_raw.is_empty() { "unknown".to_string() } else { app_raw };
            let id_raw = clean_field(item, "id", 80);
            let id = if id_raw.is_empty() { index.to_string() } else { id_raw };
            locations.push(json!({
                "scope": scope,
                "version": version,
                "app": app,
                "id": id,
                "path": path,
                "allow_subfolders": to_bool(item.get("allow_subfolders")),
                "description": clean_field(item, "description", 200),
            }));
            if locations.len() >= 500 {
                break;
            }
        }
    }
    let loc_key = |v: &Value| {
        (
            v.get("scope").and_then(Value::as_str).unwrap_or("").to_string(),
            v.get("version").and_then(Value::as_str).unwrap_or("").to_string(),
            v.get("app").and_then(Value::as_str).unwrap_or("").to_string(),
            v.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
            v.get("path").and_then(Value::as_str).unwrap_or("").to_string(),
        )
    };
    locations.sort_by(|a, b| loc_key(a).cmp(&loc_key(b)));
    let total_locations = locations.len();
    let truncated = total_locations > 200 || total_locations >= 500;
    let mut broad_locations: Vec<&Value> = Vec::new();
    let mut writable_locations: Vec<&Value> = Vec::new();
    for loc in &locations {
        let path = loc.get("path").and_then(Value::as_str).unwrap_or("");
        if is_broad_trusted_path(path) {
            broad_locations.push(loc);
        } else if is_writable_trusted_path(path) {
            writable_locations.push(loc);
        }
    }

    let mut findings: Vec<Value> = Vec::new();
    if !vba_enabled.is_empty() {
        vba_enabled.sort();
        add_finding(
            &mut findings,
            "high",
            "office_vba_enabled_all",
            "Microsoft Office 宏被配置为全部启用",
            format!("VBAWarnings=1（启用所有宏）：{}。未签名的恶意宏可直接执行。",
                vba_enabled.iter().take(8).cloned().collect::<Vec<_>>().join("；")),
            "将 Word/Excel/PowerPoint/Access 的宏设置改为“禁用所有宏”或“禁用并通知/仅启用签名宏”，并检查策略来源。",
        );
    }
    if !internet_macros.is_empty() {
        internet_macros.sort();
        add_finding(
            &mut findings,
            "medium",
            "office_internet_macros_allowed",
            "Microsoft Office 显式允许执行来自 Internet 的宏",
            format!("BlockContentExecutionFromInternet=0：{}。",
                internet_macros.iter().take(8).cloned().collect::<Vec<_>>().join("；")),
            "启用来自 Internet 的宏阻止策略，避免下载文档绕过“受保护的视图”后直接运行宏。",
        );
    }
    if !vbom_enabled.is_empty() {
        vbom_enabled.sort();
        add_finding(
            &mut findings,
            "medium",
            "office_vbom_access_enabled",
            "Microsoft Office 允许程序化访问 VBA 工程",
            format!("AccessVBOM=1：{}。",
                vbom_enabled.iter().take(8).cloned().collect::<Vec<_>>().join("；")),
            "除非有受控的自动化需求，否则将 AccessVBOM 设为 0，避免脚本读写 VBA 工程。",
        );
    }
    if !vba_invalid.is_empty() {
        vba_invalid.sort();
        add_finding(
            &mut findings,
            "low",
            "office_vba_invalid_setting",
            "Microsoft Office 宏安全配置值异常",
            format!("VBAWarnings 不是有效的 0-4 配置值（0 视为默认/未配置）：{}。",
                vba_invalid.iter().take(8).cloned().collect::<Vec<_>>().join("；")),
            "核对 Office 安全策略与用户设置，恢复明确有效的宏安全级别。",
        );
    }
    if !broad_locations.is_empty() {
        let names: Vec<String> = broad_locations
            .iter()
            .take(8)
            .map(|x| format!(
                "{}/{}:{}",
                x.get("version").and_then(Value::as_str).unwrap_or(""),
                x.get("app").and_then(Value::as_str).unwrap_or(""),
                x.get("path").and_then(Value::as_str).unwrap_or("")
            ))
            .collect();
        add_finding(
            &mut findings,
            "high",
            "office_trusted_location_broad",
            "Microsoft Office 受信任位置指向磁盘根目录或通配符",
            format!("受信任位置范围过宽：{}。", names.join("；")),
            "删除通配符或磁盘根目录的受信任位置，仅保留受控的业务目录。",
        );
    }
    if !writable_locations.is_empty() {
        let names: Vec<String> = writable_locations
            .iter()
            .take(8)
            .map(|x| {
                let sub = if x.get("allow_subfolders").map(|v| super::common::py_truthy(Some(v))).unwrap_or(false) {
                    "（含子目录）"
                } else {
                    ""
                };
                format!(
                    "{}/{}:{}{}",
                    x.get("version").and_then(Value::as_str).unwrap_or(""),
                    x.get("app").and_then(Value::as_str).unwrap_or(""),
                    x.get("path").and_then(Value::as_str).unwrap_or(""),
                    sub
                )
            })
            .collect();
        add_finding(
            &mut findings,
            "medium",
            "office_trusted_location_writable",
            "Microsoft Office 受信任位置位于用户可写暂存目录",
            format!("恶意文档可放入这些目录并绕过宏/受保护视图限制：{}。", names.join("；")),
            "移除临时目录、下载目录、公共目录或 AppData\\Local\\Temp 下的受信任位置，并限制剩余位置的写权限。",
        );
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = super::common::find_counts(&findings);
    let mut all_versions: BTreeSet<String> = versions.into_iter().collect();
    for row in &rows {
        if let Some(v) = row.get("version").and_then(Value::as_str) {
            if v != "未知" {
                all_versions.insert(v.to_string());
            }
        }
    }
    let all_versions: Vec<String> = all_versions.into_iter().collect();
    let office_detected = !all_versions.is_empty() || !rows.is_empty() || !locations.is_empty();
    let display_locations: Vec<Value> = locations.iter().take(200).cloned().collect();
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "office_detected": office_detected,
        "versions": all_versions,
        "settings": rows,
        "trusted_location_count": total_locations,
        "trusted_locations": display_locations,
        "truncated": truncated,
        "status": status,
        "findings": findings,
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 Office 宏安全配置与受信任位置，不修改注册表、不启动 Office、不读取文档内容、不联网；未配置项按系统默认处理，不直接告警。",
    })
}
