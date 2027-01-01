//! Rust implementations of Security Suite audits (group B: event log, TLS, print, recovery).

use serde_json::{Map, Value, json};

use super::common::{
    add_finding, casefold, clean_field, clean_value, find_counts, format_bytes, get_alias,
    py_bool, py_int, py_truthy, sort_findings, tri_state, warnings_list,
};

fn get_presence<'a>(raw: &'a Value, primary: &str, fallback: &str) -> Option<&'a Value> {
    if raw.get(primary).is_some() {
        raw.get(primary)
    } else {
        raw.get(fallback)
    }
}

fn warning_text(value: &Value, limit: usize) -> String {
    let mut text = clean_value(Some(value), limit);
    while text.contains("。。") {
        text = text.replace("。。", "。");
    }
    text
}

// ------------------------------------------------------------------ eventlog
pub fn eventlog(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok",
        "service_present": false, "service_error": "", "service_start": null,
        "service_start_label": "未知", "logs": [], "log_count": 0,
        "cleared_events": [], "cleared_count": 0, "findings": [],
        "high_count": 0, "medium_count": 0, "low_count": 0, "info_count": 0,
        "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("事件日志体检快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let raw_warnings: Vec<&Value> = match snap.get("warnings") {
            Some(Value::String(_)) => vec![snap.get("warnings").unwrap()],
            Some(Value::Array(items)) => items.iter().collect(),
            _ => Vec::new(),
        };
        let fallback = raw_warnings.iter().take(2)
            .map(|w| warning_text(w, 300))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>().join("；");
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if !text.is_empty() { text }
            else if !fallback.is_empty() { fallback }
            else { "无法读取事件日志配置".into() });
        return result;
    }
    let warnings = warnings_list(snapshot, "warnings", 300, true);
    let service_present = match snap.get("service_present") {
        Some(v) => py_truthy(Some(v)),
        None => true,
    };
    let service_error = clean_value(snap.get("service_error"), 300);
    let start = py_int(snap.get("service_start"));
    let start_label = start_label(start);
    let mut findings: Vec<Value> = Vec::new();
    if !service_present && service_error.is_empty() {
        add_finding(&mut findings, "medium", "eventlog_service_missing",
            "未找到 Windows Event Log 服务配置",
            "注册表缺少 EventLog 服务项，系统事件日志/审计记录能力可能被破坏；正常 Windows 应存在该服务。",
            "检查系统文件与事件日志服务是否被异常删除；可运行 sfc /scannow 类系统修复并确认日志服务可用。");
    } else if start == Some(4) {
        add_finding(&mut findings, "medium", "eventlog_service_disabled",
            "Windows Event Log 服务已被禁用",
            "EventLog 服务启动类型为“已禁用”，系统将无法正常记录安全/系统/应用事件，安全审计与故障排查会失去日志依据。",
            "如无特殊离线要求，建议将 Windows Event Log 服务恢复为自动启动，并复核近期日志是否完整。");
    } else if start == Some(3) {
        add_finding(&mut findings, "low", "eventlog_service_manual",
            "Windows Event Log 服务为手动启动",
            "EventLog 启动类型为“手动”，可能影响部分依赖事件日志的审计与监控组件；正常 Windows 通常为自动启动。",
            "如无特殊定制，建议将 Windows Event Log 服务设为自动启动。");
    }

    let raw_logs: Vec<Value> = match snap.get("logs") {
        Some(Value::Object(_)) => vec![snap.get("logs").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut logs: Vec<Value> = Vec::new();
    let mut seen_logs: Vec<String> = Vec::new();
    for raw in &raw_logs {
        if !raw.is_object() {
            continue;
        }
        let name = first_or_alias(raw, &["name", "LogName"], 80);
        if name.is_empty() {
            continue;
        }
        let key = casefold(&name);
        if seen_logs.contains(&key) {
            continue;
        }
        seen_logs.push(key);
        let enabled = py_bool(get_presence(raw, "enabled", "IsEnabled"));
        let max_size = py_int(get_presence(raw, "max_size", "MaximumSizeInBytes")).unwrap_or(0).max(0);
        let file_size = py_int(get_presence(raw, "file_size", "FileSize")).unwrap_or(0).max(0);
        let record_count = py_int(get_presence(raw, "record_count", "RecordCount")).unwrap_or(0).max(0);
        let mode = first_or_alias(raw, &["mode", "LogMode"], 60);
        let label = log_label(&name);
        let row = json!({
            "name": name, "label": label, "enabled": enabled,
            "max_size_bytes": max_size,
            "max_size_text": if max_size > 0 { format_bytes(max_size) } else { "未知".into() },
            "file_size_bytes": file_size,
            "file_size_text": if file_size > 0 { format_bytes(file_size) } else { "未知".into() },
            "record_count": record_count, "mode": mode
        });
        logs.push(row);
        if enabled == Some(false) {
            add_finding(&mut findings, "medium", "event_log_disabled",
                format!("{label}已禁用：{name}"),
                format!("事件日志 {name} 当前处于禁用状态，相关系统/安全审计记录无法写入；请确认是否为有意配置。"),
                format!("在事件查看器或组策略中重新启用 {name} 日志，并检查日志服务与磁盘空间。"));
        } else if max_size > 0 && max_size < 5 * 1024 * 1024 {
            add_finding(&mut findings, "low", "event_log_small",
                format!("{label}容量较小：{name}"),
                format!("事件日志 {name} 最大容量仅 {}，较小容量会更快覆盖历史记录，影响审计追溯；Windows 默认通常为 20 MB 左右。", format_bytes(max_size)),
                format!("在事件查看器属性或组策略中适当提高 {name} 日志最大大小（如 20 MB 或以上）。"));
        }
        if logs.len() >= 20 {
            break;
        }
    }

    let raw_cleared: Vec<Value> = match snap.get("cleared_events") {
        Some(Value::Object(_)) => vec![snap.get("cleared_events").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut cleared: Vec<Value> = Vec::new();
    let mut by_log: Vec<(String, Vec<(String, String)>)> = Vec::new(); // log -> [(time, ...)]
    for raw in &raw_cleared {
        if !raw.is_object() {
            continue;
        }
        let log_name = first_or_alias(raw, &["log", "LogName"], 60);
        let event_id = py_int(get_alias(raw, &["id", "Id"])).unwrap_or(0);
        if log_name.is_empty() {
            continue;
        }
        let when = first_or_alias(raw, &["time", "TimeCreated"], 60);
        cleared.push(json!({"log": log_name, "id": event_id, "time": when}));
        if let Some((_, items)) = by_log.iter_mut().find(|(name, _)| *name == log_name) {
            items.push((when.clone(), String::new()));
        } else {
            by_log.push((log_name.clone(), vec![(when.clone(), String::new())]));
        }
        if cleared.len() >= 50 {
            break;
        }
    }
    by_log.sort_by(|a, b| a.0.cmp(&b.0));
    for (log_name, items) in &by_log {
        let label = log_label(log_name);
        let latest = items.iter().map(|(t, _)| t.as_str()).filter(|t| !t.is_empty()).max().unwrap_or("");
        add_finding(&mut findings, "medium", "audit_log_cleared",
            format!("近期存在{label}清空事件：{log_name}"),
            format!("近 30 天内检测到 {} 条{label}清空事件{}{}；管理员维护/排障也可能清空日志，但也可能是攻击者清理痕迹，请结合变更记录核实。",
                items.len(),
                if latest.is_empty() { String::new() } else { format!("，最近时间：{latest}") },
                ""),
            "确认清空操作是否来自授权管理员；如非授权操作，请检查同一时间段的登录、提权与安全工具变更记录。");
    }

    sort_findings(&mut findings, &["title"]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    result["ok"] = json!(true);
    result["status"] = json!(if high > 0 || medium > 0 { "warn" } else { "ok" });
    result["service_present"] = json!(service_present);
    result["service_error"] = json!(service_error);
    result["service_start"] = json!(start);
    result["service_start_label"] = json!(start_label);
    result["logs"] = json!(logs);
    result["log_count"] = json!(logs.len());
    result["cleared_events"] = json!(cleared);
    result["cleared_count"] = json!(cleared.len());
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读检查 EventLog 服务启动类型与 Application/System/Security 日志配置、近 30 天日志清空事件；不调用 wevtutil、不清空或修改日志、不修改服务；Security 日志读取需要管理员权限，权限不足仅作提示。");
    result
}

fn start_label(start: Option<i64>) -> String {
    match start {
        Some(0) => "引导启动",
        Some(1) => "系统启动",
        Some(2) => "自动",
        Some(3) => "手动",
        Some(4) => "已禁用",
        _ => "未知",
    }.to_string()
}

fn log_label(name: &str) -> String {
    match name {
        "Application" => "应用程序日志",
        "System" => "系统日志",
        "Security" => "安全日志",
        _ => name,
    }.to_string()
}

fn first_or_alias(raw: &Value, keys: &[&str], limit: usize) -> String {
    for key in keys {
        let text = clean_field(raw, key, limit);
        if !text.is_empty() {
            return text;
        }
    }
    String::new()
}

// ------------------------------------------------------------------ tls_security
const LEGACY_STRONG: &[&str] = &["ssl 2.0", "ssl 3.0", "pct 1.0", "ssl2", "ssl3"];
const LEGACY_WEAK: &[&str] = &["tls 1.0", "tls 1.1"];

fn normalize_protocol(name: &str) -> String {
    casefold(name).replace('_', " ").split_whitespace().collect::<Vec<_>>().join(" ")
}

fn protocol_rank(name: &str) -> (i32, String) {
    let norm = normalize_protocol(name);
    let rank = match norm.as_str() {
        "ssl 2.0" => 0, "ssl 3.0" => 1, "pct 1.0" => 2,
        "tls 1.0" => 3, "tls 1.1" => 4, "tls 1.2" => 5, "tls 1.3" => 6,
        _ => 99,
    };
    (rank, norm)
}

fn classify_protocol(norm: &str) -> &'static str {
    if LEGACY_STRONG.contains(&norm) || norm.starts_with("ssl 2") || norm.starts_with("ssl 3") || norm.starts_with("pct") {
        "legacy_strong"
    } else if LEGACY_WEAK.contains(&norm) {
        "legacy_weak"
    } else if norm == "tls 1.2" {
        "tls12"
    } else if norm == "tls 1.3" {
        "tls13"
    } else {
        "other"
    }
}

fn protocol_state(raw: &Value) -> (&'static str, &'static str, Option<i64>, Option<i64>, bool) {
    let (en_state, enabled) = tri_state(get_presence(raw, "enabled", "Enabled"));
    let (db_state, dbd) = tri_state(get_presence(raw, "disabled_by_default", "DisabledByDefault"));
    if en_state == "invalid" || db_state == "invalid" {
        return ("invalid", "配置值异常", enabled, dbd, true);
    }
    if enabled.is_none() && dbd.is_none() {
        return ("unconfigured", "未配置（系统默认）", enabled, dbd, false);
    }
    if enabled == Some(0) {
        return ("disabled", "已禁用", enabled, dbd, false);
    }
    if enabled == Some(1) && matches!(dbd, Some(0) | None) {
        return ("enabled", "已启用", enabled, dbd, false);
    }
    if enabled == Some(1) && dbd == Some(1) {
        return ("optin", "仅按需启用（默认禁用）", enabled, dbd, false);
    }
    if enabled.is_none() && dbd == Some(1) {
        return ("default_disabled", "未启用（默认禁用）", enabled, dbd, false);
    }
    ("partial", "部分配置（未设 Enabled）", enabled, dbd, false)
}

pub fn tls_security(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok", "protocols_present": false,
        "protocols": [], "protocol_count": 0, "legacy_enabled_count": 0,
        "dotnet": [], "dotnet_count": 0, "findings": [], "high_count": 0,
        "medium_count": 0, "low_count": 0, "info_count": 0, "finding_count": 0,
        "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("TLS 安全配置快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取 TLS 安全配置" } else { &text });
        return result;
    }
    let mut warnings = warnings_list(snapshot, "warnings", 300, false);
    let mut findings: Vec<Value> = Vec::new();

    let raw_protocols: Vec<Value> = match snap.get("protocols") {
        Some(Value::Object(_)) => vec![snap.get("protocols").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut protocol_rows: Vec<Value> = Vec::new();
    let mut seen_protocols: Vec<(String, String)> = Vec::new();
    let mut invalid_names: Vec<String> = Vec::new();
    let mut legacy_enabled = 0i64;
    for raw in &raw_protocols {
        if !raw.is_object() {
            continue;
        }
        let proto = first_or_alias(raw, &["protocol", "name"], 80);
        let mut side = casefold(&clean_field(raw, "side", 20));
        if side.is_empty() { side = "client".into(); }
        if side != "client" && side != "server" { side = "client".into(); }
        if proto.is_empty() { continue; }
        let norm = normalize_protocol(&proto);
        let key = (norm.clone(), side.clone());
        if seen_protocols.contains(&key) { continue; }
        seen_protocols.push(key);
        if protocol_rows.len() >= 32 {
            warnings.push("协议配置项超过 32 条，已截断".into());
            break;
        }
        let (state, state_label, enabled, dbd, invalid) = protocol_state(raw);
        let category = classify_protocol(&norm);
        let side_label = match side.as_str() { "client" => "客户端", "server" => "服务端", _ => &side };
        let row = json!({
            "protocol": proto, "side": side, "side_label": side_label,
            "enabled": enabled, "disabled_by_default": dbd,
            "state": state, "state_label": state_label, "category": category
        });
        protocol_rows.push(row);
        if invalid {
            invalid_names.push(format!("{proto}/{side_label}"));
            continue;
        }
        if state == "enabled" && (category == "legacy_strong" || category == "legacy_weak") {
            legacy_enabled += 1;
            if category == "legacy_strong" {
                add_finding(&mut findings, "medium", "legacy_ssl_enabled",
                    format!("旧版 SSL/PCT 协议被显式启用：{proto}（{side_label}）"),
                    format!("Schannel 中 {proto} 的 {side_label} 配置为 Enabled=1 且 DisabledByDefault=0，旧版 SSL/PCT 存在已知密码学缺陷。"),
                    format!("如无必须兼容的旧设备，建议将 {proto} 的 {side_label} 设为 Enabled=0、DisabledByDefault=1，或删除该覆盖项以使用系统安全默认值。"));
            } else {
                add_finding(&mut findings, "low", "legacy_tls_enabled",
                    format!("旧版 TLS 协议被显式默认启用：{proto}（{side_label}）"),
                    format!("Schannel 中 {proto} 配置为 Enabled=1 且 DisabledByDefault=0，较旧客户端/服务端可能协商到该旧协议；部分老设备兼容场景可能主动启用。"),
                    format!("如无旧设备兼容需求，建议禁用 {proto} 或改为 Enabled=1、DisabledByDefault=1 仅按需启用。"));
            }
        } else if state == "disabled" && category == "tls12" {
            add_finding(&mut findings, "medium", "tls12_disabled",
                format!("现代 TLS 1.2 被显式禁用：{side_label}"),
                format!("Schannel 中 TLS 1.2 的 {side_label} 配置为 Enabled=0，可能造成现代网站/服务无法建立安全连接或被迫降级到更旧协议。"),
                format!("建议移除 TLS 1.2 {side_label} 的禁用配置，保持系统默认或启用 Enabled=1。"));
        } else if state == "disabled" && category == "tls13" {
            add_finding(&mut findings, "low", "tls13_disabled",
                format!("TLS 1.3 被显式禁用：{side_label}"),
                format!("Schannel 中 TLS 1.3 的 {side_label} 配置为 Enabled=0；可能是兼容性调整，但会失去 TLS 1.3 的安全与性能优势。"),
                format!("确认是否存在兼容性限制；如无限制，可移除 TLS 1.3 {side_label} 的禁用项以使用系统默认。"));
        }
    }
    if !invalid_names.is_empty() {
        add_finding(&mut findings, "low", "schannel_value_invalid",
            "Schannel 协议配置值异常",
            format!("以下配置项的 Enabled/DisabledByDefault 不是 0/1：{}。异常值可能被系统忽略或产生非预期行为。", invalid_names.iter().take(8).cloned().collect::<Vec<_>>().join("、")),
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议改为系统默认或标准启用/禁用组合。");
    }
    protocol_rows.sort_by(|a, b| {
        let pa = a.get("protocol").and_then(Value::as_str).unwrap_or("");
        let pb = b.get("protocol").and_then(Value::as_str).unwrap_or("");
        let (ra, na) = protocol_rank(pa);
        let (rb, nb) = protocol_rank(pb);
        ra.cmp(&rb).then_with(|| na.cmp(&nb))
            .then_with(|| {
                let sa = a.get("side").and_then(Value::as_str).unwrap_or("");
                let sb = b.get("side").and_then(Value::as_str).unwrap_or("");
                (sa != "client").cmp(&(sb != "client")).then_with(|| sa.cmp(sb))
            })
    });

    let raw_dotnet: Vec<Value> = match snap.get("dotnet") {
        Some(Value::Object(_)) => vec![snap.get("dotnet").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut dotnet_rows: Vec<Value> = Vec::new();
    let mut seen_dotnet: Vec<(String, String)> = Vec::new();
    let mut risky_dotnet: Vec<String> = Vec::new();
    let mut invalid_dotnet: Vec<String> = Vec::new();
    for raw in &raw_dotnet {
        if !raw.is_object() { continue; }
        let view_label_clean = clean_field(raw, "view_label", 40);
        let view = {
            let v = clean_field(raw, "view", 8);
            if !v.is_empty() { v } else if view_label_clean.contains("32") { "32".into() } else { "64".into() }
        };
        let view_label = if view_label_clean.is_empty() {
            if view == "32" { "32 位(WOW64)".to_string() } else { "64 位".to_string() }
        } else { view_label_clean };
        let runtime = clean_field(raw, "runtime", 60);
        if runtime.is_empty() { continue; }
        let key = (view.clone(), casefold(&runtime));
        if seen_dotnet.contains(&key) { continue; }
        seen_dotnet.push(key);
        if dotnet_rows.len() >= 32 {
            warnings.push(".NET 运行时配置项超过 32 条，已截断".into());
            break;
        }
        let (strong_state, strong) = tri_state(get_presence(raw, "sch_use_strong_crypto", "SchUseStrongCrypto"));
        let (default_state, default_tls) = tri_state(get_presence(raw, "system_default_tls_versions", "SystemDefaultTlsVersions"));
        let label = format!("{view_label} {runtime}");
        let (state, state_label) = if strong_state == "invalid" || default_state == "invalid" {
            invalid_dotnet.push(label);
            ("invalid", "配置值异常")
        } else if strong.is_none() && default_tls.is_none() {
            ("unconfigured", "未配置（使用系统默认）")
        } else if strong == Some(0) || default_tls == Some(0) {
            risky_dotnet.push(label);
            ("legacy", "显式关闭强加密/系统默认 TLS")
        } else if strong == Some(1) && default_tls == Some(1) {
            ("hardened", "已启用强加密与系统默认 TLS")
        } else {
            ("partial", "部分配置")
        };
        dotnet_rows.push(json!({
            "view": view, "view_label": view_label, "runtime": runtime,
            "sch_use_strong_crypto": strong, "system_default_tls_versions": default_tls,
            "state": state, "state_label": state_label
        }));
    }
    if !risky_dotnet.is_empty() {
        add_finding(&mut findings, "low", "dotnet_legacy_tls_default",
            ".NET Framework 显式关闭强加密或系统默认 TLS",
            format!("以下 .NET 运行时配置中 SchUseStrongCrypto 或 SystemDefaultTlsVersions 被设为 0：{}；可能允许旧 TLS 协议或旧加密套件。", risky_dotnet.iter().take(8).cloned().collect::<Vec<_>>().join("、")),
            "如非兼容旧服务所必需，建议移除这些值或设为 1，让 .NET 使用操作系统默认的安全 TLS 配置。");
    }
    if !invalid_dotnet.is_empty() {
        add_finding(&mut findings, "low", "dotnet_value_invalid",
            ".NET Framework TLS 配置值异常",
            format!("以下 .NET 运行时配置值不是 0/1：{}。", invalid_dotnet.iter().take(8).cloned().collect::<Vec<_>>().join("、")),
            "检查 SchUseStrongCrypto/SystemDefaultTlsVersions 注册表值是否为 0 或 1。");
    }
    dotnet_rows.sort_by(|a, b| {
        let va = a.get("view").and_then(Value::as_str).unwrap_or("");
        let vb = b.get("view").and_then(Value::as_str).unwrap_or("");
        (va != "64").cmp(&(vb != "64")).then_with(|| {
            casefold(a.get("runtime").and_then(Value::as_str).unwrap_or(""))
                .cmp(&casefold(b.get("runtime").and_then(Value::as_str).unwrap_or("")))
        })
    });
    sort_findings(&mut findings, &["title"]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    let protocols_present = match snap.get("protocols_present") {
        Some(v) => py_truthy(Some(v)),
        None => !protocol_rows.is_empty(),
    };
    result["ok"] = json!(true);
    result["status"] = json!(if high > 0 || medium > 0 { "warn" } else { "ok" });
    result["protocols_present"] = json!(protocols_present);
    result["protocols"] = json!(protocol_rows);
    result["protocol_count"] = json!(protocol_rows.len());
    result["legacy_enabled_count"] = json!(legacy_enabled);
    result["dotnet"] = json!(dotnet_rows);
    result["dotnet_count"] = json!(dotnet_rows.len());
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读检查 Schannel 协议 Enabled/DisabledByDefault 与 .NET Framework 强加密配置；未配置项视为系统默认，不修改注册表、不重启服务、不发起网络请求。");
    result
}

// ------------------------------------------------------------------ print_security
const PRINT_POLICY_NAMES: &[&str] = &[
    "rpc_privacy_enabled",
    "restrict_driver_installation_to_admins",
    "no_warning_no_elevation_on_install",
    "update_prompt_settings",
    "disable_web_pnp_download",
];

fn print_policy_label(name: &str, value: Option<i64>, state: &str) -> String {
    if state == "missing" { return "未配置".into(); }
    if state == "invalid" { return "值异常".into(); }
    match name {
        "rpc_privacy_enabled" => if value == Some(1) { "已启用 RPC 认证隐私" } else { "已禁用 RPC 认证隐私" }.into(),
        "restrict_driver_installation_to_admins" => if value == Some(1) { "仅管理员可安装驱动" } else { "允许非管理员安装驱动" }.into(),
        "no_warning_no_elevation_on_install" => if value == Some(1) { "已关闭警告与提权提示" } else { "保留警告与提权提示" }.into(),
        "update_prompt_settings" => if value == Some(1) { "已关闭更新警告与提权提示" } else { "保留更新警告与提权提示" }.into(),
        "disable_web_pnp_download" => if value == Some(1) { "已禁用 Web PnP 下载" } else { "允许 Web PnP 下载" }.into(),
        _ => "未配置".into(),
    }
}

pub fn print_security(snapshot: &Value) -> Value {
    let mut base_policies = Map::new();
    for name in PRINT_POLICY_NAMES {
        base_policies.insert((*name).to_string(), json!({"value": null, "state": "missing", "label": "未配置"}));
    }
    let mut result = json!({
        "ok": false, "error": "", "status": "ok", "spooler_present": false,
        "spooler_start": null, "spooler_start_label": "未知", "spooler_state": "unknown",
        "spooler_state_label": "未知", "policies": Value::Object(base_policies),
        "rpc_privacy_enabled": null, "rpc_privacy_label": "未配置",
        "restrict_driver_installation_to_admins": null,
        "restrict_driver_installation_label": "未配置",
        "no_warning_no_elevation_on_install": null,
        "no_warning_no_elevation_label": "未配置",
        "update_prompt_settings": null, "update_prompt_settings_label": "未配置",
        "disable_web_pnp_download": null, "disable_web_pnp_label": "未配置",
        "findings": [], "high_count": 0, "medium_count": 0, "low_count": 0,
        "info_count": 0, "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("打印安全配置快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取打印安全配置" } else { &text });
        return result;
    }
    let warnings = warnings_list(snapshot, "warnings", 300, false);
    let mut findings: Vec<Value> = Vec::new();
    let spooler_present = match snap.get("spooler_present") { Some(v) => py_truthy(Some(v)), None => true };
    let start = py_int(snap.get("spooler_start"));
    let (spooler_state, spooler_state_label, start_label) = if !spooler_present {
        ("missing", "未检测到 Spooler 服务（打印功能不可用或已移除）".to_string(), "未安装/缺失".to_string())
    } else {
        let sl = start_label(start);
        match start {
            Some(4) => ("disabled", "已禁用（打印攻击面关闭）".into(), sl),
            Some(2) => ("automatic", "自动启动".into(), sl),
            Some(3) => ("manual", "手动启动".into(), sl),
            Some(0) | Some(1) => ("boot", "随系统启动".into(), sl),
            _ => {
                if let Some(value) = start {
                    add_finding(&mut findings, "low", "spooler_start_invalid",
                        "Spooler 服务启动类型值异常",
                        format!("读取到未知的 Spooler 服务启动类型值：{value}。"),
                        "检查打印后台处理程序服务配置是否被异常修改。");
                }
                ("unknown", "启动类型未知".into(), sl)
            }
        }
    };

    let mut policy_values: Vec<(&str, Option<i64>, &'static str)> = Vec::new();
    let mut invalid_policies: Vec<&str> = Vec::new();
    for name in PRINT_POLICY_NAMES {
        let (state, value) = tri_state(snap.get(*name));
        if state == "invalid" { invalid_policies.push(name); }
        let label = print_policy_label(name, value, state);
        result["policies"][*name] = json!({"value": value, "state": state, "label": label});
        policy_values.push((name, value, state));
    }
    if !invalid_policies.is_empty() {
        add_finding(&mut findings, "low", "print_policy_invalid",
            "打印安全策略配置值异常",
            format!("以下打印策略值不是 0/1：{}；异常值可能被系统忽略。", invalid_policies.join("、")),
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议改为系统默认。");
    }
    let value_of = |name: &str| policy_values.iter().find(|(n, _, _)| *n == name).and_then(|(_, v, _)| *v);
    let rpc_privacy = value_of("rpc_privacy_enabled");
    let restrict_install = value_of("restrict_driver_installation_to_admins");
    let no_warning = value_of("no_warning_no_elevation_on_install");
    let update_prompt = value_of("update_prompt_settings");
    let disable_web_pnp = value_of("disable_web_pnp_download");
    if no_warning == Some(1) {
        add_finding(&mut findings, "high", "pointandprint_no_warning_elevation",
            "Point-and-Print 已关闭驱动安装警告与提权提示",
            "NoWarningNoElevationOnInstall=1 允许非管理员在安装打印驱动时不显示警告/不提权，属于 PrintNightmare 类打印驱动提权漏洞的高风险配置。",
            "删除或设为 0 该策略，并确保 RestrictDriverInstallationToAdministrators=1 且系统补丁已更新。");
    }
    if update_prompt == Some(1) {
        add_finding(&mut findings, "medium", "pointandprint_update_no_prompt",
            "Point-and-Print 已关闭驱动更新警告与提权提示",
            "UpdatePromptSettings=1 会在更新打印驱动时关闭警告与提权提示，可能被利用替换为恶意打印驱动。",
            "删除或设为 0 该策略，并限制打印驱动安装仅管理员可操作。");
    }
    if restrict_install == Some(0) {
        add_finding(&mut findings, "medium", "pointandprint_driver_install_unrestricted",
            "Point-and-Print 允许非管理员安装打印驱动",
            "RestrictDriverInstallationToAdministrators=0 显式允许非管理员安装/更新打印驱动，扩大打印驱动提权与恶意驱动加载面。",
            "建议将该策略设为 1（仅管理员可安装打印驱动）；如为兼容旧打印服务器确需放宽，请限制网络边界并确认补丁完整。");
    }
    if rpc_privacy == Some(0) {
        add_finding(&mut findings, "medium", "print_rpc_privacy_disabled",
            "打印 RPC 认证隐私级别已禁用",
            "RpcAuthnLevelPrivacyEnabled=0 关闭了打印后台处理程序 RPC 连接的认证隐私级别保护，可能增加打印 RPC 中继/提权风险。",
            "如系统补丁支持，建议删除该项或设为 1 启用 RPC 认证隐私级别。");
    }
    if disable_web_pnp == Some(0) {
        add_finding(&mut findings, "low", "print_web_pnp_allowed",
            "打印策略显式允许 Web PnP 驱动下载",
            "DisableWebPnPDownload=0 显式允许通过即插即用从网络下载打印驱动，可能引入不受信任驱动。",
            "如无 Web PnP 驱动下载需求，建议将 DisableWebPnPDownload 设为 1。");
    }
    sort_findings(&mut findings, &["title"]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    let state_of = |name: &str| policy_values.iter().find(|(n, _, _)| *n == name).map(|(_, _, s)| *s).unwrap_or("missing");
    result["ok"] = json!(true);
    result["status"] = json!(if high > 0 || medium > 0 { "warn" } else { "ok" });
    result["spooler_present"] = json!(spooler_present);
    result["spooler_start"] = json!(start);
    result["spooler_start_label"] = json!(start_label);
    result["spooler_state"] = json!(spooler_state);
    result["spooler_state_label"] = json!(spooler_state_label);
    result["rpc_privacy_enabled"] = json!(rpc_privacy);
    result["rpc_privacy_label"] = json!(print_policy_label("rpc_privacy_enabled", rpc_privacy, state_of("rpc_privacy_enabled")));
    result["restrict_driver_installation_to_admins"] = json!(restrict_install);
    result["restrict_driver_installation_label"] = json!(print_policy_label("restrict_driver_installation_to_admins", restrict_install, state_of("restrict_driver_installation_to_admins")));
    result["no_warning_no_elevation_on_install"] = json!(no_warning);
    result["no_warning_no_elevation_label"] = json!(print_policy_label("no_warning_no_elevation_on_install", no_warning, state_of("no_warning_no_elevation_on_install")));
    result["update_prompt_settings"] = json!(update_prompt);
    result["update_prompt_settings_label"] = json!(print_policy_label("update_prompt_settings", update_prompt, state_of("update_prompt_settings")));
    result["disable_web_pnp_download"] = json!(disable_web_pnp);
    result["disable_web_pnp_label"] = json!(print_policy_label("disable_web_pnp_download", disable_web_pnp, state_of("disable_web_pnp_download")));
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读检查打印后台处理程序 Spooler 启动类型、打印 RPC 隐私级别与 Point-and-Print 驱动安装/更新策略；不打印测试页、不安装或修改驱动、不修改注册表或服务。");
    result
}

// ------------------------------------------------------------------ recovery_readiness
pub fn recovery_readiness(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok", "vss_present": false,
        "vss_start": null, "vss_start_label": "未知", "swprv_present": false,
        "swprv_start": null, "swprv_start_label": "未知", "system_restore_disable_sr": null,
        "system_restore_label": "未配置禁用", "policy_disable_sr": null,
        "policy_disable_config": null, "winre_present": false, "winre_reagent_present": false,
        "winre_wim_present": false, "findings": [], "high_count": 0, "medium_count": 0,
        "low_count": 0, "info_count": 0, "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("恢复能力体检快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取恢复能力配置" } else { &text });
        return result;
    }
    let warnings = warnings_list(snapshot, "warnings", 300, false);
    let mut findings: Vec<Value> = Vec::new();
    let service_defs = [
        ("vss", "VSS", "卷影复制服务（VSS）", "系统还原与卷影副本依赖 VSS 服务；该服务默认通常为手动启动。"),
        ("swprv", "swprv", "卷影复制提供程序服务（swprv）", "系统还原与备份恢复依赖 swprv 服务；该服务默认通常为手动启动。"),
    ];
    let mut service_result: Vec<(&str, bool, Option<i64>, String)> = Vec::new();
    for (key, svc, label, context) in service_defs {
        let present_key = format!("{key}_present");
        let start_key = format!("{key}_start");
        let present = match snap.get(&present_key) { Some(v) => py_truthy(Some(v)), None => true };
        let start = py_int(snap.get(&start_key));
        let sl = start_label(start);
        service_result.push((key, present, start, sl.clone()));
        if !present {
            add_finding(&mut findings, "low", &format!("{key}_service_missing"),
                format!("未找到{label}"),
                format!("注册表缺少 {svc} 服务配置，恢复能力可能受限（如系统组件被精简或异常修改）。{context}"),
                "确认系统组件未被异常删除；如需系统还原/卷影副本，可运行系统文件修复并检查服务配置。");
        } else if start == Some(4) {
            add_finding(&mut findings, "low", &format!("{key}_service_disabled"),
                format!("{label}已被禁用"),
                format!("{svc} 服务启动类型为“已禁用”，系统还原/卷影副本/备份恢复能力可能不可用。{context}"),
                "如无特殊离线需求，建议将服务恢复为手动或自动启动，以保留勒索软件事件后的系统恢复能力。");
        } else if let Some(value) = start {
            if ![0, 1, 2, 3].contains(&value) {
                add_finding(&mut findings, "low", &format!("{key}_start_invalid"),
                    format!("{label}启动类型值异常"),
                    format!("读取到未知的 {svc} 启动类型值：{value}。"),
                    "检查服务配置是否被异常修改。");
            }
        }
    }
    let (sr_state, sr_value) = tri_state(snap.get("system_restore_disable_sr"));
    let (pol_state, pol_value) = tri_state(snap.get("policy_disable_sr"));
    let (cfg_state, cfg_value) = tri_state(snap.get("policy_disable_config"));
    let mut invalid_sr: Vec<&str> = Vec::new();
    if sr_state == "invalid" { invalid_sr.push("SystemRestore\\DisableSR"); }
    if pol_state == "invalid" { invalid_sr.push("Policies\\SystemRestore\\DisableSR"); }
    if cfg_state == "invalid" { invalid_sr.push("Policies\\SystemRestore\\DisableConfig"); }
    if !invalid_sr.is_empty() {
        add_finding(&mut findings, "low", "system_restore_value_invalid",
            "系统还原配置值异常",
            format!("以下系统还原配置不是 0/1：{}。异常值可能被系统忽略或产生非预期行为。", invalid_sr.join("、")),
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议恢复为系统默认。");
    }
    let mut disabled_sources: Vec<&str> = Vec::new();
    if sr_value == Some(1) { disabled_sources.push("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore\\DisableSR"); }
    if pol_value == Some(1) { disabled_sources.push("策略 DisableSR"); }
    if !disabled_sources.is_empty() {
        add_finding(&mut findings, "low", "system_restore_disabled",
            "系统还原被显式禁用",
            format!("检测到系统还原禁用配置（{}）；勒索软件加密/删除文件后无法通过系统还原点恢复。", disabled_sources.join("、")),
            "如非组织策略要求，建议启用系统还原并保留足够磁盘空间；这属于恢复能力加固建议，不代表已被入侵。");
    }
    if cfg_value == Some(1) {
        add_finding(&mut findings, "low", "system_restore_config_disabled",
            "系统还原配置界面被策略禁用",
            "DisableConfig=1 禁用了系统还原的配置入口，普通用户/管理员无法在界面调整还原设置。",
            "如无集中管理要求，建议移除此策略以便维护系统还原设置。");
    }
    let restore_label = if !disabled_sources.is_empty() {
        "已禁用".to_string()
    } else if sr_state == "missing" && pol_state == "missing" {
        "未配置禁用".to_string()
    } else {
        "已配置".to_string()
    };
    let winre_reagent = py_truthy(snap.get("winre_reagent_present"));
    let winre_wim = py_truthy(snap.get("winre_wim_present"));
    let winre_present = winre_reagent || winre_wim;
    if !winre_present {
        add_finding(&mut findings, "low", "winre_not_detected",
            "默认路径未检测到 Windows 恢复环境文件",
            "未在 %SystemRoot%\\System32\\Recovery 下检测到 ReAgent.xml 或 Winre.wim；恢复环境可能被禁用/迁移到自定义恢复分区。",
            "可在系统恢复设置中确认恢复环境是否可用；如已迁移到独立恢复分区，本提示可忽略。");
    }
    sort_findings(&mut findings, &["title"]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    let get_svc = |key: &str| -> (bool, Option<i64>, String) {
        service_result.iter().find(|(k, _, _, _)| *k == key)
            .map(|(_, p, s, l)| (*p, *s, l.clone()))
            .unwrap_or((true, None, "未知".into()))
    };
    let (vss_present, vss_start, vss_start_label) = get_svc("vss");
    let (swprv_present, swprv_start, swprv_start_label) = get_svc("swprv");
    result["ok"] = json!(true);
    result["status"] = json!(if high > 0 || medium > 0 { "warn" } else { "ok" });
    result["vss_present"] = json!(vss_present);
    result["vss_start"] = json!(vss_start);
    result["vss_start_label"] = json!(vss_start_label);
    result["swprv_present"] = json!(swprv_present);
    result["swprv_start"] = json!(swprv_start);
    result["swprv_start_label"] = json!(swprv_start_label);
    result["system_restore_disable_sr"] = json!(sr_value);
    result["policy_disable_sr"] = json!(pol_value);
    result["policy_disable_config"] = json!(cfg_value);
    result["system_restore_label"] = json!(restore_label);
    result["winre_present"] = json!(winre_present);
    result["winre_reagent_present"] = json!(winre_reagent);
    result["winre_wim_present"] = json!(winre_wim);
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读检查 VSS/swprv 服务启动类型、系统还原禁用策略与默认路径 Windows 恢复环境文件；不调用 vssadmin/rstrui/reagentc，不创建或删除还原点，不修改服务、注册表或卷。");
    result
}
