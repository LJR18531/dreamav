//! Rust analyzers for Security Suite batch 1.11:
//! uninstall-leftover analysis, disk health and certificate trust-store audit.
//!
//! As with earlier batches, the Python layer only collects OS facts / parses
//! edge formats (registry paths, filesystem existence, certificate timestamps)
//! and keeps a semantically identical fallback. All rule decisions, scoring,
//! aggregation, sorting and limits are produced here.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Value, json};

use super::common::{clean_value, py_int, py_truthy};

fn trunc(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn str_at<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn bool_at(value: &Value, key: &str) -> bool {
    value.get(key).map(|v| py_truthy(Some(v))).unwrap_or(false)
}

// ============================================================================
// 1. Uninstall leftover registry-entry analysis
// ============================================================================

fn uninstall_analyze_entry(entry: &Value) -> Value {
    let hive = str_at(entry, "hive");
    let subkey = str_at(entry, "subkey");
    let key_id = str_at(entry, "key_id");
    let display = str_at(entry, "display_name");
    let display_version = str_at(entry, "display_version");
    let publisher = str_at(entry, "publisher");
    let install_location = str_at(entry, "install_location");
    let uninstall_string = str_at(entry, "uninstall_string");
    let estimated = py_int(entry.get("estimated_size_kb")).unwrap_or(0).max(0);
    let system_entry = bool_at(entry, "system_entry");
    let key_invalid = bool_at(entry, "key_invalid");
    let install_present = !install_location.is_empty();
    let install_exists = bool_at(entry, "install_exists");
    let exe_present = bool_at(entry, "exe_present");
    let exe_exists = bool_at(entry, "exe_exists");
    let command_present = bool_at(entry, "command_present");
    let uninstall_msi = bool_at(entry, "uninstall_msi");
    let quiet_msi = bool_at(entry, "quiet_msi");

    let mut result = json!({
        "key_id": key_id,
        "hive": hive,
        "subkey": subkey,
        "display_name": display,
        "display_version": display_version,
        "publisher": publisher,
        "install_location": install_location,
        "uninstall_string": uninstall_string,
        "estimated_size_kb": estimated,
        "stale": false,
        "removable": false,
        "incomplete": false,
        "reasons": [],
    });
    if display.is_empty() || system_entry {
        result["skipped"] = json!(true);
        result["skip_reason"] = json!("系统组件/更新/无显示名称项");
        return result;
    }
    if !key_id.is_empty() && key_invalid {
        result["skipped"] = json!(true);
        result["skip_reason"] = json!("键名不受支持");
        return result;
    }

    let mut reasons: Vec<String> = Vec::new();
    let mut install_missing = false;
    if install_present {
        if !install_exists {
            install_missing = true;
            reasons.push("InstallLocation 指向的目录不存在".to_string());
        }
    }
    let mut exe_missing = false;
    if exe_present && !exe_exists {
        exe_missing = true;
        reasons.push("卸载程序文件不存在".to_string());
    }
    let removable_allowed = !key_id.is_empty();

    if exe_missing && install_present && !install_missing {
        result["incomplete"] = json!(true);
        result["reasons"] = json!(["卸载程序文件不存在，但安装目录仍存在，暂不判定为可清理残留"]);
    } else if exe_missing && (!install_present || install_missing) {
        result["stale"] = json!(true);
        result["removable"] = json!(removable_allowed);
        result["reasons"] = json!(reasons);
    } else if install_missing || !install_present {
        if !command_present {
            if install_missing {
                result["stale"] = json!(true);
                result["removable"] = json!(removable_allowed);
                result["reasons"] = json!(reasons);
            } else {
                result["incomplete"] = json!(true);
                result["reasons"] = json!(["未登记安装目录与卸载命令，无法判定是否残留"]);
            }
        } else if exe_exists {
            result["incomplete"] = json!(true);
            result["reasons"] = json!(["安装目录不存在，但卸载程序文件仍存在，可使用系统卸载功能"]);
        } else if uninstall_msi || quiet_msi {
            result["incomplete"] = json!(true);
            result["reasons"] = json!(["卸载命令由 Windows Installer（msiexec）管理，暂不判定为残留"]);
        } else if install_missing {
            result["incomplete"] = json!(true);
            result["reasons"] = json!(["安装目录不存在，但存在无法校验的卸载命令，暂不判定为残留"]);
        } else {
            result["incomplete"] = json!(true);
            result["reasons"] = json!(["未登记安装目录，卸载命令无法校验，无法判定是否残留"]);
        }
    }
    result
}

pub fn uninstall_leftover(snapshot: &Value) -> Value {
    let entries = snapshot
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if bool_at(snapshot, "single") {
        let result = entries
            .first()
            .map(uninstall_analyze_entry)
            .unwrap_or(Value::Null);
        return json!({"ok": true, "result": result});
    }
    let analyzed: Vec<Value> = entries.iter().map(uninstall_analyze_entry).collect();
    let usable: Vec<&Value> = analyzed
        .iter()
        .filter(|item| !bool_at(item, "skipped"))
        .collect();
    let mut stale: Vec<Value> = usable
        .iter()
        .filter(|item| bool_at(item, "stale"))
        .map(|item| (*item).clone())
        .collect();
    let incomplete_count = usable
        .iter()
        .filter(|item| bool_at(item, "incomplete"))
        .count();
    stale.sort_by(|a, b| {
        let na = str_at(a, "display_name").to_lowercase();
        let nb = str_at(b, "display_name").to_lowercase();
        na.cmp(&nb)
            .then_with(|| str_at(a, "key_id").cmp(str_at(b, "key_id")))
    });
    let stale_count = stale.len();
    let limited: Vec<Value> = stale.into_iter().take(300).collect();
    json!({
        "ok": true,
        "stale": limited,
        "stale_count": stale_count,
        "incomplete_count": incomplete_count,
        "checked_count": usable.len(),
        "note": "仅删除选中的残留卸载登记项（先备份）；不删除任何磁盘文件或文件夹。",
        "generated_at": snapshot.get("generated_at").cloned().unwrap_or(json!(0.0)),
    })
}

// ============================================================================
// 2. Disk / volume health audit
// ============================================================================

const MIN_SPACE_VOLUME_BYTES: i64 = 256 * 1024 * 1024;

fn py_text(value: Option<&Value>, limit: usize) -> String {
    let Some(value) = value else {
        return String::new();
    };
    let text = match value {
        Value::Null => String::new(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                return String::new();
            }
        }
        Value::Number(n) => {
            if n.as_f64() == Some(0.0) {
                return String::new();
            }
            n.to_string()
        }
        Value::String(s) => s.clone(),
        Value::Array(a) => {
            if a.is_empty() {
                String::new()
            } else {
                let parts: Vec<String> = a.iter().map(|x| clean_value(Some(x), 4096)).collect();
                format!("[{}]", parts.join(", "))
            }
        }
        Value::Object(o) => {
            if o.is_empty() {
                String::new()
            } else {
                value.to_string()
            }
        }
    };
    let filtered: String = text
        .chars()
        .filter(|ch| *ch >= ' ' || *ch == '\t')
        .collect();
    filtered.trim().chars().take(limit).collect()
}

fn pick_text(raw: &Value, keys: &[&str], limit: usize) -> String {
    for key in keys {
        if let Some(value) = raw.get(*key) {
            if py_truthy(Some(value)) {
                return py_text(Some(value), limit);
            }
        }
    }
    String::new()
}

fn disk_to_int(value: Option<&Value>) -> i64 {
    match value {
        None | Some(Value::Null) => 0,
        Some(Value::Bool(b)) => {
            if *b { 1 } else { 0 }
        }
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).unwrap_or(0)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() { f.trunc() as i64 } else { 0 }
            } else {
                0
            }
        }
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                0
            } else {
                match t.parse::<f64>() {
                    Ok(f) if f.is_finite() => f.trunc() as i64,
                    _ => 0,
                }
            }
        }
        _ => 0,
    }
}

fn format_size(size: i64) -> String {
    let mut n = size.max(0) as f64;
    if n < 1024.0 {
        return format!("{} B", n as i64);
    }
    for unit in ["KB", "MB", "GB", "TB"] {
        n /= 1024.0;
        if n < 1024.0 || unit == "TB" {
            return if n >= 100.0 {
                format!("{:.0} {unit}", n)
            } else {
                format!("{:.1} {unit}", n)
            };
        }
    }
    format!("{} B", size.max(0))
}

fn normalize_op_status(value: Option<&Value>) -> (String, Vec<String>) {
    let mut parts: Vec<String> = Vec::new();
    if let Some(Value::Array(items)) = value {
        for item in items {
            let part = py_text(Some(item), 60);
            if !part.is_empty() {
                parts.push(part);
            }
        }
    } else if value.is_some() && !matches!(value, Some(Value::Null)) {
        let text = py_text(value, 200).replace(';', ",");
        for part in text.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
        }
    }
    (parts.join(", "), parts)
}

fn normalize_disk(raw: &Value) -> Option<Value> {
    if !raw.is_object() {
        return None;
    }
    let name = pick_text(raw, &["friendly_name", "FriendlyName", "name", "Name"], 160);
    let health = pick_text(raw, &["health_status", "HealthStatus", "health"], 60);
    let op_raw = if raw.get("operational_status").is_some() {
        raw.get("operational_status")
    } else {
        raw.get("OperationalStatus")
    };
    let (op_text, op_parts) = normalize_op_status(op_raw);
    let size = disk_to_int(Some(
        if raw.get("size").is_some() { raw.get("size").unwrap() } else { raw.get("Size").unwrap_or(&Value::Null) },
    ))
    .max(0);
    let media = pick_text(raw, &["media_type", "MediaType", "media"], 40);
    if name.is_empty() && health.is_empty() && size == 0 {
        return None;
    }
    let bus_type = pick_text(raw, &["bus_type", "BusType"], 40);
    Some(json!({
        "name": if name.is_empty() { "未命名物理磁盘".to_string() } else { name },
        "media_type": media,
        "health_status": if health.is_empty() { "Unknown".to_string() } else { health },
        "operational_status": if op_text.is_empty() { "Unknown".to_string() } else { op_text },
        "operational_parts": op_parts,
        "size": size,
        "size_text": format_size(size),
        "bus_type": bus_type,
    }))
}

fn normalize_drive_letter(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    match value {
        Value::Null | Value::Bool(_) => String::new(),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                if let Some(code) = n.as_i64() {
                    if (65..=90).contains(&code) || (97..=122).contains(&code) {
                        return char::from_u32(code as u32)
                            .map(|c| c.to_uppercase().collect())
                            .unwrap_or_default();
                    }
                }
            }
            String::new()
        }
        Value::String(_) => {
            let text = py_text(Some(value), 8);
            let stripped = text.trim_end_matches(|c| c == ':' || c == '\\' || c == '/');
            let stripped = stripped.trim();
            let mut chars = stripped.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                if ch.is_alphabetic() {
                    return ch.to_uppercase().collect();
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn parse_optional_int(value: &Value) -> Option<i64> {
    match value {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok()
            } else {
                n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            t.parse::<f64>().ok().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)
        }
        _ => None,
    }
}

fn py_round1(value: f64) -> f64 {
    format!("{:.1}", value).parse::<f64>().unwrap_or(value)
}

fn normalize_volume(raw: &Value) -> Option<Value> {
    if !raw.is_object() {
        return None;
    }
    let drive = normalize_drive_letter(if raw.get("drive_letter").is_some() {
        raw.get("drive_letter")
    } else {
        raw.get("DriveLetter")
    });
    let name = pick_text(raw, &["friendly_name", "FriendlyName", "name", "Name"], 160);
    let file_system = pick_text(raw, &["file_system", "FileSystem"], 40);
    let drive_type = pick_text(raw, &["drive_type", "DriveType"], 40);
    let health = pick_text(raw, &["health_status", "HealthStatus", "health"], 60);
    let op_raw = if raw.get("operational_status").is_some() {
        raw.get("operational_status")
    } else {
        raw.get("OperationalStatus")
    };
    let (op_text, op_parts) = normalize_op_status(op_raw);
    let size = disk_to_int(Some(
        if raw.get("size").is_some() { raw.get("size").unwrap() } else { raw.get("Size").unwrap_or(&Value::Null) },
    ))
    .max(0);
    let mut rem_raw: Option<&Value> = if raw.get("size_remaining").is_some() {
        raw.get("size_remaining")
    } else {
        raw.get("SizeRemaining")
    };
    let is_missing = |v: Option<&Value>| v.is_none() || matches!(v, Some(Value::Null));
    if is_missing(rem_raw) && raw.get("free_space").is_some() {
        rem_raw = raw.get("free_space");
    }
    if is_missing(rem_raw) && raw.get("FreeSpace").is_some() {
        rem_raw = raw.get("FreeSpace");
    }
    let mut remaining: Option<i64> = None;
    if let Some(value) = rem_raw {
        if !matches!(value, Value::Null | Value::Bool(_)) {
            remaining = parse_optional_int(value).map(|v| v.max(0));
        }
    }
    if let (Some(rem), true) = (remaining, size > 0) {
        if rem > size {
            remaining = Some(size);
        }
    }
    if drive.is_empty() && name.is_empty() && size <= 0 {
        return None;
    }
    let label = if !drive.is_empty() {
        format!("{drive}:")
    } else if !name.is_empty() {
        name.clone()
    } else {
        "未挂载卷".to_string()
    };
    let mut free_ratio: Option<f64> = None;
    let mut free_percent: Option<f64> = None;
    if let (Some(rem), true) = (remaining, size > 0) {
        let ratio = (rem as f64 / size as f64).clamp(0.0, 1.0);
        free_ratio = Some(ratio);
        free_percent = Some(py_round1(ratio * 100.0));
    }
    let free_text = remaining.map(format_size).unwrap_or_default();
    Some(json!({
        "drive_letter": drive,
        "label": label,
        "friendly_name": name,
        "file_system": file_system,
        "drive_type": if drive_type.is_empty() { "Unknown".to_string() } else { drive_type },
        "health_status": if health.is_empty() { "Unknown".to_string() } else { health },
        "operational_status": if op_text.is_empty() { "Unknown".to_string() } else { op_text },
        "operational_parts": op_parts,
        "size": size,
        "size_text": format_size(size),
        "size_remaining": remaining,
        "free_text": free_text,
        "free_ratio": free_ratio,
        "free_percent": free_percent,
    }))
}

fn health_finding(health: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let low = health.to_lowercase();
    if low.is_empty() || matches!(low.as_str(), "healthy" | "ok" | "unknown") {
        return None;
    }
    if ["unhealthy", "failed", "critical", "error", "bad"].iter().any(|w| low.contains(w)) {
        return Some(("high", "disk_health_failed", "磁盘健康状态异常"));
    }
    if ["warning", "degraded"].iter().any(|w| low.contains(w)) {
        return Some(("medium", "disk_health_warning", "磁盘健康状态为警告"));
    }
    None
}

fn severity_rank(severity: &str) -> i32 {
    match severity {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn operational_finding(parts: &[String]) -> Option<(String, String, String)> {
    let mut best: Option<(String, String, String)> = None;
    for part in parts {
        let key: String = part
            .to_lowercase()
            .chars()
            .filter(|ch| ch.is_alphanumeric())
            .collect();
        let severity = match key.as_str() {
            "predictivefailure" | "lostcommunication" | "offline" | "failed" | "error" => "high",
            "degraded" | "stressed" => "medium",
            _ => continue,
        };
        let candidate = (
            severity.to_string(),
            "disk_operational_issue".to_string(),
            format!("运行状态异常：{part}"),
        );
        let replace = match &best {
            None => true,
            Some(current) => severity_rank(severity) > severity_rank(&current.0),
        };
        if replace {
            best = Some(candidate);
        }
    }
    best
}

fn disk_add_finding(
    findings: &mut Vec<Value>,
    seen: &mut HashSet<(String, String)>,
    severity: &str,
    code: &str,
    target: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    advice: impl Into<String>,
) {
    let key = (code.to_string(), target.to_lowercase());
    if !seen.insert(key) {
        return;
    }
    let label = match severity {
        "high" => "高关注",
        "medium" => "需关注",
        "low" => "提示",
        "info" => "信息",
        other => other,
    };
    findings.push(json!({
        "severity": severity,
        "severity_label": label,
        "code": code,
        "target": target,
        "title": title.into(),
        "detail": detail.into(),
        "advice": advice.into(),
    }));
}

fn as_dict_list(value: Option<&Value>) -> Vec<Value> {
    match value {
        Some(Value::Object(_)) => value.cloned().into_iter().collect(),
        Some(Value::Array(items)) => items.iter().filter(|x| x.is_object()).cloned().collect(),
        _ => Vec::new(),
    }
}

pub fn disk_health(snapshot: &Value) -> Value {
    let raw_disks = as_dict_list(snapshot.get("disks"));
    let raw_volumes = as_dict_list(snapshot.get("volumes"));
    let mut norm_disks: Vec<Value> = Vec::new();
    for item in &raw_disks {
        if let Some(norm) = normalize_disk(item) {
            norm_disks.push(norm);
        }
    }
    let mut norm_volumes: Vec<Value> = Vec::new();
    let mut seen_volumes: HashSet<(String, String, i64)> = HashSet::new();
    for item in &raw_volumes {
        if let Some(norm) = normalize_volume(item) {
            let key = (
                str_at(&norm, "drive_letter").to_lowercase(),
                str_at(&norm, "label").to_lowercase(),
                py_int(norm.get("size")).unwrap_or(0),
            );
            if seen_volumes.insert(key) {
                norm_volumes.push(norm);
            }
        }
    }
    let mut findings: Vec<Value> = Vec::new();
    let mut seen_findings: HashSet<(String, String)> = HashSet::new();
    for disk in &norm_disks {
        let name = str_at(disk, "name");
        let target = format!("disk:{name}");
        let health_status = str_at(disk, "health_status");
        let op_status = str_at(disk, "operational_status");
        let size_text = str_at(disk, "size_text");
        let health_info = health_finding(health_status);
        if let Some((severity, code, label)) = health_info {
            disk_add_finding(
                &mut findings,
                &mut seen_findings,
                severity,
                code,
                &target,
                format!("{label}：{name}"),
                format!("物理磁盘 {name} 的健康状态为 {health_status}，运行状态：{op_status}，容量：{size_text}。"),
                "请立即备份重要数据，检查磁盘连接/固件与厂商诊断工具；若状态持续异常请考虑更换磁盘。",
            );
        }
        let parts: Vec<String> = disk
            .get("operational_parts")
            .and_then(Value::as_array)
            .map(|items| items.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect())
            .unwrap_or_default();
        if health_info.is_none() {
            if let Some((severity, code, label)) = operational_finding(&parts) {
                disk_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    &severity,
                    &code,
                    &target,
                    format!("物理磁盘{label}：{name}"),
                    format!("物理磁盘 {name} 的运行状态包含异常项：{op_status}。"),
                    "请检查磁盘连接、存储控制器驱动与事件日志；重要数据请先备份，必要时联系硬件厂商诊断。",
                );
            }
        }
    }
    for vol in &norm_volumes {
        let label_name = str_at(vol, "label");
        let drive = str_at(vol, "drive_letter");
        let target = format!("volume:{}", if drive.is_empty() { label_name } else { drive });
        let health_status = str_at(vol, "health_status");
        let op_status = str_at(vol, "operational_status");
        let failure = health_finding(health_status);
        if let Some((severity, code, label)) = failure {
            disk_add_finding(
                &mut findings,
                &mut seen_findings,
                severity,
                code,
                &target,
                format!("{label}：{label_name}"),
                format!("卷 {label_name} 的健康状态为 {health_status}，运行状态：{op_status}。"),
                "请先备份重要数据并检查磁盘硬件与文件系统状态；本工具不会自动运行修复命令。",
            );
        }
        let parts: Vec<String> = vol
            .get("operational_parts")
            .and_then(Value::as_array)
            .map(|items| items.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect())
            .unwrap_or_default();
        if failure.is_none() {
            if let Some((severity, code, label)) = operational_finding(&parts) {
                disk_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    &severity,
                    &code,
                    &target,
                    format!("卷{label}：{label_name}"),
                    format!("卷 {label_name} 的运行状态包含异常项：{op_status}。"),
                    "请检查磁盘连接与事件日志，重要数据请先备份。",
                );
            }
        }
        let size = py_int(vol.get("size")).unwrap_or(0);
        let free_ratio = vol.get("free_ratio").and_then(Value::as_f64);
        let Some(ratio) = free_ratio else {
            continue;
        };
        if size <= 0 {
            continue;
        }
        let drive_type_low = str_at(vol, "drive_type").to_lowercase();
        if drive.is_empty()
            || matches!(drive_type_low.as_str(), "cd-rom" | "cdrom" | "removable" | "network" | "5" | "ram disk")
        {
            continue;
        }
        if !matches!(drive_type_low.as_str(), "fixed" | "local" | "3" | "unknown" | "") {
            continue;
        }
        if size < MIN_SPACE_VOLUME_BYTES {
            continue;
        }
        let percent = vol.get("free_percent").and_then(Value::as_f64).unwrap_or(0.0);
        let (severity, code) = if ratio < 0.05 {
            ("high", "low_disk_space")
        } else if ratio < 0.10 {
            ("medium", "low_disk_space")
        } else if ratio < 0.15 {
            ("low", "low_disk_space")
        } else {
            continue;
        };
        disk_add_finding(
            &mut findings,
            &mut seen_findings,
            severity,
            code,
            &target,
            format!("磁盘剩余空间偏低：{label_name} 剩余 {:.1}%", percent),
            format!(
                "卷 {label_name} 总容量 {}，剩余 {}（{:.1}%）。",
                str_at(vol, "size_text"),
                str_at(vol, "free_text"),
                percent
            ),
            "建议清理临时文件、卸载不用的程序或迁移大文件，保持至少 15% 可用空间以保证系统更新与日志正常。",
        );
    }
    let mut error_list: Vec<String> = Vec::new();
    if let Some(Value::Array(items)) = snapshot.get("errors") {
        for item in items {
            let text = match item {
                Value::String(s) => s.clone(),
                Value::Bool(b) => if *b { "True".to_string() } else { "False".to_string() },
                Value::Number(n) => n.to_string(),
                Value::Null => "None".to_string(),
                other => other.to_string(),
            };
            if !text.trim().is_empty() {
                error_list.push(trunc(&text, 300));
            }
        }
    }
    findings.sort_by(|a, b| {
        let ra = severity_rank(str_at(a, "severity"));
        let rb = severity_rank(str_at(b, "severity"));
        rb.cmp(&ra)
            .then_with(|| str_at(a, "target").to_lowercase().cmp(&str_at(b, "target").to_lowercase()))
            .then_with(|| str_at(a, "code").cmp(str_at(b, "code")))
    });
    let high_count = findings.iter().filter(|f| str_at(f, "severity") == "high").count();
    let medium_count = findings.iter().filter(|f| str_at(f, "severity") == "medium").count();
    let low_count = findings.iter().filter(|f| str_at(f, "severity") == "low").count();
    let finding_count = findings.len();
    let limited_findings: Vec<Value> = findings.into_iter().take(200).collect();
    let warnings: Vec<String> = error_list.iter().take(5).map(|e| format!("部分磁盘/卷查询失败：{e}")).collect();
    json!({
        "ok": true,
        "status": if high_count > 0 || medium_count > 0 { "warn" } else { "ok" },
        "disks": norm_disks.iter().take(200).cloned().collect::<Vec<_>>(),
        "disk_count": norm_disks.len(),
        "volumes": norm_volumes.iter().take(300).cloned().collect::<Vec<_>>(),
        "volume_count": norm_volumes.len(),
        "findings": limited_findings,
        "finding_count": finding_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "errors": error_list,
        "warnings": warnings,
        "note": "只读查询物理磁盘与卷的健康/容量信息，并给出备份或清理建议；不运行 chkdsk/format/clean，不初始化磁盘，不修改分区或卷。",
    })
}

// ============================================================================
// 3. Certificate trust-store audit
// ============================================================================

fn store_label(store: &str) -> String {
    match store {
        "LocalMachine\\Root" => "本地计算机受信任根证书".to_string(),
        "LocalMachine\\CA" => "本地计算机中间证书".to_string(),
        "CurrentUser\\Root" => "当前用户受信任根证书".to_string(),
        "CurrentUser\\CA" => "当前用户中间证书".to_string(),
        _ => store.to_string(),
    }
}

fn cert_priority(code: &str) -> (&'static str, i32) {
    match code {
        "weak_signature_md5" => ("high", 4),
        "trusted_cert_private_key" => ("medium", 3),
        "certificate_expiring_soon" => ("medium", 3),
        "certificate_not_yet_valid" => ("low", 2),
        _ => ("low", 0),
    }
}

fn sev_label(sev: &str) -> String {
    match sev {
        "high" => "高关注".to_string(),
        "medium" => "需关注".to_string(),
        "low" => "提示".to_string(),
        "info" => "信息".to_string(),
        other => other.to_string(),
    }
}

fn cert_add_finding(
    findings: &mut Vec<Value>,
    seen: &mut HashSet<(String, String, String)>,
    severity: &str,
    code: &str,
    store: &str,
    cert_key: &str,
    title: &str,
    detail: &str,
    advice: &str,
) {
    let scope = if cert_key == "__store__" { store.to_lowercase() } else { String::new() };
    let key = (scope, cert_key.to_lowercase(), code.to_string());
    if !seen.insert(key) {
        return;
    }
    findings.push(json!({
        "severity": severity,
        "severity_label": sev_label(severity),
        "code": code,
        "store": store,
        "store_label": store_label(store),
        "certificate_key": trunc(cert_key, 120),
        "title": trunc(title, 260),
        "detail": trunc(detail, 600),
        "advice": trunc(advice, 300),
    }));
}

fn cert_ts(value: Option<&Value>) -> Option<f64> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => n.as_f64(),
        _ => None,
    }
}

pub fn cert_health(snapshot: &Value) -> Value {
    let now = snapshot.get("now").and_then(Value::as_f64).unwrap_or(0.0);
    let certs = snapshot
        .get("certificates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut findings: Vec<Value> = Vec::new();
    let mut seen_findings: HashSet<(String, String, String)> = HashSet::new();
    let mut summaries: BTreeMap<String, Value> = BTreeMap::new();
    let mut expired_samples: HashMap<String, Vec<String>> = HashMap::new();
    let mut unknown_samples: HashMap<String, Vec<String>> = HashMap::new();
    let mut invalid_time_count: i64 = 0;

    let mut cert_meta: Vec<Value> = Vec::new();
    for cert in &certs {
        let store = str_at(cert, "store").to_string();
        if !summaries.contains_key(&store) {
            summaries.insert(
                store.clone(),
                json!({
                    "store": store,
                    "store_label": store_label(&store),
                    "certificate_count": 0,
                    "expired_count": 0,
                    "expiring_count": 0,
                    "not_yet_valid_count": 0,
                    "unknown_expiry_count": 0,
                    "md5_count": 0,
                    "sha1_count": 0,
                    "private_key_count": 0,
                    "attention_count": 0,
                }),
            );
        }
        let key = str_at(cert, "key").to_string();
        let subject = str_at(cert, "subject").to_string();
        let label = format!("{}：{}", store_label(&store), trunc(&subject, 110));
        let not_before_ts = cert_ts(cert.get("not_before_ts"));
        let not_after_ts = cert_ts(cert.get("not_after_ts"));
        let days_left = py_int(cert.get("days_left"));
        let algorithm = str_at(cert, "signature_algorithm").to_string();
        let alg_low = algorithm.to_lowercase();
        let has_private_key = bool_at(cert, "has_private_key");
        let is_md5 = alg_low.contains("md5") || alg_low.contains("md4") || alg_low.contains("md2");
        let is_sha1 = !is_md5 && (alg_low.contains("sha1") || alg_low.contains("sha-1"));
        let is_expired = matches!(not_after_ts, Some(ts) if ts <= now);
        let is_unknown = not_after_ts.is_none();
        let is_future = matches!(not_before_ts, Some(ts) if ts > now + 300.0);
        let mut codes: Vec<String> = Vec::new();
        let mut severities: Vec<String> = Vec::new();

        if let Some(summary) = summaries.get_mut(&store) {
            summary["certificate_count"] = json!(summary["certificate_count"].as_i64().unwrap_or(0) + 1);
            if is_md5 {
                summary["md5_count"] = json!(summary["md5_count"].as_i64().unwrap_or(0) + 1);
            } else if is_sha1 {
                summary["sha1_count"] = json!(summary["sha1_count"].as_i64().unwrap_or(0) + 1);
            }
            if has_private_key {
                summary["private_key_count"] = json!(summary["private_key_count"].as_i64().unwrap_or(0) + 1);
            }
            if is_unknown {
                invalid_time_count += 1;
                summary["unknown_expiry_count"] = json!(summary["unknown_expiry_count"].as_i64().unwrap_or(0) + 1);
            } else if is_expired {
                summary["expired_count"] = json!(summary["expired_count"].as_i64().unwrap_or(0) + 1);
            } else if is_future {
                summary["not_yet_valid_count"] = json!(summary["not_yet_valid_count"].as_i64().unwrap_or(0) + 1);
            } else if days_left.is_some() && days_left.unwrap() <= 30 {
                summary["expiring_count"] = json!(summary["expiring_count"].as_i64().unwrap_or(0) + 1);
            }
        }

        let mut add = |severity: &str, code: &str, title: String, detail: String, advice: String| {
            cert_add_finding(&mut findings, &mut seen_findings, severity, code, &store, &key, &title, &detail, &advice);
            codes.push(code.to_string());
            severities.push(severity.to_string());
        };

        if is_unknown {
            unknown_samples.entry(store.clone()).or_default().push(trunc(&subject, 120));
        } else if is_expired {
            expired_samples.entry(store.clone()).or_default().push(trunc(&subject, 120));
        } else if is_future {
            let nb = str_at(cert, "not_before");
            add(
                "low",
                "certificate_not_yet_valid",
                format!("{label} 尚未生效"),
                format!("证书生效时间为 {nb}，晚于当前时间。"),
                "确认系统时间是否正确；若为预置证书请确认部署来源。".to_string(),
            );
        } else {
            if let Some(dl) = days_left {
                if dl <= 30 {
                    let days = dl.max(0);
                    let na = str_at(cert, "not_after");
                    add(
                        "medium",
                        "certificate_expiring_soon",
                        format!("{label} 将在 {days} 天内到期"),
                        format!("证书到期时间 {na}（剩余约 {days} 天）。"),
                        "确认该证书是否仍在使用；如为内部根/中间证书或业务证书，请提前安排续期或更新。".to_string(),
                    );
                }
            }
            if is_md5 {
                let alg = if algorithm.is_empty() { "未知" } else { algorithm.as_str() };
                add(
                    "high",
                    "weak_signature_md5",
                    format!("{label} 使用弱签名算法"),
                    format!("证书签名算法为 {alg}；MD5/MD4/MD2 已不具备抗碰撞安全性。"),
                    "请核实该证书来源；受信任根/中间证书不应使用 MD5 签名，建议由管理员评估移除并更换可信证书。".to_string(),
                );
            }
            if has_private_key {
                add(
                    "medium",
                    "trusted_cert_private_key",
                    format!("{label} 在信任库中包含私钥"),
                    "受信任根/中间证书存储中的证书带有私钥；如果该证书被用于签发其他证书，私钥泄露可能导致信任链被伪造。".to_string(),
                    "确认是否为有意部署的内部根/测试证书；如非必要，请由管理员将私钥移至受保护位置或移除该证书。".to_string(),
                );
            }
        }
        if !codes.is_empty() {
            if let Some(summary) = summaries.get_mut(&store) {
                summary["attention_count"] = json!(summary["attention_count"].as_i64().unwrap_or(0) + 1);
            }
        }
        let mut primary = String::new();
        let mut best_priority = -1i32;
        for code in &codes {
            let priority = cert_priority(code).1;
            if priority > best_priority {
                best_priority = priority;
                primary = code.clone();
            }
        }
        let (severity, status_label) = if primary.is_empty() {
            ("none", "正常".to_string())
        } else {
            let (sev, _) = cert_priority(&primary);
            (sev, sev_label(sev))
        };
        cert_meta.push(json!({
            "source": cert,
            "codes": codes,
            "severities": severities,
            "status": if primary.is_empty() { "ok".to_string() } else { primary.clone() },
            "status_label": if primary.is_empty() { "正常".to_string() } else { status_label },
            "severity": severity,
        }));
    }

    for (store, summary) in &summaries {
        let expired_count = summary["expired_count"].as_i64().unwrap_or(0);
        if expired_count > 0 {
            let samples = expired_samples.get(store).cloned().unwrap_or_default();
            let sample_text = samples.iter().take(3).cloned().collect::<Vec<_>>().join("；");
            let title = format!("{}中有 {expired_count} 张已过期证书", store_label(store));
            let detail = format!(
                "{store} 中有 {expired_count} 张证书已过期（通常为旧根证书或旧中间证书），例如：{sample_text}。已过期证书不会作为有效信任链，通常只影响旧站点兼容性。"
            );
            cert_add_finding(&mut findings, &mut seen_findings, "low", "expired_certificates", store, "__store__", &title, &detail, "确认没有业务依赖后，可在 certlm.msc/certmgr.msc 中由管理员人工评估是否清理；本工具不修改证书存储。");
        }
        let unknown_count = summary["unknown_expiry_count"].as_i64().unwrap_or(0);
        if unknown_count > 0 {
            let samples = unknown_samples.get(store).cloned().unwrap_or_default();
            let sample_text = samples.iter().take(3).cloned().collect::<Vec<_>>().join("；");
            let title = format!("{}中有 {unknown_count} 张证书有效期无法解析", store_label(store));
            let detail = format!(
                "{store} 中有 {unknown_count} 张证书的 NotAfter 缺失或格式无法解析，例如：{sample_text}。"
            );
            cert_add_finding(&mut findings, &mut seen_findings, "low", "unknown_expiry_certificates", store, "__store__", &title, &detail, "可使用 certutil 或证书管理器核对这些证书的有效期；本工具不会修改或删除证书。");
        }
        let sha1_count = summary["sha1_count"].as_i64().unwrap_or(0);
        if sha1_count > 0 {
            let title = format!("{}存在 {sha1_count} 张 SHA1 签名证书", store_label(store));
            let detail = format!(
                "{store} 中共有 {sha1_count} 张 SHA1 签名证书；内置旧根证书使用 SHA1 较常见，仅作信息提示，不逐条告警。"
            );
            cert_add_finding(&mut findings, &mut seen_findings, "low", "legacy_sha1_certificates", store, "__store__", &title, &detail, "如为单位自建证书，建议逐步迁移到 SHA-256 及以上签名算法；内置根证书请跟随系统更新。");
        }
    }

    let mut attention: Vec<Value> = Vec::new();
    let mut seen_items: HashSet<String> = HashSet::new();
    for meta in &cert_meta {
        let codes = meta["codes"].as_array().cloned().unwrap_or_default();
        if codes.is_empty() {
            continue;
        }
        let cert = &meta["source"];
        let key_low = str_at(cert, "key").to_lowercase();
        if !seen_items.insert(key_low) {
            continue;
        }
        attention.push(meta.clone());
    }
    attention.sort_by(|a, b| {
        let ca = &a["source"];
        let cb = &b["source"];
        let ra = severity_rank(str_at(a, "severity"));
        let rb = severity_rank(str_at(b, "severity"));
        let da = py_int(ca.get("days_left")).unwrap_or(999999);
        let db = py_int(cb.get("days_left")).unwrap_or(999999);
        rb.cmp(&ra)
            .then_with(|| (-da).cmp(&(-db)))
            .then_with(|| str_at(ca, "store").to_lowercase().cmp(&str_at(cb, "store").to_lowercase()))
            .then_with(|| str_at(ca, "subject").to_lowercase().cmp(&str_at(cb, "subject").to_lowercase()))
    });
    let attention_count = attention.len();
    let mut items: Vec<Value> = Vec::new();
    for meta in attention.iter().take(200) {
        let cert = &meta["source"];
        items.push(json!({
            "store": str_at(cert, "store"),
            "store_label": store_label(str_at(cert, "store")),
            "subject": str_at(cert, "subject"),
            "thumbprint": str_at(cert, "thumbprint"),
            "friendly_name": str_at(cert, "friendly_name"),
            "not_before": str_at(cert, "not_before"),
            "not_after": str_at(cert, "not_after"),
            "days_left": py_int(cert.get("days_left")),
            "signature_algorithm": str_at(cert, "signature_algorithm"),
            "has_private_key": bool_at(cert, "has_private_key"),
            "codes": meta["codes"],
            "status": meta["status"],
            "status_label": meta["status_label"],
            "severity": meta["severity"],
        }));
    }
    findings.sort_by(|a, b| {
        let ra = severity_rank(str_at(a, "severity"));
        let rb = severity_rank(str_at(b, "severity"));
        rb.cmp(&ra)
            .then_with(|| str_at(a, "store").cmp(str_at(b, "store")))
            .then_with(|| str_at(a, "code").cmp(str_at(b, "code")))
            .then_with(|| str_at(a, "certificate_key").cmp(str_at(b, "certificate_key")))
    });
    let high_count = findings.iter().filter(|f| str_at(f, "severity") == "high").count();
    let medium_count = findings.iter().filter(|f| str_at(f, "severity") == "medium").count();
    let low_count = findings.iter().filter(|f| str_at(f, "severity") == "low").count();
    let finding_count = findings.len();
    let limited_findings: Vec<Value> = findings.into_iter().take(200).collect();
    let store_summary: Vec<Value> = summaries.into_values().collect();
    json!({
        "ok": true,
        "status": if high_count > 0 || medium_count > 0 { "warn" } else { "ok" },
        "certificate_count": cert_meta.len(),
        "store_summary": store_summary,
        "store_count": store_summary.len(),
        "items": items,
        "item_count": items.len(),
        "attention_count": attention_count,
        "findings": limited_findings,
        "finding_count": finding_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "invalid_time_count": invalid_time_count,
        "note": "只读体检证书信任库元数据：已过期、30 天内到期、弱签名（MD5 类）与含私钥证书；SHA1 仅聚合提示，不逐条告警；不导入/导出/删除/修改证书，不联网校验吊销状态。",
    })
}
