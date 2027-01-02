//! Rust analyzers for Security Suite batch 1.18:
//! crash diagnostics (BugCheck/dump/event aggregation) and SmartScreen posture.
//!
//! Python only collects read-only registry/dump/event facts and keeps a
//! semantically identical fallback.

use std::collections::BTreeMap;

use regex::Regex;
use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, py_truthy,
    sort_findings, warnings_list,
};

// ============================================================================
// 1. Crash doctor (BugCheck + dump/event aggregation)
// ============================================================================

fn py_or_str(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(false)) => String::new(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Number(n)) => {
            if n.as_f64() == Some(0.0) {
                String::new()
            } else {
                n.to_string()
            }
        }
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn truncate_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn parse_hex_like_python(text: &str) -> Option<i64> {
    let mut t = text.trim();
    if t.is_empty() {
        return None;
    }
    let mut negative = false;
    if let Some(rest) = t.strip_prefix('+') {
        t = rest;
    } else if let Some(rest) = t.strip_prefix('-') {
        negative = true;
        t = rest;
    }
    if let Some(rest) = t.strip_prefix("0X").or_else(|| t.strip_prefix("0x")) {
        t = rest;
    }
    if t.is_empty() && !negative {
        return None;
    }
    let cleaned: String = t.chars().filter(|ch| *ch != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    if !cleaned.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let value = i64::from_str_radix(&cleaned, 16).ok()?;
    Some(if negative { -value } else { value })
}

fn format_code(value: i64) -> String {
    if value >= 0 {
        format!("0x{:08X}", value)
    } else {
        let abs = value.unsigned_abs();
        format!("0x-{:07X}", abs)
    }
}

pub fn crash_extract_code(text: &str) -> String {
    let keyword_re = Regex::new(
        r"(?i)(?:bugcheck|stop\s*code|停止代码|错误检查|blue\s*screen|蓝屏)[^0-9a-fx]{0,40}(?:0x)?([0-9a-f]{1,8})",
    );
    let fallback_re = Regex::new(r"(?i)\b0x0{4,6}[0-9a-f]{2,4}\b");
    let mut value: Option<u32> = None;
    if let Ok(re) = keyword_re {
        if let Some(caps) = re.captures(text) {
            if let Some(mat) = caps.get(1) {
                if let Ok(parsed) = u32::from_str_radix(mat.as_str(), 16) {
                    value = Some(parsed);
                }
            }
        }
    }
    if value.is_none() {
        if let Ok(re) = fallback_re {
            if let Some(mat) = re.find(text) {
                let full = mat.as_str();
                if let Some(hex) = full.strip_prefix("0x").or_else(|| full.strip_prefix("0X")) {
                    if let Ok(parsed) = u32::from_str_radix(hex, 16) {
                        value = Some(parsed);
                    }
                }
            }
        }
    }
    match value {
        Some(v) if v > 0 => format!("0x{v:08X}"),
        _ => String::new(),
    }
}

pub fn crash_describe_code(code: &str) -> Value {
    let text = code.trim().to_uppercase();
    if text.is_empty() {
        return json!({"code": "", "name": "", "meaning": "", "advice": ""});
    }
    let Some(value) = parse_hex_like_python(&text) else {
        return json!({"code": text, "name": "", "meaning": "", "advice": ""});
    };
    let table: &[(i64, &str, &str, &str)] = &[
        (0x0000000A, "IRQL_NOT_LESS_OR_EQUAL", "内核模式进程在过高 IRQL 访问了分页内存。",
         "检查最近安装的驱动/安全软件，更新或回滚相关驱动；结合 Minidump 分析定位模块。"),
        (0x0000001E, "KMODE_EXCEPTION_NOT_HANDLED", "内核模式程序产生了未处理的异常。",
         "检查最近更新的驱动与硬件驱动；结合转储定位异常模块与异常代码。"),
        (0x0000003B, "SYSTEM_SERVICE_EXCEPTION", "执行系统服务例程时发生异常。",
         "检查显卡/网络/安全软件驱动是否兼容，更新系统补丁后复测。"),
        (0x00000050, "PAGE_FAULT_IN_NONPAGED_AREA", "访问了无效或不可分页的内存地址。",
         "检查内存硬件、驱动兼容性与最近安装的过滤驱动。"),
        (0x0000007E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "系统线程产生未处理异常。",
         "检查最近安装的驱动、更新或安全软件；结合 Minidump 定位异常模块。"),
        (0x000000D1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "驱动在过高 IRQL 访问了可分页内存。",
         "常见于网卡/无线/显卡/过滤驱动；更新或回滚最近变动的驱动并分析转储。"),
        (0x000000EF, "CRITICAL_PROCESS_DIED", "关键系统进程意外终止。",
         "检查系统文件完整性与磁盘健康，排查安全软件/驱动冲突。"),
        (0x000000F4, "CRITICAL_OBJECT_TERMINATION", "关键系统对象/进程被终止。",
         "检查磁盘与存储驱动状态，排查安全软件/过滤驱动与系统文件完整性。"),
        (0x0000009F, "DRIVER_POWER_STATE_FAILURE", "驱动电源状态切换失败。",
         "检查网卡/显卡/蓝牙/USB 驱动的电源管理设置并更新驱动。"),
        (0x00000133, "DPC_WATCHDOG_VIOLATION", "DPC 看门狗检测到长时间运行的例程。",
         "检查存储/网络/显卡驱动与固件，排查驱动长时间占用高 IRQL。"),
        (0x00000139, "KERNEL_SECURITY_CHECK_FAILURE", "内核检测到数据结构损坏。",
         "检查驱动兼容性、内存硬件与最近系统更新；结合转储定位触发模块。"),
    ];
    if let Some((_, name, meaning, advice)) = table.iter().find(|row| row.0 == value) {
        return json!({
            "code": format_code(value),
            "name": *name,
            "meaning": *meaning,
            "advice": *advice,
        });
    }
    json!({
        "code": format_code(value),
        "name": "未收录的停止代码",
        "meaning": "该停止代码不在本地常见代码表中。",
        "advice": "请记录停止代码并结合 Minidump/系统日志进一步分析。",
    })
}

fn normalize_event_rs(raw: &Value) -> Option<Value> {
    let map = raw.as_object()?;
    let id_value: Option<&Value> = match map.get("id") {
        Some(v) if !v.is_null() => Some(v),
        _ => map.get("event_id"),
    };
    let event_id: i64 = match id_value {
        Some(v) if !v.is_null() => py_int(Some(v))?,
        Some(_) => return None,
        None => 0,
    };
    let message = truncate_chars(&py_or_str(map.get("message")), 1200);
    let provider_raw = {
        let p = py_or_str(map.get("provider"));
        if p.is_empty() { py_or_str(map.get("provider_name")) } else { p }
    };
    let provider = truncate_chars(&provider_raw, 120);
    let when_raw = {
        let t = py_or_str(map.get("time"));
        if !t.is_empty() {
            t
        } else {
            let t2 = py_or_str(map.get("TimeCreated"));
            if !t2.is_empty() { t2 } else { py_or_str(map.get("created_at")) }
        }
    };
    let when = truncate_chars(&when_raw, 40);
    let code = crash_extract_code(&message);
    let combined = format!("{provider} {message}").to_lowercase();
    if event_id == 1001 {
        if code.is_empty()
            && !combined.contains("bugcheck")
            && !combined.contains("错误检查")
            && !combined.contains("蓝屏")
        {
            return None;
        }
    } else if event_id != 41 {
        return None;
    }
    let info = if code.is_empty() {
        json!({"code": "", "name": "", "meaning": "", "advice": ""})
    } else {
        crash_describe_code(&code)
    };
    let mut title = if event_id == 1001 {
        "系统蓝屏错误检查".to_string()
    } else {
        "系统未正常关机/意外重启".to_string()
    };
    if !code.is_empty() {
        title.push_str(&format!("（{code}）"));
    }
    Some(json!({
        "id": event_id,
        "time": when,
        "provider": provider,
        "message": message,
        "title": title,
        "bugcheck_code": code,
        "bugcheck_name": info.get("name").and_then(Value::as_str).unwrap_or(""),
        "meaning": info.get("meaning").and_then(Value::as_str).unwrap_or(""),
        "advice": info.get("advice").and_then(Value::as_str).unwrap_or(""),
    }))
}

fn crash_error_result(error: String) -> Value {
    json!({"ok": false, "error": error, "dumps": [], "events": [], "codes": []})
}

pub fn crash_doctor(snapshot: &Value) -> Value {
    if !snapshot.is_object() {
        return crash_error_result("崩溃诊断快照格式无效".to_string());
    }
    if !py_truthy(snapshot.get("ok").or(Some(&Value::Bool(true)))) {
        let text = clean_value(snapshot.get("error"), 400);
        return crash_error_result(if text.is_empty() { "崩溃诊断快照读取失败".to_string() } else { text });
    }
    let dumps = snapshot
        .get("dumps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let dump_count = snapshot
        .get("dump_count")
        .and_then(|v| py_int(Some(v)))
        .unwrap_or(dumps.len() as i64);
    let dump_errors = snapshot
        .get("dump_errors")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut event_log_error = py_or_str(snapshot.get("event_log_error"));
    let mut raw_events = snapshot.get("raw_events").cloned().unwrap_or_else(|| json!([]));
    let event_error_default = || "读取系统事件日志失败".to_string();
    match raw_events {
        Value::Object(map) => {
            if map.contains_key("events") {
                if matches!(map.get("ok"), Some(Value::Bool(false))) && event_log_error.is_empty() {
                    let text = py_or_str(map.get("error"));
                    event_log_error = if text.is_empty() { event_error_default() } else { text };
                }
                let rows = map.get("events").cloned().unwrap_or(Value::Null);
                raw_events = match rows {
                    Value::Object(o) => Value::Array(vec![Value::Object(o)]),
                    Value::Array(a) => Value::Array(a),
                    _ => Value::Array(Vec::new()),
                };
            } else if matches!(map.get("ok"), Some(Value::Bool(false))) {
                if event_log_error.is_empty() {
                    let text = py_or_str(map.get("error"));
                    event_log_error = if text.is_empty() { event_error_default() } else { text };
                }
                raw_events = Value::Array(Vec::new());
            } else {
                raw_events = Value::Array(vec![Value::Object(map)]);
            }
        }
        Value::Array(_) => {}
        _ => {
            if event_log_error.is_empty() {
                event_log_error = "事件日志返回格式无效".to_string();
            }
            raw_events = Value::Array(Vec::new());
        }
    }
    let mut events: Vec<Value> = Vec::new();
    if let Value::Array(items) = raw_events {
        for raw in items {
            if let Some(ev) = normalize_event_rs(&raw) {
                events.push(ev);
            }
        }
    }
    events.truncate(50);
    let mut code_counts: BTreeMap<String, i64> = BTreeMap::new();
    for ev in &events {
        let code = ev.get("bugcheck_code").and_then(Value::as_str).unwrap_or("");
        if !code.is_empty() {
            *code_counts.entry(code.to_string()).or_insert(0) += 1;
        }
    }
    let mut counts_vec: Vec<(String, i64)> = code_counts.into_iter().collect();
    counts_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut codes: Vec<Value> = Vec::new();
    for (code, count) in counts_vec {
        let mut info = crash_describe_code(&code);
        if let Value::Object(ref mut map) = info {
            map.insert("occurrences".to_string(), json!(count));
        }
        codes.push(info);
    }
    let latest_event_time = events
        .iter()
        .map(|e| e.get("time").and_then(Value::as_str).unwrap_or("").to_string())
        .max()
        .unwrap_or_default();
    let latest_dump = dumps.first().cloned().unwrap_or(Value::Null);
    let latest_dump_time = dumps
        .first()
        .and_then(|d| d.get("modified_at"))
        .map(|v| py_or_str(Some(v)))
        .unwrap_or_default();
    let latest_crash_time = if !latest_event_time.is_empty() {
        latest_event_time.clone()
    } else {
        latest_dump_time.clone()
    };
    let mut warnings: Vec<String> = Vec::new();
    if !event_log_error.is_empty() {
        warnings.push(format!("系统事件日志读取失败：{event_log_error}"));
    }
    if !dump_errors.is_empty() {
        warnings.push(format!("部分转储目录读取失败：共 {} 个", dump_errors.len()));
    }
    let status = if !dumps.is_empty() || !events.is_empty() || !dump_errors.is_empty() || !event_log_error.is_empty() {
        "warn"
    } else {
        "ok"
    };
    let days = snapshot.get("days").and_then(|v| py_int(Some(v))).unwrap_or(30);
    let generated_at = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    json!({
        "ok": true,
        "status": status,
        "dumps": dumps,
        "dump_count": dump_count,
        "dumps_returned": dumps.len(),
        "latest_dump": latest_dump,
        "latest_dump_time": latest_dump_time,
        "events": events,
        "event_count": events.len(),
        "latest_event_time": latest_event_time,
        "bugcheck_codes": codes,
        "latest_crash_time": latest_crash_time,
        "dump_errors": dump_errors,
        "event_log_error": event_log_error,
        "warnings": warnings,
        "days": days,
        "generated_at": generated_at,
        "note": "只读检查转储文件元数据与 System 事件日志（事件 ID 41/1001）；不读取转储内容、不加载调试器，停止代码含义仅作排查线索，具体致因需进一步分析。",
    })
}

// ============================================================================
// 2. SmartScreen reputation protection audit
// ============================================================================

fn smartscreen_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "policy_enable_smartscreen": null,
        "policy_shell_level": "",
        "explorer_smartscreen_enabled": "",
        "apphost_enable_web_content_evaluation": null,
        "effective_state": "unknown",
        "effective_source": "",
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

pub fn smartscreen_audit(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !py_truthy(snapshot.get("ok").or(Some(&Value::Bool(true)))) {
        let text = clean_value(snapshot.get("error"), 400);
        let error = if text.is_empty() { "SmartScreen 快照读取失败".to_string() } else { text };
        return smartscreen_error_result(error, warnings, now);
    }
    let policy = snapshot.get("policy").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
    let explorer = snapshot.get("explorer").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));
    let apphost = snapshot.get("apphost").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));

    let raw_enable = policy.get("EnableSmartScreen").filter(|v| !v.is_null());
    let enable = py_int(raw_enable);
    let level_raw = clean_value(policy.get("ShellSmartScreenLevel"), 80);
    let level = level_raw.trim().to_lowercase();
    let explorer_raw = clean_value(explorer.get("SmartScreenEnabled"), 80);
    let explorer_low = explorer_raw.trim().to_lowercase();
    let raw_apphost = apphost.get("EnableWebContentEvaluation").filter(|v| !v.is_null());
    let apphost_val = py_int(raw_apphost);

    let mut findings: Vec<Value> = Vec::new();
    let mut effective_state = "unknown".to_string();
    let mut effective_source = String::new();
    let mut policy_valid = false;
    let mut policy_disabled = false;
    let mut policy_enabled = false;

    if raw_enable.is_some() && enable.is_none() {
        add_finding(
            &mut findings,
            "low",
            "smartscreen_policy_invalid_value",
            "SmartScreen 策略取值无法识别",
            format!("EnableSmartScreen={} 无法识别为 0/1，策略可能损坏或写错。", clean_value(raw_enable, 200)),
            "将 EnableSmartScreen 设为 1（开启），并按需将 ShellSmartScreenLevel 设为 Block。",
        );
    } else if enable == Some(0) {
        policy_valid = true;
        policy_disabled = true;
        effective_state = "disabled".to_string();
        effective_source = "policy".to_string();
        add_finding(
            &mut findings,
            "high",
            "smartscreen_disabled",
            "SmartScreen 策略已关闭",
            "EnableSmartScreen=0（来源：policy）；下载/运行未知程序时缺少 SmartScreen 云信誉拦截。",
            "在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护中开启 SmartScreen，或将 EnableSmartScreen 设为 1。",
        );
    } else if enable == Some(1) {
        policy_valid = true;
        policy_enabled = true;
        effective_source = "policy".to_string();
        if level == "block" {
            effective_state = "block".to_string();
        } else if level == "warn" {
            effective_state = "warn".to_string();
            add_finding(
                &mut findings,
                "low",
                "smartscreen_policy_warn_only",
                "SmartScreen 策略仅为警告模式",
                "ShellSmartScreenLevel=Warn（来源：policy）；对未知程序仅警告而不阻止，用户可能仍然放行。",
                "确认业务兼容性后，将 ShellSmartScreenLevel 设为 Block。",
            );
        } else if level.is_empty() {
            effective_state = "enabled".to_string();
        } else {
            effective_state = "unknown".to_string();
            add_finding(
                &mut findings,
                "low",
                "smartscreen_policy_level_invalid_value",
                "SmartScreen 策略级别取值无法识别",
                format!("ShellSmartScreenLevel={level_raw} 无法识别为 Warn 或 Block，策略可能损坏或写错。"),
                "将 ShellSmartScreenLevel 设为 Block（阻止）或 Warn（仅警告）。",
            );
        }
    } else if let Some(value) = enable {
        add_finding(
            &mut findings,
            "low",
            "smartscreen_policy_unexpected_value",
            "SmartScreen 策略取值非预期",
            format!("EnableSmartScreen={value} 不在 0/1 期望范围内，策略可能损坏或写错。"),
            "将 EnableSmartScreen 设为 1（开启）并配合 ShellSmartScreenLevel=Block。",
        );
    }

    if !policy_valid {
        if explorer_low == "off" || explorer_low == "0" || explorer_low == "disabled" || explorer_low == "false" {
            add_finding(
                &mut findings,
                "high",
                "smartscreen_explorer_disabled",
                "SmartScreen 筛选器已关闭",
                format!("Explorer\\SmartScreenEnabled={explorer_raw}（关闭），下载/运行未知程序时缺少 SmartScreen 云信誉拦截。"),
                "在 Windows 安全中心 → 应用和浏览器控制 → 基于声誉的保护中开启 SmartScreen，或将 SmartScreenEnabled 设为 RequireAdmin。",
            );
            if effective_source.is_empty() {
                effective_state = "disabled".to_string();
                effective_source = "explorer".to_string();
            }
        } else if explorer_low == "warn" {
            add_finding(
                &mut findings,
                "low",
                "smartscreen_explorer_warn_only",
                "SmartScreen 筛选器仅为警告模式",
                "Explorer\\SmartScreenEnabled=Warn；对未知程序仅警告而不阻止，用户可能仍然放行。",
                "确认业务兼容性后，将 SmartScreenEnabled 提升为 RequireAdmin，或通过策略将 ShellSmartScreenLevel 设为 Block。",
            );
            if effective_source.is_empty() {
                effective_state = "warn".to_string();
                effective_source = "explorer".to_string();
            }
        } else if explorer_low == "requireadmin" {
            if effective_source.is_empty() {
                effective_state = "block".to_string();
                effective_source = "explorer".to_string();
            }
        } else if explorer_low.is_empty() {
            // Not configured: default behavior, no alert.
        } else {
            add_finding(
                &mut findings,
                "low",
                "smartscreen_explorer_invalid_value",
                "SmartScreen 筛选器取值无法识别",
                format!("Explorer\\SmartScreenEnabled={explorer_raw} 无法识别为 Off/Warn/RequireAdmin。"),
                "将 SmartScreenEnabled 设为 RequireAdmin，或删除该值以使用系统默认。",
            );
            if effective_source.is_empty() {
                effective_state = "unknown".to_string();
                effective_source = "explorer".to_string();
            }
        }
    }

    if !policy_disabled && raw_apphost.is_some() {
        if apphost_val.is_none() {
            add_finding(
                &mut findings,
                "low",
                "smartscreen_web_content_invalid_value",
                "Web 内容评估 SmartScreen 取值无法识别",
                format!("AppHost\\EnableWebContentEvaluation={} 无法识别为 0/1。", clean_value(raw_apphost, 200)),
                "将 EnableWebContentEvaluation 设为 1（开启），删除该值以使用系统默认。",
            );
            if effective_source.is_empty() {
                effective_state = "unknown".to_string();
                effective_source = "apphost".to_string();
            }
        } else if apphost_val == Some(0) {
            add_finding(
                &mut findings,
                "medium",
                "smartscreen_web_content_disabled",
                "Web 内容评估（SmartScreen）已关闭",
                "AppHost\\EnableWebContentEvaluation=0；Edge/应用容器对下载与网页内容的 SmartScreen 评估被关闭。",
                "将 EnableWebContentEvaluation 设为 1，并在 Windows 安全中心确认基于声誉的保护开启。",
            );
            if effective_source.is_empty() {
                effective_state = "disabled".to_string();
                effective_source = "apphost".to_string();
            }
        } else if apphost_val == Some(1) {
            if effective_source.is_empty() {
                effective_state = "block".to_string();
                effective_source = "apphost".to_string();
            }
        } else if let Some(value) = apphost_val {
            add_finding(
                &mut findings,
                "low",
                "smartscreen_web_content_unexpected_value",
                "Web 内容评估 SmartScreen 取值非预期",
                format!("AppHost\\EnableWebContentEvaluation={value} 不在 0/1 期望范围内。"),
                "将 EnableWebContentEvaluation 设为 1（开启）。",
            );
        }
    }

    let _ = policy_enabled;
    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "policy_enable_smartscreen": enable,
        "policy_shell_level": level_raw,
        "explorer_smartscreen_enabled": explorer_raw,
        "apphost_enable_web_content_evaluation": apphost_val,
        "effective_state": effective_state,
        "effective_source": effective_source,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 SmartScreen 组策略（EnableSmartScreen/ShellSmartScreenLevel）、Explorer SmartScreenEnabled 与 AppHost EnableWebContentEvaluation；策略优先于本地值，未配置按系统默认不告警；不修改注册表/浏览器策略、不访问网络、不调用 SmartScreen 云接口。",
    })
}
