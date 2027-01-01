//! Shared helpers for read-only Security Suite audits implemented in Rust.
//!
//! All analyzers consume an already-collected JSON snapshot (registry values,
//! PowerShell JSON payloads or parsed WLAN profiles) and never perform I/O on
//! their own. Python keeps a semantically identical fallback path.

use serde_json::{Value, json};

pub fn clean_value(value: Option<&Value>, limit: usize) -> String {
    let Some(value) = value else {
        return String::new();
    };
    let text = match value {
        Value::Null => return String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => {
            if *b { "True".to_string() } else { "False".to_string() }
        }
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    };
    let filtered: String = text
        .chars()
        .filter(|ch| *ch >= ' ' || *ch == '\t')
        .collect();
    filtered.trim().chars().take(limit).collect()
}

pub fn clean_field(obj: &Value, key: &str, limit: usize) -> String {
    clean_value(obj.get(key), limit)
}

/// Python-like `int(value)` used by the audit modules.
pub fn py_int(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    match value {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { 1 } else { 0 }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok()
            } else {
                n.as_f64().map(|f| f as i64)
            }
        }
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Python `_to_bool`: bool, 0/1 number, or yes/no strings.
pub fn py_bool(value: Option<&Value>) -> Option<bool> {
    let value = value?;
    match value {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => {
            let f = n.as_f64()?;
            if f == 0.0 {
                Some(false)
            } else if f == 1.0 {
                Some(true)
            } else {
                None
            }
        }
        Value::String(s) => match s.trim().to_lowercase().as_str() {
            "true" | "1" | "yes" | "y" => Some(true),
            "false" | "0" | "no" | "n" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn py_truthy(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return false;
    };
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

pub fn casefold(text: &str) -> String {
    text.to_lowercase()
}

pub fn get_alias<'a>(raw: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    for key in keys {
        if let Some(value) = raw.get(*key) {
            return Some(value);
        }
    }
    None
}

/// Python `_parse_tri_state`: returns (state, value) with state missing/valid/invalid.
pub fn tri_state(value: Option<&Value>) -> (&'static str, Option<i64>) {
    let Some(value) = value else {
        return ("missing", None);
    };
    match value {
        Value::Null => ("missing", None),
        Value::Bool(b) => ("valid", Some(if *b { 1 } else { 0 })),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                match n.as_i64() {
                    Some(0) => ("valid", Some(0)),
                    Some(1) => ("valid", Some(1)),
                    _ => ("invalid", None),
                }
            } else {
                ("invalid", None)
            }
        }
        Value::String(s) => match s.trim() {
            "0" => ("valid", Some(0)),
            "1" => ("valid", Some(1)),
            _ => ("invalid", None),
        },
        _ => ("invalid", None),
    }
}

pub fn severity_rank(severity: &str) -> i32 {
    match severity {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        "info" => 0,
        _ => 0,
    }
}

pub fn severity_label(severity: &str) -> &'static str {
    match severity {
        "high" => "高关注",
        "medium" => "需关注",
        "low" => "提示",
        "info" => "信息",
        _ => "",
    }
}

pub fn add_finding(
    findings: &mut Vec<Value>,
    severity: &str,
    code: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    advice: impl Into<String>,
) {
    findings.push(json!({
        "severity": severity,
        "severity_label": severity_label(severity),
        "code": code,
        "title": title.into(),
        "detail": detail.into(),
        "advice": advice.into(),
    }));
}

pub fn sort_findings(findings: &mut [Value], tie_fields: &[&str]) {
    findings.sort_by(|a, b| {
        let sa = a.get("severity").and_then(Value::as_str).unwrap_or("");
        let sb = b.get("severity").and_then(Value::as_str).unwrap_or("");
        severity_rank(sb)
            .cmp(&severity_rank(sa))
            .then_with(|| {
                a.get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .cmp(b.get("code").and_then(Value::as_str).unwrap_or(""))
            })
            .then_with(|| {
                for field in tie_fields {
                    let va = a.get(*field).and_then(Value::as_str).unwrap_or("");
                    let vb = b.get(*field).and_then(Value::as_str).unwrap_or("");
                    let ord = va.cmp(vb);
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                std::cmp::Ordering::Equal
            })
    });
}

/// Returns (high, medium, low, info, marked).
pub fn find_counts(findings: &[Value]) -> (i64, i64, i64, i64, i64) {
    let mut high = 0i64;
    let mut medium = 0i64;
    let mut low = 0i64;
    let mut info = 0i64;
    for item in findings {
        match item.get("severity").and_then(Value::as_str).unwrap_or("") {
            "high" => high += 1,
            "medium" => medium += 1,
            "low" => low += 1,
            "info" => info += 1,
            _ => {}
        }
    }
    (high, medium, low, info, high + medium + low)
}

/// Normalize a `warnings` field that may be a string, list or missing.
pub fn warnings_list(snapshot: &Value, key: &str, limit: usize, collapse_periods: bool) -> Vec<String> {
    let raw = snapshot.get(key);
    let items: Vec<&Value> = match raw {
        Some(Value::String(_)) => vec![raw.unwrap()],
        Some(Value::Array(list)) => list.iter().collect(),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in items {
        let mut text = clean_value(Some(item), limit);
        if collapse_periods {
            while text.contains("。。") {
                text = text.replace("。。", "。");
            }
        }
        if !text.is_empty() {
            out.push(text);
        }
    }
    out
}

pub fn format_bytes(value: i64) -> String {
    let mut n = value.max(0) as f64;
    if n < 1024.0 {
        return format!("{} B", n as i64);
    }
    for unit in ["KB", "MB", "GB", "TB"] {
        n /= 1024.0;
        if n < 1024.0 || unit == "TB" {
            return format!("{:.1} {}", n, unit);
        }
    }
    format!("{} B", value.max(0))
}
