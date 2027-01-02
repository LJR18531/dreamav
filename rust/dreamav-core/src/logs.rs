//! Native log query engine for DreamAV log sources (`app`, `security`,
//! `guard`, `scan`, `ops`, `network`). Mirrors `dreamav/report/log_center.py`
//! semantics so the Python layer can use it as the fast path and fall back
//! transparently.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use regex::Regex;
use serde_json::{Map, Value, json};

pub const MAX_READ_BYTES: u64 = 6 * 1024 * 1024;
const MAX_LINES: usize = 5000;
const MIN_LINES: usize = 20;
const MAX_QUERY_CHARS: usize = 240;
const MAX_TOKENS: usize = 8;
const MAX_FIELDS: usize = 28;
const MAX_FIELD_CHARS: usize = 1200;
const MAX_TITLE_CHARS: usize = 280;
const MAX_DETAIL_CHARS: usize = 4000;
const MAX_RAW_CHARS: usize = 12000;
const LEVELS: [&str; 4] = ["critical", "error", "warn", "info"];

const GUARD_FIELD_LABELS: [(&str, &str); 51] = [
    ("kind", "类型"),
    ("action", "动作"),
    ("verdict", "判定"),
    ("score", "评分"),
    ("rule", "规则"),
    ("path", "路径"),
    ("process", "进程"),
    ("process_path", "进程路径"),
    ("pid", "进程ID"),
    ("detail", "说明"),
    ("mode", "模式"),
    ("source", "来源"),
    ("backend", "后端"),
    ("count", "次数"),
    ("window_s", "时间窗(秒)"),
    ("severity", "严重度"),
    ("reason", "原因"),
    ("command_line", "命令行"),
    ("version", "版本"),
    ("parent_pid", "父进程ID"),
    ("process_name", "进程名"),
    ("service_name", "服务名"),
    ("display_name", "显示名称"),
    ("driver_path", "驱动路径"),
    ("profiles", "配置文件"),
    ("rules_added", "新增规则"),
    ("rules_removed", "删除规则"),
    ("rules_modified", "修改规则"),
    ("added_rules", "新增规则名称"),
    ("removed_rules", "删除规则名称"),
    ("modified_rules", "修改规则名称"),
    ("action_scope", "记录级别"),
    ("installer_kind", "安装类型"),
    ("installer_name", "安装程序"),
    ("installer_event_id", "安装事件ID"),
    ("silent_install", "静默安装"),
    ("silent_args", "静默参数"),
    ("user_rule", "用户规则"),
    ("uac_inherited", "UAC 继承"),
    ("install_decision", "安装裁决"),
    ("initiator", "发起程序"),
    ("first_load", "首次加载"),
    ("driver_decision", "驱动裁决"),
    ("signature_type", "签名类型"),
    ("enforcement", "执行方式"),
    ("service_state", "服务状态"),
    ("signature", "签名"),
    ("publisher", "发布者"),
    ("terminated", "已终止"),
    ("error", "错误"),
    ("prompt_id", "询问ID"),
];

fn guard_kind_label(kind: &str) -> String {
    match kind.to_ascii_lowercase().as_str() {
        "process" => "进程".into(),
        "file" => "文件".into(),
        "registry" => "注册表".into(),
        "network" => "网络".into(),
        "system" => "系统".into(),
        "autostart" => "自启动".into(),
        "service" => "服务".into(),
        "task" => "任务".into(),
        "memory" => "内存".into(),
        "threat" => "威胁".into(),
        "browser" => "浏览器".into(),
        "scan" => "扫描".into(),
        "prompt" => "弹窗".into(),
        "self" => "自身防护".into(),
        "driver" => "驱动".into(),
        "event" => "事件".into(),
        "firewall" => "防火墙".into(),
        "install" => "软件安装".into(),
        _ => {
            if kind.is_empty() {
                "主动防御".into()
            } else {
                kind.to_string()
            }
        }
    }
}

fn guard_level(action: &str, verdict: &str) -> &'static str {
    let value = verdict.to_ascii_lowercase();
    let act = action.to_ascii_lowercase();
    if value == "critical" {
        return "critical";
    }
    if matches!(value.as_str(), "malicious" | "error" | "high")
        || matches!(
            act.as_str(),
            "blocked" | "quarantined" | "terminated" | "removed" | "failed" | "error"
                | "suspended" | "partial"
        )
    {
        return "error";
    }
    if matches!(value.as_str(), "suspicious" | "warning" | "medium")
        || matches!(
            act.as_str(),
            "ask" | "prompt" | "timeout" | "denied" | "decided" | "remembered"
        )
    {
        return "warn";
    }
    "info"
}

fn verdict_label(verdict: &str) -> String {
    match verdict {
        "clean" => "干净".into(),
        "malicious" => "恶意".into(),
        "suspicious" => "可疑".into(),
        "error" => "错误".into(),
        _ => {
            if verdict.is_empty() {
                "未知".into()
            } else {
                verdict.to_string()
            }
        }
    }
}

fn scan_level(verdict: &str) -> &'static str {
    match verdict {
        "malicious" | "error" => "error",
        "suspicious" => "warn",
        _ => "info",
    }
}

fn ops_category_label(category: &str) -> String {
    match category {
        "quarantine" => "隔离区".into(),
        "startup" => "启动项".into(),
        "network" => "网络控制".into(),
        "timeline" => "时间线".into(),
        "config" => "配置备份".into(),
        "scan" => "扫描".into(),
        "incident" => "应急响应".into(),
        "report" => "报告".into(),
        "trust" => "信任区".into(),
        "guard" => "主动防御".into(),
        "rule" => "规则".into(),
        "cobra" => "烛龙引擎".into(),
        _ => {
            if category.is_empty() {
                "操作审计".into()
            } else {
                category.to_string()
            }
        }
    }
}

fn network_action_label(action: &str) -> String {
    match action.to_ascii_lowercase().as_str() {
        "apply" => "应用策略".into(),
        "disable" => "关闭网络控制".into(),
        "restore" => "恢复网络控制".into(),
        "enable" => "启用网络控制".into(),
        "quick_block" => "快捷封禁".into(),
        "unblock" => "解除封禁".into(),
        "clear" => "清空规则".into(),
        "block" => "阻止".into(),
        "allow" => "允许".into(),
        _ => {
            if action.is_empty() {
                "网络控制".into()
            } else {
                action.to_string()
            }
        }
    }
}

fn short(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        value.to_string()
    } else {
        let mut out: String = value.chars().take(limit).collect();
        out.push_str("...");
        out
    }
}

fn py_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        Some(Value::Number(v)) => v.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(Value::String(v)) => !v.is_empty(),
        Some(Value::Array(v)) => !v.is_empty(),
        Some(Value::Object(v)) => !v.is_empty(),
    }
}

fn py_json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into())
}

/// 近似 Python `json.dumps(value, ensure_ascii=False)` 默认分隔符（`, ` / `: `）。
fn py_json_dumps(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(v) => {
            if *v {
                "true".into()
            } else {
                "false".into()
            }
        }
        Value::Number(v) => v.to_string(),
        Value::String(v) => py_json_string(v),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_json_dumps).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(key, val)| format!("{}: {}", py_json_string(key), py_json_dumps(val)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

/// Python `str(value)`（用于 `str(item.get(...) or "")` 等已确保非空的值）。
fn py_str(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(v) => {
            if *v {
                "True".into()
            } else {
                "False".into()
            }
        }
        Value::Number(v) => v.to_string(),
        Value::String(v) => v.clone(),
        Value::Array(_) | Value::Object(_) => py_json_dumps(value),
    }
}

/// Python `str(item.get(key) or fallback)`（按 truthiness）。
fn str_or(item: &Map<String, Value>, keys: &[&str], fallback: &str) -> String {
    for key in keys {
        if let Some(value) = item.get(*key)
            && py_truthy(Some(value))
        {
            return py_str(value);
        }
    }
    fallback.to_string()
}

fn field_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(v) => {
            if *v {
                "是".into()
            } else {
                "否".into()
            }
        }
        Value::Number(v) => v.to_string(),
        Value::String(v) => v.clone(),
        Value::Array(_) | Value::Object(_) => py_json_dumps(value),
    }
}

fn fields_from_pairs(pairs: Vec<(String, Value)>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (key, value) in pairs {
        if matches!(value, Value::Null) {
            continue;
        }
        if matches!(&value, Value::String(s) if s.is_empty()) {
            continue;
        }
        if out.iter().any(|(existing, _)| existing == &key) {
            continue;
        }
        out.push((key, short(&field_value(&value), MAX_FIELD_CHARS)));
        if out.len() >= MAX_FIELDS {
            break;
        }
    }
    out
}

fn to_float(value: Option<&Value>, default: f64) -> f64 {
    let Some(value) = value else { return default };
    let parsed = match value {
        Value::Null => return default,
        Value::Bool(v) => {
            if *v {
                1.0
            } else {
                0.0
            }
        }
        Value::Number(v) => match v.as_f64() {
            Some(x) => x,
            None => return default,
        },
        Value::String(v) => match v.trim().parse::<f64>() {
            Ok(x) => x,
            Err(_) => return default,
        },
        _ => return default,
    };
    if parsed.is_finite() { parsed } else { default }
}

fn clamp_int(value: Option<&Value>, low: i64, high: i64, default: i64) -> i64 {
    let Some(value) = value else { return default };
    let number = match value {
        Value::Null => return default,
        Value::Bool(v) => {
            if *v {
                1
            } else {
                0
            }
        }
        Value::Number(v) => {
            if let Some(i) = v.as_i64() {
                i
            } else if let Some(u) = v.as_u64() {
                if u > i64::MAX as u64 {
                    high
                } else {
                    u as i64
                }
            } else if let Some(f) = v.as_f64() {
                if !f.is_finite() {
                    return default;
                }
                f.trunc() as i64
            } else {
                return default;
            }
        }
        Value::String(v) => {
            let text = v.trim();
            if let Ok(i) = text.parse::<i64>() {
                i
            } else {
                return default;
            }
        }
        _ => return default,
    };
    number.clamp(low, high)
}

fn parse_pid(value: Option<&Value>) -> i64 {
    match value {
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0).max(0),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.max(0)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f > 0.0 { f.trunc() as i64 } else { 0 }
            } else {
                0
            }
        }
        Some(Value::Bool(b)) => *b as i64,
        _ => 0,
    }
}

// ----------------------------------------------------------- local time helpers

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn valid_date(year: i64, month: i64, day: i64) -> bool {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

/// 解析本地时间文本为 epoch 秒（与 Python `_ts_from_text` 的三种格式一致）。
pub fn ts_from_text(text: &str, tz_offset: i64) -> f64 {
    let value = text.trim();
    if value.is_empty() {
        return 0.0;
    }
    let clipped: String = value.chars().take(26).collect();
    let (date_part, time_part) =
        if let Some((d, t)) = clipped.split_once(' ') {
            (d, t)
        } else {
            return 0.0;
        };
    let date_sep = if date_part.contains('-') {
        '-'
    } else if date_part.contains('/') {
        '/'
    } else {
        return 0.0;
    };
    let date_bits: Vec<&str> = date_part.split(date_sep).collect();
    if date_bits.len() != 3 {
        return 0.0;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        date_bits[0].parse::<i64>(),
        date_bits[1].parse::<i64>(),
        date_bits[2].parse::<i64>(),
    ) else {
        return 0.0;
    };
    if !valid_date(year, month, day) {
        return 0.0;
    }
    // Python 的三种格式：带/不带微秒的 '-' 日期，以及不带微秒的 '/' 日期。
    let (clock, frac) = if let Some((clock, frac_text)) = time_part.split_once('.') {
        if date_sep == '/' || frac_text.is_empty() || frac_text.len() > 6
            || !frac_text.chars().all(|c| c.is_ascii_digit())
        {
            return 0.0;
        }
        let mut frac = frac_text.to_string();
        while frac.len() < 6 {
            frac.push('0');
        }
        (clock, frac.parse::<f64>().unwrap_or(0.0) / 1_000_000.0)
    } else {
        (time_part, 0.0)
    };
    let time_bits: Vec<&str> = clock.split(':').collect();
    if time_bits.len() != 3 {
        return 0.0;
    }
    let (Ok(hour), Ok(minute), Ok(second)) = (
        time_bits[0].parse::<i64>(),
        time_bits[1].parse::<i64>(),
        time_bits[2].parse::<i64>(),
    ) else {
        return 0.0;
    };
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return 0.0;
    }
    let days = days_from_civil(year, month, day);
    let local_seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    (local_seconds - tz_offset) as f64 + frac
}

/// 按固定时区偏移格式化 epoch 秒，输出 `%Y-%m-%d %H:%M:%S`。
pub fn fmt_ts(ts: f64, tz_offset: i64) -> String {
    if !ts.is_finite() || ts <= 0.0 {
        return String::new();
    }
    let local = (ts + tz_offset as f64).floor();
    if local < -62_135_596_800.0 || local > 253_402_300_799.0 {
        return String::new();
    }
    let local_i = local as i64;
    let days = local_i.div_euclid(86_400);
    let secs = local_i.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return String::new();
    }
    let hour = secs / 3600;
    let minute = (secs % 3600) / 60;
    let second = secs % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

// ------------------------------------------------------------------ SHA-1

fn sha1_hex(data: &[u8]) -> String {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    format!("{h0:08x}{h1:08x}{h2:08x}{h3:08x}{h4:08x}")
}

// ------------------------------------------------------------------ records

#[derive(Clone)]
struct Record {
    source: &'static str,
    raw_full: String,
    ts: f64,
    time_text: String,
    level: &'static str,
    category: String,
    title: String,
    detail: String,
    raw: String,
    fields: Vec<(String, String)>,
    process: String,
    pid: i64,
    path: String,
    rule: String,
    action: String,
    verdict: String,
}

struct MakeRecord<'a> {
    source: &'static str,
    raw: &'a str,
    ts: f64,
    time_text: &'a str,
    level: &'static str,
    category: &'a str,
    title: &'a str,
    detail: &'a str,
    fields: Vec<(String, String)>,
    process: &'a str,
    pid: i64,
    path: &'a str,
    rule: &'a str,
    action: &'a str,
    verdict: &'a str,
}

fn make_record(input: MakeRecord<'_>, tz_offset: i64) -> Record {
    let full_raw = input.raw.to_string();
    let level = if LEVELS.contains(&input.level) {
        input.level
    } else {
        "info"
    };
    let time_source = if input.time_text.is_empty() {
        let formatted = fmt_ts(input.ts, tz_offset);
        if formatted.is_empty() {
            "-".to_string()
        } else {
            formatted
        }
    } else {
        input.time_text.to_string()
    };
    let time_text: String = time_source.chars().take(24).collect();
    let category_raw = if input.category.is_empty() {
        "其他"
    } else {
        input.category
    };
    let category = short(category_raw, 80);
    let title_clean = input.title.trim().replace('\r', "");
    let title_src = if title_clean.is_empty() {
        "日志事件".to_string()
    } else {
        title_clean
    };
    let ts_rounded = (input.ts * 1000.0).round() / 1000.0;
    Record {
        source: input.source,
        raw_full: full_raw,
        ts: ts_rounded,
        time_text,
        level,
        category: if category.is_empty() { "其他".into() } else { category },
        title: short(&title_src, MAX_TITLE_CHARS),
        detail: short(input.detail, MAX_DETAIL_CHARS),
        raw: short(input.raw, MAX_RAW_CHARS),
        fields: input.fields,
        process: short(input.process, 600),
        pid: input.pid.max(0),
        path: short(input.path, 1000),
        rule: short(input.rule, 200),
        action: short(input.action, 80),
        verdict: short(input.verdict, 40),
    }
}

fn record_to_json(rec: &Record, id: &str) -> Value {
    let mut fields = Map::new();
    for (key, value) in &rec.fields {
        fields.insert(key.clone(), Value::String(value.clone()));
    }
    json!({
        "id": id,
        "ts": rec.ts,
        "time": rec.time_text,
        "level": rec.level,
        "category": rec.category,
        "title": rec.title,
        "detail": rec.detail,
        "raw": rec.raw,
        "fields": Value::Object(fields),
        "process": rec.process,
        "pid": rec.pid,
        "path": rec.path,
        "rule": rec.rule,
        "action": rec.action,
        "verdict": rec.verdict,
    })
}

fn haystack(rec: &Record) -> String {
    let mut parts: Vec<String> = vec![
        rec.time_text.clone(),
        rec.level.to_string(),
        rec.category.clone(),
        rec.title.clone(),
        rec.detail.clone(),
        rec.process.clone(),
        rec.path.clone(),
        rec.rule.clone(),
        rec.action.clone(),
        rec.verdict.clone(),
        rec.raw.clone(),
    ];
    for (key, value) in &rec.fields {
        parts.push(key.clone());
        parts.push(value.clone());
    }
    parts.join("\n").to_lowercase()
}

fn tokenize(query: &str) -> Vec<String> {
    let trimmed = query.trim().to_lowercase();
    let clipped: String = trimmed.chars().take(MAX_QUERY_CHARS).collect();
    let mut tokens: Vec<String> = Vec::new();
    for part in clipped.split_whitespace() {
        if !part.is_empty() && !tokens.iter().any(|t| t == part) {
            tokens.push(part.to_string());
        }
        if tokens.len() >= MAX_TOKENS {
            break;
        }
    }
    tokens
}

// ------------------------------------------------------------------ parsers

fn parse_guard(text: &str, tz_offset: i64) -> (Vec<Record>, usize) {
    let mut records = Vec::new();
    let mut errors = 0;
    let known_keys: Vec<&str> = GUARD_FIELD_LABELS
        .iter()
        .map(|(k, _)| *k)
        .chain(["ts", "time", "raw", "persist"])
        .collect();
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            errors += 1;
            continue;
        };
        let Value::Object(item) = value else {
            errors += 1;
            continue;
        };
        let action = str_or(&item, &["action"], "").trim().to_string();
        let verdict = str_or(&item, &["verdict"], "").trim().to_string();
        let kind = str_or(&item, &["kind"], "system").trim().to_string();
        let mut ts = to_float(item.get("ts"), 0.0);
        let mut time_text = str_or(&item, &["time"], "").trim().to_string();
        if time_text.is_empty() {
            time_text = fmt_ts(ts, tz_offset);
        }
        if ts <= 0.0 && !time_text.is_empty() {
            ts = ts_from_text(&time_text, tz_offset);
        }
        let detail = str_or(&item, &["detail", "message"], "").trim().to_string();
        let path = str_or(&item, &["path"], "").trim().to_string();
        let rule = str_or(&item, &["rule", "rule_id"], "").trim().to_string();
        let process = str_or(&item, &["process", "process_path", "image"], "")
            .trim()
            .to_string();
        let mut pairs: Vec<(String, Value)> = Vec::new();
        for (key, label) in GUARD_FIELD_LABELS {
            if let Some(value) = item.get(key)
                && !matches!(value, Value::Null)
                && !matches!(value, Value::String(s) if s.is_empty())
            {
                pairs.push((label.to_string(), value.clone()));
            }
        }
        for (key, value) in &item {
            if !known_keys.contains(&key.as_str())
                && !matches!(value, Value::Null)
                && !matches!(value, Value::String(s) if s.is_empty())
            {
                pairs.push((key.clone(), value.clone()));
            }
        }
        let fields = fields_from_pairs(pairs);
        let title = if !detail.is_empty() {
            detail.clone()
        } else {
            let combined = format!("{action} {path}").trim().to_string();
            if !combined.is_empty() {
                combined
            } else {
                "主动防御事件".into()
            }
        };
        let category = guard_kind_label(&kind);
        let level = guard_level(&action, &verdict);
        let detail_final = if detail.is_empty() { title.clone() } else { detail };
        let pid = parse_pid(item.get("pid"));
        records.push(make_record(
            MakeRecord {
                source: "guard",
                raw,
                ts,
                time_text: &time_text,
                level,
                category: &category,
                title: &title,
                detail: &detail_final,
                fields,
                process: &process,
                pid,
                path: &path,
                rule: &rule,
                action: &action,
                verdict: &verdict,
            },
            tz_offset,
        ));
    }
    (records, errors)
}

fn app_regex() -> &'static Regex {
    static APP_RE: OnceLock<Regex> = OnceLock::new();
    APP_RE.get_or_init(|| {
        Regex::new(
            r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+([A-Z]+)\s+\[([^\]]+)\]\s?(.*)$",
        )
        .expect("valid app log regex")
    })
}

fn security_separator_regex() -> &'static Regex {
    static SEC_SEP_RE: OnceLock<Regex> = OnceLock::new();
    SEC_SEP_RE.get_or_init(|| Regex::new(r"^\s*>{10,}\s*$").expect("valid security log regex"))
}

fn app_level(level: &str) -> &'static str {
    match level.to_ascii_uppercase().as_str() {
        "CRITICAL" => "critical",
        "ERROR" | "FATAL" => "error",
        "WARNING" | "WARN" => "warn",
        _ => "info",
    }
}

fn security_level(subject_action: &str, result: &str) -> &'static str {
    let combined = format!("{subject_action} {result}");
    for word in [
        "已隔离", "已清除", "已删除", "已阻止", "已拦截", "已拒绝", "已阻断", "处置成功",
    ] {
        if combined.contains(word) {
            return "error";
        }
    }
    for word in [
        "已发现", "待处置", "已记录", "待复核", "可疑", "风险", "警告", "失败",
    ] {
        if combined.contains(word) {
            return "warn";
        }
    }
    "info"
}

fn parse_app(text: &str, tz_offset: i64) -> (Vec<Record>, usize) {
    let mut groups: Vec<Vec<&str>> = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    for line in text.lines() {
        if app_regex().is_match(line) {
            if let Some(group) = current.take() {
                groups.push(group);
            }
            current = Some(vec![line]);
        } else if let Some(group) = current.as_mut() {
            group.push(line);
        } else if !line.trim().is_empty() {
            current = Some(vec![line]);
        }
    }
    if let Some(group) = current {
        groups.push(group);
    }
    let mut records = Vec::new();
    for mut raw_lines in groups {
        while raw_lines
            .last()
            .map(|line| line.trim().is_empty())
            .unwrap_or(false)
        {
            raw_lines.pop();
        }
        if raw_lines.is_empty() {
            continue;
        }
        let raw = raw_lines.join("\n");
        let Some(caps) = app_regex().captures(raw_lines[0]) else {
            let msg = raw_lines[0].trim().to_string();
            records.push(make_record(
                MakeRecord {
                    source: "app",
                    raw: &raw,
                    ts: 0.0,
                    time_text: "-",
                    level: "info",
                    category: "其他",
                    title: &msg,
                    detail: &raw,
                    fields: Vec::new(),
                    process: "",
                    pid: 0,
                    path: "",
                    rule: "",
                    action: "",
                    verdict: "",
                },
                tz_offset,
            ));
            continue;
        };
        let ts_text = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let level_text = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let logger_name = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let msg = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let tail = raw_lines[1..].join("\n").trim_end().to_string();
        let category = if let Some(rest) = logger_name.strip_prefix("dreamav.") {
            if rest.is_empty() {
                "运行日志".to_string()
            } else {
                rest.to_string()
            }
        } else if logger_name.is_empty() {
            "运行日志".to_string()
        } else {
            logger_name.to_string()
        };
        let title = if msg.is_empty() {
            "(空日志)".to_string()
        } else {
            msg.to_string()
        };
        let detail = if tail.is_empty() {
            msg.to_string()
        } else {
            format!("{msg}\n{tail}")
        };
        let fields = if logger_name.is_empty() {
            Vec::new()
        } else {
            vec![("模块".to_string(), logger_name.to_string())]
        };
        let action = level_text.to_lowercase();
        let level = app_level(level_text);
        records.push(make_record(
            MakeRecord {
                source: "app",
                raw: &raw,
                ts: ts_from_text(ts_text, tz_offset),
                time_text: ts_text,
                level,
                category: &category,
                title: &title,
                detail: &detail,
                fields,
                process: "",
                pid: 0,
                path: "",
                rule: "",
                action: &action,
                verdict: "",
            },
            tz_offset,
        ));
    }
    (records, 0)
}

fn security_detail<'a>(details: &'a [(String, String)], key: &str) -> &'a str {
    details
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
        .unwrap_or("")
}

fn parse_security(text: &str, tz_offset: i64, ignore_first_bad: bool) -> (Vec<Record>, usize) {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for line in text.lines() {
        if security_separator_regex().is_match(line) {
            if cur.iter().any(|part| !part.trim().is_empty()) {
                blocks.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        } else {
            cur.push(line);
        }
    }
    if cur.iter().any(|part| !part.trim().is_empty()) {
        blocks.push(cur);
    }

    let mut records = Vec::new();
    let mut errors = 0usize;
    for (index, raw_block) in blocks.iter().enumerate() {
        let mut start = 0usize;
        let mut end = raw_block.len();
        while start < end && raw_block[start].trim().is_empty() {
            start += 1;
        }
        while end > start && raw_block[end - 1].trim().is_empty() {
            end -= 1;
        }
        if start >= end {
            continue;
        }
        let block = &raw_block[start..end];
        let header_line = block[0].trim();
        let parsed_header = header_line
            .strip_prefix('【')
            .and_then(|rest| rest.split_once('】'))
            .filter(|(inside, _)| !inside.is_empty())
            .map(|(_, after)| after)
            .and_then(|after| {
                let parts: Vec<&str> = after.splitn(4, ',').collect();
                if parts.len() >= 3 { Some(parts) } else { None }
            });
        let Some(parts) = parsed_header else {
            if !(ignore_first_bad && index == 0) {
                errors += 1;
            }
            continue;
        };
        let ts_text = parts[0].trim();
        let category = parts[1].trim();
        let function = parts[2].trim();
        let rest = parts.get(3).map(|part| part.trim()).unwrap_or("");

        let mut details: Vec<(String, String)> = Vec::new();
        for line in &block[1..] {
            let stripped = line.trim();
            if stripped.is_empty() {
                continue;
            }
            let mut pos = stripped.find('：');
            if pos == Some(0) || pos.is_none() {
                pos = stripped.find(':');
            }
            let Some(pos) = pos else { continue };
            if pos == 0 {
                continue;
            }
            let sep_len = stripped[pos..]
                .chars()
                .next()
                .map(|ch| ch.len_utf8())
                .unwrap_or(1);
            let key = stripped[..pos].trim();
            let value = stripped[pos + sep_len..].trim();
            if !key.is_empty() && !details.iter().any(|(existing, _)| existing == key) {
                details.push((key.to_string(), value.to_string()));
            }
        }

        let (subject_action, result) = if let Some((left, right)) = rest.rsplit_once('，') {
            (left, right)
        } else {
            (rest, "")
        };
        let mut cat_parts: Vec<&str> = Vec::new();
        if !category.is_empty() {
            cat_parts.push(category);
        }
        if !function.is_empty() {
            cat_parts.push(function);
        }
        let category_label = if cat_parts.is_empty() {
            "安全日志".to_string()
        } else {
            cat_parts.join(" / ")
        };
        let title = if !result.is_empty() {
            format!("{subject_action}，{result}")
        } else if !rest.is_empty() {
            rest.to_string()
        } else {
            "安全事件".to_string()
        };
        let mut pairs: Vec<(String, Value)> = Vec::new();
        if !result.is_empty() {
            pairs.push(("结果".to_string(), Value::String(result.to_string())));
        }
        for (key, value) in &details {
            pairs.push((key.clone(), Value::String(value.clone())));
        }
        let fields = fields_from_pairs(pairs);
        let raw = block.join("\n");
        let process = security_detail(&details, "操作进程").to_string();
        let mut path = security_detail(&details, "文件路径").to_string();
        if path.is_empty() {
            path = security_detail(&details, "文件").to_string();
        }
        let pid_text = security_detail(&details, "进程ID");
        let pid = if pid_text.is_empty() {
            0
        } else {
            parse_pid(Some(&Value::String(pid_text.to_string())))
        };
        let level = security_level(subject_action, result);
        records.push(make_record(
            MakeRecord {
                source: "security",
                raw: &raw,
                ts: ts_from_text(ts_text, tz_offset),
                time_text: ts_text,
                level,
                category: &category_label,
                title: &title,
                detail: &raw,
                fields,
                process: &process,
                pid,
                path: &path,
                rule: "",
                action: "",
                verdict: result,
            },
            tz_offset,
        ));
    }
    (records, errors)
}

fn json_ts_time(item: &Map<String, Value>, tz_offset: i64) -> (f64, String) {
    let ts_value = match item.get("ts") {
        Some(v) if !v.is_null() => Some(v),
        _ => item.get("timestamp"),
    };
    let mut ts = to_float(ts_value, 0.0);
    if ts > 1e11 {
        ts /= 1000.0;
    }
    let mut time_text = str_or(item, &["time"], "").trim().to_string();
    if ts <= 0.0 && !time_text.is_empty() {
        ts = ts_from_text(&time_text, tz_offset);
    }
    if time_text.is_empty() {
        time_text = fmt_ts(ts, tz_offset);
    }
    (ts, time_text)
}

fn parse_scan(text: &str, tz_offset: i64) -> (Vec<Record>, usize) {
    let mut records = Vec::new();
    let mut errors = 0;
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            errors += 1;
            continue;
        };
        let Value::Object(item) = value else {
            errors += 1;
            continue;
        };
        let verdict = str_or(&item, &["verdict"], "clean")
            .trim()
            .to_lowercase();
        let label = verdict_label(&verdict);
        let path = str_or(&item, &["path"], "");
        let normalized = path.replace('\\', "/");
        let basename = normalized.rsplit('/').next().unwrap_or("");
        let name = if !basename.is_empty() {
            basename.to_string()
        } else if !path.is_empty() {
            path.clone()
        } else {
            "（未知文件）".into()
        };
        let ts = to_float(item.get("ts"), 0.0);
        let reasons = match item.get("reasons") {
            Some(Value::Array(items)) => items
                .iter()
                .filter(|v| py_truthy(Some(v)))
                .map(py_str)
                .collect::<Vec<_>>()
                .join("；"),
            Some(Value::Null) | None => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => py_str(other),
        };
        let score = to_float(item.get("score"), 0.0);
        let size = clamp_int(item.get("size"), 0, 9_007_199_254_740_992, 0);
        let pairs: Vec<(String, Value)> = vec![
            ("判定".into(), Value::String(label.clone())),
            ("评分".into(), Value::String(format!("{score:.4}"))),
            (
                "缓存".into(),
                Value::Bool(item.get("cached").map(|v| py_truthy(Some(v))).unwrap_or(false)),
            ),
            ("文件大小".into(), Value::String(format!("{size} 字节"))),
            ("SHA256".into(), item.get("sha256").cloned().unwrap_or(Value::Null)),
            ("路径".into(), Value::String(path.clone())),
            ("原因".into(), Value::String(reasons.clone())),
        ];
        let fields = fields_from_pairs(pairs);
        let level = scan_level(&verdict);
        let title = format!("{label} · {name}");
        let detail = if reasons.is_empty() {
            format!("{label}：{path}")
        } else {
            reasons
        };
        let time_text = fmt_ts(ts, tz_offset);
        records.push(make_record(
            MakeRecord {
                source: "scan",
                raw,
                ts,
                time_text: &time_text,
                level,
                category: &label,
                title: &title,
                detail: &detail,
                fields,
                process: "",
                pid: 0,
                path: &path,
                rule: "",
                action: "",
                verdict: &verdict,
            },
            tz_offset,
        ));
    }
    (records, errors)
}

fn parse_ops(text: &str, tz_offset: i64) -> (Vec<Record>, usize) {
    let mut records = Vec::new();
    let mut errors = 0;
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            errors += 1;
            continue;
        };
        let Value::Object(item) = value else {
            errors += 1;
            continue;
        };
        let (ts, time_text) = json_ts_time(&item, tz_offset);
        let category_raw = str_or(&item, &["category"], "ops").trim().to_string();
        let category = ops_category_label(&category_raw);
        let action = str_or(&item, &["action"], "").trim().to_string();
        let detail = str_or(&item, &["detail"], "").trim().to_string();
        let ok = !matches!(item.get("ok"), Some(Value::Bool(false)));
        let result_text = if ok { "成功" } else { "失败" };
        let pairs: Vec<(String, Value)> = vec![
            ("分类".into(), Value::String(category_raw.clone())),
            ("操作".into(), Value::String(action.clone())),
            ("结果".into(), Value::String(result_text.into())),
            ("详情".into(), Value::String(detail.clone())),
            ("附加信息".into(), item.get("extra").cloned().unwrap_or(Value::Null)),
            ("记录时间".into(), item.get("time").cloned().unwrap_or(Value::Null)),
        ];
        let fields = fields_from_pairs(pairs);
        let level = if ok { "info" } else { "error" };
        let title = if detail.is_empty() {
            if action.is_empty() {
                "操作审计".into()
            } else {
                action.clone()
            }
        } else {
            format!("{action} · {detail}")
        };
        let detail_final = if detail.is_empty() { action.clone() } else { detail };
        let verdict = if ok { "ok" } else { "failed" };
        records.push(make_record(
            MakeRecord {
                source: "ops",
                raw,
                ts,
                time_text: &time_text,
                level,
                category: &category,
                title: &title,
                detail: &detail_final,
                fields,
                process: "",
                pid: 0,
                path: "",
                rule: "",
                action: &action,
                verdict,
            },
            tz_offset,
        ));
    }
    (records, errors)
}

fn parse_network(text: &str, tz_offset: i64) -> (Vec<Record>, usize) {
    let mut records = Vec::new();
    let mut errors = 0;
    for line in text.lines() {
        let raw = line.trim();
        if raw.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            errors += 1;
            continue;
        };
        let Value::Object(item) = value else {
            errors += 1;
            continue;
        };
        let (ts, time_text) = json_ts_time(&item, tz_offset);
        let action = str_or(&item, &["action"], "").trim().to_string();
        let action_label = network_action_label(&action);
        let reason = str_or(&item, &["reason"], "").trim().to_string();
        let ok = !matches!(item.get("ok"), Some(Value::Bool(false)));
        let result_text = if ok { "成功" } else { "失败" };
        let pairs: Vec<(String, Value)> = vec![
            ("动作".into(), Value::String(action.clone())),
            ("原因".into(), Value::String(reason.clone())),
            ("模式".into(), item.get("mode").cloned().unwrap_or(Value::Null)),
            ("结果".into(), Value::String(result_text.into())),
            ("WFP规则数".into(), item.get("wfp_rules").cloned().unwrap_or(Value::Null)),
            ("已移除规则".into(), item.get("wfp_removed").cloned().unwrap_or(Value::Null)),
            ("目标".into(), item.get("target").cloned().unwrap_or(Value::Null)),
            ("地址".into(), item.get("address").cloned().unwrap_or(Value::Null)),
            ("附加信息".into(), item.get("extra").cloned().unwrap_or(Value::Null)),
        ];
        let fields = fields_from_pairs(pairs);
        let title = if reason.is_empty() {
            action_label.clone()
        } else {
            format!("{action_label} · {reason}")
        };
        let detail = if reason.is_empty() { title.clone() } else { reason };
        let level = if ok { "info" } else { "error" };
        let verdict = if ok { "ok" } else { "failed" };
        records.push(make_record(
            MakeRecord {
                source: "network",
                raw,
                ts,
                time_text: &time_text,
                level,
                category: &action_label,
                title: &title,
                detail: &detail,
                fields,
                process: "",
                pid: 0,
                path: "",
                rule: "",
                action: &action,
                verdict,
            },
            tz_offset,
        ));
    }
    (records, errors)
}

// ------------------------------------------------------------------ file tail

struct TailRead {
    text: String,
    size: u64,
    mtime: f64,
    truncated: bool,
}

fn read_tail(path: &Path, lines: usize, bytes_per_line: usize) -> TailRead {
    let empty = TailRead {
        text: String::new(),
        size: 0,
        mtime: 0.0,
        truncated: false,
    };
    let Ok(meta) = std::fs::metadata(path) else {
        return empty;
    };
    if !meta.is_file() {
        return empty;
    }
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    if size == 0 {
        return TailRead {
            text: String::new(),
            size,
            mtime,
            truncated: false,
        };
    }
    let budget = MAX_READ_BYTES.min(
        (256 * 1024).max((lines as u64).saturating_mul((bytes_per_line.max(256)) as u64)),
    );
    let offset = size.saturating_sub(budget);
    let Ok(mut file) = File::open(path) else {
        return TailRead {
            text: String::new(),
            size,
            mtime,
            truncated: false,
        };
    };
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return TailRead {
            text: String::new(),
            size,
            mtime,
            truncated: false,
        };
    }
    let mut data = Vec::new();
    if file.read_to_end(&mut data).is_err() {
        return TailRead {
            text: String::new(),
            size,
            mtime,
            truncated: false,
        };
    }
    let truncated = offset > 0;
    if truncated
        && let Some(pos) = data.iter().position(|b| *b == b'\n')
    {
        data.drain(..=pos);
    }
    let text = String::from_utf8_lossy(&data)
        .trim_start_matches('\u{feff}')
        .to_string();
    TailRead {
        text,
        size,
        mtime,
        truncated,
    }
}

/// Query one JSONL log source. Returns a JSON value compatible with
/// `LogCenter.query`'s `records / categories / stats`.
#[allow(clippy::too_many_arguments)]
pub fn query_jsonl(
    path: &str,
    format: &str,
    lines: Option<&Value>,
    bytes_per_line: Option<&Value>,
    query: &str,
    level: &str,
    category: &str,
    since: Option<&Value>,
    before: Option<&Value>,
    tz_offset: i64,
) -> Result<Value, String> {
    let limit = clamp_int(lines, MIN_LINES as i64, MAX_LINES as i64, 500) as usize;
    let per_line = clamp_int(bytes_per_line, 256, 65_536, 700) as usize;
    let tail = read_tail(Path::new(path), limit, per_line);
    let (mut parsed, parse_errors) = match format {
        "jsonl_guard" => parse_guard(&tail.text, tz_offset),
        "jsonl_scan" => parse_scan(&tail.text, tz_offset),
        "jsonl_ops" => parse_ops(&tail.text, tz_offset),
        "jsonl_network" => parse_network(&tail.text, tz_offset),
        "app" => parse_app(&tail.text, tz_offset),
        "security" => parse_security(&tail.text, tz_offset, tail.truncated),
        other => return Err(format!("未知日志格式：{other}")),
    };
    let mut truncated = tail.truncated;
    if parsed.len() > limit {
        let drop = parsed.len() - limit;
        parsed.drain(..drop);
        truncated = true;
    }
    let loaded = parsed.len();

    // finalize IDs before filtering (duplicates counted against full parsed list)
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut finalized: Vec<(String, Record)> = Vec::with_capacity(parsed.len());
    for rec in parsed {
        let hex = sha1_hex(rec.raw_full.as_bytes());
        let base = format!("{}-{}", rec.source, &hex[..12]);
        let count = seen.entry(base.clone()).or_insert(0);
        *count += 1;
        let id = if *count == 1 {
            base
        } else {
            format!("{base}-{count}")
        };
        finalized.push((id, rec));
    }

    let tokens = tokenize(query);
    let since_f = to_float(since, 0.0).max(0.0);
    let before_f = to_float(before, 0.0).max(0.0);
    let mut base: Vec<usize> = Vec::new();
    for (idx, (_id, rec)) in finalized.iter().enumerate() {
        if since_f > 0.0 && (rec.ts <= 0.0 || rec.ts < since_f) {
            continue;
        }
        if before_f > 0.0 && (rec.ts <= 0.0 || rec.ts > before_f) {
            continue;
        }
        if !tokens.is_empty() {
            let hay = haystack(rec);
            if !tokens.iter().all(|tok| hay.contains(tok)) {
                continue;
            }
        }
        base.push(idx);
    }

    let mut cat_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for idx in &base {
        let key = {
            let c = &finalized[*idx].1.category;
            if c.is_empty() { "其他".to_string() } else { c.clone() }
        };
        *cat_counts.entry(key).or_insert(0) += 1;
    }
    let mut cats: Vec<(String, usize)> = cat_counts.into_iter().collect();
    cats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let categories: Vec<Value> = cats
        .into_iter()
        .take(40)
        .map(|(name, count)| json!({"key": name, "label": name, "count": count}))
        .collect();

    let category_filter = category.trim();
    let cat_applied: Vec<usize> = base
        .iter()
        .copied()
        .filter(|idx| category_filter.is_empty() || finalized[*idx].1.category == category_filter)
        .collect();
    let mut by_level: Vec<(&str, usize)> = LEVELS.iter().map(|l| (*l, 0usize)).collect();
    for idx in &cat_applied {
        let lvl = finalized[*idx].1.level;
        if let Some(entry) = by_level.iter_mut().find(|(name, _)| *name == lvl) {
            entry.1 += 1;
        }
    }
    let mut level_filter = level.trim().to_lowercase();
    if !LEVELS.contains(&level_filter.as_str()) {
        level_filter.clear();
    }
    let matched: Vec<usize> = cat_applied
        .iter()
        .copied()
        .filter(|idx| {
            let lvl = finalized[*idx].1.level;
            match level_filter.as_str() {
                "" => true,
                "error" => lvl == "critical" || lvl == "error",
                other => lvl == other,
            }
        })
        .collect();

    let records: Vec<Value> = matched
        .iter()
        .map(|idx| record_to_json(&finalized[*idx].1, &finalized[*idx].0))
        .collect();
    let mut by_level_map = Map::new();
    for (name, count) in &by_level {
        by_level_map.insert((*name).to_string(), json!(*count));
    }
    Ok(json!({
        "records": records,
        "categories": categories,
        "tokens": tokens,
        "stats": {
            "loaded": loaded,
            "base": base.len(),
            "matched": matched.len(),
            "returned": matched.len(),
            "by_level": Value::Object(by_level_map),
            "truncated": truncated,
            "parse_errors": parse_errors,
            "size": tail.size,
            "mtime": tail.mtime,
            "max_lines": limit,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn unique_temp(name: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        path.push(format!("dreamav-logs-{name}-{nanos}.jsonl"));
        path
    }

    #[test]
    fn sha1_matches_known_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"The quick brown fox jumps over the lazy dog"),
            "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
        );
    }

    #[test]
    fn local_time_roundtrip() {
        let offset = 8 * 3600;
        let ts = ts_from_text("2026-12-26 09:15:00", offset);
        assert_eq!(fmt_ts(ts, offset), "2026-12-26 09:15:00");
        assert!(ts > 0.0);
        assert_eq!(fmt_ts(0.0, offset), "");
        assert_eq!(ts_from_text("2026/12/26 09:15:00", offset), ts);
        assert_eq!(ts_from_text("bad", offset), 0.0);
    }

    #[test]
    fn parses_guard_scan_ops_network_and_filters() {
        let offset = 8 * 3600;
        let guard = unique_temp("guard");
        let mut file = File::create(&guard).unwrap();
        writeln!(file, r#"{{"kind":"file","action":"blocked","path":"C:\\Temp\\evil.exe","verdict":"malicious","detail":"阻止可疑文件写入","rule":"ransomware.burst","pid":4321,"process":"evil.exe","ts":1798246800,"time":"2026-12-26 09:00:00"}}"#).unwrap();
        writeln!(file, r#"{{"kind":"system","action":"started","verdict":"info","detail":"主动防御已启动","ts":1798246900,"time":"2026-12-26 09:01:40"}}"#).unwrap();
        writeln!(file, "not-json").unwrap();
        drop(file);
        let result = query_jsonl(
            guard.to_str().unwrap(),
            "jsonl_guard",
            Some(&json!(50)),
            Some(&json!(900)),
            "EVIL",
            "",
            "",
            None,
            None,
            offset,
        )
        .unwrap();
        assert_eq!(result["stats"]["matched"], 1);
        assert_eq!(result["stats"]["parse_errors"], 1);
        assert_eq!(result["records"][0]["level"], "error");
        assert_eq!(result["records"][0]["category"], "文件");
        assert_eq!(result["records"][0]["rule"], "ransomware.burst");
        let _ = std::fs::remove_file(guard);

        let scan = unique_temp("scan");
        let mut file = File::create(&scan).unwrap();
        writeln!(file, r#"{{"ts":1798247700,"path":"C:\\Temp\\evil.exe","verdict":"malicious","score":0.97,"sha256":"bbbb","size":1234,"cached":false,"reasons":["高启发","签名可疑"]}}"#).unwrap();
        drop(file);
        let result = query_jsonl(
            scan.to_str().unwrap(),
            "jsonl_scan",
            Some(&json!(50)),
            Some(&json!(700)),
            "",
            "error",
            "",
            None,
            None,
            offset,
        )
        .unwrap();
        assert_eq!(result["records"][0]["fields"]["判定"], "恶意");
        assert_eq!(result["records"][0]["time"], "2026-12-26 09:15:00");
        assert_eq!(result["stats"]["by_level"]["error"], 1);
        let _ = std::fs::remove_file(scan);

        let ops = unique_temp("ops");
        let mut file = File::create(&ops).unwrap();
        writeln!(file, r#"{{"ts":1798248000,"time":"2026-12-26 09:20:00","category":"quarantine","action":"clean","ok":true,"detail":"清理隔离区文件","extra":{{"count":2}}}}"#).unwrap();
        drop(file);
        let result = query_jsonl(
            ops.to_str().unwrap(),
            "jsonl_ops",
            Some(&json!(50)),
            Some(&json!(700)),
            "",
            "",
            "",
            None,
            None,
            offset,
        )
        .unwrap();
        assert_eq!(result["records"][0]["fields"]["附加信息"], "{\"count\": 2}");
        assert_eq!(result["records"][0]["category"], "隔离区");
        let _ = std::fs::remove_file(ops);

        let network = unique_temp("network");
        let mut file = File::create(&network).unwrap();
        writeln!(file, r#"{{"ts":1798248600,"action":"apply","reason":"阻止外联","ok":true,"wfp_removed":false,"mode":"blocked","wfp_rules":3}}"#).unwrap();
        drop(file);
        let result = query_jsonl(
            network.to_str().unwrap(),
            "jsonl_network",
            Some(&json!(50)),
            Some(&json!(700)),
            "阻止",
            "",
            "",
            None,
            None,
            offset,
        )
        .unwrap();
        assert_eq!(result["stats"]["matched"], 1);
        assert_eq!(result["records"][0]["fields"]["WFP规则数"], "3");
        let _ = std::fs::remove_file(network);
    }

    #[test]
    fn parses_app_and_security_text_logs() {
        let offset = 8 * 3600;
        let app = unique_temp("app");
        std::fs::write(
            &app,
            "2026-12-26 09:00:00 INFO [dreamav.webui] 界面已就绪\n2026-12-26 09:02:00 ERROR [dreamav.webui] 读取配置失败\nTraceback: boom\n",
        )
        .unwrap();
        let result = query_jsonl(
            app.to_str().unwrap(),
            "app",
            Some(&json!(50)),
            Some(&json!(700)),
            "BOOM",
            "error",
            "",
            None,
            None,
            offset,
        )
        .unwrap();
        assert_eq!(result["stats"]["matched"], 1);
        assert_eq!(result["records"][0]["category"], "webui");
        assert_eq!(result["records"][0]["level"], "error");
        assert_eq!(result["records"][0]["fields"]["模块"], "dreamav.webui");
        assert!(
            result["records"][0]["detail"]
                .as_str()
                .unwrap()
                .contains("Traceback: boom")
        );
        let _ = std::fs::remove_file(app);

        let sep = ">".repeat(80);
        let block = format!(
            "【1】2026-12-26 09:00:00,病毒防护,文件监控,evil.exe 触犯恶意文件防护规则，已隔离\n\n检测名：Trojan\n进程ID：4321\n操作进程：C:\\Temp\\evil.exe\n文件路径：C:\\Temp\\evil.exe\n\n{sep}\n"
        );
        let security_text = format!("broken-header\n{sep}\n{block}");
        let (records, errors) = parse_security(&security_text, offset, false);
        assert_eq!(errors, 1);
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.level, "error");
        assert_eq!(record.category, "病毒防护 / 文件监控");
        assert_eq!(record.title, "evil.exe 触犯恶意文件防护规则，已隔离");
        assert_eq!(record.pid, 4321);
        assert_eq!(record.process, "C:\\Temp\\evil.exe");
        assert_eq!(record.path, "C:\\Temp\\evil.exe");
        assert_eq!(record.verdict, "已隔离");
        assert!(
            record
                .fields
                .iter()
                .any(|(key, value)| key == "检测名" && value == "Trojan")
        );
        assert!(
            record
                .fields
                .iter()
                .any(|(key, value)| key == "结果" && value == "已隔离")
        );
        let (records, errors) = parse_security(&security_text, offset, true);
        assert_eq!(errors, 0);
        assert_eq!(records.len(), 1);

        let security = unique_temp("security");
        std::fs::write(&security, &security_text).unwrap();
        let result = query_jsonl(
            security.to_str().unwrap(),
            "security",
            Some(&json!(50)),
            Some(&json!(1600)),
            "evil",
            "",
            "",
            None,
            None,
            offset,
        )
        .unwrap();
        assert_eq!(result["stats"]["matched"], 1);
        assert_eq!(result["stats"]["parse_errors"], 1);
        assert_eq!(result["records"][0]["pid"], 4321);
        let _ = std::fs::remove_file(security);

        let (records, errors) = parse_app("2026-12-26 09:00:00 INFO [dreamav.webui] 界面已就绪\n", offset);
        assert_eq!(errors, 0);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].category, "webui");
        assert_eq!(records[0].fields[0], ("模块".to_string(), "dreamav.webui".to_string()));
    }
}