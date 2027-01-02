//! Built-in active-defense command-line rule matcher.
//!
//! The Python guard defines ~135 high-signal command rules.  Evaluating all
//! of them with Python `re` on every process-start event is a hot path, so
//! compatible patterns are compiled once here with Rust's linear-time `regex`
//! engine.  Patterns that use unsupported constructs (look-around/backrefs)
//! are reported back to the caller so it can evaluate only those few rules
//! with Python `re`, preserving exact ordering and semantics.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{Value, json};

pub const MAX_RULES: usize = 1024;
const MAX_PATTERN_BYTES: usize = 16 * 1024;
const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct RuleInput {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: String,
    pattern: String,
    #[serde(default)]
    sensitive: bool,
}

struct CompiledRule {
    index: usize,
    id: String,
    sensitive: bool,
    regex: Regex,
}

struct UnsupportedRule {
    index: usize,
    id: String,
    error: String,
}

struct Engine {
    rule_count: usize,
    compiled: Vec<CompiledRule>,
    unsupported: Vec<UnsupportedRule>,
}

static ENGINE: OnceLock<Mutex<Option<Engine>>> = OnceLock::new();

fn engine_slot() -> &'static Mutex<Option<Engine>> {
    ENGINE.get_or_init(|| Mutex::new(None))
}

pub fn info_json() -> Value {
    let loaded = engine_slot()
        .lock()
        .ok()
        .and_then(|guard| {
            guard.as_ref().map(|engine| {
                json!({
                    "loaded": true,
                    "rule_count": engine.rule_count,
                    "supported": engine.compiled.len(),
                    "unsupported": engine.unsupported.iter().map(|item| json!({
                        "index": item.index,
                        "id": item.id,
                        "error": item.error,
                    })).collect::<Vec<_>>(),
                })
            })
        })
        .unwrap_or_else(|| json!({"loaded": false}));
    json!({
        "engine": "rust",
        "schema": 1,
        "ops": ["guardcmd.info", "guardcmd.load", "guardcmd.match"],
        "c_abi": ["dreamav_guardcmd_match_csv"],
        "case_insensitive": true,
        "dot_matches_new_line": true,
        "status": loaded,
    })
}

fn compile_rules(rules: &[RuleInput]) -> Result<Engine, String> {
    if rules.len() > MAX_RULES {
        return Err(format!("命令行规则数量超过上限 {MAX_RULES}"));
    }
    let mut compiled = Vec::with_capacity(rules.len());
    let mut unsupported = Vec::new();
    for rule in rules {
        let index = rule.index;
        if rule.pattern.len() > MAX_PATTERN_BYTES {
            unsupported.push(UnsupportedRule {
                index,
                id: rule.id.clone(),
                error: "pattern too large".to_string(),
            });
            continue;
        }
        let built = RegexBuilder::new(&rule.pattern)
            .case_insensitive(true)
            .dot_matches_new_line(true)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build();
        match built {
            Ok(regex) => compiled.push(CompiledRule {
                index,
                id: rule.id.clone(),
                sensitive: rule.sensitive,
                regex,
            }),
            Err(err) => unsupported.push(UnsupportedRule {
                index,
                id: rule.id.clone(),
                error: err.to_string(),
            }),
        }
    }
    Ok(Engine {
        rule_count: rules.len(),
        compiled,
        unsupported,
    })
}

fn load(req: &Value) -> Result<Value, String> {
    let rows = req
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "缺少 rules 数组".to_string())?;
    let mut inputs = Vec::with_capacity(rows.len());
    for (position, row) in rows.iter().enumerate() {
        let mut parsed: RuleInput = serde_json::from_value(row.clone())
            .map_err(|err| format!("第 {position} 条命令行规则无效：{err}"))?;
        parsed.index = row
            .get("index")
            .and_then(Value::as_u64)
            .map(|value| value as usize)
            .unwrap_or(position);
        inputs.push(parsed);
    }
    let engine = compile_rules(&inputs)?;
    let summary = json!({
        "engine": "rust",
        "rule_count": engine.rule_count,
        "supported": engine.compiled.len(),
        "unsupported": engine.unsupported.iter().map(|item| json!({
            "index": item.index,
            "id": item.id,
            "error": item.error,
        })).collect::<Vec<_>>(),
    });
    let mut guard = engine_slot()
        .lock()
        .map_err(|_| "命令行规则引擎锁不可用".to_string())?;
    *guard = Some(engine);
    Ok(summary)
}

fn collect_matches<'a>(
    engine: &'a Engine,
    command: &str,
    mode: &str,
    disabled: &HashSet<&str>,
) -> Vec<&'a CompiledRule> {
    let mut matches = Vec::new();
    if command.is_empty() {
        return matches;
    }
    let batch = mode == "all";
    let sensitive_only = mode == "sensitive_first";
    for rule in &engine.compiled {
        if rule.id.is_empty() || disabled.contains(rule.id.as_str()) {
            continue;
        }
        if sensitive_only && !rule.sensitive {
            continue;
        }
        if rule.regex.is_match(command) {
            matches.push(rule);
            if !batch {
                break;
            }
        }
    }
    matches
}

fn match_request(req: &Value) -> Result<Value, String> {
    let command = match req.get("command") {
        Some(Value::String(text)) => text.as_str(),
        Some(Value::Null) | None => "",
        Some(other) => {
            return Err(format!("command 必须为字符串（收到 {other}）"));
        }
    };
    let mode = req.get("mode").and_then(Value::as_str).unwrap_or("first");
    if !matches!(mode, "first" | "all" | "sensitive_first") {
        return Err(format!("未知的 guardcmd.match 模式：{mode}"));
    }
    let disabled: HashSet<&str> = req
        .get("disabled")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let guard = engine_slot()
        .lock()
        .map_err(|_| "命令行规则引擎锁不可用".to_string())?;
    let engine = guard
        .as_ref()
        .ok_or_else(|| "命令行规则尚未加载（请先调用 guardcmd.load）".to_string())?;
    let matches: Vec<Value> = collect_matches(engine, command, mode, &disabled)
        .into_iter()
        .map(|rule| json!({"index": rule.index, "id": rule.id}))
        .collect();
    Ok(json!({
        "mode": mode,
        "rule_count": engine.rule_count,
        "supported": engine.compiled.len(),
        "matches": matches,
    }))
}

/// Direct C-ABI match used by the process-start hot path.
///
/// `mode_id`: 0 = first, 1 = sensitive_first, 2 = all.  `disabled` contains
/// rule ids separated by `\n` (empty slice when none are disabled).  Returns
/// the matched rule indexes as a compact comma-separated string, leaving JSON
/// serialization out of the per-event path.  Engine-not-loaded and invalid
/// input return an error so the Python caller can fall back to `guardcmd.match`.
pub fn match_direct_csv(
    command: &str,
    mode_id: u32,
    disabled: &[&str],
) -> Result<String, String> {
    let mode = match mode_id {
        0 => "first",
        1 => "sensitive_first",
        2 => "all",
        other => return Err(format!("未知的 guardcmd.match 模式编号：{other}")),
    };
    let guard = engine_slot()
        .lock()
        .map_err(|_| "命令行规则引擎锁不可用".to_string())?;
    let engine = guard
        .as_ref()
        .ok_or_else(|| "命令行规则尚未加载（请先调用 guardcmd.load）".to_string())?;
    let disabled: HashSet<&str> = disabled
        .iter()
        .copied()
        .filter(|rid| !rid.is_empty())
        .collect();
    let matches = collect_matches(engine, command, mode, &disabled);
    let mut out = String::new();
    for (position, rule) in matches.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&rule.index.to_string());
    }
    Ok(out)
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "guardcmd.info" => Ok(info_json()),
        "guardcmd.load" => load(req),
        "guardcmd.match" => match_request(req),
        other => Err(format!("未知操作：{other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rules() -> Value {
        json!([
            {"index": 0, "id": "cmd.a", "pattern": r"powershell(?:\.exe)?\b[^\n]*\s-enc\b", "sensitive": false},
            {"index": 1, "id": "cmd.b", "pattern": r"(?<!x)todo", "sensitive": true},
            {"index": 2, "id": "cmd.c", "pattern": r"(?i:format)\s+[a-z]:", "sensitive": true},
            {"index": 3, "id": "cmd.d", "pattern": r"vssadmin\s+delete\s+shadows", "sensitive": true},
        ])
    }

    #[test]
    fn load_reports_unsupported_and_matches_in_order() {
        let loaded = load(&json!({"rules": sample_rules()})).unwrap();
        assert_eq!(loaded["supported"], 3);
        assert_eq!(loaded["unsupported"].as_array().unwrap().len(), 1);
        assert_eq!(loaded["unsupported"][0]["id"], "cmd.b");
        let first = match_request(&json!({
            "command": "powershell.exe -NoP -enc AAA vssadmin delete shadows",
            "mode": "first",
        }))
        .unwrap();
        assert_eq!(first["matches"][0]["id"], "cmd.a");
        let all = match_request(&json!({
            "command": "powershell.exe -NoP -enc AAA vssadmin delete shadows",
            "mode": "all",
        }))
        .unwrap();
        let ids: Vec<&str> = all["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["cmd.a", "cmd.d"]);
        let sensitive = match_request(&json!({
            "command": "powershell.exe -NoP -enc AAA vssadmin delete shadows",
            "mode": "sensitive_first",
        }))
        .unwrap();
        assert_eq!(sensitive["matches"][0]["id"], "cmd.d");
    }

    #[test]
    fn disabled_and_empty_command_are_respected() {
        let _ = load(&json!({"rules": sample_rules()})).unwrap();
        let empty = match_request(&json!({"command": "", "mode": "all"})).unwrap();
        assert!(empty["matches"].as_array().unwrap().is_empty());
        let skipped = match_request(&json!({
            "command": "vssadmin delete shadows",
            "mode": "first",
            "disabled": ["cmd.d"],
        }))
        .unwrap();
        assert!(skipped["matches"].as_array().unwrap().is_empty());
        let unknown = match_request(&json!({"command": "x", "mode": "weird"}));
        assert!(unknown.is_err());
    }

    #[test]
    fn case_insensitive_dotall_and_groups_work() {
        let _ = load(&json!({"rules": sample_rules()})).unwrap();
        let matched = match_request(&json!({
            "command": "FORMAT C:",
            "mode": "sensitive_first",
        }))
        .unwrap();
        assert_eq!(matched["matches"][0]["id"], "cmd.c");
        let multiline = match_request(&json!({
            "command": "powershell\n-enc AAAA",
            "mode": "first",
        }))
        .unwrap();
        assert_eq!(multiline["matches"][0]["id"], "cmd.a");
    }

    #[test]
    fn direct_csv_matches_json_modes_and_disabled() {
        let _ = load(&json!({"rules": sample_rules()})).unwrap();
        let command = "vssadmin delete shadows /all FORMAT C:";
        assert_eq!(match_direct_csv(command, 2, &[]).unwrap(), "2,3");
        assert_eq!(match_direct_csv(command, 0, &[]).unwrap(), "2");
        assert_eq!(match_direct_csv(command, 1, &[]).unwrap(), "2");
        assert_eq!(match_direct_csv(command, 1, &["cmd.c"]).unwrap(), "3");
        assert_eq!(match_direct_csv("", 2, &[]).unwrap(), "");
        assert_eq!(match_direct_csv("benign text", 0, &[]).unwrap(), "");
        assert!(match_direct_csv(command, 9, &[]).is_err());
    }
}
