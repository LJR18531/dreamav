//! Smart hidden-PowerShell risk-factor matcher (Rust backend).
//!
//! The Python smart judge ships public scoring logic and public baseline risk
//! factors.  This engine compiles those factor patterns once and evaluates
//! them on every hidden-PowerShell decision (linear-time `regex`, no
//! catastrophic backtracking).  Patterns using look-around/backrefs are
//! reported back to Python so only those few rules are evaluated with Python
//! `re`, preserving exact ordering and semantics.
//!
//! A local closed-source rule pack can be embedded at build time through
//! `build.rs` (`private_pack::pack_json`).  Those rules never live in the
//! public repository; they are evaluated here after the public factors and
//! return only scoring metadata (`id`, `weight`, `hard`, `reason`) on a match.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{Value, json};

pub const MAX_PUBLIC_RULES: usize = 256;
const MAX_PRIVATE_RULES: usize = 256;
const MAX_PATTERN_BYTES: usize = 32 * 1024;
const MAX_PATTERNS_PER_GROUP: usize = 16;
const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;
const MAX_ID_LEN: usize = 128;
const MAX_REASON_LEN: usize = 400;
const DEFAULT_PRIVATE_WEIGHT: i32 = 4;

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct PublicRuleInput {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: String,
    pattern: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    skip_when_safe: bool,
}

struct CompiledPublicRule {
    index: usize,
    id: String,
    regex: Regex,
    target_raw: bool,
    skip_when_safe: bool,
}

struct UnsupportedPublicRule {
    index: usize,
    id: String,
    error: String,
}

#[derive(Debug, Deserialize)]
struct PrivatePackInput {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    rules: Vec<PrivateRuleInput>,
}

#[derive(Debug, Deserialize)]
struct PrivateRuleInput {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    all_of: Vec<String>,
    #[serde(default)]
    any_of: Vec<String>,
    #[serde(default)]
    none_of: Vec<String>,
    #[serde(default)]
    weight: Option<i32>,
    #[serde(default)]
    score: Option<i32>,
    #[serde(default = "default_true")]
    hard: bool,
    #[serde(default)]
    target: String,
    #[serde(default)]
    allow_safe: bool,
}

struct PrivateMatcher {
    all_of: Vec<Regex>,
    any_of: Vec<Regex>,
    none_of: Vec<Regex>,
}

impl PrivateMatcher {
    fn matches(&self, text: &str) -> bool {
        if self.all_of.is_empty() && self.any_of.is_empty() {
            return false;
        }
        if !self.all_of.iter().all(|regex| regex.is_match(text)) {
            return false;
        }
        if !self.any_of.is_empty() && !self.any_of.iter().any(|regex| regex.is_match(text)) {
            return false;
        }
        !self.none_of.iter().any(|regex| regex.is_match(text))
    }
}

struct CompiledPrivateRule {
    id: String,
    matcher: PrivateMatcher,
    weight: i32,
    hard: bool,
    reason: String,
    target_raw: bool,
    allow_safe: bool,
}

struct Engine {
    public_rule_count: usize,
    public_supported: Vec<CompiledPublicRule>,
    public_unsupported: Vec<UnsupportedPublicRule>,
    private_rules: Vec<CompiledPrivateRule>,
    private_errors: usize,
    private_configured: bool,
    private_version: u32,
}

static ENGINE: OnceLock<Mutex<Option<Engine>>> = OnceLock::new();

fn engine_slot() -> &'static Mutex<Option<Engine>> {
    ENGINE.get_or_init(|| Mutex::new(None))
}

fn compile_regex(pattern: &str) -> Result<Regex, String> {
    if pattern.trim().is_empty() {
        return Err("pattern empty".to_string());
    }
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err("pattern too large".to_string());
    }
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|err| err.to_string())
}

fn compile_group(patterns: &[String]) -> Result<Vec<Regex>, String> {
    if patterns.len() > MAX_PATTERNS_PER_GROUP {
        return Err("too many patterns in group".to_string());
    }
    let mut out = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        out.push(compile_regex(pattern)?);
    }
    Ok(out)
}

fn normalize_private_reason(input: &PrivateRuleInput) -> Result<String, String> {
    let raw = if !input.reason.trim().is_empty() {
        input.reason.trim()
    } else if !input.label.trim().is_empty() {
        input.label.trim()
    } else {
        return Err("reason/label empty".to_string());
    };
    if raw.len() > MAX_REASON_LEN {
        return Err("reason too long".to_string());
    }
    Ok(raw.to_string())
}

fn compile_private_rules(
    pack_json: Option<&str>,
    public_ids: &HashSet<String>,
) -> (Vec<CompiledPrivateRule>, usize, bool, u32) {
    let Some(raw) = pack_json else {
        return (Vec::new(), 0, false, 0);
    };
    if raw.trim().is_empty() {
        return (Vec::new(), 0, false, 0);
    }
    let pack: PrivatePackInput = match serde_json::from_str(raw) {
        Ok(pack) => pack,
        Err(_) => return (Vec::new(), 1, true, 0),
    };
    let mut compiled = Vec::new();
    let mut errors = 0usize;
    let mut seen_private: HashSet<String> = HashSet::new();
    let total = pack.rules.len();
    let mut accepted = 0usize;
    for input in pack.rules {
        if accepted >= MAX_PRIVATE_RULES {
            errors += 1;
            continue;
        }
        let id = input.id.trim().to_string();
        if id.is_empty()
            || id.len() > MAX_ID_LEN
            || id.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        {
            errors += 1;
            continue;
        }
        if public_ids.contains(&id) || seen_private.contains(&id) {
            errors += 1;
            continue;
        }
        let weight = input.weight.or(input.score).unwrap_or(DEFAULT_PRIVATE_WEIGHT);
        if !(1..=10).contains(&weight) {
            errors += 1;
            continue;
        }
        let reason = match normalize_private_reason(&input) {
            Ok(reason) => reason,
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        let target_text = input.target.trim().to_ascii_lowercase();
        let target_raw = match target_text.as_str() {
            "" | "normalized" => false,
            "raw" => true,
            _ => {
                errors += 1;
                continue;
            }
        };
        let mut all_patterns = input.all_of;
        if let Some(pattern) = input.pattern {
            if !pattern.trim().is_empty() {
                all_patterns.push(pattern);
            }
        }
        if all_patterns.len() > MAX_PATTERNS_PER_GROUP
            || input.any_of.len() > MAX_PATTERNS_PER_GROUP
            || input.none_of.len() > MAX_PATTERNS_PER_GROUP
            || (all_patterns.is_empty() && input.any_of.is_empty())
        {
            errors += 1;
            continue;
        }
        let matcher = match (
            compile_group(&all_patterns),
            compile_group(&input.any_of),
            compile_group(&input.none_of),
        ) {
            (Ok(all_of), Ok(any_of), Ok(none_of)) => PrivateMatcher {
                all_of,
                any_of,
                none_of,
            },
            _ => {
                errors += 1;
                continue;
            }
        };
        seen_private.insert(id.clone());
        compiled.push(CompiledPrivateRule {
            id,
            matcher,
            weight,
            hard: input.hard,
            reason,
            target_raw,
            allow_safe: input.allow_safe,
        });
        accepted += 1;
    }
    if total > MAX_PRIVATE_RULES {
        // Rules beyond the cap were already counted one by one above.
    }
    (compiled, errors, true, pack.version)
}

fn build_engine(req: &Value, pack_json: Option<&str>) -> Result<(Engine, Value), String> {
    let rows = req
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "缺少 rules 数组".to_string())?;
    if rows.len() > MAX_PUBLIC_RULES {
        return Err(format!("隐藏 PowerShell 风险规则数量超过上限 {MAX_PUBLIC_RULES}"));
    }
    let mut supported = Vec::new();
    let mut unsupported = Vec::new();
    let mut public_ids = HashSet::new();
    for (position, row) in rows.iter().enumerate() {
        let mut parsed: PublicRuleInput = serde_json::from_value(row.clone())
            .map_err(|err| format!("第 {position} 条风险规则无效：{err}"))?;
        parsed.index = row
            .get("index")
            .and_then(Value::as_u64)
            .map(|value| value as usize)
            .unwrap_or(position);
        if !parsed.id.is_empty() {
            public_ids.insert(parsed.id.clone());
        }
        let target_raw = parsed
            .target
            .as_deref()
            .map(|value| value.eq_ignore_ascii_case("raw"))
            .unwrap_or(false);
        match compile_regex(&parsed.pattern) {
            Ok(regex) => supported.push(CompiledPublicRule {
                index: parsed.index,
                id: parsed.id,
                regex,
                target_raw,
                skip_when_safe: parsed.skip_when_safe,
            }),
            Err(err) => unsupported.push(UnsupportedPublicRule {
                index: parsed.index,
                id: parsed.id,
                error: err,
            }),
        }
    }
    let (private_rules, private_errors, private_configured, private_version) =
        compile_private_rules(pack_json, &public_ids);
    let rule_count = rows.len();
    let summary = json!({
        "engine": "rust",
        "rule_count": rule_count,
        "supported": supported.len(),
        "unsupported": unsupported.iter().map(|item| json!({
            "index": item.index,
            "id": item.id,
            "error": item.error,
        })).collect::<Vec<_>>(),
        "private_configured": private_configured,
        "private_rules": private_rules.len(),
        "private_errors": private_errors,
        "private_version": private_version,
    });
    Ok((
        Engine {
            public_rule_count: rule_count,
            public_supported: supported,
            public_unsupported: unsupported,
            private_rules,
            private_errors,
            private_configured,
            private_version,
        },
        summary,
    ))
}

fn load_with_pack(req: &Value, pack_json: Option<&str>) -> Result<Value, String> {
    let (engine, summary) = build_engine(req, pack_json)?;
    let mut guard = engine_slot()
        .lock()
        .map_err(|_| "隐藏 PowerShell 规则引擎锁不可用".to_string())?;
    *guard = Some(engine);
    Ok(summary)
}

fn scan_engine(engine: &Engine, normalized: &str, raw: &str, safe: bool) -> Value {
    let mut public_hits: Vec<Value> = Vec::new();
    if !normalized.is_empty() || !raw.is_empty() {
        for rule in &engine.public_supported {
            if rule.id.is_empty() || (safe && rule.skip_when_safe) {
                continue;
            }
            let target = if rule.target_raw { raw } else { normalized };
            if rule.regex.is_match(target) {
                public_hits.push(json!({"index": rule.index, "id": rule.id}));
            }
        }
    }
    let mut private_hits: Vec<Value> = Vec::new();
    if !normalized.is_empty() || !raw.is_empty() {
        for rule in &engine.private_rules {
            if safe && !rule.allow_safe {
                continue;
            }
            let target = if rule.target_raw { raw } else { normalized };
            if rule.matcher.matches(target) {
                private_hits.push(json!({
                    "id": rule.id,
                    "weight": rule.weight,
                    "hard": rule.hard,
                    "reason": rule.reason,
                }));
            }
        }
    }
    json!({
        "safe": safe,
        "rule_count": engine.public_rule_count,
        "supported": engine.public_supported.len(),
        "public_hits": public_hits,
        "private_hits": private_hits,
    })
}

fn text_field<'a>(req: &'a Value, key: &str) -> Result<&'a str, String> {
    match req.get(key) {
        Some(Value::String(text)) => Ok(text.as_str()),
        Some(Value::Null) | None => Ok(""),
        Some(other) => Err(format!("{key} 必须为字符串（收到 {other}）")),
    }
}

fn scan_request(req: &Value) -> Result<Value, String> {
    let normalized = text_field(req, "normalized")?;
    let raw = match req.get("raw") {
        Some(Value::String(text)) => text.as_str(),
        Some(Value::Null) | None => normalized,
        Some(other) => {
            return Err(format!("raw 必须为字符串（收到 {other}）"));
        }
    };
    let safe = req.get("safe").and_then(Value::as_bool).unwrap_or(false);
    let guard = engine_slot()
        .lock()
        .map_err(|_| "隐藏 PowerShell 规则引擎锁不可用".to_string())?;
    let engine = guard
        .as_ref()
        .ok_or_else(|| "隐藏 PowerShell 规则引擎尚未加载（请先调用 smartguard.load）".to_string())?;
    Ok(scan_engine(engine, normalized, raw, safe))
}

pub fn info_json() -> Value {
    let status = engine_slot()
        .lock()
        .ok()
        .and_then(|guard| {
            guard.as_ref().map(|engine| {
                json!({
                    "loaded": true,
                    "rule_count": engine.public_rule_count,
                    "supported": engine.public_supported.len(),
                    "unsupported": engine.public_unsupported.iter().map(|item| json!({
                        "index": item.index,
                        "id": item.id,
                        "error": item.error,
                    })).collect::<Vec<_>>(),
                    "private_configured": engine.private_configured,
                    "private_rules": engine.private_rules.len(),
                    "private_errors": engine.private_errors,
                    "private_version": engine.private_version,
                })
            })
        })
        .unwrap_or_else(|| json!({"loaded": false}));
    json!({
        "engine": "rust",
        "schema": 1,
        "ops": ["smartguard.info", "smartguard.load", "smartguard.scan"],
        "case_insensitive": true,
        "dot_matches_new_line": true,
        "private_pack_supported": true,
        "status": status,
    })
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "smartguard.info" => Ok(info_json()),
        "smartguard.load" => load_with_pack(req, crate::private_pack::pack_json()),
        "smartguard.scan" => scan_request(req),
        other => Err(format!("未知操作：{other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public_rules() -> Value {
        json!([
            {"index": 0, "id": "encoded", "pattern": r#"[\s'"]-enc\b"#, "skip_when_safe": false},
            {"index": 1, "id": "iex", "pattern": r"(?<!x)iex\b", "skip_when_safe": true},
            {"index": 2, "id": "destructive", "pattern": r"remove-item[^\n]*-recurse", "skip_when_safe": true},
            {"index": 3, "id": "obs", "pattern": r"(?:[a-z0-9_][`^]){2,}[a-z0-9_]", "target": "raw", "skip_when_safe": true}
        ])
    }

    #[test]
    fn public_rules_order_unsupported_and_safe_filter() {
        let (engine, summary) = build_engine(&json!({"rules": public_rules()}), None).unwrap();
        assert_eq!(summary["rule_count"], 4);
        assert_eq!(summary["supported"], 3);
        assert_eq!(summary["unsupported"].as_array().unwrap().len(), 1);
        assert_eq!(summary["unsupported"][0]["index"], 1);
        assert_eq!(summary["private_configured"], false);
        assert_eq!(summary["private_rules"], 0);

        let scanned = scan_engine(&engine, "powershell -enc AAA", "powershell -enc AAA", false);
        assert_eq!(scanned["public_hits"][0]["index"], 0);
        assert!(scanned["private_hits"].as_array().unwrap().is_empty());

        // safe 只读命令跳过 skip_when_safe 因子，但 encoded 仍然检查。
        let safe = scan_engine(
            &engine,
            "remove-item c:\\windows -recurse",
            "remove-item c:\\windows -recurse",
            true,
        );
        assert!(safe["public_hits"].as_array().unwrap().is_empty());
        let safe_encoded = scan_engine(&engine, "powershell -enc AAA", "powershell -enc AAA", true);
        assert_eq!(safe_encoded["public_hits"][0]["index"], 0);

        // raw 目标读取原始命令行，能发现反引号混淆。
        let raw = scan_engine(&engine, "iex", "i`e`x", false);
        let ids: Vec<u64> = raw["public_hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["index"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, vec![3]);
        assert!(safe["public_hits"].as_array().unwrap().is_empty());
    }

    #[test]
    fn private_pack_matchers_weights_and_errors() {
        let pack = r#"{
            "version": 7,
            "rules": [
                {"id": "priv.combo", "label": "组合", "reason": "组合检测", "weight": 6,
                 "hard": true, "all_of": ["amsi", "etw"], "any_of": ["payload|dropper"],
                 "none_of": ["benign"]},
                {"id": "priv.watch", "reason": "安全模式也报", "weight": 2, "hard": false,
                 "pattern": "watcher", "allow_safe": true},
                {"id": "priv.raw", "reason": "原文匹配", "score": 3, "hard": true,
                 "pattern": "o`b", "target": "raw"},
                {"id": "priv.bad_regex", "reason": "坏正则", "weight": 4, "pattern": "(?<=x)y"},
                {"id": "priv.combo", "reason": "重复", "weight": 4, "pattern": "dup"},
                {"id": "encoded", "reason": "与公共规则冲突", "weight": 4, "pattern": "dup"},
                {"id": "priv.bad_weight", "reason": "权重越界", "weight": 99, "pattern": "x"},
                {"id": "priv.bad_target", "reason": "目标错误", "weight": 4, "pattern": "x", "target": "bogus"},
                {"id": "priv.no_positive", "reason": "无正向条件", "weight": 4, "none_of": ["x"]}
            ]
        }"#;
        let (engine, summary) = build_engine(&json!({"rules": public_rules()}), Some(pack)).unwrap();
        assert_eq!(summary["private_configured"], true);
        assert_eq!(summary["private_rules"], 3);
        assert_eq!(summary["private_errors"], 6);
        assert_eq!(summary["private_version"], 7);

        let hit = scan_engine(&engine, "AMSI and ETW payload", "AMSI and ETW payload", false);
        assert_eq!(hit["public_hits"].as_array().unwrap().len(), 0);
        let private_hits = hit["private_hits"].as_array().unwrap();
        assert_eq!(private_hits.len(), 1);
        assert_eq!(private_hits[0]["id"], "priv.combo");
        assert_eq!(private_hits[0]["weight"], 6);
        assert_eq!(private_hits[0]["hard"], true);
        assert_eq!(private_hits[0]["reason"], "组合检测");

        // none_of 命中时不触发；any_of 不满足时不触发；safe 默认跳过私有关联规则。
        let suppressed = scan_engine(&engine, "amsi etw payload benign", "amsi etw payload benign", false);
        assert!(suppressed["private_hits"].as_array().unwrap().is_empty());
        let missing_any = scan_engine(&engine, "amsi etw", "amsi etw", false);
        assert!(missing_any["private_hits"].as_array().unwrap().is_empty());
        let safe_skip = scan_engine(&engine, "amsi etw payload", "amsi etw payload", true);
        assert!(safe_skip["private_hits"].as_array().unwrap().is_empty());

        let safe_allowed = scan_engine(&engine, "watcher", "watcher", true);
        assert_eq!(safe_allowed["private_hits"][0]["id"], "priv.watch");
        assert_eq!(safe_allowed["private_hits"][0]["weight"], 2);
        assert_eq!(safe_allowed["private_hits"][0]["hard"], false);

        let raw_hit = scan_engine(&engine, "o b", "o`b", false);
        assert_eq!(raw_hit["private_hits"][0]["id"], "priv.raw");
        assert_eq!(raw_hit["private_hits"][0]["weight"], 3);
    }

    #[test]
    fn malformed_or_absent_private_pack_stays_safe() {
        let (engine, summary) =
            build_engine(&json!({"rules": public_rules()}), Some("{not json")).unwrap();
        assert_eq!(summary["private_configured"], true);
        assert_eq!(summary["private_rules"], 0);
        assert_eq!(summary["private_errors"], 1);
        let scanned = scan_engine(&engine, "powershell -enc AAA", "powershell -enc AAA", false);
        assert_eq!(scanned["public_hits"][0]["index"], 0);
        assert!(scanned["private_hits"].as_array().unwrap().is_empty());

        let (_, absent) = build_engine(&json!({"rules": public_rules()}), None).unwrap();
        assert_eq!(absent["private_configured"], false);
        assert_eq!(absent["private_errors"], 0);
    }

    #[test]
    fn embedded_private_pack_compiles_cleanly_when_present() {
        if let Some(raw) = crate::private_pack::pack_json() {
            let (engine, summary) =
                build_engine(&json!({"rules": public_rules()}), Some(raw)).unwrap();
            assert_eq!(summary["private_configured"], true);
            assert_eq!(summary["private_errors"], 0);
            assert!(summary["private_rules"].as_u64().unwrap() > 0);
            assert!(!engine.private_rules.is_empty());
        }
    }
}
