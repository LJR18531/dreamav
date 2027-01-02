//! Built-in API defense rulepack evaluator (Rust hot path).
//!
//! Python `dreamav.guard.api_rulepack` serializes the static built-in rulepack
//! once via `apirules.load`; every normalized `api_call` context is then
//! evaluated inside the Rust core in one ctypes call. Semantics mirror
//! `dreamav.partner.engine.match_condition` / `match_path_extended` so the
//! Python evaluator remains a byte-for-byte compatible fallback.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use regex::{Regex, RegexBuilder};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

const PATH_PATTERN_MAX_CHARS: usize = 512;

static PACK: OnceLock<Result<CompiledPack, String>> = OnceLock::new();

fn loaded_result_value(outcome: &Result<CompiledPack, String>) -> Result<Value, String> {
    match outcome {
        Ok(pack) => Ok(json!({
            "loaded": true,
            "count": pack.rules.len(),
            "operations": pack.by_operation.len(),
        })),
        Err(err) => Err(err.clone()),
    }
}

/// Direct deserialization path used by `dreamav_apirules_load_json`:
/// parses the `{rules:[...]}` payload straight into compact Rust structs /
/// condition trees without building a full `serde_json::Value` DOM first.
/// This lowers both load time and peak/retained memory for the 761-rule pack.
pub fn load_from_json_bytes(input: &[u8]) -> Result<Value, String> {
    let request: RawLoadRequest =
        serde_json::from_slice(input).map_err(|e| format!("请求 JSON 无效：{e}"))?;
    let outcome = PACK.get_or_init(|| CompiledPack::from_raw_rules(request.rules));
    loaded_result_value(outcome)
}

/// Direct C-ABI evaluation path: the caller passes only the context JSON
/// bytes (no `{"op":...,"context":...}` request envelope). Avoids generic
/// dispatch/Value request construction on every API event.
pub fn evaluate_from_json_bytes(input: &[u8], limit: usize) -> Result<Value, String> {
    let outcome = PACK
        .get()
        .ok_or_else(|| "内置 API 规则包尚未加载".to_string())?;
    let pack = outcome.as_ref().map_err(Clone::clone)?;
    let context: Value =
        serde_json::from_slice(input).map_err(|e| format!("上下文 JSON 无效：{e}"))?;
    let matches = pack.evaluate(&context, limit);
    Ok(json!({
        "backend": "rust",
        "count": matches.len(),
        "matches": matches,
    }))
}

/// Evaluate the already-loaded rulepack directly on a normalized context
/// value. Returns `None` when the pack has not been loaded yet (or failed to
/// load), letting the caller keep the Python warmup/fallback path intact.
pub fn evaluate_loaded(context: &Value, limit: usize) -> Option<Vec<Value>> {
    let outcome = PACK.get()?;
    let pack = outcome.as_ref().ok()?;
    Some(pack.evaluate(context, limit))
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "apirules.load" => {
            let rules = req
                .get("rules")
                .and_then(Value::as_array)
                .ok_or_else(|| "缺少 rules 数组".to_string())?;
            let outcome = PACK.get_or_init(|| CompiledPack::from_rules(rules));
            loaded_result_value(outcome)
        }
        "apirules.evaluate" => {
            let outcome = PACK
                .get()
                .ok_or_else(|| "内置 API 规则包尚未加载".to_string())?;
            let pack = outcome.as_ref().map_err(Clone::clone)?;
            let context = req.get("context").unwrap_or(&Value::Null);
            let limit = req.get("limit").and_then(Value::as_u64).unwrap_or(4) as usize;
            let matches = pack.evaluate(context, limit);
            Ok(json!({
                "backend": "rust",
                "count": matches.len(),
                "matches": matches,
            }))
        }
        "apirules.info" => {
            let loaded = PACK
                .get()
                .map(|outcome| outcome.as_ref().map(|p| p.rules.len()).map_err(Clone::clone));
            match loaded {
                None => Ok(json!({"loaded": false})),
                Some(Ok(count)) => Ok(json!({"loaded": true, "count": count})),
                Some(Err(err)) => Ok(json!({"loaded": false, "error": err})),
            }
        }
        other => Err(format!("未知操作：{other}")),
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

struct Rule {
    id: String,
    title: String,
    description: String,
    severity: String,
    severity_rank: u8,
    score: f64,
    enforcement: String,
    category: String,
    mitre: Vec<String>,
    condition: Cond,
}

enum Cond {
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    Leaf(Leaf),
}

enum Leaf {
    Exists { field: String, expected: bool },
    Equals { field: String, expected: Value },
    NotEquals { field: String, expected: Value },
    PathMatch { field: String, pattern: Option<Arc<PathPattern>> },
    IEquals { field: String, expected_lower: String },
    IContains { field: String, expected_lower: String },
    Contains { field: String, expected: Value },
    StartsWith { field: String, expected: String },
    EndsWith { field: String, expected: String },
    Glob { field: String, expected_lower: String },
    Regex { field: String, slot: Option<Arc<RegexSlot>> },
    In { field: String, expected: Vec<Value> },
    NotIn { field: String, expected: Vec<Value> },
    Compare { field: String, expected: f64, op: CompareOp },
    Bitmask { field: String, expected: u64, all: bool },
    Unknown,
}

#[derive(Clone, Copy)]
enum CompareOp {
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Deserialize)]
struct RawLoadRequest {
    #[serde(default)]
    rules: Vec<RawRule>,
}

#[derive(Deserialize, Default)]
struct RawIndex {
    #[serde(default)]
    api: Option<Vec<String>>,
    #[serde(default)]
    operations: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
struct RawMeta {
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    index: Option<RawIndex>,
}

fn default_severity() -> String {
    "medium".to_string()
}

fn default_enforcement() -> String {
    "alert".to_string()
}

#[derive(Deserialize)]
struct RawRule {
    #[serde(default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_severity")]
    severity: String,
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    priority: Option<f64>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default = "default_enforcement")]
    enforcement: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default)]
    condition: Option<RawCond>,
    #[serde(default)]
    api: Option<Vec<String>>,
    #[serde(default)]
    operations: Option<Vec<String>>,
    #[serde(default)]
    dreamav: Option<RawMeta>,
}

enum RawCond {
    All(Vec<RawCond>),
    Any(Vec<RawCond>),
    Not(Box<RawCond>),
    Leaf {
        field: String,
        op: String,
        expected: Value,
    },
    Unknown,
}

impl<'de> Deserialize<'de> for RawCond {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawCondVisitor;

        impl<'de> Visitor<'de> for RawCondVisitor {
            type Value = RawCond;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("API 规则条件对象")
            }

            fn visit_map<A>(self, mut map: A) -> Result<RawCond, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut all: Option<Vec<RawCond>> = None;
                let mut any: Option<Vec<RawCond>> = None;
                let mut not: Option<RawCond> = None;
                let mut field_val: Option<Value> = None;
                let mut op_val: Option<Value> = None;
                let mut value_val: Option<Value> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "all" => {
                            all = Some(
                                map.next_value::<Option<Vec<RawCond>>>()?
                                    .unwrap_or_default(),
                            );
                        }
                        "any" => {
                            any = Some(
                                map.next_value::<Option<Vec<RawCond>>>()?
                                    .unwrap_or_default(),
                            );
                        }
                        "not" => {
                            not = Some(
                                map.next_value::<Option<RawCond>>()?
                                    .unwrap_or(RawCond::Unknown),
                            );
                        }
                        "field" => field_val = map.next_value::<Option<Value>>()?,
                        "op" => op_val = map.next_value::<Option<Value>>()?,
                        "value" => value_val = map.next_value::<Option<Value>>()?,
                        _ => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                if let Some(items) = all {
                    return Ok(RawCond::All(items));
                }
                if let Some(items) = any {
                    return Ok(RawCond::Any(items));
                }
                if let Some(inner) = not {
                    return Ok(RawCond::Not(Box::new(inner)));
                }
                let field = field_val
                    .and_then(|value| value.as_str().map(ToString::to_string))
                    .unwrap_or_default();
                let op = op_val
                    .and_then(|value| value.as_str().map(ToString::to_string))
                    .unwrap_or_default();
                let expected = value_val.unwrap_or(Value::Bool(true));
                Ok(RawCond::Leaf {
                    field,
                    op,
                    expected,
                })
            }
        }

        deserializer.deserialize_map(RawCondVisitor)
    }
}

impl RawCond {
    fn compile(self, pool: &mut PatternPool) -> Result<Cond, String> {
        match self {
            RawCond::All(items) => {
                let mut children = Vec::with_capacity(items.len());
                for item in items {
                    children.push(item.compile(pool)?);
                }
                Ok(Cond::All(children))
            }
            RawCond::Any(items) => {
                let mut children = Vec::with_capacity(items.len());
                for item in items {
                    children.push(item.compile(pool)?);
                }
                Ok(Cond::Any(children))
            }
            RawCond::Not(inner) => Ok(Cond::Not(Box::new(inner.compile(pool)?))),
            RawCond::Leaf {
                field,
                op,
                expected,
            } => Ok(Cond::Leaf(parse_leaf_parts(field, &op, &expected, pool)?)),
            RawCond::Unknown => Ok(Cond::Leaf(Leaf::Unknown)),
        }
    }
}

struct RegexSlot {
    pattern: String,
    cell: OnceLock<Option<Arc<Regex>>>,
}

impl RegexSlot {
    fn new(pattern: &str) -> Self {
        Self {
            pattern: pattern.to_string(),
            cell: OnceLock::new(),
        }
    }

    fn compiled(&self) -> Option<Arc<Regex>> {
        self.cell
            .get_or_init(|| {
                RegexBuilder::new(&self.pattern)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .dfa_size_limit(64 << 10)
                    .build()
                    .ok()
                    .map(Arc::new)
            })
            .clone()
    }
}

struct PathPattern {
    chars: Vec<char>,
    has_component_wildcard: bool,
    ascii_only: bool,
}

impl PathPattern {
    fn new(pattern: &str) -> Option<Self> {
        if pattern.is_empty() {
            return None;
        }
        let mut chars: Vec<char> = normalize_rule_path(pattern).chars().collect();
        if chars.len() >= 2 && chars[chars.len() - 2] == '\\' && chars.last() == Some(&'>') {
            chars.truncate(chars.len() - 2);
            chars.push('>');
        }
        if chars.is_empty() || chars.len() > PATH_PATTERN_MAX_CHARS {
            return None;
        }
        let has_component_wildcard = chars.contains(&'<');
        let ascii_only = chars.iter().all(|ch| ch.is_ascii());
        Some(Self {
            chars,
            has_component_wildcard,
            ascii_only,
        })
    }

    fn is_match(&self, value: &str) -> bool {
        if self.has_component_wildcard {
            let text: Vec<char> = value.chars().collect();
            let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
            path_match_recursive(&self.chars, &text, 0, 0, &mut memo)
        } else if self.ascii_only && value.is_ascii() {
            // Hot path: Windows API paths and rule patterns are almost always
            // ASCII. Match bytes directly instead of allocating Vec<char> for
            // every candidate rule on every event.
            path_match_simple_ascii(&self.chars, value.as_bytes())
        } else {
            path_match_simple_unicode(&self.chars, value)
        }
    }
}

fn path_match_simple_ascii(pattern: &[char], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < text.len() {
        if pi < pattern.len() {
            match pattern[pi] {
                '>' if pi + 1 == pattern.len() => {
                    if text[ti] == b'\\' {
                        return true;
                    }
                }
                '*' => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                literal if literal.is_ascii()
                    && (literal as u8).eq_ignore_ascii_case(&text[ti]) =>
                {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(star) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = star + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() {
        match pattern[pi] {
            '*' => pi += 1,
            '>' if pi + 1 == pattern.len() => return true,
            _ => return false,
        }
    }
    true
}

fn path_match_simple_unicode(pattern: &[char], text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < text.len() {
        if pi < pattern.len() {
            match pattern[pi] {
                '>' if pi + 1 == pattern.len() => {
                    if text[ti] == '\\' {
                        return true;
                    }
                }
                '*' => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                literal if path_char_eq(literal, text[ti]) => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(star) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = star + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() {
        match pattern[pi] {
            '*' => pi += 1,
            '>' if pi + 1 == pattern.len() => return true,
            _ => return false,
        }
    }
    true
}

fn path_char_eq(pattern_char: char, text_char: char) -> bool {
    if pattern_char == text_char {
        return true;
    }
    if pattern_char.is_ascii() && text_char.is_ascii() {
        return pattern_char.eq_ignore_ascii_case(&text_char);
    }
    pattern_char.to_lowercase().eq(text_char.to_lowercase())
}

fn path_match_recursive(
    pattern: &[char],
    text: &[char],
    pi: usize,
    ti: usize,
    memo: &mut HashMap<(usize, usize), bool>,
) -> bool {
    if let Some(&known) = memo.get(&(pi, ti)) {
        return known;
    }
    let result = if pi == pattern.len() {
        ti == text.len()
    } else {
        match pattern[pi] {
            '>' if pi + 1 == pattern.len() => {
                ti == text.len() || text.get(ti) == Some(&'\\')
            }
            '*' => {
                let mut found = false;
                for next in ti..=text.len() {
                    if path_match_recursive(pattern, text, pi + 1, next, memo) {
                        found = true;
                        break;
                    }
                }
                found
            }
            '<' => {
                let mut found = false;
                for next in ti..=text.len() {
                    if path_match_recursive(pattern, text, pi + 1, next, memo) {
                        found = true;
                        break;
                    }
                    if next < text.len() && text[next] == '\\' {
                        break;
                    }
                }
                found
            }
            '?' => ti < text.len()
                && path_match_recursive(pattern, text, pi + 1, ti + 1, memo),
            literal => {
                ti < text.len()
                    && path_char_eq(literal, text[ti])
                    && path_match_recursive(pattern, text, pi + 1, ti + 1, memo)
            }
        }
    };
    memo.insert((pi, ti), result);
    result
}

struct PatternPool {
    regexes: HashMap<String, Option<Arc<RegexSlot>>>,
    paths: HashMap<String, Option<Arc<PathPattern>>>,
}

impl PatternPool {
    fn new() -> Self {
        Self {
            regexes: HashMap::new(),
            paths: HashMap::new(),
        }
    }

    fn regex(&mut self, pattern: &str) -> Option<Arc<RegexSlot>> {
        if let Some(found) = self.regexes.get(pattern) {
            return found.clone();
        }
        let slot = Some(Arc::new(RegexSlot::new(pattern)));
        self.regexes.insert(pattern.to_string(), slot.clone());
        slot
    }

    fn path(&mut self, pattern: &str) -> Option<Arc<PathPattern>> {
        if let Some(found) = self.paths.get(pattern) {
            return found.clone();
        }
        let compiled = PathPattern::new(pattern).map(Arc::new);
        self.paths.insert(pattern.to_string(), compiled.clone());
        compiled
    }
}

fn normalize_rule_path(value: &str) -> String {
    let mut normalized = value.trim().replace('/', "\\");
    while normalized.ends_with('\\') && normalized.chars().count() > 3 {
        normalized.pop();
    }
    normalized
}

fn strict_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Number(a), Value::Number(b)) => match (a.as_f64(), b.as_f64()) {
            (Some(x), Some(y)) => x.is_finite() && y.is_finite() && x == y,
            _ => false,
        },
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Null, Value::Null) => true,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| strict_equal(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, x)| b.get(key).is_some_and(|y| strict_equal(x, y)))
        }
        _ => false,
    }
}

fn as_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64().filter(|x| x.is_finite()),
        _ => None,
    }
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

pub fn get_field<'a>(context: &'a Value, path: &str) -> Option<&'a Value> {
    if path == "labels" {
        return context.get("labels");
    }
    let mut current = context;
    for part in path.split('.') {
        current = current.as_object()?.get(part)?;
    }
    Some(current)
}

fn value_to_py_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => (if *flag { "True" } else { "False" }).to_string(),
        Value::Null => "None".to_string(),
        Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

impl Leaf {
    fn matches(&self, context: &Value) -> bool {
        match self {
            Leaf::Unknown => false,
            Leaf::Exists { field, expected } => {
                let actual = get_field(context, field);
                let exists = match actual {
                    None | Some(Value::Null) => false,
                    Some(Value::Array(items)) => !items.is_empty(),
                    Some(Value::Object(map)) => !map.is_empty(),
                    Some(Value::String(text)) => !text.is_empty(),
                    Some(_) => true,
                };
                exists == *expected
            }
            Leaf::Equals { field, expected } => get_field(context, field)
                .filter(|value| !value.is_null())
                .is_some_and(|actual| strict_equal(actual, expected)),
            Leaf::NotEquals { field, expected } => get_field(context, field)
                .filter(|value| !value.is_null())
                .is_some_and(|actual| !strict_equal(actual, expected)),
            Leaf::PathMatch { field, pattern } => {
                let Some(pattern) = pattern else { return false };
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::Array(items) => items.iter().any(|item| path_item_matches(pattern, item)),
                    other => path_item_matches(pattern, other),
                }
            }
            Leaf::Regex { field, slot } => {
                let Some(slot) = slot else { return false };
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::Array(_) => false,
                    Value::String(text) => slot
                        .compiled()
                        .is_some_and(|regex| regex.is_match(text)),
                    _ => false,
                }
            }
            Leaf::IEquals { field, expected_lower } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::String(text) => text.to_lowercase() == *expected_lower,
                    Value::Array(_) => false,
                    _ => false,
                }
            }
            Leaf::IContains { field, expected_lower } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::Array(items) => items
                        .iter()
                        .any(|item| value_to_py_string(item).to_lowercase() == *expected_lower),
                    Value::String(text) => text.to_lowercase().contains(expected_lower),
                    _ => false,
                }
            }
            Leaf::Contains { field, expected } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::Array(items) => items.iter().any(|item| strict_equal(item, expected)),
                    Value::String(text) => match expected {
                        Value::String(target) => text.contains(target),
                        _ => false,
                    },
                    _ => false,
                }
            }
            Leaf::StartsWith { field, expected } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::String(text) => text.starts_with(expected),
                    Value::Array(_) => false,
                    _ => false,
                }
            }
            Leaf::EndsWith { field, expected } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::String(text) => text.ends_with(expected),
                    Value::Array(_) => false,
                    _ => false,
                }
            }
            Leaf::Glob { field, expected_lower } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                match actual {
                    Value::String(text) => fnmatch_simple(&text.to_lowercase(), expected_lower),
                    Value::Array(_) => false,
                    _ => false,
                }
            }
            Leaf::In { field, expected } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                if let Value::Array(_) = actual {
                    return expected.iter().any(|item| strict_equal(actual, item));
                }
                expected.iter().any(|item| strict_equal(actual, item))
            }
            Leaf::NotIn { field, expected } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                let matched = expected.iter().any(|item| strict_equal(actual, item));
                !matched
            }
            Leaf::Compare { field, expected, op } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                let Some(left) = as_number(actual) else {
                    return false;
                };
                match op {
                    CompareOp::Gt => left > *expected,
                    CompareOp::Gte => left >= *expected,
                    CompareOp::Lt => left < *expected,
                    CompareOp::Lte => left <= *expected,
                }
            }
            Leaf::Bitmask { field, expected, all } => {
                let Some(actual) = get_field(context, field).filter(|value| !value.is_null())
                else {
                    return false;
                };
                let Some(number) = actual.as_u64() else {
                    return false;
                };
                if *all {
                    (number & expected) == *expected
                } else {
                    (number & expected) != 0
                }
            }
        }
    }
}

fn path_item_matches(pattern: &PathPattern, item: &Value) -> bool {
    let Value::String(value) = item else {
        return false;
    };
    if value.is_empty() {
        return false;
    }
    let normalized = normalize_rule_path(value);
    if normalized.is_empty() {
        return false;
    }
    pattern.is_match(&normalized)
}

fn fnmatch_simple(text: &str, pattern: &str) -> bool {
    // Built-in API rules currently use only path_match/regex/icontains; this
    // keeps future glob rules compatible for '*' and '?'.
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(star_index) = star {
            pi = star_index + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl Cond {
    fn matches(&self, context: &Value) -> bool {
        match self {
            Cond::All(items) => items.iter().all(|item| item.matches(context)),
            Cond::Any(items) => items.iter().any(|item| item.matches(context)),
            Cond::Not(inner) => !inner.matches(context),
            Cond::Leaf(leaf) => leaf.matches(context),
        }
    }
}

fn parse_leaf(node: &Value, pool: &mut PatternPool) -> Result<Leaf, String> {
    let field = node
        .get("field")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let op = node.get("op").and_then(Value::as_str).unwrap_or("");
    let expected = node.get("value").cloned().unwrap_or(Value::Bool(true));
    parse_leaf_parts(field, op, &expected, pool)
}

fn parse_leaf_parts(
    field: String,
    op: &str,
    expected: &Value,
    pool: &mut PatternPool,
) -> Result<Leaf, String> {
    Ok(match op {
        "exists" => Leaf::Exists {
            field,
            expected: truthy(Some(expected)),
        },
        "equals" => Leaf::Equals {
            field,
            expected: expected.clone(),
        },
        "not_equals" => Leaf::NotEquals {
            field,
            expected: expected.clone(),
        },
        "path_match" => {
            let pattern = match expected.as_str() {
                Some(pattern) => pool.path(pattern),
                None => None,
            };
            Leaf::PathMatch { field, pattern }
        }
        "iequals" => Leaf::IEquals {
            field,
            expected_lower: value_to_py_string(expected).to_lowercase(),
        },
        "icontains" => Leaf::IContains {
            field,
            expected_lower: value_to_py_string(expected).to_lowercase(),
        },
        "contains" => Leaf::Contains {
            field,
            expected: expected.clone(),
        },
        "startswith" => Leaf::StartsWith {
            field,
            expected: value_to_py_string(expected),
        },
        "endswith" => Leaf::EndsWith {
            field,
            expected: value_to_py_string(expected),
        },
        "glob" => Leaf::Glob {
            field,
            expected_lower: value_to_py_string(expected).to_lowercase(),
        },
        "regex" | "iregex" => {
            let slot = match expected.as_str() {
                Some(pattern) => pool.regex(pattern),
                None => None,
            };
            Leaf::Regex { field, slot }
        }
        "in" => Leaf::In {
            field,
            expected: expected.as_array().cloned().unwrap_or_default(),
        },
        "not_in" => Leaf::NotIn {
            field,
            expected: expected.as_array().cloned().unwrap_or_default(),
        },
        "gt" | "gte" | "lt" | "lte" => {
            let Some(number) = as_number(expected) else {
                return Ok(Leaf::Unknown);
            };
            let op = match op {
                "gt" => CompareOp::Gt,
                "gte" => CompareOp::Gte,
                "lt" => CompareOp::Lt,
                _ => CompareOp::Lte,
            };
            Leaf::Compare {
                field,
                expected: number,
                op,
            }
        }
        "bitmask_any" | "bitmask_all" => {
            let Some(number) = expected.as_u64() else {
                return Ok(Leaf::Unknown);
            };
            Leaf::Bitmask {
                field,
                expected: number,
                all: op == "bitmask_all",
            }
        }
        _ => Leaf::Unknown,
    })
}

fn parse_condition(node: &Value, pool: &mut PatternPool) -> Result<Cond, String> {
    if !node.is_object() {
        return Ok(Cond::Leaf(Leaf::Unknown));
    }
    if let Some(items) = node.get("all") {
        let mut children = Vec::new();
        if let Some(list) = items.as_array() {
            for item in list {
                children.push(parse_condition(item, pool)?);
            }
        }
        return Ok(Cond::All(children));
    }
    if let Some(items) = node.get("any") {
        let mut children = Vec::new();
        if let Some(list) = items.as_array() {
            for item in list {
                children.push(parse_condition(item, pool)?);
            }
        }
        return Ok(Cond::Any(children));
    }
    if let Some(inner) = node.get("not") {
        return Ok(Cond::Not(Box::new(parse_condition(inner, pool)?)));
    }
    Ok(Cond::Leaf(parse_leaf(node, pool)?))
}

struct CompiledPack {
    rules: Vec<Rule>,
    by_api: HashMap<String, Vec<usize>>,
    by_operation: HashMap<String, Vec<usize>>,
}

impl CompiledPack {
    fn finish(
        rules: Vec<Rule>,
        mut by_api: HashMap<String, Vec<usize>>,
        mut by_operation: HashMap<String, Vec<usize>>,
    ) -> Result<Self, String> {
        let sort_bucket = |bucket: &mut Vec<usize>, rules: &Vec<Rule>| {
            bucket.sort_by(|&left, &right| {
                let a = &rules[left];
                let b = &rules[right];
                b.severity_rank
                    .cmp(&a.severity_rank)
                    .then_with(|| {
                        b.score
                            .partial_cmp(&a.score)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| b.id.cmp(&a.id))
            });
        };
        for bucket in by_api.values_mut() {
            sort_bucket(bucket, &rules);
        }
        for bucket in by_operation.values_mut() {
            sort_bucket(bucket, &rules);
        }
        Ok(Self {
            rules,
            by_api,
            by_operation,
        })
    }

    fn from_raw_rules(input: Vec<RawRule>) -> Result<Self, String> {
        let mut pool = PatternPool::new();
        let mut rules = Vec::with_capacity(input.len());
        let mut by_api: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_operation: HashMap<String, Vec<usize>> = HashMap::new();
        for (rule_index, raw) in input.into_iter().enumerate() {
            let RawRule {
                id,
                title,
                description,
                severity,
                score,
                priority,
                category,
                enforcement,
                mitre,
                condition,
                api,
                operations,
                dreamav,
            } = raw;
            if id.is_empty() {
                return Err(format!("第 {rule_index} 条内置规则缺少 id"));
            }
            let condition = match condition {
                Some(cond) => cond.compile(&mut pool)?,
                None => Cond::Leaf(Leaf::Unknown),
            };
            let meta = dreamav.as_ref();
            let index = meta.and_then(|entry| entry.index.as_ref());
            let score = score
                .or_else(|| meta.and_then(|entry| entry.score))
                .or(priority)
                .unwrap_or(0.0);
            let category = category
                .or_else(|| meta.and_then(|entry| entry.category.clone()))
                .unwrap_or_default();
            let sever = if severity.is_empty() {
                "medium".to_string()
            } else {
                severity
            };
            rules.push(Rule {
                id,
                title,
                description,
                severity_rank: severity_rank(&sever),
                severity: sever,
                score,
                enforcement,
                category,
                mitre,
                condition,
            });
            let api_list = api.or_else(|| index.and_then(|entry| entry.api.clone()));
            if let Some(api_list) = api_list {
                for name in api_list {
                    by_api.entry(name).or_default().push(rule_index);
                }
            }
            let operation_list = operations
                .or_else(|| index.and_then(|entry| entry.operations.clone()));
            if let Some(operation_list) = operation_list {
                for name in operation_list {
                    by_operation.entry(name).or_default().push(rule_index);
                }
            }
        }
        Self::finish(rules, by_api, by_operation)
    }

    fn from_rules(input: &[Value]) -> Result<Self, String> {
        let mut pool = PatternPool::new();
        let mut rules = Vec::with_capacity(input.len());
        let mut by_api: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_operation: HashMap<String, Vec<usize>> = HashMap::new();
        for (rule_index, raw) in input.iter().enumerate() {
            let id = raw.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            if id.is_empty() {
                return Err(format!("第 {rule_index} 条内置规则缺少 id"));
            }
            let condition_value = raw.get("condition").unwrap_or(&Value::Null);
            let condition = parse_condition(condition_value, &mut pool)?;
            let meta = raw.get("dreamav").and_then(Value::as_object);
            let index = meta
                .and_then(|map| map.get("index"))
                .and_then(Value::as_object);
            let severity = raw
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("medium")
                .to_string();
            let score = raw
                .get("score")
                .and_then(Value::as_f64)
                .or_else(|| {
                    meta.and_then(|map| map.get("score")).and_then(Value::as_f64)
                })
                .or_else(|| raw.get("priority").and_then(Value::as_f64))
                .unwrap_or(0.0);
            let category = raw
                .get("category")
                .and_then(Value::as_str)
                .or_else(|| {
                    meta.and_then(|map| map.get("category"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("")
                .to_string();
            let rule = Rule {
                id: id.clone(),
                title: raw.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
                description: raw
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                severity_rank: severity_rank(&severity),
                severity,
                score,
                enforcement: raw
                    .get("enforcement")
                    .and_then(Value::as_str)
                    .unwrap_or("alert")
                    .to_string(),
                category,
                mitre: raw
                    .get("mitre")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                condition,
            };
            rules.push(rule);
            let api_list = raw
                .get("api")
                .and_then(Value::as_array)
                .or_else(|| {
                    index
                        .and_then(|map| map.get("api"))
                        .and_then(Value::as_array)
                });
            if let Some(api_list) = api_list {
                for name in api_list.iter().filter_map(Value::as_str) {
                    by_api.entry(name.to_string()).or_default().push(rule_index);
                }
            }
            let operation_list = raw
                .get("operations")
                .and_then(Value::as_array)
                .or_else(|| {
                    index
                        .and_then(|map| map.get("operations"))
                        .and_then(Value::as_array)
                });
            if let Some(operation_list) = operation_list {
                for name in operation_list.iter().filter_map(Value::as_str) {
                    by_operation.entry(name.to_string()).or_default().push(rule_index);
                }
            }
        }
        Self::finish(rules, by_api, by_operation)
    }

    fn evaluate(&self, context: &Value, limit: usize) -> Vec<Value> {
        if !context.is_object() || context.get("event").and_then(Value::as_str) != Some("api_call")
        {
            return Vec::new();
        }
        let api = context.get("api").and_then(Value::as_object);
        let name = api
            .and_then(|map| map.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let operation = api
            .and_then(|map| map.get("operation"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut seen = Vec::new();
        if let Some(bucket) = self.by_api.get(name) {
            seen.extend(bucket.iter().copied());
        }
        if let Some(bucket) = self.by_operation.get(operation) {
            seen.extend(bucket.iter().copied());
        }
        // Both index buckets are pre-sorted by severity/score; sorting the
        // merged candidate ids is cheaper than an O(n^2) Vec::contains dedup on
        // large operation buckets (process_create/registry_set have >100 rules).
        seen.sort_unstable();
        seen.dedup();
        let mut matched: Vec<&Rule> = Vec::new();
        for index in seen {
            let rule = &self.rules[index];
            if rule.condition.matches(context) {
                matched.push(rule);
            }
        }
        matched.sort_by(|a, b| {
            b.severity_rank
                .cmp(&a.severity_rank)
                .then_with(|| {
                    b.score
                        .partial_cmp(&a.score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| b.id.cmp(&a.id))
        });
        matched
            .into_iter()
            .take(limit)
            .map(|rule| {
                json!({
                    "rule_id": rule.id,
                    "title": rule.title,
                    "description": rule.description,
                    "severity": rule.severity,
                    "score": rule.score,
                    "enforcement": rule.enforcement,
                    "category": rule.category,
                    "mitre": rule.mitre,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rules() -> Vec<Value> {
        vec![
            json!({
                "id": "test.lsass", "title": "写入 lsass", "description": "desc",
                "severity": "critical", "score": 97.0, "enforcement": "block",
                "category": "memory_injection", "mitre": ["T1055"],
                "operations": ["write"], "api": ["NtWriteVirtualMemory"],
                "condition": {"all": [
                    {"field": "api.operation", "op": "equals", "value": "write"},
                    {"field": "object.target_image", "op": "path_match", "value": "*\\lsass.exe"}
                ]}
            }),
            json!({
                "id": "test.cmd", "title": "命令行", "description": "",
                "severity": "high", "score": 80.0, "enforcement": "alert",
                "category": "execution", "mitre": [],
                "operations": ["write"],
                "condition": {"all": [
                    {"field": "object.command_line", "op": "regex", "value": "(?i)-enc\\b"},
                    {"field": "object.desired_access", "op": "bitmask_any", "value": 32},
                    {"field": "object.size", "op": "gte", "value": 4096}
                ]}
            }),
        ]
    }

    #[test]
    fn evaluates_path_and_sorting() {
        let pack = CompiledPack::from_rules(&sample_rules()).expect("compile");
        let context = json!({
            "event": "api_call",
            "api": {"name": "NtWriteVirtualMemory", "operation": "write"},
            "object": {"target_image": r"C:\Windows\System32\LSASS.EXE"}
        });
        let matches = pack.evaluate(&context, 4);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["rule_id"], "test.lsass");
    }

    #[test]
    fn evaluates_regex_bitmask_numeric_and_requires_api_call() {
        let pack = CompiledPack::from_rules(&sample_rules()).expect("compile");
        let context = json!({
            "event": "api_call",
            "api": {"name": "X", "operation": "write"},
            "object": {
                "command_line": "powershell -Enc abc",
                "desired_access": 0x20,
                "size": 5000
            }
        });
        let matches = pack.evaluate(&context, 4);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["rule_id"], "test.cmd");
        assert!(pack.evaluate(&json!({"event": "file_scan"}), 4).is_empty());
    }

    #[test]
    fn path_wildcards_and_not_semantics() {
        let rules = vec![json!({
            "id": "test.not", "title": "", "severity": "low", "score": 1.0,
            "enforcement": "alert", "operations": ["open"],
            "condition": {"all": [
                {"field": "subject.image", "op": "path_match", "value": r"C:\Windows\System32\<"},
                {"not": {"field": "subject.image", "op": "icontains", "value": "trusted"}}
            ]}
        })];
        let pack = CompiledPack::from_rules(&rules).expect("compile");
        assert_eq!(pack.evaluate(&json!({
            "event": "api_call", "api": {"operation": "open"},
            "subject": {"image": r"C:\Windows\System32\cmd.exe"}
        }), 4).len(), 1);
        assert!(pack.evaluate(&json!({
            "event": "api_call", "api": {"operation": "open"},
            "subject": {"image": r"C:\Windows\System32\TRUSTED.exe"}
        }), 4).is_empty());
    }

    #[test]
    fn ascii_path_fast_path_matches_unicode_reference() {
        let patterns = [
            "*\\temp\\*",
            "*PhysicalDrive*",
            "C:\\Windows\\System32\\*",
            "*\\users\\public\\*",
            "\\\\?\\volume{*",
            "*",
            "*\\a?c\\*",
        ];
        let values = [
            "C:\\Temp\\a.dll",
            "c:\\TEMP\\SUB\\b.exe",
            "\\\\.\\PhysicalDrive0",
            "C:\\WINDOWS\\SYSTEM32\\kernel32.dll",
            "\\\\?\\Volume{abc}",
            "C:\\Users\\Public\\x.exe",
            "中文\\Temp\\文件.dll",
            "short",
            "",
        ];
        for pattern in patterns {
            let compiled = PathPattern::new(pattern).expect("valid pattern");
            assert!(!compiled.has_component_wildcard, "{pattern}");
            for value in values {
                assert_eq!(
                    compiled.is_match(value),
                    path_match_simple_unicode(&compiled.chars, value),
                    "pattern={pattern} value={value}"
                );
            }
        }
    }

    #[test]
    fn deduplicates_rule_indexed_by_both_api_and_operation() {
        let rules = vec![json!({
            "id": "test.both", "title": "", "severity": "critical", "score": 98.0,
            "enforcement": "block", "api": ["NtCreateSection"], "operations": ["section"],
            "condition": {"all": [
                {"field": "api.operation", "op": "equals", "value": "section"},
                {"field": "api.protection_writable", "op": "equals", "value": true}
            ]}
        })];
        let pack = CompiledPack::from_rules(&rules).expect("compile");
        let matches = pack.evaluate(&json!({
            "event": "api_call",
            "api": {"name": "NtCreateSection", "operation": "section",
                    "protection_writable": true}
        }), 8);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["rule_id"], "test.both");
        assert_eq!(normalize_rule_path(r"C:\Temp\file\\\ "), r"C:\Temp\file");
        assert_eq!(normalize_rule_path("\\\\?\\C:\\"), "\\\\?\\C:");
    }

    #[test]
    fn direct_json_deserialization_matches_value_pack() {
        let payload = serde_json::to_vec(&json!({"rules": sample_rules()})).unwrap();
        let request: RawLoadRequest = serde_json::from_slice(&payload).unwrap();
        assert_eq!(request.rules.len(), 2);
        let direct = CompiledPack::from_raw_rules(request.rules).expect("compile direct");
        let legacy = CompiledPack::from_rules(&sample_rules()).expect("compile legacy");
        let context = json!({
            "event": "api_call",
            "api": {"name": "NtWriteVirtualMemory", "operation": "write"},
            "object": {"target_image": r"C:\Windows\System32\lsass.exe"}
        });
        assert_eq!(direct.evaluate(&context, 4), legacy.evaluate(&context, 4));

        let loaded = load_from_json_bytes(&payload).expect("load direct JSON");
        assert_eq!(loaded["loaded"], true);
        assert_eq!(loaded["count"], 2);
        let context_payload = serde_json::to_vec(&context).unwrap();
        let direct_eval = evaluate_from_json_bytes(&context_payload, 4).expect("direct evaluate");
        assert_eq!(direct_eval["matches"].as_array().unwrap(), &direct.evaluate(&context, 4));
        assert_eq!(direct_eval["count"], 1);
        assert!(evaluate_from_json_bytes(b"not-json", 4).is_err());
        assert!(load_from_json_bytes(b"not-json").is_err());
        let missing_request: RawLoadRequest =
            serde_json::from_str(r#"{"rules":[{"title":"missing id"}]}"#).unwrap();
        assert!(CompiledPack::from_raw_rules(missing_request.rules).is_err());
    }
}
