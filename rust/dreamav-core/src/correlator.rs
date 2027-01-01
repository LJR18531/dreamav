//! Stateful active-defense behavior correlation engine (Rust backend).
//!
//! Mirrors `dreamav.guard.correlator.BehaviorCorrelator`: ETW-TI multi-stage
//! chains, parent/child lineage + high-signal command merge, and cross-source
//! multi-stage scenario aggregation with bounded, time-windowed state.
//! Scenario rule definitions are supplied by Python at create time, keeping a
//! single source of truth while moving all per-event state/matching to Rust.
//! Python retains the original implementation as fallback.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Value, json};

const MAX_HANDLES: usize = 256;
const DEFAULT_TI_WINDOW: f64 = 15.0;
const DEFAULT_PROCESS_WINDOW: f64 = 30.0;
const DEFAULT_LINEAGE_WINDOW: f64 = 10.0;
const DEFAULT_DEDUPE_WINDOW: f64 = 120.0;
const DEFAULT_SCENARIO_DEDUPE_WINDOW: f64 = 180.0;
const DEFAULT_MAX_TI_SESSIONS: usize = 4096;
const DEFAULT_MAX_PROCESSES: usize = 2048;
const DEFAULT_MAX_DEDUPE: usize = 4096;
const DEFAULT_MAX_SCENARIO_STATES: usize = 4096;

fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    mutex.lock().map_err(|_| "关联引擎锁失效".to_string())
}

struct OrderedMap<K: Eq + Hash + Clone, V> {
    order: Vec<K>,
    map: HashMap<K, V>,
}

impl<K: Eq + Hash + Clone, V> OrderedMap<K, V> {
    fn new() -> Self {
        Self { order: Vec::new(), map: HashMap::new() }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key)
    }

    fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    fn insert(&mut self, key: K, value: V) {
        if !self.map.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.map.insert(key, value);
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        if let Some(position) = self.order.iter().position(|item| item == key) {
            self.order.remove(position);
        }
        self.map.remove(key)
    }

    fn entries(&self) -> Vec<(K, V)>
    where
        V: Clone,
    {
        self.order
            .iter()
            .filter_map(|key| self.map.get(key).map(|value| (key.clone(), value.clone())))
            .collect()
    }

    fn retain_entries<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&K, &V) -> bool,
    {
        let old_order = std::mem::take(&mut self.order);
        let mut old_map = std::mem::take(&mut self.map);
        for key in old_order {
            if let Some(value) = old_map.remove(&key) {
                if predicate(&key, &value) {
                    self.order.push(key.clone());
                    self.map.insert(key, value);
                }
            }
        }
    }

    fn rebuild(entries: Vec<(K, V)>) -> Self {
        let mut out = Self::new();
        for (key, value) in entries {
            out.insert(key, value);
        }
        out
    }
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().map(|n| n != 0.0).unwrap_or(false),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => String::new(),
        Some(Value::Number(number)) => {
            if number.as_f64() == Some(0.0) {
                String::new()
            } else {
                number.to_string()
            }
        }
        Some(Value::Array(items)) if items.is_empty() => String::new(),
        Some(Value::Object(map)) if map.is_empty() => String::new(),
        Some(other) => other.to_string(),
    }
}

fn or_text(value: Option<&Value>) -> String {
    value_text(value)
}

fn int_value(value: Option<&Value>) -> i64 {
    match value {
        None | Some(Value::Null) => 0,
        Some(Value::Bool(flag)) => i64::from(*flag),
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|n| n as i64))
            .unwrap_or(0),
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn base_name(name: &str) -> String {
    let trimmed = name.trim().trim_matches('"').replace('/', "\\");
    trimmed
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .to_lowercase()
}

fn stage_of(operation: &str) -> String {
    let mut text = operation.to_string();
    if let Some(stripped) = text.strip_suffix("_kernel_caller") {
        text = stripped.to_string();
    }
    match text.as_str() {
        "remote_alloc" => "alloc".to_string(),
        "remote_protect" => "protect".to_string(),
        "remote_mapview" => "mapview".to_string(),
        "remote_apc" => "apc".to_string(),
        "remote_thread_context" => "context".to_string(),
        "remote_read" => "read".to_string(),
        "remote_write" => "write".to_string(),
        _ => text,
    }
}

fn parse_str_list(value: Option<&Value>) -> HashSet<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|text| text.to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Clone)]
struct ScenarioRule {
    rule_id: String,
    label: String,
    severity: String,
    score: f64,
    technique: String,
    stages: Vec<HashSet<String>>,
    window: f64,
    scope: String,
    distinct: bool,
    description: String,
}

impl ScenarioRule {
    fn from_json(raw: &Value) -> Result<Self, String> {
        let rule_id = raw
            .get("rule_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "scenario rule 缺少 rule_id".to_string())?
            .to_string();
        let stages = raw
            .get("stages")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("scenario rule {rule_id} 缺少 stages"))?
            .iter()
            .map(|stage| {
                stage
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect::<HashSet<String>>()
                    })
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        if stages.is_empty() {
            return Err(format!("scenario rule {rule_id} stages 不能为空"));
        }
        Ok(Self {
            rule_id,
            label: raw.get("label").and_then(Value::as_str).unwrap_or("").to_string(),
            severity: raw.get("severity").and_then(Value::as_str).unwrap_or("high").to_string(),
            score: raw.get("score").and_then(Value::as_f64).unwrap_or(0.0),
            technique: raw.get("technique").and_then(Value::as_str).unwrap_or("").to_string(),
            stages,
            window: raw
                .get("window")
                .and_then(Value::as_f64)
                .unwrap_or(90.0)
                .max(0.0),
            scope: raw.get("scope").and_then(Value::as_str).unwrap_or("global").to_string(),
            distinct: raw.get("distinct").and_then(Value::as_bool).unwrap_or(false),
            description: raw
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }
}

#[derive(Clone)]
struct Config {
    ti_window: f64,
    process_window: f64,
    lineage_window: f64,
    dedupe_window: f64,
    scenario_dedupe_window: f64,
    max_ti_sessions: usize,
    max_processes: usize,
    max_dedupe: usize,
    max_scenario_states: usize,
    rules: Vec<Arc<ScenarioRule>>,
    stage_rules: HashMap<String, Vec<usize>>,
    self_jit_images: HashSet<String>,
    exec_stages: HashSet<String>,
    staging_stages: HashSet<String>,
}

impl Config {
    fn from_json(req: &Value) -> Result<Self, String> {
        let rules = req
            .get("rules")
            .and_then(Value::as_array)
            .ok_or_else(|| "缺少 rules 字段".to_string())?
            .iter()
            .map(|raw| ScenarioRule::from_json(raw).map(Arc::new))
            .collect::<Result<Vec<_>, _>>()?;
        if rules.len() > 256 {
            return Err("scenario rules 过多（上限 256）".to_string());
        }
        let mut stage_rules: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, rule) in rules.iter().enumerate() {
            for stage in &rule.stages {
                for sid in stage {
                    let list = stage_rules.entry(sid.clone()).or_default();
                    if list.last().copied() != Some(index) {
                        list.push(index);
                    }
                }
            }
        }
        let size = |key: &str, default: usize| -> usize {
            req.get(key).and_then(Value::as_u64).map(|v| v as usize).unwrap_or(default).max(1)
        };
        Ok(Self {
            ti_window: req.get("ti_window").and_then(Value::as_f64)
                .unwrap_or(DEFAULT_TI_WINDOW).max(2.0),
            process_window: req.get("process_window").and_then(Value::as_f64)
                .unwrap_or(DEFAULT_PROCESS_WINDOW).max(5.0),
            lineage_window: req.get("lineage_window").and_then(Value::as_f64)
                .unwrap_or(DEFAULT_LINEAGE_WINDOW).max(2.0),
            dedupe_window: req.get("dedupe_window").and_then(Value::as_f64)
                .unwrap_or(DEFAULT_DEDUPE_WINDOW).max(10.0),
            scenario_dedupe_window: req.get("scenario_dedupe_window").and_then(Value::as_f64)
                .unwrap_or(DEFAULT_SCENARIO_DEDUPE_WINDOW).max(30.0),
            max_ti_sessions: size("max_ti_sessions", DEFAULT_MAX_TI_SESSIONS),
            max_processes: size("max_processes", DEFAULT_MAX_PROCESSES),
            max_dedupe: size("max_dedupe", DEFAULT_MAX_DEDUPE),
            max_scenario_states: size("max_scenario_states", DEFAULT_MAX_SCENARIO_STATES),
            rules,
            stage_rules,
            self_jit_images: parse_str_list(req.get("self_jit_images"))
                .into_iter()
                .map(|s| s.to_lowercase())
                .collect(),
            exec_stages: parse_str_list(req.get("exec_stages")),
            staging_stages: parse_str_list(req.get("staging_stages")),
        })
    }
}

#[derive(Clone)]
struct TiSession {
    ops: Vec<(String, f64)>,
    last: f64,
}

type TiKey = (i64, String, i64, String);
type ProcessKey = i64;
type DedupeKey = (String, i64, String, i64, String);
type ScenarioKey = (String, String);

#[derive(Clone)]
struct ProcessInfo {
    command_label: String,
    command_severity: String,
    ts: f64,
}

#[derive(Clone)]
struct LineageInfo {
    parent: String,
    child: String,
    rule_id: String,
    label: String,
    severity: String,
    ts: f64,
}

#[derive(Clone)]
struct ScenarioSlot {
    sid: String,
    ts: f64,
    payload: Value,
}

#[derive(Clone)]
struct ScenarioState {
    slots: Vec<Option<ScenarioSlot>>,
    last: f64,
}

#[derive(Clone)]
struct Hit {
    rule_id: String,
    label: String,
    severity: String,
    score: f64,
    technique: String,
    detail: String,
    caller_pid: i64,
    target_pid: i64,
    caller_name: String,
    target_name: String,
    steps: Vec<String>,
    caller_create_time: String,
    target_create_time: String,
    caller_path: String,
    source: String,
}

impl Hit {
    fn to_json(&self) -> Value {
        json!({
            "rule_id": self.rule_id,
            "label": self.label,
            "severity": self.severity,
            "score": self.score,
            "technique": self.technique,
            "detail": self.detail,
            "caller_pid": self.caller_pid,
            "target_pid": self.target_pid,
            "caller_name": self.caller_name,
            "target_name": self.target_name,
            "steps": self.steps,
            "caller_create_time": self.caller_create_time,
            "target_create_time": self.target_create_time,
            "caller_path": self.caller_path,
            "source": self.source,
        })
    }
}

struct Correlator {
    cfg: Config,
    ti: OrderedMap<TiKey, TiSession>,
    processes: OrderedMap<ProcessKey, ProcessInfo>,
    lineage: OrderedMap<ProcessKey, LineageInfo>,
    dedupe: OrderedMap<DedupeKey, f64>,
    scenarios: OrderedMap<ScenarioKey, ScenarioState>,
    scenario_last: OrderedMap<ScenarioKey, f64>,
    scenario_counts: HashMap<String, u64>,
    detections: u64,
    suppressed: u64,
    scenario_detections: u64,
    scenario_suppressed: u64,
}

fn last_half<K: Eq + Hash + Clone, V: Clone>(entries: Vec<(K, V)>, limit: usize) -> Vec<(K, V)> {
    let half = limit / 2;
    if half == 0 || entries.len() <= half {
        entries
    } else {
        entries[entries.len() - half..].to_vec()
    }
}

impl Correlator {
    fn new(cfg: Config) -> Self {
        Self {
            cfg,
            ti: OrderedMap::new(),
            processes: OrderedMap::new(),
            lineage: OrderedMap::new(),
            dedupe: OrderedMap::new(),
            scenarios: OrderedMap::new(),
            scenario_last: OrderedMap::new(),
            scenario_counts: HashMap::new(),
            detections: 0,
            suppressed: 0,
            scenario_detections: 0,
            scenario_suppressed: 0,
        }
    }

    fn counters_json(&self) -> Value {
        json!({
            "detections": self.detections,
            "suppressed": self.suppressed,
            "scenario_detections": self.scenario_detections,
            "scenario_suppressed": self.scenario_suppressed,
        })
    }

    fn prune(&mut self, now: f64) {
        if self.ti.len() > self.cfg.max_ti_sessions {
            let original = self.ti.entries();
            let mut kept = original
                .iter()
                .filter(|(_, item)| now - item.last <= self.cfg.ti_window)
                .cloned()
                .collect::<Vec<_>>();
            if kept.is_empty() {
                kept = last_half(original, self.cfg.max_ti_sessions);
            }
            self.ti = OrderedMap::rebuild(kept);
        }
        if self.processes.len() > self.cfg.max_processes {
            let original = self.processes.entries();
            let mut kept = original
                .iter()
                .filter(|(_, item)| now - item.ts <= self.cfg.process_window)
                .cloned()
                .collect::<Vec<_>>();
            if kept.is_empty() {
                kept = last_half(original, self.cfg.max_processes);
            }
            self.processes = OrderedMap::rebuild(kept);
        }
        if self.lineage.len() > self.cfg.max_processes {
            self.lineage
                .retain_entries(|_, item| now - item.ts <= self.cfg.lineage_window);
        }
        if self.dedupe.len() > self.cfg.max_dedupe {
            self.dedupe
                .retain_entries(|_, stamp| now - *stamp <= self.cfg.dedupe_window);
        }
        if self.scenario_last.len() > self.cfg.max_dedupe {
            self.scenario_last
                .retain_entries(|_, stamp| now - *stamp <= self.cfg.scenario_dedupe_window);
        }
        if self.scenarios.len() > self.cfg.max_scenario_states {
            let max_window = self
                .cfg
                .rules
                .iter()
                .map(|rule| rule.window)
                .fold(180.0_f64, f64::max);
            let mut kept = self
                .scenarios
                .entries()
                .into_iter()
                .filter(|(_, state)| now - state.last <= max_window)
                .collect::<Vec<_>>();
            if kept.len() > self.cfg.max_scenario_states {
                kept.sort_by(|a, b| a.1.last.partial_cmp(&b.1.last).unwrap_or(std::cmp::Ordering::Equal));
                let half = self.cfg.max_scenario_states / 2;
                if half == 0 {
                    kept.clear();
                } else {
                    kept = kept[kept.len() - half..].to_vec();
                }
            }
            self.scenarios = OrderedMap::rebuild(kept);
        }
    }

    fn emit_hit(&mut self, hit: Hit, now: f64, hits: &mut Vec<Value>) -> bool {
        let key = (
            hit.rule_id.clone(),
            hit.caller_pid,
            hit.caller_create_time.clone(),
            hit.target_pid,
            hit.target_create_time.clone(),
        );
        if let Some(last) = self.dedupe.get(&key) {
            if now - *last < self.cfg.dedupe_window {
                self.suppressed += 1;
                return false;
            }
        }
        self.dedupe.insert(key, now);
        self.detections += 1;
        hits.push(hit.to_json());
        true
    }

    fn observe_ti(&mut self, hit: &Value, now: f64) -> (Vec<Value>, bool) {
        self.prune(now);
        let calling_pid = int_value(hit.get("calling_pid"));
        let target_pid = int_value(hit.get("target_pid"));
        if calling_pid == 0 || target_pid == 0 || calling_pid == target_pid {
            return (Vec::new(), false);
        }
        let caller_time = or_text(hit.get("calling_create_time"));
        let target_time = or_text(hit.get("target_create_time"));
        let caller_name = or_text(hit.get("calling_process"));
        let target_name = or_text(hit.get("target_process"));
        let stage = stage_of(&or_text(hit.get("operation")));
        let key = (calling_pid, caller_time.clone(), target_pid, target_time.clone());
        if !self.ti.contains_key(&key) {
            self.ti.insert(key.clone(), TiSession { ops: Vec::new(), last: now });
        }
        let session = self.ti.get_mut(&key).expect("ti session inserted");
        if let Some(entry) = session.ops.iter_mut().find(|(name, _)| *name == stage) {
            entry.1 = now;
        } else {
            session.ops.push((stage.clone(), now));
        }
        session.last = now;
        let ops = session.ops.clone();
        let mut ordered_steps = ops.clone();
        ordered_steps.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        let steps: Vec<String> = ordered_steps.iter().map(|(name, _)| name.clone()).collect();
        let has_op = |name: &str| ops.iter().any(|(op, _)| op == name);
        let exec_active = ops
            .iter()
            .any(|(op, _)| self.cfg.exec_stages.contains(op));
        let staging_active = ops
            .iter()
            .any(|(op, _)| self.cfg.staging_stages.contains(op));

        let mut process_note = String::new();
        if let Some(process) = self.processes.get(&calling_pid) {
            if now - process.ts <= self.cfg.process_window {
                let rule_label = process.command_label.clone();
                let rule_sev = process.command_severity.to_lowercase();
                if !rule_label.is_empty() && (rule_sev == "high" || rule_sev == "critical") {
                    process_note = format!("；调用方近期命令行命中「{rule_label}」");
                }
            }
        }
        let target_base = base_name(&target_name);
        let caller_display = if caller_name.is_empty() {
            calling_pid.to_string()
        } else {
            caller_name.clone()
        };
        let target_display = if target_name.is_empty() {
            target_pid.to_string()
        } else {
            target_name.clone()
        };
        let mut hits = Vec::new();
        let mut triggered = false;

        if target_base == "lsass.exe" && stage == "read" {
            let detail = format!(
                "ETW-TI 捕获 {caller_display} 读取 LSASS （{target_pid}）{process_note}"
            );
            self.emit_hit(
                Hit {
                    rule_id: "corr.lsass_access".to_string(),
                    label: "LSASS 凭据读取".to_string(),
                    severity: "critical".to_string(),
                    score: 96.0,
                    technique: "T1003.001".to_string(),
                    detail,
                    caller_pid: calling_pid,
                    target_pid,
                    caller_name: caller_name.clone(),
                    target_name: target_name.clone(),
                    steps,
                    caller_create_time: caller_time,
                    target_create_time: target_time,
                    caller_path: String::new(),
                    source: "correlator".to_string(),
                },
                now,
                &mut hits,
            );
            return (hits, true);
        }

        if exec_active && staging_active {
            let exec_stage = if has_op("apc") { "APC" } else { "线程上下文" };
            let detail = format!(
                "{caller_display} → {target_display}：{}（{exec_stage} 执行阶段）{process_note}",
                steps.join(" → ")
            );
            self.emit_hit(
                Hit {
                    rule_id: "corr.injection_chain".to_string(),
                    label: "跨进程注入执行链".to_string(),
                    severity: "critical".to_string(),
                    score: 94.0,
                    technique: "T1055".to_string(),
                    detail,
                    caller_pid: calling_pid,
                    target_pid,
                    caller_name: caller_name.clone(),
                    target_name: target_name.clone(),
                    steps,
                    caller_create_time: caller_time,
                    target_create_time: target_time,
                    caller_path: String::new(),
                    source: "correlator".to_string(),
                },
                now,
                &mut hits,
            );
            return (hits, true);
        }

        let caller_base = base_name(&caller_name);
        let same_image_jit = caller_base == target_base
            && self.cfg.self_jit_images.contains(&caller_base);
        let emitted;
        if has_op("write") && has_op("alloc") && !same_image_jit {
            let detail = format!(
                "{caller_display} → {target_display}：远程分配后写入内存{process_note}"
            );
            self.emit_hit(
                Hit {
                    rule_id: "corr.injection_stage".to_string(),
                    label: "跨进程注入准备（分配+写入）".to_string(),
                    severity: "high".to_string(),
                    score: 86.0,
                    technique: "T1055".to_string(),
                    detail,
                    caller_pid: calling_pid,
                    target_pid,
                    caller_name: caller_name.clone(),
                    target_name: target_name.clone(),
                    steps: steps.clone(),
                    caller_create_time: caller_time.clone(),
                    target_create_time: target_time.clone(),
                    caller_path: String::new(),
                    source: "correlator".to_string(),
                },
                now,
                &mut hits,
            );
            triggered = true;
            emitted = true;
        } else {
            emitted = false;
        }

        if !emitted && self.cfg.exec_stages.contains(&stage) {
            let label = if stage == "context" { "远程线程上下文修改" } else { "远程 APC 排队" };
            let technique = if stage == "context" { "T1055.003" } else { "T1055.004" };
            let rule_id = if stage == "context" { "corr.thread_hijack" } else { "corr.apc_injection" };
            let detail = format!("{caller_display} → {target_display}：{label}{process_note}");
            self.emit_hit(
                Hit {
                    rule_id: rule_id.to_string(),
                    label: label.to_string(),
                    severity: "medium".to_string(),
                    score: 65.0,
                    technique: technique.to_string(),
                    detail,
                    caller_pid: calling_pid,
                    target_pid,
                    caller_name: caller_name.clone(),
                    target_name: target_name.clone(),
                    steps: steps.clone(),
                    caller_create_time: caller_time.clone(),
                    target_create_time: target_time.clone(),
                    caller_path: String::new(),
                    source: "correlator".to_string(),
                },
                now,
                &mut hits,
            );
            triggered = true;
        } else if !emitted && !process_note.is_empty() {
            let note = or_text(hit.get("note"));
            let base = if note.is_empty() { stage.clone() } else { note };
            let detail = format!(
                "{caller_display} → {target_display}：{base}{process_note}"
            );
            self.emit_hit(
                Hit {
                    rule_id: "corr.ti_command_chain".to_string(),
                    label: "命令行 + 跨进程内存操作".to_string(),
                    severity: "high".to_string(),
                    score: 85.0,
                    technique: "T1055".to_string(),
                    detail,
                    caller_pid: calling_pid,
                    target_pid,
                    caller_name,
                    target_name,
                    steps,
                    caller_create_time: caller_time,
                    target_create_time: target_time,
                    caller_path: String::new(),
                    source: "correlator".to_string(),
                },
                now,
                &mut hits,
            );
            triggered = true;
        }
        (hits, triggered)
    }

    fn observe_lineage(
        &mut self,
        child_pid: i64,
        parent_name: String,
        child_name: String,
        rule_id: String,
        label: String,
        severity: String,
        now: f64,
    ) {
        if child_pid == 0 {
            return;
        }
        self.lineage.insert(
            child_pid,
            LineageInfo {
                parent: parent_name,
                child: child_name,
                rule_id,
                label,
                severity,
                ts: now,
            },
        );
    }

    fn observe_process(
        &mut self,
        pid: i64,
        name: String,
        _exe: String,
        _cmdline: String,
        command_rule_id: String,
        command_label: String,
        command_severity: String,
        now: f64,
    ) -> Vec<Value> {
        if pid == 0 {
            return Vec::new();
        }
        self.prune(now);
        self.processes.insert(
            pid,
            ProcessInfo {
                command_label: command_label.clone(),
                command_severity: command_severity.clone(),
                ts: now,
            },
        );
        let Some(lineage) = self.lineage.remove(&pid) else {
            return Vec::new();
        };
        if now - lineage.ts > self.cfg.lineage_window {
            return Vec::new();
        }
        let lineage_sev = lineage.severity.to_lowercase();
        let command_sev = self.processes
            .get(&pid)
            .map(|item| item.command_severity.to_lowercase())
            .unwrap_or_default();
        if !(lineage_sev == "high" || lineage_sev == "critical")
            || !(command_sev == "medium" || command_sev == "high" || command_sev == "critical")
        {
            return Vec::new();
        }
        let severity = if lineage_sev == "critical" || command_sev == "critical" {
            "critical"
        } else {
            "high"
        };
        let score = if severity == "critical" { 95.0 } else { 86.0 };
        let technique = if lineage.rule_id.contains("office") { "T1204" } else { "T1059" };
        let process = self.processes.get(&pid).cloned();
        let child = if !name.is_empty() { name.clone() } else { lineage.child.clone() };
        let parent = lineage.parent.clone();
        let command_label_value = process
            .as_ref()
            .map(|item| item.command_label.clone())
            .unwrap_or_else(|| command_label.clone());
        let detail = format!(
            "攻击链：{} → {}；父子链「{}」+ 命令行「{}」",
            if parent.is_empty() { "未知父进程" } else { parent.as_str() },
            child,
            lineage.label,
            command_label_value
        );
        let mut hits = Vec::new();
        self.emit_hit(
            Hit {
                rule_id: "corr.lineage_command".to_string(),
                label: "父子链 + 高信号命令行".to_string(),
                severity: severity.to_string(),
                score,
                technique: technique.to_string(),
                detail,
                caller_pid: pid,
                target_pid: 0,
                caller_name: child,
                target_name: parent,
                steps: vec![lineage.rule_id, command_rule_id],
                caller_create_time: String::new(),
                target_create_time: String::new(),
                caller_path: String::new(),
                source: "correlator".to_string(),
            },
            now,
            &mut hits,
        );
        hits
    }

    fn scenario_scope(rule: &ScenarioRule, payload: &Value) -> String {
        match rule.scope.as_str() {
            "ip" => {
                let value = or_text(payload.get("remote")).trim().to_lowercase();
                if value.is_empty() { "*".to_string() } else { value }
            }
            "path" => {
                let value = or_text(payload.get("path")).trim().to_lowercase();
                if value.is_empty() { "*".to_string() } else { value }
            }
            _ => "*".to_string(),
        }
    }

    fn build_scenario_hit(
        &self,
        rule: &ScenarioRule,
        matched: &[ScenarioSlot],
        scope: &str,
    ) -> Hit {
        let payloads: Vec<&Value> = matched.iter().map(|slot| &slot.payload).collect();
        let actor_index = (0..payloads.len())
            .rev()
            .find(|index| {
                let payload = payloads[*index];
                payload.get("exe").map(is_truthy).unwrap_or(false)
                    || payload.get("pid").map(is_truthy).unwrap_or(false)
            })
            .unwrap_or(0);
        let actor = payloads.get(actor_index).copied().unwrap_or(&Value::Null);
        let mut target = &Value::Null;
        for (index, payload) in payloads.iter().enumerate() {
            if index == actor_index {
                continue;
            }
            let has_identity = ["name", "path", "remote"]
                .iter()
                .any(|key| payload.get(*key).map(is_truthy).unwrap_or(false));
            if has_identity {
                target = payload;
                break;
            }
        }
        let caller_pid = int_value(actor.get("pid"));
        let caller_path = or_text(actor.get("exe"));
        let caller_raw = or_text(actor.get("name"));
        let caller_name = if !caller_raw.is_empty() {
            caller_raw
        } else {
            let base = base_name(&caller_path);
            if !base.is_empty() {
                base
            } else {
                or_text(actor.get("remote"))
            }
        };
        let target_name = {
            let name = or_text(target.get("name"));
            if !name.is_empty() {
                name
            } else {
                let path = or_text(target.get("path"));
                if !path.is_empty() { path } else { or_text(target.get("remote")) }
            }
        };
        let mut parts: Vec<String> = Vec::new();
        for slot in matched {
            let detail = or_text(slot.payload.get("detail")).trim().to_string();
            let mut text = detail;
            if text.is_empty() {
                let name = or_text(slot.payload.get("name"));
                let path = or_text(slot.payload.get("path"));
                let remote = or_text(slot.payload.get("remote"));
                let fallback = if !name.is_empty() {
                    name
                } else if !path.is_empty() {
                    path
                } else if !remote.is_empty() {
                    remote
                } else {
                    slot.sid.clone()
                };
                text = fallback;
            }
            if !text.is_empty() && !parts.contains(&text) {
                parts.push(text);
            }
        }
        let mut detail = format!("{}：{}", rule.label, parts.join(" → "));
        if rule.scope == "ip" && !scope.is_empty() && scope != "*" {
            detail.push_str(&format!("（来源 IP {scope}）"));
        }
        if !rule.description.is_empty() {
            detail.push_str(&format!("（{}）", rule.description));
        }
        if detail.chars().count() > 900 {
            detail = format!("{}…", detail.chars().take(897).collect::<String>());
        }
        let steps = matched.iter().map(|slot| slot.sid.clone()).collect::<Vec<_>>();
        Hit {
            rule_id: rule.rule_id.clone(),
            label: rule.label.clone(),
            severity: rule.severity.clone(),
            score: rule.score,
            technique: rule.technique.clone(),
            detail,
            caller_pid,
            target_pid: 0,
            caller_name,
            target_name,
            steps,
            caller_create_time: or_text(actor.get("create_time")),
            target_create_time: String::new(),
            caller_path,
            source: "scenarios".to_string(),
        }
    }

    fn observe_signal(
        &mut self,
        channel: &str,
        signal: &str,
        payload: &Value,
        now: f64,
    ) -> (Vec<Value>, bool) {
        let channel = channel.trim().to_lowercase();
        let signal = signal.trim().to_string();
        if channel.is_empty() || signal.is_empty() {
            return (Vec::new(), false);
        }
        let sid = format!("{channel}:{signal}");
        self.prune(now);
        let mut hits = Vec::new();
        let matched_rules = self.cfg.stage_rules.get(&sid).cloned().unwrap_or_default();
        for rule_index in matched_rules {
            let rule = self.cfg.rules.get(rule_index).cloned();
            let Some(rule) = rule else { continue };
            let scope_key = Self::scenario_scope(&rule, payload);
            let key = (rule.rule_id.clone(), scope_key.clone());
            if !self.scenarios.contains_key(&key) {
                self.scenarios.insert(
                    key.clone(),
                    ScenarioState {
                        slots: vec![None; rule.stages.len()],
                        last: now,
                    },
                );
            }
            let state = self.scenarios.get_mut(&key).expect("scenario state inserted");
            for slot in state.slots.iter_mut() {
                if let Some(existing) = slot {
                    if now - existing.ts > rule.window {
                        *slot = None;
                    }
                }
            }
            state.last = now;
            if rule.distinct
                && state.slots.iter().any(|slot| {
                    slot.as_ref().map(|item| item.sid == sid).unwrap_or(false)
                })
            {
                continue;
            }
            let mut placed = false;
            for stage_index in 0..rule.stages.len() {
                if state.slots[stage_index].is_none() && rule.stages[stage_index].contains(&sid) {
                    state.slots[stage_index] = Some(ScenarioSlot {
                        sid: sid.clone(),
                        ts: now,
                        payload: payload.clone(),
                    });
                    placed = true;
                    break;
                }
            }
            if !placed || state.slots.iter().any(Option::is_none) {
                continue;
            }
            let matched = state
                .slots
                .iter()
                .filter_map(|slot| slot.clone())
                .collect::<Vec<_>>();
            self.scenarios.remove(&key);
            if let Some(last) = self.scenario_last.get(&key) {
                if now - *last < self.cfg.scenario_dedupe_window {
                    self.scenario_suppressed += 1;
                    continue;
                }
            }
            self.scenario_last.insert(key.clone(), now);
            let hit = self.build_scenario_hit(rule.as_ref(), &matched, &scope_key);
            self.scenario_detections += 1;
            self.detections += 1;
            *self.scenario_counts.entry(rule.rule_id.clone()).or_insert(0) += 1;
            hits.push(hit.to_json());
        }
        let emitted = !hits.is_empty();
        (hits, emitted)
    }

    fn status(&mut self, now: f64) -> Value {
        self.prune(now);
        let mut counts = serde_json::Map::new();
        for (key, value) in &self.scenario_counts {
            counts.insert(key.clone(), json!(value));
        }
        json!({
            "enabled": true,
            "detections": self.detections,
            "suppressed": self.suppressed,
            "ti_sessions": self.ti.len(),
            "tracked_processes": self.processes.len(),
            "lineage": self.lineage.len(),
            "scenario_rules": self.cfg.rules.len(),
            "scenario_detections": self.scenario_detections,
            "scenario_suppressed": self.scenario_suppressed,
            "scenario_states": self.scenarios.len(),
            "scenario_hits": counts,
        })
    }
}

struct Registry {
    engines: HashMap<u64, Arc<Mutex<Correlator>>>,
    next_handle: u64,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry { engines: HashMap::new(), next_handle: 1 })
    })
}

fn engine_by_handle(handle: u64) -> Result<Arc<Mutex<Correlator>>, String> {
    lock(registry())?
        .engines
        .get(&handle)
        .cloned()
        .ok_or_else(|| format!("关联引擎句柄无效或已销毁：{handle}"))
}

fn handle_from_req(req: &Value) -> Result<u64, String> {
    req.get("handle")
        .and_then(Value::as_u64)
        .ok_or_else(|| "缺少 handle 字段".to_string())
}

fn now_from_req(req: &Value) -> Result<f64, String> {
    req.get("now")
        .and_then(Value::as_f64)
        .ok_or_else(|| "缺少有效 now 字段".to_string())
}

pub fn info_json() -> Value {
    let handles = registry()
        .lock()
        .map(|guard| guard.engines.len())
        .unwrap_or(0);
    json!({
        "schema": 1,
        "engine": "rust",
        "ops": ["correlator.info", "correlator.create", "correlator.observe_ti",
                "correlator.observe_lineage", "correlator.observe_process",
                "correlator.observe_signal", "correlator.status", "correlator.destroy"],
        "fallback": "python",
        "max_handles": MAX_HANDLES,
        "active_handles": handles,
    })
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "correlator.info" => Ok(info_json()),
        "correlator.create" => {
            let cfg = Config::from_json(req)?;
            let rule_count = cfg.rules.len();
            let mut guard = lock(registry())?;
            if guard.engines.len() >= MAX_HANDLES {
                return Err(format!(
                    "关联引擎句柄过多（上限 {MAX_HANDLES}），请先销毁不用的句柄"
                ));
            }
            let handle = guard.next_handle;
            guard.next_handle = guard.next_handle.saturating_add(1).max(1);
            guard.engines.insert(handle, Arc::new(Mutex::new(Correlator::new(cfg))));
            Ok(json!({"handle": handle, "rules": rule_count}))
        }
        "correlator.observe_ti" => {
            let handle = handle_from_req(req)?;
            let now = now_from_req(req)?;
            let hit = req.get("hit").cloned().unwrap_or(Value::Null);
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            let (hits, triggered) = state.observe_ti(&hit, now);
            Ok(json!({
                "hits": hits,
                "triggered": triggered,
                "counters": state.counters_json(),
            }))
        }
        "correlator.observe_lineage" => {
            let handle = handle_from_req(req)?;
            let child_pid = req.get("child_pid").and_then(Value::as_i64).unwrap_or(0);
            if child_pid == 0 {
                return Ok(json!({"ok": true, "hits": []}));
            }
            let now = now_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            state.observe_lineage(
                child_pid,
                req.get("parent_name").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("child_name").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("rule_id").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("label").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("severity").and_then(Value::as_str).unwrap_or("").to_string(),
                now,
            );
            Ok(json!({"ok": true, "hits": [], "counters": state.counters_json()}))
        }
        "correlator.observe_process" => {
            let handle = handle_from_req(req)?;
            let pid = req.get("pid").and_then(Value::as_i64).unwrap_or(0);
            if pid == 0 {
                return Ok(json!({"hits": [], "counters": Value::Null}));
            }
            let now = now_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            let hits = state.observe_process(
                pid,
                req.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("exe").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("cmdline").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("command_rule_id").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("command_label").and_then(Value::as_str).unwrap_or("").to_string(),
                req.get("command_severity").and_then(Value::as_str).unwrap_or("").to_string(),
                now,
            );
            Ok(json!({"hits": hits, "counters": state.counters_json()}))
        }
        "correlator.observe_signal" => {
            let handle = handle_from_req(req)?;
            let now = now_from_req(req)?;
            let channel = req.get("channel").and_then(Value::as_str).unwrap_or("");
            let signal = req.get("signal").and_then(Value::as_str).unwrap_or("");
            let payload = req.get("payload").cloned().unwrap_or_else(|| json!({}));
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            let (hits, emitted) = state.observe_signal(channel, signal, &payload, now);
            Ok(json!({
                "hits": hits,
                "emitted": emitted,
                "counters": state.counters_json(),
            }))
        }
        "correlator.status" => {
            let handle = handle_from_req(req)?;
            let now = now_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            Ok(state.status(now))
        }
        "correlator.destroy" => {
            let handle = handle_from_req(req)?;
            let mut guard = lock(registry())?;
            let removed = guard.engines.remove(&handle).is_some();
            if !removed {
                return Err(format!("关联引擎句柄无效或已销毁：{handle}"));
            }
            Ok(json!({"ok": true, "handle": handle, "destroyed": true}))
        }
        other => Err(format!("未知操作：{other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rules_fixture() -> Value {
        json!([
            {
                "rule_id": "scenario.defense_evasion_chain",
                "label": "防御规避攻击链",
                "severity": "critical",
                "score": 95.0,
                "technique": "T1562",
                "stages": [["command:cmd.defender_disable", "command:cmd.firewall_off"],
                           ["command:cmd.defender_disable", "command:cmd.firewall_off"]],
                "window": 90.0,
                "scope": "global",
                "distinct": true,
                "description": "关闭安全防护"
            }
        ])
    }

    fn config() -> Config {
        Config::from_json(&json!({
            "rules": rules_fixture(),
            "self_jit_images": ["msedge.exe"],
            "exec_stages": ["apc", "context"],
            "staging_stages": ["write", "mapview"],
            "ti_window": 15.0,
            "process_window": 30.0,
            "lineage_window": 10.0,
            "dedupe_window": 120.0,
            "scenario_dedupe_window": 180.0,
        })).unwrap()
    }

    fn ti(operation: &str) -> Value {
        json!({
            "operation": operation,
            "calling_pid": 111,
            "target_pid": 222,
            "calling_process": "injector.exe",
            "target_process": "victim.exe",
            "note": operation,
        })
    }

    #[test]
    fn ti_chain_matches_python_contract() {
        let mut engine = Correlator::new(config());
        assert!(engine.observe_ti(&ti("remote_alloc"), 1000.0).0.is_empty());
        let (hits, triggered) = engine.observe_ti(&ti("remote_write"), 1000.0);
        assert!(triggered);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["rule_id"], "corr.injection_stage");
        let (hits, triggered) = engine.observe_ti(&ti("remote_apc"), 1001.0);
        assert!(triggered);
        assert_eq!(hits[0]["rule_id"], "corr.injection_chain");
        assert_eq!(engine.status(1001.0)["detections"], 2);
    }

    #[test]
    fn same_jit_and_dedupe_match_python_contract() {
        let mut engine = Correlator::new(config());
        let mut alloc = ti("remote_alloc");
        alloc["calling_process"] = json!("msedge.exe");
        alloc["target_process"] = json!("msedge.exe");
        assert!(engine.observe_ti(&alloc, 1000.0).0.is_empty());
        let mut write = ti("remote_write");
        write["calling_process"] = json!("msedge.exe");
        write["target_process"] = json!("msedge.exe");
        assert!(engine.observe_ti(&write, 1000.0).0.is_empty());
        // ordinary write -> injection stage, repeated at same time suppressed
        let mut engine2 = Correlator::new(config());
        engine2.observe_ti(&ti("remote_alloc"), 1000.0);
        let (hits, _) = engine2.observe_ti(&ti("remote_write"), 1000.0);
        assert_eq!(hits.len(), 1);
        let (hits, triggered) = engine2.observe_ti(&ti("remote_write"), 1001.0);
        assert!(triggered);
        assert!(hits.is_empty());
        assert!(engine2.status(1001.0)["suppressed"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn lineage_process_and_scenarios_work() {
        let mut engine = Correlator::new(config());
        engine.observe_lineage(
            333, "WINWORD.EXE".into(), "powershell.exe".into(),
            "behavior.office_shell".into(), "Office 拉起脚本宿主".into(),
            "critical".into(), 10.0,
        );
        let hits = engine.observe_process(
            333, "powershell.exe".into(), r"C:\Windows\System32\powershell.exe".into(),
            "powershell -enc AAA".into(), "cmd.powershell_encoded".into(),
            "PowerShell 编码命令".into(), "high".into(), 11.0,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["rule_id"], "corr.lineage_command");
        let payload = json!({"pid": 1, "exe": "a.exe", "detail": "关闭 Defender"});
        let (hits, emitted) = engine.observe_signal("command", "cmd.defender_disable", &payload, 100.0);
        assert!(hits.is_empty() && !emitted);
        let payload2 = json!({"pid": 2, "exe": "b.exe", "detail": "关闭防火墙"});
        let (hits, emitted) = engine.observe_signal("command", "cmd.firewall_off", &payload2, 101.0);
        assert!(emitted);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["rule_id"], "scenario.defense_evasion_chain");
        let status = engine.status(101.0);
        assert_eq!(status["scenario_detections"], 1);
        assert_eq!(status["scenario_hits"]["scenario.defense_evasion_chain"], 1);
    }
}
