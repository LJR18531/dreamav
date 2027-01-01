//! Stateful active-defense adaptive circuit breaker (Rust backend).
//!
//! Mirrors `dreamav.guard.adaptive.AdaptiveDefenseEngine`: normalized risk
//! signals are attributed to an actor (process identity / path / host) in a
//! bounded ledger, with half-life decay, repeat suppression, distinct-signal
//! bonus, tier escalation (`watch` / `contain` / `lockdown`), cooldown
//! suppression, automatic de-escalation/release on tick, bounded actor pruning
//! and a bounded transition history.  Python keeps the policy dataclass and
//! the original implementation as fallback; clock and event callbacks stay in
//! Python so tests and Guard behaviour remain deterministic.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Value, json};

pub const MAX_ACTORS: usize = 2048;
pub const MAX_SIGNALS_PER_ACTOR: usize = 32;
pub const MAX_RECENT_TRANSITIONS: usize = 128;
const MAX_HANDLES: usize = 64;
const MAX_RISK: f64 = 200.0;
const ACTOR_LIST_LIMIT: usize = 12;
const RECENT_LIST_LIMIT: usize = 20;

fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    mutex.lock().map_err(|_| "自适应熔断引擎锁失效".to_string())
}

fn round_n(value: f64, digits: i32) -> f64 {
    if !value.is_finite() {
        return value;
    }
    let factor = 10_f64.powi(digits);
    (value * factor).round_ties_even() / factor
}

fn truncate_chars(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.to_string()
    } else {
        text.chars().take(limit).collect()
    }
}

/// Python `str(value or "")` for the scalar types used in Guard signal payloads.
fn truthy_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Number(number)) => {
            let numeric = number.as_f64().unwrap_or(0.0);
            if numeric == 0.0 {
                String::new()
            } else if let Some(int) = number.as_i64() {
                int.to_string()
            } else if let Some(uint) = number.as_u64() {
                uint.to_string()
            } else {
                number.to_string()
            }
        }
        Some(_) => String::new(),
    }
}

fn field_text(payload: &Value, key: &str) -> String {
    truthy_text(payload.get(key))
}

fn first_text(payload: &Value, keys: &[&str]) -> String {
    for key in keys {
        let text = field_text(payload, key);
        if !text.is_empty() {
            return text;
        }
    }
    String::new()
}

fn value_as_f64(value: Option<&Value>) -> f64 {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => 0.0,
        Some(Value::Bool(true)) => 1.0,
        Some(Value::Number(number)) => number.as_f64().unwrap_or(0.0),
        Some(Value::String(text)) => text.trim().parse::<f64>().unwrap_or(0.0),
        Some(_) => 0.0,
    }
}

fn value_as_i64(value: Option<&Value>) -> i64 {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => 0,
        Some(Value::Bool(true)) => 1,
        Some(Value::Number(number)) => {
            if let Some(int) = number.as_i64() {
                int
            } else {
                number.as_f64().unwrap_or(0.0) as i64
            }
        }
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0),
        Some(_) => 0,
    }
}

fn basename_windows(path: &str) -> String {
    let replaced = path.replace('/', "\\");
    replaced.rsplit('\\').next().unwrap_or("").to_string()
}

/// Close approximation of Windows `os.path.normcase(os.path.normpath(exe))`
/// for process identity keys (lowercase, slash collapse, dot-segment folding).
fn normcase_normpath_windows(path: &str) -> String {
    let text = path.replace('/', "\\");
    let mut prefix = String::new();
    let mut rest = text.as_str();
    if rest.starts_with("\\\\") {
        prefix.push_str("\\\\");
        rest = &rest[2..];
    } else if rest.starts_with('\\') {
        prefix.push('\\');
        rest = &rest[1..];
    } else if rest.len() >= 2 && rest.as_bytes()[1] == b':' {
        prefix.push_str(&rest[..2]);
        rest = &rest[2..];
        if rest.starts_with('\\') {
            prefix.push('\\');
            rest = &rest[1..];
        }
    }
    let mut segments: Vec<&str> = Vec::new();
    for part in rest.split('\\') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if let Some(last) = segments.last() {
                if *last != ".." {
                    segments.pop();
                    continue;
                }
            }
            if prefix.is_empty() {
                segments.push("..");
            }
            continue;
        }
        segments.push(part);
    }
    let joined = segments.join("\\");
    let normalized = format!("{prefix}{joined}");
    if normalized.is_empty() {
        ".".to_string()
    } else {
        normalized.to_lowercase()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tier {
    Normal,
    Watch,
    Contain,
    Lockdown,
}

impl Tier {
    fn as_str(self) -> &'static str {
        match self {
            Tier::Normal => "normal",
            Tier::Watch => "watch",
            Tier::Contain => "contain",
            Tier::Lockdown => "lockdown",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Tier::Normal => 0,
            Tier::Watch => 1,
            Tier::Contain => 2,
            Tier::Lockdown => 3,
        }
    }
}

#[derive(Clone, Debug)]
struct Policy {
    threshold: f64,
    half_life_s: f64,
    recovery_quiet_s: f64,
    cooldown_s: f64,
    repeat_window_s: f64,
    signal_retention_s: f64,
    actor_ttl_s: f64,
}

impl Policy {
    fn from_req(req: &Value) -> Result<Self, String> {
        let field = |key: &str, default: f64| -> f64 {
            req.get(key).and_then(Value::as_f64).unwrap_or(default)
        };
        let threshold = field("threshold", 80.0);
        let half_life_s = field("half_life_s", 180.0);
        if !threshold.is_finite()
            || !half_life_s.is_finite()
            || half_life_s <= 0.0
        {
            return Err("自适应熔断策略参数无效".to_string());
        }
        Ok(Self {
            threshold,
            half_life_s,
            recovery_quiet_s: field("recovery_quiet_s", 60.0),
            cooldown_s: field("cooldown_s", 300.0),
            repeat_window_s: field("repeat_window_s", 60.0),
            signal_retention_s: field("signal_retention_s", 300.0),
            actor_ttl_s: field("actor_ttl_s", 1800.0),
        })
    }

    fn watch_threshold(&self) -> f64 {
        round_n(self.threshold * 0.45, 2)
    }

    fn lockdown_threshold(&self) -> f64 {
        round_n(self.threshold + 15.0, 2)
    }

    fn tier_for(&self, risk: f64) -> Tier {
        if risk >= self.lockdown_threshold() {
            Tier::Lockdown
        } else if risk >= self.threshold {
            Tier::Contain
        } else if risk >= self.watch_threshold() {
            Tier::Watch
        } else {
            Tier::Normal
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "threshold": self.threshold,
            "watch_threshold": self.watch_threshold(),
            "lockdown_threshold": self.lockdown_threshold(),
            "half_life_s": self.half_life_s,
            "recovery_quiet_s": self.recovery_quiet_s,
            "cooldown_s": self.cooldown_s,
            "repeat_window_s": self.repeat_window_s,
            "signal_retention_s": self.signal_retention_s,
            "actor_ttl_s": self.actor_ttl_s,
        })
    }
}

#[derive(Clone, Debug)]
struct Signal {
    ts: f64,
    key: String,
    channel: String,
    action: String,
    level: String,
    points: f64,
    detail: String,
    rule: String,
    technique: String,
}

impl Signal {
    fn to_json(&self) -> Value {
        json!({
            "ts": round_n(self.ts, 3),
            "key": self.key,
            "channel": self.channel,
            "action": self.action,
            "level": self.level,
            "points": round_n(self.points, 1),
            "rule": self.rule,
            "technique": self.technique,
            "detail": truncate_chars(&self.detail, 280),
        })
    }
}

#[derive(Clone, Debug)]
struct Actor {
    key: String,
    label: String,
    pid: i64,
    exe: String,
    name: String,
    create_time: String,
    risk: f64,
    last_update: f64,
    last_signal: f64,
    tier: Tier,
    last_transition: f64,
    seen_keys: HashMap<String, f64>,
    techniques: BTreeSet<String>,
    signals: VecDeque<Signal>,
}

impl Actor {
    fn display(&self) -> String {
        if !self.label.is_empty() {
            self.label.clone()
        } else if !self.name.is_empty() {
            self.name.clone()
        } else if !self.exe.is_empty() {
            basename_windows(&self.exe)
        } else {
            self.key.clone()
        }
    }
}

struct OrderedActors {
    order: Vec<String>,
    map: HashMap<String, Actor>,
}

impl OrderedActors {
    fn new() -> Self {
        Self {
            order: Vec::new(),
            map: HashMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Actor> {
        self.map.get_mut(key)
    }

    fn insert(&mut self, actor: Actor) {
        if !self.map.contains_key(&actor.key) {
            self.order.push(actor.key.clone());
        }
        self.map.insert(actor.key.clone(), actor);
    }

    fn remove(&mut self, key: &str) -> Option<Actor> {
        let removed = self.map.remove(key);
        if removed.is_some() {
            if let Some(position) = self.order.iter().position(|item| item == key) {
                self.order.remove(position);
            }
        }
        removed
    }

    fn keys(&self) -> Vec<String> {
        self.order.clone()
    }

    fn clear(&mut self) {
        self.order.clear();
        self.map.clear();
    }
}

fn decay_actor(policy: &Policy, actor: &Actor, now: f64) -> f64 {
    if actor.last_update <= 0.0 || actor.risk <= 0.0 {
        return actor.risk.max(0.0);
    }
    let elapsed = (now - actor.last_update).max(0.0);
    if elapsed <= 0.0 {
        return actor.risk;
    }
    let factor = 0.5_f64.powf(elapsed / policy.half_life_s);
    (actor.risk * factor).max(0.0)
}

fn effective_level(verdict: &str, score: f64) -> &'static str {
    let text = verdict.trim().to_lowercase();
    match text.as_str() {
        "critical" => "critical",
        "high" | "malicious" | "blocked" | "terminated" | "suspended" | "repaired" => "high",
        "medium" | "suspicious" | "warning" => "medium",
        "low" | "info" | "observed" | "allowed" | "error" if score >= 0.9 => "medium",
        _ => "low",
    }
}

fn action_bonus(action: &str) -> bool {
    matches!(
        action,
        "detected"
            | "blocked"
            | "quarantined"
            | "repaired"
            | "terminated"
            | "suspended"
            | "circuit_open"
    )
}

fn ignore_action(action: &str) -> bool {
    matches!(
        action,
        "allowed" | "unchanged" | "cleaned" | "started" | "stopped"
    )
}

fn actor_key_for(signal: &Value) -> String {
    let pid = value_as_i64(signal.get("pid"));
    let create_time = field_text(signal, "create_time").trim().to_string();
    let exe = first_text(signal, &["exe", "path"]).trim().to_string();
    if pid > 4 {
        let suffix = if !create_time.is_empty() {
            create_time
        } else {
            let base = basename_windows(&exe).to_lowercase();
            if base.is_empty() {
                "unknown".to_string()
            } else {
                base
            }
        };
        return format!("pid:{pid}:{suffix}");
    }
    if !exe.is_empty() {
        return format!("path:{}", normcase_normpath_windows(&exe));
    }
    "host".to_string()
}

fn label_for(signal: &Value) -> String {
    let name = field_text(signal, "name").trim().to_string();
    if !name.is_empty() {
        return name;
    }
    let exe = first_text(signal, &["exe", "path"]).trim().to_string();
    if !exe.is_empty() {
        return basename_windows(&exe);
    }
    "主机".to_string()
}

struct AdaptiveEngine {
    policy: Policy,
    actors: OrderedActors,
    recent: VecDeque<Value>,
    transitions: u64,
    suppressed: u64,
    observed: u64,
}

enum ObserveOutcome {
    None,
    Event {
        snapshot: Actor,
        phase: &'static str,
        previous: Tier,
        risk: f64,
        new_keys: Vec<String>,
    },
}

enum TickOutcome {
    None,
    Remove,
    Event {
        snapshot: Actor,
        phase: &'static str,
        previous: Tier,
        remove_after: bool,
    },
}

impl AdaptiveEngine {
    fn new(policy: Policy) -> Self {
        Self {
            policy,
            actors: OrderedActors::new(),
            recent: VecDeque::with_capacity(MAX_RECENT_TRANSITIONS),
            transitions: 0,
            suppressed: 0,
            observed: 0,
        }
    }

    fn counters_json(&self) -> Value {
        json!({
            "observed": self.observed,
            "transitions": self.transitions,
            "suppressed": self.suppressed,
        })
    }

    fn decay(&self, actor: &Actor, now: f64) -> f64 {
        decay_actor(&self.policy, actor, now)
    }

    fn distinct_count(&self, actor: &Actor, now: f64) -> usize {
        let cutoff = now - self.policy.signal_retention_s;
        actor
            .seen_keys
            .values()
            .filter(|stamp| **stamp >= cutoff)
            .count()
    }

    fn remember(&mut self, event: &Value) {
        let ts = event.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
        let summary = json!({
            "phase": event.get("phase").cloned().unwrap_or(Value::Null),
            "tier": event.get("tier").cloned().unwrap_or(Value::Null),
            "actor": event.get("actor").cloned().unwrap_or(Value::Null),
            "label": event.get("label").cloned().unwrap_or(Value::Null),
            "risk": event.get("risk").cloned().unwrap_or(Value::Null),
            "summary": event.get("summary").cloned().unwrap_or(Value::Null),
            "ts": round_n(ts, 3),
        });
        self.recent.push_back(summary);
        while self.recent.len() > MAX_RECENT_TRANSITIONS {
            self.recent.pop_front();
        }
    }

    fn make_event(
        &mut self,
        actor: &Actor,
        phase: &str,
        previous: Tier,
        now: f64,
        new_keys: &[String],
        risk: f64,
    ) -> Value {
        let distinct = self.distinct_count(actor, now);
        let start = actor.signals.len().saturating_sub(3);
        let trigger = actor
            .signals
            .iter()
            .skip(start)
            .map(|item| {
                let base = format!("{}:{}", item.channel, item.action);
                if item.rule.is_empty() {
                    base
                } else {
                    format!("{base}（{}）", item.rule)
                }
            })
            .collect::<Vec<_>>()
            .join("；");
        let trigger_text = if trigger.is_empty() {
            "综合行为越界"
        } else {
            trigger.as_str()
        };
        let summary = format!(
            "{} 风险积分 {:.0}（{}，独立信号 {} 个）：{}",
            actor.display(),
            risk,
            actor.tier.as_str(),
            distinct,
            trigger_text
        );
        self.transitions += 1;
        let signal_start = actor.signals.len().saturating_sub(5);
        let signals: Vec<Value> = actor
            .signals
            .iter()
            .skip(signal_start)
            .map(Signal::to_json)
            .collect();
        let techniques: Vec<String> = actor.techniques.iter().take(12).cloned().collect();
        let event = json!({
            "type": "adaptive",
            "phase": phase,
            "tier": actor.tier.as_str(),
            "previous_tier": previous.as_str(),
            "actor": actor.key,
            "label": actor.display(),
            "pid": actor.pid,
            "exe": actor.exe,
            "name": actor.name,
            "create_time": actor.create_time,
            "risk": round_n(risk, 1),
            "distinct_signals": distinct,
            "techniques": techniques,
            "new_signal_keys": new_keys,
            "summary": summary,
            "signals": signals,
            "ts": now,
        });
        self.remember(&event);
        event
    }

    fn enforce_actor_limit(&mut self) {
        if self.actors.len() <= MAX_ACTORS {
            return;
        }
        let mut ordered: Vec<(usize, f64, f64, String)> = self
            .actors
            .order
            .iter()
            .enumerate()
            .filter_map(|(index, key)| {
                self.actors.map.get(key).map(|actor| {
                    (index, actor.risk, actor.last_signal, key.clone())
                })
            })
            .collect();
        ordered.sort_by(|left, right| {
            left.1
                .partial_cmp(&right.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    left.2
                        .partial_cmp(&right.2)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| left.0.cmp(&right.0))
        });
        let remove_count = std::cmp::max(1, self.actors.len() - MAX_ACTORS);
        for (_, _, _, key) in ordered.into_iter().take(remove_count) {
            self.actors.remove(&key);
        }
    }

    fn observe_signal(&mut self, signal: &Value, now: f64) -> Option<Value> {
        let action = field_text(signal, "action").to_lowercase();
        let channel = field_text(signal, "channel").to_lowercase();
        let verdict = field_text(signal, "verdict");
        let raw_score = value_as_f64(signal.get("score"));
        let level = effective_level(&verdict, raw_score);
        let score = raw_score.clamp(0.0, 1.0);
        if ignore_action(&action) {
            return None;
        }
        if level == "low" && score < 0.5 {
            return None;
        }
        let base = match level {
            "critical" => 55.0,
            "high" => 30.0,
            "medium" => 12.0,
            _ => 4.0,
        };
        let mut points = base + score * 15.0;
        if action_bonus(&action) {
            points += 10.0;
        }
        let rule = field_text(signal, "rule").trim().to_string();
        let technique = field_text(signal, "technique").trim().to_string();
        let detail = field_text(signal, "detail");
        let key_tail = if !rule.is_empty() {
            rule.clone()
        } else if !technique.is_empty() {
            technique.clone()
        } else {
            truncate_chars(&detail, 80)
        };
        let key = format!("{channel}:{action}:{key_tail}");
        let actor_key = actor_key_for(signal);
        let incoming_exe = truncate_chars(field_text(signal, "exe").trim(), 520);
        let incoming_name = truncate_chars(field_text(signal, "name").trim(), 120);
        let incoming_create = truncate_chars(field_text(signal, "create_time").trim(), 80);
        let policy = self.policy.clone();

        if !self.actors.contains_key(&actor_key) {
            let label = label_for(signal);
            let pid = value_as_i64(signal.get("pid"));
            self.actors.insert(Actor {
                key: actor_key.clone(),
                label,
                pid,
                exe: incoming_exe.clone(),
                name: incoming_name.clone(),
                create_time: incoming_create.clone(),
                risk: 0.0,
                last_update: now,
                last_signal: 0.0,
                tier: Tier::Normal,
                last_transition: 0.0,
                seen_keys: HashMap::new(),
                techniques: BTreeSet::new(),
                signals: VecDeque::with_capacity(MAX_SIGNALS_PER_ACTOR),
            });
        }

        let mut suppressed_inc = false;
        let outcome = {
            let Some(actor) = self.actors.get_mut(&actor_key) else {
                return None;
            };
            if actor.exe.is_empty() && !incoming_exe.is_empty() {
                actor.exe = incoming_exe;
            }
            if actor.name.is_empty() && !incoming_name.is_empty() {
                actor.name = incoming_name;
            }
            if actor.create_time.is_empty() && !incoming_create.is_empty() {
                actor.create_time = incoming_create;
            }
            if actor.label.is_empty() {
                actor.label = label_for(signal);
            }
            let mut risk = decay_actor(&policy, actor, now);
            let previous = actor.tier;
            let cutoff = now - policy.signal_retention_s;
            actor.seen_keys.retain(|_, stamp| *stamp >= cutoff);
            let seen_stamp = actor.seen_keys.get(&key).copied();
            let fresh = seen_stamp.is_none();
            let repeated = seen_stamp
                .map(|stamp| now - stamp <= policy.repeat_window_s)
                .unwrap_or(false);
            if fresh && !actor.seen_keys.is_empty() {
                points += 5.0;
            } else if repeated {
                points *= 0.25;
            }
            actor.seen_keys.insert(key.clone(), now);
            for item in technique.split_whitespace() {
                if !item.is_empty() {
                    actor.techniques.insert(item.to_string());
                }
            }
            actor.signals.push_back(Signal {
                ts: now,
                key: key.clone(),
                channel,
                action,
                level: level.to_string(),
                points,
                detail,
                rule,
                technique,
            });
            while actor.signals.len() > MAX_SIGNALS_PER_ACTOR {
                actor.signals.pop_front();
            }
            risk = (risk + points).min(MAX_RISK);
            actor.risk = risk;
            actor.last_update = now;
            actor.last_signal = now;
            self.observed += 1;
            let target = policy.tier_for(risk);
            if target.rank() > previous.rank() {
                actor.tier = target;
                actor.last_transition = now;
                let phase = if previous == Tier::Normal {
                    "opened"
                } else {
                    "escalated"
                };
                ObserveOutcome::Event {
                    snapshot: actor.clone(),
                    phase,
                    previous,
                    risk,
                    new_keys: vec![key.clone()],
                }
            } else {
                if target == previous
                    && previous != Tier::Normal
                    && now - actor.last_transition < policy.cooldown_s
                {
                    suppressed_inc = true;
                }
                ObserveOutcome::None
            }
        };
        if suppressed_inc {
            self.suppressed += 1;
        }
        let event = match outcome {
            ObserveOutcome::Event {
                snapshot,
                phase,
                previous,
                risk,
                new_keys,
            } => Some(self.make_event(&snapshot, phase, previous, now, &new_keys, risk)),
            ObserveOutcome::None => None,
        };
        self.enforce_actor_limit();
        event
    }

    fn tick(&mut self, now: f64) -> Vec<Value> {
        let keys = self.actors.keys();
        let policy = self.policy.clone();
        let mut events = Vec::new();
        for key in keys {
            let outcome = {
                let Some(actor) = self.actors.get_mut(&key) else {
                    continue;
                };
                let risk = decay_actor(&policy, actor, now);
                actor.risk = risk;
                actor.last_update = now;
                let target = policy.tier_for(risk);
                if target.rank() < actor.tier.rank() {
                    if now - actor.last_signal < policy.recovery_quiet_s {
                        TickOutcome::None
                    } else {
                        let previous = actor.tier;
                        actor.tier = target;
                        actor.last_transition = now;
                        let phase = if target == Tier::Normal {
                            "released"
                        } else {
                            "deescalated"
                        };
                        let snapshot = actor.clone();
                        let remove_after = target == Tier::Normal
                            && now - actor.last_signal >= policy.actor_ttl_s;
                        TickOutcome::Event {
                            snapshot,
                            phase,
                            previous,
                            remove_after,
                        }
                    }
                } else if actor.tier == Tier::Normal
                    && now - actor.last_signal >= policy.actor_ttl_s
                {
                    TickOutcome::Remove
                } else {
                    TickOutcome::None
                }
            };
            match outcome {
                TickOutcome::Remove => {
                    self.actors.remove(&key);
                }
                TickOutcome::Event {
                    snapshot,
                    phase,
                    previous,
                    remove_after,
                } => {
                    let risk = snapshot.risk;
                    let event = self.make_event(&snapshot, phase, previous, now, &[], risk);
                    events.push(event);
                    if remove_after {
                        self.actors.remove(&key);
                    }
                }
                TickOutcome::None => {}
            }
        }
        events
    }

    fn status(&self, now: f64) -> Value {
        let mut watch = 0usize;
        let mut contain = 0usize;
        let mut lockdown = 0usize;
        let mut rows: Vec<(f64, String, Value)> = Vec::new();
        for key in &self.actors.order {
            let Some(actor) = self.actors.map.get(key) else {
                continue;
            };
            let risk = self.decay(actor, now);
            let tier = self.policy.tier_for(risk);
            let distinct = self.distinct_count(actor, now);
            match tier {
                Tier::Watch => watch += 1,
                Tier::Contain => contain += 1,
                Tier::Lockdown => lockdown += 1,
                Tier::Normal => {}
            }
            let signal_start = actor.signals.len().saturating_sub(3);
            let signals: Vec<Value> = actor
                .signals
                .iter()
                .skip(signal_start)
                .map(Signal::to_json)
                .collect();
            let techniques: Vec<String> = actor.techniques.iter().take(12).cloned().collect();
            let rounded_risk = round_n(risk, 1);
            let row = json!({
                "actor": actor.key,
                "label": actor.display(),
                "pid": actor.pid,
                "name": actor.name,
                "exe": actor.exe,
                "create_time": actor.create_time,
                "risk": rounded_risk,
                "tier": tier.as_str(),
                "distinct_signals": distinct,
                "techniques": techniques,
                "last_signal": round_n(actor.last_signal, 3),
                "signals": signals,
            });
            rows.push((rounded_risk, actor.key.clone(), row));
        }
        rows.sort_by(|left, right| {
            right
                .0
                .partial_cmp(&left.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| left.1.cmp(&right.1))
        });
        let active = rows.iter().filter(|item| {
            item.2
                .get("tier")
                .and_then(Value::as_str)
                .map(|tier| tier != "normal")
                .unwrap_or(false)
        }).count();
        let tracked = rows.len();
        let actor_rows: Vec<Value> = rows.into_iter().take(ACTOR_LIST_LIMIT).map(|item| item.2).collect();
        let recent_start = self.recent.len().saturating_sub(RECENT_LIST_LIMIT);
        let recent: Vec<Value> = self.recent.iter().skip(recent_start).cloned().collect();
        json!({
            "tracked": tracked,
            "active": active,
            "levels": {
                "watch": watch,
                "contain": contain,
                "lockdown": lockdown,
            },
            "thresholds": self.policy.to_json(),
            "observed": self.observed,
            "transitions": self.transitions,
            "suppressed": self.suppressed,
            "actors": actor_rows,
            "recent": recent,
        })
    }

    fn reset(&mut self) {
        self.actors.clear();
        self.recent.clear();
        self.transitions = 0;
        self.suppressed = 0;
        self.observed = 0;
    }
}

struct Registry {
    engines: HashMap<u64, Arc<Mutex<AdaptiveEngine>>>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            engines: HashMap::new(),
        })
    })
}

fn handle_from_req(req: &Value) -> Result<u64, String> {
    req.get("handle")
        .and_then(Value::as_u64)
        .filter(|handle| *handle > 0)
        .ok_or_else(|| "缺少有效的自适应熔断引擎句柄".to_string())
}

fn now_from_req(req: &Value) -> Result<f64, String> {
    let parsed = match req.get("now") {
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
        _ => None,
    };
    parsed
        .filter(|value| value.is_finite())
        .ok_or_else(|| "缺少有效的 now 时间戳".to_string())
}

fn engine_by_handle(handle: u64) -> Result<Arc<Mutex<AdaptiveEngine>>, String> {
    let guard = lock(registry())?;
    guard
        .engines
        .get(&handle)
        .cloned()
        .ok_or_else(|| format!("自适应熔断引擎句柄无效或已销毁：{handle}"))
}

pub fn info_json() -> Value {
    let active = registry()
        .lock()
        .ok()
        .map(|guard| guard.engines.len())
        .unwrap_or(0);
    json!({
        "engine": "rust",
        "schema": 1,
        "ops": [
            "adaptive.info", "adaptive.create", "adaptive.observe", "adaptive.tick",
            "adaptive.status", "adaptive.reset", "adaptive.set_policy", "adaptive.destroy",
        ],
        "max_handles": MAX_HANDLES,
        "max_actors": MAX_ACTORS,
        "max_signals_per_actor": MAX_SIGNALS_PER_ACTOR,
        "max_recent_transitions": MAX_RECENT_TRANSITIONS,
        "active_handles": active,
    })
}

fn create(req: &Value) -> Result<Value, String> {
    let policy = Policy::from_req(req)?;
    let engine = AdaptiveEngine::new(policy.clone());
    let mut guard = lock(registry())?;
    if guard.engines.len() >= MAX_HANDLES {
        return Err(format!("自适应熔断引擎句柄数量超过上限 {MAX_HANDLES}"));
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    guard.engines.insert(handle, Arc::new(Mutex::new(engine)));
    Ok(json!({
        "handle": handle,
        "backend": "rust",
        "thresholds": policy.to_json(),
        "counters": {"observed": 0, "transitions": 0, "suppressed": 0},
    }))
}

fn dispatch_adaptive(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "adaptive.create" => create(req),
        "adaptive.observe" => {
            let handle = handle_from_req(req)?;
            let now = now_from_req(req)?;
            let signal = req.get("signal").cloned().unwrap_or_else(|| json!({}));
            if !signal.is_object() {
                return Err("signal 必须为 JSON 对象".to_string());
            }
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            let event = state.observe_signal(&signal, now);
            Ok(json!({
                "event": event.unwrap_or(Value::Null),
                "counters": state.counters_json(),
            }))
        }
        "adaptive.tick" => {
            let handle = handle_from_req(req)?;
            let now = now_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            let events = state.tick(now);
            Ok(json!({
                "events": events,
                "counters": state.counters_json(),
            }))
        }
        "adaptive.status" => {
            let handle = handle_from_req(req)?;
            let now = now_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let state = lock(&engine)?;
            Ok(state.status(now))
        }
        "adaptive.reset" => {
            let handle = handle_from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            state.reset();
            Ok(json!({
                "ok": true,
                "counters": state.counters_json(),
            }))
        }
        "adaptive.set_policy" => {
            let handle = handle_from_req(req)?;
            let policy = Policy::from_req(req)?;
            let engine = engine_by_handle(handle)?;
            let mut state = lock(&engine)?;
            state.policy = policy.clone();
            Ok(json!({
                "ok": true,
                "thresholds": policy.to_json(),
                "counters": state.counters_json(),
            }))
        }
        "adaptive.destroy" => {
            let handle = handle_from_req(req)?;
            let mut guard = lock(registry())?;
            let removed = guard.engines.remove(&handle).is_some();
            if !removed {
                return Err(format!("自适应熔断引擎句柄无效或已销毁：{handle}"));
            }
            Ok(json!({"ok": true, "handle": handle, "destroyed": true}))
        }
        other => Err(format!("未知操作：{other}")),
    }
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    dispatch_adaptive(op, req)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            threshold: 80.0,
            half_life_s: 180.0,
            recovery_quiet_s: 60.0,
            cooldown_s: 300.0,
            repeat_window_s: 60.0,
            signal_retention_s: 300.0,
            actor_ttl_s: 1800.0,
        }
    }

    fn signal(rule: &str, verdict: &str, action: &str, score: f64) -> Value {
        json!({
            "channel": "file",
            "action": action,
            "path": r"C:\Temp\a.exe",
            "verdict": verdict,
            "score": score,
            "pid": 1234,
            "exe": r"C:\Temp\a.exe",
            "name": "a.exe",
            "rule": rule,
            "technique": "T1059",
            "detail": "测试事件",
        })
    }

    #[test]
    fn escalation_decay_and_release_match_contract() {
        let mut engine = AdaptiveEngine::new(policy());
        let opened = engine.observe_signal(&signal("r1", "critical", "detected", 1.0), 1000.0).unwrap();
        assert_eq!(opened["phase"], "opened");
        assert_eq!(opened["tier"], "contain");
        let escalated = engine.observe_signal(&signal("r2", "critical", "blocked", 1.0), 1001.0).unwrap();
        assert_eq!(escalated["phase"], "escalated");
        assert_eq!(escalated["tier"], "lockdown");
        assert_eq!(engine.transitions, 2);
        let status = engine.status(1001.0);
        assert_eq!(status["tracked"], 1);
        assert_eq!(status["levels"]["lockdown"], 1);
        let ticked = engine.tick(1200.0);
        assert_eq!(ticked.len(), 1);
        assert_eq!(ticked[0]["phase"], "deescalated");
        assert_eq!(ticked[0]["tier"], "watch");
        let released = engine.tick(1500.0);
        assert_eq!(released.len(), 1);
        assert_eq!(released[0]["phase"], "released");
        assert_eq!(released[0]["tier"], "normal");
        engine.reset();
        assert_eq!(engine.status(1500.0)["tracked"], 0);
    }

    #[test]
    fn ignored_and_repeat_suppression_work() {
        let mut engine = AdaptiveEngine::new(policy());
        assert!(engine.observe_signal(&json!({"action": "allowed", "verdict": "critical"}), 1.0).is_none());
        assert!(engine.observe_signal(&json!({"action": "detected", "verdict": "low", "score": 0.2}), 2.0).is_none());
        assert_eq!(engine.observed, 0);
        let first = engine.observe_signal(&signal("r1", "high", "detected", 0.8), 10.0);
        let first = first.expect("首次高风险行为应触发 watch");
        assert_eq!(first["phase"], "opened");
        assert_eq!(first["tier"], "watch");
        let second = engine.observe_signal(&signal("r1", "high", "detected", 0.8), 20.0);
        assert!(second.is_none());
        assert_eq!(engine.observed, 2);
        assert_eq!(engine.suppressed, 1);
        let third = engine.observe_signal(&signal("r2", "critical", "blocked", 1.0), 30.0);
        assert!(third.is_some());
    }

    #[test]
    fn actor_keys_and_status_shape_work() {
        assert_eq!(actor_key_for(&json!({"pid": 100, "exe": r"C:\Temp\Tool.EXE"})), "pid:100:tool.exe");
        assert_eq!(actor_key_for(&json!({"pid": 100, "create_time": "C1", "exe": "x"})), "pid:100:C1");
        assert_eq!(actor_key_for(&json!({"pid": 1, "exe": r"C:/Temp/../Temp/Tool.EXE"})), r"path:c:\temp\tool.exe");
        assert_eq!(actor_key_for(&json!({"pid": 0})), "host");
        let mut engine = AdaptiveEngine::new(policy());
        let _ = engine.observe_signal(&signal("r1", "high", "detected", 0.8), 10.0);
        let status = engine.status(10.0);
        assert_eq!(status["tracked"], 1);
        assert_eq!(status["actors"][0]["actor"], "pid:1234:a.exe");
        assert_eq!(status["thresholds"]["watch_threshold"], 36.0);
    }

    #[test]
    fn bounded_state_and_exact_timestamp_work() {
        let mut engine = AdaptiveEngine::new(policy());
        let stamp = 1000.046372764573_f64;
        let event = engine
            .observe_signal(&signal("r1", "high", "detected", 0.8), stamp)
            .unwrap();
        assert_eq!(event["ts"].as_f64().unwrap().to_bits(), stamp.to_bits());
        for index in 0..(MAX_ACTORS + 4) {
            let mut item = signal("r1", "high", "detected", 0.8);
            item["pid"] = json!(10000 + index);
            item["exe"] = json!(format!(r"C:\Temp\p{index}.exe"));
            let _ = engine.observe_signal(&item, stamp);
        }
        assert_eq!(engine.actors.len(), MAX_ACTORS);
        assert_eq!(engine.recent.len(), MAX_RECENT_TRANSITIONS);
        let status = engine.status(stamp);
        assert_eq!(status["tracked"], MAX_ACTORS);
        assert_eq!(status["actors"].as_array().unwrap().len(), ACTOR_LIST_LIMIT);
        // A single actor keeps only the newest 32 signals.
        let mut one = AdaptiveEngine::new(policy());
        for index in 0..45 {
            let _ = one.observe_signal(
                &signal(&format!("r{index}"), "medium", "detected", 0.6),
                stamp + index as f64,
            );
        }
        let actor = one.status(stamp + 45.0)["actors"][0].clone();
        assert!(actor["signals"].as_array().unwrap().len() <= 3);
        assert_eq!(one.actors.map.values().next().unwrap().signals.len(), MAX_SIGNALS_PER_ACTOR);
    }
}
