//! Stateful bounded behavior causal graph for the R3 active-defense guard.
//!
//! Every Guard result is ingested into this graph to answer "why was this
//! object acted on?" (`explain`) and to provide cross-domain evidence for UI
//! and adaptive decisions.  Keeping nodes/edges/ordering in Python on every
//! event was measurable overhead; the engine now lives in Rust behind opaque
//! handles with the exact same bounded/TTL/LRU semantics.  Python keeps its
//! original implementation as fallback when the Rust core is unavailable.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Arc, Mutex, OnceLock};

use serde::Serialize;
use serde_json::{Value, json};

pub const MAX_NODES: usize = 2048;
pub const MAX_EDGES: usize = 4096;
pub const TTL_S: f64 = 1800.0;
pub const MAX_HANDLES: usize = 128;

fn default_max_nodes() -> usize {
    MAX_NODES
}
fn default_max_edges() -> usize {
    MAX_EDGES
}
fn default_ttl_s() -> f64 {
    TTL_S
}

struct OrderedMap<K: Eq + Hash + Clone, V> {
    order: Vec<K>,
    map: HashMap<K, V>,
}

impl<K: Eq + Hash + Clone, V> OrderedMap<K, V> {
    fn new() -> Self {
        Self {
            order: Vec::new(),
            map: HashMap::new(),
        }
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

    fn insert(&mut self, key: K, value: V) {
        if !self.map.contains_key(&key) {
            self.order.push(key.clone());
        }
        self.map.insert(key, value);
    }

    fn touch(&mut self, key: &K) {
        if let Some(position) = self.order.iter().position(|item| item == key) {
            let item = self.order.remove(position);
            self.order.push(item);
        }
    }

    fn pop_front(&mut self) -> Option<(K, V)> {
        if self.order.is_empty() {
            return None;
        }
        let key = self.order.remove(0);
        self.map.remove(&key).map(|value| (key, value))
    }

    fn clear(&mut self) {
        self.order.clear();
        self.map.clear();
    }

    fn values(&self) -> impl Iterator<Item = &V> {
        self.order.iter().filter_map(|key| self.map.get(key))
    }

    // A clean retain implementation for maps that need to drop edges/nodes.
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
}

#[derive(Clone, Serialize)]
struct Node {
    id: String,
    kind: String,
    label: String,
    first: f64,
    last: f64,
    count: u64,
    rules: Vec<String>,
    risk: f64,
}

#[derive(Clone, Serialize)]
struct Edge {
    src: String,
    dst: String,
    relation: String,
    kind: String,
    action: String,
    rule: String,
    verdict: String,
    severity: String,
    detail: String,
    first: f64,
    last: f64,
    count: u64,
}

struct BehaviorGraph {
    max_nodes: usize,
    max_edges: usize,
    ttl_s: f64,
    nodes: OrderedMap<String, Node>,
    edges: OrderedMap<(String, String, String), Edge>,
    events: u64,
    edges_added: u64,
    nodes_added: u64,
    pruned: u64,
    last_prune: f64,
}

fn clip(text: &str, limit: usize) -> String {
    text.trim().chars().take(limit).collect()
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

fn value_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => String::new(),
        Value::Number(number) => {
            if number.as_f64() == Some(0.0) {
                String::new()
            } else {
                number.to_string()
            }
        }
        Value::Array(items) if items.is_empty() => String::new(),
        Value::Object(map) if map.is_empty() => String::new(),
        other => other.to_string(),
    }
}

fn first_truthy_value<'a>(event: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    for key in keys {
        if let Some(value) = event.get(*key) {
            if is_truthy(value) {
                return Some(value);
            }
        }
    }
    None
}

fn first_truthy_text(event: &Value, keys: &[&str]) -> String {
    first_truthy_value(event, keys)
        .map(value_text)
        .unwrap_or_default()
}

fn clip_value(value: Option<&Value>, limit: usize) -> String {
    value.map(value_text).map(|text| clip(&text, limit)).unwrap_or_default()
}

fn norm_path(value: Option<&Value>) -> String {
    clip_value(value, 400).replace('/', "\\")
}

fn pid_as_i64(value: Option<&Value>) -> i64 {
    let Some(value) = value else {
        return 0;
    };
    if !is_truthy(value) {
        return 0;
    }
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|n| n as i64))
            .unwrap_or(0),
        Value::String(text) => text.trim().parse::<i64>().unwrap_or(0),
        Value::Bool(_) => 1,
        _ => 0,
    }
}

fn proc_id(event: &Value) -> String {
    let pid = pid_as_i64(event.get("pid"));
    if pid > 0 {
        let name = clip(&first_truthy_text(event, &["name", "calling_process"]), 80).to_lowercase();
        let create_time = clip_value(event.get("create_time"), 32);
        return format!("proc:{pid}:{name}:{create_time}");
    }
    "proc:host".to_string()
}

fn target_id(event: &Value) -> (String, String) {
    let kind = event
        .get("kind")
        .and_then(|value| {
            if is_truthy(value) {
                Some(value_text(value).to_lowercase())
            } else {
                Some(String::new())
            }
        })
        .unwrap_or_default();
    let action = event
        .get("action")
        .map(|value| {
            if is_truthy(value) {
                value_text(value).to_lowercase()
            } else {
                String::new()
            }
        })
        .unwrap_or_default();
    let path = norm_path(event.get("path"));
    let name = clip(&first_truthy_text(event, &["name", "calling_process"]), 120).to_lowercase();
    let lower_path = path.to_lowercase();
    if kind == "registry"
        || lower_path.contains("\\registry\\")
        || lower_path.starts_with("hkey_")
        || lower_path.starts_with("hk")
    {
        return (format!("reg:{lower_path}"), "registry".to_string());
    }
    if kind == "service" || action.starts_with("service") {
        let label = if path.is_empty() { name.clone() } else { path.clone() };
        return (format!("svc:{}", clip(&label, 160).to_lowercase()), "service".to_string());
    }
    if kind == "task" || action.starts_with("task") {
        let label = if path.is_empty() { name.clone() } else { path.clone() };
        return (format!("task:{}", clip(&label, 160).to_lowercase()), "task".to_string());
    }
    if kind == "network"
        || kind == "wfp"
        || action.starts_with("net_")
        || action.starts_with("wfp_")
        || action.starts_with("connection")
    {
        let mut endpoint = first_truthy_text(event, &["remote", "endpoint"]);
        if endpoint.is_empty() {
            endpoint = if !path.is_empty() { path.clone() } else { name.clone() };
        }
        return (
            format!("net:{}", clip(&endpoint, 160).to_lowercase()),
            "network".to_string(),
        );
    }
    if kind == "driver" || lower_path.ends_with(".sys") {
        return (format!("driver:{lower_path}"), "driver".to_string());
    }
    if kind == "process" && action == "process_create" {
        let label = if lower_path.is_empty() { name.clone() } else { lower_path.clone() };
        return (format!("file:{label}"), "image".to_string());
    }
    if kind == "memory" {
        let pid = clip(&value_text(event.get("pid").unwrap_or(&Value::Null)), 32);
        let addr = clip_value(event.get("memory_address"), 32);
        return (format!("mem:{pid}:{addr}"), "memory".to_string());
    }
    if !path.is_empty() {
        return (format!("file:{lower_path}"), "file".to_string());
    }
    let kind_label = if kind.is_empty() { "object".to_string() } else { kind.clone() };
    (
        format!("obj:{kind}:{action}:{}", clip(&name, 120).to_lowercase()),
        kind_label,
    )
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn cmp_desc_f64(a: f64, b: f64) -> Ordering {
    b.partial_cmp(&a).unwrap_or(Ordering::Equal)
}

impl BehaviorGraph {
    fn new(max_nodes: usize, max_edges: usize, ttl_s: f64) -> Self {
        Self {
            max_nodes: max_nodes.max(64),
            max_edges: max_edges.max(128),
            ttl_s: ttl_s.max(60.0),
            nodes: OrderedMap::new(),
            edges: OrderedMap::new(),
            events: 0,
            edges_added: 0,
            nodes_added: 0,
            pruned: 0,
            last_prune: 0.0,
        }
    }

    fn touch_node(&mut self, node_id: &str, label: &str, kind: &str, now: f64) {
        let key = node_id.to_string();
        if self.nodes.get(&key).is_some() {
            if let Some(node) = self.nodes.get_mut(&key) {
                node.last = now;
                node.count += 1;
            }
            self.nodes.touch(&key);
            return;
        }
        self.nodes.insert(
            key.clone(),
            Node {
                id: key.clone(),
                kind: kind.to_string(),
                label: if label.is_empty() { key.clone() } else { label.to_string() },
                first: now,
                last: now,
                count: 0,
                rules: Vec::new(),
                risk: 0.0,
            },
        );
        self.nodes_added += 1;
        while self.nodes.len() > self.max_nodes {
            if let Some((old_id, _)) = self.nodes.pop_front() {
                self.edges
                    .retain_entries(|_, edge| edge.src != old_id && edge.dst != old_id);
            } else {
                break;
            }
        }
        if let Some(node) = self.nodes.get_mut(&key) {
            node.count += 1;
        }
    }

    fn ensure_node(&mut self, node_id: &str, label: &str, kind: &str, now: f64) {
        if self.nodes.get(&node_id.to_string()).is_none() {
            self.touch_node(node_id, label, kind, now);
        }
    }

    fn prune_locked(&mut self, now: f64) {
        let cutoff = now - self.ttl_s;
        let mut removed = 0u64;
        self.edges.retain_entries(|_, edge| {
            if edge.last < cutoff {
                removed += 1;
                false
            } else {
                true
            }
        });
        self.pruned += removed;
        let mut live_nodes: HashSet<String> = HashSet::new();
        for edge in self.edges.values() {
            live_nodes.insert(edge.src.clone());
            live_nodes.insert(edge.dst.clone());
        }
        let mut node_removed = 0u64;
        self.nodes.retain_entries(|key, node| {
            if node.last < cutoff && !live_nodes.contains(key) {
                node_removed += 1;
                false
            } else {
                true
            }
        });
        self.pruned += node_removed;
    }

    fn ingest(&mut self, event: &Value, now: f64) -> Value {
        if !event.is_object() {
            return json!({"ok": false, "nodes": 0, "edge": null});
        }
        let actor = proc_id(event);
        let (target, target_kind) = target_id(event);
        let action = {
            let raw = first_truthy_text(event, &["action"]);
            clip(if raw.is_empty() { "observed" } else { &raw }, 48)
        };
        let kind = {
            let raw = first_truthy_text(event, &["kind"]);
            clip(if raw.is_empty() { "event" } else { &raw }, 32)
        };
        let rule = {
            let selected = first_truthy_value(event, &["rule", "correlation", "scenario"])
                .map(value_text)
                .unwrap_or_else(|| action.clone());
            clip(&selected, 80)
        };
        let verdict = {
            let raw = first_truthy_text(event, &["verdict"]);
            clip(if raw.is_empty() { "info" } else { &raw }, 24).to_lowercase()
        };
        let severity = clip(&first_truthy_text(event, &["severity"]), 24);
        let detail = clip(&first_truthy_text(event, &["detail"]), 200);
        let actor_name = clip(&first_truthy_text(event, &["name", "calling_process"]), 100);

        self.events += 1;
        self.ensure_node(&actor, &actor_name, "process", now);
        let target_label_source = first_truthy_text(event, &["path"]);
        if target != actor {
            let target_label = clip(
                if target_label_source.is_empty() { &target } else { &target_label_source },
                200,
            );
            self.ensure_node(&target, &target_label, &target_kind, now);
        }
        let relation = format!("{kind}:{action}");
        let edge_key = (actor.clone(), target.clone(), relation.clone());
        let mut existing = self.edges.get(&edge_key).cloned();
        if let Some(edge) = existing.as_mut() {
            edge.count += 1;
            edge.last = now;
            if !matches!(verdict.as_str(), "info" | "") {
                edge.verdict = verdict.clone();
            }
            if !rule.is_empty() {
                edge.rule = rule.clone();
            }
            if !detail.is_empty() {
                edge.detail = detail.clone();
            }
            if !severity.is_empty() {
                edge.severity = severity.clone();
            }
            let updated = edge.clone();
            self.edges.insert(edge_key.clone(), updated);
            self.edges.touch(&edge_key);
        } else {
            let edge = Edge {
                src: actor.clone(),
                dst: target.clone(),
                relation: relation.clone(),
                kind: kind.clone(),
                action: action.clone(),
                rule: rule.clone(),
                verdict: verdict.clone(),
                severity: severity.clone(),
                detail: detail.clone(),
                first: now,
                last: now,
                count: 1,
            };
            existing = Some(edge.clone());
            self.edges.insert(edge_key, edge);
            self.edges_added += 1;
            while self.edges.len() > self.max_edges {
                if self.edges.pop_front().is_none() {
                    break;
                }
            }
        }
        let risk: f64 = match verdict.as_str() {
            "malicious" => 1.0,
            "suspicious" => 0.65,
            "error" => 0.5,
            "info" | "clean" => 0.0,
            _ => 0.2,
        };
        let risk = if severity == "critical" || severity == "high" {
            risk.max(0.8)
        } else {
            risk
        };
        if risk > 0.0 {
            for node_id in [&actor, &target] {
                if let Some(node) = self.nodes.get_mut(node_id) {
                    node.risk = round3(node.risk.max(risk));
                    if !rule.is_empty() && !node.rules.iter().any(|item| item == &rule) {
                        node.rules.insert(0, rule.clone());
                        node.rules.truncate(8);
                    }
                }
            }
        }
        if now - self.last_prune > 120.0 {
            self.last_prune = now;
            self.prune_locked(now);
        }
        json!({
            "ok": true,
            "actor": actor,
            "target": target,
            "relation": relation,
            "edge": existing,
        })
    }

    fn explain(&self, query: &str, depth: i64, limit: i64) -> Value {
        let needle = clip(query, 300).to_lowercase();
        if needle.is_empty() {
            return json!({"nodes": [], "edges": [], "summary": "查询为空"});
        }
        let seeds: Vec<String> = self
            .nodes
            .values()
            .filter(|node| {
                node.id.to_lowercase().contains(&needle)
                    || node.label.to_lowercase().contains(&needle)
            })
            .map(|node| node.id.clone())
            .collect();
        if seeds.is_empty() {
            return json!({
                "nodes": [],
                "edges": [],
                "summary": format!("未找到与 {needle} 相关的行为节点"),
            });
        }
        let seed_head: Vec<String> = seeds.iter().take(8).cloned().collect();
        let mut seen: HashSet<String> = seed_head.iter().cloned().collect();
        let mut frontier: HashSet<String> = seen.clone();
        let mut collected: Vec<Edge> = Vec::new();
        let depth_value = if depth == 0 { 2 } else { depth };
        let hops = depth_value.clamp(1, 4) as usize;
        for _ in 0..hops {
            let mut next_frontier: HashSet<String> = HashSet::new();
            for edge in self.edges.values() {
                if frontier.contains(&edge.src) || frontier.contains(&edge.dst) {
                    collected.push(edge.clone());
                    next_frontier.insert(edge.src.clone());
                    next_frontier.insert(edge.dst.clone());
                }
            }
            frontier = next_frontier
                .iter()
                .filter(|item| !seen.contains(*item))
                .cloned()
                .collect();
            seen.extend(next_frontier);
            if frontier.is_empty() {
                break;
            }
        }
        let mut unique_order: Vec<(String, String, String)> = Vec::new();
        let mut unique_map: HashMap<(String, String, String), Edge> = HashMap::new();
        for edge in collected {
            let key = (edge.src.clone(), edge.dst.clone(), edge.relation.clone());
            if !unique_map.contains_key(&key) {
                unique_order.push(key.clone());
            }
            unique_map.insert(key, edge);
        }
        let mut edges: Vec<Edge> = unique_order
            .into_iter()
            .filter_map(|key| unique_map.remove(&key))
            .collect();
        edges.sort_by(|a, b| cmp_desc_f64(a.last, b.last));
        let limit_value = limit.max(1) as usize;
        edges.truncate(limit_value);
        let mut node_ids: HashSet<String> = seed_head.iter().cloned().collect();
        for edge in &edges {
            node_ids.insert(edge.src.clone());
            node_ids.insert(edge.dst.clone());
        }
        let nodes: Vec<Node> = self
            .nodes
            .values()
            .filter(|node| node_ids.contains(&node.id))
            .cloned()
            .collect();
        let chains: Vec<Value> = edges
            .iter()
            .take(12)
            .map(|edge| {
                json!({
                    "from": edge.src,
                    "to": edge.dst,
                    "relation": edge.relation,
                    "rule": edge.rule,
                    "verdict": edge.verdict,
                    "count": edge.count,
                })
            })
            .collect();
        json!({
            "nodes": nodes,
            "edges": edges,
            "chains": chains,
            "summary": format!("找到 {} 个节点、{} 条证据边", nodes.len(), edges.len()),
        })
    }

    fn status(&self, limit: i64) -> Value {
        let take = limit.max(0) as usize;
        let mut nodes: Vec<Node> = self.nodes.values().cloned().collect();
        nodes.sort_by(|a, b| {
            cmp_desc_f64(a.risk, b.risk).then_with(|| cmp_desc_f64(a.last, b.last))
        });
        let mut edges: Vec<Edge> = self.edges.values().cloned().collect();
        edges.sort_by(|a, b| cmp_desc_f64(a.last, b.last));
        let top_nodes: Vec<Value> = nodes
            .iter()
            .take(take)
            .map(|node| {
                json!({
                    "id": node.id,
                    "kind": node.kind,
                    "label": node.label.chars().take(160).collect::<String>(),
                    "count": node.count,
                    "risk": node.risk,
                    "rules": node.rules.iter().take(4).cloned().collect::<Vec<_>>(),
                })
            })
            .collect();
        let recent_edges: Vec<Value> = edges
            .iter()
            .take(take)
            .map(|edge| {
                json!({
                    "src": edge.src,
                    "dst": edge.dst,
                    "relation": edge.relation,
                    "rule": edge.rule,
                    "verdict": edge.verdict,
                    "count": edge.count,
                    "detail": edge.detail.chars().take(120).collect::<String>(),
                })
            })
            .collect();
        json!({
            "nodes": self.nodes.len(),
            "edges": self.edges.len(),
            "events": self.events,
            "nodes_added": self.nodes_added,
            "edges_added": self.edges_added,
            "pruned": self.pruned,
            "top_nodes": top_nodes,
            "recent_edges": recent_edges,
        })
    }

    fn reset(&mut self) {
        self.nodes.clear();
        self.edges.clear();
        self.events = 0;
        self.edges_added = 0;
        self.nodes_added = 0;
        self.pruned = 0;
    }
}

struct GraphRegistry {
    next_handle: u64,
    graphs: HashMap<u64, Arc<Mutex<BehaviorGraph>>>,
}

static REGISTRY: OnceLock<Mutex<GraphRegistry>> = OnceLock::new();

fn registry() -> &'static Mutex<GraphRegistry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(GraphRegistry {
            next_handle: 1,
            graphs: HashMap::new(),
        })
    })
}

fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    mutex
        .lock()
        .map_err(|_| "行为图内部锁已失效".to_string())
}

fn graph_by_handle(handle: u64) -> Result<Arc<Mutex<BehaviorGraph>>, String> {
    let guard = lock(registry())?;
    guard
        .graphs
        .get(&handle)
        .cloned()
        .ok_or_else(|| format!("行为图句柄无效或已销毁：{handle}"))
}

fn handle_from_req(req: &Value) -> Result<u64, String> {
    req.get("handle")
        .and_then(Value::as_u64)
        .ok_or_else(|| "缺少 handle 字段".to_string())
}

pub fn info_json() -> Value {
    let handles = registry()
        .lock()
        .map(|guard| guard.graphs.len())
        .unwrap_or(0);
    json!({
        "schema": 1,
        "engine": "rust",
        "ops": ["behaviorgraph.info", "behaviorgraph.create",
                "behaviorgraph.ingest", "behaviorgraph.explain",
                "behaviorgraph.status", "behaviorgraph.reset",
                "behaviorgraph.destroy"],
        "fallback": "python",
        "default_max_nodes": MAX_NODES,
        "default_max_edges": MAX_EDGES,
        "default_ttl_s": TTL_S,
        "max_handles": MAX_HANDLES,
        "active_handles": handles,
    })
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "behaviorgraph.info" => Ok(info_json()),
        "behaviorgraph.create" => {
            let max_nodes = req
                .get("max_nodes")
                .and_then(Value::as_u64)
                .map(|value| value as usize)
                .unwrap_or_else(default_max_nodes);
            let max_edges = req
                .get("max_edges")
                .and_then(Value::as_u64)
                .map(|value| value as usize)
                .unwrap_or_else(default_max_edges);
            let ttl_s = req
                .get("ttl_s")
                .and_then(Value::as_f64)
                .unwrap_or_else(default_ttl_s);
            let graph = BehaviorGraph::new(max_nodes, max_edges, ttl_s);
            let response = json!({
                "handle": 0,
                "max_nodes": graph.max_nodes,
                "max_edges": graph.max_edges,
                "ttl_s": graph.ttl_s,
            });
            let mut guard = lock(registry())?;
            if guard.graphs.len() >= MAX_HANDLES {
                return Err(format!(
                    "行为图句柄过多（上限 {MAX_HANDLES}），请先销毁不用的句柄"
                ));
            }
            let handle = guard.next_handle;
            guard.next_handle = guard.next_handle.saturating_add(1).max(1);
            guard.graphs.insert(handle, Arc::new(Mutex::new(graph)));
            let mut response = response;
            response["handle"] = json!(handle);
            Ok(response)
        }
        "behaviorgraph.ingest" => {
            let handle = handle_from_req(req)?;
            let graph = graph_by_handle(handle)?;
            let now = req
                .get("now")
                .and_then(Value::as_f64)
                .ok_or_else(|| "缺少有效 now 字段".to_string())?;
            let event = req.get("event").cloned().unwrap_or(Value::Null);
            let mut engine = lock(&graph)?;
            Ok(engine.ingest(&event, now))
        }
        "behaviorgraph.explain" => {
            let handle = handle_from_req(req)?;
            let graph = graph_by_handle(handle)?;
            let query = req
                .get("query")
                .map(value_text)
                .unwrap_or_default();
            let depth = req.get("depth").and_then(Value::as_i64).unwrap_or(2);
            let limit = req.get("limit").and_then(Value::as_i64).unwrap_or(40);
            let engine = lock(&graph)?;
            Ok(engine.explain(&query, depth, limit))
        }
        "behaviorgraph.status" => {
            let handle = handle_from_req(req)?;
            let graph = graph_by_handle(handle)?;
            let limit = req.get("limit").and_then(Value::as_i64).unwrap_or(12);
            let engine = lock(&graph)?;
            Ok(engine.status(limit))
        }
        "behaviorgraph.reset" => {
            let handle = handle_from_req(req)?;
            let graph = graph_by_handle(handle)?;
            let mut engine = lock(&graph)?;
            engine.reset();
            Ok(json!({"ok": true, "handle": handle}))
        }
        "behaviorgraph.destroy" => {
            let handle = handle_from_req(req)?;
            let mut guard = lock(registry())?;
            let removed = guard.graphs.remove(&handle).is_some();
            if !removed {
                return Err(format!("行为图句柄无效或已销毁：{handle}"));
            }
            Ok(json!({"ok": true, "handle": handle, "destroyed": true}))
        }
        other => Err(format!("未知操作：{other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(pid: i64, name: &str) -> Value {
        json!({
            "pid": pid,
            "name": name,
            "exe": r"C:\Temp\evil.exe",
        })
    }

    #[test]
    fn ingest_explain_and_status_match_python_contract() {
        let mut graph = BehaviorGraph::new(MAX_NODES, MAX_EDGES, TTL_S);
        let env = sample_event(1234, "evil.exe");
        let mut first = env.clone();
        first["kind"] = json!("file");
        first["action"] = json!("observed");
        first["path"] = json!(r"C:\Temp\drop.exe");
        first["verdict"] = json!("suspicious");
        first["rule"] = json!("file.drop");
        let result = graph.ingest(&first, 50.0);
        assert_eq!(result["ok"], true);
        assert_eq!(result["actor"].as_str().unwrap(), "proc:1234:evil.exe:");
        assert_eq!(result["target"].as_str().unwrap(), r"file:c:\temp\drop.exe");
        let mut second = env.clone();
        second["kind"] = json!("registry");
        second["action"] = json!("tamper");
        second["path"] = json!(r"HKCU\Software\Run\x");
        second["verdict"] = json!("malicious");
        second["rule"] = json!("reg.run");
        graph.ingest(&second, 51.0);
        let mut third = env.clone();
        third["kind"] = json!("network");
        third["action"] = json!("connection");
        third["path"] = json!("1.2.3.4:443");
        third["verdict"] = json!("suspicious");
        third["rule"] = json!("net.c2");
        graph.ingest(&third, 52.0);
        let explained = graph.explain("evil.exe", 2, 40);
        assert_eq!(explained["edges"].as_array().unwrap().len(), 3);
        let relations: Vec<&str> = explained["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["relation"].as_str().unwrap())
            .collect();
        assert!(relations.contains(&"file:observed"));
        assert!(relations.contains(&"registry:tamper"));
        assert!(relations.contains(&"network:connection"));
        let status = graph.status(12);
        assert_eq!(status["nodes"], 4);
        assert_eq!(status["edges"], 3);
        assert_eq!(status["events"], 3);
    }

    #[test]
    fn duplicate_edge_updates_count_and_risk_rules() {
        let mut graph = BehaviorGraph::new(MAX_NODES, MAX_EDGES, TTL_S);
        let mut event = sample_event(7, "dropper.exe");
        event["kind"] = json!("file");
        event["action"] = json!("blocked");
        event["path"] = json!(r"C:\Temp\a.exe");
        event["verdict"] = json!("malicious");
        event["severity"] = json!("critical");
        event["rule"] = json!("file.drop");
        graph.ingest(&event, 10.0);
        let second = graph.ingest(&event, 11.5);
        assert_eq!(second["edge"]["count"], 2);
        assert_eq!(second["edge"]["last"], 11.5);
        assert_eq!(graph.edges.len(), 1);
        let status = graph.status(12);
        assert_eq!(status["events"], 2);
        assert_eq!(status["edges"], 1);
        assert_eq!(status["top_nodes"][0]["risk"], 1.0);
        let explained = graph.explain("proc:7", 1, 40);
        assert_eq!(explained["edges"].as_array().unwrap().len(), 1);
        assert_eq!(explained["nodes"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn ttl_prune_and_reset_work() {
        let mut graph = BehaviorGraph::new(128, 256, 60.0);
        let mut event = sample_event(1, "a.exe");
        event["kind"] = json!("file");
        event["action"] = json!("observed");
        event["path"] = json!(r"C:\Temp\x.exe");
        event["verdict"] = json!("info");
        graph.ingest(&event, 10.0);
        assert_eq!(graph.nodes.len(), 2);
        let mut other = sample_event(2, "b.exe");
        other["kind"] = json!("file");
        other["action"] = json!("observed");
        other["path"] = json!(r"C:\Temp\y.exe");
        graph.ingest(&other, 200.0);
        assert!(graph.pruned > 0);
        graph.ingest(&other, 500.0);
        assert!(graph.status(12)["nodes"].as_u64().unwrap() >= 2);
        graph.reset();
        let status = graph.status(12);
        assert_eq!(status["events"], 0);
        assert_eq!(status["nodes"], 0);
        assert_eq!(status["edges"], 0);
    }

    #[test]
    fn registry_create_ingest_status_destroy() {
        let created = dispatch("behaviorgraph.create", &json!({"max_nodes": 64, "max_edges": 128}))
            .unwrap();
        let handle = created["handle"].as_u64().unwrap();
        let mut event = sample_event(9, "x.exe");
        event["kind"] = json!("memory");
        event["action"] = json!("write");
        event["pid"] = json!(9);
        event["memory_address"] = json!("0x1000");
        let ingested = dispatch(
            "behaviorgraph.ingest",
            &json!({"handle": handle, "event": event, "now": 5.0}),
        )
        .unwrap();
        assert_eq!(ingested["target"], "mem:9:0x1000");
        let status = dispatch(
            "behaviorgraph.status",
            &json!({"handle": handle, "limit": 5}),
        )
        .unwrap();
        assert_eq!(status["nodes"], 2);
        let destroyed = dispatch("behaviorgraph.destroy", &json!({"handle": handle})).unwrap();
        assert_eq!(destroyed["destroyed"], true);
        assert!(dispatch("behaviorgraph.status", &json!({"handle": handle})).is_err());
    }
}
