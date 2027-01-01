//! Rust implementation of the read-only active connection / staging-path audit.

use std::collections::HashMap;

use serde_json::{Value, json};

use super::common::{casefold, clean_field, clean_value, py_int};

const MAX_CONNECTIONS: usize = 100;
const MAX_PROCESSES: usize = 30;
const MAX_FINDINGS: usize = 100;

fn first_nonempty_alias(raw: &Value, keys: &[&str], limit: usize) -> String {
    for key in keys {
        let text = clean_field(raw, key, limit);
        if !text.is_empty() {
            return text;
        }
    }
    String::new()
}

fn ipv4_scope(ip: u32) -> &'static str {
    let o1 = (ip >> 24) & 0xff;
    let o2 = (ip >> 16) & 0xff;
    if o1 == 127 {
        return "loopback";
    }
    if ip == 0 || (224..=239).contains(&o1) {
        return "unknown";
    }
    let private = o1 == 10
        || (o1 == 172 && (16..=31).contains(&o2))
        || (o1 == 192 && o2 == 168)
        || (o1 == 169 && o2 == 254)
        || (o1 == 192 && o2 == 0 && (ip >> 8) & 0xff <= 2)
        || (o1 == 198 && (o2 == 18 || o2 == 19))
        || (o1 == 198 && o2 == 51 && ((ip >> 8) & 0xff) == 100)
        || (o1 == 203 && o2 == 0 && ((ip >> 8) & 0xff) == 113)
        || o1 >= 240;
    if private { "private" } else { "public" }
}

fn ipv6_scope(text: &str) -> &'static str {
    let Ok(addr) = text.parse::<std::net::Ipv6Addr>() else {
        return "unknown";
    };
    if let Some(v4) = addr.to_ipv4_mapped() {
        return ipv4_scope(u32::from(v4));
    }
    let segments = addr.segments();
    if addr.is_loopback() {
        return "loopback";
    }
    if addr.is_unspecified() || segments[0] == 0xff00 || (segments[0] & 0xff00) == 0xff00 {
        return "unknown";
    }
    let first = segments[0];
    if (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 || (segments[0] == 0x2001 && segments[1] == 0x0db8) {
        return "private";
    }
    "public"
}

fn addr_scope(address: &str) -> &'static str {
    let mut text = address.trim().to_lowercase();
    if text.starts_with('[') && text.ends_with(']') && text.len() >= 2 {
        text = text[1..text.len() - 1].to_string();
    }
    if let Some(rest) = text.strip_prefix("::ffff:") {
        text = rest.to_string();
    }
    if text.is_empty() || text == "*" || text == "0.0.0.0" || text == "::" {
        return "unknown";
    }
    if let Ok(v4) = text.parse::<std::net::Ipv4Addr>() {
        return ipv4_scope(u32::from(v4));
    }
    if text.contains(':') {
        return ipv6_scope(&text);
    }
    "unknown"
}

fn norm_path(path: &str, env: &HashMap<String, String>) -> String {
    let mut text = path.trim().trim_matches('"').to_string();
    if text.is_empty() {
        return String::new();
    }
    // Expand %VAR% using the supplied environment snapshot (mirrors expandvars for common variables).
    if text.contains('%') {
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(end) = after.find('%') {
                let name = after[..end].to_uppercase();
                if let Some(val) = env.get(&name) {
                    out.push_str(val);
                    rest = &after[end + 1..];
                    continue;
                }
            }
            out.push('%');
            rest = after;
        }
        out.push_str(rest);
        text = out;
    }
    let replaced = text.replace('/', "\\");
    if replaced.starts_with("\\\\") {
        // UNC: keep leading \\ and normalize case like ntpath.normcase(normpath(...)).
        let parts: Vec<&str> = replaced[2..].split('\\').filter(|p| !p.is_empty() && *p != ".").collect();
        return format!("\\\\{}", parts.join("\\")).to_lowercase();
    }
    let mut body = replaced.as_str();
    let drive_prefix = if body.len() >= 2 && body.as_bytes()[1] == b':' && body.as_bytes()[0].is_ascii_alphabetic() {
        let p = body[..2].to_string();
        body = &body[2..];
        Some(p)
    } else {
        None
    };
    let absolute = body.starts_with('\\') || drive_prefix.is_some();
    let mut parts: Vec<&str> = Vec::new();
    for part in body.split('\\') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if !parts.is_empty() && *parts.last().unwrap() != ".." {
                parts.pop();
            } else if !absolute {
                parts.push("..");
            }
            continue;
        }
        parts.push(part);
    }
    let joined = parts.join("\\");
    let result = if let Some(drive) = drive_prefix {
        if absolute {
            format!("{}\\{}", drive, joined)
        } else {
            format!("{}{}", drive, joined)
        }
    } else if body.starts_with('\\') {
        format!("\\{}", joined)
    } else {
        joined
    };
    result.to_lowercase()
}

fn dirname_windows(path: &str) -> String {
    let norm = path.replace('/', "\\");
    match norm.rfind('\\') {
        Some(pos) if pos == 0 => "\\".to_string(),
        Some(pos) if pos >= 2 && norm.as_bytes()[pos - 1] == b':' => norm[..pos + 1].to_string(),
        Some(pos) => norm[..pos].to_string(),
        None => String::new(),
    }
}

fn join_windows(base: &str, child: &str) -> String {
    if base.is_empty() {
        return child.to_string();
    }
    format!("{}\\{}", base.trim_end_matches(['\\', '/']), child)
}

fn staging_roots(env: &HashMap<String, String>) -> Vec<String> {
    let get = |k: &str| env.get(k).map(|s| s.as_str()).unwrap_or("");
    let user_profile = norm_path(get("USERPROFILE"), env);
    let mut local_appdata = norm_path(get("LOCALAPPDATA"), env);
    if local_appdata.is_empty() && !user_profile.is_empty() {
        local_appdata = norm_path(&join_windows(&join_windows(&user_profile, "AppData"), "Local"), env);
    }
    let system_root_raw = {
        let sr = get("SYSTEMROOT");
        if sr.is_empty() { "C:\\Windows" } else { sr }
    };
    let system_root = norm_path(system_root_raw, env);
    let mut public_root = norm_path(get("PUBLIC"), env);
    if public_root.is_empty() && !user_profile.is_empty() {
        let parent = dirname_windows(&user_profile);
        public_root = norm_path(&join_windows(&parent, "Public"), env);
    }
    let candidates = [
        get("TEMP").to_string(),
        get("TMP").to_string(),
        if !local_appdata.is_empty() { join_windows(&local_appdata, "Temp") } else { String::new() },
        if !system_root.is_empty() { join_windows(&system_root, "Temp") } else { String::new() },
        if !user_profile.is_empty() { join_windows(&user_profile, "Downloads") } else { String::new() },
        public_root,
    ];
    let mut roots: Vec<String> = Vec::new();
    for raw in candidates {
        let norm = norm_path(&raw, env);
        if !norm.is_empty() && !roots.contains(&norm) {
            roots.push(norm);
        }
    }
    roots
}

fn is_staging_path(path: &str, roots: &[String], env: &HashMap<String, String>) -> bool {
    let norm = norm_path(path, env);
    if norm.is_empty() {
        return false;
    }
    for root in roots {
        let trimmed = root.trim_end_matches(['\\', '/']);
        if norm == *root || norm.starts_with(&format!("{trimmed}\\")) {
            return true;
        }
    }
    false
}

fn process_basename(path: &str) -> String {
    let replaced = path.replace('/', "\\");
    replaced.rsplit('\\').next().unwrap_or("").to_string()
}

fn process_name(path: &str, pid: i64) -> String {
    if !path.is_empty() {
        return process_basename(path);
    }
    if pid == 4 {
        return "System".into();
    }
    if pid == 0 {
        return "System Idle Process".into();
    }
    String::new()
}

struct Group {
    pid: i64,
    process_name: String,
    executable_path: String,
    path_available: bool,
    connections: i64,
    public_count: i64,
    private_count: i64,
    unknown_count: i64,
    remote_samples: Vec<String>,
    staging: bool,
}

pub fn connection_audit(snapshot: &Value) -> Value {
    let Some(snap) = snapshot.as_object() else {
        return json!({
            "ok": false, "error": "活动网络连接体检快照格式无效", "status": "ok",
            "connections": [], "connection_count": 0, "total_established_count": 0,
            "invalid_row_count": 0, "loopback_count": 0, "public_count": 0,
            "private_count": 0, "unknown_count": 0, "process_count": 0,
            "processes": [], "findings": [], "high_count": 0, "medium_count": 0,
            "low_count": 0, "info_count": 0, "finding_count": 0, "truncated": false, "note": ""
        });
    };
    let env: HashMap<String, String> = match snap.get("env") {
        Some(Value::Object(map)) => map.iter().map(|(k, v)| (k.to_uppercase(), clean_value(Some(v), 2000))).collect(),
        _ => HashMap::new(),
    };
    let roots = staging_roots(&env);
    let paths: HashMap<i64, String> = match snap.get("paths") {
        Some(Value::Object(map)) => map.iter().filter_map(|(k, v)| {
            k.parse::<i64>().ok().map(|pid| (pid, clean_value(Some(v), 1000)))
        }).collect(),
        _ => HashMap::new(),
    };
    let raw_rows: Vec<Value> = match snap.get("connections") {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::Object(_)) => vec![snap.get("connections").unwrap().clone()],
        _ => Vec::new(),
    };
    let mut invalid_count = 0i64;
    let mut loopback_count = 0i64;
    let mut seen: Vec<(String, i64, String, i64, i64)> = Vec::new();
    let mut connections: Vec<Value> = Vec::new();
    for row in &raw_rows {
        if !row.is_object() {
            invalid_count += 1;
            continue;
        }
        let proto = {
            let p = first_nonempty_alias(row, &["proto"], 20);
            if p.is_empty() { "tcp".to_string() } else { casefold(&p) }
        };
        if proto != "tcp" && proto != "tcp6" {
            invalid_count += 1;
            continue;
        }
        let local_addr = clean_field(row, "local_address", 400);
        let mut remote_addr = first_nonempty_alias(row, &["remote_address", "remote_host"], 400);
        let local_port = py_int(row.get("local_port")).unwrap_or(0);
        let remote_port = py_int(row.get("remote_port")).unwrap_or(0);
        let pid = py_int(row.get("pid")).unwrap_or(0).max(0);
        if remote_addr.is_empty() || remote_port <= 0 || remote_port > 65535 {
            invalid_count += 1;
            continue;
        }
        if remote_addr.starts_with('[') && remote_addr.ends_with(']') && remote_addr.len() >= 2 {
            remote_addr = remote_addr[1..remote_addr.len() - 1].to_string();
        }
        let key = (casefold(&local_addr), local_port.max(0), casefold(&remote_addr), remote_port, pid);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let scope = addr_scope(&remote_addr);
        if scope == "loopback" {
            loopback_count += 1;
            continue;
        }
        let mut path = clean_field(row, "executable_path", 1000);
        if path.is_empty() && pid > 0 {
            path = paths.get(&pid).cloned().unwrap_or_default().trim().to_string();
        }
        let name = {
            let n = clean_field(row, "process_name", 200);
            if !n.is_empty() { n } else { process_name(&path, pid) }
        };
        let state = {
            let s = clean_field(row, "state", 60);
            if s.is_empty() { "ESTABLISHED".to_string() } else { s }
        };
        connections.push(json!({
            "proto": "tcp",
            "local_address": local_addr, "local_port": local_port.max(0),
            "remote_address": remote_addr, "remote_port": remote_port,
            "remote_scope": scope, "pid": pid, "process_name": name,
            "executable_path": path, "path_available": !path.is_empty(), "state": state
        }));
    }

    let mut groups: Vec<Group> = Vec::new();
    let mut index: HashMap<i64, usize> = HashMap::new();
    for conn in &connections {
        let pid = conn.get("pid").and_then(Value::as_i64).unwrap_or(0);
        let idx = match index.get(&pid) {
            Some(i) => *i,
            None => {
                let path = conn.get("executable_path").and_then(Value::as_str).unwrap_or("").to_string();
                groups.push(Group {
                    pid,
                    process_name: conn.get("process_name").and_then(Value::as_str).unwrap_or("").to_string(),
                    executable_path: path.clone(),
                    path_available: conn.get("path_available").and_then(Value::as_bool).unwrap_or(false),
                    connections: 0, public_count: 0, private_count: 0, unknown_count: 0,
                    remote_samples: Vec::new(), staging: is_staging_path(&path, &roots, &env),
                });
                let i = groups.len() - 1;
                index.insert(pid, i);
                i
            }
        };
        let g = &mut groups[idx];
        g.connections += 1;
        match conn.get("remote_scope").and_then(Value::as_str).unwrap_or("") {
            "public" => g.public_count += 1,
            "private" => g.private_count += 1,
            _ => g.unknown_count += 1,
        }
        if g.remote_samples.len() < 3 {
            let addr = conn.get("remote_address").and_then(Value::as_str).unwrap_or("");
            let port = conn.get("remote_port").and_then(Value::as_i64).unwrap_or(0);
            let sample = format!("{addr}:{port}");
            if !g.remote_samples.contains(&sample) {
                g.remote_samples.push(sample);
            }
        }
    }

    let mut processes: Vec<&Group> = groups.iter().collect();
    processes.sort_by(|a, b| b.connections.cmp(&a.connections).then_with(|| a.pid.cmp(&b.pid)));
    let process_json: Vec<Value> = processes.iter().take(MAX_PROCESSES).map(|g| json!({
        "pid": g.pid, "process_name": g.process_name,
        "executable_path": g.executable_path, "path_available": g.path_available,
        "connections": g.connections, "public_count": g.public_count,
        "private_count": g.private_count, "unknown_count": g.unknown_count,
        "remote_samples": g.remote_samples, "staging": g.staging
    })).collect();

    let mut findings: Vec<Value> = Vec::new();
    for g in &groups {
        if !g.staging || g.executable_path.is_empty() {
            continue;
        }
        let severity = if g.public_count > 0 { "high" } else { "medium" };
        let samples = g.remote_samples.iter().take(3).cloned().collect::<Vec<_>>().join("、");
        let pname = if g.process_name.is_empty() { "未知进程".to_string() } else { g.process_name.clone() };
        let detail = format!(
            "PID {}（{}）位于临时/下载/公共目录：{}；当前已建立外联 {} 条（公网 {}、内网 {}）{}。",
            g.pid, pname, g.executable_path, g.connections, g.public_count, g.private_count,
            if samples.is_empty() { String::new() } else { format!("，远端示例：{samples}") }
        );
        let title_name = if g.process_name.is_empty() { format!("PID {}", g.pid) } else { g.process_name.clone() };
        let title = format!("暂存目录进程存在已建立的外联连接：{title_name}");
        let advice = "请核实该进程来源与用途；如非本人运行，建议保留证据后结束进程并用 DreamAV 扫描相关文件/目录。";
        let mut f = json!({
            "severity": severity, "severity_label": if severity == "high" { "高关注" } else { "需关注" },
            "code": "staging_process_outbound", "title": title, "detail": detail, "advice": advice,
            "pid": g.pid, "process_name": g.process_name, "executable_path": g.executable_path,
            "connection_count": g.connections, "public_count": g.public_count
        });
        if severity != "high" && severity != "medium" {
            f["severity_label"] = json!("");
        }
        findings.push(f);
    }
    findings.sort_by(|a, b| {
        let rank = |v: &Value| match v.get("severity").and_then(Value::as_str).unwrap_or("") {
            "high" => 3, "medium" => 2, "low" => 1, "info" => 0, _ => 0,
        };
        rank(b).cmp(&rank(a)).then_with(|| {
            a.get("pid").and_then(Value::as_i64).cmp(&b.get("pid").and_then(Value::as_i64))
        })
    });
    let count_sev = |sev: &str| findings.iter().filter(|f| f.get("severity").and_then(Value::as_str) == Some(sev)).count();
    let public_count = connections.iter().filter(|c| c.get("remote_scope").and_then(Value::as_str) == Some("public")).count();
    let private_count = connections.iter().filter(|c| c.get("remote_scope").and_then(Value::as_str) == Some("private")).count();
    let unknown_count = connections.iter().filter(|c| c.get("remote_scope").and_then(Value::as_str) == Some("unknown")).count();
    let high = count_sev("high") as i64;
    let medium = count_sev("medium") as i64;
    let low = count_sev("low") as i64;
    let info = count_sev("info") as i64;
    json!({
        "ok": true, "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "connections": connections.iter().take(MAX_CONNECTIONS).cloned().collect::<Vec<_>>(),
        "connection_count": connections.len(),
        "total_established_count": seen.len(),
        "invalid_row_count": invalid_count,
        "loopback_count": loopback_count,
        "public_count": public_count, "private_count": private_count, "unknown_count": unknown_count,
        "process_count": groups.len(),
        "processes": process_json,
        "findings": findings.iter().take(MAX_FINDINGS).cloned().collect::<Vec<_>>(),
        "high_count": high, "medium_count": medium, "low_count": low, "info_count": info,
        "finding_count": findings.len(),
        "truncated": connections.len() > MAX_CONNECTIONS,
        "note": "只读解析 netstat -ano 的已建立 TCP 连接并映射进程路径；不发起连接、不探测远端、不结束进程、不修改防火墙；仅对临时/下载/公共目录进程的外联给出关注提示。",
    })
}
