//! Rust analyzers for the remaining Security Suite read-only tools:
//! PATH environment audit, service/driver audit, listener exposure audit and
//! the new Microsoft Defender health / exclusion audit.
//!
//! Snapshot collection (registry, filesystem existence, netstat, process path)
//! stays in the thin Python collector; every rule decision, severity/score,
//! sorting and summary is produced here. Python keeps a semantically identical
//! fallback path.

use std::collections::HashSet;

use serde_json::{Value, json};

use super::common::{clean_field, clean_value, py_int, py_truthy, warnings_list};

const PATH_MAX_ENTRIES: usize = 400;
const PATH_MAX_FINDINGS: usize = 200;
const SERVICE_SUSPICIOUS_COMMAND_TOKENS: &[&str] = &[
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin", "cmd.exe", "cmd /c", "cmd /k", "http://", "https://",
];
const SERVICE_SUSPICIOUS_ARGUMENT_TOKENS: &[&str] = &[
    "-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden",
    "downloadstring", "frombase64string", "invoke-expression", "iex ",
];

fn trunc(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn str_at<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn vec_of_strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| clean_value(Some(item), 4096))
                .collect()
        })
        .unwrap_or_default()
}

// ============================================================================
// 1. PATH environment audit
// ============================================================================

fn path_add_finding(
    findings: &mut Vec<Value>,
    seen: &mut HashSet<(String, String, String)>,
    severity: &str,
    code: &str,
    layer: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    entry: &str,
    advice: impl Into<String>,
) {
    let entry_key = trunc(entry, 260);
    let key = (code.to_string(), layer.to_string(), entry_key.to_lowercase());
    if !seen.insert(key) {
        return;
    }
    let label = match severity {
        "high" => "高关注",
        "medium" => "需关注",
        "low" => "提示",
        "info" => "信息",
        other => other,
    };
    findings.push(json!({
        "severity": severity,
        "severity_label": label,
        "code": code,
        "layer": layer,
        "entry": entry_key,
        "title": title.into(),
        "detail": detail.into(),
        "advice": advice.into(),
    }));
}

fn path_is_under(norm: &str, root: &str, sep: &str) -> bool {
    if norm.is_empty() || root.is_empty() {
        return false;
    }
    if norm == root {
        return true;
    }
    let prefix = format!("{root}{sep}");
    norm.starts_with(&prefix)
}

pub fn path_env(snapshot: &Value) -> Value {
    let available = snapshot.get("available").map(|v| py_truthy(Some(v))).unwrap_or(true);
    let sep = str_at(snapshot, "path_sep");
    let sep = if sep.is_empty() { "\\" } else { sep };
    let volatile_roots = vec_of_strings(snapshot.get("volatile_roots"));
    let profile_roots = vec_of_strings(snapshot.get("profile_roots"));
    let system32_norm = str_at(snapshot, "system32_norm").to_string();
    let now = snapshot.get("now").cloned().unwrap_or(json!(0.0));

    let mut errors: Vec<String> = vec_of_strings(snapshot.get("errors"));
    let mut entries: Vec<Value> = Vec::new();
    let mut findings: Vec<Value> = Vec::new();
    let mut seen_findings: HashSet<(String, String, String)> = HashSet::new();
    let mut layer_counts: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut total_seen_entries: i64 = 0;
    let mut system32_present = false;

    let layers = snapshot.get("layers").and_then(Value::as_array).cloned().unwrap_or_default();
    for layer_obj in layers {
        let layer = str_at(&layer_obj, "layer");
        let label = str_at(&layer_obj, "label");
        let control_error = str_at(&layer_obj, "control_error");
        if !control_error.is_empty() {
            errors.push(control_error.to_string());
        }
        let mut seen_norm: HashSet<String> = HashSet::new();
        let mut layer_entry_count: i64 = 0;
        let mut empty_seen = false;
        let layer_entries = layer_obj
            .get("entries")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for item in layer_entries {
            total_seen_entries += 1;
            if item.get("empty").map(|v| py_truthy(Some(v))).unwrap_or(false) {
                if !empty_seen {
                    empty_seen = true;
                    let raw = str_at(&item, "raw");
                    path_add_finding(
                        &mut findings,
                        &mut seen_findings,
                        "medium",
                        "empty_path_entry",
                        layer,
                        format!("{label}包含空路径项"),
                        "空路径项（连续分号、开头或结尾分号）可能被部分程序解释为当前目录，存在当前目录搜索顺序劫持风险。",
                        raw,
                        "移除 PATH 中多余的分号，确保每个路径项都是明确的绝对路径。",
                    );
                }
                continue;
            }
            let index = py_int(item.get("index")).unwrap_or(0);
            let raw = str_at(&item, "raw");
            let stripped = str_at(&item, "stripped");
            let quoted = item.get("quoted").map(|v| py_truthy(Some(v))).unwrap_or(false);
            let whitespace = item.get("whitespace").map(|v| py_truthy(Some(v))).unwrap_or(false);
            let expanded = str_at(&item, "expanded");
            let unresolved = vec_of_strings(item.get("unresolved"));
            let is_absolute = item.get("is_absolute").map(|v| py_truthy(Some(v))).unwrap_or(false);
            let norm = str_at(&item, "norm");
            let norm_error = str_at(&item, "norm_error");
            let exists = item.get("exists").map(|v| py_truthy(Some(v))).unwrap_or(true);
            let exists_error = str_at(&item, "exists_error");

            if quoted {
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "low",
                    "quoted_path_entry",
                    layer,
                    format!("{label}路径项带引号或空白：{}", trunc(stripped, 120)),
                    "Windows PATH 的路径项通常不应包含引号；带引号的条目可能导致程序无法定位，或使实际搜索路径与预期不一致。",
                    stripped,
                    "在环境变量编辑器中移除路径两侧的引号与首尾空白。",
                );
            }
            if whitespace {
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "low",
                    "whitespace_path_entry",
                    layer,
                    format!("{label}路径项带首尾空白：{}", trunc(stripped, 120)),
                    "PATH 条目首尾的空白可能使路径解析失败或产生意外路径。",
                    stripped,
                    "移除路径项首尾空白。",
                );
            }
            if !unresolved.is_empty() {
                let names = unresolved.iter().take(5)
                    .map(|name| format!("%{name}%"))
                    .collect::<Vec<_>>()
                    .join("、");
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "low",
                    "unresolved_variable",
                    layer,
                    format!("{label}存在无法展开的环境变量：%{}%", unresolved[0]),
                    format!("路径项 {} 引用了当前环境中不存在的变量：{names}", trunc(stripped, 160)),
                    stripped,
                    "确认环境变量名称拼写，或直接改为明确的绝对路径。",
                );
            }
            if expanded.is_empty() {
                continue;
            }
            if !is_absolute {
                layer_entry_count += 1;
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "medium",
                    "relative_path_entry",
                    layer,
                    format!("{label}包含相对路径：{}", trunc(stripped, 120)),
                    "相对路径（如 .、bin 或缺少盘符的路径）依赖当前工作目录解析，可能被同名程序劫持搜索顺序。",
                    stripped,
                    "改用明确的绝对路径，并移除 . 或相对目录条目。",
                );
                if entries.len() < PATH_MAX_ENTRIES {
                    entries.push(json!({
                        "layer": layer, "index": index, "raw": trunc(raw, 260),
                        "expanded": trunc(expanded, 260), "normalized": trunc(expanded, 260),
                        "exists": false, "is_absolute": false, "duplicate": false,
                        "quoted": quoted,
                    }));
                }
                continue;
            }
            if !norm_error.is_empty() {
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "low",
                    "invalid_path_entry",
                    layer,
                    format!("{label}路径项无效：{}", trunc(stripped, 120)),
                    format!("无法规范化路径：{norm_error}"),
                    stripped,
                    "检查该路径项是否为合法目录。",
                );
                continue;
            }
            let duplicate = !seen_norm.insert(norm.to_string());
            if duplicate {
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "low",
                    "duplicate_path_entry",
                    layer,
                    format!("{label}包含重复路径：{}", trunc(expanded, 120)),
                    "同一 PATH 层中重复出现相同目录，只会增加环境变量长度，不增加安全性。",
                    stripped,
                    "删除重复的 PATH 条目。",
                );
            }
            layer_entry_count += 1;
            if !exists_error.is_empty() {
                errors.push(exists_error.to_string());
            }
            if !exists {
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "low",
                    "missing_directory",
                    layer,
                    format!("{label}目录不存在：{}", trunc(expanded, 120)),
                    "PATH 中指向不存在目录的条目不会生效，但会增大环境变量长度并干扰排障。",
                    stripped,
                    "确认程序是否已卸载；确认无用后删除该条目。",
                );
            }
            if norm == system32_norm {
                system32_present = true;
            }
            let under_volatile = volatile_roots.iter().any(|root| path_is_under(norm, root, sep));
            let under_profile = profile_roots.iter().any(|root| path_is_under(norm, root, sep));
            if layer == "machine" && (under_volatile || under_profile) {
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "medium",
                    "writable_machine_path",
                    layer,
                    format!("系统 PATH 包含用户可写目录：{}", trunc(expanded, 120)),
                    "该目录位于临时目录、下载、公共目录或用户 AppData 下，普通用户通常可写入。如果此处被放入同名程序，可能影响以管理员或服务身份启动的进程。",
                    stripped,
                    "将程序安装到受保护目录（如 Program Files），并从系统 PATH 移除用户可写目录。",
                );
            } else if layer == "user" && under_volatile {
                path_add_finding(
                    &mut findings,
                    &mut seen_findings,
                    "low",
                    "volatile_user_path",
                    layer,
                    format!("用户 PATH 包含临时/下载/公共目录：{}", trunc(expanded, 120)),
                    "临时目录与下载目录中的文件易被替换，不建议作为程序搜索路径。",
                    stripped,
                    "将常用程序安装到固定目录并更新用户 PATH。",
                );
            }
            if entries.len() < PATH_MAX_ENTRIES {
                entries.push(json!({
                    "layer": layer, "index": index, "raw": trunc(raw, 260),
                    "expanded": trunc(expanded, 260), "normalized": trunc(norm, 260),
                    "exists": exists, "is_absolute": true, "duplicate": duplicate,
                    "quoted": quoted,
                }));
            }
        }
        layer_counts.insert(layer.to_string(), json!(layer_entry_count));
    }

    if !system32_present {
        path_add_finding(
            &mut findings,
            &mut seen_findings,
            "low",
            "system32_missing",
            "machine",
            "PATH 中未发现 System32 目录",
            format!("未在系统或用户 PATH 中找到 {system32_norm}；某些程序可能无法找到系统命令。"),
            "",
            "确认是否误删系统 PATH 条目；正常 Windows 系统 PATH 包含 %SystemRoot%\\System32。",
        );
    }

    findings.sort_by(|a, b| {
        let rank = |v: &Value| match v.get("severity").and_then(Value::as_str).unwrap_or("") {
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        };
        rank(b)
            .cmp(&rank(a))
            .then_with(|| str_at(a, "code").cmp(str_at(b, "code")))
            .then_with(|| str_at(a, "layer").cmp(str_at(b, "layer")))
            .then_with(|| str_at(a, "entry").cmp(str_at(b, "entry")))
    });
    let high_count = findings.iter().filter(|f| str_at(f, "severity") == "high").count();
    let medium_count = findings.iter().filter(|f| str_at(f, "severity") == "medium").count();
    let low_count = findings.iter().filter(|f| str_at(f, "severity") == "low").count();
    let finding_count = findings.len();
    let limited_findings: Vec<Value> = findings.into_iter().take(PATH_MAX_FINDINGS).collect();
    json!({
        "ok": true,
        "available": available,
        "status": if high_count > 0 || medium_count > 0 { "warn" } else { "ok" },
        "entries": entries,
        "entry_count": entries.len(),
        "total_entries": total_seen_entries,
        "layer_counts": Value::Object(layer_counts),
        "findings": limited_findings,
        "finding_count": finding_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "errors": errors,
        "warnings": errors,
        "generated_at": now,
        "note": "只读体检：读取系统与用户 PATH 并检查空路径项、相对路径、用户可写目录、重复项与不存在的目录；不修改环境变量或注册表，不执行 PATH 中的程序。",
    })
}

// ============================================================================
// 2. Service / driver audit
// ============================================================================

fn service_is_system_account(account: &str) -> bool {
    matches!(
        account.trim().to_lowercase().as_str(),
        "" | "localsystem" | "localservice" | "networkservice" | "system"
            | "nt authority\\system" | "nt authority\\local service"
            | "nt authority\\network service"
    )
}

fn service_rank(severity: &str) -> i32 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" | "invalid" => 1,
        _ => 0,
    }
}

fn service_base_score(severity: &str) -> i64 {
    match severity {
        "critical" => 92,
        "high" => 78,
        "medium" => 55,
        "low" => 25,
        _ => 0,
    }
}

fn analyze_service_snapshot(record: &Value) -> Value {
    let name = str_at(record, "name").trim().to_string();
    let display_name = str_at(record, "display_name").trim().to_string();
    let raw = str_at(record, "raw").trim().to_string();
    let account = str_at(record, "account").trim().to_string();
    let requested_type = py_int(record.get("requested_type")).unwrap_or(16);
    let requested_type = if requested_type == 0 { 16 } else { requested_type };
    let start_type = py_int(record.get("start_type")).unwrap_or(2);
    let start_type = if (0..=4).contains(&start_type) { start_type } else { 2 };
    let parsed = record.get("parsed").cloned().unwrap_or_else(|| json!({}));
    let target = str_at(&parsed, "target").to_string();
    let expanded = str_at(&parsed, "expanded").to_string();
    let arguments = str_at(&parsed, "arguments").to_string();
    let quoted = parsed.get("quoted").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let unquoted = parsed.get("unquoted").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let malformed = str_at(&parsed, "malformed").to_string();
    let unquoted_space_risk = parsed.get("unquoted_space_risk").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let remote_path = parsed.get("remote_path").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let relative = parsed.get("relative").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let user_writable = record.get("user_writable").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let exists = record.get("exists").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let kind = if matches!(requested_type, 1 | 2 | 11 | 12) { "driver" } else { "service" };
    let system_account = service_is_system_account(&account);
    let display_target = if expanded.is_empty() { target } else { expanded };

    let mut issues: Vec<String> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    if !malformed.is_empty() {
        issues.push("malformed_path".into());
        reasons.push(format!("ImagePath 格式异常：{malformed}"));
    }
    if unquoted_space_risk {
        issues.push("unquoted_service_path".into());
        reasons.push("服务路径包含空格但未用双引号包裹，可能被中间路径同名程序劫持".into());
    }
    if remote_path {
        issues.push("remote_path".into());
        reasons.push("服务指向 UNC/网络路径，存在远程加载与劫持风险".into());
    }
    if relative {
        issues.push("relative_path".into());
        reasons.push("服务使用相对路径，启动目录不确定，建议改为完整绝对路径".into());
    }
    let command_text = raw.to_lowercase();
    let command_hits: Vec<&str> = SERVICE_SUSPICIOUS_COMMAND_TOKENS
        .iter()
        .copied()
        .filter(|token| command_text.contains(token))
        .collect();
    let argument_hits: Vec<&str> = SERVICE_SUSPICIOUS_ARGUMENT_TOKENS
        .iter()
        .copied()
        .filter(|token| command_text.contains(token))
        .collect();
    if !command_hits.is_empty() || !argument_hits.is_empty() {
        issues.push("suspicious_command".into());
        let mut all = command_hits.clone();
        all.extend(argument_hits);
        reasons.push(format!(
            "命令行包含脚本解释器/下载器/隐藏窗口或编码参数：{}",
            all.into_iter().take(4).collect::<Vec<_>>().join(", ")
        ));
    }
    if user_writable {
        issues.push("user_writable_path".into());
        reasons.push("服务可执行文件/驱动位于用户可写目录，存在被替换劫持风险".into());
    }
    let missing = raw.is_empty() || (!remote_path && !exists);
    if raw.is_empty() {
        reasons.push("ImagePath 为空（服务失效/损坏）".into());
    } else if missing {
        reasons.push("目标文件不存在（服务失效/损坏，不计入风险等级）".into());
    }
    let has_issue = |needle: &str| issues.iter().any(|item| item == needle);
    let mut severity = if has_issue("suspicious_command") {
        if system_account && matches!(start_type, 0 | 1 | 2) { "critical" } else { "high" }
    } else if has_issue("user_writable_path") {
        if system_account { "critical" } else { "high" }
    } else if has_issue("unquoted_service_path") || has_issue("remote_path") {
        "high"
    } else if has_issue("malformed_path") || has_issue("relative_path") {
        "medium"
    } else if missing {
        "invalid"
    } else {
        "none"
    };
    let mut disabled_downgraded = false;
    if start_type == 4 && (severity == "critical" || severity == "high") {
        severity = if severity == "critical" { "medium" } else { "low" };
        disabled_downgraded = true;
        reasons.push("服务启动类型为已禁用（disabled），不会自动启动，已降低告警等级".into());
    }
    let active_start = matches!(start_type, 0 | 1 | 2);
    let mut score = service_base_score(severity);
    if matches!(severity, "critical" | "high" | "medium") && active_start {
        score += 5;
    }
    score = score.min(100);
    let start_label = match start_type {
        0 => "boot",
        1 => "system",
        2 => "automatic",
        3 => "manual",
        4 => "disabled",
        _ => "unknown",
    };
    let display_account = if account.is_empty() { "LocalSystem".to_string() } else { account.clone() };
    let risk_reason = reasons.join("；");
    let risky = matches!(severity, "critical" | "high" | "medium");
    json!({
        "name": name,
        "display_name": if display_name.is_empty() { name.clone() } else { display_name.clone() },
        "image_path": raw,
        "target": display_target,
        "arguments": arguments,
        "quoted": quoted,
        "unquoted": unquoted,
        "start_type": start_type,
        "start_label": start_label,
        "start_disabled": start_type == 4,
        "disabled_downgraded": disabled_downgraded,
        "service_type": requested_type,
        "kind": kind,
        "account": display_account,
        "system_account": system_account,
        "exists": exists,
        "target_missing": missing,
        "invalid": missing,
        "user_writable": user_writable,
        "issues": issues,
        "reasons": reasons,
        "risk_reason": risk_reason,
        "severity": severity,
        "risk": severity,
        "score": score,
        "risky": risky,
    })
}

pub fn service_audit(snapshot: &Value) -> Value {
    let limit = py_int(snapshot.get("limit")).unwrap_or(200).clamp(1, 1000) as usize;
    let include_clean = snapshot.get("include_clean").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let records = snapshot.get("records").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut analyzed: Vec<Value> = Vec::new();
    for record in records {
        if record.is_object() {
            analyzed.push(analyze_service_snapshot(&record));
        }
    }
    let mut by_severity: serde_json::Map<String, Value> = serde_json::Map::new();
    for row in &analyzed {
        let severity = str_at(row, "severity");
        let current = by_severity.get(severity).and_then(Value::as_i64).unwrap_or(0);
        by_severity.insert(severity.to_string(), json!(current + 1));
    }
    let mut findings: Vec<Value> = analyzed
        .iter()
        .filter(|row| include_clean || str_at(row, "severity") != "none")
        .cloned()
        .collect();
    findings.sort_by(|a, b| {
        service_rank(str_at(b, "severity"))
            .cmp(&service_rank(str_at(a, "severity")))
            .then_with(|| {
                let sa = py_int(a.get("score")).unwrap_or(0);
                let sb = py_int(b.get("score")).unwrap_or(0);
                sb.cmp(&sa)
            })
            .then_with(|| {
                str_at(a, "name").to_lowercase().cmp(&str_at(b, "name").to_lowercase())
            })
    });
    let total = analyzed.len();
    let findings_count = findings.len();
    let risky_count = analyzed.iter().filter(|row| row.get("risky").map(|v| py_truthy(Some(v))).unwrap_or(false)).count();
    let invalid_count = analyzed.iter().filter(|row| str_at(row, "severity") == "invalid").count();
    let clean_count = analyzed.iter().filter(|row| str_at(row, "severity") == "none").count();
    let limited: Vec<Value> = findings.into_iter().take(limit).collect();
    json!({
        "ok": true,
        "items": limited,
        "total": total,
        "findings_count": findings_count,
        "truncated": findings_count > limit,
        "risky_count": risky_count,
        "invalid_count": invalid_count,
        "clean_count": clean_count,
        "by_severity": Value::Object(by_severity),
        "note": "只读巡检服务/驱动配置，不修改注册表、不启停服务；目标不存在/ImagePath 为空的失效项单独标注，不计入风险等级。",
    })
}

// ============================================================================
// 3. Listener exposure audit
// ============================================================================

fn port_rule(port: i64) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match port {
        23 => ("high", "Telnet", "Telnet 明文远程登录端口对外监听；如非必要请禁用 Telnet 服务并改用加密远程管理。"),
        2375 => ("high", "Docker API（明文）", "未加密的 Docker 远程 API 端口对外监听，可能被未授权控制容器；建议仅绑定回环或启用 TLS 认证。"),
        11211 => ("high", "Memcached", "Memcached 默认无认证，对外监听可能被用于数据泄露或反射放大；建议仅监听回环或启用认证/防火墙限制。"),
        21 => ("medium", "FTP", "FTP 明文文件传输端口对外监听；建议改用 SFTP/FTPS 或限制来源地址。"),
        69 => ("medium", "TFTP", "TFTP 无认证文件传输端口对外监听；建议关闭或限制来源。"),
        135 => ("medium", "RPC 端点映射", "RPC 端点映射端口对外监听；如非域环境必要，建议限制受信任网络访问。"),
        139 => ("medium", "NetBIOS 会话", "NetBIOS 会话端口对外监听；可在非必要网卡上禁用 NetBIOS over TCP/IP。"),
        445 => ("medium", "SMB 文件共享", "SMB 端口对外监听；建议仅允许受信任网络访问，并关闭不再使用的共享。"),
        1433 => ("medium", "SQL Server", "数据库端口对外监听；建议限制来源地址或仅监听回环/内网管理网段。"),
        3306 => ("medium", "MySQL", "数据库端口对外监听；建议仅监听回环/受信任网段并确认账号口令强度。"),
        5432 => ("medium", "PostgreSQL", "PostgreSQL 端口对外监听；建议仅监听回环/受信任网段并检查 pg_hba 访问控制。"),
        6379 => ("medium", "Redis", "Redis 端口对外监听；建议仅监听回环/受信任网段并启用认证与访问控制。"),
        27017 => ("medium", "MongoDB", "MongoDB 端口对外监听；建议启用认证并限制来源地址。"),
        9200 => ("medium", "Elasticsearch", "Elasticsearch HTTP 端口对外监听；建议启用认证并限制来源地址。"),
        3389 => ("medium", "远程桌面 RDP", "远程桌面端口对外监听；建议限制来源地址、启用网络级认证或通过 VPN 访问。"),
        5900 => ("medium", "VNC", "VNC 远程桌面端口对外监听；建议确认强认证并限制来源地址。"),
        5985 => ("medium", "WinRM（HTTP）", "WinRM 明文 HTTP 远程管理端口对外监听；建议限制来源或改用 HTTPS。"),
        5986 => ("medium", "WinRM（HTTPS）", "WinRM HTTPS 远程管理端口对外监听；建议限制来源并强化凭据。"),
        _ => return None,
    })
}

fn port_add_finding(
    findings: &mut Vec<Value>,
    seen: &mut HashSet<(String, String, i64, i64, String)>,
    severity: &str,
    code: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    item: &Value,
) {
    let proto = str_at(item, "proto").to_string();
    let port = py_int(item.get("local_port")).unwrap_or(0);
    let pid = py_int(item.get("pid")).unwrap_or(0);
    let address = str_at(item, "local_address").to_string();
    let key = (code.to_string(), proto.clone(), port, pid, address.to_lowercase());
    if !seen.insert(key) {
        return;
    }
    let label = match severity {
        "high" => "高关注",
        "medium" => "需关注",
        "low" => "提示",
        other => other,
    };
    findings.push(json!({
        "severity": severity,
        "severity_label": label,
        "code": code,
        "title": title.into(),
        "detail": detail.into(),
        "proto": proto,
        "port": port,
        "address": address,
        "pid": pid,
        "process_name": str_at(item, "process_name"),
        "process_path": str_at(item, "executable_path"),
    }));
}

pub fn port_exposure(snapshot: &Value) -> Value {
    let mut items = snapshot.get("listeners").and_then(Value::as_array).cloned().unwrap_or_default();
    items.sort_by(|a, b| {
        let ea = a.get("exposed").map(|v| py_truthy(Some(v))).unwrap_or(false);
        let eb = b.get("exposed").map(|v| py_truthy(Some(v))).unwrap_or(false);
        (!ea)
            .cmp(&(!eb))
            .then_with(|| str_at(a, "proto").cmp(str_at(b, "proto")))
            .then_with(|| py_int(a.get("local_port")).unwrap_or(0).cmp(&py_int(b.get("local_port")).unwrap_or(0)))
            .then_with(|| str_at(a, "local_address").cmp(str_at(b, "local_address")))
            .then_with(|| py_int(a.get("pid")).unwrap_or(0).cmp(&py_int(b.get("pid")).unwrap_or(0)))
    });
    let mut findings: Vec<Value> = Vec::new();
    let mut seen: HashSet<(String, String, i64, i64, String)> = HashSet::new();
    for item in &items {
        if !item.get("exposed").map(|v| py_truthy(Some(v))).unwrap_or(false) {
            continue;
        }
        let port = py_int(item.get("local_port")).unwrap_or(0);
        if let Some((mut severity, service, advice)) = port_rule(port) {
            let process_name = str_at(item, "process_name").to_lowercase();
            let mut detail = advice.to_string();
            if matches!(port, 135 | 139 | 445)
                && matches!(process_name.as_str(), "system" | "system idle process" | "svchost.exe")
            {
                severity = "low";
                detail.push_str("（当前为 Windows 系统进程，可能属于默认系统服务）");
            }
            let title = format!("{} {}（{}）对外监听", str_at(item, "proto").to_uppercase(), port, service);
            let proc_name = str_at(item, "process_name");
            if !proc_name.is_empty() {
                detail.push_str(&format!(" 当前进程：{proc_name}"));
            }
            port_add_finding(&mut findings, &mut seen, severity, "exposed_port", title, detail, item);
        }
        if item.get("user_writable").map(|v| py_truthy(Some(v))).unwrap_or(false) {
            let proc_name = str_at(item, "process_name");
            let label = if proc_name.is_empty() { "未知进程" } else { proc_name };
            port_add_finding(
                &mut findings,
                &mut seen,
                "high",
                "user_writable_listener",
                format!("用户可写目录进程对外监听：{label}"),
                format!(
                    "{} {}，程序路径位于用户可写目录：{}",
                    str_at(item, "proto").to_uppercase(),
                    port,
                    str_at(item, "executable_path")
                ),
                item,
            );
        }
    }
    findings.sort_by(|a, b| {
        let rank = |v: &Value| match str_at(v, "severity") {
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        };
        rank(b)
            .cmp(&rank(a))
            .then_with(|| py_int(a.get("port")).unwrap_or(0).cmp(&py_int(b.get("port")).unwrap_or(0)))
            .then_with(|| str_at(a, "proto").cmp(str_at(b, "proto")))
    });
    let listener_count = items.len();
    let exposed_count = items.iter().filter(|x| x.get("exposed").map(|v| py_truthy(Some(v))).unwrap_or(false)).count();
    let high_count = findings.iter().filter(|x| str_at(x, "severity") == "high").count();
    let medium_count = findings.iter().filter(|x| str_at(x, "severity") == "medium").count();
    let low_count = findings.iter().filter(|x| str_at(x, "severity") == "low").count();
    let finding_count = findings.len();
    let limited_listeners: Vec<Value> = items.into_iter().take(400).collect();
    let limited_findings: Vec<Value> = findings.into_iter().take(300).collect();
    json!({
        "ok": true,
        "listeners": limited_listeners,
        "listener_count": listener_count,
        "exposed_count": exposed_count,
        "loopback_count": listener_count - exposed_count,
        "findings": limited_findings,
        "finding_count": finding_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "status": if high_count > 0 || medium_count > 0 { "warn" } else { "ok" },
        "note": "只读结果：仅列举本机当前监听的 TCP/UDP 端点并给出配置建议，不探测端口、不修改防火墙、不结束进程；常见系统服务对外监听不一定代表漏洞，请结合使用场景判断。",
    })
}

// ============================================================================
// 4. Microsoft Defender health / exclusion audit (new)
// ============================================================================

fn defender_value<'a>(snapshot: &'a Value, section: &str, key: &str) -> Option<&'a Value> {
    snapshot.get(section).and_then(Value::as_object).and_then(|map| map.get(key))
}

fn defender_int(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    match value {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { 1 } else { 0 }),
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn defender_section_int(snapshot: &Value, sections: &[&str], key: &str) -> Option<i64> {
    for section in sections {
        if let Some(value) = defender_int(defender_value(snapshot, section, key)) {
            return Some(value);
        }
    }
    None
}

fn defender_any_one(snapshot: &Value, key: &str) -> bool {
    ["values", "policy", "real_time", "policy_real_time"]
        .iter()
        .any(|section| defender_int(defender_value(snapshot, section, key)) == Some(1))
}

fn defender_findings_add(
    findings: &mut Vec<Value>,
    severity: &str,
    code: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    advice: impl Into<String>,
) {
    let label = match severity {
        "high" => "高关注",
        "medium" => "需关注",
        "low" => "提示",
        "info" => "信息",
        other => other,
    };
    findings.push(json!({
        "severity": severity,
        "severity_label": label,
        "code": code,
        "title": title.into(),
        "detail": detail.into(),
        "advice": advice.into(),
    }));
}

fn defender_exclusion_list(snapshot: &Value, section: &str, kind: &str) -> Vec<String> {
    let mut merged: Vec<String> = Vec::new();
    for container in [section, if section == "exclusions" { "policy_exclusions" } else { "" }] {
        if container.is_empty() {
            continue;
        }
        if let Some(list) = snapshot
            .get(container)
            .and_then(|v| v.get(kind))
            .and_then(Value::as_array)
        {
            for item in list {
                let text = clean_value(Some(item), 400);
                if !text.is_empty() && !merged.contains(&text) {
                    merged.push(text);
                }
            }
        }
    }
    merged
}

fn defender_is_broad_path(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed == "*" || trimmed == "/" || trimmed == "\\" {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = trimmed[2..].trim_matches(|c| c == '\\' || c == '/');
        if rest.is_empty() {
            return true;
        }
    }
    false
}

pub fn defender_audit(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    if snapshot.get("ok").map(|v| !py_truthy(Some(v))).unwrap_or(false) {
        return json!({
            "ok": false,
            "error": clean_field(snapshot, "error", 400),
            "findings": [], "finding_count": 0,
            "high_count": 0, "medium_count": 0, "low_count": 0,
            "warnings": warnings_list(snapshot, "warnings", 4096, false),
        });
    }
    let defender_present = snapshot.get("defender_present").map(|v| py_truthy(Some(v))).unwrap_or(true);
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    let service_start = defender_int(snapshot.get("service_start"));
    let mut findings: Vec<Value> = Vec::new();
    // Policy keys override local preferences for positive settings; real-time
    // policy is checked before the general policy key.
    let sections = ["policy_real_time", "policy", "real_time", "values"];

    let anti_spyware = defender_section_int(snapshot, &sections, "DisableAntiSpyware");
    let anti_virus = defender_section_int(snapshot, &sections, "DisableAntiVirus");
    if defender_any_one(snapshot, "DisableAntiSpyware") || defender_any_one(snapshot, "DisableAntiVirus") {
        defender_findings_add(
            &mut findings,
            "high",
            "defender_antivirus_disabled",
            "Microsoft Defender 防病毒被策略禁用",
            format!(
                "检测到 Defender 禁用配置：DisableAntiSpyware={}，DisableAntiVirus={}。",
                anti_spyware.map(|v| v.to_string()).unwrap_or_else(|| "未设置".into()),
                anti_virus.map(|v| v.to_string()).unwrap_or_else(|| "未设置".into()),
            ),
            "检查 HKLM\\SOFTWARE\\Microsoft\\Windows Defender 与 Policies 下的防病毒策略，移除非必要的禁用项并重启防护。",
        );
    }
    if defender_any_one(snapshot, "DisableRealtimeMonitoring") {
        defender_findings_add(
            &mut findings,
            "high",
            "defender_realtime_disabled",
            "Microsoft Defender 实时保护被关闭",
            "DisableRealtimeMonitoring=1；实时文件、行为与进程防护可能不会生效。",
            "检查 Defender 设置与组策略中的“关闭实时保护”，恢复默认开启并确认篡改防护状态。",
        );
    }
    if service_start == Some(4) {
        defender_findings_add(
            &mut findings,
            "high",
            "defender_service_disabled",
            "WinDefend 服务启动类型为已禁用",
            "WinDefend 服务 Start=4（已禁用），系统重启后 Defender 防护不会随系统启动。",
            "如非使用第三方杀毒软件替代，请将 WinDefend 服务恢复为自动启动并重新检查系统。",
        );
    }
    let components: [(&str, &str); 6] = [
        ("DisableBehaviorMonitoring", "行为监控"),
        ("DisableIOAVProtection", "下载文件与附件扫描"),
        ("DisableScriptScanning", "脚本扫描"),
        ("DisableArchiveScanning", "压缩包扫描"),
        ("DisableRemovableDriveScanning", "可移动驱动器扫描"),
        ("DisableBlockAtFirstSeen", "首次见到即阻止"),
    ];
    let disabled_components: Vec<&str> = components
        .iter()
        .filter(|(key, _)| defender_any_one(snapshot, key))
        .map(|(_, label)| *label)
        .collect();
    if !disabled_components.is_empty() {
        defender_findings_add(
            &mut findings,
            "medium",
            "defender_components_disabled",
            "Microsoft Defender 部分实时防护组件被关闭",
            format!("以下组件配置为禁用：{}。", disabled_components.join("、")),
            "检查 Real-Time Protection 与 Policies\\Real-Time Protection 下的禁用项，恢复需要启用的组件。",
        );
    }
    if let Some(pua) = defender_section_int(snapshot, &sections, "PUAProtection") {
        if pua == 0 {
            defender_findings_add(
                &mut findings,
                "low",
                "defender_pua_disabled",
                "Microsoft Defender 潜在不受欢迎应用防护未启用",
                "PUAProtection=0（未启用），潜在不受欢迎程序可能不会被拦截。",
                "可在 Windows 安全中心启用“阻止潜在不受欢迎的应用”。",
            );
        } else if pua == 2 {
            defender_findings_add(
                &mut findings,
                "low",
                "defender_pua_audit_only",
                "Microsoft Defender 潜在不受欢迎应用防护仅审核模式",
                "PUAProtection=2（仅审核），不会直接阻止潜在不受欢迎程序。",
                "确认业务兼容性后可将 PUAProtection 调整为启用模式。",
            );
        }
    }
    if let Some(maps) = defender_section_int(snapshot, &sections, "MAPSReporting") {
        if maps == 0 {
            defender_findings_add(
                &mut findings,
                "low",
                "defender_cloud_off",
                "Microsoft Defender 云保护（MAPS）未启用",
                "MAPSReporting=0，云端信誉与未知样本判定能力未开启。",
                "建议在 Windows 安全中心启用基于云的保护。",
            );
        }
    }
    if let Some(consent) = defender_section_int(snapshot, &sections, "SubmitSamplesConsent") {
        if consent == 2 {
            defender_findings_add(
                &mut findings,
                "low",
                "defender_sample_submit_off",
                "Microsoft Defender 自动样本提交已关闭",
                "SubmitSamplesConsent=2（从不发送），可疑样本无法自动提交云端进一步分析。",
                "如隐私与合规允许，可在 Windows 安全中心启用安全样本提交。",
            );
        }
    }

    let paths = defender_exclusion_list(snapshot, "exclusions", "paths");
    let extensions = defender_exclusion_list(snapshot, "exclusions", "extensions");
    let processes = defender_exclusion_list(snapshot, "exclusions", "processes");
    let broad_paths: Vec<String> = paths.iter().filter(|p| defender_is_broad_path(p)).cloned().collect();
    let writable_paths: Vec<String> = paths
        .iter()
        .filter(|p| {
            let low = p.to_lowercase();
            !defender_is_broad_path(p)
                && (low.contains("%userprofile%") || low.contains("\\appdata\\") || low.contains("\\temp")
                    || low.contains("\\downloads") || low.contains("\\users\\public") || low.contains("\\public\\")
                    || low.contains("%temp%") || low.contains("%localappdata%"))
        })
        .cloned()
        .collect();
    let other_paths: Vec<String> = paths
        .iter()
        .filter(|p| !defender_is_broad_path(p) && !writable_paths.contains(p))
        .cloned()
        .collect();
    if !broad_paths.is_empty() {
        defender_findings_add(
            &mut findings,
            "high",
            "defender_broad_exclusion",
            "Microsoft Defender 存在过宽的路径排除项",
            format!("排除通配符或磁盘根目录会大范围跳过扫描：{}", broad_paths.iter().take(5).cloned().collect::<Vec<_>>().join("；")),
            "立即审查并删除过宽的 Defender 路径排除项，排除目录应尽可能精确且仅用于必要的业务。",
        );
    }
    if !writable_paths.is_empty() {
        defender_findings_add(
            &mut findings,
            "medium",
            "defender_user_writable_exclusion",
            "Microsoft Defender 排除了用户可写目录",
            format!("用户可写/临时目录中的文件不会被扫描，恶意程序可放入其中规避检测：{}", writable_paths.iter().take(5).cloned().collect::<Vec<_>>().join("；")),
            "审查并删除用户可写、临时或下载目录的排除项；如确需保留请记录业务原因并限制目录权限。",
        );
    }
    if !other_paths.is_empty() {
        defender_findings_add(
            &mut findings,
            "medium",
            "defender_path_exclusion",
            "Microsoft Defender 配置了路径排除项",
            format!("发现 {} 条路径排除：{}", other_paths.len(), other_paths.iter().take(5).cloned().collect::<Vec<_>>().join("；")),
            "逐条核对排除项的必要性；恶意软件常通过添加排除项规避 Defender 扫描。",
        );
    }
    let extension_risky: Vec<String> = extensions
        .iter()
        .filter(|ext| {
            let low = ext.trim().trim_start_matches('.').to_lowercase();
            low == "*" || matches!(low.as_str(), "exe" | "dll" | "ps1" | "js" | "vbs" | "bat" | "cmd" | "scr" | "msi" | "com" | "hta")
        })
        .cloned()
        .collect();
    if !extensions.is_empty() {
        let (severity, code, title) = if extension_risky.iter().any(|e| e.trim() == "*") {
            ("high", "defender_extension_exclusion_broad", "Microsoft Defender 排除了全部扩展名")
        } else if !extension_risky.is_empty() {
            ("medium", "defender_extension_exclusion", "Microsoft Defender 排除了高风险扩展名")
        } else {
            ("low", "defender_extension_exclusion_low", "Microsoft Defender 配置了扩展名排除项")
        };
        defender_findings_add(
            &mut findings,
            severity,
            code,
            title,
            format!("发现 {} 条扩展名排除：{}", extensions.len(), extensions.iter().take(8).cloned().collect::<Vec<_>>().join("、")),
            "删除不必要的扩展名排除项；排除可执行脚本扩展名会显著降低 Defender 拦截能力。",
        );
    }
    if !processes.is_empty() {
        defender_findings_add(
            &mut findings,
            "medium",
            "defender_process_exclusion",
            "Microsoft Defender 配置了进程排除项",
            format!("被排除进程的文件活动不会进入实时扫描：{}", processes.iter().take(8).cloned().collect::<Vec<_>>().join("；")),
            "核对进程排除项是否仍然必要；不要排除浏览器、脚本宿主或系统工具等可被滥用的进程。",
        );
    }
    findings.sort_by(|a, b| {
        let rank = |v: &Value| match str_at(v, "severity") {
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        };
        rank(b)
            .cmp(&rank(a))
            .then_with(|| str_at(a, "code").cmp(str_at(b, "code")))
    });
    let high_count = findings.iter().filter(|f| str_at(f, "severity") == "high").count();
    let medium_count = findings.iter().filter(|f| str_at(f, "severity") == "medium").count();
    let low_count = findings.iter().filter(|f| str_at(f, "severity") == "low").count();
    let service_label = match service_start {
        Some(0) => "引导启动",
        Some(1) => "系统启动",
        Some(2) => "自动",
        Some(3) => "手动",
        Some(4) => "已禁用",
        _ => "未知",
    };
    let exclusion_count = paths.len() + extensions.len() + processes.len();
    let finding_count = findings.len();
    let limited_findings: Vec<Value> = findings.into_iter().take(100).collect();
    json!({
        "ok": true,
        "defender_present": defender_present,
        "service_start": service_start,
        "service_start_label": service_label,
        "status": if high_count > 0 || medium_count > 0 { "warn" } else { "ok" },
        "findings": limited_findings,
        "finding_count": finding_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "exclusions": {"paths": paths, "extensions": extensions, "processes": processes},
        "exclusion_count": exclusion_count,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 Microsoft Defender 注册表配置与排除项，不修改策略、不调用 Defender 接口、不联网；发现项为配置风险线索，请结合是否使用第三方杀毒软件判断。",
    })
}
