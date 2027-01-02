//! Rust analyzers for Security Suite batch 1.20:
//! existing IFEO / SilentProcessExit tamper config audit and WinINET proxy /
//! PAC configuration hijack audit.
//!
//! Python performs read-only registry collection and keeps a semantically
//! identical fallback.

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, sort_findings, warnings_list,
};

fn string_field(snapshot: &Value, key: &str, limit: usize) -> String {
    clean_value(snapshot.get(key), limit)
}

fn current_timestamp(snapshot: &Value) -> Value {
    snapshot.get("generated_at").cloned().unwrap_or(json!(0.0))
}

// ============================================================================
// 1. IFEO / SilentProcessExit audit
// ============================================================================

const SENSITIVE_IFEO_TARGETS: &[&str] = &[
    "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
    "wininit.exe", "svchost.exe", "msmpeng.exe", "mssense.exe",
    "securityhealthservice.exe", "consent.exe", "logonui.exe", "explorer.exe",
    "sihost.exe", "taskhostw.exe", "searchapp.exe", "searchindexer.exe",
    "spoolsv.exe", "dwm.exe", "msdefendercoreservice.exe", "mpcmdrun.exe",
];

const IFEO_INTERPRETERS: &[&str] = &[
    "cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh.exe", "pwsh",
    "wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta",
    "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32", "bash.exe",
    "wsl.exe", "sh.exe", "certutil.exe", "bitsadmin.exe",
];

fn normalize_path(raw: &str) -> String {
    raw.trim().to_lowercase().replace('/', "\\")
}

fn first_executable_token(raw: &str) -> String {
    let s = raw.trim();
    let token = if let Some(rest) = s.strip_prefix('"') {
        match rest.find('"') {
            Some(i) => &rest[..i],
            None => rest,
        }
    } else {
        s.split_whitespace().next().unwrap_or("")
    };
    let token = token.trim_matches('"');
    token.rsplit('\\').next().unwrap_or(token).to_lowercase()
}

fn is_unsafe_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    let lower = s.to_lowercase();
    if lower.contains("://") {
        return true;
    }
    if lower.contains("%temp%") || lower.contains("%appdata%")
        || lower.contains("%userprofile%") || lower.contains("%public%")
    {
        return true;
    }
    let norm = normalize_path(raw);
    if norm.starts_with("\\\\") {
        return true;
    }
    ["\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\"]
        .iter()
        .any(|pat| norm.contains(pat))
}

fn is_interpreter(raw: &str) -> bool {
    let token = first_executable_token(raw);
    IFEO_INTERPRETERS.contains(&token.as_str())
}

fn is_sensitive_target(exe: &str) -> bool {
    let lower = exe.trim().to_lowercase();
    SENSITIVE_IFEO_TARGETS.contains(&lower.as_str())
}

fn ifeo_error(error: &str, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false, "error": error,
        "entry_count": 0, "debugger_count": 0, "verifier_dll_count": 0,
        "silent_exit_count": 0, "global_flag_count": 0,
        "status": "ok", "findings": [], "finding_count": 0,
        "high_count": 0, "medium_count": 0, "low_count": 0,
        "warnings": warnings, "generated_at": now,
    })
}

pub fn ifeo_security_audit(snapshot: &Value) -> Value {
    let now = current_timestamp(snapshot);
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !snapshot.get("ok").and_then(Value::as_bool).unwrap_or(true) {
        let err = string_field(snapshot, "error", 400);
        let error = if err.is_empty() {
            "Image File Execution Options 体检快照读取失败".to_string()
        } else {
            err
        };
        return ifeo_error(&error, warnings, now);
    }

    let mut findings: Vec<Value> = Vec::new();
    let mut entry_count = 0i64;
    let mut debugger_count = 0i64;
    let mut verifier_dll_count = 0i64;
    let mut silent_exit_count = 0i64;
    let mut global_flag_count = 0i64;

    if let Some(entries) = snapshot.get("entries").and_then(Value::as_array) {
        for item in entries {
            let Some(obj) = item.as_object() else { continue };
            let val = |key: &str, limit: usize| -> String {
                clean_value(obj.get(key), limit)
            };
            let exe_raw = val("exe", 200);
            let debugger = val("debugger", 512);
            let verifier = val("verifier_dlls", 512);
            let global_flags = val("global_flags", 120);
            let monitor = val("monitor_process", 512);
            if exe_raw.is_empty() && debugger.is_empty() && verifier.is_empty()
                && global_flags.is_empty() && monitor.is_empty()
            {
                continue;
            }
            entry_count += 1;
            let exe = if exe_raw.is_empty() {
                "未命名映像".to_string()
            } else {
                exe_raw
            };
            let view = val("view", 8);
            let view_label = if view.is_empty() {
                "未知".to_string()
            } else if view == "64" {
                "64 位视图".to_string()
            } else if view == "32" {
                "32 位视图".to_string()
            } else {
                format!("{view} 位视图")
            };
            let sensitive = is_sensitive_target(&exe);

            if !debugger.is_empty() {
                debugger_count += 1;
                if sensitive {
                    add_finding(
                        &mut findings,
                        "high",
                        "ifeo_debugger_sensitive_target",
                        "敏感系统进程设置了 IFEO Debugger",
                        format!("{exe}（{view_label}）的 Image File Execution Options 配置了 Debugger：{debugger}；该进程每次启动都会被调试器接管。"),
                        "如非受控调试/开发用途，立即删除该 IFEO 子键下的 Debugger 值并排查来源；敏感系统进程不应配置调试器。",
                    );
                } else if is_unsafe_path(&debugger) {
                    add_finding(
                        &mut findings,
                        "high",
                        "ifeo_debugger_unsafe_path",
                        "IFEO Debugger 指向不可信路径",
                        format!("{exe}（{view_label}）的 Debugger 指向暂存/用户可写/远程路径：{debugger}。"),
                        "删除该 Debugger 配置并检查对应程序与注册表写入来源。",
                    );
                } else if is_interpreter(&debugger) {
                    add_finding(
                        &mut findings,
                        "medium",
                        "ifeo_debugger_interpreter",
                        "IFEO Debugger 使用命令解释器",
                        format!("{exe}（{view_label}）的 Debugger 指向命令解释器：{debugger}。"),
                        "确认调试用途；如非明确运维需要，删除该 Debugger 值。",
                    );
                } else {
                    add_finding(
                        &mut findings,
                        "low",
                        "ifeo_debugger_configured",
                        "检测到 IFEO Debugger 配置",
                        format!("{exe}（{view_label}）配置了 Debugger：{debugger}；请确认是否为受控调试/开发配置。"),
                        "核对调试工具来源；不再需要时删除该 IFEO 子键下的 Debugger 值。",
                    );
                }
            }

            if !verifier.is_empty() {
                verifier_dll_count += 1;
                if sensitive {
                    add_finding(
                        &mut findings,
                        "high",
                        "ifeo_verifierdll_sensitive_target",
                        "敏感系统进程设置了 IFEO VerifierDlls",
                        format!("{exe}（{view_label}）配置了 VerifierDlls：{verifier}；可被用于向系统进程注入验证器 DLL。"),
                        "删除该 IFEO 子键下的 VerifierDlls 值并排查写入来源。",
                    );
                } else if is_unsafe_path(&verifier) {
                    add_finding(
                        &mut findings,
                        "high",
                        "ifeo_verifierdll_unsafe_path",
                        "IFEO VerifierDlls 指向不可信路径",
                        format!("{exe}（{view_label}）的 VerifierDlls 位于暂存/用户可写/远程路径：{verifier}。"),
                        "删除该 VerifierDlls 配置并检查对应 DLL 与注册表写入来源。",
                    );
                } else if !normalize_path(&verifier).ends_with(".dll") {
                    add_finding(
                        &mut findings,
                        "medium",
                        "ifeo_verifierdll_non_dll",
                        "IFEO VerifierDlls 不是 DLL 文件",
                        format!("{exe}（{view_label}）的 VerifierDlls 取值不是 .dll 文件：{verifier}。"),
                        "核对 VerifierDlls 配置；非 .dll 路径通常不是正常调试器配置。",
                    );
                } else {
                    add_finding(
                        &mut findings,
                        "low",
                        "ifeo_verifierdll_configured",
                        "检测到 IFEO VerifierDlls 配置",
                        format!("{exe}（{view_label}）配置了 VerifierDlls：{verifier}；请确认是否为受控调试配置。"),
                        "核对验证器 DLL 来源；不再需要时删除该值。",
                    );
                }
            }

            if !monitor.is_empty() {
                silent_exit_count += 1;
                if sensitive {
                    add_finding(
                        &mut findings,
                        "high",
                        "ifeo_silent_exit_sensitive_target",
                        "敏感系统进程设置了 SilentProcessExit 监视进程",
                        format!("{exe}（{view_label}）的 SilentProcessExit 配置了 MonitorProcess：{monitor}；进程退出时会自动启动该命令。"),
                        "删除该 SilentProcessExit\\MonitorProcess 配置并排查写入来源。",
                    );
                } else if is_unsafe_path(&monitor) {
                    add_finding(
                        &mut findings,
                        "high",
                        "ifeo_silent_exit_unsafe_path",
                        "SilentProcessExit MonitorProcess 指向不可信路径",
                        format!("{exe}（{view_label}）的 MonitorProcess 位于暂存/用户可写/远程路径：{monitor}。"),
                        "删除该 SilentProcessExit 配置并检查对应程序与注册表写入来源。",
                    );
                } else if is_interpreter(&monitor) {
                    add_finding(
                        &mut findings,
                        "high",
                        "ifeo_silent_exit_interpreter",
                        "SilentProcessExit MonitorProcess 使用命令解释器",
                        format!("{exe}（{view_label}）的 MonitorProcess 指向命令解释器：{monitor}。"),
                        "删除该 SilentProcessExit 配置，检查是否存在退出触发型持久化。",
                    );
                } else {
                    add_finding(
                        &mut findings,
                        "medium",
                        "ifeo_silent_exit_monitor_configured",
                        "检测到 SilentProcessExit MonitorProcess 配置",
                        format!("{exe}（{view_label}）配置了 MonitorProcess：{monitor}；请确认是否为受控调试/监控工具配置。"),
                        "核对监视进程来源；如非排障需要，删除 SilentProcessExit\\MonitorProcess 并检查 ReportingMode。",
                    );
                }
            }

            if !global_flags.is_empty()
                && global_flags != "0"
                && global_flags.to_lowercase() != "0x0"
            {
                global_flag_count += 1;
                if debugger.is_empty() && verifier.is_empty() && monitor.is_empty() {
                    add_finding(
                        &mut findings,
                        "low",
                        "ifeo_global_flag_configured",
                        "检测到 IFEO GlobalFlag 配置",
                        format!("{exe}（{view_label}）设置了 GlobalFlag={global_flags}；通常由调试/PageHeap 工具写入，请确认来源。"),
                        "确认是否为开发调试配置；如来源不明，删除该 GlobalFlag 值并排查写入程序。",
                    );
                }
            }
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "entry_count": entry_count,
        "debugger_count": debugger_count,
        "verifier_dll_count": verifier_dll_count,
        "silent_exit_count": silent_exit_count,
        "global_flag_count": global_flag_count,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 HKLM 64/32 位视图 Image File Execution Options 的 Debugger、VerifierDlls、GlobalFlag 与 SilentProcessExit\\MonitorProcess；不修改注册表、不加载 DLL、不执行程序、不联网。",
    })
}

// ============================================================================
// 2. WinINET proxy / PAC hijack audit
// ============================================================================

const PROXY_FIELDS: &[&str] = &[
    "proxy_enable", "proxy_server", "auto_config_url", "auto_detect", "proxy_override",
];
const PROXY_LAYERS: &[&str] = &["policy_hklm", "policy_hkcu", "user", "machine"];

fn is_blank_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        _ => false,
    }
}

fn effective_proxy_value(snapshot: &Value, field: &str) -> (Option<Value>, String) {
    for source in PROXY_LAYERS {
        let Some(obj) = snapshot.get(*source).and_then(Value::as_object) else {
            continue;
        };
        if let Some(value) = obj.get(field) {
            if !is_blank_value(value) {
                return (Some(value.clone()), (*source).to_string());
            }
        }
    }
    (None, String::new())
}

fn proxy_policy_controlled(snapshot: &Value) -> bool {
    for source in ["policy_hklm", "policy_hkcu"] {
        let Some(obj) = snapshot.get(source).and_then(Value::as_object) else {
            continue;
        };
        for field in PROXY_FIELDS {
            if let Some(value) = obj.get(*field) {
                if !is_blank_value(value) {
                    return true;
                }
            }
        }
    }
    false
}

fn proxy_is_local_pac(url: &str) -> bool {
    let lower = url.trim().to_lowercase();
    if lower.starts_with("file:")
        || lower.starts_with("\\\\")
        || lower.starts_with("//")
    {
        return true;
    }
    let bytes = lower.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn proxy_pac_classification(url: &str) -> &'static str {
    let lower = url.trim().to_lowercase();
    if proxy_is_local_pac(&lower) {
        return "local";
    }
    let Some(pos) = lower.find("://") else {
        return "invalid";
    };
    let scheme = &lower[..pos];
    let rest = &lower[pos + 3..];
    let authority = rest
        .split(|c| c == '/' || c == '?' || c == '#')
        .next()
        .unwrap_or("");
    if authority.contains('@') {
        return "credentials";
    }
    if scheme != "http" && scheme != "https" {
        return "scheme";
    }
    if scheme == "http" {
        "http"
    } else {
        "https"
    }
}

fn proxy_host_from_endpoint(part: &str) -> String {
    let s = part.trim();
    let s = match s.find('=') {
        Some(i) => s[i + 1..].trim(),
        None => s,
    };
    let s = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s,
    };
    let s = s
        .split(|c| c == '/' || c == '?' || c == '#')
        .next()
        .unwrap_or(s);
    let s = match s.rsplit_once('@') {
        Some((_, host)) => host,
        None => s,
    };
    if s.starts_with('[') {
        return match s.find(']') {
            Some(i) => s[1..i].to_string(),
            None => s.to_string(),
        };
    }
    match s.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            host.to_string()
        }
        _ => s.to_string(),
    }
}

fn proxy_has_loopback(server: &str) -> bool {
    for part in server.split(';') {
        if part.trim().is_empty() {
            continue;
        }
        let host = proxy_host_from_endpoint(part).trim().to_lowercase();
        if host == "localhost"
            || host == "127.0.0.1"
            || host == "::1"
            || host.starts_with("127.")
        {
            return true;
        }
    }
    false
}

fn proxy_error(error: &str, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false, "error": error,
        "proxy_enable": null, "proxy_server": null,
        "auto_config_url": null, "auto_detect": null,
        "proxy_override": null,
        "auto_config_url_source": "", "policy_controlled": false,
        "status": "ok", "findings": [], "finding_count": 0,
        "high_count": 0, "medium_count": 0, "low_count": 0,
        "warnings": warnings, "generated_at": now,
    })
}

pub fn proxy_security_audit(snapshot: &Value) -> Value {
    let now = current_timestamp(snapshot);
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !snapshot.get("ok").and_then(Value::as_bool).unwrap_or(true) {
        let err = string_field(snapshot, "error", 400);
        let error = if err.is_empty() {
            "代理配置体检快照读取失败".to_string()
        } else {
            err
        };
        return proxy_error(&error, warnings, now);
    }

    let mut findings: Vec<Value> = Vec::new();
    let policy_controlled = proxy_policy_controlled(snapshot);

    let (raw_enable, _enable_source) = effective_proxy_value(snapshot, "proxy_enable");
    let mut proxy_enable: Option<i64> = None;
    if let Some(value) = raw_enable.as_ref() {
        match py_int(Some(value)) {
            Some(v) => proxy_enable = Some(v),
            None => add_finding(
                &mut findings,
                "low",
                "proxy_enable_invalid_value",
                "WinINET ProxyEnable 取值异常",
                format!(
                    "代理启用开关 ProxyEnable={} 无法识别为 0/1。",
                    clean_value(Some(value), 80)
                ),
                "检查 Internet 选项或注册表 Internet Settings 下的 ProxyEnable 值，必要时重置为 0 或 1。",
            ),
        }
    }

    let (server_raw, _) = effective_proxy_value(snapshot, "proxy_server");
    let (pac_raw, pac_source) = effective_proxy_value(snapshot, "auto_config_url");
    let (autodetect_raw, _) = effective_proxy_value(snapshot, "auto_detect");
    let (override_raw, _) = effective_proxy_value(snapshot, "proxy_override");

    let proxy_server = server_raw
        .as_ref()
        .map(|v| clean_value(Some(v), 512))
        .filter(|s| !s.is_empty());
    let auto_config_url = pac_raw
        .as_ref()
        .map(|v| clean_value(Some(v), 512))
        .filter(|s| !s.is_empty());
    let proxy_override = override_raw
        .as_ref()
        .map(|v| clean_value(Some(v), 512))
        .filter(|s| !s.is_empty());
    let auto_detect = autodetect_raw.as_ref().and_then(|v| py_int(Some(v)));

    if let Some(url) = auto_config_url.as_ref() {
        let kind = proxy_pac_classification(url);
        match kind {
            "local" => add_finding(
                &mut findings,
                "high",
                "proxy_pac_local_path",
                "WinINET 自动代理配置指向本地路径或 UNC",
                format!("AutoConfigURL={url} 指向本地文件/网络共享，低权限进程可替换 PAC 脚本劫持全部 HTTP(S) 流量。"),
                "删除或修正 AutoConfigURL；如使用企业 PAC，应由可验证的 HTTPS 策略地址下发。",
            ),
            "credentials" => add_finding(
                &mut findings,
                "high",
                "proxy_pac_credentials",
                "WinINET 自动代理配置 URL 内嵌凭据",
                format!("AutoConfigURL={url} 的 URL 权威段包含用户信息（@），可能泄露凭据或混淆真实主机。"),
                "移除 URL 中的用户名/口令，核对 PAC 主机来源并改用受控策略下发。",
            ),
            "scheme" => add_finding(
                &mut findings,
                "medium",
                "proxy_pac_unsupported_scheme",
                "WinINET 自动代理配置使用非常规协议",
                format!("AutoConfigURL={url} 不是 http/https 协议。"),
                "核对 PAC 配置来源，改用受控的 http/https 地址或删除该配置。",
            ),
            "invalid" => add_finding(
                &mut findings,
                "medium",
                "proxy_pac_invalid_url",
                "WinINET 自动代理配置地址无效",
                format!("AutoConfigURL={url} 不是合法的 http/https URL 或本地路径。"),
                "检查 AutoConfigURL 配置，确认是否被第三方软件/广告软件篡改。",
            ),
            "http" | "https" => {
                if pac_source == "user" || pac_source == "machine" {
                    let label = if pac_source == "user" { "用户级" } else { "机器级" };
                    add_finding(
                        &mut findings,
                        "medium",
                        "proxy_pac_unmanaged",
                        "检测到非组策略下发的 WinINET 自动代理配置",
                        format!("{label} Internet Settings 配置了 AutoConfigURL={url}；非策略 PAC 常被广告软件或代理劫持写入。"),
                        "确认该 PAC 是否由可信 VPN/运维软件设置；如来源不明，删除 AutoConfigURL 并检查代理设置。",
                    );
                } else if kind == "http" {
                    add_finding(
                        &mut findings,
                        "low",
                        "proxy_pac_unencrypted",
                        "组策略 PAC 使用明文 HTTP 下发",
                        format!("策略 AutoConfigURL={url} 使用 http:// 明文下发；请确认 PAC 主机可信且网络路径可防篡改。"),
                        "条件允许时改用 HTTPS 托管 PAC，或限制 PAC 主机仅企业内网可达。",
                    );
                }
            }
            _ => {}
        }
    }

    if proxy_enable == Some(1) {
        if proxy_server.is_none() && auto_config_url.is_none() {
            add_finding(
                &mut findings,
                "low",
                "proxy_enabled_without_server",
                "WinINET 已启用代理但未配置代理服务器",
                "ProxyEnable=1 但 ProxyServer 与 AutoConfigURL 均为空，代理配置可能不完整或存在残留。",
                "检查 Internet 选项代理设置，关闭无用代理或补全代理服务器配置。",
            );
        }
        if let Some(server) = proxy_server.as_ref() {
            if proxy_has_loopback(server) {
                add_finding(
                    &mut findings,
                    "low",
                    "proxy_loopback",
                    "WinINET 代理服务器指向本机回环地址",
                    format!("ProxyEnable=1 且 ProxyServer={server} 包含本机回环地址；本机代理软件可拦截/修改全部 HTTP(S) 流量。"),
                    "确认是否为本机调试/代理工具；如非明确需要，关闭本机代理并检查代理软件来源。",
                );
            }
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "proxy_enable": proxy_enable,
        "proxy_server": proxy_server,
        "auto_config_url": auto_config_url,
        "auto_detect": auto_detect,
        "proxy_override": proxy_override,
        "auto_config_url_source": pac_source,
        "policy_controlled": policy_controlled,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 HKLM/HKCU 组策略与用户/机器 WinINET Internet Settings 的 ProxyEnable、ProxyServer、AutoConfigURL、AutoDetect、ProxyOverride；不修改代理配置、不访问 PAC URL、不联网。",
    })
}
