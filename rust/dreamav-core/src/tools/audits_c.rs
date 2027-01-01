//! Rust implementations of Security Suite audits (group C: Wi-Fi, installer/update, exploit mitigations).

use serde_json::{Map, Value, json};

use super::common::{
    add_finding, casefold, clean_field, clean_value, find_counts, py_int, py_truthy,
    sort_findings, tri_state, warnings_list,
};

fn first_nonempty(raw: &Value, keys: &[&str], limit: usize) -> String {
    for key in keys {
        let text = clean_field(raw, key, limit);
        if !text.is_empty() {
            return text;
        }
    }
    String::new()
}

// ------------------------------------------------------------------ wifi_security
const MODE_LABELS: &[(&str, &str)] = &[("auto", "自动连接"), ("manual", "手动连接")];

fn classify_wifi_profile(auth: &str, enc: &str) -> &'static str {
    let a: String = casefold(auth).chars().filter(|c| !matches!(c, '_' | '-' | ' ')).collect();
    let e: String = casefold(enc).chars().filter(|c| !matches!(c, '_' | '-' | ' ')).collect();
    if a.is_empty() && e.is_empty() {
        return "unknown";
    }
    if matches!(a.as_str(), "wep" | "wepshared" | "shared") || e == "wep" || a.starts_with("wep") {
        return "wep";
    }
    if matches!(a.as_str(), "open" | "none") || (a.is_empty() && e == "none") {
        return "open";
    }
    if a.contains("wpa3") {
        return "wpa3";
    }
    if matches!(a.as_str(), "wpa2psk" | "wpa2" | "wpa2enterprise" | "wpa2ent") {
        return if e.contains("tkip") || e == "wep" { "legacy_cipher" } else { "modern" };
    }
    if matches!(a.as_str(), "wpapsk" | "wpa" | "wpaenterprise" | "wpaent") || a.starts_with("wpa1") {
        return "legacy_wpa";
    }
    "unknown"
}

fn parse_wifi_bool(value: Option<&Value>) -> bool {
    matches!(casefold(&clean_value(value, 20)).as_str(), "true" | "1" | "yes" | "on")
}

pub fn wifi_security(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok", "profiles_dir_present": false,
        "profiles": [], "profile_count": 0, "raw_profile_count": 0, "file_count": 0,
        "truncated": false, "auto_connect_count": 0, "open_count": 0,
        "open_auto_count": 0, "wep_count": 0, "legacy_cipher_count": 0,
        "wpa3_count": 0, "unknown_auth_count": 0, "findings": [],
        "high_count": 0, "medium_count": 0, "low_count": 0, "info_count": 0,
        "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("Wi-Fi 安全体检快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取 WLAN 配置" } else { &text });
        return result;
    }
    let mut warnings = warnings_list(snapshot, "warnings", 300, false);
    let mut findings: Vec<Value> = Vec::new();
    let raw_profiles: Vec<Value> = match snap.get("profiles") {
        Some(Value::Object(_)) => vec![snap.get("profiles").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut profiles: Vec<Value> = Vec::new();
    let mut seen: Vec<(String, String, String, bool, String)> = Vec::new();
    let mut raw_profile_count = 0i64;
    let mut truncated = py_truthy(snap.get("truncated"));
    for raw in &raw_profiles {
        if !raw.is_object() { continue; }
        raw_profile_count += 1;
        let ssid = first_nonempty(raw, &["ssid", "SSID"], 120);
        let mut name = first_nonempty(raw, &["name", "Name"], 120);
        if name.is_empty() { name = ssid.clone(); }
        if name.is_empty() && ssid.is_empty() { continue; }
        let auth = first_nonempty(raw, &["authentication", "auth"], 80);
        let enc = first_nonempty(raw, &["encryption", "enc"], 80);
        let use_one_x = match raw.get("use_one_x") {
            Some(Value::Bool(b)) => *b,
            other => parse_wifi_bool(other),
        };
        let mut mode = casefold(&first_nonempty(raw, &["connection_mode", "mode"], 20));
        let auto_raw = raw.get("auto_connect").and_then(Value::as_bool);
        if mode != "auto" && mode != "manual" {
            mode = match auto_raw {
                Some(true) => "auto".into(),
                Some(false) => "manual".into(),
                None => String::new(),
            };
        }
        let auto_connect = mode == "auto";
        let key_primary = if !ssid.is_empty() { ssid.clone() } else { name.clone() };
        let key = (casefold(&key_primary), casefold(&auth), casefold(&enc), use_one_x, mode.clone());
        if seen.contains(&key) { continue; }
        seen.push(key);
        if profiles.len() >= 100 {
            truncated = true;
            continue;
        }
        let category = classify_wifi_profile(&auth, &enc);
        let mode_label = MODE_LABELS.iter().find(|(m, _)| *m == mode).map(|(_, l)| *l).unwrap_or("未指定");
        profiles.push(json!({
            "name": if !name.is_empty() { name.clone() } else { ssid.clone() },
            "ssid": if !ssid.is_empty() { ssid.clone() } else { name.clone() },
            "authentication": if auth.is_empty() { "未知".into() } else { auth.clone() },
            "encryption": if enc.is_empty() { "未知".into() } else { enc.clone() },
            "use_one_x": use_one_x, "connection_mode": mode,
            "connection_mode_label": mode_label, "auto_connect": auto_connect,
            "category": category
        }));
    }
    if truncated {
        warnings.push("WLAN 配置超过展示上限 100 条，后续配置未分析或未展示".into());
    }
    let cat = |c: &str| profiles.iter().filter(|p| p.get("category").and_then(Value::as_str) == Some(c)).cloned().collect::<Vec<_>>();
    let open_auto: Vec<Value> = cat("open").into_iter().filter(|p| p.get("auto_connect").and_then(Value::as_bool) == Some(true)).collect();
    let open_manual: Vec<Value> = cat("open").into_iter().filter(|p| p.get("auto_connect").and_then(Value::as_bool) == Some(false)).collect();
    let wep = cat("wep");
    let legacy_cipher = cat("legacy_cipher");
    let legacy_wpa = cat("legacy_wpa");
    let unknown = cat("unknown");
    let names_of = |items: &[Value]| -> String {
        let mut labels: Vec<String> = Vec::new();
        for item in items {
            let ssid = item.get("ssid").and_then(Value::as_str).unwrap_or("");
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let label = if !ssid.is_empty() { ssid } else { name };
            if !label.is_empty() && !labels.iter().any(|x| x == label) {
                labels.push(label.to_string());
            }
        }
        let mut text = labels.iter().take(8).cloned().collect::<Vec<_>>().join("、");
        if labels.len() > 8 {
            text.push_str(&format!(" 等 {} 个", labels.len()));
        }
        text
    };
    if !open_auto.is_empty() {
        add_finding(&mut findings, "medium", "wifi_open_auto_connect",
            format!("已保存开放 Wi-Fi 且设为自动连接（{} 个）", open_auto.len()),
            format!("开放网络不提供 Wi-Fi 链路层加密，系统会自动连接同名网络，可能被伪造热点（evil twin）或中间人利用：{}。", names_of(&open_auto)),
            "如非必须，删除不用的开放网络配置或改为手动连接；在公共 Wi-Fi 上优先使用 HTTPS/VPN，并关闭自动连接开放网络。");
    }
    if !open_manual.is_empty() {
        add_finding(&mut findings, "low", "wifi_open_saved",
            format!("已保存开放 Wi-Fi 配置（{} 个）", open_manual.len()),
            format!("以下开放网络已保存为手动连接，未启用链路层加密：{}。", names_of(&open_manual)),
            "确认这些网络仍在使用；不再使用的开放网络建议在系统设置中忘记/删除，连接公共 Wi-Fi 时避免处理敏感登录。");
    }
    if !wep.is_empty() {
        add_finding(&mut findings, "medium", "wifi_wep_saved",
            format!("已保存使用 WEP 的 Wi-Fi 配置（{} 个）", wep.len()),
            format!("WEP 加密存在已知弱点、可被快速破解，等同于不安全的无线链路：{}。", names_of(&wep)),
            "将对应路由器升级为 WPA2-AES 或 WPA3，并删除本机旧的 WEP 网络配置。");
    }
    if !legacy_cipher.is_empty() {
        add_finding(&mut findings, "low", "wifi_tkip_saved",
            format!("已保存使用 TKIP 的 WPA2 配置（{} 个）", legacy_cipher.len()),
            format!("这些 WPA2 配置使用 TKIP 而非 AES/CCMP，属于旧密码学套件：{}。", names_of(&legacy_cipher)),
            "如路由器支持，改用 WPA2-AES 或 WPA3；不再使用时删除旧配置。");
    }
    if !legacy_wpa.is_empty() {
        add_finding(&mut findings, "low", "wifi_wpa1_saved",
            format!("已保存旧版 WPA1 配置（{} 个）", legacy_wpa.len()),
            format!("以下配置使用 WPA1 认证，安全性低于 WPA2/WPA3：{}。", names_of(&legacy_wpa)),
            "升级到 WPA2-AES 或 WPA3，并删除不再使用的旧配置。");
    }
    if !unknown.is_empty() {
        warnings.push(format!("有 {} 个 WLAN 配置的认证/加密方式无法识别，未作风险判定", unknown.len()));
    }
    sort_findings(&mut findings, &["title"]);
    profiles.sort_by(|a, b| {
        let oa = a.get("category").and_then(Value::as_str) != Some("open");
        let ob = b.get("category").and_then(Value::as_str) != Some("open");
        let aa = a.get("auto_connect").and_then(Value::as_bool) != Some(true);
        let ab = b.get("auto_connect").and_then(Value::as_bool) != Some(true);
        let na = {
            let s = a.get("ssid").and_then(Value::as_str).unwrap_or("");
            let n = a.get("name").and_then(Value::as_str).unwrap_or("");
            casefold(if !s.is_empty() { s } else { n })
        };
        let nb = {
            let s = b.get("ssid").and_then(Value::as_str).unwrap_or("");
            let n = b.get("name").and_then(Value::as_str).unwrap_or("");
            casefold(if !s.is_empty() { s } else { n })
        };
        oa.cmp(&ob).then_with(|| aa.cmp(&ab)).then_with(|| na.cmp(&nb))
    });
    let (high, medium, low, info, marked) = find_counts(&findings);
    let auto_connect_count = profiles.iter().filter(|p| p.get("auto_connect").and_then(Value::as_bool) == Some(true)).count();
    let wpa3_count = profiles.iter().filter(|p| p.get("category").and_then(Value::as_str) == Some("wpa3")).count();
    let file_count = py_int(snap.get("file_count")).filter(|v| *v != 0).unwrap_or(raw_profile_count);
    let profiles_dir_present = match snap.get("profiles_dir_present") { Some(v) => py_truthy(Some(v)), None => true };
    result["ok"] = json!(true);
    result["status"] = json!(if high > 0 || medium > 0 { "warn" } else { "ok" });
    result["profiles_dir_present"] = json!(profiles_dir_present);
    result["profiles"] = json!(profiles);
    result["profile_count"] = json!(profiles.len());
    result["raw_profile_count"] = json!(raw_profile_count);
    result["file_count"] = json!(file_count);
    result["truncated"] = json!(truncated);
    result["auto_connect_count"] = json!(auto_connect_count);
    result["open_count"] = json!(open_auto.len() + open_manual.len());
    result["open_auto_count"] = json!(open_auto.len());
    result["wep_count"] = json!(wep.len());
    result["legacy_cipher_count"] = json!(legacy_cipher.len() + legacy_wpa.len());
    result["wpa3_count"] = json!(wpa3_count);
    result["unknown_auth_count"] = json!(unknown.len());
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读解析 WLAN 配置文件中的 SSID、认证/加密方式与连接模式，不读取或输出 Wi-Fi 密码/密钥，不连接/断开网络，不修改 WLAN 配置或注册表。");
    result
}

// ------------------------------------------------------------------ installer_update
fn safe_url_valid(value: Option<&Value>) -> (bool, String) {
    let text = clean_value(value, 400);
    if text.is_empty() {
        return (false, String::new());
    }
    let lower = text.to_lowercase();
    let scheme = if lower.starts_with("http://") { "http" } else if lower.starts_with("https://") { "https" } else {
        return (false, text);
    };
    let rest = &text[scheme.len() + 3..];
    let netloc = rest.split(['/', '?', '#']).next().unwrap_or("");
    if netloc.is_empty() {
        return (false, text);
    }
    (true, text)
}

fn url_display(value: &str) -> String {
    let lower = value.to_lowercase();
    let (scheme, rest) = if lower.starts_with("https://") {
        ("https", &value[8..])
    } else if lower.starts_with("http://") {
        ("http", &value[7..])
    } else {
        return value.to_string();
    };
    let netloc = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = netloc.rsplit('@').next().unwrap_or(netloc);
    let (host, port) = if hostport.starts_with('[') {
        if let Some(end) = hostport.find(']') {
            let h = &hostport[1..end];
            let p = hostport[end + 1..].strip_prefix(':');
            (h.to_string(), p.and_then(|p| p.parse::<u16>().ok()))
        } else {
            return value.to_string();
        }
    } else if let Some(pos) = hostport.rfind(':') {
        let h = &hostport[..pos];
        let p = &hostport[pos + 1..];
        let port = if p.is_empty() { None } else { p.parse::<u16>().ok() };
        (h.to_string(), port)
    } else {
        (hostport.to_string(), None)
    };
    if host.is_empty() {
        return value.to_string();
    }
    let host = host.to_lowercase();
    let hostpart = if host.contains(':') { format!("[{host}]") } else { host };
    match port {
        Some(p) if p != 0 => format!("{scheme}://{hostpart}:{p}"),
        _ => format!("{scheme}://{hostpart}"),
    }
}

pub fn installer_update(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok",
        "hklm_installer_present": false, "hkcu_installer_present": false,
        "always_install_elevated_hklm": null, "always_install_elevated_hkcu": null,
        "always_install_elevated_effective": false,
        "always_install_elevated_label": "未同时启用", "enable_user_control": null,
        "enable_user_control_label": "未配置", "wu_policy_present": false,
        "au_policy_present": false, "wu_server": "", "wu_status_server": "",
        "wu_source_label": "使用 Windows Update 默认", "wu_server_valid": false,
        "wu_status_server_valid": false, "use_wu_server": null,
        "disable_wu_access": null, "do_not_connect_internet_locations": null,
        "no_auto_update": null, "au_options": null, "findings": [],
        "high_count": 0, "medium_count": 0, "low_count": 0, "info_count": 0,
        "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("安装与更新源策略快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取安装与更新源策略" } else { &text });
        return result;
    }
    let warnings = warnings_list(snapshot, "warnings", 300, false);
    let mut findings: Vec<Value> = Vec::new();
    let (hklm_state, hklm_val) = tri_state(snap.get("always_install_elevated_hklm"));
    let (hkcu_state, hkcu_val) = tri_state(snap.get("always_install_elevated_hkcu"));
    let (user_ctrl_state, user_ctrl_val) = tri_state(snap.get("enable_user_control"));
    let mut installer_invalid: Vec<&str> = Vec::new();
    if hklm_state == "invalid" { installer_invalid.push("HKLM AlwaysInstallElevated"); }
    if hkcu_state == "invalid" { installer_invalid.push("HKCU AlwaysInstallElevated"); }
    if user_ctrl_state == "invalid" { installer_invalid.push("EnableUserControl"); }
    if !installer_invalid.is_empty() {
        add_finding(&mut findings, "low", "installer_policy_value_invalid",
            "Windows Installer 策略值异常",
            format!("以下 Installer 策略值不是 0/1：{}；异常值可能被系统忽略。", installer_invalid.join("、")),
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议删除策略值以使用系统默认。");
    }
    let effective = hklm_val == Some(1) && hkcu_val == Some(1);
    if effective {
        add_finding(&mut findings, "high", "always_install_elevated_enabled",
            "AlwaysInstallElevated 已在 HKLM 与 HKCU 同时启用",
            "HKLM 与 HKCU 的 AlwaysInstallElevated 均为 1，Windows Installer 会以 SYSTEM 权限安装 MSI 包；任何本地用户都可利用构造的 MSI 提升到 SYSTEM 权限。",
            "立即删除 HKLM 与 HKCU 下的 AlwaysInstallElevated 策略值（或设为 0），仅在受控测试环境中临时使用。");
    } else if hklm_val == Some(1) || hkcu_val == Some(1) {
        add_finding(&mut findings, "low", "always_install_elevated_partial",
            "AlwaysInstallElevated 仅单侧启用",
            format!("仅在 {} 检测到 AlwaysInstallElevated=1，两侧未同时启用时该提权策略通常不生效，但属于配置残留或误配置。", if hklm_val == Some(1) { "HKLM" } else { "HKCU" }),
            "删除两侧残留的 AlwaysInstallElevated 策略值，保持默认未配置/0。");
    }
    if user_ctrl_val == Some(1) {
        add_finding(&mut findings, "low", "installer_user_control_enabled",
            "Windows Installer 允许用户控制安装选项",
            "EnableUserControl=1 显式允许普通用户更改通常仅管理员可修改的 Windows Installer 安装选项，可能被用于绕过安装限制。",
            "如无明确的受控业务需求，建议删除 EnableUserControl 或设为 0。");
    }
    let mut wu_warnings: Vec<&str> = Vec::new();
    for (name, key) in [
        ("DoNotConnectToWindowsUpdateInternetLocations", "do_not_connect_internet_locations"),
        ("DisableWindowsUpdateAccess", "disable_wu_access"),
        ("NoAutoUpdate", "no_auto_update"),
        ("UseWUServer", "use_wu_server"),
    ] {
        let (state, _) = tri_state(snap.get(key));
        if state == "invalid" { wu_warnings.push(name); }
    }
    if !wu_warnings.is_empty() {
        add_finding(&mut findings, "low", "update_policy_value_invalid",
            "Windows Update 策略值异常",
            format!("以下更新策略值不是 0/1：{}；异常值可能被系统忽略。", wu_warnings.join("、")),
            "检查这些注册表值是否为 0 或 1；如非有意配置，建议恢复默认。");
    }
    let (_, do_not_connect) = tri_state(snap.get("do_not_connect_internet_locations"));
    let (_, disable_access) = tri_state(snap.get("disable_wu_access"));
    let (_, no_auto_update) = tri_state(snap.get("no_auto_update"));
    let (_, use_wu_server) = tri_state(snap.get("use_wu_server"));
    let (wu_server_valid, wu_server_text) = safe_url_valid(snap.get("wu_server"));
    let (wu_status_valid, wu_status_text) = safe_url_valid(snap.get("wu_status_server"));
    let au_options_raw = snap.get("au_options");
    let au_options = py_int(au_options_raw);
    if au_options_raw.is_some_and(|v| !v.is_null()) && !matches!(au_options, Some(2..=5)) {
        add_finding(&mut findings, "low", "update_au_options_invalid",
            "Windows Update 自动更新选项值异常",
            format!("AUOptions 读取值为 {}，不在常见范围 2-5 内，可能未按预期工作。", clean_value(au_options_raw, 40)),
            "检查 AUOptions 是否为 2/3/4/5（通知下载/自动下载通知安装/自动下载并安装/由管理员决定）。");
    }
    if disable_access == Some(1) {
        add_finding(&mut findings, "medium", "wu_access_disabled",
            "Windows Update 用户访问被策略禁用",
            "DisableWindowsUpdateAccess=1 显式阻止用户使用 Windows Update 功能，可能导致普通用户无法手动检查/安装安全更新。",
            "确认是否为集中补丁管理要求；如无集中管理，请删除该策略或设为 0，确保安全更新可正常安装。");
    }
    if no_auto_update == Some(1) {
        add_finding(&mut findings, "low", "wu_auto_update_disabled",
            "自动更新被策略关闭",
            "NoAutoUpdate=1 显式关闭自动更新，补丁需要人工或集中管理工具安装，可能延长漏洞暴露窗口。",
            "确认有可靠的集中补丁管理机制；否则建议删除 NoAutoUpdate 或设为 0，并定期检查更新。");
    }
    if do_not_connect == Some(1) && !wu_server_valid {
        add_finding(&mut findings, "medium", "wu_internet_blocked_without_server",
            "禁止连接 Windows Update 但未配置有效 WSUS 源",
            "DoNotConnectToWindowsUpdateInternetLocations=1 禁止连接 Microsoft Windows Update 在线服务，同时未检测到有效的 WUServer，可能导致本机无法获取安全更新。",
            "如使用 WSUS/更新管理服务器，请配置有效的 WUServer 与 WUStatusServer；否则移除该策略以允许连接 Windows Update。");
    }
    if use_wu_server == Some(1) && !wu_server_valid {
        add_finding(&mut findings, "medium", "wu_use_server_without_url",
            "指定使用 WSUS 但 WUServer 缺失或无效",
            "UseWUServer=1 要求更新客户端使用指定 WSUS，但 WUServer 为空或不是有效的 http/https URL，可能导致更新检查失败。",
            "配置有效的 WUServer（如 http://wsus.example.local）并同步 WUStatusServer，或删除 UseWUServer 策略。");
    } else if (!wu_server_text.is_empty() && !wu_server_valid) || (!wu_status_text.is_empty() && !wu_status_valid) {
        add_finding(&mut findings, "low", "wu_server_url_invalid",
            "Windows Update 源地址格式异常",
            "WUServer/WUStatusServer 不是有效的 http/https URL，可能被系统忽略或导致更新失败。",
            "检查更新源地址是否为完整 URL（包含 http:// 或 https:// 与主机名）；如非有意配置，请删除该策略。");
    }
    let source_label = if !wu_server_valid && !wu_status_valid {
        "使用 Windows Update 默认".to_string()
    } else if wu_server_valid && wu_status_valid && url_display(&wu_server_text) == url_display(&wu_status_text) {
        format!("已配置更新源：{}", url_display(&wu_server_text))
    } else {
        let mut label = format!("更新源：{}", if wu_server_valid { url_display(&wu_server_text) } else { "未配置有效 WUServer".into() });
        if wu_status_valid {
            label.push_str(&format!(" · 状态源：{}", url_display(&wu_status_text)));
        }
        label
    };
    sort_findings(&mut findings, &["title"]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    let user_ctrl_label = match user_ctrl_state {
        "valid" => if user_ctrl_val == Some(1) { "已启用" } else { "已关闭" },
        "invalid" => "值异常",
        _ => "未配置",
    };
    let au_options_out = match au_options {
        Some(v) => json!(v),
        None => if au_options_raw.map(|v| v.is_null()).unwrap_or(true) { Value::Null } else { json!(clean_value(au_options_raw, 40)) },
    };
    result["ok"] = json!(true);
    result["status"] = json!(if high > 0 || medium > 0 { "warn" } else { "ok" });
    result["hklm_installer_present"] = json!(py_truthy(snap.get("hklm_installer_present")));
    result["hkcu_installer_present"] = json!(py_truthy(snap.get("hkcu_installer_present")));
    result["always_install_elevated_hklm"] = json!(hklm_val);
    result["always_install_elevated_hkcu"] = json!(hkcu_val);
    result["always_install_elevated_effective"] = json!(effective);
    result["always_install_elevated_label"] = json!(if effective { "已同时启用" } else if hklm_val == Some(1) || hkcu_val == Some(1) { "仅单侧启用" } else { "未同时启用" });
    result["enable_user_control"] = json!(user_ctrl_val);
    result["enable_user_control_label"] = json!(user_ctrl_label);
    result["wu_policy_present"] = json!(py_truthy(snap.get("wu_policy_present")));
    result["au_policy_present"] = json!(py_truthy(snap.get("au_policy_present")));
    result["wu_server"] = json!(if wu_server_valid { url_display(&wu_server_text) } else { wu_server_text });
    result["wu_status_server"] = json!(if wu_status_valid { url_display(&wu_status_text) } else { wu_status_text });
    result["wu_source_label"] = json!(source_label);
    result["wu_server_valid"] = json!(wu_server_valid);
    result["wu_status_server_valid"] = json!(wu_status_valid);
    result["use_wu_server"] = json!(use_wu_server);
    result["disable_wu_access"] = json!(disable_access);
    result["do_not_connect_internet_locations"] = json!(do_not_connect);
    result["no_auto_update"] = json!(no_auto_update);
    result["au_options"] = au_options_out;
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读检查 Windows Installer 提权策略与 Windows Update 更新源/访问策略；不运行 msiexec、不触发更新、不访问网络、不修改注册表或服务。");
    result
}

// ------------------------------------------------------------------ exploit_mitigation
struct Protection {
    key: &'static str,
    label: &'static str,
    core: bool,
    off_severity: &'static str,
    off_code: &'static str,
    description: &'static str,
    advice: &'static str,
}

const PROTECTIONS: &[Protection] = &[
    Protection { key: "dep", label: "数据执行保护 (DEP)", core: true, off_severity: "high", off_code: "dep_disabled",
        description: "系统级 DEP 被显式关闭，数据页可被作为代码执行，显著削弱漏洞利用缓解。",
        advice: "在“Windows 安全中心 > 应用和浏览器控制 > 漏洞利用防护 > 系统设置”中恢复 DEP 为默认/开启，或移除禁用策略。" },
    Protection { key: "aslr_bottom_up", label: "ASLR 自底向上随机化", core: true, off_severity: "medium", off_code: "aslr_bottom_up_disabled",
        description: "系统级自底向上 ASLR 被显式关闭，模块加载基址可预测性上升。",
        advice: "恢复“强制随机化映像（自底向上）”为默认/开启，移除显式关闭覆盖。" },
    Protection { key: "aslr_high_entropy", label: "ASLR 高熵随机化（64 位）", core: true, off_severity: "medium", off_code: "aslr_high_entropy_disabled",
        description: "系统级高熵 ASLR 被显式关闭，降低 64 位进程地址空间随机化的熵。",
        advice: "恢复“使用高熵 ASLR”为默认/开启，移除显式关闭覆盖。" },
    Protection { key: "sehop", label: "结构化异常处理覆盖保护 (SEHOP)", core: true, off_severity: "medium", off_code: "sehop_disabled",
        description: "系统级 SEHOP 被显式关闭，异常处理链被篡改后更难被拦截。",
        advice: "恢复 SEHOP 为默认/开启，移除显式关闭覆盖。" },
    Protection { key: "aslr_force_relocate", label: "ASLR 强制重定位镜像", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "cfg", label: "控制流保护 (CFG)", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "strict_cfg", label: "严格控制流保护 (Strict CFG)", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "strict_handle", label: "严格句柄检查", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "block_remote_images", label: "阻止远程镜像加载", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "dynamic_code", label: "阻止动态代码生成", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "child_process", label: "禁止创建子进程", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "disable_extension_points", label: "禁用扩展点", core: false, off_severity: "", off_code: "", description: "", advice: "" },
    Protection { key: "user_shadow_stack", label: "用户态影子栈 (CET)", core: false, off_severity: "", off_code: "", description: "", advice: "" },
];

fn parse_mitigation_state(value: Option<&Value>) -> &'static str {
    let Some(value) = value else { return "notset"; };
    match value {
        Value::Null => "notset",
        Value::Bool(b) => if *b { "on" } else { "off" },
        Value::Number(n) => match n.as_i64() {
            Some(1) => "on",
            Some(2) => "off",
            Some(0) => "notset",
            _ => "invalid",
        },
        Value::String(s) => {
            let text: String = casefold(s).chars().filter(|c| !matches!(c, ' ' | '_')).collect();
            match text.as_str() {
                "on" | "enabled" | "enable" | "true" | "1" => "on",
                "off" | "disabled" | "disable" | "false" | "2" => "off",
                "notset" | "unset" | "default" | "0" | "" => "notset",
                _ => "invalid",
            }
        }
        _ => "invalid",
    }
}

fn mitigation_label(state: &str, core: bool) -> &'static str {
    match state {
        "on" => "已显式启用",
        "off" => "已显式关闭",
        "notset" => if core { "未覆盖（Windows 默认启用）" } else { "未配置（系统默认）" },
        _ => "值异常",
    }
}

pub fn exploit_mitigation(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok", "available": false,
        "protections": [], "protection_count": 0, "explicitly_enabled_count": 0,
        "explicitly_disabled_count": 0, "core_enabled_count": 0, "core_disabled_count": 0,
        "unconfigured_count": 0, "invalid_count": 0, "findings": [],
        "high_count": 0, "medium_count": 0, "low_count": 0, "info_count": 0,
        "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("漏洞利用缓解配置快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取系统漏洞利用缓解配置" } else { &text });
        return result;
    }
    let mut warnings = warnings_list(snapshot, "warnings", 300, false);
    if snap.get("available").and_then(Value::as_bool) == Some(false) {
        let detail = {
            let e = clean_value(snap.get("error"), 300);
            if e.is_empty() { "当前系统未提供 Get-ProcessMitigation（需要 Windows 10/11 进程缓解组件）".to_string() } else { e }
        };
        if !warnings.contains(&detail) {
            warnings.push(detail);
        }
        result["ok"] = json!(true);
        result["status"] = json!("ok");
        result["available"] = json!(false);
        result["warnings"] = json!(warnings);
        result["note"] = json!("只读调用系统自带 Get-ProcessMitigation -System；当前组件不可用，未修改任何策略或注册表，也未启动/终止进程。");
        return result;
    }
    let raw_items: Vec<Value> = match snap.get("items") {
        Some(Value::Object(_)) => vec![snap.get("items").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut provided: Map<String, Value> = Map::new();
    for raw in &raw_items {
        if !raw.is_object() { continue; }
        let key = casefold(&first_nonempty(raw, &["key", "name"], 60));
        if !key.is_empty() {
            let value = if raw.get("state").is_some() { raw.get("state").cloned().unwrap_or(Value::Null) } else { raw.get("value").cloned().unwrap_or(Value::Null) };
            provided.insert(key, value);
        }
    }
    for p in PROTECTIONS {
        if !provided.contains_key(p.key) {
            if let Some(v) = snap.get(p.key) {
                provided.insert(p.key.to_string(), v.clone());
            }
        }
    }
    let mut findings: Vec<Value> = Vec::new();
    let mut protections: Vec<Value> = Vec::new();
    let mut invalid_labels: Vec<&str> = Vec::new();
    for p in PROTECTIONS {
        let state = parse_mitigation_state(provided.get(p.key));
        protections.push(json!({
            "key": p.key, "label": p.label, "core": p.core, "state": state,
            "state_label": mitigation_label(state, p.core),
            "explicitly_enabled": state == "on", "explicitly_disabled": state == "off"
        }));
        if state == "invalid" {
            invalid_labels.push(p.label);
            continue;
        }
        if p.core && state == "off" && !p.off_code.is_empty() {
            add_finding(&mut findings, p.off_severity, p.off_code,
                format!("{}被显式关闭", p.label), p.description, p.advice);
        }
    }
    if !invalid_labels.is_empty() {
        add_finding(&mut findings, "low", "mitigation_value_invalid",
            "系统漏洞利用缓解配置值异常",
            format!("以下缓解项返回了无法识别的状态值：{}；无法判断其实际生效状态。", invalid_labels.iter().take(8).cloned().collect::<Vec<_>>().join("、")),
            "可在 Windows 安全中心的漏洞利用防护系统设置中核对，或运行 Get-ProcessMitigation -System 复查。");
    }
    sort_findings(&mut findings, &["title"]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    let count_state = |s: &str| protections.iter().filter(|p| p.get("state").and_then(Value::as_str) == Some(s)).count();
    let count_core = |s: &str| protections.iter().filter(|p| p.get("core").and_then(Value::as_bool) == Some(true) && p.get("state").and_then(Value::as_str) == Some(s)).count();
    result["ok"] = json!(true);
    result["status"] = json!(if high > 0 || medium > 0 { "warn" } else { "ok" });
    result["available"] = json!(true);
    result["protections"] = json!(protections);
    result["protection_count"] = json!(protections.len());
    result["explicitly_enabled_count"] = json!(count_state("on"));
    result["explicitly_disabled_count"] = json!(count_state("off"));
    result["core_enabled_count"] = json!(count_core("on"));
    result["core_disabled_count"] = json!(count_core("off"));
    result["unconfigured_count"] = json!(count_state("notset"));
    result["invalid_count"] = json!(count_state("invalid"));
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读调用系统自带 Get-ProcessMitigation -System；未覆盖/未配置表示使用系统默认，不当作关闭；不修改任何进程缓解策略或注册表，不启动/终止进程。");
    result
}
