//! Rust implementations of registry/snapshot based Security Suite audits (group A).

use serde_json::{Value, json};

use super::common::{
    add_finding, casefold, clean_field, clean_value, find_counts, get_alias, py_bool,
    py_int, py_truthy, severity_label, sort_findings, warnings_list,
};

// ------------------------------------------------------------------ clock_sync
pub fn clock_sync(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok",
        "service_present": false, "service_start": null, "service_start_label": "未知",
        "service_start_key": "unknown", "sync_type": "", "sync_type_label": "未知",
        "ntp_servers": [], "ntp_server_raw": "", "timezone_name": "", "timezone_standard": "",
        "daylight_disabled": null, "findings": [], "high_count": 0, "medium_count": 0,
        "low_count": 0, "info_count": 0, "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("时间同步配置快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取时间同步注册表配置" } else { &text });
        return result;
    }

    let warnings = warnings_list(snapshot, "warnings", 300, false);
    let service_present = py_truthy_or(snap.get("w32time_present"), true);
    let params_present = py_truthy_or(snap.get("parameters_present"), true);
    let start = py_int(snap.get("start"));
    let (start_key, start_label) = match start {
        Some(0) => ("boot", "引导启动"),
        Some(1) => ("system", "系统启动"),
        Some(2) => ("automatic", "自动"),
        Some(3) => ("manual", "手动"),
        Some(4) => ("disabled", "已禁用"),
        _ => ("unknown", "未知"),
    };
    let sync_raw = clean_value(snap.get("type"), 60);
    let sync_type = casefold(&sync_raw);
    let sync_label = match sync_type.as_str() {
        "ntp" => "外部 NTP 服务器".to_string(),
        "nt5ds" => "域时间层级（NT5DS）".to_string(),
        "allsync" => "全部同步（AllSync）".to_string(),
        "nosync" => "不同步（NoSync）".to_string(),
        _ => if sync_raw.is_empty() { "未配置".to_string() } else { sync_raw.clone() },
    };
    let (ntp_servers, invalid_servers) = parse_ntp_servers(snap.get("ntp_server"));
    let ntp_raw = clean_value(snap.get("ntp_server"), 300);
    let mut findings: Vec<Value> = Vec::new();

    if !service_present {
        add_finding(&mut findings, "medium", "time_service_missing",
            "未找到 Windows 时间服务（W32Time）配置",
            "注册表缺少 W32Time 服务项，系统可能无法自动同步时间，或时间服务被移除/篡改。",
            "确认 W32Time 服务未被恶意删除；如需自动校时，可通过系统设置或 sfc /scannow 修复时间服务。");
    } else if start == Some(4) {
        add_finding(&mut findings, "medium", "time_service_disabled",
            "Windows 时间服务已被禁用",
            "W32Time 服务的启动类型为“已禁用”，系统不会自动同步时间，长期运行后时钟漂移可能影响证书校验与日志时间线。",
            "如无特殊离线需求，建议将 Windows Time 服务恢复为自动启动并检查时间同步配置。");
    } else if start == Some(3) {
        add_finding(&mut findings, "low", "time_service_manual",
            "Windows 时间服务为手动启动",
            "W32Time 启动类型为“手动”，可能由其他校时机制或按需触发启动；若系统依赖自动校时，请确认实际同步仍正常。",
            "若未使用其他校时方式，可将 Windows Time 服务设置为自动启动。");
    } else if let Some(value) = start {
        if ![0, 1, 2].contains(&value) {
            add_finding(&mut findings, "low", "time_service_unknown_start",
                "Windows 时间服务启动类型异常",
                format!("读取到未知的 W32Time 启动类型值：{value}。"),
                "检查服务配置是否被异常修改。");
        }
    }

    if sync_type == "nosync" {
        add_finding(&mut findings, "medium", "time_sync_disabled",
            "时间同步类型配置为 NoSync",
            "W32Time 的 Type 为 NoSync，表示不主动同步时间，系统时钟可能持续漂移。",
            "如需自动校时，请将同步类型改为 NTP（独立设备）或使用域时间层级（域内设备）。");
    } else if (sync_type == "ntp" || sync_type == "allsync") && ntp_servers.is_empty() {
        add_finding(&mut findings, "medium", "ntp_server_missing",
            "已启用外部时间同步但未配置有效 NTP 服务器",
            format!("同步类型为 {sync_label}，但 NtpServer 为空或没有可解析的服务器地址。"),
            "在 Windows 时间设置中配置可靠的时间服务器（例如组织内部 NTP 或 time.windows.com），并确认网络可达。");
    } else if sync_type.is_empty() {
        add_finding(&mut findings, "low", "time_sync_type_missing",
            "未找到时间同步类型配置（Type）",
            "W32Time Parameters 中缺少 Type 值，可能使用了默认行为，也可能是配置被清理/损坏。",
            "检查 W32Time Parameters\\Type 是否为预期值（独立设备通常为 NTP，域内通常为 NT5DS）。");
    }
    if !invalid_servers.is_empty() {
        add_finding(&mut findings, "low", "ntp_server_malformed",
            "NtpServer 中存在格式异常的服务器项",
            format!("以下条目不是合法的主机名/IP 形式，可能无法用于校时：{}", invalid_servers.iter().take(5).cloned().collect::<Vec<_>>().join("、")),
            "在时间设置中重新填写正确的 NTP 服务器地址。");
    }

    let tz_key = clean_value(snap.get("timezone_key_name"), 240);
    let standard_raw = clean_value(snap.get("standard_name"), 240);
    let timezone_name = if !tz_key.is_empty() { tz_key } else {
        clean_value(snap.get("standard_name"), 240)
    };
    let standard_name = if standard_raw.starts_with('@') { String::new() } else { standard_raw };
    let daylight_raw = py_int(snap.get("daylight_disabled"));
    let daylight_disabled = match daylight_raw {
        Some(0) => Some(false),
        Some(1) => Some(true),
        _ => None,
    };
    let pos = py_int(snap.get("max_pos_phase_correction"));
    let neg = py_int(snap.get("max_neg_phase_correction"));
    let unlimited = [0xFFFF_FFFFi64, 0x7FFF_FFFFi64, -1];
    let phase_limited = pos.map(|v| !unlimited.contains(&v) && v > 0 && v < 3600).unwrap_or(false)
        || neg.map(|v| !unlimited.contains(&v) && v > 0 && v < 3600).unwrap_or(false);
    sort_findings(&mut findings, &[]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    result["ok"] = json!(true);
    result["status"] = json!(if medium > 0 || high > 0 { "warn" } else { "ok" });
    result["service_present"] = json!(service_present);
    result["parameters_present"] = json!(params_present);
    result["service_start"] = json!(start);
    result["service_start_key"] = json!(start_key);
    result["service_start_label"] = json!(start_label);
    result["sync_type"] = json!(sync_type);
    result["sync_type_label"] = json!(sync_label);
    result["ntp_servers"] = json!(ntp_servers);
    result["ntp_server_raw"] = json!(ntp_raw);
    result["timezone_name"] = json!(timezone_name);
    result["timezone_standard"] = json!(standard_name);
    result["daylight_disabled"] = json!(daylight_disabled);
    result["phase_correction_limited"] = json!(phase_limited);
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读检查 Windows 时间服务、同步类型与 NTP 服务器注册表配置；不调用 w32tm，不修改服务/时钟/时区，不联网探测 NTP 服务器。");
    result
}

fn py_truthy_or(value: Option<&Value>, default: bool) -> bool {
    match value {
        None => default,
        Some(v) => py_truthy(Some(v)),
    }
}

fn parse_ntp_servers(raw: Option<&Value>) -> (Vec<String>, Vec<String>) {
    let text = clean_value(raw, 600);
    let mut servers: Vec<String> = Vec::new();
    let mut invalid: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for token in text.split_whitespace() {
        let host = token.split(',').next().unwrap_or("").trim();
        if host.is_empty() {
            continue;
        }
        let valid_chars = host.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-' | '[' | ']')
        });
        if !valid_chars || host.starts_with('-') || host.starts_with('.') {
            if !invalid.iter().any(|x| x == host) {
                invalid.push(host.to_string());
            }
            continue;
        }
        let folded = casefold(host);
        if seen.contains(&folded) {
            continue;
        }
        seen.push(folded);
        servers.push(host.chars().take(120).collect());
        if servers.len() >= 16 {
            break;
        }
    }
    (servers, invalid)
}

// ------------------------------------------------------------------ platform_security
pub fn platform_security(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok",
        "secure_boot": "unknown", "secure_boot_label": "未知",
        "vbs_enabled": null, "vbs_label": "未知", "hvci_enabled": null, "hvci_label": "未知",
        "credential_guard_enabled": null, "lsa_ppl": null, "lsa_ppl_label": "未知",
        "platform": {}, "findings": [], "high_count": 0, "medium_count": 0, "low_count": 0,
        "info_count": 0, "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("平台启动安全配置快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取平台启动安全配置" } else { &text });
        return result;
    }
    let warnings = warnings_list(snapshot, "warnings", 300, false);
    let sb_present = match snap.get("secure_boot_present") {
        Some(v) => py_truthy(Some(v)),
        None => snap.get("secure_boot_enabled").map(|v| !v.is_null()).unwrap_or(false),
    };
    let sb_enabled = tri_bool(snap.get("secure_boot_enabled"));
    let (secure_boot, secure_boot_label) = match sb_enabled {
        Some(true) => ("enabled", "已启用"),
        Some(false) => ("disabled", "未启用"),
        None => ("unknown", "未知"),
    };
    let mut findings: Vec<Value> = Vec::new();
    if secure_boot == "disabled" {
        add_finding(&mut findings, "medium", "secure_boot_disabled",
            "安全启动（Secure Boot）未启用",
            "系统固件安全启动处于关闭状态，启动链完整性与引导组件校验保护减弱；这不代表系统已被入侵。",
            "如设备支持 UEFI 且无兼容性限制，可在固件设置中启用 Secure Boot，并确认 BitLocker 恢复密钥可用。");
    }
    let vbs_enabled = tri_bool(snap.get("vbs_enabled"));
    let hvci_enabled = tri_bool(snap.get("hvci_enabled"));
    let credential_guard_enabled = tri_bool(snap.get("credential_guard_enabled"));
    let vbs_label = match vbs_enabled { Some(true) => "已启用", Some(false) => "未启用", None => "未配置或未知" };
    let hvci_label = match hvci_enabled { Some(true) => "已启用", Some(false) => "未启用", None => "未配置或未知" };
    let mut disabled_items: Vec<String> = Vec::new();
    if vbs_enabled != Some(true) {
        disabled_items.push(format!("VBS（基于虚拟化的安全）：{vbs_label}"));
    }
    if hvci_enabled != Some(true) {
        disabled_items.push(format!("HVCI（内存完整性）：{hvci_label}"));
    }
    if !disabled_items.is_empty() {
        add_finding(&mut findings, "low", "virtualization_hardening_disabled",
            "虚拟化安全加固项未全部启用",
            format!("{}。这些是可选加固项，未启用不等于系统存在入侵迹象。", disabled_items.join("；")),
            "如硬件与驱动兼容，可在 Windows 安全中心或组策略中按需启用内核隔离（内存完整性）与 VBS；启用前确认旧驱动/虚拟机软件兼容。");
    }
    let lsa_ppl = py_int(snap.get("lsa_ppl"));
    let lsa_label = match lsa_ppl {
        Some(2) => "已启用（UEFI 锁定）",
        Some(1) => "已启用",
        Some(0) => "未启用",
        _ => "未配置或未知",
    };
    if !matches!(lsa_ppl, Some(1) | Some(2)) {
        add_finding(&mut findings, "low", "lsa_ppl_disabled",
            "LSA 保护（RunAsPPL）未启用",
            "本地安全机构（LSASS）未配置 RunAsPPL 保护，凭据转储类工具更容易读取进程内存；未启用属于常见默认配置，不等于已被攻击。",
            "如第三方安全软件/驱动兼容，可按微软文档启用 LSA 保护（RunAsPPL）；启用后需重启并关注驱动兼容性。");
    }
    let platform = json!({
        "manufacturer": clean_value(snap.get("manufacturer"), 200),
        "product": clean_value(snap.get("product"), 200),
        "bios_version": clean_value(snap.get("bios_version"), 200),
        "bios_date": clean_value(snap.get("bios_date"), 200),
    });
    sort_findings(&mut findings, &[]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    result["ok"] = json!(true);
    result["status"] = json!(if medium > 0 || high > 0 { "warn" } else { "ok" });
    result["secure_boot"] = json!(secure_boot);
    result["secure_boot_present"] = json!(sb_present);
    result["secure_boot_label"] = json!(secure_boot_label);
    result["vbs_enabled"] = json!(vbs_enabled);
    result["vbs_label"] = json!(vbs_label);
    result["hvci_enabled"] = json!(hvci_enabled);
    result["hvci_label"] = json!(hvci_label);
    result["credential_guard_enabled"] = json!(credential_guard_enabled);
    result["lsa_ppl"] = json!(lsa_ppl);
    result["lsa_ppl_label"] = json!(lsa_label);
    result["platform"] = platform;
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读检查安全启动、VBS/内存完整性、LSA 保护与设备固件信息；不调用 bcdedit，不修改固件/注册表/组策略，不启用或关闭任何安全功能。");
    result
}

fn tri_bool(value: Option<&Value>) -> Option<bool> {
    match py_int(value) {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    }
}

// ------------------------------------------------------------------ usb_storage
const KNOWN_STORAGE_SERVICES: &[&str] = &[
    "disk", "cdrom", "floppy", "usbstor", "usbccgp", "usbhub", "storport",
    "ehstorclass", "wudfrd", "partmgr", "volume",
];
const USB_POLICY_NAMES: &[&str] = &["Deny_All", "Deny_Read", "Deny_Write", "Deny_Execute"];

fn parse_class_key(class_key: &str) -> (String, String, String, String) {
    // Equivalent to ^(?i)(?P<kind>[^&]+)&Ven_(?P<vendor>[^&]+)&Prod_(?P<product>[^&]+)(?:&Rev_(?P<rev>[^&]+))?
    let text = clean_value(Some(&json!(class_key)), 240);
    let lower = text.to_lowercase();
    let Some(ven_pos) = lower.find("&ven_") else {
        return (String::new(), String::new(), String::new(), String::new());
    };
    let kind = &text[..ven_pos];
    if kind.is_empty() || kind.contains('&') {
        return (String::new(), String::new(), String::new(), String::new());
    }
    let after_ven = &text[ven_pos + 5..];
    let Some(prod_pos) = after_ven.to_lowercase().find("&prod_") else {
        return (String::new(), String::new(), String::new(), String::new());
    };
    let vendor = &after_ven[..prod_pos];
    if vendor.is_empty() || vendor.contains('&') {
        return (String::new(), String::new(), String::new(), String::new());
    }
    let after_prod = &after_ven[prod_pos + 6..];
    let (product, rev) = match after_prod.to_lowercase().find("&rev_") {
        Some(pos) => (&after_prod[..pos], &after_prod[pos + 5..]),
        None => (after_prod, ""),
    };
    if product.is_empty() || product.contains('&') {
        return (String::new(), String::new(), String::new(), String::new());
    }
    let revision = rev.split('&').next().unwrap_or("");
    (
        kind.chars().take(200).collect(),
        vendor.chars().take(200).collect(),
        product.chars().take(200).collect(),
        revision.chars().take(200).collect(),
    )
}

pub fn usb_storage(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok", "devices": [], "device_count": 0,
        "class_count": 0, "truncated": false, "write_protect": null,
        "write_protect_label": "未知", "removable_policies": {},
        "removable_policy_label": "未知", "nodrive_type_autorun": null, "no_autorun": null,
        "findings": [], "high_count": 0, "medium_count": 0, "low_count": 0,
        "info_count": 0, "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("USB 存储策略快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if text.is_empty() { "无法读取 USB 存储策略配置" } else { &text });
        return result;
    }
    let warnings = warnings_list(snapshot, "warnings", 300, false);
    let raw_devices = snap.get("devices").and_then(Value::as_array);
    let mut devices: Vec<Value> = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut class_keys: Vec<String> = Vec::new();
    let mut invalid_service_rows: Vec<String> = Vec::new();
    if let Some(raw_devices) = raw_devices {
        for raw in raw_devices {
            if !raw.is_object() {
                continue;
            }
            let class_key = clean_field(raw, "class_key", 240);
            let serial = clean_field(raw, "serial", 160);
            let key = (casefold(&class_key), casefold(&serial));
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let (p_kind, p_vendor, p_product, p_rev) = parse_class_key(&class_key);
            let device_kind = default_if_empty(clean_field(raw, "device_kind", 200), p_kind);
            let vendor = default_if_empty(clean_field(raw, "vendor", 200), p_vendor);
            let product = default_if_empty(clean_field(raw, "product", 200), p_product);
            let revision = default_if_empty(clean_field(raw, "revision", 200), p_rev);
            let friendly_name = clean_field(raw, "friendly_name", 200);
            let device_desc = clean_field(raw, "device_desc", 200);
            let manufacturer = clean_field(raw, "manufacturer", 200);
            let service = clean_field(raw, "service", 80);
            let label = [friendly_name.as_str(), product.as_str(), device_desc.as_str(), class_key.as_str()]
                .iter().find(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| "USB 存储设备".to_string());
            let service_cf = casefold(&service);
            if !service_cf.is_empty() && !KNOWN_STORAGE_SERVICES.contains(&service_cf.as_str()) {
                invalid_service_rows.push(format!("{label}（Service={service}）"));
            }
            if !class_key.is_empty() {
                let cf = casefold(&class_key);
                if !class_keys.contains(&cf) {
                    class_keys.push(cf);
                }
            }
            if devices.len() < 200 {
                devices.push(json!({
                    "class_key": class_key, "device_kind": device_kind, "vendor": vendor,
                    "product": product, "revision": revision, "serial": serial,
                    "friendly_name": friendly_name, "device_desc": device_desc,
                    "manufacturer": manufacturer, "service": service, "label": label
                }));
            }
        }
    }

    let wp_raw = snap.get("write_protect");
    let mut write_protect = py_int(wp_raw);
    let wp_present = match snap.get("write_protect_present") {
        Some(v) => py_truthy(Some(v)),
        None => wp_raw.map(|v| !v.is_null()).unwrap_or(false),
    };
    let wp_label: String;
    if !wp_present {
        write_protect = None;
        wp_label = "未配置（系统默认允许读写）".into();
    } else if write_protect == Some(1) {
        wp_label = "已启用（禁止写入）".into();
    } else if write_protect == Some(0) {
        wp_label = "已关闭（允许写入）".into();
    } else {
        wp_label = "值异常".into();
    }

    let mut policies = serde_json::Map::new();
    if let Some(Value::Object(policies_raw)) = snap.get("removable_policies") {
        for name in USB_POLICY_NAMES {
            if let Some(v) = policies_raw.get(*name) {
                if !v.is_null() {
                    policies.insert((*name).to_string(), v.clone());
                }
            }
        }
    }
    let mut policy_labels: Vec<&'static str> = Vec::new();
    let mut invalid_policy_names: Vec<String> = Vec::new();
    for name in USB_POLICY_NAMES {
        let Some(value) = policies.get(*name) else { continue };
        let val = py_int(Some(value));
        if !matches!(val, Some(0) | Some(1)) {
            invalid_policy_names.push(format!("{name}={}", clean_value(Some(value), 40)));
        } else if val == Some(1) {
            policy_labels.push(match *name {
                "Deny_All" => "拒绝所有可移动存储",
                "Deny_Read" => "拒绝读取",
                "Deny_Write" => "拒绝写入",
                "Deny_Execute" => "拒绝执行",
                other => other,
            });
        }
    }
    let removable_policy_label = if !policy_labels.is_empty() {
        policy_labels.join("；")
    } else if !policies.is_empty() {
        "已配置但未启用限制".into()
    } else {
        "未配置".into()
    };

    let mut findings: Vec<Value> = Vec::new();
    if wp_present && wp_raw.is_some_and(|v| !v.is_null()) && !matches!(write_protect, Some(0) | Some(1)) {
        add_finding(&mut findings, "low", "usb_write_protect_invalid",
            "USB 写保护策略值异常",
            format!("StorageDevicePolicies\\WriteProtect 的值为 {}，不是预期的 0 或 1。", clean_value(wp_raw, 40)),
            "检查该注册表值是否被异常软件破坏；需要写保护时请设置为 1。");
    }
    if !invalid_policy_names.is_empty() {
        add_finding(&mut findings, "low", "removable_policy_invalid",
            "可移动存储策略值异常",
            format!("以下策略值不是预期的 0 或 1：{}", invalid_policy_names.iter().take(5).cloned().collect::<Vec<_>>().join("、")),
            "通过组策略或注册表重新设置可移动存储访问策略。");
    }
    if !invalid_service_rows.is_empty() {
        add_finding(&mut findings, "low", "usb_device_unexpected_service",
            "USB 存储设备使用了非预期的驱动服务名",
            format!("以下 USB 存储设备实例的 Service 值不在常见大容量存储服务列表中：{}", invalid_service_rows.iter().take(5).cloned().collect::<Vec<_>>().join("；")),
            "如非特殊存储驱动/厂商工具，建议核对该设备来源与驱动签名。");
    }
    if !devices.is_empty() {
        add_finding(&mut findings, "info", "usb_storage_history",
            format!("发现 {} 条历史 USB 存储设备记录", seen.len()),
            format!("共 {} 个设备类、{} 条实例记录（仅枚举注册表历史，不代表当前已接入，也不读取设备内容）。", class_keys.len(), seen.len()),
            "如发现陌生设备，可结合设备接入时间与文件访问记录排查数据拷贝风险。");
        if wp_label.starts_with("未配置") {
            add_finding(&mut findings, "info", "usb_write_protect_not_configured",
                "USB 存储写保护策略未配置",
                "系统未配置 StorageDevicePolicies\\WriteProtect，默认允许对 USB 存储设备读写；这是 Windows 默认状态，不是入侵迹象。",
                "在需要防止数据被写入/拷贝的环境中，可通过组策略或 WriteProtect=1 启用 USB 写保护。");
        }
    }
    if !policies.is_empty() && !policy_labels.is_empty() && !seen.is_empty() {
        add_finding(&mut findings, "info", "removable_policy_with_history",
            "已配置可移动存储限制但存在历史接入记录",
            format!("当前策略：{removable_policy_label}；注册表中仍保留 {} 条历史设备记录（策略通常不会清除历史枚举项）。", seen.len()),
            "策略已限制访问；历史记录仅用于核对设备来源，不代表当前仍可访问。");
    }
    sort_findings(&mut findings, &[]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    let truncated = py_truthy(snap.get("truncated")) || seen.len() > devices.len();
    result["ok"] = json!(true);
    result["status"] = json!(if medium > 0 || high > 0 { "warn" } else { "ok" });
    result["devices"] = json!(devices);
    result["device_count"] = json!(seen.len());
    result["class_count"] = json!(class_keys.len());
    result["truncated"] = json!(truncated);
    result["write_protect"] = json!(write_protect);
    result["write_protect_label"] = json!(wp_label);
    result["removable_policies"] = Value::Object(policies);
    result["removable_policy_label"] = json!(removable_policy_label);
    result["nodrive_type_autorun"] = snap.get("nodrive_type_autorun").cloned().unwrap_or(Value::Null);
    result["no_autorun"] = snap.get("no_autorun").cloned().unwrap_or(Value::Null);
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读枚举 USBSTOR 注册表历史记录与可移动存储策略；不读取 U 盘内容、不区分当前是否插入、不修改注册表/组策略。");
    result
}

fn default_if_empty(value: String, fallback: String) -> String {
    if value.is_empty() { fallback } else { value }
}

// ------------------------------------------------------------------ local_account
const SYSTEM_ACCOUNT_NAMES: &[&str] = &["defaultaccount", "wdagutilityaccount", "system", "localservice", "networkservice"];

pub fn local_account(snapshot: &Value) -> Value {
    let mut result = json!({
        "ok": false, "error": "", "status": "ok", "users": [], "user_count": 0,
        "truncated": false, "enabled_count": 0, "admin_members": [], "admin_count": 0,
        "findings": [], "high_count": 0, "medium_count": 0, "low_count": 0,
        "info_count": 0, "finding_count": 0, "warnings": [], "note": ""
    });
    let Some(snap) = snapshot.as_object() else {
        result["error"] = json!("本地账户体检快照格式无效");
        return result;
    };
    if snap.get("ok").and_then(Value::as_bool) == Some(false) {
        let raw_warnings: Vec<&Value> = match snap.get("warnings") {
            Some(Value::String(_)) => vec![snap.get("warnings").unwrap()],
            Some(Value::Array(items)) => items.iter().collect(),
            _ => Vec::new(),
        };
        let fallback = raw_warnings.iter().take(2)
            .map(|w| clean_value(Some(w), 200))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>().join("；");
        let text = clean_value(snap.get("error"), 400);
        result["error"] = json!(if !text.is_empty() { text }
            else if !fallback.is_empty() { fallback }
            else { "无法读取本地账户信息".into() });
        return result;
    }
    let warnings = warnings_list(snapshot, "warnings", 300, false);
    let raw_users: Vec<Value> = match snap.get("users") {
        Some(Value::Object(_)) => vec![snap.get("users").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut normalized_users: Vec<Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut total_enabled = 0i64;
    for raw in &raw_users {
        let Some(row) = normalize_user(raw) else { continue };
        let key_raw = {
            let sid = row.get("sid").and_then(Value::as_str).unwrap_or("");
            if !sid.is_empty() { sid.to_string() } else { row.get("name").and_then(Value::as_str).unwrap_or("").to_string() }
        };
        let key = casefold(&key_raw);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        if row.get("enabled").and_then(Value::as_bool) == Some(true) {
            total_enabled += 1;
        }
        if normalized_users.len() < 5000 {
            normalized_users.push(row);
        }
    }
    let users: Vec<Value> = normalized_users.iter().take(200).cloned().collect();
    let raw_admins: Vec<Value> = match snap.get("admin_members") {
        Some(Value::Object(_)) => vec![snap.get("admin_members").unwrap().clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut admins: Vec<Value> = Vec::new();
    let mut seen_admins: Vec<String> = Vec::new();
    for raw in &raw_admins {
        let Some(row) = normalize_admin(raw) else { continue };
        let key_raw = {
            let sid = row.get("sid").and_then(Value::as_str).unwrap_or("");
            if !sid.is_empty() { sid.to_string() } else { row.get("name").and_then(Value::as_str).unwrap_or("").to_string() }
        };
        let key = casefold(&key_raw);
        if seen_admins.contains(&key) {
            continue;
        }
        seen_admins.push(key);
        if admins.len() < 100 {
            admins.push(row);
        }
    }

    let mut findings: Vec<Value> = Vec::new();
    for user in &normalized_users {
        if user.get("enabled").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let name = user.get("name").and_then(Value::as_str).unwrap_or("");
        let sid = user.get("sid").and_then(Value::as_str).unwrap_or("");
        let sid_text = if sid.is_empty() { String::new() } else { format!("（SID {sid}）") };
        let mut push_account = |severity: &str, code: &str, title: String, detail: String, advice: &str| {
            findings.push(json!({
                "severity": severity, "severity_label": severity_label(severity),
                "code": code, "title": title, "detail": detail, "advice": advice, "account": name
            }));
        };
        if user.get("builtin_administrator").and_then(Value::as_bool) == Some(true) {
            push_account("medium", "builtin_administrator_enabled",
                format!("内置 Administrator 账户已启用：{name}"),
                format!("内置管理员账户{name}{sid_text}处于启用状态；默认 Windows 通常禁用该账户以降低口令爆破与横向移动风险。"),
                "如无必须使用内置 Administrator 的场景，建议禁用该账户并确认现有管理员账户使用强密码。");
            continue;
        }
        if user.get("builtin_guest").and_then(Value::as_bool) == Some(true) {
            push_account("medium", "guest_account_enabled",
                format!("内置 Guest 来宾账户已启用：{name}"),
                format!("内置来宾账户{name}{sid_text}处于启用状态，可能允许无密码或来宾身份访问本机共享/资源；Windows 默认通常禁用。"),
                "如无来宾访问需求，建议禁用 Guest 账户并检查共享、远程访问与安全策略。");
            continue;
        }
        if user.get("system_account").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if user.get("password_required").and_then(Value::as_bool) == Some(false) {
            push_account("medium", "password_not_required",
                format!("已启用账户未要求密码：{name}"),
                format!("本地账户{name}处于启用状态且 PasswordRequired=False，可能允许空密码登录；请确认该账户确实设置了密码（若为 Windows Hello/无密码登录，请确认仍符合组织安全策略）。"),
                "为该账户设置强密码，或在确认无需该账户后将其禁用。");
        }
    }
    sort_findings(&mut findings, &["account"]);
    let (high, medium, low, info, marked) = find_counts(&findings);
    result["ok"] = json!(true);
    result["status"] = json!(if medium > 0 || high > 0 { "warn" } else { "ok" });
    result["users"] = json!(users);
    result["user_count"] = json!(seen.len());
    result["truncated"] = json!(seen.len() > users.len());
    result["enabled_count"] = json!(total_enabled);
    result["admin_members"] = json!(admins);
    result["admin_count"] = json!(admins.len());
    result["findings"] = json!(findings);
    result["marked_count"] = json!(marked);
    result["high_count"] = json!(high);
    result["medium_count"] = json!(medium);
    result["low_count"] = json!(low);
    result["info_count"] = json!(info);
    result["finding_count"] = json!(findings.len());
    result["warnings"] = json!(warnings);
    result["note"] = json!("只读枚举本地用户与内置 Administrators 组；不读取密码哈希或明文、不修改账户或口令、不启用/禁用账户、不修改组策略。");
    result
}

fn normalize_user(raw: &Value) -> Option<Value> {
    if !raw.is_object() {
        return None;
    }
    let name = clean_value(get_alias(raw, &["name", "Name"]), 120);
    let sid = clean_value(get_alias(raw, &["sid", "SID", "sID"]), 120);
    if name.is_empty() && sid.is_empty() {
        return None;
    }
    let enabled = py_bool(get_alias(raw, &["enabled", "Enabled"]));
    let password_required = py_bool(get_alias(raw, &["password_required", "PasswordRequired"]));
    let password_changeable = py_bool(get_alias(raw, &["password_changeable", "PasswordChangeable"]));
    let last_logon = match get_alias(raw, &["last_logon", "LastLogon"]) {
        None | Some(Value::Null) => String::new(),
        Some(v) => clean_value(Some(v), 60),
    };
    let display_name = if name.is_empty() { sid.clone() } else { name.clone() };
    let name_cf = casefold(&display_name);
    let builtin_admin = if !sid.is_empty() { sid.ends_with("-500") } else { name_cf == "administrator" };
    let builtin_guest = if !sid.is_empty() { sid.ends_with("-501") } else { name_cf == "guest" };
    Some(json!({
        "name": display_name, "sid": sid, "enabled": enabled,
        "password_required": password_required, "password_changeable": password_changeable,
        "description": clean_value(get_alias(raw, &["description", "Description"]), 200),
        "last_logon": last_logon,
        "builtin_administrator": builtin_admin, "builtin_guest": builtin_guest,
        "system_account": SYSTEM_ACCOUNT_NAMES.contains(&name_cf.as_str())
    }))
}

fn normalize_admin(raw: &Value) -> Option<Value> {
    if !raw.is_object() {
        return None;
    }
    let name = clean_value(get_alias(raw, &["name", "Name"]), 200);
    let sid = clean_value(get_alias(raw, &["sid", "SID"]), 120);
    if name.is_empty() && sid.is_empty() {
        return None;
    }
    let display = if name.is_empty() { sid.clone() } else { name };
    Some(json!({
        "name": display, "sid": sid,
        "object_class": clean_value(get_alias(raw, &["object_class", "ObjectClass"]), 60),
        "principal_source": clean_value(get_alias(raw, &["principal_source", "PrincipalSource"]), 60),
    }))
}
