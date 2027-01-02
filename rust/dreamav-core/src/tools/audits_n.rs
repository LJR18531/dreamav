//! Rust analyzers for Security Suite batch 1.19:
//! local name-resolution poisoning surfaces (LLMNR / NetBIOS / mDNS) and
//! network discovery / WebDAV client service exposure.
//!
//! Python only collects read-only registry facts and keeps a semantically
//! identical fallback.

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, sort_findings, warnings_list,
};

fn string_field(snapshot: &Value, key: &str, limit: usize) -> String {
    clean_value(snapshot.get(key), limit)
}

fn int_field(snapshot: &Value, key: &str) -> Option<i64> {
    py_int(snapshot.get(key))
}

// ============================================================================
// 1. Name resolution audit (LLMNR / NetBIOS over TCP/IP / mDNS)
// ============================================================================

pub fn name_resolution_audit(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    let mut findings: Vec<Value> = Vec::new();
    let mut llmnr_policy: Option<i64> = None;
    let mut llmnr_state = "not_configured";
    let mut mdns_value: Option<i64> = None;
    let mut mdns_state = "not_configured";
    let mut netbios_enabled: Vec<String> = Vec::new();
    let mut netbios_invalid: Vec<String> = Vec::new();
    let mut netbios_disabled_count = 0i64;
    let mut netbios_default_count = 0i64;

    if !snapshot.get("ok").and_then(Value::as_bool).unwrap_or(true) {
        let err = string_field(snapshot, "error", 400);
        let error = if err.is_empty() {
            "名称解析体检快照读取失败".to_string()
        } else {
            err
        };
        return json!({
            "ok": false, "error": error,
            "llmnr_policy": null, "llmnr_state": "unknown",
            "mdns_value": null, "mdns_state": "unknown",
            "netbios_enabled_count": 0, "netbios_disabled_count": 0,
            "netbios_default_count": 0,
            "status": "ok", "findings": [], "finding_count": 0,
            "high_count": 0, "medium_count": 0, "low_count": 0,
            "warnings": warnings, "generated_at": now,
        });
    }

    let llmnr_raw = snapshot.get("llmnr_policy");
    let llmnr_present = matches!(llmnr_raw, Some(v) if !v.is_null());
    if llmnr_present {
        llmnr_policy = int_field(snapshot, "llmnr_policy");
        match llmnr_policy {
            Some(0) => llmnr_state = "disabled",
            Some(1) => {
                llmnr_state = "enabled";
                add_finding(
                    &mut findings,
                    "low",
                    "llmnr_enabled",
                    "LLMNR 组策略显式启用",
                    "DNSClient\\EnableMulticast=1；LLMNR 组播名称解析可被同网段攻击者伪造响应进行名称投毒。",
                    "如无必须依赖 LLMNR 的旧应用，将 DNSClient\\EnableMulticast 设为 0（禁用 LLMNR）。",
                );
            }
            _ => {
                llmnr_state = "invalid";
                add_finding(
                    &mut findings,
                    "low",
                    "llmnr_policy_invalid_value",
                    "LLMNR 策略取值无法识别",
                    format!(
                        "DNSClient\\EnableMulticast={} 无法识别为 0/1。",
                        clean_value(llmnr_raw, 120)
                    ),
                    "将 DNSClient\\EnableMulticast 设为 0（禁用 LLMNR）或删除该值以使用默认策略。",
                );
            }
        }
    }

    let mdns_raw = snapshot.get("mdns_value");
    let mdns_present = matches!(mdns_raw, Some(v) if !v.is_null());
    if mdns_present {
        mdns_value = int_field(snapshot, "mdns_value");
        match mdns_value {
            Some(0) => mdns_state = "disabled",
            Some(1) => {
                mdns_state = "enabled";
                add_finding(
                    &mut findings,
                    "low",
                    "mdns_enabled",
                    "mDNS 组播名称解析显式启用",
                    "Dnscache\\Parameters\\EnableMdns=1；mDNS 可在本地网络广播主机名与服务信息，扩大局域网暴露面。",
                    "如无本地 mDNS 设备发现需求，将 Dnscache\\Parameters\\EnableMdns 设为 0 或删除该值使用系统默认。",
                );
            }
            _ => {
                mdns_state = "invalid";
                add_finding(
                    &mut findings,
                    "low",
                    "mdns_value_invalid_value",
                    "mDNS 配置取值无法识别",
                    format!(
                        "Dnscache\\Parameters\\EnableMdns={} 无法识别为 0/1。",
                        clean_value(mdns_raw, 120)
                    ),
                    "将 Dnscache\\Parameters\\EnableMdns 设为 0（禁用）或删除该值使用系统默认。",
                );
            }
        }
    }

    if let Some(items) = snapshot.get("netbios_interfaces").and_then(Value::as_array) {
        for item in items {
            let Some(obj) = item.as_object() else { continue };
            let iface_name = clean_value(obj.get("name"), 120);
            let label = if iface_name.is_empty() {
                "未命名接口".to_string()
            } else {
                iface_name
            };
            let raw_opt = obj.get("options");
            let present = matches!(raw_opt, Some(v) if !v.is_null());
            if !present {
                netbios_default_count += 1;
                continue;
            }
            match py_int(raw_opt) {
                Some(1) => netbios_enabled.push(label),
                Some(2) => netbios_disabled_count += 1,
                Some(0) => netbios_default_count += 1,
                Some(_) | None => netbios_invalid.push(label),
            }
        }
    }

    if !netbios_enabled.is_empty() {
        let total = netbios_enabled.len();
        let preview: Vec<String> = netbios_enabled.iter().take(8).cloned().collect();
        let suffix = if total > preview.len() { " 等" } else { "" };
        add_finding(
            &mut findings,
            "low",
            "netbios_explicitly_enabled",
            "NetBIOS over TCP/IP 在部分接口显式启用",
            format!(
                "NetBT\\Parameters\\Interfaces 中有 {total} 个接口 NetbiosOptions=1（显式启用）：{}{}。",
                preview.join("、"),
                suffix
            ),
            "如无旧版局域网 NetBIOS 应用需求，将相关接口的 NetbiosOptions 设为 2（禁用）或 0（随 DHCP 配置）。",
        );
    }
    if !netbios_invalid.is_empty() {
        let total = netbios_invalid.len();
        let preview: Vec<String> = netbios_invalid.iter().take(8).cloned().collect();
        let suffix = if total > preview.len() { " 等" } else { "" };
        add_finding(
            &mut findings,
            "low",
            "netbios_options_invalid_value",
            "NetBIOS 接口配置取值无法识别",
            format!(
                "NetBT\\Parameters\\Interfaces 中有 {total} 个接口 NetbiosOptions 非 0/1/2：{}{}。",
                preview.join("、"),
                suffix
            ),
            "将 NetbiosOptions 设为 0/1/2，或删除异常值后复查网络适配器配置。",
        );
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    json!({
        "ok": true,
        "llmnr_policy": llmnr_policy,
        "llmnr_state": llmnr_state,
        "mdns_value": mdns_value,
        "mdns_state": mdns_state,
        "netbios_enabled_count": netbios_enabled.len(),
        "netbios_disabled_count": netbios_disabled_count,
        "netbios_default_count": netbios_default_count,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 LLMNR 组策略（DNSClient\\EnableMulticast）、mDNS 配置（Dnscache\\Parameters\\EnableMdns）与 NetBT 接口 NetbiosOptions；未配置项按系统默认不告警，仅对显式启用/异常配置给出低关注提示；不修改注册表或网络适配器、不发送 LLMNR/mDNS 查询、不访问网络。",
    })
}

// ============================================================================
// 2. Network discovery / WebDAV client service audit
// ============================================================================

fn service_start_state(raw: Option<&Value>) -> (&'static str, Option<i64>) {
    let present = matches!(raw, Some(v) if !v.is_null());
    if !present {
        return ("absent", None);
    }
    match py_int(raw) {
        None => ("invalid", None),
        Some(2) => ("automatic", Some(2)),
        Some(3) => ("manual", Some(3)),
        Some(4) => ("disabled", Some(4)),
        Some(0) => ("unexpected", Some(0)),
        Some(1) => ("unexpected", Some(1)),
        Some(other) => ("unexpected", Some(other)),
    }
}

pub fn network_discovery_audit(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    let mut findings: Vec<Value> = Vec::new();

    if !snapshot.get("ok").and_then(Value::as_bool).unwrap_or(true) {
        let err = string_field(snapshot, "error", 400);
        let error = if err.is_empty() {
            "网络发现体检快照读取失败".to_string()
        } else {
            err
        };
        return json!({
            "ok": false, "error": error,
            "webclient_start": null, "webclient_state": "unknown",
            "ssdpsrv_start": null, "upnphost_start": null,
            "fdrespub_start": null, "fdphost_start": null,
            "discovery_auto_services": [], "discovery_auto_count": 0,
            "status": "ok", "findings": [], "finding_count": 0,
            "high_count": 0, "medium_count": 0, "low_count": 0,
            "warnings": warnings, "generated_at": now,
        });
    }

    let services = snapshot.get("services").filter(|v| v.is_object());
    let get_raw = |key: &str| -> Option<Value> {
        services.and_then(|obj| obj.get(key)).cloned()
    };

    let raw_webclient = get_raw("WebClient");
    let (webclient_state, webclient_start) = service_start_state(raw_webclient.as_ref());
    match webclient_state {
        "automatic" => add_finding(
            &mut findings,
            "medium",
            "webclient_automatic",
            "WebClient（WebDAV 客户端）服务自动启动",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Start=2（自动）；WebClient 会自动处理 WebDAV/HTTP UNC 路径，扩大远程路径诱导与凭据泄露面。",
            "若无 WebDAV 访问需求，将 WebClient 服务设为手动（3）或禁用（4），避免自动启动。",
        ),
        "unexpected" | "invalid" => {
            let raw_show = raw_webclient
                .as_ref()
                .map(|v| clean_value(Some(v), 80))
                .unwrap_or_default();
            add_finding(
                &mut findings,
                "low",
                "webclient_start_unexpected",
                "WebClient 服务启动类型取值异常",
                format!("WebClient\\Start={raw_show} 不在常规 Win32 服务启动类型 2/3/4 范围内。"),
                "将 WebClient 的 Start 设为 3（手动）或 4（禁用），并复查是否有软件篡改服务配置。",
            );
        }
        _ => {}
    }

    let discovery_keys: [(&str, &str, &str); 4] = [
        ("SSDPSRV", "ssdpsrv", "SSDPSRV"),
        ("upnphost", "upnphost", "upnphost"),
        ("FDResPub", "fdrespub", "FDResPub"),
        ("fdPHost", "fdphost", "fdPHost"),
    ];
    let mut disc_auto: Vec<String> = Vec::new();
    let mut disc_unexpected: Vec<String> = Vec::new();
    let mut disc_starts: Vec<(&str, Option<i64>)> = Vec::new();
    for (key, out_key, label) in discovery_keys {
        let raw = get_raw(key);
        let (state, parsed) = service_start_state(raw.as_ref());
        disc_starts.push((out_key, parsed));
        match state {
            "automatic" => disc_auto.push(label.to_string()),
            "unexpected" | "invalid" => {
                let shown = raw
                    .as_ref()
                    .map(|v| clean_value(Some(v), 80))
                    .unwrap_or_default();
                disc_unexpected.push(format!("{label}={shown}"));
            }
            _ => {}
        }
    }
    if !disc_auto.is_empty() {
        add_finding(
            &mut findings,
            "low",
            "discovery_services_automatic",
            "网络发现相关服务设为自动启动",
            format!(
                "以下网络发现/设备发布服务为自动启动：{}；会增加局域网设备发现与 UPnP/SSDP 暴露面。",
                disc_auto.join("、")
            ),
            "如无家庭组/UPnP 设备发现需求，将上述服务设为手动或禁用，并按需关闭网络发现。",
        );
    }
    if !disc_unexpected.is_empty() {
        add_finding(
            &mut findings,
            "low",
            "discovery_services_start_unexpected",
            "网络发现服务启动类型取值异常",
            format!(
                "以下服务 Start 取值不在常规 Win32 服务范围 2/3/4 内：{}。",
                disc_unexpected.join("、")
            ),
            "核对这些服务的启动配置，非驱动服务建议设为手动（3）或禁用（4）。",
        );
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let total = findings.len();
    if findings.len() > 100 {
        findings.truncate(100);
    }
    let find_start = |name: &str| -> Value {
        disc_starts
            .iter()
            .find(|(k, _)| *k == name)
            .and_then(|(_, v)| *v)
            .map(Value::from)
            .unwrap_or(Value::Null)
    };
    json!({
        "ok": true,
        "webclient_start": webclient_start,
        "webclient_state": webclient_state,
        "ssdpsrv_start": find_start("ssdpsrv"),
        "upnphost_start": find_start("upnphost"),
        "fdrespub_start": find_start("fdrespub"),
        "fdphost_start": find_start("fdphost"),
        "discovery_auto_services": disc_auto,
        "discovery_auto_count": disc_auto.len(),
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": findings,
        "finding_count": total,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 WebClient、SSDPSRV、upnphost、FDResPub、fdPHost 服务 Start 注册表值；未安装/未配置服务不告警，手动/禁用不告警，仅自动启动或异常取值给出提示；不启停服务、不修改注册表、不访问网络、不发起设备发现。",
    })
}
