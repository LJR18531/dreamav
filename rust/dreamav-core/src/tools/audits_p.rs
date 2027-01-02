//! Rust analyzers for Security Suite batch 1.21:
//! Windows Script Host / script-association audit and AutoPlay/AutoRun policy
//! hardening audit.
//!
//! Python performs read-only registry collection and keeps a semantically
//! identical fallback.

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, sort_findings, warnings_list,
};

const SCRIPT_HIGH_RISK_HOSTS: &[&str] = &[
    "cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh.exe", "pwsh",
    "wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta",
    "rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32",
    "certutil.exe", "certutil", "bitsadmin.exe", "bitsadmin",
    "wmic.exe", "wmic", "msiexec.exe", "msiexec", "explorer.exe",
    "explorer", "hh.exe",
];

const SCRIPT_HOST_NOTE: &str = "只读体检：读取 Windows Script Host Enabled 本地/组策略设置与 \
.vbs/.vbe/.js/.jse/.wsf/.wsh/.hta 默认宿主关联；不修改注册表、不执行脚本、不联网。";

const AUTORUN_NOTE: &str = "只读体检：读取 HKCU/HKLM 策略中的 NoAutorun、NoDriveTypeAutoRun、\
NoAutoplayfornonVolume 与 AutoPlayHandlers 的 DisableAutoplay 配置；\
不修改策略、不挂载或扫描可移动介质、不联网。";

const AUTORUN_NOT_CONFIGURED_TITLE: &str = "未检测到关闭自动播放/自动运行的策略";
const AUTORUN_NOT_CONFIGURED_DETAIL: &str = "当前未发现 NoAutorun=1、NoDriveTypeAutoRun 可移动介质位（0x04）、\
NoAutoplayfornonVolume=1 或 DisableAutoplay=1 的显式加固配置。";
const AUTORUN_NOT_CONFIGURED_ADVICE: &str = "如无特殊介质业务需求，建议通过组策略关闭自动播放，并对可移动介质禁用自动运行\
（NoDriveTypeAutoRun 至少包含 0x04，常见加固值为 0x95）。";

fn string_field(snapshot: &Value, key: &str, limit: usize) -> String {
    clean_value(snapshot.get(key), limit)
}

fn current_timestamp(snapshot: &Value) -> Value {
    snapshot.get("generated_at").cloned().unwrap_or(json!(0.0))
}

// ============================================================================
// 1. Windows Script Host / script-association audit
// ============================================================================

fn script_first_executable_token(raw: &str) -> String {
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

fn script_is_unsafe_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    let lower = s.to_lowercase();
    if lower.contains("://") {
        return true;
    }
    if ["%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%", "%public%"]
        .iter()
        .any(|token| lower.contains(token))
    {
        return true;
    }
    let norm = lower.replace('/', "\\");
    if norm.starts_with("\\\\") {
        return true;
    }
    ["\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\"]
        .iter()
        .any(|pat| norm.contains(pat))
}

fn script_expected_hosts(ext: &str) -> Option<(&'static str, &'static [&'static str])> {
    match ext {
        ".vbs" | ".vbe" | ".js" | ".jse" | ".wsf" | ".wsh" => {
            Some(("wscript.exe/cscript.exe", &["wscript.exe", "cscript.exe"]))
        }
        ".hta" => Some(("mshta.exe", &["mshta.exe"])),
        _ => None,
    }
}

fn script_error(error: &str, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false, "error": error,
        "wsh_local_hklm": null, "wsh_local_hkcu": null,
        "wsh_policy_hklm": null, "wsh_policy_hkcu": null,
        "wsh_disabled": false,
        "extension_count": 0, "command_count": 0, "user_override_count": 0,
        "status": "ok", "findings": [], "finding_count": 0,
        "high_count": 0, "medium_count": 0, "low_count": 0,
        "warnings": warnings, "generated_at": now,
    })
}

pub fn script_host_audit(snapshot: &Value) -> Value {
    let now = current_timestamp(snapshot);
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !snapshot.get("ok").and_then(Value::as_bool).unwrap_or(true) {
        let err = string_field(snapshot, "error", 400);
        let error = if err.is_empty() {
            "Windows Script Host 体检快照读取失败".to_string()
        } else {
            err
        };
        return script_error(&error, warnings, now);
    }

    let mut findings: Vec<Value> = Vec::new();
    let wsh = snapshot.get("wsh").filter(|v| v.is_object());
    let fields = [
        ("wsh_local_hklm", "local_hklm", "HKLM 本地 WSH 设置"),
        ("wsh_local_hkcu", "local_hkcu", "HKCU 本地 WSH 设置"),
        ("wsh_policy_hklm", "policy_hklm", "HKLM 组策略 WSH 设置"),
        ("wsh_policy_hkcu", "policy_hkcu", "HKCU 组策略 WSH 设置"),
    ];
    let mut values: Vec<Option<i64>> = vec![None; 4];
    let mut wsh_disabled = false;
    for (idx, (_out_key, raw_key, label)) in fields.iter().enumerate() {
        let raw = wsh.and_then(|obj| obj.get(*raw_key));
        let Some(raw) = raw else { continue };
        if raw.is_null() {
            continue;
        }
        let parsed = py_int(Some(raw));
        match parsed {
            Some(v) if v == 0 || v == 1 => {
                values[idx] = Some(v);
                if v == 0 {
                    wsh_disabled = true;
                }
            }
            _ => {
                let raw_text = clean_value(Some(raw), 80);
                add_finding(
                    &mut findings,
                    "low",
                    "wsh_enabled_invalid_value",
                    "Windows Script Host Enabled 配置值异常",
                    format!("{label} Enabled={raw_text} 无法识别为 0/1。"),
                    "检查 Windows Script Host 的 Enabled 值，应为 0（禁用）或 1（启用）。",
                );
            }
        }
    }

    let mut extension_count = 0i64;
    let mut command_count = 0i64;
    let mut user_override_count = 0i64;
    if let Some(extensions) = snapshot.get("extensions").and_then(Value::as_array) {
        for item in extensions {
            let Some(obj) = item.as_object() else { continue };
            let ext = clean_value(obj.get("ext"), 16).to_lowercase();
            let Some((expected_label, expected_hosts)) = script_expected_hosts(&ext) else {
                continue;
            };
            extension_count += 1;
            let progid = clean_value(obj.get("progid"), 160);
            let command = clean_value(obj.get("command"), 512);
            let source = clean_value(obj.get("source"), 16).to_lowercase();
            if source == "user" {
                user_override_count += 1;
            }
            if command.is_empty() {
                continue;
            }
            command_count += 1;
            let host = script_first_executable_token(&command);
            let unsafe_path = script_is_unsafe_path(&command);
            let source_label = if source == "user" {
                "用户级"
            } else if source == "machine" {
                "机器级"
            } else {
                "未知来源"
            };
            let progid_label = if progid.is_empty() { "未记录" } else { &progid };
            let host_label = if host.is_empty() { "未知" } else { &host };
            let host_matches = expected_hosts.contains(&host.as_str());
            if host_matches && !unsafe_path {
                continue;
            }
            if unsafe_path || SCRIPT_HIGH_RISK_HOSTS.contains(&host.as_str()) {
                add_finding(
                    &mut findings,
                    "high",
                    "script_assoc_unsafe_host",
                    "脚本文件关联指向高风险宿主或不可信路径",
                    format!(
                        "{ext} 由{source_label}关联到 ProgID={progid_label}，打开命令为：{command}（宿主：{host_label}）。"
                    ),
                    "核对并恢复脚本文件扩展名的默认关联；检查 HKCU\\Software\\Classes \
与 HKLM\\SOFTWARE\\Classes 下的脚本宿主关联命令。",
                );
            } else {
                add_finding(
                    &mut findings,
                    "low",
                    "script_assoc_host_mismatch",
                    "脚本文件默认打开方式不是 Windows 脚本宿主",
                    format!(
                        "{ext} 由{source_label}关联到 ProgID={progid_label}，打开命令为：{command}（宿主：{host_label}，预期宿主：{expected_label}）。"
                    ),
                    "如非主动设置的编辑器关联，恢复为 wscript.exe/cscript.exe（.hta 为 mshta.exe）并检查写入来源。",
                );
            }
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let finding_count = findings.len() as i64;
    let preview: Vec<Value> = findings.into_iter().take(100).collect();
    json!({
        "ok": true,
        "wsh_local_hklm": values[0],
        "wsh_local_hkcu": values[1],
        "wsh_policy_hklm": values[2],
        "wsh_policy_hkcu": values[3],
        "wsh_disabled": wsh_disabled,
        "extension_count": extension_count,
        "command_count": command_count,
        "user_override_count": user_override_count,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": preview,
        "finding_count": finding_count,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": SCRIPT_HOST_NOTE,
    })
}

// ============================================================================
// 2. AutoPlay / AutoRun policy audit
// ============================================================================

const AUTORUN_LAYERS: &[(&str, &str, &[(&str, &str)])] = &[
    (
        "user_policy",
        "HKCU 策略",
        &[
            ("no_drive_type_autorun", "NoDriveTypeAutoRun"),
            ("no_autorun", "NoAutorun"),
        ],
    ),
    (
        "machine_policy",
        "HKLM 策略",
        &[
            ("no_drive_type_autorun", "NoDriveTypeAutoRun"),
            ("no_autorun", "NoAutorun"),
        ],
    ),
    (
        "modern_policy",
        "HKLM Explorer 策略",
        &[("no_autoplay_for_non_volume", "NoAutoplayfornonVolume")],
    ),
    (
        "user_handlers",
        "HKCU 自动播放处理程序",
        &[("disable_autoplay", "DisableAutoplay")],
    ),
    (
        "machine_handlers",
        "HKLM 自动播放处理程序",
        &[("disable_autoplay", "DisableAutoplay")],
    ),
];

fn autorun_error(error: &str, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false, "error": error,
        "no_drive_type_autorun": null, "no_autorun": null,
        "no_autoplay_for_non_volume": null, "disable_autoplay": null,
        "autorun_removable_disabled": false, "autoplay_policy_disabled": false,
        "status": "ok", "findings": [], "finding_count": 0,
        "high_count": 0, "medium_count": 0, "low_count": 0,
        "warnings": warnings, "generated_at": now,
    })
}

fn invalid_autorun_value(
    findings: &mut Vec<Value>,
    label: &str,
    field_label: &str,
    raw: &Value,
    expected: &str,
) {
    let raw_text = clean_value(Some(raw), 80);
    add_finding(
        findings,
        "low",
        "autorun_policy_invalid_value",
        "自动播放/自动运行策略值异常",
        format!("{label} {field_label}={raw_text} 无法识别为{expected}。"),
        "检查对应策略键值类型与取值（布尔策略应为 0 或 1，NoDriveTypeAutoRun 应为非负整数位掩码）。",
    );
}

pub fn autorun_policy_audit(snapshot: &Value) -> Value {
    let now = current_timestamp(snapshot);
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if !snapshot.get("ok").and_then(Value::as_bool).unwrap_or(true) {
        let err = string_field(snapshot, "error", 400);
        let error = if err.is_empty() {
            "自动播放策略体检快照读取失败".to_string()
        } else {
            err
        };
        return autorun_error(&error, warnings, now);
    }

    let mut findings: Vec<Value> = Vec::new();
    let mut eff_ndta: Option<i64> = None;
    let mut eff_no_autorun: Option<i64> = None;
    let mut eff_nonvolume: Option<i64> = None;
    let mut eff_disable_handler: Option<i64> = None;
    let mut no_autorun_one = false;
    let mut ndta_removable_disabled = false;
    let mut nonvolume_disabled = false;
    let mut handler_disabled = false;

    for (layer_key, layer_label, fields) in AUTORUN_LAYERS {
        let Some(layer) = snapshot.get(*layer_key).and_then(Value::as_object) else {
            continue;
        };
        for (field_key, field_label) in *fields {
            let Some(raw) = layer.get(*field_key) else {
                continue;
            };
            if raw.is_null() {
                continue;
            }
            let parsed = py_int(Some(raw));
            match *field_key {
                "no_drive_type_autorun" => match parsed {
                    Some(value) if value >= 0 => {
                        if eff_ndta.is_none() {
                            eff_ndta = Some(value);
                        }
                        if value & 0x04 != 0 {
                            ndta_removable_disabled = true;
                        } else {
                            add_finding(
                                &mut findings,
                                "medium",
                                "autorun_removable_enabled",
                                "自动运行策略未禁用可移动介质",
                                format!(
                                    "{layer_label} NoDriveTypeAutoRun={value}（0x{value:x}）未设置 0x04 可移动介质位。"
                                ),
                                "在对应策略中将 NoDriveTypeAutoRun 设为包含 0x04 的位掩码（常见加固值 0x95），禁用可移动介质自动运行。",
                            );
                        }
                    }
                    _ => invalid_autorun_value(
                        &mut findings,
                        layer_label,
                        field_label,
                        raw,
                        "非负整数",
                    ),
                },
                "no_autorun" => match parsed {
                    Some(value) if value == 0 || value == 1 => {
                        if eff_no_autorun.is_none() {
                            eff_no_autorun = Some(value);
                        }
                        if value == 0 {
                            add_finding(
                                &mut findings,
                                "medium",
                                "autorun_explicitly_enabled",
                                "策略显式启用自动运行",
                                format!("{layer_label} NoAutorun=0 显式启用自动运行。"),
                                "将 NoAutorun 设为 1（禁用自动运行），并检查该策略写入来源。",
                            );
                        } else {
                            no_autorun_one = true;
                        }
                    }
                    _ => invalid_autorun_value(
                        &mut findings,
                        layer_label,
                        field_label,
                        raw,
                        "0/1",
                    ),
                },
                "no_autoplay_for_non_volume" => match parsed {
                    Some(value) if value == 0 || value == 1 => {
                        if eff_nonvolume.is_none() {
                            eff_nonvolume = Some(value);
                        }
                        if value == 1 {
                            nonvolume_disabled = true;
                        } else {
                            add_finding(
                                &mut findings,
                                "medium",
                                "autoplay_nonvolume_enabled",
                                "非卷设备自动播放未被策略禁用",
                                format!(
                                    "{layer_label} NoAutoplayfornonVolume=0 未禁用非卷设备自动播放。"
                                ),
                                "将 NoAutoplayfornonVolume 设为 1，关闭非卷设备自动播放。",
                            );
                        }
                    }
                    _ => invalid_autorun_value(
                        &mut findings,
                        layer_label,
                        field_label,
                        raw,
                        "0/1",
                    ),
                },
                "disable_autoplay" => match parsed {
                    Some(value) if value == 0 || value == 1 => {
                        if eff_disable_handler.is_none() {
                            eff_disable_handler = Some(value);
                        }
                        if value == 1 {
                            handler_disabled = true;
                        } else {
                            add_finding(
                                &mut findings,
                                "low",
                                "autoplay_handler_not_disabled",
                                "自动播放处理程序未禁用",
                                format!(
                                    "{layer_label} DisableAutoplay=0 未禁用自动播放处理程序。"
                                ),
                                "如无自动播放业务需求，将 DisableAutoplay 设为 1。",
                            );
                        }
                    }
                    _ => invalid_autorun_value(
                        &mut findings,
                        layer_label,
                        field_label,
                        raw,
                        "0/1",
                    ),
                },
                _ => {}
            }
        }
    }

    let removable_disabled = no_autorun_one || ndta_removable_disabled;
    let autoplay_disabled = removable_disabled || nonvolume_disabled || handler_disabled;
    if !autoplay_disabled {
        add_finding(
            &mut findings,
            "low",
            "autoplay_not_configured",
            AUTORUN_NOT_CONFIGURED_TITLE,
            AUTORUN_NOT_CONFIGURED_DETAIL,
            AUTORUN_NOT_CONFIGURED_ADVICE,
        );
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let finding_count = findings.len() as i64;
    let preview: Vec<Value> = findings.into_iter().take(100).collect();
    json!({
        "ok": true,
        "no_drive_type_autorun": eff_ndta,
        "no_autorun": eff_no_autorun,
        "no_autoplay_for_non_volume": eff_nonvolume,
        "disable_autoplay": eff_disable_handler,
        "autorun_removable_disabled": removable_disabled,
        "autoplay_policy_disabled": autoplay_disabled,
        "status": if high > 0 || medium > 0 { "warn" } else { "ok" },
        "findings": preview,
        "finding_count": finding_count,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": AUTORUN_NOTE,
    })
}
