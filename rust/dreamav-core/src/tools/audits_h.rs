//! Rust analyzers for Security Suite batch 1.13:
//! credential protection audit and application control (AppLocker/WDAC/driver
//! blocklist) audit.
//!
//! Python only collects read-only registry / directory facts and keeps a
//! semantically identical fallback. All rule decisions, aggregation, sorting
//! and limits are produced here from the collected JSON snapshot.

use std::collections::HashSet;

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_field, find_counts, py_int, py_truthy,
    sort_findings, warnings_list,
};

fn to_bool(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(Value::String(s)) => matches!(s.trim().to_lowercase().as_str(), "1" | "true" | "yes"),
        _ => false,
    }
}

fn section_int(snapshot: &Value, section: &str, key: &str) -> Option<i64> {
    snapshot.get(section).and_then(|v| v.get(key)).and_then(|v| py_int(Some(v)))
}

// ============================================================================
// 1. Credential protection audit
// ============================================================================

fn credential_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "wdigest_use_logon_credential": null,
        "lsa_ppl": null,
        "lsa_ppl_boot": null,
        "lm_compatibility_level": null,
        "no_lm_hash": null,
        "restrict_anonymous_sam": null,
        "limit_blank_password_use": null,
        "autologon_enabled": null,
        "default_password_present": false,
        "credssp_oracle": null,
        "credssp_oracle_source": "default",
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings,
        "generated_at": now,
    })
}

pub fn credential_security(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_field(snapshot, "error", 400);
        return credential_error_result(
            if err.is_empty() { "凭据保护快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let wdigest = section_int(snapshot, "wdigest", "UseLogonCredential");
    let lsa_ppl = section_int(snapshot, "lsa", "RunAsPPL");
    let lsa_ppl_boot = section_int(snapshot, "lsa", "RunAsPPLBoot");
    let lm_compat = section_int(snapshot, "lsa", "LmCompatibilityLevel");
    let no_lm_hash = section_int(snapshot, "lsa", "NoLmHash");
    let restrict_anon = section_int(snapshot, "lsa", "RestrictAnonymousSAM");
    let limit_blank = section_int(snapshot, "lsa", "LimitBlankPasswordUse");
    let autologon = section_int(snapshot, "winlogon", "AutoAdminLogon");
    let winlogon = snapshot.get("winlogon").and_then(Value::as_object);
    let default_present = match winlogon {
        Some(map) if map.contains_key("DefaultPasswordPresent") => {
            to_bool(map.get("DefaultPasswordPresent"))
        }
        Some(map) => py_truthy(map.get("DefaultPassword")),
        None => false,
    };
    let credssp_policy = section_int(snapshot, "credssp_policy", "AllowEncryptionOracle");
    let credssp_system = section_int(snapshot, "credssp_system", "AllowEncryptionOracle");
    let (credssp_oracle, credssp_source) = if credssp_policy.is_some() {
        (credssp_policy, "policy")
    } else if credssp_system.is_some() {
        (credssp_system, "system")
    } else {
        (None, "default")
    };

    let mut findings: Vec<Value> = Vec::new();
    if wdigest == Some(1) {
        add_finding(
            &mut findings,
            "high",
            "credential_wdigest_cleartext",
            "WDigest 被配置为缓存明文登录凭据",
            "UseLogonCredential=1；LSASS 内存中可能保留可被凭据窃取工具读取的明文口令。",
            "将 WDigest\\UseLogonCredential 设为 0（或删除该值），并重启后确认不再回退为明文缓存。",
        );
    }
    if lsa_ppl == Some(0) || lsa_ppl_boot == Some(0) {
        let ppl = lsa_ppl.map(|v| v.to_string()).unwrap_or_else(|| "未设置".into());
        let boot = lsa_ppl_boot.map(|v| v.to_string()).unwrap_or_else(|| "未设置".into());
        add_finding(
            &mut findings,
            "medium",
            "credential_lsa_ppl_disabled",
            "LSA 进程保护（RunAsPPL）被显式关闭",
            format!(
                "RunAsPPL={ppl}，RunAsPPLBoot={boot}；关闭后 LSASS 更易被高权限进程读取或注入。"
            ),
            "启用 LSA 保护（将 RunAsPPL 设为 1/2，RunAsPPLBoot 设为 2 并使用 UEFI 锁定时更佳），重启后生效。",
        );
    }
    if let Some(v) = lm_compat {
        if v < 3 {
            add_finding(
                &mut findings,
                "medium",
                "credential_legacy_ntlm",
                "LAN Manager 身份验证级别低于仅 NTLMv2",
                format!("LmCompatibilityLevel={v}（低于 3），仍可能允许弱 NTLM/LM 响应。"),
                "将 LmCompatibilityLevel 设为 5（仅发送 NTLMv2 响应并拒绝 LM/NTLM），确认旧应用兼容性。",
            );
        }
    }
    if no_lm_hash == Some(0) {
        add_finding(
            &mut findings,
            "medium",
            "credential_lm_hash_stored",
            "Windows 仍存储 LAN Manager 哈希",
            "NoLmHash=0；即使未使用 LM 认证，旧 LM 哈希仍可能削弱口令存储安全。",
            "将 NoLmHash 设为 1（禁止存储 LM 哈希），重启后生效。",
        );
    }
    if restrict_anon == Some(0) {
        add_finding(
            &mut findings,
            "medium",
            "credential_anonymous_sam_allowed",
            "匿名枚举 SAM 账户未受限",
            "RestrictAnonymousSAM=0；匿名连接可能枚举本地账户名。",
            "将 RestrictAnonymousSAM 设为 1，并同步检查 RestrictAnonymous 网络访问限制。",
        );
    }
    if limit_blank == Some(0) {
        add_finding(
            &mut findings,
            "high",
            "credential_blank_password_allowed",
            "允许空白口令账户进行本地登录",
            "LimitBlankPasswordUse=0；无口令账户可能被直接交互登录。",
            "将 LimitBlankPasswordUse 设为 1，并清理无口令本地账户。",
        );
    }
    if autologon == Some(1) {
        let extra = if default_present {
            "；同时检测到 Winlogon DefaultPassword 存在值（明文存储）"
        } else {
            ""
        };
        add_finding(
            &mut findings,
            "high",
            "credential_autologon_enabled",
            "Windows 配置了自动登录",
            format!("AutoAdminLogon=1{extra}。自动登录可能将口令保存在注册表或 LSA 秘密中。"),
            "除非受控 Kiosk 场景，否则关闭自动登录并删除 Winlogon DefaultPassword，清理后重启。",
        );
    } else if default_present {
        add_finding(
            &mut findings,
            "high",
            "credential_stored_default_password",
            "Winlogon DefaultPassword 存在明文默认口令值",
            "检测到 Winlogon\\DefaultPassword 非空；即使当前未启用自动登录，也不应保留明文口令。",
            "删除 Winlogon\\DefaultPassword 值并检查 AutoAdminLogon，随后更换相关账户口令。",
        );
    }
    if credssp_oracle == Some(2) {
        add_finding(
            &mut findings,
            "high",
            "credential_credssp_vulnerable",
            "CredSSP 加密 Oracle 修复被设为易受攻击",
            format!(
                "AllowEncryptionOracle=2（来源：{credssp_source}），可能允许 CVE-2018-0886 类降级攻击。"
            ),
            "移除 AllowEncryptionOracle=2，恢复“强制更新客户端”或保持系统已打补丁的默认策略。",
        );
    }
    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "wdigest_use_logon_credential": wdigest,
        "lsa_ppl": lsa_ppl,
        "lsa_ppl_boot": lsa_ppl_boot,
        "lm_compatibility_level": lm_compat,
        "no_lm_hash": no_lm_hash,
        "restrict_anonymous_sam": restrict_anon,
        "limit_blank_password_use": limit_blank,
        "autologon_enabled": autologon,
        "default_password_present": default_present,
        "credssp_oracle": credssp_oracle,
        "credssp_oracle_source": credssp_source,
        "status": status,
        "findings": findings,
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 WDigest、LSA、Winlogon 自动登录与 CredSSP 配置，不输出/不修改任何密码或凭据值，不修改注册表、不调用 LSA/凭据接口、不联网。",
    })
}

// ============================================================================
// 2. Application control (AppLocker / WDAC / driver blocklist) audit
// ============================================================================

fn app_control_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "applocker_configured": false,
        "applocker_types": [],
        "applocker_audit_only": false,
        "app_idsvc_start": null,
        "app_idsvc_label": "未知",
        "wdac_active_policy_count": 0,
        "wdac_dir_present": false,
        "vulnerable_driver_blocklist": null,
        "app_control_configured": false,
        "status": "ok",
        "findings": [],
        "finding_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "warnings": warnings,
        "generated_at": now,
    })
}

pub fn app_control(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_field(snapshot, "error", 400);
        return app_control_error_result(
            if err.is_empty() { "应用控制快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let mut rows: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some(list) = snapshot.get("applocker").and_then(Value::as_array) {
        for item in list {
            if !item.is_object() {
                continue;
            }
            let kind = clean_field(item, "type", 40);
            if kind.is_empty() {
                continue;
            }
            let key = kind.to_lowercase();
            if !seen.insert(key) {
                continue;
            }
            let mode = item.get("enforcement_mode").and_then(|v| py_int(Some(v)));
            let label = match mode {
                Some(0) => "仅审核",
                Some(1) => "强制",
                _ => "未配置/未知",
            };
            rows.push(json!({
                "type": kind,
                "enforcement_mode": mode,
                "mode_label": label,
            }));
            if rows.len() >= 50 {
                break;
            }
        }
    }
    rows.sort_by(|a, b| {
        let ka = a.get("type").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let kb = b.get("type").and_then(Value::as_str).unwrap_or("").to_lowercase();
        ka.cmp(&kb)
    });
    let applocker_configured = !rows.is_empty();
    let applocker_audit_only = !rows.is_empty()
        && rows
            .iter()
            .all(|r| r.get("enforcement_mode").and_then(|v| py_int(Some(v))) == Some(0));

    let app_idsvc_start = snapshot.get("app_idsvc_start").and_then(|v| py_int(Some(v)));
    let service_label = match app_idsvc_start {
        Some(2) => "自动",
        Some(3) => "手动",
        Some(4) => "已禁用",
        _ => "未知",
    };
    let wdac_count = snapshot.get("wdac_active_policy_count")
        .and_then(|v| py_int(Some(v)))
        .map(|v| v.max(0))
        .unwrap_or(0);
    let wdac_dir_present = snapshot.get("wdac_dir_present").map(|v| py_truthy(Some(v))).unwrap_or(false);
    let vdb = snapshot.get("vulnerable_driver_blocklist").and_then(|v| py_int(Some(v)));
    let app_control_configured = applocker_configured || wdac_count > 0;

    let mut findings: Vec<Value> = Vec::new();
    if vdb == Some(0) {
        add_finding(
            &mut findings,
            "medium",
            "driver_blocklist_disabled",
            "易受攻击驱动程序阻止列表被关闭",
            "VulnerableDriverBlocklistEnable=0；已知存在漏洞的第三方驱动可能被加载进内核。",
            "将 CI\\Config\\VulnerableDriverBlocklistEnable 恢复为 1（或删除显式禁用值），重启后生效。",
        );
    }
    if applocker_configured && app_idsvc_start == Some(4) {
        add_finding(
            &mut findings,
            "medium",
            "applocker_service_disabled",
            "已配置 AppLocker 策略但 AppIDSvc 服务被禁用",
            "检测到 SrpV2 策略，但 AppIDSvc Start=4（已禁用），策略将无法正常执行。",
            "将 AppIDSvc 恢复为手动（按需启动）并重启应用身份服务，再核对 AppLocker 策略生效状态。",
        );
    }
    if applocker_audit_only {
        add_finding(
            &mut findings,
            "low",
            "applocker_audit_only",
            "AppLocker 策略全部处于仅审核模式",
            "SrpV2 中所有规则类型的 EnforcementMode 均为 0（仅审核），不会阻止未授权程序运行。",
            "在业务验证完成后将需要执行的规则类型调整为强制模式（EnforcementMode=1）。",
        );
    }
    if !app_control_configured {
        add_finding(
            &mut findings,
            "low",
            "app_control_not_configured",
            "未检测到 AppLocker 或 WDAC 应用程序控制策略",
            "未发现 SrpV2 策略，也没有活动的 WDAC .cip 策略；应用白名单/黑名单控制未启用。",
            "对高价值终端可按需部署 AppLocker 或 WDAC 策略，先审核后强制执行，避免一次性误拦业务软件。",
        );
    }
    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "applocker_configured": applocker_configured,
        "applocker_types": rows,
        "applocker_audit_only": applocker_audit_only,
        "app_idsvc_start": app_idsvc_start,
        "app_idsvc_label": service_label,
        "wdac_active_policy_count": wdac_count,
        "wdac_dir_present": wdac_dir_present,
        "vulnerable_driver_blocklist": vdb,
        "app_control_configured": app_control_configured,
        "status": status,
        "findings": findings,
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 AppLocker 策略模式、AppIDSvc 启动类型、WDAC 活动策略文件数量与易受攻击驱动阻止列表开关，不读取策略内容、不修改策略、不启停服务、不加载驱动、不联网。",
    })
}
