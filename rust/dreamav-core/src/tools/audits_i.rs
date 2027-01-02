//! Rust analyzers for Security Suite batch 1.14:
//! UAC token/policy audit and SMB protocol/signing audit.
//!
//! Python only collects read-only registry facts and keeps a semantically
//! identical fallback. All rule decisions, aggregation, sorting and limits
//! are produced here from the collected JSON snapshot.

use serde_json::{Value, json};

use super::common::{
    add_finding, clean_value, find_counts, py_int, py_truthy,
    sort_findings, warnings_list,
};

fn section_int(snapshot: &Value, section: &str, key: &str) -> Option<i64> {
    snapshot.get(section).and_then(|v| v.get(key)).and_then(|v| py_int(Some(v)))
}

// ============================================================================
// 1. UAC security audit
// ============================================================================

fn uac_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "enable_lua": null,
        "consent_prompt_behavior_admin": null,
        "consent_prompt_behavior_admin_label": "未知",
        "prompt_on_secure_desktop": null,
        "local_account_token_filter_policy": null,
        "filter_administrator_token": null,
        "enable_virtualization": null,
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

pub fn uac_security(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_value(snapshot.get("error"), 400);
        return uac_error_result(
            if err.is_empty() { "UAC 安全快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let settings = snapshot.get("settings").filter(|v| v.is_object());
    let setting = |name: &str| settings.and_then(|obj| obj.get(name)).and_then(|v| py_int(Some(v)));
    let enable_lua = setting("EnableLUA");
    let consent = setting("ConsentPromptBehaviorAdmin");
    let secure_desktop = setting("PromptOnSecureDesktop");
    let token_filter = setting("LocalAccountTokenFilterPolicy");
    let filter_admin = setting("FilterAdministratorToken");
    let virtualization = setting("EnableVirtualization");
    let consent_label = match consent {
        Some(0) => "不提示直接提升（最弱）",
        Some(1) => "在安全桌面提示凭据",
        Some(2) => "在安全桌面提示同意",
        Some(3) => "提示凭据",
        Some(4) => "提示同意",
        Some(5) => "仅对非 Windows 二进制提示同意",
        _ => "未配置/默认",
    };

    let mut findings: Vec<Value> = Vec::new();
    if enable_lua == Some(0) {
        add_finding(
            &mut findings,
            "high",
            "uac_disabled",
            "用户账户控制（UAC）被关闭",
            "EnableLUA=0；管理员进程将以完整令牌运行，无法通过 UAC 降低权限提升与静默提权风险。",
            "将 EnableLUA 设为 1 并重启；随后检查 ConsentPromptBehaviorAdmin 与 PromptOnSecureDesktop 是否保持安全值。",
        );
    } else {
        if consent == Some(0) {
            add_finding(
                &mut findings,
                "high",
                "uac_admin_no_prompt",
                "管理员提权不提示（自动批准）",
                "ConsentPromptBehaviorAdmin=0；管理员权限请求不会显示 UAC 提示，恶意程序可在无提示下静默提升。",
                "将 ConsentPromptBehaviorAdmin 设为 2（在安全桌面提示同意）或 1（在安全桌面提示凭据）。",
            );
        } else if let Some(v) = consent {
            if !(1..=5).contains(&v) {
                add_finding(
                    &mut findings,
                    "low",
                    "uac_invalid_consent_setting",
                    "管理员 UAC 提示行为配置值异常",
                    format!("ConsentPromptBehaviorAdmin={v}，不是有效的 0-5 配置值。"),
                    "核对 UAC 组策略与本地安全策略，恢复标准的管理员提升提示行为。",
                );
            }
        }
        if secure_desktop == Some(0) {
            add_finding(
                &mut findings,
                "medium",
                "uac_secure_desktop_disabled",
                "UAC 提示未显示在安全桌面",
                "PromptOnSecureDesktop=0；UAC 提示显示在普通桌面，可能被同会话低权限进程伪造、遮挡或自动点击。",
                "将 PromptOnSecureDesktop 设为 1，确保 UAC 提示在独立安全桌面显示。",
            );
        }
        if token_filter == Some(1) {
            add_finding(
                &mut findings,
                "medium",
                "uac_local_account_token_filter_policy_enabled",
                "已启用 LocalAccountTokenFilterPolicy（削弱远程 UAC 令牌过滤）",
                "LocalAccountTokenFilterPolicy=1；远程登录的本地管理员组账户可保留完整管理员令牌，可能被用于横向移动。",
                "除非确有受控的 SMB/管理自动化需求，否则将该值设为 0 或删除；如必须保留，请限制 445/5985 仅对可信来源开放。",
            );
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "enable_lua": enable_lua,
        "consent_prompt_behavior_admin": consent,
        "consent_prompt_behavior_admin_label": consent_label,
        "prompt_on_secure_desktop": secure_desktop,
        "local_account_token_filter_policy": token_filter,
        "filter_administrator_token": filter_admin,
        "enable_virtualization": virtualization,
        "status": status,
        "findings": findings.iter().take(100).cloned().collect::<Vec<_>>(),
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 UAC 开关、管理员提升提示行为、安全桌面提示与远程令牌过滤策略；未配置项按系统默认处理，不修改注册表、不调整 UAC、不发起提权操作、不联网。",
    })
}

// ============================================================================
// 2. SMB protocol / signing audit
// ============================================================================

fn normalize_list_item(text: &str) -> String {
    let filtered: String = text
        .chars()
        .filter(|ch| *ch >= ' ' || *ch == '\t')
        .collect();
    let trimmed = filtered.trim();
    let limited: String = trimmed.chars().take(260).collect();
    limited
        .trim_matches(|ch: char| ch == '\0' || ch.is_whitespace())
        .to_string()
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    match value {
        Some(Value::String(s)) => {
            for part in s.split([',', ';', '\0']) {
                raw.push(normalize_list_item(part));
            }
        }
        Some(Value::Array(items)) => {
            for item in items {
                match item {
                    Value::Null => {}
                    Value::String(s) => raw.push(normalize_list_item(s)),
                    other => {
                        let cleaned = clean_value(Some(other), 260);
                        raw.push(
                            cleaned
                                .trim_matches(|ch: char| ch == '\0' || ch.is_whitespace())
                                .to_string(),
                        );
                    }
                }
            }
        }
        _ => {}
    }
    let mut out: Vec<String> = Vec::new();
    for text in raw {
        if !text.is_empty() && !out.contains(&text) {
            out.push(text);
            if out.len() >= 50 {
                break;
            }
        }
    }
    out
}

fn smb_error_result(error: String, warnings: Vec<String>, now: Value) -> Value {
    json!({
        "ok": false,
        "error": error,
        "server_require_signature": null,
        "server_enable_signature": null,
        "restrict_null_sess_access": null,
        "null_session_pipes": [],
        "null_session_shares": [],
        "server_smb1_enabled": null,
        "workstation_require_signature": null,
        "workstation_enable_signature": null,
        "workstation_allow_insecure_guest_auth": null,
        "policy_allow_insecure_guest_auth": null,
        "allow_insecure_guest_auth": null,
        "allow_insecure_guest_auth_source": "default",
        "workstation_enable_plaintext_password": null,
        "smb1_client_start": null,
        "smb1_client_label": "未知",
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

fn service_label(start: Option<i64>) -> &'static str {
    match start {
        Some(0) => "引导启动",
        Some(1) => "系统启动",
        Some(2) => "自动",
        Some(3) => "手动",
        Some(4) => "已禁用",
        _ => "未知",
    }
}

pub fn smb_protocol(snapshot: &Value) -> Value {
    let now = snapshot.get("generated_at").cloned().unwrap_or(json!(0.0));
    let warnings = warnings_list(snapshot, "warnings", 4096, false);
    if snapshot.get("ok").map(|v| !py_truthy(Some(v))).unwrap_or(false) {
        let err = clean_value(snapshot.get("error"), 400);
        return smb_error_result(
            if err.is_empty() { "SMB 安全快照读取失败".to_string() } else { err },
            warnings,
            now,
        );
    }

    let server_req = section_int(snapshot, "server", "RequireSecuritySignature");
    let server_enable = section_int(snapshot, "server", "EnableSecuritySignature");
    let restrict_null = section_int(snapshot, "server", "RestrictNullSessAccess");
    let null_pipes = string_list(snapshot.get("server").and_then(|v| v.get("NullSessionPipes")));
    let null_shares = string_list(snapshot.get("server").and_then(|v| v.get("NullSessionShares")));
    let server_smb1 = section_int(snapshot, "server", "SMB1");
    let ws_req = section_int(snapshot, "workstation", "RequireSecuritySignature");
    let ws_enable = section_int(snapshot, "workstation", "EnableSecuritySignature");
    let ws_guest = section_int(snapshot, "workstation", "AllowInsecureGuestAuth");
    let ws_plaintext = section_int(snapshot, "workstation", "EnablePlainTextPassword");
    let policy_guest = section_int(snapshot, "policy", "AllowInsecureGuestAuth");
    let smb1_start = snapshot.get("smb1_client_start").and_then(|v| py_int(Some(v)));
    let smb1_label = service_label(smb1_start);

    let (guest_effective, guest_source) = if policy_guest.is_some() {
        (policy_guest, "policy")
    } else if ws_guest.is_some() {
        (ws_guest, "workstation")
    } else {
        (None, "default")
    };

    let mut findings: Vec<Value> = Vec::new();
    if server_req == Some(0) {
        let enable_text = server_enable
            .map(|v| v.to_string())
            .unwrap_or_else(|| "未配置".to_string());
        add_finding(
            &mut findings,
            "medium",
            "smb_server_signing_not_required",
            "SMB 服务端未要求签名",
            format!(
                "RequireSecuritySignature=0（EnableSecuritySignature={enable_text}）；允许未签名的 SMB 会话，存在中间人篡改、中继与会话劫持风险。"
            ),
            "将 LanmanServer\\Parameters\\RequireSecuritySignature 设为 1（或通过组策略要求 SMB 签名），并验证旧客户端兼容性。",
        );
    } else if server_enable == Some(0) {
        add_finding(
            &mut findings,
            "low",
            "smb_server_signing_disabled",
            "SMB 服务端签名支持被显式关闭",
            "EnableSecuritySignature=0；SMB 服务端不会启用消息签名，客户端也无法协商签名保护。",
            "将 LanmanServer\\Parameters\\EnableSecuritySignature 设为 1，并与 RequireSecuritySignature 配合启用。",
        );
    }

    if ws_req == Some(0) {
        let enable_text = ws_enable
            .map(|v| v.to_string())
            .unwrap_or_else(|| "未配置".to_string());
        add_finding(
            &mut findings,
            "medium",
            "smb_client_signing_not_required",
            "SMB 客户端未要求签名",
            format!(
                "LanmanWorkstation RequireSecuritySignature=0（EnableSecuritySignature={enable_text}）；客户端可连接未签名的 SMB 服务端，可能遭受中间人篡改或 NTLM 中继。"
            ),
            "将 LanmanWorkstation\\Parameters\\RequireSecuritySignature 设为 1，并确认文件服务器支持 SMB 签名。",
        );
    } else if ws_enable == Some(0) {
        add_finding(
            &mut findings,
            "low",
            "smb_client_signing_disabled",
            "SMB 客户端签名支持被显式关闭",
            "LanmanWorkstation EnableSecuritySignature=0；客户端无法协商 SMB 消息签名。",
            "将 LanmanWorkstation\\Parameters\\EnableSecuritySignature 设为 1，避免长期使用无签名 SMB 会话。",
        );
    }

    if restrict_null == Some(0) {
        add_finding(
            &mut findings,
            "high",
            "smb_null_session_access_allowed",
            "SMB 服务端允许空会话访问",
            "RestrictNullSessAccess=0；匿名/空会话可能枚举共享与命名管道，扩大信息泄露与攻击面。",
            "将 LanmanServer\\Parameters\\RestrictNullSessAccess 恢复为 1，并检查匿名访问相关策略。",
        );
    }
    if !null_pipes.is_empty() {
        let shown: Vec<&str> = null_pipes.iter().take(8).map(String::as_str).collect();
        add_finding(
            &mut findings,
            "medium",
            "smb_null_session_pipes_exposed",
            "SMB 空会话命名管道暴露",
            format!(
                "NullSessionPipes 非空：{}；匿名会话可尝试访问这些命名管道。",
                shown.join("、")
            ),
            "从 LanmanServer\\Parameters\\NullSessionPipes 移除不需要的管道，仅保留业务必需项并最小权限验证。",
        );
    }
    if !null_shares.is_empty() {
        let shown: Vec<&str> = null_shares.iter().take(8).map(String::as_str).collect();
        add_finding(
            &mut findings,
            "high",
            "smb_null_session_shares_exposed",
            "SMB 空会话共享暴露",
            format!(
                "NullSessionShares 非空：{}；匿名会话可直接访问列出的共享。",
                shown.join("、")
            ),
            "清空 LanmanServer\\Parameters\\NullSessionShares，删除匿名可访问共享并核对共享 ACL。",
        );
    }

    if guest_effective == Some(1) {
        add_finding(
            &mut findings,
            "medium",
            "smb_insecure_guest_auth_enabled",
            "允许不安全的来宾（Guest）登录",
            format!(
                "AllowInsecureGuestAuth=1（来源：{guest_source}）；客户端可无口令访问不安全的 SMB 服务端，易被中间人利用。"
            ),
            "禁用不安全的来宾登录：组策略将 LanmanWorkstation\\AllowInsecureGuestAuth 设为 0，并删除工作站侧非受控值。",
        );
    }
    if ws_plaintext == Some(1) {
        add_finding(
            &mut findings,
            "high",
            "smb_plaintext_password_enabled",
            "SMB 客户端允许发送明文口令",
            "LanmanWorkstation EnablePlainTextPassword=1；连接不支持加密/签名的旧服务端时可能发送明文口令。",
            "将 LanmanWorkstation\\Parameters\\EnablePlainTextPassword 设为 0（或删除），并停用只支持明文口令的旧设备。",
        );
    }
    if server_smb1 == Some(1) {
        add_finding(
            &mut findings,
            "medium",
            "smb1_server_enabled",
            "SMB1 服务端协议被启用",
            "LanmanServer\\Parameters\\SMB1=1；SMB1 协议已过时，缺少现代完整性保护，易受降级与中继攻击。",
            "禁用 SMB1 服务端功能（Set-SmbServerConfiguration -EnableSMB1Protocol $false 或关闭 SMB1 可选功能），并重启相关服务验证。",
        );
    }
    if let Some(start) = smb1_start {
        if (0..=3).contains(&start) {
            add_finding(
                &mut findings,
                "medium",
                "smb1_client_enabled",
                "SMB1 客户端驱动未禁用",
                format!(
                    "mrxsmb10 Start={start}（{smb1_label}）；SMB1 客户端仍可被触发，可能连接恶意 SMB1 服务端并遭受降级攻击。"
                ),
                "关闭 SMB1 客户端可选功能，并确认 mrxsmb10 的 Start=4（已禁用）后重启验证。",
            );
        }
    }

    sort_findings(&mut findings, &[]);
    let (high, medium, low, _info, _marked) = find_counts(&findings);
    let status = if high > 0 || medium > 0 { "warn" } else { "ok" };
    json!({
        "ok": true,
        "server_require_signature": server_req,
        "server_enable_signature": server_enable,
        "restrict_null_sess_access": restrict_null,
        "null_session_pipes": null_pipes,
        "null_session_shares": null_shares,
        "server_smb1_enabled": server_smb1,
        "workstation_require_signature": ws_req,
        "workstation_enable_signature": ws_enable,
        "workstation_allow_insecure_guest_auth": ws_guest,
        "policy_allow_insecure_guest_auth": policy_guest,
        "allow_insecure_guest_auth": guest_effective,
        "allow_insecure_guest_auth_source": guest_source,
        "workstation_enable_plaintext_password": ws_plaintext,
        "smb1_client_start": smb1_start,
        "smb1_client_label": smb1_label,
        "status": status,
        "findings": findings.iter().take(100).cloned().collect::<Vec<_>>(),
        "finding_count": findings.len(),
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "warnings": warnings,
        "generated_at": now,
        "note": "只读体检：读取 SMB 服务端/客户端签名、空会话、来宾登录、明文口令与 SMB1 配置；未配置项按系统默认处理，不枚举或修改共享、不访问网络、不修改注册表、不启停服务、不联网。",
    })
}
