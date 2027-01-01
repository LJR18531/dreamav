//! Security Suite read-only audit analyzers (Rust-first, Python fallback).
//!
//! Each analyzer receives a JSON snapshot already collected by the thin OS
//! collection layer and returns the complete result object. No analyzer reads
//! the registry, filesystem, network or launches processes on its own.

mod audits_a;
mod audits_b;
mod audits_c;
mod audits_d;
mod common;

use serde_json::{Value, json};

pub const TOOLS: &[&str] = &[
    "clock_sync",
    "platform_security",
    "usb_storage",
    "local_account",
    "connection_audit",
    "eventlog",
    "tls_security",
    "print_security",
    "recovery_readiness",
    "wifi_security",
    "installer_update",
    "exploit_mitigation",
];

pub fn info_json() -> Value {
    json!({
        "engine": "rust",
        "backend": "rust",
        "read_only": true,
        "ops": ["tools.info", "tools.analyze"],
        "tools": TOOLS,
        "tool_count": TOOLS.len(),
        "fallback": "python",
        "note": "Rust 负责分析/判定；操作系统采集层保持只读，缺失或异常时由 Python 同语义回退。",
    })
}

pub fn analyze(tool: &str, snapshot: &Value) -> Result<Value, String> {
    match tool {
        "clock_sync" => Ok(audits_a::clock_sync(snapshot)),
        "platform_security" => Ok(audits_a::platform_security(snapshot)),
        "usb_storage" => Ok(audits_a::usb_storage(snapshot)),
        "local_account" => Ok(audits_a::local_account(snapshot)),
        "connection_audit" => Ok(audits_d::connection_audit(snapshot)),
        "eventlog" => Ok(audits_b::eventlog(snapshot)),
        "tls_security" => Ok(audits_b::tls_security(snapshot)),
        "print_security" => Ok(audits_b::print_security(snapshot)),
        "recovery_readiness" => Ok(audits_b::recovery_readiness(snapshot)),
        "wifi_security" => Ok(audits_c::wifi_security(snapshot)),
        "installer_update" => Ok(audits_c::installer_update(snapshot)),
        "exploit_mitigation" => Ok(audits_c::exploit_mitigation(snapshot)),
        other => Err(format!("未知只读小工具：{other}")),
    }
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "tools.info" => Ok(info_json()),
        "tools.analyze" => {
            let tool = req
                .get("tool")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 tool 字段".to_string())?;
            let snapshot = req.get("snapshot").cloned().unwrap_or(Value::Null);
            analyze(tool, &snapshot)
        }
        other => Err(format!("未知操作：{other}")),
    }
}
