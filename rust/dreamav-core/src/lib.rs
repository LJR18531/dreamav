#![recursion_limit = "512"]

//! DreamAV Rust core: real post-quantum cryptography (ML-KEM-768, ML-DSA-65,
//! hybrid X25519+ML-KEM envelopes, PQ certificates) and fast scan primitives.
//!
//! Two interfaces are exposed:
//!   - C ABI for Python `ctypes` (`dreamav_core_call_json`, `dreamav_read_file_capped`,
//!     `dreamav_sha256_hex`, `dreamav_core_free_string`)
//!   - `dreamav-core` CLI for standalone checks and scripts.

pub mod apiguard;
pub mod cert;
pub mod exploit;
pub mod logs;
pub mod oem;
pub mod pq;
pub mod scan;
pub mod scriptscan;
pub mod traffic;

use std::ffi::CString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use cert::{IssueRequest, SelfSignRequest, VerifyRequest};
use pq::HybridEnvelope;
use scan::ReadCappedError;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const ABI_VERSION: u32 = 1;

fn b64_field(req: &Value, key: &str) -> Result<Vec<u8>, String> {
    let text = req
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("缺少字段 {key}"))?;
    pq::b64d(text)
}

fn b64_opt_field(req: &Value, key: &str) -> Result<Vec<u8>, String> {
    match req.get(key).and_then(Value::as_str) {
        Some(text) if !text.is_empty() => pq::b64d(text),
        _ => Ok(Vec::new()),
    }
}

fn ok_json(result: Value) -> String {
    json!({"ok": true, "backend": "rust", "result": result}).to_string()
}

fn err_json(message: &str) -> String {
    json!({"ok": false, "backend": "rust", "error": message}).to_string()
}

/// Dispatch a single JSON operation. Public so the CLI and tests can use it
/// directly without going through the C ABI.
pub fn call_json(input: &str) -> String {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<Value, String> {
        let req: Value = serde_json::from_str(input).map_err(|e| format!("请求 JSON 无效：{e}"))?;
        let op = req
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| "缺少 op 字段".to_string())?;
        dispatch(op, &req)
    }));
    match outcome {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    }
}

pub fn dispatch(op: &str, req: &Value) -> Result<Value, String> {
    match op {
        "system.info" => Ok(json!({
            "version": VERSION,
            "abi_version": ABI_VERSION,
            "backend": "rust",
            "pq": {
                "kem": "ML-KEM-768 (FIPS 203)",
                "signature": "ML-DSA-65 (FIPS 204)",
                "hybrid": pq::HYBRID_SCHEME,
                "mldsa_scheme": pq::MLDSA_SCHEME,
                "certificate_signature_oid": "2.16.840.1.101.3.4.3.18",
                "ops": ["pq.keygen", "pq.hybrid_seal", "pq.hybrid_open", "pq.mldsa_keygen",
                        "pq.mldsa_sign", "pq.mldsa_verify", "pq.cert_issue", "pq.cert_self_sign",
                        "pq.cert_parse", "pq.cert_verify"],
            },
            "scan": {
                "ops": ["scan.features", "scan.batch_features", "scan.hash"],
                "c_abi": ["dreamav_core_call_json", "dreamav_read_file_capped", "dreamav_sha256_hex", "dreamav_core_free_string"],
            },
            "script": {
                "engine": "rust",
                "ops": ["script.scan"],
                "c_abi": ["dreamav_script_scan", "dreamav_script_analyze"],
                "fallback": "python",
                "max_text_bytes": 8 * 1024 * 1024,
            },
            "traffic": {
                "ops": ["traffic.parse_client_hello", "traffic.extract_certificates", "traffic.parse_http",
                        "traffic.inspect_exploit", "traffic.exploit_rules"],
                "tls_certificate_extraction": "plaintext_handshake_records_only",
                "exploit_rules": exploit::rules().len(),
            },
            "oem": {
                "engine": oem::OEM_ENGINE_NAME,
                "protocol_version": oem::OEM_PROTOCOL_VERSION,
                "ops": ["oem.scan"],
            },
            "apiguard": {
                "schema": apiguard::API_CALL_SCHEMA,
                "event": apiguard::API_CALL_EVENT,
                "backend": "rust",
                "ops": ["apiguard.info", "apiguard.normalize", "apiguard.create",
                        "apiguard.configure", "apiguard.ingest", "apiguard.status",
                        "apiguard.reset", "apiguard.destroy"],
                "detectors": apiguard::DETECTORS,
                "operations": apiguard::API_OPERATIONS,
                "supported_api_count": apiguard::supported_api_names().len(),
            },
            "logs": {
                "formats": ["jsonl_guard", "jsonl_scan", "jsonl_ops", "jsonl_network"],
                "ops": ["log.query_jsonl"],
                "tail_read_bytes": logs::MAX_READ_BYTES,
            },
        })),

        // ------------------------------------------------------------- PQ crypto
        "pq.keygen" => {
            let material = pq::generate_key_material()?;
            Ok(serde_json::to_value(material).map_err(|e| e.to_string())?)
        }
        "pq.mldsa_keygen" => {
            let (private, public) = pq::generate_mldsa_keypair()?;
            Ok(json!({"private": B64.encode(private), "public": B64.encode(public)}))
        }
        "pq.hybrid_seal" => {
            let data = b64_field(req, "data")?;
            let x_public = b64_field(req, "x25519_public")?;
            let ml_public = b64_field(req, "mlkem_public")?;
            let aad = b64_opt_field(req, "aad")?;
            let envelope = pq::seal_hybrid(&data, &x_public, &ml_public, &aad)?;
            Ok(serde_json::to_value(envelope).map_err(|e| e.to_string())?)
        }
        "pq.hybrid_open" => {
            let env_value = req
                .get("envelope")
                .cloned()
                .ok_or_else(|| "缺少 envelope 字段".to_string())?;
            let envelope: HybridEnvelope =
                serde_json::from_value(env_value).map_err(|e| format!("envelope 格式无效：{e}"))?;
            let x_private = b64_field(req, "x25519_private")?;
            let ml_private = b64_field(req, "mlkem_private")?;
            let aad = b64_opt_field(req, "aad")?;
            let plain = pq::open_hybrid(&envelope, &x_private, &ml_private, &aad)?;
            Ok(json!({"data": B64.encode(plain)}))
        }
        "pq.mldsa_sign" => {
            let message = b64_field(req, "message")?;
            let private = b64_field(req, "private")?;
            let signature = pq::mldsa_sign(&message, &private)?;
            Ok(json!({"signature": B64.encode(signature)}))
        }
        "pq.mldsa_verify" => {
            let message = b64_field(req, "message")?;
            let signature = b64_field(req, "signature")?;
            let public = b64_field(req, "public")?;
            let valid = pq::mldsa_verify(&message, &signature, &public)?;
            Ok(json!({"valid": valid}))
        }

        // ------------------------------------------------------------- PQ certificates
        "pq.cert_issue" => {
            let request: IssueRequest =
                serde_json::from_value(req.clone()).map_err(|e| format!("证书签发参数无效：{e}"))?;
            let result = cert::issue_certificate(&request)?;
            Ok(serde_json::to_value(result).map_err(|e| e.to_string())?)
        }
        "pq.cert_self_sign" => {
            let request: SelfSignRequest =
                serde_json::from_value(req.clone()).map_err(|e| format!("证书参数无效：{e}"))?;
            let result = cert::self_sign_certificate(&request)?;
            Ok(serde_json::to_value(result).map_err(|e| e.to_string())?)
        }
        "pq.cert_parse" => {
            let der = req
                .get("der")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 der 字段".to_string())?;
            let info = cert::parse_certificate(der)?;
            Ok(serde_json::to_value(info).map_err(|e| e.to_string())?)
        }
        "pq.cert_verify" => {
            let request: VerifyRequest =
                serde_json::from_value(req.clone()).map_err(|e| format!("证书校验参数无效：{e}"))?;
            let result = cert::verify_certificate(&request)?;
            Ok(serde_json::to_value(result).map_err(|e| e.to_string())?)
        }

        // ------------------------------------------------------------- scan primitives
        "scan.features" => {
            let path = req
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 path 字段".to_string())?;
            let max_prefix = req
                .get("max_scan_prefix")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let result = scan::file_features(path, max_prefix)?;
            Ok(serde_json::to_value(result).map_err(|e| e.to_string())?)
        }
        "scan.batch_features" => {
            let paths: Vec<String> = req
                .get("paths")
                .and_then(Value::as_array)
                .ok_or_else(|| "缺少 paths 数组".to_string())?
                .iter()
                .map(|v| v.as_str().map(|s| s.to_string()).ok_or_else(|| "paths 必须为字符串".to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            if paths.len() > 10_000 {
                return Err("单次批处理最多 10000 个路径".into());
            }
            let max_prefix = req
                .get("max_scan_prefix")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let results = scan::batch_features(&paths, max_prefix);
            Ok(json!({"count": results.len(), "results": results}))
        }
        "scan.hash" => {
            let path = req
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 path 字段".to_string())?;
            let result = scan::hash_file(path)?;
            Ok(serde_json::to_value(result).map_err(|e| e.to_string())?)
        }

        // ------------------------------------------------------------- script rule engine
        "script.scan" => {
            let text = req
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 text 字段".to_string())?;
            let kind = req.get("kind").and_then(Value::as_str).unwrap_or("script");
            scriptscan::scan_text(text, kind)
        }

        // ------------------------------------------------------------- traffic parsing
        "traffic.parse_client_hello" => {
            let raw = b64_field(req, "data_b64")?;
            let info = traffic::parse_client_hello(&raw)?;
            Ok(serde_json::to_value(info).map_err(|e| e.to_string())?)
        }
        "traffic.extract_certificates" => {
            let raw = b64_field(req, "data_b64")?;
            let certs = traffic::extract_tls_certificates(&raw);
            Ok(json!({
                "count": certs.len(),
                "certificates": certs.iter().map(|c| B64.encode(c)).collect::<Vec<_>>(),
            }))
        }
        "traffic.parse_http" => {
            let raw = if req.get("raw_b64").is_some() {
                b64_field(req, "raw_b64")?
            } else {
                req.get("raw")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "缺少 raw_b64 或 raw 字段".to_string())?
                    .as_bytes()
                    .to_vec()
            };
            let direction = req
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("outbound");
            let info = traffic::parse_http(&raw, direction)?;
            Ok(serde_json::to_value(info).map_err(|e| e.to_string())?)
        }

        "traffic.inspect_exploit" => {
            let method = req.get("method").and_then(Value::as_str).unwrap_or("GET");
            let url = req.get("url").and_then(Value::as_str).unwrap_or("");
            let body = req.get("body").and_then(Value::as_str).unwrap_or("");
            let mut pairs: Vec<(&str, &str)> = Vec::new();
            if let Some(obj) = req.get("headers").and_then(Value::as_object) {
                for (key, value) in obj.iter().take(64) {
                    if let Some(text) = value.as_str() {
                        pairs.push((key.as_str(), text));
                    }
                }
            } else if let Some(list) = req.get("headers").and_then(Value::as_array) {
                for item in list.iter().take(64) {
                    if let Some(pair) = item.as_array() {
                        if let (Some(key), Some(value)) = (
                            pair.first().and_then(Value::as_str),
                            pair.get(1).and_then(Value::as_str),
                        ) {
                            pairs.push((key, value));
                        }
                    }
                }
            }
            let report = exploit::inspect_request(method, url, &pairs, body);
            Ok(serde_json::to_value(report).map_err(|e| e.to_string())?)
        }
        "traffic.exploit_rules" => {
            let rules = exploit::rules();
            Ok(json!({"count": rules.len(), "rules": rules}))
        }

        // ------------------------------------------------------------- structured logs
        "log.query_jsonl" => {
            let path = req
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 path 字段".to_string())?;
            let format = req
                .get("format")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 format 字段".to_string())?;
            let query = req.get("query").and_then(Value::as_str).unwrap_or("");
            let level = req.get("level").and_then(Value::as_str).unwrap_or("");
            let category = req.get("category").and_then(Value::as_str).unwrap_or("");
            let tz_offset = req.get("tz_offset").and_then(Value::as_i64).unwrap_or(0);
            let result = logs::query_jsonl(
                path,
                format,
                req.get("lines"),
                req.get("bytes_per_line"),
                query,
                level,
                category,
                req.get("since"),
                req.get("before"),
                tz_offset,
            )?;
            Ok(result)
        }

        // ------------------------------------------------------------- reference OEM engine
        "oem.scan" => {
            let path = req
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 path 字段".to_string())?;
            let result = oem::scan_file(path)?;
            Ok(serde_json::to_value(result).map_err(|e| e.to_string())?)
        }

        // ------------------------------------------------------------- API-level active defense
        other if other.starts_with("apiguard.") => apiguard::dispatch(other, req),

        other => Err(format!("未知操作：{other}")),
    }
}

// --------------------------------------------------------------------- C ABI
static VERSION_CSTR: OnceLock<CString> = OnceLock::new();

#[unsafe(no_mangle)]
pub extern "C" fn dreamav_core_version() -> *const std::os::raw::c_char {
    let value = VERSION_CSTR.get_or_init(|| CString::new(VERSION).unwrap_or_default());
    value.as_ptr()
}

/// Call the JSON dispatcher. Returns a heap-allocated NUL-terminated UTF-8 JSON
/// string; the caller MUST release it with `dreamav_core_free_string`.
///
/// # Safety
/// `input_ptr` must be null or point to `input_len` readable bytes for the
/// duration of this call. The returned pointer must be passed to
/// `dreamav_core_free_string` exactly once, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_core_call_json(
    input_ptr: *const u8,
    input_len: usize,
) -> *mut std::os::raw::c_char {
    let response = if input_ptr.is_null() {
        err_json("输入指针为空")
    } else {
        let bytes = unsafe { std::slice::from_raw_parts(input_ptr, input_len) };
        match std::str::from_utf8(bytes) {
            Ok(text) => call_json(text),
            Err(_) => err_json("请求不是有效的 UTF-8"),
        }
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Free a string returned by `dreamav_core_call_json`.
///
/// # Safety
/// `ptr` must be null or a pointer previously returned by
/// `dreamav_core_call_json` that has not already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_core_free_string(ptr: *mut std::os::raw::c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

/// Direct script scan without JSON request wrapping: the caller passes the
/// already-decoded UTF-8 script text and kind as raw buffers, avoiding the
/// memory/CPU cost of serializing and parsing a multi-megabyte JSON string.
/// Returns a JSON envelope identical to `dreamav_core_call_json` and the
/// pointer must be released with `dreamav_core_free_string`.
///
/// # Safety
/// `text_ptr` must be null when `text_len` is 0, otherwise point to
/// `text_len` readable UTF-8 bytes. `kind_ptr` must be null when `kind_len`
/// is 0, otherwise point to `kind_len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_script_scan(
    text_ptr: *const u8,
    text_len: usize,
    kind_ptr: *const u8,
    kind_len: usize,
) -> *mut std::os::raw::c_char {
    let response = if text_ptr.is_null() && text_len > 0 {
        err_json("脚本内容指针为空")
    } else if kind_ptr.is_null() && kind_len > 0 {
        err_json("脚本类型指针为空")
    } else {
        let text_bytes = if text_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(text_ptr, text_len) }
        };
        let kind_bytes = if kind_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(kind_ptr, kind_len) }
        };
        match (std::str::from_utf8(text_bytes), std::str::from_utf8(kind_bytes)) {
            (Ok(text), Ok(kind)) => {
                let kind = if kind.is_empty() { "script" } else { kind };
                match catch_unwind(AssertUnwindSafe(|| scriptscan::scan_text(text, kind))) {
                    Ok(Ok(value)) => ok_json(value),
                    Ok(Err(err)) => err_json(&err),
                    Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
                }
            }
            (Err(_), _) => err_json("脚本内容不是有效的 UTF-8"),
            (_, Err(_)) => err_json("脚本类型不是有效的 UTF-8"),
        }
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Direct byte-level script analysis: binary magic check, encoding probe,
/// 4M-char truncation, format gates, kind inference and rule scanning all run
/// in Rust without materializing the decoded script in Python. Returns the
/// same JSON envelope as `dreamav_core_call_json`; `handled=false` asks the
/// caller to use the legacy decode path (e.g. cp936/latin-1 inputs).
///
/// # Safety
/// `data_ptr` must be null when `data_len` is 0, otherwise point to
/// `data_len` readable bytes. `suffix_ptr` must be null when `suffix_len`
/// is 0, otherwise point to `suffix_len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_script_analyze(
    data_ptr: *const u8,
    data_len: usize,
    suffix_ptr: *const u8,
    suffix_len: usize,
) -> *mut std::os::raw::c_char {
    let response = if data_ptr.is_null() && data_len > 0 {
        err_json("脚本内容指针为空")
    } else if suffix_ptr.is_null() && suffix_len > 0 {
        err_json("脚本后缀指针为空")
    } else {
        let data_bytes = if data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
        };
        let suffix_bytes = if suffix_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(suffix_ptr, suffix_len) }
        };
        match std::str::from_utf8(suffix_bytes) {
            Ok(suffix) => match catch_unwind(AssertUnwindSafe(|| {
                scriptscan::analyze_bytes(data_bytes, suffix)
            })) {
                Ok(Ok(value)) => ok_json(value),
                Ok(Err(err)) => err_json(&err),
                Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
            },
            Err(_) => err_json("脚本后缀不是有效的 UTF-8"),
        }
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Stream-hash a whole file while copying up to `max_bytes` of its prefix into
/// `out_ptr`. Returns bytes written (>= 0) or a negative error code:
///   -1 open failure, -2 read failure, -3 output buffer too small,
///   -4 SHA output buffer smaller than 64, -5 invalid arguments.
///
/// # Safety
/// `path_ptr` must point to `path_len` readable bytes. `out_ptr` must point to
/// `out_cap` writable bytes, `sha_out` to at least 64 writable bytes, and
/// `truncated_out` must be null or point to one writable byte.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_read_file_capped(
    path_ptr: *const u8,
    path_len: usize,
    max_bytes: u64,
    out_ptr: *mut u8,
    out_cap: usize,
    sha_out: *mut u8,
    sha_cap: usize,
    truncated_out: *mut u8,
) -> i64 {
    if path_ptr.is_null() || out_ptr.is_null() || sha_out.is_null() || sha_cap < 64 {
        return -5;
    }
    let path_bytes = unsafe { std::slice::from_raw_parts(path_ptr, path_len) };
    let Ok(path) = std::str::from_utf8(path_bytes) else {
        return -5;
    };
    let out_slice = if out_cap == 0 {
        &mut [][..]
    } else {
        unsafe { std::slice::from_raw_parts_mut(out_ptr, out_cap) }
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        scan::read_file_capped_into(path, max_bytes, out_slice)
    }));
    let capped = match result {
        Ok(Ok(v)) => v,
        Ok(Err(ReadCappedError::Open(_))) => return -1,
        Ok(Err(ReadCappedError::Read(_))) => return -2,
        Ok(Err(ReadCappedError::BufferTooSmall)) => return -3,
        Err(_) => return -2,
    };
    let sha_bytes = capped.sha256.as_bytes();
    if sha_bytes.len() != 64 {
        return -2;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(sha_bytes.as_ptr(), sha_out, 64);
        if !truncated_out.is_null() {
            *truncated_out = u8::from(capped.truncated);
        }
    }
    capped.bytes_written as i64
}

/// Compute SHA-256 of an in-memory buffer; writes 64 lowercase hex chars.
/// Returns 0 on success or -4/-5 on invalid buffers.
///
/// # Safety
/// `data_ptr` must be null when `data_len` is 0, or point to `data_len`
/// readable bytes. `out_ptr` must point to at least 64 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_sha256_hex(
    data_ptr: *const u8,
    data_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() || out_cap < 64 || (data_ptr.is_null() && data_len > 0) {
        return -5;
    }
    let data = if data_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
    };
    let hex = scan::sha256_hex(data);
    unsafe {
        std::ptr::copy_nonoverlapping(hex.as_ptr(), out_ptr, 64);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn json_dispatch_system_info_and_error() {
        let info: Value = serde_json::from_str(&call_json(r#"{"op":"system.info"}"#)).unwrap();
        assert_eq!(info["ok"], true);
        assert_eq!(info["backend"], "rust");
        assert_eq!(info["result"]["pq"]["signature"], "ML-DSA-65 (FIPS 204)");

        let bad: Value = serde_json::from_str(&call_json(r#"{"op":"nope"}"#)).unwrap();
        assert_eq!(bad["ok"], false);

        let malformed: Value = serde_json::from_str(&call_json("not-json")).unwrap();
        assert_eq!(malformed["ok"], false);
    }

    #[test]
    fn c_abi_roundtrip_and_pq_ops() {
        let req = br#"{"op":"pq.mldsa_keygen"}"#;
        let ptr = unsafe { dreamav_core_call_json(req.as_ptr(), req.len()) };
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(ptr) };
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], true);
        let pk = base64::engine::general_purpose::STANDARD
            .decode(value["result"]["public"].as_str().unwrap())
            .unwrap();
        assert_eq!(pk.len(), 1952);

        let mut out = [0u8; 64];
        let code = unsafe { dreamav_sha256_hex(b"abc".as_ptr(), 3, out.as_mut_ptr(), out.len()) };
        assert_eq!(code, 0);
        let hex = std::str::from_utf8(&out).unwrap();
        assert_eq!(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        let script = b"powershell.exe -NoProfile -EncodedCommand SQBFAFgA";
        let kind = b"ps1";
        let ptr = unsafe {
            dreamav_script_scan(script.as_ptr(), script.len(), kind.as_ptr(), kind.len())
        };
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(ptr) };
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], true);
        let ids: Vec<&str> = value["result"]["signals"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["id"].as_str())
            .collect();
        assert!(ids.contains(&"ps_hidden"), "{ids:?}");

        let bad = unsafe { dreamav_script_scan(ptr::null(), 5, ptr::null(), 0) };
        assert!(!bad.is_null());
        let text = unsafe { CStr::from_ptr(bad) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(bad) };
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], false);

        let raw_script = b"powershell.exe -NoProfile -EncodedCommand SQBFAFgA";
        let raw_suffix = b".ps1";
        let ptr = unsafe {
            dreamav_script_analyze(
                raw_script.as_ptr(),
                raw_script.len(),
                raw_suffix.as_ptr(),
                raw_suffix.len(),
            )
        };
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(ptr) };
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["result"]["handled"], true);
        assert_eq!(value["result"]["kind"], "ps1");
        assert_eq!(value["result"]["encoding"], "utf-8");
    }
}