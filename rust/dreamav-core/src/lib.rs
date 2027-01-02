#![recursion_limit = "512"]

//! DreamAV Rust core: real post-quantum cryptography (ML-KEM-768, ML-DSA-65,
//! hybrid X25519+ML-KEM envelopes, PQ certificates) and fast scan primitives.
//!
//! Two interfaces are exposed:
//!   - C ABI for Python `ctypes` (`dreamav_core_call_json`, `dreamav_read_file_capped`,
//!     `dreamav_read_handle_bytes_alloc`, `dreamav_free_bytes`, `dreamav_sha256_hex`,
//!     `dreamav_core_free_string`)
//!   - `dreamav-core` CLI for standalone checks and scripts.

pub mod adaptive;
pub mod apiguard;
pub mod apirules;
pub mod behaviorgraph;
pub mod bootguard;
pub mod cert;
pub mod correlator;
pub mod exploit;
pub mod guardcmd;
mod hash;
pub mod lgbm;
pub mod logs;
pub mod oem;
pub mod pefeatures;
pub mod peimports;
pub mod peinfection;
pub mod peinfo;
pub mod pq;
pub mod realtime;
pub mod realtime_watch;
pub mod scan;
pub mod scriptscan;
pub mod smartguard;
pub mod tools;
pub mod traffic;

mod private_pack {
    include!(concat!(env!("OUT_DIR"), "/private_pack.rs"));
}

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
                "c_abi": ["dreamav_core_call_json", "dreamav_read_file_capped", "dreamav_read_handle_bytes_alloc", "dreamav_free_bytes", "dreamav_sha256_hex", "dreamav_sha256_file_hex", "dreamav_apirules_load_json", "dreamav_pe_nonpe_features", "dreamav_pe_shared_features", "dreamav_pe_entropy_ranges", "dreamav_pe_tables_json", "dreamav_pe_tables_summary_json", "dreamav_pe_feature_tables_json", "dreamav_pe_info_json", "dreamav_guardcmd_match_csv", "dreamav_core_free_string"],
                "nonpe_features": true,
                "shared_features": true,
                "entropy_ranges": true,
                "pe_tables": true,
                "pe_tables_summary": true,
                "pe_feature_tables": true,
                "pe_info": true,
            },
            "script": {
                "engine": "rust",
                "ops": ["script.scan"],
                "c_abi": ["dreamav_script_scan", "dreamav_script_analyze"],
                "fallback": "python",
                "max_text_bytes": 8 * 1024 * 1024,
            },
            "pe_infection": {
                "engine": "rust",
                "ops": ["pe_infection.check"],
                "c_abi": ["dreamav_pe_infection_check"],
                "mode": "conservative_fast_precheck",
                "fallback": "python",
                "variants": ["A", "B", "C", "D", "E"],
            },
            "realtime": realtime::info(),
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
                "c_abi": ["dreamav_apiguard_ingest_json", "dreamav_apiguard_ingest_rules_json", "dreamav_apiguard_event_for_json"],
                "direct_ingest": true,
                "direct_ingest_rules": true,
            },
            "apirules": {
                "backend": "rust",
                "ops": ["apirules.info", "apirules.load", "apirules.evaluate"],
                "c_abi": ["dreamav_apirules_load_json", "dreamav_apirules_evaluate_json"],
                "direct_load": true,
                "direct_evaluate": true,
                "evaluator": "builtin_api_rulepack",
            },
            "logs": {
                "formats": ["jsonl_guard", "jsonl_scan", "jsonl_ops", "jsonl_network"],
                "ops": ["log.query_jsonl"],
                "tail_read_bytes": logs::MAX_READ_BYTES,
            },
            "boot": {
                "schema": bootguard::BOOT_SCHEMA,
                "engine": "rust",
                "ops": ["boot.analyze"],
                "areas": ["mbr", "gpt", "vbr"],
                "read_only": true,
            },
            "guardcmd": guardcmd::info_json(),
            "behaviorgraph": behaviorgraph::info_json(),
            "correlator": correlator::info_json(),
            "adaptive": adaptive::info_json(),
            "smartguard": smartguard::info_json(),
            "tools": tools::info_json(),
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
        "realtime.scan" => realtime::handle_scan(req),
        "realtime.scan_handle" => realtime::handle_scan_handle(req),
        "realtime.info" => Ok(realtime::info()),
        "lgbm.info" => Ok(json!({
            "models": lgbm::model_count(),
            "last_error": lgbm::last_error(),
            "c_abi": ["dreamav_lgbm_load_file", "dreamav_lgbm_info", "dreamav_lgbm_predict", "dreamav_lgbm_free"],
        })),
        "boot.analyze" => bootguard::analyze_request(req),

        // ------------------------------------------------------------- script rule engine
        "script.scan" => {
            let text = req
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "缺少 text 字段".to_string())?;
            let kind = req.get("kind").and_then(Value::as_str).unwrap_or("script");
            scriptscan::scan_text(text, kind)
        }
        "pe_infection.check" => {
            let raw = b64_field(req, "data_b64")?;
            Ok(peinfection::check_json(&raw))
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
        other if other.starts_with("apirules.") => apirules::dispatch(other, req),
        other if other.starts_with("guardcmd.") => guardcmd::dispatch(other, req),
        other if other.starts_with("behaviorgraph.") => behaviorgraph::dispatch(other, req),
        other if other.starts_with("correlator.") => correlator::dispatch(other, req),
        other if other.starts_with("adaptive.") => adaptive::dispatch(other, req),
        other if other.starts_with("smartguard.") => smartguard::dispatch(other, req),
        other if other.starts_with("tools.") => tools::dispatch(other, req),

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

/// Direct command-line rule matcher without JSON request/response wrapping.
///
/// `mode_id`: 0 = first, 1 = sensitive_first, 2 = all.  `disabled` is a
/// newline-separated UTF-8 rule-id list (may be empty).  Returns a compact
/// comma-separated list of matched rule indexes allocated with the same
/// allocator as `dreamav_core_call_json` and released with
/// `dreamav_core_free_string`; returns null on invalid input, engine-not-loaded
/// or panic so the caller can fall back to `guardcmd.match`.
///
/// # Safety
/// `command_ptr` must be null when `command_len` is 0, otherwise point to
/// `command_len` readable UTF-8 bytes. `disabled_ptr` must be null when
/// `disabled_len` is 0, otherwise point to `disabled_len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_guardcmd_match_csv(
    command_ptr: *const u8,
    command_len: usize,
    mode_id: u32,
    disabled_ptr: *const u8,
    disabled_len: usize,
) -> *mut std::os::raw::c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        if command_ptr.is_null() && command_len > 0 {
            return Err("命令行指针为空".to_string());
        }
        if disabled_ptr.is_null() && disabled_len > 0 {
            return Err("禁用规则指针为空".to_string());
        }
        let command_bytes = if command_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(command_ptr, command_len) }
        };
        let disabled_bytes = if disabled_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(disabled_ptr, disabled_len) }
        };
        let command = std::str::from_utf8(command_bytes)
            .map_err(|_| "命令行不是有效的 UTF-8".to_string())?;
        let disabled_text = std::str::from_utf8(disabled_bytes)
            .map_err(|_| "禁用规则不是有效的 UTF-8".to_string())?;
        let disabled: Vec<&str> = disabled_text
            .split('\n')
            .filter(|item| !item.is_empty())
            .collect();
        guardcmd::match_direct_csv(command, mode_id, &disabled)
    }));
    match outcome {
        Ok(Ok(csv)) => CString::new(csv)
            .map(CString::into_raw)
            .unwrap_or(ptr::null_mut()),
        _ => ptr::null_mut(),
    }
}

/// Direct API-rule pack loader: `input` is a UTF-8 JSON object
/// `{"rules":[...]}`. Unlike `dreamav_core_call_json`, this parses the rule
/// payload straight into compact structs (no full `Value` DOM), reducing load
/// time and retained memory for the 761-rule built-in pack. Returns a JSON
/// envelope allocated like `dreamav_core_call_json` and released with
/// `dreamav_core_free_string`.
///
/// # Safety
/// `input_ptr` must be null or point to `input_len` readable bytes for the
/// duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_apirules_load_json(
    input_ptr: *const u8,
    input_len: usize,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if input_ptr.is_null() {
            return Err("输入指针为空".to_string());
        }
        let bytes = unsafe { std::slice::from_raw_parts(input_ptr, input_len) };
        apirules::load_from_json_bytes(bytes)
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Direct in-memory port of the non-PE branch of `PEFeatureExtractor`.
/// Writes 1653 `f32` values into `out_ptr` and metadata into `meta_ptr`.
/// Returns `0` on success, `1` when the input is a PE image (handled by the
/// Python PE branch), `-1` for invalid arguments / short output buffer and
/// `-3` for an internal panic. Never terminates the process.
///
/// # Safety
/// `data_ptr` must point to `data_len` readable bytes (or be null when zero),
/// `out_ptr` must point to at least `out_cap` writable `f32` slots and
/// `meta_ptr` must point to a writable `NonPeFeatureMeta`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_nonpe_features(
    data_ptr: *const u8,
    data_len: usize,
    out_ptr: *mut f32,
    out_cap: usize,
    meta_ptr: *mut pefeatures::NonPeFeatureMeta,
) -> i32 {
    if meta_ptr.is_null() || out_ptr.is_null() || out_cap < pefeatures::FEATURE_DIM {
        return -1;
    }
    if data_ptr.is_null() && data_len > 0 {
        return -1;
    }
    let data: &[u8] = if data_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| pefeatures::non_pe_extract(data)));
    match outcome {
        Ok(Some(features)) => {
            unsafe {
                ptr::copy_nonoverlapping(
                    features.vector.as_ptr(),
                    out_ptr,
                    pefeatures::FEATURE_DIM,
                );
                *meta_ptr = features.meta;
            }
            0
        }
        Ok(None) => {
            unsafe {
                *meta_ptr = pefeatures::NonPeFeatureMeta {
                    handled: 0,
                    dim: pefeatures::FEATURE_DIM as u32,
                    ..Default::default()
                };
            }
            1
        }
        Err(_) => {
            unsafe {
                *meta_ptr = pefeatures::NonPeFeatureMeta {
                    handled: 0,
                    dim: pefeatures::FEATURE_DIM as u32,
                    ..Default::default()
                };
            }
            -3
        }
    }
}

/// Shared PE-branch feature extraction: computes the string/keyword/byte
/// distribution tail (and general entropy) for any input, including PEs.
/// Returns `0` on success, `-1` for invalid arguments, `-3` on panic.
///
/// # Safety
/// `data_ptr` must point to `data_len` readable bytes (or be null when zero),
/// `out_ptr` must point to at least `out_cap` writable `f32` slots and
/// `meta_ptr` must point to a writable `NonPeFeatureMeta`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_shared_features(
    data_ptr: *const u8,
    data_len: usize,
    out_ptr: *mut f32,
    out_cap: usize,
    meta_ptr: *mut pefeatures::NonPeFeatureMeta,
) -> i32 {
    if meta_ptr.is_null() || out_ptr.is_null() || out_cap < pefeatures::FEATURE_DIM {
        return -1;
    }
    if data_ptr.is_null() && data_len > 0 {
        return -1;
    }
    let data: &[u8] = if data_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| pefeatures::shared_extract(data)));
    match outcome {
        Ok(features) => {
            unsafe {
                ptr::copy_nonoverlapping(
                    features.vector.as_ptr(),
                    out_ptr,
                    pefeatures::FEATURE_DIM,
                );
                *meta_ptr = features.meta;
            }
            0
        }
        Err(_) => {
            unsafe {
                *meta_ptr = pefeatures::NonPeFeatureMeta {
                    handled: 0,
                    dim: pefeatures::FEATURE_DIM as u32,
                    ..Default::default()
                };
            }
            -3
        }
    }
}

/// Shared C ABI entry for PE import/export table JSON helpers.
///
/// # Safety
/// `data_ptr` must point to `data_len` readable bytes (or be null when zero);
/// `sections_ptr` must point to `section_count * 4` readable `u32` values (or
/// be null when zero).
unsafe fn pe_tables_json_impl(
    data_ptr: *const u8,
    data_len: usize,
    sections_ptr: *const u32,
    section_count: usize,
    size_of_headers: u32,
    is64: u32,
    mode: u8,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Value, String> {
        if data_ptr.is_null() && data_len > 0 {
            return Err("PE 数据指针为空".to_string());
        }
        if sections_ptr.is_null() && section_count > 0 {
            return Err("节区数组指针为空".to_string());
        }
        let data: &[u8] = if data_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
        };
        let raw_sections: &[u32] = if section_count == 0 {
            &[]
        } else {
            let total = section_count
                .checked_mul(4)
                .ok_or_else(|| "节区数量过大".to_string())?;
            unsafe { std::slice::from_raw_parts(sections_ptr, total) }
        };
        let sections = peimports::parse_flat_sections(raw_sections);
        match mode {
            2 => {
                let summary = peimports::parse_feature_summary(
                    data,
                    &sections,
                    size_of_headers,
                    is64 != 0,
                );
                serde_json::to_value(summary).map_err(|e| e.to_string())
            }
            1 => {
                let summary =
                    peimports::parse_summary(data, &sections, size_of_headers, is64 != 0);
                serde_json::to_value(summary).map_err(|e| e.to_string())
            }
            _ => {
                let tables = peimports::parse_tables(data, &sections, size_of_headers, is64 != 0);
                serde_json::to_value(tables).map_err(|e| e.to_string())
            }
        }
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Direct PE import/export table parsing. `sections_ptr` points to
/// `section_count * 4` `u32` values `(VirtualAddress, VirtualSize,
/// SizeOfRawData, PointerToRawData)` extracted by `pefile`; `size_of_headers`
/// and `is64` mirror the Python parser inputs. Returns a JSON envelope whose
/// `result` is `{imports: [...], export: {...}, import_features: {...}}`,
/// released with `dreamav_core_free_string`.
///
/// # Safety
/// `data_ptr` must point to `data_len` readable bytes (or be null when zero);
/// `sections_ptr` must point to `section_count * 4` readable `u32` values (or
/// be null when zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_tables_json(
    data_ptr: *const u8,
    data_len: usize,
    sections_ptr: *const u32,
    section_count: usize,
    size_of_headers: u32,
    is64: u32,
) -> *mut std::os::raw::c_char {
    unsafe {
        pe_tables_json_impl(
            data_ptr,
            data_len,
            sections_ptr,
            section_count,
            size_of_headers,
            is64,
            0,
        )
    }
}

/// Hot-path PE import/export summary: same parser as `dreamav_pe_tables_json`
/// but omits raw import entries, returning `{export: {...}, import_features:
/// {...}}` for the feature extractor.
///
/// # Safety
/// Same pointer requirements as `dreamav_pe_tables_json`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_tables_summary_json(
    data_ptr: *const u8,
    data_len: usize,
    sections_ptr: *const u32,
    section_count: usize,
    size_of_headers: u32,
    is64: u32,
) -> *mut std::os::raw::c_char {
    unsafe {
        pe_tables_json_impl(
            data_ptr,
            data_len,
            sections_ptr,
            section_count,
            size_of_headers,
            is64,
            1,
        )
    }
}

/// Compact PE feature tables: pre-aggregates export statistics (name lengths,
/// byte histogram, ordinal span, first-20 preview) alongside the import
/// feature summary.  Used by the Python feature extractor hot path so large
/// DLL export tables no longer cross the ctypes JSON boundary in full.
///
/// # Safety
/// Same pointer requirements as `dreamav_pe_tables_json`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_feature_tables_json(
    data_ptr: *const u8,
    data_len: usize,
    sections_ptr: *const u32,
    section_count: usize,
    size_of_headers: u32,
    is64: u32,
) -> *mut std::os::raw::c_char {
    unsafe {
        pe_tables_json_impl(
            data_ptr,
            data_len,
            sections_ptr,
            section_count,
            size_of_headers,
            is64,
            2,
        )
    }
}

/// Native PE header / section / DEBUG-directory parser for the feature
/// extractor hot path. Returns an envelope whose `result` is the parsed PE
/// metadata object, or `null` when the input is not a standard parseable PE
/// (caller falls back to pefile). Released with `dreamav_core_free_string`.
///
/// # Safety
/// `data_ptr` must point to `data_len` readable bytes (or be null when zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_info_json(
    data_ptr: *const u8,
    data_len: usize,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Value, String> {
        if data_ptr.is_null() && data_len > 0 {
            return Err("PE 数据指针为空".to_string());
        }
        let data: &[u8] = if data_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
        };
        Ok(peinfo::parse_pe_info(data).unwrap_or(Value::Null))
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Conservative Rust PE-infection fast pre-check. Returns an envelope whose
/// `result` is `{"action":"clean"}` or `{"action":"fallback","reason":...}`;
/// Python runs the full repair inspector only on `fallback`, so clean PEs skip
/// pefile/Capstone loading entirely. Released with `dreamav_core_free_string`.
///
/// # Safety
/// `data_ptr` must point to `data_len` readable bytes (or be null when zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_infection_check(
    data_ptr: *const u8,
    data_len: usize,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Value, String> {
        if data_ptr.is_null() && data_len > 0 {
            return Err("PE 数据指针为空".to_string());
        }
        let data: &[u8] = if data_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
        };
        Ok(peinfection::check_json(data))
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Batch Shannon entropy over `(start, length)` ranges of one input buffer.
/// Writes one `f64` per range to `out_ptr`. Out-of-bounds ranges are clamped
/// and empty ranges yield `0.0`. Returns `0` on success, `-1` on bad args.
///
/// # Safety
/// `data_ptr` must point to `data_len` readable bytes (or be null when zero);
/// `starts_ptr`/`lens_ptr` must point to `count` `u64` values and `out_ptr`
/// must point to `count` writable `f64` slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_pe_entropy_ranges(
    data_ptr: *const u8,
    data_len: usize,
    starts_ptr: *const u64,
    lens_ptr: *const u64,
    count: usize,
    out_ptr: *mut f64,
) -> i32 {
    if data_ptr.is_null() && data_len > 0 {
        return -1;
    }
    if count == 0 {
        return 0;
    }
    if starts_ptr.is_null() || lens_ptr.is_null() || out_ptr.is_null() {
        return -1;
    }
    let data: &[u8] = if data_len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data_ptr, data_len) }
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        for i in 0..count {
            let start = unsafe { *starts_ptr.add(i) } as usize;
            let len = unsafe { *lens_ptr.add(i) } as usize;
            let value = if start >= data.len() {
                0.0
            } else {
                let end = start.saturating_add(len).min(data.len());
                scan::shannon_entropy(&data[start..end])
            };
            unsafe { *out_ptr.add(i) = value };
        }
    }));
    match outcome {
        Ok(()) => 0,
        Err(_) => -3,
    }
}

/// Direct API-rule evaluation: `input` is the context JSON object (not a
/// wrapped request). Returns a JSON envelope allocated like
/// `dreamav_core_call_json` and released with `dreamav_core_free_string`.
///
/// # Safety
/// `input_ptr` must point to `input_len` readable bytes (or be null when zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_apirules_evaluate_json(
    input_ptr: *const u8,
    input_len: usize,
    limit: u32,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if input_ptr.is_null() && input_len > 0 {
            return Err("上下文指针为空".to_string());
        }
        let bytes = if input_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(input_ptr, input_len) }
        };
        apirules::evaluate_from_json_bytes(bytes, limit as usize)
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Direct API guard ingest: passes the event JSON bytes and timestamp without
/// the generic request envelope. Returns a JSON envelope identical to
/// `apiguard.ingest`; release with `dreamav_core_free_string`.
///
/// # Safety
/// `event_ptr` must point to `event_len` readable bytes (or be null when zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_apiguard_ingest_json(
    handle: u64,
    event_ptr: *const u8,
    event_len: usize,
    now: f64,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if event_ptr.is_null() && event_len > 0 {
            return Err("事件指针为空".to_string());
        }
        let bytes = if event_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(event_ptr, event_len) }
        };
        apiguard::ingest_handle_json(handle, bytes, now)
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Combined API-guard ingest + built-in rule evaluation in one C ABI call.
/// Returns `{assessment, rules_ready, rule_evaluated, rule_matches}`.
///
/// # Safety
/// `event_ptr` must point to `event_len` readable bytes (or be null when zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_apiguard_ingest_rules_json(
    handle: u64,
    event_ptr: *const u8,
    event_len: usize,
    now: f64,
    limit: u32,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if event_ptr.is_null() && event_len > 0 {
            return Err("事件指针为空".to_string());
        }
        let bytes = if event_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(event_ptr, event_len) }
        };
        apiguard::ingest_handle_rules_json(handle, bytes, now, limit as usize)
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Direct conversion from an assessment + finding (JSON bytes) to a
/// `dreamav.event.v1` event. Returns null JSON result if not derivable; the
/// JSON envelope pointer must be released with `dreamav_core_free_string`.
///
/// # Safety
/// Both pointers must point to their declared lengths, or be null when zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_apiguard_event_for_json(
    assessment_ptr: *const u8,
    assessment_len: usize,
    finding_ptr: *const u8,
    finding_len: usize,
) -> *mut std::os::raw::c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if (assessment_ptr.is_null() && assessment_len > 0)
            || (finding_ptr.is_null() && finding_len > 0)
        {
            return Err("评估结果或命中项指针为空".to_string());
        }
        let assessment = if assessment_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(assessment_ptr, assessment_len) }
        };
        let finding = if finding_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(finding_ptr, finding_len) }
        };
        apiguard::event_for_json_bytes(assessment, finding)
    }));
    let response = match result {
        Ok(Ok(value)) => ok_json(value),
        Ok(Err(err)) => err_json(&err),
        Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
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

/// Direct real-time fast scan for a path without a JSON request round trip.
/// `max_prefix` 0 means the default 4 MiB cap. Returns the standard JSON
/// envelope (`ok`/`result`); release the pointer with `dreamav_core_free_string`.
///
/// # Safety
/// `path_ptr` must be null when `path_len` is 0, otherwise point to `path_len`
/// readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_realtime_scan_path(
    path_ptr: *const u8,
    path_len: usize,
    max_prefix: u64,
) -> *mut std::os::raw::c_char {
    let response = if path_ptr.is_null() && path_len > 0 {
        err_json("路径指针为空")
    } else {
        let path_bytes = if path_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(path_ptr, path_len) }
        };
        match std::str::from_utf8(path_bytes) {
            Ok(path) => {
                let cap = if max_prefix == 0 { None } else { Some(max_prefix as usize) };
                match catch_unwind(AssertUnwindSafe(|| realtime::scan_path(path, cap))) {
                    Ok(Ok(result)) => match serde_json::to_value(result) {
                        Ok(value) => ok_json(value),
                        Err(err) => err_json(&err.to_string()),
                    },
                    Ok(Err(err)) => err_json(&err),
                    Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
                }
            }
            Err(_) => err_json("路径不是有效的 UTF-8"),
        }
    };
    CString::new(response)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Direct real-time fast scan for an already-open Windows file handle.
/// `expected_size` 0 means no size check; `max_prefix` 0 means the default cap.
/// Returns the standard JSON envelope; release with `dreamav_core_free_string`.
///
/// # Safety
/// `handle` must be a valid readable Windows file handle for the duration of
/// the call. `path_ptr` must be null when `path_len` is 0, otherwise point to
/// `path_len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_realtime_scan_handle(
    handle: usize,
    path_ptr: *const u8,
    path_len: usize,
    expected_size: u64,
    max_prefix: u64,
) -> *mut std::os::raw::c_char {
    let response = if path_ptr.is_null() && path_len > 0 {
        err_json("路径指针为空")
    } else {
        let path_bytes = if path_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(path_ptr, path_len) }
        };
        match std::str::from_utf8(path_bytes) {
            Ok(path) => {
                let cap = if max_prefix == 0 { None } else { Some(max_prefix as usize) };
                let expected = if expected_size == 0 { None } else { Some(expected_size) };
                match catch_unwind(AssertUnwindSafe(|| {
                    realtime::scan_handle(handle, path, expected, cap)
                })) {
                    Ok(Ok(result)) => match serde_json::to_value(result) {
                        Ok(value) => ok_json(value),
                        Err(err) => err_json(&err.to_string()),
                    },
                    Ok(Err(err)) => err_json(&err),
                    Err(_) => err_json("Rust 核心内部错误（已捕获 panic，未崩溃）"),
                }
            }
            Err(_) => err_json("路径不是有效的 UTF-8"),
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
        Ok(Err(ReadCappedError::Read(_) | ReadCappedError::Hash(_))) => return -2,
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

/// Read a Windows file handle's exact bytes into a freshly allocated buffer.
/// Returns 0 on success and stores a malloc-style pointer/length pair in
/// `out_ptr`/`out_len`; the caller MUST release it with `dreamav_free_bytes`.
/// Negative error codes: -1 open/metadata failure, -2 read failure,
/// -3 size mismatch/limit, -5 invalid arguments.
///
/// # Safety
/// `out_ptr` and `out_len` must be valid writable pointers.  `handle` must be
/// a valid readable Windows file handle for the duration of the call.  The
/// caller's file cursor is restored before returning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_read_handle_bytes_alloc(
    handle: usize,
    expected_size: u64,
    max_bytes: u64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out_ptr.is_null() || out_len.is_null() {
        return -5;
    }
    unsafe {
        *out_ptr = ptr::null_mut();
        *out_len = 0;
    }
    if handle == 0 || expected_size == 0 || max_bytes == 0 || expected_size > max_bytes {
        return -5;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        scan::read_handle_bytes(handle, expected_size, max_bytes)
    }));
    match result {
        Ok(Ok(data)) => {
            if data.len() as u64 != expected_size {
                return -3;
            }
            let len = data.len();
            let raw = Box::into_raw(data.into_boxed_slice()) as *mut u8;
            unsafe {
                *out_ptr = raw;
                *out_len = len;
            }
            0
        }
        Ok(Err(ReadCappedError::Open(_))) => -1,
        Ok(Err(ReadCappedError::Read(_) | ReadCappedError::Hash(_))) => -2,
        Ok(Err(ReadCappedError::BufferTooSmall)) => -3,
        Err(_) => -2,
    }
}

/// Release a buffer previously returned by `dreamav_read_handle_bytes_alloc`.
///
/// # Safety
/// `ptr`/`len` must be exactly the pair returned by a successful
/// `dreamav_read_handle_bytes_alloc` call and not freed before.  Passing a
/// null pointer or zero length is a no-op.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
    drop(unsafe { Box::from_raw(slice) });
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

/// Stream-hash a file on disk and write 64 lowercase hex chars to `out_ptr`.
/// Returns 0 on success, -5 on invalid arguments, or -1/-2 on open/hash errors.
///
/// # Safety
/// `path_ptr` must point to `path_len` readable UTF-8 bytes and `out_ptr` to at
/// least `out_cap` writable bytes.  `out_ptr` must not overlap the path buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dreamav_sha256_file_hex(
    path_ptr: *const u8,
    path_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if path_ptr.is_null() || out_ptr.is_null() || out_cap < 64 {
        return -5;
    }
    let path_bytes = unsafe { std::slice::from_raw_parts(path_ptr, path_len) };
    let Ok(path) = std::str::from_utf8(path_bytes) else {
        return -5;
    };
    let result = catch_unwind(AssertUnwindSafe(|| scan::hash_file(path)));
    let hex = match result {
        Ok(Ok(value)) => value.sha256,
        Ok(Err(_)) => return -1,
        Err(_) => return -2,
    };
    if hex.len() != 64 {
        return -2;
    }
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

    #[test]
    fn realtime_direct_c_abi_matches_json_dispatch() {
        let mut path = std::env::temp_dir();
        path.push(format!("dreamav-ffi-rt-{}.exe", std::process::id()));
        let data = b"MZ-rust-ffi-realtime-scan".to_vec();
        std::fs::write(&path, &data).unwrap();
        let path_text = path.to_str().unwrap();
        let ptr = unsafe {
            dreamav_realtime_scan_path(path_text.as_ptr(), path_text.len(), 0)
        };
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(ptr) };
        let direct: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(direct["ok"], true);
        assert_eq!(direct["result"]["size"], data.len() as u64);
        let via_json: Value = serde_json::from_str(&call_json(&format!(
            r#"{{"op":"realtime.scan","path":{}}}"#,
            serde_json::to_string(path_text).unwrap()
        )))
        .unwrap();
        assert_eq!(direct["result"]["sha256"], via_json["result"]["sha256"]);
        assert_eq!(direct["result"]["recommended"], via_json["result"]["recommended"]);

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let file = std::fs::File::open(&path).unwrap();
            let handle = file.as_raw_handle() as usize;
            let ptr = unsafe {
                dreamav_realtime_scan_handle(
                    handle,
                    path_text.as_ptr(),
                    path_text.len(),
                    data.len() as u64,
                    0,
                )
            };
            assert!(!ptr.is_null());
            let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
            unsafe { dreamav_core_free_string(ptr) };
            let handled: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(handled["ok"], true);
            assert_eq!(handled["result"]["sha256"], direct["result"]["sha256"]);
            assert_eq!(handled["result"]["size"], data.len() as u64);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn direct_feature_and_active_defense_abis_roundtrip() {
        let sample = b"hello PowerShell http://example.test";
        let mut out = [0f32; pefeatures::FEATURE_DIM];
        let mut meta = pefeatures::NonPeFeatureMeta::default();
        let code = unsafe {
            dreamav_pe_nonpe_features(
                sample.as_ptr(),
                sample.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut meta,
            )
        };
        assert_eq!(code, 0);
        assert_eq!(meta.handled, 1);
        assert_eq!(meta.dim as usize, pefeatures::FEATURE_DIM);
        assert!(meta.keyword_mask & (1 << 1) != 0);
        assert_eq!(out[0], (sample.len() as f64).ln_1p() as f32);

        let mut pe = vec![0u8; 0x80];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        let code = unsafe {
            dreamav_pe_nonpe_features(
                pe.as_ptr(),
                pe.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut meta,
            )
        };
        assert_eq!(code, 1);
        assert_eq!(meta.handled, 0);

        let mut pe_payload = vec![0u8; 0x100];
        pe_payload[..2].copy_from_slice(b"MZ");
        pe_payload[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe_payload[0x40..0x44].copy_from_slice(b"PE\0\0");
        let embedded = b"http://pe-shared.example\x01PowerShell";
        pe_payload[0x50..0x50 + embedded.len()].copy_from_slice(embedded);
        let mut out = [0f32; pefeatures::FEATURE_DIM];
        let mut meta = pefeatures::NonPeFeatureMeta::default();
        let code = unsafe {
            dreamav_pe_shared_features(
                pe_payload.as_ptr(),
                pe_payload.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut meta,
            )
        };
        assert_eq!(code, 0);
        assert_eq!(meta.handled, 1);
        assert_eq!(meta.urls, 1);
        assert!(meta.keyword_mask & (1 << 1) != 0);

        let data = b"AAAABCDE";
        let starts = [0u64, 4, 8, 4];
        let lens = [4u64, 4, 4, 2];
        let mut ents = [0f64; 4];
        let code = unsafe {
            dreamav_pe_entropy_ranges(
                data.as_ptr(),
                data.len(),
                starts.as_ptr(),
                lens.as_ptr(),
                starts.len(),
                ents.as_mut_ptr(),
            )
        };
        assert_eq!(code, 0);
        assert_eq!(ents[0], 0.0);
        assert!((ents[1] - 2.0).abs() < 1e-12);
        assert_eq!(ents[2], 0.0, "out of bounds is empty");
        assert!(ents[3] > 0.0 && ents[3] <= 1.0);

        let created: Value = serde_json::from_str(&call_json(r#"{"op":"apiguard.create","policy":{}}"#)).unwrap();
        assert_eq!(created["ok"], true);
        let handle = created["result"]["handle"].as_u64().unwrap();
        let event = br#"{"api":"NtOpenProcess","pid":4321,"create_time":9,"image":"C:\\Apps\\demo.exe","target_pid":4,"target_image":"C:\\Windows\\System32\\lsass.exe","remote":true,"synchronous":true}"#;
        let ptr = unsafe {
            dreamav_apiguard_ingest_json(handle, event.as_ptr(), event.len(), 5.0)
        };
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(ptr) };
        let ingest: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(ingest["ok"], true);
        assert!(ingest["result"].get("findings").is_some());
        assert!(ingest["result"].get("decision").is_some());

        let assessment = br#"{"event":{"event":"api_call","api":{"name":"NtOpenProcess","operation":"open_process"},"subject":{"pid":4321,"create_time":9,"image":"C:\\Apps\\demo.exe"},"object":{"target_pid":4,"target_image":"C:\\Windows\\System32\\lsass.exe","remote":true,"synchronous":true}},"findings":[{"detector":"credential_access","severity":"critical","score":90.0,"summary":"lsass"}]}"#;
        let ptr = unsafe {
            dreamav_apiguard_event_for_json(
                assessment.as_ptr(),
                assessment.len(),
                ptr::null(),
                0,
            )
        };
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(ptr) };
        let event_result: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(event_result["ok"], true);
        assert_eq!(event_result["result"]["schema"], "dreamav.event.v1");

        let destroyed: Value = serde_json::from_str(&call_json(&format!(
            r#"{{"op":"apiguard.destroy","handle":{handle}}}"#
        )))
        .unwrap();
        assert_eq!(destroyed["ok"], true);

        let bad = unsafe { dreamav_apiguard_ingest_json(handle, ptr::null(), 0, 5.0) };
        assert!(!bad.is_null());
        let text = unsafe { CStr::from_ptr(bad) }.to_str().unwrap().to_string();
        unsafe { dreamav_core_free_string(bad) };
        let bad_value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(bad_value["ok"], false);
    }
}