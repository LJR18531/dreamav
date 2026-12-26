//! Reference external OEM engine built on the DreamAV Rust core.
//!
//! This binary intentionally implements the same one-line JSON protocol that
//! `OemEngineManager` consumes for third-party engines. It performs a real file
//! hash/feature pass and detects the standard EICAR antivirus test pattern; it
//! does not pretend to be a full commercial engine.

use crate::scan;
use serde::Serialize;
use std::fs::File;
use std::io::Read;

pub const OEM_ENGINE_NAME: &str = "dreamav-oem-reference";
pub const OEM_PROTOCOL_VERSION: u32 = 1;
const EICAR: &[u8] = br#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#;

#[derive(Debug, Clone, Serialize)]
pub struct OemScanResult {
    pub ok: bool,
    pub engine: String,
    pub engine_version: String,
    pub protocol_version: u32,
    pub verdict: String,
    pub score: f64,
    pub detail: String,
    pub sha256: String,
    pub size: u64,
    pub is_pe: bool,
    pub entropy_head: f64,
    pub string_count: usize,
}

impl OemScanResult {
    pub fn exit_code(&self) -> i32 {
        if !self.ok {
            1
        } else if self.verdict == "malicious" {
            2
        } else {
            0
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Scan one regular file and return a protocol-shaped result.
pub fn scan_file(path: &str) -> Result<OemScanResult, String> {
    let metadata = std::fs::metadata(path).map_err(|e| format!("无法访问文件：{e}"))?;
    if !metadata.is_file() {
        return Err("目标不是普通文件".into());
    }
    let features = scan::file_features(path, Some(8 * 1024 * 1024))?;
    let mut prefix = vec![0u8; features.size.min(8 * 1024 * 1024) as usize];
    let mut file = File::open(path).map_err(|e| format!("打开文件失败：{e}"))?;
    let mut filled = 0usize;
    while filled < prefix.len() {
        let n = file
            .read(&mut prefix[filled..])
            .map_err(|e| format!("读取文件失败：{e}"))?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    prefix.truncate(filled);
    let eicar = contains(&prefix, EICAR);
    let (verdict, score, detail) = if eicar {
        (
            "malicious",
            98.0,
            "命中 EICAR 标准反病毒测试特征（DreamAV OEM 参考引擎）".to_string(),
        )
    } else {
        (
            "clean",
            0.0,
            format!(
                "未命中参考特征：size={} is_pe={} entropy={:.3} strings={}",
                features.size, features.is_pe, features.entropy_head_4m, features.string_count
            ),
        )
    };
    Ok(OemScanResult {
        ok: true,
        engine: OEM_ENGINE_NAME.to_string(),
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: OEM_PROTOCOL_VERSION,
        verdict: verdict.to_string(),
        score,
        detail,
        sha256: features.sha256,
        size: features.size,
        is_pe: features.is_pe,
        entropy_head: features.entropy_head_4m,
        string_count: features.string_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oem_reference_engine_detects_eicar_and_cleans_regular_file() {
        let dir = std::env::temp_dir().join(format!("dreamav_oem_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let eicar = dir.join("eicar.com");
        let clean = dir.join("clean.bin");
        std::fs::write(&eicar, EICAR).unwrap();
        let clean_bytes = b"DreamAV OEM reference clean sample";
        std::fs::write(&clean, clean_bytes).unwrap();

        let found = scan_file(eicar.to_str().unwrap()).unwrap();
        assert_eq!(found.verdict, "malicious");
        assert_eq!(found.exit_code(), 2);
        assert!(found.score >= 90.0);
        assert_eq!(found.sha256.len(), 64);

        let benign = scan_file(clean.to_str().unwrap()).unwrap();
        assert_eq!(benign.verdict, "clean");
        assert_eq!(benign.exit_code(), 0);
        assert_eq!(benign.size, clean_bytes.len() as u64);
        assert!(benign.detail.contains("is_pe=false"));

        let _ = std::fs::remove_dir_all(&dir);
        assert!(scan_file("Z:\\definitely\\missing\\dreamav_oem_path.bin").is_err());
    }
}