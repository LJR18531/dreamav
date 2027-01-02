//! Rust-native real-time file scan fast path.
//!
//! This module is intentionally dependency-free beyond the existing Rust core
//! crates.  It performs one streaming pass over a file (full SHA-256 plus a
//! bounded prefix/tail sample), parses PE headers, and runs conservative
//! high-signal checks such as the resource-slack infection heuristic.
//!
//! The Python layers use this as the real-time hot path: large or routine files
//! can be classified without loading hundreds of megabytes into Python or
//! running slow regex-heavy rules synchronously.  Uncertain files are flagged
//! `needs_deep_scan` and continue into the existing full engine.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::scan::{self, FeatureResult, PeInfo};

pub const REALTIME_VERSION: &str = "1.0";

const RSRC_HEAD_WINDOW: usize = 4 * 1024;
const RSRC_TAIL_WINDOW: usize = 64 * 1024;
const RSRC_PAYLOAD_MIN: u64 = 400 * 1024;
const RSRC_PAYLOAD_MAX: u64 = 1500 * 1024;
const RSRC_HEAD_ENTROPY_MAX: f64 = 6.0;
const RSRC_TAIL_ENTROPY_MIN: f64 = 7.0;
const RSRC_READ_CAP: u64 = 16 * 1024 * 1024;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const RESOURCE_TREE_MAX_DEPTH: usize = 12;

const STRONG_TOKENS: &[&str] = &[
    "powershell -enc",
    "powershell.exe -enc",
    "cmd.exe /c",
    "wscript.shell",
    "schtasks /create",
    "vssadmin delete",
    "bcdedit /set",
    "certutil -urlcache",
    "regsvr32 /s",
    "rundll32 javascript",
];

// High-specificity boot-chain / partition-table destruction phrases.  A single
// phrase is enough to request a deep scan; none of them should appear in a
// benign executable's compact string sample.  Application-layer detection only
// escalates to the full engine and never marks a file malicious by itself.
const BOOT_DISK_DESTRUCTION_PHRASES: &[&str] = &[
    "bcdedit /delete",
    "bcdedit /deletevalue",
    "bcdedit.exe /delete",
    "bcdedit.exe /deletevalue",
    "bootrec /fixmbr",
    "bootrec /fixboot",
    "bootrec /rebuildbcd",
    "bootrec.exe /fixmbr",
    "bootrec.exe /fixboot",
    "bootrec.exe /rebuildbcd",
    "vssadmin delete shadows",
    "vssadmin.exe delete shadows",
    "delete shadows /all",
    "wbadmin delete backup",
    "wbadmin.exe delete backup",
    "wbadmin delete systemstatebackup",
    "wbadmin delete catalog",
    "delete partition override",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIdentity {
    pub volume: u64,
    pub file_index: u64,
    pub size: u64,
    pub mtime_100ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfectionQuick {
    pub detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slack_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_entropy: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tail_entropy: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_leaves: Option<usize>,
}

impl PeInfectionQuick {
    fn none() -> Self {
        Self {
            detected: false,
            variant: None,
            reason: None,
            slack_bytes: None,
            head_entropy: None,
            tail_entropy: None,
            resource_leaves: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringSummary {
    pub ascii_count: usize,
    pub utf16_count: usize,
    pub url_count: usize,
    pub ip_count: usize,
    pub registry_count: usize,
    pub sample: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealtimeScanResult {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub is_pe: bool,
    pub identity: Option<FileIdentity>,
    pub head_entropy: f64,
    pub tail_entropy: f64,
    pub pe: Option<PeInfo>,
    pub strings: StringSummary,
    pub pe_infection: PeInfectionQuick,
    pub risk_flags: Vec<String>,
    pub needs_deep_scan: bool,
    pub recommended: String,
    pub analyzed_prefix_bytes: usize,
    pub fast_path_limit_hit: bool,
    pub elapsed_us: u64,
    pub backend: String,
    pub version: String,
}

pub fn info() -> Value {
    json!({
        "backend": "rust",
        "version": REALTIME_VERSION,
        "ops": ["realtime.scan", "realtime.scan_handle", "realtime.info"],
        "c_abi": ["dreamav_realtime_scan_path", "dreamav_realtime_scan_handle"],
        "streaming_hash": true,
        "handle_scan": cfg!(windows),
        "bounded_prefix_bytes": scan::SCAN_PREFIX_CAP,
        "pe_infection_quick": ["D"],
        "binary": "dreamav-realtime",
    })
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

#[cfg(windows)]
mod win_id {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            file: *mut c_void,
            information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    pub fn identity_from_file(file: &File, size: u64) -> Option<super::FileIdentity> {
        let mut info = ByHandleFileInformation {
            attributes: 0,
            creation_time: FileTime { low: 0, high: 0 },
            last_access_time: FileTime { low: 0, high: 0 },
            last_write_time: FileTime { low: 0, high: 0 },
            volume_serial_number: 0,
            file_size_high: 0,
            file_size_low: 0,
            number_of_links: 0,
            file_index_high: 0,
            file_index_low: 0,
        };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as *mut c_void, &mut info) };
        if ok == 0 {
            return None;
        }
        let index = ((info.file_index_high as u64) << 32) | info.file_index_low as u64;
        let mtime = ((info.last_write_time.high as u64) << 32) | info.last_write_time.low as u64;
        Some(super::FileIdentity {
            volume: info.volume_serial_number as u64,
            file_index: index,
            size,
            mtime_100ns: mtime,
        })
    }
}

fn read_file_identity(file: &File, metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    #[cfg(windows)]
    {
        return win_id::identity_from_file(file, metadata.len());
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileIdentity {
            volume: metadata.dev(),
            file_index: metadata.ino(),
            size: metadata.len(),
            mtime_100ns: metadata.mtime() as u64 * 10_000_000,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DataDir {
    pub(crate) rva: u32,
    pub(crate) size: u32,
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse the optional-header data directories needed by the resource checks.
fn parse_data_directories(header: &[u8]) -> Vec<DataDir> {
    let Some(e_lfanew) = read_u32(header, 0x3c).map(|v| v as usize) else {
        return Vec::new();
    };
    if e_lfanew.checked_add(24).map(|v| v > header.len()).unwrap_or(true) {
        return Vec::new();
    }
    if &header[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let coff = e_lfanew + 4;
    let Some(magic) = read_u16(header, coff + 20) else {
        return Vec::new();
    };
    let opt = coff + 20;
    let (dirs_off, in_opt_off) = if magic == 0x20b {
        (opt + 112, opt + 108)
    } else if magic == 0x10b {
        (opt + 96, opt + 92)
    } else {
        return Vec::new();
    };
    let count = read_u32(header, in_opt_off).unwrap_or(0).min(16) as usize;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let off = dirs_off + idx * 8;
        match (read_u32(header, off), read_u32(header, off + 4)) {
            (Some(rva), Some(size)) => out.push(DataDir { rva, size }),
            _ => break,
        }
    }
    out
}

fn rsrc_section_index(pe: &PeInfo) -> Option<usize> {
    let mut found = None;
    let mut count = 0usize;
    for (idx, sec) in pe.sections.iter().enumerate() {
        if sec.name.eq_ignore_ascii_case(".rsrc") {
            found = Some(idx);
            count += 1;
        }
    }
    if count == 1 { found } else { None }
}

#[derive(Debug, Default)]
pub(crate) struct ResourceMetrics {
    pub(crate) leaves: usize,
    pub(crate) max_end: u64,
}

/// Walk the resource directory tree inside a `.rsrc` raw buffer.  Returns the
/// maximum section-relative end of all data leaves and the resource directory
/// itself, matching the conservative calculation used by the Python repair
/// inspector.  Any malformed/out-of-bounds entry aborts the quick check.
pub(crate) fn resource_metrics(
    section: &[u8],
    section_va: u32,
    section_raw_size: u32,
    dd2: DataDir,
) -> Option<ResourceMetrics> {
    if dd2.rva < section_va || dd2.size == 0 {
        return None;
    }
    let sec_end_rva = (section_va as u64).checked_add(section_raw_size as u64)?;
    let dd2_rva = dd2.rva as u64;
    let dd2_size = dd2.size as u64;
    if dd2_rva >= sec_end_rva || dd2_rva.checked_add(dd2_size)? > sec_end_rva {
        return None;
    }
    let dd2_rel = (dd2_rva - section_va as u64) as usize;
    let dd2_end_rel = (dd2_rva + dd2_size - section_va as u64) as u64;
    if dd2_end_rel == 0 || dd2_end_rel > section_raw_size as u64 {
        return None;
    }
    if dd2_rel.checked_add(16)? > section.len() {
        return None;
    }
    let mut leaves: Vec<(u64, u64)> = Vec::new();
    let mut stack: Vec<(usize, usize)> = vec![(dd2_rel, 0)];
    let mut visited = 0usize;
    while let Some((dir_off, depth)) = stack.pop() {
        if depth > RESOURCE_TREE_MAX_DEPTH {
            return None;
        }
        visited += 1;
        if visited > 4096 {
            return None;
        }
        if dir_off.checked_add(16)? > section.len() {
            return None;
        }
        let named = read_u16(section, dir_off + 12)? as usize;
        let ids = read_u16(section, dir_off + 14)? as usize;
        let total = named.checked_add(ids)?;
        if total > 4096 {
            return None;
        }
        for i in 0..total {
            let entry_off = dir_off.checked_add(16 + i * 8)?;
            if entry_off.checked_add(8)? > section.len() {
                return None;
            }
            let ofs = read_u32(section, entry_off + 4)?;
            if ofs & 0x8000_0000 != 0 {
                let sub_rel = (ofs & 0x7fff_ffff) as usize;
                if sub_rel >= section.len() {
                    return None;
                }
                stack.push((sub_rel, depth + 1));
            } else {
                let data_rel = ofs as usize;
                if data_rel.checked_add(16)? > section.len() {
                    return None;
                }
                let rva = read_u32(section, data_rel)? as u64;
                let size = read_u32(section, data_rel + 4)? as u64;
                if size == 0 || rva < section_va as u64 {
                    return None;
                }
                let end = rva.checked_add(size)?;
                let sec_end = section_va as u64 + section_raw_size as u64;
                if end > sec_end {
                    return None;
                }
                leaves.push((rva, size));
            }
        }
    }
    if leaves.is_empty() {
        return None;
    }
    let mut max_end = dd2_end_rel;
    for (rva, size) in &leaves {
        let rel_end = rva + size - section_va as u64;
        if rel_end == 0 || rel_end > section_raw_size as u64 {
            return None;
        }
        max_end = max_end.max(rel_end);
    }
    if max_end == 0 || max_end > section_raw_size as u64 {
        return None;
    }
    Some(ResourceMetrics { leaves: leaves.len(), max_end })
}

/// Conservative quick check for the resource-payload infection pattern:
/// exactly one `.rsrc` section, raw range covers EOF, slack between the
/// resource tree boundary and raw end is 400-1500 KiB, low-entropy head and
/// high-entropy 64 KiB tail.
fn quick_pe_infection(
    file: &mut File,
    sample: &[u8],
    pe: &Option<PeInfo>,
    file_size: u64,
) -> PeInfectionQuick {
    let mut out = PeInfectionQuick::none();
    let Some(pe) = pe.as_ref() else {
        return out;
    };
    let Some(idx) = rsrc_section_index(pe) else {
        return out;
    };
    let sec = &pe.sections[idx];
    let ptr = sec.raw_pointer as u64;
    let raw_size = sec.raw_size as u64;
    if ptr == 0
        || raw_size < RSRC_PAYLOAD_MIN
        || raw_size > RSRC_READ_CAP
        || ptr.checked_add(raw_size).map(|v| v != file_size).unwrap_or(true)
    {
        return out;
    }
    // `sample` already contains the first 4 MiB of the file streamed by
    // file_features_with_sample.  Typical infected `.rsrc` sections fit inside
    // it, so reuse the bytes and skip a second open/read entirely.
    let dirs = parse_data_directories(sample);
    let Some(dd2) = dirs.get(2).copied() else {
        return out;
    };
    if dd2.rva == 0 || dd2.size == 0 {
        return out;
    }
    let end = ptr as usize + raw_size as usize;
    let owned_section: Vec<u8>;
    let section: &[u8] = if end <= sample.len() {
        &sample[ptr as usize..end]
    } else {
        let mut buf = vec![0u8; raw_size as usize];
        if file.seek(SeekFrom::Start(ptr)).is_err() || file.read_exact(&mut buf).is_err() {
            return out;
        }
        owned_section = buf;
        &owned_section
    };
    let Some(metrics) = resource_metrics(section, sec.virtual_address, sec.raw_size, dd2) else {
        return out;
    };
    if metrics.max_end > raw_size {
        return out;
    }
    let slack = raw_size - metrics.max_end;
    if !(RSRC_PAYLOAD_MIN..=RSRC_PAYLOAD_MAX).contains(&slack) {
        return out;
    }
    let head_len = section.len().min(RSRC_HEAD_WINDOW);
    let head_entropy = scan::shannon_entropy(&section[..head_len]);
    let tail_start = section.len().saturating_sub(RSRC_TAIL_WINDOW);
    let tail_entropy = scan::shannon_entropy(&section[tail_start..]);
    out.slack_bytes = Some(slack);
    out.head_entropy = Some(round4(head_entropy));
    out.tail_entropy = Some(round4(tail_entropy));
    out.resource_leaves = Some(metrics.leaves);
    if head_entropy <= RSRC_HEAD_ENTROPY_MAX && tail_entropy >= RSRC_TAIL_ENTROPY_MIN {
        out.detected = true;
        out.variant = Some("D".to_string());
        out.reason = Some(format!(
            "唯一 .rsrc 节 raw {raw_size} 字节，资源树 {} 项最大结束 0x{:X}，slack {} 字节，头部4KB熵 {:.2}、尾部64KB熵 {:.2}",
            metrics.leaves, metrics.max_end, slack, head_entropy, tail_entropy
        ));
    }
    out
}

fn merge_risk_flags(features: &FeatureResult, infection: &PeInfectionQuick) -> Vec<String> {
    let mut flags = Vec::new();
    if infection.detected {
        flags.push("pe_infection_resource_payload".to_string());
    }
    if let Some(pe) = features.pe.as_ref() {
        if pe.overlay_size >= 64 * 1024 && pe.overlay_entropy.unwrap_or(0.0) >= 7.2 {
            flags.push("high_entropy_overlay".to_string());
        }
        let mut writable_exec_high = false;
        for sec in &pe.sections {
            let writable_exec = sec.characteristics & IMAGE_SCN_MEM_WRITE != 0
                && sec.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
            if writable_exec && sec.entropy.unwrap_or(0.0) >= 7.0 {
                writable_exec_high = true;
                break;
            }
        }
        if writable_exec_high {
            flags.push("writable_exec_high_entropy_section".to_string());
        }
        if !pe.sections.is_empty() {
            let ep = pe.entry_point_rva;
            let inside_section = pe.sections.iter().any(|sec| {
                let span = sec.virtual_size.max(sec.raw_size).max(1);
                ep >= sec.virtual_address && ep < sec.virtual_address.saturating_add(span)
            });
            if !inside_section && ep != 0 {
                flags.push("entrypoint_outside_sections".to_string());
            }
        }
        // A PE with a large high-entropy overlay and an unusually small
        // header/section footprint is often a dropper; keep as a contextual
        // flag rather than forcing an expensive synchronous deep scan.
        if pe.overlay_size >= 8 * 1024 * 1024 && pe.overlay_entropy.unwrap_or(0.0) >= 7.6 {
            flags.push("large_encrypted_overlay".to_string());
        }
    }
    if features.entropy_head_4m >= 7.6 && !features.is_pe {
        flags.push("high_entropy_non_pe".to_string());
    }
    if features.url_count >= 8 && features.registry_count >= 3 {
        flags.push("many_urls_and_registry_strings".to_string());
    }
    let lower_samples: Vec<String> = features
        .strings_sample
        .iter()
        .take(64)
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let token_hits = STRONG_TOKENS
        .iter()
        .filter(|token| lower_samples.iter().any(|s| s.contains(**token)))
        .count();
    if token_hits >= 2 {
        flags.push("suspicious_command_strings".to_string());
    }
    if boot_disk_destruction_strings(&lower_samples) {
        flags.push("boot_chain_destruction_strings".to_string());
    }
    flags
}

fn boot_disk_destruction_strings(lower_samples: &[String]) -> bool {
    if lower_samples.iter().any(|sample| {
        BOOT_DISK_DESTRUCTION_PHRASES
            .iter()
            .any(|phrase| sample.contains(phrase))
    }) {
        return true;
    }
    let any_contains = |needle: &str| lower_samples.iter().any(|s| s.contains(needle));
    // EFI System Partition mount followed by /S, or diskpart scripted
    // partition/disk destruction commands without a fixed script filename.
    let mountvol_esp = any_contains("mountvol") && any_contains(" /s");
    let diskpart_wipe = any_contains("diskpart")
        && (any_contains("select disk")
            || any_contains("delete partition")
            || any_contains("clean all"));
    // Raw physical-disk access is only escalated when combined with a boot or
    // write primitive in the same sample, keeping disk-management tools quiet.
    let raw_disk_boot = any_contains("physicaldrive")
        && (any_contains("bootmgfw.efi")
            || any_contains("bootx64.efi")
            || any_contains("writefile")
            || any_contains("deviceiocontrol"));
    mountvol_esp || diskpart_wipe || raw_disk_boot
}

fn needs_deep_scan(flags: &[String]) -> bool {
    flags.iter().any(|flag| {
        matches!(
            flag.as_str(),
            "pe_infection_resource_payload"
                | "writable_exec_high_entropy_section"
                | "entrypoint_outside_sections"
                | "suspicious_command_strings"
                | "boot_chain_destruction_strings"
        )
    })
}

/// Run the Rust real-time fast scan for `path`.
///
/// `max_prefix` is clamped by `scan::file_features` to 4 MiB.  The returned
/// `recommended` value is one of `malicious`, `deep_scan`, or `fast_clean`.
fn scan_open_file(
    file: &mut File,
    path: &str,
    expected_size: Option<u64>,
    max_prefix: Option<usize>,
) -> Result<RealtimeScanResult, String> {
    let started = Instant::now();
    let metadata = file
        .metadata()
        .map_err(|e| format!("读取文件元数据失败：{e}"))?;
    if !metadata.is_file() {
        return Err("不是普通文件".to_string());
    }
    let actual_size = metadata.len();
    if let Some(expected) = expected_size
        && actual_size != expected
    {
        return Err(format!(
            "文件大小不一致：期望 {expected} 字节，实际 {actual_size} 字节"
        ));
    }
    let identity = read_file_identity(file, &metadata);
    let (features, sample) =
        scan::file_features_with_sample_from_file_hint(file, path, max_prefix, Some(actual_size))?;
    let fast_path_limit_hit = features.size > scan::SCAN_PREFIX_CAP as u64;
    let infection = quick_pe_infection(file, &sample, &features.pe, features.size);
    let risk_flags = merge_risk_flags(&features, &infection);
    drop(sample);
    let deep = needs_deep_scan(&risk_flags);
    let recommended = if infection.detected {
        "malicious".to_string()
    } else if deep {
        "deep_scan".to_string()
    } else {
        "fast_clean".to_string()
    };
    let elapsed_us = started.elapsed().as_micros() as u64;
    // Move the owned feature fields into the result instead of cloning the
    // path, hash, PE section table and sample strings a second time.
    let scan::FeatureResult {
        path: feature_path,
        size: feature_size,
        sha256,
        is_pe,
        entropy_head_4m,
        entropy_tail_64k,
        pe,
        string_count,
        utf16_string_count,
        url_count,
        ip_count,
        registry_count,
        strings_sample,
        analyzed_prefix_bytes,
    } = features;
    Ok(RealtimeScanResult {
        path: feature_path,
        size: feature_size,
        sha256,
        is_pe,
        identity,
        head_entropy: entropy_head_4m,
        tail_entropy: entropy_tail_64k,
        pe,
        strings: StringSummary {
            ascii_count: string_count,
            utf16_count: utf16_string_count,
            url_count,
            ip_count,
            registry_count,
            sample: strings_sample,
        },
        pe_infection: infection,
        risk_flags,
        needs_deep_scan: deep,
        recommended,
        analyzed_prefix_bytes,
        fast_path_limit_hit,
        elapsed_us,
        backend: "rust".to_string(),
        version: REALTIME_VERSION.to_string(),
    })
}

/// Run the Rust real-time fast scan for `path`.
///
/// The file is opened once: metadata/identity, streaming hash/prefix features
/// and the PE quick checks all share that handle.
pub fn scan_path(path: &str, max_prefix: Option<usize>) -> Result<RealtimeScanResult, String> {
    let mut file = File::open(path).map_err(|e| format!("打开文件失败：{e}"))?;
    scan_open_file(&mut file, path, None, max_prefix)
}

/// Scan an already-open Windows file handle without reopening by path.
///
/// The handle is borrowed (the caller keeps ownership); a duplicate is created
/// for the scan and the caller's current byte offset is restored afterwards.
/// `expected_size` rejects a handle whose file size no longer matches the
/// caller's verified metadata.
#[cfg(windows)]
pub fn scan_handle(
    handle: usize,
    path: &str,
    expected_size: Option<u64>,
    max_prefix: Option<usize>,
) -> Result<RealtimeScanResult, String> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    if handle == 0 || handle == usize::MAX {
        return Err("无效文件句柄".to_string());
    }
    let borrowed = unsafe { File::from_raw_handle(handle as RawHandle) };
    let borrowed = std::mem::ManuallyDrop::new(borrowed);
    let mut file = borrowed
        .try_clone()
        .map_err(|e| format!("复制文件句柄失败：{e}"))?;
    // A duplicated Windows handle shares the file object's current byte offset.
    // Remember the caller's position and restore it after scanning so a borrowed
    // handle never observes a side effect from the scan.
    let saved_pos = file.stream_position().ok();
    let result = scan_open_file(&mut file, path, expected_size, max_prefix);
    if let Some(pos) = saved_pos {
        let _ = file.seek(SeekFrom::Start(pos));
    }
    result
}

#[cfg(not(windows))]
pub fn scan_handle(
    _handle: usize,
    _path: &str,
    _expected_size: Option<u64>,
    _max_prefix: Option<usize>,
) -> Result<RealtimeScanResult, String> {
    Err("句柄扫描仅支持 Windows".to_string())
}

/// Request handler used by `lib.rs` for the JSON protocol.
pub fn handle_scan(req: &Value) -> Result<Value, String> {
    let path = req
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "缺少 path 字段".to_string())?;
    let max_prefix = req
        .get("max_scan_prefix")
        .or_else(|| req.get("max_prefix"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let result = scan_path(path, max_prefix)?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

/// Request handler for `realtime.scan_handle`: scan a verified open handle.
pub fn handle_scan_handle(req: &Value) -> Result<Value, String> {
    let handle = req
        .get("handle")
        .and_then(Value::as_u64)
        .ok_or_else(|| "缺少 handle 字段".to_string())? as usize;
    let path = req.get("path").and_then(Value::as_str).unwrap_or("<handle>");
    let expected_size = req.get("expected_size").and_then(Value::as_u64);
    let max_prefix = req
        .get("max_scan_prefix")
        .or_else(|| req.get("max_prefix"))
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let result = scan_handle(handle, path, expected_size, max_prefix)?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pe_with_rsrc(slack: usize, high_entropy_tail: bool) -> Vec<u8> {
        // Minimal PE32 layout: MZ + PE header + one .rsrc section at 0x200.
        let e_lfanew = 0x80usize;
        let section_raw_ptr = 0x200usize;
        let resource_dir_rel = 0u32;
        let data_entry_rel = 24u32;
        let payload_len = 8usize;
        let payload_rva = 0x1000 + payload_len as u32; // leaf starts after data entry
        let max_end = 64u64;
        let raw_size = (max_end as usize + slack + 0x1ff) & !0x1ff;
        let total = section_raw_ptr + raw_size;
        let mut buf = vec![0u8; total];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        buf[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        let coff = e_lfanew + 4;
        buf[coff..coff + 2].copy_from_slice(&0x014cu16.to_le_bytes()); // machine
        buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
        buf[coff + 16..coff + 18].copy_from_slice(&224u16.to_le_bytes()); // opt size
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entrypoint
        buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // num data dirs
        let dirs = opt + 96;
        // resource data directory index 2
        buf[dirs + 16..dirs + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[dirs + 20..dirs + 24].copy_from_slice(&32u32.to_le_bytes());
        let sec = opt + 224;
        buf[sec..sec + 5].copy_from_slice(b".rsrc");
        let vsize = (raw_size as u32).min(1 << 20);
        buf[sec + 8..sec + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&(section_raw_ptr as u32).to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        let raw = section_raw_ptr;
        // resource directory: 1 id entry
        buf[raw + 12..raw + 14].copy_from_slice(&0u16.to_le_bytes());
        buf[raw + 14..raw + 16].copy_from_slice(&1u16.to_le_bytes());
        // entry -> subdirectory? use data entry directly: leaf at data_entry_rel
        buf[raw + 16..raw + 20].copy_from_slice(&1u32.to_le_bytes());
        buf[raw + 20..raw + 24].copy_from_slice(&data_entry_rel.to_le_bytes());
        // data entry: OffsetToData RVA, Size, codepage, reserved
        buf[raw + 24..raw + 28].copy_from_slice(&payload_rva.to_le_bytes());
        buf[raw + 28..raw + 32].copy_from_slice(&(payload_len as u32).to_le_bytes());
        // leaf payload low entropy
        buf[raw + 32..raw + 32 + payload_len].fill(b'A');
        let tail_start = raw + raw_size - RSRC_TAIL_WINDOW;
        if high_entropy_tail {
            // deterministic xorshift high entropy bytes in the tail 64 KiB
            let mut state = 0x9e37_79b9_7f4a_7c15u64;
            for b in &mut buf[tail_start..raw + raw_size] {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state & 0xff) as u8;
            }
        }
        let _ = resource_dir_rel;
        buf
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("dreamav-rt-{}-{}.exe", std::process::id(), name));
        p
    }

    #[test]
    fn quick_infection_matches_resource_payload_fixture() {
        let path = temp_path("d-positive");
        let data = make_pe_with_rsrc(600 * 1024, true);
        std::fs::write(&path, &data).unwrap();
        let result = scan_path(path.to_str().unwrap(), None).unwrap();
        assert!(result.is_pe, "fixture must parse as PE");
        assert!(result.pe_infection.detected, "fixture must trigger D quick check: {:?}", result.risk_flags);
        assert_eq!(result.pe_infection.variant.as_deref(), Some("D"));
        assert_eq!(result.recommended, "malicious");
        assert!(result.needs_deep_scan);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn quick_infection_rejects_low_entropy_tail_and_wrong_slack() {
        let path = temp_path("d-negative-tail");
        let data = make_pe_with_rsrc(600 * 1024, false);
        std::fs::write(&path, &data).unwrap();
        let result = scan_path(path.to_str().unwrap(), None).unwrap();
        assert!(!result.pe_infection.detected, "low entropy tail must not trigger");
        assert_ne!(result.recommended, "malicious");
        let _ = std::fs::remove_file(&path);

        let path2 = temp_path("d-negative-slack");
        let data2 = make_pe_with_rsrc(100 * 1024, true);
        std::fs::write(&path2, &data2).unwrap();
        let result2 = scan_path(path2.to_str().unwrap(), None).unwrap();
        assert!(!result2.pe_infection.detected, "slack below window must not trigger");
        let _ = std::fs::remove_file(&path2);
    }

    #[test]
    fn scan_reports_hash_size_and_identity() {
        let path = temp_path("small");
        let data = b"MZ".iter().chain(b"rust-realtime-test-data".iter()).copied().collect::<Vec<u8>>();
        std::fs::write(&path, &data).unwrap();
        let result = scan_path(path.to_str().unwrap(), None).unwrap();
        assert_eq!(result.sha256, scan::sha256_hex(&data));
        assert_eq!(result.size, data.len() as u64);
        assert!(result.identity.is_some());
        assert_eq!(result.recommended, "fast_clean");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn boot_disk_destruction_tokens_escalate_deep_scan() {
        let phrases = vec!["bcdedit /delete {current} /f".to_string()];
        assert!(boot_disk_destruction_strings(&phrases));
        assert!(boot_disk_destruction_strings(&[
            "mountvol".to_string(),
            "x: /s".to_string(),
        ]));
        assert!(boot_disk_destruction_strings(&[
            "diskpart".to_string(),
            "select disk 0".to_string(),
        ]));
        assert!(boot_disk_destruction_strings(&[
            r"\\.\physicaldrive0".to_string(),
            "bootmgfw.efi".to_string(),
        ]));
        assert!(!boot_disk_destruction_strings(&[
            "mountvol".to_string(),
            "x: /d".to_string(),
        ]));
        assert!(!boot_disk_destruction_strings(&[
            "diskpart".to_string(),
            "list disk".to_string(),
        ]));
        assert!(!boot_disk_destruction_strings(&["hello world".to_string()]));

        let path = temp_path("boot-destruction");
        let data = b"mountvol X: /S\nbcdedit /delete {current} /f\n";
        std::fs::write(&path, data).unwrap();
        let result = scan_path(path.to_str().unwrap(), None).unwrap();
        assert!(
            result.risk_flags.iter().any(|f| f == "boot_chain_destruction_strings"),
            "risk flags: {:?}",
            result.risk_flags
        );
        assert!(result.needs_deep_scan);
        assert_eq!(result.recommended, "deep_scan");
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(windows)]
    #[test]
    fn scan_handle_matches_path_scan_and_checks_expected_size() {
        use std::os::windows::io::AsRawHandle;

        let path = temp_path("handle");
        let data: Vec<u8> = b"MZ-rust-handle-scan".to_vec();
        std::fs::write(&path, &data).unwrap();
        let expected = scan_path(path.to_str().unwrap(), Some(8192)).unwrap();
        let file = File::open(&path).unwrap();
        let handle = file.as_raw_handle() as usize;
        let via_handle = scan_handle(handle, path.to_str().unwrap(), Some(data.len() as u64), Some(8192))
            .expect("handle scan must succeed");
        assert_eq!(via_handle.sha256, expected.sha256);
        assert_eq!(via_handle.size, expected.size);
        assert_eq!(via_handle.recommended, expected.recommended);
        assert_eq!(via_handle.analyzed_prefix_bytes, 8192.min(data.len()));
        // scan_handle borrows the caller's handle (duplicates internally); its cursor stays at 0.
        let mut prefix = [0u8; 2];
        (&file).read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"MZ");
        let wrong = scan_handle(handle, path.to_str().unwrap(), Some(data.len() as u64 + 1), None);
        assert!(wrong.is_err());
        drop(file);
        let _ = std::fs::remove_file(&path);
    }
}