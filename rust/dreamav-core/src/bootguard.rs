//! Read-only boot / firmware area analysis (MBR, GPT, VBR).
//!
//! The Python side acquires raw buffers (physical disk sectors or disk images)
//! and hands them to `boot.analyze`; all parsing, CRC validation, hashing,
//! entropy checks and bootkit heuristics run here in Rust. No disk write is
//! ever performed and no live device access is needed by this module.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::scan::hex_lower;

pub const BOOT_SCHEMA: u32 = 1;
const MAX_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_VBR_COUNT: usize = 64;
const MAX_GPT_ENTRIES: u32 = 4096;
const ESP_TYPE_GUID: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

#[derive(Debug, Clone, Serialize)]
pub struct BootAnomaly {
    pub code: String,
    pub severity: String,
    pub message: String,
}

impl BootAnomaly {
    fn new(code: &str, severity: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            severity: severity.to_string(),
            message: message.into(),
        }
    }
}

fn push_unique(out: &mut Vec<BootAnomaly>, anomaly: BootAnomaly) {
    if !out.iter().any(|item| item.code == anomaly.code) {
        out.push(anomaly);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MbrPartition {
    pub index: usize,
    pub boot_flag: u8,
    pub bootable: bool,
    pub part_type: u8,
    pub type_name: String,
    pub start_lba: u32,
    pub sectors: u32,
    pub empty: bool,
    pub protective_gpt: bool,
    pub malformed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MbrReport {
    pub present: bool,
    pub size: usize,
    pub signature_valid: bool,
    pub sha256: String,
    pub boot_code_sha256: String,
    pub boot_code_entropy: f64,
    pub boot_code_nonzero: usize,
    pub disk_signature: String,
    pub embedded_pe: bool,
    pub embedded_pe_offsets: Vec<usize>,
    pub primary_gpt_protective: bool,
    pub hybrid_mbr: bool,
    pub partitions: Vec<MbrPartition>,
    pub anomalies: Vec<BootAnomaly>,
}

impl Default for MbrReport {
    fn default() -> Self {
        Self {
            present: false,
            size: 0,
            signature_valid: false,
            sha256: String::new(),
            boot_code_sha256: String::new(),
            boot_code_entropy: 0.0,
            boot_code_nonzero: 0,
            disk_signature: String::new(),
            embedded_pe: false,
            embedded_pe_offsets: Vec::new(),
            primary_gpt_protective: false,
            hybrid_mbr: false,
            partitions: Vec::new(),
            anomalies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GptPartition {
    pub index: u32,
    pub type_guid: String,
    pub unique_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GptReport {
    pub present: bool,
    pub checked: bool,
    pub valid: bool,
    pub primary_present: bool,
    pub primary_valid: bool,
    pub backup_present: bool,
    pub backup_checked: bool,
    pub backup_valid: Option<bool>,
    pub backup_matches: Option<bool>,
    pub signature_ok: bool,
    pub header_crc_ok: bool,
    pub entries_crc_ok: Option<bool>,
    pub entries_checked: bool,
    pub disk_guid: String,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub entry_count: u32,
    pub entry_size: u32,
    pub partitions: Vec<GptPartition>,
    pub esp_present: bool,
    pub esp_partitions: Vec<u32>,
    pub anomalies: Vec<BootAnomaly>,
}

impl Default for GptReport {
    fn default() -> Self {
        Self {
            present: false,
            checked: false,
            valid: false,
            primary_present: false,
            primary_valid: false,
            backup_present: false,
            backup_checked: false,
            backup_valid: None,
            backup_matches: None,
            signature_ok: false,
            header_crc_ok: false,
            entries_crc_ok: None,
            entries_checked: false,
            disk_guid: String::new(),
            first_usable_lba: 0,
            last_usable_lba: 0,
            entry_count: 0,
            entry_size: 0,
            partitions: Vec::new(),
            esp_present: false,
            esp_partitions: Vec::new(),
            anomalies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VbrReport {
    pub name: String,
    pub present: bool,
    pub size: usize,
    pub signature_valid: bool,
    pub jump_valid: bool,
    pub filesystem: String,
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub total_sectors: u64,
    pub sha256: String,
    pub boot_code_entropy: f64,
    pub embedded_pe: bool,
    pub anomalies: Vec<BootAnomaly>,
}

impl VbrReport {
    fn empty(name: &str) -> Self {
        Self {
            name: name.to_string(),
            present: false,
            size: 0,
            signature_valid: false,
            jump_valid: false,
            filesystem: "empty".to_string(),
            bytes_per_sector: 0,
            sectors_per_cluster: 0,
            total_sectors: 0,
            sha256: String::new(),
            boot_code_entropy: 0.0,
            embedded_pe: false,
            anomalies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BootReport {
    pub schema: u32,
    pub sector_size: u32,
    pub disk_size: Option<u64>,
    pub mbr: MbrReport,
    pub gpt: GptReport,
    pub vbrs: Vec<VbrReport>,
    pub anomalies: Vec<BootAnomaly>,
    pub anomaly_count: usize,
    pub risk_score: u32,
    pub verdict: String,
}

fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 10_000.0).round() / 10_000.0
}

fn is_all_zero(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0)
}

/// Find embedded PE images ("MZ" + valid e_lfanew -> "PE\0\0") inside a boot
/// buffer. Normal boot code never contains a full PE header, so this is a
/// high-signal bootkit / stager indicator.
fn find_embedded_pe(data: &[u8], limit: usize) -> Vec<usize> {
    let scan_len = data.len().min(limit);
    let mut offsets = Vec::new();
    if scan_len < 0x40 {
        return offsets;
    }
    let mut i = 0usize;
    while i + 0x40 <= scan_len {
        if data[i] == b'M' && data[i + 1] == b'Z' {
            let lfanew = u32::from_le_bytes([
                data[i + 0x3c],
                data[i + 0x3d],
                data[i + 0x3e],
                data[i + 0x3f],
            ]) as usize;
            if (0x40..=4096).contains(&lfanew) {
                if let Some(pe) = i.checked_add(lfanew) {
                    if pe + 4 <= data.len() && &data[pe..pe + 4] == b"PE\0\0" {
                        offsets.push(i);
                        if offsets.len() >= 4 {
                            break;
                        }
                        i += 2;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    offsets
}

fn u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn u64_le(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn mbr_type_name(part_type: u8) -> String {
    match part_type {
        0x00 => "empty".to_string(),
        0x01 => "FAT12".to_string(),
        0x04 | 0x06 | 0x0E => "FAT16".to_string(),
        0x07 => "NTFS/exFAT".to_string(),
        0x0B | 0x0C => "FAT32".to_string(),
        0x27 => "Windows RE".to_string(),
        0x82 => "Linux swap".to_string(),
        0x83 => "Linux".to_string(),
        0xEE => "GPT protective".to_string(),
        0xEF => "EFI System".to_string(),
        0xFD => "Linux LVM".to_string(),
        0xAF => "HFS+".to_string(),
        other => format!("0x{other:02X}"),
    }
}

pub fn analyze_mbr(data: &[u8], sector_size: u32, disk_size: Option<u64>) -> MbrReport {
    let mut report = MbrReport::default();
    if data.is_empty() {
        return report;
    }
    report.present = true;
    report.size = data.len();
    report.sha256 = sha256_hex(data);
    let head = &data[..data.len().min(512)];
    report.signature_valid = head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA;

    let code_len = data.len().min(440);
    let boot_code = &data[..code_len];
    report.boot_code_sha256 = sha256_hex(boot_code);
    report.boot_code_nonzero = boot_code.iter().filter(|&&b| b != 0).count();
    report.boot_code_entropy = shannon_entropy(boot_code);

    if data.len() < 512 {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "mbr.truncated",
                "high",
                format!("MBR 数据仅 {} 字节，不足 512 字节", data.len()),
            ),
        );
        return report;
    }

    if data.len() >= 444 {
        report.disk_signature = format!("0x{:08X}", u32_le(data, 440));
    }
    let pe_offsets = find_embedded_pe(data, 64 * 1024);
    if !pe_offsets.is_empty() {
        report.embedded_pe = true;
        report.embedded_pe_offsets = pe_offsets;
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "mbr.embedded_pe",
                "high",
                format!("MBR 区域内发现嵌入的 PE 映像（偏移 {}）", report.embedded_pe_offsets[0]),
            ),
        );
    }

    let all_zero = is_all_zero(head);
    if all_zero {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "mbr.empty_disk",
                "medium",
                "磁盘前 512 字节全为零：未初始化/空盘或引导区被清空",
            ),
        );
    } else if !report.signature_valid {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "mbr.invalid_signature",
                "high",
                "MBR 缺少 0x55AA 引导签名，引导区可能损坏或被非标准引导代码覆盖",
            ),
        );
    }

    if report.signature_valid {
        if report.boot_code_nonzero == 0 {
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.boot_code_empty",
                    "medium",
                    "MBR 引导代码区（前 440 字节）全为零，只剩分区表与引导签名",
                ),
            );
        } else if report.boot_code_entropy > HIGH_ENTROPY_THRESHOLD
            && report.boot_code_nonzero > 64
        {
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.high_entropy_boot_code",
                    "high",
                    format!(
                        "MBR 引导代码熵值 {:.2} 偏高，可能经过加密/压缩或为未知引导器",
                        report.boot_code_entropy
                    ),
                ),
            );
        }
    }

    let mut active = 0usize;
    let mut protective = 0usize;
    let mut non_protective = 0usize;
    let mut intervals: Vec<(u32, u32, usize)> = Vec::new();
    for index in 0..4usize {
        let base = 446 + index * 16;
        let boot_flag = data[base];
        let part_type = data[base + 4];
        let start_lba = u32_le(data, base + 8);
        let sectors = u32_le(data, base + 12);
        let empty = part_type == 0 && start_lba == 0 && sectors == 0;
        let bootable = boot_flag == 0x80;
        let protective_gpt = part_type == 0xEE;
        let mut malformed = false;

        if boot_flag != 0x00 && boot_flag != 0x80 {
            malformed = true;
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.invalid_boot_flag",
                    "high",
                    format!("分区 {index} 活动标志为 0x{boot_flag:02X}，不是 0x00/0x80"),
                ),
            );
        }
        if part_type != 0 && sectors == 0 {
            malformed = true;
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.partition_malformed",
                    "medium",
                    format!("分区 {index} 有类型 0x{part_type:02X} 但扇区数为 0"),
                ),
            );
        } else if part_type == 0 && (start_lba != 0 || sectors != 0) {
            malformed = true;
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.partition_malformed",
                    "medium",
                    format!("分区 {index} 类型为空但起始/扇区字段非零"),
                ),
            );
        } else if part_type != 0 && !protective_gpt && start_lba == 0 && sectors != 0 {
            malformed = true;
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.partition_malformed",
                    "medium",
                    format!("分区 {index} 起始 LBA 为 0，覆盖 MBR 自身"),
                ),
            );
        }

        if !empty && !protective_gpt && !malformed {
            if let Some(size) = disk_size {
                let end_bytes = (start_lba as u64 + sectors as u64)
                    .saturating_mul(sector_size as u64);
                if end_bytes > size {
                    push_unique(
                        &mut report.anomalies,
                        BootAnomaly::new(
                            "mbr.partition_out_of_range",
                            "high",
                            format!("分区 {index} 超出磁盘末尾（结束于 {end_bytes} 字节，磁盘 {size} 字节）"),
                        ),
                    );
                }
            }
            if !empty {
                intervals.push((start_lba, start_lba.saturating_add(sectors), index));
            }
        }
        if !empty && !protective_gpt {
            non_protective += 1;
            if bootable {
                active += 1;
            }
        }
        if protective_gpt {
            protective += 1;
        }

        report.partitions.push(MbrPartition {
            index,
            boot_flag,
            bootable,
            part_type,
            type_name: mbr_type_name(part_type),
            start_lba,
            sectors,
            empty,
            protective_gpt,
            malformed,
        });
    }

    intervals.sort_by_key(|&(start, _, _)| start);
    for window in intervals.windows(2) {
        let (_, prev_end, prev_index) = window[0];
        let (next_start, _, next_index) = window[1];
        if next_start < prev_end {
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.partition_overlap",
                    "high",
                    format!("分区 {prev_index} 与分区 {next_index} 的 LBA 区间重叠"),
                ),
            );
            break;
        }
    }

    if active > 1 {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "mbr.multiple_active_partitions",
                "medium",
                format!("有 {active} 个分区标记为活动分区（0x80）"),
            ),
        );
    }
    if protective > 0 {
        report.primary_gpt_protective = true;
        if non_protective > 0 {
            report.hybrid_mbr = true;
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "mbr.hybrid_protective",
                    "medium",
                    "保护性 GPT 分区（0xEE）与普通分区并存（Hybrid MBR），需确认是否为可信分区工具创建",
                ),
            );
        }
    }

    report
}

#[derive(Debug, Clone)]
struct GptHeaderFields {
    revision: u32,
    header_size: u32,
    current_lba: u64,
    backup_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: String,
    entry_count: u32,
    entry_size: u32,
    entries_crc: u32,
}

#[derive(Debug, Clone)]
struct GptSide {
    present: bool,
    valid: bool,
    signature_ok: bool,
    header_crc_ok: bool,
    entries_crc_ok: Option<bool>,
    entries_checked: bool,
    header: GptHeaderFields,
    entries: Vec<GptPartition>,
    entry_digest: String,
    anomalies: Vec<BootAnomaly>,
}

impl GptSide {
    fn empty() -> Self {
        Self {
            present: false,
            valid: false,
            signature_ok: false,
            header_crc_ok: false,
            entries_crc_ok: None,
            entries_checked: false,
            header: GptHeaderFields {
                revision: 0,
                header_size: 0,
                current_lba: 0,
                backup_lba: 0,
                first_usable: 0,
                last_usable: 0,
                disk_guid: String::new(),
                entry_count: 0,
                entry_size: 0,
                entries_crc: 0,
            },
            entries: Vec::new(),
            entry_digest: String::new(),
            anomalies: Vec::new(),
        }
    }
}

pub fn format_guid_mixed(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return String::new();
    }
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32_le(bytes, 0),
        u16_le(bytes, 4),
        u16_le(bytes, 6),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn parse_gpt_entries(
    buf: &[u8],
    entries_off: usize,
    entry_count: u32,
    entry_size: u32,
    first_usable: u64,
    last_usable: u64,
    sector_size: u32,
    disk_size: Option<u64>,
    role: &str,
    anomalies: &mut Vec<BootAnomaly>,
) -> (Vec<GptPartition>, String) {
    let mut partitions = Vec::new();
    let mut total = (entry_count as usize).saturating_mul(entry_size as usize);
    if entries_off > buf.len() || total > buf.len() - entries_off {
        total = buf.len().saturating_sub(entries_off);
    }
    let entry_bytes = &buf[entries_off..entries_off + total];
    let digest = sha256_hex(entry_bytes);
    let total_sectors = disk_size.map(|size| size / sector_size as u64);
    let mut intervals: Vec<(u64, u64, u32)> = Vec::new();
    for i in 0..entry_count {
        let base = entries_off + (i as usize) * (entry_size as usize);
        if base + 128 > buf.len() {
            break;
        }
        let type_guid = &buf[base..base + 16];
        if type_guid.iter().all(|&b| b == 0) {
            continue;
        }
        let unique_guid = &buf[base + 16..base + 32];
        let first_lba = u64_le(buf, base + 32);
        let last_lba = u64_le(buf, base + 40);
        let attributes = u64_le(buf, base + 48);
        let name_len = (entry_size as usize).saturating_sub(56).min(72);
        let name_bytes = &buf[base + 56..base + 56 + name_len];
        let mut chars: Vec<u16> = Vec::new();
        for pair in name_bytes.chunks_exact(2) {
            let code = u16::from_le_bytes([pair[0], pair[1]]);
            if code == 0 {
                break;
            }
            chars.push(code);
        }
        let name = String::from_utf16_lossy(&chars);
        if first_lba == 0 || last_lba < first_lba {
            push_unique(
                anomalies,
                BootAnomaly::new(
                    &format!("gpt.{role}_partition_invalid_range"),
                    "high",
                    format!("GPT 分区 {i} 的 LBA 范围无效（first={first_lba}, last={last_lba}）"),
                ),
            );
        } else {
            if first_usable > 0 && (first_lba < first_usable || last_lba > last_usable) {
                push_unique(
                    anomalies,
                    BootAnomaly::new(
                        "gpt.partition_out_of_usable_range",
                        "high",
                        format!("GPT 分区 {i} 超出可用 LBA 范围 {first_usable}..={last_usable}"),
                    ),
                );
            }
            if let Some(total_sec) = total_sectors {
                if last_lba >= total_sec {
                    push_unique(
                        anomalies,
                        BootAnomaly::new(
                            "gpt.partition_out_of_disk",
                            "high",
                            format!("GPT 分区 {i} 超出磁盘末尾（last={last_lba}, 磁盘扇区数={total_sec}）"),
                        ),
                    );
                }
            }
            intervals.push((first_lba, last_lba, i as u32));
        }
        let size_bytes = if last_lba >= first_lba {
            (last_lba - first_lba + 1).saturating_mul(sector_size as u64)
        } else {
            0
        };
        partitions.push(GptPartition {
            index: i as u32,
            type_guid: format_guid_mixed(type_guid),
            unique_guid: format_guid_mixed(unique_guid),
            first_lba,
            last_lba,
            attributes,
            name,
            size_bytes,
        });
    }
    intervals.sort_by_key(|&(start, _, _)| start);
    for window in intervals.windows(2) {
        let (_, prev_end, prev_idx) = window[0];
        let (next_start, _, next_idx) = window[1];
        if next_start <= prev_end {
            push_unique(
                anomalies,
                BootAnomaly::new(
                    "gpt.partition_overlap",
                    "high",
                    format!("GPT 分区 {prev_idx} 与分区 {next_idx} 重叠"),
                ),
            );
            break;
        }
    }
    (partitions, digest)
}

fn parse_gpt_side(
    buf: &[u8],
    sector_size: u32,
    disk_size: Option<u64>,
    role: &str,
) -> GptSide {
    let mut side = GptSide::empty();
    if buf.is_empty() {
        return side;
    }
    side.present = true;
    let ss = sector_size as usize;
    if buf.len() < 92 {
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                &format!("gpt.{role}_truncated"),
                "high",
                format!("GPT {role} 数据仅 {} 字节，不足头部最小长度 92 字节", buf.len()),
            ),
        );
        return side;
    }

    let header_off = if role == "backup" {
        if buf.len() >= ss && &buf[buf.len() - ss..buf.len() - ss + 8] == b"EFI PART" {
            buf.len() - ss
        } else if &buf[..8] == b"EFI PART" {
            0
        } else {
            buf.len() - ss.min(buf.len())
        }
    } else {
        0
    };
    if header_off + 92 > buf.len() || &buf[header_off..header_off + 8] != b"EFI PART" {
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                &format!("gpt.{role}_signature_invalid"),
                "high",
                format!("GPT {role} 头部缺少 EFI PART 签名"),
            ),
        );
        return side;
    }
    side.signature_ok = true;
    let header = &buf[header_off..];
    let revision = u32_le(header, 8);
    let header_size = u32_le(header, 12);
    let stored_crc = u32_le(header, 16);
    if header_size < 92 || header_size as usize > ss || header_size as usize > header.len() {
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_header_size",
                "high",
                format!("GPT {role} 头部长度 {header_size} 非法（应为 92..={ss}）"),
            ),
        );
        side.header.revision = revision;
        side.header.header_size = header_size;
        return side;
    }
    let mut crc_buf = header[..header_size as usize].to_vec();
    crc_buf[16..20].copy_from_slice(&[0, 0, 0, 0]);
    let computed_crc = crc32_ieee(&crc_buf);
    let header_crc_ok = computed_crc == stored_crc;
    side.header_crc_ok = header_crc_ok;
    if !header_crc_ok {
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                &format!("gpt.{role}_header_crc_mismatch"),
                "high",
                format!(
                    "GPT {role} 头部 CRC32 不匹配（存储 0x{stored_crc:08X}，计算 0x{computed_crc:08X}）"
                ),
            ),
        );
    }

    let current_lba = u64_le(header, 24);
    let backup_lba = u64_le(header, 32);
    let first_usable = u64_le(header, 40);
    let last_usable = u64_le(header, 48);
    let disk_guid = format_guid_mixed(&header[56..72]);
    let entries_lba = u64_le(header, 72);
    let entry_count = u32_le(header, 80);
    let entry_size = u32_le(header, 84);
    let entries_crc = u32_le(header, 88);
    side.header = GptHeaderFields {
        revision,
        header_size,
        current_lba,
        backup_lba,
        first_usable,
        last_usable,
        disk_guid,
        entry_count,
        entry_size,
        entries_crc,
    };

    let mut structural_ok = true;
    if revision != 0x0001_0000 {
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.unusual_revision",
                "low",
                format!("GPT {role} 修订版本为 0x{revision:08X}（常见为 0x00010000）"),
            ),
        );
    }
    if role == "primary" && current_lba != 1 {
        structural_ok = false;
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_current_lba",
                "high",
                format!("GPT 主头部 CurrentLBA={current_lba}，应为 1"),
            ),
        );
    } else if role == "backup" && current_lba <= 1 {
        structural_ok = false;
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_current_lba",
                "high",
                format!("GPT 备份头部 CurrentLBA={current_lba} 非法"),
            ),
        );
    }
    if backup_lba == current_lba {
        structural_ok = false;
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_backup_lba",
                "high",
                format!("GPT {role} 头部 AlternateLBA 与 CurrentLBA 相同（{current_lba}）"),
            ),
        );
    }
    if first_usable == 0 || first_usable > last_usable {
        structural_ok = false;
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_usable_range",
                "high",
                format!("GPT {role} 可用 LBA 范围无效（{first_usable}..={last_usable}）"),
            ),
        );
    }
    if let Some(size) = disk_size {
        let total_sectors = size / sector_size as u64;
        if last_usable >= total_sectors {
            structural_ok = false;
            push_unique(
                &mut side.anomalies,
                BootAnomaly::new(
                    "gpt.usable_range_out_of_disk",
                    "high",
                    format!("GPT {role} LastUsableLBA={last_usable} 超出磁盘扇区数 {total_sectors}"),
                ),
            );
        }
        if role == "primary" && backup_lba >= total_sectors {
            structural_ok = false;
            push_unique(
                &mut side.anomalies,
                BootAnomaly::new(
                    "gpt.backup_lba_out_of_disk",
                    "high",
                    format!("GPT 主头部 AlternateLBA={backup_lba} 超出磁盘扇区数 {total_sectors}"),
                ),
            );
        }
    }
    if entry_size < 128 || entry_size > 4096 || !entry_size.is_power_of_two() {
        structural_ok = false;
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_entry_size",
                "high",
                format!("GPT {role} 分区表项大小 {entry_size} 非法"),
            ),
        );
    }
    if entry_count == 0 || entry_count > MAX_GPT_ENTRIES {
        structural_ok = false;
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_entry_count",
                "high",
                format!("GPT {role} 分区表项数量 {entry_count} 非法"),
            ),
        );
    }
    if entries_lba == 0 {
        structural_ok = false;
        push_unique(
            &mut side.anomalies,
            BootAnomaly::new(
                "gpt.invalid_entries_lba",
                "high",
                format!("GPT {role} PartitionEntryLBA 为 0"),
            ),
        );
    }

    side.valid = side.signature_ok && header_crc_ok && structural_ok;
    if !(entry_size >= 128 && entry_size <= 4096 && entry_size.is_power_of_two() && entry_count > 0 && entry_count <= MAX_GPT_ENTRIES) {
        return side;
    }
    let entries_total = (entry_count as usize).saturating_mul(entry_size as usize);
    let entries_offset: Option<usize> = if role == "primary" {
        entries_lba
            .checked_sub(1)
            .and_then(|lba| (lba as usize).checked_mul(ss))
            .filter(|offset| offset.saturating_add(entries_total) <= buf.len())
    } else {
        let sectors_read = (buf.len() / ss) as u64;
        if sectors_read == 0 || current_lba + 1 < sectors_read {
            None
        } else {
            let buffer_start_lba = current_lba + 1 - sectors_read;
            if entries_lba >= buffer_start_lba {
                let offset = ((entries_lba - buffer_start_lba) as usize).checked_mul(ss);
                offset.filter(|off| off.saturating_add(entries_total) <= buf.len())
            } else {
                None
            }
        }
    };
    if let Some(entries_off) = entries_offset {
        side.entries_checked = true;
        let entries_slice = &buf[entries_off..entries_off + entries_total];
        let computed = crc32_ieee(entries_slice);
        let ok = computed == entries_crc;
        side.entries_crc_ok = Some(ok);
        if !ok {
            side.valid = false;
            push_unique(
                &mut side.anomalies,
                BootAnomaly::new(
                    &format!("gpt.{role}_entries_crc_mismatch"),
                    "high",
                    format!(
                        "GPT {role} 分区表 CRC32 不匹配（存储 0x{entries_crc:08X}，计算 0x{computed:08X}）"
                    ),
                ),
            );
        }
        let (partitions, digest) = parse_gpt_entries(
            buf,
            entries_off,
            entry_count,
            entry_size,
            first_usable,
            last_usable,
            sector_size,
            disk_size,
            role,
            &mut side.anomalies,
        );
        side.entries = partitions;
        side.entry_digest = digest;
    }

    side
}

pub fn analyze_gpt(
    primary: Option<&[u8]>,
    backup: Option<&[u8]>,
    sector_size: u32,
    disk_size: Option<u64>,
    protective_mbr: bool,
) -> GptReport {
    let mut report = GptReport::default();
    let primary_present = primary.map(|b| !b.is_empty()).unwrap_or(false);
    let backup_present = backup.map(|b| !b.is_empty()).unwrap_or(false);
    if !primary_present && !backup_present {
        return report;
    }
    report.present = true;
    report.checked = true;
    report.primary_present = primary_present;
    report.backup_present = backup_present;
    let primary_side = primary
        .filter(|b| !b.is_empty())
        .map(|b| parse_gpt_side(b, sector_size, disk_size, "primary"));
    let backup_side = backup
        .filter(|b| !b.is_empty())
        .map(|b| parse_gpt_side(b, sector_size, disk_size, "backup"));
    report.primary_valid = primary_side.as_ref().map(|s| s.valid).unwrap_or(false);
    report.backup_valid = backup_side.as_ref().map(|s| s.valid);
    report.backup_checked = backup_present;

    for side in [&primary_side, &backup_side].into_iter().flatten() {
        for anomaly in &side.anomalies {
            push_unique(&mut report.anomalies, anomaly.clone());
        }
    }

    let chosen = if primary_side.as_ref().map(|s| s.valid).unwrap_or(false) {
        primary_side.as_ref()
    } else if backup_side.as_ref().map(|s| s.valid).unwrap_or(false) {
        backup_side.as_ref()
    } else {
        primary_side.as_ref().or(backup_side.as_ref())
    };

    if let (Some(p), Some(b)) = (&primary_side, &backup_side) {
        if p.valid && b.valid {
            let mut matches = p.header.disk_guid == b.header.disk_guid
                && p.header.first_usable == b.header.first_usable
                && p.header.last_usable == b.header.last_usable
                && p.header.entry_count == b.header.entry_count
                && p.header.entry_size == b.header.entry_size
                && p.header.entries_crc == b.header.entries_crc
                && p.header.backup_lba == b.header.current_lba
                && b.header.backup_lba == p.header.current_lba;
            if matches && p.entries_checked && b.entries_checked {
                matches = p.entry_digest == b.entry_digest;
            }
            report.backup_matches = Some(matches);
            if !matches {
                push_unique(
                    &mut report.anomalies,
                    BootAnomaly::new(
                        "gpt.backup_mismatch",
                        "high",
                        "GPT 主头部/分区表与备份头部/分区表不一致（主备不同步或备份被篡改）",
                    ),
                );
            }
        } else if p.valid != b.valid {
            report.backup_matches = Some(false);
        }
    }

    if report.primary_present && !report.primary_valid {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "gpt.primary_invalid",
                "high",
                "GPT 主头部/分区表校验失败，已尝试使用备份表",
            ),
        );
    }
    if report.backup_present && report.backup_valid == Some(false) {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "gpt.backup_invalid",
                "high",
                "GPT 备份头部/分区表校验失败",
            ),
        );
    }

    if let Some(side) = chosen {
        report.signature_ok = side.signature_ok;
        report.header_crc_ok = side.header_crc_ok;
        report.entries_crc_ok = side.entries_crc_ok;
        report.entries_checked = side.entries_checked;
        report.disk_guid = side.header.disk_guid.clone();
        report.first_usable_lba = side.header.first_usable;
        report.last_usable_lba = side.header.last_usable;
        report.entry_count = side.header.entry_count;
        report.entry_size = side.header.entry_size;
        report.partitions = side.entries.clone();
        report.esp_partitions = report
            .partitions
            .iter()
            .filter(|p| p.type_guid.eq_ignore_ascii_case(ESP_TYPE_GUID))
            .map(|p| p.index)
            .collect();
        report.esp_present = !report.esp_partitions.is_empty();
    }
    report.valid = match (primary_side.as_ref(), backup_side.as_ref()) {
        (Some(p), Some(b)) => p.valid && b.valid && report.backup_matches != Some(false),
        (Some(p), None) => p.valid,
        (None, Some(b)) => b.valid,
        (None, None) => false,
    };
    if report.valid && !protective_mbr {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "gpt.protective_mbr_missing",
                "medium",
                "存在有效 GPT，但 MBR 中没有 0xEE 保护性分区项",
            ),
        );
    }
    if report.valid && report.entry_count > 0 && report.partitions.is_empty() {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "gpt.no_partitions",
                "medium",
                "GPT 分区表有效但没有任何分区项",
            ),
        );
    }
    report
}

fn vbr_code_bytes(data: &[u8], filesystem: &str) -> Vec<u8> {
    let end = data.len().min(510);
    if end == 0 {
        return Vec::new();
    }
    if matches!(filesystem, "BitLocker" | "unknown") {
        return data[..end].to_vec();
    }
    let (code_start, code_tail) = match filesystem {
        "NTFS" => (11usize, 84usize),
        "FAT32" => (11, 90),
        "FAT12" | "FAT16" => (11, 62),
        "exFAT" => (11, 120),
        "ReFS" => (11, 90),
        _ => (11, 90),
    };
    let mut out = Vec::with_capacity(end);
    out.extend_from_slice(&data[..code_start.min(end)]);
    if code_tail < end {
        out.extend_from_slice(&data[code_tail..end]);
    }
    out
}

pub fn analyze_vbr(name: &str, data: &[u8]) -> VbrReport {
    let mut report = VbrReport::empty(name);
    if data.is_empty() {
        return report;
    }
    report.present = true;
    report.size = data.len();
    report.sha256 = sha256_hex(data);
    if data.len() < 512 {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "vbr.truncated",
                "high",
                format!("{name} 引导扇区仅 {} 字节，不足 512 字节", data.len()),
            ),
        );
        return report;
    }
    let sector = &data[..512];
    report.signature_valid = sector[510] == 0x55 && sector[511] == 0xAA;
    report.jump_valid = matches!(sector[0], 0xEB | 0xE9);
    let all_zero = is_all_zero(&sector[..510]);
    if all_zero {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "vbr.empty_boot_sector",
                "high",
                format!("{name} 引导扇区前 510 字节全为零（未格式化或引导区被清空）"),
            ),
        );
    } else {
        if !report.signature_valid {
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "vbr.invalid_signature",
                    "high",
                    format!("{name} 引导扇区缺少 0x55AA 签名"),
                ),
            );
        }
        if !report.jump_valid {
            push_unique(
                &mut report.anomalies,
                BootAnomaly::new(
                    "vbr.invalid_jump",
                    "high",
                    format!("{name} 引导扇区起始字节为 0x{:02X}，不是有效的跳转指令", sector[0]),
                ),
            );
        }
    }

    let oem = &sector[3..11];
    let filesystem = if oem == b"NTFS    " {
        "NTFS"
    } else if oem == b"EXFAT   " {
        "exFAT"
    } else if oem == b"-FVE-FS-" {
        "BitLocker"
    } else if oem == b"ReFS    " {
        "ReFS"
    } else if &sector[82..90] == b"FAT32   " {
        "FAT32"
    } else if &sector[54..62] == b"FAT12   " {
        "FAT12"
    } else if &sector[54..62] == b"FAT16   " {
        "FAT16"
    } else if &sector[54..59] == b"FAT  " {
        "FAT"
    } else {
        "unknown"
    };
    report.filesystem = filesystem.to_string();

    if !all_zero {
        match filesystem {
            "NTFS" => {
                let bps = u16_le(sector, 11) as u32;
                let spc = sector[13] as u32;
                let reserved = u16_le(sector, 14);
                report.bytes_per_sector = bps;
                report.sectors_per_cluster = spc;
                report.total_sectors = u64_le(sector, 40);
                let ok = (512..=4096).contains(&bps)
                    && bps.is_power_of_two()
                    && spc.is_power_of_two()
                    && (1..=128).contains(&spc)
                    && report.total_sectors > 0;
                if !ok {
                    push_unique(
                        &mut report.anomalies,
                        BootAnomaly::new(
                            "vbr.invalid_bpb",
                            "high",
                            format!("{name} NTFS BPB 参数异常（bytes/sector={bps}, sectors/cluster={spc}, reserved={reserved}）"),
                        ),
                    );
                }
            }
            "FAT12" | "FAT16" | "FAT" | "FAT32" => {
                let bps = u16_le(sector, 11) as u32;
                let spc = sector[13] as u32;
                let reserved = u16_le(sector, 14);
                let fats = sector[16] as u32;
                let total16 = u16_le(sector, 19) as u64;
                let total32 = u32_le(sector, 32) as u64;
                let total = if total16 != 0 { total16 } else { total32 };
                report.bytes_per_sector = bps;
                report.sectors_per_cluster = spc;
                report.total_sectors = total;
                let ok = (512..=4096).contains(&bps)
                    && bps.is_power_of_two()
                    && spc.is_power_of_two()
                    && (1..=128).contains(&spc)
                    && reserved > 0
                    && fats > 0
                    && total > 0;
                if !ok {
                    push_unique(
                        &mut report.anomalies,
                        BootAnomaly::new(
                            "vbr.invalid_bpb",
                            "high",
                            format!("{name} {filesystem} BPB 参数异常（bytes/sector={bps}, sectors/cluster={spc}, reserved={reserved}, fats={fats}）"),
                        ),
                    );
                }
            }
            "exFAT" => {
                let bps_shift = sector[108];
                let spc_shift = sector[109];
                report.total_sectors = u64_le(sector, 72);
                if (9..=12).contains(&bps_shift) {
                    report.bytes_per_sector = 1u32 << bps_shift;
                }
                if spc_shift <= 25 {
                    report.sectors_per_cluster = 1u32 << spc_shift;
                }
                let ok = (9..=12).contains(&bps_shift) && spc_shift <= 25 && report.total_sectors > 0;
                if !ok {
                    push_unique(
                        &mut report.anomalies,
                        BootAnomaly::new(
                            "vbr.invalid_bpb",
                            "high",
                            format!("{name} exFAT BPB 参数异常（bps_shift={bps_shift}, spc_shift={spc_shift}）"),
                        ),
                    );
                }
            }
            "BitLocker" | "ReFS" => {}
            _ => {
                push_unique(
                    &mut report.anomalies,
                    BootAnomaly::new(
                        "vbr.unknown_filesystem",
                        "medium",
                        format!("{name} 引导扇区文件系统标识未知（{}）", hex_lower(oem)),
                    ),
                );
            }
        }
    }

    let code = vbr_code_bytes(sector, filesystem);
    report.boot_code_entropy = shannon_entropy(&code);
    if filesystem != "BitLocker"
        && report.signature_valid
        && code.len() > 64
        && code.iter().filter(|&&b| b != 0).count() > 64
        && report.boot_code_entropy > HIGH_ENTROPY_THRESHOLD
    {
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "vbr.high_entropy_boot_code",
                "high",
                format!(
                    "{name} 引导代码熵值 {:.2} 偏高，可能被加密/压缩或为未知引导器",
                    report.boot_code_entropy
                ),
            ),
        );
    }
    let pe_offsets = find_embedded_pe(data, 64 * 1024);
    if !pe_offsets.is_empty() {
        report.embedded_pe = true;
        push_unique(
            &mut report.anomalies,
            BootAnomaly::new(
                "vbr.embedded_pe",
                "high",
                format!("{name} 引导扇区发现嵌入的 PE 映像（偏移 {}）", pe_offsets[0]),
            ),
        );
    }
    report
}

fn aggregate_score(anomalies: &[BootAnomaly]) -> (u32, String) {
    let mut score = 0u32;
    let mut has_critical = false;
    for anomaly in anomalies {
        score = score.saturating_add(match anomaly.severity.as_str() {
            "critical" => {
                has_critical = true;
                60
            }
            "high" => 40,
            "medium" => 15,
            "low" => 5,
            _ => 0,
        });
    }
    let score = score.min(100);
    let verdict = if anomalies.is_empty() {
        "clean"
    } else if has_critical || score >= 60 {
        "malicious"
    } else {
        "suspicious"
    };
    (score, verdict.to_string())
}

fn decode_buf(req: &Value, key: &str) -> Result<Vec<u8>, String> {
    match req.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) => {
            if text.is_empty() {
                return Ok(Vec::new());
            }
            if text.len() > MAX_BUFFER_BYTES * 2 {
                return Err(format!("字段 {key} 过大"));
            }
            B64.decode(text)
                .map_err(|e| format!("字段 {key} 不是有效的 base64：{e}"))
        }
        _ => Err(format!("字段 {key} 必须为 base64 字符串")),
    }
}

fn parse_vbrs(req: &Value) -> Result<Vec<(String, Vec<u8>)>, String> {
    let Some(raw) = req.get("vbrs") else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = raw.as_array() else {
        return Err("vbrs 必须为数组".to_string());
    };
    if items.len() > MAX_VBR_COUNT {
        return Err(format!("vbrs 最多 {MAX_VBR_COUNT} 项"));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let name = if name.is_empty() {
            format!("volume{index}")
        } else {
            name.chars().take(128).collect()
        };
        let text = item
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or("");
        if text.len() > MAX_BUFFER_BYTES * 2 {
            return Err(format!("vbrs[{index}] 数据过大"));
        }
        let data = if text.is_empty() {
            Vec::new()
        } else {
            B64.decode(text)
                .map_err(|e| format!("vbrs[{index}].data 不是有效 base64：{e}"))?
        };
        out.push((name, data));
    }
    Ok(out)
}

pub fn analyze_request(req: &Value) -> Result<Value, String> {
    let sector_size_u64 = req
        .get("sector_size")
        .and_then(Value::as_u64)
        .unwrap_or(512);
    if !matches!(sector_size_u64, 512 | 1024 | 2048 | 4096) {
        return Err("sector_size 只支持 512/1024/2048/4096".to_string());
    }
    let sector_size = sector_size_u64 as u32;
    let disk_size = req.get("disk_size").and_then(Value::as_u64).filter(|&v| v > 0);
    let mbr_bytes = decode_buf(req, "mbr")?;
    if mbr_bytes.len() > MAX_BUFFER_BYTES {
        return Err("mbr 数据过大（最多 4 MiB）".to_string());
    }
    let gpt_primary = decode_buf(req, "gpt_primary")?;
    let gpt_backup = decode_buf(req, "gpt_backup")?;
    if gpt_primary.len() > MAX_BUFFER_BYTES || gpt_backup.len() > MAX_BUFFER_BYTES {
        return Err("GPT 数据过大（最多 4 MiB）".to_string());
    }
    let vbrs = parse_vbrs(req)?;

    let mbr = analyze_mbr(&mbr_bytes, sector_size, disk_size);
    let gpt = analyze_gpt(
        if gpt_primary.is_empty() { None } else { Some(gpt_primary.as_slice()) },
        if gpt_backup.is_empty() { None } else { Some(gpt_backup.as_slice()) },
        sector_size,
        disk_size,
        mbr.primary_gpt_protective,
    );
    let mut vbr_reports = Vec::with_capacity(vbrs.len());
    for (name, data) in &vbrs {
        vbr_reports.push(analyze_vbr(name, data));
    }

    let mut anomalies: Vec<BootAnomaly> = Vec::new();
    for anomaly in mbr.anomalies.iter().chain(gpt.anomalies.iter()) {
        push_unique(&mut anomalies, anomaly.clone());
    }
    for vbr in &vbr_reports {
        for anomaly in &vbr.anomalies {
            let scoped = BootAnomaly::new(
                &anomaly.code,
                &anomaly.severity,
                format!("{}：{}", vbr.name, anomaly.message),
            );
            push_unique(&mut anomalies, scoped);
        }
    }
    let (risk_score, verdict) = aggregate_score(&anomalies);
    let report = BootReport {
        schema: BOOT_SCHEMA,
        sector_size,
        disk_size,
        anomaly_count: anomalies.len(),
        risk_score,
        verdict,
        mbr,
        gpt,
        vbrs: vbr_reports,
        anomalies,
    };
    let mut value = serde_json::to_value(report).map_err(|e| e.to_string())?;
    value["ok"] = json!(true);
    value["engine"] = json!("rust");
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        B64.encode(bytes)
    }

    fn standard_mbr_boot_code() -> Vec<u8> {
        // Minimal non-zero x86-like stub + recognizable strings; low entropy.
        let mut code = vec![0x33, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0x8E, 0xD8, 0xBE];
        let messages = b"Invalid partition table\0Error loading operating system\0Missing operating system\0";
        code.extend_from_slice(messages);
        code.resize(440, 0);
        code
    }

    fn make_mbr(partitions: &[(u8, u8, u32, u32)]) -> Vec<u8> {
        let mut mbr = vec![0u8; 512];
        let code = standard_mbr_boot_code();
        mbr[..440].copy_from_slice(&code);
        for (i, &(flag, ptype, start, sectors)) in partitions.iter().enumerate() {
            let base = 446 + i * 16;
            mbr[base] = flag;
            mbr[base + 4] = ptype;
            mbr[base + 8..base + 12].copy_from_slice(&start.to_le_bytes());
            mbr[base + 12..base + 16].copy_from_slice(&sectors.to_le_bytes());
        }
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        mbr
    }

    fn guid_bytes(seed: u8) -> [u8; 16] {
        let mut g = [0u8; 16];
        for (i, b) in g.iter_mut().enumerate() {
            *b = seed.wrapping_mul(17).wrapping_add(i as u8);
        }
        g[6] = (g[6] & 0x0F) | 0x40;
        g[8] = (g[8] & 0x3F) | 0x80;
        g
    }

    fn make_gpt(disk_guid_seed: u8, entries: &[(u64, u64, &str)], first_usable: u64, last_usable: u64) -> (Vec<u8>, Vec<u8>) {
        let sector_size = 512usize;
        let entry_size = 128usize;
        let entry_count = 128usize;
        let entry_bytes_len = entry_size * entry_count;
        let entry_sectors = entry_bytes_len / sector_size;
        let total_sectors = 4096u64;
        let backup_header_lba = total_sectors - 1;
        let backup_entries_lba = backup_header_lba - entry_sectors as u64;
        let mut entries_buf = vec![0u8; entry_bytes_len];
        for (i, (first, last, name)) in entries.iter().enumerate() {
            let base = i * entry_size;
            if *name == "EFI System" {
                // Mixed-endian GUID C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
                entries_buf[base..base + 16].copy_from_slice(&[
                    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
                ]);
            } else {
                entries_buf[base..base + 16].copy_from_slice(&guid_bytes((i + 1) as u8));
            }
            entries_buf[base + 16..base + 32].copy_from_slice(&guid_bytes(((i + 1) as u8).wrapping_add(40)));
            entries_buf[base + 32..base + 40].copy_from_slice(&first.to_le_bytes());
            entries_buf[base + 40..base + 48].copy_from_slice(&last.to_le_bytes());
            let utf16: Vec<u16> = name.encode_utf16().collect();
            for (j, ch) in utf16.iter().enumerate() {
                if 56 + j * 2 + 2 <= entry_size {
                    entries_buf[base + 56 + j * 2..base + 56 + j * 2 + 2]
                        .copy_from_slice(&ch.to_le_bytes());
                }
            }
        }
        let entries_crc = crc32_ieee(&entries_buf);
        let disk_guid = guid_bytes(disk_guid_seed);

        let build_header = |current_lba: u64, backup_lba: u64, entries_lba: u64| -> Vec<u8> {
            let mut h = vec![0u8; 92];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&current_lba.to_le_bytes());
            h[32..40].copy_from_slice(&backup_lba.to_le_bytes());
            h[40..48].copy_from_slice(&first_usable.to_le_bytes());
            h[48..56].copy_from_slice(&last_usable.to_le_bytes());
            h[56..72].copy_from_slice(&disk_guid);
            h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
            h[80..84].copy_from_slice(&(entry_count as u32).to_le_bytes());
            h[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
            h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
            let crc = crc32_ieee(&h);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            let mut sector = vec![0u8; sector_size];
            sector[..92].copy_from_slice(&h);
            sector
        };

        // Primary buffer starts at LBA 1: header sector + entries.
        let mut primary = build_header(1, backup_header_lba, 2);
        primary.extend_from_slice(&entries_buf);
        // Backup buffer is the last (entries + header) sectors, header last.
        let mut backup = entries_buf.clone();
        backup.extend_from_slice(&build_header(backup_header_lba, 1, backup_entries_lba));
        (primary, backup)
    }

    fn make_vbr(fs: &str) -> Vec<u8> {
        let mut v = vec![0u8; 512];
        v[0] = 0xEB;
        v[1] = 0x52;
        v[2] = 0x90;
        match fs {
            "NTFS" => {
                v[3..11].copy_from_slice(b"NTFS    ");
                v[11..13].copy_from_slice(&512u16.to_le_bytes());
                v[13] = 8;
                v[14..16].copy_from_slice(&0u16.to_le_bytes());
                v[40..48].copy_from_slice(&100_000u64.to_le_bytes());
            }
            "FAT32" => {
                v[3..11].copy_from_slice(b"MSDOS5.0");
                v[11..13].copy_from_slice(&512u16.to_le_bytes());
                v[13] = 8;
                v[14..16].copy_from_slice(&32u16.to_le_bytes());
                v[16] = 2;
                v[32..36].copy_from_slice(&200_000u32.to_le_bytes());
                v[82..90].copy_from_slice(b"FAT32   ");
            }
            "BitLocker" => {
                v[3..11].copy_from_slice(b"-FVE-FS-");
            }
            _ => {}
        }
        // some realistic low-entropy boot code/messages
        let code = b"This program cannot be run in DOS mode.\r\n";
        v[100..100 + code.len()].copy_from_slice(code);
        v[510] = 0x55;
        v[511] = 0xAA;
        v
    }

    #[test]
    fn crc32_matches_known_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[0u8; 100]), 0.0);
        let alternating: Vec<u8> = (0u16..256).cycle().map(|v| v as u8).take(1024).collect();
        let h = shannon_entropy(&alternating);
        assert!((h - 8.0).abs() < 0.001, "h={h}");
    }

    #[test]
    fn mbr_valid_ntfs_partition_clean() {
        let mbr_data = make_mbr(&[(0x80, 0x07, 2048, 100_000)]);
        let report = analyze_mbr(&mbr_data, 512, Some(100_000_000));
        assert!(report.present);
        assert!(report.signature_valid);
        assert_eq!(report.partitions.len(), 4);
        assert!(report.partitions[0].bootable);
        assert_eq!(report.partitions[0].type_name, "NTFS/exFAT");
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
    }

    #[test]
    fn mbr_invalid_signature_and_truncated() {
        let mut data = vec![0x90u8; 512];
        let report = analyze_mbr(&data, 512, None);
        assert!(!report.signature_valid);
        assert!(report.anomalies.iter().any(|a| a.code == "mbr.invalid_signature"));
        let short = analyze_mbr(&data[..100], 512, None);
        assert!(short.anomalies.iter().any(|a| a.code == "mbr.truncated"));
        data.fill(0);
        let zero = analyze_mbr(&data, 512, None);
        assert!(zero.anomalies.iter().any(|a| a.code == "mbr.empty_disk"));
    }

    #[test]
    fn mbr_detects_overlap_hybrid_and_oob() {
        let mbr_data = make_mbr(&[
            (0x80, 0x07, 2048, 5000),
            (0x00, 0x0B, 4096, 5000),
            (0x00, 0xEE, 1, u32::MAX),
            (0x00, 0x07, 300_000_000, 10),
        ]);
        let report = analyze_mbr(&mbr_data, 512, Some(100_000_000));
        for code in [
            "mbr.partition_overlap",
            "mbr.partition_out_of_range",
            "mbr.hybrid_protective",
        ] {
            assert!(report.anomalies.iter().any(|a| a.code == code), "missing {code}: {:?}", report.anomalies);
        }
        assert!(report.primary_gpt_protective);
        assert!(report.hybrid_mbr);
    }

    #[test]
    fn mbr_detects_high_entropy_and_embedded_pe() {
        let mut code = Vec::new();
        let mut state = 0x1234_5678u32;
        for _ in 0..440 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            code.push((state >> 24) as u8);
        }
        // Build a minimal valid PE header inside the 440-byte code area.
        let pe_off = 0x40usize;
        code[0] = b'M';
        code[1] = b'Z';
        code[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        code[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        let mut mbr_data = make_mbr(&[(0x80, 0x07, 2048, 1000)]);
        mbr_data[..440].copy_from_slice(&code);
        let report = analyze_mbr(&mbr_data, 512, None);
        assert!(report.embedded_pe);
        assert!(report.anomalies.iter().any(|a| a.code == "mbr.embedded_pe"));
        assert!(report.anomalies.iter().any(|a| a.code == "mbr.high_entropy_boot_code"));
    }

    #[test]
    fn mbr_ignores_zeros_in_boot_code_detection_for_empty_disk() {
        let report = analyze_mbr(&vec![0u8; 512], 512, None);
        assert!(report.anomalies.iter().any(|a| a.code == "mbr.empty_disk"));
        assert!(!report.anomalies.iter().any(|a| a.code == "mbr.invalid_signature"));
    }

    #[test]
    fn gpt_valid_primary_and_backup() {
        let (primary, backup) = make_gpt(7, &[(2048, 3000, "EFI System"), (3001, 4062, "System")], 34, 4062);
        let mbr_data = make_mbr(&[(0x00, 0xEE, 1, u32::MAX)]);
        let mbr = analyze_mbr(&mbr_data, 512, Some(4096 * 512));
        let report = analyze_gpt(Some(&primary), Some(&backup), 512, Some(4096 * 512), mbr.primary_gpt_protective);
        assert!(report.present && report.valid, "anomalies={:?}", report.anomalies);
        assert_eq!(report.backup_matches, Some(true));
        assert_eq!(report.entries_crc_ok, Some(true));
        assert_eq!(report.partitions.len(), 2);
        assert_eq!(report.partitions[0].name, "EFI System");
        assert_eq!(report.partitions[0].type_guid, ESP_TYPE_GUID);
        assert!(report.esp_present);
        assert_eq!(report.esp_partitions, vec![0]);
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
    }

    #[test]
    fn gpt_detects_crc_mismatch_and_backup_mismatch() {
        let (mut primary, backup) = make_gpt(7, &[(2048, 4095, "A")], 34, 4062);
        // Corrupt primary header CRC byte range without recomputing.
        primary[16] ^= 0xFF;
        let report = analyze_gpt(Some(&primary), Some(&backup), 512, Some(4096 * 512), true);
        assert!(!report.valid);
        assert!(report.anomalies.iter().any(|a| a.code == "gpt.primary_header_crc_mismatch"));
        assert!(report.anomalies.iter().any(|a| a.code == "gpt.primary_invalid"));
        assert_eq!(report.backup_valid, Some(true));

        // Fresh pair: mutate backup partition entry bytes -> backup entries CRC mismatch.
        let (primary2, mut backup2) = make_gpt(7, &[(2048, 4095, "A")], 34, 4062);
        backup2[0] ^= 0x01;
        let report2 = analyze_gpt(Some(&primary2), Some(&backup2), 512, Some(4096 * 512), true);
        assert!(!report2.valid);
        assert!(report2.anomalies.iter().any(|a| a.code == "gpt.backup_entries_crc_mismatch"));
        assert!(!report2.esp_present);
        assert!(report2.esp_partitions.is_empty());
    }

    #[test]
    fn gpt_detects_overlap_and_protective_missing() {
        let (primary, backup) = make_gpt(9, &[(2048, 3000, "A"), (2999, 3500, "B")], 34, 4062);
        let report = analyze_gpt(Some(&primary), Some(&backup), 512, Some(4096 * 512), false);
        assert!(report.anomalies.iter().any(|a| a.code == "gpt.partition_overlap"));
        assert!(report.anomalies.iter().any(|a| a.code == "gpt.protective_mbr_missing"));
    }

    #[test]
    fn vbr_recognizes_ntfs_fat32_bitlocker_and_anomalies() {
        let ntfs = analyze_vbr("C:", &make_vbr("NTFS"));
        assert!(ntfs.signature_valid && ntfs.jump_valid);
        assert_eq!(ntfs.filesystem, "NTFS");
        assert_eq!(ntfs.bytes_per_sector, 512);
        assert_eq!(ntfs.sectors_per_cluster, 8);
        assert!(ntfs.anomalies.is_empty(), "{:?}", ntfs.anomalies);

        let fat = analyze_vbr("D:", &make_vbr("FAT32"));
        assert_eq!(fat.filesystem, "FAT32");
        assert!(fat.anomalies.is_empty(), "{:?}", fat.anomalies);

        let bitlocker = analyze_vbr("E:", &make_vbr("BitLocker"));
        assert_eq!(bitlocker.filesystem, "BitLocker");
        assert!(bitlocker.anomalies.is_empty(), "{:?}", bitlocker.anomalies);

        let mut bad = make_vbr("NTFS");
        bad[0] = 0x00;
        bad[510] = 0x00;
        bad[11..13].copy_from_slice(&0u16.to_le_bytes());
        let report = analyze_vbr("F:", &bad);
        for code in ["vbr.invalid_signature", "vbr.invalid_jump", "vbr.invalid_bpb"] {
            assert!(report.anomalies.iter().any(|a| a.code == code), "missing {code}: {:?}", report.anomalies);
        }
        let short = analyze_vbr("G:", &bad[..100]);
        assert!(short.anomalies.iter().any(|a| a.code == "vbr.truncated"));
    }

    #[test]
    fn dispatch_boot_analyze_volume_only_and_invalid_args() {
        let req = json!({
            "op": "boot.analyze",
            "vbrs": [{"name": "C:", "data": b64(&make_vbr("NTFS"))}],
        });
        let out = analyze_request(&req).unwrap();
        assert_eq!(out["engine"], "rust");
        assert_eq!(out["schema"], 1);
        assert_eq!(out["mbr"]["present"], false);
        assert_eq!(out["vbrs"][0]["filesystem"], "NTFS");
        assert_eq!(out["verdict"], "clean");

        let (primary, backup) = make_gpt(3, &[(2048, 4095, "A")], 34, 4062);
        let req = json!({
            "op": "boot.analyze",
            "sector_size": 512,
            "disk_size": 4096 * 512,
            "mbr": b64(&make_mbr(&[(0, 0xEE, 1, u32::MAX)])),
            "gpt_primary": b64(&primary),
            "gpt_backup": b64(&backup),
        });
        let out = analyze_request(&req).unwrap();
        assert_eq!(out["gpt"]["valid"], true);
        assert_eq!(out["gpt"]["partitions"][0]["name"], "A");

        let bad = json!({"op": "boot.analyze", "sector_size": 1234});
        assert!(analyze_request(&bad).is_err());
        let bad_gpt = json!({"op": "boot.analyze", "gpt_primary": "not-base64!!"});
        assert!(analyze_request(&bad_gpt).is_err());
    }

    #[test]
    fn dispatch_boot_analyze_accepts_extra_gpt_buffers_only_when_present() {
        let out = analyze_request(&json!({"op": "boot.analyze", "mbr": b64(&make_mbr(&[(0x80, 0x07, 2048, 1000)]))})).unwrap();
        assert_eq!(out["gpt"]["present"], false);
        assert_eq!(out["mbr"]["partitions"][0]["type_name"], "NTFS/exFAT");
    }
}
