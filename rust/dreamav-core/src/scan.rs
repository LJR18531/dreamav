//! Fast Rust scan primitives: streaming SHA-256, Shannon entropy, PE metadata,
//! printable string extraction and parallel batch analysis.
//!
//! Memory use is bounded: only `SCAN_PREFIX_CAP` (4 MiB) of a file is retained
//! for PE parsing/strings; the rest is streamed through the SHA-256 hasher.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hash::FileSha256;

pub const SCAN_PREFIX_CAP: usize = 4 * 1024 * 1024;
pub const STRING_SCAN_CAP: usize = 1024 * 1024;
const TAIL_CAP: usize = 64 * 1024;
// Larger streaming chunks reduce ReadFile syscall count on multi-hundred-MB
// files without enlarging the retained prefix (still capped at 4 MiB).
const READ_CHUNK: usize = 256 * 1024;
const MIN_READ_CHUNK: usize = 4 * 1024;
const MAX_SAMPLE_STRINGS: usize = 64;
const MAX_COUNTED_STRINGS: usize = 20_000;
const MAX_STRING_LEN: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f64>,
    pub available_raw_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub machine: u16,
    pub timestamp: u32,
    pub number_of_sections: u16,
    pub optional_magic: u16,
    pub is_64bit: bool,
    pub is_dll: bool,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub subsystem: u16,
    pub sections: Vec<SectionInfo>,
    pub overlay_offset: u64,
    pub overlay_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_entropy: Option<f64>,
    pub parse_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureResult {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub is_pe: bool,
    pub entropy_head_4m: f64,
    pub entropy_tail_64k: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe: Option<PeInfo>,
    pub string_count: usize,
    pub utf16_string_count: usize,
    pub url_count: usize,
    pub ip_count: usize,
    pub registry_count: usize,
    pub strings_sample: Vec<String>,
    pub analyzed_prefix_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct HashResult {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256_bytes(data))
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn read_chunk_size(size_hint: Option<u64>) -> usize {
    size_hint
        .map(|size| (size as usize).clamp(MIN_READ_CHUNK, READ_CHUNK))
        .unwrap_or(READ_CHUNK)
}

pub fn hash_file(path: &str) -> Result<HashResult, String> {
    let mut file = File::open(path).map_err(|e| format!("打开文件失败：{e}"))?;
    let size_hint = file.metadata().ok().map(|meta| meta.len());
    let mut hasher = FileSha256::for_size(size_hint);
    let mut buf = vec![0u8; read_chunk_size(size_hint)];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取文件失败：{e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n])?;
        size += n as u64;
    }
    let digest = hasher.finalize()?;
    Ok(HashResult {
        path: path.to_string(),
        size,
        sha256: hex_lower(&digest),
    })
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8).map(|s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn parse_pe(prefix: &[u8], file_size: u64) -> Option<PeInfo> {
    if prefix.len() < 0x40 || &prefix[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32(prefix, 0x3c)? as usize;
    if e_lfanew.checked_add(24)? > prefix.len() {
        return None;
    }
    if &prefix[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let machine = read_u16(prefix, coff)?;
    let number_of_sections = read_u16(prefix, coff + 2)?;
    let timestamp = read_u32(prefix, coff + 4)?;
    let size_of_optional = read_u16(prefix, coff + 16)? as usize;
    let characteristics = read_u16(prefix, coff + 18)?;
    let opt = coff + 20;
    let suffix = if number_of_sections > 0 {
        format!("，{number_of_sections} 个区段")
    } else {
        String::new()
    };
    let fallback = || PeInfo {
        machine,
        timestamp,
        number_of_sections,
        optional_magic: 0,
        is_64bit: false,
        is_dll: characteristics & 0x2000 != 0,
        entry_point_rva: 0,
        image_base: 0,
        size_of_image: 0,
        subsystem: 0,
        sections: Vec::new(),
        overlay_offset: 0,
        overlay_size: 0,
        overlay_entropy: None,
        parse_note: format!("COFF 头已解析{suffix}，可选头截断"),
    };
    if size_of_optional < 2 || opt.checked_add(2)? > prefix.len() {
        return Some(fallback());
    }
    let magic = read_u16(prefix, opt)?;
    let is_64bit = magic == 0x20b;
    let (image_base, num_rva_off) = if is_64bit {
        (read_u64(prefix, opt + 24).unwrap_or(0), 108usize)
    } else {
        (read_u32(prefix, opt + 28).unwrap_or(0) as u64, 92usize)
    };
    let entry_point_rva = read_u32(prefix, opt + 16).unwrap_or(0);
    let size_of_image = read_u32(prefix, opt + 56).unwrap_or(0);
    let subsystem = read_u16(prefix, opt + 68).unwrap_or(0);
    let _ = num_rva_off; // reserved for future data-directory parsing

    let section_table = opt.checked_add(size_of_optional)?;
    let mut sections = Vec::new();
    let mut max_raw_end: u64 = 0;
    for i in 0..number_of_sections as usize {
        let off = match section_table.checked_add(i * 40) {
            Some(v) if v + 40 <= prefix.len() => v,
            _ => break,
        };
        let name_raw = &prefix[off..off + 8];
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_raw[..name_end]).trim().to_string();
        let virtual_size = read_u32(prefix, off + 8).unwrap_or(0);
        let virtual_address = read_u32(prefix, off + 12).unwrap_or(0);
        let raw_size = read_u32(prefix, off + 16).unwrap_or(0);
        let raw_pointer = read_u32(prefix, off + 20).unwrap_or(0);
        let sec_chars = read_u32(prefix, off + 36).unwrap_or(0);
        let (available, entropy) = if raw_size == 0 || raw_pointer == 0 {
            (0usize, None)
        } else {
            let start = raw_pointer as usize;
            let end = start.saturating_add(raw_size as usize);
            if start < prefix.len() {
                let end = end.min(prefix.len());
                let slice = &prefix[start..end];
                (slice.len(), Some(shannon_entropy(slice)))
            } else {
                (0, None)
            }
        };
        if raw_size > 0 {
            max_raw_end = max_raw_end.max(raw_pointer as u64 + raw_size as u64);
        }
        sections.push(SectionInfo {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_pointer,
            characteristics: sec_chars,
            entropy,
            available_raw_bytes: available,
        });
    }
    let overlay_offset = max_raw_end.min(file_size);
    let overlay_size = file_size.saturating_sub(overlay_offset);
    Some(PeInfo {
        machine,
        timestamp,
        number_of_sections,
        optional_magic: magic,
        is_64bit,
        is_dll: characteristics & 0x2000 != 0,
        entry_point_rva,
        image_base,
        size_of_image,
        subsystem,
        sections,
        overlay_offset,
        overlay_size,
        overlay_entropy: None,
        parse_note: format!(
            "{} 可选头，{} 个区段{suffix}",
            if is_64bit { "PE32+" } else { "PE32" },
            number_of_sections
        ),
    })
}

fn is_ascii_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn compute_tail_entropy(buf: &[u8], file_size: u64) -> f64 {
    if file_size <= TAIL_CAP as u64 {
        shannon_entropy(buf)
    } else {
        let start = buf.len().saturating_sub(TAIL_CAP);
        shannon_entropy(&buf[start..])
    }
}

fn classify_string(s: &str) -> (bool, bool, bool) {
    let lower = s.to_ascii_lowercase();
    let is_url = lower.contains("http://") || lower.contains("https://") || lower.contains("ftp://");
    let is_reg = lower.starts_with("hkey_")
        || lower.starts_with("hklm\\")
        || lower.starts_with("hkcu\\")
        || lower.contains("\\currentversion\\run")
        || lower.starts_with("software\\microsoft\\");
    let is_ip = s
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|part| {
            let nums: Vec<&str> = part.split('.').collect();
            nums.len() == 4 && nums.iter().all(|n| !n.is_empty() && n.len() <= 3 && n.parse::<u16>().map(|v| v <= 255).unwrap_or(false))
        });
    (is_url, is_ip, is_reg)
}

fn extract_strings_ascii(data: &[u8], sample: &mut Vec<String>) -> (usize, usize, usize, usize) {
    let mut count = 0usize;
    let mut url_count = 0usize;
    let mut ip_count = 0usize;
    let mut reg_count = 0usize;
    let mut current = Vec::new();
    let mut started = false;
    for &b in data {
        if is_ascii_printable(b) {
            if current.len() < MAX_STRING_LEN {
                current.push(b);
                started = true;
            }
            if current.len() == MAX_STRING_LEN {
                // Long strings are capped; keep scanning until terminator.
                started = true;
            }
        } else {
            if started && current.len() >= 5 && count < MAX_COUNTED_STRINGS {
                count += 1;
                let text = String::from_utf8_lossy(&current).to_string();
                let (is_url, is_ip, is_reg) = classify_string(&text);
                url_count += usize::from(is_url);
                ip_count += usize::from(is_ip);
                reg_count += usize::from(is_reg);
                if sample.len() < MAX_SAMPLE_STRINGS {
                    sample.push(text);
                }
            }
            current.clear();
            started = false;
        }
    }
    if started && current.len() >= 5 && count < MAX_COUNTED_STRINGS {
        count += 1;
        let text = String::from_utf8_lossy(&current).to_string();
        let (is_url, is_ip, is_reg) = classify_string(&text);
        url_count += usize::from(is_url);
        ip_count += usize::from(is_ip);
        reg_count += usize::from(is_reg);
        if sample.len() < MAX_SAMPLE_STRINGS {
            sample.push(text);
        }
    }
    (count, url_count, ip_count, reg_count)
}

fn extract_strings_utf16le(data: &[u8], sample: &mut Vec<String>) -> usize {
    let mut count = 0usize;
    let mut current = Vec::new();
    let mut i = 0usize;
    while i + 1 < data.len() {
        let ch = data[i];
        let zero = data[i + 1];
        if zero == 0 && is_ascii_printable(ch) {
            if current.len() < MAX_STRING_LEN {
                current.push(ch);
            }
            i += 2;
        } else {
            if current.len() >= 5 && count < MAX_COUNTED_STRINGS {
                count += 1;
                if sample.len() < MAX_SAMPLE_STRINGS {
                    sample.push(String::from_utf8_lossy(&current).to_string());
                }
            }
            current.clear();
            i += 1;
        }
    }
    if current.len() >= 5 && count < MAX_COUNTED_STRINGS {
        count += 1;
        if sample.len() < MAX_SAMPLE_STRINGS {
            sample.push(String::from_utf8_lossy(&current).to_string());
        }
    }
    count
}

pub fn file_features(path: &str, max_scan_prefix: Option<usize>) -> Result<FeatureResult, String> {
    let (features, _sample) = file_features_with_sample(path, max_scan_prefix)?;
    Ok(features)
}

/// Like [`file_features`], also returns the retained prefix sample so callers
/// such as `realtime::scan_path` can reuse it for PE header/data-directory and
/// resource-section inspection without reopening and re-reading the file.
/// Parse features + retain the prefix sample from an already-open file.
///
/// The file position is reset to zero first.  Shared by path-based callers and
/// the Windows handle scan path so both use identical streaming/hash logic.
pub fn file_features_with_sample_from_file(
    file: &mut File,
    path: &str,
    max_scan_prefix: Option<usize>,
) -> Result<(FeatureResult, Vec<u8>), String> {
    let size_hint = file.metadata().ok().map(|meta| meta.len());
    file_features_with_sample_from_file_hint(file, path, max_scan_prefix, size_hint)
}

/// Same as [`file_features_with_sample_from_file`] but reuses a size already
/// obtained from the caller's metadata call, avoiding a second stat syscall on
/// the real-time hot path.
pub fn file_features_with_sample_from_file_hint(
    file: &mut File,
    path: &str,
    max_scan_prefix: Option<usize>,
    size_hint: Option<u64>,
) -> Result<(FeatureResult, Vec<u8>), String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("重置文件读取位置失败：{e}"))?;
    let prefix_cap = max_scan_prefix
        .unwrap_or(SCAN_PREFIX_CAP)
        .clamp(4096, SCAN_PREFIX_CAP);
    let mut hasher = FileSha256::for_size(size_hint);
    let initial_prefix_cap = prefix_cap.min(size_hint.unwrap_or(prefix_cap as u64) as usize).max(1);
    let mut prefix: Vec<u8> = Vec::with_capacity(initial_prefix_cap);
    let mut tail: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; read_chunk_size(size_hint)];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取文件失败：{e}"))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        hasher.update(chunk)?;
        size += n as u64;
        if prefix.len() < prefix_cap {
            let take = (prefix_cap - prefix.len()).min(chunk.len());
            prefix.extend_from_slice(&chunk[..take]);
        }
        if chunk.len() >= TAIL_CAP {
            tail.clear();
            tail.extend_from_slice(&chunk[chunk.len() - TAIL_CAP..]);
        } else {
            tail.extend_from_slice(chunk);
            if tail.len() > TAIL_CAP {
                let drop_n = tail.len() - TAIL_CAP;
                tail.drain(..drop_n);
            }
        }
    }
    let digest = hasher.finalize()?;
    let sha256 = hex_lower(&digest);
    let entropy_head_4m = shannon_entropy(&prefix);
    let entropy_tail_64k = compute_tail_entropy(&tail, size);

    let mut pe = parse_pe(&prefix, size);
    if let Some(info) = pe.as_mut()
        && info.overlay_size > 0
    {
        {
            let sample_len = info.overlay_size.min(1024 * 1024) as usize;
            let mut overlay = Vec::with_capacity(sample_len);
            if file.seek(SeekFrom::Start(info.overlay_offset)).is_ok() {
                let mut remaining = sample_len;
                let mut tmp = [0u8; 32 * 1024];
                while remaining > 0 {
                    let want = remaining.min(tmp.len());
                    let n = match file.read(&mut tmp[..want]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    overlay.extend_from_slice(&tmp[..n]);
                    remaining -= n;
                }
            }
            if !overlay.is_empty() {
                info.overlay_entropy = Some(shannon_entropy(&overlay));
            }
        }
    }
    let string_region = &prefix[..prefix.len().min(STRING_SCAN_CAP)];
    let mut sample = Vec::new();
    let (string_count, url_count, ip_count, registry_count) =
        extract_strings_ascii(string_region, &mut sample);
    let utf16_string_count = extract_strings_utf16le(string_region, &mut sample);

    let features = FeatureResult {
        path: path.to_string(),
        size,
        sha256,
        is_pe: pe.is_some(),
        entropy_head_4m: round4(entropy_head_4m),
        entropy_tail_64k: round4(entropy_tail_64k),
        pe,
        string_count,
        utf16_string_count,
        url_count,
        ip_count,
        registry_count,
        strings_sample: sample,
        analyzed_prefix_bytes: prefix.len(),
    };
    Ok((features, prefix))
}

pub fn file_features_with_sample(
    path: &str,
    max_scan_prefix: Option<usize>,
) -> Result<(FeatureResult, Vec<u8>), String> {
    let p = Path::new(path);
    let mut file = File::open(p).map_err(|e| format!("打开文件失败：{e}"))?;
    file_features_with_sample_from_file(&mut file, path, max_scan_prefix)
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

pub fn batch_features(
    paths: &[String],
    max_scan_prefix: Option<usize>,
) -> Vec<serde_json::Value> {
    if paths.is_empty() {
        return Vec::new();
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 4)
        .min(paths.len());
    let queue = Mutex::new(VecDeque::from((0..paths.len()).collect::<Vec<_>>()));
    let results: Vec<Mutex<Option<serde_json::Value>>> =
        (0..paths.len()).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some(index) = queue.lock().ok().and_then(|mut q| q.pop_front()) {
                    let value = match file_features(&paths[index], max_scan_prefix) {
                        Ok(features) => serde_json::json!({"ok": true, "index": index, "features": features}),
                        Err(err) => serde_json::json!({"ok": false, "index": index, "path": paths[index], "error": err}),
                    };
                    if let Ok(mut slot) = results[index].lock() {
                        *slot = Some(value);
                    }
                }
            });
        }
    });
    results
        .into_iter()
        .enumerate()
        .map(|(i, slot)| {
            slot.into_inner()
                .ok()
                .flatten()
                .unwrap_or_else(|| serde_json::json!({"ok": false, "index": i, "error": "内部结果丢失"}))
        })
        .collect()
}

// --------------------------------------------------------------------- capped file read (scan hot path)
#[derive(Debug)]
pub enum ReadCappedError {
    Open(String),
    Read(String),
    Hash(String),
    BufferTooSmall,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadCapped {
    pub bytes_written: usize,
    pub sha256: String,
    pub truncated: bool,
}

/// Read a Windows file handle's exact bytes using a borrowed `File`, without
/// taking ownership or moving the caller's file pointer permanently.
///
/// The caller must guarantee `handle` is a valid readable file handle for the
/// duration of this call (Guard's verified handle context does).  A size
/// mismatch or a read that does not produce exactly `expected_size` bytes is
/// rejected so callers never scan a torn/changed snapshot.
#[cfg(windows)]
pub fn read_handle_bytes(
    handle: usize,
    expected_size: u64,
    max_bytes: u64,
) -> Result<Vec<u8>, ReadCappedError> {
    use std::mem::ManuallyDrop;
    use std::os::windows::io::{FromRawHandle, RawHandle};

    if handle == 0 || expected_size == 0 || max_bytes == 0 || expected_size > max_bytes {
        return Err(ReadCappedError::BufferTooSmall);
    }
    let mut file = ManuallyDrop::new(unsafe {
        File::from_raw_handle(handle as RawHandle)
    });
    let metadata = file
        .metadata()
        .map_err(|e| ReadCappedError::Open(e.to_string()))?;
    if !metadata.is_file() {
        return Err(ReadCappedError::Open("不是普通文件".to_string()));
    }
    let actual = metadata.len();
    if actual != expected_size || actual > max_bytes {
        return Err(ReadCappedError::BufferTooSmall);
    }
    let original = file
        .stream_position()
        .map_err(|e| ReadCappedError::Read(e.to_string()))?;
    if let Err(err) = file.seek(SeekFrom::Start(0)) {
        let _ = file.seek(SeekFrom::Start(original));
        return Err(ReadCappedError::Read(err.to_string()));
    }
    let mut data = Vec::with_capacity(actual as usize);
    let read_result = (&mut *file)
        .take(actual.saturating_add(1))
        .read_to_end(&mut data);
    let restore_result = file.seek(SeekFrom::Start(original));
    if let Err(err) = read_result {
        let _ = restore_result;
        return Err(ReadCappedError::Read(err.to_string()));
    }
    if let Err(err) = restore_result {
        return Err(ReadCappedError::Read(err.to_string()));
    }
    if data.len() as u64 != actual {
        return Err(ReadCappedError::Read(
            "读取期间文件大小发生变化".to_string(),
        ));
    }
    Ok(data)
}

#[cfg(not(windows))]
pub fn read_handle_bytes(
    _handle: usize,
    _expected_size: u64,
    _max_bytes: u64,
) -> Result<Vec<u8>, ReadCappedError> {
    Err(ReadCappedError::Open(
        "read_handle_bytes 仅支持 Windows 文件句柄".to_string(),
    ))
}

/// Read up to `max_bytes` into `out` while streaming the entire file through
/// SHA-256. Returns the number of bytes stored in `out`.
pub fn read_file_capped_into(
    path: &str,
    max_bytes: u64,
    out: &mut [u8],
) -> Result<ReadCapped, ReadCappedError> {
    let mut file = File::open(path).map_err(|e| ReadCappedError::Open(e.to_string()))?;
    let size_hint = file.metadata().ok().map(|meta| meta.len());
    let mut hasher = FileSha256::for_size(size_hint);
    let mut buf = vec![0u8; read_chunk_size(size_hint)];
    let mut total: u64 = 0;
    let mut stored: usize = 0;
    let mut truncated = false;
    loop {
        let n = file.read(&mut buf).map_err(|e| ReadCappedError::Read(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]).map_err(ReadCappedError::Hash)?;
        let prev_total = total;
        total += n as u64;
        let need_total = total.min(max_bytes) as usize;
        if need_total > out.len() {
            return Err(ReadCappedError::BufferTooSmall);
        }
        let already_stored = prev_total.min(max_bytes) as usize;
        if already_stored < need_total {
            let copy_n = need_total - already_stored;
            let src_start = if prev_total < max_bytes {
                0usize
            } else {
                return Err(ReadCappedError::BufferTooSmall);
            };
            if src_start + copy_n > n {
                return Err(ReadCappedError::BufferTooSmall);
            }
            out[already_stored..need_total].copy_from_slice(&buf[src_start..src_start + copy_n]);
            stored = need_total;
        }
        if total > max_bytes {
            truncated = true;
        }
    }
    let digest = hasher.finalize().map_err(ReadCappedError::Hash)?;
    Ok(ReadCapped {
        bytes_written: stored,
        sha256: hex_lower(&digest),
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_file(name: &str, data: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("dreamav-core-test-{}-{}", std::process::id(), name));
        let mut f = File::create(&path).unwrap();
        f.write_all(data).unwrap();
        path
    }

    #[cfg(windows)]
    #[test]
    fn handle_read_checks_size_and_restores_cursor() {
        use std::io::{Seek, SeekFrom};
        use std::os::windows::io::AsRawHandle;

        let path = temp_file("handle-read.bin", b"abcdef");
        let mut file = File::open(&path).unwrap();
        file.seek(SeekFrom::Start(2)).unwrap();
        let handle = file.as_raw_handle() as usize;
        let data = read_handle_bytes(handle, 6, 16).unwrap();
        assert_eq!(data, b"abcdef");
        assert_eq!(file.stream_position().unwrap(), 2);
        assert!(read_handle_bytes(handle, 5, 16).is_err());
        assert!(read_handle_bytes(handle, 6, 5).is_err());
        assert_eq!(file.stream_position().unwrap(), 2);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn hash_and_read_capped() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let path = temp_file("capped.bin", &data);
        let path_str = path.to_string_lossy().to_string();
        let h = hash_file(&path_str).unwrap();
        assert_eq!(h.size, data.len() as u64);
        assert_eq!(h.sha256, sha256_hex(&data));

        let mut out = vec![0u8; 4096];
        let capped = read_file_capped_into(&path_str, 4096, &mut out).unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.bytes_written, 4096);
        assert_eq!(capped.sha256, sha256_hex(&data));
        assert_eq!(&out[..], &data[..4096]);

        let mut small = vec![0u8; 10];
        assert!(matches!(
            read_file_capped_into(&path_str, 100, &mut small),
            Err(ReadCappedError::BufferTooSmall)
        ));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn pe_metadata_and_strings() {
        // Minimal PE32 header with one section and an overlay + URL string.
        let mut data = vec![0u8; 0x600];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes()); // machine
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // sections
        data[0x84 + 16..0x84 + 18].copy_from_slice(&0xe0u16.to_le_bytes()); // opt size
        data[0x84 + 18..0x84 + 20].copy_from_slice(&0x0102u16.to_le_bytes());
        let opt = 0x84 + 20;
        data[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
        data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        let sec = opt + 0xe0;
        data[sec..sec + 5].copy_from_slice(b".text");
        data[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        data[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let url = b"https://example.invalid/ransomware-note";
        data[0x300..0x300 + url.len()].copy_from_slice(url);

        let path = temp_file("mini.pe", &data);
        let result = file_features(&path.to_string_lossy(), None).unwrap();
        assert!(result.is_pe);
        let pe = result.pe.unwrap();
        assert_eq!(pe.number_of_sections, 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert_eq!(pe.overlay_size, data.len() as u64 - 0x400);
        assert!(result.url_count >= 1);
        assert!(result.strings_sample.iter().any(|s| s.contains("example.invalid")));
        let _ = std::fs::remove_file(path);
    }
}