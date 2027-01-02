//! PE infection static fast pre-check.
//!
//! The Python repair engine (`dreamav/cobra/pe_infection.py`) historically
//! constructed a full `pefile.PE` import/TLS parse plus a Capstone disassembler
//! for every valid PE scan, even when the file is clean.  That cost dominates
//! the per-file infection check on normal executables.  This module performs a
//! conservative static pre-check in Rust using only the existing crates:
//!
//! * parse DOS/COFF/optional headers and the section table;
//! * detect the structural payload variants A/B/C/D/E exactly as far as needed
//!   to decide whether the Python repair inspector must run;
//! * rule out the legacy Sality-style hook families (MSVC cookie entry call,
//!   SEH prolog, Borland `_heap_init`, `_initterm` import thunk, TLS callback)
//!   when their byte patterns/conditions are definitely absent.
//!
//! Any uncertainty returns `fallback` so Python computes the full detailed
//! result and repair plan.  Only a definitive `clean` is reported as clean;
//! this keeps parity with the Python implementation while allowing clean PEs
//! (the overwhelming majority) to skip pefile/Capstone entirely.

use serde_json::{Value, json};

use crate::realtime::{DataDir, resource_metrics};
use crate::scan;

const MAGIC_COOKIE_X86: &[u8] = b"\xbf\x4e\xe6\x40\xbb";
const MAGIC_COOKIE_X64: &[u8] = b"\x32\xa2\xdf\x2d\x99\x2b\x00\x00";

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const RELOC_BLOCK_MIN: u32 = 8;
const RELOC_BLOCK_MAX: u32 = 0x10_0000;
const MIN_RELOC_SECTION_RAW: u64 = 64 * 1024;
const MIN_UPX_PAYLOAD_RAW: u64 = 256 * 1024;

const RSRC_PAYLOAD_MIN: u64 = 400 * 1024;
const RSRC_PAYLOAD_MAX: u64 = 1500 * 1024;
const RSRC_HEAD_WINDOW: usize = 4 * 1024;
const RSRC_TAIL_WINDOW: usize = 64 * 1024;
const RSRC_HEAD_ENTROPY_MAX: f64 = 6.0;
const RSRC_TAIL_ENTROPY_MIN: f64 = 7.0;

const X64_PROLOGS: &[&[u8]] = &[
    b"\x48\x83\xec", b"\x48\x89", b"\x48\x8b", b"\x48\x8d", b"\x48\x81",
    b"\x40\x53", b"\x40\x55", b"\x40\x56", b"\x40\x57", b"\x4c\x89", b"\x4c\x8b",
    b"\x55\x48", b"\x53\x48", b"\x56\x48", b"\x57\x48", b"\x41\x54", b"\x41\x55",
    b"\x4c\x8d", b"\x48\xf7",
];
const X86_PROLOGS: &[&[u8]] = &[
    b"\x8b\xff", b"\x55\x8b\xec", b"\x55\x89\xe5", b"\x53\x8b\xdc", b"\x53\x56",
    b"\x8b\x44\x24", b"\x8b\x4c\x24", b"\x83\xec", b"\x6a\x60\x68", b"\x56\x8b\xf1",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastCheck {
    Clean,
    Fallback(&'static str),
}

impl FastCheck {
    pub fn to_json(self) -> Value {
        match self {
            FastCheck::Clean => json!({"action": "clean"}),
            FastCheck::Fallback(reason) => json!({"action": "fallback", "reason": reason}),
        }
    }
}

#[derive(Debug, Clone)]
struct Section {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
    characteristics: u32,
}

impl Section {
    fn trimmed_name(&self) -> &[u8] {
        let mut end = self.name.len();
        while end > 0 && self.name[end - 1] == 0 {
            end -= 1;
        }
        &self.name[..end]
    }
}

struct PeView<'a> {
    data: &'a [u8],
    is64: bool,
    entry_point: u32,
    image_base: u64,
    subsystem: u16,
    sections: Vec<Section>,
    data_dirs: Vec<(u32, u32)>,
}

fn rd_u16(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = data.get(off..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_u64(data: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s = data.get(off..end)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn name_starts_with_ascii_ci(name: &[u8], prefix: &[u8]) -> bool {
    name.len() >= prefix.len() && name[..prefix.len()].eq_ignore_ascii_case(prefix)
}

impl<'a> PeView<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            return None;
        }
        let pe_off = rd_u32(data, 0x3c)? as usize;
        if pe_off.checked_add(24)? > data.len() {
            return None;
        }
        if data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
            return None;
        }
        let coff = pe_off + 4;
        let machine = rd_u16(data, coff)?;
        let num_sections = rd_u16(data, coff + 2)? as usize;
        let opt_size = rd_u16(data, coff + 16)? as usize;
        if num_sections == 0 || num_sections > 512 {
            return None;
        }
        let opt = coff + 20;
        let opt_end = opt.checked_add(opt_size)?;
        if opt_end > data.len() {
            return None;
        }
        let magic = rd_u16(data, opt)?;
        let (dirs_count_off, dirs_off) = match magic {
            0x20b => (opt + 108, opt + 112),
            0x10b => (opt + 92, opt + 96),
            _ => return None,
        };
        if dirs_count_off + 4 > opt_end || dirs_off > opt_end {
            return None;
        }
        let entry_point = rd_u32(data, opt + 16)?;
        let image_base = if magic == 0x20b {
            rd_u64(data, opt + 24)?
        } else {
            rd_u32(data, opt + 28)? as u64
        };
        let subsystem = rd_u16(data, opt + 68)?;
        let dir_count = rd_u32(data, dirs_count_off)?.min(16) as usize;
        let mut data_dirs = Vec::with_capacity(dir_count);
        for idx in 0..dir_count {
            let off = dirs_off + idx * 8;
            if off + 8 > opt_end {
                break;
            }
            data_dirs.push((rd_u32(data, off)?, rd_u32(data, off + 4)?));
        }
        let sec_table = opt_end;
        let mut sections = Vec::with_capacity(num_sections);
        for idx in 0..num_sections {
            let off = sec_table + idx * 40;
            let raw = data.get(off..off + 40)?;
            let mut name = [0u8; 8];
            name.copy_from_slice(&raw[0..8]);
            // Keep the same 8-byte/32-bit layout pefile uses; fields are
            // little-endian in the on-disk section header.
            sections.push(Section {
                name,
                virtual_size: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
                virtual_address: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
                raw_size: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
                raw_pointer: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
                characteristics: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            });
        }
        Some(PeView {
            data,
            is64: machine == 0x8664,
            entry_point,
            image_base,
            subsystem,
            sections,
            data_dirs,
        })
    }

    fn dir_raw(&self, idx: usize) -> Option<(u32, u32)> {
        self.data_dirs.get(idx).copied()
    }

    fn section_span(sec: &Section) -> u64 {
        sec.virtual_size.max(sec.raw_size) as u64
    }

    fn section_of(&self, rva: i64) -> Option<&Section> {
        if rva < 0 {
            return None;
        }
        let rva = rva as u64;
        self.sections.iter().find(|sec| {
            let start = sec.virtual_address as u64;
            let span = Self::section_span(sec);
            rva >= start && rva < start.saturating_add(span)
        })
    }

    fn code_sec_of(&self, rva: i64) -> Option<&Section> {
        if rva < 0 {
            return None;
        }
        let rva = rva as u64;
        self.sections
            .iter()
            .filter(|sec| sec.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
            .find(|sec| {
                let start = sec.virtual_address as u64;
                let span = Self::section_span(sec);
                rva >= start && rva < start.saturating_add(span)
            })
    }

    /// Mirror `_PE.read(rva, n)`: map into the containing section's raw range
    /// starting at `PointerToRawData`, bounded by the whole input buffer.
    fn read_rva(&self, rva: i64, n: usize) -> &'a [u8] {
        if rva < 0 {
            return &[];
        }
        let Some(sec) = self.section_of(rva) else {
            return &[];
        };
        let off = sec.raw_pointer as i64 + (rva - sec.virtual_address as i64);
        if off < 0 || off as usize >= self.data.len() {
            return &[];
        }
        let start = off as usize;
        let end = start.saturating_add(n).min(self.data.len());
        &self.data[start..end]
    }
}

fn section_raw<'a>(data: &'a [u8], sec: &Section) -> &'a [u8] {
    let ptr = sec.raw_pointer as usize;
    if ptr >= data.len() {
        return &[];
    }
    let end = ptr.saturating_add(sec.raw_size as usize).min(data.len());
    &data[ptr..end]
}

fn entry_target_looks_cookie(pe: &PeView<'_>, rva: i64, magic: &[u8]) -> bool {
    if pe.code_sec_of(rva).is_none() {
        return false;
    }
    let mut cur = rva;
    for _ in 0..3 {
        let head = pe.read_rva(cur, 6);
        if head.len() < 5 {
            break;
        }
        if head[0] == 0xe9 {
            let rel = i32::from_le_bytes([head[1], head[2], head[3], head[4]]) as i64;
            cur = cur + 5 + rel;
            if pe.code_sec_of(cur).is_none() {
                return false;
            }
            continue;
        }
        if head[0] == 0xe8 && pe.read_rva(cur, 5) == pe.read_rva(rva, 5) && cur != rva {
            break;
        }
        break;
    }
    if pe.code_sec_of(cur).is_none() {
        return false;
    }
    if contains_subslice(pe.read_rva(cur, 192), magic)
        || contains_subslice(pe.read_rva(cur, 256), magic)
    {
        return true;
    }
    let head = pe.read_rva(rva, 8);
    let prologs = if pe.is64 { X64_PROLOGS } else { X86_PROLOGS };
    prologs.iter().any(|p| head.starts_with(p))
}

struct RelocEvidence {
    blocks: u32,
    tail_nonzero: usize,
}

fn reloc_evidence(raw: &[u8]) -> Option<RelocEvidence> {
    if raw.len() < RELOC_BLOCK_MIN as usize {
        return None;
    }
    let mut off = 0usize;
    let mut blocks = 0u32;
    while off + 8 <= raw.len() {
        let block_size = rd_u32(raw, off + 4)?;
        if !(RELOC_BLOCK_MIN..=RELOC_BLOCK_MAX).contains(&block_size) || (block_size & 1) != 0 {
            break;
        }
        let next = off.checked_add(block_size as usize)?;
        if next > raw.len() {
            break;
        }
        off = next;
        blocks += 1;
    }
    if blocks < 1 || off < RELOC_BLOCK_MIN as usize {
        return None;
    }
    let tail = &raw[off..];
    let tail_nonzero = tail.iter().filter(|&&b| b != 0).count();
    Some(RelocEvidence { blocks, tail_nonzero })
}

fn check_variant_reloc(pe: &PeView<'_>) -> Option<&'static str> {
    let last = pe.sections.last()?;
    let ptr = last.raw_pointer as u64;
    let raw_size = last.raw_size as u64;
    if ptr == 0 || raw_size == 0 || ptr + raw_size > pe.data.len() as u64 {
        return None;
    }
    let raw = &pe.data[ptr as usize..(ptr + raw_size) as usize];
    let name = last.trimmed_name();
    let dd5 = pe.dir_raw(5).unwrap_or((0, 0));
    if name_starts_with_ascii_ci(name, b"UPX1") {
        if raw_size < MIN_RELOC_SECTION_RAW {
            return None;
        }
        if pe
            .sections
            .iter()
            .any(|sec| name_starts_with_ascii_ci(sec.trimmed_name(), b"UPX0"))
        {
            return None;
        }
        let va = last.virtual_address as u64;
        let span = last.virtual_size.max(last.raw_size) as u64;
        let ep = pe.entry_point as u64;
        if ep >= va && ep < va.saturating_add(span) {
            return None;
        }
        if scan::shannon_entropy(raw) < 7.0 {
            return None;
        }
        if dd5.0 == last.virtual_address && dd5.1 > 0 {
            return Some("variant_a");
        }
        if dd5.0 == 0 && dd5.1 == 0 && raw_size >= MIN_UPX_PAYLOAD_RAW {
            return Some("variant_b");
        }
        return None;
    }
    if name.eq_ignore_ascii_case(b".reloc") {
        if raw_size < MIN_RELOC_SECTION_RAW {
            return None;
        }
        if matches!(pe.subsystem, 10..=13) {
            return None;
        }
        let ev = reloc_evidence(raw)?;
        if ev.blocks < 1 || ev.tail_nonzero <= 1024 {
            return None;
        }
        return Some("variant_c");
    }
    None
}

fn check_variant_rsrc_payload(pe: &PeView<'_>, data_len: usize) -> Option<&'static str> {
    let rsrc_indices: Vec<usize> = pe
        .sections
        .iter()
        .enumerate()
        .filter(|(_, sec)| sec.trimmed_name().eq_ignore_ascii_case(b".rsrc"))
        .map(|(idx, _)| idx)
        .collect();
    if rsrc_indices.len() != 1 {
        return None;
    }
    let sec = &pe.sections[rsrc_indices[0]];
    let ptr = sec.raw_pointer as u64;
    let raw_size = sec.raw_size as u64;
    if ptr == 0
        || raw_size < RSRC_PAYLOAD_MIN
        || ptr.checked_add(raw_size).map(|v| v > data_len as u64).unwrap_or(true)
    {
        return None;
    }
    let (dd2_rva, dd2_size) = pe.dir_raw(2)?;
    if dd2_rva == 0 || dd2_size == 0 {
        return None;
    }
    // The shared resource walker indexes offsets relative to the `.rsrc`
    // section start.  If the directory base differs, let Python handle it.
    if dd2_rva != sec.virtual_address {
        return Some("uncertain_rsrc_metrics");
    }
    let raw = &pe.data[ptr as usize..(ptr + raw_size) as usize];
    let dd2 = DataDir {
        rva: dd2_rva,
        size: dd2_size,
    };
    let Some(metrics) = resource_metrics(raw, sec.virtual_address, sec.raw_size, dd2) else {
        return Some("uncertain_rsrc_metrics");
    };
    if metrics.max_end > raw_size || metrics.max_end == 0 {
        return Some("uncertain_rsrc_metrics");
    }
    let slack = raw_size - metrics.max_end;
    if !(RSRC_PAYLOAD_MIN..=RSRC_PAYLOAD_MAX).contains(&slack) {
        return None;
    }
    let head_len = raw.len().min(RSRC_HEAD_WINDOW);
    let head_entropy = scan::shannon_entropy(&raw[..head_len]);
    let tail_start = raw.len().saturating_sub(RSRC_TAIL_WINDOW);
    let tail_entropy = scan::shannon_entropy(&raw[tail_start..]);
    if head_entropy <= RSRC_HEAD_ENTROPY_MAX && tail_entropy >= RSRC_TAIL_ENTROPY_MIN {
        Some("variant_d")
    } else {
        None
    }
}

fn check_variant_duplicate_rsrc(pe: &PeView<'_>, data_len: usize) -> bool {
    let rsrc_indices: Vec<usize> = pe
        .sections
        .iter()
        .enumerate()
        .filter(|(_, sec)| sec.trimmed_name().eq_ignore_ascii_case(b".rsrc"))
        .map(|(idx, _)| idx)
        .collect();
    if rsrc_indices.len() < 2 {
        return false;
    }
    for idx in rsrc_indices {
        let sec = &pe.sections[idx];
        let raw_size = sec.raw_size as u64;
        if !(RSRC_PAYLOAD_MIN..=RSRC_PAYLOAD_MAX).contains(&raw_size) {
            continue;
        }
        if sec.characteristics & IMAGE_SCN_MEM_WRITE == 0 {
            continue;
        }
        let ptr = sec.raw_pointer as u64;
        if ptr == 0
            || ptr.checked_add(raw_size).map(|v| v > data_len as u64).unwrap_or(true)
        {
            continue;
        }
        return true;
    }
    false
}

fn has_import_thunk_candidate(pe: &PeView<'_>) -> bool {
    let last_idx = pe.sections.len().saturating_sub(1);
    for (idx, sec) in pe.sections.iter().enumerate() {
        if idx == last_idx || sec.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
            continue;
        }
        let raw = section_raw(pe.data, sec);
        if raw.len() < 6 {
            continue;
        }
        let mut i = 0usize;
        while i + 6 <= raw.len() {
            if raw[i] == 0xe9 && raw[i + 5] == 0x00 {
                let rel = i32::from_le_bytes([raw[i + 1], raw[i + 2], raw[i + 3], raw[i + 4]])
                    as i64;
                let rva = sec.virtual_address as i64 + i as i64;
                let tgt = rva + 5 + rel;
                if pe.code_sec_of(tgt).is_some() {
                    let lo = i.saturating_sub(32);
                    let hi = i.saturating_add(40).min(raw.len());
                    let window = &raw[lo..hi];
                    let mut count = 0usize;
                    let mut j = 0usize;
                    while j + 2 <= window.len() {
                        if window[j] == 0xff && window[j + 1] == 0x25 {
                            count += 1;
                        }
                        j += 1;
                    }
                    if count >= 2 {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    false
}

fn legacy_prefilter(pe: &PeView<'_>) -> Option<&'static str> {
    let b = pe.read_rva(pe.entry_point as i64, 32);
    if b.is_empty() {
        return None;
    }
    let ep = pe.entry_point as i64;
    // 1) MSVC cookie entry call.  If the call target looks like a real cookie
    // initializer (magic nearby or normal prologue), Python suppresses the
    // hook even if `_find_cookie` has other candidates; otherwise fall back.
    if pe.is64 {
        if b.len() >= 14 && b.starts_with(b"\x48\x83\xec") && b[4] == 0xe8 {
            let cur = (ep + 4) + 5 + i32::from_le_bytes([b[5], b[6], b[7], b[8]]) as i64;
            if !entry_target_looks_cookie(pe, cur, MAGIC_COOKIE_X64) {
                return Some("legacy_msvc_cookie");
            }
        }
    } else if b.len() >= 10 && b[0] == 0xe8 && b[5] == 0xe9 {
        let cur = ep + 5 + i32::from_le_bytes([b[1], b[2], b[3], b[4]]) as i64;
        if !entry_target_looks_cookie(pe, cur, MAGIC_COOKIE_X86) {
            return Some("legacy_msvc_cookie");
        }
    }

    // 2) x86 SEH prolog helper call.
    if !pe.is64
        && b.len() >= 2
        && b[0] == 0x6a
        && b[1] == 0x60
        && (b.len() < 8 || (b[2] == 0x68 && b[7] == 0xe8))
    {
        return Some("legacy_seh_prolog");
    }

    // 3) Borland/Delphi `_heap_init` call (requires a HeapCreate import).
    if !pe.is64 && contains_subslice(pe.data, b"HeapCreate") {
        return Some("legacy_borland_heap");
    }

    // 4) `_initterm` import thunk overwrite pattern.
    if has_import_thunk_candidate(pe) {
        return Some("legacy_import_thunk");
    }

    // 5) TLS callback directory: mirror the Python callback-slot inspection
    // enough to know whether a slot points at an `E8 ... C2/C3` wrapper.  Only
    // that shape can trigger the TLS hook branch; if present, defer to Python
    // for original-callback comparison and repair planning.
    if let Some((tls_rva, tls_size)) = pe.dir_raw(9)
        && tls_rva != 0
        && tls_size >= 24
    {
        let tls_raw = pe.read_rva(tls_rva as i64, 24);
        if tls_raw.len() >= 24 {
            let cb_va = rd_u32(tls_raw, 12).unwrap_or(0);
            let cb_rva = if cb_va != 0 {
                cb_va as i64 - pe.image_base as i64
            } else {
                0
            };
            if cb_rva != 0 {
                let ptr_size = if pe.is64 { 8usize } else { 4usize };
                for idx in 0..16i64 {
                    let slot_rva = cb_rva + idx * ptr_size as i64;
                    let ptr_raw = pe.read_rva(slot_rva, ptr_size);
                    if ptr_raw.len() < ptr_size {
                        break;
                    }
                    let ptr = if pe.is64 {
                        rd_u64(ptr_raw, 0).unwrap_or(0)
                    } else {
                        rd_u32(ptr_raw, 0).unwrap_or(0) as u64
                    };
                    if ptr == 0 {
                        break;
                    }
                    let cur = ptr as i64 - pe.image_base as i64;
                    let cb_bytes = pe.read_rva(cur, 16);
                    if cb_bytes.len() >= 6
                        && cb_bytes[0] == 0xe8
                        && (cb_bytes[5] == 0xc2 || cb_bytes[5] == 0xc3)
                    {
                        return Some("legacy_tls_callback");
                    }
                }
            }
        }
    }
    None
}

/// Conservative static pre-check used by the Python hot path.
///
/// Returns `Clean` only when none of the structural payload variants or legacy
/// hook preconditions can be present; `Fallback` asks Python to run the full
/// detailed inspection and repair planner.
pub fn fast_check(data: &[u8]) -> FastCheck {
    let Some(pe) = PeView::parse(data) else {
        return FastCheck::Fallback("invalid_pe");
    };
    if let Some(reason) = check_variant_reloc(&pe) {
        return FastCheck::Fallback(reason);
    }
    if let Some(reason) = check_variant_rsrc_payload(&pe, data.len()) {
        return FastCheck::Fallback(reason);
    }
    if check_variant_duplicate_rsrc(&pe, data.len()) {
        return FastCheck::Fallback("variant_e");
    }
    if let Some(reason) = legacy_prefilter(&pe) {
        return FastCheck::Fallback(reason);
    }
    FastCheck::Clean
}

pub fn check_json(data: &[u8]) -> Value {
    fast_check(data).to_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_pe(is64: bool, sections: &[(&[u8; 8], u32, u32, u32, u32, u32)], dirs: &[(usize, u32, u32)]) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_size = if is64 { 0xF0usize } else { 0xE0usize };
        let sec_table = pe_off + 24 + opt_size;
        let max_raw_end = sections
            .iter()
            .map(|(_, _, _, _, ptr, size)| *ptr as usize + *size as usize)
            .max()
            .unwrap_or(0x400)
            .max(sec_table + sections.len() * 40);
        let mut data = vec![0u8; max_raw_end];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        data[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_off + 4;
        let machine: u16 = if is64 { 0x8664 } else { 0x014c };
        data[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        data[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = coff + 20;
        if is64 {
            data[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
            data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
            data[opt + 24..opt + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes());
            data[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        } else {
            data[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
            data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
            data[opt + 28..opt + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes());
            data[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        }
        data[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        data[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        let dirs_off = if is64 { opt + 112 } else { opt + 96 };
        for &(idx, rva, size) in dirs {
            let off = dirs_off + idx * 8;
            data[off..off + 4].copy_from_slice(&rva.to_le_bytes());
            data[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
        }
        for (i, (name, vsize, va, chars, ptr, size)) in sections.iter().enumerate() {
            let sh = sec_table + i * 40;
            data[sh..sh + 8].copy_from_slice(*name);
            data[sh + 8..sh + 12].copy_from_slice(&vsize.to_le_bytes());
            data[sh + 12..sh + 16].copy_from_slice(&va.to_le_bytes());
            data[sh + 16..sh + 20].copy_from_slice(&size.to_le_bytes());
            data[sh + 20..sh + 24].copy_from_slice(&ptr.to_le_bytes());
            data[sh + 36..sh + 40].copy_from_slice(&chars.to_le_bytes());
        }
        data
    }

    #[test]
    fn rejects_non_pe_as_fallback() {
        assert!(matches!(fast_check(b"not a pe"), FastCheck::Fallback("invalid_pe")));
        assert!(matches!(fast_check(&[]), FastCheck::Fallback("invalid_pe")));
    }

    #[test]
    fn clean_minimal_pe_is_clean() {
        let mut data = build_pe(
            true,
            &[(
                b".text\0\0\0",
                0x200,
                0x1000,
                0x6000_0020,
                0x200,
                0x200,
            )],
            &[],
        );
        data[0x200] = 0xc3; // ret
        assert_eq!(fast_check(&data), FastCheck::Clean);
    }

    #[test]
    fn duplicate_writable_rsrc_section_falls_back() {
        let text = (b".text\0\0\0", 0x200, 0x1000, 0x6000_0020, 0x400, 0x200);
        let r1 = (b".rsrc\0\0\0", 0x200, 0x2000, 0x4000_0040, 0x600, 0x200);
        let r2 = (b".rsrc\0\0\0", 0x70000, 0x3000, 0x8000_0040, 0x800, 0x70000);
        let mut data = build_pe(true, &[text, r1, r2], &[]);
        data[0x400] = 0xc3;
        assert_eq!(fast_check(&data), FastCheck::Fallback("variant_e"));
    }

    #[test]
    fn upx1_high_entropy_last_section_falls_back_as_variant() {
        let mut payload = vec![0u8; 0x10000];
        let mut x = 0x1234_5678u32;
        for b in &mut payload {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x & 0xff) as u8;
        }
        let text = (b".text\0\0\0", 0x200, 0x1000, 0x6000_0020, 0x400, 0x200);
        let upx = (b"UPX1\0\0\0\0", 0x10000, 0x2000, 0xE000_0020, 0x600, 0x10000);
        let mut data = build_pe(true, &[text, upx], &[(5, 0x2000, 0x10000)]);
        data[0x400] = 0xc3;
        data[0x600..0x600 + payload.len()].copy_from_slice(&payload);
        let got = fast_check(&data);
        assert!(
            matches!(got, FastCheck::Fallback(r) if r.starts_with("variant_")),
            "{got:?}"
        );
    }

    #[test]
    fn tls_directory_falls_back_and_x86_heapcreate_falls_back() {
        let text = (b".text\0\0\0", 0x200, 0x1000, 0x6000_0020, 0x400, 0x200);
        let mut data = build_pe(true, &[text.clone()], &[(9, 0x1100, 0x24)]);
        data[0x400] = 0xc3;
        // TLS directory at RVA 0x1100 (file 0x500): callbacks VA = base+0x1060.
        data[0x500 + 12..0x500 + 16].copy_from_slice(&0x1000_1060u32.to_le_bytes());
        // Callback array at file 0x460: one callback VA = base+0x1080.
        data[0x460..0x468].copy_from_slice(&0x1000_1080u64.to_le_bytes());
        // Callback body at file 0x480 starts with `call ...; ret` wrapper.
        data[0x480] = 0xe8;
        data[0x485] = 0xc3;
        assert_eq!(fast_check(&data), FastCheck::Fallback("legacy_tls_callback"));

        let mut plain_tls = build_pe(true, &[text.clone()], &[(9, 0x1100, 0x24)]);
        plain_tls[0x400] = 0xc3;
        plain_tls[0x500 + 12..0x500 + 16].copy_from_slice(&0x1000_1060u32.to_le_bytes());
        plain_tls[0x460..0x468].copy_from_slice(&0x1000_1080u64.to_le_bytes());
        plain_tls[0x480] = 0x55; // push rbp: normal callback prologue
        assert_eq!(fast_check(&plain_tls), FastCheck::Clean);

        let mut x86 = build_pe(false, &[text], &[]);
        x86[0x400] = 0xc3;
        let mut heap_name = b"HeapCreate\0".to_vec();
        x86.extend_from_slice(&mut heap_name);
        // raw buffer growth changes no section mapping; fallback if string present.
        assert_eq!(fast_check(&x86), FastCheck::Fallback("legacy_borland_heap"));
    }
}
