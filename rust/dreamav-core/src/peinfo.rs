//! Native PE header / section / debug-directory parser for the feature
//! extractor hot path.
//!
//! The Python extractor historically relied on `pefile.PE(...)` for:
//!   * FILE_HEADER / OPTIONAL_HEADER scalar fields and data-directory sizes;
//!   * section table names/sizes/pointers/characteristics;
//!   * the DEBUG directory PDB path (`PdbFileName`);
//!   * PE checksum verification.
//!
//! Those are all bounded, fixed-layout reads from the file bytes. Parsing them
//! here avoids constructing hundreds of Python structures per scan and lets
//! `PEFeatureExtractor` keep the exact same feature formulas through a small
//! duck-typed Python view. Any malformed / unusual PE returns `None` so the
//! caller falls back to the original `pefile` path unchanged.

use serde_json::{json, Value};

fn rd_u16(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = data.get(off..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn rd_u32(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn rd_u64(data: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = data.get(off..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

#[derive(Clone, Copy)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
    name: [u8; 8],
}

const MAX_SECTION_FEATURE_ROWS: usize = 12;
const SECTION_FEATURE_DIM: usize = 14;
const PACKER_SECTION_HINTS: &[&[u8]] = &[
    b"upx", b"aspack", b"asprotect", b"aspr", b"themida", b"vmp", b"enigma", b"petite",
    b"mpress", b"fsg", b"lzma", b"nsp", b"nspack", b"pec", b"packed", b"armadillo",
    b"obsidium", b"pecompact", b"neolite", b"winlicense", b".ndata", b"molebox",
    b"thinstall", b"winupac", b"winupack", b"upack", b"packman",
];

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Pre-compute the 12×14 section feature block and section factor rows for
/// the Python extractor hot path. Mirrors `PEFeatureExtractor._fill_sections`
/// formulas exactly; returns `None` for non-ASCII names or non-standard raw
/// pointer alignment so Python falls back to `pefile` / its original loop.
fn compute_section_features(
    data: &[u8],
    sections: &[Section],
    section_alignment: u32,
) -> Option<Value> {
    let count = sections.len().min(MAX_SECTION_FEATURE_ROWS);
    let mut values = vec![0.0f64; MAX_SECTION_FEATURE_ROWS * SECTION_FEATURE_DIM];
    let mut rows: Vec<Value> = Vec::with_capacity(count);
    for (i, sec) in sections.iter().take(count).enumerate() {
        let mut name_len = 8usize;
        while name_len > 0 && sec.name[name_len - 1] == 0 {
            name_len -= 1;
        }
        let name_bytes = &sec.name[..name_len];
        // Python decodes latin-1 then calls str.lower(); restrict the fast path
        // to ASCII section names so the Unicode mapping is trivially identical.
        if name_bytes.iter().any(|&byte| byte >= 0x80) {
            return None;
        }
        let raw_size = sec.raw_size;
        let entropy = if raw_size > 0 {
            let adjusted = if section_alignment < 0x1000
                && sec.raw_ptr == sec.virtual_address
            {
                sec.raw_ptr
            } else {
                sec.raw_ptr & !0x1FF
            };
            if adjusted != sec.raw_ptr {
                return None;
            }
            let start = sec.raw_ptr as usize;
            let end = start.checked_add(raw_size as usize)?;
            if end > data.len() {
                return None;
            }
            crate::scan::shannon_entropy(&data[start..end])
        } else {
            0.0
        };
        let lower: Vec<u8> = name_bytes
            .iter()
            .map(|byte| byte.to_ascii_lowercase())
            .collect();
        let lower_str = std::str::from_utf8(&lower).ok()?;
        let name_hash = crate::peimports::stable_hash(lower_str, 1 << 16) as f64 / 65535.0;
        let packer_hint = PACKER_SECTION_HINTS
            .iter()
            .any(|hint| contains_bytes(&lower, hint));
        let virt = sec.virtual_size;
        let base = i * SECTION_FEATURE_DIM;
        values[base] = 1.0;
        values[base + 1] = name_hash;
        values[base + 2] = (virt as f64).ln_1p();
        values[base + 3] = (raw_size as f64).ln_1p();
        values[base + 4] = raw_size as f64 / virt.max(1) as f64;
        values[base + 5] = entropy;
        values[base + 6] = sec.characteristics as f64;
        values[base + 7] = if sec.characteristics & 0x4000_0000 != 0 { 1.0 } else { 0.0 };
        values[base + 8] = if sec.characteristics & 0x8000_0000 != 0 { 1.0 } else { 0.0 };
        values[base + 9] = if sec.characteristics & 0x2000_0000 != 0 { 1.0 } else { 0.0 };
        values[base + 10] = if sec.characteristics & 0x0000_0020 != 0 { 1.0 } else { 0.0 };
        values[base + 11] = if sec.characteristics & 0x0000_0040 != 0 { 1.0 } else { 0.0 };
        values[base + 12] = virt.saturating_sub(raw_size) as f64 / virt.max(1) as f64;
        values[base + 13] = if packer_hint { 1.0 } else { 0.0 };
        let label = if name_bytes.is_empty() {
            format!("sec{i}")
        } else {
            String::from_utf8_lossy(name_bytes).into_owned()
        };
        rows.push(json!({
            "name": label,
            "entropy": entropy,
            "va": sec.virtual_address,
            "raw_size": raw_size,
            "virtual_size": virt,
            "executable": sec.characteristics & 0x2000_0000 != 0,
            "writable": sec.characteristics & 0x8000_0000 != 0,
            "packer_hint": packer_hint,
        }));
    }
    Some(json!({"values": values, "sections": rows}))
}

/// Map an RVA using pefile's `get_data(rva, len)` rules for our strictly
/// validated, page-aligned and non-overlapping section table. Returns
/// `(file_offset, bytes_available)` for a contiguous slice starting at `rva`.
fn map_rva_pefile(
    data: &[u8],
    sections: &[Section],
    size_of_headers: u32,
    rva: u32,
) -> Option<(usize, usize)> {
    let rva64 = rva as u64;
    for sec in sections {
        let va = sec.virtual_address as u64;
        let span = (sec.raw_size as u64).max(sec.virtual_size as u64);
        if rva64 >= va && rva64 < va.checked_add(span)? {
            let rel = (rva64 - va) as usize;
            if rel >= sec.raw_size as usize {
                // pefile's SectionStructure.get_data() clips at raw_size.
                return None;
            }
            let off = (sec.raw_ptr as usize).checked_add(rel)?;
            let avail = (sec.raw_size as usize)
                .saturating_sub(rel)
                .min(data.len().saturating_sub(off));
            return Some((off, avail));
        }
    }
    // pefile falls back to raw RVA-as-offset data (headers first, then file).
    let off = rva as usize;
    if off >= data.len() {
        return None;
    }
    let avail = if (rva as u64) < size_of_headers as u64 {
        (size_of_headers as usize)
            .saturating_sub(off)
            .min(data.len().saturating_sub(off))
    } else {
        data.len().saturating_sub(off)
    };
    Some((off, avail))
}

/// Parse IMAGE_DEBUG_TYPE_CODEVIEW (RSDS / NB10) PDB path exactly like
/// pefile's `parse_debug_directory`. Every 28-byte directory entry is
/// resolved independently; if any entry cannot be read (get_data failure or
/// short unpack), pefile discards the whole debug list, so we return
/// `Some(None)` in that case too. The outer `Option` is reserved for input
/// outside the standard layout so `parse_pe_info` can fall back to pefile.
fn parse_pdb_path(
    data: &[u8],
    sections: &[Section],
    size_of_headers: u32,
    debug_rva: u32,
    debug_size: u32,
) -> Option<Option<String>> {
    if debug_rva == 0 {
        // pefile only calls parse_debug_directory when VirtualAddress != 0.
        return Some(None);
    }
    let count = (debug_size as usize) / 28;
    // Real images have a handful of debug entries; anything larger goes back
    // to pefile (whose whole-list failure semantics we otherwise emulate).
    if count > 64 {
        return None;
    }
    let mut found: Option<String> = None;
    for idx in 0..count {
        let rva64 = (debug_rva as u64)
            .checked_add((idx as u64).checked_mul(28)?)?;
        if rva64 > u32::MAX as u64 {
            // pefile would raise PEFormatError inside get_data: no PDB.
            return Some(None);
        }
        let rva = rva64 as u32;
        let Some((off, avail)) = map_rva_pefile(data, sections, size_of_headers, rva) else {
            return Some(None);
        };
        if avail < 28 || off.checked_add(28)? > data.len() {
            return Some(None);
        }
        let dbg_type = rd_u32(data, off + 12)?;
        if dbg_type != 2 || found.is_some() {
            continue;
        }
        let size_of_data = rd_u32(data, off + 16)? as usize;
        let ptr_to_raw = rd_u32(data, off + 24)? as usize;
        // pefile slices raw file bytes directly and ignores Python errors on
        // malformed CV records; if unpacking fails that entry simply has no
        // PdbFileName field.
        let Some(end) = ptr_to_raw.checked_add(size_of_data) else {
            continue;
        };
        if end > data.len() {
            continue;
        }
        let body = &data[ptr_to_raw..end];
        if size_of_data > 24 && body.len() > 24 && &body[..4] == b"RSDS" {
            let pdb = &body[24..];
            if !pdb.is_empty() {
                found = Some(hex_bytes(pdb));
            }
        } else if size_of_data > 16 && body.len() > 16 && &body[..4] == b"NB10" {
            let pdb = &body[16..];
            if !pdb.is_empty() {
                found = Some(hex_bytes(pdb));
            }
        }
    }
    Some(found)
}

/// Sum of little-endian 16-bit words over the first `even` bytes.
/// SSE2 path: split each 16-byte chunk into low/high bytes and use
/// `_mm_sad_epu8` (unsigned byte sums into u64 lanes); word sum is
/// `sum(low) + 256 * sum(high)`. This is ~8x faster than the scalar u16 loop
/// on large DLLs while producing the exact same integer total.
#[inline]
fn sum_u16_words_le(data: &[u8], even: usize) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::*;
        unsafe {
            let zero = _mm_setzero_si128();
            let low_mask = _mm_set1_epi16(0x00FF);
            let mut acc_low = _mm_setzero_si128();
            let mut acc_high = _mm_setzero_si128();
            let ptr = data.as_ptr();
            let mut i = 0usize;
            while i + 16 <= even {
                let v = _mm_loadu_si128(ptr.add(i) as *const __m128i);
                let low = _mm_and_si128(v, low_mask);
                let high = _mm_srli_epi16(v, 8);
                acc_low = _mm_add_epi64(acc_low, _mm_sad_epu8(low, zero));
                acc_high = _mm_add_epi64(acc_high, _mm_sad_epu8(high, zero));
                i += 16;
            }
            let mut low_lanes = [0u64; 2];
            let mut high_lanes = [0u64; 2];
            _mm_storeu_si128(low_lanes.as_mut_ptr() as *mut __m128i, acc_low);
            _mm_storeu_si128(high_lanes.as_mut_ptr() as *mut __m128i, acc_high);
            let mut total = (low_lanes[0] + low_lanes[1])
                + ((high_lanes[0] + high_lanes[1]) << 8);
            while i < even {
                total += u16::from_le_bytes([data[i], data[i + 1]]) as u64;
                i += 2;
            }
            total
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut total = 0u64;
        let mut i = 0usize;
        while i < even {
            total += u16::from_le_bytes([data[i], data[i + 1]]) as u64;
            i += 2;
        }
        total
    }
}

/// Standard Windows `CheckSumMappedFile`-equivalent checksum matching
/// `dreamav.features.pe_features.pe_checksum` bit-for-bit:
/// sum little-endian 16-bit words (odd trailing byte padded with zero),
/// subtract the four CheckSum field bytes (zeroing the field), fold carries
/// twice, then add the file size.
pub fn pe_checksum(data: &[u8], e_lfanew: usize) -> u64 {
    let size = data.len();
    if size < 0x40 {
        return 0;
    }
    let even = size & !1usize;
    let mut total = sum_u16_words_le(data, even);
    if size & 1 != 0 {
        total += data[size - 1] as u64;
    }
    let checksum_offset = e_lfanew.saturating_add(24 + 64);
    if checksum_offset > 0 && checksum_offset.saturating_add(4) <= size {
        for pos in checksum_offset..checksum_offset + 4 {
            let shift = if pos & 1 != 0 { 8 } else { 0 };
            total = total.wrapping_sub((data[pos] as u64) << shift);
        }
    }
    let mut folded = (total & 0xFFFF) + (total >> 16);
    folded = (folded & 0xFFFF) + (folded >> 16);
    ((folded & 0xFFFF) + size as u64) as u64
}

/// Parse PE headers, data directories, section table, PDB path and checksum.
/// Returns `None` for non-PE / truncated / unsupported optional-header inputs,
/// letting the Python caller use the original pefile fallback.
pub fn parse_pe_info(data: &[u8]) -> Option<Value> {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return None;
    }
    let e_lfanew = rd_u32(data, 0x3C)? as usize;
    if data.get(e_lfanew..e_lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let file_header_off = e_lfanew + 4;
    let machine = rd_u16(data, file_header_off)?;
    let num_sections_u16 = rd_u16(data, file_header_off + 2)?;
    let num_sections = num_sections_u16 as usize;
    let timestamp = rd_u32(data, file_header_off + 4)?;
    let size_of_optional_header = rd_u16(data, file_header_off + 16)? as usize;
    let file_characteristics = rd_u16(data, file_header_off + 18)?;

    let opt = file_header_off.checked_add(20)?;
    let magic = rd_u16(data, opt)?;
    let is64 = match magic {
        0x10B => false,
        0x20B => true,
        _ => return None,
    };
    let min_opt = if is64 { 112usize } else { 96usize };
    if size_of_optional_header < min_opt {
        return None;
    }
    if opt.checked_add(min_opt)? > data.len() {
        return None;
    }
    // Keep the parser conservative for malformed section counts; pefile will
    // handle anything outside standard bounds.
    if num_sections > 0x800 {
        return None;
    }

    let major_linker = data[opt + 2];
    let minor_linker = data[opt + 3];
    let size_of_code = rd_u32(data, opt + 4)?;
    let size_of_initialized_data = rd_u32(data, opt + 8)?;
    let size_of_uninitialized_data = rd_u32(data, opt + 12)?;
    let address_of_entry_point = rd_u32(data, opt + 16)?;
    let image_base = if is64 {
        rd_u64(data, opt + 24)?
    } else {
        rd_u32(data, opt + 28)? as u64
    };
    let section_alignment = rd_u32(data, opt + 32)?;
    let file_alignment = rd_u32(data, opt + 36)?;
    let os_major = rd_u16(data, opt + 40)?;
    let os_minor = rd_u16(data, opt + 42)?;
    let image_major = rd_u16(data, opt + 44)?;
    let image_minor = rd_u16(data, opt + 46)?;
    let subsystem_major = rd_u16(data, opt + 48)?;
    let subsystem_minor = rd_u16(data, opt + 50)?;
    let size_of_image = rd_u32(data, opt + 56)?;
    let size_of_headers = rd_u32(data, opt + 60)?;
    let checksum_field = rd_u32(data, opt + 64)?;
    let subsystem = rd_u16(data, opt + 68)?;
    let dll_characteristics = rd_u16(data, opt + 70)?;
    let (stack_reserve, heap_reserve, num_rva_and_sizes) = if is64 {
        (
            rd_u64(data, opt + 72)?,
            rd_u64(data, opt + 88)?,
            rd_u32(data, opt + 108)?,
        )
    } else {
        (
            rd_u32(data, opt + 72)? as u64,
            rd_u32(data, opt + 80)? as u64,
            rd_u32(data, opt + 92)?,
        )
    };
    let data_dir_off = opt + if is64 { 112 } else { 96 };
    let dir_count = (num_rva_and_sizes as usize).min(16);
    if data_dir_off.checked_add(dir_count.checked_mul(8)?)? > data.len() {
        return None;
    }
    let mut data_directories = Vec::with_capacity(dir_count);
    for idx in 0..dir_count {
        let off = data_dir_off + idx * 8;
        data_directories.push(json!({
            "rva": rd_u32(data, off)?,
            "size": rd_u32(data, off + 4)?,
        }));
    }

    let section_table_off = opt.checked_add(size_of_optional_header)?;
    let section_table_bytes = num_sections.checked_mul(40)?;
    if section_table_off.checked_add(section_table_bytes)? > data.len() {
        return None;
    }
    let mut sections: Vec<Section> = Vec::with_capacity(num_sections);
    let mut section_rows: Vec<Value> = Vec::with_capacity(num_sections);
    let align_eff = if section_alignment < 0x1000 {
        file_alignment
    } else {
        section_alignment
    };
    for idx in 0..num_sections {
        let off = section_table_off + idx * 40;
        let name = &data[off..off + 40];
        // pefile stops at an all-zero section header; a shorter parsed list
        // would change section features, so leave such input to pefile.
        if name.iter().all(|&b| b == 0) {
            return None;
        }
        let virtual_size = rd_u32(data, off + 8)?;
        let virtual_address = rd_u32(data, off + 12)?;
        let raw_size = rd_u32(data, off + 16)?;
        let raw_ptr = rd_u32(data, off + 20)?;
        let characteristics = rd_u32(data, off + 36)?;
        // Conservative acceptance: only keep the Rust fast path when pefile's
        // parse_sections() would record no per-section errors. Anything odd
        // (raw pointer/size beyond EOF, huge virtual size, misalignment,
        // unaligned raw pointer) falls back to pefile for bit-identical output.
        if raw_ptr as u64 + raw_size as u64 > data.len() as u64 {
            return None;
        }
        if virtual_size > 0x10000000 {
            return None;
        }
        if align_eff == 0 || file_alignment == 0 {
            return None;
        }
        if virtual_address % align_eff != 0 || raw_ptr % file_alignment != 0 {
            return None;
        }
        if (virtual_address as u64) > 0x10000000 {
            return None;
        }
        if raw_ptr & !0x1FF != 0 && (raw_ptr & !0x1FF) as u64 > data.len() as u64 {
            return None;
        }
        if idx > 0 {
            let prev = sections[idx - 1];
            let prev_span = (prev.raw_size as u64).max(prev.virtual_size as u64);
            if virtual_address <= prev.virtual_address
                || prev.virtual_address as u64 + prev_span > virtual_address as u64
            {
                return None;
            }
        }
        let mut name_trimmed = [0u8; 8];
        name_trimmed.copy_from_slice(&name[..8]);
        sections.push(Section {
            virtual_address,
            virtual_size,
            raw_size,
            raw_ptr,
            characteristics,
            name: name_trimmed,
        });
        section_rows.push(json!({
            "name_hex": hex_bytes(&name[..8]),
            "virtual_size": virtual_size,
            "virtual_address": virtual_address,
            "size_of_raw_data": raw_size,
            "pointer_to_raw_data": raw_ptr,
            "characteristics": characteristics,
        }));
    }

    let debug_rva = data_directories
        .get(6)
        .and_then(|dir| dir.get("rva"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let debug_size = data_directories
        .get(6)
        .and_then(|dir| dir.get("size"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let pdb_path_hex = match parse_pdb_path(data, &sections, size_of_headers, debug_rva, debug_size) {
        Some(value) => value,
        None => return None,
    };
    let checksum = pe_checksum(data, e_lfanew);
    let section_features = compute_section_features(data, &sections, section_alignment);

    Some(json!({
        "e_lfanew": e_lfanew,
        "is_pe64": is64,
        "file_header": {
            "machine": machine,
            "number_of_sections": num_sections_u16,
            "time_date_stamp": timestamp,
            "characteristics": file_characteristics,
        },
        "optional_header": {
            "magic": magic,
            "major_linker_version": major_linker,
            "minor_linker_version": minor_linker,
            "size_of_code": size_of_code,
            "size_of_initialized_data": size_of_initialized_data,
            "size_of_uninitialized_data": size_of_uninitialized_data,
            "address_of_entry_point": address_of_entry_point,
            "image_base": image_base,
            "section_alignment": section_alignment,
            "file_alignment": file_alignment,
            "major_os_version": os_major,
            "minor_os_version": os_minor,
            "major_image_version": image_major,
            "minor_image_version": image_minor,
            "major_subsystem_version": subsystem_major,
            "minor_subsystem_version": subsystem_minor,
            "size_of_image": size_of_image,
            "size_of_headers": size_of_headers,
            "checksum": checksum_field,
            "subsystem": subsystem,
            "dll_characteristics": dll_characteristics,
            "size_of_stack_reserve": stack_reserve,
            "size_of_heap_reserve": heap_reserve,
            "number_of_rva_and_sizes": num_rva_and_sizes,
            "data_directories": data_directories,
        },
        "sections": section_rows,
        "section_features": section_features,
        "computed_checksum": checksum,
        "pdb_path_hex": pdb_path_hex,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pe() -> Vec<u8> {
        let mut data = vec![0u8; 0x400];
        data[..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        data[0x40..0x44].copy_from_slice(b"PE\0\0");
        data[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // machine
        data[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // sections
        data[0x54..0x56].copy_from_slice(&0xF0u16.to_le_bytes()); // optional size
        let opt = 0x58usize;
        data[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        data[opt + 2] = 14;
        data[opt + 3] = 29;
        data[opt + 4..opt + 8].copy_from_slice(&0x200u32.to_le_bytes());
        data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
        data[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        data[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        data[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
        data[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        data[opt + 64..opt + 68].copy_from_slice(&0x12345678u32.to_le_bytes());
        data[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        data[opt + 70..opt + 72].copy_from_slice(&0x8160u16.to_le_bytes());
        data[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        // DEBUG directory entry at RVA 0x1000 (section raw ptr 0x200).
        let dd = opt + 112;
        data[dd + 6 * 8..dd + 6 * 8 + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        data[dd + 6 * 8 + 4..dd + 6 * 8 + 8].copy_from_slice(&28u32.to_le_bytes());
        let sec = opt + 0xF0;
        data[sec..sec + 5].copy_from_slice(b".text");
        data[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        data[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data[sec + 36..sec + 40].copy_from_slice(&0x60000020u32.to_le_bytes());
        // Debug directory at 0x200: Type=2, SizeOfData=32, PointerToRawData=0x240.
        let dbg = 0x200usize;
        data[dbg + 12..dbg + 16].copy_from_slice(&2u32.to_le_bytes());
        data[dbg + 16..dbg + 20].copy_from_slice(&30u32.to_le_bytes());
        data[dbg + 24..dbg + 28].copy_from_slice(&0x240u32.to_le_bytes());
        data[0x240..0x244].copy_from_slice(b"RSDS");
        data[0x258..0x25E].copy_from_slice(b"a.pdb\0");
        data
    }

    #[test]
    fn parses_minimal_pe_headers_sections_pdb_and_checksum() {
        let data = minimal_pe();
        let info = parse_pe_info(&data).expect("valid stub");
        assert_eq!(info["file_header"]["machine"], 0x8664);
        assert_eq!(info["file_header"]["number_of_sections"], 1);
        assert_eq!(info["is_pe64"], true);
        assert_eq!(info["optional_header"]["magic"], 0x20B);
        assert_eq!(info["optional_header"]["section_alignment"], 0x1000);
        assert_eq!(info["optional_header"]["image_base"], 0x140000000u64);
        assert_eq!(info["sections"][0]["name_hex"], "2e74657874000000");
        assert_eq!(info["sections"][0]["virtual_address"], 0x1000);
        assert_eq!(info["pdb_path_hex"], hex_bytes(b"a.pdb\0"));
        let section_features = &info["section_features"];
        assert_eq!(
            section_features["values"].as_array().unwrap().len(),
            MAX_SECTION_FEATURE_ROWS * SECTION_FEATURE_DIM
        );
        assert_eq!(section_features["values"][0], 1.0);
        assert_eq!(section_features["values"][SECTION_FEATURE_DIM], 0.0);
        assert_eq!(section_features["sections"].as_array().unwrap().len(), 1);
        assert_eq!(section_features["sections"][0]["name"], ".text");
        // Checksum is deterministic and mirrors the Python zero-field method.
        assert_eq!(
            info["computed_checksum"].as_u64().unwrap(),
            pe_checksum(&data, 0x40)
        );
        let mut zeroed = data.clone();
        zeroed[0x40 + 24 + 64..0x40 + 24 + 68].fill(0);
        let even = zeroed.len() & !1;
        let mut total: u64 = (0..even)
            .step_by(2)
            .map(|i| u16::from_le_bytes([zeroed[i], zeroed[i + 1]]) as u64)
            .sum();
        if zeroed.len() & 1 != 0 {
            total += zeroed[zeroed.len() - 1] as u64;
        }
        let mut folded = (total & 0xFFFF) + (total >> 16);
        folded = (folded & 0xFFFF) + (folded >> 16);
        let expected = (folded & 0xFFFF) + zeroed.len() as u64;
        assert_eq!(info["computed_checksum"].as_u64().unwrap(), expected);
    }

    #[test]
    fn checksum_matches_scalar_reference_across_lengths() {
        fn scalar_reference(data: &[u8], e_lfanew: usize) -> u64 {
            let size = data.len();
            if size < 0x40 {
                return 0;
            }
            let even = size & !1usize;
            let mut total = 0u64;
            let mut i = 0usize;
            while i < even {
                total += u16::from_le_bytes([data[i], data[i + 1]]) as u64;
                i += 2;
            }
            if size & 1 != 0 {
                total += data[size - 1] as u64;
            }
            let off = e_lfanew + 24 + 64;
            if off + 4 <= size {
                for pos in off..off + 4 {
                    total -= (data[pos] as u64) << if pos & 1 != 0 { 8 } else { 0 };
                }
            }
            let mut folded = (total & 0xFFFF) + (total >> 16);
            folded = (folded & 0xFFFF) + (folded >> 16);
            (folded & 0xFFFF) + size as u64
        }

        let mut seed = 0x1234_5678u32;
        for len in [
            0usize, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129,
            151, 152, 153, 255, 256, 257, 1023, 1024, 1025, 4096, 4097,
        ] {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    (seed >> 24) as u8
                })
                .collect();
            assert_eq!(pe_checksum(&data, 0x40), scalar_reference(&data, 0x40), "len={len}");
        }
    }

    #[test]
    fn rejects_ambiguous_layouts_for_pefile_fallback() {
        // Oversized DEBUG directory count: pefile would read every entry and
        // discard the whole list on the first unreadable one, so fall back.
        let mut data = minimal_pe();
        let debug_size_off = 0x58 + 112 + 6 * 8 + 4;
        data[debug_size_off..debug_size_off + 4].copy_from_slice(&10_489_977u32.to_le_bytes());
        assert!(parse_pe_info(&data).is_none());

        // Unaligned section raw pointer / out-of-order section table are left
        // to pefile so its alignment and sorting behavior stays bit-identical.
        let mut data = minimal_pe();
        let sec = 0x58 + 0xF0;
        data[sec + 20..sec + 24].copy_from_slice(&0x210u32.to_le_bytes());
        assert!(parse_pe_info(&data).is_none());
    }

    #[test]
    fn rejects_non_pe_and_truncated_inputs() {
        assert!(parse_pe_info(b"").is_none());
        assert!(parse_pe_info(b"MZ").is_none());
        assert!(parse_pe_info(&[0u8; 0x80]).is_none());
        assert!(parse_pe_info(&minimal_pe()[..0x100]).is_none());
    }
}
