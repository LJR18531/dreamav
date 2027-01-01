//! PE import/export table parser (Rust hot path).
//!
//! Semantics mirror `dreamav.features.pe_features.parse_import_table` and
//! `parse_export_table` byte-for-byte: the Python implementation remains the
//! fallback when the Rust core is unavailable or returns an error.  The caller
//! supplies the section table extracted by `pefile` so both implementations see
//! exactly the same RVA mapping inputs.

use std::collections::HashSet;

use serde::Serialize;
use sha2::{Digest, Sha256};

pub const LIB_DIM: usize = 256;
pub const FUNC_DIM: usize = 512;
/// Must match `dreamav.scan.static_intel.IMPORT_COMBO_SCHEMA`; bump both
/// whenever the import-combo definitions or evidence format change so an older
/// DLL transparently falls back to Python combo evaluation.
pub const IMPORT_COMBO_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportInfo {
    pub dll: String,
    pub functions: Vec<String>,
    pub ordinals: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportComboMatch {
    pub id: String,
    pub evidence: Vec<String>,
}

/// Mirrors `dreamav.scan.static_intel.IMPORT_COMBOS` in exact order and group
/// layout. The Python implementation stays authoritative for fallback paths;
/// tests assert the two produce identical tags/evidence.
struct ImportComboDef {
    id: &'static str,
    groups: &'static [&'static [&'static str]],
}

const IMPORT_COMBOS: &[ImportComboDef] = &[
    ImportComboDef {
        id: "injection",
        groups: &[
            &["virtualallocex", "ntallocatevirtualmemory", "zwallocatevirtualmemory"],
            &["writeprocessmemory", "ntwritevirtualmemory"],
            &[
                "createremotethread",
                "ntcreatethreadex",
                "queueuserapc",
                "rtlcreateuserthread",
                "setthreadcontext",
            ],
        ],
    },
    ImportComboDef {
        id: "keylogger",
        groups: &[
            &["setwindowshookexa", "setwindowshookexw", "registerhotkey", "getasynckeystate"],
            &["getmessagea", "getmessagew", "peekmessagea", "peekmessagew"],
        ],
    },
    ImportComboDef {
        id: "downloader",
        groups: &[
            &[
                "urldownloadtofilea",
                "urldownloadtofilew",
                "internetopenurla",
                "internetopenurlw",
                "urlcacheentry",
                "urltofile",
                "winhttpopen",
                "httpopenrequesta",
                "httpopenrequestw",
            ],
            &[
                "createprocessa",
                "createprocessw",
                "shellexecutea",
                "shellexecutew",
                "winexec",
                "createprocessasuserw",
                "createprocesswithlogonw",
            ],
        ],
    },
    ImportComboDef {
        id: "ransomware",
        groups: &[
            &[
                "cryptencrypt",
                "bcryptencrypt",
                "cryptgenkey",
                "bcryptgeneratesymmetrickey",
                "cryptacquirecontextw",
                "cryptacquirecontexta",
            ],
            &[
                "findfirstfilea",
                "findfirstfilew",
                "findnextfilea",
                "findnextfilew",
                "movefileexa",
                "movefileexw",
                "deletefilea",
                "deletefilew",
                "findfirstfileexw",
            ],
        ],
    },
    ImportComboDef {
        id: "reflective_load",
        groups: &[
            &["ldrloaddll", "ldrgetprocedureaddress", "ntmapviewofsection"],
            &["virtualalloc", "virtualprotect", "ntallocatevirtualmemory"],
            &["getprocaddress", "loadlibrarya", "loadlibraryw"],
        ],
    },
    ImportComboDef {
        id: "anti_debug",
        groups: &[
            &["isdebuggerpresent", "checkremotedebuggerpresent"],
            &["ntqueryinformationprocess", "ntsetinformationthread", "settoolhelpssnapshot"],
        ],
    },
    ImportComboDef {
        id: "priv_esc",
        groups: &[
            &["openprocesstoken", "duplicatetokenex", "duplicatetoken"],
            &[
                "adjusttokenprivileges",
                "lookupprivilegevaluea",
                "lookupprivilegevaluew",
                "settokeninformation",
            ],
        ],
    },
    ImportComboDef {
        id: "service_install",
        groups: &[
            &["createservicea", "createservicew", "openscmanagera", "openscmanagerw"],
            &["regsetvalueexa", "regsetvalueexw", "regcreatekeyexa", "regcreatekeyexw"],
        ],
    },
];

#[inline]
fn normalize_import_name(name: &str) -> &str {
    let trimmed = name.trim();
    // Mirrors static_intel._normalize_name: only one leading stdcall underscore.
    trimmed.strip_prefix('_').unwrap_or(trimmed)
}

fn summarize_import_combos(names: &[String]) -> Vec<ImportComboMatch> {
    let normalized: HashSet<&str> = names
        .iter()
        .map(|name| normalize_import_name(name))
        .filter(|name| !name.is_empty())
        .collect();
    if normalized.is_empty() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    for combo in IMPORT_COMBOS {
        let mut evidence: Vec<String> = Vec::new();
        let mut matched = true;
        for group in combo.groups {
            let mut hits: Vec<&str> = group
                .iter()
                .copied()
                .filter(|api| normalized.contains(api))
                .collect();
            if hits.is_empty() {
                matched = false;
                break;
            }
            hits.sort_unstable();
            evidence.extend(hits.into_iter().take(3).map(str::to_string));
        }
        if matched {
            matches.push(ImportComboMatch { id: combo.id.to_string(), evidence });
        }
    }
    matches
}

/// Pre-aggregated import features computed in Rust so the Python hot path only
/// copies small fixed-size arrays and runs numpy `log1p` once.  Bucket counts
/// are exact integer counts (converted to float32 after numpy `log1p`, which
/// preserves the Python implementation bit-for-bit for realistic counts).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportSummary {
    pub lib_counts: Vec<u32>,
    pub func_counts: Vec<u32>,
    pub dll_names: Vec<String>,
    pub funcs_per_dll: Vec<u64>,
    pub total_funcs: u64,
    pub ordinal_imports: u64,
    pub import_names: Vec<String>,
    pub combos: Vec<ImportComboMatch>,
    pub combo_schema: u32,
}

/// Mirrors `dreamav.features.utils.stable_hash`: SHA-256 over UTF-8 bytes,
/// first 8 bytes interpreted little-endian modulo `modulus`.
pub fn stable_hash(text: &str, modulus: usize) -> usize {
    if modulus == 0 {
        return 0;
    }
    let digest = Sha256::digest(text.as_bytes());
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    (u64::from_le_bytes(head) % modulus as u64) as usize
}

fn summarize_imports(imports: &[ImportInfo]) -> ImportSummary {
    let mut summary = ImportSummary {
        lib_counts: vec![0u32; LIB_DIM],
        func_counts: vec![0u32; FUNC_DIM],
        ..ImportSummary::default()
    };
    let mut seen_names: HashSet<String> = HashSet::new();
    for entry in imports {
        if !entry.dll.is_empty() {
            summary.dll_names.push(entry.dll.clone());
            let bucket = stable_hash(&entry.dll, LIB_DIM);
            summary.lib_counts[bucket] = summary.lib_counts[bucket].saturating_add(1);
        }
        summary
            .funcs_per_dll
            .push(entry.functions.len() as u64 + entry.ordinals);
        for fname in &entry.functions {
            summary.total_funcs += 1;
            if fname.is_empty() {
                continue;
            }
            let lower = fname.to_lowercase();
            let bucket = stable_hash(&lower, FUNC_DIM);
            summary.func_counts[bucket] = summary.func_counts[bucket].saturating_add(1);
            if seen_names.insert(lower.clone()) {
                summary.import_names.push(lower);
            }
        }
        summary.total_funcs += entry.ordinals;
        summary.ordinal_imports += entry.ordinals;
    }
    summary.combos = summarize_import_combos(&summary.import_names);
    summary.combo_schema = IMPORT_COMBO_SCHEMA;
    summary
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExportInfo {
    pub num_functions: u32,
    pub num_names: u32,
    pub names: Vec<String>,
    pub no_name: u32,
    pub forwarders: u32,
    pub ordinals: Vec<u64>,
    pub dir_size: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PeTables {
    pub imports: Vec<ImportInfo>,
    pub export: ExportInfo,
    pub import_features: ImportSummary,
}

/// Hot-path extraction view: export stats + pre-aggregated import features,
/// without serializing the raw import entry strings that the extractor does not
/// need once the summary is available.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PeTablesSummary {
    pub export: ExportInfo,
    pub import_features: ImportSummary,
}

/// Compact export-table statistics for the feature extractor.  Computing the
/// per-name length/entropy histograms in Rust avoids serializing thousands of
/// export strings and ordinals across the ctypes JSON boundary for large DLLs
/// (ntdll has >2k exports).  `name_byte_counts` lets Python reproduce
/// `entropy_array("".join(names).encode("latin-1", "ignore"))` exactly with
/// numpy instead of guessing log2 rounding in Rust.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ExportSummary {
    pub num_functions: u32,
    pub num_names: u32,
    pub names_len: u32,
    pub names_preview: Vec<String>,
    pub name_byte_counts: Vec<u32>,
    pub name_len_max: u64,
    pub name_len_sum: u64,
    pub no_name: u32,
    pub forwarders: u32,
    pub ordinals_unique: u32,
    pub ordinal_span: u64,
    pub dir_size: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FeatureTablesSummary {
    pub export_features: ExportSummary,
    pub import_features: ImportSummary,
}

fn summarize_exports(export: &ExportInfo) -> ExportSummary {
    let mut summary = ExportSummary {
        num_functions: export.num_functions,
        num_names: export.num_names,
        names_len: export.names.len() as u32,
        names_preview: export.names.iter().take(20).cloned().collect(),
        name_byte_counts: vec![0u32; 256],
        no_name: export.no_name,
        forwarders: export.forwarders,
        dir_size: export.dir_size,
        ..ExportSummary::default()
    };
    for name in &export.names {
        let mut len = 0u64;
        for ch in name.chars() {
            len += 1;
            let code = ch as u32;
            if code <= 255 {
                summary.name_byte_counts[code as usize] =
                    summary.name_byte_counts[code as usize].saturating_add(1);
            }
        }
        summary.name_len_sum = summary.name_len_sum.saturating_add(len);
        if len > summary.name_len_max {
            summary.name_len_max = len;
        }
    }
    let mut ordinals: HashSet<u64> = HashSet::with_capacity(export.ordinals.len());
    let mut min_ord = u64::MAX;
    let mut max_ord = 0u64;
    for &ordinal in &export.ordinals {
        ordinals.insert(ordinal);
        if ordinal < min_ord {
            min_ord = ordinal;
        }
        if ordinal > max_ord {
            max_ord = ordinal;
        }
    }
    summary.ordinals_unique = ordinals.len() as u32;
    if !ordinals.is_empty() {
        summary.ordinal_span = max_ord - min_ord;
    }
    summary
}

#[inline]
fn read_le_u32_at(data: &[u8], offset: u64) -> u32 {
    let start = match usize::try_from(offset) {
        Ok(v) if v < data.len() => v,
        _ => return 0,
    };
    let end = start.saturating_add(4).min(data.len());
    let src = &data[start..end];
    let mut buf = [0u8; 4];
    buf[..src.len()].copy_from_slice(src);
    u32::from_le_bytes(buf)
}

#[inline]
fn read_le_u16_at(data: &[u8], offset: u64) -> u16 {
    let start = match usize::try_from(offset) {
        Ok(v) if v < data.len() => v,
        _ => return 0,
    };
    let end = start.saturating_add(2).min(data.len());
    let src = &data[start..end];
    let mut buf = [0u8; 2];
    buf[..src.len()].copy_from_slice(src);
    u16::from_le_bytes(buf)
}

#[inline]
fn read_thunk(data: &[u8], offset: u64, size: u64) -> u64 {
    let start = match usize::try_from(offset) {
        Ok(v) if v < data.len() => v,
        _ => return 0,
    };
    let end = offset
        .saturating_add(size)
        .min(data.len() as u64) as usize;
    let mut buf = [0u8; 8];
    let take = end.saturating_sub(start).min(8);
    buf[..take].copy_from_slice(&data[start..start + take]);
    u64::from_le_bytes(buf)
}

/// RVA -> file offset. Sections are flattened `(VirtualAddress, VirtualSize,
/// SizeOfRawData, PointerToRawData)` tuples.
fn rva_to_offset(
    sections: &[(u32, u32, u32, u32)],
    rva: u32,
    size_of_headers: u32,
) -> Option<u64> {
    let target = rva as u64;
    for &(va, vsize, rawsize, ptr) in sections {
        let start = va as u64;
        let end = start + vsize.max(rawsize) as u64;
        if start <= target && target < end {
            return Some(ptr as u64 + (target - start));
        }
    }
    if target < size_of_headers as u64 {
        return Some(target);
    }
    None
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn read_cstr(data: &[u8], offset: Option<u64>, limit: usize) -> String {
    let off = match offset {
        Some(value) if value < data.len() as u64 => value as usize,
        _ => return String::new(),
    };
    let end = off.saturating_add(limit).min(data.len());
    let window = &data[off..end];
    let slice = match window.iter().position(|&b| b == 0) {
        Some(pos) => &window[..pos],
        None => window,
    };
    latin1(slice)
}

fn parse_imports(
    data: &[u8],
    sections: &[(u32, u32, u32, u32)],
    size_of_headers: u32,
    is64: bool,
) -> Vec<ImportInfo> {
    let mut out = Vec::new();
    let e_lfanew = read_le_u32_at(data, 0x3C) as u64;
    let dd_off = e_lfanew + 24 + if is64 { 112 } else { 96 };
    let imp_rva = read_le_u32_at(data, dd_off + 8);
    let imp_size = read_le_u32_at(data, dd_off + 12);
    if imp_rva == 0 || imp_size == 0 {
        return out;
    }
    let mut cursor = match rva_to_offset(sections, imp_rva, size_of_headers) {
        Some(value) => value,
        None => return out,
    };
    let thunk_size: u64 = if is64 { 8 } else { 4 };
    let high_bit: u64 = if is64 {
        0x8000_0000_0000_0000
    } else {
        0x8000_0000
    };
    let data_len = data.len() as u64;
    for _ in 0..4096 {
        if cursor.saturating_add(20) > data_len {
            break;
        }
        let oft = read_le_u32_at(data, cursor) as u64;
        let name_rva = read_le_u32_at(data, cursor + 12);
        let ft = read_le_u32_at(data, cursor + 16) as u64;
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        let dll = if name_rva != 0 {
            read_cstr(
                data,
                rva_to_offset(sections, name_rva, size_of_headers),
                512,
            )
            .to_lowercase()
        } else {
            String::new()
        };
        let mut functions: Vec<String> = Vec::new();
        let mut ordinals: u64 = 0;
        let thunk_rva = if oft != 0 { oft } else { ft };
        let mut t = if thunk_rva != 0 {
            rva_to_offset(sections, thunk_rva as u32, size_of_headers)
        } else {
            None
        };
        if let Some(mut thunk_offset) = t.take() {
            for _ in 0..65536 {
                if thunk_offset.saturating_add(thunk_size) > data_len {
                    break;
                }
                let value = read_thunk(data, thunk_offset, thunk_size);
                if value == 0 {
                    break;
                }
                if value & high_bit != 0 {
                    ordinals += 1;
                } else {
                    let name_off = rva_to_offset(
                        sections,
                        (value & 0x7FFF_FFFF) as u32,
                        size_of_headers,
                    );
                    functions.push(match name_off {
                        Some(off) => read_cstr(data, Some(off.saturating_add(2)), 512),
                        None => String::new(),
                    });
                }
                thunk_offset = thunk_offset.wrapping_add(thunk_size);
            }
        }
        if !dll.is_empty() {
            out.push(ImportInfo {
                dll,
                functions,
                ordinals,
            });
        }
        cursor += 20;
    }
    out
}

fn parse_exports(
    data: &[u8],
    sections: &[(u32, u32, u32, u32)],
    size_of_headers: u32,
    is64: bool,
) -> ExportInfo {
    let mut info = ExportInfo::default();
    let e_lfanew = read_le_u32_at(data, 0x3C) as u64;
    let dd_off = e_lfanew + 24 + if is64 { 112 } else { 96 };
    if dd_off + 8 > data.len() as u64 {
        return info;
    }
    let exp_rva = read_le_u32_at(data, dd_off);
    let exp_size = read_le_u32_at(data, dd_off + 4);
    info.dir_size = exp_size;
    if exp_rva == 0 || exp_size == 0 {
        return info;
    }
    let base = match rva_to_offset(sections, exp_rva, size_of_headers) {
        Some(value) if value.saturating_add(40) <= data.len() as u64 => value,
        _ => return info,
    };
    let ordinal_base = read_le_u32_at(data, base + 16);
    let num_funcs = read_le_u32_at(data, base + 20).min(65535);
    let num_names = read_le_u32_at(data, base + 24).min(65535);
    let addr_funcs = read_le_u32_at(data, base + 28);
    let addr_names = read_le_u32_at(data, base + 32);
    let addr_ordinals = read_le_u32_at(data, base + 36);
    let funcs_off = match rva_to_offset(sections, addr_funcs, size_of_headers) {
        Some(value) => value,
        None => return info,
    };
    let names_off = rva_to_offset(sections, addr_names, size_of_headers);
    let ords_off = rva_to_offset(sections, addr_ordinals, size_of_headers);
    let mut name_by_index: std::collections::HashMap<u16, String> = std::collections::HashMap::new();
    if let (Some(names_start), Some(ords_start)) = (names_off, ords_off) {
        for i in 0..num_names as u64 {
            let name_entry = names_start.saturating_add(i.saturating_mul(4));
            let ord_entry = ords_start.saturating_add(i.saturating_mul(2));
            if name_entry.saturating_add(4) > data.len() as u64
                || ord_entry.saturating_add(2) > data.len() as u64
            {
                break;
            }
            let name_rva = read_le_u32_at(data, name_entry);
            let ordinal_index = read_le_u16_at(data, ord_entry);
            let name_off = rva_to_offset(sections, name_rva, size_of_headers);
            name_by_index.insert(ordinal_index, read_cstr(data, name_off, 512));
        }
    }
    info.num_functions = num_funcs;
    info.num_names = num_names;
    let data_len = data.len() as u64;
    let export_start = exp_rva as u64;
    let export_end = export_start + exp_size as u64;
    for i in 0..num_funcs as u64 {
        let entry = funcs_off.saturating_add(i.saturating_mul(4));
        if entry.saturating_add(4) > data_len {
            break;
        }
        let func_rva = read_le_u32_at(data, entry);
        info.ordinals.push(ordinal_base as u64 + i);
        match name_by_index.get(&(i as u16)) {
            Some(name) if !name.is_empty() => info.names.push(name.clone()),
            _ => info.no_name += 1,
        }
        let func_u64 = func_rva as u64;
        if func_rva != 0 && export_start <= func_u64 && func_u64 < export_end {
            info.forwarders += 1;
        }
    }
    info
}

pub fn parse_tables(
    data: &[u8],
    sections: &[(u32, u32, u32, u32)],
    size_of_headers: u32,
    is64: bool,
) -> PeTables {
    let imports = parse_imports(data, sections, size_of_headers, is64);
    let import_features = summarize_imports(&imports);
    PeTables {
        imports,
        export: parse_exports(data, sections, size_of_headers, is64),
        import_features,
    }
}

pub fn parse_summary(
    data: &[u8],
    sections: &[(u32, u32, u32, u32)],
    size_of_headers: u32,
    is64: bool,
) -> PeTablesSummary {
    let imports = parse_imports(data, sections, size_of_headers, is64);
    PeTablesSummary {
        export: parse_exports(data, sections, size_of_headers, is64),
        import_features: summarize_imports(&imports),
    }
}

/// Feature-extractor-only tables summary: pre-aggregates export statistics so
/// the Python hot path never receives the full export name/ordinal arrays.
pub fn parse_feature_summary(
    data: &[u8],
    sections: &[(u32, u32, u32, u32)],
    size_of_headers: u32,
    is64: bool,
) -> FeatureTablesSummary {
    let imports = parse_imports(data, sections, size_of_headers, is64);
    let export = parse_exports(data, sections, size_of_headers, is64);
    FeatureTablesSummary {
        export_features: summarize_exports(&export),
        import_features: summarize_imports(&imports),
    }
}

struct LeChunks<'a> {
    raw: &'a [u32],
    pos: usize,
}

impl<'a> Iterator for LeChunks<'a> {
    type Item = (u32, u32, u32, u32);

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos + 4 > self.raw.len() {
            return None;
        }
        let item = (
            self.raw[self.pos],
            self.raw[self.pos + 1],
            self.raw[self.pos + 2],
            self.raw[self.pos + 3],
        );
        self.pos += 4;
        Some(item)
    }
}

pub fn parse_flat_sections(raw: &[u32]) -> Vec<(u32, u32, u32, u32)> {
    LeChunks { raw, pos: 0 }.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn w16(buf: &mut [u8], off: usize, value: u16) {
        buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn rva_mapping_prefers_sections_then_headers() {
        let sections = [(0x1000, 0x1000, 0x800, 0x400)];
        assert_eq!(rva_to_offset(&sections, 0x1100, 0x400), Some(0x500));
        assert_eq!(rva_to_offset(&sections, 0x200, 0x400), Some(0x200));
        assert_eq!(rva_to_offset(&sections, 0x2400, 0x400), None);
    }

    #[test]
    fn parses_import_and_export_tables_matching_python_semantics() {
        let mut data = vec![0u8; 0x1000];
        w32(&mut data, 0x3C, 0x80);
        // PE32 optional header at 0x98, data directory at 0xF8.
        let dd = 0x80 + 24 + 96;
        w32(&mut data, dd + 8, 0x1100); // import RVA
        w32(&mut data, dd + 12, 0x28); // import size
        w32(&mut data, dd, 0x1400); // export RVA
        w32(&mut data, dd + 4, 0x200); // export size
        let sec = (0x1000u32, 0x1000u32, 0x1000u32, 0x400u32);
        // Import descriptor at file 0x500.
        w32(&mut data, 0x500, 0x1200); // OriginalFirstThunk
        w32(&mut data, 0x50C, 0x1150); // Name RVA
        // Name "KERNEL32.dll" at file 0x550.
        data[0x550..0x55D].copy_from_slice(b"KERNEL32.dll\0");
        // Thunk table at file 0x600: one hint/name, one ordinal, terminator.
        w32(&mut data, 0x600, 0x1300);
        w32(&mut data, 0x604, 0x80000005);
        // Hint/name at file 0x700 (RVA 0x1300).
        data[0x702..0x70E].copy_from_slice(b"CreateFileA\0");
        // Export directory at file 0x800 (RVA 0x1400).
        w32(&mut data, 0x810, 1); // ordinal base
        w32(&mut data, 0x814, 2); // number of functions
        w32(&mut data, 0x818, 1); // number of names
        w32(&mut data, 0x81C, 0x1450); // address of functions
        w32(&mut data, 0x820, 0x1460); // address of names
        w32(&mut data, 0x824, 0x1470); // address of name ordinals
        w32(&mut data, 0x850, 0x900); // non-forwarder function
        w32(&mut data, 0x854, 0x1480); // forwarder inside export directory
        w32(&mut data, 0x860, 0x1490); // name RVA
        w16(&mut data, 0x870, 0); // name ordinal index
        data[0x890..0x89B].copy_from_slice(b"ExportedFn\0");
        let tables = parse_tables(&data, &[sec], 0x400, false);
        assert_eq!(tables.imports.len(), 1);
        assert_eq!(tables.imports[0].dll, "kernel32.dll");
        assert_eq!(tables.imports[0].functions, vec!["CreateFileA".to_string()]);
        assert_eq!(tables.imports[0].ordinals, 1);
        let exp = &tables.export;
        assert_eq!(exp.num_functions, 2);
        assert_eq!(exp.num_names, 1);
        assert_eq!(exp.names, vec!["ExportedFn".to_string()]);
        assert_eq!(exp.no_name, 1);
        assert_eq!(exp.forwarders, 1);
        assert_eq!(exp.ordinals, vec![1, 2]);
        assert_eq!(exp.dir_size, 0x200);
        let json = serde_json::to_value(&tables).unwrap();
        assert_eq!(json["imports"][0]["dll"], "kernel32.dll");
        assert_eq!(json["export"]["forwarders"], 1);
        let features = &tables.import_features;
        assert_eq!(features.dll_names, vec!["kernel32.dll".to_string()]);
        assert_eq!(features.funcs_per_dll, vec![2]);
        assert_eq!(features.total_funcs, 2);
        assert_eq!(features.ordinal_imports, 1);
        assert_eq!(features.import_names, vec!["createfilea".to_string()]);
        assert_eq!(features.lib_counts.iter().sum::<u32>(), 1);
        assert_eq!(features.func_counts.iter().sum::<u32>(), 1);
        assert_eq!(
            features.func_counts[stable_hash("createfilea", FUNC_DIM)],
            1
        );
        assert_eq!(
            features.lib_counts[stable_hash("kernel32.dll", LIB_DIM)],
            1
        );
        assert_eq!(json["import_features"]["import_names"][0], "createfilea");
        let compact = parse_feature_summary(&data, &[sec], 0x400, false);
        assert_eq!(compact.export_features.num_functions, 2);
        assert_eq!(compact.export_features.names_len, 1);
        assert_eq!(compact.export_features.names_preview, vec!["ExportedFn".to_string()]);
        assert_eq!(compact.export_features.no_name, 1);
        assert_eq!(compact.export_features.forwarders, 1);
        assert_eq!(compact.export_features.ordinals_unique, 2);
        assert_eq!(compact.export_features.ordinal_span, 1);
        assert_eq!(compact.export_features.name_len_sum, 10);
        assert_eq!(compact.export_features.name_len_max, 10);
        assert_eq!(compact.export_features.name_byte_counts.iter().sum::<u32>(), 10);
        assert_eq!(compact.import_features.import_names, vec!["createfilea".to_string()]);
    }

    #[test]
    fn empty_or_truncated_input_is_safe() {
        let tables = parse_tables(&[], &[], 0, false);
        assert!(tables.imports.is_empty());
        assert_eq!(tables.export.dir_size, 0);
        let mut tiny = vec![0u8; 0x40];
        w32(&mut tiny, 0x3C, 0xDEAD_BEEF);
        let tables = parse_tables(&tiny, &[(0, 0, 0, 0xFFFFFFFF)], 0, true);
        assert!(tables.imports.is_empty());
        assert_eq!(tables.export.dir_size, 0);
    }

    #[test]
    fn import_combos_mirror_python_group_order_and_truncation() {
        let names: Vec<String> = [
            "_virtualallocex",
            "ntallocatevirtualmemory",
            "writeprocessmemory",
            "ntwritevirtualmemory",
            "createRemoteThread",
            "ntcreatethreadex",
            "queueuserapc",
            "rtlcreateuserthread",
            "setthreadcontext",
            "isdebuggerpresent",
            "ntqueryinformationprocess",
        ]
        .into_iter()
        .map(|name| name.to_lowercase())
        .collect();
        let combos = summarize_import_combos(&names);
        assert_eq!(
            combos.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            vec!["injection", "anti_debug"]
        );
        assert_eq!(
            combos[0].evidence,
            vec![
                "ntallocatevirtualmemory",
                "virtualallocex",
                "ntwritevirtualmemory",
                "writeprocessmemory",
                "createremotethread",
                "ntcreatethreadex",
                "queueuserapc",
            ]
        );
        assert_eq!(
            combos[1].evidence,
            vec!["isdebuggerpresent", "ntqueryinformationprocess"]
        );
        // A combo missing any capability group must not match.
        assert!(summarize_import_combos(&["virtualallocex".to_string()]).is_empty());
        assert!(summarize_import_combos(&[]).is_empty());
    }

    #[test]
    fn flat_sections_decode_in_groups_of_four() {
        let flat = [1, 2, 3, 4, 5, 6, 7];
        let sections = parse_flat_sections(&flat);
        assert_eq!(sections, vec![(1, 2, 3, 4)]);
    }
}
