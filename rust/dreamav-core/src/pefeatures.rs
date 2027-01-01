//! Rust fast path for the non-PE branch of `dreamav.features.pe_features`.
//!
//! Non-PE files (scripts, text, documents, archives, ...) are scanned on the
//! realtime hot path in large numbers. The legacy Python extractor still builds
//! a 1653-dim vector plus entropy grids, string statistics and keyword hits for
//! every one of them, even though the PE model layers never consume that vector
//! when `valid_pe` is false. This module mirrors the exact Python non-PE branch
//! (layout, formulas, factor keys) in Rust so the Python path remains a
//! byte-for-byte compatible fallback. PE inputs return `None` and stay on the
//! full Python extractor until the PE branch is ported.

pub const GENERAL_DIM: usize = 16;
pub const HEADER_DIM: usize = 32;
pub const SECTIONS_MAX: usize = 12;
pub const SECTION_FEATURES: usize = 14;
pub const LIB_DIM: usize = 256;
pub const FUNC_DIM: usize = 512;
pub const IMPORTS_AGG_DIM: usize = 20;
pub const SUSPICIOUS_API_DIM: usize = 64;
pub const EXPORTS_DIM: usize = 16;
pub const STRINGS_DIM: usize = 9;
pub const KEYWORD_DIM: usize = 48;
pub const BYTE_HIST_DIM: usize = 256;
pub const BYTE_ENT_DIM: usize = 256;
pub const BYTE_WINDOW: usize = 2048;

pub const FEATURE_DIM: usize = GENERAL_DIM
    + HEADER_DIM
    + SECTIONS_MAX * SECTION_FEATURES
    + LIB_DIM
    + FUNC_DIM
    + IMPORTS_AGG_DIM
    + SUSPICIOUS_API_DIM
    + EXPORTS_DIM
    + STRINGS_DIM
    + KEYWORD_DIM
    + BYTE_HIST_DIM
    + BYTE_ENT_DIM;

const HEADER_OFFSET: usize = GENERAL_DIM;
const STRINGS_OFFSET: usize = GENERAL_DIM
    + HEADER_DIM
    + SECTIONS_MAX * SECTION_FEATURES
    + LIB_DIM
    + FUNC_DIM
    + IMPORTS_AGG_DIM
    + SUSPICIOUS_API_DIM
    + EXPORTS_DIM;
const KEYWORD_OFFSET: usize = STRINGS_OFFSET + STRINGS_DIM;
const BYTE_HIST_OFFSET: usize = KEYWORD_OFFSET + KEYWORD_DIM;
const BYTE_ENT_OFFSET: usize = BYTE_HIST_OFFSET + BYTE_HIST_DIM;
const PARSE_ERROR_INDEX: usize = HEADER_OFFSET + HEADER_DIM - 1;

pub const KEYWORDS: [&str; KEYWORD_DIM] = [
    "cmd.exe",
    "powershell",
    "WScript.Shell",
    "Shell.Application",
    "CreateRemoteThread",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "URLDownloadToFile",
    "http://",
    "https://",
    "ftp://",
    "\\\\",
    "\\\\.",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "CurrentVersion\\Explorer",
    "AppInit_DLLs",
    "Winlogon",
    "svchost",
    "lsass",
    "explorer.exe",
    "base64",
    "AES",
    "RSA",
    "bitcoin",
    "ransom",
    "decrypt",
    "encrypt",
    "password",
    "passwd",
    "login",
    "User-Agent",
    "Mozilla",
    ".onion",
    "Tor",
    "botnet",
    "keylog",
    "screenshot",
    "GetAsyncKeyState",
    "SetWindowsHookEx",
    "IsDebuggerPresent",
    "VBox",
    "VMware",
    "Sandboxie",
    "wine",
    "inject",
    "shellcode",
    "GetProcAddress",
    "LoadLibrary",
];

const SAMPLE_LIMIT: usize = 4 << 20;
const BYTE_GRID_LIMIT: usize = 1 << 20;
const MAX_STRINGS_FOR_COUNTS: usize = 20_000;
const CURRENT_VERSION: &[u8] = b"CurrentVersion";

const fn lower_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let byte = i as u8;
        table[i] = if byte.is_ascii_uppercase() { byte + 32 } else { byte };
        i += 1;
    }
    table
}

static LOWER_BYTES: [u8; 256] = lower_table();
static LOG2_COUNTS: std::sync::LazyLock<[f64; BYTE_WINDOW + 1]> =
    std::sync::LazyLock::new(|| {
        core::array::from_fn(|count| {
            if count == 0 {
                0.0
            } else {
                (count as f64).log2()
            }
        })
    });

struct KeywordMatcher {
    patterns: Vec<Vec<u8>>,
    single_mask: [u64; 256],
    /// Direct-mapped 2-byte prefix table: 0 = no keyword starts with this
    /// lowercased pair; otherwise `group_index + 1`.  Only 64 KiB, and a
    /// single array read rejects almost every position before pattern
    /// comparison (most byte pairs are not the start of any keyword).
    pair_index: Box<[u8; 65536]>,
    pair_groups: Vec<Vec<usize>>,
}

impl KeywordMatcher {
    fn new() -> Self {
        let patterns: Vec<Vec<u8>> = KEYWORDS
            .iter()
            .map(|kw| {
                kw.as_bytes()
                    .iter()
                    .map(|byte| LOWER_BYTES[*byte as usize])
                    .collect()
            })
            .collect();
        let mut single_mask = [0u64; 256];
        let mut pair_index = Box::new([0u8; 65536]);
        let mut pair_keys: Vec<u16> = Vec::new();
        let mut pair_groups: Vec<Vec<usize>> = Vec::new();
        for (idx, pattern) in patterns.iter().enumerate() {
            if pattern.is_empty() {
                continue;
            }
            if pattern.len() == 1 {
                single_mask[pattern[0] as usize] |= 1u64 << idx;
                continue;
            }
            let key = ((pattern[0] as u16) << 8) | pattern[1] as u16;
            let group = match pair_keys.iter().position(|&existing| existing == key) {
                Some(found) => found,
                None => {
                    pair_keys.push(key);
                    pair_groups.push(Vec::new());
                    pair_groups.len() - 1
                }
            };
            if pair_groups.len() <= 255 {
                pair_index[key as usize] = (group + 1) as u8;
            }
            pair_groups[group].push(idx);
        }
        Self { patterns, single_mask, pair_index, pair_groups }
    }
}

static KEYWORD_MATCHER: std::sync::LazyLock<KeywordMatcher> =
    std::sync::LazyLock::new(KeywordMatcher::new);

/// C-layout metadata returned alongside the 1653-float non-PE vector.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NonPeFeatureMeta {
    pub handled: u32,
    pub dim: u32,
    pub file_entropy: f64,
    pub num_strings: u64,
    pub urls: u64,
    pub keyword_mask: u64,
    pub ascii_count: u64,
    pub wide_count: u64,
}

pub struct NonPeFeatures {
    pub vector: Box<[f32; FEATURE_DIM]>,
    pub meta: NonPeFeatureMeta,
}

/// Same header test as `dreamav.features.utils.looks_like_pe`.
pub fn looks_like_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return false;
    }
    let offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    match offset.checked_add(4) {
        Some(end) if end <= data.len() => &data[offset..end] == b"PE\0\0",
        _ => false,
    }
}

fn log1p_scaled(value: f64) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value.ln_1p() as f32
    }
}

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let total = data.len() as f64;
    let mut ent = 0.0f64;
    for count in counts {
        if count > 0 {
            let p = count as f64 / total;
            ent -= p * p.log2();
        }
    }
    ent
}

#[inline]
fn is_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

#[inline]
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[inline]
fn is_email_local(byte: u8) -> bool {
    is_word(byte) || matches!(byte, b'.' | b'+' | b'-')
}

#[inline]
fn is_email_domain_head(byte: u8) -> bool {
    is_word(byte) || byte == b'-'
}

#[inline]
fn is_email_domain_tail(byte: u8) -> bool {
    is_word(byte) || byte == b'.'
}

/// Mirrors the bounded `_has_email` algorithm from Python: match
/// `[\w.+-]+@[\w-]+\.[\w.]+` anchored at every `@` in linear time.
fn has_email(text: &[u8]) -> bool {
    let n = text.len();
    for at in 0..n {
        if text[at] != b'@' || at == 0 || !is_email_local(text[at - 1]) {
            continue;
        }
        let mut p = at + 1;
        let head_start = p;
        while p < n && is_email_domain_head(text[p]) {
            p += 1;
        }
        if p == head_start || p >= n || text[p] != b'.' {
            continue;
        }
        p += 1;
        let tail_start = p;
        while p < n && is_email_domain_tail(text[p]) {
            p += 1;
        }
        if p > tail_start {
            return true;
        }
    }
    false
}

/// Mirrors `re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)` on printable ASCII.
fn has_ipv4(text: &[u8]) -> bool {
    let n = text.len();
    for start in 0..n {
        if !text[start].is_ascii_digit() {
            continue;
        }
        if start > 0 && is_word(text[start - 1]) {
            continue;
        }
        let mut p = start;
        let mut ok = true;
        for octet in 0..4 {
            let digit_start = p;
            while p < n && text[p].is_ascii_digit() && p - digit_start < 4 {
                p += 1;
            }
            let digits = p - digit_start;
            if digits == 0 || digits > 3 {
                ok = false;
                break;
            }
            // A 4th adjacent digit invalidates this octet just like the regex.
            if p < n && text[p].is_ascii_digit() {
                ok = false;
                break;
            }
            if octet < 3 {
                if p >= n || text[p] != b'.' {
                    ok = false;
                    break;
                }
                p += 1;
            }
        }
        if ok && (p == n || !is_word(text[p])) {
            return true;
        }
    }
    false
}

#[inline]
fn haszero_byte(word: u64) -> u64 {
    word.wrapping_sub(0x0101_0101_0101_0101) & !word & 0x8080_8080_8080_8080
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nlen = needle.len();
    if haystack.len() < nlen {
        return false;
    }
    if nlen == 1 {
        return haystack.contains(&needle[0]);
    }
    let first = needle[0];
    let first_word = u64::from_ne_bytes([first; 8]);
    let mut pos = 0usize;
    while pos + nlen <= haystack.len() {
        // Word-at-a-time first-byte filter; only byte equality matters, so
        // haszero_byte is valid regardless of the byte's high bit.
        let limit = haystack.len() - nlen + 1;
        let mut at = pos;
        while at + 8 <= limit {
            let word = u64::from_le_bytes(haystack[at..at + 8].try_into().unwrap());
            if haszero_byte(word ^ first_word) != 0 {
                break;
            }
            at += 8;
        }
        let Some(found) = haystack[at..limit].iter().position(|&b| b == first) else {
            return false;
        };
        let hit = at + found;
        if &haystack[hit..hit + nlen] == needle {
            return true;
        }
        pos = hit + 1;
    }
    false
}

/// Mirrors `keyword_hits(sample)` on the first 4 MiB of data:
/// `kw in sample.lower()` for all 48 keywords. Case folding is ASCII-only
/// (matching Python bytes.lower()), and matches may overlap.
///
/// Performance: the 48 lowercased patterns and first-byte dispatch table are
/// built once per process (`LazyLock`), and the haystack is never copied or
/// lowercased into a temporary buffer.  The previous implementation allocated
/// and zeroed a 4 MiB lowered copy plus a 512 KiB pair table on every file,
/// which dominated both CPU and peak memory on the realtime scan path.
fn keyword_mask(sample: &[u8]) -> u64 {
    if sample.is_empty() {
        return 0;
    }
    let matcher = &*KEYWORD_MATCHER;
    let n = sample.len();
    let full_mask: u64 = if KEYWORD_DIM >= 64 {
        u64::MAX
    } else {
        (1u64 << KEYWORD_DIM) - 1
    };
    let mut hits = 0u64;
    let mut i = 0usize;
    while i < n && hits != full_mask {
        let first = LOWER_BYTES[sample[i] as usize];
        hits |= matcher.single_mask[first as usize];
        if i + 1 >= n {
            i += 1;
            continue;
        }
        let second = LOWER_BYTES[sample[i + 1] as usize];
        let key = ((first as usize) << 8) | second as usize;
        let entry = matcher.pair_index[key];
        if entry == 0 {
            i += 1;
            continue;
        }
        for &idx in &matcher.pair_groups[(entry - 1) as usize] {
            let pattern = &matcher.patterns[idx];
            let plen = pattern.len();
            if i + plen > n {
                continue;
            }
            let mut matched = true;
            let mut k = 2usize;
            while k < plen {
                if LOWER_BYTES[sample[i + k] as usize] != pattern[k] {
                    matched = false;
                    break;
                }
                k += 1;
            }
            if matched {
                hits |= 1u64 << idx;
            }
        }
        i += 1;
    }
    hits
}

struct StringStats {
    ascii_count: u64,
    wide_count: u64,
    total_len: u64,
    max_len: u64,
    urls: u64,
    ips: u64,
    emails: u64,
    regs: u64,
}

fn analyze_strings(sample: &[u8]) -> StringStats {
    let n = sample.len();
    let has_current_version = contains_subslice(sample, CURRENT_VERSION);
    let mut stats = StringStats {
        ascii_count: 0,
        wide_count: 0,
        total_len: 0,
        max_len: 0,
        urls: 0,
        ips: 0,
        emails: 0,
        regs: 0,
    };
    let mut i = 0usize;
    while i < n {
        // Fast-skip all-zero 8-byte blocks (PE padding/alignment is common).
        while i + 8 <= n
            && u64::from_le_bytes(sample[i..i + 8].try_into().unwrap()) == 0
        {
            i += 8;
        }
        if i >= n {
            break;
        }
        if !is_printable(sample[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i + 8 <= n
            && bytes_all_printable(u64::from_le_bytes(sample[i..i + 8].try_into().unwrap()))
        {
            i += 8;
        }
        while i < n && is_printable(sample[i]) {
            i += 1;
        }
        let len = i - start;
        if len < 4 {
            continue;
        }
        stats.ascii_count += 1;
        stats.total_len += len as u64;
        if len as u64 > stats.max_len {
            stats.max_len = len as u64;
        }
        if stats.ascii_count <= MAX_STRINGS_FOR_COUNTS as u64 {
            let text = &sample[start..i];
            if text.starts_with(b"http://")
                || text.starts_with(b"https://")
                || text.starts_with(b"ftp://")
            {
                stats.urls += 1;
            }
            // One pass for the two cheap preconditions instead of scanning
            // the whole string once for '.' and again for '@'.
            let mut has_dot = false;
            let mut has_at = false;
            for &byte in text {
                if byte == b'.' {
                    has_dot = true;
                } else if byte == b'@' {
                    has_at = true;
                }
                if has_dot && has_at {
                    break;
                }
            }
            if has_dot && has_ipv4(text) {
                stats.ips += 1;
            }
            if has_at && has_email(text) {
                stats.emails += 1;
            }
            if has_current_version && contains_subslice(text, CURRENT_VERSION) {
                stats.regs += 1;
            }
        }
    }
    // Wide strings: scan the two byte alignments independently.  A printable
    // wide pair is `(0x20..=0x7e, 0x00)`.  Classify four pairs per 8-byte word
    // into a 4-bit mask; all-invalid chunks close the run immediately and
    // all-valid chunks extend it by four without per-pair bookkeeping.
    for offset in 0..2usize {
        let mut p = offset;
        let mut run = 0u64;
        while p + 8 <= n {
            let word = u64::from_le_bytes(sample[p..p + 8].try_into().unwrap());
            // Four 16-bit lanes: valid iff lane in 0x20..=0x7E (high byte 0,
            // low byte printable). Both range checks run SWAR-style with the
            // top bit of each 16-bit lane as an independent guard bit.
            let guarded = word | 0x8000_8000_8000_8000;
            let ge20 = guarded.wrapping_sub(0x0020_0020_0020_0020);
            let lt7f = !guarded.wrapping_sub(0x007F_007F_007F_007F);
            // High-bit bytes belong to non-ASCII input and must never pass
            // the printable test; `!word` clears those lanes explicitly.
            let bits = ge20 & lt7f & !word & 0x8000_8000_8000_8000;
            if bits == 0 {
                record_wide_run(&mut stats, &mut run);
            } else if bits == 0x8000_8000_8000_8000 {
                run += 4;
            } else {
                for lane in 0..4usize {
                    if (bits >> (lane * 16 + 15)) & 1 != 0 {
                        run += 1;
                    } else {
                        record_wide_run(&mut stats, &mut run);
                    }
                }
            }
            p += 8;
        }
        while p + 1 < n {
            if is_printable(sample[p]) && sample[p + 1] == 0 {
                run += 1;
            } else {
                record_wide_run(&mut stats, &mut run);
            }
            p += 2;
        }
        record_wide_run(&mut stats, &mut run);
    }
    stats
}

/// True iff all eight bytes are printable ASCII (0x20..=0x7E).
#[inline]
fn bytes_all_printable(word: u64) -> bool {
    const HIGH: u64 = 0x8080_8080_8080_8080;
    if word & HIGH != 0 {
        return false;
    }
    // Setting the guard bit before subtracting 0x20 keeps each byte lane
    // independent; the high bit stays set iff the original byte >= 0x20.
    if ((word | HIGH).wrapping_sub(0x2020_2020_2020_2020) & HIGH) != HIGH {
        return false;
    }
    // Bytes are 0x20..=0x7F now; reject 0x7F so the range ends at 0x7E.
    haszero_byte(word ^ 0x7F7F_7F7F_7F7F_7F7F) == 0
}

#[inline]
fn record_wide_run(stats: &mut StringStats, run: &mut u64) {
    let chars = *run;
    if chars >= 4 {
        stats.wide_count += 1;
        stats.total_len += chars;
        if chars > stats.max_len {
            stats.max_len = chars;
        }
    }
    *run = 0;
}

fn byte_entropy_grid(sample: &[u8], hist_out: &mut [f32; BYTE_HIST_DIM], grid_out: &mut [f32; BYTE_ENT_DIM]) {
    if sample.is_empty() {
        return;
    }
    let mut counts = [0u64; 256];
    for &byte in sample {
        counts[byte as usize] += 1;
    }
    let total = sample.len() as f32;
    for (idx, count) in counts.iter().enumerate() {
        hist_out[idx] = *count as f32 / total;
    }
    let n_win = sample.len() / BYTE_WINDOW;
    if n_win == 0 {
        return;
    }
    let mut grid = [0.0f32; BYTE_ENT_DIM];
    // Precompute log2(count) once per process instead of 4097 log2 calls on
    // each extraction.
    let log2_counts = &*LOG2_COUNTS;
    let log2_window = (BYTE_WINDOW as f64).log2();
    for win in 0..n_win {
        let window = &sample[win * BYTE_WINDOW..(win + 1) * BYTE_WINDOW];
        let mut wcounts = [0u32; 256];
        for &byte in window {
            wcounts[byte as usize] += 1;
        }
        // H(window) = log2(N) - (1/N) * sum(count * log2(count)).
        let mut weighted = 0.0f64;
        for &count in wcounts.iter() {
            if count > 0 {
                weighted += count as f64 * log2_counts[count as usize];
            }
        }
        let ent = (log2_window - weighted / BYTE_WINDOW as f64).clamp(0.0, 8.0);
        let bin = ((ent / 8.0 * 16.0) as i64).clamp(0, 15) as usize;
        let mut best_row = 0usize;
        let mut best_count = 0u32;
        for row in 0..16 {
            let mut sum = 0u32;
            for col in 0..16 {
                sum += wcounts[row * 16 + col];
            }
            if row == 0 || sum > best_count {
                best_row = row;
                best_count = sum;
            }
        }
        grid[best_row * 16 + bin] += 1.0;
    }
    let denom = n_win as f32;
    for idx in 0..BYTE_ENT_DIM {
        grid_out[idx] = grid[idx] / denom;
    }
}

/// Extract shared string/keyword/byte-distribution statistics for any input
/// (including PE images). The PE branch only consumes the shared tail offsets
/// (strings/keywords/byte_hist/byte_entropy) and selected general entropy
/// values, so computing them in Rust avoids Python regex/runs/numpy work.
pub fn shared_extract(data: &[u8]) -> NonPeFeatures {
    let sample = &data[..data.len().min(SAMPLE_LIMIT)];
    let total = data.len() as f64;
    let file_entropy = entropy(sample);
    let head = &data[..data.len().min(1024)];
    let tail = if data.len() > 1024 {
        &data[data.len() - 1024..]
    } else {
        data
    };
    let mask = keyword_mask(sample);
    let stats = analyze_strings(sample);

    let mut vector = Box::new([0.0f32; FEATURE_DIM]);
    vector[0] = log1p_scaled(total);
    vector[1] = file_entropy as f32;
    vector[2] = entropy(head) as f32;
    vector[3] = entropy(tail) as f32;
    // Header parse_error = 1.0 in the zero-filled branch. PE extraction writes
    // its own header features and ignores this slot, so it is harmless there.
    vector[PARSE_ERROR_INDEX] = 1.0;

    vector[STRINGS_OFFSET] = log1p_scaled(stats.ascii_count as f64);
    vector[STRINGS_OFFSET + 1] = log1p_scaled(stats.wide_count as f64);
    vector[STRINGS_OFFSET + 2] = if stats.ascii_count + stats.wide_count > 0 {
        (stats.total_len as f64 / (stats.ascii_count + stats.wide_count) as f64) as f32
    } else {
        0.0
    };
    vector[STRINGS_OFFSET + 3] = stats.max_len as f32;
    let kb = if sample.is_empty() {
        1.0
    } else {
        (sample.len() as f64 / 1024.0).max(1.0)
    };
    vector[STRINGS_OFFSET + 4] = ((stats.ascii_count + stats.wide_count) as f64 / kb) as f32;
    vector[STRINGS_OFFSET + 5] = log1p_scaled(stats.urls as f64);
    vector[STRINGS_OFFSET + 6] = log1p_scaled(stats.ips as f64);
    vector[STRINGS_OFFSET + 7] = log1p_scaled(stats.emails as f64);
    vector[STRINGS_OFFSET + 8] = log1p_scaled(stats.regs as f64);
    for idx in 0..KEYWORD_DIM {
        if (mask >> idx) & 1 != 0 {
            vector[KEYWORD_OFFSET + idx] = 1.0;
        }
    }
    let mut hist = [0.0f32; BYTE_HIST_DIM];
    let mut grid = [0.0f32; BYTE_ENT_DIM];
    byte_entropy_grid(&sample[..sample.len().min(BYTE_GRID_LIMIT)], &mut hist, &mut grid);
    vector[BYTE_HIST_OFFSET..BYTE_HIST_OFFSET + BYTE_HIST_DIM].copy_from_slice(&hist);
    vector[BYTE_ENT_OFFSET..BYTE_ENT_OFFSET + BYTE_ENT_DIM].copy_from_slice(&grid);

    let meta = NonPeFeatureMeta {
        handled: 1,
        dim: FEATURE_DIM as u32,
        file_entropy,
        num_strings: stats.ascii_count + stats.wide_count,
        urls: stats.urls,
        keyword_mask: mask,
        ascii_count: stats.ascii_count,
        wide_count: stats.wide_count,
    };
    NonPeFeatures { vector, meta }
}

/// Extract the exact non-PE vector + factor metadata. Returns `None` when the
/// input is a PE image (the Python PE branch must handle it).
pub fn non_pe_extract(data: &[u8]) -> Option<NonPeFeatures> {
    if looks_like_pe(data) {
        return None;
    }
    Some(shared_extract(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_word_helper_and_wide_swar_cover_boundaries() {
        for byte in 0..=255u8 {
            let word = u64::from_le_bytes([byte; 8]);
            assert_eq!(
                bytes_all_printable(word),
                (0x20..=0x7e).contains(&byte),
                "byte {byte:#04x}"
            );
        }
        // 0x7F must not be treated as printable; high bytes must not either.
        assert!(bytes_all_printable(u64::from_le_bytes(*b" ~!@#$%^")));
        assert!(!bytes_all_printable(u64::from_le_bytes(*b" ~!@#$%\x7f")));
        assert!(!bytes_all_printable(u64::from_le_bytes(*b" ~!@#$%\x80")));
        // Wide-pair SWAR: valid pairs at 16-bit boundaries plus invalid high/low.
        let mut sample = Vec::new();
        for pair in [0x0020u16, 0x007E, 0x001F, 0x007F, 0x0080, 0x2020, 0x4120, 0x0041] {
            sample.extend_from_slice(&pair.to_le_bytes());
        }
        let got = analyze_strings(&sample);
        let want = reference_string_stats(&sample);
        assert_eq!(got.ascii_count, want.ascii_count);
        assert_eq!(got.wide_count, want.wide_count);
        assert_eq!(got.total_len, want.total_len);
        assert_eq!(got.max_len, want.max_len);
    }

    #[test]
    fn word_contains_subslice_matches_naive_windows() {
        let haystacks: [&[u8]; 5] = [
            b"",
            b"short",
            b"xxxxxxxxxxxxxxxxCxxxxxxxxxxxxxxxxCurrentVersion",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            b"CurrentVersionCurrentVersion",
        ];
        let needles: [&[u8]; 5] = [b"", b"C", b"CurrentVersion", b"absent", b"Version"];
        for hay in haystacks {
            for needle in needles {
                let want = needle.is_empty()
                    || (hay.len() >= needle.len()
                        && hay.windows(needle.len()).any(|w| w == needle));
                assert_eq!(contains_subslice(hay, needle), want);
            }
        }
    }

    #[test]
    fn layout_and_offsets_match_python_feature_dim() {
        assert_eq!(FEATURE_DIM, 1653);
        assert_eq!(PARSE_ERROR_INDEX, 47);
        assert_eq!(STRINGS_OFFSET, 1084);
        assert_eq!(KEYWORD_OFFSET, 1093);
        assert_eq!(BYTE_HIST_OFFSET, 1141);
        assert_eq!(BYTE_ENT_OFFSET, 1397);
        assert_eq!(BYTE_ENT_OFFSET + BYTE_ENT_DIM, FEATURE_DIM);
        assert_eq!(KEYWORDS.len(), KEYWORD_DIM);
    }

    #[test]
    fn empty_non_pe_vector_is_zero_except_parse_error() {
        let out = non_pe_extract(b"").expect("empty is non-PE");
        assert_eq!(out.meta.dim as usize, FEATURE_DIM);
        assert_eq!(out.meta.handled, 1);
        for (idx, value) in out.vector.iter().enumerate() {
            if idx == PARSE_ERROR_INDEX {
                assert_eq!(*value, 1.0);
            } else {
                assert_eq!(*value, 0.0, "index {idx}");
            }
        }
        assert_eq!(out.meta.num_strings, 0);
        assert_eq!(out.meta.keyword_mask, 0);
    }

    #[test]
    fn strings_urls_emails_ips_and_keywords_match_python_semantics() {
        let data = b"PowerShell\x01http://evil.example\x011.2.3.4\x01a@b.com\x01CurrentVersion";
        let out = non_pe_extract(data).expect("non-PE");
        assert_eq!(out.meta.num_strings, 5);
        assert_eq!(out.meta.urls, 1);
        assert_eq!(out.meta.ascii_count, 5);
        assert_eq!(out.meta.wide_count, 0);
        assert_ne!(out.meta.keyword_mask & (1 << 1), 0, "powershell");
        assert_ne!(out.meta.keyword_mask & (1 << 8), 0, "http://");
        for idx in [5usize, 6, 7, 8] {
            assert!(out.vector[STRINGS_OFFSET + idx] > 0.69, "field {idx}");
        }
        assert_eq!(out.vector[BYTE_HIST_OFFSET + 1], 4.0 / data.len() as f32);
        // Spaces are printable ASCII and belong to runs (same as Python regex).
        let spaced = non_pe_extract(b"hello world").expect("non-PE");
        assert_eq!(spaced.meta.num_strings, 1);
        // Mixed-case keywords must match the lowered haystack (bug fix parity with
        // Python `kw in sample.lower()`); previously mixed-case patterns never hit.
        let all_keywords = KEYWORDS
            .iter()
            .map(|kw| kw.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\x01");
        let all = non_pe_extract(all_keywords.as_bytes()).expect("non-PE");
        assert_eq!(all.meta.keyword_mask, (1u64 << KEYWORD_DIM) - 1);
        let mixed = non_pe_extract(b"CreateRemoteThread IsDebuggerPresent LoadLibrary GetProcAddress RSA");
        assert_ne!(mixed.unwrap().meta.keyword_mask & (1 << 4), 0);
        assert_ne!(
            non_pe_extract(b"IsDebuggerPresent").unwrap().meta.keyword_mask & (1 << 39),
            0
        );
    }

    #[test]
    fn pe_header_is_left_to_python() {
        let mut data = vec![0u8; 0x80];
        data[..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        data[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(non_pe_extract(&data).is_none());
        assert!(looks_like_pe(&data));
    }

    #[test]
    fn shared_extract_handles_pe_input_without_claiming_non_pe() {
        let mut data = vec![0x90u8; 0x100];
        data[..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        data[0x40..0x44].copy_from_slice(b"PE\0\0");
        let sample = b"http://evil.example\x01PowerShell\x01";
        data[0x50..0x50 + sample.len()].copy_from_slice(sample);
        assert!(non_pe_extract(&data).is_none());
        let shared = shared_extract(&data);
        assert_eq!(shared.meta.handled, 1);
        assert_eq!(shared.meta.dim as usize, FEATURE_DIM);
        assert_eq!(shared.meta.urls, 1);
        assert_ne!(shared.meta.keyword_mask & (1 << 1), 0, "powershell");
        assert_eq!(shared.vector.len(), FEATURE_DIM);
        assert!(shared.meta.num_strings >= 2);
    }

    #[test]
    fn wide_strings_and_entropy_grid_edges() {
        let wide = b"A\0B\0C\0D\0";
        let out = non_pe_extract(wide).expect("non-PE");
        assert_eq!(out.meta.wide_count, 1);
        assert_eq!(out.meta.ascii_count, 0);
        assert_eq!(out.meta.num_strings, 1);
        let big = vec![b'A'; BYTE_WINDOW * 2 + 7];
        let out = non_pe_extract(&big).expect("non-PE");
        assert_eq!(out.meta.ascii_count, 1);
        assert_eq!(out.vector[BYTE_HIST_OFFSET + b'A' as usize], 1.0);
        // Two uniform windows: entropy 0 -> bin 0 -> row 4 ('A' high nibble).
        let cell = 4 * 16;
        assert_eq!(out.vector[BYTE_ENT_OFFSET + cell], 1.0);
    }

    fn reference_keyword_mask(sample: &[u8]) -> u64 {
        let lowered: Vec<u8> = sample.iter().map(|b| b.to_ascii_lowercase()).collect();
        let mut hits = 0u64;
        for (idx, kw) in KEYWORDS.iter().enumerate() {
            let pattern: Vec<u8> = kw.bytes().map(|b| b.to_ascii_lowercase()).collect();
            if contains_subslice(&lowered, &pattern) {
                hits |= 1u64 << idx;
            }
        }
        hits
    }

    fn reference_string_stats(sample: &[u8]) -> StringStats {
        let n = sample.len();
        let has_current_version = contains_subslice(sample, CURRENT_VERSION);
        let mut stats = StringStats {
            ascii_count: 0,
            wide_count: 0,
            total_len: 0,
            max_len: 0,
            urls: 0,
            ips: 0,
            emails: 0,
            regs: 0,
        };
        let mut i = 0usize;
        while i < n {
            if !is_printable(sample[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < n && is_printable(sample[i]) {
                i += 1;
            }
            let len = i - start;
            if len < 4 {
                continue;
            }
            stats.ascii_count += 1;
            stats.total_len += len as u64;
            if len as u64 > stats.max_len {
                stats.max_len = len as u64;
            }
            if stats.ascii_count <= MAX_STRINGS_FOR_COUNTS as u64 {
                let text = &sample[start..i];
                if text.starts_with(b"http://")
                    || text.starts_with(b"https://")
                    || text.starts_with(b"ftp://")
                {
                    stats.urls += 1;
                }
                if text.contains(&b'.') && has_ipv4(text) {
                    stats.ips += 1;
                }
                if text.contains(&b'@') && has_email(text) {
                    stats.emails += 1;
                }
                if has_current_version && contains_subslice(text, CURRENT_VERSION) {
                    stats.regs += 1;
                }
            }
        }
        for offset in 0..2usize {
            let mut p = offset;
            while p + 1 < n {
                if !(is_printable(sample[p]) && sample[p + 1] == 0) {
                    p += 2;
                    continue;
                }
                let mut chars = 0u64;
                while p + 1 < n && is_printable(sample[p]) && sample[p + 1] == 0 {
                    chars += 1;
                    p += 2;
                }
                if chars >= 4 {
                    stats.wide_count += 1;
                    stats.total_len += chars;
                    if chars > stats.max_len {
                        stats.max_len = chars;
                    }
                }
            }
        }
        stats
    }

    #[test]
    fn optimized_keyword_and_wide_scans_match_reference_on_mixed_inputs() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        };
        let keywords = KEYWORDS
            .iter()
            .enumerate()
            .map(|(idx, kw)| {
                let mut bytes = kw.as_bytes().to_vec();
                if idx % 3 == 0 {
                    for b in bytes.iter_mut() {
                        *b = b.to_ascii_uppercase();
                    }
                }
                bytes
            })
            .collect::<Vec<_>>();
        let mut samples: Vec<Vec<u8>> = vec![
            b"A\0B\0C\0D\0".to_vec(),
            b"xAA\0B\0C\0D\0y".to_vec(),
            b"1\0A\0B\0C\0D\0\0\0E\0F\0G\0H\0".to_vec(),
        ];
        for case in 0..24usize {
            let len = 257 + case * 131;
            let mut data = Vec::with_capacity(len + 512);
            for _ in 0..len {
                // Mix printable runs, NUL bytes (wide-string lane), and high bytes.
                let roll = next();
                let byte = match roll % 17 {
                    0..=3 => b'\0',
                    4..=6 => b'.',
                    7 => b'@',
                    8..=9 => 0x80 | (next() & 0x7f),
                    10..=12 => b'A' + (next() % 26),
                    _ => 0x20 + (next() % 95),
                };
                data.push(byte);
            }
            let kw = &keywords[case % keywords.len()];
            data.extend_from_slice(kw);
            data.push(b'\0');
            for ch in b"WIDE" {
                data.push(*ch);
                data.push(0);
            }
            data.extend_from_slice(b"CurrentVersion\x01http://x.example\x011.2.3.4\x01a@b.com");
            samples.push(data);
        }
        for sample in &samples {
            assert_eq!(
                keyword_mask(sample),
                reference_keyword_mask(sample),
                "keyword mask mismatch for sample len {}",
                sample.len()
            );
            let got = analyze_strings(sample);
            let want = reference_string_stats(sample);
            assert_eq!(got.ascii_count, want.ascii_count);
            assert_eq!(got.wide_count, want.wide_count);
            assert_eq!(got.total_len, want.total_len);
            assert_eq!(got.max_len, want.max_len);
            assert_eq!(got.urls, want.urls);
            assert_eq!(got.ips, want.ips);
            assert_eq!(got.emails, want.emails);
            assert_eq!(got.regs, want.regs);
        }
    }
}
