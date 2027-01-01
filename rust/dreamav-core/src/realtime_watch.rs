//! Pure Rust logic for the native real-time file watcher (`dreamav-realtime`).
//!
//! Keeping filtering, burst aggregation and candidate debouncing here makes
//! them testable without Windows FFI and keeps Python out of the event hot
//! path: only security-relevant changes are forwarded to Python.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

pub const REALTIME_WATCH_VERSION: &str = "1.0";
const MAX_PENDING_CANDIDATES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RootSpec {
    pub path: String,
    pub recursive: bool,
    pub source: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchPolicy {
    pub interesting_ext: Vec<String>,
    pub skip_ext: Vec<String>,
    pub ignore_prefixes: Vec<String>,
    pub internal_name_prefixes: Vec<String>,
    pub sensitive_prefixes: Vec<String>,
    pub sensitive_paths: Vec<String>,
    pub emit_all: bool,
    /// Normalized enabled file-rule patterns (exact/prefix or `*`/`?` globs)
    /// evaluated inside Rust so custom rules no longer force every raw event
    /// into Python. Patterns containing `[` use `emit_all` as a safe fallback.
    pub rule_patterns: Vec<String>,
    pub ransom_ext: Vec<String>,
    pub ransomware_enabled: bool,
    pub ransomware_window_ms: u64,
    pub ransomware_threshold: usize,
    pub ransomware_cooldown_ms: u64,
    pub debounce_ms: u64,
    pub stable_age_ms: u64,
    pub max_file_bytes: u64,
}

impl Default for WatchPolicy {
    fn default() -> Self {
        Self {
            interesting_ext: vec![
                ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs",
                ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi", ".jar",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            skip_ext: vec![
                ".tmp", ".part", ".crdownload", ".log", ".etl", ".jsonl", ".dmp", ".lock",
                ".pid", ".swp",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            ignore_prefixes: Vec::new(),
            internal_name_prefixes: vec![
                "~$".to_string(),
                "dreamav-emu-".to_string(),
                "dreamav-receptor-".to_string(),
                "dreamav-enzyme".to_string(),
                "dreamav-installer-".to_string(),
                "dreamav-installers".to_string(),
            ],
            sensitive_prefixes: Vec::new(),
            sensitive_paths: Vec::new(),
            emit_all: false,
            rule_patterns: Vec::new(),
            ransom_ext: vec![
                ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".rtf",
                ".csv", ".md", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff",
                ".psd", ".ai", ".svg", ".zip", ".rar", ".7z", ".mp3", ".mp4", ".mov",
                ".avi", ".mkv", ".wav", ".flac", ".sql", ".mdb", ".bak", ".vhd", ".vhdx",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            ransomware_enabled: true,
            ransomware_window_ms: 10_000,
            ransomware_threshold: 30,
            ransomware_cooldown_ms: 60_000,
            debounce_ms: 200,
            stable_age_ms: 200,
            max_file_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchCounts {
    pub raw_events: u64,
    pub emitted_events: u64,
    pub sensitive_events: u64,
    pub burst_alerts: u64,
    pub burst_suppressed_events: u64,
    pub candidate_events: u64,
    pub candidates_merged: u64,
    pub candidates_dropped: u64,
    pub ignored_prefix: u64,
    pub ignored_ext: u64,
    pub ignored_internal: u64,
    pub rule_matched_events: u64,
    pub removed_suppressed: u64,
    pub skipped_missing: u64,
    pub skipped_oversize: u64,
    pub skipped_empty: u64,
    pub skipped_unstable: u64,
    pub overflow_events: u64,
}

impl Default for WatchCounts {
    fn default() -> Self {
        Self {
            raw_events: 0,
            emitted_events: 0,
            sensitive_events: 0,
            burst_alerts: 0,
            burst_suppressed_events: 0,
            candidate_events: 0,
            candidates_merged: 0,
            candidates_dropped: 0,
            ignored_prefix: 0,
            ignored_ext: 0,
            ignored_internal: 0,
            rule_matched_events: 0,
            removed_suppressed: 0,
            skipped_missing: 0,
            skipped_oversize: 0,
            skipped_empty: 0,
            skipped_unstable: 0,
            overflow_events: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchEvent {
    #[serde(rename = "type")]
    pub kind: String,
    /// Optional secondary label: file change events carry `kind:"change"`.
    #[serde(rename = "kind", skip_serializing_if = "Option::is_none")]
    pub change_kind: Option<&'static str>,
    pub root: String,
    pub source: u32,
    pub action: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<bool>,
    /// True only for candidates that already passed Rust debounce/stability
    /// filtering; Python can skip its second debounce for these events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stabilized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl WatchEvent {
    fn change(root: &RootSpec, action: &str, path: String, sensitive: bool) -> Self {
        Self {
            kind: "event".to_string(),
            change_kind: Some("change"),
            root: root.path.clone(),
            source: root.source,
            action: action.to_string(),
            path,
            sensitive: Some(sensitive),
            stabilized: None,
            count: None,
            window_ms: None,
            cooldown_ms: None,
            reason: None,
        }
    }

    fn burst(root: &RootSpec, path: String, count: usize, window_ms: u64, cooldown_ms: u64) -> Self {
        Self {
            kind: "burst".to_string(),
            change_kind: None,
            root: root.path.clone(),
            source: root.source,
            action: "burst".to_string(),
            path,
            sensitive: None,
            stabilized: None,
            count: Some(count),
            window_ms: Some(window_ms),
            cooldown_ms: Some(cooldown_ms),
            reason: Some("ransomware_write_burst".to_string()),
        }
    }

    fn overflow(root: &RootSpec) -> Self {
        Self {
            kind: "overflow".to_string(),
            change_kind: None,
            root: root.path.clone(),
            source: root.source,
            action: "overflow".to_string(),
            path: root.path.clone(),
            sensitive: None,
            stabilized: None,
            count: None,
            window_ms: None,
            cooldown_ms: None,
            reason: Some("directory_notification_overflow".to_string()),
        }
    }
}

#[derive(Debug, Clone)]
struct PendingCandidate {
    root_idx: usize,
    action: String,
    path: String,
    ready_ms: u64,
    attempts: u32,
}

#[derive(Debug)]
struct RansomState {
    bucket: HashMap<String, u64>,
    cooldown_until_ms: u64,
}

impl RansomState {
    fn new() -> Self {
        Self { bucket: HashMap::new(), cooldown_until_ms: 0 }
    }
}

pub fn normalize_path(raw: &str) -> String {
    // 单次分配/单次遍历完成 '/'→'\\'、ASCII 小写与尾部反斜杠裁剪；
    // 旧实现先 replace 再 to_ascii_lowercase，每条 RDCW 通知要分配两次。
    let mut text = String::with_capacity(raw.len());
    for ch in raw.chars() {
        text.push(if ch == '/' { '\\' } else { ch.to_ascii_lowercase() });
    }
    while text.len() > 3 && text.ends_with('\\') {
        text.pop();
    }
    text
}

fn has_prefix(norm_path: &str, norm_prefix: &str) -> bool {
    let prefix = norm_prefix.trim_end_matches('\\');
    if prefix.is_empty() {
        return false;
    }
    norm_path == prefix
        || (norm_path.len() > prefix.len()
            && norm_path.starts_with(prefix)
            && norm_path.as_bytes()[prefix.len()] == b'\\')
}

fn extension_of(path_lower: &str) -> &str {
    let base = basename_of(path_lower);
    match base.rfind('.') {
        Some(pos) if pos + 1 < base.len() => &base[pos..],
        _ => "",
    }
}

/// fnmatch-compatible `*` / `?` matcher (Python `fnmatchcase` lets `*` cross
/// directory separators). Bracket classes are handled by the Python fallback
/// (`emit_all=true`), so only `*` and `?` are needed here.
fn glob_matches(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_t = 0usize;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            star_t = t;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

fn basename_of(path_lower: &str) -> &str {
    path_lower.rsplit('\\').next().unwrap_or(path_lower)
}

/// Filter/aggregation engine shared by the Windows watcher and unit tests.
pub struct EventProcessor {
    pub policy: WatchPolicy,
    pub roots: Vec<RootSpec>,
    skip_ext: HashSet<String>,
    ransom_ext: HashSet<String>,
    ignore_prefixes: Vec<String>,
    sensitive_prefixes: Vec<String>,
    sensitive_paths: HashSet<String>,
    rule_exact: Vec<String>,
    rule_globs: Vec<Vec<char>>,
    internal_name_prefixes: Vec<String>,
    ransom: Vec<RansomState>,
    pending: HashMap<String, PendingCandidate>,
    /// Ordered deadlines `(ready_ms, normalized_path)`.  Insert/remove/peek are
    /// O(log n) so high-churn writes no longer force an O(pending) rescan on
    /// every watcher loop just to find the earliest candidate.
    schedule: BTreeSet<(u64, String)>,
    pub counts: WatchCounts,
}

impl EventProcessor {
    pub fn new(policy: WatchPolicy, roots: Vec<RootSpec>) -> Self {
        let norm = |list: &[String]| -> Vec<String> {
            list.iter()
                .map(|item| normalize_path(item))
                .filter(|item| !item.is_empty())
                .collect()
        };
        let set = |list: &[String]| -> HashSet<String> {
            list.iter().map(|item| item.to_ascii_lowercase()).collect()
        };
        let skip_ext = set(&policy.skip_ext);
        let ransom_ext = set(&policy.ransom_ext);
        let ignore_prefixes = norm(&policy.ignore_prefixes);
        let sensitive_prefixes = norm(&policy.sensitive_prefixes);
        let sensitive_paths = norm(&policy.sensitive_paths).into_iter().collect();
        let mut rule_exact = Vec::new();
        let mut rule_globs = Vec::new();
        for raw in &policy.rule_patterns {
            let pat = normalize_path(raw.trim());
            if pat.is_empty() {
                continue;
            }
            if pat.contains('*') || pat.contains('?') {
                rule_globs.push(pat.chars().collect());
            } else {
                rule_exact.push(pat);
            }
        }
        let internal_name_prefixes: Vec<String> = policy
            .internal_name_prefixes
            .iter()
            .map(|item| item.to_ascii_lowercase())
            .collect();
        let ransom = (0..roots.len()).map(|_| RansomState::new()).collect();
        Self {
            policy,
            roots,
            skip_ext,
            ransom_ext,
            ignore_prefixes,
            sensitive_prefixes,
            sensitive_paths,
            rule_exact,
            rule_globs,
            internal_name_prefixes,
            ransom,
            pending: HashMap::new(),
            schedule: BTreeSet::new(),
            counts: WatchCounts::default(),
        }
    }

    fn is_sensitive(&self, norm: &str) -> bool {
        if self.sensitive_paths.contains(norm) {
            return true;
        }
        self.sensitive_prefixes.iter().any(|p| has_prefix(norm, p))
    }

    fn is_ignored_prefix(&self, norm: &str) -> bool {
        self.ignore_prefixes.iter().any(|p| has_prefix(norm, p))
    }

    fn is_internal_name(&self, norm: &str) -> bool {
        let base = basename_of(norm);
        if self.internal_name_prefixes.iter().any(|p| base.starts_with(p)) {
            return true;
        }
        norm.contains("\\dreamav-enzyme\\")
            || norm.contains("\\dreamav-installers\\")
            || norm.contains("\\dreamav-installer-")
    }

    fn matches_file_rule(&self, norm: &str) -> bool {
        if self.rule_exact.iter().any(|pat| has_prefix(norm, pat)) {
            return true;
        }
        if self.rule_globs.is_empty() {
            return false;
        }
        let chars: Vec<char> = norm.chars().collect();
        self.rule_globs.iter().any(|pat| glob_matches(pat, &chars))
    }

    /// Process one raw directory notification.  `action` is the original
    /// RDCW action name (added/removed/modified/renamed_old/renamed_new).
    pub fn handle_raw(&mut self, root_idx: usize, action: &str, path: String, now_ms: u64) -> Vec<WatchEvent> {
        if root_idx >= self.roots.len() {
            return Vec::new();
        }
        self.counts.raw_events += 1;
        let root = &self.roots[root_idx];
        let norm = normalize_path(&path);
        let removed = matches!(action, "removed" | "renamed_old");
        let normalized_action = match action {
            "renamed_new" => "renamed_new",
            "renamed_old" => "renamed_old",
            "removed" => "removed",
            "modified" => "modified",
            _ => "added",
        };

        // Sensitive roots (decoys, protected paths, startup dirs) always reach
        // Python first, preserving existing Guard semantics.
        if self.is_sensitive(&norm) {
            self.counts.sensitive_events += 1;
            self.counts.emitted_events += 1;
            return vec![WatchEvent::change(root, normalized_action, path, true)];
        }

        if self.is_ignored_prefix(&norm) {
            self.counts.ignored_prefix += 1;
            return Vec::new();
        }
        if self.is_internal_name(&norm) {
            self.counts.ignored_internal += 1;
            return Vec::new();
        }
        let ext = extension_of(&norm);
        if self.skip_ext.contains(ext) {
            self.counts.ignored_ext += 1;
            return Vec::new();
        }

        if self.policy.emit_all {
            self.counts.emitted_events += 1;
            return vec![WatchEvent::change(root, normalized_action, path, false)];
        }
        // Custom file rules are matched in Rust; only rule hits leave the
        // sidecar immediately instead of forwarding every raw notification.
        if self.matches_file_rule(&norm) {
            self.counts.rule_matched_events += 1;
            self.counts.emitted_events += 1;
            return vec![WatchEvent::change(root, normalized_action, path, false)];
        }

        let mut out = Vec::new();
        // Ransomware burst aggregation runs in Rust for document/data writes,
        // including deletions/renames, matching the original Guard counting.
        if self.ransom_ext.contains(ext) {
            if !self.policy.ransomware_enabled {
                self.counts.burst_suppressed_events += 1;
            } else {
                let state = &mut self.ransom[root_idx];
                if now_ms < state.cooldown_until_ms {
                    self.counts.burst_suppressed_events += 1;
                } else {
                    state.bucket.insert(norm.clone(), now_ms);
                    let cutoff = now_ms.saturating_sub(self.policy.ransomware_window_ms);
                    state.bucket.retain(|_, stamp| *stamp >= cutoff);
                    let count = state.bucket.len();
                    let threshold = self.policy.ransomware_threshold.max(1);
                    if count >= threshold {
                        state.bucket.clear();
                        state.cooldown_until_ms = now_ms.saturating_add(self.policy.ransomware_cooldown_ms);
                        self.counts.burst_alerts += 1;
                        self.counts.emitted_events += 1;
                        out.push(WatchEvent::burst(
                            root,
                            path.clone(),
                            count,
                            self.policy.ransomware_window_ms,
                            self.policy.ransomware_cooldown_ms,
                        ));
                    } else {
                        self.counts.burst_suppressed_events += 1;
                    }
                }
            }
        }

        // Every remaining non-ignored file type is a scan candidate: unknown
        // downloads, documents and archives keep the same coverage as before.
        if removed {
            if let Some(existing) = self.pending.remove(&norm) {
                self.schedule.remove(&(existing.ready_ms, norm));
            }
            self.counts.removed_suppressed += 1;
            return out;
        }
        if self.pending.contains_key(&norm) {
            let mut updated = (0u64, 0u64);
            if let Some(existing) = self.pending.get_mut(&norm) {
                let old_ready = existing.ready_ms;
                let new_ready = now_ms.saturating_add(self.policy.debounce_ms);
                existing.ready_ms = new_ready;
                existing.action.clear();
                existing.action.push_str(normalized_action);
                existing.root_idx = root_idx;
                existing.attempts = 0;
                updated = (old_ready, new_ready);
            }
            self.schedule.remove(&(updated.0, norm.clone()));
            self.schedule.insert((updated.1, norm));
            self.counts.candidates_merged += 1;
            return out;
        }
        if self.pending.len() >= MAX_PENDING_CANDIDATES {
            self.counts.candidates_dropped += 1;
            return out;
        }
        let ready_ms = now_ms.saturating_add(self.policy.debounce_ms);
        self.schedule.insert((ready_ms, norm.clone()));
        self.pending.insert(
            norm,
            PendingCandidate {
                root_idx,
                action: normalized_action.to_string(),
                path,
                ready_ms,
                attempts: 0,
            },
        );
        out
    }

    pub fn handle_overflow(&mut self, root_idx: usize) -> Option<WatchEvent> {
        if root_idx >= self.roots.len() {
            return None;
        }
        self.counts.overflow_events += 1;
        self.counts.emitted_events += 1;
        Some(WatchEvent::overflow(&self.roots[root_idx]))
    }

    /// Earliest debounce deadline in epoch milliseconds, if any candidates wait.
    /// O(1) after the BTreeSet schedule update, no O(pending) scan required.
    pub fn next_due_ms(&mut self) -> Option<u64> {
        self.schedule.iter().next().map(|(ready_ms, _)| *ready_ms)
    }

    /// Check stabilized candidates whose debounce window elapsed.  `stat_file`
    /// returns `(exists_regular, size, mtime_epoch_ms)` for a path.
    pub fn tick<F>(&mut self, now_ms: u64, mut stat_file: F) -> Vec<WatchEvent>
    where
        F: FnMut(&str) -> Option<(u64, u64)>,
    {
        let Some(earliest) = self.next_due_ms() else {
            return Vec::new();
        };
        if earliest > now_ms {
            return Vec::new();
        }
        // Split every deadline <= now_ms out of the ordered schedule in one
        // operation; iteration order is already `(ready_ms, normalized_path)`,
        // matching the previous explicit sort without cloning key strings.
        let due = match now_ms.checked_add(1) {
            Some(cutoff) => {
                let later = self.schedule.split_off(&(cutoff, String::new()));
                std::mem::replace(&mut self.schedule, later)
            }
            None => std::mem::take(&mut self.schedule),
        };
        let mut events = Vec::new();
        for (ready_ms, norm) in due {
            let Some(mut item) = self.pending.remove(&norm) else {
                continue;
            };
            // A candidate merged after collection would be a newer deadline; keep it.
            if item.ready_ms != ready_ms {
                self.schedule.insert((item.ready_ms, norm.clone()));
                self.pending.insert(norm, item);
                continue;
            }
            let Some((size, mtime_ms)) = stat_file(&item.path) else {
                self.counts.skipped_missing += 1;
                continue;
            };
            if size == 0 {
                self.counts.skipped_empty += 1;
                continue;
            }
            if self.policy.max_file_bytes > 0 && size > self.policy.max_file_bytes {
                self.counts.skipped_oversize += 1;
                continue;
            }
            if now_ms.saturating_sub(mtime_ms) < self.policy.stable_age_ms {
                item.attempts += 1;
                if item.attempts >= 8 {
                    self.counts.skipped_unstable += 1;
                } else {
                    item.ready_ms = now_ms.saturating_add(self.policy.debounce_ms);
                    self.schedule.insert((item.ready_ms, norm.clone()));
                    self.pending.insert(norm, item);
                }
                continue;
            }
            let Some(root) = self.roots.get(item.root_idx) else {
                continue;
            };
            self.counts.candidate_events += 1;
            self.counts.emitted_events += 1;
            let mut event = WatchEvent::change(root, &item.action, item.path, false);
            event.stabilized = Some(true);
            events.push(event);
        }
        events
    }

    pub fn status(&self) -> serde_json::Value {
        let handled = self.counts.raw_events.saturating_sub(self.counts.emitted_events);
        let share = if self.counts.raw_events > 0 {
            (self.counts.emitted_events as f64) / (self.counts.raw_events as f64)
        } else {
            0.0
        };
        serde_json::json!({
            "backend": "rust-rdcw",
            "version": REALTIME_WATCH_VERSION,
            "pid": std::process::id(),
            "roots": self.roots.iter().map(|r| serde_json::json!({
                "path": r.path,
                "recursive": r.recursive,
                "source": r.source,
            })).collect::<Vec<_>>(),
            "pending": self.pending.len(),
            "counts": self.counts,
            "suppressed_events": handled,
            "python_event_share": share,
            "rust_handled_share": if self.counts.raw_events > 0 {
                (handled as f64) / (self.counts.raw_events as f64)
            } else { 0.0 },
        })
    }
}

/// Convert `SystemTime` metadata mtime to epoch milliseconds for tick().
pub fn metadata_mtime_ms(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|dur| dur.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> WatchPolicy {
        let mut p = WatchPolicy::default();
        p.ransomware_threshold = 3;
        p.ransomware_window_ms = 10_000;
        p.ransomware_cooldown_ms = 60_000;
        p.debounce_ms = 200;
        p.stable_age_ms = 200;
        p
    }

    fn roots() -> Vec<RootSpec> {
        vec![RootSpec { path: r"C:\Users\u\Downloads".into(), recursive: true, source: 3 }]
    }

    #[test]
    fn routine_data_writes_are_aggregated_until_burst_threshold() {
        let mut proc = EventProcessor::new(policy(), roots());
        assert!(proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\a.docx".into(), 1000).is_empty());
        assert!(proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\b.docx".into(), 1100).is_empty());
        let events = proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\c.docx".into(), 1200);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "burst");
        assert_eq!(events[0].count, Some(3));
        assert_eq!(events[0].action, "burst");
        assert_eq!(events[0].path, r"C:\Users\u\Downloads\c.docx");
        let counts = proc.status();
        assert_eq!(counts["counts"]["burst_alerts"], 1);
        assert_eq!(counts["counts"]["burst_suppressed_events"], 2);
        // Cooldown suppresses a second burst immediately.
        for i in 0..4 {
            let path = format!(r"C:\Users\u\Downloads\d{i}.docx");
            assert!(proc.handle_raw(0, "modified", path, 2000 + i).is_empty());
        }
        assert_eq!(proc.counts.burst_alerts, 1);
        // Repeated writes to the same path count once.
        assert!(proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\a.pdf".into(), 70_000).is_empty());
        assert!(proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\a.pdf".into(), 70_100).is_empty());
        assert_eq!(proc.counts.burst_alerts, 1);
    }

    #[test]
    fn all_non_ignored_extensions_remain_scan_candidates() {
        let mut proc = EventProcessor::new(policy(), roots());
        // A single macro document still reaches Python for full scanning.
        let ev = proc.handle_raw(0, "added", r"C:\Users\u\Downloads\report.docx".into(), 1000);
        assert!(ev.is_empty()); // debounced, not burst threshold (3)
        let ev = proc.tick(1300, |_| Some((2048, 500)));
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].path, r"C:\Users\u\Downloads\report.docx");
        // Unknown/binary download extension also becomes a candidate.
        proc.handle_raw(0, "added", r"C:\Users\u\Downloads\payload.bin".into(), 2000);
        let ev = proc.tick(2300, |_| Some((4096, 1500)));
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].path, r"C:\Users\u\Downloads\payload.bin");
        // Routine temporary/log files never leave Rust.
        assert!(proc.handle_raw(0, "added", r"C:\Users\u\Downloads\x.log".into(), 3000).is_empty());
        assert_eq!(proc.pending.len(), 0);
    }

    #[test]
    fn executable_candidates_debounce_stabilize_and_emit() {
        let mut proc = EventProcessor::new(policy(), roots());
        let path = r"C:\Users\u\Downloads\setup.exe";
        assert!(proc.handle_raw(0, "added", path.into(), 1000).is_empty());
        assert!(proc.handle_raw(0, "modified", path.into(), 1050).is_empty());
        assert_eq!(proc.pending.len(), 1);
        assert_eq!(proc.counts.candidates_merged, 1);
        // Not due yet.
        assert!(proc.tick(1100, |_| Some((1024, 900))).is_empty());
        // Due but still being written (mtime too fresh) -> rescheduled.
        let events = proc.tick(1300, |_| Some((1024, 1250)));
        assert!(events.is_empty());
        assert_eq!(proc.pending.len(), 1);
        // Stable now -> emit candidate.
        let events = proc.tick(1600, |_| Some((1024, 1300)));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "modified");
        assert_eq!(events[0].path, path);
        assert_eq!(events[0].sensitive, Some(false));
        assert_eq!(events[0].stabilized, Some(true));
        assert_eq!(proc.counts.candidate_events, 1);
        assert!(proc.pending.is_empty());
    }

    #[test]
    fn oversize_and_missing_candidates_are_dropped_in_rust() {
        let mut proc = EventProcessor::new(policy(), roots());
        proc.handle_raw(0, "added", r"C:\Users\u\Downloads\big.exe".into(), 1000);
        proc.handle_raw(0, "added", r"C:\Users\u\Downloads\gone.exe".into(), 1000);
        let events = proc.tick(1300, |p| {
            if p.ends_with("big.exe") {
                Some((128 * 1024 * 1024, 500))
            } else {
                None
            }
        });
        assert!(events.is_empty());
        assert_eq!(proc.counts.skipped_oversize, 1);
        assert_eq!(proc.counts.skipped_missing, 1);
        assert!(proc.pending.is_empty());
    }

    #[test]
    fn empty_candidates_are_counted_separately_from_oversize() {
        let mut proc = EventProcessor::new(policy(), roots());
        proc.handle_raw(0, "added", r"C:\Users\u\Downloads\empty.exe".into(), 1000);
        let events = proc.tick(1300, |_| Some((0, 500)));
        assert!(events.is_empty());
        assert_eq!(proc.counts.skipped_empty, 1);
        assert_eq!(proc.counts.skipped_oversize, 0);
        assert!(proc.pending.is_empty());
        assert_eq!(proc.next_due_ms(), None);
    }

    #[test]
    fn normalize_path_matches_legacy_replace_lower_trim() {
        let legacy = |raw: &str| {
            let mut text = raw.replace('/', "\\");
            while text.len() > 3 && text.ends_with('\\') {
                text.pop();
            }
            text.to_ascii_lowercase()
        };
        for raw in [
            r"C:\Users\u\Downloads\a.exe",
            r"C:/Users/MixedCASE/Report.DOCX///",
            r"C:\\",
            r"C:\",
            r"\\Server\Share\Dir\",
            r"C:\Users\用户\文件.TXT",
            r"C:\A/B\C//",
        ] {
            assert_eq!(normalize_path(raw), legacy(raw), "mismatch for {raw}");
        }
        assert_eq!(normalize_path(r"C:\Users\u\Downloads\a.exe"), r"c:\users\u\downloads\a.exe");
    }

    #[test]
    fn sensitive_paths_and_ignore_prefixes_keep_python_semantics() {
        let mut p = policy();
        p.sensitive_prefixes = vec![r"C:\Users\u\Downloads\protected".into()];
        p.ignore_prefixes = vec![r"C:\Users\u\AppData\Local\Temp".into()];
        p.emit_all = false;
        let roots = vec![
            RootSpec { path: r"C:\Users\u\Downloads".into(), recursive: true, source: 1 },
            RootSpec { path: r"C:\Users\u\AppData\Local\Temp".into(), recursive: true, source: 2 },
        ];
        let mut proc = EventProcessor::new(p, roots);
        let ev = proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\protected\a.log".into(), 1000);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].sensitive, Some(true));
        let ignored = proc.handle_raw(1, "added", r"C:\Users\u\AppData\Local\Temp\x.exe".into(), 1000);
        assert!(ignored.is_empty());
        assert_eq!(proc.counts.ignored_prefix, 1);
        let internal = proc.handle_raw(0, "added", r"C:\Users\u\Downloads\~$doc.docx".into(), 1000);
        assert!(internal.is_empty());
        assert_eq!(proc.counts.ignored_internal, 1);
        let tmp = proc.handle_raw(0, "added", r"C:\Users\u\Downloads\x.part".into(), 1000);
        assert!(tmp.is_empty());
        assert_eq!(proc.counts.ignored_ext, 1);
    }

    #[test]
    fn emit_all_keeps_user_rule_matching_events_visible() {
        let mut p = policy();
        p.emit_all = true;
        let mut proc = EventProcessor::new(p, roots());
        let ev = proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\notes.txt".into(), 1000);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].action, "modified");
    }

    #[test]
    fn next_due_cache_tracks_remerges_and_removals() {
        let mut proc = EventProcessor::new(policy(), roots());
        proc.handle_raw(0, "added", r"C:\Users\u\Downloads\a.exe".into(), 1000);
        assert_eq!(proc.next_due_ms(), Some(1000 + proc.policy.debounce_ms));
        proc.handle_raw(0, "added", r"C:\Users\u\Downloads\b.exe".into(), 1050);
        let due = proc.next_due_ms();
        assert_eq!(due, Some(1000 + proc.policy.debounce_ms));
        // Removing the earliest candidate must invalidate the cached min so the
        // sidecar sleeps until the remaining candidate is actually due.
        proc.handle_raw(0, "removed", r"C:\Users\u\Downloads\a.exe".into(), 1060);
        assert_eq!(proc.next_due_ms(), Some(1050 + proc.policy.debounce_ms));
        // Empty pending set resets the cache.
        proc.handle_raw(0, "removed", r"C:\Users\u\Downloads\b.exe".into(), 1070);
        assert_eq!(proc.next_due_ms(), None);
    }

    #[test]
    fn schedule_tracks_heavy_remerge_churn_and_tie_order() {
        let mut proc = EventProcessor::new(policy(), roots());
        for i in 0..80 {
            let path = format!(r"C:\Users\u\Downloads\f{i:02}.exe");
            proc.handle_raw(0, "added", path, 1000 + i);
        }
        // Repeated writes to the earliest candidate push its deadline forward;
        // the ordered schedule must immediately point at the next earliest.
        for step in 0..500u64 {
            proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\f00.exe".into(), 1100 + step);
        }
        assert_eq!(proc.next_due_ms(), Some(1000 + 1 + proc.policy.debounce_ms));
        let events = proc.tick(1300, |_| Some((1024, 500)));
        assert_eq!(events.len(), 79);
        assert!(events.iter().all(|ev| !ev.path.ends_with("f00.exe")));
        assert_eq!(proc.next_due_ms(), Some(1599 + proc.policy.debounce_ms));
        // Remerge a candidate while it is still pending and verify exactly one
        // event is emitted at the new deadline, never a stale duplicate.
        proc.handle_raw(0, "modified", r"C:\Users\u\Downloads\f00.exe".into(), 1700);
        let events = proc.tick(1599 + proc.policy.debounce_ms, |_| Some((1024, 500)));
        assert!(events.is_empty(), "remerged candidate must wait for the new deadline");
        let events = proc.tick(1700 + proc.policy.debounce_ms, |_| Some((1024, 500)));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].path, r"C:\Users\u\Downloads\f00.exe");
        assert_eq!(proc.next_due_ms(), None);
        assert!(proc.pending.is_empty());
        assert!(proc.schedule.is_empty());
    }

    #[test]
    fn status_reports_high_rust_handled_share_for_routine_noise() {
        let mut proc = EventProcessor::new(policy(), roots());
        for i in 0..100 {
            let ext = if i % 2 == 0 { "tmp" } else { "log" };
            let _ = proc.handle_raw(0, "modified", format!(r"C:\Users\u\Downloads\f{i}.{ext}"), 1000 + i);
        }
        let status = proc.status();
        assert_eq!(status["counts"]["raw_events"], 100);
        assert_eq!(status["counts"]["emitted_events"], 0);
        assert_eq!(status["rust_handled_share"], 1.0);
    }

    #[test]
    fn rule_patterns_filter_raw_events_in_rust() {
        let mut p = policy();
        p.emit_all = false;
        p.rule_patterns = vec![
            r"C:\Users\u\Documents\Secret".into(),
            r"C:\Users\u\Downloads\*.exe".into(),
            r"C:\Users\u\Downloads\report-?.pdf".into(),
        ];
        let mut proc = EventProcessor::new(p, roots());
        // Exact path and directory prefix match immediately (including removed).
        assert_eq!(proc.handle_raw(0, "modified",
                                   r"C:\Users\u\Documents\Secret\a.txt".into(), 1000).len(), 1);
        assert_eq!(proc.handle_raw(0, "removed",
                                   r"C:\Users\u\Documents\Secret".into(), 1001).len(), 1);
        // '*' crosses directory separators, same as Python fnmatchcase.
        assert_eq!(proc.handle_raw(0, "added",
                                   r"C:\Users\u\Downloads\sub\tool.exe".into(), 1002).len(), 1);
        assert_eq!(proc.handle_raw(0, "added",
                                   r"C:\Users\u\Downloads\report-1.pdf".into(), 1003).len(), 1);
        // Misses stay in Rust (still candidate-debounced, not emitted raw).
        assert!(proc.handle_raw(0, "modified",
                                r"C:\Users\u\Downloads\notes.txt".into(), 1004).is_empty());
        assert!(proc.handle_raw(0, "added",
                                r"C:\Users\u\Downloads\report-10.pdf".into(), 1005).is_empty());
        assert_eq!(proc.counts.rule_matched_events, 4);
        assert_eq!(proc.counts.emitted_events, 4);
        // Sensitive paths still take precedence and are counted separately.
        p = proc.policy.clone();
        assert_eq!(p.rule_patterns.len(), 3);
        // Skipped extensions remain suppressed before rule matching.
        assert!(proc.handle_raw(0, "modified",
                                r"C:\Users\u\Downloads\debug.log".into(), 1006).is_empty());
    }
}