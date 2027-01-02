//! DreamAV native real-time file watcher sidecar.
//!
//! Protocol: newline-delimited JSON over stdin/stdout.
//!   parent -> child: {"cmd":"configure","roots":[...],"policy":{...}}
//!                    {"cmd":"status","id":N}
//!                    {"cmd":"stop","id":N}
//!   child -> parent: {"type":"configured",...}
//!                    {"type":"event","root":...,"source":N,"action":...,"path":...}
//!                    {"type":"burst",...} / {"type":"overflow",...}
//!                    {"type":"status","id":N,"status":{...}}
//!                    {"type":"error","root":...,"message":...}
//!
//! One process handles up to 60 roots with overlapped ReadDirectoryChangesW.
//! Routine filtering, ransomware burst aggregation and executable debouncing
//! all happen in Rust; Python only sees security-relevant events.

#[cfg(not(windows))]
fn main() {
    eprintln!("dreamav-realtime is only supported on Windows");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    imp::run();
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io::{self, BufRead, BufReader, Write};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use dreamav_core::realtime_watch::{
        EventProcessor, REALTIME_WATCH_VERSION, RootSpec, WatchEvent, WatchPolicy, metadata_mtime_ms,
    };
    use serde_json::{Value, json};

    type Handle = *mut c_void;
    type Dword = u32;
    type Bool = i32;

    const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
    const FILE_LIST_DIRECTORY: Dword = 0x0001;
    const FILE_SHARE_READ_WRITE_DELETE: Dword = 0x0007;
    const OPEN_EXISTING: Dword = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: Dword = 0x0200_0000;
    const FILE_FLAG_OVERLAPPED: Dword = 0x4000_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: Dword = 0x0020_0000;
    const FILE_NOTIFY_CHANGE_ALL: Dword = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0040;
    const ERROR_IO_PENDING: Dword = 997;
    const ERROR_OPERATION_ABORTED: Dword = 995;
    const WAIT_OBJECT_0: Dword = 0;
    const WAIT_FAILED: Dword = 0xFFFF_FFFF;
    const MAX_ROOTS: usize = 60;
    const BUFFER_BYTES: usize = 64 * 1024;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: Dword,
        offset_high: Dword,
        event: Handle,
    }

    impl Overlapped {
        fn zeroed() -> Self {
            Self { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event: ptr::null_mut() }
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: Dword,
            share_mode: Dword,
            security_attributes: *mut c_void,
            creation_disposition: Dword,
            flags_and_attributes: Dword,
            template_file: Handle,
        ) -> Handle;
        fn ReadDirectoryChangesW(
            directory: Handle,
            buffer: *mut c_void,
            buffer_length: Dword,
            watch_subtree: Bool,
            notify_filter: Dword,
            bytes_returned: *mut Dword,
            overlapped: *mut Overlapped,
            completion_routine: *mut c_void,
        ) -> Bool;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            bytes_transferred: *mut Dword,
            wait: Bool,
        ) -> Bool;
        fn CancelIoEx(file: Handle, overlapped: *mut Overlapped) -> Bool;
        fn CloseHandle(object: Handle) -> Bool;
        fn CreateEventW(
            security_attributes: *mut c_void,
            manual_reset: Bool,
            initial_state: Bool,
            name: *const u16,
        ) -> Handle;
        fn ResetEvent(event: Handle) -> Bool;
        fn SetEvent(event: Handle) -> Bool;
        fn WaitForMultipleObjects(
            count: Dword,
            handles: *const Handle,
            wait_all: Bool,
            milliseconds: Dword,
        ) -> Dword;
        fn GetLastError() -> Dword;
    }

    fn wide_null(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur| dur.as_millis() as u64)
            .unwrap_or(0)
    }

    struct RootRuntime {
        spec: RootSpec,
        handle: Handle,
        event: Handle,
        overlapped: Box<Overlapped>,
        buffer: Vec<u8>,
        pending: bool,
        error: String,
    }

    impl Drop for RootRuntime {
        fn drop(&mut self) {
            unsafe {
                if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                    CancelIoEx(self.handle, &mut *self.overlapped);
                    CloseHandle(self.handle);
                }
                if !self.event.is_null() {
                    CloseHandle(self.event);
                }
            }
        }
    }

    fn emit(out: &mut io::BufWriter<io::StdoutLock<'static>>, value: &Value) {
        // Callers flush once per response/event batch, not once per line.
        if let Ok(line) = serde_json::to_string(value) {
            let _ = out.write_all(line.as_bytes());
            let _ = out.write_all(b"\n");
        }
    }

    /// Serialize one event batch straight to compact JSON bytes.  Bypasses the
    /// intermediate `serde_json::Value` tree that previously allocated a map and
    /// strings for every emitted event before writing the line.
    fn encode_events(events: &[WatchEvent]) -> Vec<u8> {
        if events.is_empty() {
            return Vec::new();
        }
        let mut buf = Vec::with_capacity(events.len() * 160 + 32);
        if events.len() == 1 {
            if serde_json::to_writer(&mut buf, &events[0]).is_ok() {
                buf.push(b'\n');
            }
            return buf;
        }
        buf.extend_from_slice(br#"{"type":"events","items":["#);
        for (idx, event) in events.iter().enumerate() {
            if idx > 0 {
                buf.push(b',');
            }
            if serde_json::to_writer(&mut buf, event).is_err() {
                return Vec::new();
            }
        }
        buf.extend_from_slice(b"]}\n");
        buf
    }

    fn emit_events(out: &mut io::BufWriter<io::StdoutLock<'static>>, events: &[WatchEvent]) {
        if events.is_empty() {
            return;
        }
        let buf = encode_events(events);
        if !buf.is_empty() {
            let _ = out.write_all(&buf);
        }
    }

    fn open_root(spec: &RootSpec) -> Result<RootRuntime, String> {
        let wide = wide_null(&spec.path);
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ_WRITE_DELETE,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(format!("CreateFileW 失败（错误码 {}）", unsafe { GetLastError() }));
        }
        let event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        if event.is_null() {
            unsafe { CloseHandle(handle) };
            return Err(format!("CreateEventW 失败（错误码 {}）", unsafe { GetLastError() }));
        }
        let mut root = RootRuntime {
            spec: spec.clone(),
            handle,
            event,
            overlapped: Box::new(Overlapped { event, ..Overlapped::zeroed() }),
            buffer: vec![0u8; BUFFER_BYTES],
            pending: false,
            error: String::new(),
        };
        if let Err(message) = issue_read(&mut root) {
            root.error = message.clone();
            return Err(message);
        }
        Ok(root)
    }

    fn issue_read(root: &mut RootRuntime) -> Result<(), String> {
        if root.handle.is_null() || root.handle == INVALID_HANDLE_VALUE {
            return Err("目录句柄无效".to_string());
        }
        unsafe {
            ResetEvent(root.event);
            *root.overlapped = Overlapped { event: root.event, ..Overlapped::zeroed() };
            let ok = ReadDirectoryChangesW(
                root.handle,
                root.buffer.as_mut_ptr() as *mut c_void,
                root.buffer.len() as Dword,
                i32::from(root.spec.recursive),
                FILE_NOTIFY_CHANGE_ALL,
                ptr::null_mut(),
                &mut *root.overlapped,
                ptr::null_mut(),
            );
            if ok == 0 {
                let err = GetLastError();
                if err == ERROR_IO_PENDING {
                    root.pending = true;
                    return Ok(());
                }
                return Err(format!("ReadDirectoryChangesW 失败（错误码 {err}）"));
            }
            root.pending = true;
            Ok(())
        }
    }

    fn configure(
        value: &Value,
        roots: &mut Vec<RootRuntime>,
        processor: &mut EventProcessor,
    ) -> (Vec<Value>, Vec<Value>) {
        roots.clear();
        let parsed_roots: Vec<RootSpec> = value
            .get("roots")
            .cloned()
            .and_then(|v| serde_json::from_value::<Vec<RootSpec>>(v).ok())
            .unwrap_or_default();
        let policy: WatchPolicy = value
            .get("policy")
            .cloned()
            .and_then(|v| serde_json::from_value::<WatchPolicy>(v).ok())
            .unwrap_or_default();
        if parsed_roots.len() > MAX_ROOTS {
            *processor = EventProcessor::new(policy, Vec::new());
            return (
                Vec::new(),
                vec![json!({"path": "", "source": 0, "message": format!("监听根数量超过上限 {MAX_ROOTS}")})],
            );
        }
        *processor = EventProcessor::new(policy, parsed_roots.clone());
        let mut ready = Vec::new();
        let mut errors = Vec::new();
        for spec in &parsed_roots {
            match open_root(spec) {
                Ok(runtime) => {
                    ready.push(json!({
                        "path": spec.path,
                        "recursive": spec.recursive,
                        "source": spec.source,
                    }));
                    roots.push(runtime);
                }
                Err(message) => {
                    errors.push(json!({
                        "path": spec.path,
                        "source": spec.source,
                        "message": message,
                    }));
                    // Keep root index alignment: insert a placeholder that is skipped by wait loop.
                    roots.push(RootRuntime {
                        spec: spec.clone(),
                        handle: ptr::null_mut(),
                        event: ptr::null_mut(),
                        overlapped: Box::new(Overlapped::zeroed()),
                        buffer: Vec::new(),
                        pending: false,
                        error: message,
                    });
                }
            }
        }
        (ready, errors)
    }

    fn action_name(raw: Dword) -> &'static str {
        match raw {
            1 => "added",
            2 => "removed",
            3 => "modified",
            4 => "renamed_old",
            5 => "renamed_new",
            _ => "modified",
        }
    }

    fn parse_notifications(buffer: &[u8], root: &str) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        let root_base = root.trim_end_matches('\\');
        while offset + 12 <= buffer.len() {
            let next = u32::from_le_bytes([
                buffer[offset],
                buffer[offset + 1],
                buffer[offset + 2],
                buffer[offset + 3],
            ]) as usize;
            let action = u32::from_le_bytes([
                buffer[offset + 4],
                buffer[offset + 5],
                buffer[offset + 6],
                buffer[offset + 7],
            ]);
            let name_len = u32::from_le_bytes([
                buffer[offset + 8],
                buffer[offset + 9],
                buffer[offset + 10],
                buffer[offset + 11],
            ]) as usize;
            let name_start = offset + 12;
            // Clamp the file name to this record, not just to the whole buffer.
            let record_end = if next == 0 {
                buffer.len()
            } else {
                offset.saturating_add(next).min(buffer.len())
            };
            let name_end = name_start.saturating_add(name_len).min(record_end);
            if name_len >= 2 && name_len % 2 == 0 && name_end > name_start {
                let units = buffer[name_start..name_end]
                    .chunks_exact(2)
                    .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                    .take_while(|&unit| unit != 0);
                // Decode directly into the UTF-16 lossy string without an
                // intermediate Vec<u16> allocation per notification.
                let relative: String = std::char::decode_utf16(units)
                    .map(|item| item.unwrap_or('\u{FFFD}'))
                    .collect();
                // NTFS normally emits backslashes; only allocate a replacement
                // string when a forward slash is actually present.
                let relative = if relative.contains('/') {
                    relative.replace('/', "\\")
                } else {
                    relative
                };
                let full = if relative.is_empty() {
                    root.to_string()
                } else {
                    let mut full = String::with_capacity(root_base.len() + 1 + relative.len());
                    full.push_str(root_base);
                    full.push('\\');
                    full.push_str(&relative);
                    full
                };
                out.push((action_name(action), full));
            }
            if next == 0 || next < 12 {
                break;
            }
            let Some(next_offset) = offset.checked_add(next) else {
                break;
            };
            if next_offset <= offset || next_offset >= buffer.len() {
                break;
            }
            offset = next_offset;
        }
        out
    }

    fn stat_candidate(path: &str) -> Option<(u64, u64)> {
        // One metadata lookup; reject directories and reparse points without a
        // second GetFileAttributesW round-trip on every candidate check.
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if !metadata.file_type().is_file() {
            return None;
        }
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: Dword = 0x10;
        const FILE_ATTRIBUTE_REPARSE_POINT: Dword = 0x400;
        if metadata.file_attributes() & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
        Some((metadata.len(), metadata_mtime_ms(&metadata)))
    }

    fn handle_root_event(
        root_idx: usize,
        root: &mut RootRuntime,
        processor: &mut EventProcessor,
        out: &mut io::BufWriter<io::StdoutLock<'static>>,
    ) {
        let mut bytes: Dword = 0;
        let ok = unsafe { GetOverlappedResult(root.handle, &mut *root.overlapped, &mut bytes, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            root.pending = false;
            if err != ERROR_OPERATION_ABORTED {
                let message = format!("GetOverlappedResult 失败（错误码 {err}）");
                root.error = message.clone();
                emit(out, &json!({
                    "type": "error",
                    "root": root.spec.path,
                    "source": root.spec.source,
                    "message": message,
                }));
                let _ = out.flush();
                let _ = issue_read(root);
            }
            return;
        }
        root.pending = false;
        let used = (bytes as usize).min(root.buffer.len());
        let mut emitted: Vec<WatchEvent> = Vec::new();
        if used == 0 {
            if let Some(ev) = processor.handle_overflow(root_idx) {
                emitted.push(ev);
            }
        } else {
            let notifications = parse_notifications(&root.buffer[..used], &root.spec.path);
            let now = now_ms();
            for (action, path) in notifications {
                emitted.extend(processor.handle_raw(root_idx, action, path, now));
            }
        }
        // One line per notification batch instead of one JSON write/parse per
        // event; Python dispatches each item with identical callback semantics.
        emit_events(out, &emitted);
        if let Err(message) = issue_read(root) {
            root.error = message.clone();
            emit(out, &json!({
                "type": "error",
                "root": root.spec.path,
                "source": root.spec.source,
                "message": message,
            }));
        }
        let _ = out.flush();
    }

    fn drain_commands(
        rx: &mpsc::Receiver<Value>,
        out: &mut io::BufWriter<io::StdoutLock<'static>>,
        processor: &mut EventProcessor,
        roots: &mut Vec<RootRuntime>,
        stop: &mut bool,
    ) {
        while let Ok(cmd) = rx.try_recv() {
            let name = cmd.get("cmd").and_then(Value::as_str).unwrap_or("");
            let id = cmd.get("id").cloned().unwrap_or(Value::Null);
            match name {
                "configure" => {
                    let (ready, errors) = configure(&cmd, roots, processor);
                    emit(out, &json!({
                        "type": "configured",
                        "ok": true,
                        "id": id,
                        "roots": ready,
                        "errors": errors,
                    }));
                }
                "status" => {
                    emit(out, &json!({
                        "type": "status",
                        "id": id,
                        "status": processor.status(),
                    }));
                }
                "stop" => {
                    emit(out, &json!({"type": "stopped", "id": id, "ok": true}));
                    *stop = true;
                }
                _ => {
                    emit(out, &json!({"type": "error", "id": id, "message": format!("未知命令: {name}")}));
                }
            }
        }
        let _ = out.flush();
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().collect();
        if args.iter().any(|a| a == "--version") {
            println!("dreamav-realtime {REALTIME_WATCH_VERSION}");
            return;
        }
        if args.iter().any(|a| a == "--info") {
            println!(
                "{}",
                json!({
                    "backend": "rust-rdcw",
                    "version": REALTIME_WATCH_VERSION,
                    "pid": std::process::id(),
                    "max_roots": MAX_ROOTS,
                    "event_batching": true,
                })
            );
            return;
        }

        let stdout = io::stdout();
        let mut out = io::BufWriter::new(stdout.lock());
        let stop_event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        let cmd_event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        if stop_event.is_null() || cmd_event.is_null() {
            eprintln!("dreamav-realtime: 创建控制事件失败");
            std::process::exit(1);
        }

        let (tx, rx) = mpsc::channel::<Value>();
        let stdin_closed = Arc::new(AtomicBool::new(false));
        let closed_flag = stdin_closed.clone();
        let cmd_handle = cmd_event as usize;
        let stop_handle = stop_event as usize;
        thread::Builder::new()
            .name("realtime-stdin".to_string())
            .spawn(move || {
                let stdin = io::stdin();
                let reader = BufReader::new(stdin.lock());
                for line in reader.lines() {
                    let Ok(line) = line else { break; };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(value) => {
                            let _ = tx.send(value);
                        }
                        Err(err) => {
                            let _ = tx.send(json!({"cmd": "__invalid__", "message": err.to_string()}));
                        }
                    }
                    unsafe { SetEvent(cmd_handle as Handle) };
                }
                closed_flag.store(true, Ordering::SeqCst);
                unsafe {
                    SetEvent(cmd_handle as Handle);
                    SetEvent(stop_handle as Handle);
                }
            })
            .expect("spawn stdin reader");

        emit(
            &mut out,
            &json!({
                "type": "hello",
                "backend": "rust-rdcw",
                "version": REALTIME_WATCH_VERSION,
                "pid": std::process::id(),
                "event_batching": true,
            }),
        );
        let _ = out.flush();

        let mut processor = EventProcessor::new(WatchPolicy::default(), Vec::new());
        let mut roots: Vec<RootRuntime> = Vec::new();
        let mut stop = false;
        let mut handles: Vec<Handle> = Vec::with_capacity(2 + MAX_ROOTS);
        let mut wait_to_root: Vec<usize> = Vec::with_capacity(MAX_ROOTS);
        while !stop && !stdin_closed.load(Ordering::SeqCst) {
            // Drain control commands first (rate limited by cmd_event).
            drain_commands(&rx, &mut out, &mut processor, &mut roots, &mut stop);
            if stop {
                break;
            }
            let now = now_ms();
            let mut timeout = 250u32;
            if let Some(due) = processor.next_due_ms() {
                let wait = due.saturating_sub(now).min(250) as u32;
                timeout = wait;
            }
            // Build wait handle list: stop, cmd, then opened roots.
            handles.clear();
            wait_to_root.clear();
            handles.push(stop_event);
            handles.push(cmd_event);
            for (idx, root) in roots.iter().enumerate() {
                if !root.handle.is_null() && root.pending && !root.event.is_null() {
                    handles.push(root.event);
                    wait_to_root.push(idx);
                }
            }
            let rc = unsafe {
                WaitForMultipleObjects(handles.len() as Dword, handles.as_ptr(), 0, timeout)
            };
            if rc == WAIT_OBJECT_0 {
                break;
            } else if rc == WAIT_OBJECT_0 + 1 {
                unsafe { ResetEvent(cmd_event) };
                drain_commands(&rx, &mut out, &mut processor, &mut roots, &mut stop);
            } else if rc >= WAIT_OBJECT_0 + 2 && rc < WAIT_OBJECT_0 + handles.len() as Dword {
                let pos = (rc - WAIT_OBJECT_0 - 2) as usize;
                if let Some(&root_idx) = wait_to_root.get(pos) {
                    if let Some(root) = roots.get_mut(root_idx) {
                        handle_root_event(root_idx, root, &mut processor, &mut out);
                    }
                }
            } else if rc == WAIT_FAILED {
                let err = unsafe { GetLastError() };
                emit(
                    &mut out,
                    &json!({"type": "error", "root": "", "source": 0, "message": format!("WaitForMultipleObjects 失败（错误码 {err}）")}),
                );
                thread::sleep(std::time::Duration::from_millis(100));
            }
            // Tick stabilized executable candidates and emit those now ready.
            let events = processor.tick(now_ms(), stat_candidate);
            emit_events(&mut out, &events);
            let _ = out.flush();
            // Commands may have arrived while waiting.
            drain_commands(&rx, &mut out, &mut processor, &mut roots, &mut stop);
        }
        // Explicitly cancel pending IO before dropping runtime handles.
        drop(roots);
        unsafe {
            CloseHandle(cmd_event);
            CloseHandle(stop_event);
        }
        emit(&mut out, &json!({"type": "bye", "ok": true}));
        let _ = out.flush();
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_notifications_clamps_name_to_its_own_record() {
            let name = "a.txt";
            let units: Vec<u16> = name.encode_utf16().collect();
            let name_bytes = units.len() * 2;
            let record_len = 12 + name_bytes + 2; // one trailing u16 padding
            let mut buffer = vec![0u8; record_len + 16];
            buffer[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
            buffer[4..8].copy_from_slice(&3u32.to_le_bytes()); // modified
            // Deliberately oversized name length must be clamped to record end.
            buffer[8..12].copy_from_slice(&((name_bytes + 10) as u32).to_le_bytes());
            for (idx, unit) in units.iter().enumerate() {
                buffer[12 + idx * 2..14 + idx * 2].copy_from_slice(&unit.to_le_bytes());
            }
            // Bytes after the record look like another notification and must not leak into the name.
            buffer[record_len..record_len + 4].copy_from_slice(&0u32.to_le_bytes());
            let parsed = parse_notifications(&buffer, r"C:\watched");
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].0, "modified");
            assert_eq!(parsed[0].1, r"C:\watched\a.txt");
        }

        #[test]
        fn parse_notifications_normalizes_forward_slashes_and_action() {
            let name = "sub/a.txt";
            let units: Vec<u16> = name.encode_utf16().collect();
            let name_bytes = units.len() * 2;
            let record_len = 12 + name_bytes;
            let mut buffer = vec![0u8; record_len];
            buffer[0..4].copy_from_slice(&0u32.to_le_bytes());
            buffer[4..8].copy_from_slice(&1u32.to_le_bytes()); // added
            buffer[8..12].copy_from_slice(&(name_bytes as u32).to_le_bytes());
            for (idx, unit) in units.iter().enumerate() {
                buffer[12 + idx * 2..14 + idx * 2].copy_from_slice(&unit.to_le_bytes());
            }
            let parsed = parse_notifications(&buffer, r"C:\watched\");
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].0, "added");
            assert_eq!(parsed[0].1, r"C:\watched\sub\a.txt");
        }

        #[test]
        fn event_batch_keeps_single_event_shape_and_change_kind() {
            let change = WatchEvent {
                kind: "event".to_string(),
                change_kind: Some("change"),
                root: r"C:\watched".to_string(),
                source: 7,
                action: "added".to_string(),
                path: r"C:\watched\a.exe".to_string(),
                sensitive: Some(true),
                count: None,
                window_ms: None,
                cooldown_ms: None,
                reason: None,
                stabilized: None,
            };
            let single_bytes = encode_events(std::slice::from_ref(&change));
            let single: Value = serde_json::from_slice(&single_bytes).expect("single event json");
            assert_eq!(single["type"], "event");
            assert_eq!(single["kind"], "change");
            assert!(single.get("count").is_none());
            let batch_bytes = encode_events(&[change.clone(), change]);
            let batch: Value = serde_json::from_slice(&batch_bytes).expect("batch event json");
            assert_eq!(batch["type"], "events");
            let items = batch["items"].as_array().expect("items array");
            assert_eq!(items.len(), 2);
            assert_eq!(items[0]["kind"], "change");
            assert_eq!(items[1]["type"], "event");
            assert!(encode_events(&[]).is_empty());
            // burst events must not grow a synthetic change kind field.
            let burst = WatchEvent {
                kind: "burst".to_string(),
                change_kind: None,
                root: r"C:\watched".to_string(),
                source: 7,
                action: "burst".to_string(),
                path: r"C:\watched\a.docx".to_string(),
                sensitive: None,
                count: Some(30),
                window_ms: Some(10_000),
                cooldown_ms: Some(60_000),
                reason: Some("ransomware_write_burst".to_string()),
                stabilized: None,
            };
            let burst_json: Value =
                serde_json::from_slice(&encode_events(std::slice::from_ref(&burst))).unwrap();
            assert_eq!(burst_json["type"], "burst");
            assert!(burst_json.get("kind").is_none());
        }
    }
}