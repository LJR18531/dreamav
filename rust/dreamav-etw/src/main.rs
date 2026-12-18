//! DreamAV real-time ETW sidecar (Phase 1).
//!
//! Output: one JSON object per line on stdout, matching the fields produced by
//! `dreamav/etw.py::_parse_events`:
//! provider, event_id, time, process_id, fields.
//!
//! `Microsoft-Windows-Kernel-Process` works without PPL. `--provider etw-ti`
//! additionally requires --self-ppl: the sidecar sends the experimental
//! self-only PPL IOCTL to DreamAVKernel 0.13.10 before starting the protected
//! provider, and clears it on exit. This is a PPL-like EPROCESS patch, not a
//! Microsoft PPL/ELAM grant.

use std::collections::BTreeMap;
use std::env;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use serde::Serialize;
use time::OffsetDateTime;

const KERNEL_PROCESS_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const KERNEL_PROCESS_NAME: &str = "Microsoft-Windows-Kernel-Process";
const ETWTI_GUID: &str = "f4e1897c-bb5d-5668-f1d8-040f4d8dd344";
const ETWTI_NAME: &str = "Microsoft-Windows-Threat-Intelligence";
const IOCTL_SET_SELF_PROTECTION: u32 = 0x22A060;
const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

type HANDLE = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: HANDLE,
    ) -> HANDLE;
    fn DeviceIoControl(
        device: HANDLE,
        control_code: u32,
        in_buffer: *mut c_void,
        in_buffer_size: u32,
        out_buffer: *mut c_void,
        out_buffer_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(object: HANDLE) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> HANDLE;
    fn Process32FirstW(snapshot: HANDLE, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: HANDLE, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> HANDLE;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationProcess(
        process: HANDLE,
        class: u32,
        info: *mut c_void,
        length: u32,
    ) -> i32;
}

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_ENABLE_READWRITE_VM_LOGGING: u32 = 87;
const PROCESS_READWRITEVM_LOGGING_ENABLE_READVM: u32 = 0x1;
const PROCESS_READWRITEVM_LOGGING_ENABLE_WRITEVM: u32 = 0x2;

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
struct SelfProtectionInput {
    enable: u32,
    flags: u32,
    reserved: u32,
    reserved2: u32,
}

#[repr(C)]
struct SelfProtectionOutput {
    process_id: u32,
    protection: u32,
    signature_level: u32,
    section_signature_level: u32,
    applied: u32,
    ntstatus: u32,
    reserved: u32,
    reserved2: u32,
}

struct SelfPplGuard {
    device: HANDLE,
}

impl SelfPplGuard {
    fn enable() -> Result<Self, String> {
        let path: Vec<u16> = "\\\\.\\DreamAVKernel\0".encode_utf16().collect();
        let device = unsafe {
            CreateFileW(
                path.as_ptr(),
                0xC0000000,
                0,
                std::ptr::null_mut(),
                3,
                0,
                std::ptr::null_mut(),
            )
        };
        if device == INVALID_HANDLE_VALUE {
            return Err("cannot open \\\\.\\DreamAVKernel (is the driver loaded?)".to_string());
        }
        let mut input = SelfProtectionInput {
            enable: 1,
            flags: 1,
            reserved: 0,
            reserved2: 0,
        };
        let mut output: SelfProtectionOutput = unsafe { std::mem::zeroed() };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                device,
                IOCTL_SET_SELF_PROTECTION,
                &mut input as *mut _ as *mut c_void,
                std::mem::size_of::<SelfProtectionInput>() as u32,
                &mut output as *mut _ as *mut c_void,
                std::mem::size_of::<SelfProtectionOutput>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || output.ntstatus != 0 || output.applied == 0 {
            unsafe { CloseHandle(device) };
            return Err(format!(
                "self-PPL enable failed: win32={} ntstatus=0x{:08X} applied={}",
                io::Error::last_os_error(),
                output.ntstatus,
                output.applied
            ));
        }
        eprintln!(
            "dreamav-etw: self-PPL enabled protection=0x{:02X} signature={} section={}",
            output.protection, output.signature_level, output.section_signature_level
        );
        Ok(Self { device })
    }
}

impl Drop for SelfPplGuard {
    fn drop(&mut self) {
        if self.device == INVALID_HANDLE_VALUE {
            return;
        }
        let mut input = SelfProtectionInput {
            enable: 0,
            flags: 0,
            reserved: 0,
            reserved2: 0,
        };
        let mut output: SelfProtectionOutput = unsafe { std::mem::zeroed() };
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                self.device,
                IOCTL_SET_SELF_PROTECTION,
                &mut input as *mut _ as *mut c_void,
                std::mem::size_of::<SelfProtectionInput>() as u32,
                &mut output as *mut _ as *mut c_void,
                std::mem::size_of::<SelfProtectionOutput>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            CloseHandle(self.device);
        }
    }
}

#[derive(Default)]
struct VmLoggingStats {
    enabled: AtomicUsize,
    failed: AtomicUsize,
    passes: AtomicUsize,
}

fn enable_vm_logging_for(pid: u32) -> i32 {
    if pid <= 4 {
        return -1;
    }
    let handle = unsafe {
        OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return -1;
    }
    let mut flags: u32 =
        PROCESS_READWRITEVM_LOGGING_ENABLE_READVM | PROCESS_READWRITEVM_LOGGING_ENABLE_WRITEVM;
    let status = unsafe {
        NtSetInformationProcess(
            handle,
            PROCESS_ENABLE_READWRITE_VM_LOGGING,
            &mut flags as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
        )
    };
    unsafe { CloseHandle(handle) };
    status
}

/// Enable per-process read/write VM logging for every accessible process.
///
/// ETW-TI only emits READVM/WRITEVM events for processes whose
/// `ProcessEnableReadWriteVmLogging` flag is set; on Windows 11 that class
/// requires a PPL-Antimalware caller, which this self-PPL sidecar is. The flag
/// is per-process and does not persist across process exit, so it is refreshed.
fn vm_logging_loop(stop: Arc<AtomicBool>, stats: Arc<VmLoggingStats>) {
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            continue;
        }
        let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
        let mut enabled = 0usize;
        let mut failed = 0usize;
        while more {
            let pid = entry.th32_process_id;
            if pid > 4 && pid != std::process::id() {
                if enable_vm_logging_for(pid) == 0 {
                    enabled += 1;
                } else {
                    failed += 1;
                }
            }
            more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
        }
        unsafe { CloseHandle(snapshot) };
        stats.enabled.fetch_add(enabled, Ordering::Relaxed);
        stats.failed.fetch_add(failed, Ordering::Relaxed);
        stats.passes.fetch_add(1, Ordering::Relaxed);
        for _ in 0..10 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

#[derive(Debug)]
struct Config {
    provider: String,
    duration: u64,
    max_events: usize,
    keywords: Option<u64>,
    session: String,
    until_stdin: bool,
    self_ppl: bool,
    enable_vm_logging: bool,
}

#[derive(Serialize)]
struct Event {
    provider: String,
    event_id: String,
    time: String,
    process_id: String,
    fields: BTreeMap<String, String>,
}

fn usage() -> &'static str {
    "dreamav-etw [--provider kernel-process|etw-ti] [--duration SECONDS] [--max-events N]\n\
     [--keywords HEX] [--session-name NAME] [--until-stdin] [--self-ppl]\n\
     [--enable-vm-logging] [--out -]\n\
     \n\
     Writes NDJSON events from the selected provider to stdout.\n\
     Exit codes: 0 normal, 1 internal error, 2 permission/unavailable.\n\
     ETW-TI requires --self-ppl and a loaded DreamAVKernel 0.13.10; the sidecar\n\
     applies the experimental self-only PPL-like EPROCESS patch, then clears it\n\
     on exit. --enable-vm-logging also sets ProcessEnableReadWriteVmLogging on\n\
     accessible processes so READVM/WRITEVM events are emitted. This is not a\n\
     Microsoft PPL/ELAM grant.\n\
     --until-stdin keeps running until stdin closes (used by the Guard live source)."
}

fn parse_args() -> Result<Option<Config>, (String, i32)> {
    let mut provider = String::from("kernel-process");
    let mut duration: u64 = 30;
    let mut max_events: usize = 0;
    let mut keywords: Option<u64> = None;
    let mut session = format!("DreamAV-ETW-{}", std::process::id());
    let mut until_stdin = false;
    let mut self_ppl = false;
    let mut enable_vm_logging = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(None);
            }
            "--provider" => {
                provider = args
                    .next()
                    .ok_or_else(|| ("--provider requires a value".to_string(), 1))?;
            }
            "--duration" => {
                let value = args
                    .next()
                    .ok_or_else(|| ("--duration requires seconds".to_string(), 1))?;
                duration = value
                    .parse::<u64>()
                    .map_err(|_| (format!("invalid --duration: {value}"), 1))?;
            }
            "--max-events" => {
                let value = args
                    .next()
                    .ok_or_else(|| ("--max-events requires a count".to_string(), 1))?;
                max_events = value
                    .parse::<usize>()
                    .map_err(|_| (format!("invalid --max-events: {value}"), 1))?;
            }
            "--keywords" => {
                let value = args
                    .next()
                    .ok_or_else(|| ("--keywords requires a hexadecimal mask".to_string(), 1))?;
                let text = value.trim_start_matches("0x").trim_start_matches("0X");
                let parsed = u64::from_str_radix(text, 16)
                    .map_err(|_| (format!("invalid --keywords: {value}"), 1))?;
                keywords = Some(parsed);
            }
            "--out" => {
                let value = args
                    .next()
                    .ok_or_else(|| ("--out requires '-'".to_string(), 1))?;
                if value != "-" {
                    return Err(("only --out - (stdout) is supported".to_string(), 1));
                }
            }
            "--session-name" => {
                let value = args
                    .next()
                    .ok_or_else(|| ("--session-name requires a name".to_string(), 1))?;
                if value.is_empty() || value.len() > 100 {
                    return Err(("--session-name must be 1..=100 chars".to_string(), 1));
                }
                session = value;
            }
            "--until-stdin" => {
                until_stdin = true;
            }
            "--self-ppl" => {
                self_ppl = true;
            }
            "--enable-vm-logging" => {
                enable_vm_logging = true;
            }
            other => {
                return Err((format!("unknown argument: {other}"), 1));
            }
        }
    }

    let provider = provider.to_ascii_lowercase();
    let provider = if provider == "threat-intelligence" {
        "etw-ti".to_string()
    } else {
        provider
    };
    if provider != "kernel-process" && provider != "etw-ti" {
        return Err((format!("unsupported provider: {provider}"), 1));
    }
    if provider == "etw-ti" && !self_ppl {
        return Err((
            "ETW-TI requires --self-ppl and a loaded DreamAVKernel 0.13.10".to_string(),
            2,
        ));
    }
    if enable_vm_logging && provider != "etw-ti" {
        return Err(("--enable-vm-logging only applies to --provider etw-ti".to_string(), 1));
    }
    if duration > 86_400 {
        return Err(("--duration must be between 0 and 86400".to_string(), 1));
    }
    if duration == 0 && max_events == 0 && !until_stdin {
        return Err((
            "use --duration > 0, --max-events > 0, or --until-stdin".to_string(),
            1,
        ));
    }

    Ok(Some(Config {
        provider,
        duration,
        max_events,
        keywords,
        session,
        until_stdin,
        self_ppl,
        enable_vm_logging,
    }))
}

fn format_timestamp(value: OffsetDateTime) -> String {
    // Always 9 fractional digits, UTC, matching tracerpt's FILETIME rendering.
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        value.year(),
        value.month() as u8,
        value.day(),
        value.hour(),
        value.minute(),
        value.second(),
        value.nanosecond()
    )
}

fn format_guid(guid: &ferrisetw::GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn format_filetime(value: u64) -> Option<String> {
    // FILETIME: 100ns intervals since 1601-01-01; Python/tracerpt renders it as RFC3339.
    const EPOCH_DIFF_SECONDS: i128 = 11_644_473_600;
    let nanos = value as i128 * 100 - EPOCH_DIFF_SECONDS * 1_000_000_000;
    Some(format_timestamp(
        OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?,
    ))
}

fn format_field(
    parser: &Parser<'_, '_>,
    name: &str,
    in_type: u16,
    out_type: u16,
) -> Option<String> {
    // 17 = TDH InTypeFileTime
    if in_type == 17
        && let Ok(value) = parser.try_parse::<u64>(name)
        && let Some(formatted) = format_filetime(value)
    {
        return Some(formatted);
    }
    // TDH_IN_TYPE / TDH_OUT_TYPE discriminants are stable in tdh_types.rs.
    // 1/2/19 = Unicode/Ansi/SID strings, 1/35 = string/UTF-8 out types.
    if (matches!(in_type, 1 | 2 | 19) || matches!(out_type, 1 | 35))
        && let Ok(value) = parser.try_parse::<String>(name)
    {
        return Some(value);
    }
    if (in_type == 15 || out_type == 14)
        && let Ok(value) = parser.try_parse::<ferrisetw::GUID>(name)
    {
        return Some(format_guid(&value));
    }

    let hex = matches!(in_type, 16 | 20 | 21) || matches!(out_type, 16..=19);
    if hex {
        if let Ok(value) = parser.try_parse::<u64>(name) {
            return Some(format!("0x{value:X}"));
        }
        if let Ok(value) = parser.try_parse::<u32>(name) {
            return Some(format!("0x{value:X}"));
        }
    }

    if (in_type == 13 || out_type == 13)
        && let Ok(value) = parser.try_parse::<u32>(name)
    {
        return Some(if value == 0 { "false" } else { "true" }.to_string());
    }

    let signed = matches!(in_type, 3 | 5 | 7 | 9) || matches!(out_type, 3 | 5 | 7 | 9);
    if signed {
        if let Ok(value) = parser.try_parse::<i64>(name) {
            return Some(value.to_string());
        }
        if let Ok(value) = parser.try_parse::<i32>(name) {
            return Some(value.to_string());
        }
        if let Ok(value) = parser.try_parse::<i16>(name) {
            return Some(value.to_string());
        }
        if let Ok(value) = parser.try_parse::<i8>(name) {
            return Some(value.to_string());
        }
    }

    if let Ok(value) = parser.try_parse::<u64>(name) {
        return Some(value.to_string());
    }
    if let Ok(value) = parser.try_parse::<u32>(name) {
        return Some(value.to_string());
    }
    if let Ok(value) = parser.try_parse::<u16>(name) {
        return Some(value.to_string());
    }
    if let Ok(value) = parser.try_parse::<u8>(name) {
        return Some(value.to_string());
    }
    if let Ok(value) = parser.try_parse::<f64>(name) {
        return Some(value.to_string());
    }
    if let Ok(value) = parser.try_parse::<f32>(name) {
        return Some(value.to_string());
    }
    None
}

fn main() {
    let config = match parse_args() {
        Ok(Some(config)) => config,
        Ok(None) => std::process::exit(0),
        Err((message, code)) => {
            eprintln!("dreamav-etw: {message}");
            std::process::exit(code);
        }
    };

    let output = Arc::new(Mutex::new(io::BufWriter::new(io::stdout())));
    let events = Arc::new(AtomicUsize::new(0));
    let schema_errors = Arc::new(AtomicUsize::new(0));
    let write_failed = Arc::new(AtomicBool::new(false));
    let stop_requested = Arc::new(AtomicBool::new(false));
    let provider_name = if config.provider == "etw-ti" {
        ETWTI_NAME
    } else {
        KERNEL_PROCESS_NAME
    }
    .to_string();

    let callback_output = Arc::clone(&output);
    let callback_events = Arc::clone(&events);
    let callback_schema_errors = Arc::clone(&schema_errors);
    let callback_write_failed = Arc::clone(&write_failed);
    let callback_provider_name = provider_name.clone();

    let callback = move |record: &EventRecord, schema_locator: &SchemaLocator| {
        let (provider, fields) = match schema_locator.event_schema(record) {
            Ok(schema) => {
                let parser = Parser::create(record, &schema);
                let mut fields = BTreeMap::new();
                for (name, in_type, out_type) in schema.property_types() {
                    if let Some(value) = format_field(&parser, &name, in_type, out_type) {
                        fields.insert(name, value);
                    }
                }
                let schema_provider = schema.provider_name();
                let provider = if schema_provider.is_empty() {
                    callback_provider_name.clone()
                } else {
                    schema_provider
                };
                (provider, fields)
            }
            Err(error) => {
                let count = callback_schema_errors.fetch_add(1, Ordering::Relaxed);
                if count < 3 {
                    eprintln!("dreamav-etw: event schema error: {error:?}");
                }
                (callback_provider_name.clone(), BTreeMap::new())
            }
        };

        let timestamp = format_timestamp(record.timestamp());
        let event = Event {
            provider,
            event_id: record.event_id().to_string(),
            time: timestamp,
            process_id: record.process_id().to_string(),
            fields,
        };

        let mut out = callback_output.lock().expect("stdout lock poisoned");
        if serde_json::to_writer(&mut *out, &event).is_ok()
            && writeln!(&mut *out).is_ok()
            && out.flush().is_ok()
        {
            callback_events.fetch_add(1, Ordering::Relaxed);
        } else {
            callback_write_failed.store(true, Ordering::Relaxed);
        }
    };

    let _ppl_guard = if config.self_ppl {
        match SelfPplGuard::enable() {
            Ok(guard) => Some(guard),
            Err(error) => {
                eprintln!("dreamav-etw: {error}");
                std::process::exit(2);
            }
        }
    } else {
        None
    };

    let provider_guid = if config.provider == "etw-ti" {
        ETWTI_GUID
    } else {
        KERNEL_PROCESS_GUID
    };
    let mut provider_builder = Provider::by_guid(provider_guid);
    if let Some(keywords) = config.keywords {
        provider_builder = provider_builder.any(keywords);
    }
    let provider = provider_builder.add_callback(callback).build();
    let trace = match UserTrace::new()
        .named(config.session.clone())
        .enable(provider)
        .start_and_process()
    {
        Ok(trace) => trace,
        Err(error) => {
            eprintln!("dreamav-etw: failed to start ETW session: {error:?}");
            std::process::exit(2);
        }
    };

    let started = Instant::now();
    eprintln!(
        "dreamav-etw: ready provider={} session={} pid={} self_ppl={}",
        provider_name,
        config.session,
        std::process::id(),
        config.self_ppl
    );
    if config.until_stdin {
        let stop = Arc::clone(&stop_requested);
        std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buffer = [0_u8; 256];
            loop {
                match stdin.read(&mut buffer) {
                    Ok(0) | Err(_) => {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
    }

    let vm_stats = Arc::new(VmLoggingStats::default());
    let vm_thread = if config.enable_vm_logging {
        let stop = Arc::clone(&stop_requested);
        let stats = Arc::clone(&vm_stats);
        Some(std::thread::spawn(move || vm_logging_loop(stop, stats)))
    } else {
        None
    };
    loop {
        if stop_requested.load(Ordering::Relaxed) {
            break;
        }
        if write_failed.load(Ordering::Relaxed) {
            break;
        }
        if config.max_events > 0 && events.load(Ordering::Relaxed) >= config.max_events {
            break;
        }
        if config.duration > 0 && started.elapsed() >= Duration::from_secs(config.duration) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    stop_requested.store(true, Ordering::Relaxed);
    if let Some(handle) = vm_thread {
        let _ = handle.join();
    }

    if let Err(error) = trace.stop() {
        eprintln!("dreamav-etw: failed to stop ETW session: {error:?}");
        std::process::exit(1);
    }

    let total = events.load(Ordering::Relaxed);
    let schema_error_count = schema_errors.load(Ordering::Relaxed);
    eprintln!(
        "dreamav-etw: provider={} events={} schema_errors={} elapsed_ms={}",
        provider_name,
        total,
        schema_error_count,
        started.elapsed().as_millis()
    );
    if config.enable_vm_logging {
        eprintln!(
            "dreamav-etw: vm_logging passes={} enabled={} failed={}",
            vm_stats.passes.load(Ordering::Relaxed),
            vm_stats.enabled.load(Ordering::Relaxed),
            vm_stats.failed.load(Ordering::Relaxed),
        );
    }

    if write_failed.load(Ordering::Relaxed) {
        std::process::exit(1);
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_has_nine_fractional_digits() {
        let value = OffsetDateTime::from_unix_timestamp(0).expect("epoch");
        assert_eq!(format_timestamp(value), "1970-01-01T00:00:00.000000000Z");
    }

    #[test]
    fn filetime_epoch_is_1970() {
        assert_eq!(
            format_filetime(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01T00:00:00.000000000Z")
        );
    }

    #[test]
    fn guid_is_rendered_like_windows() {
        let guid = ferrisetw::GUID {
            data1: 0x7d3e5c2a,
            data2: 0x9b4e,
            data3: 0x4a42,
            data4: [0x9c, 0x3d, 0x6f, 0x1a, 0x2b, 0x8c, 0x4d, 0x51],
        };
        assert_eq!(format_guid(&guid), "{7D3E5C2A-9B4E-4A42-9C3D-6F1A2B8C4D51}");
    }
}
