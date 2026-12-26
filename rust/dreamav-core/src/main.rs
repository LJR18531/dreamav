use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use dreamav_core::{VERSION, call_json, oem};
use serde_json::{Value, json};

fn print_usage() {
    eprintln!(
        "dreamav-core {VERSION}\n\
         DreamAV Rust core (dreamav-core-cli): ML-KEM-768 / ML-DSA-65 / PQ certificates / scan primitives / traffic parsing / OEM reference engine\n\n\
         Usage:\n\
           dreamav-core-cli info\n\
           dreamav-core-cli version\n\
           dreamav-core-cli call '<json request>'\n\
           dreamav-core-cli serve                 # NDJSON requests on stdin -> NDJSON responses on stdout\n\
           dreamav-core-cli hash <file> [...]\n\
           dreamav-core-cli features <file> [...]  # parallel feature extraction\n\
           dreamav-core-cli self-sign <subject> [days] [--no-mlkem]\n\
           dreamav-core-cli oem-scan <file>       # reference OEM engine (exit 0 clean / 2 malicious / 1 error)\n"
    );
}

fn run_one(request: &Value) -> bool {
    let text = request.to_string();
    let response = call_json(&text);
    println!("{response}");
    serde_json::from_str::<Value>(&response)
        .ok()
        .and_then(|v| v.get("ok").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("dreamav-core {VERSION}");
            ExitCode::SUCCESS
        }
        "info" => {
            let ok = run_one(&json!({"op": "system.info"}));
            if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "call" => {
            if args.len() < 2 {
                print_usage();
                return ExitCode::from(2);
            }
            let request_text = args[1..].join(" ");
            let response = call_json(&request_text);
            println!("{response}");
            let ok = serde_json::from_str::<Value>(&response)
                .ok()
                .and_then(|v| v.get("ok").and_then(Value::as_bool))
                .unwrap_or(false);
            if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "serve" | "--stdio" => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            for line in stdin.lock().lines() {
                let line = match line {
                    Ok(v) => v,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                let response = call_json(&line);
                if writeln!(out, "{response}").is_err() || out.flush().is_err() {
                    break;
                }
            }
            ExitCode::SUCCESS
        }
        "hash" => {
            if args.len() < 2 {
                print_usage();
                return ExitCode::from(2);
            }
            let mut all_ok = true;
            for path in &args[1..] {
                all_ok &= run_one(&json!({"op": "scan.hash", "path": path}));
            }
            if all_ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "features" => {
            if args.len() < 2 {
                print_usage();
                return ExitCode::from(2);
            }
            let ok = run_one(&json!({"op": "scan.batch_features", "paths": args[1..]}));
            if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "oem-scan" => {
            if args.len() != 2 {
                print_usage();
                return ExitCode::from(2);
            }
            match oem::scan_file(&args[1]) {
                Ok(result) => {
                    println!("{}", serde_json::to_string(&result).unwrap_or_else(|_| "{}".into()));
                    let code = result.exit_code();
                    if code == 0 { ExitCode::SUCCESS } else { ExitCode::from(code as u8) }
                }
                Err(error) => {
                    let payload = json!({"ok": false, "engine": oem::OEM_ENGINE_NAME, "error": error});
                    eprintln!("{payload}");
                    ExitCode::from(1)
                }
            }
        }
        "self-sign" => {
            if args.len() < 2 {
                print_usage();
                return ExitCode::from(2);
            }
            let subject = args[1].clone();
            let mut days = 365i64;
            let mut include_mlkem = true;
            for arg in &args[2..] {
                if arg == "--no-mlkem" {
                    include_mlkem = false;
                } else if let Ok(v) = arg.parse::<i64>() {
                    days = v;
                } else {
                    print_usage();
                    return ExitCode::from(2);
                }
            }
            let ok = run_one(&json!({
                "op": "pq.cert_self_sign",
                "subject": subject,
                "validity_days": days,
                "include_mlkem": include_mlkem,
            }));
            if ok { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}