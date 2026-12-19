//! `tokenscope-scan-monitor`: deliver saved monitor events to a loopback receiver, report
//! freshness and keep a human-approved retest ledger. Reads local files; the only connection it
//! makes is to a loopback receiver. It never runs a scan or a retest.
//!
//! ```text
//! tokenscope-scan-monitor deliver   --state FILE --consumer NAME [--url http://127.0.0.1:PORT/PATH] [--secret-file FILE] [--delivery-state FILE] [--attempts N] [--backoff-ms N]
//! tokenscope-scan-monitor delivery-state --delivery-state FILE [--json]
//! tokenscope-scan-monitor freshness --state FILE [--latest-slot N]
//! tokenscope-scan-monitor retest request --state FILE --ledger FILE --event SUBSCRIPTION:SEQUENCE
//! tokenscope-scan-monitor retest approve|decline --ledger FILE --id ID --by PERSON
//! ```
//!
//! `deliver` prints the outcome as JSON and saves the cursor and the delivery state after every
//! acknowledgement, so killing it at any point loses nothing: the next run resumes, and a replayed
//! event is acknowledged once. It exits 0 when complete and 6 when stopped or unrecoverable;
//! usage errors exit 2. `--url` and `--secret-file` default to the environment variables
//! `TOKENSCOPE_SCAN_MONITOR_URL` and `TOKENSCOPE_SCAN_MONITOR_SECRET_FILE`; the secret itself is
//! only ever read from a file. `--delivery-state` defaults to `<state>.<consumer>.delivery.json`.

use std::{path::PathBuf, process::ExitCode, time::Duration};

use tokenscope_scan::{
    Monitor,
    delivery::{DeliveryOutcome, HttpSinkConfig, RetestLedger, freshness_report, read_secret},
    durable::{self, DurableError},
    product,
};

const USAGE: &str = "usage:\n  tokenscope-scan-monitor deliver --state FILE --consumer NAME [--url URL] [--secret-file FILE] [--delivery-state FILE] [--ca-file FILE] [--allow-remote] [--attempts N] [--backoff-ms N]\n  tokenscope-scan-monitor delivery-state --delivery-state FILE [--json]\n  tokenscope-scan-monitor freshness --state FILE [--latest-slot N]\n  tokenscope-scan-monitor retest request --state FILE --ledger FILE --event SUBSCRIPTION:SEQUENCE\n  tokenscope-scan-monitor retest approve|decline --ledger FILE --id ID --by PERSON\nThe URL is a loopback http or https URL; a remote receiver needs https and --allow-remote (plaintext http is never sent off this machine), and --ca-file adds a CA to trust; --url and --secret-file fall back to TOKENSCOPE_SCAN_MONITOR_URL and TOKENSCOPE_SCAN_MONITOR_SECRET_FILE. A retest is only ever recorded, never run.";

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn usage(message: &str) -> ExitCode {
    if !message.is_empty() {
        eprintln!("{message}");
    }
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn ledger(path: &str) -> Result<RetestLedger, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{path}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RetestLedger::default()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn save_ledger(path: &str, l: &RetestLedger) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(l).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))
}

fn retest(rest: &[String]) -> ExitCode {
    let Some(action) = rest.first().map(String::as_str) else {
        return usage("retest needs an action");
    };
    let Some(ledger_path) = flag(rest, "--ledger") else {
        return usage("--ledger is required");
    };
    let mut l = match ledger(&ledger_path) {
        Ok(l) => l,
        Err(e) => return usage(&e),
    };
    let result: Result<(), String> = match action {
        "request" => {
            let (Some(state), Some(event)) = (flag(rest, "--state"), flag(rest, "--event")) else {
                return usage("request needs --state and --event");
            };
            let monitor = match Monitor::load(&PathBuf::from(&state)) {
                Ok(m) => m,
                Err(e) => return usage(&e.to_string()),
            };
            let found = monitor
                .events_after(0)
                .iter()
                .find(|e| format!("{}:{}", e.subscription, e.sequence) == event);
            match found {
                None => Err("no such event in the history".into()),
                Some(e) => l.request(e).map(|_| ()).map_err(|e| e.to_string()),
            }
        }
        "approve" | "decline" => {
            let (Some(id), Some(by)) = (flag(rest, "--id"), flag(rest, "--by")) else {
                return usage("approve and decline need --id and --by");
            };
            l.decide(&id, &by, action == "approve")
                .map_err(|e| e.to_string())
        }
        _ => return usage("unknown retest action"),
    };
    match result.and_then(|()| save_ledger(&ledger_path, &l)) {
        Ok(()) => {
            println!("{}", serde_json::to_string_pretty(&l).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => usage(&e),
    }
}

fn deliver(rest: &[String]) -> ExitCode {
    let (Some(state), Some(consumer)) = (flag(rest, "--state"), flag(rest, "--consumer")) else {
        return usage("deliver needs --state and --consumer");
    };
    let (Some(url), Some(secret)) = (
        flag(rest, "--url").or_else(|| std::env::var("TOKENSCOPE_SCAN_MONITOR_URL").ok()),
        flag(rest, "--secret-file")
            .or_else(|| std::env::var("TOKENSCOPE_SCAN_MONITOR_SECRET_FILE").ok()),
    ) else {
        return usage(
            "deliver needs a receiver URL and a secret file: --url and --secret-file, or TOKENSCOPE_SCAN_MONITOR_URL and TOKENSCOPE_SCAN_MONITOR_SECRET_FILE",
        );
    };
    warn_if_shared(&secret);
    let secret = match read_secret(&PathBuf::from(secret)) {
        Ok(s) => s,
        Err(e) => return usage(&e.to_string()),
    };
    let path = PathBuf::from(&state);
    let ledger = flag(rest, "--delivery-state")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{state}.{consumer}.delivery.json")));
    let config = HttpSinkConfig {
        url,
        secret,
        max_attempts: flag(rest, "--attempts")
            .and_then(|v| v.parse().ok())
            .unwrap_or(3),
        backoff: Duration::from_millis(
            flag(rest, "--backoff-ms")
                .and_then(|v| v.parse().ok())
                .unwrap_or(200),
        ),
        timeout: Duration::from_secs(5),
        allow_non_loopback: rest.iter().any(|a| a == "--allow-remote"),
        ca_file: flag(rest, "--ca-file")
            .or_else(|| std::env::var("TOKENSCOPE_SCAN_MONITOR_CA_FILE").ok())
            .map(PathBuf::from),
    };
    let outcome = match durable::deliver_durable(&path, &ledger, &consumer, config, 3) {
        Ok(o) => o,
        Err(e @ (DurableError::Locked(_) | DurableError::Mismatch(_))) => {
            return usage(&e.to_string());
        }
        Err(e) => return usage(&e.to_string()),
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&outcome).unwrap_or_default()
    );
    if matches!(outcome, DeliveryOutcome::Complete { .. }) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(6)
    }
}

/// The receiver wants an owner-only secret file; say so here rather than fail there.
fn warn_if_shared(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
        eprintln!("warning: {path} is readable by others; use chmod 600");
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("deliver") => deliver(rest),
        Some("delivery-state") => {
            let Some(ledger) = flag(rest, "--delivery-state") else {
                return usage("--delivery-state is required");
            };
            match product::delivery_state(&PathBuf::from(ledger)) {
                Ok(out) if rest.iter().any(|a| a == "--json") => {
                    print!("{}", String::from_utf8_lossy(&out.json));
                    ExitCode::SUCCESS
                }
                Ok(out) => {
                    print!("{}", out.text);
                    ExitCode::SUCCESS
                }
                Err(e) => usage(&e.to_string()),
            }
        }
        Some("freshness") => {
            let Some(state) = flag(rest, "--state") else {
                return usage("--state is required");
            };
            let latest = flag(rest, "--latest-slot").and_then(|v| v.parse().ok());
            match Monitor::load(&PathBuf::from(state)) {
                Ok(m) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&freshness_report(&m, latest))
                            .unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => usage(&e.to_string()),
            }
        }
        Some("retest") => retest(rest),
        _ => usage(""),
    }
}
