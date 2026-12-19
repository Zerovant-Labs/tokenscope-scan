//! `tokenscope-scan-monitor`: deliver saved monitor events to a loopback receiver, report
//! freshness and keep a human-approved retest ledger. Reads local files; the only connection it
//! makes is to a loopback receiver. It never runs a scan or a retest.
//!
//! ```text
//! tokenscope-scan-monitor deliver   --state FILE --consumer NAME --url http://127.0.0.1:PORT/PATH --secret-file FILE [--attempts N] [--backoff-ms N]
//! tokenscope-scan-monitor freshness --state FILE [--latest-slot N]
//! tokenscope-scan-monitor retest request --state FILE --ledger FILE --event SUBSCRIPTION:SEQUENCE
//! tokenscope-scan-monitor retest approve|decline --ledger FILE --id ID --by PERSON
//! ```
//!
//! `deliver` prints the outcome as JSON and saves the cursor; it exits 0 when complete and 6
//! when stopped or unrecoverable. Usage errors exit 2.

use std::{path::PathBuf, process::ExitCode, time::Duration};

use tokenscope_scan::{
    Monitor,
    delivery::{
        DeliveryOutcome, HttpSinkConfig, RetestLedger, deliver_to_receiver, freshness_report,
        read_secret,
    },
};

const USAGE: &str = "usage:\n  tokenscope-scan-monitor deliver --state FILE --consumer NAME --url URL --secret-file FILE [--attempts N] [--backoff-ms N]\n  tokenscope-scan-monitor freshness --state FILE [--latest-slot N]\n  tokenscope-scan-monitor retest request --state FILE --ledger FILE --event SUBSCRIPTION:SEQUENCE\n  tokenscope-scan-monitor retest approve|decline --ledger FILE --id ID --by PERSON\nThe URL must be a loopback http URL. A retest is only ever recorded, never run.";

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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("deliver") => {
            let (Some(state), Some(consumer), Some(url), Some(secret)) = (
                flag(rest, "--state"),
                flag(rest, "--consumer"),
                flag(rest, "--url"),
                flag(rest, "--secret-file"),
            ) else {
                return usage("deliver needs --state, --consumer, --url and --secret-file");
            };
            let secret = match read_secret(&PathBuf::from(secret)) {
                Ok(s) => s,
                Err(e) => return usage(&e.to_string()),
            };
            let path = PathBuf::from(state);
            let mut monitor = match Monitor::load(&path) {
                Ok(m) => m,
                Err(e) => return usage(&e.to_string()),
            };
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
            };
            let outcome = match deliver_to_receiver(&mut monitor, &consumer, config, 3) {
                Ok(o) => o,
                Err(e) => return usage(&e.to_string()),
            };
            if let Err(e) = monitor.save(&path) {
                return usage(&format!("could not save the cursor: {e}"));
            }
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
