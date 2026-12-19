//! `tokenscope-scan-lifecycle`: analyze a saved synthetic upgrade history, or compare two saved
//! pilot reports of one program. Local files only; no network.
//!
//! ```text
//! tokenscope-scan-lifecycle history --history FILE [--assessed-slot N] [--format json|text]
//! tokenscope-scan-lifecycle compare --earlier FILE --later FILE
//! ```
//!
//! `history` refuses a history not marked `"synthetic": true` (exit 3). Exit 2 is a usage error or
//! unreadable input.

use std::{fs, process::ExitCode};

use serde_json::Value;
use tokenscope_scan::lifecycle::{
    SavedPilotReport, UpgradeHistory, analyze_history, compare_assessments,
};

const USAGE: &str = "usage:\n  tokenscope-scan-lifecycle history --history FILE [--assessed-slot N] [--format json|text]\n  tokenscope-scan-lifecycle compare --earlier FILE --later FILE\nA history must be marked synthetic. `compare` reads two tokenscope-scan.pilot-report.v1 documents.";

fn fail(code: u8, message: &str) -> ExitCode {
    if !message.is_empty() {
        eprintln!("{message}");
    }
    if code == 2 {
        eprintln!("{USAGE}");
    }
    ExitCode::from(code)
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("history") => {
            let Some(path) = flag(rest, "--history") else {
                return fail(2, "--history is required");
            };
            let assessed = match flag(rest, "--assessed-slot").map(|v| v.parse::<u64>()) {
                Some(Err(_)) => return fail(2, "--assessed-slot must be a number"),
                Some(Ok(v)) => Some(v),
                None => None,
            };
            let format = flag(rest, "--format").unwrap_or_else(|| "json".into());
            if !matches!(format.as_str(), "json" | "text") {
                return fail(2, "--format must be json or text");
            }
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(e) => return fail(2, &format!("{path}: {e}")),
            };
            let history: UpgradeHistory = match serde_json::from_slice(&bytes) {
                Ok(h) => h,
                Err(e) => return fail(3, &format!("invalid history: {e}")),
            };
            if !history.synthetic {
                return fail(
                    3,
                    "refused: the history is not marked synthetic. This command runs on synthetic histories only",
                );
            }
            match analyze_history(&history, assessed) {
                Ok(report) if format == "json" => {
                    print!("{}", String::from_utf8_lossy(&report.to_json()));
                    ExitCode::SUCCESS
                }
                Ok(report) => {
                    print!("{}", report.render());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(3, &e.to_string()),
            }
        }
        Some("compare") => {
            let (Some(a), Some(b)) = (flag(rest, "--earlier"), flag(rest, "--later")) else {
                return fail(2, "compare needs --earlier and --later");
            };
            let read = |path: &str| -> Result<SavedPilotReport, String> {
                let value: Value =
                    serde_json::from_slice(&fs::read(path).map_err(|e| format!("{path}: {e}"))?)
                        .map_err(|e| format!("{path}: {e}"))?;
                SavedPilotReport::from_value(value).map_err(|e| format!("{path}: {e}"))
            };
            match (read(&a), read(&b)) {
                (Ok(x), Ok(y)) => match compare_assessments(&x, &y) {
                    Ok(c) => {
                        println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(3, &e.to_string()),
                },
                (Err(e), _) | (_, Err(e)) => fail(2, &e),
            }
        }
        _ => fail(2, ""),
    }
}
