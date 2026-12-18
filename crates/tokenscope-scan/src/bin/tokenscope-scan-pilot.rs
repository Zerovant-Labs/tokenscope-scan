//! `tokenscope-scan-pilot`: run the pilot assessment profile on a saved scan of a synthetic
//! protocol and write its findings. Reads local files only; opens no network connection.
//!
//! Usage: `tokenscope-scan-pilot [--fixture | --scope FILE --scan FILE] [--format json|text]
//! [--out DIR]`. With `--out` it writes `pilot-report.json` and `pilot-report.md` and prints
//! nothing on success. Without it the chosen format goes to standard output.
//!
//! Exit codes: 0 report written, 2 usage error or unreadable input, 3 refused input.

use std::{fs, path::PathBuf, process::ExitCode};

use tokenscope_scan::{ScanReport, pilot};

const FIXTURE_SCOPE: &str = include_str!("../../../../fixtures/pilot/scope.json");
const FIXTURE_SCAN: &str = include_str!("../../../../fixtures/pilot/scan.json");

const USAGE: &str = "usage: tokenscope-scan-pilot [--fixture | --scope FILE --scan FILE] [--format json|text] [--out DIR]\n\
Runs the pilot assessment profile on a saved scan of a synthetic protocol.\n\
The scan's summary must start with SYNTHETIC; anything else is refused.";

enum Failure {
    Usage(String),
    Refused(String),
}

fn run() -> Result<(), Failure> {
    let (mut scope, mut scan, mut out, mut format) = (None, None, None, "json".to_owned());
    let mut fixture = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| Failure::Usage(format!("{name} needs a value")))
        };
        match arg.as_str() {
            "--fixture" => fixture = true,
            "--scope" => scope = Some(PathBuf::from(value("--scope")?)),
            "--scan" => scan = Some(PathBuf::from(value("--scan")?)),
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--format" => format = value("--format")?,
            "-h" | "--help" => return Err(Failure::Usage(String::new())),
            other => return Err(Failure::Usage(format!("unknown argument {other}"))),
        }
    }
    if !matches!(format.as_str(), "json" | "text") {
        return Err(Failure::Usage("--format must be json or text".into()));
    }
    let read = |path: &PathBuf| {
        fs::read_to_string(path).map_err(|e| Failure::Usage(format!("{}: {e}", path.display())))
    };
    let (scope_text, scan_text) = match (fixture, scope, scan) {
        (true, None, None) => (FIXTURE_SCOPE.to_owned(), FIXTURE_SCAN.to_owned()),
        (false, Some(s), Some(c)) => (read(&s)?, read(&c)?),
        (false, None, None) => (FIXTURE_SCOPE.to_owned(), FIXTURE_SCAN.to_owned()),
        _ => {
            return Err(Failure::Usage(
                "use --fixture, or give both --scope and --scan".into(),
            ));
        }
    };
    let scope = pilot::PilotScope::from_json(scope_text.as_bytes())
        .map_err(|e| Failure::Refused(e.to_string()))?;
    let scan: ScanReport = serde_json::from_str(&scan_text)
        .map_err(|e| Failure::Refused(format!("invalid saved scan: {e}")))?;
    if !scan.summary.starts_with("SYNTHETIC") {
        return Err(Failure::Refused(
            "refused: the saved scan is not marked SYNTHETIC. This command runs on synthetic \
             fixtures only"
                .into(),
        ));
    }
    let report = pilot::assess(&scope, &scan);
    match out {
        Some(dir) => {
            fs::create_dir_all(&dir)
                .and_then(|()| fs::write(dir.join("pilot-report.json"), report.to_json()))
                .and_then(|()| fs::write(dir.join("pilot-report.md"), report.render()))
                .map_err(|e| Failure::Usage(format!("{}: {e}", dir.display())))?;
        }
        None if format == "json" => print!("{}", String::from_utf8_lossy(&report.to_json())),
        None => print!("{}", report.render()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(message)) => {
            if !message.is_empty() {
                eprintln!("{message}");
            }
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Refused(message)) => {
            eprintln!("{message}");
            ExitCode::from(3)
        }
    }
}
