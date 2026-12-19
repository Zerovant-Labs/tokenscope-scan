//! `tokenscope-scan-compat`: compatibility analysis of a synthetic protocol scope. Local files
//! only; no network. `--fixture` (also the default) uses the embedded synthetic scope.
//!
//! `tokenscope-scan-compat [--fixture | --scope FILE] [--format json|text]`
//!
//! A scope not marked synthetic is refused (exit 3). Usage errors and unreadable input exit 2.

use std::{fs, process::ExitCode};

use tokenscope_scan::compat::{CompatScope, analyze};

const FIXTURE: &str = include_str!("../../../../fixtures/compat/scope.json");
const USAGE: &str = "usage: tokenscope-scan-compat [--fixture | --scope FILE] [--format json|text]\nThe scope must be marked synthetic.";

fn fail(code: u8, message: &str) -> ExitCode {
    eprintln!("{message}");
    if code == 2 {
        eprintln!("{USAGE}");
    }
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    if let Some(unknown) = args.iter().find(|a| {
        a.starts_with("--") && !["--fixture", "--scope", "--format"].contains(&a.as_str())
    }) {
        return fail(2, &format!("unknown argument {unknown}"));
    }
    let format = flag("--format").unwrap_or_else(|| "json".into());
    if !matches!(format.as_str(), "json" | "text") {
        return fail(2, "--format must be json or text");
    }
    let text = match flag("--scope") {
        Some(path) if !args.iter().any(|a| a == "--fixture") => match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return fail(2, &format!("{path}: {e}")),
        },
        Some(_) => return fail(2, "use --fixture or --scope, not both"),
        None => FIXTURE.to_owned(),
    };
    let scope = match CompatScope::from_json(text.as_bytes()) {
        Ok(s) => s,
        Err(e) => return fail(3, &e.to_string()),
    };
    let report = analyze(&scope);
    if format == "json" {
        print!("{}", String::from_utf8_lossy(&report.to_json()));
    } else {
        print!("{}", report.render());
    }
    ExitCode::SUCCESS
}
