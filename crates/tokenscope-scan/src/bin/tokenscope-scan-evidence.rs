//! `tokenscope-scan-evidence`: sign and verify saved reports, with synthetic identities only.
//!
//! ```text
//! tokenscope-scan-evidence sign   --report FILE --key-id ID --seed-file FILE --signed-at SECS [--out FILE]
//! tokenscope-scan-evidence verify --signed FILE --signers FILE --now SECS
//! tokenscope-scan-evidence public-key --seed-file FILE
//! ```
//!
//! `sign` wraps any saved report document in `tokenscope-scan.signed-report.v1`. `verify` prints
//! `{"authentication": ...}`; it exits 0 when authenticated, 4 when unauthenticated (an unsigned
//! document) and 5 when rejected. Usage errors and unreadable input exit 2. Reads local files
//! only. Refuses signers files and seeds that are not marked synthetic.

use std::{fs, process::ExitCode};

use serde_json::Value;
use tokenscope_scan::provenance::{self, Authentication, Signers};

const USAGE: &str = "usage:\n  tokenscope-scan-evidence sign --report FILE --key-id ID --seed-file FILE --signed-at SECS [--out FILE]\n  tokenscope-scan-evidence verify --signed FILE --signers FILE --now SECS\n  tokenscope-scan-evidence public-key --seed-file FILE\nSynthetic identities only: a seed file must start with the line `SYNTHETIC` and a signers file must have \"synthetic\": true.";

fn usage(message: &str) -> ExitCode {
    if !message.is_empty() {
        eprintln!("{message}");
    }
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Seed file: first line `SYNTHETIC`, second line 64 lowercase hex characters.
fn read_seed(path: &str) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut lines = text.lines();
    if lines.next() != Some("SYNTHETIC") {
        return Err("refused: the seed file is not marked SYNTHETIC".into());
    }
    Ok(lines.next().unwrap_or_default().trim().to_owned())
}

fn read_json(path: &str) -> Result<Value, String> {
    serde_json::from_slice(&fs::read(path).map_err(|e| format!("{path}: {e}"))?)
        .map_err(|e| format!("{path}: {e}"))
}

fn sign(rest: &[String]) -> ExitCode {
    let (Some(report), Some(key_id), Some(seed), Some(at)) = (
        flag(rest, "--report"),
        flag(rest, "--key-id"),
        flag(rest, "--seed-file"),
        flag(rest, "--signed-at").and_then(|v| v.parse::<u64>().ok()),
    ) else {
        return usage("sign needs --report, --key-id, --seed-file and a numeric --signed-at");
    };
    let run = || -> Result<Vec<u8>, String> {
        let signed = provenance::sign_report(read_json(&report)?, &key_id, &read_seed(&seed)?, at)
            .map_err(|e| e.to_string())?;
        let mut bytes = serde_json::to_vec_pretty(&signed).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        Ok(bytes)
    };
    match run() {
        Ok(bytes) => match flag(rest, "--out") {
            Some(out) => match fs::write(&out, bytes) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => usage(&format!("{out}: {e}")),
            },
            None => {
                print!("{}", String::from_utf8_lossy(&bytes));
                ExitCode::SUCCESS
            }
        },
        Err(e) => usage(&e),
    }
}

fn verify(rest: &[String]) -> ExitCode {
    let (Some(signed), Some(signers), Some(now)) = (
        flag(rest, "--signed"),
        flag(rest, "--signers"),
        flag(rest, "--now").and_then(|v| v.parse::<u64>().ok()),
    ) else {
        return usage("verify needs --signed, --signers and a numeric --now");
    };
    let run = || -> Result<Authentication, String> {
        let document = read_json(&signed)?;
        let signers_bytes = fs::read(&signers).map_err(|e| format!("{signers}: {e}"))?;
        let signers = Signers::from_json(&signers_bytes).map_err(|e| e.to_string())?;
        if !signers.synthetic {
            return Err("refused: the signers file is not marked synthetic".into());
        }
        Ok(provenance::verify_report(&document, &signers, now).authentication)
    };
    match run() {
        Ok(auth) => {
            println!("{}", serde_json::json!({ "authentication": auth }));
            match auth {
                Authentication::Authenticated { .. } => ExitCode::SUCCESS,
                Authentication::Unauthenticated { .. } => ExitCode::from(4),
                Authentication::Rejected { .. } => ExitCode::from(5),
            }
        }
        Err(e) => usage(&e),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("public-key") => {
            let Some(path) = flag(rest, "--seed-file") else {
                return usage("--seed-file is required");
            };
            match read_seed(&path).map(|s| provenance::public_key_hex(&s)) {
                Ok(Some(key)) => {
                    println!("{key}");
                    ExitCode::SUCCESS
                }
                Ok(None) => usage("the seed must be 32 bytes of lowercase hex"),
                Err(e) => usage(&e),
            }
        }
        Some("sign") => sign(rest),
        Some("verify") => verify(rest),
        _ => usage(""),
    }
}
