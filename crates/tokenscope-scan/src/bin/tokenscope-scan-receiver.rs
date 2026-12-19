//! `tokenscope-scan-receiver`: a minimal local receiver for monitor events, for conformance and
//! demos. It listens on loopback only, checks the HMAC signature, acknowledges with the last
//! sequence it holds and keeps its state in a file so a restart loses nothing.
//!
//! `tokenscope-scan-receiver --listen 127.0.0.1:PORT --secret-file FILE --state FILE [--max-requests N] [--delay-ms N]`
//!
//! `--delay-ms` waits after the state is saved and before the answer is sent, so a test can kill
//! a sender while the receiver holds an event the sender has not yet seen acknowledged.
//!
//! It prints `listening ADDR` once bound. Port 0 picks a free port. Exit 2 is a usage error.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::ExitCode,
};

use tokenscope_scan::delivery::{MAX_BODY_BYTES, ReceiverState, SIGNATURE_HEADER, read_secret};

const USAGE: &str = "usage: tokenscope-scan-receiver --listen 127.0.0.1:PORT --secret-file FILE --state FILE [--max-requests N] [--delay-ms N]\nListens on loopback only.";

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn usage(message: &str) -> ExitCode {
    eprintln!("{message}\n{USAGE}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(listen), Some(secret_path), Some(state_path)) = (
        flag(&args, "--listen"),
        flag(&args, "--secret-file"),
        flag(&args, "--state"),
    ) else {
        return usage("--listen, --secret-file and --state are required");
    };
    let max: Option<u64> = flag(&args, "--max-requests").and_then(|v| v.parse().ok());
    let delay = std::time::Duration::from_millis(
        flag(&args, "--delay-ms")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    );
    let secret = match read_secret(&PathBuf::from(&secret_path)) {
        Ok(s) => s,
        Err(e) => return usage(&e.to_string()),
    };
    let state_path = PathBuf::from(state_path);
    let mut state = match ReceiverState::load(&state_path) {
        Ok(s) => s,
        Err(e) => return usage(&format!("state: {e}")),
    };
    let listener = match TcpListener::bind(&listen) {
        Ok(l) if l.local_addr().is_ok_and(|a| a.ip().is_loopback()) => l,
        Ok(_) => return usage("refused: --listen must be a loopback address"),
        Err(e) => return usage(&format!("{listen}: {e}")),
    };
    println!(
        "listening {}",
        listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default()
    );
    let _ = std::io::stdout().flush();

    let mut served = 0u64;
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        let (mut length, mut signature) = (0usize, None);
        let mut request_line = String::new();
        let ok_line =
            reader.read_line(&mut request_line).is_ok() && request_line.starts_with("POST ");
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                let value = value.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.parse().unwrap_or(usize::MAX);
                } else if name.eq_ignore_ascii_case(SIGNATURE_HEADER) {
                    signature = Some(value.to_owned());
                }
            }
        }
        let (code, ack) = if !ok_line || length > MAX_BODY_BYTES {
            (
                400,
                tokenscope_scan::delivery::Ack {
                    status: "rejected".into(),
                    last_sequence: state.last_sequence,
                    reason: Some("not a POST within the size limit".into()),
                },
            )
        } else {
            let mut body = vec![0u8; length];
            if reader.read_exact(&mut body).is_err() {
                (
                    400,
                    tokenscope_scan::delivery::Ack {
                        status: "rejected".into(),
                        last_sequence: state.last_sequence,
                        reason: Some("incomplete body".into()),
                    },
                )
            } else {
                let before = state.clone();
                let result = state.handle(&secret, &body, signature.as_deref());
                if state != before && state.save(&state_path).is_err() {
                    // Never acknowledge what was not persisted.
                    state = before;
                    (
                        500,
                        tokenscope_scan::delivery::Ack {
                            status: "rejected".into(),
                            last_sequence: state.last_sequence,
                            reason: Some("state could not be saved".into()),
                        },
                    )
                } else {
                    result
                }
            }
        };
        std::thread::sleep(delay);
        let payload = serde_json::to_vec(&ack).unwrap_or_default();
        let _ = write!(
            stream,
            "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let _ = stream.write_all(&payload);
        served += 1;
        if max.is_some_and(|m| served >= m) {
            break;
        }
    }
    ExitCode::SUCCESS
}
