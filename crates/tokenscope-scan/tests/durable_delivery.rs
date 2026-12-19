//! Delivery that survives separate processes being killed mid-delivery: persistent state,
//! idempotent acknowledgements and provenance, against the real binaries and loopback sockets.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::Value;
use tokenscope_scan::{
    EventSink, Monitor,
    delivery::{DeliveryFailure, HttpSink, HttpSinkConfig, ReceiverState},
    durable::{DELIVERY_STATE_SCHEMA, DeliveryLedger},
    product::{self, ProductError},
};

const STATE: &str = include_str!("../../../fixtures/monitoring/state.json");
const SECRET_FILE: &str = include_str!("../../../fixtures/monitoring/synthetic-secret.txt");
const DELAY_MS: &str = "300";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("durable-delivery-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("monitor.json"), STATE).unwrap();
        std::fs::write(dir.join("secret.txt"), SECRET_FILE).unwrap();
        std::fs::set_permissions(
            dir.join("secret.txt"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A receiver process and the loopback address it bound. Port 0 lets the system pick, so tests
/// running side by side never race for a port; a restart names the address it had.
struct Receiver {
    proc: Proc,
    addr: String,
}

fn receiver(dir: &Dir, addr: &str, delay_ms: &str) -> Receiver {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-receiver"))
        .args(["--listen", addr, "--secret-file"])
        .arg(dir.path("secret.txt"))
        .arg("--state")
        .arg(dir.path("receiver.json"))
        .args(["--delay-ms", delay_ms])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let bound = line
        .trim()
        .strip_prefix("listening ")
        .unwrap_or_else(|| panic!("{line}"))
        .to_owned();
    Receiver {
        proc: Proc(child),
        addr: bound,
    }
}

fn sender_command(dir: &Dir, addr: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-monitor"));
    cmd.args(["deliver", "--state"])
        .arg(dir.path("monitor.json"))
        .args(["--consumer", "local", "--delivery-state"])
        .arg(dir.path("delivery.json"))
        .args(["--url", &format!("http://{addr}/v1/monitor/deliveries")])
        .arg("--secret-file")
        .arg(dir.path("secret.txt"))
        .args(["--attempts", "2", "--backoff-ms", "0"]);
    cmd
}

fn receiver_last(dir: &Dir) -> u64 {
    ReceiverState::load(&dir.path("receiver.json"))
        .map(|s| s.last_sequence)
        .unwrap_or(0)
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn ledger(dir: &Dir) -> DeliveryLedger {
    DeliveryLedger::load(&dir.path("delivery.json"))
        .unwrap()
        .unwrap()
}

fn cursor(dir: &Dir) -> Option<u64> {
    Monitor::load(&dir.path("monitor.json"))
        .unwrap()
        .consumer_cursor("local")
}

#[test]
fn a_sender_killed_while_an_event_is_in_flight_resumes_and_counts_it_once() {
    let dir = Dir::new("kill-sender");
    let server = receiver(&dir, "127.0.0.1:0", DELAY_MS);
    let addr = server.addr.clone();
    let mut sender = Proc(
        sender_command(&dir, &addr)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );

    // The receiver saves an event, then waits before answering: kill the sender in that window,
    // when the receiver holds sequence 2 and the sender has not recorded its acknowledgement.
    wait_until("the receiver to hold sequence 2", || {
        receiver_last(&dir) >= 2
    });
    sender.0.kill().unwrap();
    sender.0.wait().unwrap();

    let killed = ledger(&dir);
    assert_eq!(killed.in_flight.as_ref().unwrap().delivery_id, "sub-1:2");
    assert_eq!(killed.acknowledged.len(), 1);
    assert_eq!(cursor(&dir), Some(1));
    // What a product surface shows for a killed run, before anything resumes.
    let shown = product::delivery_state(&dir.path("delivery.json")).unwrap();
    assert!(shown.text.contains("in flight: sub-1:2"), "{}", shown.text);
    assert!(!shown.text.contains("\\n"), "{}", shown.text);

    let resumed = sender_command(&dir, &addr).output().unwrap();
    assert_eq!(resumed.status.code(), Some(0), "{resumed:?}");
    let outcome: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(outcome["state"], "complete");

    let done = ledger(&dir);
    assert_eq!(done.acknowledged.len(), 5, "each event is counted once");
    assert!(done.in_flight.is_none());
    assert_eq!(done.interrupted_runs, 1);
    let two = &done.acknowledged["sub-1:2"];
    assert!(two.resent_after_interruption);
    assert_eq!(
        two.first_receiver_status, "duplicate",
        "the receiver already held it"
    );
    assert!(
        done.acknowledged
            .values()
            .all(|a| a.replayed_acknowledgements == 0)
    );
    assert_eq!(cursor(&dir), Some(5));
    let held = ReceiverState::load(&dir.path("receiver.json")).unwrap();
    assert_eq!((held.last_sequence, held.seen.len()), (5, 5));

    // Nothing left: a further run sends nothing and changes no count.
    let again = sender_command(&dir, &addr).output().unwrap();
    assert_eq!(again.status.code(), Some(0));
    assert_eq!(ledger(&dir).acknowledged.len(), 5);
}

#[test]
fn a_replayed_delivery_is_acknowledged_by_theserver_but_not_counted_again() {
    let dir = Dir::new("replay");
    let server = receiver(&dir, "127.0.0.1:0", "0");
    let addr = server.addr.clone();
    assert_eq!(
        sender_command(&dir, &addr).output().unwrap().status.code(),
        Some(0)
    );
    assert_eq!(ledger(&dir).acknowledged.len(), 5);

    // The cursor is lost (a restore, or a kill between the ledger save and the cursor save).
    let mut monitor = Monitor::load(&dir.path("monitor.json")).unwrap();
    monitor.rewind_consumer("local", 2).unwrap();
    monitor.save(&dir.path("monitor.json")).unwrap();

    let run = sender_command(&dir, &addr).output().unwrap();
    assert_eq!(run.status.code(), Some(0));
    let outcome: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(outcome["delivered"], 0, "nothing new was acknowledged");
    let state = ledger(&dir);
    assert_eq!(state.acknowledged.len(), 5);
    assert_eq!(
        state
            .acknowledged
            .values()
            .map(|a| a.replayed_acknowledgements)
            .sum::<u64>(),
        3
    );
    assert_eq!(receiver_last(&dir), 5);
    assert_eq!(
        ReceiverState::load(&dir.path("receiver.json"))
            .unwrap()
            .seen
            .len(),
        5
    );
    assert_eq!(cursor(&dir), Some(5));
}

#[test]
fn a_killedserver_stops_the_sender_and_a_restart_finishes_without_double_counting() {
    let dir = Dir::new("kill-receiver");
    let mut first = receiver(&dir, "127.0.0.1:0", DELAY_MS);
    let addr = first.addr.clone();
    let sender = sender_command(&dir, &addr)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    wait_until("the receiver to hold sequence 2", || {
        receiver_last(&dir) >= 2
    });
    first.proc.0.kill().unwrap();
    first.proc.0.wait().unwrap();
    let out = sender.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(6), "stopped, not complete");
    let stopped: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(stopped["failure"]["kind"], "unavailable");
    let mid = ledger(&dir);
    assert_eq!(mid.last_outcome.as_deref(), Some("stopped"));
    assert!(
        mid.in_flight.is_none(),
        "a refused event is not left in flight"
    );

    let _second = receiver(&dir, &addr, "0");
    let done = sender_command(&dir, &addr).output().unwrap();
    assert_eq!(done.status.code(), Some(0));
    let state = ledger(&dir);
    assert_eq!(state.acknowledged.len(), 5);
    assert_eq!(
        state.interrupted_runs, 0,
        "the sender itself was never killed"
    );
    assert_eq!(receiver_last(&dir), 5);
}

#[test]
fn a_second_sender_cannot_use_a_ledger_a_running_one_holds() {
    let dir = Dir::new("lock");
    let server = receiver(&dir, "127.0.0.1:0", DELAY_MS);
    let addr = server.addr.clone();
    let mut first = Proc(
        sender_command(&dir, &addr)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("the first sender to start", || receiver_last(&dir) >= 1);

    let second = sender_command(&dir, &addr).output().unwrap();
    assert_eq!(second.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("another delivery process holds"),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    // Killing the owner releases the lock: the operating system drops it with the process.
    first.0.kill().unwrap();
    first.0.wait().unwrap();
    let third = sender_command(&dir, &addr).output().unwrap();
    assert_eq!(third.status.code(), Some(0), "{third:?}");
    assert_eq!(ledger(&dir).acknowledged.len(), 5);
}

#[test]
fn the_url_and_secret_come_from_the_environment_and_a_differentserver_is_refused() {
    let dir = Dir::new("env");
    let server = receiver(&dir, "127.0.0.1:0", "0");
    let addr = server.addr.clone();
    let run = Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-monitor"))
        .args(["deliver", "--state"])
        .arg(dir.path("monitor.json"))
        .args(["--consumer", "local", "--delivery-state"])
        .arg(dir.path("delivery.json"))
        .env(
            "TOKENSCOPE_SCAN_MONITOR_URL",
            format!("http://{addr}/v1/monitor/deliveries"),
        )
        .env(
            "TOKENSCOPE_SCAN_MONITOR_SECRET_FILE",
            dir.path("secret.txt"),
        )
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    assert_eq!(ledger(&dir).acknowledged.len(), 5);

    let other = sender_command(&dir, "127.0.0.1:9").output().unwrap();
    assert_eq!(other.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&other.stderr).contains("not the one requested"));
    assert_eq!(
        ledger(&dir).acknowledged.len(),
        5,
        "the ledger is untouched"
    );
}

#[test]
fn the_product_entry_point_renders_the_state_with_its_provenance() {
    let dir = Dir::new("product");
    let server = receiver(&dir, "127.0.0.1:0", "0");
    let addr = server.addr.clone();
    assert_eq!(
        sender_command(&dir, &addr).output().unwrap().status.code(),
        Some(0)
    );

    let out = product::delivery_state(&dir.path("delivery.json")).unwrap();
    assert_eq!(out.schema, DELIVERY_STATE_SCHEMA);
    let json: Value = serde_json::from_slice(&out.json).unwrap();
    assert_eq!(json["schema"], DELIVERY_STATE_SCHEMA);
    assert_eq!(json["acknowledged"], 5);
    assert_eq!(json["highest_acknowledged"], 5);
    assert_eq!(json["last_outcome"], "complete");
    assert!(
        json["provenance"]["observation_source"]
            .as_str()
            .unwrap()
            .starts_with("unauthenticated")
    );
    assert!(
        out.text.contains("acknowledged 5 deliveries"),
        "{}",
        out.text
    );
    assert!(out.text.contains("Observation source: unauthenticated"));
    assert!(
        !out.text.contains("\\n"),
        "no escaped newlines: {}",
        out.text
    );
    assert!(!out.text.contains("synthetic-secret"));
    assert!(!String::from_utf8_lossy(&out.json).contains(SECRET_FILE.trim()));

    // The binary prints the same text and JSON, through the same function.
    let cli = |flag: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-monitor"))
            .args(["delivery-state", "--delivery-state"])
            .arg(dir.path("delivery.json"))
            .args(flag)
            .output()
            .unwrap()
            .stdout
    };
    assert_eq!(cli(&[]), out.text.as_bytes());
    assert_eq!(cli(&["--json"]), out.json);

    assert!(matches!(
        product::delivery_state(&dir.path("missing.json")),
        Err(ProductError::Input(_))
    ));
    std::fs::write(dir.path("bad.json"), b"{\"schema\":\"other\"}").unwrap();
    assert!(matches!(
        product::delivery_state(&dir.path("bad.json")),
        Err(ProductError::Input(_))
    ));
}

/// Read one whole request (head and body), so the answer is never sent into an unread request,
/// which would reset the connection.
fn read_request(stream: &mut std::net::TcpStream) {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if raw.len() >= end + 4 + length {
            return;
        }
    }
}

/// A receiver that answers every request with `status` and counts them.
fn fixed_status_server(status: u16, body: &'static str) -> (String, std::thread::JoinHandle<u32>) {
    fixed_server(status, body, false)
}

/// As [`fixed_status_server`]; `chunked` sends the body with chunked transfer encoding.
fn fixed_server(
    status: u16,
    body: &'static str,
    chunked: bool,
) -> (String, std::thread::JoinHandle<u32>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        let (mut count, mut idle) = (0u32, 0u32);
        while idle < 60 {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_millis(200)))
                        .unwrap();
                    read_request(&mut stream);
                    if chunked {
                        let (a, b) = body.split_at(body.len() / 2);
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{a}\r\n{:X};ext=1\r\n{b}\r\n0\r\n\r\n",
                            a.len(),
                            b.len()
                        );
                    } else {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    count += 1;
                    idle = 0;
                }
                Err(_) => {
                    idle += 1;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        count
    });
    (format!("http://{addr}/v1/monitor/deliveries"), handle)
}

#[test]
fn the_webservers_refusals_are_not_retried() {
    let state: Value = serde_json::from_str(STATE).unwrap();
    let event = serde_json::from_value(state["events"][0].clone()).unwrap();
    for (status, body) in [
        (
            404,
            r#"{"status":"rejected","last_sequence":0,"reason":"no such subscription is registered"}"#,
        ),
        (
            429,
            r#"{"status":"rejected","last_sequence":0,"reason":"too many refused deliveries from this source"}"#,
        ),
    ] {
        let (url, served) = fixed_status_server(status, body);
        let mut sink = HttpSink::new(HttpSinkConfig {
            url,
            secret: SECRET_FILE.trim().as_bytes().to_vec(),
            max_attempts: 3,
            backoff: Duration::ZERO,
            timeout: Duration::from_secs(2),
            allow_non_loopback: false,
            ca_file: None,
        });
        assert!(sink.deliver(&event).is_err());
        assert_eq!(sink.failure, Some(DeliveryFailure::Rejected { status }));
        assert_eq!(sink.last_attempts, 1, "{status} is not retried");
        assert_eq!(served.join().unwrap(), 1);
    }
}

#[test]
fn a_chunked_acknowledgement_is_read_and_a_truncated_one_is_retried() {
    let state: Value = serde_json::from_str(STATE).unwrap();
    let event = serde_json::from_value(state["events"][0].clone()).unwrap();
    let config = |url: String| HttpSinkConfig {
        url,
        secret: SECRET_FILE.trim().as_bytes().to_vec(),
        max_attempts: 2,
        backoff: Duration::ZERO,
        timeout: Duration::from_secs(2),
        allow_non_loopback: false,
        ca_file: None,
    };
    let (url, served) = fixed_server(200, r#"{"status":"accepted","last_sequence":1}"#, true);
    let mut sink = HttpSink::new(config(url));
    assert!(sink.deliver(&event).is_ok());
    assert_eq!(sink.last_status.as_deref(), Some("accepted"));
    assert_eq!(sink.last_attempts, 1);
    assert_eq!(served.join().unwrap(), 1);

    // A body that ends before its last chunk is not an acknowledgement.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/x", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&mut stream);
            let _ = stream.write_all(
                b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n29\r\n{\"status\":\"acc",
            );
        }
    });
    let mut sink = HttpSink::new(config(url));
    assert!(sink.deliver(&event).is_err());
    assert_eq!(sink.failure, Some(DeliveryFailure::Unavailable));
    assert_eq!(sink.last_attempts, 2);
    server.join().unwrap();
}
