//! Monitor event delivery to a loopback receiver, on the synthetic monitoring fixture.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use serde_json::{Value, json};
use tokenscope_scan::{
    Monitor,
    delivery::{
        DeliveryFailure, DeliveryOutcome, EventEnvelope, HttpSinkConfig, ReceiverState,
        RetestError, RetestLedger, RetestState, deliver_to_receiver, delivery_id, freshness_report,
        sign_body, verify_body,
    },
};

const STATE: &str = include_str!("../../../fixtures/monitoring/state.json");
const SECRET_FILE: &str = include_str!("../../../fixtures/monitoring/synthetic-secret.txt");

fn secret() -> Vec<u8> {
    SECRET_FILE.trim().as_bytes().to_vec()
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("monitor-delivery-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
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

/// A monitor state with the fixture's five events, a consumer cursor and optional pruning.
fn monitor_file(dir: &Dir, cursor: Option<u64>, keep_from: u64) -> PathBuf {
    let mut state: Value = serde_json::from_str(STATE).unwrap();
    let events: Vec<Value> = state["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["sequence"].as_u64().unwrap() >= keep_from)
        .cloned()
        .collect();
    state["events"] = json!(events);
    if let Some(c) = cursor {
        state["delivered"] = json!({ "local": c });
    }
    let path = dir.path("monitor.json");
    std::fs::write(&path, state.to_string()).unwrap();
    path
}

fn config(url: &str) -> HttpSinkConfig {
    HttpSinkConfig {
        url: url.into(),
        secret: secret(),
        max_attempts: 2,
        backoff: Duration::ZERO,
        timeout: Duration::from_secs(5),
        allow_non_loopback: false,
        ca_file: None,
    }
}

struct Receiver {
    child: Child,
    url: String,
}

impl Drop for Receiver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_receiver(dir: &Dir, state: &str, secret_file: &Path) -> Receiver {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-receiver"))
        .args(["--listen", "127.0.0.1:0", "--secret-file"])
        .arg(secret_file)
        .arg("--state")
        .arg(dir.path(state))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line.trim().strip_prefix("listening ").unwrap().to_owned();
    Receiver {
        child,
        url: format!("http://{addr}/events"),
    }
}

fn secret_file(dir: &Dir) -> PathBuf {
    let path = dir.path("secret.txt");
    std::fs::write(&path, SECRET_FILE).unwrap();
    path
}

fn envelope(sequence: u64) -> (Vec<u8>, String) {
    let state: Value = serde_json::from_str(STATE).unwrap();
    let event = state["events"][(sequence - 1) as usize].clone();
    let env = EventEnvelope::new(&serde_json::from_value(event).unwrap());
    let body = env.body();
    let sig = sign_body(&secret(), &body);
    (body, sig)
}

// ---- envelope and signature ----

#[test]
fn signatures_cover_the_exact_body_and_the_secret() {
    let (body, sig) = envelope(2);
    assert!(sig.starts_with("sha256="));
    assert!(verify_body(&secret(), &body, &sig));
    let mut tampered = body.clone();
    tampered[10] ^= 1;
    assert!(!verify_body(&secret(), &tampered, &sig));
    assert!(!verify_body(
        b"another secret that is long enough 1234",
        &body,
        &sig
    ));
    assert!(!verify_body(
        &secret(),
        &body,
        &sig.replace("sha256=", "sha1=")
    ));
    assert!(!verify_body(&secret(), &body, "sha256=zz"));
}

#[test]
fn the_envelope_schema_is_stable_and_states_what_is_authenticated() {
    let (body, _) = envelope(2);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["schema"], "tokenscope-scan.monitor-event.v1");
    assert_eq!(v["delivery_id"], "sub-1:2");
    assert_eq!(v["retest_requires_human_approval"], true);
    assert!(
        v["authentication"]["observation_source"]
            .as_str()
            .unwrap()
            .starts_with("unauthenticated")
    );
    assert_eq!(v["event"]["sequence"], 2);
    assert_eq!(v["content_sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn the_envelope_for_event_two_matches_the_checked_in_sample() {
    let (body, sig) = envelope(2);
    let mut pretty =
        serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&body).unwrap()).unwrap();
    pretty.push(b'\n');
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/monitoring/event-envelope.json"
    );
    if std::env::var_os("MONITOR_UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &pretty).unwrap();
    }
    assert_eq!(std::fs::read(path).unwrap(), pretty);
    // The sample is signed over the compact body the sender actually posts.
    assert!(sig.starts_with("sha256=") && sig.len() == 71);
}

// ---- receiver state machine ----

#[test]
fn receiver_accepts_in_order_acknowledges_duplicates_and_flags_gaps_and_conflicts() {
    let mut r = ReceiverState::default();
    let send = |r: &mut ReceiverState, n: u64| {
        let (body, sig) = envelope(n);
        r.handle(&secret(), &body, Some(&sig))
    };
    // The first event may start anywhere.
    let (code, ack) = send(&mut r, 2);
    assert_eq!(
        (code, ack.status.as_str(), ack.last_sequence),
        (200, "accepted", 2)
    );
    // A duplicate is acknowledged and changes nothing.
    let before = r.clone();
    let (code, ack) = send(&mut r, 2);
    assert_eq!(
        (code, ack.status.as_str(), ack.last_sequence),
        (200, "duplicate", 2)
    );
    assert_eq!(r, before);
    // A gap is reported with the last sequence held, and recorded nowhere.
    let (code, ack) = send(&mut r, 5);
    assert_eq!(
        (code, ack.status.as_str(), ack.last_sequence),
        (202, "gap", 2)
    );
    assert_eq!(r, before);
    let (code, _) = send(&mut r, 3);
    assert_eq!(code, 200);
    // Same delivery id with different content is a conflict.
    let mut conflicting = serde_json::from_slice::<Value>(&envelope(3).0).unwrap();
    conflicting["event"]["changed"] = json!([]);
    let event: tokenscope_scan::MonitorEvent =
        serde_json::from_value(conflicting["event"].clone()).unwrap();
    let forged = EventEnvelope::new(&event);
    let body = forged.body();
    let (code, ack) = r.handle(&secret(), &body, Some(&sign_body(&secret(), &body)));
    assert_eq!((code, ack.status.as_str()), (409, "conflict"));
    assert_eq!(r.last_sequence, 3);
    // An earlier sequence never seen is also a conflict, not a silent accept.
    let (code, _) = send(&mut r, 1);
    assert_eq!(code, 409);
}

#[test]
fn receiver_rejects_bad_signatures_and_inconsistent_envelopes_without_changing_state() {
    let mut r = ReceiverState::default();
    let (body, sig) = envelope(1);
    assert_eq!(r.handle(&secret(), &body, None).0, 401);
    assert_eq!(r.handle(&secret(), &body, Some("sha256=00")).0, 401);
    assert_eq!(
        r.handle(b"a different secret, long enough ok!!!", &body, Some(&sig))
            .0,
        401
    );
    let mut v: Value = serde_json::from_slice(&body).unwrap();
    v["delivery_id"] = json!("sub-1:9");
    let bad = serde_json::to_vec(&v).unwrap();
    assert_eq!(
        r.handle(&secret(), &bad, Some(&sign_body(&secret(), &bad)))
            .0,
        400
    );
    let junk = b"{}".to_vec();
    assert_eq!(
        r.handle(&secret(), &junk, Some(&sign_body(&secret(), &junk)))
            .0,
        400
    );
    assert_eq!(r, ReceiverState::default());
}

// ---- end to end over loopback ----

#[test]
fn delivers_all_events_once_then_nothing_and_survives_a_receiver_restart() {
    let dir = Dir::new("e2e");
    let secret_path = secret_file(&dir);
    let path = monitor_file(&dir, None, 1);
    let mut monitor = Monitor::load(&path).unwrap();
    let receiver = start_receiver(&dir, "receiver.json", &secret_path);
    let outcome = deliver_to_receiver(&mut monitor, "local", config(&receiver.url), 3).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Complete {
            delivered: 5,
            gaps_recovered: 0
        }
    );
    assert_eq!(monitor.consumer_cursor("local"), Some(5));
    monitor.save(&path).unwrap();
    assert_eq!(
        ReceiverState::load(&dir.path("receiver.json"))
            .unwrap()
            .last_sequence,
        5
    );

    // Nothing new: nothing sent.
    let again = deliver_to_receiver(&mut monitor, "local", config(&receiver.url), 3).unwrap();
    assert_eq!(
        again,
        DeliveryOutcome::Complete {
            delivered: 0,
            gaps_recovered: 0
        }
    );
    drop(receiver);

    // Sender recovery after losing its cursor, to a restarted receiver: duplicates only.
    let mut monitor = Monitor::load(&path).unwrap();
    monitor.rewind_consumer("local", 0).unwrap();
    let receiver = start_receiver(&dir, "receiver.json", &secret_path);
    let before = std::fs::read(dir.path("receiver.json")).unwrap();
    let resent = deliver_to_receiver(&mut monitor, "local", config(&receiver.url), 3).unwrap();
    assert_eq!(
        resent,
        DeliveryOutcome::Complete {
            delivered: 5,
            gaps_recovered: 0
        }
    );
    assert_eq!(std::fs::read(dir.path("receiver.json")).unwrap(), before);
}

#[test]
fn a_sequence_gap_is_recovered_by_rewinding_to_the_receivers_last_sequence() {
    let dir = Dir::new("gap");
    let secret_path = secret_file(&dir);
    // The receiver holds events 1 and 2; the sender believes it delivered through 3.
    let mut held = ReceiverState::default();
    for n in [1, 2] {
        let (b, s) = envelope(n);
        held.handle(&secret(), &b, Some(&s));
    }
    held.save(&dir.path("receiver.json")).unwrap();
    let mut monitor = Monitor::load(&monitor_file(&dir, Some(3), 1)).unwrap();
    let receiver = start_receiver(&dir, "receiver.json", &secret_path);
    let outcome = deliver_to_receiver(&mut monitor, "local", config(&receiver.url), 3).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Complete {
            delivered: 3,
            gaps_recovered: 1
        }
    );
    assert_eq!(
        ReceiverState::load(&dir.path("receiver.json"))
            .unwrap()
            .last_sequence,
        5
    );
}

#[test]
fn a_gap_before_pruned_history_is_unrecoverable_and_says_so() {
    let dir = Dir::new("pruned");
    let secret_path = secret_file(&dir);
    let mut held = ReceiverState::default();
    let (b, s) = envelope(1);
    held.handle(&secret(), &b, Some(&s));
    held.save(&dir.path("receiver.json")).unwrap();
    // Events 1 to 3 were pruned from the sender; its cursor is at 3.
    let mut monitor = Monitor::load(&monitor_file(&dir, Some(3), 4)).unwrap();
    let receiver = start_receiver(&dir, "receiver.json", &secret_path);
    let outcome = deliver_to_receiver(&mut monitor, "local", config(&receiver.url), 3).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Unrecoverable {
            receiver_last_sequence: 1
        }
    );
}

#[test]
fn conflicts_and_refused_signatures_stop_delivery_without_advancing_the_cursor() {
    let dir = Dir::new("stop");
    let secret_path = secret_file(&dir);
    // Receiver holds sub-1:3 with different content.
    let mut held = ReceiverState::default();
    for n in [1, 2] {
        let (b, s) = envelope(n);
        held.handle(&secret(), &b, Some(&s));
    }
    held.seen.insert("sub-1:3".into(), "0".repeat(64));
    held.last_sequence = 3;
    held.save(&dir.path("receiver.json")).unwrap();
    let mut monitor = Monitor::load(&monitor_file(&dir, None, 1)).unwrap();
    let receiver = start_receiver(&dir, "receiver.json", &secret_path);
    let outcome = deliver_to_receiver(&mut monitor, "local", config(&receiver.url), 3).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Stopped {
            delivered: 2,
            failure: DeliveryFailure::Conflict
        }
    );
    assert_eq!(monitor.consumer_cursor("local"), Some(2));

    let mut wrong = config(&receiver.url);
    wrong.secret = b"not the shared secret, but long enough!!".to_vec();
    let mut fresh = Monitor::load(&monitor_file(&dir, None, 1)).unwrap();
    let outcome = deliver_to_receiver(&mut fresh, "local", wrong, 3).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Stopped {
            delivered: 0,
            failure: DeliveryFailure::Rejected { status: 401 }
        }
    );
    assert_eq!(fresh.consumer_cursor("local"), Some(0));
}

#[test]
fn transient_failures_are_retried_then_reported_and_only_loopback_urls_are_used() {
    let dir = Dir::new("retry");
    // A server that fails the first request with 500 and then behaves.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let mut state = ReceiverState::default();
        for round in 0..6 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut length, mut sig) = (0usize, None);
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((n, v)) = line.split_once(':') {
                    if n.eq_ignore_ascii_case("content-length") {
                        length = v.trim().parse().unwrap();
                    } else if n.eq_ignore_ascii_case("x-tokenscope-signature") {
                        sig = Some(v.trim().to_owned());
                    }
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let (code, payload) = if round == 0 {
                (500, b"{}".to_vec())
            } else {
                let (c, ack) = state.handle(&secret(), &body, sig.as_deref());
                (c, serde_json::to_vec(&ack).unwrap())
            };
            write!(
                stream,
                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .unwrap();
            stream.write_all(&payload).unwrap();
        }
    });
    let mut monitor = Monitor::load(&monitor_file(&dir, None, 1)).unwrap();
    let outcome = deliver_to_receiver(&mut monitor, "local", config(&url), 3).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Complete {
            delivered: 5,
            gaps_recovered: 0
        }
    );
    server.join().unwrap();

    // Nothing listening: reported as unavailable after the attempts, cursor unmoved.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}/events", closed.local_addr().unwrap());
    drop(closed);
    let mut monitor = Monitor::load(&monitor_file(&dir, None, 1)).unwrap();
    let outcome = deliver_to_receiver(&mut monitor, "local", config(&dead), 3).unwrap();
    assert_eq!(
        outcome,
        DeliveryOutcome::Stopped {
            delivered: 0,
            failure: DeliveryFailure::Unavailable
        }
    );
    assert_eq!(monitor.consumer_cursor("local"), Some(0));

    // Off-machine targets without an explicit allowance, plaintext off-machine, and non-http schemes are refused before any connection.
    for url in [
        "http://192.0.2.1:9/x",
        "https://192.0.2.1:9/x",
        "http://example.com/x",
        "ftp://127.0.0.1/x",
    ] {
        let mut monitor = Monitor::load(&monitor_file(&dir, None, 1)).unwrap();
        let outcome = deliver_to_receiver(&mut monitor, "local", config(url), 3).unwrap();
        assert_eq!(
            outcome,
            DeliveryOutcome::Stopped {
                delivered: 0,
                failure: DeliveryFailure::NotLoopback
            },
            "{url}"
        );
    }
    assert_eq!(delivery_id(&monitor.events_after(0)[0]), "sub-1:1");
}

// ---- freshness and retest ----

#[test]
fn freshness_never_reports_an_unobserved_subscription_as_current() {
    let dir = Dir::new("fresh");
    let monitor = Monitor::load(&monitor_file(&dir, None, 1)).unwrap();
    let report = freshness_report(&monitor, Some(1100));
    assert_eq!(report["schema"], "tokenscope-scan.monitor-freshness.v1");
    let row = &report["subscriptions"][0];
    assert_eq!(row["report_freshness"], "stale");
    assert_eq!(row["slots_since_observed"], 99);
    assert_eq!(
        freshness_report(&monitor, None)["subscriptions"][0]["slots_since_observed"],
        Value::Null
    );

    let mut state: Value = serde_json::from_str(STATE).unwrap();
    state["subscriptions"][0]["known"]["observed_slot"] = json!(0);
    state["subscriptions"][0]["report_freshness"] = json!("unknown");
    let path = dir.path("never.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let never = freshness_report(&Monitor::load(&path).unwrap(), Some(1100));
    assert_eq!(never["subscriptions"][0]["never_observed"], true);
    assert_eq!(never["subscriptions"][0]["report_freshness"], "unknown");
}

#[test]
fn retests_are_requested_by_events_and_decided_only_by_a_named_person() {
    let dir = Dir::new("retest");
    let monitor = Monitor::load(&monitor_file(&dir, None, 1)).unwrap();
    let events = monitor.events_after(0);
    let mut ledger = RetestLedger::default();
    let request = ledger.request(&events[1]).unwrap().clone();
    assert_eq!(request.request_id, "sub-1:2");
    assert_eq!(request.state, RetestState::Pending);
    assert_eq!(ledger.request(&events[1]).unwrap().request_id, "sub-1:2");
    assert_eq!(ledger.requests.len(), 1);
    assert_eq!(
        ledger.decide("sub-1:2", "  ", true),
        Err(RetestError::NoApprover)
    );
    assert_eq!(
        ledger.decide("sub-1:9", "Pat", true),
        Err(RetestError::Unknown)
    );
    ledger.decide("sub-1:2", "Pat", true).unwrap();
    assert_eq!(ledger.requests[0].state, RetestState::ApprovedNotRun);
    assert_eq!(
        ledger.decide("sub-1:2", "Sam", false),
        Err(RetestError::Decided)
    );
    // A current report needs no retest.
    let mut current = events[1].clone();
    current.report_freshness = tokenscope_scan::ReportFreshness::Current;
    assert_eq!(
        ledger.request(&current).unwrap_err(),
        RetestError::NotNeeded
    );
}

#[test]
fn monitor_command_delivers_reports_freshness_and_records_retests() {
    let dir = Dir::new("cli");
    let secret_path = secret_file(&dir);
    let state = monitor_file(&dir, None, 1);
    let receiver = start_receiver(&dir, "receiver.json", &secret_path);
    let cmd = || Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-monitor"));
    let run = cmd()
        .args(["deliver", "--state"])
        .arg(&state)
        .args([
            "--consumer",
            "local",
            "--url",
            &receiver.url,
            "--secret-file",
        ])
        .arg(&secret_path)
        .args(["--attempts", "1", "--backoff-ms", "0"])
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let outcome: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(outcome["state"], "complete");
    assert_eq!(outcome["delivered"], 5);
    assert_eq!(
        Monitor::load(&state).unwrap().consumer_cursor("local"),
        Some(5)
    );

    // Not loopback: stopped, exit 6.
    let stopped = cmd()
        .args(["deliver", "--state"])
        .arg(&state)
        .args([
            "--consumer",
            "other",
            "--url",
            "http://192.0.2.1:9/x",
            "--secret-file",
        ])
        .arg(&secret_path)
        .output()
        .unwrap();
    assert_eq!(stopped.status.code(), Some(6));

    let fresh = cmd()
        .args(["freshness", "--state"])
        .arg(&state)
        .args(["--latest-slot", "1100"])
        .output()
        .unwrap();
    assert!(fresh.status.success());

    let ledger = dir.path("ledger.json");
    let req = cmd()
        .args(["retest", "request", "--state"])
        .arg(&state)
        .arg("--ledger")
        .arg(&ledger)
        .args(["--event", "sub-1:2"])
        .output()
        .unwrap();
    assert!(req.status.success());
    let no_one = cmd()
        .args(["retest", "approve", "--ledger"])
        .arg(&ledger)
        .args(["--id", "sub-1:2", "--by", " "])
        .output()
        .unwrap();
    assert_eq!(no_one.status.code(), Some(2));
    let ok = cmd()
        .args(["retest", "approve", "--ledger"])
        .arg(&ledger)
        .args(["--id", "sub-1:2", "--by", "Pat"])
        .output()
        .unwrap();
    assert!(ok.status.success());
    let saved: Value = serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
    assert_eq!(saved["requests"][0]["state"], "approved_not_run");
    assert_eq!(saved["requests"][0]["decided_by"], "Pat");
    assert_eq!(cmd().output().unwrap().status.code(), Some(2));
}
