//! Delivery over TLS: certificates are validated, remote plaintext is refused, and the rest of
//! the delivery contract (HMAC, acknowledgements, recovery) is unchanged. The server certificates
//! are the synthetic test ones in `fixtures/tls`.

use std::{
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::Value;
use tokenscope_scan::{
    EventSink, MonitorEvent,
    delivery::{DeliveryFailure, HttpSink, HttpSinkConfig, ReceiverState, SIGNATURE_HEADER},
    product::{self, ProductError, SendRequest},
};

const STATE: &str = include_str!("../../../fixtures/monitoring/state.json");
const SECRET: &str = include_str!("../../../fixtures/monitoring/synthetic-secret.txt");

fn tls_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/tls")
        .join(name)
}

fn first_event() -> MonitorEvent {
    let state: Value = serde_json::from_str(STATE).unwrap();
    serde_json::from_value(state["events"][0].clone()).unwrap()
}

/// A TLS receiver on a loopback port. It counts completed handshakes and requests it handled.
struct Server {
    port: u16,
    handshakes: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(cert: &str, key: &str, secret: &'static str) -> Server {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&std::fs::read(tls_file(cert)).unwrap())
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(&std::fs::read(tls_file(key)).unwrap()).unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (handshakes, stop) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let (counter, stopped) = (handshakes.clone(), stop.clone());
    let thread = std::thread::spawn(move || {
        let mut state = ReceiverState::default();
        while !stopped.load(Ordering::SeqCst) {
            let Ok((mut tcp, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    break;
                }
            }
            if conn.is_handshaking() {
                continue;
            }
            counter.fetch_add(1, Ordering::SeqCst);
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head_end, length) = loop {
                let Ok(n) = tls.read(&mut chunk) else {
                    break (0, 0);
                };
                if n == 0 {
                    break (0, 0);
                }
                raw.extend_from_slice(&chunk[..n]);
                if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= end + 4 + length {
                        break (end, length);
                    }
                }
            };
            if head_end == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            let signature = head.lines().find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case(SIGNATURE_HEADER)
                    .then(|| value.trim().to_owned())
            });
            let body = &raw[head_end + 4..head_end + 4 + length];
            let (code, ack) = state.handle(secret.trim().as_bytes(), body, signature.as_deref());
            let payload = serde_json::to_vec(&ack).unwrap();
            let _ = write!(
                tls,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = tls.write_all(&payload);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    Server {
        port,
        handshakes,
        stop,
        thread: Some(thread),
    }
}

fn config(url: String, ca: Option<&str>) -> HttpSinkConfig {
    HttpSinkConfig {
        url,
        secret: SECRET.trim().as_bytes().to_vec(),
        max_attempts: 3,
        backoff: Duration::ZERO,
        timeout: Duration::from_secs(5),
        allow_non_loopback: false,
        ca_file: ca.map(tls_file),
    }
}

#[test]
fn a_certificate_the_given_ca_signed_is_accepted_by_name_and_by_address() {
    let server = serve("server.pem", "server.key", SECRET);
    for host in ["localhost", "127.0.0.1"] {
        let url = format!("https://{host}:{}/v1/monitor/deliveries", server.port);
        let mut sink = HttpSink::new(config(url, Some("ca.pem")));
        // Each event is a fresh receiver sequence only the first time; resending the first one is a duplicate.
        assert!(
            sink.deliver(&first_event()).is_ok(),
            "{host}: {:?}",
            sink.failure
        );
        assert_eq!(sink.last_ack, Some(1));
        assert_eq!(sink.last_attempts, 1);
    }
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 2);
}

#[test]
fn an_untrusted_certificate_stops_delivery_without_retrying() {
    // Signed by a CA nobody was given.
    let rogue = serve("rogue-server.pem", "rogue-server.key", SECRET);
    let url = format!("https://localhost:{}/x", rogue.port);
    let mut sink = HttpSink::new(config(url, Some("ca.pem")));
    assert!(sink.deliver(&first_event()).is_err());
    assert!(
        matches!(sink.failure, Some(DeliveryFailure::Tls { .. })),
        "{:?}",
        sink.failure
    );
    assert_eq!(
        sink.last_attempts, 1,
        "a certificate failure is not retried"
    );
    assert_eq!(rogue.handshakes.load(Ordering::SeqCst), 0);

    // The test CA is not a web PKI root: without it being given, even the good server fails.
    let good = serve("server.pem", "server.key", SECRET);
    let url = format!("https://localhost:{}/x", good.port);
    let mut sink = HttpSink::new(config(url, None));
    assert!(sink.deliver(&first_event()).is_err());
    assert!(
        matches!(sink.failure, Some(DeliveryFailure::Tls { .. })),
        "{:?}",
        sink.failure
    );
    assert_eq!(good.handshakes.load(Ordering::SeqCst), 0);
}

#[test]
fn a_certificate_for_another_hostname_is_refused() {
    // Signed by the trusted CA, but valid only for other.example.
    let server = serve("wrongname.pem", "wrongname.key", SECRET);
    let url = format!("https://localhost:{}/x", server.port);
    let mut sink = HttpSink::new(config(url, Some("ca.pem")));
    assert!(sink.deliver(&first_event()).is_err());
    let Some(DeliveryFailure::Tls { reason }) = &sink.failure else {
        panic!("{:?}", sink.failure)
    };
    assert!(
        reason.to_lowercase().contains("name") || reason.contains("NotValidFor"),
        "{reason}"
    );
    assert_eq!(sink.last_attempts, 1);
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 0);
}

#[test]
fn a_ca_file_that_holds_no_certificate_is_a_tls_failure_not_a_silent_fallback() {
    let server = serve("server.pem", "server.key", SECRET);
    let dir = std::env::temp_dir().join(format!("tls-empty-ca-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("empty.pem"), "not a certificate\n").unwrap();
    let mut cfg = config(format!("https://localhost:{}/x", server.port), None);
    cfg.ca_file = Some(dir.join("empty.pem"));
    let mut sink = HttpSink::new(cfg);
    assert!(sink.deliver(&first_event()).is_err());
    assert!(
        matches!(sink.failure, Some(DeliveryFailure::Tls { .. })),
        "{:?}",
        sink.failure
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn remote_plaintext_http_is_refused_even_when_remote_receivers_are_allowed() {
    let mut cfg = config("http://192.0.2.1:9/x".into(), None);
    cfg.allow_non_loopback = true;
    let mut sink = HttpSink::new(cfg);
    assert!(sink.deliver(&first_event()).is_err());
    assert_eq!(sink.failure, Some(DeliveryFailure::NotLoopback));
    assert_eq!(sink.last_attempts, 0, "nothing was sent");

    // Remote https also needs the explicit allowance.
    let mut sink = HttpSink::new(config("https://192.0.2.1:9/x".into(), None));
    assert!(sink.deliver(&first_event()).is_err());
    assert_eq!(sink.failure, Some(DeliveryFailure::NotLoopback));
    assert_eq!(sink.last_attempts, 0);
}

#[test]
fn product_send_over_https_keeps_acknowledgements_and_the_hmac() {
    let server = serve("server.pem", "server.key", SECRET);
    let dir = std::env::temp_dir().join(format!("tls-send-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (state, ledger, secret) = (
        dir.join("monitor.json"),
        dir.join("delivery.json"),
        dir.join("secret"),
    );
    std::fs::write(&state, STATE).unwrap();
    std::fs::write(&secret, SECRET).unwrap();
    let url = format!("https://localhost:{}/v1/monitor/deliveries", server.port);
    let ca = tls_file("ca.pem");
    let mut request = SendRequest::new(&state, &ledger, "tls", &url, &secret);
    request.ca_file = Some(&ca);

    let sent = product::send(&request).unwrap();
    let json: Value = serde_json::from_slice(&sent.json).unwrap();
    assert_eq!(json["outcome"]["state"], "complete");
    assert_eq!(json["outcome"]["delivered"], 5);
    assert_eq!(json["receiver"]["loopback"], true);
    assert_eq!(json["delivery_state"]["acknowledged"], 5);
    let again: Value = serde_json::from_slice(&product::send(&request).unwrap().json).unwrap();
    assert_eq!(
        again["outcome"]["delivered"], 0,
        "a replay counts nothing twice"
    );

    // Without the CA the same receiver is untrusted: a result that says why, not an error.
    let other = dir.join("other.json");
    let untrusted = SendRequest::new(&state, &other, "tls2", &url, &secret);
    let json: Value = serde_json::from_slice(&product::send(&untrusted).unwrap().json).unwrap();
    assert_eq!(json["outcome"]["state"], "stopped");
    assert_eq!(json["outcome"]["failure"]["kind"], "tls");

    // A wrong shared secret over a valid TLS session is still rejected by the receiver's HMAC check.
    let wrong = dir.join("wrong-secret");
    std::fs::write(&wrong, "x".repeat(40)).unwrap();
    let ledger2 = dir.join("delivery2.json");
    let mut bad = SendRequest::new(&state, &ledger2, "tls3", &url, &wrong);
    bad.ca_file = Some(&ca);
    let json: Value = serde_json::from_slice(&product::send(&bad).unwrap().json).unwrap();
    assert_eq!(json["outcome"]["failure"]["kind"], "rejected");
    assert_eq!(json["outcome"]["failure"]["status"], 401);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn product_send_refuses_remote_plaintext_and_remote_https_without_the_allowance() {
    let dir = std::env::temp_dir().join(format!("tls-refusals-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (state, ledger, secret) = (
        dir.join("monitor.json"),
        dir.join("delivery.json"),
        dir.join("secret"),
    );
    std::fs::write(&state, STATE).unwrap();
    std::fs::write(&secret, SECRET).unwrap();

    let mut plain = SendRequest::new(&state, &ledger, "c", "http://192.0.2.1:9/x", &secret);
    plain.allow_non_loopback = true;
    assert!(
        matches!(product::send(&plain), Err(ProductError::Refused(m)) if m.contains("plaintext http") && m.contains("https"))
    );
    let remote = SendRequest::new(&state, &ledger, "c", "https://192.0.2.1:9/x", &secret);
    assert!(
        matches!(product::send(&remote), Err(ProductError::Refused(m)) if m.contains("not a loopback"))
    );
    assert!(!ledger.exists(), "a refused send writes nothing");
    std::fs::remove_dir_all(&dir).unwrap();
}
