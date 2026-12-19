//! Reliable local delivery of monitor events: `tokenscope-scan.monitor-event.v1`.
//!
//! The monitor already keeps subscriptions, a persistent history and per-consumer cursors
//! ([`crate::Monitor`]). This module adds what a local receiver needs on top:
//!
//! * the event envelope and an HMAC-SHA256 signature over the exact body bytes,
//! * an HTTP POST to a loopback receiver (anything else is refused before connecting),
//! * acknowledgement by the receiver's last sequence, retry with a bounded budget, and recovery
//!   from a sequence gap by rewinding the consumer cursor,
//! * [`ReceiverState`], the receiver side: signature check, idempotent duplicates, conflict
//!   detection, gap reporting and restart-safe persistence,
//! * a retest-request ledger in which a person approves; nothing here runs a retest,
//! * a freshness report that never reads a clock.
//!
//! Delivery is at least once. The receiver's idempotency key is `delivery_id`
//! (`<subscription>:<sequence>`); `content_sha256` detects a conflicting event that reuses one.
//! The signature authenticates the sender to the receiver. It says nothing about the chain data:
//! the observation source is reported as unauthenticated.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    path::Path,
    time::Duration,
};

use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{EventSink, Monitor, MonitorError, MonitorEvent, ReportFreshness, SinkRefused, hex};

/// Schema of one delivered event.
pub const EVENT_SCHEMA: &str = "tokenscope-scan.monitor-event.v1";
/// Header carrying `sha256=<hex HMAC-SHA256 of the body>`.
pub const SIGNATURE_HEADER: &str = "X-TokenScope-Signature";
/// Header carrying the delivery id.
pub const DELIVERY_HEADER: &str = "X-TokenScope-Delivery";
/// Shortest shared secret accepted, in bytes.
pub const MIN_SECRET_BYTES: usize = 32;
/// Largest request or response body handled, in bytes.
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Statement about who vouches for each side of an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventAuthentication {
    /// How the sender is authenticated to the receiver.
    pub sender: String,
    /// Whether the chain observation itself is signed by its source.
    pub observation_source: String,
}

/// One delivered event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    /// [`EVENT_SCHEMA`].
    pub schema: String,
    /// `<subscription>:<sequence>`, the idempotency key.
    pub delivery_id: String,
    /// The event's content digest. A different digest under the same id is a conflict.
    pub content_sha256: String,
    /// The monitor event.
    pub event: MonitorEvent,
    /// Plain-language reading.
    pub explanation: String,
    /// Always true: a retest needs a person's approval.
    pub retest_requires_human_approval: bool,
    /// What is and is not authenticated.
    pub authentication: EventAuthentication,
}

impl EventEnvelope {
    /// Wrap an event.
    pub fn new(event: &MonitorEvent) -> Self {
        Self {
            schema: EVENT_SCHEMA.into(),
            delivery_id: delivery_id(event),
            content_sha256: event.idempotency_key(),
            event: event.clone(),
            explanation: event.explain(),
            retest_requires_human_approval: true,
            authentication: EventAuthentication {
                sender: "hmac-sha256 over the body with a shared secret, checked by the receiver"
                    .into(),
                observation_source: "unauthenticated: read through an operator-configured RPC \
                                     endpoint, not signed by the chain source"
                    .into(),
            },
        }
    }

    /// The exact body bytes that are signed and sent.
    pub fn body(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// `<subscription>:<sequence>`.
pub fn delivery_id(event: &MonitorEvent) -> String {
    format!("{}:{}", event.subscription, event.sequence)
}

/// A shared secret that cannot be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SecretError {
    /// The file could not be read.
    #[error("secret file: {0}")]
    Unreadable(String),
    /// Shorter than [`MIN_SECRET_BYTES`] after trimming.
    #[error("the shared secret is shorter than {MIN_SECRET_BYTES} bytes")]
    TooShort,
}

/// Read a shared secret file: its contents with surrounding whitespace removed.
pub fn read_secret(path: &Path) -> Result<Vec<u8>, SecretError> {
    let text = std::fs::read_to_string(path).map_err(|e| SecretError::Unreadable(e.to_string()))?;
    let secret = text.trim().as_bytes().to_vec();
    if secret.len() < MIN_SECRET_BYTES {
        return Err(SecretError::TooShort);
    }
    Ok(secret)
}

/// `sha256=<hex>` over `body`.
pub fn sign_body(secret: &[u8], body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    format!("sha256={}", hex(hmac::sign(&key, body).as_ref()))
}

/// Check a signature header in constant time.
pub fn verify_body(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(digest) = header.strip_prefix("sha256=") else {
        return false;
    };
    let Some(tag) = decode_hex(digest) else {
        return false;
    };
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, secret), body, &tag).is_ok()
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

// ---- receiver side ----

/// What the receiver answered, as an HTTP status and a JSON body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    /// `accepted`, `duplicate`, `gap`, `conflict` or `rejected`.
    pub status: String,
    /// Highest sequence the receiver has recorded.
    pub last_sequence: u64,
    /// Why, for `gap`, `conflict` and `rejected`.
    pub reason: Option<String>,
}

/// Receiver state: restart-safe, JSON on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiverState {
    /// Highest sequence recorded.
    pub last_sequence: u64,
    /// Content digest recorded for each delivery id.
    pub seen: BTreeMap<String, String>,
}

impl ReceiverState {
    /// Read the state at `path`; a missing file is an empty state.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Write the state next to `path` and rename it into place.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let tmp = path.with_extension("tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?,
        )
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| e.to_string())
    }

    fn reply(&self, code: u16, status: &str, reason: Option<&str>) -> (u16, Ack) {
        (
            code,
            Ack {
                status: status.into(),
                last_sequence: self.last_sequence,
                reason: reason.map(str::to_owned),
            },
        )
    }

    /// Handle one request body and its signature header. Returns the HTTP status and the ack.
    /// State changes only for an authenticated, well-formed, in-order, unseen event.
    pub fn handle(&mut self, secret: &[u8], body: &[u8], signature: Option<&str>) -> (u16, Ack) {
        if !signature.is_some_and(|s| verify_body(secret, body, s)) {
            return self.reply(401, "rejected", Some("signature missing or invalid"));
        }
        let Ok(envelope) = serde_json::from_slice::<EventEnvelope>(body) else {
            return self.reply(400, "rejected", Some("not a monitor event envelope"));
        };
        if envelope.schema != EVENT_SCHEMA {
            return self.reply(400, "rejected", Some("unsupported schema"));
        }
        if envelope.delivery_id != delivery_id(&envelope.event)
            || envelope.content_sha256 != envelope.event.idempotency_key()
        {
            return self.reply(400, "rejected", Some("envelope does not match its event"));
        }
        let sequence = envelope.event.sequence;
        if let Some(known) = self.seen.get(&envelope.delivery_id) {
            return if *known == envelope.content_sha256 {
                self.reply(200, "duplicate", None)
            } else {
                self.reply(
                    409,
                    "conflict",
                    Some("same delivery id with different content"),
                )
            };
        }
        if sequence <= self.last_sequence {
            return self.reply(
                409,
                "conflict",
                Some("sequence already passed under another id"),
            );
        }
        // The first event a receiver sees may start anywhere: a consumer first seen after
        // pruning begins at the oldest retained event.
        if self.last_sequence != 0 && sequence != self.last_sequence + 1 {
            return self.reply(202, "gap", Some("events are missing before this one"));
        }
        self.seen
            .insert(envelope.delivery_id, envelope.content_sha256);
        self.last_sequence = sequence;
        self.reply(200, "accepted", None)
    }
}

// ---- sender side ----

/// Delivery settings for one loopback receiver.
#[derive(Debug, Clone)]
pub struct HttpSinkConfig {
    /// `http://127.0.0.1:PORT/path` (or `localhost`, `[::1]`). Anything else is refused unless
    /// `allow_non_loopback` is set.
    pub url: String,
    /// Shared secret.
    pub secret: Vec<u8>,
    /// Tries per event for transient failures.
    pub max_attempts: u32,
    /// Wait before the first retry; doubled each time.
    pub backoff: Duration,
    /// Connect, write and read timeout.
    pub timeout: Duration,
    /// Allow an `https` URL whose host is not loopback. Off by default. It never permits
    /// plaintext `http` to such a host: a remote receiver must use TLS.
    pub allow_non_loopback: bool,
    /// A PEM file of extra CA certificates to trust, for a private receiver. The web PKI roots
    /// stay trusted; certificate and hostname validation cannot be turned off.
    pub ca_file: Option<std::path::PathBuf>,
}

/// Why an event was not delivered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeliveryFailure {
    /// The URL is not usable here: not `http` or `https`, or a receiver that is not loopback
    /// without `https` and `allow_non_loopback`.
    NotLoopback,
    /// The TLS handshake failed (untrusted certificate, wrong hostname, expired, a bad CA file).
    /// Sending the same bytes again cannot help, so it is not retried.
    Tls {
        /// What the TLS library reported. Contains no secret.
        reason: String,
    },
    /// The receiver is missing events before this one.
    Gap {
        /// Highest sequence the receiver holds.
        last_sequence: u64,
    },
    /// The receiver holds a different event under the same id.
    Conflict,
    /// The receiver refused the signature or the envelope. Retrying cannot help.
    Rejected {
        /// HTTP status.
        status: u16,
    },
    /// Connection, timeout, 5xx or an unusable acknowledgement, after every attempt.
    Unavailable,
}

/// An [`EventSink`] that POSTs each event to a loopback receiver and waits for its ack.
pub struct HttpSink {
    config: HttpSinkConfig,
    /// Why the last refused event was refused.
    pub failure: Option<DeliveryFailure>,
    /// The receiver's last sequence from the most recent acknowledgement.
    pub last_ack: Option<u64>,
    /// Events acknowledged by this sink, counting a resend after a gap again.
    pub acked: usize,
    /// The receiver's `status` for the most recent acknowledged event: `accepted` or `duplicate`.
    pub last_status: Option<String>,
    /// Posts made for the most recent event, retries included.
    pub last_attempts: u32,
    tls: Option<std::sync::Arc<rustls::ClientConfig>>,
}

impl HttpSink {
    /// Create a sink; the URL is checked when delivering.
    pub fn new(config: HttpSinkConfig) -> Self {
        Self {
            config,
            failure: None,
            last_ack: None,
            acked: 0,
            last_status: None,
            last_attempts: 0,
            tls: None,
        }
    }
}

struct Target {
    /// Every address the host resolved to, in resolver order.
    addrs: Vec<SocketAddr>,
    /// `host:port` as written, for the `Host` header.
    host: String,
    /// The host alone, for certificate validation.
    server_name: String,
    path: String,
    https: bool,
    /// Every resolved address is loopback.
    loopback: bool,
}

/// Whether `url` is an `http` or `https` URL that resolves only to loopback addresses:
/// `Some(true)`; one that resolves somewhere else: `Some(false)`; anything else: `None`.
pub fn receiver_is_loopback(url: &str) -> Option<bool> {
    parse_target(url).map(|target| target.loopback)
}

fn parse_target(url: &str) -> Option<Target> {
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        (None, None) => return None,
    };
    let (authority, path) = rest.split_once('/').map_or((rest, "/"), |(a, p)| (a, p));
    let path = if path == "/" {
        "/".to_owned()
    } else {
        format!("/{path}")
    };
    let addr = authority.to_socket_addrs().ok()?.collect::<Vec<_>>();
    if addr.is_empty() {
        return None;
    }
    let server_name = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    Some(Target {
        loopback: addr.iter().all(|a| a.ip().is_loopback()),
        addrs: addr,
        host: authority.to_owned(),
        server_name,
        path,
        https,
        // Every resolved address must be loopback: no name can send an event off this machine.
    })
}

/// A TLS client configuration: the web PKI roots, plus the CA certificates in `ca_file`. There is
/// no way to switch certificate or hostname validation off.
fn tls_config(ca_file: Option<&Path>) -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).map_err(|e| format!("CA file {}: {e}", path.display()))?;
        let mut added = 0;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| format!("CA file {}: {e}", path.display()))?;
            roots
                .add(cert)
                .map_err(|e| format!("CA file {}: {e}", path.display()))?;
            added += 1;
        }
        if added == 0 {
            return Err(format!("CA file {} holds no certificate", path.display()));
        }
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(std::sync::Arc::new(config))
}

enum PostFailure {
    /// Connection, timeout or a response that cannot be read: worth another try.
    Transport,
    /// The TLS handshake was refused: another try cannot help.
    Tls(String),
}

fn read_response(stream: &mut dyn Read) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    while raw.len() < MAX_BODY_BYTES + 8192 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            // A peer that closes without a TLS close_notify after answering: use what arrived. A
            // truncated acknowledgement fails to parse and is retried.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(_) => return None,
        }
    }
    Some(raw)
}

fn post(
    target: &Target,
    config: &HttpSinkConfig,
    tls: Option<&std::sync::Arc<rustls::ClientConfig>>,
    body: &[u8],
    id: &str,
) -> Result<(u16, Vec<u8>), PostFailure> {
    let transport = |_| PostFailure::Transport;
    // A name such as `localhost` may resolve to several addresses; use the first that answers.
    let mut tcp = target
        .addrs
        .iter()
        .find_map(|addr| TcpStream::connect_timeout(addr, config.timeout).ok())
        .ok_or(PostFailure::Transport)?;
    tcp.set_read_timeout(Some(config.timeout))
        .map_err(transport)?;
    tcp.set_write_timeout(Some(config.timeout))
        .map_err(transport)?;
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{SIGNATURE_HEADER}: {}\r\n{DELIVERY_HEADER}: {id}\r\nConnection: close\r\n\r\n",
        target.path,
        target.host,
        body.len(),
        sign_body(&config.secret, body),
    );
    let raw = if let Some(tls) = tls.filter(|_| target.https) {
        let name = rustls::pki_types::ServerName::try_from(target.server_name.clone())
            .map_err(|e| PostFailure::Tls(e.to_string()))?;
        let mut conn = rustls::ClientConnection::new(tls.clone(), name)
            .map_err(|e| PostFailure::Tls(e.to_string()))?;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut tcp) {
                return Err(
                    match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
                        Some(tls_error) => PostFailure::Tls(tls_error.to_string()),
                        None => PostFailure::Transport,
                    },
                );
            }
        }
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream.write_all(head.as_bytes()).map_err(transport)?;
        stream.write_all(body).map_err(transport)?;
        stream.flush().map_err(transport)?;
        read_response(&mut stream)
    } else {
        tcp.write_all(head.as_bytes()).map_err(transport)?;
        tcp.write_all(body).map_err(transport)?;
        read_response(&mut tcp)
    }
    .ok_or(PostFailure::Transport)?;
    parse_response(&raw).ok_or(PostFailure::Transport)
}

fn parse_response(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let status: u16 = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    });
    let body = &raw[split + 4..];
    if chunked {
        return Some((status, decode_chunked(body)?));
    }
    Some((status, body.to_vec()))
}

/// Decode a `Transfer-Encoding: chunked` body. `None` when it is truncated or malformed, so the
/// caller treats the acknowledgement as unusable and retries rather than guessing.
fn decode_chunked(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&rest[..end]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[end + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2
            || &rest[size..size + 2] != b"\r\n"
            || out.len() + size > MAX_BODY_BYTES
        {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

impl EventSink for HttpSink {
    fn deliver(&mut self, event: &MonitorEvent) -> Result<(), SinkRefused> {
        self.failure = None;
        self.last_status = None;
        self.last_attempts = 0;
        let allowed = parse_target(&self.config.url).filter(|t| {
            // Plaintext only to loopback; a remote receiver needs TLS and an explicit allowance.
            t.loopback || (t.https && self.config.allow_non_loopback)
        });
        let Some(target) = allowed else {
            self.failure = Some(DeliveryFailure::NotLoopback);
            return Err(SinkRefused);
        };
        if target.https && self.tls.is_none() {
            match tls_config(self.config.ca_file.as_deref()) {
                Ok(config) => self.tls = Some(config),
                Err(reason) => {
                    self.failure = Some(DeliveryFailure::Tls { reason });
                    return Err(SinkRefused);
                }
            }
        }
        let envelope = EventEnvelope::new(event);
        let body = envelope.body();
        let mut wait = self.config.backoff;
        for attempt in 0..self.config.max_attempts.max(1) {
            if attempt > 0 {
                std::thread::sleep(wait);
                wait = wait.saturating_mul(2);
            }
            self.last_attempts = attempt + 1;
            let (status, response) = match post(
                &target,
                &self.config,
                self.tls.as_ref(),
                &body,
                &envelope.delivery_id,
            ) {
                Ok(answer) => answer,
                Err(PostFailure::Transport) => continue,
                Err(PostFailure::Tls(reason)) => {
                    self.failure = Some(DeliveryFailure::Tls { reason });
                    return Err(SinkRefused);
                }
            };
            let ack: Option<Ack> = serde_json::from_slice(&response).ok();
            match (status, ack) {
                (200, Some(ack)) if ack.last_sequence >= event.sequence => {
                    self.last_ack = Some(ack.last_sequence);
                    self.last_status = Some(ack.status);
                    self.acked += 1;
                    return Ok(());
                }
                (202, Some(ack)) => {
                    self.last_ack = Some(ack.last_sequence);
                    self.failure = Some(DeliveryFailure::Gap {
                        last_sequence: ack.last_sequence,
                    });
                    return Err(SinkRefused);
                }
                (409, _) => {
                    self.failure = Some(DeliveryFailure::Conflict);
                    return Err(SinkRefused);
                }
                // 404: no such subscription is registered there. 429: the receiver is refusing this
                // source after bad signatures. Neither is cured by sending the same bytes again.
                (400 | 401 | 403 | 404 | 429, _) => {
                    self.failure = Some(DeliveryFailure::Rejected { status });
                    return Err(SinkRefused);
                }
                // 5xx, or a 200 whose acknowledgement does not cover this event: try again.
                _ => {}
            }
        }
        self.failure = Some(DeliveryFailure::Unavailable);
        Err(SinkRefused)
    }
}

/// How a delivery run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeliveryOutcome {
    /// Every pending event was acknowledged.
    Complete {
        /// Events acknowledged in this run, counting resends after a gap.
        delivered: usize,
        /// Times a gap was recovered by rewinding.
        gaps_recovered: u32,
    },
    /// Stopped; the cursor stays before the refused event so a later run resumes there.
    Stopped {
        /// Events acknowledged in this run.
        delivered: usize,
        /// Why delivery stopped.
        failure: DeliveryFailure,
    },
    /// The receiver is missing events that were pruned and cannot be sent again.
    Unrecoverable {
        /// Highest sequence the receiver holds.
        receiver_last_sequence: u64,
    },
}

/// Deliver everything after `consumer`'s cursor to a loopback receiver, recovering from sequence
/// gaps by rewinding the cursor to the receiver's last sequence (at most `max_gap_recoveries`).
/// The caller saves the monitor afterwards.
pub fn deliver_to_receiver(
    monitor: &mut Monitor,
    consumer: &str,
    config: HttpSinkConfig,
    max_gap_recoveries: u32,
) -> Result<DeliveryOutcome, MonitorError> {
    let mut sink = HttpSink::new(config);
    let mut recovered = 0u32;
    loop {
        match monitor.deliver(consumer, &mut sink) {
            Ok(_) => {
                return Ok(DeliveryOutcome::Complete {
                    delivered: sink.acked,
                    gaps_recovered: recovered,
                });
            }
            Err(MonitorError::DeliveryRefused) => match sink.failure.clone() {
                Some(DeliveryFailure::Gap { last_sequence }) if recovered < max_gap_recoveries => {
                    match monitor.rewind_consumer(consumer, last_sequence) {
                        Ok(()) => recovered += 1,
                        Err(MonitorError::HistoryPruned | MonitorError::InvalidCursor) => {
                            return Ok(DeliveryOutcome::Unrecoverable {
                                receiver_last_sequence: last_sequence,
                            });
                        }
                        Err(e) => return Err(e),
                    }
                }
                failure => {
                    return Ok(DeliveryOutcome::Stopped {
                        delivered: sink.acked,
                        failure: failure.unwrap_or(DeliveryFailure::Unavailable),
                    });
                }
            },
            Err(e) => return Err(e),
        }
    }
}

// ---- freshness ----

/// Schema of the freshness document.
pub const FRESHNESS_SCHEMA: &str = "tokenscope-scan.monitor-freshness.v1";

/// Freshness of one subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubscriptionFreshness {
    /// Subscription id.
    pub subscription: String,
    /// Watched program.
    pub address: String,
    /// Freshness of the saved report.
    pub report_freshness: ReportFreshness,
    /// What that means.
    pub meaning: &'static str,
    /// Finalized slot of the last successful observation; `None` when never read.
    pub last_observed_slot: Option<u64>,
    /// Slots between that observation and `latest_finalized_slot`, when both are known.
    pub slots_since_observed: Option<u64>,
    /// True when the monitor has never read the program at a finalized slot: nothing is known.
    pub never_observed: bool,
}

/// What is authenticated and what is not, stated in monitoring outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceProvenance {
    /// The chain observations behind subscriptions and events.
    pub observation_source: &'static str,
    /// Delivery from this sender to a receiver.
    pub delivery: &'static str,
    /// The local monitor state these outputs are read from.
    pub state_file: &'static str,
}

/// The provenance of every monitoring output.
pub const SOURCE_PROVENANCE: SourceProvenance = SourceProvenance {
    observation_source: "unauthenticated RPC observation: read through an operator-configured endpoint, not signed by the chain source",
    delivery: "sender authenticated to the receiver by HMAC-SHA256 over each body; this does not authenticate the observation",
    state_file: "local file, not signed",
};

/// Freshness of every subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FreshnessReport {
    /// [`FRESHNESS_SCHEMA`].
    pub schema: &'static str,
    /// The caller-supplied finalized slot, if any.
    pub latest_finalized_slot: Option<u64>,
    /// One row per subscription.
    pub subscriptions: Vec<SubscriptionFreshness>,
    /// What is and is not authenticated.
    pub provenance: SourceProvenance,
    /// How to read the rows.
    pub note: &'static str,
}

/// Freshness of every subscription at a caller-supplied finalized slot. Reads no clock.
pub fn freshness(monitor: &Monitor, latest_finalized_slot: Option<u64>) -> FreshnessReport {
    let subscriptions = monitor
        .subscriptions()
        .iter()
        .map(|s| {
            let slot = s.known.observed_slot;
            let observed = (slot != 0).then_some(slot);
            SubscriptionFreshness {
                subscription: s.id.clone(),
                address: s.known.address.clone(),
                report_freshness: s.report_freshness,
                meaning: s.report_freshness.explain(),
                last_observed_slot: observed,
                slots_since_observed: observed
                    .zip(latest_finalized_slot)
                    .map(|(seen, latest)| latest.saturating_sub(seen)),
                never_observed: observed.is_none(),
            }
        })
        .collect();
    FreshnessReport {
        schema: FRESHNESS_SCHEMA,
        latest_finalized_slot,
        subscriptions,
        provenance: SOURCE_PROVENANCE,
        note: "Current means no tracked change was seen, not that behavior is unchanged. An unobserved subscription is unknown, never current.",
    }
}

/// [`freshness`] as a JSON value.
pub fn freshness_report(monitor: &Monitor, latest_finalized_slot: Option<u64>) -> Value {
    serde_json::to_value(freshness(monitor, latest_finalized_slot)).unwrap_or_default()
}

impl FreshnessReport {
    /// Plain text.
    pub fn render(&self) -> String {
        let mut o = String::from("# Monitor freshness\n\n");
        for s in &self.subscriptions {
            let seen = match (s.last_observed_slot, s.slots_since_observed) {
                (None, _) => "never observed".to_owned(),
                (Some(slot), None) => format!("last observed at slot {slot}"),
                (Some(slot), Some(age)) => format!("last observed at slot {slot}, {age} slots ago"),
            };
            o.push_str(&crate::visible(&format!(
                "- {} {}: {:?}, {seen}. {}",
                s.subscription, s.address, s.report_freshness, s.meaning
            )));
            o.push('\n');
        }
        if self.subscriptions.is_empty() {
            o.push_str("- no subscriptions\n");
        }
        o.push_str(&format!(
            "\nObservation source: {}\nDelivery: {}\nState: {}\n{}\n",
            self.provenance.observation_source,
            self.provenance.delivery,
            self.provenance.state_file,
            self.note
        ));
        o
    }
}

/// Schema of a delivery outcome document.
pub const DELIVERY_OUTCOME_SCHEMA: &str = "tokenscope-scan.delivery-outcome.v1";

impl DeliveryOutcome {
    /// `{schema, outcome, provenance}`, pretty-printed with a trailing newline.
    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": DELIVERY_OUTCOME_SCHEMA,
            "outcome": self,
            "provenance": SOURCE_PROVENANCE,
        }))
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

// ---- human-approved retest requests ----

/// Schema of the retest ledger.
pub const RETEST_SCHEMA: &str = "tokenscope-scan.retest-requests.v1";

/// State of a retest request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetestState {
    /// Waiting for a person.
    Pending,
    /// A named person approved. Scan still runs nothing: the approval is a record for whoever
    /// performs the retest.
    ApprovedNotRun,
    /// A named person declined.
    Declined,
}

/// One retest request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetestRequest {
    /// `<subscription>:<sequence>` of the event that prompted it.
    pub request_id: String,
    /// State.
    pub state: RetestState,
    /// Who decided, when decided.
    pub decided_by: Option<String>,
}

/// Why a retest operation failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RetestError {
    /// The event leaves the saved report current, so there is nothing to retest.
    #[error("the event does not make the saved report stale or unknown")]
    NotNeeded,
    /// The id is not in the ledger.
    #[error("no such request")]
    Unknown,
    /// Already decided.
    #[error("the request is already decided")]
    Decided,
    /// A decision needs a named person.
    #[error("a decision needs a named person")]
    NoApprover,
}

/// Ledger of retest requests, JSON on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetestLedger {
    /// [`RETEST_SCHEMA`].
    pub schema: String,
    /// Requests in creation order.
    pub requests: Vec<RetestRequest>,
}

impl Default for RetestLedger {
    fn default() -> Self {
        Self {
            schema: RETEST_SCHEMA.into(),
            requests: Vec::new(),
        }
    }
}

impl RetestLedger {
    /// Parse a saved ledger.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let ledger: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if ledger.schema != RETEST_SCHEMA {
            return Err("unsupported retest ledger schema".into());
        }
        Ok(ledger)
    }

    /// The ledger as pretty JSON with a trailing newline; its `schema` field names it.
    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Plain text.
    pub fn render(&self) -> String {
        let mut o = String::from("# Retest requests\n\n");
        for r in &self.requests {
            let state = match r.state {
                RetestState::Pending => "pending a person's decision",
                RetestState::ApprovedNotRun => "approved, not run by Scan",
                RetestState::Declined => "declined",
            };
            let by = r
                .decided_by
                .as_deref()
                .map(|p| format!(" by {p}"))
                .unwrap_or_default();
            o.push_str(&crate::visible(&format!("- {}: {state}{by}", r.request_id)));
            o.push('\n');
        }
        if self.requests.is_empty() {
            o.push_str("- none\n");
        }
        o
    }

    /// Record a pending request for an event. Idempotent per event.
    pub fn request(&mut self, event: &MonitorEvent) -> Result<&RetestRequest, RetestError> {
        if event.report_freshness == ReportFreshness::Current {
            return Err(RetestError::NotNeeded);
        }
        let id = delivery_id(event);
        let index = match self.requests.iter().position(|r| r.request_id == id) {
            Some(i) => i,
            None => {
                self.requests.push(RetestRequest {
                    request_id: id,
                    state: RetestState::Pending,
                    decided_by: None,
                });
                self.requests.len() - 1
            }
        };
        Ok(&self.requests[index])
    }

    /// A named person approves or declines a pending request.
    pub fn decide(&mut self, id: &str, person: &str, approve: bool) -> Result<(), RetestError> {
        if person.trim().is_empty() {
            return Err(RetestError::NoApprover);
        }
        let request = self
            .requests
            .iter_mut()
            .find(|r| r.request_id == id)
            .ok_or(RetestError::Unknown)?;
        if request.state != RetestState::Pending {
            return Err(RetestError::Decided);
        }
        request.state = if approve {
            RetestState::ApprovedNotRun
        } else {
            RetestState::Declined
        };
        request.decided_by = Some(person.trim().to_owned());
        Ok(())
    }
}
