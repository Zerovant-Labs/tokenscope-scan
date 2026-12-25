//! Stable entry points for a product surface (CLI, TUI, reports): saved inputs in, a schema id,
//! the JSON document and the human rendering out. Each function calls the same code as the
//! matching binary, so callers need not duplicate parsing or rules. Nothing here runs a scan,
//! opens a connection or reads a clock.

use std::{io::Write, path::Path, time::Duration};

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

use crate::{
    Monitor, MonitorError, MonitorEvent, ScanReport, compat, delivery, durable, hex, lifecycle,
    pilot, provenance, r3::target, rpc::AccountSource, visible,
};

/// One rendered result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductOutput {
    /// Schema id of `json`.
    pub schema: &'static str,
    /// The JSON document, newline-terminated.
    pub json: Vec<u8>,
    /// The human rendering.
    pub text: String,
}

/// Why an entry point produced no result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProductError {
    /// An input could not be read or parsed.
    #[error("invalid input: {0}")]
    Input(String),
    /// The input is well formed but refused (not synthetic, or not comparable).
    #[error("refused: {0}")]
    Refused(String),
}

fn input(e: impl std::fmt::Display) -> ProductError {
    ProductError::Input(e.to_string())
}

fn refused(e: impl std::fmt::Display) -> ProductError {
    ProductError::Refused(e.to_string())
}

/// Pilot assessment of a saved synthetic scan. Schema [`pilot::PILOT_JSON_SCHEMA`].
/// Refuses a scan whose summary does not start with `SYNTHETIC`.
pub fn pilot_report(scope_json: &[u8], scan_json: &[u8]) -> Result<ProductOutput, ProductError> {
    let scope = pilot::PilotScope::from_json(scope_json).map_err(input)?;
    let scan: ScanReport = serde_json::from_slice(scan_json).map_err(input)?;
    if !scan.summary.starts_with("SYNTHETIC") {
        return Err(refused("the saved scan is not marked SYNTHETIC"));
    }
    let report = pilot::assess(&scope, &scan);
    Ok(ProductOutput {
        schema: pilot::PILOT_JSON_SCHEMA,
        json: report.to_json(),
        text: report.render(),
    })
}

/// Lifecycle analysis of a synthetic history. Schema [`lifecycle::LIFECYCLE_SCHEMA`].
pub fn lifecycle_history(
    history_json: &[u8],
    assessed_slot: Option<u64>,
) -> Result<ProductOutput, ProductError> {
    let history: lifecycle::UpgradeHistory = serde_json::from_slice(history_json).map_err(input)?;
    if !history.synthetic {
        return Err(refused("the history is not marked synthetic"));
    }
    let report = lifecycle::analyze_history(&history, assessed_slot).map_err(input)?;
    Ok(ProductOutput {
        schema: lifecycle::LIFECYCLE_SCHEMA,
        json: report.to_json(),
        text: report.render(),
    })
}

/// Comparison of two saved pilot report documents. Schema [`lifecycle::COMPARISON_SCHEMA`].
pub fn lifecycle_compare(
    earlier_json: &[u8],
    later_json: &[u8],
) -> Result<ProductOutput, ProductError> {
    let read = |bytes: &[u8]| {
        let value: Value = serde_json::from_slice(bytes).map_err(input)?;
        lifecycle::SavedPilotReport::from_value(value).map_err(input)
    };
    let comparison = lifecycle::compare_assessments(&read(earlier_json)?, &read(later_json)?)
        .map_err(refused)?;
    Ok(ProductOutput {
        schema: lifecycle::COMPARISON_SCHEMA,
        json: comparison.to_json(),
        text: comparison.render(),
    })
}

/// Authentication state of a saved report document at the caller's `now` (Unix seconds).
/// Schema [`provenance::VERIFICATION_SCHEMA`]. A rejected or unsigned document is a result, not
/// an error: read `authentication.state`.
pub fn verify_signed(
    document_json: &[u8],
    signers_json: &[u8],
    now: u64,
) -> Result<ProductOutput, ProductError> {
    let document: Value = serde_json::from_slice(document_json).map_err(input)?;
    let signers = provenance::Signers::from_json(signers_json).map_err(input)?;
    if !signers.synthetic {
        return Err(refused("the signers file is not marked synthetic"));
    }
    let verification = provenance::verify_report(&document, &signers, now);
    Ok(ProductOutput {
        schema: provenance::VERIFICATION_SCHEMA,
        json: verification.to_json(),
        text: verification.authentication.render(),
    })
}

/// Compatibility analysis of a synthetic scope. Schema [`compat::COMPAT_SCHEMA`].
pub fn compat_report(scope_json: &[u8]) -> Result<ProductOutput, ProductError> {
    let scope = compat::CompatScope::from_json(scope_json).map_err(|e| match e {
        compat::CompatError::NotSynthetic => refused(e),
        compat::CompatError::Malformed(_) => input(e),
    })?;
    let report = compat::analyze(&scope);
    Ok(ProductOutput {
        schema: compat::COMPAT_SCHEMA,
        json: report.to_json(),
        text: report.render(),
    })
}

/// Freshness of a saved monitor state. Schema [`delivery::FRESHNESS_SCHEMA`].
pub fn monitor_freshness(
    state: &Path,
    latest_finalized_slot: Option<u64>,
) -> Result<ProductOutput, ProductError> {
    // A missing file would load as an empty monitor and read as "nothing is stale".
    if !state.is_file() {
        return Err(input("no monitor state file at that path"));
    }
    monitor_freshness_bytes(&std::fs::read(state).map_err(input)?, latest_finalized_slot)
}

/// [`monitor_freshness`] on the saved state's bytes, for a caller that already holds them (a
/// read-only view). The same refusals apply; an empty input is an error, never an empty monitor.
pub fn monitor_freshness_bytes(
    state_json: &[u8],
    latest_finalized_slot: Option<u64>,
) -> Result<ProductOutput, ProductError> {
    if state_json.is_empty() {
        return Err(input("no monitor state"));
    }
    let monitor = Monitor::from_slice(state_json).map_err(input)?;
    let report = delivery::freshness(&monitor, latest_finalized_slot);
    let mut json = serde_json::to_vec_pretty(&report).map_err(input)?;
    json.push(b'\n');
    Ok(ProductOutput {
        schema: delivery::FRESHNESS_SCHEMA,
        json,
        text: report.render(),
    })
}

/// A saved retest-request ledger. Schema [`delivery::RETEST_SCHEMA`].
pub fn retest_ledger(ledger_json: &[u8]) -> Result<ProductOutput, ProductError> {
    let ledger = delivery::RetestLedger::from_json(ledger_json).map_err(input)?;
    Ok(ProductOutput {
        schema: delivery::RETEST_SCHEMA,
        json: ledger.to_json(),
        text: ledger.render(),
    })
}

/// The persistent delivery state of one consumer. Schema [`durable::DELIVERY_STATE_SCHEMA`].
/// Shows acknowledged deliveries (each counted once however often replayed), runs found killed,
/// the delivery in flight if any, and what is and is not authenticated.
pub fn delivery_state(ledger: &Path) -> Result<ProductOutput, ProductError> {
    // A missing ledger is an error, not an empty "nothing is pending" result.
    delivery_state_bytes(&std::fs::read(ledger).map_err(input)?)
}

/// [`delivery_state`] on the saved ledger's bytes.
pub fn delivery_state_bytes(ledger_json: &[u8]) -> Result<ProductOutput, ProductError> {
    let state = durable::DeliveryLedger::from_json(ledger_json).map_err(input)?;
    let report = state.report();
    Ok(ProductOutput {
        schema: durable::DELIVERY_STATE_SCHEMA,
        json: report.to_json(),
        text: report.render(),
    })
}

/// Resolve a TARGET-1 spec file and the files it names into a checked manifest. Schema
/// [`target::MANIFEST_SCHEMA`]. Callers that run the target use [`target::resolve`], which also
/// returns the bytes.
pub fn target_manifest(spec: &Path) -> Result<ProductOutput, ProductError> {
    use target::TargetError::{Malformed, TooLarge, Unreadable};
    let manifest = target::resolve(spec)
        .map_err(|e| match e {
            Malformed(_) | TooLarge(_) | Unreadable(_) => input(e),
            _ => refused(e),
        })?
        .manifest;
    Ok(ProductOutput {
        schema: target::MANIFEST_SCHEMA,
        json: manifest.to_json(),
        text: manifest.render(),
    })
}

// ---- operations: send, subscribe, poll, signing, subscription management, status ----
//
// Each takes explicit paths and an explicit source or secret file, reads no clock and opens no
// connection that the caller did not configure. Each result is a document with a versioned
// schema id and a text rendering, like the entry points above.

/// Schema of [`send`].
pub const SEND_SCHEMA: &str = "tokenscope-scan.send-result.v1";
/// Schema of [`subscribe`] and [`unsubscribe`].
pub const SUBSCRIPTION_CHANGE_SCHEMA: &str = "tokenscope-scan.subscription-change.v1";
/// Schema of [`poll`].
pub const POLL_SCHEMA: &str = "tokenscope-scan.poll-result.v1";
/// Schema of [`subscriptions`].
pub const SUBSCRIPTIONS_SCHEMA: &str = "tokenscope-scan.subscriptions.v1";
/// Schema of [`prune`].
pub const PRUNE_SCHEMA: &str = "tokenscope-scan.prune-result.v1";
/// Schema of [`delivery_status`].
pub const DELIVERY_STATUS_SCHEMA: &str = "tokenscope-scan.delivery-status.v1";
/// Schema of [`generate_dev_key`].
pub const DEV_KEY_SCHEMA: &str = "tokenscope-scan.dev-key.v1";
/// Schema of [`sign_report`]: the signed document itself.
pub const SIGNED_REPORT_SCHEMA: &str = provenance::SIGNED_REPORT_SCHEMA;

fn document(
    schema: &'static str,
    value: &Value,
    text: String,
) -> Result<ProductOutput, ProductError> {
    let mut json = serde_json::to_vec_pretty(value).map_err(input)?;
    json.push(b'\n');
    Ok(ProductOutput { schema, json, text })
}

/// Map a monitor failure: a refusal the caller can act on, or unreadable state.
fn monitor_error(e: MonitorError) -> ProductError {
    match e {
        MonitorError::ReportNotMonitorable
        | MonitorError::InvalidConfiguration
        | MonitorError::DuplicateSubscription
        | MonitorError::UnknownSubscription
        | MonitorError::TargetMismatch
        | MonitorError::HistoryFull
        | MonitorError::TooManySubscriptions
        | MonitorError::InvalidConsumer
        | MonitorError::TooManyConsumers => refused(e),
        other => input(other),
    }
}

/// Load a state that must already exist: a missing file would read as an empty monitor.
fn existing_monitor(state: &Path) -> Result<Monitor, ProductError> {
    if !state.is_file() {
        return Err(input("no monitor state file at that path"));
    }
    Monitor::load(state).map_err(monitor_error)
}

/// Largest report or document the operations accept from a caller, in bytes.
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

fn bounded(bytes: &[u8]) -> Result<&[u8], ProductError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(refused("the input exceeds the size limit"));
    }
    Ok(bytes)
}

/// Settings for [`send`].
#[derive(Debug, Clone)]
pub struct SendRequest<'a> {
    /// The saved monitor state holding the events to deliver.
    pub monitor_state: &'a Path,
    /// The delivery state file for this consumer and receiver (created on the first run).
    pub delivery_state: &'a Path,
    /// The consumer name whose cursor tracks what was delivered.
    pub consumer: &'a str,
    /// The receiver, `http(s)://HOST:PORT/PATH`. Plaintext `http` only to a loopback host; any
    /// other receiver needs `https` and `allow_non_loopback`.
    pub url: &'a str,
    /// File holding the shared secret (at least 32 bytes after trimming). Never printed.
    pub secret_file: &'a Path,
    /// Permit an `https` receiver that is not loopback. Off by default. It never permits
    /// plaintext `http` to a non-loopback host.
    pub allow_non_loopback: bool,
    /// A PEM file of extra CA certificates to trust, for a private receiver. The web PKI roots
    /// stay trusted. Certificate and hostname validation cannot be turned off.
    pub ca_file: Option<&'a Path>,
    /// Tries per event for transient failures.
    pub max_attempts: u32,
    /// Wait before the first retry; doubled each time.
    pub backoff: Duration,
}

impl<'a> SendRequest<'a> {
    /// A request for a loopback receiver with three attempts and a 200 ms first backoff.
    pub fn new(
        monitor_state: &'a Path,
        delivery_state: &'a Path,
        consumer: &'a str,
        url: &'a str,
        secret_file: &'a Path,
    ) -> Self {
        Self {
            monitor_state,
            delivery_state,
            consumer,
            url,
            secret_file,
            allow_non_loopback: false,
            ca_file: None,
            max_attempts: 3,
            backoff: Duration::from_millis(200),
        }
    }
}

/// Deliver the events the consumer has not been sent to the configured receiver. Schema
/// [`SEND_SCHEMA`]. The delivery is the durable one: it saves after every acknowledgement, so a
/// killed run resumes, and each delivery id is counted once. A stopped run is a result
/// (`outcome.state`), not an error. A receiver that is not loopback needs `https` and
/// `allow_non_loopback`; plaintext `http` to such a host is always refused. A certificate that
/// does not validate (untrusted, wrong hostname, expired) stops the run with `failure.kind` `tls`
/// and is not retried.
pub fn send(request: &SendRequest) -> Result<ProductOutput, ProductError> {
    if !request.url.starts_with("http://") && !request.url.starts_with("https://") {
        return Err(refused(
            "the receiver URL must start with http:// or https://",
        ));
    }
    // The URL is printed and saved in the delivery state, so it carries no credentials or query.
    if request.url.contains(['?', '#', '@']) || request.url.chars().any(char::is_control) {
        return Err(refused(
            "the receiver URL must not contain a query, fragment, credentials or control characters",
        ));
    }
    let loopback = match delivery::receiver_is_loopback(request.url) {
        Some(loopback) => loopback,
        None => return Err(input("the receiver URL is not a usable http URL")),
    };
    if !loopback && !request.url.starts_with("https://") {
        return Err(refused(
            "plaintext http is only allowed to a loopback receiver; a remote receiver needs https",
        ));
    }
    if !loopback && !request.allow_non_loopback {
        return Err(refused(
            "the receiver is not a loopback address; set allow_non_loopback to send there",
        ));
    }
    if !request.monitor_state.is_file() {
        return Err(input("no monitor state file at that path"));
    }
    let secret = delivery::read_secret(request.secret_file).map_err(input)?;
    let config = delivery::HttpSinkConfig {
        url: request.url.to_owned(),
        secret,
        max_attempts: request.max_attempts,
        backoff: request.backoff,
        timeout: Duration::from_secs(5),
        allow_non_loopback: request.allow_non_loopback,
        ca_file: request.ca_file.map(Path::to_path_buf),
    };
    let outcome = durable::deliver_durable(
        request.monitor_state,
        request.delivery_state,
        request.consumer,
        config,
        3,
    )
    .map_err(|e| match e {
        durable::DurableError::Locked(_)
        | durable::DurableError::Mismatch(_)
        | durable::DurableError::Conflict(_) => refused(e),
        other => input(other),
    })?;
    let ledger = durable::DeliveryLedger::load(request.delivery_state)
        .map_err(input)?
        .ok_or_else(|| input("the delivery state was not written"))?;
    let state = ledger.report();
    let headline = match &outcome {
        delivery::DeliveryOutcome::Complete {
            delivered,
            gaps_recovered,
        } => format!("complete: {delivered} newly acknowledged, {gaps_recovered} gaps recovered"),
        delivery::DeliveryOutcome::Stopped { delivered, failure } => {
            format!("stopped after {delivered} newly acknowledged: {failure:?}")
        }
        delivery::DeliveryOutcome::Unrecoverable {
            receiver_last_sequence,
        } => format!(
            "unrecoverable: the receiver holds up to sequence {receiver_last_sequence} and the events before it were pruned"
        ),
    };
    let value = json!({
        "schema": SEND_SCHEMA,
        "receiver": { "url": request.url, "loopback": loopback },
        "outcome": outcome,
        "delivery_state": state,
        "provenance": delivery::SOURCE_PROVENANCE,
    });
    let remote = if loopback {
        String::new()
    } else {
        "\nThis receiver is not loopback: it was reached over TLS with a validated certificate."
            .into()
    };
    let text = format!(
        "# Send\n\n- receiver {}\n- {headline}{remote}\n\n{}",
        visible(request.url),
        state.render()
    );
    document(SEND_SCHEMA, &value, text)
}

fn events_since(monitor: &Monitor, last: u64) -> Vec<MonitorEvent> {
    monitor.events_after(last).to_vec()
}

fn last_sequence(monitor: &Monitor) -> u64 {
    monitor.events_after(0).last().map_or(0, |e| e.sequence)
}

/// Start watching the program a saved report describes, reading it once through `source`. The
/// state at `state` is created if absent and saved. Schema [`SUBSCRIPTION_CHANGE_SCHEMA`]. A
/// report that is already out of date starts stale and the event that says so is returned.
/// `source` is the only thing read: pass a mock, or `rpc::HttpRpc::with_endpoint` for an endpoint
/// you configured.
pub fn subscribe(
    state: &Path,
    report_json: &[u8],
    configuration_accounts: &[String],
    source: &dyn AccountSource,
) -> Result<ProductOutput, ProductError> {
    let report: ScanReport = serde_json::from_slice(bounded(report_json)?).map_err(input)?;
    let mut monitor = Monitor::load(state).map_err(monitor_error)?;
    let before = last_sequence(&monitor);
    let id = monitor
        .subscribe(&report, configuration_accounts, source)
        .map_err(monitor_error)?;
    monitor.save(state).map_err(monitor_error)?;
    let row = monitor
        .subscriptions()
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| input("the subscription was not recorded"))?;
    let events = events_since(&monitor, before);
    let value = json!({
        "schema": SUBSCRIPTION_CHANGE_SCHEMA,
        "action": "added",
        "subscription": id,
        "address": row.known.address,
        "cluster": row.known.cluster,
        "report_freshness": row.report_freshness,
        "events": events,
        "provenance": delivery::SOURCE_PROVENANCE,
    });
    let mut text = format!(
        "# Subscription added\n\n- {id} watches {} ({:?}); report freshness {:?}\n",
        visible(&row.known.address),
        row.known.cluster,
        row.report_freshness
    );
    for event in &events {
        text.push_str(&visible(&format!("- {}\n", event.explain())));
    }
    text.push_str(&format!(
        "\nObservation source: {}\n",
        delivery::SOURCE_PROVENANCE.observation_source
    ));
    document(SUBSCRIPTION_CHANGE_SCHEMA, &value, text)
}

/// Read one subscription's program once through `source`, record what is new and save. Schema
/// [`POLL_SCHEMA`]. Nothing new learned is a result (`learned: false`), not an error.
pub fn poll(
    state: &Path,
    subscription: &str,
    source: &dyn AccountSource,
) -> Result<ProductOutput, ProductError> {
    let mut monitor = existing_monitor(state)?;
    let event = monitor
        .poll(subscription, source)
        .map_err(monitor_error)?
        .cloned();
    monitor.save(state).map_err(monitor_error)?;
    let freshness = monitor
        .subscriptions()
        .iter()
        .find(|s| s.id == subscription)
        .map(|s| s.report_freshness);
    let value = json!({
        "schema": POLL_SCHEMA,
        "subscription": subscription,
        "learned": event.is_some(),
        "event": event,
        "report_freshness": freshness,
        "provenance": delivery::SOURCE_PROVENANCE,
    });
    let text = match &event {
        Some(e) => visible(&format!(
            "# Poll {subscription}\n\n- {}\n- retesting needs a person's approval\n",
            e.explain()
        )),
        None => visible(&format!(
            "# Poll {subscription}\n\n- nothing new was learned; report freshness {freshness:?}\n"
        )),
    };
    document(POLL_SCHEMA, &value, text)
}

/// A saved state's bytes: the file must exist, as a missing one would read as an empty monitor.
fn read_state(state: &Path) -> Result<Vec<u8>, ProductError> {
    if !state.is_file() {
        return Err(input("no monitor state file at that path"));
    }
    std::fs::read(state).map_err(input)
}

/// A monitor from bytes held by the caller; empty input is an error, never an empty monitor.
fn monitor_from_bytes(state_json: &[u8]) -> Result<Monitor, ProductError> {
    if state_json.is_empty() {
        return Err(input("no monitor state"));
    }
    Monitor::from_slice(state_json).map_err(monitor_error)
}

/// The watched programs of a saved state. Schema [`SUBSCRIPTIONS_SCHEMA`].
pub fn subscriptions(state: &Path) -> Result<ProductOutput, ProductError> {
    subscriptions_bytes(&read_state(state)?)
}

/// [`subscriptions`] on the saved state's bytes, for a read-only view.
pub fn subscriptions_bytes(state_json: &[u8]) -> Result<ProductOutput, ProductError> {
    let monitor = monitor_from_bytes(state_json)?;
    let rows: Vec<Value> = monitor
        .subscriptions()
        .iter()
        .map(|s| {
            json!({
                "subscription": s.id,
                "address": s.known.address,
                "cluster": s.known.cluster,
                "report_freshness": s.report_freshness,
                "never_observed": s.known.observed_slot == 0,
                "configuration_accounts": s.configuration_accounts,
                "events": monitor
                    .events_after(0)
                    .iter()
                    .filter(|e| e.subscription == s.id)
                    .count(),
            })
        })
        .collect();
    let mut text = String::from("# Subscriptions\n\n");
    for (s, row) in monitor.subscriptions().iter().zip(&rows) {
        text.push_str(&visible(&format!(
            "- {} {} ({:?}): {:?}, {} config accounts, {} events{}\n",
            s.id,
            s.known.address,
            s.known.cluster,
            s.report_freshness,
            s.configuration_accounts.len(),
            row["events"],
            if s.known.observed_slot == 0 {
                ", never observed"
            } else {
                ""
            }
        )));
    }
    if rows.is_empty() {
        text.push_str("- no subscriptions\n");
    }
    let value = json!({ "schema": SUBSCRIPTIONS_SCHEMA, "subscriptions": rows });
    document(SUBSCRIPTIONS_SCHEMA, &value, text)
}

/// Stop watching a program; its past events stay. Schema [`SUBSCRIPTION_CHANGE_SCHEMA`].
pub fn unsubscribe(state: &Path, subscription: &str) -> Result<ProductOutput, ProductError> {
    let mut monitor = existing_monitor(state)?;
    monitor.unsubscribe(subscription).map_err(monitor_error)?;
    monitor.save(state).map_err(monitor_error)?;
    let value = json!({
        "schema": SUBSCRIPTION_CHANGE_SCHEMA,
        "action": "removed",
        "subscription": subscription,
        "remaining": monitor.subscriptions().len(),
        "note": "past events stay in the history",
    });
    let text = visible(&format!(
        "# Subscription removed\n\n- {subscription} is no longer watched; its past events stay; {} remain\n",
        monitor.subscriptions().len()
    ));
    document(SUBSCRIPTION_CHANGE_SCHEMA, &value, text)
}

/// Drop the events every consumer has received. Does nothing without consumers. Schema
/// [`PRUNE_SCHEMA`].
pub fn prune(state: &Path) -> Result<ProductOutput, ProductError> {
    let mut monitor = existing_monitor(state)?;
    let pruned = monitor.prune_delivered();
    monitor.save(state).map_err(monitor_error)?;
    let remaining = monitor.events_after(0).len();
    let consumers = monitor.consumers().count();
    let value = json!({
        "schema": PRUNE_SCHEMA,
        "pruned": pruned,
        "remaining_events": remaining,
        "consumers": consumers,
        "note": "only events every consumer has received are dropped; without consumers nothing is",
    });
    let text = format!(
        "# Prune\n\n- {pruned} events dropped, {remaining} remain, {consumers} consumers\n"
    );
    document(PRUNE_SCHEMA, &value, text)
}

/// Status of the subscriptions and the consumers of a saved state, with the delivery state when
/// `ledger` names one that exists. Schema [`DELIVERY_STATUS_SCHEMA`].
pub fn delivery_status(state: &Path, ledger: Option<&Path>) -> Result<ProductOutput, ProductError> {
    let state_json = read_state(state)?;
    let ledger_json = match ledger {
        Some(path) if path.is_file() => Some(std::fs::read(path).map_err(input)?),
        _ => None,
    };
    delivery_status_bytes(&state_json, ledger_json.as_deref())
}

/// [`delivery_status`] on the saved state's bytes and, when there is one, the ledger's bytes.
pub fn delivery_status_bytes(
    state_json: &[u8],
    ledger_json: Option<&[u8]>,
) -> Result<ProductOutput, ProductError> {
    let monitor = monitor_from_bytes(state_json)?;
    let latest = last_sequence(&monitor);
    let freshness = delivery::freshness(&monitor, None);
    let consumers: Vec<Value> = monitor
        .consumers()
        .map(|(name, cursor)| {
            json!({
                "consumer": name,
                "cursor": cursor,
                "pending": monitor.events_after(cursor).len(),
            })
        })
        .collect();
    let delivery_state = match ledger_json {
        Some(bytes) => Some(
            durable::DeliveryLedger::from_json(bytes)
                .map_err(input)?
                .report(),
        ),
        None => None,
    };
    let value = json!({
        "schema": DELIVERY_STATUS_SCHEMA,
        "latest_sequence": latest,
        "subscriptions": freshness.subscriptions,
        "consumers": consumers,
        "delivery_state": delivery_state,
        "provenance": delivery::SOURCE_PROVENANCE,
    });
    let mut text = format!("# Delivery status\n\n- latest event sequence {latest}\n");
    for c in &consumers {
        text.push_str(&visible(&format!(
            "- consumer {} at {}, {} pending\n",
            c["consumer"].as_str().unwrap_or_default(),
            c["cursor"],
            c["pending"]
        )));
    }
    if consumers.is_empty() {
        text.push_str("- no consumer has been delivered to\n");
    }
    text.push('\n');
    text.push_str(&freshness.render());
    match &delivery_state {
        Some(s) => {
            text.push('\n');
            text.push_str(&s.render());
        }
        None => text.push_str("\nNo delivery state file: nothing has been sent from here yet.\n"),
    }
    document(DELIVERY_STATUS_SCHEMA, &value, text)
}

/// A development key id: `synthetic-` then letters, digits, `.`, `_` or `-`, at most 64 bytes.
fn dev_key_id(key_id: &str) -> Result<(), ProductError> {
    if key_id.len() > 64
        || !key_id.starts_with("synthetic-")
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(refused(
            "a development key id starts with `synthetic-` and uses letters, digits, `.`, `_` or `-`",
        ));
    }
    Ok(())
}

/// Wrap a saved report document in a signed envelope with a development key. Schema
/// [`SIGNED_REPORT_SCHEMA`]; `json` is the signed document. `seed_file` must start with the line
/// `SYNTHETIC` and `key_id` with `synthetic-`: a production identity is refused. `signed_at` is
/// the caller's Unix seconds (nothing here reads a clock). Verify it with [`verify_signed`] and
/// a signers file marked synthetic.
pub fn sign_report(
    report_json: &[u8],
    key_id: &str,
    seed_file: &Path,
    signed_at: u64,
) -> Result<ProductOutput, ProductError> {
    dev_key_id(key_id)?;
    let seed = provenance::read_synthetic_seed(seed_file).map_err(refused)?;
    let report: Value = serde_json::from_slice(bounded(report_json)?).map_err(input)?;
    let signed = provenance::sign_report(report, key_id, &seed, signed_at).map_err(input)?;
    let digest = signed["provenance"]["payload_sha256"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let text = visible(&format!(
        "# Signed report\n\n- signed with development key {key_id} at {signed_at}; payload sha256 {digest}\n- SYNTHETIC identity: this shows a development key signed these bytes. It is not a production publisher and is refused by any verifier that expects one.\n"
    ));
    document(SIGNED_REPORT_SCHEMA, &signed, text)
}

/// Create a synthetic development key: a seed file (mode 0600, first line `SYNTHETIC`) that must
/// not exist yet, and the public half to list in a signers file marked `"synthetic": true`.
/// Schema [`DEV_KEY_SCHEMA`]. The seed is never printed.
pub fn generate_dev_key(seed_file: &Path, key_id: &str) -> Result<ProductOutput, ProductError> {
    dev_key_id(key_id)?;
    let mut seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| input("no randomness available"))?;
    let seed_hex = hex(&seed);
    let public_key = provenance::public_key_hex(&seed_hex)
        .ok_or_else(|| input("could not derive the public key"))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(seed_file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            refused("the seed file already exists; it is never overwritten")
        } else {
            input(format!("{}: {e}", seed_file.display()))
        }
    })?;
    file.write_all(format!("SYNTHETIC\n{seed_hex}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(input)?;
    let entry = json!({
        "key_id": key_id,
        "signer": "Synthetic Development Key",
        "public_key": public_key,
        "not_before": 0,
        "not_after": null,
        "revoked_at": null,
    });
    let value = json!({
        "schema": DEV_KEY_SCHEMA,
        "synthetic": true,
        "key_id": key_id,
        "public_key": public_key,
        "seed_file": seed_file.display().to_string(),
        "signers_entry": entry,
        "warning": "SYNTHETIC development key. It has no owner and no authority. List it only in a signers file marked \"synthetic\": true; a verifier refuses such a file as a production identity.",
    });
    let text = visible(&format!(
        "# Development key\n\n- key {key_id}, public key {public_key}\n- seed written to {} (owner-only); it is never printed\n- SYNTHETIC: no owner, no authority. Add the signers_entry to a signers file with \"synthetic\": true.\n",
        seed_file.display()
    ));
    document(DEV_KEY_SCHEMA, &value, text)
}
