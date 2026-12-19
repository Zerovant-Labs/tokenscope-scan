//! Delivery that survives its own process being killed: `tokenscope-scan.delivery-state.v1`.
//!
//! [`crate::delivery::deliver_to_receiver`] saves the consumer cursor once, at the end. This
//! module delivers one event at a time and saves after each:
//!
//! 1. the ledger records the event as in flight (before any byte is sent),
//! 2. the receiver acknowledges it,
//! 3. the ledger records the acknowledgement, then the monitor cursor moves and is saved.
//!
//! A process killed anywhere in that sequence leaves a state the next run resumes from. The worst
//! case is that one event is sent again; the receiver answers `duplicate` and the ledger counts it
//! once. An acknowledgement is keyed by `delivery_id` and checked against `content_sha256`, so a
//! replayed delivery never raises the acknowledged count, and a different body under an
//! acknowledged id is a conflict.
//!
//! One process at a time owns a ledger and its monitor file: an advisory lock (released by the
//! operating system when a process dies) refuses a second one. Nothing here reads a clock.

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    EventSink, Monitor, MonitorError, MonitorEvent,
    delivery::{
        DeliveryFailure, DeliveryOutcome, EventEnvelope, HttpSink, HttpSinkConfig,
        SOURCE_PROVENANCE, SourceProvenance,
    },
    visible,
};

/// Schema of the persistent delivery state.
pub const DELIVERY_STATE_SCHEMA: &str = "tokenscope-scan.delivery-state.v1";
/// Largest ledger file read, in bytes.
pub const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;

/// One acknowledged delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckRecord {
    /// The event's content digest when it was acknowledged.
    pub content_sha256: String,
    /// What the receiver answered the first time: `accepted` or `duplicate`.
    pub first_receiver_status: String,
    /// True when an earlier run was killed with this event in flight, so the first
    /// acknowledgement followed a resend.
    pub resent_after_interruption: bool,
    /// Acknowledgements after the first. They never change the acknowledged count.
    pub replayed_acknowledgements: u64,
}

/// An event sent whose acknowledgement was not recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InFlight {
    /// `<subscription>:<sequence>`.
    pub delivery_id: String,
    /// The event's content digest.
    pub content_sha256: String,
}

/// Why a durable run did not start or could not continue.
#[derive(Debug, thiserror::Error)]
pub enum DurableError {
    /// Monitor state failed.
    #[error(transparent)]
    Monitor(#[from] MonitorError),
    /// The ledger could not be read, parsed or written.
    #[error("delivery state {path}: {reason}")]
    Ledger {
        /// The file.
        path: String,
        /// What went wrong.
        reason: String,
    },
    /// Another process holds the ledger.
    #[error("another delivery process holds {0}")]
    Locked(String),
    /// The ledger belongs to another consumer or receiver.
    #[error("the delivery state is for {0}, not the one requested")]
    Mismatch(String),
    /// A body differs from the one already acknowledged under the same id.
    #[error("{0} was acknowledged with different content")]
    Conflict(String),
}

fn ledger_error(path: &Path, reason: impl std::fmt::Display) -> DurableError {
    DurableError::Ledger {
        path: path.display().to_string(),
        reason: reason.to_string(),
    }
}

/// The persistent record of what one consumer has been sent to one receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryLedger {
    /// [`DELIVERY_STATE_SCHEMA`].
    pub schema: String,
    /// The monitor consumer.
    pub consumer: String,
    /// The receiver URL (a loopback URL; it carries no secret).
    pub receiver: String,
    /// Acknowledged deliveries by delivery id.
    pub acknowledged: BTreeMap<String, AckRecord>,
    /// Set while an event is being sent; still set at the start of a run means the last run died.
    pub in_flight: Option<InFlight>,
    /// Runs started.
    pub runs: u64,
    /// Runs that were found killed with an event in flight.
    pub interrupted_runs: u64,
    /// Sequence gaps recovered by rewinding.
    pub gap_recoveries: u64,
    /// Highest sequence the receiver reported holding.
    pub receiver_last_sequence: Option<u64>,
    /// How the last finished run ended: `complete`, `stopped` or `unrecoverable`.
    pub last_outcome: Option<String>,
    /// Why the last run stopped, if it did.
    pub last_failure: Option<DeliveryFailure>,
    /// The delivery id that was in flight when this run began. Not saved.
    #[serde(skip)]
    resumed_from: Option<String>,
}

impl DeliveryLedger {
    /// An empty ledger.
    pub fn new(consumer: &str, receiver: &str) -> Self {
        Self {
            schema: DELIVERY_STATE_SCHEMA.into(),
            consumer: consumer.into(),
            receiver: receiver.into(),
            acknowledged: BTreeMap::new(),
            in_flight: None,
            runs: 0,
            interrupted_runs: 0,
            gap_recoveries: 0,
            receiver_last_sequence: None,
            last_outcome: None,
            last_failure: None,
            resumed_from: None,
        }
    }

    /// Parse a saved ledger.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_LEDGER_BYTES {
            return Err("delivery state exceeds the size limit".into());
        }
        let ledger: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if ledger.schema != DELIVERY_STATE_SCHEMA {
            return Err("unsupported delivery state schema".into());
        }
        Ok(ledger)
    }

    /// Read the ledger at `path`; `None` when there is none yet.
    pub fn load(path: &Path) -> Result<Option<Self>, DurableError> {
        match std::fs::read(path) {
            Ok(bytes) => Self::from_json(&bytes)
                .map(Some)
                .map_err(|e| ledger_error(path, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ledger_error(path, e)),
        }
    }

    /// Write the ledger through a temporary file and make the rename durable.
    pub fn save(&self, path: &Path) -> Result<(), DurableError> {
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(".tmp");
        let write = || -> std::io::Result<()> {
            let mut file = File::create(&temporary)?;
            let mut bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
            bytes.push(b'\n');
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)?;
            if let Some(directory) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                File::open(directory)?.sync_all()?;
            }
            Ok(())
        };
        write().map_err(|e| ledger_error(path, e))
    }

    /// Record an acknowledgement. Returns true when it is the first for that id; a replay
    /// returns false and changes no count but its own.
    fn record_ack(
        &mut self,
        event: &MonitorEvent,
        receiver_status: &str,
    ) -> Result<bool, DurableError> {
        let envelope = EventEnvelope::new(event);
        let resent = self.resumed_from.as_deref() == Some(envelope.delivery_id.as_str());
        if resent {
            self.resumed_from = None;
        }
        self.in_flight = None;
        match self.acknowledged.get_mut(&envelope.delivery_id) {
            Some(known) if known.content_sha256 == envelope.content_sha256 => {
                known.replayed_acknowledgements += 1;
                Ok(false)
            }
            Some(_) => Err(DurableError::Conflict(envelope.delivery_id)),
            None => {
                self.acknowledged.insert(
                    envelope.delivery_id,
                    AckRecord {
                        content_sha256: envelope.content_sha256,
                        first_receiver_status: receiver_status.into(),
                        resent_after_interruption: resent,
                        replayed_acknowledgements: 0,
                    },
                );
                Ok(true)
            }
        }
    }

    /// The report a product surface renders.
    pub fn report(&self) -> DeliveryStateReport {
        DeliveryStateReport {
            schema: DELIVERY_STATE_SCHEMA,
            consumer: self.consumer.clone(),
            receiver: self.receiver.clone(),
            acknowledged: self.acknowledged.len(),
            highest_acknowledged: self
                .acknowledged
                .keys()
                .filter_map(|id| id.rsplit_once(':').and_then(|(_, n)| n.parse::<u64>().ok()))
                .max(),
            replayed_acknowledgements: self
                .acknowledged
                .values()
                .map(|a| a.replayed_acknowledgements)
                .sum(),
            resent_after_interruption: self
                .acknowledged
                .values()
                .filter(|a| a.resent_after_interruption)
                .count(),
            in_flight: self.in_flight.as_ref().map(|f| f.delivery_id.clone()),
            runs: self.runs,
            interrupted_runs: self.interrupted_runs,
            gap_recoveries: self.gap_recoveries,
            receiver_last_sequence: self.receiver_last_sequence,
            last_outcome: self.last_outcome.clone(),
            last_failure: self.last_failure.clone(),
            provenance: SOURCE_PROVENANCE,
            note: "An acknowledgement is counted once per delivery id however often it is replayed. \
                   In flight means a run was killed after sending and before recording the answer: \
                   the next run sends that event again and the receiver deduplicates it.",
        }
    }
}

/// The delivery state as a product surface shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeliveryStateReport {
    /// [`DELIVERY_STATE_SCHEMA`].
    pub schema: &'static str,
    /// The monitor consumer.
    pub consumer: String,
    /// The receiver URL.
    pub receiver: String,
    /// Distinct deliveries acknowledged.
    pub acknowledged: usize,
    /// Highest acknowledged sequence.
    pub highest_acknowledged: Option<u64>,
    /// Acknowledgements beyond the first for some id. Never added to `acknowledged`.
    pub replayed_acknowledgements: u64,
    /// Deliveries whose first acknowledgement followed a resend after a killed run.
    pub resent_after_interruption: usize,
    /// The delivery id in flight, when the last run died with one.
    pub in_flight: Option<String>,
    /// Runs started.
    pub runs: u64,
    /// Runs found killed.
    pub interrupted_runs: u64,
    /// Gap recoveries.
    pub gap_recoveries: u64,
    /// Highest sequence the receiver reported holding.
    pub receiver_last_sequence: Option<u64>,
    /// How the last finished run ended.
    pub last_outcome: Option<String>,
    /// Why it stopped, if it did.
    pub last_failure: Option<DeliveryFailure>,
    /// What is and is not authenticated.
    pub provenance: SourceProvenance,
    /// How to read the numbers.
    pub note: &'static str,
}

impl DeliveryStateReport {
    /// Pretty JSON with a trailing newline.
    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Plain text.
    pub fn render(&self) -> String {
        let mut o = String::from("# Delivery state\n\n");
        o.push_str(&visible(&format!(
            "- consumer {} to {}",
            self.consumer, self.receiver
        )));
        o.push('\n');
        let highest = self
            .highest_acknowledged
            .map_or("none".to_owned(), |n| n.to_string());
        o.push_str(&format!(
            "- acknowledged {} deliveries (highest sequence {highest}); receiver holds {}\n",
            self.acknowledged,
            self.receiver_last_sequence
                .map_or("unknown".to_owned(), |n| n.to_string())
        ));
        o.push_str(&format!(
            "- {} runs, {} found killed; {} resent after a kill; {} replayed acknowledgements not counted again; {} gap recoveries\n",
            self.runs,
            self.interrupted_runs,
            self.resent_after_interruption,
            self.replayed_acknowledgements,
            self.gap_recoveries
        ));
        if let Some(id) = &self.in_flight {
            o.push_str(&visible(&format!(
                "- in flight: {id} (the last run died before recording its answer; it is sent again)"
            )));
            o.push('\n');
        }
        match (&self.last_outcome, &self.last_failure) {
            (Some(outcome), Some(failure)) => {
                o.push_str(&format!("- last run: {outcome} ({failure:?})\n"));
            }
            (Some(outcome), None) => o.push_str(&format!("- last run: {outcome}\n")),
            (None, _) => o.push_str("- no run has finished\n"),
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

/// Exclusive ownership of a ledger and its monitor file, until dropped or the process dies.
pub struct DeliveryLock {
    _file: File,
}

impl DeliveryLock {
    /// Take the lock beside `ledger`, or fail if another process holds it.
    pub fn acquire(ledger: &Path) -> Result<Self, DurableError> {
        let mut path = ledger.as_os_str().to_owned();
        path.push(".lock");
        let path = PathBuf::from(path);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| ledger_error(&path, e))?;
        file.try_lock()
            .map_err(|_| DurableError::Locked(path.display().to_string()))?;
        Ok(Self { _file: file })
    }
}

/// Deliver everything the consumer has not been sent, saving the ledger and the monitor cursor
/// after every acknowledgement. Safe to kill at any point and run again.
///
/// A gap is recovered by rewinding to the receiver's last sequence, at most
/// `max_gap_recoveries` times. The ledger is created on the first run; later runs must name the
/// same consumer and receiver.
pub fn deliver_durable(
    monitor_path: &Path,
    ledger_path: &Path,
    consumer: &str,
    config: HttpSinkConfig,
    max_gap_recoveries: u32,
) -> Result<DeliveryOutcome, DurableError> {
    let _lock = DeliveryLock::acquire(ledger_path)?;
    let mut monitor = Monitor::load(monitor_path)?;
    // An invalid consumer name must not leave a ledger behind.
    monitor.next_pending(consumer)?;
    let mut ledger = match DeliveryLedger::load(ledger_path)? {
        Some(l) if l.consumer != consumer || l.receiver != config.url => {
            return Err(DurableError::Mismatch(format!(
                "{} {}",
                l.consumer, l.receiver
            )));
        }
        Some(l) => l,
        None => DeliveryLedger::new(consumer, &config.url),
    };
    ledger.runs += 1;
    // An event still in flight means the previous run was killed after it began sending.
    ledger.resumed_from = ledger.in_flight.as_ref().map(|f| f.delivery_id.clone());
    if ledger.resumed_from.is_some() {
        ledger.interrupted_runs += 1;
    }
    ledger.save(ledger_path)?;

    let mut sink = HttpSink::new(config);
    let mut delivered = 0usize;
    let mut recovered = 0u32;
    let outcome = loop {
        let Some(event) = monitor.next_pending(consumer)?.cloned() else {
            break DeliveryOutcome::Complete {
                delivered,
                gaps_recovered: recovered,
            };
        };
        let envelope = EventEnvelope::new(&event);
        ledger.in_flight = Some(InFlight {
            delivery_id: envelope.delivery_id.clone(),
            content_sha256: envelope.content_sha256.clone(),
        });
        ledger.save(ledger_path)?;
        if EventSink::deliver(&mut sink, &event).is_ok() {
            let status = sink.last_status.clone().unwrap_or_default();
            if ledger.record_ack(&event, &status)? {
                delivered += 1;
            }
            ledger.receiver_last_sequence = sink.last_ack;
            ledger.save(ledger_path)?;
            monitor.acknowledge(consumer, event.sequence)?;
            monitor.save(monitor_path)?;
            continue;
        }
        ledger.in_flight = None;
        ledger.receiver_last_sequence = sink.last_ack.or(ledger.receiver_last_sequence);
        match sink.failure.clone() {
            Some(DeliveryFailure::Gap { last_sequence }) if recovered < max_gap_recoveries => {
                match monitor.rewind_consumer(consumer, last_sequence) {
                    Ok(()) => {
                        recovered += 1;
                        ledger.gap_recoveries += 1;
                        ledger.save(ledger_path)?;
                        monitor.save(monitor_path)?;
                    }
                    Err(MonitorError::HistoryPruned | MonitorError::InvalidCursor) => {
                        break DeliveryOutcome::Unrecoverable {
                            receiver_last_sequence: last_sequence,
                        };
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            failure => {
                break DeliveryOutcome::Stopped {
                    delivered,
                    failure: failure.unwrap_or(DeliveryFailure::Unavailable),
                };
            }
        }
    };
    let (name, failure) = match &outcome {
        DeliveryOutcome::Complete { .. } => ("complete", None),
        DeliveryOutcome::Stopped { failure, .. } => ("stopped", Some(failure.clone())),
        DeliveryOutcome::Unrecoverable { .. } => ("unrecoverable", None),
    };
    ledger.last_outcome = Some(name.into());
    ledger.last_failure = failure;
    ledger.save(ledger_path)?;
    Ok(outcome)
}
