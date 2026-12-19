//! Stable entry points for a product surface (CLI, TUI, reports): saved inputs in, a schema id,
//! the JSON document and the human rendering out. Each function calls the same code as the
//! matching binary, so callers need not duplicate parsing or rules. Nothing here runs a scan,
//! opens a connection or reads a clock.

use std::path::Path;

use serde_json::Value;

use crate::{Monitor, ScanReport, compat, delivery, durable, lifecycle, pilot, provenance};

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
    let monitor = Monitor::load(state).map_err(input)?;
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
    let bytes = std::fs::read(ledger).map_err(input)?;
    let state = durable::DeliveryLedger::from_json(&bytes).map_err(input)?;
    let report = state.report();
    Ok(ProductOutput {
        schema: durable::DELIVERY_STATE_SCHEMA,
        json: report.to_json(),
        text: report.render(),
    })
}
