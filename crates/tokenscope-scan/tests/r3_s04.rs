//! R3 S04: eligible assessments of the owned share-ledger target on the Mollusk backend.

use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokenscope_adapter::r3::properties::{
    InstalledAdapters, PropertyPreset, PropertyRegistry, ReasonCode, Verdict,
};
use tokenscope_executor::r3::{mollusk::MolluskBackend, progress::Discard};
use tokenscope_model::{
    evidence_view::Evidence,
    r3::execution_v2::{ExecutionControl, ExecutionLimits},
};
use tokenscope_scan::r3::{
    eligibility::{self, Assessment, Source},
    local,
    target::{self, ResolvedTarget, TransactionVersion},
};

const LOCK: &[u8] = include_bytes!("../../../Cargo.lock");
const LEDGER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/r3/share-ledger/target.json"
);
const CEILING: u64 = 1_400_000;

struct Go;

impl ExecutionControl for Go {
    fn cancellation_requested(&self) -> bool {
        false
    }
    fn remaining_ms(&self) -> u64 {
        u64::MAX
    }
}

fn property(
    id: &str,
    step: Option<&str>,
    outcome: &str,
    needs: &[(&str, &str)],
    capabilities: &[&str],
    holds: Value,
) -> Value {
    let needs: Vec<Value> = needs
        .iter()
        .map(|(field, kind)| {
            let value = match *kind {
                "lamports" => json!({"type": "integer", "unit": "lamports"}),
                kind => json!({"type": kind}),
            };
            json!({"field": field, "value": value})
        })
        .collect();
    json!({
        "descriptor": {
            "id": id, "version": "1", "title": id, "step": step, "expected_outcome": outcome,
            "needs": needs, "capabilities": capabilities,
            "severity": {"impact": "low", "rationale": "test"},
            "confidence": {"level": "high", "rationale": "test"},
            "limitations": [],
        },
        "check": {"kind": "expression", "when": null, "holds": holds},
    })
}

fn registry(properties: Vec<Value>) -> PropertyRegistry {
    let preset = json!({
        "schema": "tokenscope.property.v1", "schema_version": 1, "kind": "preset",
        "id": "ledger", "version": "1", "properties": properties,
    });
    let preset = PropertyPreset::from_json(preset.to_string().as_bytes()).unwrap();
    let mut registry = PropertyRegistry::default();
    registry
        .add_preset(preset, &InstalledAdapters::none())
        .unwrap();
    registry
}

fn data(operator: &str) -> Value {
    json!({
        "op": "compare", "operator": operator,
        "left": {"op": "field", "path": "account.reported.data_sha256.after"},
        "right": {"op": "field", "path": "account.reported.data_sha256.before"},
    })
}

fn properties() -> PropertyRegistry {
    let reported = [
        ("account.reported.data_sha256.after", "digest"),
        ("account.reported.data_sha256.before", "digest"),
    ];
    let succeeded = [("execution.succeeded", "boolean")];
    let ran = json!({"op": "field", "path": "execution.succeeded"});
    registry(vec![
        property(
            "a.reported-changes",
            None,
            "executed",
            &reported,
            &[],
            data("ne"),
        ),
        // The negative control of the property above.
        property(
            "b.reported-unchanged",
            None,
            "executed",
            &reported,
            &[],
            data("eq"),
        ),
        property(
            "c.zero-is-rejected",
            Some("zero-amount"),
            "rejected",
            &succeeded,
            &[],
            json!({"op": "not", "arg": ran}),
        ),
        property(
            "d.needs-fees",
            None,
            "either",
            &succeeded,
            &["fees"],
            ran.clone(),
        ),
        property(
            "e.unknown-account",
            None,
            "either",
            &[("account.vault.exists.after", "boolean")],
            &[],
            json!({"op": "field", "path": "account.vault.exists.after"}),
        ),
        property(
            "f.no-such-step",
            Some("deposit"),
            "either",
            &succeeded,
            &[],
            ran,
        ),
    ])
}

fn backend(target: &ResolvedTarget) -> MolluskBackend {
    let (_, blobs) = local::fixture(target).unwrap();
    let lock = format!("{:x}", Sha256::digest(LOCK));
    MolluskBackend::new(blobs, Some(&lock)).unwrap()
}

fn assess(target: &ResolvedTarget, properties: &PropertyRegistry) -> Assessment {
    eligibility::assess(
        target,
        &mut backend(target),
        properties,
        &ExecutionLimits::local(CEILING),
        &Go,
        &Discard,
    )
    .unwrap()
}

fn spec() -> Value {
    serde_json::from_slice(&std::fs::read(LEDGER).unwrap()).unwrap()
}

fn resolve(spec: &Value) -> ResolvedTarget {
    let root = Path::new(LEDGER).parent().unwrap();
    target::resolve_in(spec.to_string().as_bytes(), root).unwrap()
}

/// `property case source code` of every omission.
fn omitted(assessment: &Assessment) -> Vec<(String, Option<&str>, Source, ReasonCode)> {
    assessment
        .omissions
        .iter()
        .map(|o| {
            (
                o.property.to_string(),
                o.case.as_deref(),
                o.source,
                o.reason.code,
            )
        })
        .collect()
}

#[test]
fn the_owned_control_executes_and_each_omission_has_a_reason() {
    let ledger = resolve(&spec());
    let properties = properties();
    let found = assess(&ledger, &properties);

    let names: Vec<&str> = found.cases.iter().map(|c| c.case.as_str()).collect();
    assert_eq!(names, ["plain", "adjusted", "zero-amount"]);
    for case in &found.cases[..2] {
        assert!(matches!(case.observation_sha256, Evidence::Observed { .. }));
        let verdicts: Vec<&Verdict> = case.results.iter().map(|r| &r.verdict).collect();
        assert!(
            matches!(verdicts[..], [Verdict::Held, Verdict::Violated { .. }]),
            "{verdicts:?}"
        );
        // The observed values are the evidence.
        assert!(
            case.results[0]
                .reads
                .iter()
                .all(|r| r.value.value().is_some())
        );
    }
    assert_eq!(
        (found.score.held, found.score.violated, found.score.percent),
        (3, 2, Some(60))
    );

    let omissions = omitted(&found);
    let of = |id: &str| -> Vec<_> { omissions.iter().filter(|o| o.0 == id).collect() };
    for case in ["plain", "adjusted", "zero-amount"] {
        assert!(of("d.needs-fees").iter().any(|o| {
            (o.1, o.2, o.3)
                == (
                    Some(case),
                    Source::Backend,
                    ReasonCode::CapabilityUnavailable,
                )
        }));
        assert!(of("e.unknown-account").iter().any(|o| {
            (o.1, o.2, o.3) == (Some(case), Source::Declaration, ReasonCode::NotObserved)
        }));
    }
    for id in ["a.reported-changes", "b.reported-unchanged"] {
        assert_eq!(
            of(id),
            [&(
                id.to_string(),
                Some("zero-amount"),
                Source::Observation,
                ReasonCode::TransactionRejected
            )]
        );
    }
    assert_eq!(
        of("f.no-such-step"),
        [&(
            "f.no-such-step".to_string(),
            None,
            Source::Target,
            ReasonCode::CallSelectorMismatch
        )]
    );
    assert!(of("c.zero-is-rejected").is_empty());

    // Replay: a new backend gives an equal record.
    assert_eq!(assess(&ledger, &properties), found);
}

#[test]
fn source_is_optional_and_accounts_need_a_declaration() {
    let properties = properties();
    let full = assess(&resolve(&spec()), &properties);

    let mut binary = spec();
    binary["source"] = Value::Null;
    let binary = assess(&resolve(&binary), &properties);
    assert_eq!(binary.score, full.score);
    assert_ne!(binary.target_sha256, full.target_sha256);

    let mut no_idl = spec();
    no_idl["declaration"] = Value::Null;
    let no_idl = assess(&resolve(&no_idl), &properties);
    for id in ["a.reported-changes", "b.reported-unchanged"] {
        let sources: Vec<Source> = omitted(&no_idl)
            .iter()
            .filter(|o| o.0 == id)
            .map(|o| o.2)
            .collect();
        assert_eq!(sources, [Source::Declaration; 3]);
    }
    // Only the rejection property needs no account.
    assert_eq!(
        (no_idl.score.held, no_idl.score.percent, no_idl.cases.len()),
        (1, Some(100), 1)
    );
}

#[test]
fn a_name_for_two_addresses_is_not_used() {
    let mut ledger = resolve(&spec());
    let first = &mut ledger.manifest.transactions[0];
    let mut swapped = first.transaction.instructions[0].clone();
    swapped.accounts.reverse();
    first.transaction.instructions.push(swapped);
    first.matched.push(first.matched[0].clone());

    let plan = eligibility::plan(&ledger, &backend(&ledger), &properties(), CEILING).unwrap();
    assert!(plan.cases[0].labels.is_empty());
    assert!(!plan.cases[1].labels.is_empty());
    assert!(plan.omissions.iter().any(|o| {
        o.property.to_string() == "a.reported-changes"
            && o.case.as_deref() == Some("plain")
            && o.source == Source::Declaration
    }));
}

#[test]
fn what_cannot_run_has_no_score() {
    let properties = properties();

    let mut v0 = resolve(&spec());
    for transaction in &mut v0.manifest.transactions {
        transaction.transaction.version = TransactionVersion::V0;
    }
    let mut short = spec();
    short["accounts"].as_array_mut().unwrap().remove(0);

    for (target, source) in [(v0, Source::Backend), (resolve(&short), Source::Fixture)] {
        let found = assess(&target, &properties);
        assert!(found.cases.is_empty());
        assert_eq!((found.score.held, found.score.percent), (0, None));
        assert!(
            omitted(&found)
                .iter()
                .filter(|o| o.1.is_some())
                .all(|o| o.2 == source),
            "{:?}",
            found.omissions
        );
    }

    // A setup that the backend refuses at preparation keeps the reason of the backend.
    let found = eligibility::assess(
        &resolve(&spec()),
        &mut backend(&resolve(&spec())),
        &properties,
        &ExecutionLimits {
            max_accounts: 0,
            ..ExecutionLimits::local(CEILING)
        },
        &Go,
        &Discard,
    )
    .unwrap();
    assert_eq!(found.score.percent, None);
    assert!(
        found
            .cases
            .iter()
            .flat_map(|c| &c.results)
            .all(|r| !r.verdict.is_decided())
    );
}
