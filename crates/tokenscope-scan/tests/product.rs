//! The product entry points give the same documents as the binaries' checked-in outputs.

use std::path::PathBuf;

use serde_json::Value;
use tokenscope_scan::product::{self, ProductError, ProductOutput};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

fn check(out: &ProductOutput) -> Value {
    let v: Value = serde_json::from_slice(&out.json).unwrap();
    assert_eq!(v["schema"], out.schema);
    assert!(!out.text.is_empty());
    v
}

#[test]
fn every_entry_point_matches_the_existing_outputs_and_names_its_schema() {
    let pilot = product::pilot_report(&read("pilot/scope.json"), &read("pilot/scan.json")).unwrap();
    check(&pilot);
    assert_eq!(pilot.json, read("provenance/pilot-report.json"));
    assert_eq!(pilot.text.as_bytes(), read("pilot/report.md"));

    let history = product::lifecycle_history(&read("lifecycle/history.json"), Some(200)).unwrap();
    check(&history);
    assert_eq!(history.json, read("lifecycle/report-assessed-200.json"));

    let doc = read("provenance/pilot-report.json");
    let same = product::lifecycle_compare(&doc, &doc).unwrap();
    assert_eq!(check(&same)["report"]["program_digest"], "unchanged");

    let compat = product::compat_report(&read("compat/scope.json")).unwrap();
    check(&compat);
    assert_eq!(compat.json, read("compat/report.json"));

    let signers = read("provenance/signers.json");
    let signed = read("provenance/signed-pilot-report.json");
    let ok = product::verify_signed(&signed, &signers, 2000).unwrap();
    assert_eq!(check(&ok)["authentication"]["state"], "authenticated");
    let unsigned = product::verify_signed(&doc, &signers, 2000).unwrap();
    assert_eq!(
        check(&unsigned)["authentication"]["state"],
        "unauthenticated"
    );
    let mut tampered: Value = serde_json::from_slice(&signed).unwrap();
    tampered["payload"]["report"]["retest"] = "digest_unchanged".into();
    let bad = product::verify_signed(tampered.to_string().as_bytes(), &signers, 2000).unwrap();
    assert_eq!(check(&bad)["authentication"]["state"], "rejected");
    assert!(bad.text.starts_with("REJECTED"));

    let fresh = product::monitor_freshness(&fixture("monitoring/state.json"), Some(1100)).unwrap();
    let v = check(&fresh);
    assert!(
        v["provenance"]["observation_source"]
            .as_str()
            .unwrap()
            .starts_with("unauthenticated RPC")
    );
    assert!(fresh.text.contains("unauthenticated RPC observation"));

    let ledger = br#"{"schema":"tokenscope-scan.retest-requests.v1","requests":[{"request_id":"sub-1:2","state":"approved_not_run","decided_by":"Pat"}]}"#;
    let out = product::retest_ledger(ledger).unwrap();
    check(&out);
    assert!(out.text.contains("approved, not run by Scan by Pat"));
}

#[test]
fn bad_or_refused_inputs_are_errors_not_empty_results() {
    assert!(matches!(
        product::monitor_freshness(&fixture("monitoring/none.json"), None),
        Err(ProductError::Input(_))
    ));
    assert!(matches!(
        product::retest_ledger(br#"{"schema":"x","requests":[]}"#),
        Err(ProductError::Input(_))
    ));
    let scan = String::from_utf8(read("pilot/scan.json"))
        .unwrap()
        .replace("SYNTHETIC", "REAL");
    assert!(matches!(
        product::pilot_report(&read("pilot/scope.json"), scan.as_bytes()),
        Err(ProductError::Refused(_))
    ));
    assert!(matches!(
        product::compat_report(b"{}"),
        Err(ProductError::Input(_))
    ));
}
