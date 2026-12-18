//! Pilot assessment profile: fixed scoping checklist and fixed report layout.
//! Everything runs from the synthetic protocol fixture in `fixtures/pilot`.

use tokenscope_scan::{
    ScanReport,
    pilot::{PilotDisposition, PilotRetest, PilotScope, PilotScopeError, assess},
};

const SCOPE: &str = include_str!("../../../fixtures/pilot/scope.json");
const SCAN: &str = include_str!("../../../fixtures/pilot/scan.json");
const GOLDEN: &str = include_str!("../../../fixtures/pilot/report.md");

fn inputs() -> (PilotScope, ScanReport) {
    (
        PilotScope::from_json(SCOPE.as_bytes()).unwrap(),
        serde_json::from_str(SCAN).unwrap(),
    )
}

#[test]
fn fixture_is_synthetic_and_the_report_matches_the_checked_in_copy() {
    let (scope, scan) = inputs();
    assert!(scan.summary.starts_with("SYNTHETIC"));
    let report = assess(&scope, &scan).render();
    if std::env::var_os("PILOT_UPDATE_GOLDEN").is_some() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/pilot/report.md"
            ),
            &report,
        )
        .unwrap();
        return;
    }
    assert_eq!(report, GOLDEN);
}

#[test]
fn two_runs_of_the_same_input_are_byte_identical() {
    let (scope, scan) = inputs();
    let first = assess(&scope, &scan).render();
    // A second run from freshly parsed inputs, with list order and repeats changed in the scope.
    let mut scope2 = PilotScope::from_json(SCOPE.as_bytes()).unwrap();
    scope2.token_extensions.reverse();
    scope2.properties.reverse();
    scope2.properties.push(scope2.properties[0].clone());
    let scan2: ScanReport = serde_json::from_str(SCAN).unwrap();
    let second = assess(&scope2, &scan2).render();
    assert_eq!(first.as_bytes(), second.as_bytes());
}

#[test]
fn every_scope_item_appears_and_unsupported_ones_are_explicitly_unassessed() {
    let (scope, scan) = inputs();
    let report = assess(&scope, &scan);
    for name in scope.token_extensions.iter().chain(&scope.properties) {
        let item = report
            .items
            .iter()
            .find(|i| &i.name == name)
            .unwrap_or_else(|| panic!("{name} is missing from the report"));
        assert!(!item.detail.is_empty());
    }
    let disposition = |name: &str| {
        report
            .items
            .iter()
            .find(|i| i.name == name)
            .unwrap()
            .disposition
    };
    assert_eq!(disposition("TransferFeeConfig"), PilotDisposition::Assessed);
    assert_eq!(disposition("fee-accounting"), PilotDisposition::Assessed);
    assert_eq!(disposition("digest-match"), PilotDisposition::Assessed);
    for unchecked in [
        "ConfidentialTransferMint",
        "TransferHook",
        "FutureExtension",
        "no-loss-of-funds",
    ] {
        assert_eq!(
            disposition(unchecked),
            PilotDisposition::Unassessed,
            "{unchecked}"
        );
    }
    let text = report.render();
    assert!(text.contains("Their amounts are not covered"));
    assert_eq!(text.matches("[UNASSESSED]").count(), 4);
}

#[test]
fn layout_is_fixed_and_findings_link_to_evidence() {
    let (scope, scan) = inputs();
    let report = assess(&scope, &scan);
    let text = report.render();
    let headings: Vec<&str> = text.lines().filter(|l| l.starts_with("## ")).collect();
    assert_eq!(
        headings,
        [
            "## 1. Scope and pinned digest",
            "## 2. Assessed and not assessed",
            "## 3. Findings",
            "## 4. Limits",
            "## 5. Retest status",
        ]
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].evidence, "/autoscan/findings/0");
    assert!(text.contains(&format!(
        "scan report {} at /autoscan/findings/0",
        report.scan_report_sha256
    )));
}

#[test]
fn report_states_no_score_and_no_coverage_percentage() {
    let (scope, mut scan) = inputs();
    scan.autoscan.as_mut().unwrap().score = Some(73);
    let text = assess(&scope, &scan).render();
    assert!(!text.contains("73"));
    assert!(!text.to_lowercase().contains("score:"));
    assert!(text.contains("No coverage percentage is stated"));
}

#[test]
fn a_scan_of_another_address_leaves_everything_unassessed() {
    let (scope, mut scan) = inputs();
    scan.address = Some("11111111111111111111111111111113".into());
    let report = assess(&scope, &scan);
    assert!(!report.scan_matches_scope);
    assert!(
        report
            .items
            .iter()
            .all(|i| i.disposition == PilotDisposition::Unassessed)
    );
    assert!(report.findings.is_empty());
    assert!(
        report
            .render()
            .contains("Saved scan is of the scoped address: NO")
    );
}

#[test]
fn missing_or_unrun_checks_are_unassessed_or_inconclusive_never_silent() {
    let (scope, mut scan) = inputs();
    scan.autoscan = None;
    let report = assess(&scope, &scan);
    let fee = report
        .items
        .iter()
        .find(|i| i.name == "fee-accounting")
        .unwrap();
    assert_eq!(fee.disposition, PilotDisposition::Unassessed);
    assert!(fee.detail.contains("no automatic checks"));

    let (_, mut scan) = inputs();
    scan.autoscan.as_mut().unwrap().ran = false;
    let report = assess(&scope, &scan);
    let fee = report
        .items
        .iter()
        .find(|i| i.name == "TransferFeeConfig")
        .unwrap();
    assert_eq!(fee.disposition, PilotDisposition::Unassessed);

    let (_, mut scan) = inputs();
    for check in &mut scan.autoscan.as_mut().unwrap().checks {
        check.outcome = "prefix-reverted".into();
    }
    let report = assess(&scope, &scan);
    let fee = report
        .items
        .iter()
        .find(|i| i.name == "fee-accounting")
        .unwrap();
    assert_eq!(fee.disposition, PilotDisposition::Inconclusive);
}

#[test]
fn digest_and_retest_states_follow_the_pinned_digests() {
    let (mut scope, scan) = inputs();
    let observed = scan.program.as_ref().unwrap().elf_sha256.clone();
    assert_eq!(assess(&scope, &scan).retest, PilotRetest::DigestChanged);
    scope.prior_program_sha256 = Some(observed);
    assert_eq!(assess(&scope, &scan).retest, PilotRetest::DigestUnchanged);
    scope.prior_program_sha256 = None;
    assert_eq!(assess(&scope, &scan).retest, PilotRetest::NoPriorAssessment);

    scope.program_sha256 = Some("1".repeat(64));
    let text = assess(&scope, &scan).render();
    assert!(text.contains("MISMATCH"));

    scope.program_sha256 = None;
    let text = assess(&scope, &scan).render();
    assert!(text.contains("no digest was supplied"));
    assert!(text.contains("Pinned bytecode digest: none supplied"));
}

#[test]
fn invalid_scope_documents_are_rejected() {
    assert!(matches!(
        PilotScope::from_json(b"{}"),
        Err(PilotScopeError::Malformed(_))
    ));
    assert!(matches!(
        PilotScope::from_json(br#"{"program_id":"","program_sha256":null,"token_extensions":[],"properties":[],"prior_program_sha256":null}"#),
        Err(PilotScopeError::EmptyProgramId)
    ));
    assert!(matches!(
        PilotScope::from_json(br#"{"program_id":"x","program_sha256":"ABC","token_extensions":[],"properties":[],"prior_program_sha256":null}"#),
        Err(PilotScopeError::BadDigest("program_sha256"))
    ));
    assert!(matches!(
        PilotScope::from_json(br#"{"program_id":"x","program_sha256":null,"token_extensions":[],"properties":[],"prior_program_sha256":null,"extra":1}"#),
        Err(PilotScopeError::Malformed(_))
    ));
}
