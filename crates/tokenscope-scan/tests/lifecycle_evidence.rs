//! Program lifecycle analysis and report authenticity, on synthetic fixtures.

use std::process::Command;

use serde_json::{Value, json};
use tokenscope_scan::{
    ReportFreshness, ScanReport,
    lifecycle::{
        AuthorityChange, ComparisonError, LifecycleError, LifecycleEvent, SavedPilotReport,
        UpgradeHistory, analyze_history, compare_assessments,
    },
    pilot::{PilotScope, assess},
    provenance::{Authentication, RejectReason, Signers, SignersError, sign_report, verify_report},
};

const HISTORY: &str = include_str!("../../../fixtures/lifecycle/history.json");
const REPORT_200: &str = include_str!("../../../fixtures/lifecycle/report-assessed-200.json");
const SIGNERS: &str = include_str!("../../../fixtures/provenance/signers.json");
const PILOT_DOC: &str = include_str!("../../../fixtures/provenance/pilot-report.json");
const SIGNED: &str = include_str!("../../../fixtures/provenance/signed-pilot-report.json");
const SCOPE: &str = include_str!("../../../fixtures/pilot/scope.json");
const SCAN: &str = include_str!("../../../fixtures/pilot/scan.json");

fn seed(n: &str) -> String {
    n.repeat(32)
}

const A: &str = "synthetic-publisher-2026a";
const B: &str = "synthetic-publisher-2026b";

fn history() -> UpgradeHistory {
    serde_json::from_str(HISTORY).unwrap()
}

fn signers() -> Signers {
    Signers::from_json(SIGNERS.as_bytes()).unwrap()
}

fn doc() -> Value {
    serde_json::from_str(PILOT_DOC).unwrap()
}

fn reason(v: &Value, signers: &Signers, now: u64) -> Authentication {
    verify_report(v, signers, now).authentication
}

// ---- lifecycle ----

#[test]
fn history_reports_each_kind_of_change_and_marks_unknown_as_unknown() {
    let report = analyze_history(&history(), None).unwrap();
    assert_eq!(report.steps.len(), 3);
    assert!(matches!(
        report.steps[0].events[..],
        [LifecycleEvent::AuthorityChanged {
            change: AuthorityChange::Transferred,
            ..
        }]
    ));
    // The digest change explains the new deployment slot, so no separate redeploy event.
    assert!(matches!(
        report.steps[1].events[..],
        [LifecycleEvent::DigestChanged { .. }]
    ));
    assert_eq!(report.steps[1].indeterminate.len(), 1);
    assert!(matches!(
        report.steps[2].events[..],
        [LifecycleEvent::AuthorityChanged {
            change: AuthorityChange::Renounced,
            ..
        }]
    ));
    assert!(report.assessment.is_none());
}

#[test]
fn assessment_standing_is_stale_current_or_unknown_and_never_silently_current() {
    let h = history();
    let stale = analyze_history(&h, Some(200)).unwrap().assessment.unwrap();
    assert_eq!(stale.freshness, ReportFreshness::Stale);
    assert_eq!(stale.slots_since_assessed, 200);
    assert_eq!(stale.invalidating.len(), 2);

    // Positive control: at the latest observation nothing has followed it.
    let latest = analyze_history(&h, Some(400)).unwrap().assessment.unwrap();
    assert_eq!(latest.freshness, ReportFreshness::Current);

    // Negative control: only an unavailable field after the assessment gives unknown.
    let mut unknown = h.clone();
    unknown.observations.truncate(3);
    unknown.observations[2].elf_sha256 = unknown.observations[1].elf_sha256.clone();
    unknown.observations[2].deploy_slot = unknown.observations[1].deploy_slot.clone();
    let unknown = analyze_history(&unknown, Some(200))
        .unwrap()
        .assessment
        .unwrap();
    assert_eq!(unknown.freshness, ReportFreshness::Unknown);
    assert!(unknown.invalidating.is_empty());
}

#[test]
fn a_reverted_change_does_not_make_a_stale_assessment_current() {
    let mut h = history();
    h.observations.truncate(3);
    let mut back = h.observations[1].clone();
    back.observed_slot = 400;
    h.observations.push(back);
    let standing = analyze_history(&h, Some(200)).unwrap().assessment.unwrap();
    assert_eq!(standing.freshness, ReportFreshness::Stale);
}

#[test]
fn unusable_histories_are_errors() {
    let mut h = history();
    assert_eq!(
        analyze_history(&h, Some(250)).unwrap_err(),
        LifecycleError::UnknownAssessedSlot(250)
    );
    h.observations[1].observed_slot = 100;
    assert!(matches!(
        analyze_history(&h, None),
        Err(LifecycleError::Compare(_))
    ));
    h = history();
    h.observations[2].address = "11111111111111111111111111111113".into();
    assert!(matches!(
        analyze_history(&h, None),
        Err(LifecycleError::Compare(_))
    ));
    h.observations.clear();
    assert_eq!(
        analyze_history(&h, None).unwrap_err(),
        LifecycleError::Empty
    );
    let mut single = history();
    single.observations.truncate(1);
    assert!(analyze_history(&single, None).unwrap().steps.is_empty());
}

#[test]
fn lifecycle_document_matches_the_checked_in_copy_and_says_it_is_unauthenticated() {
    let json = analyze_history(&history(), Some(200)).unwrap().to_json();
    assert_eq!(String::from_utf8(json.clone()).unwrap(), REPORT_200);
    let v: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(v["schema"], "tokenscope-scan.lifecycle-report.v1");
    assert_eq!(v["authentication"]["state"], "unauthenticated");
}

fn pilot_json(mutate: impl FnOnce(&mut ScanReport)) -> Value {
    let scope = PilotScope::from_json(SCOPE.as_bytes()).unwrap();
    let mut scan: ScanReport = serde_json::from_str(SCAN).unwrap();
    mutate(&mut scan);
    serde_json::from_slice(&assess(&scope, &scan).to_json()).unwrap()
}

#[test]
fn historical_assessments_are_compared_without_calling_movement_improvement() {
    let earlier = SavedPilotReport::from_value(pilot_json(|_| {})).unwrap();
    let later = SavedPilotReport::from_value(pilot_json(|s| {
        s.program.as_mut().unwrap().elf_sha256 = "f".repeat(64);
        s.autoscan = None;
    }))
    .unwrap();
    let c = compare_assessments(&earlier, &later).unwrap();
    assert_eq!(c.program_digest, "changed");
    assert!(
        c.movements.iter().any(|m| m.name == "fee-accounting"
            && m.earlier == "assessed"
            && m.later == "unassessed")
    );
    assert_eq!(c.findings_removed, ["T22-FEE-MISMATCH@record"]);
    assert!(c.findings_added.is_empty());
    assert_eq!(
        compare_assessments(&earlier, &earlier)
            .unwrap()
            .movements
            .len(),
        0
    );

    let other = SavedPilotReport::from_value(pilot_json(|_| {})).unwrap();
    let mut other_doc = pilot_json(|_| {});
    other_doc["report"]["scope"]["program_id"] = json!("11111111111111111111111111111113");
    let other_doc = SavedPilotReport::from_value(other_doc).unwrap();
    assert_eq!(
        compare_assessments(&other, &other_doc).unwrap_err(),
        ComparisonError::DifferentPrograms
    );
    assert_eq!(
        SavedPilotReport::from_value(json!({"schema": "x"})).unwrap_err(),
        ComparisonError::NotAPilotReport
    );
}

// ---- authenticity ----

#[test]
fn signing_is_deterministic_and_matches_the_checked_in_signed_report() {
    let signed = sign_report(doc(), A, &seed("11"), 1500).unwrap();
    let again = sign_report(doc(), A, &seed("11"), 1500).unwrap();
    assert_eq!(signed, again);
    let mut expected: Value = serde_json::from_str(SIGNED).unwrap();
    assert_eq!(signed, expected);
    let ok = verify_report(&signed, &signers(), 2000);
    assert!(
        matches!(ok.authentication, Authentication::Authenticated { ref key_id, .. } if key_id == A)
    );
    assert_eq!(ok.payload.unwrap(), doc());
    // Canonical form: key order in the file does not matter.
    expected = serde_json::from_str(&serde_json::to_string(&expected).unwrap()).unwrap();
    assert!(matches!(
        reason(&expected, &signers(), 2000),
        Authentication::Authenticated { .. }
    ));
}

#[test]
fn tampered_reports_are_rejected() {
    let signers = signers();
    let mut v: Value = serde_json::from_str(SIGNED).unwrap();
    v["payload"]["report"]["items"][0]["disposition"] = json!("unassessed");
    assert_eq!(
        reason(&v, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::PayloadDigestMismatch
        }
    );

    // An attacker who also fixes the digest still fails on the signature.
    let digest = {
        use sha2::{Digest, Sha256};
        let bytes = tokenscope_scan::provenance::canonical_json(&v["payload"]).unwrap();
        bytes
            .iter()
            .fold(String::new(), |a, b| a + &format!("{b:02x}")); // keep the bytes used
        Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |a, b| a + &format!("{b:02x}"))
    };
    v["provenance"]["payload_sha256"] = json!(digest);
    assert_eq!(
        reason(&v, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::BadSignature
        }
    );

    let mut v: Value = serde_json::from_str(SIGNED).unwrap();
    v["provenance"]["signed_at"] = json!(1600);
    assert_eq!(
        reason(&v, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::BadSignature
        }
    );

    let mut v: Value = serde_json::from_str(SIGNED).unwrap();
    v["provenance"]["key_id"] = json!(B);
    v["provenance"]["signed_at"] = json!(2500);
    assert!(matches!(
        reason(&v, &signers, 3000),
        Authentication::Rejected { .. }
    ));
}

#[test]
fn keys_are_resolved_by_id_with_rotation_and_revocation() {
    let signers = signers();
    // Rotation: key a covers 1000..=1999, key b starts at 2000.
    let late_a = sign_report(doc(), A, &seed("11"), 2500).unwrap();
    assert_eq!(
        reason(&late_a, &signers, 3000),
        Authentication::Rejected {
            reason: RejectReason::OutsideKeyPeriod
        }
    );
    let early_b = sign_report(doc(), B, &seed("22"), 1500).unwrap();
    assert_eq!(
        reason(&early_b, &signers, 3000),
        Authentication::Rejected {
            reason: RejectReason::OutsideKeyPeriod
        }
    );
    let b = sign_report(doc(), B, &seed("22"), 2500).unwrap();
    assert!(matches!(
        reason(&b, &signers, 3000),
        Authentication::Authenticated { .. }
    ));
    // An old report from the rotated-out key stays verifiable.
    assert!(matches!(
        reason(&serde_json::from_str(SIGNED).unwrap(), &signers, 9000),
        Authentication::Authenticated { .. }
    ));
    // Not yet signed at the verifier's time.
    assert_eq!(
        reason(&b, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::OutsideKeyPeriod
        }
    );

    // Revocation outranks dates: signed before and after revoked_at both fail.
    for at in [1200, 1500, 3000] {
        let r = sign_report(doc(), "synthetic-revoked", &seed("33"), at).unwrap();
        assert_eq!(
            reason(&r, &signers, 9000),
            Authentication::Rejected {
                reason: RejectReason::RevokedKey
            },
            "{at}"
        );
    }
    let unknown = sign_report(doc(), "no-such-key", &seed("44"), 1500).unwrap();
    assert_eq!(
        reason(&unknown, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::UnknownKey
        }
    );
    // A listed key id with another key's signature.
    let forged = sign_report(doc(), A, &seed("44"), 1500).unwrap();
    assert_eq!(
        reason(&forged, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::BadSignature
        }
    );
}

#[test]
fn unsigned_is_unauthenticated_never_authenticated_and_odd_envelopes_are_rejected() {
    let signers = signers();
    assert!(matches!(
        reason(&doc(), &signers, 2000),
        Authentication::Unauthenticated { .. }
    ));
    let mut fake = doc();
    fake["signature"] = json!("00");
    assert_eq!(
        reason(&fake, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::MalformedEnvelope
        }
    );
    let mut v: Value = serde_json::from_str(SIGNED).unwrap();
    v["schema"] = json!("tokenscope-scan.signed-report.v2");
    assert_eq!(
        reason(&v, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::UnsupportedVersion
        }
    );
    let mut v: Value = serde_json::from_str(SIGNED).unwrap();
    v["provenance"]["algorithm"] = json!("rsa");
    assert_eq!(
        reason(&v, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::UnsupportedAlgorithm
        }
    );
    let mut v: Value = serde_json::from_str(SIGNED).unwrap();
    v.as_object_mut().unwrap().remove("signature");
    assert_eq!(
        reason(&v, &signers, 2000),
        Authentication::Rejected {
            reason: RejectReason::MalformedEnvelope
        }
    );
    assert!(sign_report(json!({"schema": "x", "n": 1.5}), A, &seed("11"), 1500).is_err());
}

#[test]
fn pilot_report_v1_stays_readable_with_and_without_the_authentication_field() {
    let with = doc();
    assert_eq!(with["schema"], "tokenscope-scan.pilot-report.v1");
    assert_eq!(with["authentication"]["state"], "unauthenticated");
    assert!(SavedPilotReport::from_value(with.clone()).is_ok());
    let mut without = with;
    without.as_object_mut().unwrap().remove("authentication");
    assert!(SavedPilotReport::from_value(without).is_ok());
}

#[test]
fn signers_files_are_validated() {
    let mut v: Value = serde_json::from_str(SIGNERS).unwrap();
    let dup = v["keys"][0].clone();
    v["keys"].as_array_mut().unwrap().push(dup);
    assert!(matches!(
        Signers::from_json(v.to_string().as_bytes()),
        Err(SignersError::DuplicateKey(_))
    ));
    let mut v: Value = serde_json::from_str(SIGNERS).unwrap();
    v["keys"][0]["public_key"] = json!("abcd");
    assert!(matches!(
        Signers::from_json(v.to_string().as_bytes()),
        Err(SignersError::BadPublicKey(_))
    ));
    let mut v: Value = serde_json::from_str(SIGNERS).unwrap();
    v["keys"][0]["not_after"] = json!(1);
    assert!(matches!(
        Signers::from_json(v.to_string().as_bytes()),
        Err(SignersError::BadPeriod(_))
    ));
    let mut v: Value = serde_json::from_str(SIGNERS).unwrap();
    v["schema"] = json!("x");
    assert_eq!(
        Signers::from_json(v.to_string().as_bytes()).unwrap_err(),
        SignersError::Schema
    );
}

// ---- commands ----

fn evidence() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-evidence"))
}

fn lifecycle() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-lifecycle"))
}

fn fixture(name: &str) -> String {
    format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn evidence_command_exit_codes_distinguish_authenticated_unauthenticated_and_rejected() {
    let run = |file: &str, now: &str| {
        evidence()
            .args([
                "verify",
                "--signed",
                &fixture(file),
                "--signers",
                &fixture("provenance/signers.json"),
                "--now",
                now,
            ])
            .output()
            .unwrap()
    };
    assert_eq!(
        run("provenance/signed-pilot-report.json", "2000")
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run("provenance/pilot-report.json", "2000").status.code(),
        Some(4)
    );
    assert_eq!(
        run("provenance/signed-pilot-report.json", "1000")
            .status
            .code(),
        Some(5)
    );
    let bad = evidence()
        .args(["verify", "--signed", "x"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn evidence_sign_command_reproduces_the_checked_in_signed_report_and_refuses_unmarked_seeds() {
    let out = evidence()
        .args([
            "sign",
            "--report",
            &fixture("provenance/pilot-report.json"),
            "--key-id",
            A,
            "--seed-file",
            &fixture("provenance/seed-a.txt"),
            "--signed-at",
            "1500",
        ])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), SIGNED);
    let dir = std::env::temp_dir().join(format!("evidence-seed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let seed = dir.join("seed.txt");
    std::fs::write(&seed, format!("{}\n", "11".repeat(32))).unwrap();
    let refused = evidence()
        .args([
            "sign",
            "--report",
            &fixture("provenance/pilot-report.json"),
            "--key-id",
            A,
            "--seed-file",
            seed.to_str().unwrap(),
            "--signed-at",
            "1500",
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn lifecycle_command_is_byte_identical_and_refuses_unmarked_histories() {
    let run = || {
        lifecycle()
            .args([
                "history",
                "--history",
                &fixture("lifecycle/history.json"),
                "--assessed-slot",
                "200",
            ])
            .output()
            .unwrap()
    };
    let (first, second) = (run(), run());
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(String::from_utf8(first.stdout).unwrap(), REPORT_200);

    let dir = std::env::temp_dir().join(format!("lifecycle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("h.json");
    std::fs::write(
        &path,
        HISTORY.replace("\"synthetic\": true", "\"synthetic\": false"),
    )
    .unwrap();
    let refused = lifecycle()
        .args(["history", "--history", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    assert!(refused.stdout.is_empty());
    let _ = std::fs::remove_dir_all(dir);
    let usage = lifecycle().output().unwrap();
    assert_eq!(usage.status.code(), Some(2));
}

#[test]
fn lifecycle_compare_command_reads_two_pilot_documents() {
    let run = lifecycle()
        .args([
            "compare",
            "--earlier",
            &fixture("provenance/pilot-report.json"),
            "--later",
            &fixture("provenance/pilot-report.json"),
        ])
        .output()
        .unwrap();
    assert!(run.status.success());
    let v: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(v["program_digest"], "unchanged");
    assert_eq!(v["movements"].as_array().unwrap().len(), 0);
}
