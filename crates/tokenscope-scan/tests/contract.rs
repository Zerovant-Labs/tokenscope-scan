//! SCAN-V1 wire and metadata regressions using saved responses and in-memory account sources.

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokenscope_scan::{
    ScanOptions, ScanReport, ScanStatus,
    classify::BPF_LOADER_2,
    id::Cluster,
    render_text,
    rpc::{AccountSource, RpcAccount, RpcError, parse_account_value},
    scan,
};

const ADDRESS: &str = "11111111111111111111111111111112";
const PROFILE: &str = include_str!("../../../fixtures/responses/profile.json");
const UNKNOWN: &str = include_str!("../../../fixtures/responses/unknown.json");
const UNSCORED: &str = include_str!("../../../fixtures/responses/unscored.json");
const MANIFEST: &str = include_str!("../../../fixtures/responses/manifest.json");

fn program_observation() -> tokenscope_scan::ProgramObservation {
    use tokenscope_scan::{MetadataValue::*, ProgramObservation};

    let saved: ScanReport = serde_json::from_str(PROFILE).unwrap();
    let program = saved.program.unwrap();
    ProgramObservation {
        address: saved.address.unwrap(),
        cluster: saved.cluster.unwrap(),
        observed_slot: 100,
        loader: Observed(program.loader),
        deploy_slot: Absent,
        elf_sha256: Observed(program.elf_sha256),
        upgrade_authority: Absent,
        configuration_scope: "fixture:config-v1".into(),
        configuration_sha256: Observed(format!("{:x}", Sha256::digest(b"fixture config"))),
    }
}

#[test]
fn metadata_changes_stale_the_saved_report_even_with_gaps() {
    use tokenscope_scan::{
        MetadataField::*, MetadataValue::*, ReportFreshness, compare_program_metadata,
    };

    let previous = program_observation();
    let mut current = previous.clone();
    current.observed_slot += 1;
    current.elf_sha256 = Observed(format!("{:x}", Sha256::digest(b"new fixture program")));
    current.upgrade_authority = Observed(ADDRESS.into());
    current.configuration_sha256 = Observed(format!("{:x}", Sha256::digest(b"new fixture config")));
    current.deploy_slot = Observed(100);
    current.loader = Unavailable;
    let record =
        compare_program_metadata(previous.clone(), current.clone(), ReportFreshness::Current)
            .unwrap();
    assert_eq!(
        record.changed,
        [DeploySlot, ElfSha256, UpgradeAuthority, ConfigurationSha256]
    );
    assert_eq!(record.indeterminate, [Loader]);
    assert_eq!(record.report_freshness, ReportFreshness::Stale);
    let json = serde_json::to_value(&record).unwrap();
    assert_eq!(json["report_freshness"], "stale");
    assert_eq!(
        json["previous"]["upgrade_authority"],
        json!({"state":"absent"})
    );
    assert_eq!(json["current"]["loader"], json!({"state":"unavailable"}));
    let mut reverted = previous;
    reverted.observed_slot = 102;
    let record = compare_program_metadata(current, reverted, record.report_freshness).unwrap();
    assert_eq!(record.report_freshness, ReportFreshness::Stale);
}

#[test]
fn metadata_gaps_preserve_uncertainty_through_later_matches() {
    use tokenscope_scan::{
        MetadataField, MetadataValue::*, ReportFreshness, compare_program_metadata,
    };

    let first = program_observation();
    let mut later = first.clone();
    later.observed_slot += 1;
    let equal =
        compare_program_metadata(first.clone(), later.clone(), ReportFreshness::Current).unwrap();
    assert!(equal.changed.is_empty());
    assert!(equal.indeterminate.is_empty());
    assert_eq!(equal.report_freshness, ReportFreshness::Current);

    later.upgrade_authority = Unknown;
    let gap = compare_program_metadata(first.clone(), later, ReportFreshness::Current).unwrap();
    assert!(gap.changed.is_empty());
    assert_eq!(gap.indeterminate, [MetadataField::UpgradeAuthority]);
    assert_eq!(gap.report_freshness, ReportFreshness::Unknown);

    let mut restored = first.clone();
    restored.observed_slot += 2;
    let mut confirmed = restored.clone();
    confirmed.observed_slot += 1;
    let equal = compare_program_metadata(restored, confirmed, gap.report_freshness).unwrap();
    assert_eq!(equal.report_freshness, ReportFreshness::Unknown);
}

#[test]
fn metadata_change_records_require_matching_scope_and_newer_context() {
    use tokenscope_scan::{MetadataComparisonError, ReportFreshness, compare_program_metadata};

    let previous = program_observation();
    let compare =
        |current| compare_program_metadata(previous.clone(), current, ReportFreshness::Current);
    let mut current = previous.clone();
    assert_eq!(
        compare(current.clone()),
        Err(MetadataComparisonError::InvalidOrder)
    );
    current.observed_slot -= 1;
    assert_eq!(
        compare(current.clone()),
        Err(MetadataComparisonError::InvalidOrder)
    );
    current.observed_slot += 2;
    current.cluster = Cluster::Testnet;
    assert_eq!(
        compare(current.clone()),
        Err(MetadataComparisonError::TargetMismatch)
    );
    current.cluster = previous.cluster;
    current.configuration_scope = "fixture:other-config".into();
    assert_eq!(
        compare(current),
        Err(MetadataComparisonError::ConfigurationScopeMismatch)
    );
}

struct Source<F>(F);

impl<F> AccountSource for Source<F>
where
    F: Fn(Cluster, &str) -> Result<Option<RpcAccount>, RpcError>,
{
    fn get_account(&self, cluster: Cluster, address: &str) -> Result<Option<RpcAccount>, RpcError> {
        (self.0)(cluster, address)
    }
}

fn options() -> ScanOptions {
    ScanOptions {
        cluster: Some(Cluster::Devnet),
        profile_only: true,
        ..ScanOptions::default()
    }
}

fn timeout(cluster: Cluster) -> RpcError {
    RpcError {
        cluster: cluster.name().into(),
        detail: "mock timeout".into(),
    }
}

#[test]
fn manifest_identifies_the_complete_typed_sample_set() {
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    assert_eq!(manifest["schema"], "SCAN-V1");
    assert_eq!(manifest["fixture_version"], 1);
    assert_eq!(
        manifest["producer_revision"],
        "576e302560d86db65cdab819092ed42b51bb1ef1"
    );
    let samples = manifest["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 3);
    for (name, raw) in [
        ("profile.json", PROFILE),
        ("unknown.json", UNKNOWN),
        ("unscored.json", UNSCORED),
    ] {
        let entry = samples.iter().find(|item| item["file"] == name).unwrap();
        assert_eq!(
            entry["sha256"],
            format!("{:x}", Sha256::digest(raw.as_bytes()))
        );
        let report: ScanReport = serde_json::from_str(raw).unwrap();
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::from_str::<Value>(raw).unwrap()
        );
    }
}

#[test]
fn mocked_profile_matches_published_metadata_and_nulls() {
    let source = Source(|cluster: Cluster, key: &str| {
        assert_eq!(cluster, Cluster::Devnet);
        Ok((key == ADDRESS).then(|| RpcAccount {
            owner: BPF_LOADER_2.into(),
            executable: true,
            lamports: 1,
            data: b"\x7fELFsample\0\0".to_vec(),
        }))
    });
    let report = scan(ADDRESS, &source, &options());
    assert_eq!(
        serde_json::to_value(report).unwrap(),
        serde_json::from_str::<Value>(PROFILE).unwrap()
    );
}

#[test]
fn absence_and_partial_resolution_preserve_lookup_scope() {
    let source = Source(|cluster: Cluster, _: &str| {
        if cluster == Cluster::Devnet {
            Err(timeout(cluster))
        } else {
            Ok(None)
        }
    });
    let unavailable = scan(ADDRESS, &source, &options());
    assert_eq!(
        serde_json::to_value(unavailable).unwrap(),
        serde_json::from_str::<Value>(UNKNOWN).unwrap()
    );
    let mut opts = options();
    opts.cluster = Some(Cluster::Testnet);
    let absent = scan(ADDRESS, &source, &opts);
    assert_eq!(absent.status, ScanStatus::NotFound);
    assert!(absent.rpc_errors.is_empty());
    opts.cluster = None;
    let partial = scan(ADDRESS, &source, &opts);
    assert_eq!(partial.status, ScanStatus::NotFound);
    assert!(partial.found_on.is_empty());
    assert_eq!(partial.rpc_errors, ["devnet RPC: mock timeout"]);
}

#[test]
fn invalid_input_never_queries_and_malformed_accounts_remain_errors() {
    let source = Source(|_: Cluster, _: &str| panic!("unexpected lookup"));
    for input in ["", "not an address!"] {
        let r = scan(input, &source, &options());
        assert_eq!(r.status, ScanStatus::InvalidInput);
        assert!(r.input_error.is_some());
        assert!(r.address.is_none());
    }
    assert_eq!(parse_account_value(&Value::Null), Ok(None));
    for malformed in [
        json!({}),
        json!({"owner":BPF_LOADER_2}),
        json!({"owner":BPF_LOADER_2,"data":["$","base64"]}),
    ] {
        assert!(parse_account_value(&malformed).is_err());
    }
}

#[test]
fn unscored_fee_results_retain_reasons_and_informational_findings() {
    let report: ScanReport = serde_json::from_str(UNSCORED).unwrap();
    let fee = report.autoscan.as_ref().unwrap();
    assert!(fee.ran);
    assert_eq!(fee.score, None);
    assert_eq!(fee.checks[0].outcome, "rejected");
    assert_eq!(fee.checks[1].outcome, "prefix-reverted");
    assert_eq!(fee.findings[0].severity, "note");
    assert!(!fee.has_actionable_findings());
    let text = render_text(&report);
    assert!(text.contains("no scored fee comparisons"));
    assert!(text.contains(&fee.note));
    assert!(text.contains("T22-FEE-REJECTED [note]"));
}

#[test]
fn legacy_inputs_and_consumers_keep_optional_evidence_unknown() {
    #[derive(Deserialize)]
    struct StatusOnly {
        status: ScanStatus,
    }

    let mut saved: Value = serde_json::from_str(UNSCORED).unwrap();
    let report: StatusOnly = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(report.status, ScanStatus::Program);
    assert_eq!(saved.pointer("/autoscan/score"), Some(&Value::Null));
    saved["autoscan"].as_object_mut().unwrap().remove("score");
    assert!(saved.pointer("/autoscan/score").is_none());
    let legacy: ScanReport = serde_json::from_value(saved.clone()).unwrap();
    assert_eq!(legacy.autoscan.unwrap().score, None);
    saved.as_object_mut().unwrap().remove("autoscan");
    let legacy: ScanReport = serde_json::from_value(saved.clone()).unwrap();
    assert!(legacy.autoscan.is_none());
    saved["status"] = json!("unknown");
    assert!(serde_json::from_value::<ScanReport>(saved).is_err());
}

#[test]
fn status_wire_spellings_are_stable() {
    for (status, wire) in [
        (ScanStatus::Program, "program"),
        (ScanStatus::InvalidInput, "invalid_input"),
        (ScanStatus::NotFound, "not_found"),
        (ScanStatus::NotAProgram, "not_a_program"),
        (ScanStatus::Builtin, "builtin"),
        (ScanStatus::RpcError, "rpc_error"),
    ] {
        assert_eq!(serde_json::to_value(status).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<ScanStatus>(json!(wire)).unwrap(),
            status
        );
    }
}

fn mock_build_claim(report: &ScanReport) -> tokenscope_scan::BuildAttestation {
    tokenscope_scan::BuildAttestation {
        address: report.address.clone().unwrap(),
        cluster: report.cluster.unwrap(),
        elf_sha256: report.program.as_ref().unwrap().elf_sha256.clone(),
        source_repository: "fixture:example".into(),
        source_revision: "1".repeat(40),
        build_config_sha256: "2".repeat(64),
        build_runtime: "fixture-toolchain".into(),
    }
}

#[test]
fn build_evidence_distinguishes_verified_observed_and_unavailable() {
    use tokenscope_scan::build_evidence;

    let profile = serde_json::from_str::<ScanReport>(PROFILE).unwrap();
    let attestation = mock_build_claim(&profile);
    let verified = build_evidence(&profile, Some(&attestation)).unwrap();
    assert_eq!(
        serde_json::to_value(verified).unwrap(),
        json!({"status": "verified_attestation", "attestation": attestation})
    );
    let observed = build_evidence(&profile, None).unwrap();
    assert_eq!(
        serde_json::to_value(observed).unwrap(),
        json!({"status": "observed_digest", "elf_sha256": attestation.elf_sha256})
    );
    let unknown = serde_json::from_str::<ScanReport>(UNKNOWN).unwrap();
    let unavailable = build_evidence(&unknown, Some(&attestation)).unwrap();
    assert_eq!(
        serde_json::to_value(unavailable).unwrap(),
        json!({"status": "unavailable"})
    );
    assert_eq!(
        serde_json::to_value(profile).unwrap(),
        serde_json::from_str::<Value>(PROFILE).unwrap()
    );
}

#[test]
fn build_attestation_requires_matching_target_and_binary() {
    use tokenscope_scan::{BuildEvidenceError, build_evidence};

    let profile = serde_json::from_str::<ScanReport>(PROFILE).unwrap();
    let claim = mock_build_claim(&profile);
    for unrelated in [
        tokenscope_scan::BuildAttestation {
            address: "different".into(),
            ..claim.clone()
        },
        tokenscope_scan::BuildAttestation {
            cluster: Cluster::Mainnet,
            ..claim.clone()
        },
        tokenscope_scan::BuildAttestation {
            elf_sha256: "0".repeat(64),
            ..claim.clone()
        },
    ] {
        assert_eq!(
            build_evidence(&profile, Some(&unrelated)),
            Err(BuildEvidenceError::SubjectMismatch)
        );
    }
    let malformed = tokenscope_scan::BuildAttestation {
        source_revision: "HEAD".into(),
        ..claim
    };
    assert_eq!(
        build_evidence(&profile, Some(&malformed)),
        Err(BuildEvidenceError::InvalidIdentity)
    );
}

#[test]
fn release_evidence_authenticates_local_inputs_and_preserves_scope() {
    use tokenscope_scan::{ReleaseEvidenceError, verify_release_evidence};

    const LOCK: &[u8] = b"version = 4\n";
    const CONFIG: &[u8] = b"fixture configuration\n";
    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let profile = serde_json::from_str::<ScanReport>(PROFILE).unwrap();
    let mut build = mock_build_claim(&profile);
    build.build_config_sha256 = digest(CONFIG);
    let dependencies = serde_json::to_vec(&json!({
        "schema_version": 1,
        "cargo_lock_sha256": digest(LOCK),
        "framework_revision": "23cb3df2979ba32e4228f3223f372510533dfd6b"
    }))
    .unwrap();
    let mut claim = json!({
        "schema_version": 1,
        "release": "fixture-1",
        "build": build,
        "dependency_manifest_sha256": digest(&dependencies)
    });
    let attestation = serde_json::to_vec(&claim).unwrap();
    let pin = "b47983d3a9e47a180c2c203b5980fa407921701e432a5681a66b77a9f7d00778";
    let verified =
        verify_release_evidence(&profile, pin, &attestation, &dependencies, LOCK, CONFIG).unwrap();
    assert_eq!(verified.attestation.build, build);
    assert_eq!(verified.attestation.release, "fixture-1");
    assert_eq!(verified.dependencies.cargo_lock_sha256, digest(LOCK));
    assert_eq!(verified.attestation_sha256, pin);

    let verify = |anchor: &str, bytes: &[u8], manifest: &[u8], lock: &[u8], config: &[u8]| {
        verify_release_evidence(&profile, anchor, bytes, manifest, lock, config)
    };
    assert!(matches!(
        verify(&"0".repeat(64), &attestation, &dependencies, LOCK, CONFIG),
        Err(ReleaseEvidenceError::AttestationDigest)
    ));
    assert!(matches!(
        verify(pin, &attestation, b"{}", LOCK, CONFIG),
        Err(ReleaseEvidenceError::ArtifactDigest("dependency manifest"))
    ));
    assert!(matches!(
        verify(pin, &attestation, &dependencies, b"", CONFIG),
        Err(ReleaseEvidenceError::ArtifactDigest("Cargo.lock"))
    ));
    assert!(matches!(
        verify(pin, &attestation, &dependencies, LOCK, b""),
        Err(ReleaseEvidenceError::ArtifactDigest("build configuration"))
    ));
    let unavailable = serde_json::from_str::<ScanReport>(UNKNOWN).unwrap();
    assert!(matches!(
        verify_release_evidence(&unavailable, pin, &attestation, &dependencies, LOCK, CONFIG),
        Err(ReleaseEvidenceError::BinaryUnavailable)
    ));
    claim["schema_version"] = json!(2);
    let unexpected = serde_json::to_vec(&claim).unwrap();
    assert!(matches!(
        verify(
            &digest(&unexpected),
            &unexpected,
            &dependencies,
            LOCK,
            CONFIG
        ),
        Err(ReleaseEvidenceError::InvalidRelease)
    ));
}

mod compatibility {
    use super::{Digest, Sha256, Value, json};
    use tokenscope_model::{
        Campaign, ExecutionTrace, OutcomeClass, RunRecord, Scenario,
        compatibility_profile::{
            CompatibilityDisposition, CompatibilityProfile, IssuerPolicyProfile,
            ObservedProfileContext, ProfileRuntime, ProfileTarget, ScopeCheck, VersionedId,
        },
        evidence_view::Evidence,
    };
    use tokenscope_scan::{
        CompatibilityReport, CompatibilityReportError, ReviewedCompatibilityJson,
        SavedCompatibilityEvidence, compatibility_report,
    };

    fn digest(json: &str) -> String {
        format!("{:x}", Sha256::digest(json.as_bytes()))
    }

    fn evaluate(
        policy: &str,
        profile: &str,
        observed: &ObservedProfileContext,
        evidence: SavedCompatibilityEvidence<'_>,
        time: u64,
    ) -> Result<CompatibilityReport, CompatibilityReportError> {
        compatibility_report(
            ReviewedCompatibilityJson {
                json: policy,
                sha256: &digest(policy),
            },
            ReviewedCompatibilityJson {
                json: profile,
                sha256: &digest(profile),
            },
            observed,
            evidence,
            time,
        )
    }

    fn synthetic_case(
        exclusions: Value,
        outcome: Value,
    ) -> (
        String,
        CompatibilityProfile,
        Campaign,
        ObservedProfileContext,
    ) {
        let scenario: Scenario = serde_json::from_value(json!({
            "schema_version": 1, "name": "synthetic", "seed": 0, "target": "fixture",
            "mint": {"decimals": 0}, "initial_balance": 1,
            "actions": [{"kind":"deposit","amount":1}]
        }))
        .unwrap();
        let program_id = super::ADDRESS;
        let elf = "a".repeat(64);
        let lock = "b".repeat(64);
        let policy = json!({
            "kind": "issuer_policy_profile", "schema_version": 1,
            "profile": {"id": "fixture-policy", "version": "1"},
            "issuer_policy": {"declaration": {"id": "fixture-issuer", "version": "1"}, "sha256": "c".repeat(64)},
            "declared_extensions": [{"extension": "TransferFeeConfig", "stance": "required"}],
            "unlisted_extensions": "out_of_scope",
            "prerequisites": [{"id": "fixture-only", "statement": "Use the declared synthetic binary."}],
            "supported_versions": {"program_elf_sha256": [elf], "runtimes": [{"name": "fixture-runtime", "versions": ["1"]}]},
            "assessment_scope": {"kind": "campaign", "observation_model": "escrow", "scenario_ids": [scenario.id()]},
            "exclusions": exclusions,
            "validity": {"not_before": 1, "expires_at": 5},
            "required_checks": [{
                "property": {"producer_namespace": "campaign_registry", "property_id": "fixture-property", "definition_version": "1"},
                "positions": [0], "allow_inapplicable": true
            }]
        }).to_string();
        let profile = IssuerPolicyProfile::from_json(&policy)
            .unwrap()
            .bind(
                VersionedId {
                    id: "fixture-profile".into(),
                    version: "1".into(),
                },
                ProfileTarget {
                    target_id: scenario.target.clone(),
                    program_id: program_id.into(),
                    elf_sha256: elf.clone(),
                },
                ProfileRuntime {
                    name: "fixture-runtime".into(),
                    version: "1".into(),
                    dependency_lock_sha256: lock.clone(),
                },
            )
            .unwrap();
        let snapshot = json!({
            "vault_amount": 0, "escrow_recorded": 0, "depositor_balance": 1,
            "destination_balance": 0, "depositor_frozen": false, "attacker_balance": 0
        });
        let mut raw_trace = json!({
            "schema_version": 1, "scenario_id": scenario.id(), "target": scenario.target,
            "initial": snapshot, "accounts": [],
            "steps": [{
                "index": 0, "action": scenario.actions[0], "before": snapshot, "after": snapshot,
                "status": {"status":"ok"}, "logs": [], "compute_units": 0
            }],
            "provenance": {
                "program_elf_sha256": {(program_id): elf}, "scenario_config_sha256": digest(&scenario.to_json()),
                "runtime_dependency_lock_sha256": lock
            },
            "has_applicable_verdicts": true
        });
        let observations: ExecutionTrace = serde_json::from_value(raw_trace.clone()).unwrap();
        raw_trace["required_property_evidence"] = json!({
            "producer_namespace": "campaign_registry", "profile_id": profile.profile.id, "profile_version": profile.profile.version,
            "observation_sha256": observations.observation_sha256(),
            "properties": [{
                "property_id":"fixture-property", "definition_version":"1",
                "preconditions": [], "expected": "Synthetic position", "allow_inapplicable":true,
                "positions":[{"step_index":0, "outcome":outcome}]
            }]
        });
        let campaign = Campaign::new(
            scenario.target.clone(),
            0,
            vec![RunRecord {
                scenario_id: scenario.id(),
                scenario,
                outcome: OutcomeClass::Pass,
                setup_error: None,
                trace: Some(serde_json::from_value(raw_trace).unwrap()),
                findings: vec![],
            }],
        );
        let observed = ObservedProfileContext {
            target: Evidence::observed(profile.target.clone()),
            runtime: Evidence::observed(profile.runtime.clone()),
            issuer_policy: Evidence::observed(profile.issuer_policy.clone()),
            scope: Evidence::observed(profile.scope.clone()),
        };
        (policy, profile, campaign, observed)
    }

    #[test]
    fn saved_required_positions_determine_scoped_dispositions() {
        use CompatibilityDisposition::*;
        for (outcome, exclusions, expected) in [
            (json!({"status":"held"}), json!([]), Verified),
            (
                json!({"status":"held"}),
                json!([{"subject":"other extensions","reason":"only the saved fee scenario is in scope"}]),
                Restricted,
            ),
            (
                json!({"status":"violated","observed":"fixture difference"}),
                json!([]),
                Failed,
            ),
            (
                json!({"status":"inapplicable","reason":"fixture lacks the prerequisite"}),
                json!([]),
                Inconclusive,
            ),
            (json!({"status":"missing"}), json!([]), Inconclusive),
        ] {
            let (policy, profile, campaign, mut observed) = synthetic_case(exclusions, outcome);
            let profile_json = serde_json::to_string(&profile).unwrap();
            let bytes = campaign.to_json();
            let sha256 = digest(&bytes);
            let source = SavedCompatibilityEvidence::Campaign(ReviewedCompatibilityJson {
                json: &bytes,
                sha256: &sha256,
            });
            let report = evaluate(&policy, &profile_json, &observed, source, 2).unwrap();
            assert_eq!(report.assessment.disposition, expected);
            assert_eq!(report.profile.exclusions, profile.exclusions);
            assert_eq!(report.evidence_sha256.as_deref(), Some(sha256.as_str()));
            assert_eq!(report.catalog.unwrap().source_campaign_sha256, sha256);
            assert_eq!(
                evaluate(&policy, &profile_json, &observed, source, 5)
                    .unwrap()
                    .assessment
                    .disposition,
                Inconclusive,
            );
            observed.runtime = Evidence::Unavailable;
            let missing = evaluate(&policy, &profile_json, &observed, source, 2).unwrap();
            assert_eq!(missing.assessment.disposition, Inconclusive);
            assert_eq!(missing.assessment.scope.runtime, ScopeCheck::Unavailable);

            observed.runtime = Evidence::observed(profile.runtime.clone());
            observed.target = Evidence::observed(ProfileTarget {
                elf_sha256: "f".repeat(64),
                ..profile.target
            });
            let mismatch = evaluate(&policy, &profile_json, &observed, source, 2).unwrap();
            assert_eq!(mismatch.assessment.disposition, Inconclusive);
            assert_eq!(mismatch.assessment.scope.target, ScopeCheck::Mismatched);
        }
    }

    #[test]
    fn explicit_producer_status_and_unavailable_evidence_remain_distinct() {
        use CompatibilityDisposition::*;
        let (policy, profile, _, observed) = synthetic_case(json!([]), json!({"status":"held"}));
        let profile = serde_json::to_string(&profile).unwrap();
        for (status, disposition) in [("unsupported", Unsupported), ("untested", Untested)] {
            let record = json!({"profile_sha256":digest(&profile), "status":status}).to_string();
            let result = evaluate(
                &policy,
                &profile,
                &observed,
                SavedCompatibilityEvidence::ProducerStatus(ReviewedCompatibilityJson {
                    json: &record,
                    sha256: &digest(&record),
                }),
                2,
            )
            .unwrap();
            assert_eq!(result.assessment.disposition, disposition);
            assert!(result.catalog.is_none());
        }
        let unavailable = evaluate(
            &policy,
            &profile,
            &observed,
            SavedCompatibilityEvidence::Unavailable,
            2,
        )
        .unwrap();
        assert_eq!(unavailable.assessment.disposition, Inconclusive);
        assert!(matches!(
            unavailable.assessment.evidence,
            Evidence::Unavailable
        ));
        assert!(unavailable.evidence_sha256.is_none());
    }

    #[test]
    fn unreviewed_or_unbound_sources_cannot_establish_compatibility() {
        let (policy, mut profile, campaign, observed) =
            synthetic_case(json!([]), json!({"status":"held"}));
        let profile_json = serde_json::to_string(&profile).unwrap();
        let source = SavedCompatibilityEvidence::Campaign(ReviewedCompatibilityJson {
            json: &campaign.to_json(),
            sha256: &"0".repeat(64),
        });
        assert!(matches!(
            evaluate(&policy, &profile_json, &observed, source, 2),
            Err(CompatibilityReportError::DigestMismatch("campaign"))
        ));
        profile.validity.expires_at += 1;
        assert!(matches!(
            evaluate(
                &policy,
                &serde_json::to_string(&profile).unwrap(),
                &observed,
                SavedCompatibilityEvidence::Unavailable,
                2
            ),
            Err(CompatibilityReportError::ProfileBinding)
        ));
        let record = json!({"profile_sha256":"0".repeat(64), "status":"untested"}).to_string();
        let source = SavedCompatibilityEvidence::ProducerStatus(ReviewedCompatibilityJson {
            json: &record,
            sha256: &digest(&record),
        });
        assert!(matches!(
            evaluate(&policy, &profile_json, &observed, source, 2),
            Err(CompatibilityReportError::ProducerProfileMismatch)
        ));
    }
}
