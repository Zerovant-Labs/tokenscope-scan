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

const FRAMEWORK_REVISION: &str = "23cb3df2979ba32e4228f3223f372510533dfd6b";

/// Synthetic lockfile: one Framework crate pinned at `FRAMEWORK_REVISION`.
const SYNTHETIC_LOCK: &[u8] = b"version = 4\n\n[[package]]\nname = \"tokenscope-model\"\nversion = \"0.1.0\"\nsource = \"git+https://github.com/Zerovant-Labs/tokenscope-framework.git?rev=23cb3df2979ba32e4228f3223f372510533dfd6b#23cb3df2979ba32e4228f3223f372510533dfd6b\"\n";

#[test]
fn release_evidence_authenticates_local_inputs_and_preserves_scope() {
    use tokenscope_scan::{ReleaseEvidenceError, verify_release_evidence};

    const LOCK: &[u8] = SYNTHETIC_LOCK;
    const CONFIG: &[u8] = b"fixture configuration\n";
    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let profile = serde_json::from_str::<ScanReport>(PROFILE).unwrap();
    let mut build = mock_build_claim(&profile);
    build.build_config_sha256 = digest(CONFIG);
    let dependencies = serde_json::to_vec(&json!({
        "schema_version": 1,
        "cargo_lock_sha256": digest(LOCK),
        "framework_revision": FRAMEWORK_REVISION
    }))
    .unwrap();
    let mut claim = json!({
        "schema_version": 1,
        "release": "fixture-1",
        "build": build,
        "dependency_manifest_sha256": digest(&dependencies)
    });
    let attestation = serde_json::to_vec(&claim).unwrap();
    let pin = "6759f59083b8ba28a7a60eb57b480dd73d8116a2fb4b43b5630abac16c133984";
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

fn framework_binary(name: &str) -> Vec<u8> {
    let dir = std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
        .expect("set TOKENSCOPE_PROGRAM_DIR to the verified Framework fixture directory");
    std::fs::read(std::path::Path::new(&dir).join(name)).unwrap()
}

fn program_id(address: &str) -> [u8; 32] {
    bs58::decode(address)
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap()
}

/// An IDL without account layouts gives the producer no recorded amount to compare.
#[test]
fn replay_without_a_recorded_amount_is_not_a_scored_comparison() {
    let elf = framework_binary("escrow.so");
    let mut idl: Value = serde_json::from_slice(&framework_binary("escrow-idl.json")).unwrap();
    idl.as_object_mut().unwrap().remove("accounts");
    let pid = program_id("3o3jk7aj2aGCGsbChkgeNdHcBmeEmGA7BtpnTXdVSgtr");
    let report = tokenscope_scan::autoscan::run(&pid, "", &elf, Some(&idl), None);

    assert!(report.ran, "{}", report.note);
    assert!(
        report.checks.iter().any(|c| c.outcome == "not-compared"),
        "{:?}",
        report.checks
    );
    assert!(
        report
            .checks
            .iter()
            .all(|c| c.outcome != "ok" && c.outcome != "mismatch"),
        "{:?}",
        report.checks
    );
}

#[test]
fn builtin_layout_scores_only_the_instruction_it_compares() {
    let elf = framework_binary("demo_escrow_corrected.so");
    let pid = program_id("AcYw1BmDMimEN7Simi8urSatz9YRvJrBBBwyD5mvwWUj");
    let report = tokenscope_scan::autoscan::run_pinocchio_escrow(&pid, &elf);
    let outcomes: Vec<_> = report
        .checks
        .iter()
        .map(|c| (c.instruction.as_str(), c.outcome.as_str()))
        .collect();
    assert_eq!(outcomes, [("init", "not-compared"), ("deposit", "ok")]);
    assert_eq!(report.score, Some(100));
}

mod compatibility {
    use std::{fs, path::PathBuf};

    use super::{Digest, Sha256, json};
    use tokenscope_model::{
        Campaign, DeclarationMatch, IdentityBinding, OutcomeClass,
        compatibility_profile::{
            CompatibilityDisposition, CompatibilityProfile, IssuerPolicyProfile,
            ObservedProfileContext, ProfileEvidence, ProfileExclusion, ProfileTarget, ScopeCheck,
        },
        evidence_view::Evidence,
        trace::{CatalogEvidenceGap, RequiredPropertyOutcome},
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

    fn fixture(name: &str) -> String {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/framework/fixtures/declaration-identity")
            .join(name);
        fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    }

    fn reviewed_fixture<'a>(manifest: &'a str, name: &str) -> (String, &'a str) {
        let sha256 = manifest
            .lines()
            .filter_map(|line| line.split_once("  "))
            .find_map(|(sha256, path)| (path == name).then_some(sha256))
            .unwrap_or_else(|| panic!("missing reviewed digest for {name}"));
        (fixture(name), sha256)
    }

    // The Framework samples supply PROFILE-1 and campaigns. Generate the X27
    // policy required by Scan's entry point from each synthetic declaration.
    fn synthetic_policy(profile: &CompatibilityProfile) -> String {
        json!({
            "kind": "issuer_policy_profile", "schema_version": 1,
            "profile": {"id": "fixture-policy", "version": "1"},
            "issuer_policy": profile.issuer_policy,
            "declared_extensions": [{"extension": "TransferFeeConfig", "stance": "required"}],
            "unlisted_extensions": "out_of_scope",
            "prerequisites": [{"id": "fixture-only", "statement": "Use the declared synthetic binary."}],
            "supported_versions": {
                "program_elf_sha256": [profile.target.elf_sha256],
                "runtimes": [{"name": profile.runtime.name, "versions": [profile.runtime.version]}]
            },
            "assessment_scope": profile.scope,
            "exclusions": profile.exclusions,
            "validity": profile.validity,
            "required_checks": profile.required_properties
        })
        .to_string()
    }

    fn synthetic_observed(profile: &CompatibilityProfile) -> ObservedProfileContext {
        ObservedProfileContext {
            target: Evidence::observed(profile.target.clone()),
            runtime: Evidence::observed(profile.runtime.clone()),
            issuer_policy: Evidence::observed(profile.issuer_policy.clone()),
            scope: Evidence::observed(profile.scope.clone()),
        }
    }

    #[test]
    fn reviewed_declaration_identity_samples_preserve_recorded_identity_and_scope() {
        use CatalogEvidenceGap::{IdentityMismatched, IdentityUnestablished};
        use CompatibilityDisposition::{Inconclusive, Verified};
        use DeclarationMatch::{Matching, Mismatched, Unavailable};
        use IdentityBinding::{Bound, Unestablished};

        let manifest = fixture("SHA256SUMS");
        assert_eq!(
            digest(&manifest),
            "b42d7ec9218f7725d3098a4d8ed284514f939a5b5a54e546f4c21e74bfd24f9d"
        );
        for (campaign, declaration, matched, identity, gap, disposition) in [
            (
                "campaign-bound-v1.json",
                "declaration-v1.json",
                Matching,
                Some(Bound),
                None,
                Verified,
            ),
            (
                "campaign-bound-v1.json",
                "declaration-edited-v1.json",
                Mismatched,
                Some(Bound),
                None,
                Inconclusive,
            ),
            (
                "campaign-mismatched-v1.json",
                "declaration-other-binary-v1.json",
                Matching,
                Some(IdentityBinding::Mismatched),
                Some(IdentityMismatched),
                Inconclusive,
            ),
            (
                "campaign-unbound-v1.json",
                "declaration-v1.json",
                Matching,
                Some(Unestablished),
                Some(IdentityUnestablished),
                Inconclusive,
            ),
            (
                "../saved-evidence/campaign-v1.json",
                "declaration-v1.json",
                Unavailable,
                None,
                None,
                Inconclusive,
            ),
        ] {
            let (campaign, campaign_sha256) = reviewed_fixture(&manifest, campaign);
            let (declaration, declaration_sha256) = reviewed_fixture(&manifest, declaration);
            let profile = CompatibilityProfile::from_json(&declaration).unwrap();
            let policy = synthetic_policy(&profile);
            let observed = synthetic_observed(&profile);
            let report = compatibility_report(
                ReviewedCompatibilityJson {
                    json: &policy,
                    sha256: &digest(&policy),
                },
                ReviewedCompatibilityJson {
                    json: &declaration,
                    sha256: declaration_sha256,
                },
                &observed,
                SavedCompatibilityEvidence::Campaign(ReviewedCompatibilityJson {
                    json: &campaign,
                    sha256: campaign_sha256,
                }),
                2,
            )
            .unwrap();
            assert_eq!(
                report.profile.declaration_sha256(),
                Some(declaration_sha256)
            );
            assert_eq!(report.profile_sha256, declaration_sha256);
            assert_eq!(report.evidence_sha256.as_deref(), Some(campaign_sha256));
            assert_eq!(report.assessment.scope.target, ScopeCheck::Matched);
            assert_eq!(report.assessment.scope.runtime, ScopeCheck::Matched);
            assert_eq!(report.assessment.disposition, disposition);
            assert_eq!(
                report.assessment.evidence,
                if disposition == Verified {
                    Evidence::observed(ProfileEvidence::Satisfied)
                } else {
                    Evidence::Unavailable
                }
            );

            let campaign = Campaign::from_json(&campaign).unwrap();
            let ledger = campaign.runs[0]
                .trace
                .as_ref()
                .unwrap()
                .required_property_evidence
                .as_ref()
                .unwrap();
            assert_eq!(ledger.declaration_match(&report.profile), matched);
            let catalog = report.catalog.unwrap();
            assert_eq!(
                catalog.source_campaign_sha256,
                campaign.redaction_source_sha256()
            );
            let run = &catalog.runs[0];
            assert_eq!(run.outcome, OutcomeClass::Pass);
            assert_eq!(run.declaration_sha256, ledger.declaration_sha256);
            assert_eq!(run.identity, identity);
            assert_eq!(run.evidence_gap, gap);
            if identity.is_none() {
                let historical = serde_json::to_value(run).unwrap();
                assert!(historical.get("declaration_sha256").is_none());
                assert!(historical.get("identity").is_none());
            }
        }
    }

    #[test]
    fn saved_required_positions_determine_scoped_dispositions() {
        use CompatibilityDisposition::*;
        use RequiredPropertyOutcome::{Held, Inapplicable, Missing, Violated};

        for (outcome, restricted, expected) in [
            (Held, false, Verified),
            (Held, true, Restricted),
            (
                Violated {
                    observed: "fixture difference".into(),
                },
                false,
                Failed,
            ),
            (
                Inapplicable {
                    reason: Some("fixture lacks the prerequisite".into()),
                },
                false,
                Inconclusive,
            ),
            (Missing, false, Inconclusive),
        ] {
            // Derive local verdict variants from the bound trace. The upstream fixtures above
            // exercise the reviewed declaration/campaign pairs byte for byte.
            let mut profile =
                CompatibilityProfile::from_json(&fixture("declaration-v1.json")).unwrap();
            profile.required_properties[0].allow_inapplicable = true;
            if restricted {
                profile.exclusions.push(ProfileExclusion {
                    subject: "other extensions".into(),
                    reason: "only the saved escrow scenario is in scope".into(),
                });
            }
            let policy = synthetic_policy(&profile);
            let mut observed = synthetic_observed(&profile);
            let profile_json = serde_json::to_string(&profile).unwrap();
            let mut campaign = Campaign::from_json(&fixture("campaign-bound-v1.json")).unwrap();
            let ledger = campaign.runs[0]
                .trace
                .as_mut()
                .unwrap()
                .required_property_evidence
                .as_mut()
                .unwrap();
            ledger.declaration_sha256 = Some(digest(&profile_json));
            ledger.properties[0].allow_inapplicable = true;
            ledger.properties[0].positions[0].outcome = outcome;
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
                evaluate(
                    &policy,
                    &profile_json,
                    &observed,
                    source,
                    profile.validity.expires_at
                )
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
        let declaration = fixture("declaration-v1.json");
        let profile = CompatibilityProfile::from_json(&declaration).unwrap();
        let policy = synthetic_policy(&profile);
        let observed = synthetic_observed(&profile);
        for (status, disposition) in [("unsupported", Unsupported), ("untested", Untested)] {
            let record =
                json!({"profile_sha256":digest(&declaration), "status":status}).to_string();
            let result = evaluate(
                &policy,
                &declaration,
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
            &declaration,
            &observed,
            SavedCompatibilityEvidence::Unavailable,
            2,
        )
        .unwrap();
        assert_eq!(unavailable.assessment.disposition, Inconclusive);
        assert_eq!(unavailable.assessment.scope.target, ScopeCheck::Matched);
        assert_eq!(unavailable.assessment.scope.runtime, ScopeCheck::Matched);
        assert!(matches!(
            unavailable.assessment.evidence,
            Evidence::Unavailable
        ));
        assert!(unavailable.evidence_sha256.is_none());
        assert!(unavailable.catalog.is_none());
    }

    #[test]
    fn unreviewed_or_unbound_sources_cannot_establish_compatibility() {
        let profile_json = fixture("declaration-v1.json");
        let mut profile = CompatibilityProfile::from_json(&profile_json).unwrap();
        let policy = synthetic_policy(&profile);
        let observed = synthetic_observed(&profile);
        let policy_declaration = IssuerPolicyProfile::from_json(&policy)
            .unwrap()
            .bind(
                profile.profile.clone(),
                profile.target.clone(),
                profile.runtime.clone(),
            )
            .unwrap();
        assert_eq!(policy_declaration, profile);
        assert_eq!(policy_declaration.declaration_sha256(), None);

        let source = SavedCompatibilityEvidence::Campaign(ReviewedCompatibilityJson {
            json: &fixture("campaign-bound-v1.json"),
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

const MONITOR_EVENTS: &str = include_str!("../../../fixtures/monitoring/events.json");

/// Synthetic upgradeable program with one configuration account.
#[derive(Clone)]
struct Chain {
    slot: u64,
    deploy_slot: u64,
    authority: u8,
    elf: &'static [u8],
    config: &'static [u8],
    closed: bool,
    offline: bool,
    /// The program account itself no longer exists.
    program_closed: bool,
    /// ProgramData is too short to hold its header.
    truncated: bool,
}

struct Monitored(std::cell::RefCell<Chain>);

impl Monitored {
    fn new() -> Self {
        Self(std::cell::RefCell::new(Chain {
            slot: 1_000,
            deploy_slot: 10,
            authority: 7,
            elf: b"\x7fELF synthetic v1",
            config: b"limit=1",
            closed: false,
            offline: false,
            program_closed: false,
            truncated: false,
        }))
    }

    /// Apply a change and move to a newer finalized slot.
    fn advance(&self, change: impl FnOnce(&mut Chain)) {
        let mut chain = self.0.borrow_mut();
        chain.slot += 1;
        change(&mut chain);
    }

    fn key(byte: u8) -> String {
        bs58::encode([byte; 32]).into_string()
    }

    fn account(&self, address: &str) -> Option<RpcAccount> {
        use tokenscope_scan::classify::BPF_LOADER_UPGRADEABLE;

        let chain = self.0.borrow();
        let account = |owner: &str, data: Vec<u8>| RpcAccount {
            owner: owner.into(),
            executable: true,
            lamports: 1,
            data,
        };
        if address == ADDRESS && chain.program_closed {
            None
        } else if address == ADDRESS {
            let mut data = 2u32.to_le_bytes().to_vec();
            data.extend([3; 32]);
            Some(account(BPF_LOADER_UPGRADEABLE, data))
        } else if address == Self::key(3) && !chain.closed {
            let mut data = 3u32.to_le_bytes().to_vec();
            data.extend(chain.deploy_slot.to_le_bytes());
            data.push(1);
            data.extend([chain.authority; 32]);
            data.extend(chain.elf);
            if chain.truncated {
                data.truncate(20);
            }
            Some(account(BPF_LOADER_UPGRADEABLE, data))
        } else if address == Self::key(4) {
            Some(account(&Self::key(5), chain.config.to_vec()))
        } else {
            None
        }
    }

    fn report(&self) -> ScanReport {
        scan(ADDRESS, self, &options())
    }
}

impl AccountSource for Monitored {
    fn get_account(&self, _: Cluster, address: &str) -> Result<Option<RpcAccount>, RpcError> {
        Ok(self.account(address))
    }

    fn get_finalized_accounts(
        &self,
        cluster: Cluster,
        addresses: &[String],
    ) -> Result<tokenscope_scan::rpc::FinalizedAccounts, RpcError> {
        if self.0.borrow().offline {
            return Err(timeout(cluster));
        }
        Ok(tokenscope_scan::rpc::FinalizedAccounts {
            slot: self.0.borrow().slot,
            accounts: addresses.iter().map(|a| self.account(a)).collect(),
        })
    }
}

#[test]
fn monitor_records_each_change_and_keeps_the_report_stale() {
    use tokenscope_scan::{MetadataField::*, Monitor, ReportFreshness};

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor
        .subscribe(&chain.report(), &[Monitored::key(4)], &chain)
        .unwrap();
    assert!(monitor.events_after(0).is_empty());
    chain.advance(|_| {});
    assert!(monitor.poll(&id, &chain).unwrap().is_none());
    chain.advance(|c| c.offline = true);
    monitor.poll(&id, &chain).unwrap();

    chain.advance(|c| {
        c.offline = false;
        c.deploy_slot = 20;
        c.elf = b"\x7fELF synthetic v2";
    });
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.changed, [DeploySlot, ElfSha256]);
    assert_eq!(event.report_freshness, ReportFreshness::Stale);
    chain.advance(|c| c.authority = 8);
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.changed, [UpgradeAuthority]);
    chain.advance(|c| c.config = b"limit=2");
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.changed, [ConfigurationSha256]);
    chain.advance(|c| c.config = b"limit=1");
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.report_freshness, ReportFreshness::Stale);

    // A lagging node must not rewind the history.
    chain.0.borrow_mut().slot = 1;
    chain.0.borrow_mut().config = b"limit=9";
    assert!(monitor.poll(&id, &chain).unwrap().is_none());

    assert_eq!(monitor.events_after(3).len(), 2);
    let sample: Value = serde_json::from_str(MONITOR_EVENTS).unwrap();
    assert_eq!(sample["version"], tokenscope_scan::MONITOR_VERSION);
    assert_eq!(
        sample["events"],
        serde_json::to_value(monitor.events_after(0)).unwrap()
    );
}

#[test]
fn monitor_gaps_are_reported_once_and_cannot_hide_a_change() {
    use tokenscope_scan::{MetadataField::*, Monitor, MonitorEventKind, ReportFreshness};

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    chain.advance(|c| c.offline = true);
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.kind, MonitorEventKind::Unverifiable);
    assert_eq!(event.report_freshness, ReportFreshness::Unknown);
    assert_eq!((event.observed_slot, &event.current), (None, &None));
    assert!(monitor.poll(&id, &chain).unwrap().is_none());

    chain.advance(|c| {
        c.offline = false;
        c.elf = b"\x7fELF synthetic v2";
    });
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.changed, [ElfSha256]);
    chain.advance(|c| c.closed = true);
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.changed, [DeploySlot, ElfSha256, UpgradeAuthority]);
}

#[test]
fn monitor_subscriptions_require_a_profile_and_accepted_reports() {
    use tokenscope_scan::{Monitor, MonitorError, ReportFreshness};

    let chain = Monitored::new();
    let old = chain.report();
    chain.advance(|c| c.elf = b"\x7fELF synthetic v2");
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&old, &[], &chain).unwrap();
    assert_eq!(
        monitor.subscriptions()[0].report_freshness,
        ReportFreshness::Stale
    );
    assert_eq!(monitor.events_after(0).len(), 1);

    assert!(matches!(
        monitor.subscribe(&old, &[], &chain),
        Err(MonitorError::DuplicateSubscription)
    ));
    assert!(matches!(
        monitor.subscribe(&old, &["not-an-address".into()], &chain),
        Err(MonitorError::InvalidConfiguration)
    ));
    let unknown: ScanReport = serde_json::from_str(UNKNOWN).unwrap();
    assert!(matches!(
        monitor.subscribe(&unknown, &[], &chain),
        Err(MonitorError::ReportNotMonitorable)
    ));
    let other: ScanReport = serde_json::from_str(PROFILE).unwrap();
    let mut elsewhere = other.clone();
    elsewhere.cluster = Some(Cluster::Testnet);
    assert!(matches!(
        monitor.accept_report(&id, &elsewhere, &chain),
        Err(MonitorError::TargetMismatch)
    ));

    chain.advance(|_| {});
    monitor.accept_report(&id, &chain.report(), &chain).unwrap();
    assert_eq!(
        monitor.subscriptions()[0].report_freshness,
        ReportFreshness::Current
    );
    monitor.unsubscribe(&id).unwrap();
    assert!(matches!(
        monitor.poll(&id, &chain),
        Err(MonitorError::UnknownSubscription)
    ));
    assert_eq!(monitor.events_after(0).len(), 1);
    assert_ne!(monitor.subscribe(&old, &[], &chain).unwrap(), id);
}

#[test]
fn monitor_history_persists_and_rejects_foreign_state() {
    use tokenscope_scan::{Monitor, MonitorError};

    let directory = std::env::temp_dir().join(format!("scan-monitor-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("state.json");
    assert_eq!(Monitor::load(&path).unwrap(), Monitor::default());

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    chain.advance(|c| c.authority = 8);
    monitor.poll(&id, &chain).unwrap();
    monitor.save(&path).unwrap();
    let mut restored = Monitor::load(&path).unwrap();
    assert_eq!(restored, monitor);
    chain.advance(|c| c.authority = 9);
    assert_eq!(restored.poll(&id, &chain).unwrap().unwrap().sequence, 2);

    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["version"] = json!(2);
    std::fs::write(&path, state.to_string()).unwrap();
    assert!(matches!(
        Monitor::load(&path),
        Err(MonitorError::UnsupportedVersion)
    ));
    std::fs::write(&path, b"{").unwrap();
    assert!(matches!(
        Monitor::load(&path),
        Err(MonitorError::Malformed(_))
    ));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn monitor_finalized_reads_require_a_slot_and_a_complete_account_list() {
    use tokenscope_scan::rpc::parse_finalized_accounts;

    let parsed =
        parse_finalized_accounts(&json!({"context":{"slot":5},"value":[null]}), 1).unwrap();
    assert_eq!((parsed.slot, parsed.accounts), (5, vec![None]));
    assert!(parse_finalized_accounts(&json!({"value":[null]}), 1).is_err());
    assert!(parse_finalized_accounts(&json!({"context":{"slot":5},"value":[]}), 1).is_err());
    let unsupported = Source(|_, _: &str| Ok(None));
    assert!(
        unsupported
            .get_finalized_accounts(Cluster::Devnet, &[ADDRESS.into()])
            .is_err()
    );
}

#[test]
fn framework_revision_is_checked_against_the_lockfile() {
    use tokenscope_scan::{FrameworkRevisionError as E, framework_lock, verify_framework_revision};

    let lock =
        |source: &str| format!("[[package]]\nname = \"tokenscope-model\"\nsource = \"{source}\"\n");
    let url = "git+https://github.com/Zerovant-Labs/tokenscope-framework.git";
    let other = "3".repeat(40);
    let locked = verify_framework_revision(SYNTHETIC_LOCK, FRAMEWORK_REVISION).unwrap();
    assert_eq!(locked.packages, ["tokenscope-model"]);
    assert_eq!(
        verify_framework_revision(SYNTHETIC_LOCK, &other),
        Err(E::Mismatch {
            declared: other.clone(),
            locked: FRAMEWORK_REVISION.into()
        })
    );
    assert_eq!(framework_lock(b"version = 4\n"), Err(E::NotFound));
    assert_eq!(framework_lock(&[0xff]), Err(E::NotText));
    assert_eq!(
        framework_lock(lock(&format!("{url}?rev=main")).as_bytes()),
        Err(E::Unpinned("tokenscope-model".into()))
    );
    assert_eq!(
        framework_lock(lock(&format!("{url}.evil#{other}")).as_bytes()),
        Err(E::ForeignSource("tokenscope-model".into()))
    );
    assert_eq!(
        framework_lock(lock("registry+https://github.com/rust-lang/crates.io-index").as_bytes()),
        Err(E::ForeignSource("tokenscope-model".into()))
    );
    let mixed = format!(
        "{}{}",
        lock(&format!("{url}#{other}")),
        lock(&format!("{url}#{FRAMEWORK_REVISION}"))
    );
    assert_eq!(framework_lock(mixed.as_bytes()), Err(E::Inconsistent));
    // Packages without a source are workspace members.
    let workspace = format!(
        "[[package]]\nname = \"tokenscope-scan\"\n{}",
        lock(&format!("{url}#{other}"))
    );
    assert_eq!(
        framework_lock(workspace.as_bytes()).unwrap().revision,
        other
    );
}

/// This repository's own lockfile resolves the revision its manifest declares.
#[test]
fn workspace_lockfile_matches_the_declared_framework_revision() {
    let manifest = include_str!("../Cargo.toml");
    let declared: Vec<&str> = manifest
        .lines()
        .filter(|line| line.starts_with("tokenscope-") && line.contains("tokenscope-framework"))
        .filter_map(|line| line.split("rev = \"").nth(1)?.split('"').next())
        .collect();
    assert!(declared.len() >= 3, "{declared:?}");
    assert!(declared.iter().all(|rev| *rev == declared[0]));
    let locked = tokenscope_scan::verify_framework_revision(
        include_bytes!("../../../Cargo.lock"),
        declared[0],
    )
    .unwrap();
    assert!(locked.packages.len() >= 3, "{:?}", locked.packages);
}

#[test]
fn source_to_binary_comparison_has_three_distinct_outcomes() {
    use tokenscope_scan::{
        SourceBinaryComparison as C, SourceBinaryGap as G, compare_source_to_binary,
    };

    let rebuilt = b"synthetic rebuilt program\0\0\0".to_vec();
    let digest = format!("{:x}", Sha256::digest(b"synthetic rebuilt program"));
    let mut profile = serde_json::from_str::<ScanReport>(PROFILE).unwrap();
    profile.program.as_mut().unwrap().elf_sha256 = digest.clone();
    let claim = mock_build_claim(&profile);
    let compare =
        |report: &ScanReport,
         claim: Option<&tokenscope_scan::BuildAttestation>,
         elf: Option<&[u8]>| { compare_source_to_binary(report, claim, elf) };

    assert_eq!(
        compare(&profile, Some(&claim), Some(&rebuilt)),
        C::Match {
            elf_sha256: digest.clone()
        }
    );
    // Zero padding does not change the comparison; other bytes do.
    let different = b"synthetic rebuilt program!";
    assert_eq!(
        compare(&profile, Some(&claim), Some(different)),
        C::Mismatch {
            rebuilt_sha256: format!("{:x}", Sha256::digest(different)),
            observed_sha256: digest.clone()
        }
    );
    let gap = |reason| C::Unverifiable { reason };
    assert_eq!(
        compare(&profile, Some(&claim), None),
        gap(G::NoRebuiltBinary)
    );
    assert_eq!(
        compare(&profile, Some(&claim), Some(&[0, 0])),
        gap(G::EmptyRebuiltBinary)
    );
    assert_eq!(
        compare(&profile, None, Some(&rebuilt)),
        gap(G::NoAttestation)
    );
    let unavailable = serde_json::from_str::<ScanReport>(UNKNOWN).unwrap();
    assert_eq!(
        compare(&unavailable, Some(&claim), Some(&rebuilt)),
        gap(G::NoObservedBinary)
    );
    let mut moved = claim.clone();
    moved.elf_sha256 = "9".repeat(64);
    assert_eq!(
        compare(&profile, Some(&moved), Some(&rebuilt)),
        gap(G::AttestationSubjectDiffers)
    );
    let mut invalid = claim.clone();
    invalid.source_revision = "short".into();
    assert_eq!(
        compare(&profile, Some(&invalid), Some(&rebuilt)),
        gap(G::InvalidAttestation)
    );
    // Outcomes are tagged on the wire so consumers cannot read a gap as a match.
    assert_eq!(
        serde_json::to_value(gap(G::NoRebuiltBinary)).unwrap(),
        json!({"outcome": "unverifiable", "reason": "no_rebuilt_binary"})
    );
}

/// Synthetic test identity: a fixed seed that signs nothing real.
fn test_publisher(
    seed: u8,
) -> (
    ring::signature::Ed25519KeyPair,
    tokenscope_scan::TrustedPublisher,
) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let trusted = tokenscope_scan::TrustedPublisher::from_base58(
        &bs58::encode(pair.public_key().as_ref()).into_string(),
    )
    .unwrap();
    (pair, trusted)
}

#[test]
fn signed_release_requires_the_trusted_publisher_key() {
    use tokenscope_scan::{
        RELEASE_SIGNATURE_DOMAIN, ReleaseEvidenceError, SignedReleaseError, TrustedPublisher,
        verify_signed_release_evidence,
    };

    const CONFIG: &[u8] = b"fixture configuration\n";
    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let profile = serde_json::from_str::<ScanReport>(PROFILE).unwrap();
    let mut build = mock_build_claim(&profile);
    build.build_config_sha256 = digest(CONFIG);
    let dependencies = serde_json::to_vec(&json!({
        "schema_version": 1,
        "cargo_lock_sha256": digest(SYNTHETIC_LOCK),
        "framework_revision": FRAMEWORK_REVISION
    }))
    .unwrap();
    let attestation = serde_json::to_vec(&json!({
        "schema_version": 1,
        "release": "fixture-1",
        "build": build,
        "dependency_manifest_sha256": digest(&dependencies)
    }))
    .unwrap();
    let sign = |pair: &ring::signature::Ed25519KeyPair, bytes: &[u8]| {
        let mut message = RELEASE_SIGNATURE_DOMAIN.to_vec();
        message.extend_from_slice(bytes);
        pair.sign(&message).as_ref().to_vec()
    };
    let (pair, trusted) = test_publisher(7);
    let signature = sign(&pair, &attestation);
    let verify = |who: &TrustedPublisher, signature: &[u8], bytes: &[u8], lock: &[u8]| {
        verify_signed_release_evidence(&profile, who, signature, bytes, &dependencies, lock, CONFIG)
    };

    let accepted = verify(&trusted, &signature, &attestation, SYNTHETIC_LOCK).unwrap();
    assert_eq!(accepted.publisher, trusted.address());
    assert_eq!(accepted.release.attestation.release, "fixture-1");
    assert_eq!(accepted.release.attestation_sha256, digest(&attestation));

    // A different key, a flipped byte, a short signature and a signature without the domain
    // prefix are all rejected.
    let (other_pair, other) = test_publisher(8);
    assert!(matches!(
        verify(&other, &signature, &attestation, SYNTHETIC_LOCK),
        Err(SignedReleaseError::Signature)
    ));
    let mut tampered = attestation.clone();
    tampered[10] ^= 1;
    assert!(matches!(
        verify(&trusted, &signature, &tampered, SYNTHETIC_LOCK),
        Err(SignedReleaseError::Signature)
    ));
    assert!(matches!(
        verify(&trusted, &signature[..63], &attestation, SYNTHETIC_LOCK),
        Err(SignedReleaseError::Signature)
    ));
    let bare = other_pair.sign(&attestation).as_ref().to_vec();
    assert!(matches!(
        verify(&other, &bare, &attestation, SYNTHETIC_LOCK),
        Err(SignedReleaseError::Signature)
    ));
    // A valid signature does not excuse local evidence that differs from the signed claim.
    assert!(matches!(
        verify(&trusted, &signature, &attestation, b"version = 4\n"),
        Err(SignedReleaseError::Release(
            ReleaseEvidenceError::ArtifactDigest("Cargo.lock")
        ))
    ));
    assert!(TrustedPublisher::from_base58("not a key").is_err());
    assert!(TrustedPublisher::from_base58("1111").is_err());
}

const NOW: u64 = 5_000;

struct Release {
    attestation: Vec<u8>,
    dependencies: Vec<u8>,
    profile: ScanReport,
}

const LIFECYCLE_CONFIG: &[u8] = b"fixture configuration\n";

/// A synthetic release signed by `seed`'s test identity. `window` is `(issued_at, expires_at)`;
/// `None` makes a version 1 attestation without a window.
fn lifecycle_release(window: Option<(u64, u64)>, name: &str) -> Release {
    release_for(
        serde_json::from_str::<ScanReport>(PROFILE).unwrap(),
        window,
        name,
    )
}

/// A release whose attested binary digest is the one `profile` observed.
fn release_for(profile: ScanReport, window: Option<(u64, u64)>, name: &str) -> Release {
    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let mut build = mock_build_claim(&profile);
    build.build_config_sha256 = digest(LIFECYCLE_CONFIG);
    let dependencies = serde_json::to_vec(&json!({
        "schema_version": 1,
        "cargo_lock_sha256": digest(SYNTHETIC_LOCK),
        "framework_revision": FRAMEWORK_REVISION
    }))
    .unwrap();
    let mut claim = json!({
        "schema_version": 1,
        "release": name,
        "build": build,
        "dependency_manifest_sha256": digest(&dependencies)
    });
    if let Some((issued, expires)) = window {
        claim["schema_version"] = json!(2);
        claim["issued_at"] = json!(issued);
        claim["expires_at"] = json!(expires);
    }
    Release {
        attestation: serde_json::to_vec(&claim).unwrap(),
        dependencies,
        profile,
    }
}

fn sign_release(seed: u8, bytes: &[u8]) -> Vec<u8> {
    let mut message = tokenscope_scan::RELEASE_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(bytes);
    test_publisher(seed).0.sign(&message).as_ref().to_vec()
}

fn lifecycle(
    trust: &tokenscope_scan::PublisherTrust,
    now: u64,
    seed: u8,
    release: &Release,
) -> Result<tokenscope_scan::SignedRelease, tokenscope_scan::ReleaseLifecycleError> {
    lifecycle_with_lock(trust, now, seed, release, SYNTHETIC_LOCK)
}

fn lifecycle_with_lock(
    trust: &tokenscope_scan::PublisherTrust,
    now: u64,
    seed: u8,
    release: &Release,
    lock: &[u8],
) -> Result<tokenscope_scan::SignedRelease, tokenscope_scan::ReleaseLifecycleError> {
    tokenscope_scan::verify_release_lifecycle(
        &release.profile,
        trust,
        now,
        &sign_release(seed, &release.attestation),
        &tokenscope_scan::ReleaseInputs {
            attestation: &release.attestation,
            dependency_manifest: &release.dependencies,
            lockfile: lock,
            build_config: LIFECYCLE_CONFIG,
        },
    )
}

fn address(seed: u8) -> String {
    test_publisher(seed).1.address()
}

#[test]
fn publisher_key_rotation_limits_each_key_to_its_period() {
    use tokenscope_scan::{PublisherTrust, ReleaseLifecycleError as E};

    // Key 1 issues until 3000; key 2 from 3000.
    let mut trust = PublisherTrust::default();
    trust.add_key(&address(1), 0, Some(3_000)).unwrap();
    trust.add_key(&address(2), 3_000, None).unwrap();

    let before = lifecycle_release(Some((2_000, 9_000)), "before-rotation");
    let after = lifecycle_release(Some((3_500, 9_000)), "after-rotation");
    let accepted = lifecycle(&trust, NOW, 1, &before).unwrap();
    assert_eq!(accepted.publisher, address(1));
    assert_eq!(
        lifecycle(&trust, NOW, 2, &after).unwrap().publisher,
        address(2)
    );
    // The retired key cannot issue after its period; the new key cannot reach back before it.
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &after),
        Err(E::KeyNotValidForIssuance)
    ));
    assert!(matches!(
        lifecycle(&trust, NOW, 2, &before),
        Err(E::KeyNotValidForIssuance)
    ));
    // An untrusted key and a signature over other bytes are the same failure.
    assert!(matches!(
        lifecycle(&trust, NOW, 3, &before),
        Err(E::Signature)
    ));
    let mismatched = tokenscope_scan::verify_release_lifecycle(
        &before.profile,
        &trust,
        NOW,
        &sign_release(1, b"different bytes"),
        &tokenscope_scan::ReleaseInputs {
            attestation: &before.attestation,
            dependency_manifest: &before.dependencies,
            lockfile: SYNTHETIC_LOCK,
            build_config: LIFECYCLE_CONFIG,
        },
    );
    assert!(matches!(mismatched, Err(E::Signature)));
}

#[test]
fn revoked_keys_and_releases_are_rejected_whatever_the_dates_say() {
    use tokenscope_scan::{PublisherTrust, ReleaseLifecycleError as E};

    let release = lifecycle_release(Some((2_000, 9_000)), "release-a");
    let digest = format!("{:x}", Sha256::digest(&release.attestation));
    let mut trust = PublisherTrust::default();
    trust.add_key(&address(1), 0, None).unwrap();
    assert!(lifecycle(&trust, NOW, 1, &release).is_ok());

    let mut revoked_release = trust.clone();
    revoked_release.revoke_release(&digest).unwrap();
    assert!(matches!(
        lifecycle(&revoked_release, NOW, 1, &release),
        Err(E::ReleaseRevoked)
    ));

    // Revoking the key rejects even a release that claims an early `issued_at`.
    trust.revoke_key(&address(1)).unwrap();
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &release),
        Err(E::KeyRevoked)
    ));
    // Revoking a key that was never listed leaves nothing to trust and still rejects it.
    let mut unknown = PublisherTrust::default();
    unknown.revoke_key(&address(4)).unwrap();
    assert!(matches!(
        lifecycle(&unknown, NOW, 4, &release),
        Err(E::KeyRevoked)
    ));
    assert!(trust.revoke_key("not a key").is_err());
}

#[test]
fn expired_superseded_and_unwindowed_releases_are_distinct_failures() {
    use tokenscope_scan::{PublisherTrust, ReleaseLifecycleError as E};

    let mut trust = PublisherTrust::default();
    trust.add_key(&address(1), 0, None).unwrap();
    let release = lifecycle_release(Some((2_000, 6_000)), "release-a");
    assert!(lifecycle(&trust, 5_999, 1, &release).is_ok());
    assert!(matches!(
        lifecycle(&trust, 6_000, 1, &release),
        Err(E::Expired(6_000))
    ));
    assert!(matches!(
        lifecycle(&trust, 1_999, 1, &release),
        Err(E::NotYetValid(2_000))
    ));

    let digest = format!("{:x}", Sha256::digest(&release.attestation));
    trust.supersede_release(&digest, "release-b").unwrap();
    match lifecycle(&trust, NOW, 1, &release) {
        Err(E::Superseded(by)) => assert_eq!(by, "release-b"),
        other => panic!("{other:?}"),
    }
    // Version 1 attestations stay valid for the earlier API and fail here with their own reason.
    let legacy = lifecycle_release(None, "legacy");
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &legacy),
        Err(E::NoValidityWindow)
    ));
    assert!(
        tokenscope_scan::verify_signed_release_evidence(
            &legacy.profile,
            &test_publisher(1).1,
            &sign_release(1, &legacy.attestation),
            &legacy.attestation,
            &legacy.dependencies,
            SYNTHETIC_LOCK,
            LIFECYCLE_CONFIG,
        )
        .is_ok()
    );
    // A window that ends when it starts is not a release.
    let empty = lifecycle_release(Some((6_000, 6_000)), "empty");
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &empty),
        Err(E::Release(_))
    ));
}

#[test]
fn lifecycle_checks_evidence_before_reporting_dates() {
    use tokenscope_scan::{PublisherTrust, ReleaseEvidenceError, ReleaseLifecycleError as E};

    let mut trust = PublisherTrust::default();
    trust.add_key(&address(1), 0, None).unwrap();
    let release = lifecycle_release(Some((2_000, 3_000)), "expired-and-wrong");
    // Expired and also built against a different lockfile: the evidence mismatch wins.
    let result = lifecycle_with_lock(&trust, NOW, 1, &release, b"version = 4\n");
    assert!(matches!(
        result,
        Err(E::Release(ReleaseEvidenceError::ArtifactDigest(
            "Cargo.lock"
        )))
    ));
}

#[test]
fn monitor_ignores_a_lagging_node_after_a_report_is_accepted() {
    use tokenscope_scan::{Monitor, ReportFreshness};

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    chain.advance(|c| c.elf = b"\x7fELF synthetic v2");
    assert!(monitor.poll(&id, &chain).unwrap().is_some());
    let accepted = chain.report();
    let high = monitor.subscriptions()[0].known.observed_slot;

    // The next node is behind the slot already seen and still serves version 1.
    {
        let mut lagging = chain.0.borrow_mut();
        lagging.slot = high - 5;
        lagging.elf = b"\x7fELF synthetic v1";
    }
    monitor.accept_report(&id, &accepted, &chain).unwrap();
    let events = monitor.events_after(0).len();
    assert!(monitor.poll(&id, &chain).unwrap().is_none());
    assert_eq!(monitor.events_after(0).len(), events);
    let subscription = &monitor.subscriptions()[0];
    assert_eq!(subscription.report_freshness, ReportFreshness::Current);
    assert_eq!(subscription.known.observed_slot, high);

    // A node that has caught up is believed again.
    chain.advance(|c| {
        c.slot = high + 1;
        c.elf = b"\x7fELF synthetic v3";
    });
    assert!(monitor.poll(&id, &chain).unwrap().is_some());
}

#[test]
fn monitor_reports_closed_and_reopened_programs() {
    use tokenscope_scan::{MetadataField::*, Monitor, ReportFreshness};

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    chain.advance(|c| c.program_closed = true);
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(
        event.changed,
        [Loader, DeploySlot, ElfSha256, UpgradeAuthority]
    );
    assert_eq!(event.report_freshness, ReportFreshness::Stale);
    assert!(event.indeterminate.is_empty());
    // Staying closed adds nothing; coming back is a change, never a return to current.
    chain.advance(|_| {});
    assert!(monitor.poll(&id, &chain).unwrap().is_none());
    chain.advance(|c| c.program_closed = false);
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(
        event.changed,
        [Loader, DeploySlot, ElfSha256, UpgradeAuthority]
    );
    assert_eq!(event.report_freshness, ReportFreshness::Stale);
}

#[test]
fn monitor_treats_malformed_account_data_as_unknown_not_unchanged() {
    use tokenscope_scan::{MetadataField::*, Monitor, MonitorEventKind, ReportFreshness};

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    chain.advance(|c| c.truncated = true);
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.kind, MonitorEventKind::Unverifiable);
    assert_eq!(event.changed, [] as [tokenscope_scan::MetadataField; 0]);
    assert_eq!(
        event.indeterminate,
        [DeploySlot, ElfSha256, UpgradeAuthority]
    );
    assert_eq!(event.report_freshness, ReportFreshness::Unknown);
    assert!(event.current.is_some());
    // Repeating the same malformed read adds nothing, and recovery does not clear the gap.
    chain.advance(|_| {});
    assert!(monitor.poll(&id, &chain).unwrap().is_none());
    chain.advance(|c| c.truncated = false);
    assert!(monitor.poll(&id, &chain).unwrap().is_none());
    assert_eq!(
        monitor.subscriptions()[0].report_freshness,
        ReportFreshness::Unknown
    );
}

/// A source that answers each call from a script, to model inconsistent nodes.
struct Scripted(std::cell::RefCell<Vec<Result<tokenscope_scan::rpc::FinalizedAccounts, RpcError>>>);

impl AccountSource for Scripted {
    fn get_account(&self, _: Cluster, _: &str) -> Result<Option<RpcAccount>, RpcError> {
        Ok(None)
    }

    fn get_finalized_accounts(
        &self,
        _: Cluster,
        _: &[String],
    ) -> Result<tokenscope_scan::rpc::FinalizedAccounts, RpcError> {
        self.0.borrow_mut().remove(0)
    }
}

#[test]
fn monitor_rejects_inconsistent_node_answers() {
    use tokenscope_scan::{Monitor, MonitorEventKind, ReportFreshness, rpc::FinalizedAccounts};

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    let program = chain.account(ADDRESS);
    let wrong_count = Scripted(std::cell::RefCell::new(vec![
        Ok(FinalizedAccounts {
            slot: 2_000,
            accounts: vec![program.clone()],
        }),
        // Too many accounts for the request.
        Ok(FinalizedAccounts {
            slot: 2_000,
            accounts: vec![program.clone(); 4],
        }),
    ]));
    let event = monitor.poll(&id, &wrong_count).unwrap().unwrap();
    assert_eq!(event.kind, MonitorEventKind::Unverifiable);
    assert_eq!(event.report_freshness, ReportFreshness::Unknown);

    // ProgramData moves between the locating read and the value read.
    let mut relinked = program.clone().unwrap();
    relinked.data[4..].copy_from_slice(&[9; 32]);
    let moved = Scripted(std::cell::RefCell::new(vec![
        Ok(FinalizedAccounts {
            slot: 2_001,
            accounts: vec![program],
        }),
        Ok(FinalizedAccounts {
            slot: 2_001,
            accounts: vec![Some(relinked), None],
        }),
    ]));
    assert!(monitor.poll(&id, &moved).unwrap().is_none());
    // A second distinct failure kind still adds no event: the gap was already reported.
    let refused = Scripted(std::cell::RefCell::new(vec![Err(timeout(Cluster::Devnet))]));
    assert!(monitor.poll(&id, &refused).unwrap().is_none());
    assert_eq!(monitor.events_after(0).len(), 1);
}

/// Local JSON-RPC stand-in that answers each request from a script and records the bodies.
/// It listens on loopback only, so no test here reaches a public endpoint.
struct ScriptedHttp {
    url: String,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl ScriptedHttp {
    fn serve(script: Vec<(u16, String)>) -> Self {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/private-token", listener.local_addr().unwrap());
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for (status, body) in script {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut request = vec![0; length];
                reader.read_exact(&mut request).unwrap();
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8(request).unwrap());
                let mut stream = stream;
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self { url, requests }
    }

    fn rpc(&self) -> tokenscope_scan::rpc::HttpRpc {
        tokenscope_scan::rpc::HttpRpc::with_endpoint(Cluster::Devnet, &self.url)
    }
}

fn ok_body(slot: u64) -> String {
    json!({"jsonrpc":"2.0","id":1,"result":{"context":{"slot":slot},"value":[null]}}).to_string()
}

#[test]
fn http_collector_retries_rate_limits_and_reads_only() {
    let server = ScriptedHttp::serve(vec![
        (429, "slow down".into()),
        (503, "busy".into()),
        (200, ok_body(77)),
    ]);
    let read = server
        .rpc()
        .get_finalized_accounts(Cluster::Devnet, &[ADDRESS.into()])
        .unwrap();
    assert_eq!((read.slot, read.accounts), (77, vec![None]));
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    for body in requests.iter() {
        let body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["method"], "getMultipleAccounts");
        assert_eq!(body["params"][1]["commitment"], "finalized");
    }
}

#[test]
fn http_failures_are_errors_that_never_echo_the_endpoint() {
    use tokenscope_scan::rpc::HttpRpc;

    let cases: Vec<(&str, Vec<(u16, String)>)> = vec![
        ("persistent rate limit", vec![(429, String::new()); 3]),
        ("forbidden", vec![(403, "no".into())]),
        ("malformed JSON", vec![(200, "{not json".into())]),
        ("RPC error object", vec![(200, json!({"error":{"code":-32005,"message":"Node is behind"}}).to_string())]),
        ("missing slot", vec![(200, json!({"result":{"value":[null]}}).to_string())]),
        ("wrong account count", vec![(200, json!({"result":{"context":{"slot":9},"value":[null,null]}}).to_string())]),
        ("bad base64", vec![(200, json!({"result":{"context":{"slot":9},"value":[{"owner":"x","data":["***","base64"]}]}}).to_string())]),
        ("null result", vec![(200, json!({"result":null}).to_string())]),
    ];
    for (label, script) in cases {
        let server = ScriptedHttp::serve(script);
        let error = server
            .rpc()
            .get_finalized_accounts(Cluster::Devnet, &[ADDRESS.into()])
            .expect_err(label);
        assert!(
            !error.to_string().contains("private-token"),
            "{label}: {error}"
        );
    }
    // A closed port is an error too, and never a hang.
    let closed = HttpRpc::with_endpoint(Cluster::Devnet, "http://127.0.0.1:9/private-token");
    assert!(
        closed
            .get_finalized_accounts(Cluster::Devnet, &[ADDRESS.into()])
            .is_err()
    );
}

#[test]
fn monitor_over_a_rate_limited_node_reports_one_gap_and_keeps_history() {
    use tokenscope_scan::{Monitor, MonitorEventKind, ReportFreshness};

    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    let limited = ScriptedHttp::serve(vec![(429, String::new()); 6]);
    let rpc = limited.rpc();
    let event = monitor.poll(&id, &rpc).unwrap().unwrap();
    assert_eq!(event.kind, MonitorEventKind::Unverifiable);
    assert_eq!(event.report_freshness, ReportFreshness::Unknown);
    assert!(monitor.poll(&id, &rpc).unwrap().is_none());
    let state = serde_json::to_string(&monitor.events_after(0)).unwrap();
    assert!(
        !state.contains("private-token") && !state.contains("HTTP 429"),
        "{state}"
    );
    assert_eq!(monitor.events_after(0).len(), 1);
}

fn trust_with(keys: &[(u8, u64, Option<u64>)]) -> tokenscope_scan::PublisherTrust {
    let mut trust = tokenscope_scan::PublisherTrust::default();
    for (seed, from, until) in keys {
        trust.add_key(&address(*seed), *from, *until).unwrap();
    }
    trust
}

fn digest_of(release: &Release) -> String {
    format!("{:x}", Sha256::digest(&release.attestation))
}

#[test]
fn key_periods_include_their_start_exclude_their_end_and_may_overlap_across_keys() {
    use tokenscope_scan::{ReleaseLifecycleError as E, TrustRecordError};

    // Key 1 until 3000 and key 2 from 2500: both may issue in the overlap.
    let trust = trust_with(&[(1, 0, Some(3_000)), (2, 2_500, None)]);
    let at = |issued: u64, seed: u8| {
        lifecycle(
            &trust,
            NOW,
            seed,
            &lifecycle_release(Some((issued, 9_000)), "r"),
        )
    };
    assert!(at(2_999, 1).is_ok());
    assert!(matches!(at(3_000, 1), Err(E::KeyNotValidForIssuance)));
    assert!(matches!(at(2_499, 2), Err(E::KeyNotValidForIssuance)));
    assert!(at(2_500, 2).is_ok());
    assert!(at(2_750, 1).is_ok() && at(2_750, 2).is_ok());

    // One key may hold adjacent periods, never overlapping ones or an empty one.
    let mut one = trust_with(&[(1, 0, Some(100))]);
    assert!(one.add_key(&address(1), 100, None).is_ok());
    assert_eq!(
        one.add_key(&address(1), 50, Some(150)),
        Err(TrustRecordError::OverlappingPeriods)
    );
    assert_eq!(
        one.add_key(&address(1), 500, None),
        Err(TrustRecordError::OverlappingPeriods)
    );
    assert_eq!(
        one.add_key(&address(2), 10, Some(10)),
        Err(TrustRecordError::EmptyPeriod)
    );
    assert_eq!(
        one.add_key(&address(2), 10, Some(9)),
        Err(TrustRecordError::EmptyPeriod)
    );
}

#[test]
fn trust_records_reject_malformed_input_and_change_nothing() {
    use tokenscope_scan::{PublisherTrust, TrustRecordError as R};

    let mut trust = PublisherTrust::default();
    let before = trust.clone();
    assert_eq!(trust.add_key("not a key", 0, None), Err(R::InvalidKey));
    assert_eq!(trust.add_key("1111", 0, None), Err(R::InvalidKey));
    assert_eq!(trust.revoke_key(""), Err(R::InvalidKey));
    let upper = "A".repeat(64);
    for bad in ["", "abc", upper.as_str(), &"g".repeat(64)] {
        assert_eq!(trust.revoke_release(bad), Err(R::InvalidDigest));
        assert_eq!(trust.supersede_release(bad, "next"), Err(R::InvalidDigest));
    }
    let digest = "a".repeat(64);
    for bad in ["", "  ", "tab\there", &"x".repeat(129)] {
        assert_eq!(
            trust.supersede_release(&digest, bad),
            Err(R::InvalidSuccessor)
        );
    }
    assert_eq!(trust, before);
    assert!(trust.is_empty());
}

#[test]
fn revocation_outranks_periods_listings_and_every_other_outcome() {
    use tokenscope_scan::{PublisherTrust, ReleaseLifecycleError as E};

    let release = lifecycle_release(Some((2_000, 9_000)), "r");
    let digest = digest_of(&release);

    // A revoked key wins over a valid period, a superseded release and an expired release.
    let mut trust = trust_with(&[(1, 0, Some(4_000))]);
    trust.supersede_release(&digest, "next").unwrap();
    trust.revoke_key(&address(1)).unwrap();
    trust.revoke_key(&address(1)).unwrap();
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &release),
        Err(E::KeyRevoked)
    ));
    assert!(matches!(
        lifecycle(&trust, 99_999, 1, &release),
        Err(E::KeyRevoked)
    ));
    // Adding the key again afterwards does not restore it.
    trust.add_key(&address(1), 5_000, None).unwrap();
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &release),
        Err(E::KeyRevoked)
    ));
    // Revoking before listing is the same.
    let mut early = PublisherTrust::default();
    early.revoke_key(&address(1)).unwrap();
    early.add_key(&address(1), 0, None).unwrap();
    assert!(matches!(
        lifecycle(&early, NOW, 1, &release),
        Err(E::KeyRevoked)
    ));
    // A revoked release outranks supersession and expiry; supersession outranks expiry.
    let mut trust = trust_with(&[(1, 0, None)]);
    trust.supersede_release(&digest, "next").unwrap();
    assert!(matches!(
        lifecycle(&trust, 99_999, 1, &release),
        Err(E::Superseded(_))
    ));
    trust.revoke_release(&digest).unwrap();
    assert!(matches!(
        lifecycle(&trust, 99_999, 1, &release),
        Err(E::ReleaseRevoked)
    ));
    // Revoking one release leaves a different release by the same key alone.
    let other = lifecycle_release(Some((2_000, 9_000)), "other");
    assert!(lifecycle(&trust, NOW, 1, &other).is_ok());
}

#[test]
fn supersession_must_be_consistent() {
    use tokenscope_scan::{ReleaseLifecycleError as E, TrustRecordError as R};

    let release = lifecycle_release(Some((2_000, 9_000)), "release-a");
    let digest = digest_of(&release);
    let mut trust = trust_with(&[(1, 0, None)]);
    trust.supersede_release(&digest, "release-b").unwrap();
    // Recording the same pair again is harmless; a different successor is a conflict.
    assert!(trust.supersede_release(&digest, "release-b").is_ok());
    assert_eq!(
        trust.supersede_release(&digest, "release-c"),
        Err(R::ConflictingSupersession)
    );
    match lifecycle(&trust, NOW, 1, &release) {
        Err(E::Superseded(by)) => assert_eq!(by, "release-b"),
        other => panic!("{other:?}"),
    }
    // A release recorded as superseded by itself is bad trust data, not a valid release.
    let mut circular = trust_with(&[(1, 0, None)]);
    circular.supersede_release(&digest, "release-a").unwrap();
    assert!(matches!(
        lifecycle(&circular, NOW, 1, &release),
        Err(E::InconsistentTrust)
    ));
}

#[test]
fn missing_or_unrelated_trust_fails_closed() {
    use tokenscope_scan::{PublisherTrust, ReleaseLifecycleError as E};

    let release = lifecycle_release(Some((2_000, 9_000)), "r");
    assert!(matches!(
        lifecycle(&PublisherTrust::default(), NOW, 1, &release),
        Err(E::NoTrustEvidence)
    ));
    // Trust for other publishers, or only revocations, never accepts an unlisted identity.
    assert!(matches!(
        lifecycle(&trust_with(&[(2, 0, None)]), NOW, 1, &release),
        Err(E::Signature)
    ));
    let mut revocations = PublisherTrust::default();
    revocations.revoke_release(&digest_of(&release)).unwrap();
    assert!(matches!(
        lifecycle(&revocations, NOW, 1, &release),
        Err(E::Signature)
    ));
}

#[test]
fn clock_boundaries_are_exact() {
    use tokenscope_scan::ReleaseLifecycleError as E;

    let trust = trust_with(&[(1, 0, None)]);
    let release = lifecycle_release(Some((2_000, 6_000)), "r");
    let at = |now| lifecycle(&trust, now, 1, &release);
    assert!(matches!(at(0), Err(E::NotYetValid(2_000))));
    assert!(matches!(at(1_999), Err(E::NotYetValid(2_000))));
    assert!(at(2_000).is_ok());
    assert!(at(5_999).is_ok());
    assert!(matches!(at(6_000), Err(E::Expired(6_000))));
    assert!(matches!(at(u64::MAX), Err(E::Expired(6_000))));
    // The largest representable window still works at its start.
    let wide = lifecycle_release(Some((0, u64::MAX)), "wide");
    assert!(lifecycle(&trust, 0, 1, &wide).is_ok());
    assert!(lifecycle(&trust, u64::MAX - 1, 1, &wide).is_ok());
    assert!(matches!(
        lifecycle(&trust, u64::MAX, 1, &wide),
        Err(E::Expired(_))
    ));
}

#[test]
fn a_signed_release_cannot_be_replayed_for_another_target_or_altered_evidence() {
    use tokenscope_scan::{
        BuildEvidenceError, ReleaseEvidenceError as Ev, ReleaseLifecycleError as E,
    };

    let trust = trust_with(&[(1, 0, None)]);
    let release = lifecycle_release(Some((2_000, 9_000)), "r");
    assert!(lifecycle(&trust, NOW, 1, &release).is_ok());
    let signature = sign_release(1, &release.attestation);
    let inputs = |release: &Release| {
        move |report: &ScanReport,
              attestation: &[u8],
              manifest: &[u8],
              lock: &[u8],
              config: &[u8]| {
            let _ = release;
            tokenscope_scan::verify_release_lifecycle(
                report,
                &trust_with(&[(1, 0, None)]),
                NOW,
                &signature,
                &tokenscope_scan::ReleaseInputs {
                    attestation,
                    dependency_manifest: manifest,
                    lockfile: lock,
                    build_config: config,
                },
            )
        }
    };
    let verify = inputs(&release);
    let (att, dep) = (&release.attestation[..], &release.dependencies[..]);

    // Same signature, another program or another binary: the release names a different target.
    let mut elsewhere = release.profile.clone();
    elsewhere.address = Some(Monitored::key(9));
    assert!(matches!(
        verify(&elsewhere, att, dep, SYNTHETIC_LOCK, LIFECYCLE_CONFIG),
        Err(E::Release(Ev::Build(BuildEvidenceError::SubjectMismatch)))
    ));
    let mut upgraded = release.profile.clone();
    upgraded.program.as_mut().unwrap().elf_sha256 = "9".repeat(64);
    assert!(matches!(
        verify(&upgraded, att, dep, SYNTHETIC_LOCK, LIFECYCLE_CONFIG),
        Err(E::Release(Ev::Build(BuildEvidenceError::SubjectMismatch)))
    ));
    let mut other_cluster = release.profile.clone();
    other_cluster.cluster = Some(Cluster::Testnet);
    assert!(matches!(
        verify(&other_cluster, att, dep, SYNTHETIC_LOCK, LIFECYCLE_CONFIG),
        Err(E::Release(Ev::Build(BuildEvidenceError::SubjectMismatch)))
    ));
    // The signature binds the exact attestation bytes, including the release identifier.
    let renamed = String::from_utf8(release.attestation.clone())
        .unwrap()
        .replace("\"release\":\"r\"", "\"release\":\"s\"");
    assert_ne!(renamed.as_bytes(), att);
    assert!(matches!(
        verify(
            &release.profile,
            renamed.as_bytes(),
            dep,
            SYNTHETIC_LOCK,
            LIFECYCLE_CONFIG
        ),
        Err(E::Signature)
    ));
    // Swapped manifest, lockfile or configuration do not match what was signed.
    assert!(matches!(
        verify(
            &release.profile,
            att,
            b"{}",
            SYNTHETIC_LOCK,
            LIFECYCLE_CONFIG
        ),
        Err(E::Release(Ev::ArtifactDigest("dependency manifest")))
    ));
    assert!(matches!(
        verify(
            &release.profile,
            att,
            dep,
            b"version = 4\n",
            LIFECYCLE_CONFIG
        ),
        Err(E::Release(Ev::ArtifactDigest("Cargo.lock")))
    ));
    assert!(matches!(
        verify(&release.profile, att, dep, SYNTHETIC_LOCK, b"other"),
        Err(E::Release(Ev::ArtifactDigest("build configuration")))
    ));
    // Replaying the same release after its window closes gains nothing.
    assert!(matches!(
        lifecycle(&trust, 9_000, 1, &release),
        Err(E::Expired(9_000))
    ));
}

#[test]
fn legacy_and_windowed_attestations_stay_separate() {
    use tokenscope_scan::{ReleaseEvidenceError as Ev, ReleaseLifecycleError as E};

    let trust = trust_with(&[(1, 0, None)]);
    let legacy = lifecycle_release(None, "legacy");
    // Readable by the earlier API, unable to satisfy the lifecycle.
    assert!(
        tokenscope_scan::verify_release_evidence(
            &legacy.profile,
            &digest_of(&legacy),
            &legacy.attestation,
            &legacy.dependencies,
            SYNTHETIC_LOCK,
            LIFECYCLE_CONFIG,
        )
        .is_ok()
    );
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &legacy),
        Err(E::NoValidityWindow)
    ));
    // A version 1 claim with a window, or a version 2 claim without one, is invalid.
    let mut hybrid = lifecycle_release(Some((2_000, 9_000)), "hybrid");
    let mut json: Value = serde_json::from_slice(&hybrid.attestation).unwrap();
    json["schema_version"] = json!(1);
    hybrid.attestation = serde_json::to_vec(&json).unwrap();
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &hybrid),
        Err(E::Release(Ev::InvalidRelease))
    ));
    let mut bare = lifecycle_release(None, "bare");
    let mut json: Value = serde_json::from_slice(&bare.attestation).unwrap();
    json["schema_version"] = json!(2);
    bare.attestation = serde_json::to_vec(&json).unwrap();
    assert!(matches!(
        lifecycle(&trust, NOW, 1, &bare),
        Err(E::Release(Ev::InvalidRelease))
    ));
}

#[test]
fn trust_state_round_trips_in_a_stable_order_and_refuses_bad_input() {
    use tokenscope_scan::{
        PublisherTrust, TRUST_VERSION, TrustRecordError as R, TrustStateError as S,
    };

    let digest = "b".repeat(64);
    let mut trust = trust_with(&[(2, 3_000, None), (1, 0, Some(3_000))]);
    trust.revoke_key(&address(5)).unwrap();
    trust.revoke_release(&digest).unwrap();
    trust.supersede_release(&"c".repeat(64), "next").unwrap();
    let bytes = trust.to_json();
    assert_eq!(PublisherTrust::from_json(&bytes).unwrap(), trust);
    // Insertion order does not change the bytes.
    let mut reordered = trust_with(&[(1, 0, Some(3_000)), (2, 3_000, None)]);
    reordered
        .supersede_release(&"c".repeat(64), "next")
        .unwrap();
    reordered.revoke_release(&digest).unwrap();
    reordered.revoke_key(&address(5)).unwrap();
    assert_eq!(reordered.to_json(), bytes);
    let state: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(state["version"], TRUST_VERSION);
    assert_eq!(state["keys"][0]["key"], address(1).min(address(2)));

    let load = |edit: &dyn Fn(&mut Value)| {
        let mut state = state.clone();
        edit(&mut state);
        PublisherTrust::from_json(state.to_string().as_bytes())
    };
    assert!(matches!(
        load(&|s| s["version"] = json!(2)),
        Err(S::UnsupportedVersion)
    ));
    assert!(matches!(
        load(&|s| s["extra"] = json!(1)),
        Err(S::Malformed(_))
    ));
    assert!(matches!(
        load(&|s| {
            s.as_object_mut().unwrap().remove("keys");
        }),
        Err(S::Malformed(_))
    ));
    assert!(matches!(
        load(&|s| s["keys"][0]["extra"] = json!(1)),
        Err(S::Malformed(_))
    ));
    assert!(matches!(
        load(&|s| s["keys"][0]["key"] = json!("bad")),
        Err(S::Record(R::InvalidKey))
    ));
    assert!(matches!(
        load(&|s| {
            let k = s["keys"][0].clone();
            s["keys"].as_array_mut().unwrap().push(k)
        }),
        Err(S::Record(R::OverlappingPeriods))
    ));
    assert!(matches!(
        load(&|s| {
            let k = s["revoked_keys"][0].clone();
            s["revoked_keys"].as_array_mut().unwrap().push(k)
        }),
        Err(S::Record(R::Duplicate))
    ));
    assert!(matches!(
        load(&|s| {
            let k = s["revoked_releases"][0].clone();
            s["revoked_releases"].as_array_mut().unwrap().push(k)
        }),
        Err(S::Record(R::Duplicate))
    ));
    assert!(matches!(
        load(&|s| s["revoked_releases"][0] = json!("XYZ")),
        Err(S::Record(R::InvalidDigest))
    ));
    assert!(matches!(
        load(&|s| {
            let mut k = s["superseded"][0].clone();
            k["successor"] = json!("other");
            s["superseded"].as_array_mut().unwrap().push(k)
        }),
        Err(S::Record(R::Duplicate))
    ));
    assert!(matches!(
        PublisherTrust::from_json(b"{"),
        Err(S::Malformed(_))
    ));
    assert!(matches!(
        PublisherTrust::from_json(b""),
        Err(S::Malformed(_))
    ));
    // An empty but well-formed state loads as no trust, which verification then refuses.
    let empty = PublisherTrust::default().to_json();
    assert!(PublisherTrust::from_json(&empty).unwrap().is_empty());
}

fn scratch(name: &str) -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!("scan-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// Subscribe a monitor to the synthetic chain and record one change, so there is state to save.
fn changed_monitor(chain: &Monitored) -> (tokenscope_scan::Monitor, String) {
    let mut monitor = tokenscope_scan::Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], chain).unwrap();
    chain.advance(|c| c.authority = 8);
    monitor.poll(&id, chain).unwrap().unwrap();
    (monitor, id)
}

#[test]
fn monitor_state_survives_crashes_and_refuses_corrupt_files() {
    use tokenscope_scan::{Monitor, MonitorError};

    let directory = scratch("corrupt");
    let path = directory.join("state.json");
    let chain = Monitored::new();
    let (monitor, _) = changed_monitor(&chain);
    monitor.save(&path).unwrap();
    let good = std::fs::read(&path).unwrap();

    // A crash mid-write leaves garbage in the temporary file, never in the state.
    std::fs::write(directory.join("state.json.tmp"), b"{\"version\":1,\"subs").unwrap();
    assert_eq!(Monitor::load(&path).unwrap(), monitor);
    monitor.save(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), good);

    // Truncated, empty and padded files are errors, not an empty monitor.
    for bad in [&good[..good.len() / 2], &good[..1], b"", b"null", b"[]"] {
        std::fs::write(&path, bad).unwrap();
        assert!(matches!(
            Monitor::load(&path),
            Err(MonitorError::Malformed(_))
        ));
    }
    let mut unknown: Value = serde_json::from_slice(&good).unwrap();
    unknown["surprise"] = json!(true);
    std::fs::write(&path, unknown.to_string()).unwrap();
    assert!(matches!(
        Monitor::load(&path),
        Err(MonitorError::Malformed(_))
    ));
    // A directory in place of the file is an I/O error.
    assert!(matches!(
        Monitor::load(&directory),
        Err(MonitorError::Io(_))
    ));
    // A missing file is the only case that starts empty.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(Monitor::load(&path).unwrap(), Monitor::default());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn monitor_state_that_contradicts_itself_is_refused() {
    use tokenscope_scan::{Monitor, MonitorError};

    let directory = scratch("inconsistent");
    let path = directory.join("state.json");
    let chain = Monitored::new();
    let (monitor, _) = changed_monitor(&chain);
    monitor.save(&path).unwrap();
    let good: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let load = |edit: &dyn Fn(&mut Value)| {
        let mut state = good.clone();
        edit(&mut state);
        std::fs::write(&path, state.to_string()).unwrap();
        Monitor::load(&path)
    };
    assert!(Monitor::load(&path).is_ok());
    let inconsistent =
        |r: Result<Monitor, MonitorError>| matches!(r, Err(MonitorError::Inconsistent(_)));
    assert!(inconsistent(load(&|s| s["next_subscription"] = json!(1))));
    assert!(inconsistent(load(
        &|s| s["subscriptions"][0]["id"] = json!("sub-0")
    )));
    assert!(inconsistent(load(
        &|s| s["subscriptions"][0]["id"] = json!("x")
    )));
    assert!(inconsistent(load(&|s| {
        let again = s["subscriptions"][0].clone();
        s["subscriptions"].as_array_mut().unwrap().push(again);
    })));
    assert!(inconsistent(load(
        &|s| s["subscriptions"][0]["configuration_accounts"] = json!(["nope"])
    )));
    assert!(inconsistent(load(
        &|s| s["events"][0]["sequence"] = json!(0)
    )));
    assert!(inconsistent(load(&|s| {
        let again = s["events"][0].clone();
        s["events"].as_array_mut().unwrap().push(again);
    })));
    assert!(inconsistent(load(&|s| s["next_event"] = json!(1))));
    assert!(inconsistent(load(&|s| s["delivered"] = json!({"a": 99}))));
    // An older file without the newer fields loads, and its sequence continues.
    let legacy = load(&|s| {
        let object = s.as_object_mut().unwrap();
        object.remove("next_event");
        object.remove("delivered");
    })
    .unwrap();
    assert_eq!(legacy, monitor);
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn a_restarted_monitor_keeps_its_baseline_gaps_and_sequence() {
    use tokenscope_scan::{Monitor, MonitorEventKind, ReportFreshness};

    let directory = scratch("restart");
    let path = directory.join("state.json");
    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    chain.advance(|c| c.offline = true);
    assert_eq!(
        monitor.poll(&id, &chain).unwrap().unwrap().kind,
        MonitorEventKind::Unverifiable
    );
    monitor.save(&path).unwrap();
    drop(monitor);

    let mut restarted = Monitor::load(&path).unwrap();
    // The outage is not announced twice, and recovery does not clear it.
    assert!(restarted.poll(&id, &chain).unwrap().is_none());
    chain.advance(|c| c.offline = false);
    assert!(restarted.poll(&id, &chain).unwrap().is_none());
    assert_eq!(restarted.events_after(0).len(), 1);
    assert_eq!(
        restarted.subscriptions()[0].report_freshness,
        ReportFreshness::Unknown
    );
    // A node that is behind what was saved is ignored after the restart too.
    let high = restarted.subscriptions()[0].known.observed_slot;
    {
        let mut lagging = chain.0.borrow_mut();
        lagging.slot = high - 1;
        lagging.authority = 1;
    }
    assert!(restarted.poll(&id, &chain).unwrap().is_none());
    // A real change after the restart continues the sequence and makes the report stale.
    chain.advance(|c| {
        c.slot = high + 1;
        c.authority = 9;
    });
    let event = restarted.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.sequence, 2);
    assert_eq!(event.report_freshness, ReportFreshness::Stale);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Counts every read, to show that a refusal happens before any request.
struct Counting<'a>(&'a Monitored, std::cell::Cell<usize>);

impl AccountSource for Counting<'_> {
    fn get_account(&self, cluster: Cluster, address: &str) -> Result<Option<RpcAccount>, RpcError> {
        self.0.get_account(cluster, address)
    }

    fn get_finalized_accounts(
        &self,
        cluster: Cluster,
        addresses: &[String],
    ) -> Result<tokenscope_scan::rpc::FinalizedAccounts, RpcError> {
        self.1.set(self.1.get() + 1);
        self.0.get_finalized_accounts(cluster, addresses)
    }
}

/// Synthetic delivery target: records what it was handed and can refuse after a quota.
#[derive(Default)]
struct Mailbox {
    received: Vec<(String, u64)>,
    refuse_after: Option<usize>,
}

impl tokenscope_scan::EventSink for Mailbox {
    fn deliver(
        &mut self,
        event: &tokenscope_scan::MonitorEvent,
    ) -> Result<(), tokenscope_scan::SinkRefused> {
        if self
            .refuse_after
            .is_some_and(|quota| self.received.len() >= quota)
        {
            return Err(tokenscope_scan::SinkRefused);
        }
        let key = (event.subscription.clone(), event.sequence);
        // Idempotent on the event identity, as a real consumer must be.
        if !self.received.contains(&key) {
            self.received.push(key);
        }
        Ok(())
    }
}

#[test]
fn a_full_history_refuses_to_record_until_delivered_events_are_pruned() {
    use tokenscope_scan::{MAX_EVENTS, MonitorError};

    let chain = Monitored::new();
    let mut monitor = tokenscope_scan::Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    for n in 0..MAX_EVENTS {
        chain.advance(|c| c.authority = (n % 200) as u8 + 20);
        assert!(monitor.poll(&id, &chain).unwrap().is_some());
    }
    assert_eq!(monitor.events_after(0).len(), MAX_EVENTS);
    // The refusal comes before any read, so no observation is lost to it.
    chain.advance(|c| c.authority = 250);
    let counted = Counting(&chain, std::cell::Cell::new(0));
    assert!(matches!(
        monitor.poll(&id, &counted),
        Err(MonitorError::HistoryFull)
    ));
    assert!(matches!(
        monitor.accept_report(&id, &chain.report(), &counted),
        Err(MonitorError::HistoryFull)
    ));
    assert_eq!(counted.1.get(), 0);

    // Nothing may be pruned before it has been delivered.
    assert_eq!(monitor.prune_delivered(), 0);
    let mut mailbox = Mailbox::default();
    assert_eq!(monitor.deliver("web", &mut mailbox).unwrap(), MAX_EVENTS);
    assert_eq!(monitor.prune_delivered(), MAX_EVENTS);
    let event = monitor.poll(&id, &chain).unwrap().unwrap();
    assert_eq!(event.sequence, MAX_EVENTS as u64 + 1);
    assert_eq!(monitor.events_after(0).len(), 1);
}

#[test]
fn subscriptions_are_limited() {
    use tokenscope_scan::{MAX_SUBSCRIPTIONS, MonitorError};

    let chain = Monitored::new();
    let report = chain.report();
    let mut monitor = tokenscope_scan::Monitor::default();
    for n in 0..MAX_SUBSCRIPTIONS {
        // Distinct configuration accounts make distinct subscriptions of one target.
        let account = bs58::encode([
            (n % 250) as u8 + 1,
            (n / 250) as u8,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
            3,
        ])
        .into_string();
        monitor.subscribe(&report, &[account], &chain).unwrap();
    }
    assert!(matches!(
        monitor.subscribe(&report, &[], &chain),
        Err(MonitorError::TooManySubscriptions)
    ));
}

#[test]
fn notifications_are_delivered_once_per_consumer_and_in_order() {
    use tokenscope_scan::{Monitor, MonitorError};

    let directory = scratch("delivery");
    let path = directory.join("state.json");
    let chain = Monitored::new();
    let (mut monitor, id) = changed_monitor(&chain);
    for authority in [9, 10, 11] {
        chain.advance(|c| c.authority = authority);
        monitor.poll(&id, &chain).unwrap().unwrap();
    }
    assert_eq!(monitor.events_after(0).len(), 4);

    // A refusal stops delivery and the cursor stays before the refused event.
    let mut flaky = Mailbox {
        refuse_after: Some(2),
        ..Mailbox::default()
    };
    assert!(matches!(
        monitor.deliver("web", &mut flaky),
        Err(MonitorError::DeliveryRefused)
    ));
    assert_eq!(
        flaky.received.iter().map(|r| r.1).collect::<Vec<_>>(),
        [1, 2]
    );
    let mut web = Mailbox::default();
    assert_eq!(monitor.deliver("web", &mut web).unwrap(), 2);
    assert_eq!(web.received.iter().map(|r| r.1).collect::<Vec<_>>(), [3, 4]);
    assert_eq!(monitor.deliver("web", &mut web).unwrap(), 0);
    // Another consumer has its own cursor, and pruning waits for the slowest one.
    let mut audit = Mailbox::default();
    assert_eq!(monitor.deliver("audit", &mut audit).unwrap(), 4);
    let mut late = Mailbox::default();
    monitor
        .deliver(
            "late",
            &mut Mailbox {
                refuse_after: Some(0),
                ..Mailbox::default()
            },
        )
        .unwrap_err();
    assert_eq!(monitor.prune_delivered(), 0);
    assert_eq!(monitor.deliver("late", &mut late).unwrap(), 4);
    assert_eq!(monitor.prune_delivered(), 4);
    assert!(monitor.events_after(0).is_empty());

    // A crash before `save` repeats delivery; the sink's idempotency key absorbs it.
    monitor.save(&path).unwrap();
    let mut replayed = Monitor::load(&path).unwrap();
    chain.advance(|c| c.authority = 12);
    let event = replayed.poll(&id, &chain).unwrap().unwrap().sequence;
    assert_eq!(event, 5);
    let before_delivery = replayed.clone();
    assert_eq!(replayed.deliver("web", &mut web).unwrap(), 1);
    let mut after_crash = before_delivery;
    assert_eq!(after_crash.deliver("web", &mut web).unwrap(), 1);
    assert_eq!(web.received.iter().filter(|r| r.1 == 5).count(), 1);
    for bad in ["", "has space", "slash/name", &"x".repeat(65)] {
        assert!(matches!(
            replayed.deliver(bad, &mut web),
            Err(MonitorError::InvalidConsumer)
        ));
    }
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn http_retries_are_bounded_and_only_for_retryable_statuses() {
    let attempts = |script: Vec<(u16, String)>| {
        let server = ScriptedHttp::serve(script);
        let result = server
            .rpc()
            .get_finalized_accounts(Cluster::Devnet, &[ADDRESS.into()]);
        let sent = server.requests.lock().unwrap().len();
        (result.is_ok(), sent)
    };
    // Three attempts at most, then the last failure is returned.
    assert_eq!(attempts(vec![(429, String::new()); 3]), (false, 3));
    assert_eq!(attempts(vec![(500, String::new()); 3]), (false, 3));
    // Recovery on the last allowed attempt succeeds.
    assert_eq!(
        attempts(vec![
            (503, String::new()),
            (429, String::new()),
            (200, ok_body(3))
        ]),
        (true, 3)
    );
    // Client errors and RPC errors are not retried.
    assert_eq!(attempts(vec![(403, String::new())]), (false, 1));
    assert_eq!(attempts(vec![(404, String::new())]), (false, 1));
    assert_eq!(
        attempts(vec![(200, json!({"error":{"code":-32602}}).to_string())]),
        (false, 1)
    );
}

fn autoscan_with(
    ran: bool,
    happy: &[&str],
    checks: &[(&str, &str)],
    not_reached: &[(&str, &str)],
) -> tokenscope_scan::autoscan::AutoscanReport {
    use tokenscope_scan::autoscan::{AutoscanReport, CheckRecord};

    let mut report = AutoscanReport::skipped("fixture");
    report.ran = ran;
    report.happy_path = happy.iter().map(|s| s.to_string()).collect();
    report.checks = checks
        .iter()
        .map(|(instruction, outcome)| CheckRecord {
            instruction: instruction.to_string(),
            fee_mint: "mint".into(),
            outcome: outcome.to_string(),
        })
        .collect();
    report.not_reached = not_reached.iter().map(|(i, _)| i.to_string()).collect();
    report.not_reached_reasons = not_reached
        .iter()
        .map(|(i, r)| (i.to_string(), r.to_string()))
        .collect();
    report
}

#[test]
fn autoscan_explanations_make_eligibility_and_missing_coverage_explicit() {
    use tokenscope_scan::autoscan::{ScoreBasis, UnscoredReason, outcome_is_eligible};

    // The skipped, empty and all-excluded cases are three different reasons for no score.
    let skipped = autoscan_with(false, &[], &[], &[]).explain();
    assert_eq!(
        skipped.score,
        ScoreBasis::Unscored {
            reason: UnscoredReason::ChecksDidNotRun
        }
    );
    let empty = autoscan_with(true, &["open"], &[], &[]).explain();
    assert_eq!(
        empty.score,
        ScoreBasis::Unscored {
            reason: UnscoredReason::NoFeeReplay
        }
    );
    assert_eq!(empty.coverage.without_fee_replay, ["open"]);
    let unscored: ScanReport = serde_json::from_str(UNSCORED).unwrap();
    let explained = unscored.autoscan.as_ref().unwrap().explain();
    assert_eq!(
        explained.score,
        ScoreBasis::Unscored {
            reason: UnscoredReason::NoEligibleCheck
        }
    );
    assert_eq!(
        explained
            .coverage
            .excluded
            .iter()
            .map(|e| (e.instruction.as_str(), e.outcomes.clone()))
            .collect::<Vec<_>>(),
        [
            ("open", vec!["rejected".to_string()]),
            ("record", vec!["prefix-reverted".to_string()])
        ]
    );
    assert!(
        explained
            .checks
            .iter()
            .all(|c| !c.eligible && c.meaning.contains("Excluded"))
    );

    // A mixed report: compared, excluded, unreached and unreplayed instructions are all named.
    let mut mixed = autoscan_with(
        true,
        &["init", "deposit", "withdraw"],
        &[
            ("deposit", "ok"),
            ("init", "not-compared"),
            ("deposit", "rejected"),
        ],
        &[("close", "Custom(6001)")],
    );
    mixed.score = Some(100);
    let e = mixed.explain();
    assert_eq!(e.coverage.compared, ["deposit"]);
    assert_eq!(e.coverage.excluded[0].instruction, "init");
    assert_eq!(e.coverage.excluded[0].outcomes, ["not-compared"]);
    assert_eq!(
        e.coverage.not_reached[0].reason.as_deref(),
        Some("Custom(6001)")
    );
    assert_eq!(e.coverage.without_fee_replay, ["withdraw"]);
    assert!(matches!(
        e.score,
        ScoreBasis::Scored {
            score: 100,
            eligible_checks: 1,
            supported_by_checks: true
        }
    ));
    assert!(
        e.summary
            .iter()
            .any(|l| l.contains("Excluded from the score: init (not-compared)"))
    );
    assert!(
        e.summary
            .iter()
            .any(|l| l.contains("Not reached with plain mints: close (Custom(6001))"))
    );
    assert!(
        e.summary
            .iter()
            .any(|l| l.contains("No fee replay recorded for: withdraw"))
    );

    // A stored score nothing supports is shown as saved and flagged, never recomputed away.
    let mut legacy = autoscan_with(true, &[], &[("init", "not-compared")], &[]);
    legacy.score = Some(100);
    assert!(matches!(
        legacy.explain().score,
        ScoreBasis::Scored {
            score: 100,
            supported_by_checks: false,
            ..
        }
    ));
    assert_eq!(legacy.score, Some(100));
    // Unrecognized outcomes are never eligible.
    assert!(!outcome_is_eligible("future-outcome"));
    assert!(
        autoscan_with(true, &[], &[("x", "future-outcome")], &[])
            .explain()
            .summary[0]
            .contains("No score")
    );
}

#[test]
fn explanations_change_neither_the_report_nor_its_wire_shape() {
    let unscored: ScanReport = serde_json::from_str(UNSCORED).unwrap();
    let before = serde_json::to_value(&unscored).unwrap();
    let _ = unscored.autoscan.as_ref().unwrap().explain();
    assert_eq!(serde_json::to_value(&unscored).unwrap(), before);
    // The saved sample still round-trips to its exact bytes, so no field was added.
    assert_eq!(before, serde_json::from_str::<Value>(UNSCORED).unwrap());
    let keys: Vec<&str> = before["autoscan"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "checks",
            "findings",
            "happy_path",
            "not_reached",
            "not_reached_reasons",
            "note",
            "profiles",
            "ran",
            "score",
            "witness_paths"
        ]
    );
}

#[test]
fn text_output_names_excluded_and_uncovered_instructions() {
    let unscored: ScanReport = serde_json::from_str(UNSCORED).unwrap();
    let text = render_text(&unscored);
    assert!(text.contains("no scored fee comparisons"), "{text}");
    assert!(
        text.contains("coverage  No score: every fee replay was excluded"),
        "{text}"
    );
    assert!(
        text.contains("coverage  Excluded from the score: open (rejected)."),
        "{text}"
    );
    assert!(
        text.contains("coverage  Excluded from the score: record (prefix-reverted)."),
        "{text}"
    );

    // A fully covered, scored report adds no coverage lines.
    let mut clean = unscored.clone();
    let mut auto = autoscan_with(true, &["open"], &[("open", "ok")], &[]);
    auto.score = Some(100);
    clean.autoscan = Some(auto);
    let text = render_text(&clean);
    assert!(text.contains("score     100/100"), "{text}");
    assert!(!text.contains("coverage"), "{text}");
}

#[test]
fn monitor_and_build_outcomes_have_plain_explanations() {
    use tokenscope_scan::{MonitorEventKind, ReportFreshness, SourceBinaryGap as G};

    let chain = Monitored::new();
    let mut monitor = tokenscope_scan::Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    chain.advance(|c| c.offline = true);
    let gap = monitor.poll(&id, &chain).unwrap().unwrap().clone();
    assert_eq!(gap.kind, MonitorEventKind::Unverifiable);
    assert!(
        gap.explain().contains("Nothing could be read"),
        "{}",
        gap.explain()
    );
    assert!(gap.explain().contains("not the same as unchanged"));
    chain.advance(|c| {
        c.offline = false;
        c.truncated = true;
    });
    let partial = monitor.poll(&id, &chain).unwrap();
    // The outage already made the report `unknown`, so a partial read adds no new event.
    assert!(partial.is_none());
    chain.advance(|c| c.authority = 9);
    chain.advance(|c| c.truncated = false);
    let changed = monitor.poll(&id, &chain).unwrap().unwrap().clone();
    assert!(
        changed.explain().starts_with("Tracked metadata changed: "),
        "{}",
        changed.explain()
    );
    assert!(changed.explain().contains("needs a person's approval"));
    assert!(
        ReportFreshness::Unknown
            .explain()
            .contains("not the same as unchanged")
    );

    let reasons: Vec<&str> = [
        G::NoObservedBinary,
        G::NoAttestation,
        G::InvalidAttestation,
        G::AttestationSubjectDiffers,
        G::NoRebuiltBinary,
        G::EmptyRebuiltBinary,
    ]
    .iter()
    .map(|g| g.explain())
    .collect();
    let distinct: std::collections::BTreeSet<_> = reasons.iter().collect();
    assert_eq!(distinct.len(), reasons.len());
}

#[test]
fn saving_over_an_older_or_unreadable_state_keeps_a_copy_first() {
    use tokenscope_scan::{Monitor, MonitorError};

    let directory = scratch("backups");
    let path = directory.join("state.json");
    let backup = |name: &str| directory.join(format!("state.json.{name}"));
    let chain = Monitored::new();
    let (monitor, _) = changed_monitor(&chain);

    // A file already in the current layout is replaced without a copy.
    monitor.save(&path).unwrap();
    monitor.save(&path).unwrap();
    assert!(!backup("pre-migration-1").exists() && !backup("unreadable-1").exists());

    // An older layout (no `next_event` or `delivered`) is copied byte for byte first.
    let mut older: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    older.as_object_mut().unwrap().remove("next_event");
    older.as_object_mut().unwrap().remove("delivered");
    let older_bytes = serde_json::to_vec(&older).unwrap();
    std::fs::write(&path, &older_bytes).unwrap();
    let loaded = Monitor::load(&path).unwrap();
    assert_eq!(loaded, monitor);
    loaded.save(&path).unwrap();
    assert_eq!(
        std::fs::read(backup("pre-migration-1")).unwrap(),
        older_bytes
    );
    // A second older file does not overwrite the first copy.
    std::fs::write(&path, b"{\"version\":1,\"next_subscription\":1}").unwrap();
    monitor.save(&path).unwrap();
    assert!(backup("pre-migration-2").exists());
    assert_eq!(
        std::fs::read(backup("pre-migration-1")).unwrap(),
        older_bytes
    );

    // A file that is not monitor state is kept too, and a newer version is never replaced.
    std::fs::write(&path, b"{ half a file").unwrap();
    monitor.save(&path).unwrap();
    assert_eq!(
        std::fs::read(backup("unreadable-1")).unwrap(),
        b"{ half a file"
    );
    std::fs::write(&path, b"{\"version\":2}").unwrap();
    assert!(matches!(
        monitor.save(&path),
        Err(MonitorError::UnsupportedVersion)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), b"{\"version\":2}");
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn consumer_cursors_can_be_recovered_but_not_skipped_or_lost() {
    use tokenscope_scan::{MAX_CONSUMERS, Monitor, MonitorError};

    let chain = Monitored::new();
    let (mut monitor, id) = changed_monitor(&chain);
    for authority in [9, 10] {
        chain.advance(|c| c.authority = authority);
        monitor.poll(&id, &chain).unwrap().unwrap();
    }
    let mut web = Mailbox::default();
    assert_eq!(monitor.deliver("web", &mut web).unwrap(), 3);
    assert_eq!(monitor.consumer_cursor("web"), Some(3));
    assert_eq!(monitor.consumer_cursor("other"), None);

    // Rewinding re-delivers; it may not move forward or reach an unknown consumer.
    monitor.rewind_consumer("web", 1).unwrap();
    assert_eq!(monitor.deliver("web", &mut Mailbox::default()).unwrap(), 2);
    assert!(matches!(
        monitor.rewind_consumer("web", 9),
        Err(MonitorError::InvalidCursor)
    ));
    assert!(matches!(
        monitor.rewind_consumer("other", 0),
        Err(MonitorError::UnknownConsumer)
    ));
    // Once delivered events are pruned, a cursor before them cannot be recovered.
    assert_eq!(monitor.prune_delivered(), 3);
    assert!(matches!(
        monitor.rewind_consumer("web", 0),
        Err(MonitorError::HistoryPruned)
    ));
    monitor.rewind_consumer("web", 3).unwrap();

    // The consumer table is bounded, and a bad cursor in a saved file is refused.
    for n in 0..MAX_CONSUMERS - 1 {
        monitor
            .deliver(&format!("c{n}"), &mut Mailbox::default())
            .unwrap();
    }
    assert!(matches!(
        monitor.deliver("one-too-many", &mut Mailbox::default()),
        Err(MonitorError::TooManyConsumers)
    ));
    let directory = scratch("cursors");
    let path = directory.join("state.json");
    monitor.save(&path).unwrap();
    assert_eq!(Monitor::load(&path).unwrap(), monitor);
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["delivered"]["web"] = json!(0);
    std::fs::write(&path, state.to_string()).unwrap();
    assert!(matches!(
        Monitor::load(&path),
        Err(MonitorError::Inconsistent(_))
    ));
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn event_keys_are_deterministic_and_survive_a_restore_that_reuses_sequences() {
    use tokenscope_scan::Monitor;

    let directory = scratch("keys");
    let path = directory.join("state.json");
    let chain = Monitored::new();
    let mut monitor = Monitor::default();
    let id = monitor.subscribe(&chain.report(), &[], &chain).unwrap();
    monitor.save(&path).unwrap();
    let backup = Monitor::load(&path).unwrap();

    chain.advance(|c| c.authority = 8);
    let first = monitor.poll(&id, &chain).unwrap().unwrap().clone();
    // The same observation from the same backup gives the same event and the same key.
    let mut replay = backup.clone();
    let again = replay.poll(&id, &chain).unwrap().unwrap().clone();
    assert_eq!(again, first);
    assert_eq!(again.idempotency_key(), first.idempotency_key());
    assert_eq!(first.idempotency_key().len(), 64);

    // A restore that records a different change reuses sequence 1 under another key.
    let other = Monitored::new();
    other.advance(|c| c.authority = 42);
    let mut restored = backup;
    let reused = restored.poll(&id, &other).unwrap().unwrap().clone();
    assert_eq!(
        (reused.subscription.as_str(), reused.sequence),
        (first.subscription.as_str(), first.sequence)
    );
    assert_ne!(reused.idempotency_key(), first.idempotency_key());

    // A consumer that de-duplicates on the key sees both events, and one of each on repeats.
    let mut seen = std::collections::BTreeSet::new();
    for event in [&first, &again, &reused, &reused] {
        seen.insert(event.idempotency_key());
    }
    assert_eq!(seen.len(), 2);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// A synthetic release signed by test seed 1, with a binary the caller can "rebuild".
struct Signed {
    release: Release,
    signature: Vec<u8>,
    trust: tokenscope_scan::PublisherTrust,
    binary: Vec<u8>,
}

fn signed_release(window: Option<(u64, u64)>) -> Signed {
    let binary = b"synthetic rebuilt program\0\0\0".to_vec();
    let mut profile = serde_json::from_str::<ScanReport>(PROFILE).unwrap();
    profile.program.as_mut().unwrap().elf_sha256 =
        format!("{:x}", Sha256::digest(b"synthetic rebuilt program"));
    let release = release_for(profile, window, "evidence-1");
    Signed {
        signature: sign_release(1, &release.attestation),
        trust: trust_with(&[(1, 0, None)]),
        release,
        binary,
    }
}

fn evidence_of(
    signed: &Signed,
    authentication: tokenscope_scan::EvidenceAuthentication<'_>,
    binary: Option<&[u8]>,
) -> tokenscope_scan::VerificationEvidence {
    tokenscope_scan::export_verification_evidence(
        &signed.release.profile,
        &tokenscope_scan::ReleaseInputs {
            attestation: &signed.release.attestation,
            dependency_manifest: &signed.release.dependencies,
            lockfile: SYNTHETIC_LOCK,
            build_config: LIFECYCLE_CONFIG,
        },
        authentication,
        binary,
    )
}

fn decision(
    evidence: &tokenscope_scan::VerificationEvidence,
    check: &str,
) -> tokenscope_scan::DecisionOutcome {
    evidence
        .decisions
        .iter()
        .find(|d| d.check == check)
        .unwrap_or_else(|| panic!("no decision {check}"))
        .outcome
}

#[test]
fn verification_evidence_records_every_decision_and_is_portable() {
    use tokenscope_scan::{
        DecisionOutcome::{Fail, Pass, Unverifiable},
        EvidenceAuthentication as Auth, EvidenceVerdict, SourceBinaryComparison,
        VerificationEvidence,
    };

    let signed = signed_release(Some((2_000, 9_000)));
    let by_signature = Auth::Signature {
        trust: &signed.trust,
        now: NOW,
        signature: &signed.signature,
    };
    let evidence = evidence_of(&signed, by_signature, Some(&signed.binary));
    assert_eq!(evidence.verdict, EvidenceVerdict::Verified);
    assert!(
        evidence.decisions.iter().all(|d| d.outcome == Pass),
        "{:?}",
        evidence.decisions
    );
    assert_eq!(
        evidence
            .decisions
            .iter()
            .map(|d| d.check.as_str())
            .collect::<Vec<_>>(),
        [
            "attestation_authentication",
            "release_lifecycle",
            "attestation_format",
            "dependency_manifest_digest",
            "lockfile_digest",
            "build_configuration_digest",
            "framework_revision",
            "build_subject",
            "source_to_binary",
        ]
    );
    assert!(matches!(
        evidence.source_to_binary,
        SourceBinaryComparison::Match { .. }
    ));
    assert_eq!(evidence.trust.method, "ed25519_signature");
    assert_eq!(evidence.trust.publisher, Some(address(1)));
    assert_eq!(
        (
            evidence.trust.issued_at,
            evidence.trust.expires_at,
            evidence.trust.checked_at
        ),
        (Some(2_000), Some(9_000), Some(NOW))
    );
    assert_eq!(
        evidence.locked_framework.as_ref().unwrap().revision,
        FRAMEWORK_REVISION
    );
    assert_eq!(
        evidence
            .declared_dependencies
            .as_ref()
            .unwrap()
            .framework_revision,
        FRAMEWORK_REVISION
    );
    assert_eq!(evidence.artifacts.len(), 5);
    assert_eq!(
        evidence.artifacts[0].sha256,
        format!("{:x}", Sha256::digest(&signed.release.attestation))
    );
    assert!(
        evidence
            .trust
            .limitations
            .iter()
            .any(|l| l.contains("does not show who holds the key"))
    );
    assert!(
        evidence
            .trust
            .limitations
            .iter()
            .any(|l| l.contains("must not be presented as verification of a real publisher"))
    );
    assert!(
        evidence
            .reproduction
            .iter()
            .any(|l| l.contains(&"1".repeat(40)))
    );
    assert!(
        evidence
            .reproduction
            .iter()
            .any(|l| l.contains("Scan runs none of these steps"))
    );

    // Same inputs, same bytes; the export reads back, and nothing is added silently.
    let again = evidence_of(&signed, by_signature, Some(&signed.binary));
    assert_eq!(evidence.to_json(), again.to_json());
    assert_eq!(evidence.sha256(), again.sha256());
    assert_eq!(
        VerificationEvidence::from_json(&evidence.to_json()).unwrap(),
        evidence
    );
    let mut edited: Value = serde_json::from_slice(&evidence.to_json()).unwrap();
    edited["extra"] = json!(1);
    assert!(VerificationEvidence::from_json(edited.to_string().as_bytes()).is_err());
    edited.as_object_mut().unwrap().remove("extra");
    edited["version"] = json!(2);
    assert!(matches!(
        VerificationEvidence::from_json(edited.to_string().as_bytes()),
        Err(tokenscope_scan::EvidenceError::UnsupportedVersion)
    ));
    let text = String::from_utf8(evidence.to_json()).unwrap();
    assert!(!text.contains("/Users") && !text.contains("PRIVATE"));

    // Without a rebuilt binary the comparison is unverifiable, never a pass.
    let no_rebuild = evidence_of(&signed, by_signature, None);
    assert_eq!(no_rebuild.verdict, EvidenceVerdict::Unverifiable);
    assert_eq!(decision(&no_rebuild, "source_to_binary"), Unverifiable);
    // A different rebuild is a failure.
    let wrong = evidence_of(&signed, by_signature, Some(b"something else"));
    assert_eq!(wrong.verdict, EvidenceVerdict::Failed);
    assert_eq!(decision(&wrong, "source_to_binary"), Fail);
}

#[test]
fn verification_evidence_reports_authentication_and_lifecycle_gaps_separately() {
    use tokenscope_scan::{
        DecisionOutcome::{Fail, Pass, Unverifiable},
        EvidenceAuthentication as Auth, EvidenceVerdict,
    };

    let signed = signed_release(Some((2_000, 6_000)));
    let digest = format!("{:x}", Sha256::digest(&signed.release.attestation));
    let sig = |trust: &tokenscope_scan::PublisherTrust, now: u64| {
        evidence_of(
            &signed,
            Auth::Signature {
                trust,
                now,
                signature: &signed.signature,
            },
            Some(&signed.binary),
        )
    };
    // Expired: authentic, but the lifecycle fails, so it cannot establish current trust.
    let expired = sig(&signed.trust, 6_000);
    assert_eq!(
        (
            decision(&expired, "attestation_authentication"),
            decision(&expired, "release_lifecycle")
        ),
        (Pass, Fail)
    );
    assert_eq!(expired.verdict, EvidenceVerdict::Failed);
    // Superseded and revoked releases fail the same way.
    let mut superseded = signed.trust.clone();
    superseded.supersede_release(&digest, "next").unwrap();
    assert_eq!(decision(&sig(&superseded, NOW), "release_lifecycle"), Fail);
    // A revoked key fails authentication, and the lifecycle is not evaluated.
    let mut revoked = signed.trust.clone();
    revoked.revoke_key(&address(1)).unwrap();
    let revoked = sig(&revoked, NOW);
    assert_eq!(
        (
            decision(&revoked, "attestation_authentication"),
            decision(&revoked, "release_lifecycle")
        ),
        (Fail, Unverifiable)
    );
    assert!(revoked.trust.publisher.is_none());
    // Empty trust fails closed.
    let empty = sig(&tokenscope_scan::PublisherTrust::default(), NOW);
    assert_eq!(decision(&empty, "attestation_authentication"), Fail);

    // A pin authenticates bytes only; with a legacy attestation the lifecycle is unverifiable.
    let legacy = signed_release(None);
    let legacy_digest = format!("{:x}", Sha256::digest(&legacy.release.attestation));
    let pinned = evidence_of(&legacy, Auth::Pin(&legacy_digest), Some(&legacy.binary));
    assert_eq!(decision(&pinned, "attestation_authentication"), Pass);
    assert_eq!(decision(&pinned, "release_lifecycle"), Unverifiable);
    assert_eq!(pinned.verdict, EvidenceVerdict::Unverifiable);
    assert!(pinned.trust.limitations[0].contains("A pin shows only"));
    let wrong_pin = evidence_of(&legacy, Auth::Pin(&"0".repeat(64)), Some(&legacy.binary));
    assert_eq!(decision(&wrong_pin, "attestation_authentication"), Fail);
    let none = evidence_of(&legacy, Auth::None, Some(&legacy.binary));
    assert_eq!(decision(&none, "attestation_authentication"), Unverifiable);
    assert!(none.trust.limitations[0].contains("Nothing authenticated"));
}

#[test]
fn verification_evidence_names_each_mismatched_input() {
    use tokenscope_scan::{
        DecisionOutcome::{Fail, Pass},
        EvidenceAuthentication as Auth, EvidenceVerdict, ReleaseInputs,
    };

    let signed = signed_release(Some((2_000, 9_000)));
    let auth = Auth::Signature {
        trust: &signed.trust,
        now: NOW,
        signature: &signed.signature,
    };
    let export = |manifest: &[u8], lock: &[u8], config: &[u8], attestation: &[u8]| {
        tokenscope_scan::export_verification_evidence(
            &signed.release.profile,
            &ReleaseInputs {
                attestation,
                dependency_manifest: manifest,
                lockfile: lock,
                build_config: config,
            },
            auth,
            Some(&signed.binary),
        )
    };
    let (att, dep) = (
        &signed.release.attestation[..],
        &signed.release.dependencies[..],
    );
    let swapped_lock = export(dep, b"version = 4\n", LIFECYCLE_CONFIG, att);
    assert_eq!(decision(&swapped_lock, "lockfile_digest"), Fail);
    assert_eq!(decision(&swapped_lock, "framework_revision"), Fail);
    assert_eq!(decision(&swapped_lock, "dependency_manifest_digest"), Pass);
    assert!(swapped_lock.locked_framework.is_none());
    let other_config = export(dep, SYNTHETIC_LOCK, b"other", att);
    assert_eq!(decision(&other_config, "build_configuration_digest"), Fail);
    let other_manifest = export(b"{}", SYNTHETIC_LOCK, LIFECYCLE_CONFIG, att);
    assert_eq!(
        decision(&other_manifest, "dependency_manifest_digest"),
        Fail
    );
    assert!(other_manifest.declared_dependencies.is_none());
    // An unreadable attestation fails, records no build claim, and still lists its digest.
    let unreadable = export(dep, SYNTHETIC_LOCK, LIFECYCLE_CONFIG, b"not json");
    assert_eq!(unreadable.verdict, EvidenceVerdict::Failed);
    assert_eq!(decision(&unreadable, "attestation_format"), Fail);
    assert!(unreadable.build.is_none());
    assert_eq!(unreadable.reproduction.len(), 1);
    assert_eq!(
        unreadable.artifacts[0].sha256,
        format!("{:x}", Sha256::digest(b"not json"))
    );
    // A report for another program does not match the attested subject.
    let mut elsewhere = signed.release.profile.clone();
    elsewhere.address = Some(Monitored::key(9));
    let moved = tokenscope_scan::export_verification_evidence(
        &elsewhere,
        &ReleaseInputs {
            attestation: att,
            dependency_manifest: dep,
            lockfile: SYNTHETIC_LOCK,
            build_config: LIFECYCLE_CONFIG,
        },
        auth,
        Some(&signed.binary),
    );
    assert_eq!(decision(&moved, "build_subject"), Fail);
    assert_eq!(moved.verdict, EvidenceVerdict::Failed);
}
