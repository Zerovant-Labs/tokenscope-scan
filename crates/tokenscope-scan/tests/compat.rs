//! Compatibility analysis on the synthetic protocol scope.

use std::process::Command;

use serde_json::{Value, json};
use tokenscope_scan::compat::{
    CompatError, CompatScope, Control, InteractionStatus, MintSet, Resolution, analyze,
};

const SCOPE: &str = include_str!("../../../fixtures/compat/scope.json");
const GOLDEN: &str = include_str!("../../../fixtures/compat/report.json");

fn scope() -> CompatScope {
    CompatScope::from_json(SCOPE.as_bytes()).unwrap()
}

fn interaction(scope: &CompatScope, name: &str) -> InteractionStatus {
    analyze(scope)
        .interactions
        .iter()
        .find(|i| i.mint_set == name)
        .unwrap()
        .status
}

#[test]
fn accounts_are_fixed_derived_or_dynamic_and_dynamic_ones_are_listed_unassessed() {
    let report = analyze(&scope());
    let res = |ix: &str, acc: &str| {
        report
            .accounts
            .iter()
            .find(|a| a.instruction == ix && a.account == acc)
            .unwrap()
            .resolution
            .clone()
    };
    assert_eq!(res("initialize", "system_program"), Resolution::Fixed);
    assert_eq!(res("initialize", "vault"), Resolution::DerivedFromConstants);
    assert_eq!(
        res("deposit", "vault"),
        Resolution::DerivedGiven {
            needs: vec!["account:mint".into()]
        }
    );
    assert_eq!(
        res("withdraw", "vault"),
        Resolution::DerivedGiven {
            needs: vec!["arg:id".into()]
        }
    );
    assert_eq!(res("initialize", "authority"), Resolution::Dynamic);
    for needle in [
        "initialize.mint: dynamic",
        "deposit.vault: derivable only given account:mint",
        "withdraw.vault: derivable only given arg:id",
    ] {
        assert!(
            report.unassessed.iter().any(|u| u.contains(needle)),
            "{needle}"
        );
    }
}

#[test]
fn wallets_are_authorized_refused_or_unassessed_never_assumed() {
    let report = analyze(&scope());
    let state = |s: &str| report.wallets.iter().find(|w| w.signer == s).unwrap().state;
    assert_eq!(state("initialize.authority"), "authorized");
    assert_eq!(state("deposit.depositor"), "refused");
    assert_eq!(state("withdraw.owner"), "unassessed");
    let mut unlisted = scope();
    unlisted.bindings[0].wallet = "wallet-unknown".into();
    let r = analyze(&unlisted);
    assert_eq!(
        r.wallets
            .iter()
            .find(|w| w.signer == "initialize.authority")
            .unwrap()
            .state,
        "refused"
    );
}

#[test]
fn scopes_and_wallets_must_be_synthetic() {
    let mut v: Value = serde_json::from_str(SCOPE).unwrap();
    v["synthetic"] = json!(false);
    assert_eq!(
        CompatScope::from_json(v.to_string().as_bytes()).unwrap_err(),
        CompatError::NotSynthetic
    );
    let mut v: Value = serde_json::from_str(SCOPE).unwrap();
    v["wallets"][0]["synthetic"] = json!(false);
    assert_eq!(
        CompatScope::from_json(v.to_string().as_bytes()).unwrap_err(),
        CompatError::NotSynthetic
    );
    assert!(matches!(
        CompatScope::from_json(b"{}"),
        Err(CompatError::Malformed(_))
    ));
}

#[test]
fn custody_readings_follow_the_declaration_and_the_mint_powers() {
    let report = analyze(&scope());
    let text = |v: &str| {
        report
            .custody
            .iter()
            .find(|c| c.vault == v)
            .unwrap()
            .observations
            .join(" | ")
    };
    assert!(text("vault-a").contains("only the program moves funds"));
    assert!(text("vault-a").contains("paused"));
    assert!(!text("vault-a").contains("permanent delegate"));
    let b = text("vault-b");
    assert!(
        b.contains("single wallet") && b.contains("permanent delegate") && b.contains("freeze")
    );
    assert!(b.contains("confidential balances are unobservable"));
    assert!(b.contains("declared in the scope, not observed on chain"));
}

#[test]
fn policy_screen_reports_violations_and_unknown_extensions_as_unassessed() {
    let report = analyze(&scope());
    let state = |m: &str| {
        report
            .policy
            .iter()
            .find(|p| p.mint_set == m)
            .unwrap()
            .state
    };
    assert_eq!(state("control-positive"), "conforms");
    assert_eq!(state("control-negative"), "violates");
    assert_eq!(state("fee-delegate-confidential"), "violates");
    assert_eq!(state("future-extension"), "unassessed");
}

#[test]
fn extension_interactions_match_the_framework_inventory_and_controls() {
    let s = scope();
    assert_eq!(
        interaction(&s, "control-positive"),
        InteractionStatus::InitializationAccepted
    );
    assert_eq!(
        interaction(&s, "control-negative"),
        InteractionStatus::Prohibited
    );
    assert_eq!(
        interaction(&s, "fee-delegate-confidential"),
        InteractionStatus::Prohibited
    );
    assert_eq!(
        interaction(&s, "nontransferable-confidential"),
        InteractionStatus::Inconclusive
    );
    assert_eq!(
        interaction(&s, "three-extension"),
        InteractionStatus::Untested
    );
    assert_eq!(
        interaction(&s, "future-extension"),
        InteractionStatus::Unassessed
    );
    let report = analyze(&s);
    assert!(
        report
            .interactions
            .iter()
            .filter(|i| i.control.is_some())
            .all(|i| i.control == Some("matched"))
    );
    for needle in [
        "nontransferable-confidential",
        "three-extension",
        "future-extension",
    ] {
        assert!(
            report.unassessed.iter().any(|u| u.contains(needle)),
            "{needle}"
        );
    }
}

#[test]
fn rules_cover_each_prohibited_and_unsupported_configuration() {
    let set = |name: &str, ext: &[&str]| {
        let mut s = scope();
        s.mint_sets = vec![MintSet {
            name: name.into(),
            extensions: ext.iter().map(|e| (*e).into()).collect(),
            control: None,
        }];
        s.vaults.clear();
        s
    };
    let status = |ext: &[&str]| interaction(&set("x", ext), "x");
    assert_eq!(
        status(&["ConfidentialTransferFeeConfig"]),
        InteractionStatus::Prohibited
    );
    assert_eq!(
        status(&["ConfidentialMintBurn"]),
        InteractionStatus::Prohibited
    );
    assert_eq!(
        status(&[
            "TransferFeeConfig",
            "ConfidentialTransferMint",
            "ConfidentialTransferFeeConfig"
        ]),
        InteractionStatus::Unsupported
    );
    assert_eq!(
        status(&["PermissionedBurn"]),
        InteractionStatus::Unsupported
    );
    // Not listed as prohibited by Framework: the runtime accepts this pair.
    assert_eq!(
        status(&["NonTransferable", "TransferFeeConfig"]),
        InteractionStatus::InitializationAccepted
    );
    assert_eq!(
        status(&["Pausable"]),
        InteractionStatus::InitializationAccepted
    );
}

#[test]
fn a_control_with_the_wrong_answer_is_flagged_not_hidden() {
    let mut s = scope();
    s.mint_sets.push(MintSet {
        name: "bad-control".into(),
        extensions: vec![
            "TransferFeeConfig".into(),
            "TransferHook".into(),
            "Pausable".into(),
        ],
        control: Some(Control::Positive),
    });
    let report = analyze(&s);
    let bad = report
        .interactions
        .iter()
        .find(|i| i.mint_set == "bad-control")
        .unwrap();
    assert_eq!(bad.control, Some("MISMATCH"));
    assert!(
        report
            .unassessed
            .iter()
            .any(|u| u.contains("control bad-control did not give its expected answer"))
    );
}

#[test]
fn command_output_is_byte_identical_matches_the_checked_in_report_and_has_no_score() {
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-compat"))
            .output()
            .unwrap()
    };
    let (a, b) = (run(), run());
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(String::from_utf8(a.stdout).unwrap(), GOLDEN);
    let doc: Value = serde_json::from_str(GOLDEN).unwrap();
    assert_eq!(doc["schema"], "tokenscope-scan.compat-report.v1");
    assert_eq!(doc["authentication"]["state"], "unauthenticated");
    let rendered = doc["rendered"].as_str().unwrap();
    assert!(!rendered.contains('%') && !rendered.to_lowercase().contains("score:"));
    assert!(rendered.contains("## 6. Unassessed"));
    let dir = std::env::temp_dir().join(format!("compat-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("scope.json");
    std::fs::write(
        &path,
        SCOPE.replace(
            "\"synthetic\": true,\n  \"program_id\"",
            "\"synthetic\": false,\n  \"program_id\"",
        ),
    )
    .unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-compat"))
        .arg("--scope")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    assert!(refused.stdout.is_empty());
    let bad = Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-compat"))
        .arg("--bogus")
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(dir);
}
