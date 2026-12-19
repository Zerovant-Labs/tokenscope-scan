//! Compatibility analysis of a synthetic protocol: `tokenscope-scan.compat-report.v1`.
//!
//! One synthetic scope in, one report out. It covers dynamic-account resolution from an IDL,
//! synthetic wallet authorization, declared custody and vault facts, a local issuer-policy
//! screen and token-extension interaction analysis with labeled positive and negative controls.
//! It runs nothing and reads no network. Whatever it cannot decide is listed under
//! `unassessed` with a reason; there is no score and no coverage percentage.
//!
//! Extension dispositions restate Framework's `docs/supported-extensions.md` (X25 inventory and
//! X26 composition matrix, pinned ELF identity). They are not re-measured here, and a disposition
//! never extends to another runtime. The Framework-scoped PROFILE-1 flow
//! ([`crate::compatibility_report`]) is separate and unchanged; this screen precedes it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::provenance::Authentication;

/// Schema of the compatibility document.
pub const COMPAT_SCHEMA: &str = "tokenscope-scan.compat-report.v1";

/// Mint extensions the Framework harness can build, so pairs were run on the pinned runtime.
const BUILDER_BACKED: [&str; 12] = [
    "TransferFeeConfig",
    "TransferHook",
    "DefaultAccountState",
    "Pausable",
    "PermanentDelegate",
    "NonTransferable",
    "MintCloseAuthority",
    "InterestBearingConfig",
    "ScaledUiAmount",
    "MetadataPointer",
    "GroupPointer",
    "GroupMemberPointer",
];

/// Extensions Framework lists as Supported on the pinned identity, for the stated scope only.
const SUPPORTED: [&str; 19] = [
    "TransferFeeConfig",
    "MintCloseAuthority",
    "DefaultAccountState",
    "NonTransferable",
    "InterestBearingConfig",
    "PermanentDelegate",
    "TransferHook",
    "MetadataPointer",
    "TokenMetadata",
    "GroupPointer",
    "TokenGroup",
    "GroupMemberPointer",
    "TokenGroupMember",
    "ScaledUiAmount",
    "Pausable",
    "MemoTransfer",
    "CpiGuard",
    "ImmutableOwner",
    "TransferFeeAmount",
];

/// Where the dispositions come from.
pub const INVENTORY_SOURCE: &str = "tokenscope-framework docs/supported-extensions.md (X25 inventory 2026-12-16, X26 composition matrix), pinned Token-2022 ELF identity only";

/// A wallet the scope authorizes for a synthetic integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyntheticWallet {
    /// Identifier used by bindings.
    pub id: String,
    /// Must be true: only synthetic wallets are accepted.
    pub synthetic: bool,
    /// Whether the owner of the scope authorized this wallet to sign.
    pub authorized_to_sign: bool,
}

/// A signer account bound to a wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletBinding {
    /// Instruction name.
    pub instruction: String,
    /// Account name in that instruction.
    pub account: String,
    /// Wallet id.
    pub wallet: String,
}

/// Declared custody of one vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    /// Fixture name.
    pub name: String,
    /// `program_pda`, `wallet` or `multisig`.
    pub authority: String,
    /// Name of the mint set holding it.
    pub mint_set: String,
    /// Whether a freeze authority exists on the mint, as declared.
    pub freeze_authority: bool,
}

/// Local issuer policy screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerPolicy {
    /// Extensions that must be present.
    pub required: Vec<String>,
    /// Extensions that must not be present.
    pub prohibited: Vec<String>,
}

/// A control label on a mint set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    /// Expected to be accepted by the pinned runtime.
    Positive,
    /// Expected to be rejected.
    Negative,
}

/// A named set of mint extensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintSet {
    /// Fixture name.
    pub name: String,
    /// Extension names.
    pub extensions: Vec<String>,
    /// Control label, when this set checks the analysis itself.
    pub control: Option<Control>,
}

/// The synthetic protocol under analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatScope {
    /// Must be true.
    pub synthetic: bool,
    /// Program under analysis.
    pub program_id: String,
    /// Decoded Anchor 0.30-style IDL.
    pub idl: Value,
    /// Authorized wallets.
    pub wallets: Vec<SyntheticWallet>,
    /// Signer bindings.
    pub bindings: Vec<WalletBinding>,
    /// Vault declarations.
    pub vaults: Vec<Vault>,
    /// Mint extension sets.
    pub mint_sets: Vec<MintSet>,
    /// Policy screen.
    pub policy: IssuerPolicy,
}

/// How an instruction account resolves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Resolution {
    /// A fixed address in the IDL.
    Fixed,
    /// A PDA whose seeds are all constants.
    DerivedFromConstants,
    /// A PDA that needs other accounts or arguments to derive.
    DerivedGiven {
        /// What it needs, as `account:name` or `arg:name`.
        needs: Vec<String>,
    },
    /// Chosen by the caller; the IDL cannot resolve it.
    Dynamic,
}

/// One account of one instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountResolution {
    /// Instruction.
    pub instruction: String,
    /// Account name.
    pub account: String,
    /// Whether it must sign.
    pub signer: bool,
    /// How it resolves.
    pub resolution: Resolution,
}

/// Wallet check of one dynamic signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletCheck {
    /// `instruction.account`.
    pub signer: String,
    /// `authorized`, `refused` or `unassessed`.
    pub state: &'static str,
    /// Why.
    pub detail: String,
}

/// Declared custody observations for one vault. Declared, not observed on chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustodyReading {
    /// Vault name.
    pub vault: String,
    /// Statements that follow from the declaration and the mint set.
    pub observations: Vec<String>,
}

/// Policy screen result for one mint set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyResult {
    /// Mint set name.
    pub mint_set: String,
    /// `conforms`, `violates` or `unassessed`.
    pub state: &'static str,
    /// Why.
    pub reasons: Vec<String>,
}

/// Status of an extension set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionStatus {
    /// The pinned runtime rejects the combination.
    Prohibited,
    /// Sources disagree; neither prohibited nor supported.
    Inconclusive,
    /// Every pair was initialized on the pinned runtime. Behavior across the pair is not shown.
    InitializationAccepted,
    /// An extension is listed unsupported: no claim is made about it.
    Unsupported,
    /// No observation covers this combination.
    Untested,
    /// A name the inventory does not know.
    Unassessed,
}

/// Interaction analysis of one mint set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InteractionResult {
    /// Mint set name.
    pub mint_set: String,
    /// Status.
    pub status: InteractionStatus,
    /// Which rule or fact decided it.
    pub reasons: Vec<String>,
    /// For a control set: whether the analysis gave the expected answer.
    pub control: Option<&'static str>,
}

/// The report body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompatReport {
    /// Program id.
    pub program_id: String,
    /// Account resolution.
    pub accounts: Vec<AccountResolution>,
    /// Wallet checks.
    pub wallets: Vec<WalletCheck>,
    /// Custody readings.
    pub custody: Vec<CustodyReading>,
    /// Policy screen.
    pub policy: Vec<PolicyResult>,
    /// Extension interactions.
    pub interactions: Vec<InteractionResult>,
    /// Every condition that could not be assessed, with the reason.
    pub unassessed: Vec<String>,
    /// Where the extension dispositions come from.
    pub inventory_source: &'static str,
}

/// A scope that cannot be analyzed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CompatError {
    /// Not valid JSON for the scope.
    #[error("invalid scope: {0}")]
    Malformed(String),
    /// The scope is not marked synthetic, or lists a wallet that is not.
    #[error("refused: the scope and every wallet in it must be synthetic")]
    NotSynthetic,
}

impl CompatScope {
    /// Parse a scope and refuse anything not marked synthetic.
    pub fn from_json(bytes: &[u8]) -> Result<Self, CompatError> {
        let scope: Self =
            serde_json::from_slice(bytes).map_err(|e| CompatError::Malformed(e.to_string()))?;
        if !scope.synthetic || scope.wallets.iter().any(|w| !w.synthetic) {
            return Err(CompatError::NotSynthetic);
        }
        Ok(scope)
    }
}

fn flat_accounts<'a>(list: &'a Value, out: &mut Vec<&'a Value>) {
    for item in list.as_array().into_iter().flatten() {
        if item.get("accounts").is_some() {
            flat_accounts(&item["accounts"], out);
        } else {
            out.push(item);
        }
    }
}

fn resolve(account: &Value) -> Resolution {
    if account.get("address").is_some() {
        return Resolution::Fixed;
    }
    let Some(seeds) = account.pointer("/pda/seeds").and_then(Value::as_array) else {
        return Resolution::Dynamic;
    };
    let mut needs = BTreeSet::new();
    for seed in seeds {
        match seed.get("kind").and_then(Value::as_str) {
            Some("const") => {}
            Some(kind @ ("account" | "arg")) => {
                let path = seed.get("path").and_then(Value::as_str).unwrap_or("?");
                needs.insert(format!("{kind}:{path}"));
            }
            _ => return Resolution::Dynamic,
        }
    }
    if needs.is_empty() {
        Resolution::DerivedFromConstants
    } else {
        Resolution::DerivedGiven {
            needs: needs.into_iter().collect(),
        }
    }
}

fn set_of(ext: &[String]) -> BTreeSet<&str> {
    ext.iter().map(String::as_str).collect()
}

fn interaction(set: &MintSet) -> InteractionResult {
    let ext = set_of(&set.extensions);
    let has = |n: &str| ext.contains(n);
    let mut reasons = Vec::new();
    let mut status = None;
    fn decide(
        status: &mut Option<InteractionStatus>,
        reasons: &mut Vec<String>,
        s: InteractionStatus,
        why: &str,
    ) {
        reasons.push(why.to_owned());
        if status.is_none() {
            *status = Some(s);
        }
    }
    let known = |n: &&str| {
        BUILDER_BACKED.contains(n)
            || SUPPORTED.contains(n)
            || n.starts_with("ConfidentialTransfer")
            || matches!(*n, "ConfidentialMintBurn" | "PermissionedBurn")
    };
    for name in ext.iter().filter(|n| !known(n)) {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Unassessed,
            &format!("{name} is not in the inventory; treated as untested"),
        );
    }
    if has("ScaledUiAmount") && has("InterestBearingConfig") {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Prohibited,
            "ScaledUiAmount with InterestBearingConfig: rejected by the pinned runtime (51)",
        );
    }
    if has("ConfidentialTransferFeeConfig")
        && !(has("TransferFeeConfig") && has("ConfidentialTransferMint"))
    {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Prohibited,
            "ConfidentialTransferFeeConfig needs TransferFeeConfig and ConfidentialTransferMint",
        );
    }
    if has("TransferFeeConfig")
        && has("ConfidentialTransferMint")
        && !has("ConfidentialTransferFeeConfig")
    {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Prohibited,
            "TransferFeeConfig with ConfidentialTransferMint needs ConfidentialTransferFeeConfig",
        );
    }
    if has("ConfidentialMintBurn") && !has("ConfidentialTransferMint") {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Prohibited,
            "ConfidentialMintBurn needs ConfidentialTransferMint",
        );
    }
    if has("NonTransferable") && has("ConfidentialTransferMint") && !has("ConfidentialMintBurn") {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Inconclusive,
            "NonTransferable with ConfidentialTransferMint: the interface forbids it, the pinned ELF accepts it",
        );
    }
    if has("PermissionedBurn") {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Unsupported,
            "PermissionedBurn: the pinned ELF rejects its initializer",
        );
    }
    if ext
        .iter()
        .any(|n| n.starts_with("Confidential") && *n != "PermissionedBurn")
    {
        decide(
            &mut status,
            &mut reasons,
            InteractionStatus::Unsupported,
            "confidential-transfer extensions are not supported for behavior; their amounts are not covered",
        );
    }
    if status.is_none() {
        if ext.iter().all(|n| BUILDER_BACKED.contains(n)) && ext.len() <= 2 {
            decide(
                &mut status,
                &mut reasons,
                InteractionStatus::InitializationAccepted,
                "initialization of this set was accepted on the pinned runtime; behavior across the extensions is not shown",
            );
        } else {
            decide(
                &mut status,
                &mut reasons,
                InteractionStatus::Untested,
                "no observation covers this combination of three or more extensions or these extensions",
            );
        }
    }
    let status = status.unwrap_or(InteractionStatus::Untested);
    let control = set.control.map(|c| {
        let expected_rejected = matches!(c, Control::Negative);
        let rejected = status == InteractionStatus::Prohibited;
        let accepted = status == InteractionStatus::InitializationAccepted;
        if (expected_rejected && rejected) || (!expected_rejected && accepted) {
            "matched"
        } else {
            "MISMATCH"
        }
    });
    InteractionResult {
        mint_set: set.name.clone(),
        status,
        reasons,
        control,
    }
}

/// Analyze a synthetic scope.
pub fn analyze(scope: &CompatScope) -> CompatReport {
    let mut unassessed = Vec::new();
    let mut accounts = Vec::new();
    for ix in scope.idl["instructions"].as_array().into_iter().flatten() {
        let name = ix["name"].as_str().unwrap_or("?").to_owned();
        let mut flat = Vec::new();
        flat_accounts(&ix["accounts"], &mut flat);
        for acc in flat {
            let resolution = resolve(acc);
            let account = acc["name"].as_str().unwrap_or("?").to_owned();
            match &resolution {
                Resolution::Dynamic => unassessed.push(format!(
                    "{name}.{account}: dynamic account, the IDL cannot resolve it"
                )),
                Resolution::DerivedGiven { needs } => unassessed.push(format!(
                    "{name}.{account}: derivable only given {}",
                    needs.join(", ")
                )),
                _ => {}
            }
            accounts.push(AccountResolution {
                instruction: name.clone(),
                account,
                signer: acc.get("signer").and_then(Value::as_bool).unwrap_or(false),
                resolution,
            });
        }
    }

    let mut wallets = Vec::new();
    for a in accounts
        .iter()
        .filter(|a| a.signer && a.resolution == Resolution::Dynamic)
    {
        let key = format!("{}.{}", a.instruction, a.account);
        let binding = scope
            .bindings
            .iter()
            .find(|b| b.instruction == a.instruction && b.account == a.account);
        let check = match binding.and_then(|b| {
            scope
                .wallets
                .iter()
                .find(|w| w.id == b.wallet)
                .map(|w| (b, w))
        }) {
            None if binding.is_some() => WalletCheck {
                signer: key.clone(),
                state: "refused",
                detail: "bound to a wallet the scope does not list".into(),
            },
            None => WalletCheck {
                signer: key.clone(),
                state: "unassessed",
                detail: "no wallet binding in the scope".into(),
            },
            Some((b, w)) if w.authorized_to_sign => WalletCheck {
                signer: key.clone(),
                state: "authorized",
                detail: format!("synthetic wallet {} is authorized to sign", b.wallet),
            },
            Some((b, _)) => WalletCheck {
                signer: key.clone(),
                state: "refused",
                detail: format!("wallet {} is not authorized to sign", b.wallet),
            },
        };
        if check.state != "authorized" {
            unassessed.push(format!("{key}: {}", check.detail));
        }
        wallets.push(check);
    }

    let mut custody = Vec::new();
    for v in &scope.vaults {
        let mut observations = vec![match v.authority.as_str() {
            "program_pda" => {
                "the vault authority is a program-derived address: only the program moves funds"
                    .to_owned()
            }
            "wallet" => {
                "the vault authority is a single wallet: whoever holds that key moves funds"
                    .to_owned()
            }
            "multisig" => {
                "the vault authority is a multisig: its threshold and signers are not examined here"
                    .to_owned()
            }
            other => format!("unrecognized authority kind {other}"),
        }];
        if !matches!(v.authority.as_str(), "program_pda" | "wallet" | "multisig") {
            unassessed.push(format!("vault {}: unrecognized authority kind", v.name));
        }
        match scope.mint_sets.iter().find(|m| m.name == v.mint_set) {
            None => {
                observations
                    .push("its mint set is not in the scope, so mint powers are unknown".into());
                unassessed.push(format!(
                    "vault {}: mint set {} is not in the scope",
                    v.name, v.mint_set
                ));
            }
            Some(m) => {
                let ext = set_of(&m.extensions);
                if ext.contains("PermanentDelegate") {
                    observations.push("a permanent delegate can move funds out of this vault regardless of its authority".into());
                }
                if ext.contains("Pausable") {
                    observations
                        .push("the mint can be paused, which blocks transfers in and out".into());
                }
                if ext.contains("DefaultAccountState") || v.freeze_authority {
                    observations
                        .push("a freeze authority can freeze this vault's token account".into());
                }
                if ext.iter().any(|n| n.starts_with("ConfidentialTransfer")) {
                    observations.push(
                        "confidential balances are unobservable; vault amounts are not covered"
                            .into(),
                    );
                    unassessed.push(format!(
                        "vault {}: confidential amounts are unobservable",
                        v.name
                    ));
                }
            }
        }
        observations.push("declared in the scope, not observed on chain".into());
        custody.push(CustodyReading {
            vault: v.name.clone(),
            observations,
        });
    }

    let policy = scope
        .mint_sets
        .iter()
        .map(|m| {
            let ext = set_of(&m.extensions);
            let mut reasons: Vec<String> = scope
                .policy
                .required
                .iter()
                .filter(|r| !ext.contains(r.as_str()))
                .map(|r| format!("required {r} is missing"))
                .collect();
            reasons.extend(
                scope
                    .policy
                    .prohibited
                    .iter()
                    .filter(|p| ext.contains(p.as_str()))
                    .map(|p| format!("prohibited {p} is present")),
            );
            let unknown: Vec<&str> = ext
                .iter()
                .copied()
                .filter(|n| !(SUPPORTED.contains(n) || BUILDER_BACKED.contains(n)))
                .collect();
            let (state, reasons) = if !reasons.is_empty() {
                ("violates", reasons)
            } else if !unknown.is_empty() {
                unassessed.push(format!(
                    "policy for {}: {} not in the supported inventory",
                    m.name,
                    unknown.join(", ")
                ));
                (
                    "unassessed",
                    unknown
                        .iter()
                        .map(|n| format!("{n} is outside the supported inventory"))
                        .collect(),
                )
            } else {
                (
                    "conforms",
                    vec!["every required extension is present and none prohibited is".into()],
                )
            };
            PolicyResult {
                mint_set: m.name.clone(),
                state,
                reasons,
            }
        })
        .collect();

    let interactions: Vec<InteractionResult> = scope.mint_sets.iter().map(interaction).collect();
    for i in &interactions {
        if matches!(
            i.status,
            InteractionStatus::Untested
                | InteractionStatus::Unassessed
                | InteractionStatus::Inconclusive
                | InteractionStatus::Unsupported
        ) {
            unassessed.push(format!("interaction {}: {:?}", i.mint_set, i.status));
        }
        if i.control == Some("MISMATCH") {
            unassessed.push(format!(
                "control {} did not give its expected answer: the rule table may be out of date",
                i.mint_set
            ));
        }
    }

    CompatReport {
        program_id: scope.program_id.clone(),
        accounts,
        wallets,
        custody,
        policy,
        interactions,
        unassessed,
        inventory_source: INVENTORY_SOURCE,
    }
}

impl CompatReport {
    /// Fixed-layout text.
    pub fn render(&self) -> String {
        let mut o = String::new();
        let mut line = |s: String| {
            o.push_str(&crate::visible(&s));
            o.push('\n');
        };
        line("# Compatibility analysis (synthetic protocol)".into());
        line(String::new());
        line(format!("Program: {}", self.program_id));
        line(String::new());
        line("## 1. Account resolution".into());
        for a in &self.accounts {
            let how = match &a.resolution {
                Resolution::Fixed => "fixed address".to_owned(),
                Resolution::DerivedFromConstants => "derived from constant seeds".to_owned(),
                Resolution::DerivedGiven { needs } => format!("derived given {}", needs.join(", ")),
                Resolution::Dynamic => "DYNAMIC: chosen by the caller".to_owned(),
            };
            line(format!(
                "- {}.{}{}: {how}",
                a.instruction,
                a.account,
                if a.signer { " (signer)" } else { "" }
            ));
        }
        line(String::new());
        line("## 2. Synthetic wallet authorization".into());
        for w in &self.wallets {
            line(format!("- [{}] {}: {}", w.state, w.signer, w.detail));
        }
        if self.wallets.is_empty() {
            line("- no dynamic signer accounts".into());
        }
        line(String::new());
        line("## 3. Custody and vaults (declared)".into());
        for c in &self.custody {
            line(format!("- {}:", c.vault));
            for obs in &c.observations {
                line(format!("  - {obs}"));
            }
        }
        line(String::new());
        line("## 4. Issuer policy screen".into());
        for p in &self.policy {
            line(format!(
                "- [{}] {}: {}",
                p.state,
                p.mint_set,
                p.reasons.join("; ")
            ));
        }
        line(String::new());
        line("## 5. Extension interactions".into());
        for i in &self.interactions {
            let control = i
                .control
                .map(|c| format!(" (control: {c})"))
                .unwrap_or_default();
            line(format!(
                "- [{:?}] {}{control}: {}",
                i.status,
                i.mint_set,
                i.reasons.join("; ")
            ));
        }
        line(String::new());
        line("## 6. Unassessed".into());
        for u in &self.unassessed {
            line(format!("- {u}"));
        }
        if self.unassessed.is_empty() {
            line("- nothing was left unassessed within this scope".into());
        }
        line(String::new());
        line("## 7. Limits".into());
        line(format!(
            "- Extension dispositions: {}",
            self.inventory_source
        ));
        line("- Initialization accepted is not behavior assured. No score and no coverage percentage is stated.".into());
        line("- Custody readings come from the supplied declaration, not from chain data.".into());
        o
    }

    /// JSON `{schema, authentication, report, rendered}`.
    pub fn to_json(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Document<'a> {
            schema: &'static str,
            authentication: Authentication,
            report: &'a CompatReport,
            rendered: String,
        }
        let mut bytes = serde_json::to_vec_pretty(&Document {
            schema: COMPAT_SCHEMA,
            authentication: Authentication::unsigned(),
            report: self,
            rendered: self.render(),
        })
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}
