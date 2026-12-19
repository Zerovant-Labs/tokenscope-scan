//! Pilot assessment profile `pilot-v1`: a fixed scoping checklist and a fixed report layout.
//!
//! The profile reads an intake scope and one saved [`ScanReport`]. It runs nothing, uses no
//! network and adds no new check. Each item the scope names is mapped to an existing Scan case
//! or reported as `unassessed` with a reason, never omitted. The output depends only on its two
//! inputs, so the same inputs give byte-identical text.
//!
//! The report states no score and no coverage percentage. Its limits section restates
//! Framework's `docs/pilot-claims.md`; if they disagree, that document is right.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ScanReport, ScanStatus, autoscan::outcome_is_eligible, hex, visible};

/// Identifier of this profile and report layout.
pub const PILOT_PROFILE: &str = "pilot-v1";

/// Intake fields a partner supplies before an assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PilotScope {
    /// Program address to assess.
    pub program_id: String,
    /// Lowercase SHA-256 of the bytecode the assessment is pinned to, as `solana-verify` hashes
    /// it. Absent means no pin was supplied.
    pub program_sha256: Option<String>,
    /// Token-2022 extension names in use, as written in Framework's inventory.
    pub token_extensions: Vec<String>,
    /// Properties the partner wants assessed.
    pub properties: Vec<String>,
    /// Pinned digest of an earlier assessment, for retest status.
    pub prior_program_sha256: Option<String>,
}

/// An intake scope that cannot be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PilotScopeError {
    /// The bytes are not a valid scope document.
    #[error("invalid scope: {0}")]
    Malformed(String),
    /// The program ID is empty.
    #[error("program_id is empty")]
    EmptyProgramId,
    /// A digest is not 64 lowercase hex digits.
    #[error("{0} is not a lowercase SHA-256")]
    BadDigest(&'static str),
}

impl PilotScope {
    /// Parse and validate a scope document.
    pub fn from_json(bytes: &[u8]) -> Result<Self, PilotScopeError> {
        let scope: Self =
            serde_json::from_slice(bytes).map_err(|e| PilotScopeError::Malformed(e.to_string()))?;
        if scope.program_id.trim().is_empty() {
            return Err(PilotScopeError::EmptyProgramId);
        }
        for (name, digest) in [
            ("program_sha256", &scope.program_sha256),
            ("prior_program_sha256", &scope.prior_program_sha256),
        ] {
            if let Some(d) = digest
                && !(d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            {
                return Err(PilotScopeError::BadDigest(name));
            }
        }
        Ok(scope)
    }
}

/// What the checklist found for one scope item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PilotDisposition {
    /// A Scan case ran and recorded eligible evidence for the item.
    Assessed,
    /// A Scan case ran but its evidence does not establish the item.
    Inconclusive,
    /// Scan has no usable evidence for the item. The reason says why.
    Unassessed,
}

impl PilotDisposition {
    fn word(self) -> &'static str {
        match self {
            Self::Assessed => "assessed",
            Self::Inconclusive => "inconclusive",
            Self::Unassessed => "UNASSESSED",
        }
    }
}

/// Which intake field an item came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PilotItemKind {
    /// The program ID and the pinned digest.
    Program,
    /// A Token-2022 extension.
    Extension,
    /// A wanted property.
    Property,
}

impl PilotItemKind {
    fn word(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Extension => "extension",
            Self::Property => "property",
        }
    }
}

/// One checklist row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PilotItem {
    /// Intake field.
    pub kind: PilotItemKind,
    /// The name as written in the scope.
    pub name: String,
    /// Result.
    pub disposition: PilotDisposition,
    /// Scan case that produced the result, or `none`.
    pub case: &'static str,
    /// What was observed, or why nothing was.
    pub detail: String,
}

/// A recorded finding with where its evidence lives in the saved scan report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PilotFinding {
    /// Rule identifier.
    pub rule_id: String,
    /// `error`, `warning` or `note`.
    pub severity: String,
    /// Instruction the finding is about.
    pub instruction: String,
    /// What was expected.
    pub title: String,
    /// What was observed.
    pub message: String,
    /// JSON pointer into the saved scan report.
    pub evidence: String,
}

/// Retest status, from the pinned digests alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PilotRetest {
    /// No earlier assessment digest was supplied.
    NoPriorAssessment,
    /// The bytecode digest equals the earlier one. A digest match is not a behavior match.
    DigestUnchanged,
    /// The bytecode digest differs, so earlier results are stale until a person approves a retest.
    DigestChanged,
    /// A digest needed for the comparison is missing.
    Unknown,
}

/// A pilot assessment of one saved scan against one scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PilotReport {
    /// Layout identifier.
    pub profile: &'static str,
    /// The intake scope.
    pub scope: PilotScope,
    /// Whether the saved scan is of the scoped address.
    pub scan_matches_scope: bool,
    /// SHA-256 of the canonical JSON of the saved scan report.
    pub scan_report_sha256: String,
    /// Digest observed in the scan, if a program was profiled.
    pub observed_program_sha256: Option<String>,
    /// Checklist rows, extensions then properties, each sorted by name.
    pub items: Vec<PilotItem>,
    /// Findings in report order.
    pub findings: Vec<PilotFinding>,
    /// Retest status.
    pub retest: PilotRetest,
}

/// Case names, stable identifiers for the report.
const CASE_FEE: &str = "autoscan-fee-comparison";
const CASE_DIGEST: &str = "program-profile-digest";
const CASE_UPGRADE: &str = "program-profile-upgrade";
const NO_CASE: &str = "none";

/// Intake names the fee comparison speaks to.
const FEE_EXTENSION: &str = "TransferFeeConfig";
const FEE_PROPERTY: &str = "fee-accounting";
const DIGEST_PROPERTY: &str = "digest-match";
const UPGRADE_PROPERTY: &str = "upgrade-authority-reported";

/// Extension names that Framework lists as confidential-transfer extensions.
fn is_confidential(name: &str) -> bool {
    name.starts_with("ConfidentialTransfer")
}

/// Assess a saved scan against an intake scope. No network, no execution.
pub fn assess(scope: &PilotScope, scan: &ScanReport) -> PilotReport {
    let scan_bytes = serde_json::to_vec(scan).unwrap_or_default();
    let scan_matches_scope = scan.address.as_deref() == Some(scope.program_id.as_str());
    let program = scan
        .program
        .as_ref()
        .filter(|_| scan.status == ScanStatus::Program && scan_matches_scope);
    let autoscan = scan
        .autoscan
        .as_ref()
        .filter(|_| scan.status == ScanStatus::Program && scan_matches_scope);
    let unscanned = if !scan_matches_scope {
        "the saved scan is not of the scoped address"
    } else if scan.status != ScanStatus::Program {
        "the saved scan did not profile a program"
    } else {
        "the saved scan has no program profile"
    };

    let no_checks = if program.is_some() {
        "the saved scan has no automatic checks".to_owned()
    } else {
        unscanned.to_owned()
    };

    let mut items = Vec::new();

    // Program and pinned digest.
    items.push(match (&scope.program_sha256, program) {
        (None, _) => PilotItem {
            kind: PilotItemKind::Program,
            name: "pinned digest".into(),
            disposition: PilotDisposition::Unassessed,
            case: NO_CASE,
            detail: "no digest was supplied in the scope, so nothing is pinned".into(),
        },
        (Some(_), None) => PilotItem {
            kind: PilotItemKind::Program,
            name: "pinned digest".into(),
            disposition: PilotDisposition::Unassessed,
            case: CASE_DIGEST,
            detail: unscanned.into(),
        },
        (Some(pin), Some(p)) => PilotItem {
            kind: PilotItemKind::Program,
            name: "pinned digest".into(),
            disposition: PilotDisposition::Assessed,
            case: CASE_DIGEST,
            detail: if *pin == p.elf_sha256 {
                "the observed bytecode digest equals the pinned digest".into()
            } else {
                format!(
                    "MISMATCH: the observed bytecode digest {} differs from the pinned digest",
                    p.elf_sha256
                )
            },
        },
    });

    let extensions: BTreeSet<&str> = scope.token_extensions.iter().map(String::as_str).collect();
    for name in extensions {
        items.push(if name == FEE_EXTENSION {
            fee_item(PilotItemKind::Extension, name, autoscan, &no_checks)
        } else if is_confidential(name) {
            unassessed(
                PilotItemKind::Extension,
                name,
                "Scan has no case for confidential-transfer extensions. Their amounts are not \
                 covered: Framework treats a confidential amount as unobservable",
            )
        } else {
            unassessed(
                PilotItemKind::Extension,
                name,
                "Scan has no case for this extension. Framework's inventory is the authority \
                 on what it supports, and Scan does not run those checks",
            )
        });
    }

    let properties: BTreeSet<&str> = scope.properties.iter().map(String::as_str).collect();
    for name in properties {
        items.push(match name {
            FEE_PROPERTY => fee_item(PilotItemKind::Property, name, autoscan, &no_checks),
            DIGEST_PROPERTY => digest_property(scope, program, unscanned),
            UPGRADE_PROPERTY => match program {
                Some(p) => PilotItem {
                    kind: PilotItemKind::Property,
                    name: name.into(),
                    disposition: PilotDisposition::Assessed,
                    case: CASE_UPGRADE,
                    detail: match (&p.upgrade_authority, p.upgradeable) {
                        (Some(a), _) => format!("upgradeable; upgrade authority {a}"),
                        (None, true) => "upgradeable; no authority recorded".into(),
                        (None, false) => "not upgradeable: no upgrade authority".into(),
                    },
                },
                None => PilotItem {
                    kind: PilotItemKind::Property,
                    name: name.into(),
                    disposition: PilotDisposition::Unassessed,
                    case: CASE_UPGRADE,
                    detail: unscanned.into(),
                },
            },
            _ => unassessed(
                PilotItemKind::Property,
                name,
                "Scan has no case for this property. It needs a Framework campaign, which this \
                 profile does not run",
            ),
        });
    }

    let findings = autoscan
        .map(|a| {
            a.findings
                .iter()
                .enumerate()
                .map(|(i, f)| PilotFinding {
                    rule_id: f.rule_id.clone(),
                    severity: f.severity.clone(),
                    instruction: f.instruction.clone(),
                    title: f.title.clone(),
                    message: f.message.clone(),
                    evidence: format!("/autoscan/findings/{i}"),
                })
                .collect()
        })
        .unwrap_or_default();

    let observed = program.map(|p| p.elf_sha256.clone());
    let retest = match (&scope.prior_program_sha256, &observed) {
        (None, _) => PilotRetest::NoPriorAssessment,
        (Some(_), None) => PilotRetest::Unknown,
        (Some(prior), Some(now)) if prior == now => PilotRetest::DigestUnchanged,
        (Some(_), Some(_)) => PilotRetest::DigestChanged,
    };

    PilotReport {
        profile: PILOT_PROFILE,
        scope: scope.clone(),
        scan_matches_scope,
        scan_report_sha256: hex(&Sha256::digest(&scan_bytes)),
        observed_program_sha256: observed,
        items,
        findings,
        retest,
    }
}

fn unassessed(kind: PilotItemKind, name: &str, why: &str) -> PilotItem {
    PilotItem {
        kind,
        name: name.into(),
        disposition: PilotDisposition::Unassessed,
        case: NO_CASE,
        detail: why.into(),
    }
}

fn digest_property(
    scope: &PilotScope,
    program: Option<&crate::ProgramProfile>,
    unscanned: &str,
) -> PilotItem {
    let item = |disposition, case, detail: String| PilotItem {
        kind: PilotItemKind::Property,
        name: DIGEST_PROPERTY.into(),
        disposition,
        case,
        detail,
    };
    match (&scope.program_sha256, program) {
        (None, _) => item(
            PilotDisposition::Unassessed,
            NO_CASE,
            "no digest was supplied in the scope".into(),
        ),
        (Some(_), None) => item(PilotDisposition::Unassessed, CASE_DIGEST, unscanned.into()),
        (Some(pin), Some(p)) => item(
            PilotDisposition::Assessed,
            CASE_DIGEST,
            if *pin == p.elf_sha256 {
                "observed bytecode digest equals the pinned digest".into()
            } else {
                "MISMATCH: observed bytecode digest differs from the pinned digest".into()
            },
        ),
    }
}

fn fee_item(
    kind: PilotItemKind,
    name: &str,
    autoscan: Option<&crate::autoscan::AutoscanReport>,
    unscanned: &str,
) -> PilotItem {
    let item = |disposition, detail: String| PilotItem {
        kind,
        name: name.into(),
        disposition,
        case: CASE_FEE,
        detail,
    };
    let Some(a) = autoscan else {
        return item(PilotDisposition::Unassessed, unscanned.into());
    };
    if !a.ran {
        return item(
            PilotDisposition::Unassessed,
            format!("the automatic checks did not run: {}", a.note),
        );
    }
    let eligible = a
        .checks
        .iter()
        .filter(|c| outcome_is_eligible(&c.outcome))
        .count();
    if eligible == 0 {
        item(
            PilotDisposition::Inconclusive,
            format!(
                "{} fee replay(s) recorded, none with an outcome that supports a comparison",
                a.checks.len()
            ),
        )
    } else {
        item(
            PilotDisposition::Assessed,
            format!(
                "{eligible} of {} fee replay(s) compared an amount. Fee comparison only, not \
                 assurance of the extension as a whole",
                a.checks.len()
            ),
        )
    }
}

/// Limits restated from Framework's `docs/pilot-claims.md`. Fixed text.
const LIMITS: &[&str] = &[
    "This report states only that a named item was assessed, was inconclusive, or was not \
     assessed, on the saved scan identified above. It states no safety score, no \"no bugs \
     found\", and no coverage of the program.",
    "No coverage percentage is stated for this program.",
    "Held, violated, inapplicable, missing, unknown, untested, unsupported and inconclusive \
     are kept apart. An unassessed item is not a pass.",
    "The automatic checks compare transfer-fee accounting on the instruction paths they could \
     reach. They are not an assurance of any other extension or property.",
    "Confidential-transfer extensions are not supported for behavior. Amounts that may use \
     confidential transfers are not covered.",
    "A digest match shows the same bytecode was observed. It shows nothing about behavior on \
     any runtime or host that was not run.",
    "Framework's detectors were validated on owned synthetic programs only. This supports no \
     claim of sensitivity or accuracy on this program.",
    "No certification and no discovery guarantee for unknown vulnerabilities is given.",
];

impl PilotReport {
    /// Render the fixed-layout report as text. Same report, same bytes.
    pub fn render(&self) -> String {
        let mut o = String::new();
        let mut line = |s: String| {
            o.push_str(&visible(&s));
            o.push('\n');
        };

        line(format!("# Pilot assessment report ({})", self.profile));
        line(String::new());

        line("## 1. Scope and pinned digest".into());
        line(String::new());
        line(format!("- Program: {}", self.scope.program_id));
        line(format!(
            "- Pinned bytecode digest: {}",
            self.scope
                .program_sha256
                .as_deref()
                .unwrap_or("none supplied")
        ));
        line(format!(
            "- Observed bytecode digest: {}",
            self.observed_program_sha256
                .as_deref()
                .unwrap_or("not observed")
        ));
        line(format!(
            "- Saved scan is of the scoped address: {}",
            if self.scan_matches_scope { "yes" } else { "NO" }
        ));
        line(format!(
            "- Saved scan report SHA-256: {}",
            self.scan_report_sha256
        ));
        line(format!(
            "- Extensions in scope: {}",
            names(&self.scope.token_extensions)
        ));
        line(format!(
            "- Properties in scope: {}",
            names(&self.scope.properties)
        ));
        line(String::new());

        line("## 2. Assessed and not assessed".into());
        line(String::new());
        for item in &self.items {
            line(format!(
                "- [{}] {} {} (case: {}): {}",
                item.disposition.word(),
                item.kind.word(),
                item.name,
                item.case,
                item.detail
            ));
        }
        line(String::new());

        line("## 3. Findings".into());
        line(String::new());
        if self.findings.is_empty() {
            line(
                "- None recorded by the cases that ran. This is not a statement that none exist."
                    .into(),
            );
        }
        for f in &self.findings {
            line(format!(
                "- {} [{}] {}: {} {} (evidence: scan report {} at {})",
                f.rule_id,
                f.severity,
                f.instruction,
                f.title,
                f.message,
                self.scan_report_sha256,
                f.evidence
            ));
        }
        line(String::new());

        line("## 4. Limits".into());
        line(String::new());
        line("Source: tokenscope-framework docs/pilot-claims.md. That document governs.".into());
        for limit in LIMITS {
            line(format!("- {limit}"));
        }
        line(String::new());

        line("## 5. Retest status".into());
        line(String::new());
        line(format!(
            "- {}",
            match self.retest {
                PilotRetest::NoPriorAssessment =>
                    "No earlier assessment digest was supplied. This is a first assessment, not a retest.",
                PilotRetest::DigestUnchanged =>
                    "The bytecode digest equals the earlier assessment's. No retest is triggered by the digest alone.",
                PilotRetest::DigestChanged =>
                    "The bytecode digest differs from the earlier assessment's. Earlier results are stale. A retest needs a person's approval.",
                PilotRetest::Unknown =>
                    "The observed digest is unavailable, so the earlier assessment cannot be compared. Treat earlier results as unestablished.",
            }
        ));
        o
    }
}

fn names(list: &[String]) -> String {
    let set: BTreeSet<&str> = list.iter().map(String::as_str).collect();
    if set.is_empty() {
        "none".into()
    } else {
        set.into_iter().collect::<Vec<_>>().join(", ")
    }
}

/// Schema identifier of the JSON document written by [`PilotReport::to_json`].
pub const PILOT_JSON_SCHEMA: &str = "tokenscope-scan.pilot-report.v1";

#[derive(Serialize)]
struct PilotDocument<'a> {
    schema: &'static str,
    authentication: crate::provenance::Authentication,
    report: &'a PilotReport,
    rendered: String,
}

impl PilotReport {
    /// The report as JSON: `{"schema", "report", "rendered"}`, where `rendered` is exactly the
    /// text of [`PilotReport::render`]. Pretty-printed, key order fixed, ends with a newline.
    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(&PilotDocument {
            schema: PILOT_JSON_SCHEMA,
            authentication: crate::provenance::Authentication::unsigned(),
            report: self,
            rendered: self.render(),
        })
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}
