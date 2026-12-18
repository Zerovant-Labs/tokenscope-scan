//! Automatic Token-2022 checks driven by an Anchor 0.30+ IDL.
//!
//! 1. Plan: map every instruction account name to a wallet, a mint, an associated token account, a
//!    PDA (from the IDL seeds) or a fixed program, and encode instruction arguments with Borsh.
//! 2. Explore: with plain Token-2022 mints, find for each instruction a short call sequence after
//!    which it succeeds (its witness path).
//! 3. Compare: replay each witness path with a 2% transfer fee on one mint at a time.
//!    * An instruction that succeeds with plain mints but reverts with a fee mint is a finding.
//!    * When, with plain mints, a token transfer of the instruction equals a `u64` recorded in the
//!      program's state (the amount the program promised or credited), the same equality must
//!      hold with a fee mint; otherwise the program's accounting ignores the fee.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    panic::{AssertUnwindSafe, catch_unwind},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use solana_pubkey::Pubkey;
use tokenscope_adapter::{
    AccountSetupSpec, GenericSbfConfig, GenericSbfSession, MintSetupSpec, SbfAccountMetaSpec,
    SbfCallObservation, SbfCallSpec, SeedSpec,
};
use tokenscope_executor::{Harness, derive_address};

use crate::{
    ProgramProfile, classify,
    id::Cluster,
    idl,
    rpc::{AccountSource, KeyedRpcAccount},
};

/// One automatic finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoscanFinding {
    /// Rule identifier.
    pub rule_id: String,
    /// `error`, `warning` or informational `note`.
    pub severity: String,
    /// Instruction the finding is about.
    pub instruction: String,
    /// What was expected.
    pub title: String,
    /// What was observed.
    pub message: String,
}

/// One replay of an instruction's witness path with a fee on one mint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRecord {
    /// Instruction checked.
    pub instruction: String,
    /// Mint that charged the fee.
    pub fee_mint: String,
    /// `ok`, `reverted` (Token-2022 or runtime failure), `rejected` (the program's own error) or
    /// `mismatch` (observed accounting difference). `prefix-reverted` leaves the target inconclusive.
    /// `not-compared` records a successful replay in which no amount could be compared.
    pub outcome: String,
}

/// Whether a check outcome can support a score. Unrecognized outcomes never do.
pub fn outcome_is_eligible(outcome: &str) -> bool {
    matches!(outcome, "ok" | "mismatch" | "reverted")
}

/// What a check outcome means, in words a reader can act on.
pub fn outcome_meaning(outcome: &str) -> &'static str {
    match outcome {
        "ok" => "An amount was compared on this path and nothing new was found.",
        "mismatch" => "Observed accounting differed under the fee configuration.",
        "reverted" => "The fee configuration made the instruction fail; see the finding.",
        "rejected" => {
            "The program refused the fee mint with its own error. Excluded from the score."
        }
        "prefix-reverted" => {
            "An earlier step failed, so this instruction was not reached with a fee. Excluded from the score."
        }
        "not-compared" => {
            "The fee replay succeeded but no amount could be compared, so accounting under the fee is unestablished. Excluded from the score."
        }
        _ => "Unrecognized outcome. Treated as not eligible for a score.",
    }
}

/// Why a report has no score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnscoredReason {
    /// The checks did not run, so nothing was compared.
    ChecksDidNotRun,
    /// The checks ran but recorded no replay with a fee mint.
    NoFeeReplay,
    /// Fee replays exist, but none produced an outcome that can support a score.
    NoEligibleCheck,
}

/// How the stored score relates to the recorded checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScoreBasis {
    /// A score is stored.
    Scored {
        /// The stored score, as saved.
        score: u8,
        /// Checks whose outcome can support a score.
        eligible_checks: usize,
        /// False when a saved score has no eligible check behind it, as in a hand-edited or
        /// legacy report. The stored value is reported as saved either way.
        supported_by_checks: bool,
    },
    /// No score is stored, and why.
    Unscored {
        /// The reason.
        reason: UnscoredReason,
    },
}

/// One recorded check with its eligibility spelled out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckExplanation {
    /// Instruction checked.
    pub instruction: String,
    /// Mint that charged the fee.
    pub fee_mint: String,
    /// The recorded outcome string.
    pub outcome: String,
    /// Whether the outcome can support a score.
    pub eligible: bool,
    /// What the outcome means.
    pub meaning: &'static str,
}

/// An instruction whose fee replays all fell outside the score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExcludedInstruction {
    /// Instruction.
    pub instruction: String,
    /// Distinct recorded outcomes, in first-seen order.
    pub outcomes: Vec<String>,
}

/// An instruction that never succeeded with plain mints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnreachedInstruction {
    /// Instruction.
    pub instruction: String,
    /// Last revert reason seen, when recorded.
    pub reason: Option<String>,
}

/// Which instructions the evidence does and does not cover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageExplanation {
    /// Instructions with at least one eligible fee comparison.
    pub compared: Vec<String>,
    /// Instructions with fee replays, none of them eligible.
    pub excluded: Vec<ExcludedInstruction>,
    /// Instructions that never succeeded with plain mints, so no fee replay exists.
    pub not_reached: Vec<UnreachedInstruction>,
    /// Instructions that succeeded with plain mints but have no recorded fee replay.
    pub without_fee_replay: Vec<String>,
}

/// A derived reading of an [`AutoscanReport`]. It adds nothing to the saved report and does not
/// change any score; every field is computed from what the report already records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AutoscanExplanation {
    /// Score status and its basis.
    pub score: ScoreBasis,
    /// Every check with its eligibility.
    pub checks: Vec<CheckExplanation>,
    /// Coverage by instruction.
    pub coverage: CoverageExplanation,
    /// Short sentences, in a fixed order, for display.
    pub summary: Vec<String>,
}

/// Result of the automatic checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoscanReport {
    /// Whether the checks ran.
    pub ran: bool,
    /// Why they did not run, or what limited them.
    pub note: String,
    /// For each instruction that could be executed: the call sequence ending with it.
    pub witness_paths: BTreeMap<String, Vec<String>>,
    /// Instructions that executed successfully with plain mints.
    pub happy_path: Vec<String>,
    /// Instructions that never succeeded with plain mints.
    pub not_reached: Vec<String>,
    /// Last revert reason seen for each instruction that never succeeded.
    pub not_reached_reasons: BTreeMap<String, String>,
    /// Mint configurations the witness paths were replayed with.
    pub profiles: Vec<String>,
    /// Every replay with a fee mint and its outcome.
    pub checks: Vec<CheckRecord>,
    /// Findings.
    pub findings: Vec<AutoscanFinding>,
    /// Scoped fee score, available only for an `ok`, `mismatch` or `reverted` comparison.
    /// Starts at 100 and deducts 25 per error and 10 per warning, flooring at zero.
    pub score: Option<u8>,
}

impl AutoscanReport {
    /// Whether evidence includes a warning or error rather than informational notes only.
    pub fn has_actionable_findings(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| matches!(finding.severity.as_str(), "warning" | "error"))
    }

    fn update_score(&mut self) {
        self.score = self
            .checks
            .iter()
            .any(|check| outcome_is_eligible(&check.outcome))
            .then(|| {
                self.findings.iter().fold(100u8, |score, finding| {
                    score.saturating_sub(match finding.severity.as_str() {
                        "error" => 25,
                        "warning" => 10,
                        _ => 0,
                    })
                })
            });
    }

    /// Explain which outcomes count toward the score and which instructions are uncovered.
    ///
    /// Historical semantics are untouched: eligibility is the rule `update_score` applies, and
    /// a stored score is reported exactly as saved.
    pub fn explain(&self) -> AutoscanExplanation {
        let checks: Vec<CheckExplanation> = self
            .checks
            .iter()
            .map(|check| CheckExplanation {
                instruction: check.instruction.clone(),
                fee_mint: check.fee_mint.clone(),
                outcome: check.outcome.clone(),
                eligible: outcome_is_eligible(&check.outcome),
                meaning: outcome_meaning(&check.outcome),
            })
            .collect();
        let eligible_checks = checks.iter().filter(|c| c.eligible).count();
        let score = match self.score {
            Some(score) => ScoreBasis::Scored {
                score,
                eligible_checks,
                supported_by_checks: eligible_checks > 0,
            },
            None => ScoreBasis::Unscored {
                reason: if !self.ran {
                    UnscoredReason::ChecksDidNotRun
                } else if checks.is_empty() {
                    UnscoredReason::NoFeeReplay
                } else {
                    UnscoredReason::NoEligibleCheck
                },
            },
        };

        let mut instructions: Vec<&str> = Vec::new();
        for check in &checks {
            if !instructions.contains(&check.instruction.as_str()) {
                instructions.push(&check.instruction);
            }
        }
        let mut compared = Vec::new();
        let mut excluded = Vec::new();
        for instruction in instructions {
            let own: Vec<&CheckExplanation> = checks
                .iter()
                .filter(|check| check.instruction == instruction)
                .collect();
            if own.iter().any(|check| check.eligible) {
                compared.push(instruction.to_string());
            } else {
                let mut outcomes: Vec<String> = Vec::new();
                for check in own {
                    if !outcomes.contains(&check.outcome) {
                        outcomes.push(check.outcome.clone());
                    }
                }
                excluded.push(ExcludedInstruction {
                    instruction: instruction.to_string(),
                    outcomes,
                });
            }
        }
        let not_reached: Vec<UnreachedInstruction> = self
            .not_reached
            .iter()
            .map(|instruction| UnreachedInstruction {
                instruction: instruction.clone(),
                reason: self.not_reached_reasons.get(instruction).cloned(),
            })
            .collect();
        let without_fee_replay: Vec<String> = self
            .happy_path
            .iter()
            .filter(|instruction| {
                !checks
                    .iter()
                    .any(|check| &check.instruction == *instruction)
            })
            .cloned()
            .collect();
        let coverage = CoverageExplanation {
            compared,
            excluded,
            not_reached,
            without_fee_replay,
        };

        let mut summary = Vec::new();
        summary.push(match &score {
            ScoreBasis::Scored {
                score,
                eligible_checks,
                supported_by_checks: true,
            } => format!(
                "Score {score}/100 comes from {eligible_checks} eligible fee comparison(s) and describes only those."
            ),
            ScoreBasis::Scored { score, .. } => format!(
                "A score of {score}/100 is stored, but no recorded check can support it. Read it as saved, not as evidence."
            ),
            ScoreBasis::Unscored {
                reason: UnscoredReason::ChecksDidNotRun,
            } => "No score: the automatic checks did not run, so nothing was compared.".into(),
            ScoreBasis::Unscored {
                reason: UnscoredReason::NoFeeReplay,
            } => "No score: the checks ran but recorded no replay with a fee mint.".into(),
            ScoreBasis::Unscored {
                reason: UnscoredReason::NoEligibleCheck,
            } => "No score: every fee replay was excluded or inconclusive, so no accounting comparison was established.".into(),
        });
        if !coverage.compared.is_empty() {
            summary.push(format!("Compared: {}.", coverage.compared.join(", ")));
        }
        for item in &coverage.excluded {
            summary.push(format!(
                "Excluded from the score: {} ({}).",
                item.instruction,
                item.outcomes.join(", ")
            ));
        }
        for item in &coverage.not_reached {
            summary.push(format!(
                "Not reached with plain mints: {}{}.",
                item.instruction,
                item.reason
                    .as_deref()
                    .map(|reason| format!(" ({reason})"))
                    .unwrap_or_default()
            ));
        }
        if !coverage.without_fee_replay.is_empty() {
            summary.push(format!(
                "No fee replay recorded for: {}.",
                coverage.without_fee_replay.join(", ")
            ));
        }
        AutoscanExplanation {
            score,
            checks,
            coverage,
            summary,
        }
    }

    /// A report for checks that could not run.
    pub fn skipped(note: impl Into<String>) -> Self {
        Self {
            ran: false,
            note: note.into(),
            witness_paths: BTreeMap::new(),
            happy_path: Vec::new(),
            not_reached: Vec::new(),
            not_reached_reasons: BTreeMap::new(),
            profiles: Vec::new(),
            checks: Vec::new(),
            findings: Vec::new(),
            score: None,
        }
    }
}

/// Load `elf` into a fresh Mollusk SVM as `program_id`; report verifier errors instead of panicking.
pub fn load_check(program_id: &[u8; 32], _loader: &str, elf: &[u8]) -> Result<(), String> {
    let pid = Pubkey::new_from_array(*program_id);
    let elf = elf.to_vec();
    catch_scan_panic(move || {
        let mut h = Harness::new();
        h.load_program(&pid, &elf);
    })
}

/// Run `f`, turning a panic into an error while preserving the host panic hook.
fn catch_scan_panic<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|p| {
        p.downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_else(|| "the SVM rejected the bytecode".into())
    })
}

const FEE_BP: u16 = 200;
const USER_BALANCE: u64 = 1_000_000;
const MAX_INSTRUCTIONS: usize = 64;

const DEVNET_ESCROW_VULNERABLE: &str = "BYNHabimxQiTqDbRwvjMxvdQsHZfEq2Em8A1BcMah258";
const DEVNET_ESCROW_CORRECTED: &str = "AcYw1BmDMimEN7Simi8urSatz9YRvJrBBBwyD5mvwWUj";

/// Whether `program_id_b58` has a built-in layout check when no on-chain Anchor IDL exists.
pub fn supports_builtin_layout(program_id_b58: &str) -> bool {
    matches!(
        program_id_b58,
        DEVNET_ESCROW_VULNERABLE | DEVNET_ESCROW_CORRECTED
    )
}

static SCAN_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TempElfFile(std::path::PathBuf);

impl Drop for TempElfFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn stage_temp_elf(kind: &str, program_b58: &str, elf: &[u8]) -> Result<TempElfFile, String> {
    let seq = SCAN_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "tokenscope-{kind}-{program_b58}-{}-{seq}.so",
        std::process::id()
    ));
    std::fs::write(&path, elf).map_err(|e| format!("cannot stage the bytecode: {e}"))?;
    Ok(TempElfFile(path))
}

/// Run the automatic checks offline (without live RPC account hydration fallback).
pub fn run(
    program_id: &[u8; 32],
    loader: &str,
    elf: &[u8],
    idl_json: Option<&Value>,
    profile: Option<&ProgramProfile>,
) -> AutoscanReport {
    run_with_source(program_id, loader, elf, idl_json, profile, None)
}

/// Run the automatic checks, optionally querying `source` on `cluster` to hydrate non-PDA
/// protocol config/tier accounts when zero-state exploration hits `AccountOwnedByWrongProgram`.
pub fn run_with_source(
    program_id: &[u8; 32],
    _loader: &str,
    elf: &[u8],
    idl_json: Option<&Value>,
    _profile: Option<&ProgramProfile>,
    source: Option<(&dyn AccountSource, Cluster)>,
) -> AutoscanReport {
    let program_b58 = bs58::encode(program_id).into_string();
    let use_builtin = idl_json.is_none() && supports_builtin_layout(&program_b58);
    if let Some(idl) = idl_json {
        if idl::summarize("", idl).format != idl::IdlFormat::Anchor030 {
            return AutoscanReport::skipped(
                "legacy Anchor IDL without PDA seeds: automatic checks need an Anchor 0.30+ IDL",
            );
        }
    } else if !use_builtin {
        return AutoscanReport::skipped(
            "no on-chain IDL: automatic checks need the program's instruction layout (run `tokenscope sbf-run` with a spec instead)",
        );
    }
    let staged = match stage_temp_elf("scan", &program_b58, elf) {
        Ok(f) => f,
        Err(msg) => return AutoscanReport::skipped(msg),
    };
    let res = if let Some(idl) = idl_json {
        catch_scan_panic(|| run_inner(program_id, &staged.0, idl, source))
    } else {
        catch_scan_panic(|| run_pinocchio_escrow_path(&program_b58, &staged.0))
    }
    .unwrap_or_else(|e| Err(format!("the SVM aborted: {e}")));
    drop(staged);
    res.unwrap_or_else(AutoscanReport::skipped)
}

/// Run the Pinocchio escrow Token-2022 check against raw SBF `elf` bytes.
pub fn run_pinocchio_escrow(program_id: &[u8; 32], elf: &[u8]) -> AutoscanReport {
    let program_b58 = bs58::encode(program_id).into_string();
    let staged = match stage_temp_elf("scan-pinocchio", &program_b58, elf) {
        Ok(f) => f,
        Err(msg) => return AutoscanReport::skipped(msg),
    };
    let res = catch_scan_panic(|| run_pinocchio_escrow_path(&program_b58, &staged.0))
        .unwrap_or_else(|e| Err(format!("the SVM aborted: {e}")));
    drop(staged);
    res.unwrap_or_else(AutoscanReport::skipped)
}

fn pinocchio_escrow_config(
    program_b58: &str,
    elf_path: &std::path::Path,
    fee_bp: Option<u16>,
) -> GenericSbfConfig {
    GenericSbfConfig {
        target_id: "scan-pinocchio-escrow".into(),
        program_id: Some(program_b58.to_string()),
        elf_path: elf_path.to_path_buf(),
        extra_programs: Vec::new(),
        mints: vec![MintSetupSpec {
            label: "mint".into(),
            seed_label: None,
            decimals: 6,
            transfer_fee_bp: fee_bp,
            maximum_fee: fee_bp.map(|_| u64::MAX),
            pausable: false,
            default_frozen: None,
            freeze_authority: None,
            permanent_delegate: None,
            hook_program_label: None,
        }],
        accounts: vec![
            spec("depositor", "depositor", "system"),
            AccountSetupSpec {
                owner_label: Some("target".into()),
                space: Some(105),
                u64_fields: vec![tokenscope_adapter::U64FieldSpec {
                    name: "escrow_recorded".into(),
                    offset: 97,
                    kind: "liability".into(),
                    asset: Some("mint".into()),
                }],
                authority_offsets: vec![1],
                ..spec("escrow_state", "protocol", "program_owned")
            },
            AccountSetupSpec {
                pda_seeds: vec![
                    SeedSpec::Utf8 {
                        value: "escrow".into(),
                    },
                    SeedSpec::Account {
                        label: "escrow_state".into(),
                    },
                ],
                ..spec("escrow_authority", "protocol", "pda")
            },
            AccountSetupSpec {
                mint: Some("mint".into()),
                owner_label: Some("escrow_authority".into()),
                initial_amount: Some(0),
                ..spec("vault", "vault", "token")
            },
            AccountSetupSpec {
                mint: Some("mint".into()),
                owner_label: Some("depositor".into()),
                initial_amount: Some(10_000),
                ..spec("depositor_source", "depositor", "token")
            },
        ],
        setup_calls: Vec::new(),
    }
}

fn pinocchio_escrow_calls() -> Vec<(String, SbfCallSpec)> {
    let meta = |label: &str, signer: bool, writable: bool| SbfAccountMetaSpec {
        label: label.to_string(),
        pubkey: None,
        is_signer: signer,
        is_writable: writable,
    };
    let init = SbfCallSpec {
        program_label: None,
        data_hex: "00".into(),
        accounts: vec![
            meta("escrow_state", false, true),
            meta("depositor", true, false),
            meta("mint", false, false),
            meta("vault", false, false),
        ],
        caller_label: Some("depositor".into()),
        caller_role: Some("depositor".into()),
        fn_name: Some("init".into()),
    };
    let deposit = SbfCallSpec {
        program_label: None,
        data_hex: "01e803000000000000".into(),
        accounts: vec![
            meta("escrow_state", false, true),
            meta("depositor", true, false),
            meta("depositor_source", true, true),
            meta("vault", false, true),
            meta("mint", false, false),
            meta("token2022", false, false),
        ],
        caller_label: Some("depositor".into()),
        caller_role: Some("depositor".into()),
        fn_name: Some("deposit".into()),
    };
    vec![("init".into(), init), ("deposit".into(), deposit)]
}

fn flow_delta(obs: &SbfCallObservation, account: &str, kind: &str) -> Option<i128> {
    obs.value_flows
        .iter()
        .find(|f| f.account == account && f.kind == kind)
        .map(|f| f.delta)
}

/// Classify the built-in escrow layout's plain and fee-mint observations.
fn record_pinocchio_fee_checks(
    report: &mut AutoscanReport,
    program_b58: &str,
    plain_obs: &[SbfCallObservation],
    init_fee: &[SbfCallObservation],
    dep_fee: &[SbfCallObservation],
) {
    let pct = f64::from(FEE_BP) / 100.0;
    if let Some(o) = init_fee.first() {
        // `init` moves no tokens, so a successful replay compares nothing.
        let outcome = if o.status == "ok" {
            "not-compared"
        } else {
            let (outcome, finding) = fee_failure(program_b58, "init", "mint", o);
            report.findings.push(finding);
            outcome
        };
        report.checks.push(CheckRecord {
            instruction: "init".into(),
            fee_mint: "mint".into(),
            outcome: outcome.into(),
        });
    }
    if plain_obs.len() == 2 && plain_obs[1].status == "ok" {
        if dep_fee.len() < 2 {
            report.checks.push(CheckRecord {
                instruction: "deposit".into(),
                fee_mint: "mint".into(),
                outcome: "prefix-reverted".into(),
            });
        } else if let (Some(p_dep), Some(f_dep)) = (plain_obs.get(1), dep_fee.get(1)) {
            if f_dep.status != "ok" {
                let (outcome, finding) = fee_failure(program_b58, "deposit", "mint", f_dep);
                report.checks.push(CheckRecord {
                    instruction: "deposit".into(),
                    fee_mint: "mint".into(),
                    outcome: outcome.into(),
                });
                report.findings.push(finding);
            } else {
                let p_vault = flow_delta(p_dep, "vault", "balance").unwrap_or(0);
                let p_rec = flow_delta(p_dep, "escrow_state", "liability").unwrap_or(0);
                let f_vault = flow_delta(f_dep, "vault", "balance").unwrap_or(0);
                let f_rec = flow_delta(f_dep, "escrow_state", "liability").unwrap_or(0);
                if p_vault > 0 && p_vault == p_rec && f_vault != f_rec {
                    report.checks.push(CheckRecord {
                        instruction: "deposit".into(),
                        fee_mint: "mint".into(),
                        outcome: "mismatch".into(),
                    });
                    report.findings.push(AutoscanFinding {
                        rule_id: "T22-FEE-ACCOUNTING".into(),
                        severity: "error".into(),
                        instruction: "deposit".into(),
                        title: "`vault` receives the amount credited in escrow_state.escrow_recorded when mint has a transfer fee".into(),
                        message: format!(
                            "with plain mints `vault` moved {p_vault}, equal to escrow_state.escrow_recorded ({p_rec}); with a {pct}% fee on mint it moved {f_vault} while escrow_state.escrow_recorded is {f_rec}"
                        ),
                    });
                } else {
                    let compared = p_vault > 0 && p_vault == p_rec;
                    report.checks.push(CheckRecord {
                        instruction: "deposit".into(),
                        fee_mint: "mint".into(),
                        outcome: if compared { "ok" } else { "not-compared" }.into(),
                    });
                }
            }
        }
    }
}

fn run_pinocchio_escrow_path(
    program_b58: &str,
    elf_path: &std::path::Path,
) -> Result<AutoscanReport, String> {
    let calls_vec = pinocchio_escrow_calls();
    let calls: HashMap<&str, &SbfCallSpec> =
        calls_vec.iter().map(|(n, c)| (n.as_str(), c)).collect();
    let path = vec!["init".to_string(), "deposit".to_string()];

    let plain_cfg = pinocchio_escrow_config(program_b58, elf_path, None);
    let plain_obs = replay(&plain_cfg, &path, &calls)?;
    let mut report = AutoscanReport::skipped("");
    let init_ok = plain_obs.first().is_some_and(|o| o.status == "ok");
    let deposit_ok = plain_obs.len() == 2 && plain_obs[1].status == "ok";
    if init_ok {
        let p = vec!["init".to_string()];
        report.witness_paths.insert("init".into(), p);
        report.happy_path.push("init".into());
    } else {
        report.not_reached.push("init".into());
        if let Some(o) = plain_obs.first() {
            report
                .not_reached_reasons
                .insert("init".into(), revert_reason(o));
        }
    }
    if deposit_ok {
        report.witness_paths.insert("deposit".into(), path.clone());
        report.happy_path.push("deposit".into());
    } else {
        report.not_reached.push("deposit".into());
        if let Some(o) = plain_obs.last() {
            report
                .not_reached_reasons
                .insert("deposit".into(), revert_reason(o));
        }
    }
    if report.witness_paths.is_empty() {
        report.note = "no instruction succeeded with TokenScope Pinocchio escrow layout".into();
        return Ok(report);
    }

    report.ran = true;
    let pct = f64::from(FEE_BP) / 100.0;
    report.profiles.push(format!("mint: {pct}% transfer fee"));

    let fee_cfg = pinocchio_escrow_config(program_b58, elf_path, Some(FEE_BP));
    let init_fee = if init_ok {
        replay(&fee_cfg, &[path[0].clone()], &calls)?
    } else {
        Vec::new()
    };
    let dep_fee = if deposit_ok {
        replay(&fee_cfg, &path, &calls)?
    } else {
        Vec::new()
    };
    record_pinocchio_fee_checks(&mut report, program_b58, &plain_obs, &init_fee, &dep_fee);

    report.update_score();
    report.note =
        "no on-chain Anchor IDL; executed live fetched bytecode against the built-in TokenScope Pinocchio escrow layout with plain and 2% transfer-fee mints".into();
    Ok(report)
}

fn run_inner(
    program_id: &[u8; 32],
    elf_path: &std::path::Path,
    idl_json: &Value,
    source: Option<(&dyn AccountSource, Cluster)>,
) -> Result<AutoscanReport, String> {
    let mut plan = Plan::build(program_id, elf_path, idl_json)?;
    let debug = std::env::var_os("TOKENSCOPE_SCAN_DEBUG").is_some();
    if debug {
        for a in &plan.accounts {
            eprintln!(
                "[plan] account {} kind={} owner={:?} mint={:?} seeds={:?} program={:?}",
                a.label, a.kind, a.owner_label, a.mint, a.pda_seeds, a.pda_program_label
            );
        }
        for (n, c) in &plan.calls {
            let labels: Vec<&str> = c.accounts.iter().map(|m| m.label.as_str()).collect();
            eprintln!("[plan] call {n} accounts={labels:?}");
        }
        eprintln!("[plan] pda_atas={:?} mints={:?}", plan.pda_atas, plan.mints);
    }
    plan.refresh_labels()?;
    let mut report = AutoscanReport::skipped("");
    report.ran = true;
    let mut notes = plan.notes.clone();

    // Explore with plain mints. Programs that expect a PDA-owned token account to exist already
    // (created by the client, not by the program) say so with AccountNotInitialized; explore again
    // with those accounts pre-created and keep, per instruction, the variant that works.
    let none = BTreeSet::new();
    let mut explored = explore(&plan, &none)?;
    if let Some((src, cluster)) = source
        && has_wrong_program(&explored.reasons)
        && hydrate_from_source(&mut plan, &explored.reasons, src, cluster, &mut notes)
    {
        plan.refresh_labels()?;
        explored = explore(&plan, &none)?;
    }
    if has_mint_order_error(&explored.reasons) && sort_mint_order(&mut plan, &mut notes) {
        plan.refresh_labels()?;
        explored = explore(&plan, &none)?;
    }
    let mut witness = explored.witness;
    let mut reasons = explored.reasons;
    let mut resolved_calls = explored.resolved_calls;
    let precreate: BTreeSet<String> = reasons
        .iter()
        .filter_map(|(ix, r)| {
            let name = not_initialized_account(r)?;
            plan.call_labels.get(ix)?.get(&name).cloned()
        })
        .filter(|a| plan.pda_atas.contains_key(a))
        .collect();
    if debug {
        eprintln!("[plan] first reasons={reasons:?}");
        eprintln!("[plan] precreate={precreate:?}");
    }
    let mut variant: HashMap<String, bool> = witness.keys().map(|k| (k.clone(), false)).collect();
    if !precreate.is_empty() {
        let explored2 = explore(&plan, &precreate)?;
        for (k, v) in explored2.witness {
            if let std::collections::btree_map::Entry::Vacant(e) = witness.entry(k) {
                variant.insert(e.key().clone(), true);
                if let Some(adj) = explored2.resolved_calls.get(e.key()) {
                    resolved_calls.insert(e.key().clone(), adj.clone());
                }
                e.insert(v);
            }
        }
        for (k, v) in explored2.reasons {
            reasons.insert(k, v);
        }
        notes.push(format!(
            "pre-created token account(s) the program expects to exist: {}",
            precreate.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    report.witness_paths = witness.clone();
    report.happy_path = witness.keys().cloned().collect();
    report.not_reached = plan
        .calls
        .iter()
        .map(|(n, _)| n.clone())
        .filter(|n| !witness.contains_key(n))
        .collect();
    report.not_reached_reasons = reasons
        .into_iter()
        .filter(|(n, _)| !witness.contains_key(n))
        .collect();
    if witness.is_empty() {
        report.ran = false;
        notes.push("no instruction succeeded with generated accounts and arguments".into());
        report.note = notes.join("; ");
        return Ok(report);
    }
    if plan.mints.is_empty() {
        notes.push("the instructions use no token mint: no Token-2022 fee checks apply".into());
    }

    let mut calls: HashMap<&str, &SbfCallSpec> =
        plan.calls.iter().map(|(n, c)| (n.as_str(), c)).collect();
    for (k, c) in &resolved_calls {
        calls.insert(k.as_str(), c);
    }
    let mut seen = BTreeSet::new();
    for mint in &plan.mints {
        report.profiles.push(format!(
            "{mint}: {}% transfer fee",
            f64::from(FEE_BP) / 100.0
        ));
        for (ix, path) in &witness {
            let pre = if variant.get(ix).copied().unwrap_or(false) {
                &precreate
            } else {
                &none
            };
            let plain = replay(&plan.config(None, pre), path, &calls)?;
            let fee = replay(&plan.config(Some(mint), pre), path, &calls)?;
            let (Some(p_last), Some(f_last)) = (plain.last(), fee.last()) else {
                continue;
            };
            let mut record = |outcome: &str| {
                report.checks.push(CheckRecord {
                    instruction: ix.clone(),
                    fee_mint: mint.clone(),
                    outcome: outcome.to_string(),
                });
            };
            if f_last.status != "ok" {
                if fee.len() < path.len() {
                    record("prefix-reverted");
                    continue;
                }
                let (outcome, finding) = fee_failure(&plan.program_id, ix, mint, f_last);
                record(outcome);
                if fee[..fee.len() - 1].iter().all(|o| o.status == "ok")
                    && seen.insert(format!("revert/{ix}/{mint}"))
                {
                    report.findings.push(finding);
                }
                continue;
            }
            let before = report.findings.len();
            let mut compared = false;
            for (account, field, which, plain_value) in promises(&plan, p_last) {
                let received = token_delta(f_last, &account).unsigned_abs();
                let Some(fee_value) = field_value(&plan, f_last, &field, &which) else {
                    continue;
                };
                compared = true;
                if received != u128::from(fee_value)
                    && seen.insert(format!("acct/{ix}/{account}/{field}/{mint}"))
                {
                    report.findings.push(AutoscanFinding {
                        rule_id: "T22-FEE-ACCOUNTING".into(),
                        severity: "error".into(),
                        instruction: ix.clone(),
                        title: format!(
                            "`{account}` moves the amount recorded in {field} ({which}) when {mint} has a transfer fee"
                        ),
                        message: format!(
                            "with plain mints `{account}` moved {plain_value}, equal to {field} ({which}); with a {}% fee on {mint} it moved {received} while {field} is {fee_value}",
                            f64::from(FEE_BP) / 100.0
                        ),
                    });
                }
            }
            let outcome = if report.findings.len() > before {
                "mismatch"
            } else if compared {
                "ok"
            } else {
                "not-compared"
            };
            report.checks.push(CheckRecord {
                instruction: ix.clone(),
                fee_mint: mint.clone(),
                outcome: outcome.to_string(),
            });
        }
    }
    report.update_score();
    if !report.not_reached.is_empty() {
        notes.push(format!(
            "{} instruction(s) could not be reached with generated inputs and were not checked",
            report.not_reached.len()
        ));
    }
    report.note = if notes.is_empty() {
        "every reachable instruction was replayed with a fee on each mint".into()
    } else {
        notes.join("; ")
    };
    Ok(report)
}

struct ExploreResult {
    witness: BTreeMap<String, Vec<String>>,
    reasons: BTreeMap<String, String>,
    resolved_calls: HashMap<String, SbfCallSpec>,
}

/// If a call reverted only because an optional account was uninitialized (replace with program
/// ID sentinel `None`) or because a signer with an Anchor `relations` constraint differed from the
/// key stored in the target PDA, construct an adjusted `SbfCallSpec` to retry once.
fn adjust_call_on_error(
    plan: &Plan,
    sess: &GenericSbfSession,
    ix_name: &str,
    call: &SbfCallSpec,
    obs: &SbfCallObservation,
) -> Option<SbfCallSpec> {
    let reason = revert_reason(obs);
    if let Some(acct_name) = not_initialized_account(&reason)
        && let Some(opts) = plan.optional_metas.get(ix_name)
        && let Some(&(meta_idx, _)) = opts.iter().find(|(_, n)| *n == acct_name)
        && let Some(meta) = call.accounts.get(meta_idx)
        && meta.label != "target"
    {
        let mut alt = call.clone();
        alt.accounts[meta_idx] = SbfAccountMetaSpec {
            label: "target".to_string(),
            pubkey: None,
            is_signer: false,
            is_writable: false,
        };
        return Some(alt);
    }
    if reason.contains("ConstraintHasOne")
        && let Some(rels) = plan.relation_signers.get(ix_name)
    {
        let by_addr: HashMap<String, String> = sess
            .resolved_accounts()
            .into_iter()
            .filter(|(k, _)| plan.wallet_names.contains(k))
            .map(|(k, v)| (v, k))
            .collect();
        for (meta_idx, field_name, pda_label) in rels {
            let Some(ins) = sess.inspect_label(pda_label) else {
                continue;
            };
            let Some(layout) = plan
                .layouts
                .iter()
                .find(|l| ins.data.get(..8) == Some(&l.disc))
            else {
                continue;
            };
            let Some(&(_, off)) = layout.pubkey_fields.iter().find(|(n, _)| n == field_name) else {
                continue;
            };
            let Some(bytes) = ins.data.get(off..off + 32) else {
                continue;
            };
            let target_addr = bs58::encode(bytes).into_string();
            let Some(wallet_label) = by_addr.get(&target_addr) else {
                continue;
            };
            if call.accounts.get(*meta_idx).map(|m| &m.label) != Some(wallet_label) {
                let mut alt = call.clone();
                let old_label = alt.accounts[*meta_idx].label.clone();
                alt.accounts[*meta_idx].label = wallet_label.clone();
                if alt.caller_label.as_deref() == Some(old_label.as_str()) {
                    alt.caller_label = Some(wallet_label.clone());
                }
                return Some(alt);
            }
        }
    }
    None
}

/// For each instruction, a shortest found call sequence after which it succeeds.
fn explore(plan: &Plan, precreate: &BTreeSet<String>) -> Result<ExploreResult, String> {
    let config = plan.config(None, precreate);
    let mut sess = GenericSbfSession::deploy(config).map_err(|e| e.to_string())?;
    let root = sess.snapshot();
    let mut reasons: BTreeMap<String, String> = BTreeMap::new();
    let mut resolved_calls: HashMap<String, SbfCallSpec> = HashMap::new();
    let by_name: HashMap<&str, &SbfCallSpec> =
        plan.calls.iter().map(|(n, c)| (n.as_str(), c)).collect();
    let mut witness: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut bases: Vec<Vec<String>> = vec![Vec::new()];
    for _depth in 0..4 {
        let mut next = Vec::new();
        for base in bases.iter().take(8) {
            sess.restore(root).map_err(|e| e.to_string())?;
            let replayed = base.iter().all(|n| {
                resolved_calls
                    .get(n.as_str())
                    .or_else(|| by_name.get(n.as_str()).copied())
                    .and_then(|c| sess.call(c).ok())
                    .is_some_and(|o| o.status == "ok")
            });
            if !replayed {
                continue;
            }
            let here = sess.snapshot();
            for (name, call) in &plan.calls {
                if witness.contains_key(name) {
                    continue;
                }
                sess.restore(here).map_err(|e| e.to_string())?;
                let mut active_call = resolved_calls.get(name).unwrap_or(call).clone();
                let mut attempts = 0usize;
                loop {
                    match sess.call(&active_call) {
                        Ok(o) if o.status == "ok" => {
                            if active_call != *call {
                                resolved_calls.insert(name.clone(), active_call.clone());
                            }
                            let mut path = base.clone();
                            path.push(name.clone());
                            witness.insert(name.clone(), path.clone());
                            next.push(path);
                            break;
                        }
                        Ok(o) => {
                            if attempts < 2
                                && let Some(alt) =
                                    adjust_call_on_error(plan, &sess, name, &active_call, &o)
                            {
                                attempts += 1;
                                active_call = alt;
                                sess.restore(here).map_err(|e| e.to_string())?;
                                continue;
                            }
                            if std::env::var_os("TOKENSCOPE_SCAN_DEBUG").is_some() {
                                eprintln!(
                                    "[explore] after {base:?}: {name} -> {}",
                                    revert_reason(&o)
                                );
                            }
                            // Keep the reason seen after the longest prefix: it is the most informative.
                            if base.len() + 1 >= reasons.get(name).map_or(0, |_| base.len() + 1) {
                                reasons.insert(name.clone(), revert_reason(&o));
                            }
                            break;
                        }
                        Err(e) => {
                            reasons.insert(name.clone(), e.to_string());
                            break;
                        }
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        bases = next;
    }
    Ok(ExploreResult {
        witness,
        reasons,
        resolved_calls,
    })
}

fn replay(
    config: &GenericSbfConfig,
    path: &[String],
    calls: &HashMap<&str, &SbfCallSpec>,
) -> Result<Vec<SbfCallObservation>, String> {
    let mut sess = GenericSbfSession::deploy(config.clone()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for name in path {
        let call = calls
            .get(name.as_str())
            .ok_or_else(|| format!("unknown instruction {name}"))?;
        let obs = sess.call(call).map_err(|e| e.to_string())?;
        let ok = obs.status == "ok";
        out.push(obs);
        if !ok {
            break;
        }
    }
    Ok(out)
}

/// Whether the innermost failing program is the scanned program itself with an Anchor user error
/// (code 6000 and above): the program inspected the input and refused it on purpose.
fn rejected_by_program(obs: &SbfCallObservation, program_id: &str) -> bool {
    let innermost = obs
        .logs
        .iter()
        .find(|l| l.contains(" failed: "))
        .and_then(|l| l.split_whitespace().nth(1));
    let code = obs
        .revert_reason
        .split("Custom(")
        .nth(1)
        .and_then(|r| r.split(')').next())
        .and_then(|c| c.parse::<u32>().ok());
    innermost == Some(program_id) && code.is_some_and(|c| c >= 6000)
}

/// Outcome and finding for a target instruction that failed only with a transfer fee.
fn fee_failure(
    program_id: &str,
    ix: &str,
    mint: &str,
    obs: &SbfCallObservation,
) -> (&'static str, AutoscanFinding) {
    let pct = f64::from(FEE_BP) / 100.0;
    let reason = revert_reason(obs);
    // The program checked the mint and refused it with its own error: a deliberate policy,
    // not a failure.
    let (outcome, rule_id, severity, title, message) = if rejected_by_program(obs, program_id) {
        (
            "rejected",
            "T22-FEE-REJECTED",
            "note",
            format!("`{ix}` refuses mints with a transfer fee"),
            format!(
                "`{ix}` rejects {mint} with a {pct}% transfer fee using its own error (handled explicitly): {reason}"
            ),
        )
    } else {
        (
            "reverted",
            "T22-FEE-REVERT",
            "warning",
            format!("`{ix}` works with a transfer fee on {mint}"),
            format!(
                "`{ix}` succeeds with plain mints but reverts when {mint} charges a {pct}% transfer fee: {reason}"
            ),
        )
    };
    let finding = AutoscanFinding {
        rule_id: rule_id.into(),
        severity: severity.into(),
        instruction: ix.into(),
        title,
        message,
    };
    (outcome, finding)
}

/// The account named in "AnchorError caused by account: X. Error Code: AccountNotInitialized".
fn not_initialized_account(reason: &str) -> Option<String> {
    if !reason.contains("AccountNotInitialized") {
        return None;
    }
    let rest = reason.split("caused by account: ").nth(1)?;
    Some(rest.split('.').next()?.trim().to_string())
}

fn revert_reason(obs: &SbfCallObservation) -> String {
    let log = obs
        .logs
        .iter()
        .find(|l| {
            l.contains("Program log: Error:")
                || l.contains("AnchorError")
                || l.contains("Program log: Error")
        })
        .map(|l| l.trim_start_matches("Program log: ").to_string());
    let code = obs.revert_reason.clone();
    let decoded = match code.as_str() {
        c if c.contains("Custom(35)") => " (Token-2022: AccountHasWithheldTransferFees)",
        c if c.contains("Custom(1)") => " (Token: InsufficientFunds)",
        c if c.contains("Custom(32)") => " (Token-2022: FeeMismatch)",
        _ => "",
    };
    match log {
        Some(l) => format!("{code}{decoded}: {l}"),
        None => format!("{code}{decoded}"),
    }
}

fn token_delta(obs: &SbfCallObservation, account: &str) -> i128 {
    obs.value_flows
        .iter()
        .find(|f| f.account == account && f.kind == "balance" && f.asset != "SOL")
        .map_or(0, |f| f.delta)
}

/// `(token account, field, before|after|delta, value)` where a token transfer of the step equals a
/// `u64` recorded in the program's state.
fn promises(plan: &Plan, obs: &SbfCallObservation) -> Vec<(String, String, String, u128)> {
    let mut out = Vec::new();
    let fields = decoded_fields(plan, obs);
    for flow in obs
        .value_flows
        .iter()
        .filter(|f| f.kind == "balance" && f.asset != "SOL" && f.delta != 0)
    {
        let moved = flow.delta.unsigned_abs();
        for (field, (before, after)) in &fields {
            let delta = i128::from(after.unwrap_or(0)) - i128::from(before.unwrap_or(0));
            for (which, v) in [
                ("before", before.map(u128::from)),
                ("after", after.map(u128::from)),
                ("delta", (delta != 0).then(|| delta.unsigned_abs())),
            ] {
                if v == Some(moved) && moved > 1 {
                    out.push((
                        flow.account.clone(),
                        field.clone(),
                        which.to_string(),
                        moved,
                    ));
                }
            }
        }
    }
    out
}

fn field_value(plan: &Plan, obs: &SbfCallObservation, field: &str, which: &str) -> Option<u64> {
    let fields = decoded_fields(plan, obs);
    let (before, after) = fields.get(field)?;
    match which {
        "before" => *before,
        "after" => *after,
        _ => {
            let d = i128::from(after.unwrap_or(0)) - i128::from(before.unwrap_or(0));
            u64::try_from(d.unsigned_abs()).ok()
        }
    }
}

/// `label.Type.field -> (before, after)` for every fixed-offset `u64` of program-owned accounts.
fn decoded_fields(
    plan: &Plan,
    obs: &SbfCallObservation,
) -> BTreeMap<String, (Option<u64>, Option<u64>)> {
    let mut out: BTreeMap<String, (Option<u64>, Option<u64>)> = BTreeMap::new();
    for (side, snap) in [(0, &obs.raw_before), (1, &obs.raw_after)] {
        for acct in &snap.accounts {
            if acct.owner != plan.program_id {
                continue;
            }
            let Some(data) = hex_decode(&acct.data_hex) else {
                continue;
            };
            let Some(layout) = plan.layouts.iter().find(|l| data.get(..8) == Some(&l.disc)) else {
                continue;
            };
            let label = plan
                .labels
                .get(&acct.address)
                .cloned()
                .unwrap_or_else(|| acct.address.clone());
            for (name, off) in &layout.u64_fields {
                let Some(bytes) = data.get(*off..*off + 8) else {
                    continue;
                };
                let mut b = [0u8; 8];
                b.copy_from_slice(bytes);
                let key = format!("{label}.{}.{name}", layout.name);
                let entry = out.entry(key).or_insert((None, None));
                if side == 0 {
                    entry.0 = Some(u64::from_le_bytes(b));
                } else {
                    entry.1 = Some(u64::from_le_bytes(b));
                }
            }
        }
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------
// Planning

struct Layout {
    name: String,
    disc: [u8; 8],
    data_size: Option<usize>,
    last_scalar_range: Option<(usize, usize)>,
    u64_fields: Vec<(String, usize)>,
    pubkey_fields: Vec<(String, usize)>,
}

#[derive(Clone, PartialEq)]
enum Role {
    Fixed(String),
    Wallet,
    Mint,
    UserAta {
        owner: String,
        token_program: Option<String>,
        mint: String,
    },
    /// A token account without seeds (any address, `token::authority = owner`).
    OwnedToken {
        owner: String,
        mint: String,
    },
    Pda {
        seeds: Vec<SeedSpec>,
        program: String,
    },
    Plain,
}

struct Plan {
    program_id: String,
    elf_path: std::path::PathBuf,
    mints: Vec<String>,
    mint_seeds: BTreeMap<String, String>,
    wallet_names: BTreeSet<String>,
    accounts: Vec<AccountSetupSpec>,
    calls: Vec<(String, SbfCallSpec)>,
    layouts: Vec<Layout>,
    labels: HashMap<String, String>,
    notes: Vec<String>,
    /// ATAs owned by a PDA: `label -> (owner, mint)`. Created by the program unless pre-created.
    pda_atas: HashMap<String, (String, String)>,
    /// Per instruction: IDL account name -> label.
    call_labels: HashMap<String, HashMap<String, String>>,
    /// Per instruction: `(meta_index, idl_account_name)` for optional non-signer accounts.
    optional_metas: HashMap<String, Vec<(usize, String)>>,
    /// Per instruction: `(meta_index, idl_account_name, target_account_label)` for `relations` signers.
    relation_signers: HashMap<String, Vec<(usize, String, String)>>,
}

impl Plan {
    fn refresh_labels(&mut self) -> Result<(), String> {
        self.labels = GenericSbfSession::deploy(self.config(None, &BTreeSet::new()))
            .map_err(|e| format!("cannot provision the generated accounts: {e}"))?
            .resolved_accounts()
            .into_iter()
            .map(|(label, addr)| (addr, label))
            .collect();
        Ok(())
    }

    fn config(&self, fee_mint: Option<&str>, precreate: &BTreeSet<String>) -> GenericSbfConfig {
        GenericSbfConfig {
            target_id: "scan-target".into(),
            program_id: Some(self.program_id.clone()),
            elf_path: self.elf_path.clone(),
            extra_programs: Vec::new(),
            mints: self
                .mints
                .iter()
                .map(|m| MintSetupSpec {
                    label: m.clone(),
                    seed_label: self.mint_seeds.get(m).cloned(),
                    decimals: 6,
                    transfer_fee_bp: (Some(m.as_str()) == fee_mint).then_some(FEE_BP),
                    maximum_fee: (Some(m.as_str()) == fee_mint).then_some(u64::MAX),
                    pausable: false,
                    default_frozen: None,
                    freeze_authority: None,
                    permanent_delegate: None,
                    hook_program_label: None,
                })
                .collect(),
            accounts: self
                .accounts
                .iter()
                .map(|a| match self.pda_atas.get(&a.label) {
                    Some((owner, mint)) if precreate.contains(&a.label) => {
                        let mut t = spec(&a.label, &a.role, "token");
                        t.mint = Some(mint.clone());
                        t.owner_label = Some(owner.clone());
                        t.associated = true;
                        t.initial_amount = Some(0);
                        t
                    }
                    _ => a.clone(),
                })
                .collect(),
            setup_calls: Vec::new(),
        }
    }

    fn build(
        program_id: &[u8; 32],
        elf_path: &std::path::Path,
        idl_json: &Value,
    ) -> Result<Plan, String> {
        let program_b58 = bs58::encode(program_id).into_string();
        let ata_bytes = bs58::decode(classify::ATA_PROGRAM)
            .into_vec()
            .map_err(|e| e.to_string())?;
        let types = idl_json["types"].as_array().cloned().unwrap_or_default();
        let mut notes = Vec::new();

        let instructions: Vec<&Value> = idl_json["instructions"]
            .as_array()
            .map(|a| a.iter().take(MAX_INSTRUCTIONS).collect())
            .unwrap_or_default();

        // Argument values, per (name, type), shared by instructions and seeds.
        let mut args = ArgValues::default();
        for ix in &instructions {
            for a in ix["args"].as_array().into_iter().flatten() {
                let name = a["name"].as_str().unwrap_or("");
                args.assign(name, &a["type"], &types)?;
            }
        }

        // Pass 1: the role of every (instruction, account name), with seeds naming accounts of
        // the same instruction.
        let mut raw: Vec<Vec<(String, Role)>> = Vec::new();
        let mut legacy_token = false;
        for ix in &instructions {
            let accs = idl::flat_accounts(&ix["accounts"]);
            let signers: Vec<String> = accs
                .iter()
                .filter(|a| a["signer"].as_bool() == Some(true) && a.get("pda").is_none())
                .filter_map(|a| a["name"].as_str().map(str::to_string))
                .collect();
            let all_names: Vec<String> = accs
                .iter()
                .filter_map(|a| a["name"].as_str().map(str::to_string))
                .collect();
            let mints_here: Vec<String> = accs
                .iter()
                .filter(|a| a["signer"].as_bool() != Some(true) && a.get("pda").is_none())
                .filter_map(|a| a["name"].as_str())
                .filter(|n| {
                    let l = n.to_ascii_lowercase();
                    l.contains("mint") && !l.contains("authority")
                })
                .map(str::to_string)
                .collect();
            let signer_mints: Vec<String> = accs
                .iter()
                .filter(|a| a["signer"].as_bool() == Some(true) && a.get("pda").is_none())
                .filter_map(|a| a["name"].as_str())
                .filter(|n| {
                    let l = n.to_ascii_lowercase();
                    l.contains("mint") && !l.contains("authority")
                })
                .map(str::to_string)
                .collect();
            let has_ata_prog = accs.iter().any(|a| {
                a["address"].as_str() == Some(classify::ATA_PROGRAM)
                    || a["name"]
                        .as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case("associated_token_program"))
            });
            let ix_tp: Option<String> = accs.iter().find_map(|a| {
                if let Some(addr) = a["address"].as_str() {
                    if addr == classify::TOKEN_PROGRAM {
                        return Some("token_legacy".into());
                    }
                    if addr == classify::TOKEN_2022_PROGRAM {
                        return Some("token2022".into());
                    }
                }
                let n = a["name"].as_str()?.to_ascii_lowercase();
                if n.contains("token_2022") {
                    Some("token2022".into())
                } else if n == "token_program" {
                    Some("token_legacy".into())
                } else {
                    None
                }
            });
            let mut row = Vec::new();
            for acc in accs {
                let name = acc["name"].as_str().unwrap_or("").to_string();
                if name.is_empty() {
                    continue;
                }
                let mut role = role_of(acc, &name, &program_b58, &ata_bytes, &args);
                if matches!(role, Role::Plain) {
                    if has_ata_prog
                        && let Some(fresh_mint) = signer_mints.first()
                        && let Some(r) = fresh_mint_ata_guess(
                            &name,
                            &all_names,
                            &signers,
                            fresh_mint,
                            ix_tp.clone(),
                        )
                    {
                        role = r;
                    } else {
                        role = token_account_guess(&name, &signers, &all_names, &mints_here)
                            .unwrap_or(Role::Plain);
                    }
                }
                if let Role::Fixed(a) = &role
                    && a == classify::TOKEN_PROGRAM
                {
                    legacy_token = true;
                }
                row.push((name, role));
            }
            raw.push(row);
        }
        if legacy_token {
            notes.push("the IDL pins the legacy SPL Token program for some accounts: those instructions cannot take Token-2022 mints".into());
        }

        // Pass 2: labels. A name keeps its own label while its definitions agree; a definition
        // that disagrees (a wallet in one instruction, a PDA in another) gets `name@instruction`.
        // Seeds and owners are rewritten to the labels of their own instruction.
        let mut defs: BTreeMap<String, Role> = BTreeMap::new();
        let mut local: Vec<HashMap<String, String>> = vec![HashMap::new(); raw.len()];
        let ix_names: Vec<String> = instructions
            .iter()
            .map(|ix| ix["name"].as_str().unwrap_or("?").to_string())
            .collect();
        let place = |defs: &mut BTreeMap<String, Role>,
                     local: &mut HashMap<String, String>,
                     ix: &str,
                     name: &str,
                     role: Role| {
            let label = match defs.get(name) {
                None => {
                    defs.insert(name.to_string(), role);
                    name.to_string()
                }
                Some(existing) if *existing == role => name.to_string(),
                Some(_) => {
                    let alt = format!("{name}@{ix}");
                    defs.entry(alt.clone()).or_insert(role);
                    alt
                }
            };
            local.insert(name.to_string(), label);
        };
        // Leaves first: fixed programs, wallets, mints.
        for (i, row) in raw.iter().enumerate() {
            for (name, role) in row {
                if matches!(role, Role::Fixed(_) | Role::Wallet | Role::Mint) {
                    place(&mut defs, &mut local[i], &ix_names[i], name, role.clone());
                }
            }
        }
        let has_rich_role: BTreeSet<String> = raw
            .iter()
            .flat_map(|row| row.iter())
            .filter(|(_, r)| !matches!(r, Role::Plain))
            .map(|(n, _)| n.clone())
            .collect();
        // Then accounts that depend on others, until nothing changes.
        let local_label = |local: &HashMap<String, String>, n: &str| {
            local.get(n).cloned().unwrap_or_else(|| n.to_string())
        };
        loop {
            let mut progress = false;
            // A plain mention (`maker` as an unsigned SystemAccount) refers to the account the
            // name is defined as elsewhere. An `OwnedToken` with an explicit owner/mint only shares
            // a definition elsewhere when that definition has the same resolved owner and mint;
            // otherwise it keeps its own owner/mint as a distinct labeled account.
            for (i, row) in raw.iter().enumerate() {
                for (name, role) in row {
                    if local[i].contains_key(name) {
                        continue;
                    }
                    let matches_existing = match role {
                        Role::Plain => defs.get(name).is_some_and(|d| !matches!(d, Role::Plain)),
                        Role::OwnedToken { owner, mint } => {
                            let resolved_owner = local_label(&local[i], owner);
                            let resolved_mint = local_label(&local[i], mint);
                            local[i].contains_key(owner)
                                && local[i].contains_key(mint)
                                && matches!(
                                    defs.get(name),
                                    Some(
                                        Role::UserAta {
                                            owner: d_owner,
                                            mint: d_mint,
                                            ..
                                        } | Role::OwnedToken {
                                            owner: d_owner,
                                            mint: d_mint
                                        }
                                    ) if *d_owner == resolved_owner && *d_mint == resolved_mint
                                )
                        }
                        _ => false,
                    };
                    if matches_existing {
                        local[i].insert(name.clone(), name.clone());
                        progress = true;
                    }
                }
            }
            // Seeded definitions first; name-based guesses only once nothing seeded is left.
            let seeded_pending = raw.iter().enumerate().any(|(i, row)| {
                row.iter().any(|(n, r)| {
                    !local[i].contains_key(n)
                        && matches!(r, Role::UserAta { .. } | Role::Pda { .. })
                })
            });
            let mut seeded_progress = false;
            for (i, row) in raw.iter().enumerate() {
                for (name, role) in row {
                    if local[i].contains_key(name) {
                        continue;
                    }
                    if matches!(role, Role::OwnedToken { .. })
                        && (seeded_pending && seeded_progress_possible(&raw, &local, i))
                    {
                        continue;
                    }
                    let remapped = match role {
                        Role::UserAta {
                            owner,
                            token_program,
                            mint,
                        } => {
                            if !local[i].contains_key(owner) || !local[i].contains_key(mint) {
                                continue;
                            }
                            let tp_resolved = match token_program.as_deref() {
                                None => None,
                                Some("token_legacy") => Some("token_legacy".to_string()),
                                Some("token2022") => Some("token2022".to_string()),
                                Some(tp_name) => {
                                    if !local[i].contains_key(tp_name)
                                        && row.iter().any(|(n, _)| n == tp_name)
                                    {
                                        continue;
                                    }
                                    let lbl = local_label(&local[i], tp_name);
                                    match defs.get(&lbl) {
                                        Some(Role::Fixed(addr))
                                            if addr == classify::TOKEN_PROGRAM =>
                                        {
                                            Some("token_legacy".to_string())
                                        }
                                        _ => Some("token2022".to_string()),
                                    }
                                }
                            };
                            Role::UserAta {
                                owner: local_label(&local[i], owner),
                                token_program: tp_resolved,
                                mint: local_label(&local[i], mint),
                            }
                        }
                        Role::OwnedToken { owner, mint } => {
                            if !local[i].contains_key(owner) || !local[i].contains_key(mint) {
                                continue;
                            }
                            let owner = local_label(&local[i], owner);
                            let mint = local_label(&local[i], mint);
                            Role::OwnedToken { owner, mint }
                        }
                        Role::Pda { seeds, program } => {
                            let deps_ready = seeds.iter().all(|s| match s {
                                SeedSpec::Account { label } => {
                                    local[i].contains_key(label)
                                        || !row.iter().any(|(n, _)| n == label)
                                }
                                _ => true,
                            });
                            if !deps_ready {
                                continue;
                            }
                            Role::Pda {
                                seeds: seeds
                                    .iter()
                                    .map(|s| match s {
                                        SeedSpec::Account { label } => SeedSpec::Account {
                                            label: local_label(&local[i], label),
                                        },
                                        other => other.clone(),
                                    })
                                    .collect(),
                                program: program.clone(),
                            }
                        }
                        _ => continue,
                    };
                    if !matches!(remapped, Role::OwnedToken { .. }) {
                        seeded_progress = true;
                    }
                    place(&mut defs, &mut local[i], &ix_names[i], name, remapped);
                    progress = true;
                }
            }
            let _ = seeded_progress;
            if !progress {
                // Promote unresolved external `Role::Plain` accounts (names that have NO
                // PDA/ATA/mint/wallet definition anywhere) first, so PDAs seeded by external
                // configs (`whirlpools_config`) unblock before falling back to any other plain names.
                let mut promoted = false;
                for only_pure_plain in [true, false] {
                    for (i, row) in raw.iter().enumerate() {
                        for (name, role) in row {
                            if !local[i].contains_key(name)
                                && matches!(role, Role::Plain)
                                && (!only_pure_plain || !has_rich_role.contains(name))
                            {
                                defs.entry(name.clone()).or_insert(Role::Plain);
                                local[i].insert(name.clone(), name.clone());
                                promoted = true;
                            }
                        }
                    }
                    if promoted {
                        break;
                    }
                }
                if !promoted {
                    break;
                }
            }
        }
        // Plain mentions share the label defined elsewhere, or become plain system accounts.
        for (i, row) in raw.iter().enumerate() {
            for (name, role) in row {
                if local[i].contains_key(name) {
                    continue;
                }
                if matches!(role, Role::Plain) {
                    defs.entry(name.clone()).or_insert(Role::Plain);
                    local[i].insert(name.clone(), name.clone());
                }
            }
        }

        let wallet_names: BTreeSet<String> = defs
            .iter()
            .filter(|(_, r)| matches!(r, Role::Wallet))
            .map(|(n, _)| n.clone())
            .collect();
        let mut mint_names: Vec<String> = defs
            .iter()
            .filter(|(_, r)| matches!(r, Role::Mint))
            .map(|(n, _)| n.clone())
            .collect();
        mint_names.sort();
        // ATAs owned by something other than a wallet (a PDA authority) or for a mint created
        // by the instruction itself are created by the program, unless exploration shows the
        // program expects them to exist.
        let mut pda_atas = HashMap::new();
        for (label, role) in defs.iter_mut() {
            if let Role::UserAta {
                owner,
                token_program,
                mint,
            } = role.clone()
                && (!wallet_names.contains(&owner) || !mint_names.contains(&mint))
            {
                let tp_label = token_program.unwrap_or_else(|| "token2022".to_string());
                pda_atas.insert(label.clone(), (owner.clone(), mint.clone()));
                *role = Role::Pda {
                    seeds: vec![
                        SeedSpec::Account { label: owner },
                        SeedSpec::Account { label: tp_label },
                        SeedSpec::Account { label: mint },
                    ],
                    program: "associated_token".into(),
                };
            }
        }

        // Account specs in dependency order.
        let mut accounts: Vec<AccountSetupSpec> = Vec::new();
        let mut defined: BTreeSet<String> = mint_names.iter().cloned().collect();
        defined.extend(
            [
                "token2022",
                "token_legacy",
                "system",
                "associated_token",
                "target",
                "payer",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        for w in &wallet_names {
            accounts.push(spec(w, "user", "system"));
            defined.insert(w.clone());
        }
        let mut ata_pairs: BTreeSet<(String, String)> = defs
            .values()
            .filter_map(|r| match r {
                Role::UserAta { owner, mint, .. } => Some((owner.clone(), mint.clone())),
                _ => None,
            })
            .collect();
        // Seeded ATAs first so a guessed token account never takes their address.
        let mut pending: Vec<(&String, &Role)> = defs
            .iter()
            .filter(|(_, r)| !matches!(r, Role::Wallet | Role::Mint | Role::Fixed(_)))
            .collect();
        pending.sort_by_key(|(_, r)| matches!(r, Role::OwnedToken { .. }));
        loop {
            let before = pending.len();
            pending.retain(|(name, role)| {
                let ready = match role {
                    Role::UserAta { owner, mint, .. } | Role::OwnedToken { owner, mint } => {
                        defined.contains(owner) && defined.contains(mint)
                    }
                    Role::Pda { seeds, program } => {
                        defined.contains(program)
                            && seeds.iter().all(|s| match s {
                                SeedSpec::Account { label } => defined.contains(label),
                                _ => true,
                            })
                    }
                    _ => true,
                };
                if !ready {
                    return true;
                }
                let mut s = match role {
                    Role::UserAta { owner, mint, .. } => {
                        let mut s = spec(name, "user", "token");
                        s.mint = Some(mint.clone());
                        s.owner_label = Some(owner.clone());
                        s.associated = true;
                        s.initial_amount = Some(USER_BALANCE);
                        s
                    }
                    Role::OwnedToken { owner, mint } if mint_names.contains(mint) => {
                        let mut s = spec(name, "user", "token");
                        s.mint = Some(mint.clone());
                        s.owner_label = Some(owner.clone());
                        s.initial_amount = Some(USER_BALANCE);
                        // At the owner's ATA (accepted wherever a token account of that owner
                        // and mint is), unless that address is already taken.
                        s.associated = ata_pairs.insert((owner.clone(), mint.clone()));
                        s
                    }
                    Role::Pda { seeds, program } => {
                        let mut s = spec(name, "protocol", "pda");
                        s.pda_seeds = seeds.clone();
                        s.pda_program_label = Some(program.clone());
                        s
                    }
                    _ => spec(name, "protocol", "system"),
                };
                if let Role::UserAta { owner, mint, .. } = role {
                    ata_pairs.insert((owner.clone(), mint.clone()));
                }
                if name.contains("vault") {
                    s.role = "vault".into();
                }
                accounts.push(s);
                defined.insert((*name).clone());
                false
            });
            if pending.is_empty() || pending.len() == before {
                break;
            }
        }
        let unresolved: Vec<String> = pending.iter().map(|(n, _)| (*n).clone()).collect();

        // Instructions.
        let mut calls = Vec::new();
        let mut skipped = Vec::new();
        let mut call_labels = HashMap::new();
        let mut optional_metas: HashMap<String, Vec<(usize, String)>> = HashMap::new();
        let mut relation_signers: HashMap<String, Vec<(usize, String, String)>> = HashMap::new();
        for (i, ix) in instructions.iter().enumerate() {
            let ix_name = ix_names[i].clone();
            let Some(disc) = ix["discriminator"].as_array() else {
                skipped.push(ix_name);
                continue;
            };
            if disc.len() > MAX_IDL_CALL_BYTES {
                return Err("IDL instruction discriminator exceeds the byte limit".into());
            }
            let mut data: Vec<u8> = disc
                .iter()
                .filter_map(|b| b.as_u64().and_then(|v| u8::try_from(v).ok()))
                .collect();
            for a in ix["args"].as_array().into_iter().flatten() {
                let bytes = args.bytes(a["name"].as_str().unwrap_or(""), &a["type"]);
                if bytes.len() > MAX_IDL_CALL_BYTES - data.len() {
                    return Err(format!(
                        "IDL instruction `{ix_name}` exceeds the byte limit"
                    ));
                }
                data.extend_from_slice(bytes);
            }
            let mut metas = Vec::new();
            let mut ok = true;
            let mut caller = None;
            let mut names = HashMap::new();
            let mut opt_indices = Vec::new();
            let mut rel_indices = Vec::new();
            for acc in idl::flat_accounts(&ix["accounts"]) {
                let name = acc["name"].as_str().unwrap_or("");
                let signer = acc["signer"].as_bool().unwrap_or(false);
                let writable = acc["writable"].as_bool().unwrap_or(false);
                let optional = acc["optional"].as_bool() == Some(true);
                let label = local[i]
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| name.to_string());
                let (label, pubkey) = match defs.get(&label) {
                    _ if optional && !defined.contains(&label) => ("target".to_string(), None),
                    Some(Role::Fixed(addr)) => fixed_meta(addr, &program_b58),
                    Some(_) if defined.contains(&label) => (label, None),
                    _ => {
                        ok = false;
                        break;
                    }
                };
                if optional && !signer {
                    opt_indices.push((metas.len(), name.to_string()));
                }
                if signer && let Some(rels) = acc["relations"].as_array() {
                    for rel in rels {
                        if let Some(rel_name) = rel.as_str() {
                            let rel_label = local[i]
                                .get(rel_name)
                                .cloned()
                                .unwrap_or_else(|| rel_name.to_string());
                            rel_indices.push((metas.len(), name.to_string(), rel_label));
                        }
                    }
                }
                if signer && caller.is_none() {
                    caller = Some(label.clone());
                }
                names.insert(name.to_string(), label.clone());
                metas.push(SbfAccountMetaSpec {
                    label,
                    pubkey,
                    is_signer: signer,
                    is_writable: writable,
                });
            }
            if !ok {
                skipped.push(ix_name);
                continue;
            }
            if !opt_indices.is_empty() {
                optional_metas.insert(ix_name.clone(), opt_indices);
            }
            if !rel_indices.is_empty() {
                relation_signers.insert(ix_name.clone(), rel_indices);
            }
            call_labels.insert(ix_name.clone(), names);
            calls.push((
                ix_name.clone(),
                SbfCallSpec {
                    program_label: None,
                    data_hex: hex(&data),
                    accounts: metas,
                    caller_role: Some("user".into()),
                    caller_label: caller,
                    fn_name: Some(ix_name),
                },
            ));
        }
        if !skipped.is_empty() {
            notes.push(format!(
                "{} instruction(s) skipped ({}): accounts the IDL does not let the scanner derive ({})",
                skipped.len(),
                skipped.join(", "),
                unresolved.join(", ")
            ));
        }

        let layouts = layouts(idl_json, &types);
        Ok(Plan {
            program_id: program_b58,
            elf_path: elf_path.to_path_buf(),
            mints: mint_names,
            mint_seeds: BTreeMap::new(),
            wallet_names,
            accounts,
            calls,
            layouts,
            labels: HashMap::new(),
            notes,
            pda_atas,
            call_labels,
            optional_metas,
            relation_signers,
        })
    }
}

/// Whether some seeded account definition is still waiting only on accounts that are already
/// labeled somewhere (so it can still be placed before name-based guesses claim its name).
fn seeded_progress_possible(
    raw: &[Vec<(String, Role)>],
    local: &[HashMap<String, String>],
    _row: usize,
) -> bool {
    raw.iter().enumerate().any(|(i, row)| {
        row.iter().any(|(n, r)| {
            !local[i].contains_key(n)
                && match r {
                    Role::UserAta { owner, mint, .. } => {
                        local[i].contains_key(owner) && local[i].contains_key(mint)
                    }
                    Role::Pda { seeds, .. } => seeds.iter().all(|s| match s {
                        SeedSpec::Account { label } => {
                            local[i].contains_key(label) || !row.iter().any(|(x, _)| x == label)
                        }
                        _ => true,
                    }),
                    _ => false,
                }
        })
    })
}

/// When an instruction creates a fresh mint in place (`signer: true` on `*mint*`) via the SPL
/// Associated Token Account program, an un-annotated `*token_account` / `*ata` parameter holds that
/// newly created mint's ATA for the non-mint owner/authority account and must NOT be pre-created.
fn fresh_mint_ata_guess(
    name: &str,
    all_names: &[String],
    signers: &[String],
    fresh_mint: &str,
    token_program: Option<String>,
) -> Option<Role> {
    let n = name.to_ascii_lowercase();
    let is_token_name = n.contains("token") || n.split('_').any(|w| w == "ata");
    if !is_token_name || n.contains("program") || n.contains("mint") || n.contains("metadata") {
        return None;
    }
    let owner = all_names
        .iter()
        .find(|a| a.eq_ignore_ascii_case("owner"))
        .or_else(|| {
            all_names
                .iter()
                .find(|a| a.eq_ignore_ascii_case("authority"))
        })
        .or_else(|| signers.iter().find(|s| s.as_str() != fresh_mint))?
        .clone();
    Some(Role::UserAta {
        owner,
        token_program,
        mint: fresh_mint.to_string(),
    })
}

/// A seedless account whose name says it holds tokens (`sender_token`, `user_token_account`):
/// owned by the signer whose name prefixes it (else the first signer), for the mint of the same
/// instruction whose name matches best.
fn token_account_guess(
    name: &str,
    signers: &[String],
    all_names: &[String],
    mints: &[String],
) -> Option<Role> {
    let n = name.to_ascii_lowercase();
    let is_token_name = n.contains("token") || n.split('_').any(|w| w == "ata");
    if !is_token_name
        || n.contains("program")
        || n.contains("mint")
        || n.contains("metadata")
        || n.contains("badge")
        || mints.is_empty()
        || signers.is_empty()
    {
        return None;
    }
    // `recipient_token` belongs to `recipient` whether or not `recipient` signs.
    let owner = all_names
        .iter()
        .filter(|a| a.as_str() != name && n.starts_with(&format!("{}_", a.to_ascii_lowercase())))
        .max_by_key(|a| a.len())
        .or_else(|| signers.first())?
        .clone();
    let suffix = n.rsplit('_').next().unwrap_or("");
    let mint = mints
        .iter()
        .find(|m| m.to_ascii_lowercase().ends_with(&format!("_{suffix}")))
        .or_else(|| mints.first())?
        .clone();
    Some(Role::OwnedToken { owner, mint })
}

fn spec(label: &str, role: &str, kind: &str) -> AccountSetupSpec {
    AccountSetupSpec {
        label: label.to_string(),
        pubkey: None,
        role: role.to_string(),
        kind: kind.to_string(),
        mint: None,
        owner_label: None,
        associated: false,
        initial_amount: None,
        lamports: None,
        space: None,
        data_hex: None,
        pda_seeds: Vec::new(),
        pda_program_label: None,
        u64_fields: Vec::new(),
        authority_offsets: Vec::new(),
    }
}

/// Labels for accounts addressed by a fixed program or sysvar address.
fn fixed_meta(addr: &str, program: &str) -> (String, Option<String>) {
    match addr {
        a if a == program => ("target".into(), None),
        classify::TOKEN_2022_PROGRAM => ("token2022".into(), None),
        classify::TOKEN_PROGRAM => ("token_legacy".into(), None),
        classify::SYSTEM_PROGRAM => ("system".into(), None),
        classify::ATA_PROGRAM => ("associated_token".into(), None),
        other => (String::new(), Some(other.to_string())),
    }
}

fn role_of(acc: &Value, name: &str, program: &str, ata: &[u8], args: &ArgValues) -> Role {
    if let Some(addr) = acc["address"].as_str() {
        return Role::Fixed(addr.to_string());
    }
    if let Some(pda) = acc.get("pda") {
        let seeds: Vec<&Value> = pda["seeds"]
            .as_array()
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        let program_bytes = pda["program"]["value"].as_array().map(|v| {
            v.iter()
                .filter_map(|b| b.as_u64().map(|x| x as u8))
                .collect::<Vec<u8>>()
        });
        if program_bytes.as_deref() == Some(ata) && seeds.len() == 3 {
            let path = |s: &Value| s["path"].as_str().unwrap_or("").to_string();
            if seeds[0]["kind"] == "account" && seeds[2]["kind"] == "account" {
                let token_program = match seeds[1]["kind"].as_str() {
                    Some("const") => {
                        let b: Vec<u8> = seeds[1]["value"]
                            .as_array()
                            .map(|v| {
                                v.iter()
                                    .filter_map(|x| x.as_u64().map(|n| n as u8))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let b58 = bs58::encode(&b).into_string();
                        if b58 == classify::TOKEN_PROGRAM {
                            Some("token_legacy".to_string())
                        } else if b58 == classify::TOKEN_2022_PROGRAM {
                            Some("token2022".to_string())
                        } else {
                            None
                        }
                    }
                    Some("account") => seeds[1]["path"].as_str().map(str::to_string),
                    _ => None,
                };
                return Role::UserAta {
                    owner: path(seeds[0]),
                    token_program,
                    mint: path(seeds[2]),
                };
            }
        }
        let pda_program = match &program_bytes {
            None => "target".to_string(),
            Some(b) if b.as_slice() == ata => "associated_token".to_string(),
            Some(b) if bs58::encode(b).into_string() == program => "target".to_string(),
            Some(b) if bs58::encode(b).into_string() == classify::TOKEN_2022_PROGRAM => {
                "token2022".to_string()
            }
            Some(_) => return Role::Plain,
        };
        let mut out = Vec::new();
        for s in seeds {
            match s["kind"].as_str() {
                Some("const") => {
                    let bytes: Vec<u8> = s["value"]
                        .as_array()
                        .map(|v| {
                            v.iter()
                                .filter_map(|b| b.as_u64().map(|x| x as u8))
                                .collect()
                        })
                        .unwrap_or_default();
                    out.push(SeedSpec::Hex { hex: hex(&bytes) });
                }
                Some("arg") => {
                    let path = s["path"].as_str().unwrap_or("");
                    let last = path.rsplit('.').next().unwrap_or(path);
                    match args.seed_bytes(last) {
                        Some(b) => out.push(SeedSpec::Hex { hex: hex(&b) }),
                        None => return Role::Plain,
                    }
                }
                Some("account") => {
                    let path = s["path"].as_str().unwrap_or("");
                    match path.split_once('.') {
                        None => out.push(SeedSpec::Account {
                            label: path.to_string(),
                        }),
                        // `offer.id`: a field of an account; use the argument of the same name.
                        Some((_, field)) => match args.seed_bytes(field) {
                            Some(b) => out.push(SeedSpec::Hex { hex: hex(&b) }),
                            None => return Role::Plain,
                        },
                    }
                }
                _ => return Role::Plain,
            }
        }
        return Role::Pda {
            seeds: out,
            program: pda_program,
        };
    }
    if acc["signer"].as_bool() == Some(true) {
        return Role::Wallet;
    }
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "token_program" | "token_program_a" | "token_program_b" | "token_2022_program" => {
            Role::Fixed(classify::TOKEN_2022_PROGRAM.into())
        }
        "system_program" => Role::Fixed(classify::SYSTEM_PROGRAM.into()),
        "associated_token_program" => Role::Fixed(classify::ATA_PROGRAM.into()),
        "rent" => Role::Fixed("SysvarRent111111111111111111111111111111111".into()),
        "clock" => Role::Fixed("SysvarC1ock11111111111111111111111111111111".into()),
        "program" => Role::Fixed(program.into()),
        n if n.contains("mint") => Role::Mint,
        // Unsigned system accounts referenced by name elsewhere (e.g. `maker` in `take_offer`)
        // resolve to the wallet defined by another instruction.
        _ => Role::Plain,
    }
}

// ---------------------------------------------------------------------------------------------
// Arguments

const MAX_IDL_CALL_BYTES: usize = 64 * 1024;
const MAX_IDL_LAYOUT_BYTES: usize = 10 * 1024 * 1024;
const MAX_IDL_ENCODING_NODES: usize = 8192;

#[derive(Default)]
struct ArgValues {
    values: HashMap<String, Vec<u8>>,
    seeds: HashMap<String, Vec<u8>>,
    next_amount: u64,
    encoding_nodes: usize,
}

impl ArgValues {
    fn key(name: &str, ty: &Value) -> String {
        format!("{name}:{ty}")
    }

    fn bytes(&self, name: &str, ty: &Value) -> &[u8] {
        self.values
            .get(&Self::key(name, ty))
            .map_or(&[], Vec::as_slice)
    }

    fn seed_bytes(&self, name: &str) -> Option<Vec<u8>> {
        self.seeds.get(name).cloned()
    }

    fn assign(&mut self, name: &str, ty: &Value, types: &[Value]) -> Result<(), String> {
        let key = Self::key(name, ty);
        if self.values.contains_key(&key) {
            return Ok(());
        }
        if self.values.len() == 256 {
            return Err("IDL argument count exceeds the limit".into());
        }
        let mut out = Vec::new();
        self.encode(name, ty, types, &mut out, 0)?;
        self.values.insert(key, out);
        Ok(())
    }

    fn int(&mut self, name: &str) -> u64 {
        let n = name.to_ascii_lowercase();
        let amount = [
            "amount",
            "qty",
            "quantity",
            "price",
            "lamports",
            "deposit",
            "wanted",
            "offered",
            "supply",
            "balance",
            "stake",
            "liquidity",
            "cap",
            "lots",
        ];
        if n.contains("decimals") {
            6
        } else if n.contains("bump") {
            255
        } else if n.contains("lower") {
            0
        } else if n.contains("upper") {
            64
        } else if amount.iter().any(|k| n.contains(k)) && !n.contains("mode") {
            // Distinct amounts make transfers and recorded values easy to tell apart.
            self.next_amount += 1;
            500 + 500 * self.next_amount
        } else if n.contains("start") || n.contains("cliff") || n.contains("time") {
            0
        } else {
            1
        }
    }

    /// Borsh-encode a plausible value and cache scalar/string bytes used as PDA seeds.
    fn encode(
        &mut self,
        name: &str,
        ty: &Value,
        types: &[Value],
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), &'static str> {
        self.encoding_nodes += 1;
        if depth > 6
            || self.encoding_nodes > MAX_IDL_ENCODING_NODES
            || out.len() > MAX_IDL_CALL_BYTES
        {
            return Err("IDL argument encoding exceeds the complexity or byte limit");
        }
        if let Some(s) = ty.as_str() {
            let start = out.len();
            match s {
                "u8" | "i8" => out.push(self.int(name).min(255) as u8),
                "bool" => out.push(0),
                "u16" | "i16" => out.extend((self.int(name) as u16).to_le_bytes()),
                "u32" | "i32" => out.extend((self.int(name) as u32).to_le_bytes()),
                "u64" | "i64" => out.extend(self.int(name).to_le_bytes()),
                "u128" | "i128" => {
                    let val = if name.to_ascii_lowercase().contains("sqrt_price") {
                        1u128 << 64
                    } else {
                        u128::from(self.int(name))
                    };
                    out.extend(val.to_le_bytes());
                }
                "f32" => out.extend(1f32.to_le_bytes()),
                "f64" => out.extend(1f64.to_le_bytes()),
                "pubkey" | "publicKey" => {
                    out.extend(derive_address("account/scan-user").to_bytes());
                }
                "string" => {
                    out.extend(2u32.to_le_bytes());
                    out.extend(b"ts");
                    self.seeds
                        .entry(name.to_string())
                        .or_insert_with(|| b"ts".to_vec());
                    return Ok(());
                }
                "bytes" => out.extend(0u32.to_le_bytes()),
                _ => return Ok(()),
            }
            let bytes = out[start..].to_vec();
            self.seeds
                .entry(name.to_string())
                .or_insert_with(|| bytes.clone());
            return if out.len() <= MAX_IDL_CALL_BYTES {
                Ok(())
            } else {
                Err("IDL argument encoding exceeds the byte limit")
            };
        }
        if ty.get("option").is_some() || ty.get("coption").is_some() {
            out.push(0);
            return Ok(());
        }
        if ty.get("vec").is_some() {
            out.extend(0u32.to_le_bytes());
            return Ok(());
        }
        if let Some(arr) = ty["array"].as_array() {
            let n = arr
                .get(1)
                .and_then(Value::as_u64)
                .filter(|&n| n <= 64)
                .ok_or("IDL argument array length exceeds the limit or is malformed")?;
            for _ in 0..n {
                self.encode(name, &arr[0], types, out, depth + 1)?;
            }
            return Ok(());
        }
        if let Some(def) = ty["defined"]["name"]
            .as_str()
            .or_else(|| ty["defined"].as_str())
        {
            let Some(t) = types.iter().find(|t| t["name"] == def) else {
                return Ok(());
            };
            match t["type"]["kind"].as_str() {
                Some("struct") => {
                    for f in t["type"]["fields"].as_array().into_iter().flatten() {
                        let fname = f["name"].as_str().unwrap_or(name);
                        self.encode(fname, &f["type"], types, out, depth + 1)?;
                    }
                }
                Some("enum") => {
                    out.push(0);
                    if let Some(v0) = t["type"]["variants"].as_array().and_then(|v| v.first()) {
                        for f in v0["fields"].as_array().into_iter().flatten() {
                            let ft = f.get("type").unwrap_or(f);
                            self.encode(name, ft, types, out, depth + 1)?;
                        }
                    }
                }
                _ => {}
            }
        }
        if out.len() <= MAX_IDL_CALL_BYTES {
            Ok(())
        } else {
            Err("IDL argument encoding exceeds the byte limit")
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Account layouts

fn layouts(idl_json: &Value, types: &[Value]) -> Vec<Layout> {
    let mut out = Vec::new();
    for a in idl_json["accounts"].as_array().into_iter().flatten() {
        let name = a["name"].as_str().unwrap_or("").to_string();
        let Some(disc) = a["discriminator"].as_array() else {
            continue;
        };
        let disc: Vec<u8> = disc
            .iter()
            .filter_map(|b| b.as_u64().map(|x| x as u8))
            .collect();
        let Ok(disc) = <[u8; 8]>::try_from(disc.as_slice()) else {
            continue;
        };
        let Some(t) = types.iter().find(|t| t["name"] == name.as_str()) else {
            continue;
        };
        let mut fields = Vec::new();
        let mut pubkeys = Vec::new();
        let mut off = 8usize;
        let mut fixed = true;
        let mut last_scalar_range = None;
        for f in t["type"]["fields"].as_array().into_iter().flatten() {
            let fname = f["name"].as_str().unwrap_or("?");
            if f["type"] == "u64" {
                fields.push((fname.to_string(), off));
            } else if f["type"] == "pubkey" || f["type"] == "publicKey" {
                pubkeys.push((fname.to_string(), off));
            }
            let next = fixed_size(&f["type"], types, 0)
                .and_then(|size| off.checked_add(size))
                .filter(|&end| end <= MAX_IDL_LAYOUT_BYTES);
            match next {
                Some(end) => {
                    if matches!(
                        f["type"].as_str(),
                        Some("u8" | "i8" | "bool" | "u16" | "i16" | "u32" | "i32" | "u64" | "i64")
                    ) {
                        last_scalar_range = Some((off, end));
                    }
                    off = end;
                }
                None => {
                    fixed = false;
                    break;
                }
            }
        }
        out.push(Layout {
            name,
            disc,
            data_size: fixed.then_some(off),
            last_scalar_range,
            u64_fields: fields,
            pubkey_fields: pubkeys,
        });
    }
    out
}

const MAX_HYDRATE_SIZE: usize = 256;

fn wrong_program_account(reason: &str) -> Option<String> {
    if !reason.contains("AccountOwnedByWrongProgram") {
        return None;
    }
    let rest = reason.split("caused by account: ").nth(1)?;
    Some(rest.split('.').next()?.trim().to_string())
}

fn has_wrong_program(reasons: &BTreeMap<String, String>) -> bool {
    reasons
        .values()
        .any(|r| r.contains("AccountOwnedByWrongProgram"))
}

fn has_mint_order_error(reasons: &BTreeMap<String, String>) -> bool {
    reasons.values().any(|r| {
        r.contains("InvalidTokenMintOrder")
            || r.contains("wrong order")
            || r.contains("Custom(6024)")
    })
}

fn norm_ident(s: &str) -> String {
    let base = s.split('@').next().unwrap_or(s);
    base.bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

fn match_small_layout<'a>(layouts: &'a [Layout], label: &str) -> Option<&'a Layout> {
    let target = norm_ident(label);
    if target.is_empty() {
        return None;
    }
    let small: Vec<&Layout> = layouts
        .iter()
        .filter(|l| l.data_size.is_some_and(|sz| sz <= MAX_HYDRATE_SIZE))
        .collect();
    if let Some(exact) = small.iter().find(|l| norm_ident(&l.name) == target) {
        return Some(*exact);
    }
    small
        .into_iter()
        .filter(|l| norm_ident(&l.name).ends_with(&target))
        .min_by_key(|l| l.name.len())
}

fn pick_best_candidate<'a>(
    layout: &Layout,
    candidates: &'a [KeyedRpcAccount],
) -> Option<&'a KeyedRpcAccount> {
    candidates.iter().max_by(|a, b| {
        let score = |entry: &KeyedRpcAccount| {
            let tail_flag = layout
                .last_scalar_range
                .and_then(|(s, e)| entry.account.data.get(s..e))
                .is_some_and(|sl| sl.iter().any(|&x| x != 0));
            let nz_tail = entry
                .account
                .data
                .iter()
                .rev()
                .take(4)
                .filter(|&&x| x != 0)
                .count();
            (tail_flag, nz_tail)
        };
        score(a)
            .cmp(&score(b))
            .then_with(|| b.pubkey.cmp(&a.pubkey))
    })
}

fn resolve_plan_addresses(plan: &Plan) -> HashMap<String, Pubkey> {
    let mut map = HashMap::new();
    if let Ok(pid) = plan.program_id.parse::<Pubkey>() {
        map.insert("target".to_string(), pid);
    }
    if let Ok(pk) = classify::TOKEN_2022_PROGRAM.parse::<Pubkey>() {
        map.insert("token2022".to_string(), pk);
    }
    map.insert("token_legacy".to_string(), Harness::spl_token_program_id());
    if let Ok(pk) = classify::SYSTEM_PROGRAM.parse::<Pubkey>() {
        map.insert("system".to_string(), pk);
    }
    map.insert(
        "associated_token".to_string(),
        Harness::associated_token_program_id(),
    );
    map.insert("payer".to_string(), derive_address("payer"));
    for m in &plan.mints {
        let seed = plan.mint_seeds.get(m).unwrap_or(m);
        map.insert(m.clone(), derive_address(&format!("mint/{seed}")));
    }
    for acct in &plan.accounts {
        if let Some(pk) = acct
            .pubkey
            .as_deref()
            .and_then(|s| s.parse::<Pubkey>().ok())
        {
            map.insert(acct.label.clone(), pk);
            continue;
        }
        let pk = match acct.kind.as_str() {
            "pda" => {
                let prog = acct
                    .pda_program_label
                    .as_deref()
                    .and_then(|l| map.get(l).copied())
                    .or_else(|| map.get("target").copied());
                let Some(prog_pk) = prog else {
                    continue;
                };
                let mut raw_seeds: Option<Vec<Vec<u8>>> = Some(Vec::new());
                for s in &acct.pda_seeds {
                    let bytes = match s {
                        SeedSpec::Utf8 { value } => Some(value.as_bytes().to_vec()),
                        SeedSpec::Hex { hex } => hex_decode(hex),
                        SeedSpec::Account { label } => {
                            map.get(label).map(|p| p.to_bytes().to_vec())
                        }
                    };
                    if let (Some(acc), Some(b)) = (&mut raw_seeds, bytes) {
                        acc.push(b);
                    } else {
                        raw_seeds = None;
                        break;
                    }
                }
                let Some(raw) = raw_seeds else {
                    continue;
                };
                let slices: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
                Pubkey::find_program_address(&slices, &prog_pk).0
            }
            _ => map
                .get(&acct.label)
                .copied()
                .unwrap_or_else(|| derive_address(&format!("account/{}", acct.label))),
        };
        map.insert(acct.label.clone(), pk);
    }
    map
}

fn hydrate_from_source(
    plan: &mut Plan,
    reasons: &BTreeMap<String, String>,
    source: &dyn AccountSource,
    cluster: Cluster,
    notes: &mut Vec<String>,
) -> bool {
    let mut blocking_labels: BTreeSet<String> = BTreeSet::new();
    for (ix, reason) in reasons {
        if let Some(idl_name) = wrong_program_account(reason)
            && let Some(lbl) = plan.call_labels.get(ix).and_then(|m| m.get(&idl_name))
        {
            blocking_labels.insert(lbl.clone());
        }
    }
    if blocking_labels.is_empty() {
        return false;
    }

    let mut cache: HashMap<String, Option<KeyedRpcAccount>> = HashMap::new();
    let mut hydrated = Vec::new();
    for acct in &mut plan.accounts {
        if acct.kind != "system" || !blocking_labels.contains(&acct.label) {
            continue;
        }
        let Some(layout) = match_small_layout(&plan.layouts, &acct.label) else {
            continue;
        };
        let entry = cache.entry(layout.name.clone()).or_insert_with(|| {
            source
                .find_program_accounts_by_disc(
                    cluster,
                    &plan.program_id,
                    layout.disc,
                    layout.data_size,
                    512,
                )
                .ok()
                .and_then(|list| pick_best_candidate(layout, &list).cloned())
        });
        if let Some(chosen) = entry.clone() {
            acct.kind = "program_owned".to_string();
            acct.pubkey = Some(chosen.pubkey.clone());
            acct.owner_label = Some("target".to_string());
            acct.space = Some(chosen.account.data.len());
            acct.data_hex = Some(hex(&chosen.account.data));
            hydrated.push(format!("{} ({})", acct.label, chosen.pubkey));
        }
    }

    // Now that non-PDA configs may have on-chain pubkeys, check derived PDAs matching small
    // layouts (e.g. FeeTier) against on-chain state and hydrate any initialized accounts.
    if !hydrated.is_empty() {
        let addr_map = resolve_plan_addresses(plan);
        let mut pda_checked = 0usize;
        for acct in &mut plan.accounts {
            if pda_checked >= 8 {
                break;
            }
            if acct.kind != "pda"
                || acct.data_hex.is_some()
                || acct.pda_program_label.as_deref() != Some("target")
            {
                continue;
            }
            if match_small_layout(&plan.layouts, &acct.label).is_none() {
                continue;
            }
            let Some(pda_pk) = addr_map.get(&acct.label) else {
                continue;
            };
            pda_checked += 1;
            let pda_b58 = pda_pk.to_string();
            if let Ok(Some(ra)) = source.get_account(cluster, &pda_b58)
                && ra.owner == plan.program_id
                && ra.data.len() >= 8
            {
                acct.owner_label = Some("target".to_string());
                acct.space = Some(ra.data.len());
                acct.data_hex = Some(hex(&ra.data));
                hydrated.push(format!("{} ({pda_b58})", acct.label));
            }
        }
    }

    if hydrated.is_empty() {
        return false;
    }
    notes.push(format!(
        "hydrated {} on-chain account(s) from {}: {}",
        hydrated.len(),
        cluster.name(),
        hydrated.join(", ")
    ));
    true
}

fn sort_mint_order(plan: &mut Plan, notes: &mut Vec<String>) -> bool {
    if plan.mints.len() < 2 {
        return false;
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for m in &plan.mints {
        let lower = m.to_ascii_lowercase();
        if let Some(stem) = lower.strip_suffix("_a")
            && let Some(other) = plan
                .mints
                .iter()
                .find(|x| x.to_ascii_lowercase() == format!("{stem}_b"))
        {
            pairs.push((m.clone(), other.clone()));
        } else if let Some(stem) = lower.strip_suffix("_0")
            && let Some(other) = plan
                .mints
                .iter()
                .find(|x| x.to_ascii_lowercase() == format!("{stem}_1"))
        {
            pairs.push((m.clone(), other.clone()));
        }
    }
    if pairs.is_empty() {
        return false;
    }
    let mut changed = false;
    for (ma, mb) in pairs {
        let sa = plan
            .mint_seeds
            .get(&ma)
            .cloned()
            .unwrap_or_else(|| ma.clone());
        let sb = plan
            .mint_seeds
            .get(&mb)
            .cloned()
            .unwrap_or_else(|| mb.clone());
        let pk_a = derive_address(&format!("mint/{sa}"));
        let pk_b = derive_address(&format!("mint/{sb}"));
        if pk_a < pk_b {
            continue;
        }
        // Try assigning a salt to `ma` that sorts strictly before `pk_b`.
        let mut found = None;
        for i in 0..128u32 {
            let cand_seed = format!("{ma}#s{i}");
            if derive_address(&format!("mint/{cand_seed}")) < pk_b {
                found = Some(cand_seed);
                break;
            }
        }
        if let Some(s) = found {
            plan.mint_seeds.insert(ma.clone(), s);
            notes.push(format!("sorted synthetic mint addresses so {ma} < {mb}"));
            changed = true;
        }
    }
    changed
}

fn fixed_size(ty: &Value, types: &[Value], depth: usize) -> Option<usize> {
    if depth > 6 {
        return None;
    }
    if let Some(s) = ty.as_str() {
        return Some(match s {
            "u8" | "i8" | "bool" => 1,
            "u16" | "i16" => 2,
            "u32" | "i32" | "f32" => 4,
            "u64" | "i64" | "f64" => 8,
            "u128" | "i128" => 16,
            "pubkey" | "publicKey" => 32,
            _ => return None,
        });
    }
    if let Some(arr) = ty["array"].as_array() {
        let n = usize::try_from(arr.get(1).and_then(Value::as_u64)?).ok()?;
        return fixed_size(&arr[0], types, depth + 1)?.checked_mul(n);
    }
    if let Some(def) = ty["defined"]["name"]
        .as_str()
        .or_else(|| ty["defined"].as_str())
    {
        let t = types.iter().find(|t| t["name"] == def)?;
        if t["type"]["kind"] != "struct" {
            return None;
        }
        let mut total = 0usize;
        for f in t["type"]["fields"].as_array()? {
            total = total.checked_add(fixed_size(&f["type"], types, depth + 1)?)?;
        }
        return Some(total);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_score_requires_an_applicable_result_and_ignores_notes() {
        let mut report = AutoscanReport::skipped("test");
        report.checks.push(CheckRecord {
            instruction: "transfer".into(),
            fee_mint: "mint".into(),
            outcome: "rejected".into(),
        });
        report.findings.push(AutoscanFinding {
            rule_id: "T22-FEE-REJECTED".into(),
            severity: "note".into(),
            instruction: "transfer".into(),
            title: "fee rejected".into(),
            message: "the program rejected the fee mint".into(),
        });
        report.update_score();
        assert_eq!(report.score, None);
        assert!(!report.has_actionable_findings());

        report.checks[0].outcome = "ok".into();
        report.update_score();
        assert_eq!(report.score, Some(100));

        report.findings[0].severity = "warning".into();
        report.update_score();
        assert_eq!(report.score, Some(90));
        assert!(report.has_actionable_findings());
    }

    #[test]
    fn idl_encoding_rejects_values_that_exceed_the_budget() {
        let small = serde_json::json!({"array": ["u64", 2]});
        let large = serde_json::json!({"array": [{"array": [{"array": ["u64", 16]}, 32]}, 32]});
        let mut args = ArgValues::default();
        args.assign("fixed", &small, &[]).unwrap();
        assert_eq!(args.bytes("fixed", &small).len(), 16);
        assert!(args.assign("large", &large, &[]).is_err());
        assert!(args.bytes("large", &large).is_empty());
    }

    #[test]
    fn fixed_size_rejects_unrepresentable_array_size() {
        let array = serde_json::json!({"array": ["u64", usize::MAX]});
        assert_eq!(fixed_size(&array, &[], 0), None);
    }

    #[test]
    fn supports_builtin_layout_covers_devnet_escrows() {
        assert!(supports_builtin_layout(DEVNET_ESCROW_VULNERABLE));
        assert!(supports_builtin_layout(DEVNET_ESCROW_CORRECTED));
        assert!(!supports_builtin_layout("11111111111111111111111111111111"));
    }

    #[test]
    fn owned_token_does_not_alias_mismatched_pda_owner() {
        let ata_bytes: Vec<u8> = bs58::decode(classify::ATA_PROGRAM).into_vec().unwrap();
        let idl = serde_json::json!({
            "address": "LocpQgucEQHbqNABEYvBvwoxCPsSbG91A1QaQhQQqjn",
            "metadata": {"name": "locker", "spec": "0.1.0"},
            "instructions": [
                {
                    "name": "cancel",
                    "discriminator": [1,0,0,0,0,0,0,0],
                    "accounts": [
                        {"name": "base", "signer": true},
                        {"name": "escrow", "writable": true, "pda": {"seeds": [{"kind": "const", "value": [1]}, {"kind": "account", "path": "base"}]}},
                        {"name": "token_mint"},
                        {"name": "recipient_token", "writable": true, "pda": {"seeds": [{"kind": "account", "path": "escrow"}, {"kind": "account", "path": "token_program"}, {"kind": "account", "path": "token_mint"}], "program": {"kind": "const", "value": ata_bytes}}},
                        {"name": "token_program"}
                    ],
                    "args": []
                },
                {
                    "name": "claim_v2",
                    "discriminator": [2,0,0,0,0,0,0,0],
                    "accounts": [
                        {"name": "escrow", "writable": true},
                        {"name": "token_mint"},
                        {"name": "recipient", "signer": true},
                        {"name": "recipient_token", "writable": true},
                        {"name": "token_program"}
                    ],
                    "args": []
                }
            ],
            "accounts": [],
            "types": []
        });
        let pid = [9u8; 32];
        let plan = Plan::build(&pid, std::path::Path::new("dummy.so"), &idl).unwrap();
        let claim_call = plan.calls.iter().find(|(n, _)| n == "claim_v2").unwrap();
        let rec_label = claim_call.1.accounts[3].label.as_str();
        assert_ne!(
            rec_label, "recipient_token",
            "claim_v2 must not reuse cancel's escrow-owned ATA"
        );
        let acct = plan.accounts.iter().find(|a| a.label == rec_label).unwrap();
        assert_eq!(acct.owner_label.as_deref(), Some("recipient"));
        assert!(acct.associated);
    }

    #[test]
    fn layout_records_pubkey_and_u64_offsets() {
        let idl = serde_json::json!({
            "accounts": [{"name": "Escrow", "discriminator": [1,2,3,4,5,6,7,8]}],
            "types": [{
                "name": "Escrow",
                "type": {
                    "kind": "struct",
                    "fields": [
                        {"name": "recipient", "type": "pubkey"},
                        {"name": "creator", "type": "pubkey"},
                        {"name": "bump", "type": "u8"},
                        {"name": "claimed", "type": "u64"}
                    ]
                }
            }]
        });
        let ls = layouts(&idl, idl["types"].as_array().unwrap());
        assert_eq!(ls.len(), 1);
        assert_eq!(
            ls[0].pubkey_fields,
            vec![("recipient".into(), 8), ("creator".into(), 40)]
        );
        assert_eq!(ls[0].u64_fields, vec![("claimed".into(), 73)]);
        assert_eq!(ls[0].data_size, Some(81));
    }

    #[test]
    fn stage_temp_elf_uses_unique_paths_and_cleans_on_drop() {
        let a = stage_temp_elf("unit", "ProgA", b"\x7fELFdemo").unwrap();
        let b = stage_temp_elf("unit", "ProgA", b"\x7fELFdemo").unwrap();
        assert_ne!(a.0, b.0);
        assert!(a.0.exists());
        assert!(b.0.exists());
        let p1 = a.0.clone();
        let p2 = b.0.clone();
        drop(a);
        drop(b);
        assert!(!p1.exists());
        assert!(!p2.exists());
    }

    #[test]
    fn plain_promotion_preserves_pda_label_for_later_consumer() {
        let idl = serde_json::json!({
            "address": "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
            "metadata": {"name": "clmm", "spec": "0.1.0"},
            "instructions": [
                {
                    "name": "collect",
                    "discriminator": [1,0,0,0,0,0,0,0],
                    "accounts": [
                        {"name": "config"},
                        {"name": "pool", "writable": true}
                    ],
                    "args": []
                },
                {
                    "name": "init_pool",
                    "discriminator": [2,0,0,0,0,0,0,0],
                    "accounts": [
                        {"name": "config"},
                        {"name": "funder", "signer": true, "writable": true},
                        {"name": "pool", "writable": true, "pda": {"seeds": [{"kind": "const", "value": [112,111,111,108]}, {"kind": "account", "path": "config"}]}}
                    ],
                    "args": []
                }
            ],
            "accounts": [],
            "types": []
        });
        let pid = [7u8; 32];
        let plan = Plan::build(&pid, std::path::Path::new("dummy.so"), &idl).unwrap();
        let collect = plan.calls.iter().find(|(n, _)| n == "collect").unwrap();
        let init_pool = plan.calls.iter().find(|(n, _)| n == "init_pool").unwrap();
        assert_eq!(collect.1.accounts[1].label, "pool");
        assert_eq!(init_pool.1.accounts[2].label, "pool");
        let pool_spec = plan.accounts.iter().find(|a| a.label == "pool").unwrap();
        assert_eq!(pool_spec.kind, "pda");
    }

    #[test]
    fn user_ata_preserves_legacy_token_program_seed() {
        let ata_bytes: Vec<u8> = bs58::decode(classify::ATA_PROGRAM).into_vec().unwrap();
        let spl_bytes: Vec<u8> = bs58::decode(classify::TOKEN_PROGRAM).into_vec().unwrap();
        let idl = serde_json::json!({
            "address": "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
            "metadata": {"name": "bundle", "spec": "0.1.0"},
            "instructions": [{
                "name": "init_bundle",
                "discriminator": [1,0,0,0,0,0,0,0],
                "accounts": [
                    {"name": "bundle_mint", "signer": true, "writable": true},
                    {"name": "owner"},
                    {"name": "bundle_ata", "writable": true, "pda": {
                        "seeds": [
                            {"kind": "account", "path": "owner"},
                            {"kind": "const", "value": spl_bytes},
                            {"kind": "account", "path": "bundle_mint"}
                        ],
                        "program": {"kind": "const", "value": ata_bytes}
                    }}
                ],
                "args": []
            }],
            "accounts": [],
            "types": []
        });
        let pid = [3u8; 32];
        let plan = Plan::build(&pid, std::path::Path::new("dummy.so"), &idl).unwrap();
        let ata = plan
            .accounts
            .iter()
            .find(|a| a.label == "bundle_ata")
            .unwrap();
        assert_eq!(ata.kind, "pda");
        assert_eq!(
            ata.pda_seeds.get(1),
            Some(&SeedSpec::Account {
                label: "token_legacy".into()
            })
        );
    }

    #[test]
    fn hydrate_from_source_picks_nonzero_flag_config_and_sorts_mints() {
        struct MockSrc(
            Vec<KeyedRpcAccount>,
            Option<(String, crate::rpc::RpcAccount)>,
        );
        impl AccountSource for MockSrc {
            fn get_account(
                &self,
                _c: Cluster,
                address: &str,
            ) -> Result<Option<crate::rpc::RpcAccount>, crate::rpc::RpcError> {
                Ok(self
                    .1
                    .as_ref()
                    .filter(|(p, _)| p == address)
                    .map(|(_, a)| a.clone()))
            }
            fn find_program_accounts_by_disc(
                &self,
                _c: Cluster,
                _p: &str,
                _disc: [u8; 8],
                _sz: Option<usize>,
                _lim: usize,
            ) -> Result<Vec<KeyedRpcAccount>, crate::rpc::RpcError> {
                Ok(self.0.clone())
            }
        }
        let pid = [8u8; 32];
        let pid_b58 = bs58::encode(pid).into_string();
        let disc_cfg = [9u8; 8];
        let disc_ft = [5u8; 8];
        let cfg_pk = derive_address("test/cfg").to_string();
        let ft_pk = Pubkey::find_program_address(
            &[b"fee_tier", cfg_pk.parse::<Pubkey>().unwrap().as_ref()],
            &Pubkey::new_from_array(pid),
        )
        .0
        .to_string();
        let idl = serde_json::json!({
            "address": pid_b58,
            "metadata": {"name": "dex", "spec": "0.1.0"},
            "instructions": [{
                "name": "init_pool",
                "discriminator": [1,0,0,0,0,0,0,0],
                "accounts": [
                    {"name": "config"},
                    {"name": "token_mint_a"},
                    {"name": "token_mint_b"},
                    {"name": "fee_tier", "pda": {"seeds": [{"kind": "const", "value": b"fee_tier"}, {"kind": "account", "path": "config"}]}}
                ],
                "args": []
            }],
            "accounts": [
                {"name": "Config", "discriminator": disc_cfg.to_vec()},
                {"name": "FeeTier", "discriminator": disc_ft.to_vec()}
            ],
            "types": [
                {"name": "Config", "type": {"kind": "struct", "fields": [{"name": "flags", "type": "u16"}]}},
                {"name": "FeeTier", "type": {"kind": "struct", "fields": [{"name": "rate", "type": "u16"}]}}
            ]
        });
        let mut plan = Plan::build(&pid, std::path::Path::new("dummy.so"), &idl).unwrap();
        let zero_cfg = KeyedRpcAccount {
            pubkey: derive_address("test/zero").to_string(),
            account: crate::rpc::RpcAccount {
                owner: pid_b58.clone(),
                executable: false,
                lamports: 1_000_000,
                data: [disc_cfg.as_slice(), &[0, 0]].concat(),
            },
        };
        let flagged_cfg = KeyedRpcAccount {
            pubkey: cfg_pk.clone(),
            account: crate::rpc::RpcAccount {
                owner: pid_b58.clone(),
                executable: false,
                lamports: 1_000_000,
                data: [disc_cfg.as_slice(), &[1, 0]].concat(),
            },
        };
        let ft_acc = crate::rpc::RpcAccount {
            owner: pid_b58,
            executable: false,
            lamports: 1_000_000,
            data: [disc_ft.as_slice(), &[10, 0]].concat(),
        };
        let src = MockSrc(vec![zero_cfg, flagged_cfg], Some((ft_pk, ft_acc)));
        let mut reasons = BTreeMap::new();
        reasons.insert(
            "init_pool".to_string(),
            "Failure(Custom(3007)): AnchorError caused by account: config. Error Code: AccountOwnedByWrongProgram.".to_string(),
        );
        let mut notes = Vec::new();
        assert!(hydrate_from_source(
            &mut plan,
            &reasons,
            &src,
            Cluster::Mainnet,
            &mut notes
        ));
        let cfg_spec = plan.accounts.iter().find(|a| a.label == "config").unwrap();
        assert_eq!(cfg_spec.pubkey.as_deref(), Some(cfg_pk.as_str()));
        let ft_spec = plan
            .accounts
            .iter()
            .find(|a| a.label == "fee_tier")
            .unwrap();
        assert_eq!(ft_spec.data_hex.as_deref(), Some("05050505050505050a00"));

        assert!(sort_mint_order(&mut plan, &mut notes));
        let sa = plan.mint_seeds.get("token_mint_a").unwrap();
        assert!(derive_address(&format!("mint/{sa}")) < derive_address("mint/token_mint_b"));
    }

    fn observed(status: &str, reason: &str, logs: &[&str]) -> SbfCallObservation {
        serde_json::from_value(serde_json::json!({
            "status": status, "revert_reason": reason, "compute_units": 0, "logs": logs,
            "value_flows": [], "state_deltas": [], "privilege_changes": [],
            "raw_before": {"accounts": [], "total_lamports": 0},
            "raw_after": {"accounts": [], "total_lamports": 0}
        }))
        .unwrap()
    }

    fn pinocchio_checks(
        init_fee: &[SbfCallObservation],
        dep_fee: &[SbfCallObservation],
    ) -> AutoscanReport {
        let ok = observed("ok", "", &[]);
        let mut report = AutoscanReport::skipped("");
        record_pinocchio_fee_checks(
            &mut report,
            "Escrow1111",
            &[ok.clone(), ok],
            init_fee,
            dep_fee,
        );
        report.update_score();
        report
    }

    fn outcomes(report: &AutoscanReport) -> Vec<(&str, &str)> {
        report
            .checks
            .iter()
            .map(|c| (c.instruction.as_str(), c.outcome.as_str()))
            .collect()
    }

    #[test]
    fn builtin_layout_without_a_baseline_relation_is_not_compared() {
        let ok = observed("ok", "", &[]);
        let report = pinocchio_checks(std::slice::from_ref(&ok), &[ok.clone(), ok.clone()]);
        assert_eq!(
            outcomes(&report),
            [("init", "not-compared"), ("deposit", "not-compared")]
        );
        assert_eq!(report.score, None);
    }

    #[test]
    fn builtin_layout_reports_the_programs_own_refusal_as_rejected() {
        let ok = observed("ok", "", &[]);
        let refused = observed(
            "reverted",
            "InstructionError(Custom(6000))",
            &["Program Escrow1111 failed: custom program error: 0x1770"],
        );
        let report = pinocchio_checks(std::slice::from_ref(&ok), &[ok.clone(), refused]);
        assert_eq!(outcomes(&report)[1], ("deposit", "rejected"));
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule_id, "T22-FEE-REJECTED");
        assert!(!report.has_actionable_findings());
        assert_eq!(report.score, None);
    }

    #[test]
    fn builtin_layout_init_failure_is_backed_by_a_finding() {
        let failed = observed("reverted", "InstructionError(Custom(1))", &[]);
        let report = pinocchio_checks(std::slice::from_ref(&failed), std::slice::from_ref(&failed));
        assert_eq!(
            outcomes(&report),
            [("init", "reverted"), ("deposit", "prefix-reverted")]
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].instruction, "init");
        assert_eq!(report.score, Some(90));
    }
}
