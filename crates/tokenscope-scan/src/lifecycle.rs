//! Program lifecycle analysis: `tokenscope-scan.lifecycle-report.v1`.
//!
//! Reads saved [`ProgramObservation`]s of one target, in increasing slot order, and reports what
//! changed between them: program digest, upgrade authority, configuration, loader and deployment
//! slot. It also says whether a saved assessment is still current, stale or unknown relative to
//! the latest observation, and compares two saved pilot reports of the same program. It runs
//! nothing and reads no clock: ages are in slots.
//!
//! Unknown stays unknown. A field that could not be observed on either side is `indeterminate`,
//! never "unchanged", and a stale assessment stays stale even if a later observation shows the
//! earlier values again.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    MetadataComparisonError, MetadataField, MetadataValue, ProgramObservation, ReportFreshness,
    compare_program_metadata, provenance::Authentication,
};

/// Schema of the lifecycle document.
pub const LIFECYCLE_SCHEMA: &str = "tokenscope-scan.lifecycle-report.v1";

/// Saved upgrade history of one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeHistory {
    /// True for a controlled synthetic history.
    pub synthetic: bool,
    /// Observations, earliest first.
    pub observations: Vec<ProgramObservation>,
}

/// What an upgrade-authority change was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityChange {
    /// One authority replaced another.
    Transferred,
    /// The authority was removed: the program can no longer be upgraded.
    Renounced,
    /// An authority appeared where there was none. Unusual enough to read by hand.
    Granted,
}

/// One change between two consecutive observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LifecycleEvent {
    /// The program bytes changed.
    DigestChanged {
        /// Earlier digest.
        from: String,
        /// Later digest.
        to: String,
    },
    /// The upgrade authority changed.
    AuthorityChanged {
        /// Which change.
        change: AuthorityChange,
        /// Earlier authority, if any.
        from: Option<String>,
        /// Later authority, if any.
        to: Option<String>,
    },
    /// The watched configuration changed.
    ConfigurationChanged,
    /// The owning loader changed.
    LoaderChanged,
    /// The deployment slot changed without a digest change: a redeploy of the same bytes, or a
    /// change the digest could not show.
    Redeployed {
        /// Earlier deployment slot, if observed.
        from: Option<u64>,
        /// Later deployment slot, if observed.
        to: Option<u64>,
    },
}

/// Changes between two consecutive observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LifecycleStep {
    /// Slot of the earlier observation.
    pub from_slot: u64,
    /// Slot of the later observation.
    pub to_slot: u64,
    /// Changes between two known states, in a fixed field order.
    pub events: Vec<LifecycleEvent>,
    /// Fields that could not be compared because a side was unavailable or unknown.
    pub indeterminate: Vec<MetadataField>,
}

/// Where a saved assessment stands against the latest observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssessmentStanding {
    /// Slot of the observation the assessment was made on.
    pub assessed_slot: u64,
    /// Current, unknown or stale.
    pub freshness: ReportFreshness,
    /// Slots between the assessed observation and the latest one.
    pub slots_since_assessed: u64,
    /// Changes after the assessed observation that invalidate it, in order.
    pub invalidating: Vec<LifecycleEvent>,
    /// Fields that were indeterminate somewhere after it.
    pub indeterminate: Vec<MetadataField>,
    /// What to do next, in words.
    pub next: &'static str,
}

/// Lifecycle analysis of one history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LifecycleReport {
    /// Target address.
    pub address: String,
    /// Cluster name.
    pub cluster: String,
    /// Configuration scope shared by every observation.
    pub configuration_scope: String,
    /// Slot of the latest observation.
    pub latest_slot: u64,
    /// One entry per consecutive pair.
    pub steps: Vec<LifecycleStep>,
    /// Standing of the assessment, when an assessed slot was given.
    pub assessment: Option<AssessmentStanding>,
}

/// A history or assessment that cannot be analyzed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LifecycleError {
    /// Fewer than one observation.
    #[error("the history has no observations")]
    Empty,
    /// Two observations cannot be compared.
    #[error(transparent)]
    Compare(#[from] MetadataComparisonError),
    /// The assessed slot is not one of the observations.
    #[error("no observation at the assessed slot {0}")]
    UnknownAssessedSlot(u64),
}

fn known<T: Clone>(value: &MetadataValue<T>) -> Option<Option<T>> {
    match value {
        MetadataValue::Observed(v) => Some(Some(v.clone())),
        MetadataValue::Absent => Some(None),
        _ => None,
    }
}

fn events_between(
    a: &ProgramObservation,
    b: &ProgramObservation,
    changed: &[MetadataField],
) -> Vec<LifecycleEvent> {
    let mut events = Vec::new();
    for field in changed {
        match field {
            MetadataField::ElfSha256 => {
                if let (Some(Some(from)), Some(Some(to))) =
                    (known(&a.elf_sha256), known(&b.elf_sha256))
                {
                    events.push(LifecycleEvent::DigestChanged { from, to });
                }
            }
            MetadataField::UpgradeAuthority => {
                if let (Some(from), Some(to)) =
                    (known(&a.upgrade_authority), known(&b.upgrade_authority))
                {
                    let change = match (&from, &to) {
                        (Some(_), None) => AuthorityChange::Renounced,
                        (None, Some(_)) => AuthorityChange::Granted,
                        _ => AuthorityChange::Transferred,
                    };
                    events.push(LifecycleEvent::AuthorityChanged { change, from, to });
                }
            }
            MetadataField::ConfigurationSha256 => events.push(LifecycleEvent::ConfigurationChanged),
            MetadataField::Loader => events.push(LifecycleEvent::LoaderChanged),
            MetadataField::DeploySlot => {
                // A digest change already explains a new deployment slot.
                if !changed.contains(&MetadataField::ElfSha256) {
                    events.push(LifecycleEvent::Redeployed {
                        from: known(&a.deploy_slot).and_then(|v| v),
                        to: known(&b.deploy_slot).and_then(|v| v),
                    });
                }
            }
        }
    }
    events
}

/// Analyze a history. With `assessed_slot`, also report the standing of an assessment made on
/// the observation at that slot.
pub fn analyze_history(
    history: &UpgradeHistory,
    assessed_slot: Option<u64>,
) -> Result<LifecycleReport, LifecycleError> {
    let first = history.observations.first().ok_or(LifecycleError::Empty)?;
    let last = history.observations.last().ok_or(LifecycleError::Empty)?;
    if let Some(slot) = assessed_slot
        && !history.observations.iter().any(|o| o.observed_slot == slot)
    {
        return Err(LifecycleError::UnknownAssessedSlot(slot));
    }

    let mut steps = Vec::new();
    let mut standing_events = Vec::new();
    let mut standing_indeterminate = Vec::new();
    for pair in history.observations.windows(2) {
        let record =
            compare_program_metadata(pair[0].clone(), pair[1].clone(), ReportFreshness::Current)?;
        let events = events_between(&pair[0], &pair[1], &record.changed);
        if assessed_slot.is_some_and(|slot| pair[0].observed_slot >= slot) {
            standing_events.extend(events.iter().cloned());
            for field in &record.indeterminate {
                if !standing_indeterminate.contains(field) {
                    standing_indeterminate.push(*field);
                }
            }
        }
        steps.push(LifecycleStep {
            from_slot: pair[0].observed_slot,
            to_slot: pair[1].observed_slot,
            events,
            indeterminate: record.indeterminate,
        });
    }

    let assessment = assessed_slot.map(|slot| {
        let freshness = if !standing_events.is_empty() {
            ReportFreshness::Stale
        } else if !standing_indeterminate.is_empty() {
            ReportFreshness::Unknown
        } else {
            ReportFreshness::Current
        };
        AssessmentStanding {
            assessed_slot: slot,
            freshness,
            slots_since_assessed: last.observed_slot - slot,
            invalidating: standing_events,
            indeterminate: standing_indeterminate,
            next: match freshness {
                ReportFreshness::Current => {
                    "No tracked change since the assessed observation. This is not an assurance about behavior."
                }
                ReportFreshness::Unknown => {
                    "Some tracked fields could not be compared. Treat the assessment as unestablished until they are observed."
                }
                ReportFreshness::Stale => {
                    "A tracked change followed the assessed observation. The assessment is stale; a retest needs a person's approval."
                }
            },
        }
    });

    Ok(LifecycleReport {
        address: first.address.clone(),
        cluster: first.cluster.name().to_owned(),
        configuration_scope: first.configuration_scope.clone(),
        latest_slot: last.observed_slot,
        steps,
        assessment,
    })
}

impl LifecycleReport {
    /// Text layout, fixed sections.
    pub fn render(&self) -> String {
        let mut o = String::new();
        let mut line = |s: String| {
            o.push_str(&crate::visible(&s));
            o.push('\n');
        };
        line("# Program lifecycle report".into());
        line(String::new());
        line("## 1. Target".into());
        line(String::new());
        line(format!("- Program: {} on {}", self.address, self.cluster));
        line(format!(
            "- Configuration scope: {}",
            self.configuration_scope
        ));
        line(format!("- Latest observed slot: {}", self.latest_slot));
        line(String::new());
        line("## 2. Changes by step".into());
        line(String::new());
        if self.steps.is_empty() {
            line("- A single observation: nothing to compare.".into());
        }
        for step in &self.steps {
            line(format!("- Slots {} to {}:", step.from_slot, step.to_slot));
            if step.events.is_empty() && step.indeterminate.is_empty() {
                line("  - no tracked change".into());
            }
            for event in &step.events {
                line(format!("  - {}", describe(event)));
            }
            for field in &step.indeterminate {
                line(format!(
                    "  - UNKNOWN: {} could not be compared",
                    field_name(*field)
                ));
            }
        }
        line(String::new());
        line("## 3. Assessment standing".into());
        line(String::new());
        match &self.assessment {
            None => line("- No assessed slot was given, so no assessment is evaluated.".into()),
            Some(a) => {
                line(format!(
                    "- Assessed at slot {}, {} slots before the latest observation: {}",
                    a.assessed_slot,
                    a.slots_since_assessed,
                    freshness_word(a.freshness)
                ));
                for event in &a.invalidating {
                    line(format!("  - invalidated by: {}", describe(event)));
                }
                for field in &a.indeterminate {
                    line(format!("  - UNKNOWN: {}", field_name(*field)));
                }
                line(format!("- {}", a.next));
            }
        }
        line(String::new());
        line("## 4. Limits".into());
        line(String::new());
        for limit in [
            "Only the tracked fields are compared. A program can change behavior through accounts this history does not watch.",
            "A digest or authority match is not a behavior match. No score and no coverage percentage is stated.",
            "Ages are in slots from saved observations. No clock was read.",
            "The input history is unsigned unless it came in a verified signed report.",
        ] {
            line(format!("- {limit}"));
        }
        o
    }

    /// JSON document `{schema, report, rendered, authentication}`. The authentication of the
    /// document itself is `unauthenticated` until it is wrapped by the signed-report envelope.
    pub fn to_json(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Document<'a> {
            schema: &'static str,
            authentication: Authentication,
            report: &'a LifecycleReport,
            rendered: String,
        }
        let mut bytes = serde_json::to_vec_pretty(&Document {
            schema: LIFECYCLE_SCHEMA,
            authentication: Authentication::unsigned(),
            report: self,
            rendered: self.render(),
        })
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

fn field_name(field: MetadataField) -> &'static str {
    match field {
        MetadataField::Loader => "loader",
        MetadataField::DeploySlot => "deploy slot",
        MetadataField::ElfSha256 => "program digest",
        MetadataField::UpgradeAuthority => "upgrade authority",
        MetadataField::ConfigurationSha256 => "configuration",
    }
}

fn freshness_word(f: ReportFreshness) -> &'static str {
    match f {
        ReportFreshness::Current => "CURRENT",
        ReportFreshness::Unknown => "UNKNOWN",
        ReportFreshness::Stale => "STALE",
    }
}

fn describe(event: &LifecycleEvent) -> String {
    match event {
        LifecycleEvent::DigestChanged { from, to } => {
            format!("program digest changed {from} to {to}")
        }
        LifecycleEvent::AuthorityChanged { change, from, to } => format!(
            "upgrade authority {} ({} to {})",
            match change {
                AuthorityChange::Transferred => "transferred",
                AuthorityChange::Renounced => "renounced: no longer upgradeable",
                AuthorityChange::Granted => "granted where there was none",
            },
            from.as_deref().unwrap_or("none"),
            to.as_deref().unwrap_or("none")
        ),
        LifecycleEvent::ConfigurationChanged => "watched configuration changed".into(),
        LifecycleEvent::LoaderChanged => "owning loader changed".into(),
        LifecycleEvent::Redeployed { from, to } => format!(
            "redeployed without a digest change (slot {} to {})",
            from.map_or("unknown".into(), |v| v.to_string()),
            to.map_or("unknown".into(), |v| v.to_string())
        ),
    }
}

/// A saved pilot report v1 document, read for comparison. Unknown fields are ignored so a v1
/// document keeps reading as the schema grows.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SavedPilotReport {
    schema: String,
    report: SavedPilotBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SavedPilotBody {
    scope: SavedScope,
    observed_program_sha256: Option<String>,
    items: Vec<SavedItem>,
    findings: Vec<SavedFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SavedScope {
    program_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SavedItem {
    kind: String,
    name: String,
    disposition: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SavedFinding {
    rule_id: String,
    instruction: String,
}

impl SavedPilotReport {
    /// Read a pilot report document.
    pub fn from_value(value: Value) -> Result<Self, ComparisonError> {
        let saved: Self =
            serde_json::from_value(value).map_err(|_| ComparisonError::NotAPilotReport)?;
        if saved.schema != crate::pilot::PILOT_JSON_SCHEMA {
            return Err(ComparisonError::NotAPilotReport);
        }
        Ok(saved)
    }
}

/// Two saved assessments that cannot be compared.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ComparisonError {
    /// Not a `tokenscope-scan.pilot-report.v1` document.
    #[error("not a pilot report document")]
    NotAPilotReport,
    /// The reports are about different programs.
    #[error("the reports are for different programs")]
    DifferentPrograms,
}

/// How one scope item moved between two assessments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemMovement {
    /// Item kind.
    pub kind: String,
    /// Item name.
    pub name: String,
    /// Earlier disposition, or `absent` when the item was not in scope then.
    pub earlier: String,
    /// Later disposition, or `absent`.
    pub later: String,
}

/// Comparison of two saved assessments of the same program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssessmentComparison {
    /// Program address.
    pub program_id: String,
    /// `unchanged`, `changed` or `unknown` (a digest was not observed in one of them).
    pub program_digest: &'static str,
    /// Items whose disposition or presence differs.
    pub movements: Vec<ItemMovement>,
    /// Findings only in the later report, as `rule_id@instruction`.
    pub findings_added: Vec<String>,
    /// Findings only in the earlier report.
    pub findings_removed: Vec<String>,
}

/// Compare an earlier and a later assessment of one program. Movement is reported, never
/// interpreted as improvement: an item that left scope is not a resolved item.
pub fn compare_assessments(
    earlier: &SavedPilotReport,
    later: &SavedPilotReport,
) -> Result<AssessmentComparison, ComparisonError> {
    if earlier.report.scope.program_id != later.report.scope.program_id {
        return Err(ComparisonError::DifferentPrograms);
    }
    let index = |r: &SavedPilotReport| -> BTreeMap<(String, String), String> {
        r.report
            .items
            .iter()
            .map(|i| ((i.kind.clone(), i.name.clone()), i.disposition.clone()))
            .collect()
    };
    let (a, b) = (index(earlier), index(later));
    let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).cloned().collect();
    let movements = keys
        .into_iter()
        .filter_map(|key| {
            let (e, l) = (a.get(&key), b.get(&key));
            (e != l).then(|| ItemMovement {
                kind: key.0,
                name: key.1,
                earlier: e.cloned().unwrap_or_else(|| "absent".into()),
                later: l.cloned().unwrap_or_else(|| "absent".into()),
            })
        })
        .collect();
    let findings = |r: &SavedPilotReport| -> std::collections::BTreeSet<String> {
        r.report
            .findings
            .iter()
            .map(|f| format!("{}@{}", f.rule_id, f.instruction))
            .collect()
    };
    let (fa, fb) = (findings(earlier), findings(later));
    Ok(AssessmentComparison {
        program_id: later.report.scope.program_id.clone(),
        program_digest: match (
            &earlier.report.observed_program_sha256,
            &later.report.observed_program_sha256,
        ) {
            (Some(x), Some(y)) if x == y => "unchanged",
            (Some(_), Some(_)) => "changed",
            _ => "unknown",
        },
        movements,
        findings_added: fb.difference(&fa).cloned().collect(),
        findings_removed: fa.difference(&fb).cloned().collect(),
    })
}

/// Schema of a saved-assessment comparison document.
pub const COMPARISON_SCHEMA: &str = "tokenscope-scan.assessment-comparison.v1";

impl AssessmentComparison {
    /// Plain text.
    pub fn render(&self) -> String {
        let mut o = String::from("# Assessment comparison\n\n");
        let mut line = |s: String| {
            o.push_str(&crate::visible(&s));
            o.push('\n');
        };
        line(format!("- Program: {}", self.program_id));
        line(format!("- Program digest: {}", self.program_digest));
        for m in &self.movements {
            line(format!(
                "- {} {}: {} then {}",
                m.kind, m.name, m.earlier, m.later
            ));
        }
        for f in &self.findings_added {
            line(format!("- finding added: {f}"));
        }
        for f in &self.findings_removed {
            line(format!("- finding no longer recorded: {f}"));
        }
        if self.movements.is_empty()
            && self.findings_added.is_empty()
            && self.findings_removed.is_empty()
        {
            line("- no item or finding moved".into());
        }
        line("- Movement is not read as improvement. Inputs are unsigned unless verified separately.".into());
        o
    }

    /// `{schema, authentication, report, rendered}`.
    pub fn to_json(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": COMPARISON_SCHEMA,
            "authentication": Authentication::unsigned(),
            "report": self,
            "rendered": self.render(),
        }))
        .unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}
