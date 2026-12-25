//! Which PROPERTY-1 properties can be assessed on a TARGET-1 target, and their assessment on an
//! EXEC-1 backend. Every property that is not held or violated is listed with a reason and a source.
//!
//! No protocol pack is joined: the pinned Framework revision has no pack registry.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use tokenscope_adapter::r3::properties::{
    AssessmentContext, EvidenceScope, PropertyDescriptor, PropertyRegistry, PropertyResult, Reason,
    ReasonCode, Verdict,
};
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        ContractError, Digest, Id, Key32,
        execution_v2::{
            BackendCapabilities, CapabilityStatus, ExecutionBackend, ExecutionControl,
            ExecutionLimits, ExecutionRequest,
        },
        progress::ProgressSink,
    },
};

use super::{
    local,
    target::{ResolvedTarget, TargetTransaction},
};

/// Schema of [`Assessment`].
pub const ASSESSMENT_SCHEMA: &str = "tokenscope.scan-assessment.v1";

const NO_PACKS: &str = "No protocol pack is joined: the pinned Framework revision has no registry.";
const NO_EXPECT: &str = "The expected outcome that a transaction declares is not compared.";

/// What decided that a property is not assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The target or its transactions.
    Target,
    /// The interface declaration of the target.
    Declaration,
    /// The starting state.
    Fixture,
    /// The execution backend and its capabilities.
    Backend,
    /// The property definition.
    Preset,
    /// What the execution showed.
    Observation,
}

/// A property that is not held or violated, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Omission {
    /// Property identifier.
    pub property: Id,
    /// Transaction name. Null when the property has no case at all.
    pub case: Option<String>,
    /// What decided it.
    pub source: Source,
    /// Why.
    pub reason: Reason,
}

/// One transaction with the properties that are eligible on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCase {
    /// Transaction name.
    pub name: String,
    /// Eligible properties. When empty the transaction is not executed.
    pub properties: BTreeSet<Id>,
    /// What the backend is asked to execute.
    pub request: ExecutionRequest,
    /// Account names that the declaration gives to addresses of this transaction.
    pub labels: BTreeMap<Id, Key32>,
}

/// What can be assessed, decided before anything executes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Every transaction of the target.
    pub cases: Vec<PlannedCase>,
    /// Properties and cases that are not eligible.
    pub omissions: Vec<Omission>,
}

/// The names that the matched instructions give to accounts. A name for two addresses is dropped.
fn labels(target: &ResolvedTarget, transaction: &TargetTransaction) -> BTreeMap<Id, Key32> {
    let mut found: BTreeMap<Id, Option<Key32>> = BTreeMap::new();
    let Some(declaration) = &target.manifest.declaration else {
        return BTreeMap::new();
    };
    for (instruction, matched) in transaction
        .transaction
        .instructions
        .iter()
        .zip(&transaction.matched)
    {
        let Some(declared) = declaration
            .instructions
            .iter()
            .find(|d| Some(&d.name) == matched.as_ref())
        else {
            continue;
        };
        for (account, role) in declared.accounts.iter().zip(&instruction.accounts) {
            let (Ok(label), Ok(address)) = (
                Id::try_from(account.name.as_str()),
                Key32::try_from(role.address.as_str()),
            ) else {
                continue;
            };
            found
                .entry(label)
                .and_modify(|old| {
                    if old.as_ref() != Some(&address) {
                        *old = None;
                    }
                })
                .or_insert(Some(address));
        }
    }
    found
        .into_iter()
        .filter_map(|(label, address)| Some((label, address?)))
        .collect()
}

fn refusal(source: Source, code: ReasonCode, detail: &str) -> (Source, Reason) {
    (source, Reason::new(code, detail, None))
}

/// Why the backend cannot be asked to execute `case` at all.
fn blocked(
    target: &ResolvedTarget,
    missing: &BTreeSet<String>,
    capabilities: &BackendCapabilities,
    case: &PlannedCase,
    transaction: &TargetTransaction,
) -> Option<(Source, Reason)> {
    if target.manifest.artifact.is_none() {
        return Some(refusal(
            Source::Target,
            ReasonCode::SetupFailed,
            "the target has no executable",
        ));
    }
    let transaction = &transaction.transaction;
    let mut used = std::iter::once(&transaction.payer)
        .chain(&transaction.lookup_tables)
        .chain(transaction.instructions.iter().flat_map(|i| {
            std::iter::once(&i.program).chain(i.accounts.iter().map(|a| &a.address))
        }));
    if let Some(address) = used.find(|address| missing.contains(*address)) {
        return Some(refusal(
            Source::Fixture,
            ReasonCode::SetupFailed,
            &format!("the fixture does not have account {address}"),
        ));
    }
    let lacking = case.request.required_capabilities.iter().find(|id| {
        capabilities
            .get(**id)
            .is_none_or(|c| c.status == CapabilityStatus::Unavailable)
    })?;
    Some(refusal(
        Source::Backend,
        ReasonCode::CapabilityUnavailable,
        &format!("the transaction needs {}", lacking.wire_name()),
    ))
}

/// Why `descriptor` cannot be decided on `case`, as far as it is known before execution.
fn ineligible(
    descriptor: &PropertyDescriptor,
    capabilities: &BackendCapabilities,
    case: &PlannedCase,
) -> Option<(Source, Reason)> {
    if let Err(verdict) = descriptor.supported_by(Some(capabilities)) {
        return undecided(&verdict).map(|reason| (Source::Backend, reason.clone()));
    }
    let unnamed = descriptor.needs.iter().find(|need| {
        let mut parts = need.field.as_str().split('.');
        parts.next() == Some("account")
            && !parts
                .next()
                .is_some_and(|label| case.labels.keys().any(|k| k.as_str() == label))
    })?;
    Some((
        Source::Declaration,
        Reason::new(
            ReasonCode::NotObserved,
            "no matched instruction names this account exactly once",
            Some(unnamed.field.as_str()),
        ),
    ))
}

fn undecided(verdict: &Verdict) -> Option<&Reason> {
    match verdict {
        Verdict::Held | Verdict::Violated { .. } => None,
        Verdict::NotApplicable { reason }
        | Verdict::MissingEvidence { reason }
        | Verdict::Unsupported { reason }
        | Verdict::SetupError { reason } => Some(reason),
    }
}

/// Join the requirements of `target` with what `backend` reports and what `properties` need.
/// A property with a step name is a case of the transaction with that name only.
pub fn plan(
    target: &ResolvedTarget,
    backend: &dyn ExecutionBackend,
    properties: &PropertyRegistry,
    compute_unit_limit: u64,
) -> Result<Plan, ContractError> {
    let (fixture, _) = local::fixture(target)?;
    let capabilities = backend.capabilities();
    let missing: BTreeSet<String> = fixture
        .missing
        .iter()
        .map(|m| m.address.to_string())
        .collect();
    let mut cases = Vec::new();
    let mut omissions = Vec::new();
    for transaction in &target.manifest.transactions {
        let declared = &transaction.transaction;
        let mut case = PlannedCase {
            name: declared.name.clone(),
            properties: BTreeSet::new(),
            request: local::request(backend, &fixture, declared, compute_unit_limit)?,
            labels: labels(target, transaction),
        };
        let blocked = blocked(target, &missing, &capabilities, &case, transaction);
        for descriptor in properties.descriptors() {
            if descriptor
                .step
                .as_ref()
                .is_some_and(|step| step.as_str() != case.name)
            {
                continue;
            }
            match blocked
                .clone()
                .or_else(|| ineligible(descriptor, &capabilities, &case))
            {
                Some((source, reason)) => omissions.push(Omission {
                    property: descriptor.id.clone(),
                    case: Some(case.name.clone()),
                    source,
                    reason,
                }),
                None => {
                    case.properties.insert(descriptor.id.clone());
                }
            }
        }
        cases.push(case);
    }
    for descriptor in properties.descriptors() {
        let step = descriptor.step.as_ref().map(|s| s.as_str());
        if !cases.iter().any(|c| step.is_none_or(|s| s == c.name)) {
            omissions.push(Omission {
                property: descriptor.id.clone(),
                case: None,
                source: Source::Target,
                reason: Reason::new(
                    ReasonCode::CallSelectorMismatch,
                    "the target has no transaction for this property",
                    None,
                ),
            });
        }
    }
    Ok(Plan { cases, omissions })
}

/// Comparisons that were made. There is no score without one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Score {
    /// Results that held.
    pub held: u32,
    /// Results that were violated.
    pub violated: u32,
    /// Percent of comparisons that held, rounded down. Null when nothing was compared.
    pub percent: Option<u8>,
}

/// One executed case. With the digests of the [`Assessment`] it is its replay reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaseResult {
    /// Transaction name.
    pub case: String,
    /// Digest of the request.
    pub request_sha256: Digest,
    /// Digest of the observation. Missing when the backend refused or failed.
    pub observation_sha256: Evidence<Digest>,
    /// Results of the eligible properties.
    pub results: Vec<PropertyResult>,
}

/// The assessment of a target. It has no clock value: the same inputs on the same backend give an
/// equal record, which is how it is replayed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assessment {
    /// [`ASSESSMENT_SCHEMA`].
    pub schema: &'static str,
    /// Target identifier.
    pub target_id: String,
    /// TARGET-1 digest of the target spec.
    pub target_sha256: String,
    /// Digest of the input files.
    pub input_sha256: String,
    /// Digest of the starting state.
    pub fixture_sha256: String,
    /// Runtime identity digest.
    pub runtime_sha256: Digest,
    /// Digest of the backend capabilities.
    pub capabilities_sha256: Digest,
    /// Digest of the property definitions.
    pub registry_sha256: Digest,
    /// Compute limit of each case.
    pub compute_unit_limit: u64,
    /// Executed cases.
    pub cases: Vec<CaseResult>,
    /// Every property and case without a held or violated result.
    pub omissions: Vec<Omission>,
    /// The comparisons.
    pub score: Score,
    /// What the assessment does not establish.
    pub limitations: Vec<String>,
}

fn source_of(code: ReasonCode) -> Source {
    match code {
        ReasonCode::CapabilitiesNotReported
        | ReasonCode::CapabilityUnavailable
        | ReasonCode::BackendUnsupported
        | ReasonCode::SetupFailed => Source::Backend,
        ReasonCode::AdapterRunnerUnavailable
        | ReasonCode::ArithmeticOverflow
        | ReasonCode::DivisionByZero
        | ReasonCode::ValueTypeMismatch => Source::Preset,
        _ => Source::Observation,
    }
}

/// Execute the eligible cases of `target`, each from the starting state, and assess them.
///
/// A refusal or failure of the backend is not an error here: its properties are omitted with the
/// reason that the backend gave.
pub fn assess(
    target: &ResolvedTarget,
    backend: &mut dyn ExecutionBackend,
    properties: &PropertyRegistry,
    limits: &ExecutionLimits,
    control: &dyn ExecutionControl,
    progress: &dyn ProgressSink,
) -> Result<Assessment, ContractError> {
    let compute_unit_limit = limits.compute_unit_ceiling.0;
    let Plan {
        cases: planned,
        mut omissions,
    } = plan(target, backend, properties, compute_unit_limit)?;
    let (fixture, _) = local::fixture(target)?;
    let capabilities = backend.capabilities();
    let runtime_sha256 = backend.identity().digest();

    let mut cases = Vec::new();
    let eligible: Vec<_> = planned
        .into_iter()
        .filter(|c| !c.properties.is_empty())
        .collect();
    if let (false, Some(artifact)) = (eligible.is_empty(), &target.manifest.artifact) {
        let scope = EvidenceScope {
            target_sha256: Digest::try_from(artifact.sha256.as_str())?,
            adapter: Id::try_from("scan-accounts")?,
            adapter_version: Id::try_from(env!("CARGO_PKG_VERSION"))?,
            runtime_sha256: Evidence::observed(runtime_sha256.clone()),
            fixture_sha256: Evidence::observed(fixture.digest()),
            observation_sha256: Evidence::Missing,
        };
        let session = backend.prepare(&fixture, limits);
        let start = session
            .clone()
            .and_then(|id| Ok((id, backend.snapshot(id)?)));
        for case in eligible {
            let observed = start.clone().and_then(|(id, snapshot)| {
                backend.restore(id, &snapshot)?;
                backend.execute(id, &case.request, control, progress)
            });
            let mut context = match &observed {
                Ok(observation) => AssessmentContext::from_execution(
                    scope.clone(),
                    &case.request,
                    observation,
                    capabilities.clone(),
                    &case.labels,
                )?,
                Err(error) => AssessmentContext::from_failure(scope.clone(), error),
            };
            context.step = Some(case.name.clone());
            let mut results = properties.assess(&context).results;
            results.retain(|r| case.properties.contains(&r.property.id));
            for result in &results {
                if let Some(reason) = undecided(&result.verdict) {
                    omissions.push(Omission {
                        property: result.property.id.clone(),
                        case: Some(case.name.clone()),
                        source: source_of(reason.code),
                        reason: reason.clone(),
                    });
                }
            }
            cases.push(CaseResult {
                request_sha256: case.request.digest(),
                observation_sha256: context.scope.observation_sha256,
                case: case.name,
                results,
            });
        }
        if let Ok(id) = session {
            backend.close(id);
        }
    }

    let mut score = Score::default();
    for result in cases.iter().flat_map(|c| &c.results) {
        match result.verdict {
            Verdict::Held => score.held += 1,
            Verdict::Violated { .. } => score.violated += 1,
            _ => {}
        }
    }
    score.percent = (u64::from(score.held) * 100)
        .checked_div(u64::from(score.held) + u64::from(score.violated))
        .and_then(|p| u8::try_from(p).ok());

    let mut limitations = target.manifest.limitations.clone();
    limitations.extend([NO_PACKS.into(), NO_EXPECT.into()]);
    Ok(Assessment {
        schema: ASSESSMENT_SCHEMA,
        target_id: target.manifest.target_id.clone(),
        target_sha256: target.manifest.target_sha256.clone(),
        input_sha256: target.manifest.input_sha256.clone(),
        fixture_sha256: target.manifest.fixture_sha256.clone(),
        runtime_sha256,
        capabilities_sha256: capabilities.digest(),
        registry_sha256: properties.digest(),
        compute_unit_limit,
        cases,
        omissions,
        score,
        limitations,
    })
}
